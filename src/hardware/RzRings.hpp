#pragma once

#include "RzLinkProbe.hpp"
#include "FrameBatch.hpp"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && \
    (__BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__)
#error "RzRings encodes the MT7922 ABI as little-endian data"
#endif

#if defined(RZ_DMA_HOST_FAKE)
class AeroMTKBridgeHostTest;
#endif

// MT7922 data-ring transport for AeroMTKBridge ABI 4.
//
// The caller serializes every call and owns all hardware-ownership and engine
// activation policy. This object performs no I/O in its constructor and exposes
// no activation method. setup() programs only these two rings after the caller
// has proved that the DMA engine is stopped.
class RzRings {
#if defined(RZ_DMA_HOST_FAKE)
    friend class ::AeroMTKBridgeHostTest;
#endif
public:
    static constexpr uint32_t AbiVersion = 4;
    static constexpr uint32_t TxRingBar = 0x0d4300u;
    static constexpr uint32_t RxDataRingBar = 0x0d4520u;
    static constexpr uint32_t GlobalControlBar = 0x0d4208u;
    static constexpr uint32_t GlobalBusyMask = 0x0000000fu;

    static constexpr uint32_t RingSlots = 256;
    static constexpr uint32_t TxWiCount = 512;
    static constexpr uint32_t TxWiBytes = 64;
    static constexpr uint32_t TxPayloadBytes = 2048;
    static constexpr uint32_t RxBufferBytes = 4096;
    static constexpr uint32_t DescriptorBytes = 16;
    static constexpr uint32_t PageBytes = 4096;
    static constexpr uint32_t MaxAllocationPages = 800;

    static constexpr uint32_t TxDescriptorBytes =
        RingSlots * DescriptorBytes;
    static constexpr uint32_t RxDescriptorBytes =
        RingSlots * DescriptorBytes;
    static constexpr uint32_t TxWiRegionBytes = TxWiCount * TxWiBytes;
    static constexpr uint32_t TxPayloadBlocks = 8;
    static constexpr uint32_t RxDataBlocks = 8;
    static constexpr uint32_t TxSlotsPerBlock = 64;
    static constexpr uint32_t RxSlotsPerBlock = 32;
    static constexpr uint32_t BlockBytes = 128u * 1024u;
    static constexpr uint32_t TxPayloadRegionBytes =
        TxWiCount * TxPayloadBytes;
    static constexpr uint32_t RxDataRegionBytes = RingSlots * RxBufferBytes;
    static constexpr uint32_t AllocationBytes =
        TxDescriptorBytes + RxDescriptorBytes + TxWiRegionBytes +
        TxPayloadRegionBytes + RxDataRegionBytes;
    static constexpr uint32_t AllocationPages = AllocationBytes / PageBytes;

    static_assert(TxPayloadBlocks * TxSlotsPerBlock == TxWiCount,
                  "TX payload segmentation mismatch");
    static_assert(RxDataBlocks * RxSlotsPerBlock == RingSlots,
                  "RX data segmentation mismatch");
    static_assert(TxSlotsPerBlock * TxPayloadBytes == BlockBytes &&
                  RxSlotsPerBlock * RxBufferBytes == BlockBytes,
                  "segment block size must be 128 KiB");

    static_assert(RingSlots == 256, "ABI 4 TX/RX ring size changed");
    static_assert(TxWiCount == 512, "MT7922 TXWI pool size changed");
    static_assert(sizeof(uint32_t) == 4, "MT7922 ABI requires 32-bit words");
    static_assert(AllocationBytes % PageBytes == 0,
                  "DMA allocations must be whole 4K pages");
    static_assert(AllocationBytes <= MaxAllocationPages * PageBytes,
                  "RzRings exceeds the ABI 4 allocation budget");

    enum FailReason : uint32_t {
        FailNone = 0,
        FailSetupIdle = 1,
        FailSetupAlloc = 2,
        FailSetupPrepare = 3,
        FailSetupProgram = 4,
        FailSubmitIova = 5,
        FailSync = 6,
        FailReadReg = 7,
        FailWriteReg = 8,
        FailTxDmaIdx = 9,
        FailTxDmaSlot = 10,
        FailTxDmaToken = 11,
        FailRxDmaIdx = 12,
        FailRxBadLen = 13,
        FailRxTxFreeMalformed = 14,
        FailRxRearm = 15,
        FailRxLoopExhausted = 16,
        FailWaTxFreeMalformed = 17
    };

    RzRings() { resetSoftware(); }
    RzRings(const RzRings &) = delete;
    RzRings &operator=(const RzRings &) = delete;
    bool failed() const { return state_ == Quarantined; }
    uint32_t lastFailReason() const { return lastFailReason_; }
    uint32_t rxScatterDropped() const { return rxScatterDropped_; }

    // IO must provide exactly the A-side contract documented in Rings.md.
    // Failure after setup starts leaves all successful allocations held for
    // retire(). No failed path drops a DMA key or reuses a device-owned slot.
    template <class IO>
    bool setup(IO &io) {
        if (state_ != Fresh)
            return false;

        state_ = Initializing;
        if (!requireEngineIdle(io))
            return false;
        if (!allocateRegions(io))
            return false;
        if (!prepareRegions(io))
            return false;
        if (!programRings(io))
            return false;

        state_ = Ready;
        return true;
    }

    // Queues one complete 802.11 frame. DIDX may release the 256-slot DMA
    // descriptor, while the token-owned TXWI and payload remain unavailable
    // until both DIDX and a valid firmware TX-free notification are proven.
    // When hwEncrypt is true, MT_TXD3_PROTECT_FRAME is set for WCID=1 firmware-RA
    // unicast data frames (fail-closed if called outside WCID=1 or without FC.Protected).
    // When deferDoorbell is true, the caller MUST call flushTxDoorbell() after the
    // burst so TxDescriptorRegion is synced and CIDX is written once for the batch.
    template <class IO>
    bool submit(IO &io, const void *frame, uint32_t len, uint8_t statusId = 0,
                bool hwEncrypt = false, bool deferDoorbell = false) {
        if (state_ != Ready || !frame || len < 24 || len > TxPayloadBytes ||
            (statusId && !rz616::link_probe::matches(static_cast<const uint8_t *>(frame), len, statusId)))
            return false;
        const uint8_t *frameBytes = static_cast<const uint8_t *>(frame);
        if (hwEncrypt) {
            const uint32_t ftype = (frameBytes[0] >> 2) & 0x3u;
            const bool multicast = (frameBytes[4] & 1u) != 0;
            const bool fwRaConfigured = (unicastDataRate_ == kAutoRateWcid1) ||
                                        (unicastDataRate_ == kAutoRateWcid1Ba);
            if (ftype != 2u || multicast || statusId != 0 ||
                (frameBytes[1] & 0x40u) == 0u || !fwRaConfigured)
                return false;
        }
        bool observedDma = false;
        if (!deferDoorbell || !txDoorbellPending_ || txSlotsInFlight_ >= RingSlots - 1u) {
            if (!observeTxDma(io))
                return false;
            observedDma = true;
        }

        const uint32_t slot = txProducer_;
        if (slot >= RingSlots || txSlots_[slot].inFlight)
            return false;
        // Keep one DMA-ring entry unused. A UINT8 producer/consumer pair cannot
        // distinguish a completely full ring from an empty one after wrap.
        if (txSlotsInFlight_ >= RingSlots - 1u)
            return false;

        uint32_t token = 0;
        if (!acquireToken(&token)) {
            if (observedDma || !observeTxDma(io) || !acquireToken(&token))
                return false;
        }

        uint32_t txwiIova = 0;
        uint32_t payloadIova = 0;
        const RegionId payloadReg = txPayloadRegion(token);
        const uint32_t payloadOff = txPayloadOffset(token);
        if (!iovaFor(TxWiRegion, token * TxWiBytes, TxWiBytes, &txwiIova) ||
            !iovaFor(payloadReg, payloadOff, len, &payloadIova)) {
            failClosed(FailSubmitIova);
            return false;
        }

        uint8_t *payload = bytesFor(payloadReg) + payloadOff;
        TxWi *txwi = txWiAt(token);
        memcpy(payload, frame, len);
        buildTxWi(txwi, token, payloadIova, frameBytes, len, statusId, hwEncrypt);

        io.barrier();
        if (!syncRegion(io, payloadReg, true) ||
            !syncRegion(io, TxWiRegion, true))
            return false;

        // The DMA descriptor is published last. Until CIDX is written, the
        // device does not own this slot.
        io.barrier();
        DmaDescriptor *descriptor = descriptorAt(TxDescriptorRegion, slot);
        descriptor->buf0 = txwiIova;
        descriptor->buf1 = 0;
        descriptor->info = 0;
        descriptor->ctrl = (TxWiBytes << 16) | kLastSec0;

        tokens_[token].ringSlot = static_cast<uint16_t>(slot);
        txSlots_[slot].inFlight = true;
        txSlots_[slot].token = static_cast<uint16_t>(token);
        ++txSlotsInFlight_;
        txProducer_ = nextIndex(slot);

        if (deferDoorbell) {
            txDoorbellPending_ = true;
            return true;
        }

        io.barrier();
        if (!syncRegion(io, TxDescriptorRegion, true))
            return false;
        txDoorbellPending_ = false;
        if (!writeRegister(io, TxRingBar + kCpuIndexOffset, txProducer_))
            return false;
        io.barrier();
        return true;
    }

    // Commits any TX descriptors queued with deferDoorbell=true in a single
    // descriptor-ring sync and PCIe CIDX write.
    template <class IO>
    bool flushTxDoorbell(IO &io) {
        if (state_ != Ready)
            return false;
        if (!txDoorbellPending_)
            return true;
        io.barrier();
        if (!syncRegion(io, TxDescriptorRegion, true))
            return false;
        txDoorbellPending_ = false;
        if (!writeRegister(io, TxRingBar + kCpuIndexOffset, txProducer_))
            return false;
        io.barrier();
        return true;
    }

    // Returns one completed raw RX-data record. Valid kind-6 TX-free records
    // are consumed internally and are not returned. capacity==0 is permitted
    // as a housekeeping poll. A too-small caller buffer is refused without
    // consuming the device-owned descriptor.
    template <class IO>
    bool poll(IO &io, void *out, uint32_t capacity, uint32_t *received) {
        if (state_ != Ready || !received)
            return false;
        *received = 0;
        if ((capacity && !out) || !beginRx(io))
            return false;
        return readRxRecord(io, out, capacity, received, nullptr);
    }

    // The owner lock covers the entire call. Sample the two DMA indices
    // once. DDONE, buffer sync and rearm remain per descriptor. A TX_FREE
    // arriving after this observation cannot retire its payload without
    // DIDX evidence from this or a later call.
    template <class IO>
    bool pollBatch(IO &io, uint8_t *out, uint32_t capacity, uint32_t &used, uint64_t &count) {
        namespace batch = rz616::batch;
        static_assert(batch::RxLimit <= RxBufferBytes &&
                      batch::RxLimit + batch::Header <= batch::Capacity,
                      "unexpected RX batch capacity");
        used = 0;
        count = 0;
        if (state_ != Ready || !out || capacity != batch::Capacity || !beginRx(io))
            return false;
        uint32_t left = batch::MaxDescriptors, bytes = 0;
        uint64_t frames = 0;
        while (left && frames < batch::MaxFrames &&
               bytes + batch::Header < capacity) {
            const uint32_t avail = capacity - bytes - batch::Header;
            if (frames > 0 && avail < batch::MinNextData) break;
            const uint32_t cap = avail < batch::RxLimit ? avail : batch::RxLimit;
            uint32_t n = 0;
            if (!readRxRecord(io, out + bytes + batch::Header, cap, &n, &left, frames > 0))
                return false;
            if (!n) break;
            batch::setLength(out + bytes, n);
            bytes += batch::Header + n;
            ++frames;
        }
        used = bytes;
        count = frames;
        return true;
    }

    // Zero-intermediate-buffer RX drain for in-kernel consumers: invokes
    // onFrame(const uint8_t *record, uint32_t len) directly on the DMA buffer
    // up to maxFrames per call, and batches descriptor rearm + RX CIDX write
    // once at the end of the burst. onFrame returns false to stop early.
    template <class IO, class Fn>
    bool pollDirect(IO &io, uint32_t maxFrames, Fn &&onFrame, uint32_t *processedOut = nullptr) {
        if (processedOut)
            *processedOut = 0;
        if (state_ != Ready || maxFrames == 0 || !beginRx(io))
            return false;
        if (!syncRegion(io, RxDescriptorRegion, false)) {
            failClosed(FailSync);
            return false;
        }
        io.barrier();

        uint32_t delivered = 0;
        uint32_t lastRearmedSlot = 0;
        bool needCommit = false;
        for (uint32_t visited = 0; visited < RingSlots && delivered < maxFrames; ++visited) {
            const uint32_t slot = rxCursor_;
            DmaDescriptor *descriptor = descriptorAt(RxDescriptorRegion, slot);
            const uint32_t ctrl = descriptor->ctrl;
            if ((ctrl & kDmaDone) == 0)
                break;

            const uint32_t len = (ctrl >> kSdLen0Shift) & kSdLenMask;
            if (len == 0 || len > RxBufferBytes) {
                failClosed(FailRxBadLen);
                return false;
            }

            const bool lastSec = (ctrl & kLastSec0) != 0;
            if (rxDropScatter_ || !lastSec) {
                if (!rearmRxDescriptor(io, slot)) {
                    failClosed(FailRxRearm);
                    return false;
                }
                lastRearmedSlot = slot;
                needCommit = true;
                rxCursor_ = nextIndex(slot);
                rxDropScatter_ = !lastSec;
                ++rxScatterDropped_;
                continue;
            }

            const RegionId rxReg = rxDataRegion(slot);
            const uint32_t rxOff = rxDataOffset(slot);
            if (!syncRegion(io, rxReg, false)) {
                failClosed(FailSync);
                return false;
            }
            io.barrier();

            const uint8_t *record = bytesFor(rxReg) + rxOff;
            const TxFreeResult freeResult = parseTxFree(record, len);
            if (freeResult == TxFreeMalformed) {
                failClosed(FailRxTxFreeMalformed);
                return false;
            }
            if (freeResult == TxFreeHandled) {
                if (!rearmRxDescriptor(io, slot)) {
                    failClosed(FailRxRearm);
                    return false;
                }
                lastRearmedSlot = slot;
                needCommit = true;
                rxCursor_ = nextIndex(slot);
                continue;
            }

            const bool keepGoing = onFrame(record, len);
            if (state_ != Ready)
                return false;
            if (!rearmRxDescriptor(io, slot)) {
                failClosed(FailRxRearm);
                return false;
            }
            lastRearmedSlot = slot;
            needCommit = true;
            rxCursor_ = nextIndex(slot);
            ++delivered;
            if (!keepGoing)
                break;
        }

        if (needCommit) {
            io.barrier();
            if (!syncRegion(io, RxDescriptorRegion, true)) {
                failClosed(FailRxRearm);
                return false;
            }
            if (!writeRegister(io, RxDataRingBar + kCpuIndexOffset, lastRearmedSlot)) {
                failClosed(FailRxRearm);
                return false;
            }
            io.barrier();
        }
        if (processedOut)
            *processedOut = delivered;
        return true;
    }

    // Consumes a kind-6 TX-free notification received on the WA RX ring
    // (0x0d4540) so TX tokens are released in real time on MT7922 CONNAC2.
    template <class IO>
    bool ingestTxFreeRecord(IO &io, const uint8_t *record, uint32_t len) {
        if (state_ != Ready || !record || len < 4)
            return false;
        // Once DIDX has consumed every descriptor, subsequent WA completions
        // in the same burst only need the TX_FREE evidence.
        if (txSlotsInFlight_ && !observeTxDma(io))
            return false;
        const TxFreeResult result = parseTxFree(record, len);
        // The WA and data RX paths must reject corrupt release evidence alike.
        if (result == TxFreeMalformed) failClosed(FailWaTxFreeMalformed);
        return result == TxFreeHandled;
    }

    static constexpr uint32_t kAutoRateWcid1 = 0x80000001u;
    static constexpr uint32_t kAutoRateWcid1Ba = 0x80010001u;

    // Configures the MT7922 unicast data rate code (OFDM, HT-MM, VHT, or firmware RA on WCID=1).
    // Low 14 bits: MT_TXD6_TX_RATE (mode[9:6], nss[12:10], idx[5:0]).
    // Bits [17:16]: BW (0=20MHz, 1=40MHz, 2=80MHz), bit 18: SGI (HT/VHT only).
    // Special values: kAutoRateWcid1 (firmware RA, BA_DISABLE=1) and
    // kAutoRateWcid1Ba (firmware RA + BA enabled on QoS TID=0 after ADDBA).
    // Management, multicast/broadcast, and link-probe frames always use WCID=0 OFDM 6 Mbps / 20 MHz.
    bool setUnicastDataRate(uint32_t rateCode) {
        if (rateCode == kAutoRateWcid1 || rateCode == kAutoRateWcid1Ba) {
            unicastDataRate_ = rateCode;
            return true;
        }
        if ((rateCode & ~0x73fffu) != 0)
            return false;
        const uint32_t txRate = rateCode & 0x3fffu;
        const uint32_t bw = (rateCode >> 16) & 0x3u;
        const uint32_t sgi = (rateCode >> 18) & 0x1u;
        const uint32_t mode = (txRate >> 6) & 0xfu;
        const uint32_t nss = (txRate >> 10) & 0x7u;
        const uint32_t stbc = (txRate >> 13) & 0x1u;
        const uint32_t idx = txRate & 0x3fu;
        if (stbc != 0)
            return false;

        if (mode == 1u) {
            // Legacy OFDM (6..54 Mbps): 20 MHz, no SGI, 1SS.
            if (bw != 0 || sgi != 0 || nss != 0)
                return false;
            switch (txRate) {
            case 0x4bu: // 6 Mbps
            case 0x4fu: // 9 Mbps
            case 0x4au: // 12 Mbps
            case 0x4eu: // 18 Mbps
            case 0x49u: // 24 Mbps
            case 0x4du: // 36 Mbps
            case 0x48u: // 48 Mbps
            case 0x4cu: // 54 Mbps
                unicastDataRate_ = rateCode;
                return true;
            default:
                return false;
            }
        }
        if (mode == 2u) {
            // HT-MM (802.11n): 20/40 MHz, MCS 0..15 (1SS/2SS encoded in idx).
            if (nss != 0 || bw > 1u || idx > 15u)
                return false;
            unicastDataRate_ = rateCode;
            return true;
        }
        if (mode == 4u) {
            // VHT (802.11ac): 20/40/80 MHz, 1SS/2SS (nss 0..1), MCS 0..9.
            // 20 MHz 1SS/2SS VHT MCS9 is invalid per 802.11ac.
            if (nss > 1u || bw > 2u || idx > 9u || (bw == 0 && idx == 9u))
                return false;
            unicastDataRate_ = rateCode;
            return true;
        }
        return false;
    }

    uint32_t unicastDataRate() const { return unicastDataRate_; }

    // A calls this only after its external stop proof has succeeded. It makes
    // no register access, returns every successfully allocated key, and is
    // safe after any amount of partial setup. A failed drop keeps that key
    // held and leaves this object quarantined.
    template <class IO>
    bool retire(IO &io) {
        if (state_ == Retired)
            return true;

        bool clean = true;
        for (uint32_t i = 0; i < RegionCount; ++i) {
            Region &region = regions_[i];
            if (!region.held)
                continue;
            if (!io.drop(region.key)) {
                clean = false;
                continue;
            }
            region.held = false;
            region.key = 0;
            region.iova = 0;
            region.cpu = nullptr;
            region.bytes = 0;
        }
        io.barrier();

        if (!clean) {
            state_ = Quarantined;
            return false;
        }
        state_ = Retired;
        return true;
    }

    bool resetAfterCleanRetire() {
        if (state_ == Fresh)
            return true;
        if (state_ != Retired)
            return false;
        resetSoftware();
        return true;
    }

private:
    static constexpr uint32_t kDescriptorBaseOffset = 0;
    static constexpr uint32_t kRingSizeOffset = 4;
    static constexpr uint32_t kCpuIndexOffset = 8;
    static constexpr uint32_t kDmaIndexOffset = 12;
    static constexpr uint32_t kLastSec0 = 1u << 30;
    static constexpr uint32_t kDmaDone = 1u << 31;
    static constexpr uint32_t kSdLen0Shift = 16;
    static constexpr uint32_t kSdLenMask = 0x3fffu;
    static constexpr uint32_t kTxTokenFirst = 3;
    static constexpr uint32_t kTxTokenLimit = 512;
    static constexpr uint32_t kTxQueueIndex = 3;
    static constexpr uint32_t kTxFreeRecordLimit = 1024;
    static constexpr uint16_t kNoTokenSlot = 0xffffu;

    enum State : uint8_t {
        Fresh,
        Initializing,
        Ready,
        Quarantined,
        Retired
    };

    enum RegionId : uint8_t {
        TxDescriptorRegion = 0,
        RxDescriptorRegion = 1,
        TxWiRegion = 2,
        TxPayloadRegionBase = 3,
        RxDataRegionBase = TxPayloadRegionBase + TxPayloadBlocks,
        RegionCount = RxDataRegionBase + RxDataBlocks
    };

    enum TxFreeResult : uint8_t {
        TxFreeNotPresent,
        TxFreeHandled,
        TxFreeMalformed
    };

    struct __attribute__((packed)) DmaDescriptor {
        uint32_t buf0;
        uint32_t ctrl;
        uint32_t buf1;
        uint32_t info;
    };

    struct __attribute__((packed)) TxPointer {
        uint32_t buf0;
        uint16_t len0;
        uint16_t len1;
        uint32_t buf1;
    };

    struct __attribute__((packed)) TxWi {
        uint32_t txwi[8];
        uint16_t msduId[4];
        TxPointer ptr[2];
    };

    struct Region {
        uint32_t key;
        uint32_t iova;
        void *cpu;
        uint32_t bytes;
        bool held;
    };

    struct TxSlotState {
        uint16_t token;
        bool inFlight;
    };

    struct TokenState {
        uint16_t ringSlot;
        bool owned;
        bool dmaConsumed;
        bool txFree;
    };

    static_assert(sizeof(DmaDescriptor) == DescriptorBytes,
                  "MT7922 DMA descriptor layout changed");
    static_assert(offsetof(DmaDescriptor, ctrl) == 4,
                  "MT7922 DMA descriptor control offset changed");
    static_assert(sizeof(TxPointer) == 12,
                  "MT7922 TXWI pointer layout changed");
    static_assert(sizeof(TxWi) == TxWiBytes,
                  "MT7922 TXWI layout changed");
    static_assert(offsetof(TxWi, msduId) == 32,
                  "MT7922 TXWI MSDU-ID offset changed");
    static_assert(offsetof(TxWi, ptr) == 40,
                  "MT7922 TXWI pointer offset changed");

    State state_ = Fresh;
    Region regions_[RegionCount] = {};
    TxSlotState txSlots_[RingSlots] = {};
    TokenState tokens_[TxWiCount] = {};
    uint32_t txProducer_ = 0;
    uint32_t txDmaNext_ = 0;
    uint32_t txSlotsInFlight_ = 0;
    static_assert(kTxTokenLimit == 512 && kTxTokenFirst == 3, "TX token bitmap layout");
    uint64_t freeTokens_[8] = {};
    uint32_t txTokenCursor_ = kTxTokenFirst;
    uint32_t rxCursor_ = 0;
    uint32_t unicastDataRate_ = 0x4bu;
    uint32_t lastFailReason_ = FailNone;
    uint32_t rxScatterDropped_ = 0;
    bool rxDropScatter_ = false;
    bool txDoorbellPending_ = false;

    static constexpr RegionId txPayloadRegion(uint32_t token) {
        return static_cast<RegionId>(TxPayloadRegionBase + (token / TxSlotsPerBlock));
    }

    static constexpr uint32_t txPayloadOffset(uint32_t token) {
        return (token % TxSlotsPerBlock) * TxPayloadBytes;
    }

    static constexpr RegionId rxDataRegion(uint32_t slot) {
        return static_cast<RegionId>(RxDataRegionBase + (slot / RxSlotsPerBlock));
    }

    static constexpr uint32_t rxDataOffset(uint32_t slot) {
        return (slot % RxSlotsPerBlock) * RxBufferBytes;
    }

    static constexpr uint32_t regionBytes(RegionId id) {
        return id == TxDescriptorRegion ? TxDescriptorBytes :
               id == RxDescriptorRegion ? RxDescriptorBytes :
               id == TxWiRegion ? TxWiRegionBytes :
               BlockBytes;
    }

    static uint32_t loadLe32(const uint8_t *p) {
        return static_cast<uint32_t>(p[0]) |
               (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) |
               (static_cast<uint32_t>(p[3]) << 24);
    }

    static uint32_t nextIndex(uint32_t index) {
        return (index + 1u) & (RingSlots - 1u);
    }

    void resetSoftware() {
        for (uint32_t i = 0; i < RingSlots; ++i) {
            txSlots_[i].token = 0;
            txSlots_[i].inFlight = false;
        }
        for (uint32_t i = 0; i < TxWiCount; ++i) {
            tokens_[i].ringSlot = kNoTokenSlot;
            tokens_[i].owned = false;
            tokens_[i].dmaConsumed = false;
            tokens_[i].txFree = false;
        }
        txProducer_ = 0;
        txDmaNext_ = 0;
        txSlotsInFlight_ = 0;
        txTokenCursor_ = kTxTokenFirst;
        for (auto &word : freeTokens_) word = ~uint64_t(0);
        freeTokens_[0] <<= kTxTokenFirst;
        rxCursor_ = 0;
        unicastDataRate_ = 0x4bu;
        lastFailReason_ = FailNone;
        rxScatterDropped_ = 0;
        rxDropScatter_ = false;
        txDoorbellPending_ = false;
        state_ = Fresh;
    }

    void failClosed(FailReason reason = FailNone) {
        if (lastFailReason_ == FailNone && reason != FailNone)
            lastFailReason_ = reason;
        state_ = Quarantined;
    }

    bool validateRegion(RegionId id) const {
        const Region &region = regions_[id];
        if (!region.held || region.key == 0 || !region.cpu ||
            region.bytes != regionBytes(id))
            return false;

        const uintptr_t cpu = reinterpret_cast<uintptr_t>(region.cpu);
        if ((cpu & (PageBytes - 1u)) != 0 ||
            (region.iova & (PageBytes - 1u)) != 0)
            return false;
        if (cpu > UINTPTR_MAX - (region.bytes - 1u) ||
            region.iova > UINT32_MAX - (region.bytes - 1u))
            return false;

        for (uint32_t i = 0; i < RegionCount; ++i) {
            if (i != id && regions_[i].held &&
                regions_[i].key == region.key)
                return false;
        }
        return true;
    }

    template <class IO>
    bool requireEngineIdle(IO &io) {
        uint32_t global = 0;
        if (!io.readReg(GlobalControlBar, global) ||
            (global & GlobalBusyMask) != 0) {
            failClosed(FailSetupIdle);
            return false;
        }
        return true;
    }

    template <class IO>
    bool allocateRegions(IO &io) {
        uint32_t allocatedBytes = 0;
        for (uint32_t i = 0; i < RegionCount; ++i) {
            const uint32_t bytes = regionBytes(static_cast<RegionId>(i));
            if (allocatedBytes > MaxAllocationPages * PageBytes - bytes) {
                failClosed(FailSetupAlloc);
                return false;
            }

            uint32_t key = 0;
            uint32_t iova = 0;
            void *cpu = nullptr;
            if (!io.alloc(bytes, key, iova, cpu)) {
                failClosed(FailSetupAlloc);
                return false;
            }

            Region &region = regions_[i];
            region.key = key;
            region.iova = iova;
            region.cpu = cpu;
            region.bytes = bytes;
            region.held = true;
            allocatedBytes += bytes;
            if (!validateRegion(static_cast<RegionId>(i))) {
                failClosed(FailSetupAlloc);
                return false;
            }
        }
        return allocatedBytes == AllocationBytes;
    }

    template <class IO>
    bool prepareRegions(IO &io) {
        for (uint32_t i = 0; i < RegionCount; ++i)
            memset(regions_[i].cpu, 0, regions_[i].bytes);

        for (uint32_t slot = 0; slot < RingSlots; ++slot) {
            DmaDescriptor *descriptor =
                descriptorAt(RxDescriptorRegion, slot);
            uint32_t iova = 0;
            if (!iovaFor(rxDataRegion(slot), rxDataOffset(slot), RxBufferBytes,
                         &iova)) {
                failClosed(FailSetupPrepare);
                return false;
            }
            descriptor->buf0 = iova;
            descriptor->ctrl = (RxBufferBytes << kSdLen0Shift) | kLastSec0;
            descriptor->buf1 = 0;
            descriptor->info = 0;
        }

        io.barrier();
        for (uint32_t i = 0; i < RegionCount; ++i) {
            if (!syncRegion(io, static_cast<RegionId>(i), true)) {
                failClosed(FailSetupPrepare);
                return false;
            }
        }
        io.barrier();
        return true;
    }

    template <class IO>
    bool programRings(IO &io) {
        if (!writeRegister(io, TxRingBar + kDescriptorBaseOffset,
                           regions_[TxDescriptorRegion].iova) ||
            !writeRegister(io, TxRingBar + kRingSizeOffset, RingSlots) ||
            !writeRegister(io, TxRingBar + kDmaIndexOffset, 0) ||
            !writeRegister(io, TxRingBar + kCpuIndexOffset, 0))
            return false;

        // RX CPU-IDX is the last slot returned to hardware. Starting at 255
        // makes all 256 prefilled descriptors available before DIDX starts at 0.
        if (!writeRegister(io, RxDataRingBar + kDescriptorBaseOffset,
                           regions_[RxDescriptorRegion].iova) ||
            !writeRegister(io, RxDataRingBar + kRingSizeOffset, RingSlots) ||
            !writeRegister(io, RxDataRingBar + kDmaIndexOffset, 0) ||
            !writeRegister(io, RxDataRingBar + kCpuIndexOffset,
                           RingSlots - 1u))
            return false;

        io.barrier();
        uint32_t value = 0;
        if (!readRegister(io, TxRingBar + kDescriptorBaseOffset, &value) ||
            value != regions_[TxDescriptorRegion].iova ||
            !readRegister(io, TxRingBar + kRingSizeOffset, &value) ||
            value != RingSlots ||
            !readRegister(io, TxRingBar + kCpuIndexOffset, &value) ||
            value != 0 ||
            !readRegister(io, TxRingBar + kDmaIndexOffset, &value) ||
            value != 0)
            return false;

        if (!readRegister(io, RxDataRingBar + kDescriptorBaseOffset, &value) ||
            value != regions_[RxDescriptorRegion].iova ||
            !readRegister(io, RxDataRingBar + kRingSizeOffset, &value) ||
            value != RingSlots ||
            !readRegister(io, RxDataRingBar + kCpuIndexOffset, &value) ||
            value != RingSlots - 1u ||
            !readRegister(io, RxDataRingBar + kDmaIndexOffset, &value) ||
            value != 0)
            return false;

        if (!readRegister(io, GlobalControlBar, &value) ||
            (value & GlobalBusyMask) != 0)
            return false;
        return true;
    }

    template <class IO>
    bool syncRegion(IO &io, RegionId id, bool toDevice) {
        if (!io.sync(regions_[id].key, toDevice)) {
            failClosed(FailSync);
            return false;
        }
        return true;
    }

    template <class IO>
    bool readRegister(IO &io, uint32_t offset, uint32_t *value) {
        if (!io.readReg(offset, *value)) {
            failClosed(FailReadReg);
            return false;
        }
        return true;
    }

    template <class IO>
    bool writeRegister(IO &io, uint32_t offset, uint32_t value) {
        if (!io.writeReg(offset, value)) {
            failClosed(FailWriteReg);
            return false;
        }
        return true;
    }

    template <class IO>
    bool observeTxDma(IO &io) {
        uint32_t deviceIndex = 0;
        if (!readRegister(io, TxRingBar + kDmaIndexOffset, &deviceIndex) ||
            deviceIndex >= RingSlots) {
            failClosed(FailTxDmaIdx);
            return false;
        }

        uint32_t visited = 0;
        while (txDmaNext_ != deviceIndex) {
            if (visited++ >= RingSlots ||
                !txSlots_[txDmaNext_].inFlight) {
                failClosed(FailTxDmaSlot);
                return false;
            }
            const uint32_t token = txSlots_[txDmaNext_].token;
            if (token < kTxTokenFirst || token >= kTxTokenLimit ||
                !tokens_[token].owned ||
                tokens_[token].ringSlot != txDmaNext_) {
                failClosed(FailTxDmaToken);
                return false;
            }
            tokens_[token].dmaConsumed = true;
            settleToken(token);
            txSlots_[txDmaNext_].inFlight = false;
            txSlots_[txDmaNext_].token = 0;
            --txSlotsInFlight_;
            txDmaNext_ = nextIndex(txDmaNext_);
        }
        io.barrier();
        return true;
    }

    bool acquireToken(uint32_t *token) {
        if (!token)
            return false;
        // Preserve round-robin reuse. Inspect at most eight words and the
        // wrapped prefix instead of walking 509 token structures on a full ring.
        const uint32_t first = txTokenCursor_ >> 6;
        const uint64_t high = ~uint64_t(0) << (txTokenCursor_ & 63u);
        for (uint32_t step = 0; step <= 8; ++step) {
            const uint32_t word = (first + step) & 7u;
            uint64_t bits = freeTokens_[word];
            if (step == 0) bits &= high;
            if (step == 8) bits &= ~high;
            if (!bits) continue;
            const uint32_t bit = static_cast<uint32_t>(__builtin_ctzll(bits));
            const uint32_t candidate = (word << 6) + bit;
            if (candidate < kTxTokenFirst || tokens_[candidate].owned) return false;
            freeTokens_[word] &= ~(uint64_t(1) << bit);
            txTokenCursor_ = candidate + 1u < kTxTokenLimit ? candidate + 1u : kTxTokenFirst;
            tokens_[candidate].owned = true;
            tokens_[candidate].ringSlot = kNoTokenSlot;
            tokens_[candidate].dmaConsumed = false;
            tokens_[candidate].txFree = false;
            *token = candidate;
            return true;
        }
        return false;
    }

    void releaseToken(uint32_t token) {
        if (token < kTxTokenFirst || token >= kTxTokenLimit)
            return;
        TokenState &state = tokens_[token];
        if (!state.owned)
            return;
        state.txFree = true;
        settleToken(token);
    }

    void settleToken(uint32_t token) {
        TokenState &state = tokens_[token];
        if (!state.owned || !state.dmaConsumed || !state.txFree)
            return;
        state.owned = false;
        state.ringSlot = kNoTokenSlot;
        freeTokens_[token >> 6] |= uint64_t(1) << (token & 63u);
    }

    TxFreeResult parseTxFree(const uint8_t *record, uint32_t descriptorLen) {
        if (!record || descriptorLen < 4)
            return TxFreeMalformed;

        const uint32_t header = loadLe32(record);
        if ((header >> 27) != 6u)
            return TxFreeNotPresent;

        const uint32_t recordLen = header & 0xffffu;
        if (recordLen < 4 || recordLen > descriptorLen)
            return TxFreeMalformed;
        if (recordLen < 8 || ((recordLen - 8u) & 3u) != 0)
            return TxFreeMalformed;

        uint32_t remaining = (header >> 16) & 0x3ffu;
        const uint32_t available = (recordLen - 8u) / 4u;
        uint32_t records = 0;
        while (remaining != 0) {
            if (records >= available || records >= kTxFreeRecordLimit)
                return TxFreeMalformed;
            const uint32_t word = loadLe32(record + 8u + records * 4u);
            ++records;
            --remaining;
            if ((word & 0x80000000u) != 0)
                ++remaining;
        }

        for (uint32_t i = 0; i < records; ++i) {
            const uint32_t word = loadLe32(record + 8u + i * 4u);
            if ((word & 0x80000000u) != 0)
                continue;
            releaseToken((word >> 16) & 0x7fffu);
        }
        return TxFreeHandled;
    }

    template <class IO>
    bool beginRx(IO &io) {
        if (!observeTxDma(io))
            return false;

        uint32_t deviceIndex = 0;
        if (!readRegister(io, RxDataRingBar + kDmaIndexOffset, &deviceIndex) ||
            deviceIndex >= RingSlots) {
            failClosed(FailRxDmaIdx);
            return false;
        }
        return true;
    }

    template <class IO>
    bool readRxRecord(IO &io, void *out, uint32_t capacity, uint32_t *received,
                      uint32_t *batchBudget, bool stopIfTooBig = false) {
        for (uint32_t visited = 0; visited <= RingSlots; ++visited) {
            // A structured batch shares one descriptor budget, including
            // every internal TX_FREE record consumed on this ring.
            if (batchBudget) {
                if (!*batchBudget) return true;
                --*batchBudget;
            }
            const uint32_t slot = rxCursor_;
            if (!syncRegion(io, RxDescriptorRegion, false)) {
                failClosed(FailSync);
                return false;
            }
            io.barrier();

            DmaDescriptor *descriptor =
                descriptorAt(RxDescriptorRegion, slot);
            const uint32_t ctrl = descriptor->ctrl;
            const bool done = (ctrl & kDmaDone) != 0;

            if (!done)
                return true;

            const uint32_t len =
                (ctrl >> kSdLen0Shift) & kSdLenMask;
            if (len == 0 || len > RxBufferBytes) {
                failClosed(FailRxBadLen);
                return false;
            }

            // MT7922 CONNAC2 splits >4096-byte RX MPDUs (e.g. 802.11ax 7935B A-MSDUs,
            // especially under sniffer/RFCR=0) across multiple descriptors where LS0=0
            // marks non-final segments and continuation buffers carry raw payload bytes
            // with no RXD header. Drop multi-descriptor scatter chains cleanly without
            // feeding continuation payload bytes into parseTxFree().
            const bool lastSec = (ctrl & kLastSec0) != 0;
            if (rxDropScatter_ || !lastSec) {
                if (!rearmRx(io, slot)) {
                    failClosed(FailRxRearm);
                    return false;
                }
                rxCursor_ = nextIndex(slot);
                rxDropScatter_ = !lastSec;
                ++rxScatterDropped_;
                continue;
            }

            const RegionId rxReg = rxDataRegion(slot);
            const uint32_t rxOff = rxDataOffset(slot);
            if (!syncRegion(io, rxReg, false)) {
                failClosed(FailSync);
                return false;
            }
            io.barrier();

            const uint8_t *record = bytesFor(rxReg) + rxOff;
            TxFreeResult freeResult = parseTxFree(record, len);
            if (freeResult == TxFreeMalformed) {
                failClosed(FailRxTxFreeMalformed);
                return false;
            }

            if (freeResult == TxFreeHandled) {
                if (!rearmRx(io, slot)) {
                    failClosed(FailRxRearm);
                    return false;
                }
                rxCursor_ = nextIndex(slot);
                continue;
            }

            if (capacity < len) {
                if (stopIfTooBig) return true;
                return false;
            }
            memcpy(out, record, len);
            if (!rearmRx(io, slot)) {
                failClosed(FailRxRearm);
                return false;
            }
            rxCursor_ = nextIndex(slot);
            *received = len;
            return true;
        }

        failClosed(FailRxLoopExhausted);
        return false;
    }

    template <class IO>
    bool rearmRxDescriptor(IO &io, uint32_t slot) {
        const RegionId rxReg = rxDataRegion(slot);
        uint32_t dataIova = 0;
        if (!iovaFor(rxReg, rxDataOffset(slot), RxBufferBytes,
                     &dataIova))
            return false;
        if (!syncRegion(io, rxReg, true))
            return false;
        DmaDescriptor *descriptor = descriptorAt(RxDescriptorRegion, slot);
        descriptor->buf0 = dataIova;
        descriptor->buf1 = 0;
        descriptor->info = 0;
        descriptor->ctrl = (RxBufferBytes << kSdLen0Shift) | kLastSec0;
        return true;
    }

    template <class IO>
    bool rearmRx(IO &io, uint32_t slot) {
        const RegionId rxReg = rxDataRegion(slot);
        uint32_t dataIova = 0;
        if (!iovaFor(rxReg, rxDataOffset(slot), RxBufferBytes,
                     &dataIova))
            return false;

        DmaDescriptor *descriptor = descriptorAt(RxDescriptorRegion, slot);
        descriptor->buf0 = dataIova;
        descriptor->buf1 = 0;
        descriptor->info = 0;
        descriptor->ctrl = 0;
        io.barrier();
        if (!syncRegion(io, RxDescriptorRegion, true) ||
            !syncRegion(io, rxReg, true))
            return false;

        descriptor->ctrl = (RxBufferBytes << kSdLen0Shift) | kLastSec0;
        io.barrier();
        if (!syncRegion(io, RxDescriptorRegion, true))
            return false;

        if (!writeRegister(io, RxDataRingBar + kCpuIndexOffset, slot))
            return false;
        io.barrier();
        return true;
    }

    void buildTxWi(TxWi *txwi, uint32_t token, uint32_t payloadIova,
                   const uint8_t *frame, uint32_t len, uint8_t statusId,
                   bool hwEncrypt = false) {
        memset(txwi, 0, sizeof(*txwi));
        const uint32_t fc0 = frame[0];
        const uint32_t type = (fc0 >> 2) & 0x3u;
        const uint32_t subtype = (fc0 >> 4) & 0x0fu;
        const bool data = type == 2;
        const bool multicast = (frame[4] & 1u) != 0;
        const bool qosData = data && ((fc0 & 0x80u) != 0) && len >= 26u;
        const bool isAddbaReq = (type == 0u) && (subtype == 13u) && len >= 29u &&
                                frame[24] == 3u && frame[25] == 0u;
        // OFDM 6 Mbps (0x4b) / 20 MHz on WCID=0 for management, multicast/broadcast, and link probes;
        // configurable OFDM/HT/VHT fixed rate OR firmware RA on WCID=1 for unicast data frames.
        const bool useUnicast = data && !multicast && !statusId;
        const bool fwRaConfigured = (unicastDataRate_ == kAutoRateWcid1) ||
                                    (unicastDataRate_ == kAutoRateWcid1Ba);
        const bool useFwRa = useUnicast && fwRaConfigured;
        const bool allowBa = useFwRa && (unicastDataRate_ == kAutoRateWcid1Ba) && qosData;
        const uint32_t encoded = useUnicast ? unicastDataRate_ : rz616::link_probe::Rate;
        const uint32_t rate = encoded & 0x3fffu;
        const uint32_t bw = (encoded >> 16) & 0x3u;
        const uint32_t sgi = (encoded >> 18) & 0x1u;
        uint32_t tid = qosData ? (frame[24] & 0x07u) : 0u;
        if (isAddbaReq) tid = (frame[27] >> 2) & 0x07u;
        const uint32_t hdrHalfWords = qosData ? 13u : 12u;
        // BE queue (LMAC 1) for WCID=1 firmware-RA data so MT7922 aggregates A-MPDUs;
        // VO queue (LMAC 3) for management, multicast, probe, and legacy fixed-rate traffic.
        const uint32_t qIdx = useFwRa ? 1u : kTxQueueIndex;
        const uint32_t wcid = (useFwRa || (isAddbaReq && fwRaConfigured)) ? 1u : 0u;

        txwi->txwi[0] = ((len + 32u) & 0xffffu) |
                        (qIdx << 25);
        // LONG_FORMAT | TID | HDR_FORMAT_802_11 | HDR_INFO(24/2 or 26/2) | WCID(0 or 1).
        txwi->txwi[1] = 0x80000000u | (tid << 20) | 0x00020000u |
                        (hdrHalfWords << 11) | wcid;
        if (useFwRa) {
            txwi->txwi[2] = ((data ? 2u : 0u) << 4) | subtype;
            // Clear BA_DISABLE only for QoS TID=0 frames after ADDBA + STA_REC_BA agree.
            // Set MT_TXD3_PROTECT_FRAME (BIT(1)) when MT7922 hardware CCMP offload is active.
            txwi->txwi[3] = (15u << 11) |
                            ((allowBa && tid == 0u) ? 0u : (1u << 28)) |
                            (hwEncrypt ? (1u << 1) : 0u);
            txwi->txwi[4] = 0;
            txwi->txwi[5] = 1u;
            txwi->txwi[6] = 0;
            txwi->txwi[7] = ((data ? 2u : 0u) << 20) | (subtype << 16);
        } else {
            txwi->txwi[2] = ((data ? 2u : 0u) << 4) | subtype |
                            (1u << 31) | (1u << 13) |
                            (multicast ? (1u << 10) : 0u);
            txwi->txwi[3] = (15u << 11) | (1u << 28);
            txwi->txwi[4] = 0;
            // Host TX status is observational only. DIDX + TX_FREE still own the token.
            txwi->txwi[5] = (statusId ? ((1u << 10) | statusId) : 1u) |
                            (isAddbaReq ? (1u << 14) : 0u);
            txwi->txwi[6] = (1u << 2) | bw | (sgi ? (1u << 14) : 0u) | (rate << 16);
            txwi->txwi[7] = 0;
        }
        txwi->msduId[0] = static_cast<uint16_t>(0x8000u | token);
        txwi->ptr[0].buf0 = payloadIova;
        txwi->ptr[0].len0 = static_cast<uint16_t>(len | 0x8000u);
        txwi->ptr[0].len1 = 0;
        txwi->ptr[0].buf1 = 0;
        txwi->ptr[1].buf0 = 0;
        txwi->ptr[1].len0 = 0;
        txwi->ptr[1].len1 = 0;
        txwi->ptr[1].buf1 = 0;
    }

    bool iovaFor(RegionId id, uint32_t offset, uint32_t len,
                 uint32_t *out) const {
        if (!out)
            return false;
        const Region &region = regions_[id];
        if (!region.held || len == 0 || offset > region.bytes ||
            len > region.bytes - offset)
            return false;
        const uint64_t address = static_cast<uint64_t>(region.iova) + offset;
        if (address > UINT32_MAX)
            return false;
        *out = static_cast<uint32_t>(address);
        return true;
    }

    uint8_t *bytesFor(RegionId id) const {
        return static_cast<uint8_t *>(regions_[id].cpu);
    }

    DmaDescriptor *descriptorAt(RegionId id, uint32_t slot) const {
        return reinterpret_cast<DmaDescriptor *>(
            bytesFor(id) + static_cast<size_t>(slot) * DescriptorBytes);
    }

    TxWi *txWiAt(uint32_t token) const {
        return reinterpret_cast<TxWi *>(
            bytesFor(TxWiRegion) + static_cast<size_t>(token) * TxWiBytes);
    }
};
