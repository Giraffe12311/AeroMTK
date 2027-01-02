#pragma once

#include "RzDmaWfdma.hpp"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(RZ_DMA_HOST_FAKE)
class AeroMTKBridgeHostTest;
#endif

namespace rz616 {

// MT7922 / RZ616 Firmware & MCU control rings, LPCTL ownership, firmware state
// readiness probe, and WFDMA startup sequence.
//
// All hardware register offsets match the live-verified MT7922 / RZ616 layout:
//   LPCTL (host/fw ownership) : 0x0e0010 (mapped from 0x7c060010)
//   FW state                  : 0x0e00f0 (mapped from 0x7c0600f0)
//   TX FW DL ring 16          : 0x0d4400
//   TX MCU WM ring 17         : 0x0d4410
//   RX MCU WM event ring 0    : 0x0d4500
//   RX MCU WA event ring 1    : 0x0d4540
//
// This class performs no I/O in its constructor and relies on the caller's
// external serialization lock. Every failed allocation or hardware check leaves
// allocated DMA keys intact for retire() so hardware-owned buffers are never
// freed prematurely.
class RzMcuControl {
public:
    static constexpr uint32_t LpctlReg = 0x0e0010u;
    static constexpr uint32_t LpctlFwOwn = 0x1u;
    static constexpr uint32_t LpctlDrvOwn = 0x2u;
    static constexpr uint32_t LpctlOwnSync = 0x4u;

    static constexpr uint32_t FwStateReg = 0x0e00f0u;
    static constexpr uint32_t FwStateMask = 0x7u;

    static constexpr uint32_t TxFwDlRingBar = 0x0d4400u;
    static constexpr uint32_t TxMcuWmRingBar = 0x0d4410u;
    static constexpr uint32_t RxMcuWmRingBar = 0x0d4500u;
    static constexpr uint32_t RxMcuWaRingBar = 0x0d4540u;

    static constexpr uint32_t WfdmaResetReg = 0x0d4100u;
    static constexpr uint32_t WfdmaGloExtReg = 0x0d42b0u;
    static constexpr uint32_t WfdmaHostIntClear = 0x0d420cu;
    static constexpr uint32_t WfdmaDelayIntReg = 0x0d42f0u;
    static constexpr uint32_t WfdmaTopCtrlReg = 0x0d6004u;
    static constexpr uint32_t WfdmaExtCtrlReg = 0x0d41f4u;
    static constexpr uint32_t PcieIrqCtrlReg = 0x002120u;
    static constexpr uint32_t DefaultHostIntMask = 0x2c47fff5u;

    static constexpr uint32_t PageBytes = 4096u;
    static constexpr uint32_t DescriptorBytes = 16u;

    static constexpr uint32_t TxFwDlSlots = 16u;
    static constexpr uint32_t TxMcuWmSlots = 32u;
    static constexpr uint32_t RxMcuWmSlots = 8u;
    static constexpr uint32_t RxMcuWaSlots = 64u;

    static constexpr uint32_t TxBufBytes = 4096u;
    static constexpr uint32_t RxBufBytes = 2048u;

    static constexpr uint32_t TxFwDlDescBytes = PageBytes;
    static constexpr uint32_t TxFwDlBufBytes = TxFwDlSlots * TxBufBytes;
    static constexpr uint32_t TxMcuWmDescBytes = PageBytes;
    static constexpr uint32_t TxMcuWmBufBytes = TxMcuWmSlots * TxBufBytes;
    static constexpr uint32_t RxMcuWmDescBytes = PageBytes;
    static constexpr uint32_t RxMcuWmBufBytes = RxMcuWmSlots * RxBufBytes;
    static constexpr uint32_t RxMcuWaDescBytes = PageBytes;
    static constexpr uint32_t RxMcuWaBufBytes = RxMcuWaSlots * RxBufBytes;

    static constexpr uint32_t RegionCount = 8u;
    static constexpr uint32_t AllocationBytes =
        TxFwDlDescBytes + TxFwDlBufBytes +
        TxMcuWmDescBytes + TxMcuWmBufBytes +
        RxMcuWmDescBytes + RxMcuWmBufBytes +
        RxMcuWaDescBytes + RxMcuWaBufBytes;
    static constexpr uint32_t AllocationPages = AllocationBytes / PageBytes;

    static_assert(AllocationBytes % PageBytes == 0,
                  "RzMcuControl allocations must be page-aligned");
    static_assert(AllocationPages == 88u,
                  "RzMcuControl page budget mismatch");

    enum State : uint8_t {
        Fresh = 0,
        Initializing,
        Ready,
        Failed,
        Retired,
    };

    RzMcuControl() { resetSoftware(); }
    RzMcuControl(const RzMcuControl &) = delete;
    RzMcuControl &operator=(const RzMcuControl &) = delete;

    State state() const { return state_; }
    bool wfdmaStarted() const { return wfdmaStarted_; }
    uint32_t txFwDlSubmitted() const { return txFwDlSubmitted_; }
    uint32_t txMcuWmSubmitted() const { return txMcuWmSubmitted_; }
    // Ticket is the submitted count immediately after a successful WM
    // enqueue in this session. Only compare recent tickets (<2^31 apart).
    // This is DMA progress at the last WM submission, not firmware success.
    bool wmFetchedAtLastSubmit(uint32_t ticket) const {
        return uint32_t(wmFetched_ - ticket) < 0x80000000u;
    }
    uint32_t rxMcuWmReceived() const { return rxMcuWmReceived_; }
    uint32_t rxMcuWaReceived() const { return rxMcuWaReceived_; }

    // Claims host driver ownership via LPCTL (fw_own -> drv_own) with bounded
    // polls. Updates proof.resetOwned only on verified readback.
    template <class IO, class Delay>
    bool claimOwnership(IO &io, uint32_t maxPolls, dma::ReadinessProof &proof) {
        if (!io.writeReg(LpctlReg, LpctlFwOwn))
            return false;
        io.barrier();
        bool fwOwned = false;
        uint32_t val = 0;
        for (uint32_t i = 0; i < maxPolls; ++i) {
            if (!io.readReg(LpctlReg, val))
                return false;
            if ((val & LpctlOwnSync) != 0) {
                fwOwned = true;
                break;
            }
            Delay::microseconds();
        }
        if (!fwOwned)
            return false;

        if (!io.writeReg(LpctlReg, LpctlDrvOwn))
            return false;
        io.barrier();
        bool drvOwned = false;
        for (uint32_t i = 0; i < maxPolls; ++i) {
            if (!io.readReg(LpctlReg, val))
                return false;
            if ((val & LpctlOwnSync) == 0) {
                drvOwned = true;
                break;
            }
            Delay::microseconds();
        }
        if (!drvOwned)
            return false;

        proof.resetOwned = true;
        return true;
    }

    // Resets WFDMA global state and ensures TX/RX engines are idle before
    // programming any ring registers.
    template <class IO, class Delay>
    bool resetWfdmaIdle(IO &io, uint32_t maxPolls) {
        uint32_t glo = 0;
        if (!io.readReg(dma::WfdmaGlobalConfig, glo))
            return false;
        const uint32_t clearBits =
            dma::WfdmaEnableMask | 0x8000u | 0x10000000u | 0x08000000u | 0x00200000u;
        if (!io.writeReg(dma::WfdmaGlobalConfig, glo & ~clearBits))
            return false;
        io.barrier();

        bool idle = false;
        for (uint32_t i = 0; i < maxPolls; ++i) {
            if (!io.readReg(dma::WfdmaGlobalConfig, glo))
                return false;
            if ((glo & (dma::WfdmaEnableMask | dma::WfdmaBusyMask)) == 0) {
                idle = true;
                break;
            }
            Delay::microseconds();
        }
        if (!idle)
            return false;

        uint32_t tmp = 0;
        if (!io.readReg(WfdmaGloExtReg, tmp) ||
            !io.writeReg(WfdmaGloExtReg, tmp & ~0x40u))
            return false;
        if (!io.readReg(WfdmaTopCtrlReg, tmp) ||
            !io.writeReg(WfdmaTopCtrlReg, tmp | (1u << 28)))
            return false;
        if (!io.readReg(WfdmaResetReg, tmp) ||
            !io.writeReg(WfdmaResetReg, tmp & ~0x30u) ||
            !io.writeReg(WfdmaResetReg, (tmp & ~0x30u) | 0x30u))
            return false;
        if (!io.readReg(0x010194u, tmp) ||
            !io.writeReg(0x010194u, tmp | 0x100u))
            return false;
        io.barrier();
        return true;
    }

    // Allocates, prepares, and programs all 4 firmware/MCU control rings while
    // WFDMA is proven idle. Sets the 4 MCU/FW readiness proof bits on success.
    template <class IO>
    bool setupControlRings(IO &io, dma::ReadinessProof &proof) {
        if (state_ != Fresh)
            return false;
        state_ = Initializing;

        uint32_t glo = 0;
        if (!io.readReg(dma::WfdmaGlobalConfig, glo) ||
            (glo & (dma::WfdmaEnableMask | dma::WfdmaBusyMask)) != 0) {
            state_ = Failed;
            return false;
        }

        const uint32_t sizes[RegionCount] = {
            TxFwDlDescBytes, TxFwDlBufBytes,
            TxMcuWmDescBytes, TxMcuWmBufBytes,
            RxMcuWmDescBytes, RxMcuWmBufBytes,
            RxMcuWaDescBytes, RxMcuWaBufBytes,
        };
        for (uint32_t i = 0; i < RegionCount; ++i) {
            uint32_t key = 0;
            uint32_t iova = 0;
            void *va = nullptr;
            if (!io.alloc(sizes[i], key, iova, va) || !key || !va ||
                iova == 0 || (static_cast<uint64_t>(iova) + sizes[i] - 1ull) > 0xffffffffull ||
                (iova & (PageBytes - 1u)) != 0) {
                if (key) {
                    regions_[i].key = key;
                    regions_[i].allocated = true;
                }
                state_ = Failed;
                return false;
            }
            regions_[i].key = key;
            regions_[i].va = va;
            regions_[i].iova = iova;
            regions_[i].bytes = sizes[i];
            regions_[i].allocated = true;
            memset(va, 0, sizes[i]);
            if (!io.sync(key, true)) {
                state_ = Failed;
                return false;
            }
            regions_[i].prepared = true;
        }

        armRxRing(RxMcuWmDesc, RxMcuWmBuf, RxMcuWmSlots);
        armRxRing(RxMcuWaDesc, RxMcuWaBuf, RxMcuWaSlots);
        if (!io.sync(regions_[RxMcuWmDesc].key, true) ||
            !io.sync(regions_[RxMcuWaDesc].key, true)) {
            state_ = Failed;
            return false;
        }
        io.barrier();

        if (!programRing(io, TxFwDlRingBar, regions_[TxFwDlDesc].iova, TxFwDlSlots, 0)) {
            state_ = Failed;
            return false;
        }
        proof.txFirmwareReady = true;

        if (!programRing(io, TxMcuWmRingBar, regions_[TxMcuWmDesc].iova, TxMcuWmSlots, 0)) {
            state_ = Failed;
            return false;
        }
        proof.txMcuReady = true;

        if (!programRing(io, RxMcuWmRingBar, regions_[RxMcuWmDesc].iova, RxMcuWmSlots, RxMcuWmSlots - 1u)) {
            state_ = Failed;
            return false;
        }
        proof.rxFirmwareReady = true;

        if (!programRing(io, RxMcuWaRingBar, regions_[RxMcuWaDesc].iova, RxMcuWaSlots, RxMcuWaSlots - 1u)) {
            state_ = Failed;
            return false;
        }
        proof.rxMcuReady = true;

        txFwDlProd_ = 0;
        txMcuWmProd_ = 0;
        rxMcuWmCons_ = 0;
        rxMcuWaCons_ = 0;
        state_ = Ready;
        return true;
    }

    // Configures WFDMA prefetch windows, clears stale interrupts, enables
    // TX+RX engines with readback, and arms the host interrupt mask.
    template <class IO>
    bool startWfdma(IO &io, const dma::ReadinessProof &proof,
                    uint32_t hostIntMask = DefaultHostIntMask) {
        if (state_ != Ready || wfdmaStarted_)
            return false;
        if (!proof.resetOwned || !proof.txDataReady || !proof.rxDataReady ||
            !proof.txFirmwareReady || !proof.rxFirmwareReady ||
            !proof.txMcuReady || !proof.rxMcuReady)
            return false;

        // Verified MT7922 prefetch windows (base << 16 | depth)
        struct Prefetch { uint32_t reg; uint32_t val; };
        const Prefetch prefetches[] = {
            {0x0d4600u, (0x140u << 16) | 4u},
            {0x0d4604u, (0x180u << 16) | 4u},
            {0x0d4608u, (0x1c0u << 16) | 4u},
            {0x0d460cu, (0x200u << 16) | 4u},
            {0x0d4610u, (0x240u << 16) | 4u},
            {0x0d4614u, (0x280u << 16) | 4u},
            {0x0d4618u, (0x2c0u << 16) | 4u},
            {0x0d4640u, (0x340u << 16) | 4u},
            {0x0d4644u, (0x380u << 16) | 4u},
            {0x0d4680u, (0x000u << 16) | 4u},
            {0x0d4688u, (0x040u << 16) | 4u},
            {0x0d468cu, (0x080u << 16) | 4u},
            {0x0d4690u, (0x0c0u << 16) | 4u},
            {0x0d4694u, (0x100u << 16) | 4u},
        };
        for (const auto &pf : prefetches) {
            if (!io.writeReg(pf.reg, pf.val))
                return false;
        }
        if (!io.writeReg(WfdmaHostIntClear, 0xffffffffu) ||
            !io.writeReg(WfdmaDelayIntReg, 0u))
            return false;

        uint32_t glo = 0;
        if (!io.readReg(dma::WfdmaGlobalConfig, glo))
            return false;
        constexpr uint32_t kWfdmaGloModeFlags =
            0x40000000u | 0x10000000u | 0x00200000u | 0x00008000u |
            0x00002000u | 0x00001000u | 0x00000800u | 0x00000030u | 0x00000040u;
        if (!io.writeReg(dma::WfdmaGlobalConfig, glo | kWfdmaGloModeFlags))
            return false;
        if (!io.readReg(dma::WfdmaGlobalConfig, glo))
            return false;
        const uint32_t targetGlo = glo | dma::WfdmaEnableMask;
        if (!io.writeReg(dma::WfdmaGlobalConfig, targetGlo))
            return false;
        io.barrier();

        uint32_t readback = 0;
        if (!io.readReg(dma::WfdmaGlobalConfig, readback) ||
            (readback & dma::WfdmaEnableMask) != dma::WfdmaEnableMask)
            return false;

        uint32_t pcieCtrl = 0;
        if (!io.readReg(PcieIrqCtrlReg, pcieCtrl) ||
            !io.writeReg(PcieIrqCtrlReg, pcieCtrl | 2u))
            return false;
        uint32_t extCtrl = 0;
        if (!io.readReg(WfdmaExtCtrlReg, extCtrl) ||
            !io.writeReg(WfdmaExtCtrlReg, extCtrl | 1u))
            return false;
        if (!io.writeReg(dma::WfdmaHostIntEnable, hostIntMask))
            return false;
        io.barrier();

        uint32_t maskReadback = 0;
        if (!io.readReg(dma::WfdmaHostIntEnable, maskReadback) ||
            maskReadback != hostIntMask)
            return false;

        wfdmaStarted_ = true;
        return true;
    }

    // Probes the MCU firmware state register until ready (state 1 or 3).
    template <class IO, class Delay>
    bool probeFirmwareReady(IO &io, uint32_t maxPolls, dma::ReadinessProof &proof) {
        if (!wfdmaStarted_)
            return false;
        uint32_t val = 0;
        for (uint32_t i = 0; i < maxPolls; ++i) {
            if (!io.readReg(FwStateReg, val))
                return false;
            const uint32_t st = val & FwStateMask;
            if (st == 1u || st == 3u) {
                proof.firmwareReady = true;
                return true;
            }
            Delay::microseconds();
        }
        return false;
    }

    // Submits one MCU command or firmware chunk to ring 16 (FW DL) or ring 17 (WM).
    template <class IO>
    bool submitMcuCommand(IO &io, bool isFwDl, const void *payload, uint32_t len) {
        if (state_ != Ready || !wfdmaStarted_ || !payload || len == 0 || len > TxBufBytes)
            return false;

        const uint32_t descIdx = isFwDl ? TxFwDlDesc : TxMcuWmDesc;
        const uint32_t bufIdx = isFwDl ? TxFwDlBuf : TxMcuWmBuf;
        const uint32_t slots = isFwDl ? TxFwDlSlots : TxMcuWmSlots;
        const uint32_t bar = isFwDl ? TxFwDlRingBar : TxMcuWmRingBar;
        uint32_t &prod = isFwDl ? txFwDlProd_ : txMcuWmProd_;

        uint32_t didx = 0;
        // An invalid MMIO read (including all ones) cannot prove that a
        // descriptor is free. Never wrap untrusted hardware indices.
        if (!io.readReg(bar + 0x0cu, didx) || didx >= slots)
            return failIo();
        const uint32_t nextProd = (prod + 1u) % slots;
        if (nextProd == didx)
            return false; // ring full

        uint8_t *buf = static_cast<uint8_t *>(regions_[bufIdx].va) +
                       static_cast<size_t>(prod) * TxBufBytes;
        memcpy(buf, payload, len);
        const uint32_t bufIova = regions_[bufIdx].iova + prod * TxBufBytes;

        uint32_t *desc = static_cast<uint32_t *>(regions_[descIdx].va) + prod * 4u;
        desc[0] = bufIova;
        desc[1] = (1u << 30) | ((len & 0x3fffu) << 16); // LS0=1, SD_LEN0=len, DDONE=0
        desc[2] = 0u;
        desc[3] = 0u;

        if (!io.sync(regions_[bufIdx].key, true) || !io.sync(regions_[descIdx].key, true))
            return failIo();
        io.barrier();
        if (!io.writeReg(bar + 0x08u, nextProd))
            return failIo();
        prod = nextProd;
        if (isFwDl)
            ++txFwDlSubmitted_;
        else {
            // Reuse the validated DIDX read before publishing this command.
            // One slot is always reserved, so equal indices mean empty.
            const uint32_t pending = (nextProd + slots - 1u - didx) % slots;
            wmFetched_ = txMcuWmSubmitted_ - pending;
            ++txMcuWmSubmitted_;
        }
        return true;
    }

    // Polls one completed MCU event from ring 0 (WM) or ring 1/WA (0xd4540).
    // True only after refilling the descriptor and publishing CIDX. Empty
    // polls and short output buffers are retryable. I/O faults latch Failed.
    template <class IO>
    bool pollMcuEvent(IO &io, bool isWa, void *outBuf, uint32_t outCap, uint32_t *outLen) {
        if (outLen) *outLen = 0;
        if (state_ != Ready || !wfdmaStarted_ || !outBuf || !outLen || outCap == 0)
            return false;

        const uint32_t descIdx = isWa ? RxMcuWaDesc : RxMcuWmDesc;
        const uint32_t bufIdx = isWa ? RxMcuWaBuf : RxMcuWmBuf;
        const uint32_t slots = isWa ? RxMcuWaSlots : RxMcuWmSlots;
        const uint32_t bar = isWa ? RxMcuWaRingBar : RxMcuWmRingBar;
        uint32_t &cons = isWa ? rxMcuWaCons_ : rxMcuWmCons_;

        if (!io.sync(regions_[descIdx].key, false))
            return failIo();
        io.barrier();
        uint32_t *desc = static_cast<uint32_t *>(regions_[descIdx].va) + cons * 4u;
        const uint32_t ctrl = desc[1];
        if ((ctrl & (1u << 31)) == 0)
            return false; // DDONE=0

        const uint32_t len = (ctrl >> 16) & 0x3fffu;
        if (len == 0 || len > RxBufBytes)
            return failIo();
        if (len > outCap)
            return false;
        if (!io.sync(regions_[bufIdx].key, false))
            return failIo();

        const uint8_t *buf = static_cast<const uint8_t *>(regions_[bufIdx].va) +
                             static_cast<size_t>(cons) * RxBufBytes;
        memcpy(outBuf, buf, len);

        // Refill descriptor and advance CIDX
        desc[0] = regions_[bufIdx].iova + cons * RxBufBytes;
        desc[1] = (RxBufBytes & 0x3fffu) << 16; // DDONE=0
        desc[2] = 0u;
        desc[3] = 0u;
        if (!io.sync(regions_[descIdx].key, true))
            return failIo();
        io.barrier();

        if (!io.writeReg(bar + 0x08u, cons))
            return failIo();
        cons = (cons + 1u) % slots;
        *outLen = len;
        if (isWa)
            ++rxMcuWaReceived_;
        else
            ++rxMcuWmReceived_;
        return true;
    }

    // Initializes MT7922 MAC RX/TX registers and clears RFCR (bands 0 & 1)
    // so Beacon/ProbeResp/Auth management frames reach RX data ring 4.
    template <class IO, class Delay>
    bool initMacForScan(IO &io) {
        if (state_ != Ready || !wfdmaStarted_)
            return false;
        uint32_t v = 0;
        // MDP_DCR1 (0x820cd004 -> 0x0f004) & MDP_DCR0 (0x820cd000 -> 0x0f000)
        if (!io.readReg(0x00f004u, v) ||
            !io.writeReg(0x00f004u, (v & ~0xfff8u) | ((8191u << 3) & 0xfff8u)))
            return false;
        if (!io.readReg(0x00f000u, v) ||
            !io.writeReg(0x00f000u, v & ~(1u << 15)))
            return false;

        // WTBL update idx 0..19 (0x820d4230 -> 0x34230)
        for (uint32_t i = 0; i < 20u; ++i) {
            if (!io.readReg(0x034230u, v) ||
                !io.writeReg(0x034230u, (v & ~0x3ffu) | (i & 0x3ffu) | (1u << 12)))
                return false;
            for (uint32_t t = 0; t < 50u; ++t) {
                if (!io.readReg(0x034230u, v))
                    return false;
                if ((v & (1u << 31)) == 0)
                    break;
                Delay::microseconds();
            }
        }

        // Band 0 (0xa0000 window) and Band 1 (0x20000 window) MAC init + RFCR=0
        struct BandRegs {
            uint32_t ctcr0, r53c4, r5380, d004, dcr0, rscr, rfcr;
        };
        const BandRegs bands[2] = {
            {0x0a10f4u, 0x0a17c4u, 0x0a1780u, 0x0a4804u, 0x0a1e00u, 0x0a3408u, 0x0a1400u},
            {0x0210f4u, 0x0217c4u, 0x021780u, 0x024804u, 0x021e00u, 0x023408u, 0x021400u},
        };
        for (const auto &b : bands) {
            if (!io.readReg(b.ctcr0, v) ||
                !io.writeReg(b.ctcr0, ((v & ~0x3fu) | 0x3fu) | (1u << 17) | (1u << 18)))
                return false;
            if (!io.readReg(b.r53c4, v) || !io.writeReg(b.r53c4, v | (1u << 30)))
                return false;
            if (!io.readReg(b.r5380, v) || !io.writeReg(b.r5380, v | (1u << 30)))
                return false;
            if (!io.readReg(b.d004, v) || !io.writeReg(b.d004, v | 0x100u))
                return false;
            if (!io.readReg(b.d004, v) || !io.writeReg(b.d004, v | 0x200u))
                return false;
            if (!io.readReg(b.dcr0, v) ||
                !io.writeReg(b.dcr0, ((v & ~0xfff8u) | ((8191u << 3) & 0xfff8u)) & ~(1u << 23)))
                return false;
            if (!io.readReg(b.rscr, v) ||
                !io.writeReg(b.rscr, (v & ~((0x3u << 30) | (0x3u << 24))) | (0x3u << 24)))
                return false;
            if (!io.writeReg(b.rfcr, 0u))
                return false;
        }
        io.barrier();
        return true;
    }

    // Retires all allocated MCU/FW DMA regions after WFDMA stop & bus-master off.
    template <class IO>
    bool retire(IO &io) {
        if (state_ == Retired)
            return true;
        bool ok = true;
        for (uint32_t i = 0; i < RegionCount; ++i) {
            if (!regions_[i].allocated)
                continue;
            if (!io.drop(regions_[i].key)) {
                ok = false;
                continue;
            }
            regions_[i] = {};
        }
        wfdmaStarted_ = false;
        state_ = ok ? Retired : Failed;
        return ok;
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
#if defined(RZ_DMA_HOST_FAKE)
    friend class ::AeroMTKBridgeHostTest;
#endif
    // Keep every DMA allocation and the WFDMA start flag until stop/retire.
    bool failIo() {
        state_ = Failed;
        return false;
    }
    enum RegionIndex : uint32_t {
        TxFwDlDesc = 0,
        TxFwDlBuf,
        TxMcuWmDesc,
        TxMcuWmBuf,
        RxMcuWmDesc,
        RxMcuWmBuf,
        RxMcuWaDesc,
        RxMcuWaBuf,
    };

    struct Region {
        uint32_t key = 0;
        void *va = nullptr;
        uint32_t iova = 0;
        uint32_t bytes = 0;
        bool allocated = false;
        bool prepared = false;
    };

    void resetSoftware() {
        for (uint32_t i = 0; i < RegionCount; ++i)
            regions_[i] = {};
        txFwDlProd_ = 0;
        txMcuWmProd_ = 0;
        rxMcuWmCons_ = 0;
        rxMcuWaCons_ = 0;
        txFwDlSubmitted_ = 0;
        txMcuWmSubmitted_ = 0;
        wmFetched_ = 0;
        rxMcuWmReceived_ = 0;
        rxMcuWaReceived_ = 0;
        wfdmaStarted_ = false;
        state_ = Fresh;
    }

    void armRxRing(RegionIndex descIdx, RegionIndex bufIdx, uint32_t slots) {
        uint32_t *desc = static_cast<uint32_t *>(regions_[descIdx].va);
        for (uint32_t i = 0; i < slots; ++i) {
            desc[i * 4u + 0u] = regions_[bufIdx].iova + i * RxBufBytes;
            desc[i * 4u + 1u] = (RxBufBytes & 0x3fffu) << 16;
            desc[i * 4u + 2u] = 0u;
            desc[i * 4u + 3u] = 0u;
        }
    }

    template <class IO>
    static bool programRing(IO &io, uint32_t bar, uint32_t baseIova,
                            uint32_t count, uint32_t initCidx) {
        if (!io.writeReg(bar + 0x00u, baseIova) ||
            !io.writeReg(bar + 0x04u, count) ||
            !io.writeReg(bar + 0x08u, initCidx) ||
            !io.writeReg(bar + 0x0cu, 0u))
            return false;
        io.barrier();
        uint32_t rbBase = 0, rbCnt = 0;
        return io.readReg(bar + 0x00u, rbBase) && rbBase == baseIova &&
               io.readReg(bar + 0x04u, rbCnt) && rbCnt == count;
    }

    Region regions_[RegionCount] = {};
    uint32_t txFwDlProd_ = 0;
    uint32_t txMcuWmProd_ = 0;
    uint32_t rxMcuWmCons_ = 0;
    uint32_t rxMcuWaCons_ = 0;
    uint32_t txFwDlSubmitted_ = 0;
    uint32_t txMcuWmSubmitted_ = 0;
    uint32_t wmFetched_ = 0;
    uint32_t rxMcuWmReceived_ = 0;
    uint32_t rxMcuWaReceived_ = 0;
    bool wfdmaStarted_ = false;
    State state_ = Fresh;
};

} // namespace rz616
