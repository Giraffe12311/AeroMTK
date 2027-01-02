#include "hardware/RzRings.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <stdint.h>
#include <vector>

namespace {

int failures = 0;

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            std::fprintf(stderr, "rz-rings:%d: CHECK failed: %s\n", __LINE__, \
                         #condition);                                           \
            ++failures;                                                         \
        }                                                                       \
    } while (0)

struct __attribute__((packed)) TestDescriptor {
    uint32_t buf0;
    uint32_t ctrl;
    uint32_t buf1;
    uint32_t info;
};

struct __attribute__((packed)) TestTxPointer {
    uint32_t buf0;
    uint16_t len0;
    uint16_t len1;
    uint32_t buf1;
};

struct __attribute__((packed)) TestTxWi {
    uint32_t txwi[8];
    uint16_t msduId[4];
    TestTxPointer ptr[2];
};

static_assert(sizeof(TestDescriptor) == 16, "test descriptor layout");
static_assert(sizeof(TestTxWi) == 64, "test TXWI layout");

class MockIo {
public:
    struct SyncEvent {
        uint32_t key;
        bool toDevice;
    };

    struct WriteEvent {
        uint32_t offset;
        uint32_t value;
    };

    struct Allocation {
        uint32_t key = 0;
        uint32_t iova = 0;
        uint32_t bytes = 0;
        uint8_t *cpu = nullptr;
        bool live = false;
    };

    int failAllocationAt = -1;
    bool failNextToDevice = false;
    uint32_t failToDeviceKey = UINT32_MAX;
    bool hasFailReadOffset = false;
    uint32_t failReadOffset = 0;
    bool hasFailWriteOffset = false;
    uint32_t failWriteOffset = 0;
    uint32_t failDropKey = 0;

    uint64_t allocationAttempts = 0;
    uint64_t failedAllocationAttempts = 0;
    uint64_t syncCalls = 0;
    uint64_t readCalls = 0;
    uint64_t writeCalls = 0;
    uint64_t barrierCalls = 0;
    uint64_t dropCalls = 0;
    uint64_t successfulDrops = 0;
    uint64_t failedDrops = 0;
    uint64_t maximumLivePages = 0;

    MockIo() { registers_[RzRings::GlobalControlBar] = 0; }

    ~MockIo() {
        for (Allocation &allocation : allocations_) {
            if (allocation.live) {
                std::free(allocation.cpu);
                allocation.live = false;
                allocation.cpu = nullptr;
            }
        }
    }

    bool alloc(uint32_t bytes, uint32_t &key, uint32_t &iova, void *&cpu) {
        ++allocationAttempts;
        if (failAllocationAt > 0 &&
            allocationAttempts == static_cast<uint64_t>(failAllocationAt)) {
            ++failedAllocationAttempts;
            return false;
        }
        if (bytes == 0 || (bytes % RzRings::PageBytes) != 0 ||
            nextIova_ > UINT32_MAX - (bytes - 1u))
            return false;

        void *memory = nullptr;
        if (posix_memalign(&memory, RzRings::PageBytes, bytes) != 0)
            return false;
        std::memset(memory, 0, bytes);

        Allocation allocation;
        allocation.key = nextKey_++;
        allocation.iova = nextIova_;
        allocation.bytes = bytes;
        allocation.cpu = static_cast<uint8_t *>(memory);
        allocation.live = true;
        allocations_.push_back(allocation);
        nextIova_ += bytes;

        const uint64_t pages = livePages();
        maximumLivePages = std::max(maximumLivePages, pages);

        key = allocation.key;
        iova = allocation.iova;
        cpu = allocation.cpu;
        return true;
    }

    bool drop(uint32_t key) {
        ++dropCalls;
        if (key != 0 && key == failDropKey) {
            failDropKey = 0;
            ++failedDrops;
            return false;
        }
        for (Allocation &allocation : allocations_) {
            if (!allocation.live || allocation.key != key)
                continue;
            std::free(allocation.cpu);
            allocation.cpu = nullptr;
            allocation.live = false;
            ++successfulDrops;
            return true;
        }
        ++failedDrops;
        return false;
    }

    bool sync(uint32_t key, bool toDevice) {
        ++syncCalls;
        syncLog_.push_back({key, toDevice});
        if (toDevice && failNextToDevice) {
            failNextToDevice = false;
            return false;
        }
        if (toDevice && failToDeviceKey == key) {
            failToDeviceKey = UINT32_MAX;
            return false;
        }
        return true;
    }

    bool readReg(uint32_t barOffset, uint32_t &value) {
        ++readCalls;
        if (hasFailReadOffset && barOffset == failReadOffset) {
            hasFailReadOffset = false;
            return false;
        }
        const auto it = registers_.find(barOffset);
        value = it == registers_.end() ? 0 : it->second;
        return true;
    }

    bool writeReg(uint32_t barOffset, uint32_t value) {
        ++writeCalls;
        if (hasFailWriteOffset && barOffset == failWriteOffset) {
            hasFailWriteOffset = false;
            return false;
        }
        registers_[barOffset] = value;
        writeLog_.push_back({barOffset, value});
        return true;
    }

    void barrier() { ++barrierCalls; }

    void clearOpLog() {
        syncLog_.clear();
        writeLog_.clear();
        syncCalls = 0;
        readCalls = 0;
        writeCalls = 0;
        barrierCalls = 0;
    }

    uint32_t reg(uint32_t offset) const {
        const auto it = registers_.find(offset);
        return it == registers_.end() ? 0 : it->second;
    }

    void setReg(uint32_t offset, uint32_t value) { registers_[offset] = value; }

    uint32_t regWriteCount(uint32_t offset) const {
        uint32_t count = 0;
        for (const WriteEvent &event : writeLog_)
            if (event.offset == offset)
                ++count;
        return count;
    }

    const std::vector<SyncEvent> &syncLog() const { return syncLog_; }
    const std::vector<Allocation> &allocations() const { return allocations_; }

    const Allocation &allocation(uint32_t order) const {
        return allocations_.at(order);
    }

    uint32_t liveAllocationCount() const {
        uint32_t count = 0;
        for (const Allocation &allocation : allocations_)
            if (allocation.live)
                ++count;
        return count;
    }

    uint64_t livePages() const {
        uint64_t pages = 0;
        for (const Allocation &allocation : allocations_)
            if (allocation.live)
                pages += allocation.bytes / RzRings::PageBytes;
        return pages;
    }

    std::set<uint32_t> uniqueKeys() const {
        std::set<uint32_t> keys;
        for (const Allocation &allocation : allocations_)
            if (allocation.live)
                keys.insert(allocation.key);
        return keys;
    }

    uint8_t *atIova(uint32_t iova) const {
        for (const Allocation &allocation : allocations_) {
            if (!allocation.live)
                continue;
            if (iova >= allocation.iova &&
                iova - allocation.iova < allocation.bytes) {
                return allocation.cpu + (iova - allocation.iova);
            }
        }
        return nullptr;
    }

    TestDescriptor *txDescriptor(uint32_t slot) const {
        uint8_t *base = atIova(reg(RzRings::TxRingBar));
        if (!base)
            return nullptr;
        return reinterpret_cast<TestDescriptor *>(base) + slot;
    }

    TestDescriptor *rxDescriptor(uint32_t slot) const {
        uint8_t *base = atIova(reg(RzRings::RxDataRingBar));
        if (!base)
            return nullptr;
        return reinterpret_cast<TestDescriptor *>(base) + slot;
    }

    TestTxWi *txWi(uint32_t token) const {
        uint8_t *base = static_cast<uint8_t *>(allocation(2).cpu);
        if (!base || token >= RzRings::TxWiCount)
            return nullptr;
        return reinterpret_cast<TestTxWi *>(base +
                   static_cast<size_t>(token) * RzRings::TxWiBytes);
    }

    void advanceTxDma(uint32_t count) {
        uint32_t index = reg(RzRings::TxRingBar + 12);
        for (uint32_t i = 0; i < count; ++i) {
            TestDescriptor *descriptor = txDescriptor(index);
            if (descriptor)
                descriptor->ctrl = (RzRings::TxWiBytes << 16) | (1u << 30) |
                                   (1u << 31);
            index = (index + 1u) & (RzRings::RingSlots - 1u);
        }
        setReg(RzRings::TxRingBar + 12, index);
    }

    void enqueueRxRecord(const std::vector<uint8_t> &record, bool lastSec = true) {
        if (record.empty() || record.size() > RzRings::RxBufferBytes)
            return;
        const uint32_t index = reg(RzRings::RxDataRingBar + 12);
        TestDescriptor *descriptor = rxDescriptor(index);
        if (!descriptor) return;
        uint8_t *data = atIova(descriptor->buf0);
        if (!data)
            return;
        std::memset(data, 0, RzRings::RxBufferBytes);
        std::memcpy(data, record.data(), record.size());
        descriptor->ctrl = (static_cast<uint32_t>(record.size()) << 16) |
                           (lastSec ? (1u << 30) : 0u) | (1u << 31);
        setReg(RzRings::RxDataRingBar + 12,
               (index + 1u) & (RzRings::RingSlots - 1u));
    }

    void enqueueRxCorrupt(uint32_t descriptorLength) {
        const uint32_t index = reg(RzRings::RxDataRingBar + 12);
        TestDescriptor *descriptor = rxDescriptor(index);
        if (!descriptor)
            return;
        uint8_t *data = atIova(descriptor->buf0);
        if (data)
            std::memset(data, 0x5a, RzRings::RxBufferBytes);
        descriptor->ctrl = (descriptorLength << 16) |
                           (1u << 30) | (1u << 31);
        setReg(RzRings::RxDataRingBar + 12,
               (index + 1u) & (RzRings::RingSlots - 1u));
    }

private:
    uint32_t nextKey_ = 1;
    uint32_t nextIova_ = 0x10000000u;
    std::vector<Allocation> allocations_;
    std::map<uint32_t, uint32_t> registers_;
    std::vector<SyncEvent> syncLog_;
    std::vector<WriteEvent> writeLog_;
};

std::vector<uint8_t> makeFrame(uint32_t length = 40) {
    std::vector<uint8_t> frame(length, 0);
    if (length >= 24) {
        frame[0] = 0x08; // data, subtype 0
        frame[1] = 0x01; // to-DS
        frame[4] = 0x02;
        frame[10] = 0x04;
        frame[16] = 0x06;
        frame[22] = 0x08;
    }
    for (uint32_t i = 24; i < length; ++i)
        frame[i] = static_cast<uint8_t>(i);
    return frame;
}

std::vector<uint8_t> makeTxFree(const std::vector<uint32_t> &words,
                                uint32_t initialCount) {
    const uint32_t bytes = 8u + static_cast<uint32_t>(words.size()) * 4u;
    const uint32_t header = (bytes & 0xffffu) |
                            ((initialCount & 0x3ffu) << 16) |
                            (6u << 27);
    std::vector<uint8_t> record(bytes, 0);
    auto put = [&record](uint32_t offset, uint32_t value) {
        record[offset + 0] = static_cast<uint8_t>(value);
        record[offset + 1] = static_cast<uint8_t>(value >> 8);
        record[offset + 2] = static_cast<uint8_t>(value >> 16);
        record[offset + 3] = static_cast<uint8_t>(value >> 24);
    };
    put(0, header);
    for (uint32_t i = 0; i < words.size(); ++i)
        put(8 + i * 4u, words[i]);
    return record;
}

std::vector<uint8_t> freeToken(uint32_t token) {
    return makeTxFree({token << 16}, 1);
}

std::vector<uint8_t> emptyTxFree() { return makeTxFree({}, 0); }

// Three control allocations plus the segmented TX payload and RX blocks.
// Report stale fixture expectations instead of silently skipping test bodies.
constexpr uint32_t ExpectedAllocations =
    3u + RzRings::TxPayloadBlocks + RzRings::RxDataBlocks;
bool checkReady(const MockIo &io) {
    const bool ready = io.liveAllocationCount() == ExpectedAllocations;
    CHECK(ready);
    return ready;
}

void testDefaultInactiveAndLayout() {
    static_assert(RzRings::AbiVersion == 4, "ABI version");
    static_assert(RzRings::AllocationBytes == 2138112,
                  "expected 2138112 allocated bytes");
    static_assert(RzRings::AllocationPages == 522,
                  "expected 522 allocated 4K pages");
    static_assert(RzRings::AllocationPages <= RzRings::MaxAllocationPages,
                  "allocation budget");

    MockIo io;
    RzRings rings;
    CHECK(io.allocationAttempts == 0);
    CHECK(io.readCalls == 0);
    CHECK(io.writeCalls == 0);
    CHECK(io.syncCalls == 0);

    CHECK(rings.setup(io));
    CHECK(io.allocations().size() == ExpectedAllocations);
    CHECK(io.liveAllocationCount() == ExpectedAllocations);
    CHECK(io.livePages() == RzRings::AllocationPages);
    CHECK(io.maximumLivePages <= RzRings::MaxAllocationPages);
    CHECK(io.uniqueKeys().size() == ExpectedAllocations);
    CHECK(io.reg(RzRings::TxRingBar) == io.allocation(0).iova);
    CHECK(io.reg(RzRings::TxRingBar + 4) == RzRings::RingSlots);
    CHECK(io.reg(RzRings::TxRingBar + 8) == 0);
    CHECK(io.reg(RzRings::TxRingBar + 12) == 0);
    CHECK(io.reg(RzRings::RxDataRingBar) == io.allocation(1).iova);
    CHECK(io.reg(RzRings::RxDataRingBar + 4) == RzRings::RingSlots);
    CHECK(io.reg(RzRings::RxDataRingBar + 8) == 255);
    CHECK(io.reg(RzRings::RxDataRingBar + 12) == 0);
    CHECK(io.syncCalls == ExpectedAllocations);

    for (uint32_t slot = 0; slot < RzRings::RingSlots; ++slot) {
        TestDescriptor *descriptor = io.rxDescriptor(slot);
        CHECK(descriptor != nullptr);
        if (!descriptor)
            break;
        CHECK(descriptor->ctrl == ((RzRings::RxBufferBytes << 16) |
                                  (1u << 30)));
        CHECK((descriptor->ctrl & (1u << 31)) == 0);
        const uint32_t rxBlock = 11u + (slot / RzRings::RxSlotsPerBlock);
        const uint32_t rxOff = (slot % RzRings::RxSlotsPerBlock) * RzRings::RxBufferBytes;
        CHECK(io.atIova(descriptor->buf0) ==
              static_cast<uint8_t *>(io.allocation(rxBlock).cpu) + rxOff);
    }

    CHECK(rings.retire(io));
    CHECK(io.liveAllocationCount() == 0);
    CHECK(io.successfulDrops == ExpectedAllocations);
    CHECK(rings.retire(io));
    CHECK(!rings.setup(io));
}

void testIdleAndPartialFailureRetirement() {
    {
        MockIo io;
        RzRings rings;
        io.setReg(RzRings::GlobalControlBar, 1);
        CHECK(!rings.setup(io));
        CHECK(io.allocationAttempts == 0);
        CHECK(rings.retire(io));
        CHECK(io.successfulDrops == 0);
    }

    {
        MockIo io;
        RzRings rings;
        io.failAllocationAt = 3;
        CHECK(!rings.setup(io));
        CHECK(io.allocationAttempts == 3);
        CHECK(io.liveAllocationCount() == 2);
        CHECK(rings.retire(io));
        CHECK(io.liveAllocationCount() == 0);
        CHECK(io.successfulDrops == 2);
        CHECK(rings.retire(io));
    }

    {
        MockIo io;
        RzRings rings;
        CHECK(rings.setup(io));
        io.failDropKey = io.allocation(0).key;
        CHECK(!rings.retire(io));
        CHECK(io.liveAllocationCount() == 1);
        CHECK(rings.retire(io));
        CHECK(io.liveAllocationCount() == 0);
    }

    {
        MockIo io;
        RzRings rings;
        io.failNextToDevice = true;
        CHECK(!rings.setup(io));
        CHECK(io.liveAllocationCount() == ExpectedAllocations);
        CHECK(io.writeCalls == 0);
        CHECK(rings.retire(io));
        CHECK(io.liveAllocationCount() == 0);
    }
}

void testSubmitFormatAndLengthValidation() {
    MockIo io;
    RzRings rings;
    CHECK(rings.setup(io));
    if (!checkReady(io)) return;
    io.clearOpLog();

    const std::vector<uint8_t> frame = makeFrame(40);
    CHECK(!rings.submit(io, nullptr, 40));
    CHECK(!rings.submit(io, frame.data(), 23));
    CHECK(!rings.submit(io, frame.data(), RzRings::TxPayloadBytes + 1));
    CHECK(io.regWriteCount(RzRings::TxRingBar + 8) == 0);

    CHECK(rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));
    TestDescriptor *descriptor = io.txDescriptor(0);
    CHECK(descriptor != nullptr);
    if (!descriptor)
        return;
    CHECK(descriptor->buf0 == io.allocation(2).iova + 3u * RzRings::TxWiBytes);
    CHECK(descriptor->ctrl == ((RzRings::TxWiBytes << 16) | (1u << 30)));
    CHECK(descriptor->buf1 == 0);
    CHECK(descriptor->info == 0);

    TestTxWi *txwi = io.txWi(3);
    CHECK(txwi != nullptr);
    if (!txwi)
        return;
    CHECK(txwi->txwi[0] == (((40 + 32) & 0xffffu) | (3u << 25)));
    CHECK(txwi->txwi[1] == 0x80026000u);
    CHECK(txwi->txwi[2] == 0x80002020u);
    CHECK(txwi->txwi[3] == 0x10007800u);
    CHECK(txwi->txwi[5] == 1u);
    CHECK(txwi->txwi[6] == 0x004b0004u);
    CHECK(txwi->txwi[7] == 0);
    CHECK(txwi->msduId[0] == 0x8003u);
    CHECK(txwi->ptr[0].buf0 == io.allocation(3).iova +
                              3u * RzRings::TxPayloadBytes);
    CHECK(txwi->ptr[0].len0 == (0x8000u | 40u));
    CHECK(std::memcmp(static_cast<uint8_t *>(io.allocation(3).cpu) +
                          3u * RzRings::TxPayloadBytes,
                      frame.data(), frame.size()) == 0);

    const std::vector<MockIo::SyncEvent> &events = io.syncLog();
    CHECK(events.size() == 3);
    if (events.size() == 3) {
        CHECK(events[0].key == io.allocation(3).key && events[0].toDevice);
        CHECK(events[1].key == io.allocation(2).key && events[1].toDevice);
        CHECK(events[2].key == io.allocation(0).key && events[2].toDevice);
    }
    CHECK(io.regWriteCount(RzRings::TxRingBar + 8) == 1);
    CHECK(io.reg(RzRings::TxRingBar + 8) == 1);

    CHECK(rings.retire(io));
    CHECK(io.liveAllocationCount() == 0);
}

void testTaggedNullProbe() {
    MockIo io;
    RzRings rings;
    CHECK(rings.setup(io));
    if (!checkReady(io)) return;
    CHECK(rings.setUnicastDataRate(0x4c));
    // Verify HT/VHT unicast rate validation (BW + SGI) and probe-frame isolation.
    CHECK(rings.setUnicastDataRate(0x0005008fu)); // HT 40MHz SGI MCS15
    CHECK(rings.setUnicastDataRate(0x00060508u)); // VHT 80MHz SGI 2SS MCS8
    CHECK(!rings.setUnicastDataRate(0x00020087u)); // HT 80MHz invalid
    CHECK(!rings.setUnicastDataRate(0x00000109u)); // VHT 20MHz MCS9 invalid
    CHECK(!rings.setUnicastDataRate(0x0001004cu)); // OFDM 40MHz invalid
    CHECK(!rings.setUnicastDataRate(0x00080508u)); // reserved high bit invalid
    CHECK(!rings.setUnicastDataRate(0x80000002u)); // arbitrary WCID invalid
    CHECK(rings.setUnicastDataRate(RzRings::kAutoRateWcid1)); // firmware RA on WCID=1
    CHECK(rings.setUnicastDataRate(0x4cu)); // restore active OFDM 54 Mbps for probe-isolation check
    io.clearOpLog();
    uint8_t frame[24];
    CHECK(rz616::link_probe::make(frame, 0x112233445502ull, 0x66778899aa04ull, 127));
    const uint8_t expected[24] = {0x48,1,0,0, 2,0x55,0x44,0x33,0x22,0x11,
        4,0xaa,0x99,0x88,0x77,0x66, 2,0x55,0x44,0x33,0x22,0x11,0,0};
    CHECK(!std::memcmp(expected, frame, sizeof(frame)));
    CHECK(!rings.submit(io, frame, sizeof(frame), 1));
    CHECK(!rings.submit(io, frame, sizeof(frame), 128));
    CHECK(!rings.submit(io, frame, sizeof(frame) + 1, 2));
    for (unsigned at : {0u, 1u, 2u, 4u, 10u, 16u, 23u}) {
        frame[at] ^= 1;
        CHECK(!rings.submit(io, frame, sizeof(frame), 2));
        frame[at] ^= 1;
    }
    CHECK(!io.regWriteCount(RzRings::TxRingBar + 8));
    CHECK(rings.submit(io, frame, sizeof(frame), 127));
    TestTxWi *tagged = io.txWi(3);
    CHECK(tagged && tagged->txwi[2] == 0x80002024u);
    CHECK(tagged && tagged->txwi[5] == 0x47fu && tagged->txwi[6] == 0x004b0004u);
    CHECK(tagged && tagged->ptr[0].len0 == 0x8018u);
    CHECK(!std::memcmp(static_cast<uint8_t *>(io.allocation(3).cpu) +
                      3u * RzRings::TxPayloadBytes, expected, sizeof(expected)));
    io.advanceTxDma(1);

    // A TX status record is observable, but even with DIDX cannot recycle #3.
    std::vector<uint8_t> status(40, 0);
    status[0] = 40;
    status[8] = 0x4b;
    status[23] = 127;
    io.enqueueRxRecord(status);
    uint32_t n = 0;
    uint8_t rx[40]{};
    CHECK(rings.poll(io, rx, sizeof(rx), &n));
    CHECK(n == sizeof(rx) && !std::memcmp(rx, status.data(), n));
    frame[0] = 0x08;
    for (unsigned i = 1; i < 509; ++i) {
        CHECK(rings.submit(io, frame, sizeof(frame)));
        io.advanceTxDma(1);
    }
    CHECK(!rings.submit(io, expected, sizeof(expected), 2));
    CHECK(io.txWi(4)->txwi[5] == 1u && io.txWi(4)->txwi[6] == 0x004c0004u);
    CHECK(io.txWi(3)->txwi[5] == 0x47fu);
    io.enqueueRxRecord(freeToken(3));
    CHECK(rings.poll(io, nullptr, 0, &n) && n == 0);
    CHECK(rings.submit(io, expected, sizeof(expected), 2));
    CHECK(io.txWi(3)->txwi[5] == 0x402u);
    CHECK(rings.unicastDataRate() == 0x4cu);
    CHECK(rings.retire(io));
    CHECK(!io.liveAllocationCount());
    CHECK(rings.resetAfterCleanRetire());
    CHECK(rings.unicastDataRate() == 0x4bu);
}

void testAutoRateWcid1() {
    MockIo io;
    RzRings rings;
    CHECK(rings.setup(io));
    if (!checkReady(io)) return;
    CHECK(rings.setUnicastDataRate(RzRings::kAutoRateWcid1));

    // Unicast data frame uses WCID=1, BE queue (1), firmware RA (FIX_RATE=0), BA_DISABLE=1 (no ADDBA), TXD7 type.
    std::vector<uint8_t> ucast = makeFrame(48);
    ucast[0] = 0x08u; ucast[1] = 0x01u; ucast[4] = 0x02u;
    CHECK(rings.submit(io, ucast.data(), static_cast<uint32_t>(ucast.size())));
    TestTxWi *tw = io.txWi(3);
    CHECK(tw != nullptr);
    if (tw) {
        CHECK(tw->txwi[0] == ((48u + 32u) | (1u << 25))); // BE queue 1
        CHECK(tw->txwi[1] == 0x80026001u); // WCID=1, 24B hdr
        CHECK(tw->txwi[2] == 0x00000020u); // FIX_RATE=0, HTC_VLD=0, data subtype 0
        CHECK(tw->txwi[3] == 0x10007800u); // BA_DISABLE=1 (no ADDBA), REM_TX_COUNT=15
        CHECK(tw->txwi[6] == 0u);
        CHECK(tw->txwi[7] == 0x00200000u); // MT_TXD7_TYPE(2) | SUB_TYPE(0)
    }

    // ADDBA Request Action frame targets WCID=1 with MT_TXD5_ADD_BA and fixed 6 Mbps rate.
    std::vector<uint8_t> addba(33, 0);
    addba[0] = 0xd0u; addba[4] = 0x02u; addba[24] = 3u; addba[25] = 0u; addba[27] = 0x02u;
    CHECK(rings.submit(io, addba.data(), static_cast<uint32_t>(addba.size())));
    tw = io.txWi(4);
    CHECK(tw != nullptr);
    if (tw) {
        CHECK(tw->txwi[1] == 0x80026001u); // WCID=1, TID=0
        CHECK((tw->txwi[2] & (1u << 31)) != 0u); // FIX_RATE=1
        CHECK(tw->txwi[5] == (1u | (1u << 14))); // MT_TXD5_ADD_BA
        CHECK(tw->txwi[6] == 0x004b0004u);
    }

    // After ADDBA agrees, kAutoRateWcid1Ba enables BA (BA_DISABLE=0) on QoS Data (0x88, 26B hdr) TID=0.
    CHECK(rings.setUnicastDataRate(RzRings::kAutoRateWcid1Ba));
    std::vector<uint8_t> qos = makeFrame(50);
    qos[0] = 0x88u; qos[1] = 0x01u; qos[4] = 0x02u; qos[24] = 0x00u; qos[25] = 0x00u;
    CHECK(rings.submit(io, qos.data(), static_cast<uint32_t>(qos.size())));
    tw = io.txWi(5);
    CHECK(tw != nullptr);
    if (tw) {
        CHECK(tw->txwi[0] == ((50u + 32u) | (1u << 25)));
        CHECK(tw->txwi[1] == 0x80026801u); // WCID=1, HDR_INFO=13 (26B QoS hdr), TID=0
        CHECK(tw->txwi[2] == 0x00000028u); // data subtype 8 (QoS Data)
        CHECK(tw->txwi[3] == 0x00007800u); // BA_DISABLE=0!
        CHECK(tw->txwi[6] == 0u);
        CHECK(tw->txwi[7] == 0x00280000u); // MT_TXD7_TYPE(2) | SUB_TYPE(8)
    }

    // Multicast data frame stays on WCID=0 fixed OFDM 6 Mbps with BA disabled.
    std::vector<uint8_t> mcast = makeFrame(48);
    mcast[0] = 0x08u; mcast[1] = 0x01u; mcast[4] = 0xffu;
    CHECK(rings.submit(io, mcast.data(), static_cast<uint32_t>(mcast.size())));
    tw = io.txWi(6);
    CHECK(tw != nullptr);
    if (tw) {
        CHECK(tw->txwi[1] == 0x80026000u); // WCID=0
        CHECK((tw->txwi[2] & (1u << 31)) != 0u); // FIX_RATE=1
        CHECK((tw->txwi[3] & (1u << 28)) != 0u); // BA_DISABLE=1
        CHECK(tw->txwi[6] == 0x004b0004u);
    }

    // Management frame stays on WCID=0 fixed OFDM 6 Mbps.
    std::vector<uint8_t> mgmt = makeFrame(30);
    mgmt[0] = 0xb0u; mgmt[1] = 0x00u; mgmt[4] = 0x02u;
    CHECK(rings.submit(io, mgmt.data(), static_cast<uint32_t>(mgmt.size())));
    tw = io.txWi(7);
    CHECK(tw != nullptr);
    if (tw) {
        CHECK(tw->txwi[1] == 0x80026000u);
        CHECK((tw->txwi[2] & (1u << 31)) != 0u);
        CHECK(tw->txwi[6] == 0x004b0004u);
    }

    CHECK(rings.retire(io));
    CHECK(io.liveAllocationCount() == 0);
}

void testFullRingAndDidxOnlyReuse() {
    MockIo io;
    RzRings rings;
    CHECK(rings.setup(io));
    if (!checkReady(io)) return;
    io.clearOpLog();

    std::vector<uint8_t> firstFrame = makeFrame(36);
    for (uint32_t i = 24; i < firstFrame.size(); ++i)
        firstFrame[i] = 0xa5;
    std::vector<uint8_t> nextFrame = makeFrame(36);
    for (uint32_t i = 24; i < nextFrame.size(); ++i)
        nextFrame[i] = 0x5a;

    bool allSubmitted =
        rings.submit(io, firstFrame.data(), static_cast<uint32_t>(firstFrame.size()));
    for (uint32_t i = 1; allSubmitted && i < RzRings::RingSlots - 1u; ++i) {
        if (!rings.submit(io, nextFrame.data(),
                          static_cast<uint32_t>(nextFrame.size()))) {
            allSubmitted = false;
            CHECK(false);
            break;
        }
    }
    CHECK(allSubmitted);
    if (!allSubmitted)
        return;

    TestTxWi first;
    std::memcpy(&first, io.txWi(3), sizeof(first));
    CHECK(io.reg(RzRings::TxRingBar + 8) == RzRings::RingSlots - 1u);
    CHECK(io.regWriteCount(RzRings::TxRingBar + 8) == RzRings::RingSlots - 1u);

    io.clearOpLog();
    CHECK(!rings.submit(io, nextFrame.data(),
                        static_cast<uint32_t>(nextFrame.size())));
    CHECK(io.regWriteCount(RzRings::TxRingBar + 8) == 0);

    io.advanceTxDma(RzRings::RingSlots - 1u);
    CHECK(io.reg(RzRings::TxRingBar + 12) == RzRings::RingSlots - 1u);
    CHECK(rings.submit(io, nextFrame.data(),
                       static_cast<uint32_t>(nextFrame.size())));
    TestDescriptor *tail = io.txDescriptor(RzRings::RingSlots - 1u);
    CHECK(tail != nullptr);
    if (tail)
        CHECK(tail->buf0 == io.allocation(2).iova +
                           258u * RzRings::TxWiBytes);
    io.advanceTxDma(1);
    CHECK(io.reg(RzRings::TxRingBar + 12) == 0);
    CHECK(rings.submit(io, nextFrame.data(),
                       static_cast<uint32_t>(nextFrame.size())));
    TestDescriptor *wrapped = io.txDescriptor(0);
    CHECK(wrapped != nullptr);
    if (wrapped)
        CHECK(wrapped->buf0 == io.allocation(2).iova +
                              259u * RzRings::TxWiBytes);
    CHECK(std::memcmp(&first, io.txWi(3), sizeof(first)) == 0);
    CHECK(std::memcmp(static_cast<uint8_t *>(io.allocation(3).cpu) +
                          3u * RzRings::TxPayloadBytes,
                      firstFrame.data(), firstFrame.size()) == 0);
    CHECK(io.regWriteCount(RzRings::TxRingBar + 8) == 2);
    CHECK(io.reg(RzRings::TxRingBar + 8) == 1);

    CHECK(rings.retire(io));
    CHECK(io.liveAllocationCount() == 0);
}

void testEarlyTxFreeWaitsForDmaEvidence(bool batch) {
    MockIo io;
    RzRings rings;
    CHECK(rings.setup(io));
    if (!checkReady(io)) return;
    io.clearOpLog();

    std::vector<uint8_t> warmup = makeFrame(42);
    for (uint32_t i = 24; i < warmup.size(); ++i)
        warmup[i] = 0x31;
    for (uint32_t i = 0; i < 508; ++i) {
        if (!rings.submit(io, warmup.data(),
                          static_cast<uint32_t>(warmup.size()))) {
            CHECK(false);
            break;
        }
        io.advanceTxDma(1);
    }

    std::vector<uint8_t> pendingFrame = makeFrame(48);
    for (uint32_t i = 24; i < pendingFrame.size(); ++i)
        pendingFrame[i] = 0xa7;
    CHECK(rings.submit(io, pendingFrame.data(),
                       static_cast<uint32_t>(pendingFrame.size())));

    TestTxWi pendingTxWi;
    std::memcpy(&pendingTxWi, io.txWi(511), sizeof(pendingTxWi));
    io.enqueueRxRecord(freeToken(511));
    uint32_t received = 99;
    if (batch) {
        uint8_t buf[rz616::batch::Capacity]{};
        uint64_t count = 99;
        io.enqueueRxRecord(std::vector<uint8_t>(64, 0x11));
        CHECK(rings.pollBatch(io, buf, sizeof(buf), received, count));
        CHECK(count == 1 && received == 66 && rz616::batch::length(buf) == 64 && buf[2] == 0x11);
    } else {
        CHECK(rings.poll(io, nullptr, 0, &received));
        CHECK(received == 0);
    }
    CHECK(std::memcmp(&pendingTxWi, io.txWi(511), sizeof(pendingTxWi)) == 0);
    CHECK(std::memcmp(static_cast<uint8_t *>(io.allocation(3u + 511u / RzRings::TxSlotsPerBlock).cpu) +
                          (511u % RzRings::TxSlotsPerBlock) * RzRings::TxPayloadBytes,
                      pendingFrame.data(), pendingFrame.size()) == 0);

    std::vector<uint8_t> replacement = makeFrame(52);
    for (uint32_t i = 24; i < replacement.size(); ++i)
        replacement[i] = 0x42;
    io.clearOpLog();
    CHECK(!rings.submit(io, replacement.data(),
                        static_cast<uint32_t>(replacement.size())));
    CHECK(io.regWriteCount(RzRings::TxRingBar + 8) == 0);
    CHECK(std::memcmp(&pendingTxWi, io.txWi(511), sizeof(pendingTxWi)) == 0);
    CHECK(std::memcmp(static_cast<uint8_t *>(io.allocation(3u + 511u / RzRings::TxSlotsPerBlock).cpu) +
                          (511u % RzRings::TxSlotsPerBlock) * RzRings::TxPayloadBytes,
                      pendingFrame.data(), pendingFrame.size()) == 0);

    io.advanceTxDma(1);
    CHECK(rings.submit(io, replacement.data(),
                       static_cast<uint32_t>(replacement.size())));
    TestDescriptor *descriptor = io.txDescriptor(253);
    CHECK(descriptor != nullptr);
    if (descriptor)
        CHECK(descriptor->buf0 == io.allocation(2).iova +
                              511u * RzRings::TxWiBytes);
    CHECK(io.txWi(511)->msduId[0] == 0x81ffu);
    CHECK(std::memcmp(static_cast<uint8_t *>(io.allocation(3u + 511u / RzRings::TxSlotsPerBlock).cpu) +
                          (511u % RzRings::TxSlotsPerBlock) * RzRings::TxPayloadBytes,
                      replacement.data(), replacement.size()) == 0);

    CHECK(rings.retire(io));
    CHECK(io.liveAllocationCount() == 0);
}

void testWaBurstAndWrappedBitmap() {
    MockIo io;
    RzRings rings;
    CHECK(rings.setup(io));
    if (!checkReady(io)) return;
    io.clearOpLog();
    auto frame = makeFrame(44);
    for (uint32_t i = 3; i < 512; ++i) {
        CHECK(rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));
        CHECK(io.txWi(i)->msduId[0] == (0x8000u | i));
        io.advanceTxDma(1);
    }
    const auto reads = io.readCalls;
    for (unsigned token : {511u, 64u, 63u, 63u, 0u, 1u, 2u, 510u, 3u}) {
        auto event = freeToken(token);
        CHECK(rings.ingestTxFreeRecord(io, event.data(), static_cast<uint32_t>(event.size())));
    }
    CHECK(io.readCalls == reads + 1);
    for (unsigned token : {3u, 63u, 64u, 510u, 511u}) {
        auto slot = io.txDescriptor(static_cast<uint32_t>(io.regWriteCount(RzRings::TxRingBar + 8)) % 256u);
        CHECK(rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));
        CHECK(slot && slot->buf0 == io.allocation(2).iova + token * RzRings::TxWiBytes);
        io.advanceTxDma(1);
    }
    CHECK(!rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));
    auto event = freeToken(62);
    CHECK(rings.ingestTxFreeRecord(io, event.data(), static_cast<uint32_t>(event.size())));
    CHECK(rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));
    io.advanceTxDma(1);
    event = freeToken(60);
    CHECK(rings.ingestTxFreeRecord(io, event.data(), static_cast<uint32_t>(event.size())));
    CHECK(rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));
    CHECK(!rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));
    CHECK(rings.retire(io));
}

void testTxFreeIsRequiredForTokenReuse() {
    MockIo io;
    RzRings rings;
    CHECK(rings.setup(io));
    if (!checkReady(io)) return;
    io.clearOpLog();

    const std::vector<uint8_t> frame = makeFrame(44);
    for (uint32_t i = 0; i < 509; ++i) {
        if (!rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size()))) {
            CHECK(false);
            break;
        }
        io.advanceTxDma(1);
    }
    CHECK(io.regWriteCount(RzRings::TxRingBar + 8) == 509);

    TestTxWi beforeFree;
    std::memcpy(&beforeFree, io.txWi(3), sizeof(beforeFree));
    CHECK(!rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));

    io.enqueueRxRecord(freeToken(3));
    uint32_t received = 99;
    CHECK(rings.poll(io, nullptr, 0, &received));
    CHECK(received == 0);
    CHECK(std::memcmp(&beforeFree, io.txWi(3), sizeof(beforeFree)) == 0);

    CHECK(rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));
    TestDescriptor *descriptor = io.txDescriptor(253);
    CHECK(descriptor != nullptr);
    if (descriptor)
        CHECK(descriptor->buf0 == io.allocation(2).iova +
                              3u * RzRings::TxWiBytes);
    CHECK(io.txWi(3)->msduId[0] == 0x8003u);

    CHECK(rings.retire(io));
    CHECK(io.liveAllocationCount() == 0);
}

void testRxRecordAndFullRingWrap() {
    MockIo io;
    RzRings rings;
    CHECK(rings.setup(io));
    if (!checkReady(io)) return;
    io.clearOpLog();

    for (uint32_t i = 0; i < RzRings::RingSlots; ++i)
        io.enqueueRxRecord(emptyTxFree());
    CHECK(io.reg(RzRings::RxDataRingBar + 12) == 0);

    uint32_t received = 99;
    CHECK(rings.poll(io, nullptr, 0, &received));
    CHECK(received == 0);
    CHECK(io.regWriteCount(RzRings::RxDataRingBar + 8) == RzRings::RingSlots);
    CHECK(io.reg(RzRings::RxDataRingBar + 8) == 255);

    std::vector<uint8_t> record(32);
    for (uint32_t i = 0; i < record.size(); ++i)
        record[i] = static_cast<uint8_t>(0xa0u + i);
    io.enqueueRxRecord(record);
    std::vector<uint8_t> output(64, 0);
    CHECK(rings.poll(io, output.data(), static_cast<uint32_t>(output.size()),
                     &received));
    CHECK(received == record.size());
    CHECK(std::memcmp(output.data(), record.data(), record.size()) == 0);
    CHECK(io.reg(RzRings::RxDataRingBar + 8) == 0);
    CHECK(io.rxDescriptor(0)->ctrl ==
          ((RzRings::RxBufferBytes << 16) | (1u << 30)));

    received = 77;
    CHECK(rings.poll(io, output.data(), static_cast<uint32_t>(output.size()),
                     &received));
    CHECK(received == 0);

    CHECK(rings.retire(io));
    CHECK(io.liveAllocationCount() == 0);
}

void testRxBatchIndices() {
    namespace batch = rz616::batch;
    MockIo io;
    RzRings rings;
    CHECK(rings.setup(io));
    if (!checkReady(io)) return;
    uint8_t buf[batch::Capacity]{};
    uint64_t count = 99;
    uint32_t used = 99;
    std::vector<uint8_t> record(64, 0x11);
    auto fill = [&]() {
        for (unsigned i = 0; i < batch::MaxFrames; ++i) {
            record[8] = static_cast<uint8_t>(i);
            io.enqueueRxRecord(record);
        }
    };
    fill();
    io.clearOpLog();
    CHECK(!rings.pollBatch(io, buf, sizeof(buf) - 1, used, count));
    CHECK(!used && !count && !io.readCalls && !io.writeCalls);
    CHECK(rings.pollBatch(io, buf, sizeof(buf), used, count));
    CHECK(count == batch::MaxFrames && used == count * (batch::Header + record.size()));
    CHECK(batch::validate(buf, used, count, 64, 64));
    for (unsigned i = 0; i < batch::MaxFrames; ++i) {
        record[8] = static_cast<uint8_t>(i);
        CHECK(!std::memcmp(buf + (batch::Header + record.size()) * i + batch::Header,
                           record.data(), record.size()));
    }
    CHECK(io.readCalls == 2);
    CHECK(io.regWriteCount(RzRings::RxDataRingBar + 8) == batch::MaxFrames);
    const auto syncs = io.syncCalls, barriers = io.barrierCalls;

    fill();
    io.clearOpLog();
    for (unsigned i = 0; i < batch::MaxFrames; ++i) {
        CHECK(rings.poll(io, buf, sizeof(buf), &used));
        CHECK(used == record.size() && buf[8] == i);
    }
    CHECK(io.readCalls == 2 * batch::MaxFrames);
    // observeTxDma ends with one barrier per index snapshot. The five
    // descriptor and buffer barriers per consumed frame must all remain.
    CHECK(syncs == 5 * batch::MaxFrames && io.syncCalls == syncs);
    CHECK(barriers == 1 + 5 * batch::MaxFrames);
    CHECK(io.barrierCalls == barriers + batch::MaxFrames - 1);
    CHECK(io.regWriteCount(RzRings::RxDataRingBar + 8) == batch::MaxFrames);

    fill();
    io.setReg(RzRings::RxDataRingBar + 12, RzRings::RingSlots);
    io.clearOpLog();
    CHECK(!rings.pollBatch(io, buf, sizeof(buf), used, count));
    CHECK(!used && !count && !io.syncCalls && !io.writeCalls && rings.failed());
    CHECK(rings.retire(io));
    CHECK(!io.liveAllocationCount());
}

void testRxBadLengthAndSyncFailureStayHeld() {
    {
        MockIo io;
        RzRings rings;
        CHECK(rings.setup(io));
        io.enqueueRxRecord(std::vector<uint8_t>(64, 0x11));
        io.enqueueRxCorrupt(RzRings::RxBufferBytes + 1);
        io.clearOpLog();
        uint8_t out[rz616::batch::Capacity]{};
        uint32_t used = 99;
        uint64_t count = 99;
        CHECK(!rings.pollBatch(io, out, sizeof(out), used, count));
        CHECK(!used && !count && rings.failed());
        CHECK(io.regWriteCount(RzRings::RxDataRingBar + 8) == 1);
        CHECK(io.liveAllocationCount() == ExpectedAllocations);
        CHECK(rings.retire(io) && !io.liveAllocationCount());
    }
    {
        MockIo io;
        RzRings rings;
        CHECK(rings.setup(io));
        io.clearOpLog();
        io.enqueueRxCorrupt(RzRings::RxBufferBytes + 1);
        uint32_t received = 99;
        uint8_t output[64] = {};
        CHECK(!rings.poll(io, output, sizeof(output), &received));
        CHECK(received == 0);
        CHECK(io.regWriteCount(RzRings::RxDataRingBar + 8) == 0);
        CHECK(io.liveAllocationCount() == ExpectedAllocations);
        CHECK(!rings.poll(io, output, sizeof(output), &received));
        CHECK(rings.retire(io));
        CHECK(io.liveAllocationCount() == 0);
    }

    {
        MockIo io;
        RzRings rings;
        CHECK(rings.setup(io));
        std::vector<uint8_t> record(32, 0x33);
        io.enqueueRxRecord(record);
        io.failToDeviceKey = io.allocation(1).key;
        io.clearOpLog();
        uint32_t received = 99;
        uint8_t output[64] = {};
        CHECK(!rings.poll(io, output, sizeof(output), &received));
        CHECK(received == 0);
        CHECK(io.regWriteCount(RzRings::RxDataRingBar + 8) == 0);
        CHECK(io.liveAllocationCount() == ExpectedAllocations);
        CHECK(rings.retire(io));
        CHECK(io.liveAllocationCount() == 0);
    }

    {
        MockIo io;
        RzRings rings;
        CHECK(rings.setup(io));
        std::vector<uint8_t> malformed = freeToken(3);
        malformed[0] = 16; // Declared TX-free length exceeds the descriptor.
        malformed[1] = 0;
        io.enqueueRxRecord(malformed);
        io.clearOpLog();
        uint32_t received = 99;
        CHECK(!rings.poll(io, nullptr, 0, &received));
        CHECK(received == 0);
        CHECK(rings.failed());
        CHECK(rings.lastFailReason() == RzRings::FailRxTxFreeMalformed);
        CHECK(io.regWriteCount(RzRings::RxDataRingBar + 8) == 0);
        CHECK(io.liveAllocationCount() == ExpectedAllocations);
        CHECK(rings.retire(io));
        CHECK(io.liveAllocationCount() == 0);
    }
}

void testRxScatterContinuationDroppedSafely() {
    MockIo io;
    RzRings rings;
    CHECK(rings.setup(io));

    // Simulate a >4096 B 802.11ax A-MSDU split across 2 descriptors:
    // seg0 has LS0=0 (4096 B), seg1 has LS0=1 and random continuation payload
    // whose first 4 bytes happen to have (b[3] >> 3) == 6 (looks like malformed TX_FREE!).
    std::vector<uint8_t> seg0(RzRings::RxBufferBytes, 0x22);
    seg0[3] = 2u << 3; // kind=2 RXD0
    std::vector<uint8_t> seg1(120, 0xaa);
    seg1[0] = 0xff; seg1[1] = 0x7f; seg1[2] = 0x10; seg1[3] = 6u << 3; // would fail parseTxFree!
    std::vector<uint8_t> valid(48, 0x77);
    valid[0] = 48; valid[1] = 0; valid[2] = 0; valid[3] = 2u << 3;

    io.enqueueRxRecord(seg0, false); // LS0=0
    io.enqueueRxRecord(seg1, true);  // LS0=1 continuation (no RXD!)
    io.enqueueRxRecord(valid, true); // next normal single-descriptor record

    uint8_t out[RzRings::RxBufferBytes] = {};
    uint32_t received = 0;
    CHECK(rings.poll(io, out, sizeof(out), &received));
    CHECK(!rings.failed());
    CHECK(rings.lastFailReason() == RzRings::FailNone);
    CHECK(rings.rxScatterDropped() == 2u);
    CHECK(received == valid.size());
    CHECK(std::memcmp(out, valid.data(), valid.size()) == 0);
    CHECK(rings.retire(io));
    CHECK(io.liveAllocationCount() == 0);
}

void testSubmitSyncFailureAndInFlightRetire() {
    {
        MockIo io;
        RzRings rings;
        CHECK(rings.setup(io));
        io.clearOpLog();
        const std::vector<uint8_t> frame = makeFrame();
        io.failNextToDevice = true;
        CHECK(!rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));
        CHECK(io.regWriteCount(RzRings::TxRingBar + 8) == 0);
        CHECK(!rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));
        CHECK(io.liveAllocationCount() == ExpectedAllocations);
        CHECK(rings.retire(io));
        CHECK(io.liveAllocationCount() == 0);
    }

    {
        MockIo io;
        RzRings rings;
        CHECK(rings.setup(io));
        const std::vector<uint8_t> frame = makeFrame();
        CHECK(rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));
        io.enqueueRxRecord(frame);
        io.clearOpLog();
        CHECK(rings.retire(io));
        CHECK(io.writeCalls == 0);
        CHECK(io.liveAllocationCount() == 0);
        uint32_t received = 99;
        CHECK(!rings.poll(io, nullptr, 0, &received));
    }
}

void testDoorbellFailureIsolated() {
    MockIo io;
    RzRings rings;
    CHECK(rings.setup(io));
    const std::vector<uint8_t> frame = makeFrame();
    io.clearOpLog();
    io.hasFailWriteOffset = true;
    io.failWriteOffset = RzRings::TxRingBar + 8;
    CHECK(!rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));
    CHECK(io.liveAllocationCount() == ExpectedAllocations);
    CHECK(!rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size())));
    CHECK(rings.retire(io));
    CHECK(io.liveAllocationCount() == 0);
}

void testPollDirectBatchAndScatter() {
    MockIo io;
    RzRings rings;
    CHECK(rings.setup(io));

    // Queue 10 full-MTU (~1600 B) frames + 1 scatter pair + 1 TX_FREE record.
    // pollBatch() would stop after 2 frames; pollDirect() drains all 10 in ONE
    // call with a SINGLE RX CIDX doorbell write.
    std::vector<uint8_t> seg0(RzRings::RxBufferBytes, 0x22);
    seg0[3] = 2u << 3;
    std::vector<uint8_t> seg1(96, 0xaa);
    seg1[0] = 0xff; seg1[1] = 0x7f; seg1[2] = 0x10; seg1[3] = 6u << 3;
    io.enqueueRxRecord(seg0, false);
    io.enqueueRxRecord(seg1, true);
    io.enqueueRxRecord(freeToken(3), true);
    for (uint32_t i = 0; i < 10u; ++i) {
        std::vector<uint8_t> rec(1600u, static_cast<uint8_t>(0x30u + i));
        rec[0] = static_cast<uint8_t>(1600u & 0xffu);
        rec[1] = static_cast<uint8_t>(1600u >> 8);
        rec[2] = 0;
        rec[3] = 2u << 3;
        io.enqueueRxRecord(rec, true);
    }

    io.clearOpLog();
    uint32_t seen = 0, processed = 0;
    CHECK(rings.pollDirect(io, 64u, [&](const uint8_t *rec, uint32_t len) {
        CHECK(len == 1600u);
        CHECK(rec[4] == static_cast<uint8_t>(0x30u + seen));
        ++seen;
        return true;
    }, &processed));
    CHECK(!rings.failed());
    CHECK(seen == 10u && processed == 10u);
    CHECK(rings.rxScatterDropped() == 2u);
    CHECK(io.regWriteCount(RzRings::RxDataRingBar + 8) == 1u);
    CHECK(io.reg(RzRings::RxDataRingBar + 8) == 12u); // 2 scatter + 1 tx_free + 10 frames - 1

    // Early stop from callback must still commit RX CIDX for consumed slots.
    for (uint32_t i = 0; i < 4u; ++i) {
        std::vector<uint8_t> rec(64u, static_cast<uint8_t>(0x80u + i));
        rec[0] = 64u; rec[1] = 0; rec[2] = 0; rec[3] = 2u << 3;
        io.enqueueRxRecord(rec, true);
    }
    io.clearOpLog();
    seen = 0;
    CHECK(rings.pollDirect(io, 64u, [&](const uint8_t *, uint32_t) {
        return (++seen < 2u);
    }, &processed));
    CHECK(seen == 2u && processed == 2u);
    CHECK(io.regWriteCount(RzRings::RxDataRingBar + 8) == 1u);
    CHECK(io.reg(RzRings::RxDataRingBar + 8) == 14u);

    CHECK(rings.retire(io));
    CHECK(io.liveAllocationCount() == 0);
}

void testTxDeferredDoorbellBatch() {
    MockIo io;
    RzRings rings;
    CHECK(rings.setup(io));
    const std::vector<uint8_t> frame = makeFrame();

    io.clearOpLog();
    for (uint32_t i = 0; i < 16u; ++i) {
        CHECK(rings.submit(io, frame.data(), static_cast<uint32_t>(frame.size()), 0, false, true));
    }
    // Zero CIDX writes and only 1 DIDX read across the entire 16-frame burst!
    CHECK(io.regWriteCount(RzRings::TxRingBar + 8) == 0u);
    CHECK(io.readCalls == 1u);

    CHECK(rings.flushTxDoorbell(io));
    CHECK(io.regWriteCount(RzRings::TxRingBar + 8) == 1u);
    CHECK(io.reg(RzRings::TxRingBar + 8) == 16u);

    // Redundant flush is a no-op.
    CHECK(rings.flushTxDoorbell(io));
    CHECK(io.regWriteCount(RzRings::TxRingBar + 8) == 1u);

    CHECK(rings.retire(io));
    CHECK(io.liveAllocationCount() == 0);
}

} // namespace

int main() {
    testDefaultInactiveAndLayout();
    testIdleAndPartialFailureRetirement();
    testSubmitFormatAndLengthValidation();
    testTaggedNullProbe();
    testAutoRateWcid1();
    testFullRingAndDidxOnlyReuse();
    testEarlyTxFreeWaitsForDmaEvidence(false);
    testEarlyTxFreeWaitsForDmaEvidence(true);
    testTxFreeIsRequiredForTokenReuse();
    testWaBurstAndWrappedBitmap();
    testRxRecordAndFullRingWrap();
    testRxBatchIndices();
    testRxBadLengthAndSyncFailureStayHeld();
    testRxScatterContinuationDroppedSafely();
    testSubmitSyncFailureAndInFlightRetire();
    testDoorbellFailureIsolated();
    testPollDirectBatchAndScatter();
    testTxDeferredDoorbellBatch();

    if (failures != 0) {
        std::fprintf(stderr, "rz-rings: %d failure(s)\n", failures);
        return 1;
    }
    std::printf("rz-rings: all host mock tests passed\n");
    return 0;
}
