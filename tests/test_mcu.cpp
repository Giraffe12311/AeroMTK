#include "hardware/RzDmaCore.hpp"
#include "hardware/RzMcuControl.hpp"
#include "hardware/RzRings.hpp"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unordered_map>
#include <vector>

using namespace rz616;

struct NoDelay {
    static void microseconds() {}
};

struct FakeMcuIO {
    std::unordered_map<uint32_t, uint32_t> regs;
    struct Buf {
        uint32_t key;
        uint32_t iova;
        uint32_t bytes;
        uint8_t *mem;
        bool prepared;
        bool released;
    };
    std::vector<Buf> bufs;
    uint32_t nextIova = 0x20000000u;
    uint32_t nextKey = 1;
    int failAllocAt = -1;
    int failSyncAfter = -1;
    uint32_t failRead = ~0u, failWrite = ~0u;
    int allocCount = 0;
    bool lpctlAutoSync = true;
    bool stuckGloBusy = false;
    uint32_t fwState = 1u;
    uint32_t fwReadyAfterPolls = 0;
    uint32_t fwPollCount = 0;

    ~FakeMcuIO() {
        for (auto &b : bufs)
            free(b.mem);
    }

    bool readReg(uint32_t off, uint32_t &out) {
        if (off == failRead) return false;
        if (off == dma::WfdmaGlobalConfig && stuckGloBusy) {
            out = regs[off] | dma::WfdmaBusyMask;
            return true;
        }
        if (off == RzMcuControl::FwStateReg) {
            ++fwPollCount;
            out = (fwPollCount > fwReadyAfterPolls) ? fwState : 0u;
            return true;
        }
        auto it = regs.find(off);
        out = (it == regs.end()) ? 0u : it->second;
        return true;
    }

    bool writeReg(uint32_t off, uint32_t val) {
        if (off == failWrite) return false;
        if (off == dma::WfdmaGlobalConfig) {
            regs[off] = val & ~dma::WfdmaBusyMask;
            return true;
        }
        if (off == RzMcuControl::LpctlReg && lpctlAutoSync) {
            if (val & RzMcuControl::LpctlFwOwn)
                regs[off] = RzMcuControl::LpctlOwnSync;
            else if (val & RzMcuControl::LpctlDrvOwn)
                regs[off] = 0u;
            return true;
        }
        if (off == 0x0f0140u && (val & 1u) != 0) {
            regs[off] = val | 0x10u;
            return true;
        }
        if (off == 0x040010u && val == 0x2u) {
            regs[off] = 0u;
            return true;
        }
        regs[off] = val;
        return true;
    }

    void barrier() {}

    bool alloc(uint32_t bytes, uint32_t &key, uint32_t &iova, void *&va) {
        if (failAllocAt >= 0 && allocCount == failAllocAt)
            return false;
        ++allocCount;
        void *p = nullptr;
        if (posix_memalign(&p, 4096, bytes) != 0 || !p)
            return false;
        Buf b{nextKey++, nextIova, bytes, static_cast<uint8_t *>(p), false, false};
        nextIova += bytes + 4096u; // non-contiguous gap
        bufs.push_back(b);
        key = b.key;
        va = b.mem;
        iova = b.iova;
        return true;
    }

    bool sync(uint32_t key, bool toDevice) {
        if (failSyncAfter >= 0 && failSyncAfter-- == 0) return false;
        (void)toDevice;
        for (auto &b : bufs) {
            if (b.key == key && !b.released) {
                b.prepared = true;
                return true;
            }
        }
        return false;
    }

    bool drop(uint32_t key) {
        for (auto &b : bufs) {
            if (b.key == key && !b.released) {
                b.released = true;
                return true;
            }
        }
        return false;
    }

    uint32_t activeBuffers() const {
        uint32_t n = 0;
        for (const auto &b : bufs)
            if (!b.released) ++n;
        return n;
    }

    Buf *findByIova(uint32_t iova) {
        for (auto &b : bufs)
            if (b.iova == iova) return &b;
        return nullptr;
    }
};

static void test_budget_and_lpctl() {
    static_assert(RzRings::AllocationPages + RzMcuControl::AllocationPages == 610u,
                  "expected 522 + 88 = 610 pages");
    static_assert(RzRings::AllocationPages + RzMcuControl::AllocationPages <= dma::MaxPages,
                  "must fit inside 800-page budget");

    FakeMcuIO io;
    RzMcuControl mcu;
    dma::ReadinessProof proof;

    // LPCTL stuck fails closed
    io.lpctlAutoSync = false;
    io.regs[RzMcuControl::LpctlReg] = 0u;
    assert((!mcu.claimOwnership<FakeMcuIO, NoDelay>(io, 5, proof)));
    assert(!proof.resetOwned);

    // LPCTL auto-sync succeeds
    io.lpctlAutoSync = true;
    assert((mcu.claimOwnership<FakeMcuIO, NoDelay>(io, 10, proof)));
    assert(proof.resetOwned);
}

static void test_partial_alloc_and_retire() {
    FakeMcuIO io;
    io.failAllocAt = 5;
    RzMcuControl mcu;
    dma::ReadinessProof proof;

    assert(!mcu.setupControlRings(io, proof));
    assert(mcu.state() == RzMcuControl::Failed);
    assert(io.activeBuffers() == 5u); // retained for retire()
    assert(mcu.retire(io));
    assert(mcu.state() == RzMcuControl::Retired);
    assert(io.activeBuffers() == 0u);
}

static void test_full_mcu_lifecycle_and_io() {
    FakeMcuIO io;
    RzMcuControl mcu;
    dma::ReadinessProof proof;

    // WFDMA busy timeout fails closed
    io.stuckGloBusy = true;
    assert((!mcu.resetWfdmaIdle<FakeMcuIO, NoDelay>(io, 5)));
    io.stuckGloBusy = false;

    assert((mcu.claimOwnership<FakeMcuIO, NoDelay>(io, 10, proof)));
    assert((mcu.resetWfdmaIdle<FakeMcuIO, NoDelay>(io, 10)));
    assert(mcu.setupControlRings(io, proof));
    assert(proof.txFirmwareReady && proof.txMcuReady &&
           proof.rxFirmwareReady && proof.rxMcuReady);
    assert(io.activeBuffers() == RzMcuControl::RegionCount);

    // Cannot start WFDMA while data rings are missing
    assert(!mcu.startWfdma(io, proof));
    proof.txDataReady = true;
    proof.rxDataReady = true;

    assert(mcu.startWfdma(io, proof));
    assert(mcu.wfdmaStarted());
    assert((io.regs[dma::WfdmaGlobalConfig] & dma::WfdmaEnableMask) == dma::WfdmaEnableMask);
    assert(io.regs[dma::WfdmaHostIntEnable] == RzMcuControl::DefaultHostIntMask);

    // Firmware ready probe
    io.fwReadyAfterPolls = 3;
    io.fwState = 3u;
    assert((!mcu.probeFirmwareReady<FakeMcuIO, NoDelay>(io, 2, proof)));
    assert(!proof.firmwareReady);
    assert((mcu.probeFirmwareReady<FakeMcuIO, NoDelay>(io, 5, proof)));
    assert(proof.firmwareReady && proof.allReady());

    // Submit FW DL commands (ring 16, 16 slots -> max 15 in flight)
    uint8_t cmd[64];
    memset(cmd, 0x5a, sizeof cmd);
    for (uint32_t i = 0; i < RzMcuControl::TxFwDlSlots - 1u; ++i) {
        assert(mcu.submitMcuCommand(io, true, cmd, sizeof cmd));
    }
    // 16th submission rejected when DIDX == 0 (ring full)
    assert(!mcu.submitMcuCommand(io, true, cmd, sizeof cmd));
    // Advance DIDX by 4 and wrap around
    io.regs[RzMcuControl::TxFwDlRingBar + 0x0cu] = 4u;
    assert(mcu.submitMcuCommand(io, true, cmd, sizeof cmd));
    assert(mcu.txFwDlSubmitted() == RzMcuControl::TxFwDlSlots);

    // Submit WM MCU command (ring 17)
    assert(mcu.submitMcuCommand(io, false, cmd, 48));
    assert(mcu.txMcuWmSubmitted() == 1u);

    const auto ticket = mcu.txMcuWmSubmitted();
    assert(!mcu.wmFetchedAtLastSubmit(ticket));
    const auto wmDidx = RzMcuControl::TxMcuWmRingBar + 0x0cu;
    assert(mcu.submitMcuCommand(io, false, cmd, 48));
    assert(!mcu.wmFetchedAtLastSubmit(ticket));
    io.regs[wmDidx] = 1;
    assert(mcu.submitMcuCommand(io, false, cmd, 48));
    assert(mcu.wmFetchedAtLastSubmit(ticket));
    assert(!mcu.wmFetchedAtLastSubmit(ticket + 1));
    for (unsigned i=0; i<96; ++i) {
        const auto prev = mcu.txMcuWmSubmitted();
        io.regs[wmDidx] = (prev - 1u) % RzMcuControl::TxMcuWmSlots;
        assert(mcu.submitMcuCommand(io, false, cmd, 48));
        assert(mcu.wmFetchedAtLastSubmit(prev - 1u));
        assert(!mcu.wmFetchedAtLastSubmit(prev));
    }
    io.regs[wmDidx] = mcu.txMcuWmSubmitted() % RzMcuControl::TxMcuWmSlots;
    assert(mcu.submitMcuCommand(io, false, cmd, 48));
    assert(mcu.wmFetchedAtLastSubmit(mcu.txMcuWmSubmitted() - 1));
    puts("PASS WM command fetch observation across ring wrap and interleaved commands");

    // Poll empty RX rings returns false
    uint8_t evBuf[256] = {};
    uint32_t evLen = 0;
    assert(!mcu.pollMcuEvent(io, false, evBuf, sizeof evBuf, &evLen));
    assert(!mcu.pollMcuEvent(io, true, evBuf, sizeof evBuf, &evLen));

    // Inject one WM event on ring 0 (0xd4500) and one WA event on ring 1 (0xd4540)
    auto injectEvent = [&](uint32_t ringBar, const uint8_t *data, uint32_t len) {
        uint32_t descIova = io.regs[ringBar];
        auto *descBuf = io.findByIova(descIova);
        assert(descBuf != nullptr);
        uint32_t *d = reinterpret_cast<uint32_t *>(descBuf->mem);
        auto *payBuf = io.findByIova(d[0]);
        assert(payBuf != nullptr);
        memcpy(payBuf->mem, data, len);
        d[1] = (1u << 31) | ((len & 0x3fffu) << 16); // DDONE=1
    };

    const uint8_t wmPayload[20] = {0x14, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd};
    const uint8_t waPayload[24] = {0x18, 0, 0, 0, 0x11, 0x22, 0x33, 0x44};
    injectEvent(RzMcuControl::RxMcuWmRingBar, wmPayload, sizeof wmPayload);
    injectEvent(RzMcuControl::RxMcuWaRingBar, waPayload, sizeof waPayload);

    // Too-small output buffer rejected safely
    assert(!mcu.pollMcuEvent(io, false, evBuf, 8, &evLen));

    // Valid polls consume, refill DDONE=0, and advance CIDX
    assert(mcu.pollMcuEvent(io, false, evBuf, sizeof evBuf, &evLen));
    assert(evLen == sizeof wmPayload && memcmp(evBuf, wmPayload, evLen) == 0);
    assert(mcu.rxMcuWmReceived() == 1u);
    assert(!mcu.pollMcuEvent(io, false, evBuf, sizeof evBuf, &evLen));

    assert(mcu.pollMcuEvent(io, true, evBuf, sizeof evBuf, &evLen));
    assert(evLen == sizeof waPayload && memcmp(evBuf, waPayload, evLen) == 0);
    assert(mcu.rxMcuWaReceived() == 1u);

    // Clean retire releases all 8 MCU/FW DMA regions
    assert(mcu.retire(io));
    assert(mcu.state() == RzMcuControl::Retired);
    assert(!mcu.wfdmaStarted());
    assert(io.activeBuffers() == 0u);
}

static void test_local_io_failures() {
    // Both WM and WA (and both outbound rings) must distinguish no work
    // from a failed register, broken descriptor or incomplete DMA handoff.
    using M = RzMcuControl;
    for (bool second : {false, true}) {
        for (unsigned fault = 0; fault < 12; ++fault) {
            FakeMcuIO io;
            M m;
            dma::ReadinessProof proof;
            assert((m.claimOwnership<FakeMcuIO, NoDelay>(io, 10, proof)));
            assert((m.resetWfdmaIdle<FakeMcuIO, NoDelay>(io, 10)));
            assert(m.setupControlRings(io, proof));
            proof.txDataReady = proof.rxDataReady = true;
            assert(m.startWfdma(io, proof));
            const uint32_t rx = second ? M::RxMcuWaRingBar : M::RxMcuWmRingBar;
            const uint32_t tx = second ? M::TxFwDlRingBar : M::TxMcuWmRingBar;
            const uint32_t slots = second ? M::TxFwDlSlots : M::TxMcuWmSlots;
            uint8_t buf[64]{};
            uint32_t n = 99;
            assert(!m.pollMcuEvent(io, second, buf, sizeof(buf), &n) && !n);
            auto *d = reinterpret_cast<uint32_t *>(io.findByIova(io.regs[rx])->mem);
            d[1] = 0x80000000u | (40u << 16);
            assert(!m.pollMcuEvent(io, second, buf, 8, &n) && !n);
            assert(m.state() == M::Ready);
            switch (fault) {
            case 0: d[1] = 0x80000000u; break;
            case 1: d[1] = 0x80000000u | ((M::RxBufBytes + 1) << 16); break;
            case 2: case 3: case 4: io.failSyncAfter = fault - 2; break;
            case 5: io.failWrite = rx + 8; break;
            case 6: io.failRead = tx + 12; break;
            case 7: io.regs[tx + 12] = slots; break;
            case 8: io.regs[tx + 12] = ~0u; break;
            case 9: case 10: io.failSyncAfter = fault - 9; break;
            case 11: io.failWrite = tx + 8; break;
            }
            n = 98;
            if (fault < 6) assert(!m.pollMcuEvent(io, second, buf, sizeof(buf), &n) && !n);
            else assert(!m.submitMcuCommand(io, second, buf, sizeof(buf)));
            assert(m.state() == M::Failed && m.wfdmaStarted());
            assert(!m.pollMcuEvent(io, !second, buf, sizeof(buf), &n) && !n);
            assert(!m.submitMcuCommand(io, !second, buf, sizeof(buf)));
            assert(!m.rxMcuWmReceived() && !m.rxMcuWaReceived());
            assert(!m.txMcuWmSubmitted() && !m.txFwDlSubmitted());
            assert(io.activeBuffers() == M::RegionCount && !m.resetAfterCleanRetire());
            assert(m.retire(io) && !io.activeBuffers() && m.resetAfterCleanRetire());
        }
    }
    puts("PASS MCU local I/O failure isolation: 24 cases");
}

int main() {
    test_local_io_failures();
    test_budget_and_lpctl();
    test_partial_alloc_and_retire();
    test_full_mcu_lifecycle_and_io();
    puts("PASS rz-mcu-control: LPCTL, 4-ring MCU/FW setup, 482p budget, WFDMA start, TX/RX, FW probe, retire");
    return 0;
}
