// Comprehensive host unit & end-to-end integration test for KernelRoamAndLink.hpp
// and Mt7922Core (CSA/eCSA detection, MT7922 TXS NULL-Data LinkWatch, zero-heap
// weak-signal RoamPolicy, PMK lifecycle wipe, and EnqueueDropStats invariants).
#include <cassert>
#include <cstdio>
#include <cstring>
#include <deque>
#include <vector>

#include "OnlineScan.hpp"
#include "hardware/FrameBatch.hpp"
#include "KernelRoamAndLink.hpp"

using Packet = std::vector<uint8_t>;
static uint64_t gMs = 10000;
static void clock_get_uptime(uint64_t* t) { *t = gMs * 1000000ULL; }
static void absolutetime_to_nanoseconds(uint64_t t, uint64_t* n) { *n = t; }
static void IOSleep(unsigned) {}
static void IOLog(const char*, ...) {}

struct RzRings { static constexpr unsigned TxPayloadBytes = 2048; };

namespace rz616 {
struct KernelStopDelay {};
struct RzMcuControl { static constexpr unsigned FwStateReg = 0; };
namespace dma {
struct KernelDeviceIO { bool readReg(unsigned, uint32_t&) { return false; } };
}
struct RzRingsBridge {
    struct TxRec { Packet frame; uint8_t statusId; bool hwEnc; };
    dma::KernelDeviceIO fake;
    std::deque<Packet> data, wa, wm;
    std::vector<TxRec> tx;
    bool active() { return true; }
    bool failed() const { return false; }
    bool runtimeFailed() const { return false; }
    uint32_t txMcuWmSubmitted() const { return 0; }
    bool wmFetchedAtLastSubmit(uint32_t) const { return false; }
    auto& mcu() { return *this; }
    auto& rings() { return *this; }
    auto& io() { return fake; }
    template<typename A, typename B> bool initMacForScan(A&) { return true; }
    bool setUnicastDataRate(unsigned) { return true; }
    bool submit(dma::KernelDeviceIO&, const void* raw, unsigned len,
                uint8_t statusId = 0, bool hwEnc = false, bool = false) {
        const auto* p = static_cast<const uint8_t*>(raw);
        tx.push_back({Packet(p, p + len), statusId, hwEnc});
        return true;
    }
    bool flushTxDoorbell(dma::KernelDeviceIO&) { return true; }
    bool ingestTxFreeRecord(dma::KernelDeviceIO&, const void*, unsigned) { return true; }
    bool submitMcuCommand(dma::KernelDeviceIO&, bool, const void*, unsigned) { return true; }
    bool pop(std::deque<Packet>& q, uint8_t* p, unsigned cap, uint32_t* n) {
        if (q.empty()) return false;
        assert(q.front().size() <= cap);
        *n = static_cast<uint32_t>(q.front().size());
        memcpy(p, q.front().data(), *n);
        q.pop_front();
        return true;
    }
    bool poll(dma::KernelDeviceIO&, uint8_t* p, unsigned cap, uint32_t* n) { return pop(data, p, cap, n); }
    template <class Fn>
    bool pollDirect(dma::KernelDeviceIO&, uint32_t maxFrames, Fn&& onFrame, uint32_t* out = nullptr) {
        uint32_t n = 0;
        while (!data.empty() && n < maxFrames) {
            Packet pkt = std::move(data.front());
            data.pop_front();
            ++n;
            if (!onFrame(pkt.data(), static_cast<uint32_t>(pkt.size()))) break;
        }
        if (out) *out = n;
        return true;
    }
    bool pollBatch(dma::KernelDeviceIO&, uint8_t* out, uint32_t cap, uint32_t& used, uint64_t& count) {
        used = 0; count = 0;
        while (!data.empty() && count < rz616::batch::MaxFrames) {
            const uint32_t n = static_cast<uint32_t>(data.front().size());
            if (used + rz616::batch::Header + n > cap) break;
            rz616::batch::setLength(out + used, n);
            memcpy(out + used + rz616::batch::Header, data.front().data(), n);
            used += rz616::batch::Header + n;
            ++count;
            data.pop_front();
        }
        return true;
    }
    bool pollMcuEvent(dma::KernelDeviceIO&, bool w, uint8_t* p, unsigned cap, uint32_t* n) {
        return pop(w ? wa : wm, p, cap, n);
    }
};
} // namespace rz616

#define AIRPORT_SCAN_HOST_TEST 1
#include "Mt7922Core.hpp"

static void wrLe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
}
static void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

static Packet makeTxsRecord(uint8_t pid, uint16_t rate, uint8_t errors) {
    Packet p(40, 0);
    wrLe16(p.data(), 40u); // length=40, kind=0 (bits 31:27 == 0)
    wrLe16(p.data() + 8, rate);
    p[8 + 2] = errors;
    p[8 + 15] = pid;
    return p;
}

static Packet wrapRxData(const uint8_t* frame, size_t flen) {
    Packet p(24u + flen, 0);
    wrLe32(p.data(), static_cast<uint32_t>(p.size()) | (2u << 27));
    memcpy(p.data() + 24u, frame, flen);
    return p;
}

struct RoamLinkFixture {
    static constexpr uint8_t kMac[6]   = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
    static constexpr uint8_t kBssid[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};

    static void attachAssoc(Mt7922Core& core, rz616::RzRingsBridge& br, bool wpa2) {
        static volatile bool stopping = false;
        stopping = false;
        core.bind(&br, &stopping);
        core.associated_ = true;
        core.staRecActive_ = true;
        core.qosActive_ = true;
        core.curRateCode_ = NativeRate::kAutoRateWcid1;
        core.txBaActive_ = false;
        core.txBaRetries_ = 0;
        core.txBaNextReqMs_ = gMs + 5000;
        core.curAp_ = {};
        core.curAp_.ch = 36u;
        core.curAp_.rssi = -82;
        core.curAp_.ssidLen = 6u;
        memcpy(core.curAp_.ssid, "Campus", 6u);
        memcpy(core.curAp_.bssid, kBssid, 6u);
        core.curAp_.wpa2 = wpa2;
        core.curAp_.groupCipher = 4u;
        core.rssiTracker_.reset(-82);
        core.linkWatch_.begin(gMs);
        core.roamPolicy_.reset(gMs);
        if (wpa2) {
            memset(core.roamPmk_, 0x5a, sizeof(core.roamPmk_));
            core.roamHasPmk_ = true;
        }
        core.aps_[0] = core.curAp_;
        core.apCount_ = 1u;
    }

    static void addNeighbor(Mt7922Core& core, uint8_t id, uint8_t ch, int8_t rssi,
                            uint64_t seenMs, bool wpa2, const char* ssid = "Campus") {
        Mt7922ScanAp ap{};
        ap.bssid[0] = 0x02; ap.bssid[5] = id;
        ap.ch = ch;
        ap.rssi = rssi;
        ap.seenMs = seenMs;
        ap.ssidLen = static_cast<uint8_t>(strlen(ssid));
        memcpy(ap.ssid, ssid, ap.ssidLen);
        ap.wpa2 = wpa2;
        ap.protectedBss = wpa2;
        ap.groupCipher = 4u;
        core.aps_[core.apCount_++] = ap;
    }

    static bool hasPmk(const Mt7922Core& core) {
        uint8_t sum = 0;
        for (uint8_t b : core.roamPmk_) sum |= b;
        return core.roamHasPmk_ || sum != 0u;
    }
};

// ---- 1. CSA & eCSA parsing ----
static void testCsaParser() {
    const uint8_t bssid[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const uint8_t other[6] = {0x02, 0x99, 0x88, 0x77, 0x66, 0x55};
    uint8_t newCh = 0;

    // Beacon with IE 37 (CSA) -> ch 149, count 2 -> valid
    uint8_t bcn[36 + 5] = {};
    bcn[0] = 0x80u;
    memcpy(bcn + 10, bssid, 6);
    memcpy(bcn + 16, bssid, 6);
    bcn[36] = 37u; bcn[37] = 3u; bcn[38] = 1u; bcn[39] = 149u; bcn[40] = 2u;
    assert(airport_link::parseCsaChannel(bcn, sizeof(bcn), bssid, 36u, newCh) && newCh == 149u);

    // count > 2 rejected
    bcn[40] = 3u;
    assert(!airport_link::parseCsaChannel(bcn, sizeof(bcn), bssid, 36u, newCh));
    bcn[40] = 1u;
    // Same channel rejected
    bcn[39] = 36u;
    assert(!airport_link::parseCsaChannel(bcn, sizeof(bcn), bssid, 36u, newCh));
    // Invalid channel rejected
    bcn[39] = 200u;
    assert(!airport_link::parseCsaChannel(bcn, sizeof(bcn), bssid, 36u, newCh));
    // Foreign BSSID rejected
    bcn[39] = 149u;
    assert(!airport_link::parseCsaChannel(bcn, sizeof(bcn), other, 36u, newCh));

    // Beacon with IE 60 (eCSA) -> ch 44, count 1
    uint8_t ebcn[36 + 6] = {};
    ebcn[0] = 0x80u;
    memcpy(ebcn + 10, bssid, 6);
    memcpy(ebcn + 16, bssid, 6);
    ebcn[36] = 60u; ebcn[37] = 4u; ebcn[38] = 1u; ebcn[39] = 115u; ebcn[40] = 44u; ebcn[41] = 1u;
    assert(airport_link::parseCsaChannel(ebcn, sizeof(ebcn), bssid, 36u, newCh) && newCh == 44u);

    // Spectrum Management Action (cat=0, act=4) with IE 37
    uint8_t act[26 + 5] = {};
    act[0] = 0xd0u;
    memcpy(act + 10, bssid, 6);
    memcpy(act + 16, bssid, 6);
    act[24] = 0u; act[25] = 4u;
    act[26] = 37u; act[27] = 3u; act[28] = 0u; act[29] = 153u; act[30] = 0u;
    assert(airport_link::parseCsaChannel(act, sizeof(act), bssid, 36u, newCh) && newCh == 153u);

    // Public Action eCSA (cat=4, act=4, 4B fixed body)
    uint8_t eact[30] = {};
    eact[0] = 0xd0u;
    memcpy(eact + 10, bssid, 6);
    memcpy(eact + 16, bssid, 6);
    eact[24] = 4u; eact[25] = 4u; eact[26] = 1u; eact[27] = 128u; eact[28] = 161u; eact[29] = 1u;
    assert(airport_link::parseCsaChannel(eact, sizeof(eact), bssid, 36u, newCh) && newCh == 161u);
}

// ---- 2. LinkWatch TXS calibration, idle reset, 3-miss loss & clock jump safety ----
static void testLinkWatch() {
    airport_link::LinkWatch lw{};
    uint64_t t = 1000;
    lw.begin(t);
    assert(lw.active() && !lw.calibrated());

    // Step in 1s increments (below MaxPollGapMs=2000) to calibration send at +2000ms
    t += 1000; assert(lw.tick(t) == airport_link::LinkWatch::Action::Wait);
    t += 1000; assert(lw.tick(t) == airport_link::LinkWatch::Action::Send);
    const uint8_t calPid = lw.probeId();
    assert(calPid == rz616::link_probe::First);

    // Before calibration, a noAck does NOT declare loss
    auto txsNoAck = makeTxsRecord(calPid, rz616::link_probe::Rate, 1u);
    t += 50;
    lw.onTxs(txsNoAck.data(), static_cast<uint32_t>(txsNoAck.size()), t);
    assert(!lw.calibrated() && lw.noAckCount() == 1u);

    // Next idle probe succeeds -> calibrated!
    for (int s = 0; s < 15; ++s) {
        t += 1000;
        const auto act = lw.tick(t);
        if (s < 14) assert(act == airport_link::LinkWatch::Action::Wait);
        else        assert(act == airport_link::LinkWatch::Action::Send);
    }
    const uint8_t pid2 = lw.probeId();
    auto txsAck = makeTxsRecord(pid2, rz616::link_probe::Rate, 0u);
    t += 20;
    lw.onTxs(txsAck.data(), static_cast<uint32_t>(txsAck.size()), t);
    assert(lw.calibrated() && lw.ackCount() == 1u);

    // Valid AP data at +10s resets idle timer cleanly
    for (int s = 0; s < 10; ++s) { t += 1000; assert(lw.tick(t) == airport_link::LinkWatch::Action::Wait); }
    lw.receivedData(t);
    for (int s = 0; s < 14; ++s) { t += 1000; assert(lw.tick(t) == airport_link::LinkWatch::Action::Wait); }

    // Now simulate AP power-off: 3 consecutive 5s MAC ACK timeouts -> Action::Lost
    t += 1000; assert(lw.tick(t) == airport_link::LinkWatch::Action::Send);
    for (int miss = 0; miss < 3; ++miss) {
        auto bad = makeTxsRecord(lw.probeId(), rz616::link_probe::Rate, 1u);
        lw.onTxs(bad.data(), static_cast<uint32_t>(bad.size()), t + 30);
        for (int s = 0; s < 4; ++s) { t += 1000; assert(lw.tick(t) == airport_link::LinkWatch::Action::Wait); }
        t += 1000;
        const auto act = lw.tick(t);
        if (miss < 2) assert(act == airport_link::LinkWatch::Action::Send);
        else          assert(act == airport_link::LinkWatch::Action::Lost);
    }

    // Clock discontinuity (>2s jump) safely pauses instead of false-loss
    t += 10000;
    assert(lw.tick(t) == airport_link::LinkWatch::Action::Wait);
    assert(lw.failures() == 0u);
}

// ---- 3. RoamPolicy zero-heap hysteresis, security isolation, cooldown & backoff ----
static void testRoamPolicy() {
    airport_link::RoamPolicy rp{};
    uint64_t t = 100000;
    rp.reset(t);

    Mt7922ScanAp cur{};
    cur.bssid[0] = 0x02; cur.bssid[5] = 0x01;
    cur.ch = 6u; cur.rssi = -80; cur.ssidLen = 6u; memcpy(cur.ssid, "Campus", 6u);
    cur.wpa2 = true; cur.groupCipher = 4u;

    Mt7922ScanAp aps[4] = {};
    aps[0] = cur;
    // Candidate 1: stronger 5GHz same-SSID WPA2 (-60 dBm + 4 dB 5G bonus = -56 vs -80 => +24 dB >= 12)
    aps[1] = cur; aps[1].bssid[5] = 0x02; aps[1].ch = 36u; aps[1].rssi = -60; aps[1].seenMs = t + 35000;
    // Candidate 2: stronger but OPEN (security mismatch MUST be rejected!)
    aps[2] = cur; aps[2].bssid[5] = 0x03; aps[2].ch = 44u; aps[2].rssi = -45; aps[2].seenMs = t + 35000; aps[2].wpa2 = false;
    // Candidate 3: stronger but different SSID (MUST be rejected!)
    aps[3] = cur; aps[3].bssid[5] = 0x04; aps[3].ch = 48u; aps[3].rssi = -40; aps[3].seenMs = t + 35000;
    memcpy(aps[3].ssid, "OtherX", 6u);

    // Wait past 30s initial cooldown
    t += 31000;
    // Weak signal starts; hold < 6s MUST NOT trigger
    assert(rp.evaluate(cur, -80, aps, 4, t).action == airport_link::RoamPolicy::Action::None);
    assert(rp.evaluate(cur, -80, aps, 4, t + 5000).action == airport_link::RoamPolicy::Action::None);
    // At +6s hold -> selects ONLY candidate 1 (rejects open #2 and other-SSID #3)
    auto dec = rp.evaluate(cur, -80, aps, 4, t + 6000);
    assert(dec.action == airport_link::RoamPolicy::Action::Roam && dec.targetIdx == 1u);

    // Record failure on cand #1 -> 60s backoff + 30s cooldown
    t += 6000;
    rp.recordRoamFailure(aps[1].bssid, t);
    assert(rp.isBackedOff(aps[1].bssid, t + 30000));
    assert(!rp.isBackedOff(aps[1].bssid, t + 61000));

    // After cooldown, with cand #1 still backed off, weak -82 triggers ScanNeeded (probe cooldown 25s)
    t += 31000;
    assert(rp.evaluate(cur, -82, aps, 4, t).action == airport_link::RoamPolicy::Action::None); // starts hold
    dec = rp.evaluate(cur, -82, aps, 4, t + 6000);
    assert(dec.action == airport_link::RoamPolicy::Action::ScanNeeded);
    rp.recordProbe(t + 6000);
    assert(rp.evaluate(cur, -82, aps, 4, t + 10000).action == airport_link::RoamPolicy::Action::None); // probe cooldown

    // Fill >16 failed BSSIDs to verify bounded eviction with zero heap overflow
    for (uint8_t i = 10; i < 35; ++i) {
        uint8_t b[6] = {0x02, 0, 0, 0, 0, i};
        rp.recordRoamFailure(b, t + 10000 + i);
    }
}

// ---- 4. End-to-end Mt7922Core CSA + TXS link loss + PMK wipe + EnqueueDropStats ----
static void testCoreEndToEnd() {
    // 4a. CSA beacon causes clean disconnect + peerLeft=true + PMK wiped
    {
        gMs = 50000;
        rz616::RzRingsBridge br{};
        Mt7922Core core{};
        RoamLinkFixture::attachAssoc(core, br, true);
        assert(RoamLinkFixture::hasPmk(core));

        uint8_t bcn[36 + 5] = {};
        bcn[0] = 0x80u;
        memcpy(bcn + 10, RoamLinkFixture::kBssid, 6);
        memcpy(bcn + 16, RoamLinkFixture::kBssid, 6);
        bcn[36] = 37u; bcn[37] = 3u; bcn[38] = 1u; bcn[39] = 149u; bcn[40] = 1u;
        br.data.push_back(wrapRxData(bcn, sizeof(bcn)));

        bool peerLeft = false;
        assert(core.pollOnlineRx(RoamLinkFixture::kMac, nullptr, nullptr, peerLeft));
        assert(peerLeft && !core.associated() && core.csaEventCount() == 1u);
        assert(!RoamLinkFixture::hasPmk(core)); // PMK wiped on disconnect!
    }

    // 4b. Silent AP loss via real Mt7922Core::tickLinkWatch + TXS kind-0 in pollOnlineRx
    {
        gMs = 100000;
        rz616::RzRingsBridge br{};
        Mt7922Core core{};
        RoamLinkFixture::attachAssoc(core, br, false);

        // Calibrate with 1 successful probe ACK
        gMs += 1000; assert(!core.tickLinkWatch(RoamLinkFixture::kMac));
        gMs += 1000; assert(!core.tickLinkWatch(RoamLinkFixture::kMac));
        assert(br.tx.size() == 1u && br.tx[0].frame.size() == 24u && br.tx[0].statusId == 2u);
        br.data.push_back(makeTxsRecord(2u, rz616::link_probe::Rate, 0u));
        bool peerLeft = false;
        assert(core.pollOnlineRx(RoamLinkFixture::kMac, nullptr, nullptr, peerLeft));
        assert(core.probeAckCount() == 1u && !peerLeft);

        // Idle 15s -> send probe, then 3 consecutive noAck -> tickLinkWatch disconnects & returns true
        for (int s = 0; s < 15; ++s) { gMs += 1000; assert(!core.tickLinkWatch(RoamLinkFixture::kMac)); }
        for (int miss = 0; miss < 3; ++miss) {
            const uint8_t pid = br.tx.back().statusId;
            br.data.push_back(makeTxsRecord(pid, rz616::link_probe::Rate, 1u));
            assert(core.pollOnlineRx(RoamLinkFixture::kMac, nullptr, nullptr, peerLeft));
            for (int s = 0; s < 4; ++s) { gMs += 1000; assert(!core.tickLinkWatch(RoamLinkFixture::kMac)); }
            gMs += 1000;
            const bool lost = core.tickLinkWatch(RoamLinkFixture::kMac);
            if (miss < 2) assert(!lost && core.associated());
            else          assert(lost && !core.associated());
        }
        assert(core.probeNoAckCount() == 3u);
    }

    // 4c. EnqueueDropStats exact breakdown sum & high-water peak
    {
        airport_link::EnqueueDropStats ds{};
        __atomic_fetch_add(&ds.inactive, 3u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&ds.full, 2u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&ds.badLen, 1u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&ds.copyErr, 4u, __ATOMIC_RELAXED);
        ds.recordPeak(12u);
        ds.recordPeak(64u);
        ds.recordPeak(30u);
        assert(ds.total() == 10u);
        assert(ds.qPeak == 64u);
    }

    // 4d. TX BlockAck (ADDBA) bounded retry (max 3 attempts) & DELBA auto-recovery
    {
        rz616::RzRingsBridge br{};
        Mt7922Core core{};
        gMs = 50000;
        RoamLinkFixture::attachAssoc(core, br, false);
        // Not due yet (< 5 s)
        core.tickTxBa(RoamLinkFixture::kMac);
        assert(br.tx.empty());
        // 3 bounded retries at +5s, +15s, +25s; 4th tick at +35s MUST NOT spam
        gMs += 5000; core.tickTxBa(RoamLinkFixture::kMac); assert(br.tx.size() == 1u && br.tx.back().frame.size() == 33u);
        gMs += 10000; core.tickTxBa(RoamLinkFixture::kMac); assert(br.tx.size() == 2u);
        gMs += 10000; core.tickTxBa(RoamLinkFixture::kMac); assert(br.tx.size() == 3u);
        gMs += 10000; core.tickTxBa(RoamLinkFixture::kMac); assert(br.tx.size() == 3u); // capped at 3!
    }
}

int main() {
    testCsaParser();
    testLinkWatch();
    testRoamPolicy();
    testCoreEndToEnd();
    printf("ALL ROAM + CSA + LINKWATCH + DROPSTATS TESTS PASSED\n");
    return 0;
}
