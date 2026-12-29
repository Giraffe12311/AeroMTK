// Host unit test for TX backpressure queue & network-switch state recovery in AeroMTK.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <deque>
#include <vector>
#include "OnlineScan.hpp"
#include "hardware/FrameBatch.hpp"
#include "TxBackpressure.hpp"
#include "DataPathRecovery.hpp"

using Packet = std::vector<uint8_t>;
static uint64_t gMs = 0;
static void clock_get_uptime(uint64_t* t) { *t = gMs * 1000000ULL; }
static void absolutetime_to_nanoseconds(uint64_t t, uint64_t* n) { *n = t; }
static void IOSleep(unsigned) {}
static void IOLog(const char*, ...) {}

struct RzRings { static constexpr unsigned TxPayloadBytes = 2048; };
namespace rz616 {
struct KernelStopDelay {};
struct RzMcuControl { static constexpr unsigned FwStateReg = 0; };
namespace dma {
struct KernelDeviceIO {
    unsigned fwState = 0;
    bool readReg(unsigned, uint32_t& out) { out = fwState; return true; }
};
}
struct RzRingsBridge {
    dma::KernelDeviceIO fake;
    std::deque<Packet> data, wa, wm;
    std::vector<Packet> sent;
    bool txFull = false, noisy = false, noisyData = false;
    int failMcuAfter = -1;
    unsigned mcuCalls = 0;
    unsigned frees = 0;
    bool active() { return true; }
    auto& mcu() { return *this; }
    auto& rings() { return *this; }
    auto& io() { return fake; }
    template<typename A, typename B> bool initMacForScan(A&) { return true; }
    bool setUnicastDataRate(unsigned) { return true; }
    bool submit(dma::KernelDeviceIO&, const void* raw, unsigned len, uint8_t = 0, bool = false) {
        if (txFull) return false;
        const auto* p = static_cast<const uint8_t*>(raw);
        sent.emplace_back(p, p + len);
        return true;
    }
    bool ingestTxFreeRecord(dma::KernelDeviceIO&, const void*, unsigned) {
        ++frees;
        txFull = false;
        return true;
    }
    bool submitMcuCommand(dma::KernelDeviceIO&, bool, const void*, unsigned) {
        if (failMcuAfter >= 0 && static_cast<int>(mcuCalls) == failMcuAfter) {
            ++mcuCalls;
            return false;
        }
        ++mcuCalls;
        return true;
    }
    bool pop(std::deque<Packet>& q, uint8_t* p, unsigned cap, uint32_t* n) {
        if (q.empty()) return false;
        assert(q.front().size() <= cap);
        *n = static_cast<uint32_t>(q.front().size());
        memcpy(p, q.front().data(), *n);
        q.pop_front();
        return true;
    }
    bool poll(dma::KernelDeviceIO&, uint8_t* p, unsigned cap, uint32_t* n) {
        if (noisyData && gMs < 50000) {
            ++gMs;
            memset(p, 0, 48);
            p[3] = 2u << 3;
            p[24] = 0x80u; // unrelated beacon frame
            *n = 48;
            return true;
        }
        return pop(data, p, cap, n);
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
        if (noisy && !w && gMs < 5000) {
            ++gMs;
            memset(p, 0, 40);
            *n = 40;
            return true;
        }
        return pop(w ? wa : wm, p, cap, n);
    }
};
} // namespace rz616

#define AIRPORT_SCAN_HOST_TEST 1
#include "Mt7922Core.hpp"

struct OnlineFixture {
    static uint8_t next(Mt7922Core& c) { return c.nextSeq(); }
    static void associateOpen(Mt7922Core& c, uint8_t ch, const uint8_t bssid[6], const char* ssid) {
        c.associated_ = true;
        c.curAp_ = {};
        c.curAp_.ch = ch;
        memcpy(c.curAp_.bssid, bssid, 6);
        c.curAp_.ssidLen = static_cast<uint8_t>(strlen(ssid));
        memcpy(c.curAp_.ssid, ssid, c.curAp_.ssidLen);
        c.curAp_.wpa2 = false;
        c.wpa2_.stage = KWPA2_OFF;
    }
    static void associateWpa2(Mt7922Core& c, uint8_t ch, const uint8_t bssid[6], const char* ssid,
                              const char* pass, const uint8_t local[6]) {
        c.associated_ = true;
        c.curAp_ = {};
        c.curAp_.ch = ch;
        memcpy(c.curAp_.bssid, bssid, 6);
        c.curAp_.ssidLen = static_cast<uint8_t>(strlen(ssid));
        memcpy(c.curAp_.ssid, ssid, c.curAp_.ssidLen);
        c.curAp_.wpa2 = true;
        c.curAp_.protectedBss = true;
        c.curAp_.groupCipher = 4;
        memcpy(c.curStaMac_, local, 6);
        assert(kwpa2_init_ex(&c.wpa2_, c.curAp_.ssid, c.curAp_.ssidLen,
                             reinterpret_cast<const uint8_t*>(pass), strlen(pass), 0,
                             local, bssid, 4, 2, 0) == 0);
        uint8_t tk[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        memcpy(c.wpa2_.tk, tk, 16);
        kwpa2_aes128_expand(tk, &c.wpa2_.tk_rk);
        c.wpa2_.tx_pn = 1;
        c.wpa2_.stage = KWPA2_READY;
    }
    static uint64_t txPn(const Mt7922Core& c) { return c.wpa2_.tx_pn; }
    static bool syncDevMac(Mt7922Core& c, const uint8_t mac[6]) { return c.syncDevInfoMac(mac); }
    static void setDevBssState(Mt7922Core& c, bool dev, bool bss, const uint8_t mac[6]) {
        c.devActive_ = dev; c.bssActive_ = bss; memcpy(c.devMac_, mac, 6);
    }
    static bool waitMgmt(Mt7922Core& c, const uint8_t mac[6], const uint8_t bssid[6], uint8_t fc0, uint32_t ms) {
        return c.waitMgmtReply(mac, bssid, fc0, ms, nullptr);
    }
    static bool runHandshake(Mt7922Core& c, uint32_t ms) { return c.runWpa2Handshake(ms); }
};

static void testRecovery() {
    using namespace airport_recovery;
    Watch w;
    // Trace: associated, same TX/RX/TX_FREE totals, growing retries.
    for (unsigned i = 0; i <= 7; ++i)
        assert(w.stalled(i*1000, true, 3855, 12762, 3911, 220+i*15) == (i == 7));
    for (int kind = 0; kind < 8; ++kind) {
        w = {};
        for (unsigned i = 0; i < 80; ++i) {
            const unsigned drops = kind == 0 ? 0 : kind == 1 ? (i ? 100 : 0) :
                                   kind == 2 ? (i / 4) * 100 : i*20;
            assert(!w.stalled(i*(kind == 3 ? 3000 : 1000), kind != 4,
                              kind == 5 ? i : 0, kind == 6 ? i : 0, kind == 7 ? i : 0, drops));
        }
    }
    w = {};
    for (unsigned i = 0; i < 20; ++i)
        assert(!w.stalled((i%6)*1000, true, 0, 0, 0, i*10));
    Budget b;
    assert(b.take(50) && !b.take(49) && !b.take(60049) && b.take(60050));
    assert(b.take(120050) && !b.take(180050));
    struct Fake {
        unsigned fail, step;
        bool pass() { return ++step != fail; }
        bool stopAndRetire() { return pass(); }
        bool needsCleanup() const { return step >= 4; }
        bool hardwareSafe() { return pass(); }
        bool prepareForNextSession() { return pass(); }
        bool runtimeFailed() { return !pass(); }
    };
    for (unsigned fail = 0; fail <= 6; ++fail) {
        Fake f{fail,0};
        assert(restart(f,[&]{return f.pass();},[&]{return f.pass();}) == (fail == 0));
        assert(f.step == (fail ? fail + (fail >= 4 ? 1 : 0) : 6));
    }
    for (int mode = 0; mode < 4; ++mode) {
        Mt7922Core core;
        rz616::RzRingsBridge rb;
        volatile bool stopping = false;
        core.bind(&rb, &stopping);
        const uint8_t hw[6] = {0x02,1,2,3,4,5};
        Packet reply(54);
        reply[28] = 0xec; reply[29] = 1; reply[36] = 1;
        reply[40] = 7; reply[44] = 6;
        memcpy(reply.data()+48,hw,6);
        if (mode == 1) reply[53] ^= 1;
        rb.wm.push_back(reply);
        rb.fake.fwState = mode == 2 ? 0 : 3;
        rb.noisy = mode == 3;
        gMs = 0;
        assert(core.verifyWarmSession(hw) == (mode == 0));
        if (rb.noisy) assert(gMs == 900);
    }
    Mt7922Core core;
    for (unsigned i = 0; i < 256; ++i) assert(OnlineFixture::next(core) == (i%15)+1);
    gMs = 0;
    puts("DATA_PATH_RECOVERY_TEST_PASS");
}

int main() {
    testRecovery();
    using airport_tx::PendingFrame;
    using airport_tx::Result;

    // 1. PendingFrame state machine: instant retry after TX_FREE, backoff, expiry, exhaustion
    {
        PendingFrame pf{};
        uint8_t raw[64];
        memset(raw, 0xab, sizeof(raw));
        bool ringFull = true;
        auto submit = [&](const uint8_t*, uint32_t) { return !ringFull; };

        assert(pf.flush(100, submit) == Result::Idle);
        assert(pf.submitOrDefer(100, raw, sizeof(raw), submit) == Result::Deferred);
        assert(pf.active() && pf.deferredCount == 1 && pf.recoveredCount == 0);

        // Immediately recovers on same millisecond (attempt 1 gap == 0) once ring clears
        ringFull = false;
        assert(pf.flush(100, submit) == Result::Sent);
        assert(!pf.active() && pf.recoveredCount == 1);

        // Backoff + age expiry (>100 ms)
        ringFull = true;
        assert(pf.submitOrDefer(200, raw, sizeof(raw), submit) == Result::Deferred);
        assert(pf.flush(200, submit) == Result::Deferred); // attempt 1 -> 2 (still same ms)
        assert(pf.flush(200, submit) == Result::Deferred); // attempt 2 gap == 1 ms -> waits
        assert(pf.flush(299, submit) == Result::Deferred); // attempt 2 -> 3
        assert(pf.flush(300, submit) == Result::Dropped);  // >= 100 ms -> expired
        assert(!pf.active() && pf.expiredCount == 1);

        // Clock regression expires safely
        assert(pf.submitOrDefer(500, raw, sizeof(raw), submit) == Result::Deferred);
        assert(pf.flush(499, submit) == Result::Dropped);
        assert(!pf.active() && pf.expiredCount == 2);

        // Attempt budget exhaustion (12 attempts within 100 ms: sum of gaps = 62 ms)
        assert(pf.submitOrDefer(1000, raw, sizeof(raw), submit) == Result::Deferred); // attempts=1
        uint64_t t = 1000;
        Result r = Result::Deferred;
        for (int i = 0; i < 95 && r == Result::Deferred; ++i) {
            r = pf.flush(t, submit);
            t += 1;
        }
        assert(r == Result::Dropped && !pf.active() && pf.exhaustedCount == 1);
    }

    // 2. End-to-end Mt7922Core WPA2 encrypted TX deferral + TX_FREE recovery without bumping PN
    {
        rz616::RzRingsBridge b;
        Mt7922Core c{};
        volatile bool stop = false;
        c.bind(&b, &stop);
        const uint8_t local[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
        const uint8_t bssid[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
        OnlineFixture::associateWpa2(c, 36, bssid, "HotspotA", "passphrase123", local);

        uint8_t eth[64] = {};
        eth[0] = 0xff; eth[1] = 0xff; eth[12] = 0x08; eth[13] = 0x00;
        eth[14] = 0x42;

        gMs = 1000;
        b.txFull = true;
        assert(c.transmitEthernetOrDefer(local, eth, sizeof(eth)) == Result::Deferred);
        assert(c.hasPendingTx() && c.txDeferredCount() == 1 && b.sent.empty());
        const uint64_t pnAfterDefer = OnlineFixture::txPn(c);
        assert(pnAfterDefer == 2); // encrypted once

        // Simulate WA TX_FREE record arriving during pollOnlineRx -> unlocks ring
        b.wa.push_back({0, 0, 0, 6 << 3});
        bool peerLeft = false;
        c.pollOnlineRx(local, nullptr, nullptr, peerLeft);
        assert(!peerLeft && b.frees == 1 && !b.txFull);

        // Retry flushes exact already-encrypted frame without bumping PN again
        assert(c.flushDeferredTx() == Result::Sent);
        assert(!c.hasPendingTx() && c.txRecoveredCount() == 1 && b.sent.size() == 1);
        assert(OnlineFixture::txPn(c) == pnAfterDefer);

        // Next packet sends directly in FIFO order
        eth[14] = 0x43;
        assert(c.transmitEthernetOrDefer(local, eth, sizeof(eth)) == Result::Sent);
        assert(b.sent.size() == 2);

        // Disconnect clears any staged deferred frame cleanly
        b.txFull = true;
        assert(c.transmitEthernetOrDefer(local, eth, sizeof(eth)) == Result::Deferred);
        assert(c.hasPendingTx());
        c.disconnect(local);
        assert(!c.hasPendingTx() && !c.associated());
    }

    // 3. Switch target validation, same-AP reuse, and same-SSID restore rules
    {
        rz616::RzRingsBridge b;
        Mt7922Core c{};
        volatile bool stop = false;
        c.bind(&b, &stop);
        const uint8_t local[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
        const uint8_t bssidA[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
        const uint8_t bssidB[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02};
        OnlineFixture::associateWpa2(c, 36, bssidA, "CorpNet", "secret1234", local);

        Mt7922ScanAp apA = c.currentAp();
        Mt7922ScanAp apOpen{};
        apOpen.ch = 1;
        memcpy(apOpen.bssid, bssidB, 6);
        apOpen.ssidLen = 7;
        memcpy(apOpen.ssid, "OpenNet", 7);

        // canConnect checks security compatibility & passphrase validity
        assert(c.canConnect(apA, reinterpret_cast<const uint8_t*>("secret1234"), 10, 0));
        assert(!c.canConnect(apA, nullptr, 0, 0)); // WPA2 AP without key -> rejected before disconnect!
        assert(!c.canConnect(apA, reinterpret_cast<const uint8_t*>("short"), 5, 0));
        assert(c.canConnect(apOpen, nullptr, 0, 0));
        assert(!c.canConnect(apOpen, reinterpret_cast<const uint8_t*>("secret1234"), 10, 0));

        // isSameAssociation matches only identical AP + PMK + station MAC (Private MAC change forces re-assoc!)
        const uint8_t otherLocal[6] = {0x52, 0x11, 0x22, 0x33, 0x44, 0x99};
        assert(c.isSameAssociation(apA, reinterpret_cast<const uint8_t*>("secret1234"), 10, 0, local));
        assert(!c.isSameAssociation(apA, reinterpret_cast<const uint8_t*>("secret1234"), 10, 0, otherLocal));
        assert(!c.isSameAssociation(apA, reinterpret_cast<const uint8_t*>("wrongpass1"), 10, 0, local));
        assert(!c.isSameAssociation(apOpen, nullptr, 0, 0, local));

        // 4. Submit drop breakdown: expired, exhausted, crypto, invalid
        uint8_t eth[64] = {};
        eth[0] = 0xff; eth[12] = 0x08; eth[13] = 0x00;
        // Invalid (short length < 14)
        assert(c.transmitEthernetOrDefer(local, eth, 10) == Result::Dropped);
        assert(c.txDropSubmitInvalid() == 1);
        // Expired (>100 ms)
        gMs = 5000; b.txFull = true;
        assert(c.transmitEthernetOrDefer(local, eth, sizeof(eth)) == Result::Deferred);
        gMs = 5100;
        assert(c.flushDeferredTx() == Result::Dropped);
        assert(c.txDropSubmitExpired() == 1 && c.txDropSubmitExhausted() == 0);
        // Exhausted (>=12 attempts within 100 ms)
        gMs = 6000;
        assert(c.transmitEthernetOrDefer(local, eth, sizeof(eth)) == Result::Deferred);
        Result er = Result::Deferred;
        for (int i = 0; i < 95 && er == Result::Deferred; ++i) {
            er = c.flushDeferredTx();
            ++gMs;
        }
        assert(er == Result::Dropped && c.txDropSubmitExhausted() == 1);
        b.txFull = false;

        // canRestorePreviousAp: only unpinned, same-SSID, different BSSID, matching security
        const uint8_t sCorp[] = "CorpNet";
        const uint8_t sOther[] = "OtherNet";
        assert(airport_tx::canRestorePreviousAp(true, false, sCorp, 7, sCorp, 7, bssidA, bssidB, true, true, true));
        assert(!airport_tx::canRestorePreviousAp(true, true, sCorp, 7, sCorp, 7, bssidA, bssidB, true, true, true));   // pinned
        assert(!airport_tx::canRestorePreviousAp(true, false, sOther, 8, sCorp, 7, bssidA, bssidB, true, true, true)); // cross-SSID
        assert(!airport_tx::canRestorePreviousAp(true, false, sCorp, 7, sCorp, 7, bssidA, bssidA, true, true, true));  // same BSSID
        assert(!airport_tx::canRestorePreviousAp(true, false, sCorp, 7, sCorp, 7, bssidA, bssidB, true, false, false)); // sec mismatch
    }

    // 5. syncDevInfoMac strict error propagation + waitMgmtReply/runWpa2Handshake monotonic timeouts
    {
        rz616::RzRingsBridge b;
        Mt7922Core c{};
        volatile bool stop = false;
        c.bind(&b, &stop);
        const uint8_t macA[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
        const uint8_t macB[6] = {0x52, 0x11, 0x22, 0x33, 0x44, 0x99};
        const uint8_t bssid[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
        // Inject failure on BSS_INFO(active=0) teardown -> syncDevInfoMac MUST return false
        OnlineFixture::setDevBssState(c, true, true, macA);
        b.failMcuAfter = 0;
        b.mcuCalls = 0;
        assert(!OnlineFixture::syncDevMac(c, macB));
        // Unrelated noisy beacons must NOT stretch waitMgmtReply or runWpa2Handshake past timeoutMs
        b.failMcuAfter = -1;
        b.noisyData = true;
        gMs = 10000;
        assert(!OnlineFixture::waitMgmt(c, macA, bssid, 0xb0u, 1200));
        assert(gMs - 10000 >= 1200 && gMs - 10000 <= 1205);
        gMs = 20000;
        assert(!OnlineFixture::runHandshake(c, 5000));
        assert(gMs - 20000 >= 5000 && gMs - 20000 <= 5020);
        b.noisyData = false;
    }

    // 6. Zero-payload-copy transmitEthernetInPlace matches transmitEthernetOrDefer byte-for-byte
    {
        rz616::RzRingsBridge b;
        Mt7922Core c{};
        volatile bool stop = false;
        c.bind(&b, &stop);
        const uint8_t local[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
        const uint8_t bssid[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
        OnlineFixture::associateOpen(c, 36, bssid, "InPlaceNet");
        uint8_t eth[64] = {};
        eth[0] = 0x10; eth[5] = 0x99;
        eth[12] = 0x08; eth[13] = 0x06;
        for (size_t i = 14; i < sizeof(eth); ++i) eth[i] = static_cast<uint8_t>(i ^ 0x5au);
        assert(c.transmitEthernetOrDefer(local, eth, sizeof(eth)) == Result::Sent);
        uint8_t buf[Mt7922Core::kTxHeadroom + sizeof(eth)] = {};
        memcpy(buf + Mt7922Core::kTxHeadroom, eth, sizeof(eth));
        assert(c.transmitEthernetInPlace(local, buf, sizeof(eth)) == Result::Sent);
        assert(b.sent.size() == 2 && b.sent[0] == b.sent[1]);
    }

    puts("TX_BACKPRESSURE_AND_SWITCH_TEST_PASS");
    return 0;
}
