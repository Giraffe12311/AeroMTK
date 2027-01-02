// Build with a host C++17 compiler. Only the hardware adapter, clock and
// initial association are simulated. The scan command and RX/TX paths are real.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <deque>
#include <vector>
#include "OnlineScan.hpp"
#include "hardware/FrameBatch.hpp"
using Packet = std::vector<uint8_t>;
static uint64_t ms;
static void clock_get_uptime(uint64_t* t) { *t = ms * 1000000; }
static void absolutetime_to_nanoseconds(uint64_t t, uint64_t* n) { *n = t; }
static void IOSleep(unsigned) { assert(false && "online path must not sleep"); }
static void IOLog(const char*, ...) {}
struct RzRings { static constexpr unsigned TxPayloadBytes = 2048; };
namespace rz616 {
struct KernelStopDelay {};
struct RzMcuControl { static constexpr unsigned FwStateReg = 0; };
namespace dma {
struct KernelDeviceIO { bool readReg(unsigned, uint32_t&) { return false; } };
}
struct RzRingsBridge {
    dma::KernelDeviceIO fake;
    std::deque<Packet> data, wa, wm;
    unsigned starts = 0, cancels = 0, sends = 0, frees = 0;
    uint8_t lastStartSeq = 0, lastCancelSeq = 0;
    bool busy = false;
    uint8_t first = 0, count = 0;
    uint32_t coverage = 0;
    Packet directed;
    bool active() { return true; }
    bool failed() const { return false; }
    bool runtimeFailed() const { return false; }
    bool fetched = false;
    uint32_t txMcuWmSubmitted() const { return starts; }
    bool wmFetchedAtLastSubmit(uint32_t ticket) const { assert(ticket == starts); return fetched; }
    auto& mcu() { return *this; }
    auto& rings() { return *this; }
    auto& io() { return fake; }
    template<typename A, typename B> bool initMacForScan(A&) { assert(false); return false; }
    bool setUnicastDataRate(unsigned) { return true; }
    bool submit(dma::KernelDeviceIO&, const void*, unsigned, uint8_t = 0, bool = false, bool = false) { ++sends; return true; }
    bool flushTxDoorbell(dma::KernelDeviceIO&) { return true; }
    bool ingestTxFreeRecord(dma::KernelDeviceIO&, const void*, unsigned) { ++frees; return true; }
    bool submitMcuCommand(dma::KernelDeviceIO&, bool fw, const void* raw, unsigned len) {
        assert(!fw && len >= 64);
        auto p = static_cast<const uint8_t*>(raw);
        if (p[36] == 3) {
            ++starts;
            assert(len == 64 + sizeof(airport_scan::Request));
            airport_scan::Request req;
            memcpy(&req, p + 64, sizeof(req));
            first = 0;
            while (first < airport_scan::kOnlineChannelCount &&
                   req.primary[0].ch != airport_scan::channels[first]) ++first;
            count = airport_scan::burstSize(first);
            assert(count && req.channelsNum == count && !req.extChannelsNum);
            assert(req.ssidsNum == (directed.empty() ? 0u : 1u));
            if (req.ssidsNum) {
                assert(req.ssids[0].len == directed.size());
                assert(!memcmp(req.ssids[0].value, directed.data(), directed.size()));
            }
            assert(req.scanType == 1 && req.probeReqNum == 2);
            if (req.ssidsNum == 0) {
                assert(req.ssidType == 1);
            } else {
                assert(req.ssidType == 4 && req.ssidsNum == 1 && req.ssids[0].len > 0 && req.ssids[0].len <= 32);
            }
            assert(req.scanFunc == 0x20u && !req.bssIdx && req.version == 1);
            assert(!req.channelDwellTime && !req.channelMinDwellTime && !req.timeoutValue);
            assert(req.seqNum > 1 && req.seqNum <= 127 && req.seqNum != lastStartSeq);
            if (!busy) lastStartSeq = req.seqNum;
            for (unsigned i = 0; i < count; ++i) {
                auto ch = req.primary[i];
                assert(ch.ch == airport_scan::channels[first+i] && ch.band == (first < 13 ? 1 : 2));
            }
            if (!busy) coverage |= ((1u << count) - 1u) << first;
        } else {
            assert(p[36] == 0x1b && len == 64 + sizeof(airport_scan::CancelRequest));
            airport_scan::CancelRequest creq{};
            memcpy(&creq, p + 64, sizeof(creq));
            assert(creq.seqNum == lastStartSeq && creq.isExtChannel == 0);
            lastCancelSeq = creq.seqNum;
            ++cancels;
        }
        return !busy;
    }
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
            if (n > rz616::batch::RxLimit) {
                if (count == 0) return false; // mirrors RzRings::pollBatch() on 4079..4096 B frames
                break;
            }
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
}
#define AIRPORT_SCAN_HOST_TEST 1
#include "Mt7922Core.hpp"

struct OnlineFixture {
    static bool waitReply(Mt7922Core& c) { return c.waitEvent(1, 9, 100); }
    static void associate(Mt7922Core& c) {
        c.associated_ = true;
        c.curAp_.ch = 36;
        c.curAp_.bssid[0] = 2;
        c.curAp_.bssid[5] = 1;
        c.aps_[0] = c.curAp_;
        c.apCount_ = 1;
    }
    static void feedRaw(Mt7922Core& c, const Packet& p) {
        c.parseBeaconOrProbe(p.data(), static_cast<uint32_t>(p.size()));
    }
};
static Packet beacon(uint8_t id, uint8_t channel, uint8_t fc0 = 0x80) {
    Packet p(24 + 36);
    p[3] = 2 << 3;
    auto f = p.data() + 24;
    f[0] = fc0;
    f[10] = f[16] = 2;
    f[15] = f[21] = id;
    p.insert(p.end(), {0, 1, 'a', 3, 1, channel});
    return p;
}
static Packet data(uint8_t n) {
    Packet p(24 + 24 + 9);
    p[3] = 2 << 3;
    auto f = p.data() + 24;
    f[0] = 8; f[1] = 2; f[4] = f[10] = 2; f[15] = 1;
    f[24] = f[25] = 0xaa; f[26] = 3; f[30] = 8; f[32] = n;
    return p;
}
static Packet scanDoneEvent(uint8_t seq, uint8_t chans) {
    Packet p(44, 0);
    p[3] = 4 << 3; // MCU event pkt kind
    p[26] = 0x00; p[27] = 0xe0;
    p[28] = 0x0d; // MCU_EVENT_SCAN_DONE
    p[36] = seq;
    p[40] = chans;
    return p;
}
int main() {
    using namespace airport_scan;
    Ticket t;
    t.request(); t.request();
    auto first = t.take();
    assert(first && !t.take());
    t.request(); assert(!t.take() && t.abort() && !t.abort());
    t.request(); auto second = t.take();
    assert(!t.finish(first) && t.finish(second) && !t.finish(second));
    t.serial = UINT32_MAX; t.request(); assert(t.take() == 1);

    // Menu coalescing must preserve the original deadline, including
    // after an abort, a fresh ticket, and a stalled worker.
    Ticket queued;
    queued.request();
    const auto waitingId = queued.take(1000, true);
    assert(queued.deferTx(waitingId, 1000));
    for (unsigned age = 1; age < 100; ++age) {
        queued.request();
        const auto id = queued.take(1000 + age, true);
        if (age % 5u) { assert(!id); continue; }
        assert(id == waitingId && queued.deferTx(id, 1000 + age));
    }
    assert(queued.take(1100,true) == waitingId && queued.expired(1100));
    assert(!queued.deferTx(waitingId, 1100) && queued.finish(waitingId));
    queued.request();
    const auto aborted = queued.take(2000,true);
    assert(queued.deferTx(aborted,2000) && queued.abort());
    queued.request();
    const auto fresh = queued.take(2001,true);
    assert(fresh && fresh != aborted && !queued.waiting && !queued.deferTx(aborted,2001));
    assert(queued.deferTx(fresh,2001) && queued.take(1999,true) == fresh && queued.expired(1999));
    assert(queued.finish(fresh));
    queued.request();
    const auto offline = queued.take(3000,true);
    assert(queued.deferTx(offline,3000) && queued.take(3001,false) == offline);
    assert(queued.finish(offline));
    puts("PASS busy menu wait cap, coalescing, stale requeue, abort and link change");

    const uint8_t ssid[] = {'a', 'b'};
    Request r; r.fill(1, false, ssid, 2);
    assert(r.scanType == 1 && r.probeReqNum == 2 && r.ssidType == 4 && r.ssidTypeExt == 0 && r.scanFunc == kScanFuncSplitScan);
    assert(r.ssidsNum == 1 && r.ssids[0].len == 2 && !memcmp(r.ssids[0].value, ssid, 2));
    assert(r.channelDwellTime == 85 && r.channelMinDwellTime == 40 && r.timeoutValue == 0);

    // Online directed split-scan also carries target SSID (BIT(2) = specified + wildcard)
    Request ro; ro.fill(2, true, ssid, 2);
    assert(ro.ssidType == 4 && ro.ssidsNum == 1 && ro.ssids[0].len == 2 && !memcmp(ro.ssids[0].value, ssid, 2));
    assert(!ro.channelDwellTime && !ro.channelMinDwellTime && !ro.timeoutValue);
    assert(r.channelsNum == 32 && r.extChannelsNum == 6 && r.extChannels[5].ch == 144);
    assert(ro.channelsNum == kBurst && !ro.extChannelsNum && ro.scanFunc == kScanFuncSplitScan);
    Load load{};
    assert(!load.sample(1, UINT32_MAX - 50u));
    assert(load.sample(101, 49u) && load.sample(150, 50u));
    assert(!load.sample(201, 52u) && !load.sample(10, 30u));
    // All-zero hidden SSID placeholder is treated as wildcard-only
    const uint8_t zeros[6] = {};
    assert(isHiddenSsid(zeros, sizeof(zeros)) && isHiddenSsid(nullptr, 0) && !isHiddenSsid(ssid, 2));
    Request rz; rz.fill(3, true, zeros, sizeof(zeros));
    assert(rz.ssidType == 1 && rz.ssidsNum == 0);

    rz616::RzRingsBridge b;
    Mt7922Core c{};
    volatile bool stop = false;
    c.bind(&b, &stop);
    assert(!c.beginOnlineScan(false));
    uint8_t local[6] = {2};
    assert(!c.runHardwareScan(local, [] { return false; }));
    OnlineFixture::associate(c);
    uint8_t mac[6] = {2}, eth[16] = {};
    bool left = false;
    Packet received;
    auto pump = [&] {
        c.pollOnlineRx(mac, [](void* ctx, const uint8_t* p, uint32_t len) {
            assert(len == 15);
            static_cast<Packet*>(ctx)->push_back(p[14]);
        }, &received, left);
        assert(!left);
    };
    assert(!c.runHardwareScan(mac, [] { return true; }));

    // Passive home-channel observation only when not sweeping
    b.data.push_back(beacon(2, 36));
    b.wa.push_back(beacon(3, 44));
    pump();
    assert(c.apCount() == 2 && c.ap(1).ch == 36);
    assert(!c.beginOnlineScan(true) && !b.starts);

    // 1. Interleave the active scan with normal traffic and mismatched events.
    b.data.push_back(data(1));
    b.wa.push_back({0, 0, 0, 6 << 3});
    b.wa.push_back(data(2));
    assert(c.beginOnlineScan(false) && !c.beginOnlineScan(false));
    assert(b.data.size() == 1 && b.wa.size() == 2);
    auto bad = beacon(4, 44); bad.insert(bad.end(), {61, 1, 36});
    b.data.push_back(bad);
    bad = beacon(5, 44); bad.pop_back(); b.data.push_back(bad);
    b.data.push_back(beacon(6, 250));
    b.data.push_back(beacon(1, 149));
    b.data.push_back(beacon(2, 44, 0x50)); // ProbeResp on ch 44
    b.wa.push_back(beacon(3, 149, 0x50));  // ProbeResp on ch 149 (phone hotspot band!)
    // Stale seq MCU_EVENT_SCAN_DONE must be ignored
    b.wm.push_back(scanDoneEvent(static_cast<uint8_t>(b.lastStartSeq + 1), 10));
    pump();
    assert(c.apCount() == 3 && c.ap(0).ch == 36 && c.ap(1).ch == 44 && c.ap(2).ch == 149);
    assert(c.transmitEthernet(mac, eth, sizeof(eth)) && b.sends == 1);
    assert(b.frees == 1 && c.txFreeConsumed() == 1 && received == Packet({1, 2}));
    assert(!c.advanceOnlineScan(false) && b.cancels == 0);

    assert(c.lastScanMismatches() == 1);
    // Inject one completion per command; each subsequent command must wait at
    // home, keep the original target, and use its own sequence.
    auto complete = [&](bool loaded, unsigned waitMs = 0) {
        b.coverage = ((1u << b.count) - 1u) << b.first;
        const auto gap = loaded ? Window::kBusyHomeMs : Window::kHomeMs;
        for (unsigned i = 0; i < 8; ++i) {
            const auto prev = b.lastStartSeq;
            if (i) {
                ms += gap - 1;
                assert(!c.advanceOnlineScan(false, loaded) && b.lastStartSeq == prev);
                ++ms;
                assert(!c.advanceOnlineScan(false, loaded) && b.lastStartSeq != prev);
            }
            ms += 60;
            Packet evt = scanDoneEvent(b.lastStartSeq | 0x80u, b.count);
            if (i == 1 || i == 2) {
                evt[3] = static_cast<uint8_t>((i == 1 ? 7u : 2u) << 3);
                evt[24] = static_cast<uint8_t>(evt.size() - 24);
                b.wa.push_back(evt);
            } else if (i == 3) {
                b.data.push_back(evt);
            } else if (i == 4 || i == 5) {
                auto& q = i == 4 ? b.wm : b.wa;
                // A length-consistent kind-4 WA completion can be interleaved
                // with a reply even without the optional 0xe000 marker.
                if (i == 5 && loaded) {
                    evt[27] = 0;
                    evt[24] = static_cast<uint8_t>(evt.size() - 24);
                }
                q.push_back(evt);
                Packet reply(40, 0); reply[28] = 1; reply[29] = 9;
                q.push_back(reply);
                assert(OnlineFixture::waitReply(c));
                assert(((c.lastScanDoneEvt() >> 8) & 127u) == b.lastStartSeq);
            } else {
                b.wm.push_back(evt);
            }
            pump();
            assert(c.advanceOnlineScan(false, loaded) == (i == 7));
        }
        assert(!c.onlineActive() && b.coverage == ((1u << 22) - 1u) && c.lastScanCompletedChannels() == 22);
        assert(c.lastScanBatches() == 8);
        assert(c.lastScanDurationMs() == waitMs + 8 * 60 + 7 * gap);
    };
    complete(false);
    assert(c.lastScanRxFrames() == 2 && !b.cancels && c.onlineScanDoneCount() == 1);
    ms = 7999; assert(!c.beginOnlineScan(false));
    // Caller storage can change before the next batch.
    uint8_t hiddenSsid[] = {'H', 'i', 'd', 'd', 'e', 'n'};
    b.directed.assign(hiddenSsid, hiddenSsid + sizeof(hiddenSsid));
    const uint64_t dirStart = ms;
    assert(c.beginOnlineScan(false, hiddenSsid, sizeof(hiddenSsid), true));
    memset(hiddenSsid, 0, sizeof(hiddenSsid));
    complete(true);
    b.directed.clear();
    assert(c.onlineScanDoneCount() == 2 && !c.onlineScanTimeoutCount());
    // Normal scan right after directed scan respects cooldown again

    ms = dirStart + 7999; assert(!c.beginOnlineScan(false));
    ms = dirStart + 8000; b.busy = true; assert(c.beginOnlineScan(false));
    const auto refused = b.starts;
    assert(!c.lastScanBatches());
    b.wa.push_back(scanDoneEvent(b.lastStartSeq, b.count));
    pump();
    assert(!c.lastScanBatches() && !c.lastScanMismatches());
    ms += 24; assert(!c.advanceOnlineScan(false) && b.starts == refused);
    b.busy = false; ++ms;
    assert(!c.advanceOnlineScan(false) && c.lastScanBatches() == 1 && b.starts == refused + 1);
    assert(c.scanSubmitRetries() == 1 && !c.scanSubmitTimeouts());
    complete(false,25);
    assert(!c.beginOnlineScan(false));
    ms = dirStart + 16000; assert(c.beginOnlineScan(false));
    ms += Window::kCollectTimeoutMs - 1; assert(!c.advanceOnlineScan(false) && b.cancels == 0);
    b.data.push_back(data(3)); b.wa.push_back(data(4));
    ms += 1; assert(!c.advanceOnlineScan(false) && b.cancels == 1 && b.lastCancelSeq == b.lastStartSeq);
    pump(); assert(received == Packet({1, 2, 3, 4}));
    ms += Window::kSettleMs - 1; assert(!c.advanceOnlineScan(false));
    ms += 1; assert(c.advanceOnlineScan(false) && !c.onlineActive());
    assert(c.onlineScanDoneCount() == 3 && c.onlineScanCancelCount() == 0 && c.onlineScanTimeoutCount() == 1);

    const auto failedGroup = b.first;
    // 3. Abort with busy MCU retry + abort=false during settle MUST count as cancel (NOT timeout!)
    ms += 8000; assert(c.beginOnlineScan(false));
    assert(b.first != failedGroup && b.first == 13); // timeout rotates to 5 GHz
    b.busy = true; assert(!c.advanceOnlineScan(true) && b.cancels == 2);
    ms += 24; assert(!c.advanceOnlineScan(false) && b.cancels == 2);
    b.busy = false; ++ms; assert(!c.advanceOnlineScan(false) && b.cancels == 3);
    ms += Window::kSettleMs; assert(c.advanceOnlineScan(false));
    assert(c.onlineScanDoneCount() == 3 && c.onlineScanCancelCount() == 1 && c.onlineScanTimeoutCount() == 1);

    // 3b. MCU_EVENT_SCAN_DONE arriving during cancel settle captures partial channels and STILL counts as cancel
    ms += 8000; assert(c.beginOnlineScan(false));
    assert(!c.advanceOnlineScan(true) && b.cancels == 4);
    b.wm.push_back(scanDoneEvent(b.lastStartSeq, 2));
    pump();
    assert(c.advanceOnlineScan(false) && !c.onlineActive());
    assert(c.lastScanCompletedChannels() == 2);
    assert(c.onlineScanDoneCount() == 3 && c.onlineScanCancelCount() == 2 && c.onlineScanTimeoutCount() == 1);

    // 3c. Hard timeout after explicit abort while MCU stays busy STILL counts as cancel (NOT timeout)
    ms += 8000; assert(c.beginOnlineScan(false));
    b.busy = true; assert(!c.advanceOnlineScan(true));
    ms += Window::kHardTimeoutMs; assert(c.advanceOnlineScan(false) && !c.onlineActive());
    b.busy = false;
    assert(c.onlineScanDoneCount() == 3 && c.onlineScanCancelCount() == 3 && c.onlineScanTimeoutCount() == 1);

    // 4. Neighbor expiry (600 s) & eviction when table reaches 64 entries
    ms = 599999; c.expireNeighbors(); assert(c.apCount() == 3);
    ms = 600000; c.expireNeighbors(); assert(c.apCount() == 1 && c.ap(0).bssid[5] == 1);
    for (unsigned i = 2; i <= 65; ++i) b.data.push_back(beacon(i, 36));
    pump(); assert(c.apCount() == 64 && c.ap(63).bssid[5] == 64);
    ms += 16000; b.wa.push_back(beacon(80, 36)); pump();
    assert(c.apCount() == 64 && c.ap(0).bssid[5] == 1 && c.ap(1).bssid[5] == 80);

    // 5. Hidden-SSID preservation: ProbeResp populates SSID, subsequent empty/zero Beacon keeps it
    {
        Packet pr(24 + 36);
        pr[3] = 2 << 3;
        auto* f = pr.data() + 24;
        f[0] = 0x50; f[10] = f[16] = 2; f[15] = f[21] = 80;
        pr.insert(pr.end(), {0, 4, 'S', 'e', 'c', 'r', 3, 1, 36});
        b.data.push_back(pr);
        pump();
        assert(c.ap(1).ssidLen == 4 && memcmp(c.ap(1).ssid, "Secr", 4) == 0);
        // Empty-SSID beacon directly parsed must NOT wipe "Secr"
        Packet hb(24 + 36);
        hb[3] = 2 << 3;
        f = hb.data() + 24;
        f[0] = 0x80; f[10] = f[16] = 2; f[15] = f[21] = 80;
        hb.insert(hb.end(), {0, 4, 0, 0, 0, 0, 3, 1, 36});
        OnlineFixture::feedRaw(c, hb);
        assert(c.ap(1).ssidLen == 4 && memcmp(c.ap(1).ssid, "Secr", 4) == 0);
    }

    // 6. Per-(isMcast, tid) RX duplicate sequence tracking
    {
        auto qosData = [](uint8_t payloadByte, uint16_t seqCtrl, uint8_t tid, bool retry, bool mcast) {
            Packet p(24 + 26 + 9, 0);
            p[3] = 2 << 3;
            auto* f = p.data() + 24;
            f[0] = 0x88; // QoS Data
            f[1] = static_cast<uint8_t>(0x02u | (retry ? 0x08u : 0x00u));
            f[4] = mcast ? 0xffu : 0x02u;
            f[10] = 2; f[15] = 1; // BSSID = curAp_
            f[22] = static_cast<uint8_t>(seqCtrl & 0xffu);
            f[23] = static_cast<uint8_t>(seqCtrl >> 8);
            f[24] = static_cast<uint8_t>(tid & 0x0fu);
            f[26] = 0xaa; f[27] = 0xaa; f[28] = 0x03; f[32] = 0x08; f[34] = payloadByte;
            return p;
        };
        received.clear();
        // Same seqCtrl (0x0100) across TID=0, TID=5 (retry=1), and mcast (retry=1) MUST all be delivered;
        // a true duplicate on TID=0 (retry=1, seq=0x0100) MUST be dropped!
        b.data.push_back(qosData(0x11, 0x0100, 0, false, false));
        b.data.push_back(qosData(0x22, 0x0100, 5, true,  false));
        b.data.push_back(qosData(0x33, 0x0100, 0, true,  true));
        b.data.push_back(qosData(0x44, 0x0100, 0, true,  false)); // true dup on ucast TID=0 -> dropped
        b.data.push_back(qosData(0x55, 0x0100, 0, true,  true));  // true dup on mcast -> dropped
        b.data.push_back(qosData(0x66, 0x0110, 0, true,  false)); // new seq on ucast TID=0 -> delivered
        pump();
        assert(received == Packet({0x11, 0x22, 0x33, 0x66}));
    }

    // 7. Direct RX must accept a full single-descriptor 4096 B frame
    //    instead of permanently wedging Data RX.
    {
        received.clear();
        Packet big(4096, 0);
        big[3] = 2 << 3;
        auto* f = big.data() + 24;
        f[0] = 0x80; f[10] = f[16] = 2; f[15] = f[21] = 88;
        f[36] = 0; f[37] = 3; f[38] = 'B'; f[39] = 'i'; f[40] = 'g';
        f[41] = 3; f[42] = 1; f[43] = 36;
        b.data.push_back(big);
        b.data.push_back(data(0x7a));
        pump();
        assert(c.rxOversizeRecovered() == 1u);
        assert(received == Packet({0x7a}));
    }

    // Partial, zero, stale and truncated events cannot report success.
    ms += 10000;
    assert(c.beginOnlineScan(false));
    auto seq = b.lastStartSeq;
    b.wm.push_back(scanDoneEvent(0, b.count));
    b.wm.push_back(scanDoneEvent(seq, 0));
    b.wa.push_back(scanDoneEvent(seq, 22));
    auto shortEvent = scanDoneEvent(seq, b.count); shortEvent.resize(41);
    b.wm.push_back(shortEvent);
    pump();
    assert(c.lastScanInvalidCounts() == 2 && c.lastScanMismatches() == 1);
    assert(!c.advanceOnlineScan(false) && c.lastScanBatches() == 1);
    b.wm.push_back(scanDoneEvent(seq, b.count));
    Packet absence(40, 0); absence[28] = 0x11;
    b.wm.push_back(absence); pump();
    assert((c.lastScanDoneEvt() >> 16 & 255u) == 13 && (c.lastScanEvtDiag() >> 16 & 255u) == 17);
    assert(!c.advanceOnlineScan(false));
    unsigned cancels = b.cancels;
    ms += Window::kHomeMs;
    b.busy = true; assert(!c.advanceOnlineScan(false));
    b.busy = false; ms += 25; assert(!c.advanceOnlineScan(false));
    b.wa.push_back(scanDoneEvent(seq, b.count)); pump();
    assert(c.lastScanMismatches() == 2 && c.lastScanBatches() == 2);
    b.wa.push_back(scanDoneEvent(b.lastStartSeq, b.count)); pump();
    assert(!c.advanceOnlineScan(false));
    assert(c.advanceOnlineScan(true) && b.cancels == cancels);
    assert(c.lastScanCompletedChannels() == 6 && c.onlineScanCancelCount() == 4);
    // A busy MCU between commands must not hang the system scan ticket or
    // cancel the group that has already returned home.
    ms += 8000;
    assert(c.beginOnlineScan(false));
    const auto sweepStart = ms;
    b.wm.push_back(scanDoneEvent(b.lastStartSeq, b.count)); pump();
    assert(!c.advanceOnlineScan(false));
    b.busy = true;
    ms += Window::kHomeMs;
    assert(!c.advanceOnlineScan(false));
    assert(ms == sweepStart + Window::kHomeMs);
    const auto waitStart = ms;
    ms += 149;
    assert(!c.advanceOnlineScan(false));
    ms = waitStart + 150;
    assert(c.advanceOnlineScan(false) && !c.onlineActive() && b.cancels == cancels);
    assert(c.onlineScanTimeoutCount() == 2 && c.lastScanCompletedChannels() == 3);
    b.busy = false;
    // Repeated sweeps wrap the 7-bit sequence space without using 0 or 1.
    const auto passed = c.onlineScanDoneCount();
    for (unsigned round = 0; round < 18; ++round) {
        ms += 8000;
        assert(c.beginOnlineScan(false));
        complete(false);
    }
    assert(c.onlineScanDoneCount() == passed + 18);
    ms += 8000;
    assert(c.beginOnlineScan(false));
    ms += Window::kHardTimeoutMs;
    assert(c.advanceOnlineScan(false) && b.cancels == cancels + 1);
    assert(c.onlineScanTimeoutCount() == 3 && !c.lastScanCompletedChannels());
    // A completion after cancellation cannot turn the previous timeout into success.
    ms += 8000;
    assert(c.beginOnlineScan(false));
    const auto doneBefore = c.onlineScanDoneCount();
    ms += Window::kCollectTimeoutMs;
    assert(!c.advanceOnlineScan(false));
    b.wa.push_back(scanDoneEvent(b.lastStartSeq, b.count)); pump();
    assert(c.advanceOnlineScan(false) && c.onlineScanTimeoutCount() == 4);
    assert(c.onlineScanDoneCount() == doneBefore);

    assert(c.scanShortEvents() == 1 && c.scanAbsenceEvents() >= 1);
    const auto idle = c.scanIdleEvents();
    b.wa.push_back(scanDoneEvent(b.lastStartSeq, b.count)); pump();
    assert(c.scanIdleEvents() == idle + 1 && c.onlineScanDoneCount() == doneBefore);
    ms += 8000;
    assert(c.beginOnlineScan(false));
    ms += Window::kCollectTimeoutMs - 1;
    assert(!c.scanNeedsFinalPoll());
    ++ms;
    b.wa.push_back(scanDoneEvent(b.lastStartSeq, b.count));
    assert(c.scanNeedsFinalPoll());
    const auto oldCancels = b.cancels;
    pump();
    assert(!c.scanNeedsFinalPoll() && !c.advanceOnlineScan(false));
    assert(b.cancels == oldCancels && c.lastScanCompletedChannels() == b.count);
    assert(c.advanceOnlineScan(true));
    ms += 8000;
    assert(c.beginOnlineScan(false));
    ms += Window::kHardTimeoutMs;
    assert(!c.scanNeedsFinalPoll() && c.advanceOnlineScan(false));
    // Late WA control traffic must not cancel a valid completion prematurely.
    ms += 8000;
    assert(c.beginOnlineScan(false));
    const auto before = b.cancels;
    Packet notice(40,0);
    notice[3] = 4u << 3; notice[27] = 0xe0; notice[28] = 0x11;
    ms += 850;
    notice[36] = 1; b.wa.push_back(notice); pump();
    assert(c.scanBatchBudgetMs() == 900);
    notice[36] = 0; b.wa.push_back(notice); pump();
    assert(c.scanBatchBudgetMs() == 1150);
    ms += 100;
    b.wa.push_back(notice); pump();
    assert(c.scanBatchBudgetMs() == 1150 && !c.scanNeedsFinalPoll());
    assert(!c.advanceOnlineScan(false) && b.cancels == before);
    auto framed = scanDoneEvent(b.lastStartSeq,b.count);
    framed[3] = 0;
    b.wa.push_back(framed); pump(); // inconsistent MCU length
    const auto previousDone = c.lastScanDoneEvt();
    assert(!previousDone);
    framed[24] = static_cast<uint8_t>(framed.size() - 24);
    b.wa.push_back(framed); pump();
    assert(c.lastScanDoneEvt() && !c.advanceOnlineScan(false));
    ms += Window::kHomeMs;
    assert(!c.advanceOnlineScan(false) && c.scanBatchBudgetMs() == 900);
    ms += 899;
    b.wa.push_back(notice); pump();
    assert(c.scanBatchBudgetMs() == 1199);
    ms += 300;
    assert(c.scanNeedsFinalPoll() && !c.advanceOnlineScan(false));
    assert(b.cancels == before + 1);
    ms += Window::kSettleMs;
    assert(c.advanceOnlineScan(false) && c.onlineScanDoneCount() == doneBefore);
    ms += 8000;
    assert(c.beginOnlineScan(false));
    ms += 850;
    b.wa.push_back(notice); pump();
    assert(!c.advanceOnlineScan(true) && b.cancels == before + 2);
    ms += Window::kSettleMs;
    assert(c.advanceOnlineScan(false));
    // A completion may be queued behind more than the normal two RX batches.
    ms += 8000;
    assert(c.beginOnlineScan(false));
    const auto beforeTail = b.cancels;
    for (unsigned i = 0; i < 255; ++i) b.data.push_back(Packet(4, 0));
    b.data.push_back(scanDoneEvent(b.lastStartSeq, b.count));
    b.data.push_back(Packet(4, 0)); // New arrival beyond one ring traversal
    ms += Window::kCollectTimeoutMs;
    assert(c.scanNeedsFinalPoll());
    pump();
    assert(c.lastScanDoneEvt() && b.data.size() == 1);
    assert(!c.advanceOnlineScan(false) && b.cancels == beforeTail);
    assert(c.advanceOnlineScan(true));
    pump();
    assert(b.data.empty());
    const auto deadlineBase = c.scanDeadlineHits();
    assert(deadlineBase >= 2 && c.scanTxLimit() == 128);
    for (unsigned slot = 0; slot < 256; ++slot) {
        ms += 8000;
        assert(c.beginOnlineScan(false) && c.scanTxLimit() == 32);
        for (unsigned i = 0; i < slot; ++i) b.data.push_back(Packet(4,0));
        b.data.push_back(scanDoneEvent(b.lastStartSeq, b.count));
        ms += Window::kCollectTimeoutMs;
        pump();
        assert(b.data.empty() && c.scanDeadlineHits() == deadlineBase + slot + 1);
        assert(c.scanTxLimit() == 128 && !c.advanceOnlineScan(false));
        assert(c.advanceOnlineScan(true));
    }
    // Under contention, bound WA work by descriptors, including TX_FREE.
    ms += 8000;
    assert(c.beginOnlineScan(false));
    const auto freesBefore = b.frees;
    for (int i = 0; i < 70; ++i) {
        b.wa.push_back({0,0,0,6 << 3});
        b.wa.push_back(notice);
    }
    b.wa.push_back(scanDoneEvent(b.lastStartSeq,b.count));
    assert(c.pollWaOnline(mac, nullptr, nullptr, left));
    assert(!left && b.frees == freesBefore + 32 && b.wa.size() == 77);
    pump(); pump();
    assert(b.wa.empty() && b.frees == freesBefore + 70 && c.lastScanDoneEvt());
    assert(!c.advanceOnlineScan(false) && c.advanceOnlineScan(true));
    // A stale completion in the last slot must still time out.
    ms += 8000;
    assert(c.beginOnlineScan(false));
    const auto hits = c.scanDeadlineHits();
    for (unsigned i = 0; i < 255; ++i) b.data.push_back(Packet(4,0));
    b.data.push_back(scanDoneEvent(0,b.count));
    ms += Window::kCollectTimeoutMs;
    pump();
    assert(!c.advanceOnlineScan(false) && c.lastScanMismatches() == 1);
    ms += Window::kSettleMs;
    assert(c.advanceOnlineScan(false) && c.scanDeadlineHits() == hits);
    puts("PASS 256 deadline slots, mixed WA traffic, stale completion rejection");
    // No cancel may be sent for a request still waiting for a command slot.
    ms += 8000;
    b.busy = true;
    const auto cancelBase = b.cancels;
    const auto timeoutBase = c.scanSubmitTimeouts();
    assert(c.beginOnlineScan(false));
    assert(c.advanceOnlineScan(true) && b.cancels == cancelBase);
    ms += 8000;
    assert(c.beginOnlineScan(false));
    const auto tries = b.starts;
    for (int i=1; i<150; ++i) { ++ms; assert(!c.advanceOnlineScan(false)); }
    ++ms;
    assert(c.advanceOnlineScan(false) && b.starts == tries + 5 && b.cancels == cancelBase);
    assert(!c.lastScanBatches() && c.scanSubmitTimeouts() == timeoutBase + 1);
    b.busy = false;
    ms += 8000;
    assert(c.beginOnlineScan(false));
    // A real BSS 0 absence bounds bursts without suspending data delivery.
    notice[37] = 1; notice[36] = 1; b.wa.push_back(notice); pump();
    assert(c.scanTxLimit() == 32);
    notice[36] = 0; notice[37] = 2; b.wa.push_back(notice); pump();
    assert(c.scanTxLimit() == 32);
    notice[37] = 1; b.wa.push_back(notice); pump();
    assert(c.scanTxLimit() == 8 && c.scanAwayNotices() == 1);
    ms += 23;
    b.wa.push_back(notice); pump();
    assert(c.scanTxLimit() == 8 && c.scanAwayNotices() == 1);
    ++ms;
    assert(c.scanTxLimit() == 32);
    notice[37] = 0; b.wa.push_back(notice); pump();
    notice[37] = 1; b.wa.push_back(notice); pump();
    assert(c.scanTxLimit() == 8);
    notice[37] = 0; b.wa.push_back(notice); pump();
    assert(c.scanTxLimit() == 32 && c.scanReturnNotices() == 2);
    assert(!c.advanceOnlineScan(true) && c.scanTxLimit() == 128);
    ms += Window::kSettleMs;
    assert(c.advanceOnlineScan(false));
    puts("PASS bounded scan submit retry, no phantom cancel, BSS away and return pacing");
    // Worker crossed the collection deadline after its earlier RX check.
    ms += 8000;
    assert(c.beginOnlineScan(false));
    const auto raceCancels = b.cancels;
    ms += 899;
    const auto checkedAt = ms;
    assert(!c.scanNeedsFinalPoll());
    b.wa.push_back(scanDoneEvent(b.lastStartSeq,b.count));
    ++ms;
    assert(!c.advanceScanAfterCheck(checkedAt,false) && b.cancels == raceCancels);
    assert(c.scanNeedsFinalPoll());
    pump();
    assert(!c.advanceScanAfterCheck(ms,false) && b.cancels == raceCancels);
    assert(c.advanceOnlineScan(true));
    ms += 8000;
    assert(c.beginOnlineScan(false));
    const auto startAt = ms;
    ms += Window::kHardTimeoutMs;
    assert(c.advanceScanAfterCheck(startAt,false) && b.cancels == raceCancels + 1);
    puts("PASS collection cutoff race and hard deadline");
    // Before-filter evidence must remain distinct from matching completions.
    ms += 8000;
    assert(c.beginOnlineScan(false));
    const auto& trace = c.scanTrace();
    assert(!trace.wm && !trace.wa && !trace.data && !trace.done && !trace.accepted);
    auto raw = scanDoneEvent(b.lastStartSeq,b.count);
    raw[27] = 0;
    raw[24] = 19; // actual size minus descriptor is 20
    ms += 3;
    b.wa.push_back(raw);
    pump();
    assert(trace.wa == 1 && trace.candidates == 1 && !trace.routed && !trace.accepted);
    assert(trace.doneMs == 3 && (trace.done >> 24) == 2 && (trace.done & 4095) == 44);
    raw[24] = 20;
    raw[36] = 0;
    b.data.push_back(raw);
    pump();
    assert(trace.data == 1 && trace.routed == 1 && !trace.accepted && c.lastScanMismatches() == 1);
    raw[36] = b.lastStartSeq;
    ms += 9;
    b.data.push_back(raw);
    pump();
    assert(trace.candidates == 3 && trace.routed == 2 && trace.accepted == 1);
    assert(trace.doneMs == 12 && (trace.done >> 24) == 3 && ((trace.done >> 19) & 31) == 4);
    const auto saved = trace.done;
    ms += 1;
    b.wm.push_back(notice);
    pump();
    assert(trace.wm == 1 && trace.lastMs == 13 && trace.done == saved && trace.doneMs == 12);
    assert(!c.advanceOnlineScan(false) && c.advanceOnlineScan(true));
    b.wa.push_back(raw);
    pump();
    assert(trace.candidates == 3 && trace.wa == 1);
    ms += 8000;
    assert(c.beginOnlineScan(false));
    assert(!trace.done && !trace.last && !trace.data && !trace.candidates);
    for (unsigned size=4; size<42; ++size) {
        Packet cut = raw; cut.resize(size);
        b.wa.push_back(cut);
    }
    pump();
    assert(!trace.accepted && !trace.routed && trace.wa == 38);
    assert(!c.advanceOnlineScan(true));
    ms += Window::kSettleMs;
    assert(c.advanceOnlineScan(false));
    puts("PASS interleaved WA completion, raw ring counters, timing, truncation, sweep reset");
    // Mixed WA records must not be lost while waiting for a command.
    ms += 8000;
    assert(c.beginOnlineScan(false));
    Packet bss(40, 0);
    bss[3] = 1u << 3; bss[24] = 16; bss[28] = 0x11; bss[37] = 1;
    ms += 810;
    auto malformed = bss;
    malformed[24] = 17;
    b.wa.push_back(malformed); pump();
    assert(c.scanBatchBudgetMs() == 900 && c.scanTxLimit() == 32);
    b.wa.push_back(bss); pump();
    assert((c.lastScanEvtDiag() >> 16) == 0x211u);
    assert((trace.last >> 24) == 2 && ((trace.last >> 12) & 63) == 0x11);
    assert(c.scanBatchBudgetMs() == 1110 && c.scanTxLimit() == 8);
    Packet fallback = scanDoneEvent(b.lastStartSeq,b.count);
    fallback[3] = 1u << 3; fallback[27] = 0; fallback[24] = 19;
    b.wa.push_back(fallback); pump();
    assert(!trace.routed && !trace.accepted);
    fallback[24] = 20;
    b.data.push_back(fallback);
    for (unsigned k : {0u,2u,7u,8u}) {
        auto frame = fallback; frame[3] = k << 3;
        if (k == 7) frame[2] = 1; // RX_EVENT carrying a normal MCU frame
        b.wa.push_back(frame);
    }
    pump();
    assert(!trace.routed && !trace.accepted);
    const auto returnsBefore = c.scanReturnNotices();
    bss[37] = 0;
    b.wa.push_back(bss);
    b.wa.push_back(fallback);
    Packet reply(40, 0); reply[28] = 1; reply[29] = 9;
    b.wa.push_back(reply);
    assert(OnlineFixture::waitReply(c));
    assert(trace.routed == 1 && trace.accepted == 1 && trace.done == trace.last);
    assert(c.scanTxLimit() != 8 && c.scanReturnNotices() == returnsBefore + 1);
    assert(!c.advanceOnlineScan(false) && c.advanceOnlineScan(true));
    puts("PASS WA fallback trace, BSS pacing, length guard and interleaved completion");
    // MT7922 RX_EVENT is type 7. Flag 1 carries normal MCU traffic.
    ms += 8000;
    assert(c.beginOnlineScan(false));
    const auto initialDone = c.onlineScanDoneCount();
    auto makeEvent = [](uint8_t seq, uint8_t count) {
        Packet ev = scanDoneEvent(seq, count);
        ev[3] = 7u << 3;
        ev[27] = 0;
        ev[24] = static_cast<uint8_t>(ev.size() - 24);
        return ev;
    };
    auto ev = makeEvent(b.lastStartSeq, b.count);
    b.wa.push_back(ev); pump();
    assert(trace.candidates == 1 && trace.accepted == 1 && trace.routed == 1);
    assert(!c.advanceOnlineScan(false));
    for (unsigned i=1; i<8; ++i) {
        ms += Window::kHomeMs;
        assert(!c.advanceOnlineScan(false));
        ev = makeEvent(b.lastStartSeq, b.count);
        if (i == 1) {
            auto home = bss;
            home[3] = 7u << 3; home[37] = 1;
            b.wa.push_back(home); pump();
            assert(c.scanTxLimit() == 8);
            home[37] = 0;
            b.wa.push_back(home);
            b.wa.push_back(ev); b.wa.push_back(reply);
            assert(OnlineFixture::waitReply(c));
            assert(c.scanReturnNotices() == returnsBefore + 2);
        } else if (i == 2) {
            ev[27] = 0xe0;
            b.data.push_back(ev);
        } else if (i == 3) {
            b.wm.push_back(ev);
        } else {
            b.wa.push_back(ev);
        }
        pump();
        assert(c.advanceOnlineScan(false) == (i == 7));
    }
    assert(c.onlineScanDoneCount() == initialDone + 1 && c.lastScanCompletedChannels() == 22);
    assert(trace.accepted == 8 && trace.candidates == 8);
    assert(trace.rxEvents == 10 && !trace.normalMcu && !trace.badEventLen && trace.doneLen == 20);
    ms += 8000;
    assert(c.beginOnlineScan(false));
    auto invalid = makeEvent(b.lastStartSeq, b.count);
    invalid[27] = 0xe0; invalid[2] = 0x91; // only low nibble denotes the flag
    b.wa.push_back(invalid); b.data.push_back(invalid); b.wm.push_back(invalid);
    auto normal = beacon(33, 44);
    normal[3] = 7u << 3; normal[2] = 1;
    b.wa.push_back(normal);
    received.clear();
    auto payload = data(0x51);
    payload[3] = 7u << 3; payload[2] = 0x11;
    b.data.push_back(payload);
    pump();
    assert(received == Packet({0x51}));
    assert(trace.normalMcu == 5 && !trace.rxEvents && !trace.doneLen);
    assert(!trace.candidates && !trace.routed && !trace.accepted);
    invalid[2] = 0;
    invalid[24] = 19;
    b.wa.push_back(invalid); b.wm.push_back(invalid); b.data.push_back(invalid);
    invalid[27] = 0;
    b.wa.push_back(invalid); b.wa.push_back(reply);
    assert(OnlineFixture::waitReply(c));
    pump();
    assert(!trace.routed && !trace.accepted);
    assert(trace.badEventLen == 4 && trace.doneLen == 19);
    ev = makeEvent(b.lastStartSeq,b.count);
    for (unsigned size = 4; size < 42; ++size) {
        auto cut = ev; cut.resize(size);
        b.wa.push_back(cut);
    }
    pump();
    assert(!trace.accepted);
    ms += Window::kCollectTimeoutMs;
    b.wa.push_back(ev); pump();
    assert(trace.accepted == 1 && !c.advanceOnlineScan(false) && c.advanceOnlineScan(true));
    puts("PASS RX_EVENT type 7 full sweep, normal MCU exclusion, length and deadline guards");
    // The DMA record can be rounded to a word boundary. Both
    // lengths must independently agree on the unpadded event.
    for (unsigned pad = 1; pad <= 3; ++pad) {
        ms += 8000;
        assert(c.beginOnlineScan(false));
        auto padded = makeEvent(b.lastStartSeq, b.count);
        padded.resize(48);
        padded[0] = 48 - pad;
        padded[24] = 24 - pad;
        auto reject = padded;
        ++reject[0]; b.wa.push_back(reject);
        reject = padded; reject.back() = 1; b.wa.push_back(reject);
        reject = padded; reject.resize(52); b.wa.push_back(reject);
        reject = padded; reject[0] = 41; reject[24] = 17; reject.resize(44);
        b.wa.push_back(reject); pump();
        assert(!trace.routed && !trace.accepted && trace.badEventLen == 4);
        if (pad == 1) b.wa.push_back(padded);
        if (pad == 2) b.data.push_back(padded);
        if (pad == 3) b.wm.push_back(padded);
        pump();
        assert(trace.accepted == 1 && trace.routed == 1 && trace.badEventLen == 4 && trace.padded == 1);
        assert(!c.advanceOnlineScan(false) && c.advanceOnlineScan(true));
    }
    puts("PASS independently validated RXD and MCU lengths for 1-3 bytes of DMA padding");
    for (bool fetched : {false, true}) {
        ms += 8000;
        b.fetched = fetched;
        assert(c.beginOnlineScan(false) && !trace.wmPreCancel && !trace.padded);
        ms += Window::kCollectTimeoutMs;
        b.busy = true;
        assert(!c.advanceOnlineScan(false) && !trace.wmPreCancel);
        b.busy = false;
        ms += 25;
        assert(!c.advanceOnlineScan(false) && trace.wmPreCancel == (fetched ? 2u : 1u));
        ms += Window::kSettleMs;
        assert(c.advanceOnlineScan(false) && !trace.accepted && !c.lastScanCompletedChannels());
    }
    puts("PASS WM pre-cancel sample excludes failed submits and never confirms a scan");
    // A repeated state is not another off-channel transition. It
    // must not shift a 900 ms cutoff to 1199 ms.
    ms += 8000;
    assert(c.beginOnlineScan(false));
    notice[36] = 0;
    notice[37] = 1;
    b.wa.push_back(notice); pump();
    ms += 899;
    b.wa.push_back(notice); pump();
    assert(c.scanBatchBudgetMs() == 900 && c.scanTxLimit() == 32);
    ++ms;
    assert(c.scanNeedsFinalPoll());
    b.wa.push_back(makeEvent(b.lastStartSeq, b.count)); pump();
    assert(!c.advanceOnlineScan(false));
    ms += Window::kHomeMs;
    assert(!c.advanceOnlineScan(false));
    notice[37] = 0;
    ms += 705;
    b.wa.push_back(notice); pump();
    assert(c.scanBatchBudgetMs() == 1005);
    ms += 145;
    b.wa.push_back(notice); pump();
    assert(c.scanBatchBudgetMs() == 1005);
    notice[37] = 1;
    b.wa.push_back(notice); pump();
    assert(c.scanBatchBudgetMs() == 1150 && c.scanTxLimit() == 8);
    assert(!c.advanceOnlineScan(true));
    ms += Window::kSettleMs;
    assert(c.advanceOnlineScan(false));
    puts("PASS duplicate BSS notifications preserve deadline, real transitions keep grace");
    ms += 8000;
    assert(!c.scanCooling(ms));
    const auto beforeStarts = b.starts;
    queued.request();
    const auto retry = queued.take(ms,true);
    assert(queued.deferTx(retry,ms));
    received.clear();
    b.data.push_back(data(0x52)); pump();
    assert(received == Packet({0x52}) && !c.onlineActive() && b.starts == beforeStarts);
    ms += Ticket::kRecheckMs;
    assert(queued.take(ms,true) == retry && !queued.expired(ms));
    assert(c.beginOnlineScan(false) && b.starts == beforeStarts + 1);
    complete(false);
    assert(queued.finish(retry) && c.scanCooling(ms));
    assert(!c.beginOnlineScan(false));
    puts("PASS transient TX wait preserves RX, then one full sweep and normal cooldown");
    __atomic_store_n(&stop, true, __ATOMIC_RELEASE);
    ms += 8000;
    assert(!c.beginOnlineScan(false));
    puts("PASS scan commands (paced 8 batches/22-ch-online/38-ch-offline/directed/hidden/4B-cancel), WM/WA SCAN_DONE+band-bit, per-TID dedup, 4096B direct RX, tickets, DATA/WA, TX_FREE, busy/abort/timeout, cache expiry and eviction");
}
