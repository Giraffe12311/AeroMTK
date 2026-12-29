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
    bool active() { return true; }
    auto& mcu() { return *this; }
    auto& rings() { return *this; }
    auto& io() { return fake; }
    template<typename A, typename B> bool initMacForScan(A&) { assert(false); return false; }
    bool setUnicastDataRate(unsigned) { return true; }
    bool submit(dma::KernelDeviceIO&, const void*, unsigned, uint8_t = 0, bool = false) { ++sends; return true; }
    bool ingestTxFreeRecord(dma::KernelDeviceIO&, const void*, unsigned) { ++frees; return true; }
    bool submitMcuCommand(dma::KernelDeviceIO&, bool fw, const void* raw, unsigned len) {
        assert(!fw && len >= 64);
        auto p = static_cast<const uint8_t*>(raw);
        if (p[36] == 3) {
            ++starts;
            assert(len == 64 + sizeof(airport_scan::Request));
            airport_scan::Request req;
            memcpy(&req, p + 64, sizeof(req));
            assert(req.channelsNum == 32 && req.extChannelsNum == 6);
            assert(req.scanType == 1 && req.probeReqNum == 2);
            if (req.ssidsNum == 0) {
                assert(req.ssidType == 1);
            } else {
                assert(req.ssidType == 4 && req.ssidsNum == 1 && req.ssids[0].len > 0 && req.ssids[0].len <= 32);
            }
            assert(req.scanFunc == airport_scan::kScanFuncSplitScan);
            assert(req.channelDwellTime == 60 && req.channelMinDwellTime == 30 && req.timeoutValue == 0);
            assert(req.seqNum != 0);
            lastStartSeq = req.seqNum;
            for (unsigned i = 0; i < 38; ++i) {
                auto ch = i < 32 ? req.primary[i] : req.extChannels[i - 32];
                assert(ch.ch == airport_scan::channels[i] && ch.band == (i < 13 ? 1 : 2));
            }
            // Verify non-DFS 5 GHz (36..48, 149..165) precede DFS (52..144)
            assert(req.primary[17].ch == 149 && req.primary[21].ch == 165);
            assert(req.primary[22].ch == 52);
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
}
#define AIRPORT_SCAN_HOST_TEST 1
#include "Mt7922Core.hpp"

struct OnlineFixture {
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

    const uint8_t ssid[] = {'a', 'b'};
    Request r; r.fill(1, false, ssid, 2);
    assert(r.scanType == 1 && r.probeReqNum == 2 && r.ssidType == 4 && r.ssidTypeExt == 0 && r.scanFunc == kScanFuncSplitScan);
    assert(r.ssidsNum == 1 && r.ssids[0].len == 2 && !memcmp(r.ssids[0].value, ssid, 2));
    assert(r.channelDwellTime == 85 && r.channelMinDwellTime == 40 && r.timeoutValue == 0);

    // Online directed split-scan also carries target SSID (BIT(2) = specified + wildcard)
    Request ro; ro.fill(2, true, ssid, 2);
    assert(ro.ssidType == 4 && ro.ssidsNum == 1 && ro.ssids[0].len == 2 && !memcmp(ro.ssids[0].value, ssid, 2));
    assert(ro.channelDwellTime == 60 && ro.channelMinDwellTime == 30 && ro.timeoutValue == 0);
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

    // 1. Online active split-scan completed early by WM MCU_EVENT_SCAN_DONE (0x0d)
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

    // Matching seq MCU_EVENT_SCAN_DONE completes immediately without CANCEL_HW_SCAN
    ms = 1200;
    b.wm.push_back(scanDoneEvent(b.lastStartSeq, 38));
    pump();
    assert(c.advanceOnlineScan(false) && !c.onlineActive() && b.cancels == 0);
    assert(c.lastScanRxFrames() == 2 && c.lastScanCompletedChannels() == 38);
    assert(c.onlineScanDoneCount() == 1 && c.onlineScanCancelCount() == 0 && c.onlineScanTimeoutCount() == 0);

    // 1b. Online scan completed by WA-ring kind=7 pkt_type_id=0xe000 MCU_EVENT_SCAN_DONE
    ms += 8000;
    const uint64_t waStart = ms;
    assert(c.beginOnlineScan(false));
    {
        Packet waDone = scanDoneEvent(b.lastStartSeq, 38);
        waDone[3] = static_cast<uint8_t>(7u << 3); // kind = 7 (PKT_TYPE_RX_EVENT)
        waDone[26] = 0x00u; waDone[27] = 0xe0u;   // pkt_type_id = 0xe000
        b.wa.push_back(waDone);
    }
    ms += 2500;
    pump();
    assert(c.advanceOnlineScan(false) && !c.onlineActive() && b.cancels == 0);
    assert(c.lastScanCompletedChannels() == 38 && c.onlineScanDoneCount() == 2);

    // 1c. Online scan completed by WA-ring kind=2 pkt_type_id=0xe000 MCU_EVENT_SCAN_DONE
    ms = waStart + 8000;
    const uint64_t wa2Start = ms;
    assert(c.beginOnlineScan(false));
    {
        Packet waDone2 = scanDoneEvent(b.lastStartSeq, 38);
        waDone2[3] = static_cast<uint8_t>(2u << 3); // kind = 2 with 0xe000 MCU event marker
        waDone2[26] = 0x00u; waDone2[27] = 0xe0u;
        b.wa.push_back(waDone2);
    }
    ms += 1000;
    pump();
    assert(c.advanceOnlineScan(false) && !c.onlineActive() && b.cancels == 0);
    assert(c.lastScanCompletedChannels() == 38 && c.onlineScanDoneCount() == 3);

    // 2. Cooldown (8000 ms), forceDirected bypass, 9500 ms split-scan completion, and 11500 ms fallback timeout
    ms = wa2Start + 7999; assert(!c.beginOnlineScan(false));
    // Directed hidden-SSID probe bypasses the 8 s normal UI scan cooldown and completes at 9500 ms (> old 8500 ms)
    const uint8_t hiddenSsid[] = {'H', 'i', 'd', 'd', 'e', 'n'};
    assert(c.beginOnlineScan(false, hiddenSsid, sizeof(hiddenSsid), true));
    ms += 9500;
    assert(!c.advanceOnlineScan(false) && b.cancels == 0);
    b.wm.push_back(scanDoneEvent(b.lastStartSeq, 38));
    pump();
    assert(c.advanceOnlineScan(false) && !c.onlineActive() && b.cancels == 0);
    assert(c.onlineScanDoneCount() == 4 && c.onlineScanCancelCount() == 0 && c.onlineScanTimeoutCount() == 0);
    assert(c.lastScanCompletedChannels() == 38 && c.lastScanDurationMs() == 9500);
    // Normal scan right after directed scan respects cooldown again
    const uint64_t dirStart = ms - 9500;
    ms = dirStart + 7999; assert(!c.beginOnlineScan(false));
    ms = dirStart + 8000; b.busy = true; assert(!c.beginOnlineScan(false));
    b.busy = false; assert(!c.beginOnlineScan(false)); // failed attempt still enforces cooldown
    ms = dirStart + 16000; assert(c.beginOnlineScan(false));
    ms += Window::kCollectTimeoutMs - 1; assert(!c.advanceOnlineScan(false) && b.cancels == 0);
    b.data.push_back(data(3)); b.wa.push_back(data(4));
    ms += 1; assert(!c.advanceOnlineScan(false) && b.cancels == 1 && b.lastCancelSeq == b.lastStartSeq);
    pump(); assert(received == Packet({1, 2, 3, 4}));
    ms += Window::kSettleMs - 1; assert(!c.advanceOnlineScan(false));
    ms += 1; assert(c.advanceOnlineScan(false) && !c.onlineActive());
    assert(c.onlineScanDoneCount() == 4 && c.onlineScanCancelCount() == 0 && c.onlineScanTimeoutCount() == 1);

    // 3. Abort with busy MCU retry + abort=false during settle MUST count as cancel (NOT timeout!)
    ms += 8000; assert(c.beginOnlineScan(false));
    b.busy = true; assert(!c.advanceOnlineScan(true) && b.cancels == 2);
    ms += 24; assert(!c.advanceOnlineScan(false) && b.cancels == 2);
    b.busy = false; ++ms; assert(!c.advanceOnlineScan(false) && b.cancels == 3);
    ms += Window::kSettleMs; assert(c.advanceOnlineScan(false));
    assert(c.onlineScanDoneCount() == 4 && c.onlineScanCancelCount() == 1 && c.onlineScanTimeoutCount() == 1);

    // 3b. MCU_EVENT_SCAN_DONE arriving during cancel settle captures partial channels and STILL counts as cancel
    ms += 8000; assert(c.beginOnlineScan(false));
    assert(!c.advanceOnlineScan(true) && b.cancels == 4);
    b.wm.push_back(scanDoneEvent(b.lastStartSeq, 19));
    pump();
    assert(c.advanceOnlineScan(false) && !c.onlineActive());
    assert(c.lastScanCompletedChannels() == 19);
    assert(c.onlineScanDoneCount() == 4 && c.onlineScanCancelCount() == 2 && c.onlineScanTimeoutCount() == 1);

    // 3c. Hard timeout after explicit abort while MCU stays busy STILL counts as cancel (NOT timeout)
    ms += 8000; assert(c.beginOnlineScan(false));
    b.busy = true; assert(!c.advanceOnlineScan(true));
    ms += Window::kHardTimeoutMs; assert(c.advanceOnlineScan(false) && !c.onlineActive());
    b.busy = false;
    assert(c.onlineScanDoneCount() == 4 && c.onlineScanCancelCount() == 3 && c.onlineScanTimeoutCount() == 1);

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

    puts("PASS scan commands (SPLIT_SCAN/active/directed/hidden/4B-cancel), WM/WA SCAN_DONE, per-TID dedup, tickets, DATA/WA, TX_FREE, busy/abort/timeout, cache expiry and eviction");
}
