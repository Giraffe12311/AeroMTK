#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

// Shared by the disconnected scan and the associated worker. No MCU setup,
// channel switch or ring draining is needed to issue the online request.
// Active non-DFS channels come first (2.4 GHz 1..13, then 5 GHz 36..48 and
// 149..165) so common routers and phone hotspots are discovered immediately,
// while DFS channels (52..64, 100..144) follow at indices 22..37.
// Indices 0..12 remain strictly 2.4 GHz (kN2=13) and 13..37 strictly 5 GHz (kN5=25).
namespace airport_scan {
inline constexpr uint8_t channels[] = {
    1,6,11,2,3,4,5,7,8,9,10,12,13,
    36,40,44,48,149,153,157,161,165,
    52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,144
};
static_assert(sizeof(channels) == 38);
inline constexpr uint8_t kScanFuncSplitScan = 0x20u; // CONNAC2 SCAN_FUNC_SPLIT_SCAN (BIT(5))
inline bool isHiddenSsid(const uint8_t* ssid, uint8_t len) {
    if (!ssid || len == 0u) return true;
    for (uint8_t i = 0; i < len; ++i) {
        if (ssid[i] != 0u) return false;
    }
    return true;
}

struct __attribute__((packed)) Ssid { uint32_t len; uint8_t value[32]; };
struct __attribute__((packed)) Channel { uint8_t band, ch; };
struct __attribute__((packed)) CancelRequest {
    uint8_t seqNum;
    uint8_t isExtChannel;
    uint8_t rsv[2];
};
static_assert(sizeof(CancelRequest) == 4, "MT7922 cancel scan ABI");
struct __attribute__((packed)) Request {
    uint8_t seqNum, bssIdx, scanType, ssidType, ssidsNum, probeReqNum, scanFunc, version;
    Ssid ssids[4];
    uint16_t probeDelayTime, channelDwellTime, timeoutValue;
    uint8_t channelType, channelsNum;
    Channel primary[32];
    uint16_t iesLen;
    uint8_t ies[600];
    uint8_t extChannelsNum, extSsidsNum;
    uint16_t channelMinDwellTime;
    Channel extChannels[32];
    Ssid extSsids[6];
    uint8_t bssid[6], randomMac[6], pad[63], ssidTypeExt;

    void fill(uint8_t seq, bool online, const uint8_t* target = nullptr, uint8_t len = 0) {
        memset(this, 0, sizeof(*this));
        seqNum = seq;
        version = 1;
        // Active scan (scanType=1, probeReqNum=2) with CONNAC2 SCAN_FUNC_SPLIT_SCAN
        // matches Linux mt76_connac_mcu_hw_scan() so firmware actively probes
        // off-channel hotspots while keeping the associated BSS alive.
        scanType = 1;
        probeReqNum = 2;
        ssidType = 1; // BIT(0): wildcard SSID
        scanFunc = kScanFuncSplitScan;
        // Align with Linux mt76_connac_mcu.h: BIT(2) = specified SSID + wildcard SSID.
        // Enabled for BOTH offline and online split-scans so hidden SSIDs can be
        // actively probed whether disconnected, switching networks, or roaming.
        if (target && len && len <= 32 && !isHiddenSsid(target, len)) {
            ssidType = 4; // BIT(2): specified SSID + wildcard SSID
            ssidTypeExt = 0;
            ssidsNum = 1;
            ssids[0].len = len;
            memcpy(ssids[0].value, target, len);
        }
        channelType = 4;
        channelsNum = 32;
        extChannelsNum = 6;
        for (unsigned i = 0; i < sizeof(channels); ++i) {
            Channel& c = i < 32 ? primary[i] : extChannels[i - 32];
            c.ch = channels[i];
            c.band = c.ch <= 14 ? 1 : 2;
        }
        // Use explicit bounded dwell times on both offline and online split-scans
        // (dwell=0 lets MT7922 pick slow defaults that exceed host windows across
        // 38 channels) and timeoutValue=0 matching Linux mt76_connac_mcu_hw_scan().
        channelDwellTime = online ? 60 : 85;
        channelMinDwellTime = online ? 30 : 40;
        timeoutValue = 0;
        memset(bssid, 0xff, sizeof(bssid));
    }
};
static_assert(sizeof(Request) == 1186, "MT7922 scan ABI");

// Coalesce requests until completion. A late finish must not consume a
// second request submitted after an abort. Zero is reserved for cache-only pushes.
struct Ticket {
    uint32_t serial = 0;
    bool pending = false, queued = false;
    void request() {
        if (pending) return;
        if (++serial == 0) ++serial;
        pending = queued = true;
    }
    uint32_t take() {
        if (!queued) return 0;
        queued = false;
        return serial;
    }
    bool matches(uint32_t id) const { return pending && serial == id; }
    bool finish(uint32_t id) {
        if (!matches(id)) return false;
        queued = pending = false;
        return true;
    }
    bool abort() { return finish(serial); }
};

// Timestamps are monotonic milliseconds. The worker is the only writer.
struct Window {
    static constexpr uint64_t kCooldownMs = 8000;
    // MT7922 CONNAC2 38-channel online SPLIT_SCAN (22 active + 16 passive DFS
    // interleaved with home-channel traffic) can take 6..10.5 s under load;
    // allow 11.5 s collect window so firmware finishes and emits SCAN_DONE
    // while explicit abort still cancels immediately.
    static constexpr uint64_t kCollectTimeoutMs = 11500;
    static constexpr uint64_t kHardTimeoutMs = 12500;
    static constexpr uint64_t kSettleMs = 250;

    enum class Phase { Idle, Collect, Cancel, Settle };
    enum class Outcome : uint8_t { None = 0, Done, Cancelled, TimedOut };
    Phase phase = Phase::Idle;
    uint64_t start = 0, next = 0;
    bool attempted = false;
    bool fwDone = false;
    bool cancelled = false;
    bool timedOut = false;
    uint8_t seq = 0;
    uint8_t completedChans = 0;
    uint32_t frames = 0;
    bool active() const { return phase != Phase::Idle; }
    bool collecting() const { return phase == Phase::Collect; }

    Outcome outcome() const {
        if (cancelled) return Outcome::Cancelled;
        if (timedOut)  return Outcome::TimedOut;
        if (fwDone)    return Outcome::Done;
        return Outcome::None;
    }

    void markFirmwareDone(uint8_t doneSeq, uint8_t chans) {
        if (!active()) return;
        if (doneSeq != 0 && seq != 0 && doneSeq != seq) return;
        fwDone = true;
        completedChans = chans;
    }

    template<typename Send>
    bool begin(uint64_t now, bool busy, uint8_t scanSeq, Send send, bool forceDirected = false) {
        if (active() || busy) return false;
        if (!forceDirected && attempted && now >= start && now - start < kCooldownMs) return false;
        attempted = true;
        start = now;
        fwDone = false;
        cancelled = false;
        timedOut = false;
        seq = scanSeq;
        completedChans = 0;
        frames = 0;
        if (!send()) return false;
        phase = Phase::Collect;
        return true;
    }
    // If the MCU queue is full, keep serving TX/RX until cancellation or
    // firmware timeout. Never sleep or poll either data ring here.
    template<typename Cancel>
    bool advance(uint64_t now, bool abort, Cancel cancel) {
        if (!active()) return false;
        if (fwDone) {
            phase = Phase::Idle;
            return true;
        }
        if (now < start || now - start >= kHardTimeoutMs) {
            if (!cancelled) timedOut = true;
            if (now < start && phase != Phase::Settle) (void)cancel();
            phase = Phase::Idle;
            return true;
        }
        if (collecting()) {
            if (abort) {
                cancelled = true;
                phase = Phase::Cancel;
                next = now;
            } else if (now - start >= kCollectTimeoutMs) {
                timedOut = true;
                phase = Phase::Cancel;
                next = now;
            } else {
                return false;
            }
        } else if (abort && !timedOut) {
            cancelled = true;
        }
        if (now < next) return false;
        if (phase == Phase::Cancel) {
            if (!cancel()) {
                next = now + 25;
                return false;
            }
            phase = Phase::Settle;
            next = now + kSettleMs;
            return false;
        }
        phase = Phase::Idle;
        return true;
    }
};

inline bool validNeighbor(const uint8_t* f, size_t n, const uint8_t* current, uint8_t home) {
    if (!f || n < 36 || (f[0] != 0x80 && f[0] != 0x50) || (f[1] & 0xc7) ||
        (f[22] & 15) || (f[16] & 1) || memcmp(f + 10, f + 16, 6) ||
        !memcmp(f + 16, current, 6)) return false;
    uint8_t ch = 0;
    bool named = false;
    for (size_t pos = 36; pos < n;) {
        if (n - pos < 2) return false;
        uint8_t id = f[pos], len = f[pos + 1];
        pos += 2;
        if (len > n - pos) return false;
        if (id == 0) {
            if (named || len > 32 || isHiddenSsid(f + pos, len)) return false;
            named = true;
        } else if (id == 3 || id == 61) {
            if (!len || !f[pos] || (ch && ch != f[pos])) return false;
            ch = f[pos];
        }
        pos += len;
    }
    if (!named || (home && home != ch)) return false;
    for (auto allowed : channels) if (allowed == ch) return true;
    return false;
}

template<typename Ap>
uint32_t victim(const Ap* entries, uint32_t count, uint64_t now, const uint8_t* keep) {
    uint32_t slot = count;
    for (uint32_t i = 0; i < count; ++i) {
        const auto& ap = entries[i];
        if (!memcmp(ap.bssid, keep, 6) || now < ap.seenMs || now - ap.seenMs < 15000) continue;
        if (slot == count || ap.seenMs < entries[slot].seenMs) slot = i;
    }
    return slot;
}

template<typename Ap>
void expire(Ap* entries, uint32_t& count, uint64_t now, const uint8_t* keep) {
    uint32_t dst = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const auto& ap = entries[i];
        if ((!keep || memcmp(ap.bssid, keep, 6)) &&
            (now < ap.seenMs || now - ap.seenMs >= 600000)) continue;
        if (dst != i) entries[dst] = ap;
        ++dst;
    }
    count = dst;
}
} // namespace airport_scan
