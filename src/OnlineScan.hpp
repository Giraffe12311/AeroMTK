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
// First 22 channels are active non-DFS (13 x 2.4 GHz + 9 x 5 GHz 36..48, 149..165).
// Associated scans are paced by the worker. Never cross a band boundary in
// one command. A complete sweep still covers the non-DFS prefix exactly once.
inline constexpr uint8_t kOnlineChannelCount = 22u;
inline constexpr uint8_t kScanFuncSplitScan = 0x20u; // CONNAC2 SCAN_FUNC_SPLIT_SCAN (BIT(5))
inline constexpr uint8_t kBurst = 3u;
inline uint8_t burstSize(uint8_t first) {
    if (first >= kOnlineChannelCount) return 0;
    const unsigned remaining = (first < 13u ? 13u : kOnlineChannelCount) - first;
    return static_cast<uint8_t>(remaining < kBurst ? remaining : kBurst);
}

// Sample frame deltas, not instantaneous TX queue occupancy. A sustained
// download can leave the transmit queue empty between TCP acknowledgements.
struct Load {
    uint64_t since = 0;
    uint32_t total = 0;
    bool ready = false, busy = false;
    bool sample(uint64_t now, uint32_t frames) {
        if (!ready || now < since || now - since >= 100u) {
            busy = ready && now > since && now - since <= 500u &&
                   static_cast<uint32_t>(frames - total) >= now - since;
            since = now;
            total = frames;
            ready = true;
        }
        return busy;
    }
};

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

    void fill(uint8_t seq, bool online, const uint8_t* target = nullptr, uint8_t len = 0, uint8_t first = 0) {
        memset(this, 0, sizeof(*this));
        seqNum = seq;
        version = 1;
        // Keep the host's short channel lists but let CONNAC2 schedule
        // off-channel dwell and home-channel returns within each command.
        scanType = 1;
        probeReqNum = 2;
        ssidType = 1; // BIT(0): wildcard SSID
        scanFunc = kScanFuncSplitScan;
        // BIT(2) requests both directed and wildcard probes.
        if (target && len && len <= 32 && !isHiddenSsid(target, len)) {
            ssidType = 4; // BIT(2): specified SSID + wildcard SSID
            ssidTypeExt = 0;
            ssidsNum = 1;
            ssids[0].len = len;
            memcpy(ssids[0].value, target, len);
        }
        channelType = 4;
        const unsigned totalCh = online ? burstSize(first) : static_cast<unsigned>(sizeof(channels));
        channelsNum = static_cast<uint8_t>(totalCh > 32u ? 32u : totalCh);
        extChannelsNum = static_cast<uint8_t>(totalCh > 32u ? (totalCh - 32u) : 0u);
        for (unsigned i = 0; i < totalCh; ++i) {
            Channel& c = i < 32 ? primary[i] : extChannels[i - 32];
            c.ch = channels[(online ? first : 0u) + i];
            c.band = c.ch <= 14 ? 1 : 2;
        }
        // Zero requests the firmware defaults, not zero airtime. Preserve
        // the previously tested disconnected scan parameters.
        channelDwellTime = online ? 0 : 85;
        channelMinDwellTime = online ? 0 : 40;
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
    // Keep the original menu request while a short TX burst drains.
    // All ticket operations, including retries, run under the HW lock.
    static constexpr uint64_t kWaitMs = 100, kRecheckMs = 5;
    bool waiting = false;
    uint64_t waitStart = 0, checked = 0;
    bool expired(uint64_t now) const {
        return waiting && (now < waitStart || now - waitStart >= kWaitMs);
    }
    bool deferTx(uint32_t id, uint64_t now) {
        if (!matches(id) || queued || expired(now)) return false;
        if (!waiting) waitStart = now;
        checked = now;
        waiting = queued = true;
        return true;
    }
    void request() {
        if (pending) return;
        if (++serial == 0) ++serial;
        pending = queued = true;
    }
    uint32_t take(uint64_t now = 0, bool online = false) {
        if (!queued) return 0;
        if (online && waiting && !expired(now) && now >= checked && now - checked < kRecheckMs)
            return 0;
        queued = false;
        return serial;
    }
    bool matches(uint32_t id) const { return pending && serial == id; }
    bool finish(uint32_t id) {
        if (!matches(id)) return false;
        waiting = queued = pending = false;
        return true;
    }
    bool abort() { return finish(serial); }
};

// Timestamps are monotonic milliseconds. The worker is the only writer.
struct Window {
    static constexpr uint64_t kCooldownMs = 8000;
    static constexpr uint64_t kHomeMs = 45;
    static constexpr uint64_t kBusyHomeMs = 125;
    static constexpr uint64_t kCollectTimeoutMs = 900;
    static constexpr uint64_t kEventGraceMs = 300;
    static constexpr uint64_t kSweepMs = 4200;
    static constexpr uint64_t kHardTimeoutMs = kSweepMs + 400;
    static constexpr uint64_t kSettleMs = 250;

    static constexpr uint64_t kSubmitMs = 150, kRetryMs = 25;
    enum class Phase { Idle, Submit, Collect, Home, Cancel, Settle };
    uint64_t submitSince = 0;
    uint32_t submitRetries = 0, submitTimeouts = 0;
    uint64_t awaySince = 0;
    bool away = false, bssKnown = false;
    uint32_t awayNotices = 0, returnNotices = 0;
    // Ignore duplicate absence messages. A missing return notification
    // cannot throttle the queue indefinitely or across batch boundaries.
    void noteBssState(uint64_t now, bool absent) {
        if (!collecting() || fwDone || now < issued || now < start || now - start >= kSweepMs) return;
        if (bssKnown && away == absent) return;
        bssKnown = true;
        if (absent) {
            if (!away) { away = true; awaySince = now; ++awayNotices; }
        } else {
            if (away) ++returnNotices;
            away = false;
        }
        noteBssEvent(now);
    }
    uint32_t txLimit(uint64_t now) const {
        if (!collecting() || fwDone) return 128u;
        return away && now >= awaySince && now - awaySince < 24u ? 8u : 32u;
    }
    bool needsCancel() const {
        return !fwDone && (phase == Phase::Collect || phase == Phase::Cancel);
    }
    enum class Outcome : uint8_t { None = 0, Done, Cancelled, TimedOut };
    Phase phase = Phase::Idle;
    uint64_t start = 0, next = 0, issued = 0, homeSince = 0;
    uint8_t target[32] = {};
    uint8_t targetLen = 0, issuedCount = 0;
    // A lost completion must not permanently starve the later 5 GHz groups.
    static constexpr uint8_t order[] = {0, 13, 3, 16, 6, 19, 9, 12};
    static_assert(sizeof(order) == 8u, "update the eight-batch sweep and tests together");
    uint8_t startGroup = 0;
    uint32_t mismatches = 0, invalidCounts = 0, batches = 0;
    // Sequence 1 is reserved for the disconnected scan. The command header
    // has a separate 4-bit sequence, independent of the scan payload.
    uint8_t nextSeq() const { return (seq < 2u || seq >= 127u) ? 2u : static_cast<uint8_t>(seq + 1u); }
    uint64_t collectBudget = kCollectTimeoutMs;
    // A BSS notification close to the cutoff may precede SCAN_DONE.
    // Only a matching completion can finish a batch. Repeated notices
    // cannot keep it alive past the fixed per-command and sweep limits.
    void noteBssEvent(uint64_t now) {
        if (!collecting() || fwDone || now < issued || now < start) return;
        const uint64_t age = now - issued;
        if (age >= kCollectTimeoutMs || now - start >= kSweepMs) return;
        if (age + kEventGraceMs > collectBudget) collectBudget = age + kEventGraceMs;
    }
    bool due(uint64_t now) const {
        return now < issued || now < start || now - issued >= collectBudget ||
               now - start >= kSweepMs;
    }
    bool attempted = false;
    bool fwDone = false;
    bool cancelled = false;
    bool timedOut = false;
    uint8_t seq = 0;
    uint8_t completedChans = 0;
    uint32_t frames = 0;
    bool active() const { return phase != Phase::Idle; }
    bool cooling(uint64_t now) const {
        return attempted && now >= start && now - start < kCooldownMs;
    }
    bool collecting() const { return phase == Phase::Collect; }

    Outcome outcome() const {
        if (cancelled) return Outcome::Cancelled;
        if (timedOut)  return Outcome::TimedOut;
        if (fwDone && completedChans == kOnlineChannelCount) return Outcome::Done;
        return Outcome::None;
    }

    void markFirmwareDone(uint8_t doneSeq, uint8_t chans) {
        if (!active() || phase == Phase::Home || phase == Phase::Submit || fwDone) return;
        if ((doneSeq & 0x7fu) != seq) { ++mismatches; return; }
        if (chans > issuedCount || (collecting() && chans != issuedCount)) {
            ++invalidCounts;
            return;
        }
        completedChans += chans;
        fwDone = true;
    }

    template<typename Send>
    bool issue(uint64_t now, Send send) {
        const uint8_t candidate = nextSeq();
        const uint8_t offset = order[(startGroup + batches) % sizeof(order)];
        if (!send(candidate, offset, target, targetLen)) return false;
        seq = candidate;
        issued = now;
        bssKnown = away = false;
        collectBudget = kCollectTimeoutMs;
        issuedCount = burstSize(offset);
        ++batches;
        fwDone = false;
        phase = Phase::Collect;
        return true;
    }

    // No command is in flight until issue() commits its scan sequence.
    // Retry from the normal worker loop so RX and TX remain serviceable.
    template<typename Send>
    void startBatch(uint64_t now, Send send) {
        if (issue(now, send)) return;
        phase = Phase::Submit;
        submitSince = now;
        next = now + kRetryMs;
    }

    template<typename Send>
    bool begin(uint64_t now, bool busy, const uint8_t* ssid, uint8_t len,
               Send send, bool forceDirected = false) {
        if (active() || busy) return false;
        if (!forceDirected && cooling(now)) return false;
        if (timedOut && batches)
            startGroup = static_cast<uint8_t>((startGroup + batches) % sizeof(order));
        else if (fwDone && completedChans == kOnlineChannelCount)
            startGroup = 0;
        attempted = true;
        start = now;
        fwDone = cancelled = timedOut = false;
        completedChans = 0;
        collectBudget = kCollectTimeoutMs;
        frames = batches = mismatches = invalidCounts = 0;
        targetLen = ssid && len <= sizeof(target) ? len : 0;
        memset(target, 0, sizeof(target));
        if (targetLen) memcpy(target, ssid, targetLen);
        startBatch(now, send);
        return true;
    }

    void finish() {
        phase = Phase::Idle;
        memset(target, 0, sizeof(target));
        targetLen = 0;
    }

    // Called by the worker, never sleeps. One ticket covers all batches.
    template<typename Cancel, typename Send>
    bool advance(uint64_t now, bool abort, bool busy, Cancel cancel, Send send) {
        if (!active()) return false;
        if (abort && !timedOut) cancelled = true;
        if (phase == Phase::Submit) {
            if (cancelled || now < submitSince || now - submitSince >= kSubmitMs ||
                now < start || now - start >= kSweepMs) {
                if (!cancelled) { timedOut = true; ++submitTimeouts; }
                finish();
                return true;
            }
            if (now >= next) {
                ++submitRetries;
                if (!issue(now, send)) next = now + kRetryMs;
            }
            return false;
        }
        if (now < start || now - start >= kHardTimeoutMs) {
            if (!cancelled) timedOut = true;
            if (needsCancel()) (void)cancel();
            finish();
            return true;
        }
        if (fwDone && phase != Phase::Home) {
            if (cancelled || timedOut || completedChans == kOnlineChannelCount) {
                finish();
                return true;
            }
            phase = Phase::Home;
            homeSince = now;
            next = now + kHomeMs;
        }
        if (phase == Phase::Home) {
            if (cancelled || now - start >= kSweepMs) {
                timedOut = !cancelled;
                finish();
                return true;
            }
            if (now < next || (busy && now - homeSince < kBusyHomeMs)) return false;
            startBatch(now, send);
            return false;
        }
        if (collecting()) {
            if (!cancelled && !due(now))
                return false;
            timedOut = !cancelled;
            phase = Phase::Cancel;
            next = now;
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
        finish();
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
