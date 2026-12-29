#pragma once
// Freestanding kernel-space link health monitor (MT7922 TXS NULL-Data probe),
// IEEE 802.11 CSA/eCSA channel-switch detector, conservative same-SSID weak-signal
// roaming policy, and TX enqueue drop breakdown stats.
// Zero dynamic allocation; compiles cleanly under -mkernel and host unit tests.

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "hardware/RzLinkProbe.hpp"
#include "OnlineScan.hpp"

namespace airport_link {

inline bool validWifiChannel(uint8_t ch) {
    for (uint8_t c : airport_scan::channels) {
        if (c == ch) return true;
    }
    return false;
}

// Parses IEEE 802.11 Channel Switch Announcement (IE 37) and Extended CSA (IE 60)
// from associated-AP Beacons (0x80) and Action frames (0xd0: Spectrum Mgmt cat=0 act=4,
// or Public Action cat=4 act=4). Triggers only when count <= 2 and target channel
// is a valid, distinct Wi-Fi channel so spurious far-future announcements are ignored.
inline bool parseCsaChannel(const uint8_t* f, size_t len, const uint8_t bssid[6],
                            uint8_t curCh, uint8_t& newChOut) {
    newChOut = 0;
    if (!f || len < 30u || !bssid) return false;
    if ((f[1] & 0x03u) != 0u) return false; // Management frames have ToDS=0, FromDS=0
    if (memcmp(f + 10, bssid, 6) != 0 || memcmp(f + 16, bssid, 6) != 0) return false;

    size_t ieStart = 0;
    if (f[0] == 0xd0u) {
        if (f[24] == 0u && f[25] == 4u) {
            // Spectrum Management Action: Channel Switch Announcement (body contains IE 37)
            if (len < 31u) return false;
            ieStart = 26u;
        } else if (f[24] == 4u && f[25] == 4u) {
            // Public Action: Extended Channel Switch Announcement (fixed 4B: mode, opClass, newCh, count)
            if (len < 30u) return false;
            const uint8_t newCh = f[28];
            const uint8_t count = f[29];
            if (count <= 2u && newCh != curCh && validWifiChannel(newCh)) {
                newChOut = newCh;
                return true;
            }
            return false;
        } else {
            return false;
        }
    } else if (f[0] == 0x80u) {
        if (len < 41u) return false;
        ieStart = 36u;
    } else {
        return false;
    }

    for (size_t pos = ieStart; pos + 2u <= len; ) {
        const uint8_t id = f[pos], elen = f[pos + 1];
        pos += 2u;
        if (elen > len - pos) break;
        if (id == 37u && elen == 3u) {
            // CSA IE: [mode, newCh, count]
            const uint8_t newCh = f[pos + 1];
            const uint8_t count = f[pos + 2];
            if (count <= 2u && newCh != curCh && validWifiChannel(newCh)) {
                newChOut = newCh;
                return true;
            }
            return false;
        }
        if (id == 60u && elen == 4u) {
            // Extended CSA IE: [mode, newOpClass, newCh, count]
            const uint8_t newCh = f[pos + 2];
            const uint8_t count = f[pos + 3];
            if (count <= 2u && newCh != curCh && validWifiChannel(newCh)) {
                newChOut = newCh;
                return true;
            }
            return false;
        }
        pos += elen;
    }
    return false;
}

// MT7922 TXS-backed silent link loss detector (all timestamps in monotonic ms).
// Calibrates on the first successful NULL-Data ACK before ever declaring link loss;
// any valid AP data frame resets the idle timer; 3 consecutive 5 s MAC ACK timeouts
// declare Action::Lost.
class LinkWatch {
public:
    static constexpr uint64_t kCalibrateDelayMs = 2000;
    static constexpr uint64_t kIdleMs           = 15000;
    static constexpr uint64_t kGapMs            = 5000;
    static constexpr uint64_t kMaxPollGapMs     = 2000;
    static constexpr uint32_t kFailLimit        = 3;

    enum class Action : uint8_t { Wait = 0, Send, Lost };

    explicit LinkWatch(uint8_t first = rz616::link_probe::First)
        : next_(first >= rz616::link_probe::First && first <= rz616::link_probe::Last
                    ? first : rz616::link_probe::First) {}

    void begin(uint64_t nowMs) {
        active_ = true;
        calibrated_ = false;
        pause(nowMs);
        delayMs_ = kCalibrateDelayMs;
    }

    void stop() {
        active_ = false;
        calibrated_ = false;
        id_ = 0;
        failures_ = 0;
        timedOut_ = false;
    }

    void pause(uint64_t nowMs) {
        lastPollMs_ = nowMs;
        anchorMs_ = nowMs;
        delayMs_ = kIdleMs;
        id_ = 0;
        failures_ = 0;
        timedOut_ = false;
    }

    // Valid AP data traffic cancels any in-flight miss once calibrated.
    void receivedData(uint64_t nowMs) {
        if (active_ && calibrated_) pause(nowMs);
    }

    // Consumes MT7922 RX kind-0 TXS record (8B prefix + N*32B entries).
    // Only MAC ACK timeout (errors==1) at the probe rate (0x4b) counts as negative evidence.
    void onTxs(const uint8_t* p, uint32_t n, uint64_t nowMs) {
        if (!active_ || !id_ || !p || n < 4u || (p[3] >> 3) != 0u) return;
        const uint32_t declared = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8);
        if (n < 40u || n > 2048u || n != declared || ((n - 8u) % 32u) != 0u ||
            discontinuity(nowMs) || nowMs < anchorMs_ || (nowMs - anchorMs_) >= kGapMs) {
            pause(nowMs);
            return;
        }
        const uint8_t* match = nullptr;
        for (uint32_t off = 8u; off < n; off += 32u) {
            if (p[off + 15u] != id_) continue;
            if (match || timedOut_) {
                pause(nowMs);
                return;
            }
            match = p + off;
        }
        if (!match) return;
        const uint32_t rate = (static_cast<uint32_t>(match[0]) |
                              (static_cast<uint32_t>(match[1]) << 8)) & 0x3fffu;
        const uint32_t errors = match[2] & 0x7u;
        if (rate == rz616::link_probe::Rate && errors == 1u) {
            ++noAckCount_;
            if (calibrated_) {
                timedOut_ = true;
                return;
            }
        } else if (rate == rz616::link_probe::Rate && errors == 0u) {
            ++ackCount_;
            calibrated_ = true;
        }
        pause(nowMs);
    }

    Action tick(uint64_t nowMs) {
        if (!active_) return Action::Wait;
        if (discontinuity(nowMs) || nowMs < anchorMs_) {
            pause(nowMs);
            return Action::Wait;
        }
        lastPollMs_ = nowMs;
        if (nowMs - anchorMs_ < delayMs_) return Action::Wait;
        if (id_ != 0u) {
            if (!timedOut_) {
                ++missingCount_;
                pause(nowMs);
                return Action::Wait;
            }
            if (++failures_ >= kFailLimit) {
                pause(nowMs);
                return Action::Lost;
            }
        }
        id_ = next_;
        next_ = (next_ == rz616::link_probe::Last)
                    ? rz616::link_probe::First
                    : static_cast<uint8_t>(next_ + 1u);
        anchorMs_ = nowMs;
        delayMs_ = kGapMs;
        timedOut_ = false;
        return Action::Send;
    }

    bool active() const { return active_; }
    bool calibrated() const { return calibrated_; }
    uint8_t probeId() const { return id_; }
    uint32_t failures() const { return failures_; }
    uint32_t ackCount() const { return ackCount_; }
    uint32_t noAckCount() const { return noAckCount_; }
    uint32_t missingCount() const { return missingCount_; }

private:
    bool discontinuity(uint64_t nowMs) const {
        return nowMs < lastPollMs_ || (nowMs - lastPollMs_) > kMaxPollGapMs;
    }

    uint64_t lastPollMs_ = 0;
    uint64_t anchorMs_ = 0;
    uint64_t delayMs_ = kIdleMs;
    uint32_t ackCount_ = 0;
    uint32_t noAckCount_ = 0;
    uint32_t missingCount_ = 0;
    uint8_t  next_ = rz616::link_probe::First;
    uint8_t  id_ = 0;
    uint8_t  failures_ = 0;
    bool     active_ = false;
    bool     calibrated_ = false;
    bool     timedOut_ = false;
};

// Conservative weak-signal same-SSID roaming state machine (zero heap allocation).
// Prevents ping-pong via RSSI threshold, hold duration, 12 dB hysteresis (+4 dB 5G bias),
// cooldowns, and per-BSSID failure backoff.
class RoamPolicy {
public:
    static constexpr int      kWeakRssiDbm        = -76;
    static constexpr int      kMinCandRssiDbm     = -72;
    static constexpr int      kHysteresisDb       = 12;
    static constexpr int      kBand5gBonusDb      = 4;
    static constexpr uint64_t kWeakHoldMs         = 6000;
    static constexpr uint64_t kCooldownMs         = 30000;
    static constexpr uint64_t kProbeCooldownMs    = 25000;
    static constexpr uint64_t kMaxCandidateAgeMs  = 25000;
    static constexpr uint64_t kFailBackoffMs      = 60000;
    static constexpr uint32_t kMaxFailedBssids    = 16;

    enum class Action : uint8_t { None = 0, ScanNeeded, Roam };

    struct Decision {
        Action   action = Action::None;
        uint32_t targetIdx = 0;
    };

    void reset(uint64_t nowMs) {
        weakSinceMs_ = 0;
        lastRoamMs_ = nowMs;
        lastProbeMs_ = nowMs;
    }

    void clearAll() {
        weakSinceMs_ = 0;
        lastRoamMs_ = 0;
        lastProbeMs_ = 0;
        failedCount_ = 0;
    }

    void recordProbe(uint64_t nowMs) { lastProbeMs_ = nowMs; }

    void recordRoamSuccess(uint64_t nowMs) {
        weakSinceMs_ = 0;
        lastRoamMs_ = nowMs;
        lastProbeMs_ = nowMs;
    }

    void recordRoamFailure(const uint8_t bssid[6], uint64_t nowMs) {
        weakSinceMs_ = 0;
        lastRoamMs_ = nowMs;
        if (!bssid) return;
        for (uint32_t i = 0; i < failedCount_; ++i) {
            if (memcmp(failed_[i].bssid, bssid, 6) == 0) {
                failed_[i].whenMs = nowMs;
                return;
            }
        }
        uint32_t slot = failedCount_;
        if (slot >= kMaxFailedBssids) {
            slot = 0;
            for (uint32_t i = 1; i < kMaxFailedBssids; ++i) {
                if (failed_[i].whenMs < failed_[slot].whenMs) slot = i;
            }
        } else {
            ++failedCount_;
        }
        memcpy(failed_[slot].bssid, bssid, 6);
        failed_[slot].whenMs = nowMs;
    }

    bool isBackedOff(const uint8_t bssid[6], uint64_t nowMs) const {
        if (!bssid) return false;
        for (uint32_t i = 0; i < failedCount_; ++i) {
            if (memcmp(failed_[i].bssid, bssid, 6) == 0 &&
                nowMs >= failed_[i].whenMs &&
                (nowMs - failed_[i].whenMs) < kFailBackoffMs) {
                return true;
            }
        }
        return false;
    }

    static int bandScore(int rssi, uint8_t ch) {
        return rssi + (ch > 14u ? kBand5gBonusDb : 0);
    }

    template<typename ApT>
    Decision evaluate(const ApT& current, int curRssi,
                      const ApT* aps, uint32_t apCount,
                      uint64_t nowMs) {
        if (current.ssidLen == 0u || curRssi <= -100) {
            weakSinceMs_ = 0;
            return {};
        }
        if (curRssi > kWeakRssiDbm) {
            weakSinceMs_ = 0;
            return {};
        }
        if (weakSinceMs_ == 0u || nowMs < weakSinceMs_) {
            weakSinceMs_ = nowMs;
            return {};
        }
        if (nowMs - weakSinceMs_ < kWeakHoldMs) return {};
        if (lastRoamMs_ != 0u && nowMs >= lastRoamMs_ && (nowMs - lastRoamMs_) < kCooldownMs) {
            return {};
        }

        const int curScore = bandScore(curRssi, current.ch);
        bool foundFresh = false;
        uint32_t bestIdx = 0;
        int bestScore = -1000;
        bool hasStaleSameSsid = false;

        for (uint32_t i = 0; i < apCount; ++i) {
            const ApT& ap = aps[i];
            if (ap.ch == 0u) continue;
            if (memcmp(ap.bssid, current.bssid, 6) == 0) continue;
            if (ap.ssidLen != current.ssidLen || memcmp(ap.ssid, current.ssid, current.ssidLen) != 0)
                continue;
            // Strict security compatibility check (open <-> open, WPA2 <-> WPA2 with supported cipher)
            if (ap.wpa2 != current.wpa2) continue;
            if (current.wpa2) {
                if (ap.groupCipher != 4u && ap.groupCipher != 2u) continue;
            } else {
                if (ap.protectedBss || (ap.capInfo & 0x0010u)) continue;
            }
            if (isBackedOff(ap.bssid, nowMs)) continue;

            const bool stale = (nowMs < ap.seenMs) || ((nowMs - ap.seenMs) > kMaxCandidateAgeMs);
            if (stale) {
                hasStaleSameSsid = true;
                continue;
            }
            if (static_cast<int>(ap.rssi) < kMinCandRssiDbm) continue;
            const int score = bandScore(static_cast<int>(ap.rssi), ap.ch);
            if (score < curScore + kHysteresisDb) continue;
            if (!foundFresh || score > bestScore) {
                foundFresh = true;
                bestIdx = i;
                bestScore = score;
            }
        }

        if (foundFresh) {
            return {Action::Roam, bestIdx};
        }

        const bool probeReady = (lastProbeMs_ == 0u || nowMs < lastProbeMs_ ||
                                 (nowMs - lastProbeMs_) >= kProbeCooldownMs);
        if (probeReady && (hasStaleSameSsid || apCount <= 1u || curRssi <= -80)) {
            return {Action::ScanNeeded, 0u};
        }
        return {};
    }

private:
    struct FailedEntry {
        uint8_t  bssid[6];
        uint64_t whenMs;
    };
    uint64_t    weakSinceMs_ = 0;
    uint64_t    lastRoamMs_ = 0;
    uint64_t    lastProbeMs_ = 0;
    FailedEntry failed_[kMaxFailedBssids] = {};
    uint32_t    failedCount_ = 0;
};

// Atomic-friendly TX enqueue drop breakdown + queue depth peak tracker.
struct EnqueueDropStats {
    uint32_t inactive = 0; // fDataActive == false (pre-link, switching, leaving)
    uint32_t full = 0;     // TX ring hit kTxRingCap
    uint32_t badLen = 0;   // frame < 14 or > kMaxFrameLen
    uint32_t copyErr = 0;  // mbuf_copydata or null lock/buf failure
    uint32_t qPeak = 0;    // high-water mark of TX ring occupancy

    uint32_t total() const {
        return __atomic_load_n(&inactive, __ATOMIC_RELAXED) +
               __atomic_load_n(&full, __ATOMIC_RELAXED) +
               __atomic_load_n(&badLen, __ATOMIC_RELAXED) +
               __atomic_load_n(&copyErr, __ATOMIC_RELAXED);
    }

    void recordPeak(uint32_t depth) {
        uint32_t cur = __atomic_load_n(&qPeak, __ATOMIC_RELAXED);
        while (depth > cur &&
               !__atomic_compare_exchange_n(&qPeak, &cur, depth, true,
                                            __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
        }
    }
};

} // namespace airport_link
