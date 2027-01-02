#pragma once
// Freestanding kernel-compatible TX backpressure queue & network-switch state
// helpers for AeroMTK. Zero dynamic allocation; safe under -mkernel and host tests.

#include <stdint.h>
#include <stddef.h>
#include <string.h>

namespace airport_tx {

enum class Result : uint8_t {
    Idle = 0,     // No pending frame
    Sent,         // Frame submitted to hardware TX ring
    Deferred,     // Hardware ring transiently full; frame staged for retry (FIFO preserved)
    Dropped,      // Invalid frame, expired (>100 ms), or retry budget exhausted
};

enum class DropReason : uint8_t {
    None = 0,
    Expired,      // Deferred frame exceeded kMaxAgeMs (100 ms) or clock regressed
    Exhausted,    // Deferred frame hit kMaxAttempts (12) while hardware ring stayed full
    Crypto,       // WPA2 stage not ready or software CCMP encryption failed
    Invalid,      // Disconnected, bad length, or pending-frame state conflict
};

// Holds at most one already-prepared (and already CCMP-encrypted, if WPA2)
// 802.11 frame when RzRings::submit() transiently returns false due to ring/token
// exhaustion. Keeps strict FIFO ordering by pausing further dequeues until
// pollOnlineRx() recycles WA TX_FREE tokens and the retry succeeds or expires.
struct PendingFrame {
    static constexpr uint32_t kMaxFrameBytes = 2048;
    static constexpr uint64_t kMaxAgeMs = 100;
    static constexpr uint32_t kMaxAttempts = 12;

    uint8_t  frame[kMaxFrameBytes] = {};
    uint32_t len = 0;
    bool     hwEncrypt = false;
    uint64_t firstMs = 0;
    uint64_t lastMs = 0;
    uint32_t attempts = 0;
    bool wakeOnFree = false;
    bool triedEarly = false;
    void noteTxFree() { if (active() && !triedEarly) wakeOnFree = true; }

    uint32_t deferredCount = 0;
    uint32_t recoveredCount = 0;
    uint32_t expiredCount = 0;
    uint32_t exhaustedCount = 0;
    DropReason lastDrop = DropReason::None;

    bool active() const { return len != 0; }

    void clear() {
        len = 0;
        hwEncrypt = false;
        firstMs = 0;
        lastMs = 0;
        attempts = 0;
        wakeOnFree = triedEarly = false;
    }

    static uint64_t retryGapMs(uint32_t attemptCount) {
        if (attemptCount <= 1u) return 0u;
        if (attemptCount <= 3u) return 1u;
        if (attemptCount <= 5u) return 2u;
        if (attemptCount <= 7u) return 4u;
        if (attemptCount <= 9u) return 8u;
        return 16u;
    }

    template<typename SubmitFn>
    Result flushEx(uint64_t nowMs, SubmitFn submit) {
        lastDrop = DropReason::None;
        if (!active()) return Result::Idle;
        if (nowMs < firstMs || nowMs - firstMs >= kMaxAgeMs) {
            clear();
            ++expiredCount;
            lastDrop = DropReason::Expired;
            return Result::Dropped;
        }
        if (nowMs < lastMs) {
            clear();
            ++expiredCount;
            lastDrop = DropReason::Expired;
            return Result::Dropped;
        }
        // A WA TX_FREE may return credit before the normal backoff expires.
        // Allow one early probe per interval. A spurious hint neither burns
        // the retry budget nor stretches the original expiry deadline.
        const bool early = nowMs - lastMs < retryGapMs(attempts);
        if (early && (!wakeOnFree || triedEarly)) return Result::Deferred;
        wakeOnFree = false;
        triedEarly = early;
        if (submit(frame, len, hwEncrypt)) {
            clear();
            ++recoveredCount;
            return Result::Sent;
        }
        if (early) return Result::Deferred;
        ++attempts;
        lastMs = nowMs;
        if (attempts >= kMaxAttempts) {
            clear();
            ++exhaustedCount;
            lastDrop = DropReason::Exhausted;
            return Result::Dropped;
        }
        return Result::Deferred;
    }

    template<typename SubmitFn>
    Result flush(uint64_t nowMs, SubmitFn submit) {
        return flushEx(nowMs, [&](const uint8_t* f, uint32_t l, bool) { return submit(f, l); });
    }

    template<typename SubmitFn>
    Result submitOrDeferEx(uint64_t nowMs, const uint8_t* prepared, uint32_t frameLen,
                           bool hwEnc, SubmitFn submit) {
        lastDrop = DropReason::None;
        if (!prepared || frameLen < 24u || frameLen > kMaxFrameBytes || active()) {
            lastDrop = DropReason::Invalid;
            return Result::Dropped;
        }
        if (submit(prepared, frameLen, hwEnc)) {
            return Result::Sent;
        }
        memcpy(frame, prepared, frameLen);
        len = frameLen;
        hwEncrypt = hwEnc;
        firstMs = nowMs;
        lastMs = nowMs;
        attempts = 1;
        ++deferredCount;
        return Result::Deferred;
    }

    template<typename SubmitFn>
    Result submitOrDefer(uint64_t nowMs, const uint8_t* prepared, uint32_t frameLen, SubmitFn submit) {
        return submitOrDeferEx(nowMs, prepared, frameLen, false,
                               [&](const uint8_t* f, uint32_t l, bool) { return submit(f, l); });
    }
};

// Pure decision helper for whether an unpinned same-SSID failed switch may
// attempt a one-shot restore of the previously associated AP.
inline bool canRestorePreviousAp(bool hadPrevious, bool pinnedBssid,
                                 const uint8_t* reqSsid, uint32_t reqSsidLen,
                                 const uint8_t* prevSsid, uint32_t prevSsidLen,
                                 const uint8_t prevBssid[6], const uint8_t targetBssid[6],
                                 bool prevWpa2, bool targetWpa2, bool keyed) {
    if (!hadPrevious || pinnedBssid) return false;
    if (!reqSsid || !prevSsid || reqSsidLen == 0 || reqSsidLen != prevSsidLen) return false;
    if (memcmp(reqSsid, prevSsid, reqSsidLen) != 0) return false;
    if (memcmp(prevBssid, targetBssid, 6) == 0) return false;
    if (prevWpa2 != keyed || targetWpa2 != keyed) return false;
    return true;
}

} // namespace airport_tx
