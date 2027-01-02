#pragma once
#include <stdint.h>

namespace airport_recovery {
// Called only by the worker. Never use lack of IP connectivity, a silent
// network or one burst of backpressure as evidence of a stalled data path.
struct Watch {
    uint64_t lastPoll = 0, since = 0, lastDrop = 0;
    uint32_t sent = 0, delivered = 0, freed = 0, drops = 0, first = 0;
    bool ready = false, tracking = false, sawRx = false;

    bool stalled(uint64_t now, bool online, uint32_t tx, uint32_t rx,
                 uint32_t txFree, uint32_t failedSubmits) {
        // Receive-only traffic (including multicast) does not prove that the
        // transmit queue is draining. Require stronger evidence in that case.
        const uint32_t delta = failedSubmits - drops;
        const bool reset = !online || !ready || now < lastPoll || now - lastPoll > 2000 ||
                           tx != sent || txFree != freed || delta > 0x7fffffffu;
        const bool received = rx != delivered;
        lastPoll = now;
        ready = online;
        sent = tx;
        delivered = rx;
        freed = txFree;
        if (reset || (tracking && now - lastDrop > 2000)) {
            tracking = false;
            sawRx = false;
        }
        if (delta && !reset) {
            if (!tracking) { tracking = true; first = drops; since = now; }
            lastDrop = now;
        }
        if (tracking && received) sawRx = true;
        drops = failedSubmits;
        return delta && tracking && now - since >= (sawRx ? 12000u : 6000u) &&
               drops - first >= (sawRx ? 64u : 32u);
    }
};

// Limit automatic intervention even if hardware keeps reporting a fault.
struct Budget {
    uint32_t attempts = 0;
    uint64_t last = 0;
    bool take(uint64_t now) {
        if (attempts >= 3 || (attempts && (now < last || now - last < 60000))) return false;
        ++attempts;
        last = now;
        return true;
    }
};

// Serialized by the controller hardware lock. No automatic wakeup or
// repeated ON request can consume the one manual retry for this load.
struct PowerRetry {
    enum class State : uint8_t { Idle, NeedOff, NeedOn, Requested, Spent };
    State state = State::Idle;

    bool arm(bool cleanRetirement, bool on, bool stopping) {
        if (!cleanRetirement || stopping || state != State::Idle) return false;
        state = on ? State::NeedOff : State::NeedOn;
        return true;
    }
    bool transition(bool on) {
        if (!on && (state == State::NeedOff || state == State::Requested))
            state = State::NeedOn;
        if (on && state == State::NeedOn) {
            state = State::Requested;
            return true;
        }
        return false;
    }
    bool take(bool on, bool stopping) {
        if (stopping) { state = State::Spent; return false; }
        if (!on || state != State::Requested) return false;
        state = State::Spent;
        return true;
    }
};

template<class Bridge>
bool canRetry(const Bridge& bridge, bool limited, uint32_t step) {
    // Steps 1..3 indicate a failed stop, ownership check or reset. Do not
    // re-enter the driver after any of those failures.
    return (limited || (step >= 4 && step <= 6)) && bridge.evidence().complete &&
           !bridge.quarantined() && bridge.hardwareSafe();
}

// Never reprogram a DMA ring without positive stop, retirement and clean
// ownership evidence. The caller serializes this against provider shutdown.
template<class Bridge, class Activate, class Verify>
bool restart(Bridge& bridge, Activate activate, Verify verify, uint32_t* failedStep = nullptr) {
    if (failedStep) *failedStep = 0;
    if (!bridge.stopAndRetire()) { if (failedStep) *failedStep = 1; return false; }
    if (!bridge.hardwareSafe()) { if (failedStep) *failedStep = 2; return false; }
    if (!bridge.prepareForNextSession()) { if (failedStep) *failedStep = 3; return false; }
    if (!activate()) {
        if (failedStep) *failedStep = 4;
        if (bridge.needsCleanup()) (void)bridge.stopAndRetire();
        return false;
    }
    if (!verify()) {
        if (failedStep) *failedStep = 5;
        if (bridge.needsCleanup()) (void)bridge.stopAndRetire();
        return false;
    }
    if (bridge.runtimeFailed()) {
        if (failedStep) *failedStep = 6;
        if (bridge.needsCleanup()) (void)bridge.stopAndRetire();
        return false;
    }
    return true;
}
}
