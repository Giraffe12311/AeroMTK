#pragma once

namespace airport_worker {
// The stop request must be visible even while firmware recovery holds the
// hardware lock. All completion and wait operations share that lock.
struct State {
    volatile bool stopRequested = false;
    bool exited = true;

    void startLocked() {
        __atomic_store_n(&stopRequested, false, __ATOMIC_RELEASE);
        exited = false;
    }
    void cancel() { __atomic_store_n(&stopRequested, true, __ATOMIC_RELEASE); }
    bool stopping() const { return __atomic_load_n(&stopRequested, __ATOMIC_ACQUIRE); }

    template<class Wake>
    void finishLocked(Wake wake) {
        exited = true;
        wake(&exited);
    }
    template<class Sleep>
    void waitLocked(Sleep sleep) {
        // A wakeup (including a diagnostic deadline) is not proof of exit.
        while (!exited) sleep(&exited);
    }

    // Attempt must distinguish gate contention from the action's own status.
    // Never replay an action that has already run.
    template<class Attempt, class Backoff, class Status>
    Status run(Attempt attempt, Backoff backoff, Status busy, Status aborted) const {
        while (!stopping()) {
            bool invoked = false;
            const Status result = attempt(invoked);
            if (invoked || result != busy) return result;
            if (!stopping()) backoff();
        }
        return aborted;
    }
};
}
