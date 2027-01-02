#pragma once

#include <stddef.h>
#include <stdint.h>

// Platform-neutral lifecycle around the RX/TX ring IO contract used by
// RzRings. The owner must serialize every call to a Session externally. The
// class deliberately contains no lock and no large local arrays.
namespace rz616 {
namespace dma {

constexpr uint32_t PageBytes = 4096;
constexpr uint32_t MaxPages = 800;
constexpr uint32_t MaxSlots = MaxPages;

enum class AllocateResult : uint8_t {
    CleanFailure,
    Success,
    DirtyFailure,
};

enum class Phase : uint8_t {
    Idle,
    Open,
    Retiring,
    Closed,
    Quarantined,
};

enum class SlotState : uint8_t {
    Free,
    Busy,
    Active,
    Isolated,
};

enum class Failure : uint8_t {
    None,
    InvalidRequest,
    PageBudget,
    SlotBudget,
    BackendAllocate,
    InvalidDeviceAddress,
    BackendSync,
    BackendRelease,
    OutstandingKey,
    OrphanCleanup,
    UnexpectedState,
};

struct Stats {
    Phase phase = Phase::Idle;
    Failure failure = Failure::None;
    uint32_t pages = 0;
    uint32_t active = 0;
    uint32_t reserved = 0;
    uint32_t quarantined = 0;
    uint32_t lastKey = 0;
};

template <typename Backend>
class Session {
public:
    using Resource = typename Backend::Resource;

    Session() = default;
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    Backend &backend() { return backend_; }
    const Backend &backend() const { return backend_; }

    bool begin() {
        if (phase_ != Phase::Idle)
            return phase_ == Phase::Open;
        phase_ = Phase::Open;
        failure_ = Failure::None;
        return true;
    }

    // bytes is the caller-visible capacity. The backend receives a page-rounded
    // capacity and must return one contiguous 32-bit device segment.
    bool allocate(uint32_t bytes, uint32_t &key, uint32_t &iova, void *&cpu) {
        key = 0;
        iova = 0;
        cpu = nullptr;

        if (phase_ != Phase::Open || bytes == 0 ||
            bytes > MaxPages * PageBytes) {
            note(Failure::InvalidRequest, false);
            return false;
        }
        const uint32_t pages = (bytes + PageBytes - 1u) / PageBytes;
        if (pages > MaxPages - pages_) {
            note(Failure::PageBudget, false);
            return false;
        }

        Entry *entry = freeEntry();
        if (!entry) {
            note(Failure::SlotBudget, false);
            return false;
        }

        entry->state = SlotState::Busy;
        entry->key = 0;
        entry->iova = 0;
        entry->pages = pages;
        pages_ += pages;
        ++reserved_;

        uint32_t candidateIova = 0;
        void *candidateCpu = nullptr;
        const AllocateResult result = backend_.allocate(
            bytes, pages * PageBytes, entry->resource, candidateIova, candidateCpu);
        if (result == AllocateResult::CleanFailure) {
            releaseReservation(*entry);
            note(Failure::BackendAllocate, false);
            return false;
        }
        if (result == AllocateResult::DirtyFailure) {
            isolate(*entry, true);
            note(Failure::BackendAllocate, true);
            return false;
        }
        if (result != AllocateResult::Success) {
            isolate(*entry, true);
            note(Failure::BackendAllocate, true);
            return false;
        }

        if (!validDeviceRange(candidateIova, bytes) || !candidateCpu ||
            (reinterpret_cast<uintptr_t>(candidateCpu) & (PageBytes - 1u)) != 0) {
            if (backend_.release(entry->resource) && backend_.clean(entry->resource)) {
                releaseReservation(*entry);
                note(Failure::InvalidDeviceAddress, false);
            } else {
                isolate(*entry, true);
                note(Failure::InvalidDeviceAddress, true);
            }
            return false;
        }

        uint32_t candidateKey = 0;
        if (!nextKey(&candidateKey)) {
            if (backend_.release(entry->resource) && backend_.clean(entry->resource)) {
                releaseReservation(*entry);
                note(Failure::SlotBudget, false);
            } else {
                isolate(*entry, true);
                note(Failure::BackendRelease, true);
            }
            return false;
        }

        entry->key = candidateKey;
        entry->iova = candidateIova;
        entry->state = SlotState::Active;
        --reserved_;
        ++active_;
        lastKey_ = candidateKey;
        key = candidateKey;
        iova = candidateIova;
        cpu = candidateCpu;
        return true;
    }

    bool synchronize(uint32_t key, bool toDevice) {
        if (phase_ != Phase::Open || !key)
            return false;

        Entry *entry = findKey(key);
        if (!entry || entry->state != SlotState::Active)
            return false;

        if (!backend_.synchronize(entry->resource, toDevice)) {
            isolate(*entry, true);
            note(Failure::BackendSync, true);
            return false;
        }
        return true;
    }

    // drop is accepted only after the bridge has independently confirmed the
    // hardware stopped. beginRetire is that trusted boundary.
    bool drop(uint32_t key) {
        if (phase_ != Phase::Retiring || !key)
            return false;

        Entry *entry = findKey(key);
        if (!entry || (entry->state != SlotState::Active &&
                       entry->state != SlotState::Isolated))
            return false;

        const bool wasActive = entry->state == SlotState::Active;
        const bool released = backend_.release(entry->resource);
        const bool clean = backend_.clean(entry->resource);
        if (!released || !clean) {
            isolate(*entry, true);
            note(Failure::BackendRelease, true);
            return false;
        }

        releaseReservation(*entry, wasActive);
        return true;
    }

    // The hardware must already be stopped and the provider bus master bit
    // read back as clear. Active keys must have been dropped by RzRings retire;
    // unkeyed partial allocations are recovered here only when their backend
    // unmap/complete is provably clean.
    bool finishRetire() {
        if (phase_ == Phase::Closed)
            return pages_ == 0 && reserved_ == 0 && active_ == 0 && quarantined_ == 0;
        if (phase_ != Phase::Retiring)
            return false;

        for (uint32_t i = 0; i < MaxSlots; ++i) {
            Entry &entry = entries_[i];
            if (entry.state != SlotState::Isolated || entry.key)
                continue;
            if (backend_.release(entry.resource) && backend_.clean(entry.resource)) {
                entry.resource = Resource{};
                entry.state = SlotState::Free;
                entry.pages = 0;
                if (reserved_)
                    --reserved_;
                --pages_;
                --quarantined_;
            } else {
                note(Failure::OrphanCleanup, true);
                return false;
            }
        }

        if (reserved_ || active_ || quarantined_) {
            const Failure reason = active_ ? Failure::OutstandingKey
                                           : Failure::OrphanCleanup;
            note(reason, true);
            return false;
        }

        for (uint32_t i = 0; i < MaxSlots; ++i) {
            if (entries_[i].state != SlotState::Free)
                return false;
        }
        if (pages_ != 0)
            return false;

        phase_ = Phase::Closed;
        return true;
    }

    bool beginRetire() {
        if (phase_ == Phase::Retiring || phase_ == Phase::Closed)
            return true;
        if (phase_ != Phase::Open && phase_ != Phase::Quarantined)
            return false;
        phase_ = Phase::Retiring;
        return true;
    }

    bool resetAfterCleanRetire() {
        if (phase_ == Phase::Idle)
            return true;
        if (phase_ != Phase::Closed || pages_ != 0 || reserved_ != 0 ||
            active_ != 0 || quarantined_ != 0)
            return false;
        phase_ = Phase::Idle;
        failure_ = Failure::None;
        return true;
    }

    bool healthy() const {
        return phase_ != Phase::Quarantined && quarantined_ == 0;
    }

    bool clean() const {
        if (phase_ == Phase::Idle)
            return pages_ == 0 && reserved_ == 0 && active_ == 0 && quarantined_ == 0;
        return phase_ == Phase::Closed && pages_ == 0 && reserved_ == 0 &&
               active_ == 0 && quarantined_ == 0;
    }

    Stats stats() const {
        Stats result;
        result.phase = phase_;
        result.failure = failure_;
        result.pages = pages_;
        result.active = active_;
        result.reserved = reserved_;
        result.quarantined = quarantined_;
        result.lastKey = lastKey_;
        return result;
    }

private:
    struct Entry {
        Resource resource{};
        uint32_t key = 0;
        uint32_t iova = 0;
        uint32_t pages = 0;
        SlotState state = SlotState::Free;
    };

    Backend backend_{};
    Entry entries_[MaxSlots] = {};
    Phase phase_ = Phase::Idle;
    Failure failure_ = Failure::None;
    uint32_t pages_ = 0;
    uint32_t active_ = 0;
    uint32_t reserved_ = 0;
    uint32_t quarantined_ = 0;
    uint32_t lastKey_ = 0;

    static bool validDeviceRange(uint32_t base, uint32_t length) {
        if (!base || !length || (base & (PageBytes - 1u)) != 0)
            return false;
        const uint64_t end = static_cast<uint64_t>(base) + length - 1;
        return end <= UINT32_MAX;
    }

    Entry *freeEntry() {
        for (uint32_t i = 0; i < MaxSlots; ++i) {
            if (entries_[i].state == SlotState::Free)
                return &entries_[i];
        }
        return nullptr;
    }

    Entry *findKey(uint32_t key) {
        if (key > 0 && key <= MaxSlots) {
            Entry &fast = entries_[key - 1u];
            if (fast.state != SlotState::Free && fast.key == key)
                return &fast;
        }
        for (uint32_t i = 0; i < MaxSlots; ++i) {
            if (entries_[i].state != SlotState::Free && entries_[i].key == key)
                return &entries_[i];
        }
        return nullptr;
    }

    bool nextKey(uint32_t *out) {
        if (!out || lastKey_ == UINT32_MAX)
            return false;
        uint32_t candidate = lastKey_ + 1;
        if (!candidate)
            return false;
        for (;;) {
            bool used = false;
            for (uint32_t i = 0; i < MaxSlots; ++i) {
                if (entries_[i].state != SlotState::Free &&
                    entries_[i].key == candidate) {
                    used = true;
                    break;
                }
            }
            if (!used) {
                *out = candidate;
                return true;
            }
            if (candidate == UINT32_MAX)
                return false;
            ++candidate;
        }
    }

    void isolate(Entry &entry, bool countedActive) {
        if (entry.state == SlotState::Active && countedActive)
            --active_;
        if (entry.state != SlotState::Isolated)
            ++quarantined_;
        entry.state = SlotState::Isolated;
    }

    void releaseReservation(Entry &entry, bool wasActive = false) {
        if (entry.state == SlotState::Busy && reserved_)
            --reserved_;
        if (wasActive && active_)
            --active_;
        if (entry.state == SlotState::Isolated && quarantined_)
            --quarantined_;
        if (entry.pages <= pages_)
            pages_ -= entry.pages;
        entry.resource = Resource{};
        entry.key = 0;
        entry.iova = 0;
        entry.pages = 0;
        entry.state = SlotState::Free;
    }

    void note(Failure reason, bool quarantine) {
        failure_ = reason;
        if (quarantine)
            phase_ = Phase::Quarantined;
    }
};

} // namespace dma
} // namespace rz616
