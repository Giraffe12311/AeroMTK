#pragma once
#include <stdint.h>

namespace airport_recovery {
// Called only by the worker. Never use lack of IP connectivity, a silent
// network or one burst of backpressure as evidence of a stalled data path.
struct Watch {
    uint64_t lastPoll = 0, since = 0, lastDrop = 0;
    uint32_t sent = 0, delivered = 0, freed = 0, drops = 0, first = 0;
    bool ready = false, tracking = false;

    bool stalled(uint64_t now, bool online, uint32_t tx, uint32_t rx,
                 uint32_t txFree, uint32_t exhausted) {
        const bool progress = !online || !ready || now < lastPoll || now - lastPoll > 2000 ||
                              tx != sent || rx != delivered || txFree != freed;
        const bool failed = exhausted != drops;
        lastPoll = now;
        ready = online;
        sent = tx;
        delivered = rx;
        freed = txFree;
        if (progress || (tracking && now - lastDrop > 2000)) tracking = false;
        if (failed && !progress) {
            if (!tracking) { tracking = true; first = drops; since = now; }
            lastDrop = now;
        }
        drops = exhausted;
        return failed && tracking && now - since >= 6000 && drops - first >= 32;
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

// Never reprogram a DMA ring without positive stop, retirement and clean
// ownership evidence. The caller serializes this against provider shutdown.
template<class Bridge, class Activate, class Verify>
bool restart(Bridge& bridge, Activate activate, Verify verify) {
    if (!bridge.stopAndRetire() || !bridge.hardwareSafe() ||
        !bridge.prepareForNextSession()) return false;
    if (activate() && verify() && !bridge.runtimeFailed()) return true;
    // A partial new activation can already own DMA. Quarantine forbids
    // reuse but must not skip stopping the newly programmed hardware.
    if (bridge.needsCleanup()) (void)bridge.stopAndRetire();
    return false;
}
}
