#include "AeroMTK.hpp"
#include <kern/clock.h>
#include <IOKit/IOLib.h>
#include <IOKit/network/IOOutputQueue.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <kern/clock.h>
#include <sys/errno.h>
#include <string.h>

// Placement new for freestanding -mkernel C++ (no <new> header)
inline void* operator new(size_t, void* p) noexcept { return p; }

extern "C" bool _ZN18IONetworkInterface19setInterfaceSubTypeEj(IONetworkInterface* iface, uint32_t subType);
extern "C" bool _ZN6CCPipe9startPipeEv(CCPipe* pipe);

namespace {

constexpr uint32_t kExpectedPciId = 0x061614c3u;

struct RZChannelSpec {
    uint8_t  ch;
    uint8_t  pad;
    uint16_t flags;
};

static const RZChannelSpec kChannels[38] = {
    {  1, 0, 0x008a }, {  2, 0, 0x008a }, {  3, 0, 0x008a }, {  4, 0, 0x008a },
    {  5, 0, 0x008a }, {  6, 0, 0x008a }, {  7, 0, 0x008a }, {  8, 0, 0x008a },
    {  9, 0, 0x008a }, { 10, 0, 0x008a }, { 11, 0, 0x008a }, { 12, 0, 0x008a },
    { 13, 0, 0x008a },
    { 36, 0, 0x0092 }, { 40, 0, 0x0092 }, { 44, 0, 0x0092 }, { 48, 0, 0x0092 },
    { 52, 0, 0x0192 }, { 56, 0, 0x0192 }, { 60, 0, 0x0192 }, { 64, 0, 0x0192 },
    {100, 0, 0x0192 }, {104, 0, 0x0192 }, {108, 0, 0x0192 }, {112, 0, 0x0192 },
    {116, 0, 0x0192 }, {120, 0, 0x0192 }, {124, 0, 0x0192 }, {128, 0, 0x0192 },
    {132, 0, 0x0192 }, {136, 0, 0x0192 }, {140, 0, 0x0192 }, {144, 0, 0x0192 },
    {149, 0, 0x0092 }, {153, 0, 0x0092 }, {157, 0, 0x0092 }, {161, 0, 0x0092 },
    {165, 0, 0x0092 },
};
static constexpr uint32_t kChannelCount = sizeof(kChannels) / sizeof(kChannels[0]);

static inline uint16_t makeChSpec(uint16_t ch, uint8_t bw = 0, uint8_t centerCh = 0) {
    return airport_phy::makeChSpec(static_cast<uint8_t>(ch & 0xffu), bw, centerCh);
}

struct LiveMetricsArg {
    int                          rssi;
    airport_phy::LivePhySnapshot phy;
};

static inline uint64_t nowNs() {
    uint64_t t = 0;
    clock_get_uptime(&t);
    absolutetime_to_nanoseconds(t, &t);
    return t;
}

static bool resolvePhyInfo(const rz616_wifi_link_info& link, uint8_t& mode, uint8_t& nss, uint8_t& mcs) {
    if (link.reserved[0] == 0) return false;
    mode = rz616_unpack_phy_mode(link.reserved[0]);
    nss  = rz616_unpack_phy_nss(link.reserved[0]);
    mcs  = link.reserved[1];
    return nss != 0;
}

} // namespace

// ============================================================================
// AeroMTK (IO80211Controller)
// ============================================================================
OSDefineMetaClassAndStructors(AeroMTK, IO80211Controller);

bool AeroMTK::init(OSDictionary* properties) {
    if (!IO80211Controller::init(properties)) return false;
    setPowerOn(true);
    fFwNotified = false;
    return true;
}

void AeroMTK::free() {
    if (fCore) {
        fCore->~Mt7922Core();
        IOFreeData(fCore, sizeof(Mt7922Core));
        fCore = nullptr;
    }
    if (fScratch) {
        IOFreeData(fScratch, sizeof(WorkerScratch));
        fScratch = nullptr;
    }
    if (fScanCache) {
        IOFreeData(fScanCache, kMaxScanCache * sizeof(rz616_beacon_msg));
        fScanCache = nullptr;
    }
    if (fTxBuf) {
        IOFreeData(fTxBuf, kTxRingCap * kTxSlotStride);
        fTxBuf = nullptr;
    }
    if (fTxLock) {
        IOSimpleLockFree(fTxLock);
        fTxLock = nullptr;
    }
    if (fRingBridge) {
        fRingBridge->~RzRingsBridge();
        IOFreeData(fRingBridge, sizeof(rz616::RzRingsBridge));
        fRingBridge = nullptr;
    }
    if (fHwLock) {
        IOLockFree(fHwLock);
        fHwLock = nullptr;
    }
    if (fGate) {
        if (fWorkQueue) fWorkQueue->removeEventSource(fGate);
        fGate->release();
        fGate = nullptr;
    }
    releaseLogging();
    if (fMedium) {
        fMedium->release();
        fMedium = nullptr;
    }
    if (fWorkQueue) {
        fWorkQueue->release();
        fWorkQueue = nullptr;
    }
    if (fOwnWorkLoop) {
        fOwnWorkLoop->release();
        fOwnWorkLoop = nullptr;
    }
    IO80211Controller::free();
}

bool AeroMTK::buildLogging() {
    uint8_t* pipeOpts = static_cast<uint8_t*>(IOMallocZeroData(0x350));
    uint8_t* streamOpts = static_cast<uint8_t*>(IOMallocZeroData(0x358));
    if (!pipeOpts || !streamOpts) {
        if (pipeOpts) IOFreeData(pipeOpts, 0x350);
        if (streamOpts) IOFreeData(streamOpts, 0x358);
        return false;
    }

    *reinterpret_cast<uint64_t*>(pipeOpts + 0x10) = 0x10000;
    *reinterpret_cast<uint64_t*>(pipeOpts + 0x18) = 0x6666;
    *reinterpret_cast<uint32_t*>(pipeOpts + 0x20) = 1000;
    strlcpy(reinterpret_cast<char*>(pipeOpts + 0x24), "AeroMTK", 0x100);
    strlcpy(reinterpret_cast<char*>(pipeOpts + 0x124), "AeroMTK", 0x100);
    *reinterpret_cast<uint64_t*>(pipeOpts + 0x224) = 0x200200000ULL;
    strlcpy(reinterpret_cast<char*>(pipeOpts + 0x244), "WiFi", 0x100);

    fLogPipe = CCPipe::withOwnerNameCapacity(
        this, "org.aeromtk.AeroMTK", "AeroMTK",
        reinterpret_cast<const CCPipeOptions*>(pipeOpts));
    if (fLogPipe) {
        uint64_t hdr = 0x7373000000000006ULL;
        OSData* hdrData = OSData::withBytes(&hdr, 8);
        *reinterpret_cast<uint64_t*>(streamOpts + 0x08) = 0xffffffff00000005ULL;
        *reinterpret_cast<uint64_t*>(streamOpts + 0x18) = 3;
        *reinterpret_cast<uint16_t*>(streamOpts + 0x150) = 0x96;
        if (hdrData) *reinterpret_cast<OSData**>(streamOpts + 0x148) = hdrData;
        strlcpy(reinterpret_cast<char*>(streamOpts + 0x58), "AeroMTK", 0xf0);
        fLogStream = CCLogStream::withPipeAndName(
            fLogPipe, "AeroMTK", reinterpret_cast<const CCStreamOptions*>(streamOpts));
        if (hdrData) hdrData->release();
        _ZN6CCPipe9startPipeEv(fLogPipe);
    }

    bzero(pipeOpts + 0x18, 0x338);
    bzero(streamOpts, 0x358);
    *reinterpret_cast<uint64_t*>(pipeOpts + 0x00) = 0x200000001ULL;
    *reinterpret_cast<uint64_t*>(pipeOpts + 0x08) = 6;
    *reinterpret_cast<uint64_t*>(pipeOpts + 0x10) = 0x40;
    strlcpy(reinterpret_cast<char*>(pipeOpts + 0x24), "AeroMTK", 0x100);
    strlcpy(reinterpret_cast<char*>(pipeOpts + 0x124), "AeroMTK-fault", 0x100);
    strlcpy(reinterpret_cast<char*>(pipeOpts + 0x244), "WiFi", 0x100);

    fFaultPipe = CCPipe::withOwnerNameCapacity(
        this, "org.aeromtk.AeroMTK", "AeroMTK-fault",
        reinterpret_cast<const CCPipeOptions*>(pipeOpts));
    if (fFaultPipe) {
        *reinterpret_cast<uint32_t*>(streamOpts + 0x00) = 1;
        *reinterpret_cast<uint64_t*>(streamOpts + 0x08) = 0xffffffffffffffffULL;
        fFaultStream = CCDataStream::withPipeAndName(
            fFaultPipe, "AeroMTK-fault", reinterpret_cast<const CCStreamOptions*>(streamOpts));
        if (!_ZN6CCPipe9startPipeEv(fFaultPipe)) {
            if (fFaultStream) {
                fFaultStream->release();
                fFaultStream = nullptr;
            }
        }
    }
    if (fFaultStream && fOwnWorkLoop) {
        fCCFaultReporter = CCFaultReporter::withStreamWorkloop(fFaultStream, fOwnWorkLoop);
    }
    if (fCCFaultReporter) {
        fFaultReporter = IO80211FaultReporter::allocWithParams(fCCFaultReporter);
    }

    IOFreeData(pipeOpts, 0x350);
    IOFreeData(streamOpts, 0x358);
    return (fLogStream != nullptr && fFaultReporter != nullptr);
}

void AeroMTK::releaseLogging() {
    if (fFaultReporter) { fFaultReporter->release(); fFaultReporter = nullptr; }
    if (fCCFaultReporter) { fCCFaultReporter->release(); fCCFaultReporter = nullptr; }
    if (fFaultStream) { fFaultStream->release(); fFaultStream = nullptr; }
    if (fFaultPipe) { fFaultPipe->release(); fFaultPipe = nullptr; }
    if (fLogStream) { fLogStream->release(); fLogStream = nullptr; }
    if (fLogPipe) { fLogPipe->release(); fLogPipe = nullptr; }
}

bool AeroMTK::start(IOService* provider) {
    IOLog("AeroMTK: stage 1 skeleton start\n");
    fPci = OSDynamicCast(IOPCIDevice, provider);
    if (!fPci) {
        IOLog("AeroMTK: provider is not IOPCIDevice\n");
        return false;
    }
    const uint32_t pciId = fPci->extendedConfigRead32(0);
    if (pciId != kExpectedPciId) {
        IOLog("AeroMTK: unexpected PCI ID 0x%08x\n", pciId);
        return false;
    }

    fOwnWorkLoop = IOWorkLoop::workLoop();
    if (!fOwnWorkLoop) return false;
    fWorkLoop = fOwnWorkLoop;

    if (!buildLogging()) {
        IOLog("AeroMTK: CoreCapture log setup failed\n");
        return false;
    }

    fWorkQueue = IO80211WorkQueue::workQueue();
    if (!fWorkQueue) {
        releaseLogging();
        return false;
    }
    fGate = IOCommandGate::commandGate(this, nullptr);
    if (!fGate || fWorkQueue->addEventSource(fGate) != kIOReturnSuccess) {
        if (fGate) { fGate->release(); fGate = nullptr; }
        releaseLogging();
        return false;
    }

    fHwLock = IOLockAlloc();
    fTxLock = IOSimpleLockAlloc();
    void* rbMem = IOMallocZeroData(sizeof(rz616::RzRingsBridge));
    void* coreMem = IOMallocZeroData(sizeof(Mt7922Core));
    fScanCache = static_cast<rz616_beacon_msg*>(IOMallocZeroData(kMaxScanCache * sizeof(rz616_beacon_msg)));
    fTxBuf = static_cast<uint8_t*>(IOMallocZeroData(kTxRingCap * kTxSlotStride));
    fScratch = static_cast<WorkerScratch*>(IOMallocZeroData(sizeof(WorkerScratch)));
    if (!fHwLock || !fTxLock || !rbMem || !coreMem || !fScanCache || !fTxBuf || !fScratch) {
        if (rbMem) IOFreeData(rbMem, sizeof(rz616::RzRingsBridge));
        if (coreMem) IOFreeData(coreMem, sizeof(Mt7922Core));
        return false;
    }
    fRingBridge = new (rbMem) rz616::RzRingsBridge();
    fCore = new (coreMem) Mt7922Core();

    rz616::dma::ReadinessProof proof{};
    fPci->setBusMasterEnable(false);
    if (!fRingBridge->attach(fPci, proof)) {
        IOLog("AeroMTK: RzRingsBridge::attach failed\n");
        return false;
    }
    fCore->bind(fRingBridge, &fWorker.stopRequested);

    if (!IO80211Controller::start(provider)) {
        IOLog("AeroMTK: IO80211Controller::start failed\n");
        return false;
    }

    setProperty("aeromtk-stage", 4u, 32);
    setProperty("aeromtk-pci-id", pciId, 32);
    setProperty("aeromtk-wfdma", "pending");
    setProperty("aeromtk-fw", "pending");

    IOLockLock(fHwLock);
    fWorker.startLocked();
    __atomic_store_n(&fStarted, true, __ATOMIC_RELEASE);
    if (kernel_thread_start(&AeroMTK::workerEntry, this, &fWorkerThread) != KERN_SUCCESS) {
        __atomic_store_n(&fStarted, false, __ATOMIC_RELEASE);
        fWorker.finishLocked([&](void* event) { IOLockWakeup(fHwLock, event, false); });
        IOLockUnlock(fHwLock);
        IOLog("AeroMTK: failed to start kernel worker thread\n");
        return false;
    }
    IOLockUnlock(fHwLock);
    registerService();
    IOLog("AeroMTK: stage 2 start complete (pci=0x%08x), worker launched\n", pciId);
    return true;
}

void AeroMTK::stop(IOService* provider) {
    IOLog("AeroMTK: stop\n");
    fWorker.cancel(); // Interrupt firmware waits before acquiring the hardware lock.
    __atomic_store_n(&fStarted, false, __ATOMIC_RELEASE);
    if (fHwLock) {
        IOLockLock(fHwLock);
        fScanTicket.abort();
        fJoinRequested = fLeaveRequested = false;
        kwpa2_wipe(&fPendingJoin, sizeof(fPendingJoin));
        IOLockWakeup(fHwLock, &fWorkEvent, false);
        fWorker.waitLocked([&](void* event) {
            uint64_t deadline = 0;
            clock_interval_to_deadline(3000, 1000000, &deadline);
            if (IOLockSleepDeadline(fHwLock, event, deadline, THREAD_UNINT) == THREAD_TIMED_OUT)
                IOLog("AeroMTK: still waiting for worker before DMA shutdown\n");
        });
        __atomic_store_n(&fFwReady, false, __ATOMIC_RELEASE);
        IOLockUnlock(fHwLock);
    }
    clearStoredKey();
    if (fWorkerThread) {
        thread_deallocate(fWorkerThread);
        fWorkerThread = nullptr;
    }
    deactivateHardware();
    IO80211Controller::stop(provider);
}

IOReturn AeroMTK::publishPortsGated(OSObject* owner, void*, void*, void*, void*) {
    AeroMTK* self = OSDynamicCast(AeroMTK, owner);
    if (!self || !self->started() || self->fPortPublished) return kIOReturnSuccess;
    self->setProperty(kIOMACAddress, self->fMac, sizeof(self->fMac));
    self->publishInterface();
    self->publishEther();
    self->fPortPublished = (self->fWifiIface != nullptr && self->fEtherIface != nullptr);
    if (self->fPortPublished) {
        self->fEtherIface->registerService();
    }
    return self->fPortPublished ? kIOReturnSuccess : kIOReturnNoResources;
}

void AeroMTK::workerEntry(void* parameter, wait_result_t) {
    AeroMTK* self = static_cast<AeroMTK*>(parameter);
    if (self) {
        self->workerMain();
        IOLockLock(self->fHwLock);
        self->fWorker.finishLocked([&](void* event) { IOLockWakeup(self->fHwLock, event, false); });
        IOLockUnlock(self->fHwLock); // Final access to the controller.
    }
    thread_terminate(current_thread());
}

IOReturn AeroMTK::workerAction(IOCommandGate::Action action, void* a0, void* a1,
                                    void* a2, void* a3) {
    // stop() may own the family gate. Never queue a blocking runAction behind
    // it while stop() waits for this worker. attemptAction is synchronous.
    if (!fGate) return kIOReturnNotReady;
    struct Call {
        IOCommandGate::Action fn;
        void* args[4];
        bool* entered;
    };
    return fWorker.run([&](bool& invoked) -> IOReturn {
        Call call{action, {a0,a1,a2,a3}, &invoked};
        return fGate->attemptAction([](OSObject* owner, void* arg, void*, void*, void*) -> IOReturn {
            auto* c = static_cast<Call*>(arg);
            *c->entered = true;
            if (static_cast<AeroMTK*>(owner)->stopping()) return kIOReturnAborted;
            return c->fn(owner, c->args[0], c->args[1], c->args[2], c->args[3]);
        }, &call);
    }, [] { IOSleep(1); }, IOReturn(kIOReturnCannotLock), IOReturn(kIOReturnAborted));
}

IOReturn AeroMTK::etherBoundGated(OSObject* owner, void*, void*, void*, void*) {
    auto* self = OSDynamicCast(AeroMTK, owner);
    if (!self || !self->started()) return kIOReturnSuccess;
    self->setProperty("aeromtk-state", "bound");
    if (self->isPowerOn()) {
        self->notifyAvailable();
        self->postEvent(1, nullptr, 0); // APPLE80211_M_POWER_CHANGED
    }
    return kIOReturnSuccess;
}

IOReturn AeroMTK::pushScanGated(OSObject* owner, void* a0, void*, void*, void*) {
    auto* self = OSDynamicCast(AeroMTK, owner);
    if (self && self->started() && self->fHwLock) {
        if (a0) {
            IOLockLock(self->fHwLock);
            const bool valid = self->fScanTicket.finish(static_cast<uint32_t>(reinterpret_cast<uintptr_t>(a0)));
            IOLockUnlock(self->fHwLock);
            if (!valid) return kIOReturnAborted;
        }
        self->pushScanResultsLocked(a0 != nullptr);
    }
    return kIOReturnSuccess;
}

IOReturn AeroMTK::joinBeginGated(OSObject* owner, void* a0, void*, void*, void*) {
    auto* self = OSDynamicCast(AeroMTK, owner);
    const uint32_t seq = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(a0));
    if (!self || !self->isPowerOn() || seq != __atomic_load_n(&self->fCmdSeq, __ATOMIC_ACQUIRE)) {
        return kIOReturnAborted;
    }
    if (self->fLinkState == 2) {
        self->linkDownLocked("switching");
    }
    self->fLinkState = 1;
    self->setProperty("aeromtk-link", "joining");
    return kIOReturnSuccess;
}

IOReturn AeroMTK::joinReuseGated(OSObject* owner, void* a0, void*, void*, void*) {
    auto* self = OSDynamicCast(AeroMTK, owner);
    const uint32_t seq = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(a0));
    if (!self || !self->isPowerOn() || seq != __atomic_load_n(&self->fCmdSeq, __ATOMIC_ACQUIRE)) {
        return kIOReturnAborted;
    }
    if (self->fLinkState != 2) return kIOReturnNotReady;
    self->reportJoinResult(true);
    return kIOReturnSuccess;
}

IOReturn AeroMTK::roamPauseTxGated(OSObject* owner, void* a0, void*, void*, void*) {
    auto* self = OSDynamicCast(AeroMTK, owner);
    const uint32_t seq = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(a0));
    if (!self || !self->isPowerOn() || self->fLinkState != 2 ||
        seq != __atomic_load_n(&self->fCmdSeq, __ATOMIC_ACQUIRE)) {
        return kIOReturnAborted;
    }
    // Pause TX and flush stale frames without emitting a disruptive link-down event
    // so TCP sessions and DHCP leases stay intact across a fast same-SSID roam.
    if (self->fTxLock) {
        IOSimpleLockLock(self->fTxLock);
        self->fDataActive = false;
        __atomic_fetch_add(&self->fTxFlushed, self->fTxCount, __ATOMIC_RELAXED);
        self->fTxCount = 0;
        self->fTxHead = 0;
        IOSimpleLockUnlock(self->fTxLock);
    }
    return kIOReturnSuccess;
}

IOReturn AeroMTK::roamCommitGated(OSObject* owner, void* a0, void* a1, void* a2, void*) {
    auto* self = OSDynamicCast(AeroMTK, owner);
    auto* info = static_cast<const rz616_wifi_link_info*>(a0);
    const uint32_t seq = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(a1));
    const bool restored = (a2 != nullptr);
    if (!self || !info) return kIOReturnBadArgument;
    if (!self->isPowerOn() || self->fLinkState != 2 ||
        seq != __atomic_load_n(&self->fCmdSeq, __ATOMIC_ACQUIRE)) {
        return kIOReturnAborted;
    }
    memcpy(&self->fLink, info, sizeof(self->fLink));
    if (self->fTxLock) {
        IOSimpleLockLock(self->fTxLock);
        self->fDataActive = true;
        IOSimpleLockUnlock(self->fTxLock);
    }
    self->fLastLqmNs = 0;
    if (self->fCore) {
        const auto& snap = self->fCore->livePhy();
        self->fLiveGiNs = snap.giNs;
        self->fLiveChSpec = snap.chSpec;
        self->setProperty("aeromtk-hw-crypto", self->fCore->hwCryptoMode());
        self->setProperty("aeromtk-phy-source", snap.fromPrxv ? "prxv" : "assoc");
        self->setProperty("aeromtk-phy-mode", airport_phy::LivePhyTracker::modeName(snap.phyMode));
        self->setProperty("aeromtk-phy-bw", airport_phy::bwToMhz(snap.bw), 32);
        self->setProperty("aeromtk-phy-rate", snap.rateMbps, 32);
        self->setProperty("aeromtk-phy-gi", snap.giNs, 32);
    }
    if (!restored) {
        uint8_t evD4[0x14] = {};
        *reinterpret_cast<uint16_t*>(evD4 + 2) = 0xffff;
        memcpy(evD4 + 4, info->bssid, 6);
        self->postEvent(0xd4, evD4, sizeof(evD4));

        uint8_t evD8[0x10] = {};
        memcpy(evD8, info->bssid, 6);
        evD8[6] = 1;
        *reinterpret_cast<uint16_t*>(evD8 + 8) = 0xff;
        self->postEvent(0xd8, evD8, sizeof(evD8));
    }
    const uint64_t speed = static_cast<uint64_t>(self->fLink.rateMbps) * 1000000ULL;
    if (speed != 0ULL) {
        self->fReportedLinkSpeed = speed;
        self->setLinkStatus(kIONetworkLinkValid | kIONetworkLinkActive, self->fMedium, speed, nullptr);
    }
    self->postLqm();
    return kIOReturnSuccess;
}

IOReturn AeroMTK::linkUpGated(OSObject* owner, void* a0, void* a1, void*, void*) {
    auto* self = OSDynamicCast(AeroMTK, owner);
    auto* info = static_cast<const rz616_wifi_link_info*>(a0);
    const uint32_t seq = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(a1));
    if (!self || !info) return kIOReturnBadArgument;
    if (!self->isPowerOn() || seq != __atomic_load_n(&self->fCmdSeq, __ATOMIC_ACQUIRE)) {
        return kIOReturnAborted;
    }
    self->linkUpLocked(*info);
    return kIOReturnSuccess;
}

IOReturn AeroMTK::linkDownGated(OSObject* owner, void* a0, void*, void*, void*) {
    auto* self = OSDynamicCast(AeroMTK, owner);
    if (self) self->linkDownLocked(static_cast<const char*>(a0));
    return kIOReturnSuccess;
}

IOReturn AeroMTK::joinFailGated(OSObject* owner, void* a0, void* a1, void*, void*) {
    auto* self = OSDynamicCast(AeroMTK, owner);
    const uint32_t seq = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(a0));
    const bool hwDisconnected = (a1 != nullptr);
    if (!self || seq != __atomic_load_n(&self->fCmdSeq, __ATOMIC_ACQUIRE)) {
        return kIOReturnSuccess;
    }
    if (!hwDisconnected && self->fLinkState == 2) {
        // Target was rejected before touching hardware; preserve the live link.
        self->reportJoinResult(false);
        return kIOReturnSuccess;
    }
    if (self->fLinkState == 2) {
        // Hardware tore down the previous association; notify link down AND join fail.
        self->linkDownLocked("switch failed");
        self->reportJoinResult(false);
    } else {
        self->linkDownLocked("join failed");
    }
    return kIOReturnSuccess;
}

IOReturn AeroMTK::metricsGated(OSObject* owner, void* a0, void*, void*, void*) {
    auto* self = OSDynamicCast(AeroMTK, owner);
    auto* m = static_cast<const LiveMetricsArg*>(a0);
    if (!self || !m || self->fLinkState != 2) return kIOReturnSuccess;
    const int rssi = m->rssi;
    if (rssi >= -100 && rssi <= -10) {
        self->fLink.rssi = static_cast<int16_t>(rssi);
        self->postLqm();
    }
    if (m->phy.rateMbps != 0u) {
        self->fLink.rateMbps = m->phy.rateMbps;
        self->fLink.chFlags = m->phy.chFlags;
        self->fLink.reserved[0] = rz616_pack_phy_info(m->phy.phyMode, m->phy.nss);
        self->fLink.reserved[1] = m->phy.mcs;
        self->fLiveGiNs = m->phy.giNs;
        if (m->phy.chSpec != 0u) self->fLiveChSpec = m->phy.chSpec;

        const uint64_t wantSpeed = static_cast<uint64_t>(m->phy.rateMbps) * 1000000ULL;
        if (self->fReportedLinkSpeed != wantSpeed) {
            self->fReportedLinkSpeed = wantSpeed;
            self->setLinkStatus(kIONetworkLinkValid | kIONetworkLinkActive,
                                self->fMedium, wantSpeed, nullptr);
        }
    }
    const uint32_t flushed = __atomic_load_n(&self->fTxFlushed, __ATOMIC_RELAXED);
    const uint32_t submitted = __atomic_load_n(&self->fTxSubmitFailed, __ATOMIC_RELAXED);
    const uint32_t dropInactive = __atomic_load_n(&self->fTxDropStats.inactive, __ATOMIC_RELAXED);
    const uint32_t dropFull = __atomic_load_n(&self->fTxDropStats.full, __ATOMIC_RELAXED);
    const uint32_t dropBadLen = __atomic_load_n(&self->fTxDropStats.badLen, __ATOMIC_RELAXED);
    const uint32_t dropCopy = __atomic_load_n(&self->fTxDropStats.copyErr, __ATOMIC_RELAXED);
    const uint32_t rejected = dropInactive + dropFull + dropBadLen + dropCopy;
    const uint32_t txDrop = flushed + submitted + rejected;
    const uint32_t qPeak = __atomic_load_n(&self->fTxDropStats.qPeak, __ATOMIC_RELAXED);

    // Delta-only IORegistry updates: avoids ~38 kernel object allocations every 3 s when idle.
    auto* c = self->fScratch ? &self->fScratch->metricsCache : nullptr;
    const bool force = (!c || !c->valid);
    auto setU32 = [&](const char* key, uint32_t& cached, uint32_t val) {
        if (force || cached != val) {
            cached = val;
            self->setProperty(key, val, 32);
        }
    };
    auto setStr = [&](const char* key, const char*& cached, const char* val) {
        if (force || cached != val) {
            cached = val;
            self->setProperty(key, val);
        }
    };
    MetricsCache localFallback{};
    MetricsCache& mc = c ? *c : localFallback;

    setU32("aeromtk-tx-sent", mc.txSent, __atomic_load_n(&self->fTxSent, __ATOMIC_RELAXED));
    setU32("aeromtk-tx-drop", mc.txDrop, txDrop);
    setU32("aeromtk-tx-drop-flush", mc.txDropFlush, flushed);
    setU32("aeromtk-tx-drop-submit", mc.txDropSubmit, submitted);
    setU32("aeromtk-tx-drop-enqueue", mc.txDropEnqueue, rejected);
    setU32("aeromtk-tx-drop-inactive", mc.txDropInactive, dropInactive);
    setU32("aeromtk-tx-drop-full", mc.txDropFull, dropFull);
    setU32("aeromtk-tx-drop-badlen", mc.txDropBadLen, dropBadLen);
    setU32("aeromtk-tx-drop-copy", mc.txDropCopy, dropCopy);
    setU32("aeromtk-tx-q-peak", mc.txQPeak, qPeak);
    setU32("aeromtk-rx-ok", mc.rxOk, __atomic_load_n(&self->fRxDelivered, __ATOMIC_RELAXED));
    setU32("aeromtk-online-scan-busy", mc.onlineScanBusy, __atomic_load_n(&self->fOnlineScanBusy, __ATOMIC_RELAXED));
    setU32("aeromtk-scan-tx-wait", mc.scanTxWait, __atomic_load_n(&self->fScanTxWait, __ATOMIC_RELAXED));
    setU32("aeromtk-scan-tx-resumed", mc.scanTxResumed, __atomic_load_n(&self->fScanTxResumed, __ATOMIC_RELAXED));
    setU32("aeromtk-roam-ok", mc.roamOk, __atomic_load_n(&self->fRoamOk, __ATOMIC_RELAXED));
    setU32("aeromtk-roam-fail", mc.roamFail, __atomic_load_n(&self->fRoamFail, __ATOMIC_RELAXED));
    setU32("aeromtk-roam-restore", mc.roamRestore, __atomic_load_n(&self->fRoamRestore, __ATOMIC_RELAXED));
    if (self->fCore && __atomic_load_n(&self->fFwReady, __ATOMIC_ACQUIRE)) {
        setU32("aeromtk-tx-free", mc.txFree, self->fCore->txFreeConsumed());
        setU32("aeromtk-tx-deferred", mc.txDeferred, self->fCore->txDeferredCount());
        setU32("aeromtk-tx-recovered", mc.txRecovered, self->fCore->txRecoveredCount());
        setU32("aeromtk-tx-drop-submit-expired", mc.txSubExpired, self->fCore->txDropSubmitExpired());
        setU32("aeromtk-tx-drop-submit-exhausted", mc.txSubExhausted, self->fCore->txDropSubmitExhausted());
        setU32("aeromtk-tx-drop-submit-crypto", mc.txSubCrypto, self->fCore->txDropSubmitCrypto());
        setU32("aeromtk-tx-drop-submit-invalid", mc.txSubInvalid, self->fCore->txDropSubmitInvalid());
        setU32("aeromtk-wpa2-ok", mc.wpa2Ok, self->fCore->wpa2DecryptOk());
        setU32("aeromtk-wpa2-err", mc.wpa2Err, self->fCore->wpa2DecryptErr());
        setStr("aeromtk-hw-crypto", mc.hwCrypto, self->fCore->hwCryptoMode());
        setU32("aeromtk-hw-tx-enc", mc.hwTxEnc, self->fCore->hwTxEncryptOk());
        setU32("aeromtk-hw-rx-dec", mc.hwRxDec, self->fCore->hwRxDecryptOk());
        setU32("aeromtk-hw-crypto-err", mc.hwCryptoErr, self->fCore->hwCryptoErr());
        setU32("aeromtk-online-scan-done", mc.scanDone, self->fCore->onlineScanDoneCount());
        setU32("aeromtk-online-scan-cancel", mc.scanCancel, self->fCore->onlineScanCancelCount());
        setU32("aeromtk-online-scan-timeout", mc.scanTimeout, self->fCore->onlineScanTimeoutCount());
        setU32("aeromtk-last-scan-ms", mc.lastScanMs, self->fCore->lastScanDurationMs());
        setU32("aeromtk-last-scan-batches", mc.scanBatches, self->fCore->lastScanBatches());
        setU32("aeromtk-last-scan-seq-mismatch", mc.scanMismatch, self->fCore->lastScanMismatches());
        setU32("aeromtk-last-scan-invalid-count", mc.scanInvalid, self->fCore->lastScanInvalidCounts());
        setU32("aeromtk-last-scan-done-evt", mc.scanDoneEvt, self->fCore->lastScanDoneEvt());
        setU32("aeromtk-scan-short-events", mc.scanShort, self->fCore->scanShortEvents());
        setU32("aeromtk-last-scan-budget-ms", mc.scanBudget, self->fCore->scanBatchBudgetMs());
        setU32("aeromtk-scan-deadline-hits", mc.scanDeadline, self->fCore->scanDeadlineHits());
        setU32("aeromtk-last-scan-raw-wm", mc.scanTrace.wm, self->fCore->scanTrace().wm);
        setU32("aeromtk-last-scan-raw-wa", mc.scanTrace.wa, self->fCore->scanTrace().wa);
        setU32("aeromtk-last-scan-raw-data", mc.scanTrace.data, self->fCore->scanTrace().data);
        setU32("aeromtk-last-scan-raw-candidates", mc.scanTrace.candidates, self->fCore->scanTrace().candidates);
        setU32("aeromtk-last-scan-raw-padded", mc.scanTrace.padded, self->fCore->scanTrace().padded);
        setU32("aeromtk-last-scan-raw-wm-pre-cancel", mc.scanTrace.wmPreCancel, self->fCore->scanTrace().wmPreCancel);
        setU32("aeromtk-last-scan-raw-rx-events", mc.scanTrace.rxEvents, self->fCore->scanTrace().rxEvents);
        setU32("aeromtk-last-scan-raw-normal-mcu", mc.scanTrace.normalMcu, self->fCore->scanTrace().normalMcu);
        setU32("aeromtk-last-scan-raw-bad-event-len", mc.scanTrace.badEventLen, self->fCore->scanTrace().badEventLen);
        setU32("aeromtk-last-scan-raw-done-len", mc.scanTrace.doneLen, self->fCore->scanTrace().doneLen);
        setU32("aeromtk-last-scan-raw-routed", mc.scanTrace.routed, self->fCore->scanTrace().routed);
        setU32("aeromtk-last-scan-raw-accepted", mc.scanTrace.accepted, self->fCore->scanTrace().accepted);
        setU32("aeromtk-last-scan-raw-last", mc.scanTrace.last, self->fCore->scanTrace().last);
        setU32("aeromtk-last-scan-raw-last-ms", mc.scanTrace.lastMs, self->fCore->scanTrace().lastMs);
        setU32("aeromtk-last-scan-raw-done", mc.scanTrace.done, self->fCore->scanTrace().done);
        setU32("aeromtk-last-scan-raw-done-ms", mc.scanTrace.doneMs, self->fCore->scanTrace().doneMs);
        setU32("aeromtk-scan-submit-retries", mc.scanRetries, self->fCore->scanSubmitRetries());
        setU32("aeromtk-scan-submit-timeouts", mc.scanSubmitTimeouts, self->fCore->scanSubmitTimeouts());
        setU32("aeromtk-scan-away", mc.scanAway, self->fCore->scanAwayNotices());
        setU32("aeromtk-scan-return", mc.scanReturn, self->fCore->scanReturnNotices());
        setU32("aeromtk-scan-idle-events", mc.scanIdle, self->fCore->scanIdleEvents());
        setU32("aeromtk-scan-absence-events", mc.scanAbsence, self->fCore->scanAbsenceEvents());
        setU32("aeromtk-tx-ba-active", mc.txBa, self->fCore->txBaActive());
        setU32("aeromtk-tx-rate-code", mc.txRate, self->fCore->txRateCode());
        setU32("aeromtk-last-scan-evt", mc.lastScanEvt, self->fCore->lastScanEvtDiag());
        setU32("aeromtk-probe-ack", mc.probeAck, self->fCore->probeAckCount());
        setU32("aeromtk-probe-noack", mc.probeNoAck, self->fCore->probeNoAckCount());
        setU32("aeromtk-csa-events", mc.csaEvents, self->fCore->csaEventCount());
        setU32("aeromtk-rx-oversize-ok", mc.rxOversizeOk, self->fCore->rxOversizeRecovered());
        if (self->fRingBridge) {
            setU32("aeromtk-rx-scatter-drop", mc.rxScatterDrop,
                   self->fRingBridge->rings().rxScatterDropped());
        }
    }
    setStr("aeromtk-phy-source", mc.phySource, m->phy.fromPrxv ? "prxv" : "assoc");
    setStr("aeromtk-phy-mode", mc.phyMode, airport_phy::LivePhyTracker::modeName(m->phy.phyMode));
    setU32("aeromtk-phy-bw", mc.phyBw, airport_phy::bwToMhz(m->phy.bw));
    setU32("aeromtk-phy-rate", mc.phyRate, m->phy.rateMbps);
    setU32("aeromtk-phy-gi", mc.phyGi, m->phy.giNs);
    if (c) c->valid = true;
    return kIOReturnSuccess;
}

void AeroMTK::setPortLink(bool up) {
    if (up) {
        const uint64_t speed = static_cast<uint64_t>(fLink.rateMbps) * 1000000ULL;
        fReportedLinkSpeed = speed;
        setLinkStatus(kIONetworkLinkValid | kIONetworkLinkActive, fMedium, speed, nullptr);
    } else {
        fReportedLinkSpeed = 0;
        setLinkStatus(kIONetworkLinkValid, fMedium, 0, nullptr);
    }
    if (fWifiIface && fWifiIface->isStarted()) {
        fWifiIface->setRunningState(up);
    }
}

void AeroMTK::reportJoinResult(bool success) {
    uint8_t event[0xa4] = {};
    uint16_t codes[2] = {0, 0xffff};
    if (!success) { codes[0] = 0x03f6; codes[1] = 0x03ed; }
    memcpy(event, codes, sizeof(codes));
    memcpy(event + 4, success ? fLink.bssid : fJoiningBssid, 6);
    uint64_t ts = nowNs();
    memcpy(event + 0x0c, &ts, sizeof(ts));
    postEvent(0xd5, event, sizeof(event));
}

void AeroMTK::linkUpLocked(const rz616_wifi_link_info& info) {
    memcpy(&fLink, &info, sizeof(fLink));
    fLinkState = 2;
    IOSimpleLockLock(fTxLock);
    fDataActive = true;
    IOSimpleLockUnlock(fTxLock);
    fLastLqmNs = 0;
    setPortLink(true);

    uint64_t ts = nowNs();
    uint8_t evD3[0x1c] = {};
    *reinterpret_cast<uint16_t*>(evD3 + 2) = 0xffff;
    evD3[4] = 1;
    memcpy(evD3 + 5, info.bssid, 6);
    *reinterpret_cast<uint64_t*>(evD3 + 0x0c) = ts;
    postEvent(0xd3, evD3, sizeof(evD3));
    evD3[4] = 0;
    *reinterpret_cast<uint64_t*>(evD3 + 0x14) = ts;
    postEvent(0xd3, evD3, sizeof(evD3));

    uint8_t evD4[0x14] = {};
    *reinterpret_cast<uint16_t*>(evD4 + 2) = 0xffff;
    memcpy(evD4 + 4, info.bssid, 6);
    postEvent(0xd4, evD4, sizeof(evD4));

    uint8_t evD8[0x10] = {};
    memcpy(evD8, info.bssid, 6);
    evD8[6] = 1;
    *reinterpret_cast<uint16_t*>(evD8 + 8) = 0xff;
    postEvent(0xd8, evD8, sizeof(evD8));

    reportJoinResult(true);
    if (fCore) {
        const auto& snap = fCore->livePhy();
        fLiveGiNs = snap.giNs;
        fLiveChSpec = snap.chSpec;
        setProperty("aeromtk-hw-crypto", fCore->hwCryptoMode());
        setProperty("aeromtk-phy-source", snap.fromPrxv ? "prxv" : "assoc");
        setProperty("aeromtk-phy-mode", airport_phy::LivePhyTracker::modeName(snap.phyMode));
        setProperty("aeromtk-phy-bw", airport_phy::bwToMhz(snap.bw), 32);
        setProperty("aeromtk-phy-rate", snap.rateMbps, 32);
        setProperty("aeromtk-phy-gi", snap.giNs, 32);
    }
    // Re-assert negotiated link speed AFTER 0xd8/setRunningState so IO80211Controller's
    // internal updateLinkStatusGated() cannot leave IOLinkSpeed at a default/zero value.
    const uint64_t speed = static_cast<uint64_t>(fLink.rateMbps) * 1000000ULL;
    if (speed != 0ULL) {
        fReportedLinkSpeed = speed;
        setLinkStatus(kIONetworkLinkValid | kIONetworkLinkActive, fMedium, speed, nullptr);
    }
    if (fScratch) fScratch->metricsCache.valid = false;
    setProperty("aeromtk-link", "up");
}

void AeroMTK::linkDownLocked(const char* reason) {
    const uint32_t prevState = fLinkState;
    uint8_t bssid[6];
    memcpy(bssid, (prevState == 2) ? fLink.bssid : fJoiningBssid, 6);
    fLinkState = 0;
    fReportedLinkSpeed = 0;
    fLiveGiNs = 0;
    fLiveChSpec = 0;
    if (fTxLock) {
        IOSimpleLockLock(fTxLock);
        fDataActive = false;
        __atomic_fetch_add(&fTxFlushed, fTxCount, __ATOMIC_RELAXED);
        fTxCount = 0;
        fTxHead = 0;
        IOSimpleLockUnlock(fTxLock);
    }
    if (prevState == 2) {
        setPortLink(false);
        bzero(&fLink, sizeof(fLink));
        uint8_t evD8[0x10] = {};
        memcpy(evD8, bssid, 6);
        evD8[6] = 0;
        *reinterpret_cast<uint16_t*>(evD8 + 8) = 0xff;
        postEvent(0xd8, evD8, sizeof(evD8));
    } else if (prevState == 1) {
        reportJoinResult(false);
    }
    if (fScratch) fScratch->metricsCache.valid = false;
    setProperty("aeromtk-link", reason ? reason : "down");
}

void AeroMTK::postLqm() {
    if (fLinkState != 2) return;
    const uint64_t t = nowNs();
    const bool baseline = !fLastLqmNs || t < fLastLqmNs;
    if (!baseline && t - fLastLqmNs < 3000000000ULL) return;
    const uint32_t rxTotal = __atomic_load_n(&fRxDelivered, __ATOMIC_RELAXED);
    const uint32_t rxDelta = baseline ? 0 : (rxTotal - fLastLqmRx);
    fLastLqmNs = t;
    fLastLqmRx = rxTotal;
    uint8_t buf[0x250];
    bzero(buf, sizeof(buf));
    buf[0] = 1;
    *reinterpret_cast<int32_t*>(buf + 4) = static_cast<int32_t>(fLink.rssi);
    *reinterpret_cast<uint16_t*>(buf + 0x230) = 0x101;
    if (rxDelta != 0) {
        *reinterpret_cast<uint32_t*>(buf + 0x74) = rxDelta;
        *reinterpret_cast<uint32_t*>(buf + 0x78) = rxDelta;
        buf[0x80] = 1;
    }
    postEvent(0x27, buf, sizeof(buf));
}

void AeroMTK::deliverRxEth(void* ctx, const uint8_t* eth, uint32_t len) {
    auto* self = static_cast<AeroMTK*>(ctx);
    if (!self || !self->fEtherIface || !self->fEtherIface->getIfnet() || len < 14 || len > kMaxFrameLen)
        return;
    mbuf_t m = self->allocatePacket(len);
    if (!m) return;
    if (mbuf_copyback(m, 0, len, eth, MBUF_DONTWAIT) != 0) {
        self->freePacket(m, 0);
        return;
    }
    self->fEtherIface->inputPacket(m, len, IONetworkInterface::kInputOptionQueuePacket, nullptr);
    ++self->fRxQueued;
    __atomic_fetch_add(&self->fRxDelivered, 1u, __ATOMIC_RELAXED);
}

void AeroMTK::flushRxQueue() {
    if (fRxQueued == 0u) return;
    fRxQueued = 0u;
    if (fEtherIface && fEtherIface->getIfnet()) {
        fEtherIface->flushInputQueue();
    }
}

void AeroMTK::drainTxQueue() {
    if (!fTxLock || !fCore || !fScratch || !fTxBuf || !fCore->associated()) return;
    // First service any deferred head-of-line frame to preserve strict FIFO order.
    if (fCore->hasPendingTx()) {
        const auto res = fCore->flushDeferredTx(true);
        if (res == airport_tx::Result::Deferred) return;
        if (res == airport_tx::Result::Sent) {
            __atomic_fetch_add(&fTxSent, 1u, __ATOMIC_RELAXED);
        } else if (res == airport_tx::Result::Dropped) {
            __atomic_fetch_add(&fTxSubmitFailed, 1u, __ATOMIC_RELAXED);
        }
    }
    uint8_t curMac[6] = {};
    snapshotStationMac(curMac);
    const uint32_t burstLimit = fCore->scanTxLimit();
    for (uint32_t burst = 0; burst < burstLimit && !stopping(); ++burst) {
        uint32_t slot = 0;
        uint16_t len = 0;
        IOSimpleLockLock(fTxLock);
        if (fDataActive && fTxCount > 0) {
            slot = fTxHead;
            len = fScratch->txLens[slot];
        }
        IOSimpleLockUnlock(fTxLock);
        if (len == 0) break;
        // Encapsulate directly in-place on fTxBuf[slot] (slot stays pinned until popped
        // below, and outputPacket cannot overwrite while fDataActive is false).
        const auto res = fCore->transmitEthernetInPlace(
            curMac, fTxBuf + slot * kTxSlotStride, len, true);
        IOSimpleLockLock(fTxLock);
        if (fTxCount > 0 && fTxHead == slot) {
            fTxHead = (fTxHead + 1) & (kTxRingCap - 1);
            __atomic_store_n(&fTxCount, fTxCount - 1u, __ATOMIC_RELEASE);
        }
        IOSimpleLockUnlock(fTxLock);
        if (res == airport_tx::Result::Sent) {
            __atomic_fetch_add(&fTxSent, 1u, __ATOMIC_RELAXED);
        } else if (res == airport_tx::Result::Deferred) {
            // Commit already-queued frames and yield to WA TX_FREE recycling.
            break;
        } else {
            __atomic_fetch_add(&fTxSubmitFailed, 1u, __ATOMIC_RELAXED);
        }
    }
    fCore->flushTxDoorbell();
}

IOReturn AeroMTK::recoveryGated(OSObject* owner, void* resume, void*, void*, void*) {
    auto* self = OSDynamicCast(AeroMTK, owner);
    if (!self || !self->started() || self->stopping()) return kIOReturnAborted;
    if (!resume) {
        __atomic_store_n(&self->fFwReady, false, __ATOMIC_RELEASE);
        // Cancel pending requests, report link down and flush the software TX queue.
        self->requestLeave();
        self->fScanCount = 0;
        self->setProperty("aeromtk-link", "data-path-down");
        return kIOReturnSuccess;
    }
    self->fFwNotified = false;
    __atomic_store_n(&self->fFwReady, true, __ATOMIC_RELEASE);
    if (self->isPowerOn()) {
        self->fLastAvailableNs = 0;
        self->notifyAvailable();
        (void)self->requestScan();
    }
    return kIOReturnSuccess;
}

bool AeroMTK::recoverDataPath(uint32_t* failedStepOut) {
    // Single worker, same lock as deactivateHardware(). No workloop callbacks
    // while retiring DMA. Never reuse old tokens, AP state or encryption keys.
    uint32_t failedStep = 0;
    IOLockLock(fHwLock);
    if (stopping()) { IOLockUnlock(fHwLock); return false; }
    fLeaveRequested = false;
    fCore->~Mt7922Core();
    fCore = new (fCore) Mt7922Core();
    fCore->bind(fRingBridge, &fWorker.stopRequested);
    const bool ok = airport_recovery::restart(*fRingBridge,
        [&] { return !stopping() && fRingBridge->activateFullPipeline(); },
        [&] { return !stopping() && fCore->verifyWarmSession(fHwMac); },
        &failedStep);
    fHwActive = fRingBridge->active();
    IOLockUnlock(fHwLock);
    if (failedStepOut) *failedStepOut = failedStep;
    setProperty("aeromtk-wfdma-stage", fRingBridge->activateStage(), 32);
    setProperty("aeromtk-recovery-step", failedStep, 32);
    IOLog("AeroMTK: recoverDataPath ok=%d step=%u stage=%u\n",
          ok ? 1 : 0, failedStep, fRingBridge->activateStage());
    return ok;
}

bool AeroMTK::awaitPowerRetry(bool limited, uint32_t step) {
    // Keep one worker and wait without polling. Never hold the command gate
    // during retirement, the wait, or the subsequent warm restart.
    IOLockLock(fHwLock);
    const bool safe = airport_recovery::canRetry(*fRingBridge, limited, step);
    const bool armed = fPowerRetry.arm(safe, isPowerOn(), stopping());
    IOLockUnlock(fHwLock);
    if (!armed) return false;
    setProperty("aeromtk-recovery-retry", "power-cycle-required");
    IOLockLock(fHwLock);
    bool requested = false;
    while (!stopping()) {
        if (fPowerRetry.take(isPowerOn(), stopping())) { requested = true; break; }
        IOLockSleep(fHwLock, &fWorkEvent, THREAD_UNINT);
    }
    const bool allow = requested && !stopping() && isPowerOn() &&
                       airport_recovery::canRetry(*fRingBridge, limited, step);
    IOLockUnlock(fHwLock);
    return allow;
}

void AeroMTK::workerMain() {
    IOSleep(500);
    if (stopping()) return;

    const bool hwOk = fRingBridge->activateFullPipeline();
    fHwActive = hwOk;
    setProperty("aeromtk-wfdma", hwOk ? "active" : "failed");
    setProperty("aeromtk-wfdma-stage", fRingBridge->activateStage(), 32);
    IOLog("AeroMTK: WFDMA activate=%d stage=%u\n", hwOk ? 1 : 0, fRingBridge->activateStage());
    if (!hwOk || stopping()) return;

    uint8_t mac[6] = {};
    if (fCore->loadFirmwareAndMac(mac)) {
        IOLockLock(fHwLock);
        memcpy(fHwMac, mac, sizeof(fHwMac));
        memcpy(fMac, mac, sizeof(fMac));
        fMacKnown = true;
        IOLockUnlock(fHwLock);
        __atomic_store_n(&fFwReady, true, __ATOMIC_RELEASE);
        setProperty("aeromtk-fw", "ready");
        setProperty("aeromtk-mac-mode", "hardware");
        IOLog("AeroMTK: FW ready\n");
        if (fGate && !stopping()) {
            workerAction(&AeroMTK::publishPortsGated);
        }
    } else {
        setProperty("aeromtk-fw", "failed");
        IOLog("AeroMTK: FW load or MAC query failed\n");
        return;
    }

    airport_recovery::Watch watch;
    airport_recovery::Budget budget;
    uint32_t idleLoops = 0;
    uint64_t lastRssiNs = 0;
    uint64_t lastRoamCheckNs = 0;
    airport_scan::Load scanLoad{};
    uint32_t sweepId = 0;
    auto finishScan = [&](uint32_t id) {
        if (id && fGate && !stopping())
            workerAction(&AeroMTK::pushScanGated,
                             reinterpret_cast<void*>(static_cast<uintptr_t>(id)));
    };
    while (!stopping()) {
        const bool fault = fRingBridge->runtimeFailed();
        const uint64_t ms = Mt7922Core::scanMs();
        const bool trafficBusy = scanLoad.sample(ms,
            __atomic_load_n(&fTxSent, __ATOMIC_RELAXED) +
            __atomic_load_n(&fRxDelivered, __ATOMIC_RELAXED));
        const bool stalled = watch.stalled(ms, isPowerOn() && fCore->associated(),
            __atomic_load_n(&fTxSent, __ATOMIC_RELAXED),
            __atomic_load_n(&fRxDelivered, __ATOMIC_RELAXED),
            fCore->txFreeConsumed(), fCore->txDropSubmitExhausted() + fCore->txDropSubmitExpired());
        if (fault || stalled) {
            const char* reason = fRingBridge->rings().failed() ? "data-ring" :
                                 (fault ? "mcu" : (watch.sawRx ? "tx-stall-rx-live" : "tx-stall"));
            const uint32_t ringFail = fRingBridge->rings().lastFailReason();
            const uint32_t scatterDrop = fRingBridge->rings().rxScatterDropped();
            IOLog("AeroMTK: data-path fault cause=%s ringFail=%u scatter=%u\n",
                  reason, ringFail, scatterDrop);
            setProperty("aeromtk-recovery-cause", reason);
            setProperty("aeromtk-ring-fail-reason", ringFail, 32);
            setProperty("aeromtk-rx-scatter-drop", scatterDrop, 32);
            setProperty("aeromtk-recovery-exhausted", fCore->txDropSubmitExhausted(), 32);
            setProperty("aeromtk-recovery-expired", fCore->txDropSubmitExpired(), 32);
            if (!fGate || workerAction(&AeroMTK::recoveryGated) != kIOReturnSuccess)
                break;
            sweepId = 0;
            const bool allowed = budget.take(ms);
            setProperty("aeromtk-recovery-attempts", budget.attempts, 32);
            setProperty("aeromtk-wfdma", "recovering");
            uint32_t failedStep = 0;
            if (!allowed || !recoverDataPath(&failedStep)) {
                if (!allowed) deactivateHardware();
                setProperty("aeromtk-wfdma", allowed ? "recovery-failed" : "recovery-limited");
                setProperty("aeromtk-fw", "unavailable");
                if (!awaitPowerRetry(!allowed, failedStep)) {
                    setProperty("aeromtk-recovery-retry", "unavailable");
                    return;
                }
                setProperty("aeromtk-recovery-retry", "running");
                setProperty("aeromtk-wfdma", "recovering");
                if (stopping() || !isPowerOn() || !recoverDataPath(&failedStep)) {
                    setProperty("aeromtk-wfdma", "recovery-failed");
                    setProperty("aeromtk-recovery-retry", "failed");
                    return;
                }
                // Preserve the automatic budget and its minimum spacing.
                budget.last = Mt7922Core::scanMs();
                setProperty("aeromtk-recovery-retry", "succeeded");
            }
            watch = {};
            scanLoad = {};
            idleLoops = 0;
            lastRssiNs = lastRoamCheckNs = 0;
            setProperty("aeromtk-wfdma", "active");
            setProperty("aeromtk-fw", "ready");
            if (workerAction(&AeroMTK::recoveryGated, this) != kIOReturnSuccess)
                break;
            continue;
        }
        bool doJoin = false, doLeave = false;
        uint32_t scanId = 0;
        // While cancelling a sweep, leave join/leave queued and continue
        // servicing traffic. Do not change channel underneath a pending cancel.
        if (fCore->onlineActive()) {
            IOLockLock(fHwLock);
            const bool abort = (sweepId != 0 && !fScanTicket.matches(sweepId)) ||
                               fJoinRequested || fLeaveRequested;
            IOLockUnlock(fHwLock);
            const uint64_t checkedAt = Mt7922Core::scanMs();
            if (!abort && isPowerOn() && fCore->associated() && fCore->scanNeedsFinalPoll()) {
                uint8_t deadlineMac[6] = {};
                snapshotStationMac(deadlineMac);
                bool peerLeft = false;
                (void)fCore->pollOnlineRx(deadlineMac, &AeroMTK::deliverRxEth, this, peerLeft);
                flushRxQueue();
                if (peerLeft) {
                    finishScan(sweepId);
                    sweepId = 0;
                    workerAction(&AeroMTK::linkDownGated, const_cast<char*>("peer-left"));
                    continue;
                }
            }
            if (stopping()) break;
            if (fCore->advanceScanAfterCheck(checkedAt, abort || !isPowerOn(), trafficBusy ||
                    __atomic_load_n(&fTxCount, __ATOMIC_ACQUIRE) >= 16u)) {
                finishScan(sweepId);
                sweepId = 0;
            }
        }
        PendingJoin pj{};
        IOLockLock(fHwLock);
        if (!fCore->associated()) {
            while (!stopping() && !fScanTicket.queued && !fJoinRequested && !fLeaveRequested) {
                IOLockSleep(fHwLock, &fWorkEvent, THREAD_UNINT);
            }
        }
        if (stopping()) { IOLockUnlock(fHwLock); break; }
        if (fLeaveRequested && !fCore->onlineActive()) { fLeaveRequested = false; doLeave = true; }
        if (fJoinRequested && !doLeave && !fCore->onlineActive()) {
            fJoinRequested = false;
            doJoin = true;
            pj = fPendingJoin;
            kwpa2_wipe(&fPendingJoin, sizeof(fPendingJoin));
        }
        bool waitedForTx = false;
        if (!doJoin && !doLeave && !fCore->onlineActive() && fScanTicket.queued) {
            scanId = fScanTicket.take(ms, fCore->associated());
            waitedForTx = scanId && fScanTicket.waiting;
        }
        uint8_t curMac[6] = {};
        memcpy(curMac, fMac, sizeof(curMac));
        IOLockUnlock(fHwLock);

        if (doLeave) {
            fCore->disconnect(curMac);
            idleLoops = 0;
            continue;
        }
        if (doJoin) {
            const uint32_t joinSeq = pj.seq;
            auto stillCurrent = [&]() -> bool {
                return isPowerOn() && !stopping() &&
                       joinSeq == __atomic_load_n(&fCmdSeq, __ATOMIC_ACQUIRE);
            };
            if (!stillCurrent()) {
                kwpa2_wipe(&pj, sizeof(pj));
                idleLoops = 0;
                continue;
            }
            fCore->expireNeighbors();
            const bool keyed = (pj.keyLen > 0);
            const Mt7922ScanAp* cand = fCore->selectCandidate(pj.ssid, pj.ssidLen, pj.bssid, keyed);
            if (!cand && stillCurrent()) {
                if (!fCore->associated()) {
                    (void)fCore->runHardwareScan(curMac, stillCurrent, pj.ssid, static_cast<uint8_t>(pj.ssidLen));
                    if (fGate && !stopping()) workerAction(&AeroMTK::pushScanGated, nullptr);
                } else if (pj.ssidLen > 0 && pj.ssidLen <= 32 &&
                           fCore->beginOnlineScan(false, pj.ssid, static_cast<uint8_t>(pj.ssidLen), true)) {
                    // While associated, run a non-disruptive directed short-batch scan for a missing
                    // or hidden target SSID while keeping normal TX/RX alive; abort early once found.
                    __atomic_fetch_add(&fOnlineScans, 1u, __ATOMIC_RELAXED);
                    const uint64_t probeStart = Mt7922Core::scanMs();
                    bool peerLeft = false;
                    while (fCore->onlineActive() && fCore->associated() && !fRingBridge->runtimeFailed() && stillCurrent()) {
                        drainTxQueue();
                        const uint64_t checkedAt = Mt7922Core::scanMs();
                        (void)fCore->pollOnlineRx(curMac, &AeroMTK::deliverRxEth, this, peerLeft);
                        flushRxQueue();
                        if (peerLeft) {
                            if (fGate && !stopping())
                                workerAction(&AeroMTK::linkDownGated, const_cast<char*>("peer-left"));
                            break;
                        }
                        const bool foundEarly = (fCore->selectCandidate(pj.ssid, pj.ssidLen, pj.bssid, keyed) != nullptr);
                        const bool timedOut = (Mt7922Core::scanMs() - probeStart >= 2500ULL);
                        if (fCore->advanceScanAfterCheck(checkedAt, foundEarly || timedOut || !stillCurrent())) break;
                        IOSleep(1);
                    }
                    if (fGate && !stopping()) workerAction(&AeroMTK::pushScanGated, nullptr);
                }
                cand = fCore->selectCandidate(pj.ssid, pj.ssidLen, pj.bssid, keyed);
            }
            // Validate target & security BEFORE disturbing any live association.
            if (!stillCurrent() || !cand || !fCore->canConnect(*cand, keyed ? pj.key : nullptr, pj.keyLen, pj.keyType)) {
                kwpa2_wipe(&pj, sizeof(pj));
                if (stillCurrent() && fGate && !stopping()) {
                    workerAction(&AeroMTK::joinFailGated,
                                     reinterpret_cast<void*>(static_cast<uintptr_t>(joinSeq)),
                                     nullptr);
                }
                idleLoops = 0;
                continue;
            }
            // Reuse the existing live link only if target AP, credentials, and station MAC are identical.
            if (fCore->isSameAssociation(*cand, keyed ? pj.key : nullptr, pj.keyLen, pj.keyType, curMac)) {
                kwpa2_wipe(&pj, sizeof(pj));
                if (fGate && !stopping() &&
                    workerAction(&AeroMTK::joinReuseGated,
                                     reinterpret_cast<void*>(static_cast<uintptr_t>(joinSeq))) == kIOReturnSuccess) {
                    idleLoops = 0;
                    continue;
                }
                idleLoops = 0;
                continue;
            }

            // Snapshot previous AP and target into heap-backed scratch (off kernel stack).
            const bool hadPrev = fCore->associated();
            if (hadPrev) fScratch->joinPrev = fCore->currentAp();
            else bzero(&fScratch->joinPrev, sizeof(fScratch->joinPrev));
            fScratch->joinTarget = *cand;
            static const uint8_t kZeroBssid[6] = {};
            const bool pinned = memcmp(pj.bssid, kZeroBssid, 6) != 0;
            const bool allowRestore = airport_tx::canRestorePreviousAp(
                hadPrev, pinned, pj.ssid, pj.ssidLen,
                fScratch->joinPrev.ssid, fScratch->joinPrev.ssidLen,
                fScratch->joinPrev.bssid, fScratch->joinTarget.bssid,
                fScratch->joinPrev.wpa2, fScratch->joinTarget.wpa2, keyed);

            // Transition OS link state cleanly to joining BEFORE tearing down hardware.
            if (fGate && !stopping() &&
                workerAction(&AeroMTK::joinBeginGated,
                                 reinterpret_cast<void*>(static_cast<uintptr_t>(joinSeq))) != kIOReturnSuccess) {
                kwpa2_wipe(&pj, sizeof(pj));
                idleLoops = 0;
                continue;
            }

            rz616_wifi_link_info up{};
            bool joined = stillCurrent() &&
                fCore->connectNetwork(curMac, fScratch->joinTarget, keyed ? pj.key : nullptr, pj.keyLen, pj.keyType, up);
            if (!joined && allowRestore && stillCurrent()) {
                IOLog("AeroMTK: switch failed, attempting same-SSID AP restore ch=%u\n", fScratch->joinPrev.ch);
                joined = fCore->connectNetwork(curMac, fScratch->joinPrev, keyed ? pj.key : nullptr, pj.keyLen, pj.keyType, up);
            }
            kwpa2_wipe(&pj, sizeof(pj));
            if (joined) {
                IOReturn kr = kIOReturnAborted;
                if (fGate && !stopping()) {
                    kr = workerAction(&AeroMTK::linkUpGated, &up,
                                          reinterpret_cast<void*>(static_cast<uintptr_t>(joinSeq)));
                }
                if (kr == kIOReturnSuccess) {
                    lastRssiNs = nowNs();
                } else {
                    fCore->disconnect(curMac);
                }
            } else if (stillCurrent()) {
                if (fGate && !stopping()) {
                    workerAction(&AeroMTK::joinFailGated,
                                     reinterpret_cast<void*>(static_cast<uintptr_t>(joinSeq)),
                                     reinterpret_cast<void*>(1));
                }
            }
            idleLoops = 0;
            continue;
        }
        if (scanId && isPowerOn() && __atomic_load_n(&fFwReady, __ATOMIC_ACQUIRE) && !stopping()) {
            auto current = [&] {
                IOLockLock(fHwLock);
                const bool valid = fScanTicket.matches(scanId) && !fJoinRequested && !fLeaveRequested;
                IOLockUnlock(fHwLock);
                return valid;
            };
            if (!fCore->associated()) {
                // Do not turn a delayed menu refresh into a disconnected scan.
                if (!waitedForTx) (void)fCore->runHardwareScan(curMac, current);
                finishScan(scanId);
                idleLoops = 0;
                continue;
            }
            IOSimpleLockLock(fTxLock);
            const bool active = fDataActive;
            const bool congested = fTxCount >= 16u || fCore->hasPendingTx();
            IOSimpleLockUnlock(fTxLock);
            const uint64_t admission = Mt7922Core::scanMs();
            IOLockLock(fHwLock);
            const bool valid = fScanTicket.matches(scanId) && !fJoinRequested && !fLeaveRequested;
            const bool expired = fScanTicket.expired(admission);
            const bool defer = valid && active && congested && !fCore->scanCooling(admission) &&
                               fScanTicket.deferTx(scanId, admission);
            IOLockUnlock(fHwLock);
            if (defer) {
                if (!waitedForTx) __atomic_fetch_add(&fScanTxWait, 1u, __ATOMIC_RELAXED);
            } else if (valid && active && !congested && !expired && current() && fCore->beginOnlineScan(false)) {
                sweepId = scanId;
                if (waitedForTx) __atomic_fetch_add(&fScanTxResumed, 1u, __ATOMIC_RELAXED);
                __atomic_fetch_add(&fOnlineScans, 1u, __ATOMIC_RELAXED);
            } else {
                if (valid) {
                    if (!active || congested || expired)
                        __atomic_fetch_add(&fOnlineScanBusy, 1u, __ATOMIC_RELAXED);
                    __atomic_fetch_add(&fCachedScans, 1u, __ATOMIC_RELAXED);
                }
                finishScan(scanId);
            }
            // Fall through: scanning must never suspend the online loop.
        }

        if (fCore->associated() && !stopping()) {
            const uint32_t prevTx = __atomic_load_n(&fTxSent, __ATOMIC_RELAXED);
            drainTxQueue();
            bool peerLeft = false;
            bool didRx = false;
            if (fCore->hasPendingTx() && !stopping()) {
                // Immediately drain WA TX_FREE ring on TX backpressure and retry TX once.
                didRx = fCore->pollWaOnline(curMac, &AeroMTK::deliverRxEth, this, peerLeft);
                flushRxQueue();
                if (peerLeft) {
                    finishScan(sweepId);
                    sweepId = 0;
                    if (fGate && !stopping())
                        workerAction(&AeroMTK::linkDownGated, const_cast<char*>("peer-left"));
                    continue;
                }
                drainTxQueue();
            }
            const bool didTx = (__atomic_load_n(&fTxSent, __ATOMIC_RELAXED) != prevTx);

            if (fCore->pollOnlineRx(curMac, &AeroMTK::deliverRxEth, this, peerLeft)) {
                didRx = true;
            }
            flushRxQueue();
            if (peerLeft) {
                finishScan(sweepId);
                sweepId = 0;
                if (fGate && !stopping())
                    workerAction(&AeroMTK::linkDownGated, const_cast<char*>("peer-left"));
                continue;
            }

            if (fCore->tickLinkWatch(curMac)) {
                finishScan(sweepId);
                sweepId = 0;
                if (fGate && !stopping())
                    workerAction(&AeroMTK::linkDownGated, const_cast<char*>("link-lost"));
                continue;
            }
            fCore->tickTxBa(curMac);

            const uint64_t t = nowNs();
            if (t >= lastRoamCheckNs + 1000000000ULL && isPowerOn() && !fCore->onlineActive() && !fCore->hasPendingTx()) {
                lastRoamCheckNs = t;
                IOLockLock(fHwLock);
                const bool userPending = fJoinRequested || fLeaveRequested || fScanTicket.queued;
                IOLockUnlock(fHwLock);
                if (!userPending) {
                    const auto rd = fCore->evaluateRoam(fScratch->roamTarget);
                    if (rd.action == airport_link::RoamPolicy::Action::ScanNeeded) {
                        IOSimpleLockLock(fTxLock);
                        const bool busy = !fDataActive || fTxCount >= 16u;
                        IOSimpleLockUnlock(fTxLock);
                        const auto& cur = fCore->currentAp();
                        if (!busy && !trafficBusy && fCore->beginOnlineScan(false, cur.ssid, cur.ssidLen, true)) {
                            fCore->recordRoamProbe();
                            __atomic_fetch_add(&fOnlineScans, 1u, __ATOMIC_RELAXED);
                        }
                    } else if (rd.action == airport_link::RoamPolicy::Action::Roam) {
                        const uint32_t roamSeq = __atomic_load_n(&fCmdSeq, __ATOMIC_ACQUIRE);
                        fScratch->joinPrev = fCore->currentAp();
                        if (fGate && !stopping() &&
                            workerAction(&AeroMTK::roamPauseTxGated,
                                             reinterpret_cast<void*>(static_cast<uintptr_t>(roamSeq))) == kIOReturnSuccess) {
                            rz616_wifi_link_info up{};
                            bool restored = false;
                            const bool ok = fCore->roamWithRestore(curMac, fScratch->roamTarget, fScratch->joinPrev, up, restored);
                            if (ok) {
                                IOReturn kr = kIOReturnAborted;
                                if (fGate && !stopping()) {
                                    kr = workerAction(&AeroMTK::roamCommitGated, &up,
                                                          reinterpret_cast<void*>(static_cast<uintptr_t>(roamSeq)),
                                                          restored ? reinterpret_cast<void*>(1) : nullptr);
                                }
                                if (kr == kIOReturnSuccess) {
                                    if (!restored) {
                                        __atomic_fetch_add(&fRoamOk, 1u, __ATOMIC_RELAXED);
                                        fCore->recordRoamSuccess();
                                    } else {
                                        __atomic_fetch_add(&fRoamFail, 1u, __ATOMIC_RELAXED);
                                        __atomic_fetch_add(&fRoamRestore, 1u, __ATOMIC_RELAXED);
                                        fCore->recordRoamFailure(fScratch->roamTarget.bssid);
                                    }
                                    lastRssiNs = nowNs();
                                } else {
                                    fCore->disconnect(curMac);
                                }
                            } else {
                                __atomic_fetch_add(&fRoamFail, 1u, __ATOMIC_RELAXED);
                                fCore->recordRoamFailure(fScratch->roamTarget.bssid);
                                if (roamSeq == __atomic_load_n(&fCmdSeq, __ATOMIC_ACQUIRE) && fGate && !stopping()) {
                                    workerAction(&AeroMTK::joinFailGated,
                                                     reinterpret_cast<void*>(static_cast<uintptr_t>(roamSeq)),
                                                     reinterpret_cast<void*>(1));
                                }
                            }
                            idleLoops = 0;
                            continue;
                        }
                    }
                }
            }

            if (t >= lastRssiNs + 3000000000ULL) {
                lastRssiNs = t;
                if (fGate && !stopping()) {
                    LiveMetricsArg m{fCore->liveRssi(), fCore->livePhy()};
                    workerAction(&AeroMTK::metricsGated, &m);
                }
            }

            if (didTx || didRx) {
                idleLoops = 0;
            } else if (fCore->hasPendingTx()) {
                // A blocked head also blocks the queued tail. Do not spin at
                // full speed until the next retry when TX_FREE is quiet.
                idleLoops = 0;
                IODelay(15);
            } else if (__atomic_load_n(&fTxCount, __ATOMIC_ACQUIRE) != 0u) {
                idleLoops = 0;
            } else {
                ++idleLoops;
                if (idleLoops < 120u) IODelay(20);
                else if (idleLoops < 2000u) IOSleep(1);
                else IOSleep(2);
            }
        }
    }
    if (fCore && fCore->associated()) {
        uint8_t curMac[6] = {};
        snapshotStationMac(curMac);
        fCore->disconnect(curMac);
    }
}

void AeroMTK::pushScanResultsLocked(bool finishScan) {
    if (!fCore || !__atomic_load_n(&fFwReady, __ATOMIC_ACQUIRE) || !fScanCache || !fWifiIface) return;
    fScanCount = 0;
    const uint32_t total = fCore->apCount();
    for (uint32_t i = 0; i < total && i < kMaxScanCache; ++i) {
        const Mt7922ScanAp& ap = fCore->ap(i);
        rz616_beacon_msg* msg = &fScanCache[fScanCount];
        bzero(msg, sizeof(*msg));
        size_t outPos = 0, inPos = 0;
        while (inPos + 2 <= ap.ieLen) {
            const uint8_t tlen = ap.ies[inPos + 1];
            if (inPos + 2 + tlen > ap.ieLen) break;
            if (outPos + 2 + tlen > sizeof(msg->ies)) break;
            memcpy(msg->ies + outPos, ap.ies + inPos, 2 + tlen);
            outPos += 2 + tlen;
            inPos += 2 + tlen;
        }
        msg->ieLen = static_cast<uint32_t>(outPos);
        const PhyProfile apPhy = PhyProfile::fromIes(ap.ies, ap.ieLen, ap.ch, (ap.ch <= 14) ? 0u : 1u);
        msg->chSpec = makeChSpec(ap.ch, apPhy.bw, apPhy.centerCh);
        msg->channel = ap.ch;
        msg->ssidLen = ap.ssidLen > 32 ? 32 : ap.ssidLen;
        memcpy(msg->ssid, ap.ssid, msg->ssidLen);
        memcpy(msg->bssid, ap.bssid, 6);
        msg->rssi = ap.rssi;
        msg->noise = -95;
        msg->beaconInt = ap.beaconInt;
        msg->capInfo = ap.capInfo;
        msg->flags = 0x50c2u;
        if (i < 3u) {
            IOLog("AeroMTK: AP[%u] ch=%u rssi=%d ssidLen=%u ieLen=%zu prot=%u\n",
                  i, ap.ch, static_cast<int>(ap.rssi), msg->ssidLen, outPos, ap.protectedBss ? 1u : 0u);
        }
        fScanCount++;
        postEvent(0xc9, msg, 0x44 + outPos);
    }
    if (finishScan) {
        uint32_t st = 0;
        postEvent(0xed, &st, 4);
        postEvent(10, &st, 4);
    }
    setProperty("aeromtk-online-scans", __atomic_load_n(&fOnlineScans, __ATOMIC_RELAXED), 32);
    setProperty("aeromtk-cached-scans", __atomic_load_n(&fCachedScans, __ATOMIC_RELAXED), 32);
    setProperty("aeromtk-online-scan-busy", __atomic_load_n(&fOnlineScanBusy, __ATOMIC_RELAXED), 32);
    setProperty("aeromtk-scan-tx-wait", __atomic_load_n(&fScanTxWait, __ATOMIC_RELAXED), 32);
    setProperty("aeromtk-scan-tx-resumed", __atomic_load_n(&fScanTxResumed, __ATOMIC_RELAXED), 32);
    setProperty("aeromtk-online-scan-done", fCore->onlineScanDoneCount(), 32);
    setProperty("aeromtk-online-scan-cancel", fCore->onlineScanCancelCount(), 32);
    setProperty("aeromtk-online-scan-timeout", fCore->onlineScanTimeoutCount(), 32);
    setProperty("aeromtk-last-scan-aps", fScanCount, 32);
    setProperty("aeromtk-last-scan-rx", fCore->lastScanRxFrames(), 32);
    setProperty("aeromtk-last-scan-chans", fCore->lastScanCompletedChannels(), 32);
    setProperty("aeromtk-last-scan-ms", fCore->lastScanDurationMs(), 32);
    setProperty("aeromtk-last-scan-batches", fCore->lastScanBatches(), 32);
    setProperty("aeromtk-last-scan-seq-mismatch", fCore->lastScanMismatches(), 32);
    setProperty("aeromtk-last-scan-invalid-count", fCore->lastScanInvalidCounts(), 32);
    setProperty("aeromtk-last-scan-done-evt", fCore->lastScanDoneEvt(), 32);
    setProperty("aeromtk-scan-short-events", fCore->scanShortEvents(), 32);
    setProperty("aeromtk-last-scan-budget-ms", fCore->scanBatchBudgetMs(), 32);
    setProperty("aeromtk-scan-deadline-hits", fCore->scanDeadlineHits(), 32);
    setProperty("aeromtk-last-scan-raw-wm", fCore->scanTrace().wm, 32);
    setProperty("aeromtk-last-scan-raw-wa", fCore->scanTrace().wa, 32);
    setProperty("aeromtk-last-scan-raw-data", fCore->scanTrace().data, 32);
    setProperty("aeromtk-last-scan-raw-candidates", fCore->scanTrace().candidates, 32);
    setProperty("aeromtk-last-scan-raw-padded", fCore->scanTrace().padded, 32);
    setProperty("aeromtk-last-scan-raw-wm-pre-cancel", fCore->scanTrace().wmPreCancel, 32);
    setProperty("aeromtk-last-scan-raw-rx-events", fCore->scanTrace().rxEvents, 32);
    setProperty("aeromtk-last-scan-raw-normal-mcu", fCore->scanTrace().normalMcu, 32);
    setProperty("aeromtk-last-scan-raw-bad-event-len", fCore->scanTrace().badEventLen, 32);
    setProperty("aeromtk-last-scan-raw-done-len", fCore->scanTrace().doneLen, 32);
    setProperty("aeromtk-last-scan-raw-routed", fCore->scanTrace().routed, 32);
    setProperty("aeromtk-last-scan-raw-accepted", fCore->scanTrace().accepted, 32);
    setProperty("aeromtk-last-scan-raw-last", fCore->scanTrace().last, 32);
    setProperty("aeromtk-last-scan-raw-last-ms", fCore->scanTrace().lastMs, 32);
    setProperty("aeromtk-last-scan-raw-done", fCore->scanTrace().done, 32);
    setProperty("aeromtk-last-scan-raw-done-ms", fCore->scanTrace().doneMs, 32);
    setProperty("aeromtk-scan-submit-retries", fCore->scanSubmitRetries(), 32);
    setProperty("aeromtk-scan-submit-timeouts", fCore->scanSubmitTimeouts(), 32);
    setProperty("aeromtk-scan-away", fCore->scanAwayNotices(), 32);
    setProperty("aeromtk-scan-return", fCore->scanReturnNotices(), 32);
    setProperty("aeromtk-scan-idle-events", fCore->scanIdleEvents(), 32);
    setProperty("aeromtk-scan-absence-events", fCore->scanAbsenceEvents(), 32);
    setProperty("aeromtk-last-scan-evt", fCore->lastScanEvtDiag(), 32);
}

IOReturn AeroMTK::requestScan() {
    if (!started() || stopping() || !isPowerOn() || !__atomic_load_n(&fFwReady, __ATOMIC_ACQUIRE) || !fPortPublished || !fHwLock) return kIOReturnNotReady;
    if (fLinkState != 2) syncFromWifiInterfaceMac();
    IOLockLock(fHwLock);
    if (stopping()) { IOLockUnlock(fHwLock); return kIOReturnAborted; }
    fScanTicket.request();
    IOLockWakeup(fHwLock, &fWorkEvent, false);
    IOLockUnlock(fHwLock);
    return kIOReturnSuccess;
}

void AeroMTK::abortScan() {
    if (!fHwLock) return;
    IOLockLock(fHwLock);
    const bool pending = fScanTicket.abort();
    IOLockUnlock(fHwLock);
    if (pending) {
        uint32_t st = 0;
        postEvent(0xed, &st, 4);
        postEvent(10, &st, 4);
    }
}

void AeroMTK::clearStoredKey() {
    kwpa2_wipe(fStoredKey, sizeof(fStoredKey));
    fStoredKeyLen = 0;
    fStoredKeyType = 0;
}

void AeroMTK::storeKey(const uint8_t* keyData) {
    if (!keyData) return;
    const uint32_t klen = *reinterpret_cast<const uint32_t*>(keyData + 4);
    const uint32_t ktype = *reinterpret_cast<const uint32_t*>(keyData + 8);
    clearStoredKey();
    if (!isPowerOn() || klen < 8 || klen > 64) return;
    memcpy(fStoredKey, keyData, klen + 16);
    fStoredKeyLen = klen;
    fStoredKeyType = ktype;
}

IOReturn AeroMTK::requestJoin(const uint8_t* p) {
    if (!started() || !isPowerOn() || !__atomic_load_n(&fFwReady, __ATOMIC_ACQUIRE) || !fHwLock || !p) return kIOReturnNotReady;
    syncFromWifiInterfaceMac();
    const uint32_t ssidLen = *reinterpret_cast<const uint32_t*>(p + 0x1c);
    const uint32_t candCount = *reinterpret_cast<const uint32_t*>(p + 0x214);
    const uint32_t inlineKeyLen = *reinterpret_cast<const uint32_t*>(p + 0x44);
    if (ssidLen > 32 || inlineKeyLen > 64 || (inlineKeyLen && inlineKeyLen < 8)) {
        clearStoredKey();
        return kIOReturnBadArgument;
    }

    abortScan();
    const uint32_t seq = __atomic_add_fetch(&fCmdSeq, 1u, __ATOMIC_ACQ_REL);
    PendingJoin pj{};
    pj.seq = seq;
    pj.ssidLen = ssidLen;
    if (ssidLen > 0) memcpy(pj.ssid, p + 0x20, ssidLen);
    if (candCount != 0) {
        memcpy(pj.bssid, p + 0x21c, 6);
        memcpy(fJoiningBssid, p + 0x21c, 6);
    } else {
        bzero(fJoiningBssid, sizeof(fJoiningBssid));
    }
    if (inlineKeyLen > 0 && inlineKeyLen <= 64) {
        pj.keyType = *reinterpret_cast<const uint32_t*>(p + 0x48);
        pj.keyLen = inlineKeyLen;
        memcpy(pj.key, p + 0x50, inlineKeyLen);
    } else if (fStoredKeyLen > 0 && fStoredKeyLen <= 64) {
        pj.keyType = fStoredKeyType;
        pj.keyLen = fStoredKeyLen;
        memcpy(pj.key, fStoredKey + 16, fStoredKeyLen);
    }
    clearStoredKey();

    IOLockLock(fHwLock);
    if (stopping()) {
        IOLockUnlock(fHwLock);
        kwpa2_wipe(&pj, sizeof(pj));
        return kIOReturnAborted;
    }
    fPendingJoin = pj;
    kwpa2_wipe(&pj, sizeof(pj));
    fJoinRequested = true;
    fLeaveRequested = false;
    IOLockWakeup(fHwLock, &fWorkEvent, false);
    IOLockUnlock(fHwLock);

    if (fLinkState != 2) {
        fLinkState = 1;
        setProperty("aeromtk-link", "joining");
    }
    return kIOReturnSuccess;
}

void AeroMTK::requestLeave() {
    abortScan();
    clearStoredKey();
    __atomic_add_fetch(&fCmdSeq, 1u, __ATOMIC_ACQ_REL);
    if (fHwLock) {
        IOLockLock(fHwLock);
        fLeaveRequested = true;
        fJoinRequested = false;
        kwpa2_wipe(&fPendingJoin, sizeof(fPendingJoin));
        IOLockWakeup(fHwLock, &fWorkEvent, false);
        IOLockUnlock(fHwLock);
    }
    linkDownLocked("leave");
}

IOReturn AeroMTK::currentBss(rz616_beacon_msg* outMsg) {
    if (!outMsg || fLinkState != 2 || !fScanCache) return kIOReturnNotReady;
    const uint16_t activeChSpec = fLiveChSpec ? fLiveChSpec : makeChSpec(fLink.channel);
    for (uint32_t i = 0; i < fScanCount && i < kMaxScanCache; ++i) {
        if (memcmp(fScanCache[i].bssid, fLink.bssid, 6) == 0) {
            memcpy(outMsg, &fScanCache[i], sizeof(*outMsg));
            outMsg->chSpec = activeChSpec;
            outMsg->rssi = fLink.rssi;
            return kIOReturnSuccess;
        }
    }
    bzero(outMsg, sizeof(*outMsg));
    outMsg->chSpec = activeChSpec;
    outMsg->channel = static_cast<uint8_t>(fLink.channel);
    outMsg->ssidLen = static_cast<uint8_t>(fLink.ssidLen > 32 ? 32 : fLink.ssidLen);
    memcpy(outMsg->ssid, fLink.ssid, outMsg->ssidLen);
    memcpy(outMsg->bssid, fLink.bssid, 6);
    outMsg->rssi = fLink.rssi;
    outMsg->noise = -95;
    outMsg->beaconInt = 100;
    outMsg->flags = 0x50c2u;
    return kIOReturnSuccess;
}

void AeroMTK::deactivateHardware() {
    if (!fHwLock || !fRingBridge) return;
    IOLockLock(fHwLock);
    if (fHwActive || fRingBridge->needsCleanup()) {
        fRingBridge->stopAndRetire();
        fHwActive = false;
        setProperty("aeromtk-wfdma", "stopped");
    }
    IOLockUnlock(fHwLock);
}

void AeroMTK::snapshotStationMac(uint8_t out[6]) {
    if (!out) return;
    if (fHwLock) {
        IOLockLock(fHwLock);
        memcpy(out, fMac, 6);
        IOLockUnlock(fHwLock);
    } else {
        memcpy(out, fMac, 6);
    }
}

IOReturn AeroMTK::getPermanentHardwareAddress(IOEthernetAddress* addr) {
    if (!addr) return kIOReturnBadArgument;
    if (!fMacKnown) return kIOReturnNotReady;
    if (fHwLock) {
        IOLockLock(fHwLock);
        memcpy(addr->bytes, fHwMac, sizeof(fHwMac));
        IOLockUnlock(fHwLock);
    } else {
        memcpy(addr->bytes, fHwMac, sizeof(fHwMac));
    }
    return kIOReturnSuccess;
}

IOReturn AeroMTK::applyStationMac(const uint8_t newMac[6]) {
    if (!started() || !fMacKnown || !newMac) return kIOReturnNotReady;
    if (!rz616_valid_station_mac(newMac)) return kIOReturnBadArgument;
    uint8_t prevMac[6] = {};
    bool isPrivate = false;
    if (fHwLock) {
        IOLockLock(fHwLock);
        memcpy(prevMac, fMac, sizeof(prevMac));
        memcpy(fMac, newMac, sizeof(fMac));
        isPrivate = (memcmp(fMac, fHwMac, sizeof(fMac)) != 0);
        IOLockUnlock(fHwLock);
    } else {
        memcpy(prevMac, fMac, sizeof(prevMac));
        memcpy(fMac, newMac, sizeof(fMac));
        isPrivate = (memcmp(fMac, fHwMac, sizeof(fMac)) != 0);
    }
    // Keep the controller's permanent hardware IOMACAddress intact so macOS can
    // always restore the burned-in MAC when Private Wi-Fi Address is turned off;
    // sync the active station MAC across Wi-Fi interface, Ether interface, and en1.
    bool ok = syncMacProperty(this, kIOMACAddress, true);
    if (ok && fWifiIface) ok = syncMacProperty(fWifiIface, kIOMACAddress, false);
    if (ok && fEtherIface) {
        ok = syncMacProperty(fEtherIface, kIOMACAddress, false);
        if (ok) {
            const IOReturn bsdKr = fEtherIface->updateBsdMac(newMac);
            if (bsdKr != kIOReturnSuccess && fEtherIface->isBound()) {
                IOLog("AeroMTK: applyStationMac BSD lladdr update failed (0x%x)\n", bsdKr);
                ok = false;
            }
        }
    }
    if (!ok) {
        IOLog("AeroMTK: applyStationMac failed, rolling back station MAC\n");
        if (fHwLock) {
            IOLockLock(fHwLock);
            memcpy(fMac, prevMac, sizeof(fMac));
            isPrivate = (memcmp(fMac, fHwMac, sizeof(fMac)) != 0);
            IOLockUnlock(fHwLock);
        } else {
            memcpy(fMac, prevMac, sizeof(fMac));
            isPrivate = (memcmp(fMac, fHwMac, sizeof(fMac)) != 0);
        }
        (void)syncMacProperty(this, kIOMACAddress, true);
        if (fWifiIface) (void)syncMacProperty(fWifiIface, kIOMACAddress, false);
        if (fEtherIface) {
            (void)syncMacProperty(fEtherIface, kIOMACAddress, false);
            if (fEtherIface->isBound()) (void)fEtherIface->updateBsdMac(prevMac);
        }
        setProperty("aeromtk-mac-mode", isPrivate ? "private-laa" : "hardware");
        return kIOReturnError;
    }
    setProperty("aeromtk-mac-mode", isPrivate ? "private-laa" : "hardware");
    return kIOReturnSuccess;
}

IOReturn AeroMTK::restoreHardwareStationMac() {
    if (!started() || !fMacKnown) return kIOReturnNotReady;
    uint8_t hw[6] = {};
    if (fHwLock) {
        IOLockLock(fHwLock);
        memcpy(hw, fHwMac, sizeof(hw));
        IOLockUnlock(fHwLock);
    } else {
        memcpy(hw, fHwMac, sizeof(hw));
    }
    return applyStationMac(hw);
}

void AeroMTK::syncFromWifiInterfaceMac() {
    if (!started() || !fMacKnown || !fWifiIface) return;
    OSObject* prop = fWifiIface->copyProperty(kIOMACAddress);
    OSData* data = OSDynamicCast(OSData, prop);
    uint8_t ifaceMac[6] = {};
    const bool valid = data && data->getLength() == sizeof(ifaceMac) && data->getBytesNoCopy() &&
                       rz616_valid_station_mac(static_cast<const uint8_t*>(data->getBytesNoCopy()));
    if (valid) memcpy(ifaceMac, data->getBytesNoCopy(), sizeof(ifaceMac));
    if (prop) prop->release();
    if (!valid) return;
    uint8_t curMac[6] = {};
    snapshotStationMac(curMac);
    if (memcmp(curMac, ifaceMac, sizeof(curMac)) != 0) {
        (void)applyStationMac(ifaceMac);
    }
}

bool AeroMTK::syncMacProperty(IOService* service, const char* key, bool permanentHw) {
    if (!service || !fMacKnown) return false;
    uint8_t targetMac[6] = {};
    if (permanentHw) {
        IOEthernetAddress hw{};
        if (getPermanentHardwareAddress(&hw) != kIOReturnSuccess) return false;
        memcpy(targetMac, hw.bytes, sizeof(targetMac));
    } else {
        snapshotStationMac(targetMac);
    }
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        OSObject* old = service->copyProperty(key);
        OSData* data = OSDynamicCast(OSData, old);
        const bool matches = data && data->getLength() == sizeof(targetMac) &&
            data->getBytesNoCopy() && !memcmp(data->getBytesNoCopy(), targetMac, sizeof(targetMac));
        if (old) old->release();
        if (matches) return true;
        if (attempt || !service->setProperty(key, targetMac, sizeof(targetMac))) return false;
    }
    return false;
}

IOReturn AeroMTK::syncStationMac(ifnet_t ifp, const char* stage) {
    if (!started() || !fMacKnown) return kIOReturnNotReady;
    uint8_t curMac[6] = {};
    snapshotStationMac(curMac);
    if (!syncMacProperty(this, kIOMACAddress, true) ||
        (fWifiIface && !syncMacProperty(fWifiIface, kIOMACAddress, false)) ||
        (fEtherIface && !syncMacProperty(fEtherIface, kIOMACAddress, false))) {
        IOLog("AeroMTK: MAC stage=%s registry verification failed\n", stage);
        return kIOReturnError;
    }
    if (ifp) {
        uint8_t seen[sizeof(curMac)] = {};
        if (ifnet_lladdr_copy_bytes(ifp, seen, sizeof(seen)) ||
            memcmp(seen, curMac, sizeof(seen))) {
            if (ifnet_set_lladdr(ifp, curMac, sizeof(curMac)) ||
                ifnet_lladdr_copy_bytes(ifp, seen, sizeof(seen)) ||
                memcmp(seen, curMac, sizeof(seen))) {
                IOLog("AeroMTK: MAC stage=%s BSD verification failed\n", stage);
                return kIOReturnError;
            }
        }
    }
    return kIOReturnSuccess;
}

void AeroMTK::publishInterface() {
    AeroMTKInterface* iface = OSTypeAlloc(AeroMTKInterface);
    if (!iface) return;
    if (!iface->init()) {
        iface->release();
        return;
    }
    iface->setInterfaceRole(1);
    iface->setInterfaceId(0);
    if (!syncMacProperty(iface, kIOMACAddress) || !iface->attach(this)) {
        iface->release();
        return;
    }
    if (!IO80211Controller::attachInterface(iface, this)) {
        iface->detach(this);
        iface->release();
        return;
    }
    fWifiIface = iface;
    if (!iface->startWithController(this)) {
        fWifiIface = nullptr;
        IO80211Controller::detachInterface(iface, false);
        iface->detach(this);
        iface->release();
        return;
    }
    setProperty("aeromtk-state", "interface-created");
}

void AeroMTK::publishEther() {
    if (!fWifiIface) return;
    if (!fMedium) {
        OSDictionary* dict = OSDictionary::withCapacity(1);
        IONetworkMedium* med = IONetworkMedium::medium(0x80, 54000000ULL, 0, 0, nullptr);
        if (dict && med) {
            IONetworkMedium::addMedium(dict, med);
            if (publishMediumDictionary(dict)) {
                setSelectedMedium(med);
                setCurrentMedium(med);
                fMedium = med;
                fMedium->retain();
            }
        }
        if (med) med->release();
        if (dict) dict->release();
    }

    IONetworkInterface* netif = nullptr;
    if (!IONetworkController::attachInterface(&netif, false) || !netif) return;
    fEtherIface = OSDynamicCast(AeroMTKEther, netif);
    if (!fEtherIface) {
        netif->release();
        return;
    }
    setLinkStatus(kIONetworkLinkValid, fMedium, 0, nullptr);
}

IOWorkLoop* AeroMTK::getWorkLoop() const {
    return fWorkLoop ? fWorkLoop : IO80211Controller::getWorkLoop();
}

IONetworkInterface* AeroMTK::createInterface() {
    if (!fWifiIface) return nullptr;
    AeroMTKEther* eth = OSTypeAlloc(AeroMTKEther);
    if (!eth) return nullptr;
    if (!eth->initWith(this, fWifiIface) || !syncMacProperty(eth, kIOMACAddress)) {
        eth->release();
        return nullptr;
    }
    return eth;
}

IOReturn AeroMTK::enable(IONetworkInterface*) { return kIOReturnSuccess; }
IOReturn AeroMTK::disable(IONetworkInterface*) { return kIOReturnSuccess; }
IOReturn AeroMTK::setPromiscuousMode(bool) { return kIOReturnSuccess; }
IOReturn AeroMTK::setMulticastMode(bool) { return kIOReturnSuccess; }
IOReturn AeroMTK::setMulticastList(IOEthernetAddress*, UInt32) { return kIOReturnSuccess; }
IOReturn AeroMTK::newUserClient(task_t, void*, UInt32, OSDictionary*, IOUserClient**) {
    return kIOReturnUnsupported;
}

IOReturn AeroMTK::getHardwareAddress(IOEthernetAddress* addr) {
    return getPermanentHardwareAddress(addr);
}

UInt32 AeroMTK::outputPacket(mbuf_t m, void*) {
    if (!m) {
        __atomic_fetch_add(&fTxDropStats.copyErr, 1u, __ATOMIC_RELAXED);
        return kIOReturnOutputDropped;
    }
    const size_t len = mbuf_pkthdr_len(m);
    if (len < 14 || len > kMaxFrameLen) {
        freePacket(m, 0);
        __atomic_fetch_add(&fTxDropStats.badLen, 1u, __ATOMIC_RELAXED);
        return kIOReturnOutputDropped;
    }
    if (!fTxBuf || !fTxLock || !fScratch) {
        freePacket(m, 0);
        __atomic_fetch_add(&fTxDropStats.copyErr, 1u, __ATOMIC_RELAXED);
        return kIOReturnOutputDropped;
    }
    IOSimpleLockLock(fTxLock);
    if (!fDataActive) {
        IOSimpleLockUnlock(fTxLock);
        freePacket(m, 0);
        __atomic_fetch_add(&fTxDropStats.inactive, 1u, __ATOMIC_RELAXED);
        return kIOReturnOutputDropped;
    }
    if (fTxCount >= kTxRingCap) {
        IOSimpleLockUnlock(fTxLock);
        freePacket(m, 0);
        __atomic_fetch_add(&fTxDropStats.full, 1u, __ATOMIC_RELAXED);
        return kIOReturnOutputDropped;
    }
    const uint32_t slot = (fTxHead + fTxCount) & (kTxRingCap - 1);
    if (mbuf_copydata(m, 0, len, fTxBuf + slot * kTxSlotStride + Mt7922Core::kTxHeadroom) != 0) {
        IOSimpleLockUnlock(fTxLock);
        freePacket(m, 0);
        __atomic_fetch_add(&fTxDropStats.copyErr, 1u, __ATOMIC_RELAXED);
        return kIOReturnOutputDropped;
    }
    fScratch->txLens[slot] = static_cast<uint16_t>(len);
    const uint32_t depth = fTxCount + 1u;
    __atomic_store_n(&fTxCount, depth, __ATOMIC_RELEASE);
    IOSimpleLockUnlock(fTxLock);
    fTxDropStats.recordPeak(depth);
    freePacket(m, 0);
    return kIOReturnOutputSuccess;
}

bool AeroMTK::isCommandProhibited(int) { return false; }
bool AeroMTK::createWorkQueue() { return fWorkQueue != nullptr; }
IO80211WorkQueue* AeroMTK::getWorkQueue() const { return fWorkQueue; }
IOReturn AeroMTK::handleCardSpecific(IO80211SkywalkInterface*, unsigned long, void*, bool) {
    return kIOReturnUnsupported;
}

IOReturn AeroMTK::getDRIVER_VERSION(IO80211SkywalkInterface*, apple80211_version_data* data) {
    if (!data) return kIOReturnBadArgument;
    uint8_t* p = reinterpret_cast<uint8_t*>(data);
    *reinterpret_cast<uint32_t*>(p + 0) = 1;
    size_t n = strlcpy(reinterpret_cast<char*>(p + 6), "AeroMTK " AEROMTK_VERSION " (Monolithic Wi-Fi 6 + HW WPA2 + Roam)", 0x100);
    *reinterpret_cast<uint16_t*>(p + 4) = static_cast<uint16_t>(n < 0xff ? n : 0xff);
    return kIOReturnSuccess;
}

IOReturn AeroMTK::getHARDWARE_VERSION(IO80211SkywalkInterface*, apple80211_version_data* data) {
    if (!data) return kIOReturnBadArgument;
    uint8_t* p = reinterpret_cast<uint8_t*>(data);
    *reinterpret_cast<uint32_t*>(p + 0) = 1;
    size_t n = strlcpy(reinterpret_cast<char*>(p + 6),
                       "vendorid: 0x14c3\ndeviceid: 0x0616\nchipnum: 0x7922\nbus: 0x1\n", 0x100);
    *reinterpret_cast<uint16_t*>(p + 4) = static_cast<uint16_t>(n < 0xff ? n : 0xff);
    return kIOReturnSuccess;
}

IOReturn AeroMTK::getCARD_CAPABILITIES(IO80211SkywalkInterface*, apple80211_capability_data* data) {
    if (!data) return kIOReturnBadArgument;
    uint8_t* p = reinterpret_cast<uint8_t*>(data);
    bzero(p, 28);
    *reinterpret_cast<uint32_t*>(p + 0) = 1;
    *reinterpret_cast<uint16_t*>(p + 4) = 0xe60e;
    p[6] = 0x02;
    p[9] = 0x40;
    notifyAvailable();
    return kIOReturnSuccess;
}

IOReturn AeroMTK::getPOWER(IO80211SkywalkInterface*, apple80211_power_data* data) {
    if (!data) return kIOReturnBadArgument;
    uint8_t* p = reinterpret_cast<uint8_t*>(data);
    const bool on = isPowerOn();
    *reinterpret_cast<uint32_t*>(p + 4) = 1;
    *reinterpret_cast<uint32_t*>(p + 8) = on ? 1u : 0u;
    if (on) notifyAvailable();
    return kIOReturnSuccess;
}

IOReturn AeroMTK::setPOWER(IO80211SkywalkInterface*, apple80211_power_data* data) {
    if (!data) return kIOReturnBadArgument;
    uint8_t* p = reinterpret_cast<uint8_t*>(data);
    const bool wantOn = (*reinterpret_cast<uint32_t*>(p + 8) != 0);
    if (wantOn != isPowerOn()) {
        setPowerOn(wantOn);
        if (!wantOn) requestLeave();
        if (fHwLock && !__atomic_load_n(&fFwReady, __ATOMIC_ACQUIRE)) {
            IOLockLock(fHwLock);
            if (!stopping() && fPowerRetry.transition(wantOn))
                IOLockWakeup(fHwLock, &fWorkEvent, false);
            IOLockUnlock(fHwLock);
        }
        if (fEtherIface && fEtherIface->isBound()) {
            if (wantOn) {
                fLastAvailableNs = 0;
                notifyAvailable();
            } else {
                postAvailable(false);
            }
            postEvent(1, nullptr, 0); // POWER_CHANGED
        }
    }
    return kIOReturnSuccess;
}

IOReturn AeroMTK::getCOUNTRY_CODE(IO80211SkywalkInterface*, apple80211_country_code_data* data) {
    if (!data) return kIOReturnBadArgument;
    uint8_t* p = reinterpret_cast<uint8_t*>(data);
    p[4] = 'C'; p[5] = 'N'; p[6] = '\0';
    return kIOReturnSuccess;
}

IOReturn AeroMTK::setCOUNTRY_CODE(IO80211SkywalkInterface*, apple80211_country_code_data*) {
    return kIOReturnSuccess;
}

IOReturn AeroMTK::setGET_DEBUG_INFO(IO80211SkywalkInterface*, apple80211_debug_command*) {
    return EINVAL;
}

IOReturn AeroMTK::getLogPipes(CCPipe** p1, CCPipe** p2, CCPipe** p3) {
    if (p1) *p1 = nullptr;
    if (p2) *p2 = nullptr;
    if (p3) *p3 = nullptr;
    return kIOReturnSuccess;
}

CCLogStream* AeroMTK::getLogger() const { return fLogStream; }
IO80211FaultReporter* AeroMTK::getFaultReporterFromDriver() { return fFaultReporter; }

void AeroMTK::postEvent(uint32_t msgType, void* data, size_t len) {
    if (fWifiIface && fWifiIface->isStarted()) {
        IO80211Controller::postMessage(fWifiIface, msgType, data, len, true);
    }
}

void AeroMTK::postAvailable(bool avail) {
    uint8_t buf[0xf8];
    bzero(buf, sizeof(buf));
    *reinterpret_cast<uint32_t*>(buf + 0x00) = 3;
    *reinterpret_cast<uint32_t*>(buf + 0x08) = avail ? 1u : 0u;
    *reinterpret_cast<int32_t*>(buf + 0x10) = avail ? -0x1f7de7fd : -0x1f7de7fc;
    postEvent(0x37, buf, sizeof(buf));
}

void AeroMTK::notifyAvailable() {
    if (!isPowerOn() || !__atomic_load_n(&fFwReady, __ATOMIC_ACQUIRE) || !fMacKnown || !fPortPublished || !fWifiIface || !fEtherIface ||
        !fEtherIface->isBound()) return;
    const uint64_t now = nowNs();
    if (fLastAvailableNs && now >= fLastAvailableNs &&
        now - fLastAvailableNs < 1000000000ULL) return;
    fLastAvailableNs = now;
    postAvailable(true);
    if (!fFwNotified) {
        fFwNotified = true;
        // Mirror AppleBCMWLANCore::bootChipImage -> resetInterfacesComplete():
        // posting APPLE80211_M_RESET_INTERFACE (0x31, state=1) triggers
        // IO80211InfraInterface::resetInterface and WCLSystemStateManager
        // SSM_EVENT_FW_LOADED -> WCLConfigManager::loadHwMacAddr() (getHW_ADDR),
        // so WCLJoinManager has the permanent hardware MAC when Private Wi-Fi
        // Address is disabled.
        uint32_t fwLoaded = 1;
        postEvent(0x31, &fwLoaded, sizeof(fwLoaded));
        setProperty("aeromtk-fw-notified", "yes");
        IOLog("AeroMTK: FW load complete notified (0x31)\n");
    }
}

void AeroMTK::onEtherBound() {
    if (fGate && started()) {
        fGate->runAction(&AeroMTK::etherBoundGated);
    }
}

// ============================================================================
// AeroMTKInterface (IO80211InfraProtocol)
// ============================================================================
OSDefineMetaClassAndStructors(AeroMTKInterface, IO80211InfraProtocol);

bool AeroMTKInterface::init() {
    fController = nullptr;
    fStarted = false;
    return IO80211InfraInterface::init();
}
void AeroMTKInterface::free() { IO80211InfraProtocol::free(); }

bool AeroMTKInterface::startWithController(AeroMTK* ctrl) {
    IOEthernetAddress hardware{};
    if (!ctrl || ctrl->getHardwareAddress(&hardware) != kIOReturnSuccess) return false;
    fController = ctrl;
    uint8_t regBuf[0x130];
    bzero(regBuf, sizeof(regBuf));
    if (!IOSkywalkEthernetInterface::initRegistrationInfo(
            reinterpret_cast<IOSkywalkEthernetInterface::RegistrationInfo*>(regBuf), 1, sizeof(regBuf))) {
        return false;
    }
    const uint64_t flags = 0x100000003ULL, limits = 0x8000000080ULL;
    const uint32_t type = 2, zero = 0;
    memcpy(regBuf + 0x0c, &flags, sizeof(flags));
    memcpy(regBuf + 0x14, &type, sizeof(type));
    memcpy(regBuf + 0x24, &limits, sizeof(limits));
    memcpy(regBuf + 0x40, &zero, sizeof(zero));
    memcpy(regBuf + 0x108, hardware.bytes, 6);

    uintptr_t* regSlotPtr = *reinterpret_cast<uintptr_t**>(reinterpret_cast<uint8_t*>(this) + 0xc0);
    if (!regSlotPtr) return false;
    if (*regSlotPtr == 0) {
        void* copy = IOMallocZeroData(0x108);
        if (!copy) return false;
        memcpy(copy, regBuf, 0x108);
        *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(copy) + 4) = 0x108;
        *regSlotPtr = reinterpret_cast<uintptr_t>(copy);
    }

    IOReturn kr = IOSkywalkEthernetInterface::copyRegistrationInfo(
        reinterpret_cast<const IOSkywalkEthernetInterface::RegistrationInfo*>(regBuf));
    if (kr != kIOReturnSuccess) {
        IOLog("AeroMTK: copyRegistrationInfo failed 0x%x\n", kr);
        return false;
    }
    deferBSDAttach(true);
    if (!IO80211InfraInterface::start(ctrl)) return false;
    fStarted = true;
    setRunningState(false);
    return true;
}

IOReturn AeroMTKInterface::enable(unsigned int options) {
    return IO80211InfraProtocol::enable(options);
}

IOReturn AeroMTKInterface::disable(unsigned int options) {
    return IO80211InfraProtocol::disable(options);
}

IOReturn AeroMTKInterface::setMacAddress(mloAddrArray& addrs) {
    if (!fController) return kIOReturnNotReady;
    // Verified against macOS 27.2 AppleBCMWLAN11beAdapter::configureMlo:
    // bytes [0..5] of mloAddrArray hold the primary 6-byte station ether_addr.
    // All-zero clears any private-MAC override and restores the hardware MAC.
    static const uint8_t kZeroMac[6] = {};
    const uint8_t* raw = reinterpret_cast<const uint8_t*>(&addrs);
    if (rz616_valid_station_mac(raw)) {
        return fController->applyStationMac(raw);
    }
    if (memcmp(raw, kZeroMac, sizeof(kZeroMac)) == 0) {
        return fController->restoreHardwareStationMac();
    }
    return kIOReturnBadArgument;
}

IOReturn AeroMTKInterface::getCHANNEL(apple80211_channel_data* data) {
    if (!data) return kIOReturnBadArgument;
    if (!fController || fController->linkState() != 2) return kIOReturnNotReady;
    uint32_t* p = reinterpret_cast<uint32_t*>(data);
    p[0] = 1; p[1] = 1;
    const uint16_t ch = fController->linkInfo().channel;
    p[2] = ch;
    p[3] = fController->linkInfo().chFlags ? fController->linkInfo().chFlags : (ch > 14 ? 0x92u : 0x8au);
    return kIOReturnSuccess;
}

IOReturn AeroMTKInterface::getRSSI(apple80211_rssi_data* data) {
    if (!data) return kIOReturnBadArgument;
    if (!fController || fController->linkState() != 2) return kIOReturnNotReady;
    uint8_t* p = reinterpret_cast<uint8_t*>(data);
    bzero(p, 52);
    *reinterpret_cast<uint32_t*>(p + 0) = 1;
    *reinterpret_cast<uint32_t*>(p + 4) = 1;
    const int32_t rssi = fController->linkInfo().rssi;
    *reinterpret_cast<int32_t*>(p + 0x0c) = rssi;
    *reinterpret_cast<int32_t*>(p + 0x1c) = rssi;
    *reinterpret_cast<int32_t*>(p + 0x20) = rssi;
    *reinterpret_cast<int32_t*>(p + 0x30) = rssi;
    return kIOReturnSuccess;
}

IOReturn AeroMTKInterface::getRATE(apple80211_rate_data* data) {
    if (!data) return kIOReturnBadArgument;
    if (!fController || fController->linkState() != 2) return kIOReturnNotReady;
    const uint32_t rate = fController->linkInfo().rateMbps;
    if (!rate) return kIOReturnUnsupported;
    uint32_t* p = reinterpret_cast<uint32_t*>(data);
    p[0] = 1; p[1] = 1; p[2] = rate;
    return kIOReturnSuccess;
}

IOReturn AeroMTKInterface::getNSS(apple80211_nss_data* data) {
    if (!data) return kIOReturnBadArgument;
    if (!fController || fController->linkState() != 2) return kIOReturnNotReady;
    uint8_t mode = 0, nss = 0, mcs = 0;
    if (!resolvePhyInfo(fController->linkInfo(), mode, nss, mcs)) return kIOReturnUnsupported;
    uint32_t* p = reinterpret_cast<uint32_t*>(data);
    p[0] = 1; p[1] = nss;
    return kIOReturnSuccess;
}

IOReturn AeroMTKInterface::getGUARD_INTERVAL(apple80211_guard_interval_data* data) {
    if (!data) return kIOReturnBadArgument;
    if (!fController || fController->linkState() != 2) return kIOReturnNotReady;
    const uint16_t giNs = fController->liveGiNs();
    if (giNs == 0u) return kIOReturnUnsupported;
    uint32_t* p = reinterpret_cast<uint32_t*>(data);
    p[0] = 1;
    p[1] = giNs;
    return kIOReturnSuccess;
}

IOReturn AeroMTKInterface::getMCS(apple80211_mcs_data* data) {
    if (!data) return kIOReturnBadArgument;
    if (!fController || fController->linkState() != 2) return kIOReturnNotReady;
    uint8_t mode = 0, nss = 0, mcs = 0;
    if (!resolvePhyInfo(fController->linkInfo(), mode, nss, mcs) || mode == kRZ616PhyLegacy)
        return kIOReturnUnsupported;
    uint32_t* p = reinterpret_cast<uint32_t*>(data);
    p[0] = 1; p[1] = mcs;
    return kIOReturnSuccess;
}

IOReturn AeroMTKInterface::getMCS_VHT(apple80211_mcs_vht_data* data) {
    if (!data) return kIOReturnBadArgument;
    if (!fController || fController->linkState() != 2) return kIOReturnNotReady;
    uint8_t mode = 0, nss = 0, mcs = 0;
    if (!resolvePhyInfo(fController->linkInfo(), mode, nss, mcs) || mode != kRZ616PhyVHT)
        return kIOReturnUnsupported;
    uint32_t* p = reinterpret_cast<uint32_t*>(data);
    p[0] = 1; p[1] = mcs; p[2] = nss;
    return kIOReturnSuccess;
}

IOReturn AeroMTKInterface::getMCS_HE(apple80211_mcs_he_data* data) {
    if (!data) return kIOReturnBadArgument;
    if (!fController || fController->linkState() != 2) return kIOReturnNotReady;
    uint8_t mode = 0, nss = 0, mcs = 0;
    if (!resolvePhyInfo(fController->linkInfo(), mode, nss, mcs) || mode != kRZ616PhyHE)
        return kIOReturnUnsupported;
    uint32_t* p = reinterpret_cast<uint32_t*>(data);
    p[0] = 1; p[1] = mcs; p[2] = nss;
    return kIOReturnSuccess;
}

IOReturn AeroMTKInterface::getOP_MODE(apple80211_opmode_data* data) {
    if (!data) return kIOReturnBadArgument;
    uint32_t* p = reinterpret_cast<uint32_t*>(data);
    p[0] = 1; p[1] = 1;
    return kIOReturnSuccess;
}

IOReturn AeroMTKInterface::getTXPOWER(apple80211_txpower_data* data) {
    if (!data) return kIOReturnBadArgument;
    uint32_t* p = reinterpret_cast<uint32_t*>(data);
    p[0] = 1; p[1] = 1; p[2] = 100;
    return kIOReturnSuccess;
}

IOReturn AeroMTKInterface::getPOWERSAVE(apple80211_powersave_data* data) {
    if (!data) return kIOReturnBadArgument;
    uint32_t* p = reinterpret_cast<uint32_t*>(data);
    p[0] = 1; p[1] = 0;
    return kIOReturnSuccess;
}

static IOReturn fillSupportedChannels(apple80211_sup_channel_data* data) {
    if (!data) return kIOReturnBadArgument;
    uint32_t* p = reinterpret_cast<uint32_t*>(data);
    uint32_t excl = p[0x4b3];
    uint32_t incl = p[0x4b2] ? p[0x4b2] : (excl == 0 ? 0xffffffffu : 0u);
    uint32_t cnt = 0;
    for (uint32_t i = 0; i < kChannelCount; ++i) {
        uint16_t f = kChannels[i].flags;
        if ((incl & f) != 0 && (excl & f) == 0) {
            p[cnt * 3 + 2] = 1;
            p[cnt * 3 + 3] = kChannels[i].ch;
            p[cnt * 3 + 4] = f;
            cnt++;
        }
    }
    p[0] = 1;
    p[1] = cnt;
    return kIOReturnSuccess;
}

IOReturn AeroMTKInterface::getSUPPORTED_CHANNELS(apple80211_sup_channel_data* data) {
    return fillSupportedChannels(data);
}

IOReturn AeroMTKInterface::getHW_SUPPORTED_CHANNELS(apple80211_sup_channel_data* data) {
    return fillSupportedChannels(data);
}

IOReturn AeroMTKInterface::getHW_ADDR(apple80211_hw_mac_address* data) {
    if (!data || !fController) return kIOReturnBadArgument;
    IOEthernetAddress hw{};
    if (fController->getPermanentHardwareAddress(&hw) != kIOReturnSuccess) return kIOReturnNotReady;
    uint8_t* p = reinterpret_cast<uint8_t*>(data);
    const uint32_t ver = 1;
    memcpy(p, &ver, sizeof(ver));
    memcpy(p + 4, hw.bytes, 6);
    IOLog("AeroMTK: getHW_ADDR served\n");
    return kIOReturnSuccess;
}

IOReturn AeroMTKInterface::getWCL_CHANNELS_INFO(apple80211ChannelInfo* data) {
    if (!data) return kIOReturnBadArgument;
    uint8_t* p = reinterpret_cast<uint8_t*>(data);
    bzero(p, 0xc86);
    for (uint32_t i = 0; i < kChannelCount; ++i) {
        uint8_t ch = kChannels[i].ch;
        *reinterpret_cast<uint16_t*>(p + i * 8) = makeChSpec(ch);
        p[i * 8 + 6] = ch;
        p[i * 8 + 7] = static_cast<uint8_t>((kChannels[i].flags >> 7) & 2);
    }
    *reinterpret_cast<uint32_t*>(p + 0xc80) = 0x4e430000u | kChannelCount; // count=38, "CN"
    return kIOReturnSuccess;
}

IOReturn AeroMTKInterface::getWCL_BSS_INFO(apple80211_beacon_msg* data) {
    if (!data || !fController) return kIOReturnBadArgument;
    return fController->currentBss(reinterpret_cast<rz616_beacon_msg*>(data));
}
IOReturn AeroMTKInterface::getWCL_EXTENDED_BSS_INFO(apple80211_extended_bss_info* data) {
    if (!data || !fController) return kIOReturnBadArgument;
    if (fController->linkState() != 2) return kIOReturnNotReady;
    uint32_t* p = reinterpret_cast<uint32_t*>(data);
    bzero(p, 0x220);
    static const uint32_t kRates5[8]  = { 6, 9, 12, 18, 24, 36, 48, 54 };
    static const uint32_t kRates24[11] = { 1, 2, 5, 11, 6, 9, 12, 18, 24, 36, 54 };
    const bool is24 = (fController->linkInfo().channel >= 1 && fController->linkInfo().channel <= 14);
    const uint32_t* r = is24 ? kRates24 : kRates5;
    const uint32_t cnt = is24 ? 11u : 8u;
    p[0] = 1;
    *reinterpret_cast<uint16_t*>(p + 1) = static_cast<uint16_t>(cnt);
    for (uint32_t i = 0; i < cnt; ++i) { p[i * 3 + 2] = 1; p[i * 3 + 3] = r[i]; }
    p[0x2f] = 1; *reinterpret_cast<uint8_t*>(p + 0x30) = 0xff;
    p[0x33] = 1; *reinterpret_cast<uint16_t*>(p + 0x34) = 0xfffe;
    p[0x35] = 1; *reinterpret_cast<uint16_t*>(p + 0x36) = 0xfffe;
    p[0x37] = 1; *reinterpret_cast<uint16_t*>(p + 0x38) = 0xffff;
    return kIOReturnSuccess;
}
IOReturn AeroMTKInterface::setCIPHER_KEY(apple80211_key* data) {
    if (!data || !fController) return kIOReturnBadArgument;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(data);
    const uint32_t ktype = *reinterpret_cast<const uint32_t*>(p + 8);
    if (ktype >= 6 && ktype <= 8) {
        fController->storeKey(p);
    }
    return kIOReturnSuccess;
}
IOReturn AeroMTKInterface::setWCL_SCAN_REQ(apple80211ScanRequest* req) {
    if (!req || !fController) return kIOReturnBadArgument;
    fController->notifyAvailable();
    return fController->requestScan();
}
IOReturn AeroMTKInterface::setWCL_SCAN_ABORT(void*) {
    if (fController) fController->abortScan();
    return kIOReturnSuccess;
}
IOReturn AeroMTKInterface::setWCL_ASSOCIATE(apple80211AssocCandidates* cand) {
    if (!cand || !fController) return kIOReturnBadArgument;
    return fController->requestJoin(reinterpret_cast<const uint8_t*>(cand));
}
IOReturn AeroMTKInterface::setWCL_LEAVE_NETWORK(apple80211_leave_network*) {
    if (fController) fController->requestLeave();
    return kIOReturnSuccess;
}
IOReturn AeroMTKInterface::setWCL_JOIN_ABORT(apple80211_wcl_abort_join*) {
    if (fController) {
        fController->requestLeave();
        fController->postEvent(0xd6, nullptr, 0);
    }
    return kIOReturnSuccess;
}
IOReturn AeroMTKInterface::setWCL_LINK_UP_DONE(void*) { return kIOReturnSuccess; }

#include "AeroMTKStubs.inc"

// ============================================================================
// AeroMTKEther (IOEthernetInterface)
// ============================================================================
OSDefineMetaClassAndStructors(AeroMTKEther, IOEthernetInterface);

bool AeroMTKEther::initWith(AeroMTK* ctrl, AeroMTKInterface* wifiIface) {
    fController = ctrl;
    fWifiIface = wifiIface;
    fBindLoop = nullptr;
    fBindEvent = nullptr;
    fBindState = kIdle;
    fIfName[0] = '\0';
    fIfnetLock = IOLockAlloc();
    return fIfnetLock && IOEthernetInterface::init(ctrl);
}

void AeroMTKEther::dropBindLoop() {
    if (fBindEvent) {
        if (fBindLoop) fBindLoop->removeEventSource(fBindEvent);
        fBindEvent->release();
        fBindEvent = nullptr;
    }
    if (fBindLoop) {
        fBindLoop->release();
        fBindLoop = nullptr;
    }
}

void AeroMTKEther::free() {
    dropBindLoop();
    if (fIfnetLock) {
        IOLockFree(fIfnetLock);
        fIfnetLock = nullptr;
    }
    IOEthernetInterface::free();
}

ifnet_t AeroMTKEther::copyIfnet(uint32_t expected) {
    IOLockLock(fIfnetLock);
    ifnet_t ifp = bindState() == expected ? fAttachedIfnet : nullptr;
    if (ifp && ifnet_reference(ifp)) ifp = nullptr;
    IOLockUnlock(fIfnetLock);
    return ifp;
}

bool AeroMTKEther::currentIfnet(ifnet_t ifp, uint32_t expected) {
    IOLockLock(fIfnetLock);
    const bool current = bindState() == expected && fAttachedIfnet == ifp;
    IOLockUnlock(fIfnetLock);
    return current;
}

IOReturn AeroMTKEther::updateBsdMac(const uint8_t mac[6]) {
    if (!mac || !fIfnetLock) return kIOReturnNotReady;
    IOLockLock(fIfnetLock);
    ifnet_t ifp = fAttachedIfnet;
    if (ifp && ifnet_reference(ifp)) ifp = nullptr;
    IOLockUnlock(fIfnetLock);
    if (!ifp) return kIOReturnNotReady;
    IOReturn kr = kIOReturnSuccess;
    uint8_t seen[6] = {};
    if (ifnet_lladdr_copy_bytes(ifp, seen, sizeof(seen)) || memcmp(seen, mac, sizeof(seen))) {
        if (ifnet_set_lladdr(ifp, mac, 6) != 0) kr = kIOReturnError;
    }
    ifnet_release(ifp);
    return kr;
}

IOReturn AeroMTKEther::verifyMac(const char* stage, uint32_t expected) {
    ifnet_t ifp = copyIfnet(expected);
    if (!ifp) return kIOReturnNotReady;
    IOReturn kr = fController->syncStationMac(ifp, stage);
    if (!currentIfnet(ifp, expected)) kr = kIOReturnNotReady;
    ifnet_release(ifp);
    return kr;
}

IOReturn AeroMTKEther::prepareGated(OSObject*, void* a0, void*, void*, void*) {
    auto* self = static_cast<AeroMTKEther*>(a0);
    if (!self || !self->fWifiIface || !self->fController || self->bindState() != kRunning)
        return kIOReturnNotReady;
    ifnet_t ifp = self->copyIfnet(kRunning);
    if (!ifp) return kIOReturnNotReady;
    IOReturn kr = self->fController->syncStationMac(ifp, "bsd-prepare");
    if (kr == kIOReturnSuccess && !self->fPrepared && self->currentIfnet(ifp, kRunning)) {
        kr = self->fWifiIface->prepareBSDInterface(ifp, 0);
        if (kr == kIOReturnSuccess) self->fPrepared = true;
    }
    if (!self->currentIfnet(ifp, kRunning)) kr = kIOReturnNotReady;
    if (kr == kIOReturnSuccess) kr = self->fController->syncStationMac(ifp, "bsd-ready");
    ifnet_release(ifp);
    return kr;
}

void AeroMTKEther::bindEvent(OSObject* owner, IOInterruptEventSource*, int) {
    auto* self = OSDynamicCast(AeroMTKEther, owner);
    if (!self || !self->moveBind(kQueued, kRunning)) return;
    IOReturn kr = self->fController->familyGate()->runAction(&AeroMTKEther::prepareGated, self, nullptr, nullptr, nullptr);
    if (kr == kIOReturnSuccess && self->moveBind(kRunning, kPublishing)) {
        if (!self->fWifiRegistered) {
            self->fWifiRegistered = true;
            self->fWifiIface->registerService();
        }
        kr = self->verifyMac("bsd-published", kPublishing);
        if (kr == kIOReturnSuccess && self->moveBind(kPublishing, kBound)) {
            self->fController->onEtherBound();
            IOLog("AeroMTK: bound Skywalk Wi-Fi interface to %s\n", self->fIfName);
            return;
        }
        if (self->moveBind(kPublishing, kFailed)) return;
    } else if (kr != kIOReturnSuccess) {
        IOLog("AeroMTK: prepareBSDInterface for %s failed (0x%x)\n", self->fIfName, kr);
        if (self->moveBind(kRunning, kFailed)) return;
    }
    self->moveBind(kCancelling, kIdle);
}

IOReturn AeroMTKEther::attachToDataLinkLayer(IOOptionBits options, void* parameter) {
    if (!fWifiIface || !fController || !fController->familyGate() || bindState() != kIdle)
        return kIOReturnNotReady;
    if (!_ZN18IONetworkInterface19setInterfaceSubTypeEj(this, 3))
        return kIOReturnError;
    IOReturn kr = IOEthernetInterface::attachToDataLinkLayer(options, parameter);
    if (kr != kIOReturnSuccess) return kr;

    ifnet_t ifp = getIfnet();
    kr = ifp ? fController->syncStationMac(ifp, "bsd-attach") : kIOReturnNotReady;
    if (kr != kIOReturnSuccess) {
        IOEthernetInterface::detachFromDataLinkLayer(options, parameter);
        return kr;
    }
    snprintf(fIfName, sizeof(fIfName), "%s%u", ifnet_name(ifp), ifnet_unit(ifp));

    uint8_t builtin = 0;
    if (OSData* d = OSData::withBytes(&builtin, 1)) { fWifiIface->setProperty("built-in", d); d->release(); }
    if (OSString* s = OSString::withCString(fIfName)) { fWifiIface->setProperty("IOInterfaceName", s); s->release(); }
    if (OSNumber* n = OSNumber::withNumber(ifnet_unit(ifp), 32)) { fWifiIface->setProperty("IOInterfaceUnit", n); n->release(); }
    if (OSString* p = OSString::withCString(ifnet_name(ifp))) { fWifiIface->setProperty("IOInterfaceNamePrefix", p); p->release(); }

    if (!fBindEvent) {
        fBindLoop = IOWorkLoop::workLoop();
        if (fBindLoop)
            fBindEvent = IOInterruptEventSource::interruptEventSource(this, &AeroMTKEther::bindEvent, nullptr, 0);
        if (!fBindEvent || fBindLoop->addEventSource(fBindEvent) != kIOReturnSuccess) {
            dropBindLoop();
            IOEthernetInterface::detachFromDataLinkLayer(options, parameter);
            return kIOReturnNoMemory;
        }
    }
    IOLockLock(fIfnetLock);
    const bool queued = moveBind(kIdle, kQueued);
    if (queued) {
        fPrepared = false;
        fAttachedIfnet = ifp;
    }
    IOLockUnlock(fIfnetLock);
    if (!queued) {
        IOEthernetInterface::detachFromDataLinkLayer(options, parameter);
        return kIOReturnNotReady;
    }
    fBindEvent->interruptOccurred(nullptr, nullptr, 0);
    return kIOReturnSuccess;
}

void AeroMTKEther::detachFromDataLinkLayer(IOOptionBits options, void* parameter) {
    IOLockLock(fIfnetLock);
    fAttachedIfnet = nullptr;
    for (;;) {
        uint32_t state = bindState();
        if (state == kIdle || state == kCancelling) break;
        if (moveBind(state, (state == kRunning || state == kPublishing) ? kCancelling : kIdle)) break;
    }
    IOLockUnlock(fIfnetLock);
    IOEthernetInterface::detachFromDataLinkLayer(options, parameter);
}

IOService* AeroMTKEther::getProvider() const {
    uint32_t state = bindState();
    if ((state == kPublishing || state == kBound) && fWifiIface) return fWifiIface;
    return IOEthernetInterface::getProvider();
}
