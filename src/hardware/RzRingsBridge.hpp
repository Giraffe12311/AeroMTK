#pragma once

#include "RzDmaKernel.hpp"
#include "RzDmaWfdma.hpp"
#include "RzMcuControl.hpp"
#include "RzRings.hpp"

#include <IOKit/IOLib.h>
#include <IOKit/pci/IOPCIDevice.h>

class AeroMTKBridge;
class AeroMTK;
#if defined(RZ_DMA_HOST_FAKE)
class AeroMTKBridgeHostTest;
class RzRingsBridgeHostTest;
#endif

namespace rz616 {

constexpr uint32_t RzRingsRegionCount = 19;
constexpr uint32_t RzRingsDefaultWcid = 0;
constexpr uint32_t RzRingsExpectedPages = 522;
constexpr uint32_t RzRingsExpectedBytes = 2138112;

static_assert(RzRings::AbiVersion == 4, "RzRings ABI mismatch");
static_assert(RzRings::TxRingBar == dma::TxDataRing,
              "RzRings TX ring register mismatch");
static_assert(RzRings::RxDataRingBar == dma::RxDataRing,
              "RzRings RX ring register mismatch");
static_assert(RzRings::RingSlots == dma::RingSlots,
              "RzRings slot count mismatch");
static_assert(RzRings::RingSlots == 256, "RzRings requires 256 slots");
static_assert(RzRings::PageBytes == dma::PageBytes,
              "RzRings requires 4K DMA pages");
static_assert(RzRings::TxPayloadRegionBytes ==
                  RzRings::TxWiCount * RzRings::TxPayloadBytes,
              "TX payload must follow the 512-token TXWI pool");
static_assert(RzRings::AllocationPages == RzRingsExpectedPages,
              "RzRings requires exactly 394 allocated pages");
static_assert(RzRings::AllocationBytes == RzRingsExpectedBytes,
              "RzRings allocation must be exactly 1613824 bytes");
static_assert(RzRings::AllocationBytes % dma::PageBytes == 0,
              "RzRings allocation must end on a page boundary");
static_assert(RzRings::MaxAllocationPages <= dma::MaxPages,
              "RzRings exceeds the 800-page DMA budget");
static_assert(RzRings::AllocationPages + RzMcuControl::AllocationPages <= dma::MaxPages,
              "Combined Data + MCU rings exceed the 800-page DMA budget");

struct KernelStopDelay {
    static void microseconds() { IODelay(1000); }
};

struct RingCleanupEvidence {
    bool pciBound = false;
    bool setupAttempted = false;
    bool setupComplete = false;
    bool stopAttempted = false;
    dma::StopEvidence stop;
    bool retireCalled = false;
    bool ringsRetired = false;
    bool dmaClosed = false;
    bool registersUnmapped = false;
    bool complete = false;
};

// This object is a member of the provider service. The bridge control lock is
// the external serializer for every call. The production readiness proof has
// no externally writable path and remains all-false unless a future trusted
// firmware/ring owner supplies independent evidence.
class RzRingsBridge {
public:
    bool attach(IOPCIDevice *device, const dma::ReadinessProof &proof) {
        pci_ = device;
        proof_ = proof;
        evidence_.pciBound = pci_ && pciControl_.bind(pci_);
        controller_.bind(&io_.registers(), &pciControl_);
        return evidence_.pciBound;
    }

    uint32_t missingProofMask() const { return proof_.missingMask(); }
    uint32_t activateStage() const { return activateStage_; }
    bool active() const { return active_; }
    bool needsCleanup() const { return activationAttempted_ || evidence_.setupAttempted || active_; }
    bool quarantined() const { return quarantined_; }
    bool runtimeFailed() const {
        return active_ && (mcu_.state() == RzMcuControl::Failed || rings_.failed());
    }
    bool hardwareSafe() const {
        return !active_ && !quarantined_ && io_.clean() &&
               (!evidence_.setupAttempted || evidence_.complete);
    }

    const RingCleanupEvidence &evidence() const { return evidence_; }
    const dma::Stats &dmaStats() const { return cachedDmaStats_; }

    // Only the provider stop path calls this. Inactive providers perform a PCI
    // readback only. A setup attempt that touched ring registers is stopped and
    // retired even if setup did not complete. Busy timeout retains every DMA
    // key and marks this component quarantined.
    bool stopAndRetire() {
        if (evidence_.complete)
            return true;
        evidence_.stopAttempted = true;
        dma::StopEvidence stop;
        if (evidence_.setupAttempted)
            stop = controller_.stopActive(2000);
        else
            stop = controller_.verifyInactive();
        evidence_.stop = stop;

        cachedDmaStats_ = io_.stats();
        if (!stop.complete) {
            quarantined_ = true;
            evidence_.complete = false;
            return false;
        }

        if (!evidence_.setupAttempted) {
            active_ = false;
            evidence_.ringsRetired = true;
            evidence_.dmaClosed = io_.clean();
            evidence_.registersUnmapped = io_.unmapRegisters();
            quarantined_ = !evidence_.dmaClosed || !evidence_.registersUnmapped;
            evidence_.complete = !quarantined_ && stop.complete;
            return evidence_.complete;
        }

        evidence_.retireCalled = true;
        if (!io_.beginRetire()) {
            quarantined_ = true;
            evidence_.complete = false;
            return false;
        }
        const bool dataRetired = rings_.retire(io_);
        const bool mcuRetired = mcu_.retire(io_);
        evidence_.ringsRetired = dataRetired && mcuRetired;
        evidence_.dmaClosed = io_.finishRetire();
        cachedDmaStats_ = io_.stats();
        if (evidence_.dmaClosed)
            evidence_.registersUnmapped = io_.unmapRegisters();

        active_ = false;
        quarantined_ = !evidence_.ringsRetired || !evidence_.dmaClosed ||
                       !evidence_.registersUnmapped;
        evidence_.complete = !quarantined_ && stop.complete;
        return evidence_.complete;
    }

    dma::KernelDeviceIO &io() { return io_; }
    RzRings &rings() { return rings_; }
    RzMcuControl &mcu() { return mcu_; }

    // Resets a cleanly retired bridge back to Idle/Fresh for the next exclusive
    // owner session. Never resets a quarantined or active bridge.
    bool prepareForNextSession() {
        if (active_ || quarantined_ || !evidence_.pciBound ||
            !evidence_.complete || !io_.clean())
            return false;
        if (!rings_.resetAfterCleanRetire() ||
            !mcu_.resetAfterCleanRetire() ||
            !io_.resetAfterCleanRetire()) {
            quarantined_ = true;
            return false;
        }
        proof_ = {};
        evidence_ = {};
        evidence_.pciBound = pci_ != nullptr;
        cachedDmaStats_ = io_.stats();
        activationAttempted_ = false;
        activateStage_ = 0;
        return true;
    }

private:
    friend class ::AeroMTKBridge;
    friend class ::AeroMTK;
#if defined(RZ_DMA_HOST_FAKE)
    friend class ::AeroMTKBridgeHostTest;
    friend class ::RzRingsBridgeHostTest;
#endif

    // No IOUserClient selector or registry property can reach this method.
    // The provider is the only friend, and the current provider start path
    // never calls it because no trusted firmware/ring readiness source exists.
    // The path is one-shot. Any attempt, failure, stop, quarantine, or completed
    // retirement permanently rejects activation of this bridge instance.
    bool activateWithTrustedProof() {
        if (active_ || activationAttempted_ || evidence_.setupAttempted ||
            evidence_.stopAttempted || evidence_.complete || quarantined_)
            return false;

        activationAttempted_ = true;

        if (!evidence_.pciBound || !proof_.allReady())
            return false;
        if (!io_.bind(pci_) || !io_.mapRegisters(pci_)) {
            quarantined_ = true;
            return false;
        }
        if (!controller_.masterDisabledAtAttach()) {
            quarantined_ = true;
            return false;
        }
        if (!controller_.enableMemoryVerified()) {
            quarantined_ = true;
            return false;
        }
        if (!io_.beginSession()) {
            (void)io_.unmapRegisters();
            quarantined_ = true;
            return false;
        }
        evidence_.setupAttempted = true;

        // setup programs only TX ring 0 and RX data ring 4 after independently
        // checking global busy bits. Partial allocations remain held for stop.
        if (!rings_.setup(io_)) {
            quarantined_ = true;
            return false;
        }
        evidence_.setupComplete = true;
        if (!controller_.masterDisabledNow()) {
            quarantined_ = true;
            return false;
        }
        const dma::MasterEvidence master = controller_.enableMasterVerified();
        if (!master.complete) {
            quarantined_ = true;
            return false;
        }

        active_ = true;
        return true;
    }

    // Provider-private full hardware activation sequence:
    // LPCTL host ownership -> WFDMA reset -> 4 MCU/FW control rings ->
    // 2 data rings (RzRings) -> verified PCI bus-master enable ->
    // WFDMA prefetch & global enable -> firmware ready state probe.
    // One-shot and fail-closed: any failure quarantines the bridge and retains
    // partial DMA allocations for stopAndRetire().
    bool activateFullPipeline(uint32_t ownershipPolls = 300, uint32_t fwPolls = 200) {
        if (active_ || activationAttempted_ || evidence_.setupAttempted ||
            evidence_.stopAttempted || evidence_.complete || quarantined_)
            return false;

        activationAttempted_ = true;

        if (!evidence_.pciBound)
            return false;
        activateStage_ = 1;
        if (!io_.bind(pci_) || !io_.mapRegisters(pci_)) {
            quarantined_ = true;
            return false;
        }
        activateStage_ = 2;
        if (!controller_.masterDisabledAtAttach()) {
            quarantined_ = true;
            return false;
        }
        activateStage_ = 3;
        if (!controller_.enableMemoryVerified()) {
            quarantined_ = true;
            return false;
        }
        activateStage_ = 4;
        if (!io_.beginSession()) {
            (void)io_.unmapRegisters();
            quarantined_ = true;
            return false;
        }
        evidence_.setupAttempted = true;

        activateStage_ = 5;
        if (!mcu_.claimOwnership<dma::KernelDeviceIO, KernelStopDelay>(io_, ownershipPolls, proof_)) {
            quarantined_ = true;
            return false;
        }
        activateStage_ = 6;
        if (!mcu_.resetWfdmaIdle<dma::KernelDeviceIO, KernelStopDelay>(io_, 200)) {
            quarantined_ = true;
            return false;
        }
        activateStage_ = 7;
        if (!mcu_.setupControlRings(io_, proof_)) {
            quarantined_ = true;
            return false;
        }
        activateStage_ = 8;
        if (!rings_.setup(io_)) {
            quarantined_ = true;
            return false;
        }
        proof_.txDataReady = true;
        proof_.rxDataReady = true;
        evidence_.setupComplete = true;

        activateStage_ = 9;
        if (!controller_.masterDisabledNow()) {
            quarantined_ = true;
            return false;
        }
        activateStage_ = 10;
        const dma::MasterEvidence master = controller_.enableMasterVerified();
        if (!master.complete) {
            quarantined_ = true;
            return false;
        }
        activateStage_ = 11;
        if (!mcu_.startWfdma(io_, proof_)) {
            quarantined_ = true;
            return false;
        }
        // Cold-boot MT7922 is in ROM mode (fwState=0) until userspace uploads
        // patch/RAM firmware over FWDL ring 16. Probe firmware state once
        // non-fatally: all 7 hardware/ring bits must be ready, while
        // firmwareReady (bit 1) may remain 0 until firmware download completes.
        activateStage_ = 12;
        (void)mcu_.probeFirmwareReady<dma::KernelDeviceIO, KernelStopDelay>(io_, 1, proof_);
        if ((proof_.missingMask() & ~0x2u) != 0) {
            quarantined_ = true;
            return false;
        }
        (void)fwPolls;

        activateStage_ = 100;
        active_ = true;
        return true;
    }

    IOPCIDevice *pci_ = nullptr;
    dma::ReadinessProof proof_ = {};
    dma::KernelPciControl pciControl_;
    dma::KernelDeviceIO io_;
    using Controller = dma::WfdmaController<dma::KernelRegisterIO,
                                             dma::KernelPciControl,
                                             KernelStopDelay>;
    Controller controller_;
    RzRings rings_;
    RzMcuControl mcu_;
    RingCleanupEvidence evidence_ = {};
    dma::Stats cachedDmaStats_ = {};
    bool active_ = false;
    bool quarantined_ = false;
    bool activationAttempted_ = false;
    uint32_t activateStage_ = 0;
};

} // namespace rz616
