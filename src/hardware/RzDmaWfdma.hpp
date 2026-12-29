#pragma once

#include <stdint.h>

namespace rz616 {
namespace dma {

constexpr uint32_t TxDataRing = 0xd4300;
constexpr uint32_t RxDataRing = 0xd4520;
constexpr uint32_t RingSlots = 256;

constexpr uint32_t WfdmaHostIntStatus = 0xd4200;
constexpr uint32_t WfdmaHostIntEnable = 0xd4204;
constexpr uint32_t WfdmaGlobalConfig = 0xd4208;

constexpr uint32_t WfdmaTxEnable = 1u << 0;
constexpr uint32_t WfdmaTxBusy = 1u << 1;
constexpr uint32_t WfdmaRxEnable = 1u << 2;
constexpr uint32_t WfdmaRxBusy = 1u << 3;
constexpr uint32_t WfdmaEnableMask = WfdmaTxEnable | WfdmaRxEnable;
constexpr uint32_t WfdmaBusyMask = WfdmaTxBusy | WfdmaRxBusy;

// Every bit must come from a trusted internal precondition. No IOUserClient
// selector or ordinary IOService property can set this proof in production.
struct ReadinessProof {
    bool resetOwned = false;
    bool firmwareReady = false;
    bool txDataReady = false;
    bool rxDataReady = false;
    bool txFirmwareReady = false;
    bool rxFirmwareReady = false;
    bool txMcuReady = false;
    bool rxMcuReady = false;

    bool allReady() const {
        return resetOwned && firmwareReady && txDataReady && rxDataReady &&
               txFirmwareReady && rxFirmwareReady && txMcuReady && rxMcuReady;
    }

    uint32_t missingMask() const {
        uint32_t mask = 0;
        if (!resetOwned)
            mask |= 1u << 0;
        if (!firmwareReady)
            mask |= 1u << 1;
        if (!txDataReady)
            mask |= 1u << 2;
        if (!rxDataReady)
            mask |= 1u << 3;
        if (!txFirmwareReady)
            mask |= 1u << 4;
        if (!rxFirmwareReady)
            mask |= 1u << 5;
        if (!txMcuReady)
            mask |= 1u << 6;
        if (!rxMcuReady)
            mask |= 1u << 7;
        return mask;
    }
};

struct MasterEvidence {
    bool writeAttempted = false;
    bool commandReadback = false;
    bool busMasterEnabled = false;
    bool complete = false;
};

struct StopEvidence {
    bool applicable = false;
    bool interruptMasked = false;
    bool interruptReadback = false;
    bool ringDisabled = false;
    bool ringReadback = false;
    bool idle = false;
    bool masterWriteAttempted = false;
    bool masterReadback = false;
    bool masterOff = false;
    bool finalIdle = false;
    bool finalMasked = false;
    bool complete = false;
};

// RegisterIO: bool readReg(uint32_t,uint32_t&),
//             bool writeReg(uint32_t,uint32_t), void barrier().
// PciControl: bool setMemoryEnable(bool), bool readMemoryEnable(bool&),
//             bool setBusMaster(bool), bool readBusMaster(bool&).
// Delay: static void microseconds() used between bounded stop polls.
template <typename RegisterIO, typename PciControl, typename Delay>
class WfdmaController {
public:
    void bind(RegisterIO *registers, PciControl *pci) {
        registers_ = registers;
        pci_ = pci;
    }

    bool masterDisabledAtAttach() {
        bool enabled = true;
        if (!pci_ || !pci_->readBusMaster(enabled))
            return false;
        attachedMasterWasOff_ = !enabled;
        return attachedMasterWasOff_;
    }

    MasterEvidence enableMasterVerified() {
        MasterEvidence proof;
        if (!pci_)
            return proof;

        bool enabled = false;
        if (!pci_->setMemoryEnable(true) || !pci_->readMemoryEnable(enabled) || !enabled)
            return proof;

        proof.writeAttempted = true;
        if (!pci_->setBusMaster(true))
            return proof;
        if (!pci_->readBusMaster(enabled))
            return proof;
        proof.commandReadback = true;
        proof.busMasterEnabled = enabled;
        proof.complete = enabled;
        masterEnabled_ = enabled;
        return proof;
    }


    bool enableMemoryVerified() {
        if (!pci_)
            return false;
        bool enabled = false;
        return pci_->setMemoryEnable(true) && pci_->readMemoryEnable(enabled) && enabled;
    }

    // This routine always makes a best effort to clear the PCI bus-master bit,
    // even when a WFDMA read or write fails. complete is true only when every
    // observable stop prerequisite passed.
    StopEvidence stopActive(uint32_t maxPolls) {
        StopEvidence proof;
        proof.applicable = true;
        if (!pci_)
            return proof;
        if (!registers_) {
            disableMaster(proof);
            return proof;
        }

        uint32_t value = 0;
        if (registers_->writeReg(WfdmaHostIntEnable, 0) &&
            registers_->readReg(WfdmaHostIntEnable, value) && value == 0) {
            proof.interruptMasked = true;
            proof.interruptReadback = true;
        }

        // Build45 uses 0xd41f4 only as an OR-1 setup write. No read-only source
        // establishes its stop semantics, so the stop path does not write it.
        (void)registers_->writeReg(WfdmaHostIntStatus, 0xffffffffu);
        registers_->barrier();

        uint32_t global = 0;
        if (registers_->readReg(WfdmaGlobalConfig, global) && global != 0xffffffffu) {
            const uint32_t stopped = global & ~WfdmaEnableMask;
            if (registers_->writeReg(WfdmaGlobalConfig, stopped)) {
                proof.ringDisabled = true;
                registers_->barrier();
                uint32_t readback = 0;
                if (registers_->readReg(WfdmaGlobalConfig, readback) &&
                    (readback & WfdmaEnableMask) == 0) {
                    proof.ringReadback = true;
                }
            }
        }

        for (uint32_t poll = 0; poll < maxPolls; ++poll) {
            uint32_t status = 0;
            if (!registers_->readReg(WfdmaGlobalConfig, status) || status == 0xffffffffu)
                break;
            if ((status & (WfdmaEnableMask | WfdmaBusyMask)) == 0) {
                proof.idle = true;
                break;
            }
            Delay::microseconds();
        }

        disableMaster(proof);
        registers_->barrier();
        // Recheck after PCI isolation. Firmware may have restarted a ring or
        // unmasked interrupts since the initial idle observation.
        if (proof.masterOff && proof.idle) {
            uint32_t mask = 0, status = 0;
            proof.finalMasked = registers_->readReg(WfdmaHostIntEnable, mask) && mask == 0;
            proof.finalIdle = registers_->readReg(WfdmaGlobalConfig, status) &&
                              (status & (WfdmaEnableMask | WfdmaBusyMask)) == 0;
        }

        proof.complete = proof.interruptMasked && proof.interruptReadback &&
                         proof.ringDisabled && proof.ringReadback && proof.idle &&
                         proof.masterWriteAttempted && proof.masterReadback &&
                         proof.masterOff && proof.finalMasked && proof.finalIdle;
        if (proof.complete)
            masterEnabled_ = false;
        return proof;
    }

    // Used only for a bridge that never enabled DMA. It writes neither the
    // device register block nor PCI configuration and still requires a bus-
    // master readback showing off before resources may be released.
    StopEvidence verifyInactive() {
        StopEvidence proof;
        proof.applicable = false;
        bool enabled = true;
        if (pci_ && pci_->readBusMaster(enabled)) {
            proof.masterReadback = true;
            proof.masterOff = !enabled;
        }
        proof.complete = proof.masterReadback && proof.masterOff;
        return proof;
    }

    bool masterEnabled() const { return masterEnabled_; }

    bool masterDisabledNow() {
        bool enabled = true;
        return pci_ && pci_->readBusMaster(enabled) && !enabled;
    }

private:
    void disableMaster(StopEvidence &proof) {
        proof.masterWriteAttempted = true;
        const bool written = pci_->setBusMaster(false);
        bool enabled = true;
        proof.masterReadback = pci_->readBusMaster(enabled);
        proof.masterOff = written && proof.masterReadback && !enabled;
    }

    RegisterIO *registers_ = nullptr;
    PciControl *pci_ = nullptr;
    bool attachedMasterWasOff_ = false;
    bool masterEnabled_ = false;
};

} // namespace dma
} // namespace rz616
