#pragma once

#include "RzDmaCore.hpp"

#if defined(RZ_DMA_HOST_FAKE)

#if defined(RZ_DMA_HOST_FAKE_ALLOW_ALLOC)
#include <stdlib.h>
#include <string.h>
#endif

// The host adapter compiles the production bridge in its default-inactive
// state. The backend deliberately refuses every DMA allocation so activation
// negative tests stop without claiming hardware success. This branch is never
// hardware evidence. Kernel compilation uses the IODMACommand path below.
namespace rz616 {
namespace dma {

class KernelDmaBackend {
public:
    struct Resource {
        void *object = nullptr;
#if defined(RZ_DMA_HOST_FAKE_ALLOW_ALLOC)
        uint32_t bytes = 0;
#endif
    };

    bool bind(void *device) {
        device_ = device;
        return device_ != nullptr;
    }
#if defined(RZ_DMA_HOST_FAKE_ALLOW_ALLOC)
    AllocateResult allocate(uint32_t bytes, uint32_t allocBytes, Resource &resource,
                            uint32_t &iova, void *&cpu) {
        if (!device_ || bytes == 0 || allocBytes == 0 ||
            (allocBytes % PageBytes) != 0 || resource.object)
            return AllocateResult::CleanFailure;
        if (nextIova_ > 0xe0000000u - allocBytes)
            return AllocateResult::CleanFailure;
        void *buffer = nullptr;
        if (posix_memalign(&buffer, PageBytes, allocBytes) != 0 || !buffer)
            return AllocateResult::CleanFailure;
        memset(buffer, 0, allocBytes);
        resource.object = buffer;
        resource.bytes = allocBytes;
        iova = nextIova_;
        nextIova_ += allocBytes;
        cpu = buffer;
        return AllocateResult::Success;
    }
    bool synchronize(Resource &resource, bool) {
        return device_ != nullptr && resource.object != nullptr;
    }
    bool release(Resource &resource) {
        if (!resource.object)
            return false;
        free(resource.object);
        resource.object = nullptr;
        resource.bytes = 0;
        return true;
    }
#else
    AllocateResult allocate(uint32_t, uint32_t, Resource &, uint32_t &, void *&) {
        return AllocateResult::CleanFailure;
    }
    bool synchronize(Resource &, bool) { return false; }
    bool release(Resource &) { return false; }
#endif
    bool clean(const Resource &resource) const { return !resource.object; }
    uint32_t lastSubstep() const { return 0; }
    uint32_t lastReturn() const { return 0; }
    uint32_t lastHasMapper() const { return 0; }
    uint32_t lastAllocBytes() const { return 0; }
    uint32_t lastPhysHi() const { return 0; }

private:
    void *device_ = nullptr;
#if defined(RZ_DMA_HOST_FAKE_ALLOW_ALLOC)
    uint32_t nextIova_ = 0x10000000u;
#endif
};

class KernelRegisterIO {
public:
    bool bind(void *device) {
        device_ = device;
        return device_ != nullptr;
    }
#if defined(RZ_DMA_HOST_FAKE_ALLOW_ALLOC)
    bool readReg(uint32_t offset, uint32_t &value) {
        if (!device_)
            return false;
        for (uint32_t i = 0; i < count_; ++i) {
            if (entries_[i].offset == offset) {
                value = entries_[i].value;
                return true;
            }
        }
        if (offset == 0x0e00f0u) {
            value = 1u;
            return true;
        }
        value = 0u;
        return true;
    }
    bool writeReg(uint32_t offset, uint32_t value) {
        if (!device_)
            return false;
        uint32_t stored = value;
        if (offset == 0x0e0010u) {
            if (value == 0x00000002u)
                stored = 0u;
            else if (value == 0x00000001u)
                stored = 0x00000004u;
        } else if (offset == 0x0d4208u) {
            stored = value & ~0x0000000au;
        } else if (offset == 0x0f0140u && (value & 1u) != 0) {
            stored = value | 0x10u;
        } else if (offset == 0x040010u && value == 0x2u) {
            stored = 0u;
        }
        for (uint32_t i = 0; i < count_; ++i) {
            if (entries_[i].offset == offset) {
                entries_[i].value = stored;
                return true;
            }
        }
        if (count_ >= MaxEntries)
            return false;
        entries_[count_++] = {offset, stored};
        return true;
    }
    void barrier() {}
    bool unmap() {
        device_ = nullptr;
        count_ = 0;
        return true;
    }

private:
    struct Entry {
        uint32_t offset = 0;
        uint32_t value = 0;
    };
    static constexpr uint32_t MaxEntries = 128;
    void *device_ = nullptr;
    Entry entries_[MaxEntries] = {};
    uint32_t count_ = 0;
#else
    bool readReg(uint32_t, uint32_t &value) {
        if (!device_)
            return false;
        value = 0;
        return true;
    }
    bool writeReg(uint32_t, uint32_t) { return device_ != nullptr; }
    void barrier() {}
    bool unmap() { return true; }

private:
    void *device_ = nullptr;
#endif
};

class KernelPciControl {
public:
    bool bind(void *device) {
        device_ = device;
        return device_ != nullptr;
    }

    bool setMemoryEnable(bool enabled) {
        if (!device_)
            return false;
        memoryEnabled_ = enabled;
        return true;
    }

    bool readMemoryEnable(bool &enabled) {
        if (!device_)
            return false;
        enabled = memoryEnabled_;
        return true;
    }

    bool setBusMaster(bool enabled) {
        if (!device_)
            return false;
        busMasterEnabled_ = enabled;
        return true;
    }

    bool readBusMaster(bool &enabled) {
        if (!device_)
            return false;
        enabled = busMasterEnabled_;
        return true;
    }

private:
    void *device_ = nullptr;
    bool memoryEnabled_ = true;
    bool busMasterEnabled_ = false;
};

class KernelDeviceIO {
public:
    bool bind(void *device) {
        device_ = device;
        return device_ && session_.backend().bind(device);
    }
    bool mapRegisters(void *device) {
        return device && registers_.bind(device);
    }
    bool unmapRegisters() { return registers_.unmap(); }
    bool beginSession() { return session_.begin(); }
    bool beginRetire() { return session_.beginRetire(); }
    bool finishRetire() { return session_.finishRetire(); }
    bool resetAfterCleanRetire() { return session_.resetAfterCleanRetire(); }
    bool healthy() const { return session_.healthy(); }
    bool clean() const { return session_.clean(); }
    Stats stats() const { return session_.stats(); }

    bool alloc(uint32_t bytes, uint32_t &key, uint32_t &iova, void *&cpu) {
        return session_.allocate(bytes, key, iova, cpu);
    }
    bool drop(uint32_t key) { return session_.drop(key); }
    bool sync(uint32_t key, bool toDevice) { return session_.synchronize(key, toDevice); }
    bool readReg(uint32_t offset, uint32_t &value) { return registers_.readReg(offset, value); }
    bool writeReg(uint32_t offset, uint32_t value) {
        return registers_.writeReg(offset, value);
    }
    void barrier() { registers_.barrier(); }

    KernelDmaBackend &backend() { return session_.backend(); }
    KernelRegisterIO &registers() { return registers_; }

private:
    Session<KernelDmaBackend> session_;
    KernelRegisterIO registers_;
    void *device_ = nullptr;
};

} // namespace dma
} // namespace rz616

#else

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODMACommand.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMapper.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <IOKit/pci/IOPCIFamilyDefinitions.h>
#include <string.h>

namespace rz616 {
namespace dma {

class KernelDmaBackend {
public:
    struct Resource {
        IOBufferMemoryDescriptor *memory = nullptr;
        IODMACommand *command = nullptr;
        IOMapper *mapper = nullptr;
        bool memoryPrepared = false;
        bool commandPrepared = false;
    };

    bool bind(IOService *device) {
        device_ = device;
        return device_ != nullptr;
    }

    AllocateResult allocate(uint32_t bytes, uint32_t capacity,
                            Resource &resource, uint32_t &iova, void *&cpu) {
        reset(resource);
        iova = 0;
        cpu = nullptr;
        lastSubstep_ = 0;
        lastReturn_ = 0;
        lastAllocBytes_ = capacity;
        lastPhysHi_ = 0;
        if (!device_ || bytes == 0 || capacity < bytes ||
            (capacity & (PageBytes - 1u)) != 0) {
            lastSubstep_ = 1;
            return AllocateResult::CleanFailure;
        }

        resource.mapper = IOMapper::copyMapperForDevice(device_);
        lastHasMapper_ = resource.mapper ? 1u : 0u;

        // On x86_64 without an IOMMU, XNU's 1-page (4 KiB) fast path in
        // IOBufferMemoryDescriptor::inTaskWithPhysicalMask can ignore
        // physicalMask and return a >4 GiB page (phys_hi >= 1). Backing any
        // 1-page request with at least 2 pages (8 KiB) forces XNU onto the
        // contiguous allocator that strictly honors 0x00000000FFFFF000ULL.
        const uint32_t backingCapacity =
            (!resource.mapper && capacity < 2u * PageBytes) ? (2u * PageBytes) : capacity;

        constexpr uint32_t kMaxHighRetries = 4;
        IOBufferMemoryDescriptor *rejected[kMaxHighRetries] = {};
        uint32_t rejectedCount = 0;

        for (uint32_t attempt = 0; attempt <= kMaxHighRetries; ++attempt) {
            resource.memory = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
                kernel_task,
                kIODirectionInOut | kIOMemoryPhysicallyContiguous | kIOMemoryKernelUserShared,
                static_cast<mach_vm_size_t>(backingCapacity),
                0x00000000FFFFF000ULL);
            if (!resource.memory) {
                lastSubstep_ = 2;
                break;
            }

            void *bytesPointer = resource.memory->getBytesNoCopy();
            if (!bytesPointer || resource.memory->getLength() < backingCapacity ||
                (reinterpret_cast<uintptr_t>(bytesPointer) & (PageBytes - 1u)) != 0) {
                lastSubstep_ = 4;
                break;
            }
            memset(bytesPointer, 0, backingCapacity);

            const IODMACommand::MappingOptions mapOpt =
                resource.mapper ? IODMACommand::kMapped : IODMACommand::kBypassed;
            resource.command = IODMACommand::withSpecification(
                kIODMACommandOutputHost64, 32, 0,
                mapOpt, 0, 1,
                resource.mapper, nullptr);
            if (!resource.command) {
                lastSubstep_ = 5;
                break;
            }

            const IOReturn setMd = resource.command->setMemoryDescriptor(resource.memory, true);
            if (setMd != kIOReturnSuccess) {
                lastSubstep_ = 6;
                lastReturn_ = static_cast<uint32_t>(setMd);
                break;
            }
            resource.commandPrepared = true;

            IODMACommand::Segment64 segments[2] = {};
            UInt64 offset = 0;
            UInt32 count = 2;
            const IOReturn segmentResult =
                resource.command->gen64IOVMSegments(&offset, segments, &count);
            if (segmentResult == kIOReturnSuccess && count == 1 &&
                segments[0].fLength >= bytes && segments[0].fIOVMAddr &&
                (segments[0].fIOVMAddr & (PageBytes - 1u)) == 0 &&
                static_cast<uint64_t>(segments[0].fIOVMAddr) + bytes - 1 <= UINT32_MAX) {
                for (uint32_t r = 0; r < rejectedCount; ++r)
                    rejected[r]->release();
                iova = static_cast<uint32_t>(segments[0].fIOVMAddr);
                cpu = bytesPointer;
                lastSubstep_ = 100;
                return AllocateResult::Success;
            }

            IOByteCount segLen = 0;
            const addr64_t paddr = resource.memory->getPhysicalSegment(0, &segLen, 0);
            lastPhysHi_ = static_cast<uint32_t>(paddr >> 32);
            lastSubstep_ = 8;
            lastReturn_ = static_cast<uint32_t>(segmentResult);

            if (segmentResult == kIOReturnMessageTooLarge && attempt < kMaxHighRetries) {
                if (resource.command->clearMemoryDescriptor(true) != kIOReturnSuccess)
                    break;
                resource.commandPrepared = false;
                resource.command->release();
                resource.command = nullptr;
                rejected[rejectedCount++] = resource.memory;
                resource.memory = nullptr;
                continue;
            }
            break;
        }

        for (uint32_t r = 0; r < rejectedCount; ++r)
            rejected[r]->release();
        return failed(resource);
    }

    bool synchronize(Resource &resource, bool toDevice) {
        if (!resource.command || !resource.commandPrepared)
            return false;

        // On x86_64 without an active IOMMU (kBypassed), PCIe DMA is hardware
        // cache-coherent; skip per-packet virtual IODMACommand::synchronize()
        // and double mfence on 128 KiB regions while preserving full sync when
        // an IOMapper is present.
        if (!resource.mapper) {
            __atomic_thread_fence(toDevice ? __ATOMIC_RELEASE : __ATOMIC_ACQUIRE);
            return true;
        }

        __sync_synchronize();
        const IOOptionBits direction = toDevice ? kIODirectionOut : kIODirectionIn;
        if (resource.command->synchronize(direction) != kIOReturnSuccess)
            return false;
        __sync_synchronize();
        return true;
    }

    // This is called only after the bridge has parked WFDMA and read PCI bus
    // mastering back as disabled. A failed complete/unmap is never converted
    // into a free slot.
    bool release(Resource &resource) {
        if (resource.command) {
            if (resource.commandPrepared) {
                if (resource.command->clearMemoryDescriptor(true) != kIOReturnSuccess)
                    return false;
                resource.commandPrepared = false;
            } else {
                if (resource.command->clearMemoryDescriptor(false) != kIOReturnSuccess)
                    return false;
            }
            resource.command->release();
            resource.command = nullptr;
        }

        if (resource.memory) {
            if (resource.memoryPrepared) {
                if (resource.memory->complete(kIODirectionInOut) != kIOReturnSuccess)
                    return false;
                resource.memoryPrepared = false;
            }
            void *bytesPointer = resource.memory->getBytesNoCopy();
            if (bytesPointer && resource.memory->getLength())
                memset(bytesPointer, 0, resource.memory->getLength());
            resource.memory->release();
            resource.memory = nullptr;
        }

        if (resource.mapper) {
            resource.mapper->release();
            resource.mapper = nullptr;
        }
        return clean(resource);
    }

    bool clean(const Resource &resource) const {
        return !resource.memory && !resource.command && !resource.mapper &&
               !resource.memoryPrepared && !resource.commandPrepared;
    }
    uint32_t lastSubstep() const { return lastSubstep_; }
    uint32_t lastReturn() const { return lastReturn_; }
    uint32_t lastHasMapper() const { return lastHasMapper_; }
    uint32_t lastAllocBytes() const { return lastAllocBytes_; }
    uint32_t lastPhysHi() const { return lastPhysHi_; }

private:
    IOService *device_ = nullptr;
    uint32_t lastSubstep_ = 0;
    uint32_t lastReturn_ = 0;
    uint32_t lastHasMapper_ = 0;
    uint32_t lastAllocBytes_ = 0;
    uint32_t lastPhysHi_ = 0;

    static void reset(Resource &resource) { resource = Resource{}; }

    AllocateResult failed(Resource &resource) {
        const bool released = release(resource);
        const bool isClean = released && clean(resource);
        return isClean ? AllocateResult::CleanFailure
                       : AllocateResult::DirtyFailure;
    }
};

class KernelRegisterIO {
public:
    bool bind(IOPCIDevice *device) {
        if (!device || mapping_)
            return false;
        pci_ = device;
        mapping_ = device->mapDeviceMemoryWithRegister(
            static_cast<UInt8>(kIOPCIConfigBaseAddress0),
            kIOMapAnywhere | kIOMapInhibitCache);
        if (!mapping_ || !mapping_->getVirtualAddress() || !mapping_->getLength()) {
            // Keep the map reachable if unmap fails. Owner cleanup will retry
            // and must not report the provider clean while it is still mapped.
            if (mapping_) (void)unmap();
            else pci_ = nullptr;
            return false;
        }
        registers_ = reinterpret_cast<volatile uint32_t *>(
            mapping_->getVirtualAddress());
        length_ = mapping_->getLength();
        return true;
    }

    bool readReg(uint32_t offset, uint32_t &value) {
        if (!valid(offset))
            return false;
        value = registers_[offset / sizeof(uint32_t)];
        __sync_synchronize();
        return true;
    }

    bool writeReg(uint32_t offset, uint32_t value) {
        if (!valid(offset))
            return false;
        __sync_synchronize();
        registers_[offset / sizeof(uint32_t)] = value;
        return true;
    }

    void barrier() { __sync_synchronize(); }

    bool unmap() {
        if (!mapping_)
            return true;
        __sync_synchronize();
        const IOReturn result = mapping_->unmap();
        if (result != kIOReturnSuccess)
            return false;
        mapping_->release();
        mapping_ = nullptr;
        registers_ = nullptr;
        length_ = 0;
        pci_ = nullptr;
        return true;
    }

private:
    IOPCIDevice *pci_ = nullptr;
    IOMemoryMap *mapping_ = nullptr;
    volatile uint32_t *registers_ = nullptr;
    IOByteCount length_ = 0;

    bool valid(uint32_t offset) const {
        return registers_ && (offset & 3u) == 0 &&
               static_cast<uint64_t>(offset) + sizeof(uint32_t) <= length_;
    }
};

class KernelPciControl {
public:
    bool bind(IOPCIDevice *device) {
        pci_ = device;
        return pci_ != nullptr;
    }

    bool setMemoryEnable(bool enabled) {
        if (!pci_)
            return false;
        pci_->setMemoryEnable(enabled);
        return true;
    }

    bool readMemoryEnable(bool &enabled) {
        if (!pci_)
            return false;
        const UInt16 command = pci_->extendedConfigRead16(kIOPCIConfigCommand);
        if (command == 0xffffu) return false;
        enabled = (command & kIOPCICommandMemorySpace) != 0;
        return true;
    }

    bool setBusMaster(bool enabled) {
        if (!pci_)
            return false;
        pci_->setBusMasterEnable(enabled);
        return true;
    }

    bool readBusMaster(bool &enabled) {
        if (!pci_)
            return false;
        const UInt16 command = pci_->extendedConfigRead16(kIOPCIConfigCommand);
        if (command == 0xffffu) return false;
        enabled = (command & kIOPCICommandBusMaster) != 0;
        return true;
    }

private:
    IOPCIDevice *pci_ = nullptr;
};

class KernelDeviceIO {
public:
    bool bind(IOPCIDevice *device) {
        return device && session_.backend().bind(device);
    }

    bool mapRegisters(IOPCIDevice *device) { return registers_.bind(device); }
    bool unmapRegisters() { return registers_.unmap(); }
    bool beginSession() { return session_.begin(); }
    bool beginRetire() { return session_.beginRetire(); }
    bool finishRetire() { return session_.finishRetire(); }
    bool resetAfterCleanRetire() { return session_.resetAfterCleanRetire(); }
    bool healthy() const { return session_.healthy(); }
    bool clean() const { return session_.clean(); }
    Stats stats() const { return session_.stats(); }

    bool alloc(uint32_t bytes, uint32_t &key, uint32_t &iova, void *&cpu) {
        return session_.allocate(bytes, key, iova, cpu);
    }
    bool drop(uint32_t key) { return session_.drop(key); }
    bool sync(uint32_t key, bool toDevice) { return session_.synchronize(key, toDevice); }
    bool readReg(uint32_t offset, uint32_t &value) { return registers_.readReg(offset, value); }
    bool writeReg(uint32_t offset, uint32_t value) {
        return registers_.writeReg(offset, value);
    }
    void barrier() { registers_.barrier(); }

    KernelDmaBackend &backend() { return session_.backend(); }
    KernelRegisterIO &registers() { return registers_; }

private:
    Session<KernelDmaBackend> session_;
    KernelRegisterIO registers_;
};

} // namespace dma
} // namespace rz616

#endif
