#pragma once
#include <stddef.h>
#include <stdint.h>

// Variable-length, byte-aligned in-band records. No pointers, padding, DMA
// addresses or offsets supplied by clients. Each length is little endian.
namespace rz616 {
namespace batch {

constexpr uint32_t RxSelector = 0x20bu;
constexpr uint32_t Capacity = 4080u;
constexpr uint32_t MaxFrames = 16u;
constexpr uint32_t Header = 2u;
constexpr uint32_t RxLimit = 4078u;
constexpr uint32_t WaRxLimit = 2048u;
// Once a DATA record has been batched, reserve this much space for
// the next descriptor before attempting to consume it.
constexpr uint32_t MinNextData = 2048u;
constexpr uint32_t EthernetLimit = 1600u;
constexpr uint32_t MaxDescriptors = 32u;

inline uint32_t length(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8);
}

inline void setLength(uint8_t *p, uint32_t n) {
    p[0] = static_cast<uint8_t>(n);
    p[1] = static_cast<uint8_t>(n >> 8);
}

// Validate the whole envelope before delivering even its first frame.
// A capacity or count mismatch cannot expose a partially parsed tail.
inline bool validate(const uint8_t *p, size_t size, uint64_t count,
                     uint32_t minLen, uint32_t maxLen) {
    if (!p || size > Capacity || count > MaxFrames || !minLen || minLen > maxLen) return false;
    for (uint32_t i = 0; i < count; ++i) {
        if (size < Header) return false;
        const uint32_t n = length(p);
        if (n < minLen || n > maxLen || n > size - Header) return false;
        p += Header + n;
        size -= Header + n;
    }
    return size == 0;
}

} // namespace batch
} // namespace rz616
