#pragma once

#include <stdint.h>

// Fixed-format Null Data (To DS). No payload or caller-supplied TX descriptor.
namespace rz616 {
namespace link_probe {
constexpr uint32_t Selector = 0x20a;
constexpr uint32_t Bytes = 24;
constexpr uint32_t Rate = 0x4b; // OFDM 6 Mbps
constexpr uint8_t First = 2, Last = 127; // 1 is the ordinary TX path

inline uint64_t address(const uint8_t *p) {
    uint64_t value = 0;
    if (p)
        for (unsigned i = 0; i < 6; ++i)
            value |= static_cast<uint64_t>(p[i]) << (i * 8);
    return value;
}

inline bool valid(uint64_t ap, uint64_t local, uint64_t id) {
    return ap && local && ap != local && !((ap | local) & 1u) &&
           !((ap | local) >> 48) && id >= First && id <= Last;
}

inline bool make(uint8_t (&frame)[Bytes], uint64_t ap, uint64_t local, uint64_t id) {
    if (!valid(ap, local, id)) return false;
    frame[0] = 0x48;
    frame[1] = 0x01;
    frame[2] = frame[3] = frame[22] = frame[23] = 0;
    for (unsigned i = 0; i < 6; ++i) {
        frame[4 + i] = frame[16 + i] = static_cast<uint8_t>(ap >> (i * 8));
        frame[10 + i] = static_cast<uint8_t>(local >> (i * 8));
    }
    return true;
}

inline bool matches(const uint8_t *frame, uint32_t n, uint8_t id) {
    return frame && n == Bytes && frame[0] == 0x48 && frame[1] == 0x01 &&
           !(frame[2] | frame[3] | frame[22] | frame[23]) &&
           valid(address(frame + 4), address(frame + 10), id) &&
           address(frame + 4) == address(frame + 16);
}
} // namespace link_probe
} // namespace rz616
