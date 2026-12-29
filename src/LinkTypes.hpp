#pragma once
#include <stdint.h>

struct __attribute__((packed)) rz616_wifi_link_info {
    uint32_t up;         // 1=connected, 0=disconnected
    uint8_t  bssid[6];
    uint16_t channel;
    uint16_t chFlags;
    int16_t  rssi;
    uint32_t rateMbps;
    uint32_t ssidLen;
    uint8_t  ssid[32];
    uint8_t  localMac[6];
    uint8_t  reserved[2]; // [0]: low4=phyMode(0=legacy,1=HT,2=VHT,3=HE), high4=nss; [1]: maxMcs
}; // 64 bytes (0x40)

enum {
    kRZ616PhyLegacy = 0,
    kRZ616PhyHT     = 1,
    kRZ616PhyVHT    = 2,
    kRZ616PhyHE     = 3,
};

inline uint8_t rz616_pack_phy_info(uint8_t mode, uint8_t nss) {
    return static_cast<uint8_t>((mode & 0x0fu) | ((nss & 0x0fu) << 4));
}
inline uint8_t rz616_unpack_phy_mode(uint8_t packed) { return packed & 0x0fu; }
inline uint8_t rz616_unpack_phy_nss(uint8_t packed) { return (packed >> 4) & 0x0fu; }

inline bool rz616_valid_station_mac(const uint8_t *p) {
    if (!p || (p[0] & 1u) || !(p[0] | p[1] | p[2] | p[3] | p[4] | p[5])) return false;
    return !(p[0] == 0x02 && p[1] == 0x79 && p[2] == 0x22 &&
             p[3] == 0x06 && p[4] == 0x16 && p[5] == 0x01);
}

// Apple 802.11 beacon message layout matching macOS 27.2 (0x844 bytes)
struct __attribute__((packed)) rz616_beacon_msg {
    uint32_t ieLen;          // 0x00
    uint16_t chSpec;         // 0x04
    uint8_t  ssid[32];       // 0x06
    uint8_t  ssidLen;        // 0x26
    uint8_t  channel;        // 0x27
    uint8_t  pad28;          // 0x28
    uint8_t  bssid[6];       // 0x29
    uint8_t  pad2f;          // 0x2f
    int32_t  rssi;           // 0x30
    int16_t  noise;          // 0x34
    uint16_t pad36;          // 0x36
    uint16_t beaconInt;      // 0x38
    uint16_t capInfo;        // 0x3a
    uint32_t pad3c;          // 0x3c
    uint32_t flags;          // 0x40
    uint8_t  ies[0x800];     // 0x44
}; // 0x844 bytes

