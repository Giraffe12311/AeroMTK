#pragma once

#include <stddef.h>
#include <stdint.h>
#ifdef KERNEL
#include <string.h>
#else
#include <cstring>
#endif

// Negotiated AP PHY capabilities and channel geometry parsed from Beacon/ProbeResp IEs.
struct PhyProfile {
    bool ht = false;
    bool vht = false;
    bool he = false;
    bool wmm = false;
    bool ht40 = false;
    bool sgi20 = false;
    bool sgi40 = false;
    bool sgi80 = false;
    bool sgi160 = false;
    bool vht160 = false;
    bool he160 = false;
    uint8_t bw = 0;        // CMD_CBW: 0=20MHz, 1=40MHz, 2=80MHz, 3=160MHz
    uint8_t controlCh = 0;
    uint8_t centerCh = 0;
    uint8_t sco = 0;       // 0=none, 1=SCA (+2), 3=SCB (-2)
    uint8_t htNss = 1;     // 1 or 2
    uint8_t vhtNss = 1;    // 1 or 2
    uint8_t vhtMaxMcs = 7; // 7, 8, or 9
    uint8_t heNss = 1;     // 1 or 2
    uint8_t heMaxMcs = 7;  // 7, 9, or 11
    uint8_t heMacCap[6]{};
    uint8_t hePhyCap[11]{};
    uint16_t heRxMcs80 = 0xffffu;
    uint16_t heRxMcs160 = 0xffffu;
    uint8_t heBssColor = 0;
    bool heBssColorEnable = false;
    uint8_t hePeDuration = 4;
    uint16_t heRtsThres = 1023;

    static uint8_t valid160Center(uint8_t ch) {
        if (ch >= 36 && ch <= 64) return 50;
        if (ch >= 100 && ch <= 128) return 114;
        return 0;
    }

    static uint8_t valid80Center(uint8_t ch) {
        if (ch >= 36 && ch <= 48) return 42;
        if (ch >= 52 && ch <= 64) return 58;
        if (ch >= 100 && ch <= 112) return 106;
        if (ch >= 116 && ch <= 128) return 122;
        if (ch >= 132 && ch <= 144) return 138;
        if (ch >= 149 && ch <= 161) return 155;
        return 0;
    }

    static bool valid40Pair(uint8_t control, uint8_t sco, uint8_t band, uint8_t &centerOut) {
        if (sco != 1 && sco != 3) return false;
        if (band == 0) {
            if (sco == 1 && control >= 1 && control <= 9) { centerOut = static_cast<uint8_t>(control + 2); return true; }
            if (sco == 3 && control >= 5 && control <= 13) { centerOut = static_cast<uint8_t>(control - 2); return true; }
            return false;
        }
        // Standard 5 GHz 40 MHz pairs
        static const uint8_t kLow5[] = {36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157};
        for (uint8_t lo : kLow5) {
            if (sco == 1 && control == lo) { centerOut = static_cast<uint8_t>(lo + 2); return true; }
            if (sco == 3 && control == lo + 4) { centerOut = static_cast<uint8_t>(lo + 2); return true; }
        }
        return false;
    }

    static uint8_t vhtMapMaxMcs(uint16_t map, uint8_t streamIdx) {
        const uint8_t code = static_cast<uint8_t>((map >> (streamIdx * 2u)) & 0x3u);
        if (code == 3u) return 0; // not supported
        return static_cast<uint8_t>(7u + code);
    }

    static PhyProfile fromIes(const uint8_t *ies, size_t len, uint8_t ch, uint8_t band,
                              bool allowHe = true) {
        PhyProfile p{};
        p.controlCh = ch;
        p.centerCh = ch;
        if (!ies || len < 2 || ch == 0) return p;

        uint8_t htOpSco = 0;
        bool htOp40 = false;
        uint8_t vhtOpWidth = 0;
        uint8_t vhtOpSeg0 = 0;
        uint8_t vhtOpSeg1 = 0;

        size_t pos = 0;
        while (pos + 2 <= len) {
            const uint8_t id = ies[pos];
            const uint8_t elen = ies[pos + 1];
            if (pos + 2 + elen > len) break;
            const uint8_t *body = ies + pos + 2;

            if (id == 0x2du && elen >= 26) { // HT Capabilities
                p.ht = true;
                const uint16_t cap = static_cast<uint16_t>(body[0] | (body[1] << 8));
                p.ht40 = (cap & (1u << 1)) != 0;
                p.sgi20 = (cap & (1u << 5)) != 0;
                p.sgi40 = (cap & (1u << 6)) != 0;
                // MCS set starts at offset 3: byte 0 = MCS0..7, byte 1 = MCS8..15
                p.htNss = (body[4] == 0xffu) ? 2u : 1u;
            } else if (id == 0x3du && elen >= 22) { // HT Operation
                const uint8_t info1 = body[1];
                htOpSco = info1 & 0x3u;
                htOp40 = (info1 & 0x4u) != 0;
            } else if (band == 1u && id == 0xbfu && elen >= 12) { // VHT Capabilities (5 GHz)
                p.vht = true;
                const uint32_t vcap = static_cast<uint32_t>(body[0]) |
                                      (static_cast<uint32_t>(body[1]) << 8) |
                                      (static_cast<uint32_t>(body[2]) << 16) |
                                      (static_cast<uint32_t>(body[3]) << 24);
                p.sgi80 = (vcap & (1u << 5)) != 0;
                p.sgi160 = (vcap & (1u << 6)) != 0;
                p.vht160 = (((vcap >> 2) & 0x3u) >= 1u);
                const uint16_t rxMap = static_cast<uint16_t>(body[4] | (body[5] << 8));
                const uint8_t m1 = vhtMapMaxMcs(rxMap, 0);
                const uint8_t m2 = vhtMapMaxMcs(rxMap, 1);
                if (m1 >= 7u) {
                    p.vhtNss = (m2 >= 7u) ? 2u : 1u;
                    p.vhtMaxMcs = (p.vhtNss == 2u && m2 < m1) ? m2 : m1;
                } else {
                    p.vht = false;
                }
            } else if (band == 1u && id == 0xc0u && elen >= 5) { // VHT Operation (5 GHz)
                vhtOpWidth = body[0];
                vhtOpSeg0 = body[1];
                vhtOpSeg1 = body[2];
            } else if (id == 0xddu && elen >= 7 &&
                       body[0] == 0x00u && body[1] == 0x50u && body[2] == 0xf2u &&
                       body[3] == 0x02u) { // WMM
                p.wmm = true;
            } else if (allowHe && id == 0xffu && elen >= 22u && body[0] == 35u) { // 802.11ax HE Capabilities
                const uint16_t rxMcs = static_cast<uint16_t>(body[18] | (static_cast<uint16_t>(body[19]) << 8));
                const uint8_t s0 = rxMcs & 0x3u;
                const uint8_t s1 = (rxMcs >> 2) & 0x3u;
                if (s0 <= 2u) {
                    p.he = true;
                    memcpy(p.heMacCap, body + 1, 6u);
                    memcpy(p.hePhyCap, body + 7, 11u);
                    p.heRxMcs80 = rxMcs;
                    if (band == 1u && (p.hePhyCap[0] & 0x08u) && elen >= 26u) {
                        const uint16_t rxMcs160 = static_cast<uint16_t>(
                            body[22] | (static_cast<uint16_t>(body[23]) << 8));
                        if ((rxMcs160 & 0x3u) <= 2u) {
                            p.he160 = true;
                            p.heRxMcs160 = rxMcs160;
                        }
                    }
                    p.heNss = (s1 <= 2u) ? 2u : 1u;
                    const uint8_t code = (p.heNss == 2u && s1 < s0) ? s1 : s0;
                    p.heMaxMcs = (code == 2u) ? 11u : (code == 1u ? 9u : 7u);
                }
            } else if (allowHe && id == 0xffu && elen >= 7u && body[0] == 36u) { // 802.11ax HE Operation
                const uint8_t pe = body[1] & 0x07u;
                p.hePeDuration = pe ? pe : 4u;
                const uint16_t rts = static_cast<uint16_t>(((body[1] >> 4) & 0x0fu) |
                                                           ((body[2] & 0x3fu) << 4));
                p.heRtsThres = rts ? rts : 1023u;
                p.heBssColor = body[4] & 0x3fu;
                p.heBssColorEnable = ((body[4] & 0x80u) == 0u) && (p.heBssColor != 0u);
            }
            pos += 2u + elen;
        }

        if (!p.ht) {
            p.vht = false;
            p.he = false;
            return p;
        }
        // Negotiate channel width: 160 MHz (5G VHT/HE) -> 80 MHz (5G VHT) -> 40 MHz (HT) -> 20 MHz.
        uint8_t c40 = ch;
        const bool ok40 = p.ht40 && htOp40 && valid40Pair(ch, htOpSco, band, c40);
        if (band == 1u && p.vht && vhtOpWidth >= 1u) {
            const uint8_t expect160 = valid160Center(ch);
            const uint8_t expect80 = valid80Center(ch);
            const bool op160 = expect160 != 0 &&
                ((vhtOpWidth == 2u && vhtOpSeg0 == expect160) ||
                 (vhtOpWidth == 1u && vhtOpSeg0 == expect80 && vhtOpSeg1 == expect160));
            const bool cap160 = p.he ? p.he160 : p.vht160;
            if (op160 && cap160) {
                p.bw = 3u;
                p.centerCh = expect160;
                p.sco = ok40 ? htOpSco : ((ch < expect80) ? 1u : 3u);
                return p;
            }
            if (expect80 != 0 && vhtOpSeg0 == expect80) {
                p.bw = 2u;
                p.centerCh = expect80;
                p.sco = ok40 ? htOpSco : ((ch < expect80) ? 1u : 3u);
                return p;
            }
        }
        if (ok40) {
            p.bw = 1u;
            p.centerCh = c40;
            p.sco = htOpSco;
        }
        return p;
    }

    uint8_t bssPhymode(uint8_t band) const {
        uint8_t m = (band == 0) ? 0x06u : 0x08u; // 2G: CCK+ERP, 5G: OFDM
        if (ht) m |= 0x10u;                      // PHY_TYPE_BIT_HT
        if (band == 1u && vht) m |= 0x20u;       // PHY_TYPE_BIT_VHT
        if (he) m |= 0x40u;                      // PHY_TYPE_BIT_HE
        return m;
    }

    uint16_t appleChFlags(uint8_t band) const {
        uint16_t f = (band == 0) ? 0x0088u : 0x0090u; // ACTIVE | (2GHZ or 5GHZ)
        if (band == 1u && (vht || he) && bw == 3u) {
            f |= 0x0800u; // APPLE80211_C_FLAG_160MHZ
        } else if (band == 1u && vht && bw == 2u) {
            f |= 0x0400u; // APPLE80211_C_FLAG_80MHZ
        } else if (ht && bw == 1u) {
            f |= 0x0004u; // APPLE80211_C_FLAG_40MHZ
            if (sco == 1u) f |= 0x0200u; // APPLE80211_C_FLAG_EXT_ABV
        } else {
            f |= 0x0002u; // APPLE80211_C_FLAG_20MHZ
        }
        return f;
    }

    uint32_t peakMbps(uint8_t band) const {
        if (he) {
            const bool twoSs = heNss >= 2u;
            if (band == 1u && bw == 3u) {
                return (heMaxMcs >= 11u) ? (twoSs ? 2402u : 1201u)
                     : (heMaxMcs >= 9u)  ? (twoSs ? 1922u : 961u)
                                         : (twoSs ? 1441u : 721u);
            }
            if (bw == 2u) {
                return (heMaxMcs >= 11u) ? (twoSs ? 1201u : 600u)
                     : (heMaxMcs >= 9u)  ? (twoSs ? 961u : 480u)
                                         : (twoSs ? 721u : 360u);
            }
            if (bw == 1u) {
                return (heMaxMcs >= 11u) ? (twoSs ? 574u : 287u)
                     : (heMaxMcs >= 9u)  ? (twoSs ? 459u : 229u)
                                         : (twoSs ? 344u : 172u);
            }
            return (heMaxMcs >= 11u) ? (twoSs ? 287u : 143u)
                 : (heMaxMcs >= 9u)  ? (twoSs ? 229u : 115u)
                                     : (twoSs ? 172u : 86u);
        }
        if (band == 1u && vht && bw == 3u) {
            const uint32_t single = (vhtMaxMcs >= 9u) ? (sgi160 ? 867u : 780u)
                                  : (vhtMaxMcs == 8u) ? (sgi160 ? 780u : 702u)
                                                      : (sgi160 ? 650u : 585u);
            return (vhtNss >= 2u) ? (single * 2u - ((vhtMaxMcs >= 9u && sgi160) ? 1u : 0u)) : single;
        }
        if (band == 1u && vht && bw == 2u) {
            const uint32_t single = (vhtMaxMcs >= 9u) ? (sgi80 ? 433u : 390u)
                                  : (vhtMaxMcs == 8u) ? (sgi80 ? 390u : 351u)
                                                      : (sgi80 ? 325u : 293u);
            return (vhtNss >= 2u) ? (single * 2u + ((vhtMaxMcs >= 9u && sgi80) ? 1u : 0u)) : single;
        }
        if (ht && bw == 1u) {
            return (htNss >= 2u) ? (sgi40 ? 300u : 270u) : (sgi40 ? 150u : 135u);
        }
        if (ht) {
            return (htNss >= 2u) ? (sgi20 ? 144u : 130u) : (sgi20 ? 72u : 65u);
        }
        return 54u;
    }

    size_t appendAssocIes(uint8_t *dst, size_t cap, uint8_t band) const {
        size_t o = 0;
        if (ht && o + 28u <= cap) {
            // HT Capabilities IE (ID=45, len=26): LDPC, 20/40MHz (if negotiated), SGI20/40, 2SS MCS0..15
            uint8_t ie[28] = {};
            ie[0] = 0x2du;
            ie[1] = 26u;
            uint16_t hcap = 0x000du; // LDPC coding (bit 0) + SMPS disabled (bits 2..3 = 3)
            if (bw >= 1u) hcap |= (1u << 1); // 20/40 MHz supported
            hcap |= (1u << 5); // Short GI 20 MHz
            if (bw >= 1u) hcap |= (1u << 6); // Short GI 40 MHz
            hcap |= (1u << 8); // Rx STBC 1SS
            ie[2] = static_cast<uint8_t>(hcap & 0xffu);
            ie[3] = static_cast<uint8_t>(hcap >> 8);
            ie[4] = 0x17u; // A-MPDU: max 64K (3), spacing 4us (5 << 2)
            ie[5] = 0xffu; // MCS 0..7
            ie[6] = 0xffu; // MCS 8..15 (2SS)
            memcpy(dst + o, ie, sizeof(ie));
            o += sizeof(ie);
        }
        if (band == 1u && vht && o + 14u <= cap) {
            // VHT Capabilities IE (ID=191, len=12): LDPC, 80/160MHz, SGI80/160, 2SS MCS0..9
            uint8_t ie[14] = {};
            ie[0] = 0xbfu;
            ie[1] = 12u;
            uint32_t vcap = (0u << 0) |  // Max MPDU 3895 (fits 4096B RX buffer with RXD)
                            (1u << 4) |  // Rx LDPC
                            (1u << 5) |  // Short GI 80 MHz
                            (1u << 8) |  // Rx STBC 1SS
                            (7u << 23);  // Max A-MPDU exponent = 7
            if (bw == 3u) vcap |= (1u << 2) | (1u << 6); // 160 MHz + Short GI 160 MHz
            ie[2] = static_cast<uint8_t>(vcap & 0xffu);
            ie[3] = static_cast<uint8_t>((vcap >> 8) & 0xffu);
            ie[4] = static_cast<uint8_t>((vcap >> 16) & 0xffu);
            ie[5] = static_cast<uint8_t>((vcap >> 24) & 0xffu);
            // RX & TX MCS map: 2SS MCS 0..9 (0xfa = 1111_1010, streams 3..8 unsupported = 0xff)
            ie[6] = 0xfau; ie[7] = 0xffu;
            ie[10] = 0xfau; ie[11] = 0xffu;
            memcpy(dst + o, ie, sizeof(ie));
            o += sizeof(ie);
        }
        if ((wmm || ht) && o + 9u <= cap) {
            // WMM Info Element (ID=221, len=7): OUI 00:50:f2, type=2, subtype=0, version=1
            static const uint8_t kWmmInfo[9] = {0xddu, 7u, 0x00u, 0x50u, 0xf2u, 0x02u, 0x00u, 0x01u, 0x00u};
            memcpy(dst + o, kWmmInfo, sizeof(kWmmInfo));
            o += sizeof(kWmmInfo);
        }
        if (he) {
            const bool use160 = (band == 1u && bw == 3u);
            const size_t ieTotal = use160 ? 28u : 24u;
            if (o + ieTotal <= cap) {
                // 802.11ax HE Capabilities IE (ID=255, ExtID=35): 2SS MCS0..11, 20/40/80/160 MHz
                uint8_t ie[28] = {};
                ie[0] = 0xffu;
                ie[1] = static_cast<uint8_t>(ieTotal - 2u);
                ie[2] = 35u;
                ie[3] = 0x01u; // HTC-HE
                ie[6] = 0x18u; // Max A-MPDU len exp ext = 3
                ie[9] = use160 ? 0x0cu
                      : ((band == 1u && bw >= 2u) ? 0x04u : ((band == 0u && bw >= 1u) ? 0x02u : 0x00u));
                ie[10] = 0x22u; // LDPC coding in payload (mandatory for 80/160MHz HE) + 1x HE-LTF 0.8us GI
                ie[11] = 0x0cu; // NDP 4x LTF + 3.2us GI, Rx STBC <= 80 MHz
                ie[20] = 0xfau; ie[21] = 0xffu; // RX MCS <= 80MHz: 2SS MCS 0..11
                ie[22] = 0xfau; ie[23] = 0xffu; // TX MCS <= 80MHz: 2SS MCS 0..11
                if (use160) {
                    ie[24] = 0xfau; ie[25] = 0xffu; // RX MCS 160MHz: 2SS MCS 0..11
                    ie[26] = 0xfau; ie[27] = 0xffu; // TX MCS 160MHz: 2SS MCS 0..11
                }
                memcpy(dst + o, ie, ieTotal);
                o += ieTotal;
            }
        }
        return o;
    }
};

// Match the OFDM/HT/VHT codes allowed by RzRings. A new association starts
// at 6 Mbps, independently of the previous AP's unicast data rate.
struct NativeRate {
    static constexpr uint32_t kAutoRateWcid1 = 0x80000001u;
    static constexpr uint32_t kAutoRateWcid1Ba = 0x80010001u;
    uint32_t code = 0x4b, mbps = 6;

    static constexpr uint32_t encodeHt(uint32_t mcs, uint32_t bw, bool sgi) {
        return 0x80u | (mcs & 0x0fu) | ((bw & 0x3u) << 16) | (sgi ? (1u << 18) : 0u);
    }

    static constexpr uint32_t encodeVht(uint32_t mcs, uint32_t nss, uint32_t bw, bool sgi) {
        return 0x100u | (((nss > 1u ? 1u : 0u) & 0x7u) << 10) | (mcs & 0x0fu) |
               ((bw & 0x3u) << 16) | (sgi ? (1u << 18) : 0u);
    }

    static NativeRate select(int rssi, const char *overrideMbps = nullptr) {
        if (overrideMbps && *overrideMbps) {
            // Preserve the existing 12 Mbps fallback for an invalid override.
            if (!strcmp(overrideMbps, "6"))  return {0x4b, 6};
            if (!strcmp(overrideMbps, "9"))  return {0x4f, 9};
            if (!strcmp(overrideMbps, "18")) return {0x4e, 18};
            if (!strcmp(overrideMbps, "24")) return {0x49, 24};
            if (!strcmp(overrideMbps, "36")) return {0x4d, 36};
            if (!strcmp(overrideMbps, "48")) return {0x48, 48};
            if (!strcmp(overrideMbps, "54")) return {0x4c, 54};
            return {0x4a, 12};
        }
        if (rssi >= 0) return {};
        if (rssi >= -50) return {0x4c, 54};
        if (rssi >= -56) return {0x48, 48};
        if (rssi >= -65) return {0x4d, 36};
        if (rssi >= -75) return {0x49, 24};
        if (rssi >= -82) return {0x4a, 12};
        return {};
    }

    static NativeRate selectForPhy(int rssi, const PhyProfile &phy, const char *overrideMbps = nullptr) {
        if (overrideMbps && *overrideMbps) return select(rssi, overrideMbps);
        if (rssi >= 0 || !phy.ht) return select(rssi);

        // 5 GHz VHT / HT: keep RX on negotiated wide channel (40/80 MHz), transmit
        // unicast frames on 1SS primary 20 MHz HT (up to MCS7 SGI = 72 Mbps) since
        // TXD6 WCID=0 fixed-rate leaves ANT_ID/SPE_ID unset for 2SS.
        if (phy.vht && phy.bw == 2u) {
            const bool sgi = phy.sgi20;
            if (rssi >= -54) return {encodeHt(7u, 0u, sgi), sgi ? 72u : 65u};
            if (rssi >= -62) return {encodeHt(6u, 0u, sgi), sgi ? 65u : 58u};
            if (rssi >= -70) return {encodeHt(4u, 0u, false), 39u};
            if (rssi >= -78) return {encodeHt(2u, 0u, false), 20u};
            return select(rssi);
        }

        // HT 40 MHz
        if (phy.bw == 1u) {
            const bool sgi = phy.sgi40;
            const bool twoSs = phy.htNss >= 2u;
            if (rssi >= -54) return {encodeHt(twoSs ? 15u : 7u, 1u, sgi), twoSs ? (sgi ? 300u : 270u) : (sgi ? 150u : 135u)};
            if (rssi >= -62) return {encodeHt(twoSs ? 13u : 6u, 1u, sgi), twoSs ? (sgi ? 240u : 216u) : (sgi ? 135u : 122u)};
            if (rssi >= -70) return {encodeHt(twoSs ? 11u : 4u, 1u, false), twoSs ? 108u : 81u};
            if (rssi >= -78) return {encodeHt(2u, 1u, false), 41u};
            return {encodeHt(1u, 1u, false), 27u};
        }

        // HT 20 MHz
        const bool sgi = phy.sgi20;
        const bool twoSs = phy.htNss >= 2u;
        if (rssi >= -54) return {encodeHt(twoSs ? 15u : 7u, 0u, sgi), twoSs ? (sgi ? 144u : 130u) : (sgi ? 72u : 65u)};
        if (rssi >= -62) return {encodeHt(twoSs ? 13u : 6u, 0u, sgi), twoSs ? (sgi ? 115u : 104u) : (sgi ? 65u : 58u)};
        if (rssi >= -70) return {encodeHt(twoSs ? 11u : 4u, 0u, false), twoSs ? 52u : 39u};
        if (rssi >= -78) return {encodeHt(2u, 0u, false), 20u};
        return select(rssi);
    }
};

struct JoinSignal {
    int auth = -100;
    int assoc = -100;

    // Only trust two consistent, addressed, successful replies from the
    // current AP. A missing RX vector or a lone strong packet is insufficient.
    int current(int scanned) const {
        if (auth < -95 || auth >= 0 || assoc < -95 || assoc >= 0 ||
            auth - assoc > 8 || assoc - auth > 8) return scanned;
        return auth < assoc ? auth : assoc;
    }
};

// Lightweight fixed-point EWMA tracker for live AP RSSI from RXD P-RXV.
struct RssiTracker {
    int scaled = -100 * 8;
    bool valid = false;

    void reset(int initial) {
        if (initial >= -99 && initial < 0) {
            scaled = initial * 8;
            valid = true;
        } else {
            scaled = -100 * 8;
            valid = false;
        }
    }

    void observe(int sample) {
        if (sample < -99 || sample >= 0) return;
        if (!valid) {
            scaled = sample * 8;
            valid = true;
            return;
        }
        scaled = (scaled * 7) / 8 + sample;
        if (scaled < -100 * 8) scaled = -100 * 8;
        if (scaled > -10 * 8) scaled = -10 * 8;
    }

    int value(int fallback) const {
        if (!valid) return fallback;
        return (scaled >= 0) ? (scaled / 8) : ((scaled - 4) / 8);
    }
};

// Bounded online unicast rate controller: steps down immediately when TX ring
// deferral or drops indicate airtime contention, and probes back up after
// sustained clean delivery.
struct AdaptiveRate {
    static constexpr size_t MaxSteps = 12;
    NativeRate ladder[MaxSteps]{};
    size_t count = 0;
    size_t idx = 0;
    uint64_t lastSec = 0;
    uint64_t lastSent = 0;
    uint64_t lastDeferred = 0;
    uint64_t lastDropped = 0;
    uint64_t cooldownUntil = 0;
    uint32_t cleanSecs = 0;
    bool armed = false;

    void push(NativeRate r) {
        if (count >= MaxSteps) return;
        if (count > 0 && ladder[count - 1].code == r.code) return;
        ladder[count++] = r;
    }

    void reset(const PhyProfile &phy, NativeRate initial, uint64_t nowSec,
               uint64_t sent, uint64_t deferred, uint64_t dropped) {
        count = 0;
        idx = 0;
        cleanSecs = 0;
        cooldownUntil = 0;
        lastSec = nowSec;
        lastSent = sent;
        lastDeferred = deferred;
        lastDropped = dropped;

        // Always keep OFDM fallbacks at the bottom of the ladder.
        push({0x4b, 6});
        push({0x4a, 12});
        push({0x49, 24});
        push({0x4c, 54});

        const bool initialIsHtVht = ((initial.code >> 6) & 0xfu) >= 2u;
        if (phy.ht && initialIsHtVht) {
            if (phy.vht && phy.bw == 2u) {
                const bool sgi = phy.sgi20;
                push({NativeRate::encodeHt(4u, 0u, false), 39u});
                push({NativeRate::encodeHt(6u, 0u, sgi), sgi ? 65u : 58u});
                push({NativeRate::encodeHt(7u, 0u, sgi), sgi ? 72u : 65u});
            } else if (phy.bw == 1u) {
                const bool sgi = phy.sgi40;
                const bool twoSs = phy.htNss >= 2u;
                push({NativeRate::encodeHt(2u, 1u, false), 41u});
                push({NativeRate::encodeHt(twoSs ? 11u : 4u, 1u, false), twoSs ? 108u : 81u});
                push({NativeRate::encodeHt(twoSs ? 13u : 6u, 1u, sgi),
                      twoSs ? (sgi ? 240u : 216u) : (sgi ? 135u : 122u)});
                push({NativeRate::encodeHt(twoSs ? 15u : 7u, 1u, sgi),
                      twoSs ? (sgi ? 300u : 270u) : (sgi ? 150u : 135u)});
            } else {
                const bool sgi = phy.sgi20;
                const bool twoSs = phy.htNss >= 2u;
                push({NativeRate::encodeHt(twoSs ? 11u : 4u, 0u, false), twoSs ? 52u : 39u});
                push({NativeRate::encodeHt(twoSs ? 13u : 6u, 0u, sgi),
                      twoSs ? (sgi ? 115u : 104u) : (sgi ? 65u : 58u)});
                push({NativeRate::encodeHt(twoSs ? 15u : 7u, 0u, sgi),
                      twoSs ? (sgi ? 144u : 130u) : (sgi ? 72u : 65u)});
            }
        }

        // Locate initial rate on the ladder (default to nearest lower or append).
        bool found = false;
        for (size_t i = 0; i < count; ++i) {
            if (ladder[i].code == initial.code) {
                idx = i;
                found = true;
                break;
            }
        }
        if (!found) {
            push(initial);
            idx = count ? count - 1u : 0u;
        }
        armed = count > 1u;
    }

    // Returns -1 on step-down, +1 on step-up, 0 if unchanged.
    int tick(uint64_t nowSec, uint64_t sent, uint64_t deferred, uint64_t dropped,
             NativeRate &nextRate, uint64_t &dDeferredOut, uint64_t &dDroppedOut) {
        dDeferredOut = 0;
        dDroppedOut = 0;
        if (!armed || count <= 1u) return 0;
        if (nowSec < lastSec || sent < lastSent || deferred < lastDeferred || dropped < lastDropped) {
            lastSec = nowSec;
            lastSent = sent;
            lastDeferred = deferred;
            lastDropped = dropped;
            cleanSecs = 0;
            return 0;
        }
        if (nowSec - lastSec < 1u) return 0;
        const uint64_t dSent = sent - lastSent;
        const uint64_t dDef = deferred - lastDeferred;
        const uint64_t dDrop = dropped - lastDropped;
        lastSec = nowSec;
        lastSent = sent;
        lastDeferred = deferred;
        lastDropped = dropped;
        dDeferredOut = dDef;
        dDroppedOut = dDrop;

        if (dDrop >= 3u && idx > 0 && nowSec >= cooldownUntil) {
            --idx;
            cleanSecs = 0;
            cooldownUntil = nowSec + 15u;
            nextRate = ladder[idx];
            return -1;
        }

        if (dDrop == 0 && dDef == 0 && dSent >= 30u && idx + 1u < count && nowSec >= cooldownUntil) {
            if (++cleanSecs >= 5u) {
                cleanSecs = 0;
                ++idx;
                nextRate = ladder[idx];
                return 1;
            }
        } else if (dDrop > 0) {
            cleanSecs = 0;
        }
        return 0;
    }
};

// Decodes either a full 802.11 A-MSDU body or a single MT7922 hardware-split
// A-MSDU subframe (MT_RXD4_AMSDU_FORMAT != 0, optional 0/2-byte alignment pad).
// Invokes emit(da6, sa6, ethTypeHi, ethTypeLo, payload, payloadLen) for each valid subframe.
template <class Emit>
size_t decodeAmsduSubframes(const uint8_t *body, size_t bodyLen, bool hwSplit, Emit &&emit) {
    if (!body || bodyLen < 22u) return 0;
    size_t emitted = 0;
    if (hwSplit) {
        for (size_t pad = 0; pad <= 2u; pad += 2u) {
            if (bodyLen < pad + 22u) continue;
            const uint8_t *sub = body + pad;
            const size_t subLen = (static_cast<size_t>(sub[12]) << 8) | sub[13];
            const size_t left = bodyLen - pad;
            if (subLen >= 8u && subLen <= 1508u && 14u + subLen <= left &&
                left - 14u - subLen <= 3u &&
                sub[14] == 0xaa && sub[15] == 0xaa && sub[16] == 0x03) {
                emit(sub, sub + 6, sub[20], sub[21], sub + 22, subLen - 8u);
                return 1;
            }
        }
        return 0;
    }

    size_t pos = 0;
    while (pos + 22u <= bodyLen && emitted < 16u) {
        const uint8_t *sub = body + pos;
        const size_t subLen = (static_cast<size_t>(sub[12]) << 8) | sub[13];
        if (subLen < 8u || subLen > 1508u || pos + 14u + subLen > bodyLen) break;
        if (sub[14] == 0xaa && sub[15] == 0xaa && sub[16] == 0x03) {
            emit(sub, sub + 6, sub[20], sub[21], sub + 22, subLen - 8u);
            ++emitted;
        }
        const size_t raw = 14u + subLen;
        const size_t padded = (raw + 3u) & ~size_t(3u);
        if (pos + padded > bodyLen) break;
        pos += padded;
    }
    return emitted;
}

// Step 1 of MT7922 CONNAC2 MCU_UNI_CMD_STA_REC_UPDATE (0x00020003) on WCID=1:
// Initializes (add=true) or deletes (add=false) the WTBL entry via WTBL_RESET_AND_SET.
inline size_t buildStaRecUpdate(uint8_t *buf, size_t cap, const uint8_t bssid[6],
                                uint16_t aid, uint8_t band, int rssi,
                                const PhyProfile &phy, bool add) {
    if (!buf || !bssid || cap < 8u) return 0;
    auto wr16 = [](uint8_t *p, uint16_t v) {
        p[0] = static_cast<uint8_t>(v & 0xffu);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    };
    auto wr32 = [](uint8_t *p, uint32_t v) {
        p[0] = static_cast<uint8_t>(v & 0xffu);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
        p[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
        p[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
    };

    const size_t wtblLen = add ? (12u + 20u + 12u + 8u + 8u) : 12u;
    const size_t total = 8u + 20u + (add ? (12u + 16u + 12u) : 0u) + wtblLen;
    if (total > cap) return 0;
    memset(buf, 0, total);

    const uint16_t topTlvs = add ? 5u : 2u;
    // sta_req_hdr (8B): bss_idx=0, wlan_idx_lo=1, tlv_num, is_tlv_append=1
    buf[0] = 0u;
    buf[1] = 1u;
    wr16(buf + 2, topTlvs);
    buf[4] = 1u;
    size_t o = 8u;

    // 1. STA_REC_BASIC (tag=0x00, len=20)
    wr16(buf + o + 0, 0x0000u);
    wr16(buf + o + 2, 20u);
    wr32(buf + o + 4, 0x00010002u); // STA_TYPE_AP | NETWORK_INFRA
    buf[o + 8] = add ? 2u : 0u;     // CONN_STATE_PORT_SECURE / DISCONNECT
    buf[o + 9] = (add && (phy.wmm || phy.ht)) ? 1u : 0u;
    wr16(buf + o + 10, static_cast<uint16_t>(aid & 0x3fffu));
    memcpy(buf + o + 12, bssid, 6u);
    wr16(buf + o + 18, add ? 3u : 1u); // EXTRA_INFO_VER | (add ? EXTRA_INFO_NEW : 0)
    o += 20u;

    if (add) {
        // 2. STA_REC_PHY (tag=0x15, len=12)
        wr16(buf + o + 0, 0x0015u);
        wr16(buf + o + 2, 12u);
        wr16(buf + o + 4, (band == 0u) ? 0x0003u : 0x0150u);
        buf[o + 6] = phy.bssPhymode(band);
        buf[o + 7] = 0x1bu;
        buf[o + 8] = 0u;
        int rcpi = (rssi + 110) * 2;
        if (rcpi < 20) rcpi = 20;
        if (rcpi > 220) rcpi = 220;
        buf[o + 9] = static_cast<uint8_t>(rcpi);
        o += 12u;

        // 3. STA_REC_RA (tag=0x01, len=16)
        wr16(buf + o + 0, 0x0001u);
        wr16(buf + o + 2, 16u);
        wr16(buf + o + 4, (band == 0u) ? 0x3fcfu : 0x3fc0u);
        o += 16u;

        // 4. STA_REC_STATE (tag=0x07, len=12): state=0 before WTBL_RESET_AND_SET
        wr16(buf + o + 0, 0x0007u);
        wr16(buf + o + 2, 12u);
        buf[o + 8] = 0u;
        o += 12u;
    }

    // 5. STA_REC_WTBL (tag=0x0d, len=12 + nested TLVs)
    wr16(buf + o + 0, 0x000du);
    wr16(buf + o + 2, static_cast<uint16_t>(wtblLen));
    buf[o + 4] = 1u; // wlan_idx_lo = 1
    buf[o + 5] = 1u; // WTBL_RESET_AND_SET
    wr16(buf + o + 6, add ? 4u : 0u);
    o += 12u;

    if (add) {
        // WTBL_GENERIC (tag=0x00, len=20)
        wr16(buf + o + 0, 0x0000u);
        wr16(buf + o + 2, 20u);
        memcpy(buf + o + 4, bssid, 6u);
        buf[o + 10] = 0u; // muar_idx
        buf[o + 11] = (phy.wmm || phy.ht) ? 1u : 0u;
        wr16(buf + o + 12, static_cast<uint16_t>(aid & 0x3fffu));
        o += 20u;

        // WTBL_RX (tag=0x01, len=12)
        wr16(buf + o + 0, 0x0001u);
        wr16(buf + o + 2, 12u);
        buf[o + 4] = 1u; // rca1
        buf[o + 5] = 1u; // rca2
        buf[o + 6] = 1u; // rv
        o += 12u;

        // WTBL_HDR_TRANS (tag=0x06, len=8)
        wr16(buf + o + 0, 0x0006u);
        wr16(buf + o + 2, 8u);
        buf[o + 4] = 1u; // to_ds
        buf[o + 5] = 0u; // from_ds
        buf[o + 6] = 1u; // no_rx_trans
        o += 8u;

        // WTBL_SMPS (tag=0x0d, len=8)
        wr16(buf + o + 0, 0x000du);
        wr16(buf + o + 2, 8u);
        buf[o + 4] = 0u; // smps disabled
        o += 8u;
    }

    return o;
}

// Step 2 of MT7922 CONNAC2 MCU_UNI_CMD_STA_REC_UPDATE (0x00020003) on WCID=1:
// Promotes the station to ASSOC (state=2) with HT/VHT/HE/PHY/RA capabilities WITHOUT
// WTBL_RESET_AND_SET so firmware RA preserves and activates the rate table.
inline size_t buildStaRecAssoc(uint8_t *buf, size_t cap, const uint8_t bssid[6],
                               uint16_t aid, uint8_t band, int rssi,
                               const PhyProfile &phy) {
    if (!buf || !bssid || cap < 8u) return 0;
    auto wr16 = [](uint8_t *p, uint16_t v) {
        p[0] = static_cast<uint8_t>(v & 0xffu);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    };
    auto wr32 = [](uint8_t *p, uint32_t v) {
        p[0] = static_cast<uint8_t>(v & 0xffu);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
        p[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
        p[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
    };

    const bool hasHt = phy.ht;
    const bool hasVht = band == 1u && phy.vht;
    const bool hasHe = phy.he;
    const size_t total = 8u + 20u + (hasHt ? 8u : 0u) + 12u + 16u + (hasVht ? 16u : 0u) +
                         (hasHe ? (28u + 28u) : 0u) + 12u;
    if (total > cap) return 0;
    memset(buf, 0, total);

    const uint16_t topTlvs = static_cast<uint16_t>(
        4u + (hasHt ? 1u : 0u) + (hasVht ? 1u : 0u) + (hasHe ? 2u : 0u));
    buf[0] = 0u;
    buf[1] = 1u;
    wr16(buf + 2, topTlvs);
    buf[4] = 1u;
    size_t o = 8u;

    // 1. STA_REC_BASIC (tag=0x00, len=20, extra_info=EXTRA_INFO_VER only)
    wr16(buf + o + 0, 0x0000u);
    wr16(buf + o + 2, 20u);
    wr32(buf + o + 4, 0x00010002u);
    buf[o + 8] = 2u; // CONN_STATE_PORT_SECURE
    buf[o + 9] = (phy.wmm || phy.ht) ? 1u : 0u;
    wr16(buf + o + 10, static_cast<uint16_t>(aid & 0x3fffu));
    memcpy(buf + o + 12, bssid, 6u);
    wr16(buf + o + 18, 1u); // EXTRA_INFO_VER (update existing WCID=1)
    o += 20u;

    // 2. STA_REC_HT (tag=0x09, len=8)
    if (hasHt) {
        wr16(buf + o + 0, 0x0009u);
        wr16(buf + o + 2, 8u);
        uint16_t hcap = 0x000du | (1u << 8);
        if (phy.bw >= 1u) hcap |= (1u << 1);
        if (phy.sgi20) hcap |= (1u << 5);
        if (phy.bw >= 1u && phy.sgi40) hcap |= (1u << 6);
        wr16(buf + o + 4, hcap);
        o += 8u;
    }

    // 3. STA_REC_PHY (tag=0x15, len=12)
    wr16(buf + o + 0, 0x0015u);
    wr16(buf + o + 2, 12u);
    wr16(buf + o + 4, (band == 0u) ? 0x0003u : 0x0150u);
    buf[o + 6] = phy.bssPhymode(band);
    buf[o + 7] = 0x1bu;
    buf[o + 8] = 0u;
    int rcpi = (rssi + 110) * 2;
    if (rcpi < 20) rcpi = 20;
    if (rcpi > 220) rcpi = 220;
    buf[o + 9] = static_cast<uint8_t>(rcpi);
    o += 12u;

    // 4. STA_REC_RA (tag=0x01, len=16)
    wr16(buf + o + 0, 0x0001u);
    wr16(buf + o + 2, 16u);
    wr16(buf + o + 4, (band == 0u) ? 0x3fcfu : 0x3fc0u);
    if (phy.ht) {
        buf[o + 6] = 0xffu;
        if (phy.htNss >= 2u) buf[o + 7] = 0xffu;
    }
    o += 16u;

    // 5. STA_REC_VHT (tag=0x0a, len=16)
    if (hasVht) {
        wr16(buf + o + 0, 0x000au);
        wr16(buf + o + 2, 16u);
        uint32_t vcap = (0u << 0) | (1u << 4) | (phy.sgi80 ? (1u << 5) : 0u) |
                        (1u << 8) | (7u << 23);
        if (phy.bw == 3u) vcap |= (1u << 2) | (phy.sgi160 ? (1u << 6) : 0u);
        wr32(buf + o + 4, vcap);
        const uint16_t mcsCode = (phy.vhtMaxMcs >= 9u) ? 2u : (phy.vhtMaxMcs == 8u ? 1u : 0u);
        const uint16_t s1 = (phy.vhtNss >= 2u) ? mcsCode : 3u;
        const uint16_t mcsMap = static_cast<uint16_t>(0xfff0u | mcsCode | (static_cast<uint32_t>(s1) << 2));
        wr16(buf + o + 8, mcsMap);
        wr16(buf + o + 10, mcsMap);
        o += 16u;
    }

    // 5b. STA_REC_HE (tag=0x0e, len=28) + STA_REC_HE_V2 (tag=0x19, len=28)
    if (hasHe) {
        auto heMcsAnd = [](uint16_t apMap, uint16_t localMap) -> uint16_t {
            uint16_t r = 0;
            for (unsigned i = 0; i < 8u; ++i) {
                const uint16_t a = (apMap >> (i * 2u)) & 0x3u;
                const uint16_t b = (localMap >> (i * 2u)) & 0x3u;
                const uint16_t c = (a == 3u || b == 3u) ? 3u : (a < b ? a : b);
                r |= static_cast<uint16_t>(c << (i * 2u));
            }
            return r;
        };
        const uint16_t mcs80 = heMcsAnd(phy.heRxMcs80, 0xfffau);
        const uint16_t mcs160 = (band == 1u && phy.bw == 3u) ? heMcsAnd(phy.heRxMcs160, 0xfffau) : 0xffffu;
        uint32_t hcap = 0;
        if (phy.heMacCap[0] & 0x01u) hcap |= (1u << 0);  // HTC
        if (phy.heMacCap[2] & 0x08u) hcap |= (1u << 2);  // BSR
        if (phy.heMacCap[3] & 0x02u) hcap |= (1u << 3);  // OM
        if (phy.heMacCap[4] & 0x08u) hcap |= (1u << 4);  // AMSDU_IN_AMPDU
        if (phy.heMacCap[4] & 0x10u) hcap |= (1u << 1);  // BQR
        if (phy.hePhyCap[1] & 0x20u) hcap |= (1u << 6);  // LDPC
        if (phy.hePhyCap[1] & 0x40u) hcap |= (1u << 13); // SU_PPDU_1LTF_8US_GI
        if (phy.hePhyCap[2] & 0x04u) hcap |= (1u << 17); // NDP_4LTF_3DOT2MS_GI
        if (phy.hePhyCap[2] & 0x08u) hcap |= (1u << 9);  // LE_EQ_80M_TX_STBC
        if (phy.hePhyCap[2] & 0x10u) hcap |= (1u << 10); // LE_EQ_80M_RX_STBC

        // STA_REC_HE (28B)
        wr16(buf + o + 0, 0x000eu);
        wr16(buf + o + 2, 28u);
        wr32(buf + o + 4, hcap);
        buf[o + 8]  = static_cast<uint8_t>((phy.heMacCap[1] >> 2) & 0x03u); // t_frame_dur
        buf[o + 9]  = static_cast<uint8_t>((phy.heMacCap[3] >> 3) & 0x03u); // max_ampdu_exp
        buf[o + 10] = static_cast<uint8_t>((phy.hePhyCap[0] >> 1) & 0x7fu); // bw_set
        buf[o + 11] = static_cast<uint8_t>((phy.hePhyCap[1] >> 4) & 0x01u); // device_class
        buf[o + 18] = 2u; // pkt_ext
        wr16(buf + o + 20, mcs80);  // max_nss_mcs[CMD_HE_MCS_BW80]
        wr16(buf + o + 22, mcs160); // max_nss_mcs[CMD_HE_MCS_BW160]
        wr16(buf + o + 24, 0xffffu); // max_nss_mcs[CMD_HE_MCS_BW8080]
        o += 28u;

        // STA_REC_HE_V2 (28B)
        wr16(buf + o + 0, 0x0019u);
        wr16(buf + o + 2, 28u);
        memcpy(buf + o + 4, phy.heMacCap, 6u);
        memcpy(buf + o + 10, phy.hePhyCap, 11u);
        buf[o + 21] = 2u; // nominal pkt padding 16us
        wr16(buf + o + 22, mcs80);
        wr16(buf + o + 24, mcs160);
        wr16(buf + o + 26, 0xffffu);
        o += 28u;
    }

    // 6. STA_REC_STATE (tag=0x07, len=12): state=2 (ASSOC) + vht_opmode
    wr16(buf + o + 0, 0x0007u);
    wr16(buf + o + 2, 12u);
    buf[o + 8] = 2u;
    const uint8_t nss = hasHe ? phy.heNss : ((hasVht && phy.bw >= 2u) ? phy.vhtNss : phy.htNss);
    buf[o + 9] = static_cast<uint8_t>((phy.bw & 0x3u) | (((nss > 1u ? 1u : 0u) & 0x7u) << 4));
    o += 12u;

    return o;
}

// Packs MT7922 CONNAC2 MCU_UNI_CMD_STA_REC_UPDATE (0x00020003) with STA_REC_BA (tag=0x06)
// for TX (ORIGINATOR=1) or RX (RECIPIENT=2) BlockAck on WCID=1.
inline size_t buildStaRecBa(uint8_t *buf, size_t cap, uint8_t tid, uint16_t ssn,
                            uint16_t winsize, bool enable, bool tx) {
    if (!buf || cap < 20u || tid >= 8u) return 0;
    memset(buf, 0, 20u);
    // sta_req_hdr (8B): bss_idx=0, wlan_idx_lo=1, tlv_num=1, is_tlv_append=1
    buf[0] = 0u;
    buf[1] = 1u;
    buf[2] = 1u; buf[3] = 0u;
    buf[4] = 1u;
    // STA_REC_BA (tag=0x06, len=12)
    buf[8] = 0x06u; buf[9] = 0x00u;
    buf[10] = 12u;  buf[11] = 0u;
    buf[12] = tid;
    buf[13] = tx ? 1u : 2u; // MT_BA_TYPE_ORIGINATOR : MT_BA_TYPE_RECIPIENT
    buf[14] = 0u;           // amsdu=0 (software CCMP MPDU aggregation)
    buf[15] = enable ? static_cast<uint8_t>(1u << tid) : 0u;
    buf[16] = static_cast<uint8_t>(ssn & 0xffu);
    buf[17] = static_cast<uint8_t>((ssn >> 8) & 0xffu);
    buf[18] = static_cast<uint8_t>(winsize & 0xffu);
    buf[19] = static_cast<uint8_t>((winsize >> 8) & 0xffu);
    return 20u;
}

// Builds an 802.11 BlockAck ADDBA Request Action frame (33 bytes).
inline size_t buildAddbaReq(uint8_t out[33], const uint8_t bssid[6], const uint8_t mac[6],
                            uint8_t token, uint8_t tid, uint16_t winsize) {
    memset(out, 0, 33u);
    out[0] = 0xd0u; // Management / Action
    memcpy(out + 4, bssid, 6u);
    memcpy(out + 10, mac, 6u);
    memcpy(out + 16, bssid, 6u);
    out[24] = 3u; // WLAN_CATEGORY_BACK
    out[25] = 0u; // WLAN_ACTION_ADDBA_REQ
    out[26] = token;
    const uint16_t params = static_cast<uint16_t>((1u << 1) | ((tid & 0x0fu) << 2) |
                                                  ((winsize & 0x03ffu) << 6));
    out[27] = static_cast<uint8_t>(params & 0xffu);
    out[28] = static_cast<uint8_t>((params >> 8) & 0xffu);
    return 33u;
}

// Builds an 802.11 BlockAck ADDBA Response Action frame (33 bytes).
inline size_t buildAddbaResp(uint8_t out[33], const uint8_t bssid[6], const uint8_t mac[6],
                             uint8_t token, uint16_t status, uint8_t tid, uint16_t winsize) {
    memset(out, 0, 33u);
    out[0] = 0xd0u; // Management / Action
    memcpy(out + 4, bssid, 6u);
    memcpy(out + 10, mac, 6u);
    memcpy(out + 16, bssid, 6u);
    out[24] = 3u; // WLAN_CATEGORY_BACK
    out[25] = 1u; // WLAN_ACTION_ADDBA_RESP
    out[26] = token;
    out[27] = static_cast<uint8_t>(status & 0xffu);
    out[28] = static_cast<uint8_t>((status >> 8) & 0xffu);
    const uint16_t params = static_cast<uint16_t>((1u << 1) | ((tid & 0x0fu) << 2) |
                                                  ((winsize & 0x03ffu) << 6));
    out[29] = static_cast<uint8_t>(params & 0xffu);
    out[30] = static_cast<uint8_t>((params >> 8) & 0xffu);
    return 33u;
}

struct AddbaAction {
    uint8_t action = 0xffu; // 0=ADDBA_REQ, 1=ADDBA_RESP, 2=DELBA
    uint8_t token = 0;
    uint8_t tid = 0;
    bool initiator = false; // DELBA only: true=peer was originator (our RX BA)
    uint16_t status = 0;
    uint16_t winsize = 0;
    uint16_t ssn = 0;
};

inline bool parseAddbaAction(const uint8_t *f, size_t flen, const uint8_t bssid[6],
                             const uint8_t mac[6], AddbaAction &out) {
    out = {};
    if (!f || flen < 30u || f[0] != 0xd0u || (f[1] & 0x40u)) return false;
    if (memcmp(f + 4, mac, 6u) != 0 || memcmp(f + 10, bssid, 6u) != 0) return false;
    if (f[24] != 3u) return false; // WLAN_CATEGORY_BACK
    const uint8_t act = f[25];
    if (act == 0u && flen >= 33u) { // ADDBA Request
        out.action = 0u;
        out.token = f[26];
        const uint16_t params = static_cast<uint16_t>(f[27] | (static_cast<uint16_t>(f[28]) << 8));
        out.tid = static_cast<uint8_t>((params >> 2) & 0x0fu);
        out.winsize = static_cast<uint16_t>((params >> 6) & 0x03ffu);
        const uint16_t ssnField = static_cast<uint16_t>(f[31] | (static_cast<uint16_t>(f[32]) << 8));
        out.ssn = static_cast<uint16_t>(ssnField >> 4);
        return out.tid < 8u;
    }
    if (act == 1u && flen >= 33u) { // ADDBA Response
        out.action = 1u;
        out.token = f[26];
        out.status = static_cast<uint16_t>(f[27] | (static_cast<uint16_t>(f[28]) << 8));
        const uint16_t params = static_cast<uint16_t>(f[29] | (static_cast<uint16_t>(f[30]) << 8));
        out.tid = static_cast<uint8_t>((params >> 2) & 0x0fu);
        out.winsize = static_cast<uint16_t>((params >> 6) & 0x03ffu);
        return out.tid < 8u;
    }
    if (act == 2u && flen >= 30u) { // DELBA
        out.action = 2u;
        const uint16_t params = static_cast<uint16_t>(f[26] | (static_cast<uint16_t>(f[27]) << 8));
        out.initiator = ((params >> 11) & 1u) != 0;
        out.tid = static_cast<uint8_t>((params >> 12) & 0x0fu);
        return out.tid < 8u;
    }
    return false;
}
