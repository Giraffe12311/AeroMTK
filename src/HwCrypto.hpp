#pragma once
// MT7922 CONNAC2 hardware WPA2 crypto offload (STA_REC_KEY_V2) and RXD security
// descriptor parsing with automatic software fallback to KernelWpa2.hpp.
// Matches Linux mt76 (mt76_connac_mcu.c / mt7921/mac.c) wire layouts byte-for-byte.
// Freestanding header: compiles cleanly under -mkernel and host unit tests.

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "KernelWpa2.hpp"

namespace airport_hwcrypto {

// MCU_UNI_CMD_STA_REC_UPDATE (0x00020003) TLV tags & enums
static constexpr uint16_t kTagStaRecBasic   = 0x0000u;
static constexpr uint16_t kTagStaRecWtbl    = 0x000du;
static constexpr uint16_t kTagStaRecKeyV2   = 0x0011u;

static constexpr uint8_t  kCmdSetKey        = 0u; // Linux enum set_key_cmd::SET_KEY
static constexpr uint8_t  kCmdDisableKey    = 1u; // Linux enum set_key_cmd::DISABLE_KEY

static constexpr uint8_t  kCipherNone       = 0u;
static constexpr uint8_t  kCipherTkip       = 4u; // MCU_CIPHER_TKIP
static constexpr uint8_t  kCipherAesCcmp    = 5u; // MCU_CIPHER_AES_CCMP

// MT_RXD1_NORMAL_SEC_MODE (bits 20:16) uses enum mt76_cipher_type (different from MCU_CIPHER!)
static constexpr uint8_t  kRxdSecNone       = 0u;
static constexpr uint8_t  kRxdSecTkip       = 2u; // MT_CIPHER_TKIP
static constexpr uint8_t  kRxdSecTkipNoMic  = 3u;
static constexpr uint8_t  kRxdSecAesCcmp    = 4u; // MT_CIPHER_AES_CCMP
static constexpr uint8_t  kRxdSecBipCmac128 = 6u; // MT_CIPHER_BIP_CMAC_128

static constexpr uint8_t  kWcidAp           = 1u;
static constexpr uint8_t  kWcidBmc          = 19u; // MT792x_WTBL_RESERVED
static constexpr uint8_t  kMuarAp           = 0x00u;
static constexpr uint8_t  kMuarBmc          = 0x0eu;
static constexpr uint32_t kConnInfraBc      = 0x00010020u; // NETWORK_INFRA | STA_TYPE_BC

static constexpr size_t   kSecKeySize       = 36u;
static constexpr size_t   kStaRecSecSize    = 8u + 2u * kSecKeySize; // 80 bytes
static constexpr size_t   kKeyUpdateMsgSize = 8u + kStaRecSecSize;   // 88 bytes

static inline void wrLe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
}

static inline void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

static inline uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

// Packs MCU_UNI_CMD_STA_REC_UPDATE (0x00020003) with STA_REC_KEY_V2 (tag=0x0011).
// For SET_KEY (add=true): cipherId must be kCipherAesCcmp (16B) or kCipherTkip (32B).
// For TKIP, TX/RX MIC keys at offsets 16..23 and 24..31 are swapped per CONNAC2 WTBL layout.
// Returns total payload bytes (88) or 0 on invalid arguments.
inline size_t buildKeyUpdate(uint8_t* buf, size_t cap,
                             uint8_t wcid, bool isBmc,
                             bool setKey, uint8_t cipherId, uint8_t keyId,
                             const uint8_t* keyMaterial, size_t keyLen) {
    if (!buf || cap < kKeyUpdateMsgSize || wcid == 0u || wcid > 19u) return 0u;
    if (setKey) {
        if (!keyMaterial || keyId > 3u) return 0u;
        if (cipherId == kCipherAesCcmp) {
            if (keyLen != 16u) return 0u;
        } else if (cipherId == kCipherTkip) {
            if (keyLen != 32u) return 0u;
        } else {
            return 0u;
        }
    }

    memset(buf, 0, kKeyUpdateMsgSize);

    // sta_req_hdr (8B): bss_idx=0, wlan_idx_lo=wcid, tlv_num=1, is_tlv_append=1, muar_idx
    buf[0] = 0u;
    buf[1] = wcid;
    wrLe16(buf + 2, 1u);
    buf[4] = 1u;
    buf[5] = isBmc ? kMuarBmc : kMuarAp;

    // sta_rec_sec (at offset 8)
    uint8_t* sec = buf + 8u;
    wrLe16(sec + 0, kTagStaRecKeyV2);
    sec[4] = setKey ? kCmdSetKey : kCmdDisableKey;

    if (setKey) {
        wrLe16(sec + 2, static_cast<uint16_t>(8u + kSecKeySize)); // 44 bytes (1 key)
        sec[5] = 1u; // n_cipher = 1

        uint8_t* sk = sec + 8u;
        sk[0] = cipherId;
        sk[1] = static_cast<uint8_t>(kSecKeySize);
        sk[2] = keyId;
        sk[3] = static_cast<uint8_t>(keyLen);
        if (cipherId == kCipherTkip) {
            // CONNAC2 WTBL swaps TKIP TX/RX MIC halves (offsets 16..23 <-> 24..31).
            memcpy(sk + 4u, keyMaterial, 16u);
            memcpy(sk + 4u + 16u, keyMaterial + 24u, 8u);
            memcpy(sk + 4u + 24u, keyMaterial + 16u, 8u);
        } else {
            memcpy(sk + 4u, keyMaterial, keyLen);
        }
    } else {
        wrLe16(sec + 2, 8u); // header only (0 keys)
        sec[5] = 0u;         // n_cipher = 0
    }

    return kKeyUpdateMsgSize;
}

// Packs MCU_UNI_CMD_STA_REC_UPDATE (0x00020003) for BMC WCID=19 (group/multicast RX).
// Mirrors mt76_connac_mcu_sta_basic_tlv + wtbl_generic/rx/hdr_trans with sta==NULL.
inline size_t buildBmcStaRecUpdate(uint8_t* buf, size_t cap,
                                   const uint8_t bssid[6], uint16_t aid, bool add) {
    if (!buf || !bssid) return 0u;
    const size_t wtblLen = add ? (12u + 20u + 12u + 8u) : 12u;
    const size_t total = 8u + 20u + wtblLen;
    if (total > cap) return 0u;
    memset(buf, 0, total);

    // sta_req_hdr (8B)
    buf[0] = 0u;
    buf[1] = kWcidBmc;
    wrLe16(buf + 2, 2u); // STA_REC_BASIC + STA_REC_WTBL
    buf[4] = 1u;
    buf[5] = kMuarBmc;
    size_t o = 8u;

    // 1. STA_REC_BASIC (tag=0x00, len=20)
    wrLe16(buf + o + 0, kTagStaRecBasic);
    wrLe16(buf + o + 2, 20u);
    wrLe32(buf + o + 4, kConnInfraBc);
    buf[o + 8] = add ? 2u : 0u; // CONN_STATE_PORT_SECURE / DISCONNECT
    buf[o + 9] = 0u;            // qos = 0 for BMC
    wrLe16(buf + o + 10, static_cast<uint16_t>(aid & 0x3fffu));
    memcpy(buf + o + 12, bssid, 6u);
    wrLe16(buf + o + 18, add ? 3u : 1u); // EXTRA_INFO_VER | (add ? EXTRA_INFO_NEW : 0)
    o += 20u;

    // 2. STA_REC_WTBL (tag=0x0d, WTBL_RESET_AND_SET)
    wrLe16(buf + o + 0, kTagStaRecWtbl);
    wrLe16(buf + o + 2, static_cast<uint16_t>(wtblLen));
    buf[o + 4] = kWcidBmc;
    buf[o + 5] = 1u; // WTBL_RESET_AND_SET
    wrLe16(buf + o + 6, add ? 3u : 0u);
    o += 12u;

    if (add) {
        // WTBL_GENERIC (tag=0x00, len=20)
        wrLe16(buf + o + 0, 0x0000u);
        wrLe16(buf + o + 2, 20u);
        memcpy(buf + o + 4, bssid, 6u);
        buf[o + 10] = kMuarBmc;
        o += 20u;

        // WTBL_RX (tag=0x01, len=12)
        wrLe16(buf + o + 0, 0x0001u);
        wrLe16(buf + o + 2, 12u);
        buf[o + 4] = 1u; // rca1
        buf[o + 5] = 1u; // rca2
        buf[o + 6] = 1u; // rv
        o += 12u;

        // WTBL_HDR_TRANS (tag=0x06, len=8)
        wrLe16(buf + o + 0, 0x0006u);
        wrLe16(buf + o + 2, 8u);
        buf[o + 4] = 1u; // to_ds
        buf[o + 5] = 0u; // from_ds
        buf[o + 6] = 1u; // no_rx_trans
        o += 8u;
    }
    return o;
}

struct RxdSecInfo {
    uint8_t  secMode = 0;      // MT_RXD1_NORMAL_SEC_MODE (bits 20:16)
    uint8_t  keyId = 0;        // MT_RXD1_NORMAL_KEY_ID (bits 22:21)
    uint8_t  amsduFmt = 0;     // MT_RXD4_NORMAL_PAYLOAD_FORMAT (0=normal, 3=first, 2=mid, 1=last)
    bool     cm = false;       // MT_RXD1_NORMAL_CM (cipher mismatch)
    bool     clm = false;      // MT_RXD1_NORMAL_CLM (cipher length mismatch)
    bool     icvErr = false;   // MT_RXD1_NORMAL_ICV_ERR
    bool     micErr = false;   // MT_RXD1_NORMAL_TKIP_MIC_ERR
    bool     secDone = false;  // MT_RXD1_NORMAL_SEC_DONE
    bool     hwDecrypted = false;
    bool     hasPn = false;
    uint64_t pn = 0;           // Little-endian 48-bit PN/TSC from RXD GROUP_1
};

// Decodes MT7922 CONNAC2 RXD security status and optional GROUP_1 48-bit PN.
inline RxdSecInfo parseRxdSec(const uint8_t* p, uint32_t n, size_t frameOff) {
    RxdSecInfo s{};
    if (!p || n < 24u || frameOff < 24u || frameOff > n) return s;

    const uint32_t rxd1 = rdLe32(p + 4u);
    const uint32_t rxd4 = rdLe32(p + 16u);
    s.secMode  = static_cast<uint8_t>((rxd1 >> 16) & 0x1fu);
    s.keyId    = static_cast<uint8_t>((rxd1 >> 21) & 0x03u);
    s.cm       = (rxd1 & (1u << 23)) != 0u;
    s.clm      = (rxd1 & (1u << 24)) != 0u;
    s.icvErr   = (rxd1 & (1u << 25)) != 0u;
    s.micErr   = (rxd1 & (1u << 26)) != 0u;
    s.secDone  = (rxd1 & (1u << 31)) != 0u;
    s.amsduFmt = static_cast<uint8_t>(rxd4 & 0x03u);

    // Aligns with mt7921_mac_fill_rx: hardware stripped IV & MIC when secMode is
    // non-zero (and not BIP), and CM/CLM/ICV/MIC errors are all clear.
    s.hwDecrypted = (s.secMode != kRxdSecNone &&
                     s.secMode != kRxdSecBipCmac128 &&
                     !s.cm && !s.clm && !s.icvErr && !s.micErr);

    // RXD GROUP_1 (bit 11): 16 bytes immediately after 24B base + optional 16B GROUP_4 (bit 14).
    // Bytes 0..5 store the 48-bit CCMP PN / TKIP TSC in little-endian order (verified via mt76_insert_ccmp_hdr).
    if (s.hwDecrypted && (rxd1 & (1u << 11))) {
        const size_t pos = 24u + 16u * ((rxd1 >> 14) & 1u);
        if (pos + 6u <= frameOff) {
            const uint8_t* d = p + pos;
            s.pn = static_cast<uint64_t>(d[0]) |
                   (static_cast<uint64_t>(d[1]) << 8) |
                   (static_cast<uint64_t>(d[2]) << 16) |
                   (static_cast<uint64_t>(d[3]) << 24) |
                   (static_cast<uint64_t>(d[4]) << 32) |
                   (static_cast<uint64_t>(d[5]) << 40);
            s.hasPn = true;
        }
    }
    return s;
}

// Host-side replay check for hardware-decrypted frames.
// Handles MT7922 hardware-split A-MSDU subframes (amsduFmt 2=MID / 1=LAST), which
// legitimately share the exact same CCMP PN as the FIRST subframe (amsduFmt 3).
inline bool acceptHwReplay(kwpa2_state& w, bool isMcast, uint8_t tid,
                           bool hasPn, uint64_t pn, uint8_t amsduFmt) {
    if (!hasPn || pn == 0u) return true;
    const bool continuation = (amsduFmt == 1u || amsduFmt == 2u); // LAST or MID A-MSDU subframe
    if (isMcast) {
        if (continuation) return pn == w.rx_pn_bcast;
        if (pn <= w.rx_pn_bcast) return false;
        w.rx_pn_bcast = pn;
        return true;
    }
    if (tid >= 16u) return false;
    if (continuation) return pn == w.rx_pn_ucast[tid];
    return kwpa2_unicast_replay_accept(&w, tid, pn) != 0;
}

// Tracks hardware crypto health and triggers clean software fallback if an AP triggers
// repeated hardware decryption failures without any valid hardware-decrypted frames.
struct RuntimeGuard {
    static constexpr uint32_t kUcastFailThreshold = 8u;
    static constexpr uint32_t kBmcFailThreshold   = 4u;
    bool     ptkActive = false;
    bool     gtkActive = false;
    bool     fellBack = false;
    uint32_t txEncryptOk = 0;
    uint32_t rxDecryptOk = 0;
    uint32_t consecutiveUcastErr = 0;
    uint32_t consecutiveBmcErr = 0;
    uint32_t totalErr = 0;

    enum class FallbackAction : uint8_t {
        None = 0,
        DisableGtkOnly,
        DisableAllToSw,
    };

    void reset() {
        ptkActive = false;
        gtkActive = false;
        fellBack = false;
        txEncryptOk = 0;
        rxDecryptOk = 0;
        consecutiveUcastErr = 0;
        consecutiveBmcErr = 0;
        totalErr = 0;
    }

    void onHwTxOk() { ++txEncryptOk; }

    void onHwRxOk(bool isMcast) {
        ++rxDecryptOk;
        if (isMcast) consecutiveBmcErr = 0;
        else         consecutiveUcastErr = 0;
    }

    FallbackAction onHwRxError(bool isBmc) {
        ++totalErr;
        if (isBmc) {
            if (!gtkActive) return FallbackAction::None;
            if (++consecutiveBmcErr >= kBmcFailThreshold) {
                gtkActive = false;
                return FallbackAction::DisableGtkOnly;
            }
            return FallbackAction::None;
        }
        if (!ptkActive) return FallbackAction::None;
        ++consecutiveUcastErr;
        if (consecutiveUcastErr >= kUcastFailThreshold && rxDecryptOk == 0u) {
            ptkActive = false;
            gtkActive = false;
            fellBack = true;
            return FallbackAction::DisableAllToSw;
        }
        return FallbackAction::None;
    }

    const char* modeString(bool wpa2Active) const {
        if (!wpa2Active) return "off";
        if (ptkActive && gtkActive) return "hw-ptk+gtk";
        if (ptkActive) return "hw-ptk";
        return fellBack ? "sw-fallback" : "sw";
    }
};

} // namespace airport_hwcrypto
