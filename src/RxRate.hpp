#pragma once
// MT7922 CONNAC2 P-RXV (RXD GROUP_3) physical-layer rate/BW/GI decoder,
// verified Broadcom D11AC chanspec encoder, and live PHY state tracker.
// Pure-integer tables (no floating point), freestanding for -mkernel & host tests.

#include <stddef.h>
#include <stdint.h>
#include "LinkTypes.hpp"
#include "NativeRate.hpp"

namespace airport_phy {

// Broadcom D11AC chanspec_t encoding (verified against Linux brcmu_d11.h):
//   bits [15:14]: Band (0x0000 = 2G, 0xc000 = 5G)
//   bits [13:11]: BW   (0x1000 = 20M, 0x1800 = 40M, 0x2000 = 80M, 0x2800 = 160M)
//   bits [10:8]:  Primary 20 MHz subband index (0..1 for 40M, 0..3 for 80M, 0..7 for 160M)
//   bits [7:0]:   Center channel number
inline uint16_t makeChSpec(uint8_t controlCh, uint8_t bw = 0u, uint8_t centerCh = 0u) {
    const uint16_t band = (controlCh >= 1u && controlCh <= 14u) ? 0x0000u : 0xc000u;
    const uint16_t fallback20 = static_cast<uint16_t>(band | 0x1000u | controlCh);
    if (controlCh == 0u || bw == 0u || centerCh == 0u) return fallback20;

    if (bw == 1u) {
        if (centerCh == controlCh + 2u) {
            return static_cast<uint16_t>(band | 0x1800u | 0x0000u | centerCh); // SB_L
        }
        if (controlCh >= 2u && centerCh == controlCh - 2u) {
            return static_cast<uint16_t>(band | 0x1800u | 0x0100u | centerCh); // SB_U
        }
        return fallback20;
    }
    if (bw == 2u && band == 0xc000u && centerCh >= 6u && controlCh + 6u >= centerCh) {
        const int diff = static_cast<int>(controlCh) - (static_cast<int>(centerCh) - 6);
        if (diff >= 0 && diff <= 12 && (diff % 4) == 0) {
            const uint16_t sb = static_cast<uint16_t>(diff / 4);
            return static_cast<uint16_t>(band | 0x2000u | (static_cast<unsigned>(sb) << 8) | centerCh);
        }
        return fallback20;
    }
    if (bw == 3u && band == 0xc000u && centerCh >= 14u && controlCh + 14u >= centerCh) {
        const int diff = static_cast<int>(controlCh) - (static_cast<int>(centerCh) - 14);
        if (diff >= 0 && diff <= 28 && (diff % 4) == 0) {
            const uint16_t sb = static_cast<uint16_t>(diff / 4);
            return static_cast<uint16_t>(band | 0x2800u | (static_cast<unsigned>(sb) << 8) | centerCh);
        }
        return fallback20;
    }
    return fallback20;
}

inline uint16_t bwToMhz(uint8_t bw) {
    return (bw == 3u) ? 160u : (bw == 2u ? 80u : (bw == 1u ? 40u : 20u));
}

inline uint16_t appleChFlagsFor(uint8_t ch, uint8_t bw, uint8_t sco) {
    uint16_t f = (ch <= 14u) ? 0x0088u : 0x0090u; // ACTIVE | (2GHZ or 5GHZ)
    if (ch > 14u && bw == 3u)      f |= 0x0800u;  // 160 MHz
    else if (ch > 14u && bw == 2u) f |= 0x0400u;  // 80 MHz
    else if (bw == 1u) {
        f |= 0x0004u;                             // 40 MHz
        if (sco == 1u) f |= 0x0200u;              // EXT_ABV
    } else {
        f |= 0x0002u;                             // 20 MHz
    }
    return f;
}

// MT76 PHY types in MT_PRXV_TX_MODE (bits 27:24 of P-RXV v0)
static constexpr uint8_t kMtPhyCck     = 0u;
static constexpr uint8_t kMtPhyOfdm    = 1u;
static constexpr uint8_t kMtPhyHt      = 2u;
static constexpr uint8_t kMtPhyHtGf    = 3u;
static constexpr uint8_t kMtPhyVht     = 4u;
static constexpr uint8_t kMtPhyHeSu    = 8u;
static constexpr uint8_t kMtPhyHeExtSu = 9u;
static constexpr uint8_t kMtPhyHeTb    = 10u;
static constexpr uint8_t kMtPhyHeMu    = 11u;

struct PrxvRate {
    bool     valid = false;
    uint8_t  phyMode = kRZ616PhyLegacy; // kRZ616PhyLegacy/HT/VHT/HE
    uint8_t  bw = 0;                    // 0=20, 1=40, 2=80, 3=160 MHz
    uint8_t  nss = 1;                   // 1 or 2
    uint8_t  mcs = 0;                   // 0..15 (HT), 0..9 (VHT), 0..11 (HE)
    uint16_t giNs = 0;                  // 400 / 800 / 1600 / 3200 ns (0 = legacy/unknown)
    uint32_t mbps = 0;                  // Rounded physical rate in Mbps
    bool     dcm = false;
};

static inline uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

// IEEE 802.11n HT 1SS Mbps table (MCS 0..7) x BW (20/40) x GI (800/400 ns), rounded to Mbps.
inline uint32_t htMbps(uint8_t mcs, uint8_t bw, bool sgi) {
    static const uint16_t k20L[8] = {  7, 13, 20, 26, 39, 52,  59,  65 };
    static const uint16_t k20S[8] = {  7, 14, 22, 29, 43, 58,  65,  72 };
    static const uint16_t k40L[8] = { 14, 27, 41, 54, 81, 108, 122, 135 };
    static const uint16_t k40S[8] = { 15, 30, 45, 60, 90, 120, 135, 150 };
    if (mcs > 15u || bw > 1u) return 0u;
    const uint32_t nss = (mcs >= 8u) ? 2u : 1u;
    const uint8_t idx = static_cast<uint8_t>(mcs & 7u);
    const uint16_t base = (bw == 1u) ? (sgi ? k40S[idx] : k40L[idx])
                                     : (sgi ? k20S[idx] : k20L[idx]);
    return static_cast<uint32_t>(base) * nss;
}

// IEEE 802.11ac VHT 1SS Mbps * 10 (tenths of Mbps) for exact 1SS/2SS rounding.
// Keep k20L/k20S at 9 elements (MCS 0..8) with explicit MCS9 guard so clang never
// places trailing-zero uint16_t tables into (__TEXT,__ustring).
inline uint32_t vhtMbps(uint8_t mcs, uint8_t nss, uint8_t bw, bool sgi) {
    static const uint16_t k20L[9]   = {  65,  130,  195,  260,  390,  520,  585,  650,  780 };
    static const uint16_t k20S[9]   = {  72,  144,  217,  289,  433,  578,  650,  722,  867 };
    static const uint16_t k40L[10]  = { 135,  270,  405,  540,  810, 1080, 1215, 1350, 1620, 1800 };
    static const uint16_t k40S[10]  = { 150,  300,  450,  600,  900, 1200, 1350, 1500, 1800, 2000 };
    static const uint16_t k80L[10]  = { 293,  585,  878, 1170, 1755, 2340, 2633, 2925, 3510, 3900 };
    static const uint16_t k80S[10]  = { 325,  650,  975, 1300, 1950, 2600, 2925, 3250, 3900, 4333 };
    static const uint16_t k160L[10] = { 585, 1170, 1755, 2340, 3510, 4680, 5265, 5850, 7020, 7800 };
    static const uint16_t k160S[10] = { 650, 1300, 1950, 2600, 3900, 5200, 5850, 6500, 7800, 8667 };
    if (mcs > 9u || nss == 0u || nss > 2u || bw > 3u) return 0u;
    if (bw == 0u && mcs == 9u) return 0u;
    const uint16_t* t = (bw == 0u) ? (sgi ? k20S : k20L)
                      : (bw == 1u) ? (sgi ? k40S : k40L)
                      : (bw == 2u) ? (sgi ? k80S : k80L)
                                   : (sgi ? k160S : k160L);
    const uint32_t tenth = static_cast<uint32_t>(t[mcs]) * nss;
    if (tenth == 0u) return 0u;
    return (tenth + 5u) / 10u;
}

// IEEE 802.11ax HE 1SS Mbps * 10 (tenths of Mbps) at GI 0.8us / 1.6us / 3.2us.
// Formula per 802.11ax: 1SS_rate_0.8us = Nsd * Ndbps_ratio / 13.6us;
// GI=1.6us scales by 13.6/14.4 = 17/18; GI=3.2us scales by 13.6/16.0 = 17/20.
inline uint32_t heMbps(uint8_t mcs, uint8_t nss, uint8_t bw, uint8_t giCode, bool dcm) {
    static const uint16_t k20[12]  = {  86,  172,  258,  344,  516,  688,  774,  860, 1032, 1147, 1290,  1434 };
    static const uint16_t k40[12]  = { 172,  344,  516,  688, 1032, 1376, 1549, 1721, 2065, 2294, 2581,  2868 };
    static const uint16_t k80[12]  = { 360,  721, 1081, 1441, 2162, 2882, 3243, 3603, 4324, 4804, 5404,  6005 };
    static const uint16_t k160[12] = { 721, 1441, 2162, 2882, 4324, 5765, 6485, 7206, 8647, 9608, 10809, 12010 };
    if (mcs > 11u || nss == 0u || nss > 2u || bw > 3u || giCode > 2u) return 0u;
    const uint16_t* t = (bw == 0u) ? k20 : (bw == 1u ? k40 : (bw == 2u ? k80 : k160));
    uint32_t tenth = static_cast<uint32_t>(t[mcs]) * nss;
    if (giCode == 1u)      tenth = (tenth * 17u + 9u) / 18u; // 1.6 us GI
    else if (giCode == 2u) tenth = (tenth * 17u + 10u) / 20u; // 3.2 us GI
    if (dcm) tenth = (tenth + 1u) / 2u;
    return (tenth + 5u) / 10u;
}

inline uint32_t ofdmCodeToMbps(uint8_t code) {
    switch (code & 0x0fu) {
    case 0x0bu: return 6u;
    case 0x0fu: return 9u;
    case 0x0au: return 12u;
    case 0x0eu: return 18u;
    case 0x09u: return 24u;
    case 0x0du: return 36u;
    case 0x08u: return 48u;
    case 0x0cu: return 54u;
    default:    return 0u;
    }
}

inline uint32_t cckCodeToMbps(uint8_t code) {
    switch (code & 0x03u) {
    case 0u: return 1u;
    case 1u: return 2u;
    case 2u: return 6u; // 5.5 Mbps rounded
    case 3u: return 11u;
    default: return 0u;
    }
}

// Parses MT7922 CONNAC2 RXD GROUP_3 (P-RXV) rate vector.
// Matches Linux mt76_connac2_mac_fill_rx_rate() for non-MT7915 CONNAC2 devices.
inline PrxvRate parsePrxvRate(const uint8_t* p, uint32_t n, size_t frameOff) {
    PrxvRate r{};
    if (!p || frameOff < 24u || frameOff > n) return r;
    const uint32_t rxd1 = rdLe32(p + 4u);
    if (!(rxd1 & (1u << 13))) return r; // MT_RXD1_NORMAL_GROUP_3 absent

    const size_t pos = 24u +
                       16u * ((rxd1 >> 14) & 1u) + // GROUP_4
                       16u * ((rxd1 >> 11) & 1u) + // GROUP_1
                       8u  * ((rxd1 >> 12) & 1u);  // GROUP_2
    if (pos + 8u > frameOff) return r;

    const uint32_t v0 = rdLe32(p + pos);
    const uint8_t idx  = static_cast<uint8_t>(v0 & 0x7fu);
    uint8_t nss        = static_cast<uint8_t>(((v0 >> 7) & 0x07u) + 1u);
    const uint8_t bw   = static_cast<uint8_t>((v0 >> 12) & 0x07u);
    const uint8_t gi   = static_cast<uint8_t>((v0 >> 15) & 0x03u);
    const uint8_t stbc = static_cast<uint8_t>((v0 >> 22) & 0x03u);
    const uint8_t mode = static_cast<uint8_t>((v0 >> 24) & 0x0fu);

    if (stbc && nss > 1u) nss >>= 1u;
    if (nss == 0u || nss > 2u || bw > 3u) return r;

    switch (mode) {
    case kMtPhyCck: {
        const uint32_t mbps = cckCodeToMbps(idx);
        if (!mbps) return r;
        r.valid = true;
        r.phyMode = kRZ616PhyLegacy;
        r.bw = 0u;
        r.nss = 1u;
        r.mcs = 0u;
        r.giNs = 0u;
        r.mbps = mbps;
        return r;
    }
    case kMtPhyOfdm: {
        const uint32_t mbps = ofdmCodeToMbps(idx);
        if (!mbps) return r;
        r.valid = true;
        r.phyMode = kRZ616PhyLegacy;
        r.bw = 0u;
        r.nss = 1u;
        r.mcs = 0u;
        r.giNs = 0u;
        r.mbps = mbps;
        return r;
    }
    case kMtPhyHt:
    case kMtPhyHtGf: {
        if (idx > 15u || bw > 1u) return r;
        const bool sgi = (gi != 0u);
        const uint32_t mbps = htMbps(idx, bw, sgi);
        if (!mbps) return r;
        r.valid = true;
        r.phyMode = kRZ616PhyHT;
        r.bw = bw;
        r.nss = (idx >= 8u) ? 2u : 1u;
        r.mcs = idx;
        r.giNs = sgi ? 400u : 800u;
        r.mbps = mbps;
        return r;
    }
    case kMtPhyVht: {
        if (idx > 9u) return r;
        const bool sgi = (gi != 0u);
        const uint32_t mbps = vhtMbps(idx, nss, bw, sgi);
        if (!mbps) return r;
        r.valid = true;
        r.phyMode = kRZ616PhyVHT;
        r.bw = bw;
        r.nss = nss;
        r.mcs = idx;
        r.giNs = sgi ? 400u : 800u;
        r.mbps = mbps;
        return r;
    }
    case kMtPhyHeSu:
    case kMtPhyHeExtSu:
    case kMtPhyHeTb:
    case kMtPhyHeMu: {
        const uint8_t mcs = static_cast<uint8_t>(idx & 0x0fu);
        const bool dcm = (idx & (1u << 4)) != 0u;
        if (mcs > 11u || gi > 2u) return r;
        const uint32_t mbps = heMbps(mcs, nss, bw, gi, dcm);
        if (!mbps) return r;
        r.valid = true;
        r.phyMode = kRZ616PhyHE;
        r.bw = bw;
        r.nss = nss;
        r.mcs = mcs;
        r.giNs = (gi == 0u) ? 800u : (gi == 1u ? 1600u : 3200u);
        r.mbps = mbps;
        r.dcm = dcm;
        return r;
    }
    default:
        return r;
    }
}

struct LivePhySnapshot {
    bool     fromPrxv = false;
    uint8_t  phyMode = kRZ616PhyLegacy;
    uint8_t  bw = 0;        // 0=20, 1=40, 2=80, 3=160 MHz
    uint8_t  nss = 1;
    uint8_t  mcs = 0;
    uint16_t giNs = 0;      // 0 = unknown/unmeasured (Assoc baseline)
    uint32_t rateMbps = 0;
    uint16_t chSpec = 0;
    uint16_t chFlags = 0;
};

// Tracks live PHY state: initializes from negotiated association PhyProfile
// (with giNs=0 so unmeasured GI is never guessed), then updates from real
// unicast AP data frame P-RXV observations.
class LivePhyTracker {
public:
    void reset(uint8_t ch, const PhyProfile& phy, uint32_t assocRateMbps) {
        ch_ = ch;
        sco_ = phy.sco;
        assocBw_ = phy.bw;
        assocCenterCh_ = phy.centerCh ? phy.centerCh : ch;
        cur_ = {};
        cur_.fromPrxv = false;
        cur_.phyMode = phy.he ? kRZ616PhyHE :
                       phy.vht ? kRZ616PhyVHT :
                       phy.ht ? kRZ616PhyHT : kRZ616PhyLegacy;
        cur_.bw = phy.bw;
        cur_.nss = phy.he ? phy.heNss :
                   phy.vht ? phy.vhtNss :
                   phy.ht ? phy.htNss : 1u;
        cur_.mcs = phy.he ? phy.heMaxMcs :
                   phy.vht ? phy.vhtMaxMcs :
                   phy.ht ? static_cast<uint8_t>(cur_.nss > 1u ? 15u : 7u) : 0u;
        cur_.giNs = 0u; // Never fabricate GI before receiving real P-RXV
        cur_.rateMbps = assocRateMbps;
        cur_.chSpec = makeChSpec(ch_, assocBw_, assocCenterCh_);
        cur_.chFlags = appleChFlagsFor(ch_, assocBw_, sco_);
        prxvSamples_ = 0u;
        pendingLowCount_ = 0u;
        recentCount_ = 0u;
        recentIdx_ = 0u;
    }

    void clear() {
        ch_ = 0u;
        sco_ = 0u;
        assocBw_ = 0u;
        assocCenterCh_ = 0u;
        cur_ = {};
        prxvSamples_ = 0u;
        pendingLowCount_ = 0u;
        recentCount_ = 0u;
        recentIdx_ = 0u;
    }

    // Feed a P-RXV decoded from a unicast data frame sent by the associated AP.
    void observeUnicastData(const PrxvRate& sample) {
        if (!sample.valid || ch_ == 0u) return;
        ++prxvSamples_;
        // Ignore single occasional legacy control/keepalive data frame drops once we
        // have established HT/VHT/HE traffic; accept step-down after 3 consecutive frames.
        bool steppedDownToLegacy = false;
        if (cur_.fromPrxv && cur_.phyMode != kRZ616PhyLegacy &&
            sample.phyMode == kRZ616PhyLegacy) {
            if (++pendingLowCount_ < 3u) return;
            steppedDownToLegacy = true;
        } else {
            pendingLowCount_ = 0u;
        }
        if (steppedDownToLegacy) {
            recentCount_ = 0u;
            recentIdx_ = 0u;
        }
        recentRates_[recentIdx_] = sample.mbps;
        recentIdx_ = static_cast<uint8_t>((recentIdx_ + 1u) % kRateWindow);
        if (recentCount_ < kRateWindow) ++recentCount_;
        uint32_t sorted[kRateWindow];
        for (uint8_t i = 0; i < recentCount_; ++i) sorted[i] = recentRates_[i];
        for (uint8_t i = 1; i < recentCount_; ++i) {
            const uint32_t v = sorted[i];
            uint8_t j = i;
            while (j > 0u && sorted[j - 1u] > v) {
                sorted[j] = sorted[j - 1u];
                --j;
            }
            sorted[j] = v;
        }
        cur_.fromPrxv = true;
        cur_.phyMode = sample.phyMode;
        cur_.bw = (sample.bw <= assocBw_) ? sample.bw : assocBw_;
        cur_.nss = sample.nss;
        cur_.mcs = sample.mcs;
        cur_.giNs = sample.giNs;
        cur_.rateMbps = sorted[recentCount_ / 2u];
        // Keep chSpec/chFlags aligned to the negotiated channel width of the BSS.
        cur_.chSpec = makeChSpec(ch_, assocBw_, assocCenterCh_);
        cur_.chFlags = appleChFlagsFor(ch_, assocBw_, sco_);
    }

    const LivePhySnapshot& snapshot() const { return cur_; }
    uint32_t sampleCount() const { return prxvSamples_; }

    static const char* modeName(uint8_t mode) {
        switch (mode) {
        case kRZ616PhyHE:  return "he";
        case kRZ616PhyVHT: return "vht";
        case kRZ616PhyHT:  return "ht";
        default:           return "legacy";
        }
    }

private:
    static constexpr uint8_t kRateWindow = 5u;
    uint8_t         ch_ = 0;
    uint8_t         sco_ = 0;
    uint8_t         assocBw_ = 0;
    uint8_t         assocCenterCh_ = 0;
    LivePhySnapshot cur_{};
    uint32_t        prxvSamples_ = 0;
    uint32_t        pendingLowCount_ = 0;
    uint32_t        recentRates_[kRateWindow] = {};
    uint8_t         recentCount_ = 0;
    uint8_t         recentIdx_ = 0;
};

} // namespace airport_phy
