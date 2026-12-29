// Comprehensive host unit & integration test for MT7922 CONNAC2 hardware WPA2
// offload (HwCrypto.hpp), RzRings TXD3_PROTECT_FRAME fail-closed behavior,
// P-RXV rate/GI/chanspec decoding (RxRate.hpp), and Mt7922Core online TX/RX
// hardware + automatic software fallback paths.
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <vector>

#include "HwCrypto.hpp"
#include "RxRate.hpp"
#include "OnlineScan.hpp"
#include "TxBackpressure.hpp"
#include "hardware/RzRings.hpp"

namespace {

static uint16_t rdLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
static uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
static void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

// ---- 1. STA_REC_KEY_V2 & BMC STA_REC wire layout verification ----
static void testKeyUpdateLayouts() {
    uint8_t buf[128] = {};
    uint8_t ptk[16];
    for (int i = 0; i < 16; ++i) ptk[i] = static_cast<uint8_t>(0x10 + i);

    // Unicast CCMP PTK on WCID=1
    size_t n = airport_hwcrypto::buildKeyUpdate(
        buf, sizeof(buf), airport_hwcrypto::kWcidAp, false, true,
        airport_hwcrypto::kCipherAesCcmp, 0u, ptk, 16u);
    assert(n == 88u);
    assert(buf[0] == 0u);  // bss_idx
    assert(buf[1] == 1u);  // wlan_idx_lo
    assert(rdLe16(buf + 2) == 1u); // tlv_num
    assert(buf[4] == 1u);  // is_tlv_append
    assert(buf[5] == 0u);  // muar_idx (AP)
    assert(rdLe16(buf + 8) == 0x0011u); // STA_REC_KEY_V2
    assert(rdLe16(buf + 10) == 44u);    // 8 + 36
    assert(buf[12] == 0u); // SET_KEY = 0
    assert(buf[13] == 1u); // n_cipher = 1
    assert(buf[16] == 5u); // MCU_CIPHER_AES_CCMP
    assert(buf[17] == 36u);
    assert(buf[18] == 0u); // key_id = 0
    assert(buf[19] == 16u);
    assert(memcmp(buf + 20, ptk, 16u) == 0);
    for (size_t i = 36; i < 88; ++i) assert(buf[i] == 0u);

    // Multicast TKIP GTK on WCID=19 (verifies MIC TX/RX swap)
    uint8_t tkip[32];
    for (int i = 0; i < 32; ++i) tkip[i] = static_cast<uint8_t>(0xa0 + i);
    n = airport_hwcrypto::buildKeyUpdate(
        buf, sizeof(buf), airport_hwcrypto::kWcidBmc, true, true,
        airport_hwcrypto::kCipherTkip, 2u, tkip, 32u);
    assert(n == 88u);
    assert(buf[1] == 19u);
    assert(buf[5] == 0x0eu); // BMC muar_idx
    assert(buf[12] == 0u);   // SET_KEY
    assert(buf[16] == 4u);   // MCU_CIPHER_TKIP
    assert(buf[18] == 2u);   // key_id = 2
    assert(buf[19] == 32u);
    assert(memcmp(buf + 20, tkip, 16u) == 0);
    assert(memcmp(buf + 20 + 16, tkip + 24, 8u) == 0); // swapped!
    assert(memcmp(buf + 20 + 24, tkip + 16, 8u) == 0); // swapped!

    // DISABLE_KEY
    n = airport_hwcrypto::buildKeyUpdate(
        buf, sizeof(buf), airport_hwcrypto::kWcidAp, false, false, 0, 0, nullptr, 0);
    assert(n == 88u);
    assert(rdLe16(buf + 8) == 0x0011u);
    assert(rdLe16(buf + 10) == 8u);
    assert(buf[12] == 1u); // DISABLE_KEY = 1
    assert(buf[13] == 0u); // n_cipher = 0
    for (size_t i = 16; i < 88; ++i) assert(buf[i] == 0u);

    // Invalid inputs rejected
    assert(airport_hwcrypto::buildKeyUpdate(buf, 87, 1, false, true, 5, 0, ptk, 16) == 0u);
    assert(airport_hwcrypto::buildKeyUpdate(buf, sizeof(buf), 0, false, true, 5, 0, ptk, 16) == 0u);
    assert(airport_hwcrypto::buildKeyUpdate(buf, sizeof(buf), 20, false, true, 5, 0, ptk, 16) == 0u);
    assert(airport_hwcrypto::buildKeyUpdate(buf, sizeof(buf), 1, false, true, 5, 4, ptk, 16) == 0u);
    assert(airport_hwcrypto::buildKeyUpdate(buf, sizeof(buf), 1, false, true, 5, 0, ptk, 32) == 0u);
    assert(airport_hwcrypto::buildKeyUpdate(buf, sizeof(buf), 1, false, true, 4, 1, tkip, 16) == 0u);

    // BMC STA_REC_UPDATE add & remove
    const uint8_t bssid[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    n = airport_hwcrypto::buildBmcStaRecUpdate(buf, sizeof(buf), bssid, 7u, true);
    assert(n == 8u + 20u + 12u + 20u + 12u + 8u);
    assert(buf[1] == 19u && buf[5] == 0x0eu && rdLe16(buf + 2) == 2u);
    assert(rdLe32(buf + 12) == 0x00010020u); // CONNECTION_INFRA_BC
    assert(buf[16] == 2u); // PORT_SECURE
    assert(rdLe16(buf + 18) == 7u);
    assert(memcmp(buf + 20, bssid, 6u) == 0);
    assert(rdLe16(buf + 28) == 0x000du); // STA_REC_WTBL
    assert(buf[32] == 19u && buf[33] == 1u && rdLe16(buf + 34) == 3u);

    n = airport_hwcrypto::buildBmcStaRecUpdate(buf, sizeof(buf), bssid, 0u, false);
    assert(n == 8u + 20u + 12u);
    assert(buf[16] == 0u && rdLe16(buf + 34) == 0u);
}

// ---- 2. RXD security parsing, PN byte order, A-MSDU replay & RuntimeGuard ----
static void testRxdSecAndReplay() {
    // Build synthetic RXD with GROUP_4 (16B) + GROUP_1 (16B) + 24B frame
    uint8_t pkt[24 + 16 + 16 + 32] = {};
    // rxd1: GROUP_4(14) | GROUP_1(11) | SEC_MODE=4 (AES_CCMP) | KEY_ID=1 | SEC_DONE(31)
    uint32_t rxd1 = (1u << 14) | (1u << 11) | (4u << 16) | (1u << 21) | (1u << 31) | 1u;
    wrLe32(pkt + 4, rxd1);
    wrLe32(pkt + 16, 3u); // MT_RXD4_FIRST_AMSDU_FRAME
    // GROUP_1 starts at 24 + 16 = 40; little-endian PN = 0x010203040506ULL
    pkt[40] = 0x06; pkt[41] = 0x05; pkt[42] = 0x04;
    pkt[43] = 0x03; pkt[44] = 0x02; pkt[45] = 0x01;

    auto sec = airport_hwcrypto::parseRxdSec(pkt, sizeof(pkt), 56u);
    assert(sec.hwDecrypted);
    assert(sec.secMode == 4u && sec.keyId == 1u && sec.amsduFmt == 3u);
    assert(sec.hasPn && sec.pn == 0x010203040506ULL);

    // CM=1 must NOT claim hwDecrypted
    wrLe32(pkt + 4, rxd1 | (1u << 23));
    assert(!airport_hwcrypto::parseRxdSec(pkt, sizeof(pkt), 56u).hwDecrypted);
    // CLM=1, ICV_ERR=1, MIC_ERR=1, BIP=6, SEC_MODE=0 must NOT claim hwDecrypted
    wrLe32(pkt + 4, rxd1 | (1u << 24));
    assert(!airport_hwcrypto::parseRxdSec(pkt, sizeof(pkt), 56u).hwDecrypted);
    wrLe32(pkt + 4, rxd1 | (1u << 25));
    assert(!airport_hwcrypto::parseRxdSec(pkt, sizeof(pkt), 56u).hwDecrypted);
    wrLe32(pkt + 4, rxd1 | (1u << 26));
    assert(!airport_hwcrypto::parseRxdSec(pkt, sizeof(pkt), 56u).hwDecrypted);
    wrLe32(pkt + 4, (rxd1 & ~(0x1fu << 16)) | (6u << 16));
    assert(!airport_hwcrypto::parseRxdSec(pkt, sizeof(pkt), 56u).hwDecrypted);
    wrLe32(pkt + 4, rxd1 & ~(0x1fu << 16));
    assert(!airport_hwcrypto::parseRxdSec(pkt, sizeof(pkt), 56u).hwDecrypted);

    // Replay acceptance including split A-MSDU subframes
    kwpa2_state w{};
    assert(airport_hwcrypto::acceptHwReplay(w, false, 0, true, 100u, 3u)); // FIRST A-MSDU
    assert(airport_hwcrypto::acceptHwReplay(w, false, 0, true, 100u, 2u)); // MID same PN allowed
    assert(airport_hwcrypto::acceptHwReplay(w, false, 0, true, 100u, 1u)); // LAST same PN allowed
    assert(!airport_hwcrypto::acceptHwReplay(w, false, 0, true, 99u, 1u)); // older PN rejected
    assert(!airport_hwcrypto::acceptHwReplay(w, false, 0, true, 100u, 0u)); // normal replay rejected
    assert(airport_hwcrypto::acceptHwReplay(w, false, 0, true, 101u, 0u)); // next PN accepted
    assert(airport_hwcrypto::acceptHwReplay(w, true, 0, true, 50u, 0u));   // mcast PN=50
    assert(!airport_hwcrypto::acceptHwReplay(w, true, 0, true, 50u, 0u));  // mcast replay rejected
    assert(airport_hwcrypto::acceptHwReplay(w, true, 0, true, 51u, 0u));   // mcast PN=51

    // RuntimeGuard: BMC error only disables GTK; unicast errors trigger full fallback only if rxDecryptOk==0
    airport_hwcrypto::RuntimeGuard g{};
    g.ptkActive = true; g.gtkActive = true;
    assert(strcmp(g.modeString(true), "hw-ptk+gtk") == 0);
    for (int i = 0; i < 3; ++i) assert(g.onHwRxError(true) == airport_hwcrypto::RuntimeGuard::FallbackAction::None);
    assert(g.onHwRxError(true) == airport_hwcrypto::RuntimeGuard::FallbackAction::DisableGtkOnly);
    assert(g.ptkActive && !g.gtkActive);
    assert(strcmp(g.modeString(true), "hw-ptk") == 0);

    for (int i = 0; i < 7; ++i) assert(g.onHwRxError(false) == airport_hwcrypto::RuntimeGuard::FallbackAction::None);
    assert(g.onHwRxError(false) == airport_hwcrypto::RuntimeGuard::FallbackAction::DisableAllToSw);
    assert(!g.ptkActive && g.fellBack);
    assert(strcmp(g.modeString(true), "sw-fallback") == 0);

    // Once healthy RX succeeds, occasional errors do not tear down HW crypto
    g.reset();
    g.ptkActive = true;
    g.onHwRxOk(false);
    for (int i = 0; i < 20; ++i) assert(g.onHwRxError(false) == airport_hwcrypto::RuntimeGuard::FallbackAction::None);
    assert(g.ptkActive && !g.fellBack);
}

// ---- 3. Broadcom D11AC chanspec & MT7922 P-RXV rate decoder tests ----
static void testChSpecAndPrxv() {
    // 20 MHz exact compatibility with legacy makeChSpec
    assert(airport_phy::makeChSpec(6u, 0u, 6u) == 0x1006u);
    assert(airport_phy::makeChSpec(36u, 0u, 36u) == 0xd024u);
    // 40 MHz 2.4G & 5G (lower & upper)
    assert(airport_phy::makeChSpec(6u, 1u, 8u) == 0x1808u);
    assert(airport_phy::makeChSpec(6u, 1u, 4u) == 0x1904u);
    assert(airport_phy::makeChSpec(36u, 1u, 38u) == 0xd826u);
    assert(airport_phy::makeChSpec(40u, 1u, 38u) == 0xd926u);
    // 80 MHz 5G (ch 36/40/44/48 -> center 42)
    assert(airport_phy::makeChSpec(36u, 2u, 42u) == 0xe02au);
    assert(airport_phy::makeChSpec(40u, 2u, 42u) == 0xe12au);
    assert(airport_phy::makeChSpec(44u, 2u, 42u) == 0xe22au);
    assert(airport_phy::makeChSpec(48u, 2u, 42u) == 0xe32au);
    // 160 MHz 5G (ch 36/64 -> center 50)
    assert(airport_phy::makeChSpec(36u, 3u, 50u) == 0xe832u);
    assert(airport_phy::makeChSpec(64u, 3u, 50u) == 0xef32u);
    // Invalid geometry safely falls back to 20 MHz
    assert(airport_phy::makeChSpec(36u, 2u, 155u) == 0xd024u);
    assert(airport_phy::makeChSpec(6u, 2u, 42u) == 0x1006u);

    auto makePrxv = [](uint8_t mode, uint8_t rateIdx, uint8_t nstsMinus1,
                       uint8_t bw, uint8_t gi, uint8_t stbc) {
        std::vector<uint8_t> buf(24 + 8 + 24, 0);
        wrLe32(buf.data() + 4, (1u << 13)); // GROUP_3 only
        const uint32_t v0 = (rateIdx & 0x7fu) |
                            ((static_cast<uint32_t>(nstsMinus1) & 0x7u) << 7) |
                            ((static_cast<uint32_t>(bw) & 0x7u) << 12) |
                            ((static_cast<uint32_t>(gi) & 0x3u) << 15) |
                            ((static_cast<uint32_t>(stbc) & 0x3u) << 22) |
                            ((static_cast<uint32_t>(mode) & 0xfu) << 24);
        wrLe32(buf.data() + 24, v0);
        return buf;
    };

    // HE SU 80 MHz 2SS MCS11 GI=0.8us -> 1201 Mbps
    {
        auto b = makePrxv(airport_phy::kMtPhyHeSu, 11u, 1u, 2u, 0u, 0u);
        auto r = airport_phy::parsePrxvRate(b.data(), static_cast<uint32_t>(b.size()), 32u);
        assert(r.valid && r.phyMode == kRZ616PhyHE && r.bw == 2u && r.nss == 2u &&
               r.mcs == 11u && r.giNs == 800u && r.mbps == 1201u);
    }
    // HE SU 160 MHz 2SS MCS11 GI=0.8us -> 2402 Mbps
    {
        auto b = makePrxv(airport_phy::kMtPhyHeSu, 11u, 1u, 3u, 0u, 0u);
        auto r = airport_phy::parsePrxvRate(b.data(), static_cast<uint32_t>(b.size()), 32u);
        assert(r.valid && r.mbps == 2402u && r.giNs == 800u);
    }
    // HE SU 80 MHz 2SS MCS9 GI=1.6us -> 907 Mbps; GI=3.2us -> 817 Mbps
    {
        auto b1 = makePrxv(airport_phy::kMtPhyHeSu, 9u, 1u, 2u, 1u, 0u);
        auto r1 = airport_phy::parsePrxvRate(b1.data(), static_cast<uint32_t>(b1.size()), 32u);
        assert(r1.valid && r1.giNs == 1600u && r1.mbps == 907u);
        auto b2 = makePrxv(airport_phy::kMtPhyHeSu, 9u, 1u, 2u, 2u, 0u);
        auto r2 = airport_phy::parsePrxvRate(b2.data(), static_cast<uint32_t>(b2.size()), 32u);
        assert(r2.valid && r2.giNs == 3200u && r2.mbps == 817u);
    }
    // HE SU 20 MHz 1SS MCS0 GI=0.8us with DCM -> 4 Mbps (8.6 / 2 = 4.3 -> 4)
    {
        auto b = makePrxv(airport_phy::kMtPhyHeSu, 0u | (1u << 4), 0u, 0u, 0u, 0u);
        auto r = airport_phy::parsePrxvRate(b.data(), static_cast<uint32_t>(b.size()), 32u);
        assert(r.valid && r.dcm && r.mbps == 4u);
    }
    // VHT 80 MHz 2SS MCS9 SGI -> 867 Mbps; STBC NSTS=2 -> NSS=1 -> 433 Mbps
    {
        auto b = makePrxv(airport_phy::kMtPhyVht, 9u, 1u, 2u, 1u, 0u);
        auto r = airport_phy::parsePrxvRate(b.data(), static_cast<uint32_t>(b.size()), 32u);
        assert(r.valid && r.phyMode == kRZ616PhyVHT && r.nss == 2u && r.giNs == 400u && r.mbps == 867u);
        auto bs = makePrxv(airport_phy::kMtPhyVht, 9u, 1u, 2u, 1u, 1u);
        auto rs = airport_phy::parsePrxvRate(bs.data(), static_cast<uint32_t>(bs.size()), 32u);
        assert(rs.valid && rs.nss == 1u && rs.mbps == 433u);
    }
    // HT 40 MHz MCS15 SGI -> 300 Mbps; OFDM 54 Mbps (0x0c) -> 54 Mbps
    {
        auto b = makePrxv(airport_phy::kMtPhyHt, 15u, 1u, 1u, 1u, 0u);
        auto r = airport_phy::parsePrxvRate(b.data(), static_cast<uint32_t>(b.size()), 32u);
        assert(r.valid && r.phyMode == kRZ616PhyHT && r.nss == 2u && r.giNs == 400u && r.mbps == 300u);
        auto bo = makePrxv(airport_phy::kMtPhyOfdm, 0x0cu, 0u, 0u, 0u, 0u);
        auto ro = airport_phy::parsePrxvRate(bo.data(), static_cast<uint32_t>(bo.size()), 32u);
        assert(ro.valid && ro.phyMode == kRZ616PhyLegacy && ro.giNs == 0u && ro.mbps == 54u);
    }

    // LivePhyTracker: Assoc baseline has giNs=0, P-RXV updates rate/GI, single legacy frame is debounced
    PhyProfile phy{};
    phy.ht = true; phy.vht = true; phy.he = true;
    phy.bw = 2u; phy.controlCh = 36u; phy.centerCh = 42u;
    phy.heNss = 2u; phy.heMaxMcs = 11u;
    airport_phy::LivePhyTracker tr{};
    tr.reset(36u, phy, 1201u);
    assert(!tr.snapshot().fromPrxv && tr.snapshot().giNs == 0u && tr.snapshot().rateMbps == 1201u);
    assert(tr.snapshot().chSpec == 0xe02au);

    auto bHe = makePrxv(airport_phy::kMtPhyHeSu, 9u, 1u, 2u, 1u, 0u);
    tr.observeUnicastData(airport_phy::parsePrxvRate(bHe.data(), static_cast<uint32_t>(bHe.size()), 32u));
    assert(tr.snapshot().fromPrxv && tr.snapshot().rateMbps == 907u && tr.snapshot().giNs == 1600u);

    // 5-sample median smoothing suppresses a single low-MCS HE dip without masking sustained changes
    auto bHeHi = makePrxv(airport_phy::kMtPhyHeSu, 11u, 1u, 2u, 0u, 0u); // 1201 Mbps
    auto bHeDip = makePrxv(airport_phy::kMtPhyHeSu, 2u, 1u, 2u, 0u, 0u); // 216 Mbps
    const auto rHi = airport_phy::parsePrxvRate(bHeHi.data(), static_cast<uint32_t>(bHeHi.size()), 32u);
    const auto rDip = airport_phy::parsePrxvRate(bHeDip.data(), static_cast<uint32_t>(bHeDip.size()), 32u);
    tr.observeUnicastData(rHi);
    tr.observeUnicastData(rHi);
    tr.observeUnicastData(rDip); // single dip
    tr.observeUnicastData(rHi);
    assert(tr.snapshot().rateMbps == 1201u); // median of {907, 1201, 1201, 216, 1201} == 1201

    auto bLeg = makePrxv(airport_phy::kMtPhyOfdm, 0x0bu, 0u, 0u, 0u, 0u);
    const auto legRate = airport_phy::parsePrxvRate(bLeg.data(), static_cast<uint32_t>(bLeg.size()), 32u);
    tr.observeUnicastData(legRate);
    tr.observeUnicastData(legRate);
    assert(tr.snapshot().rateMbps == 1201u); // debounced (2 < 3)
    tr.observeUnicastData(legRate);
    assert(tr.snapshot().rateMbps == 6u && tr.snapshot().giNs == 0u); // accepted on 3rd consecutive
}

// ---- 4. Real RzRings TXD3_PROTECT_FRAME + fail-closed verification ----
struct FakeDmaIO {
    struct Buf { std::vector<uint8_t> mem; uint32_t iova; bool live; };
    std::vector<Buf> bufs;
    uint32_t regs[0x100000 / 4] = {};
    uint32_t nextIova = 0x10000000u;

    bool readReg(uint32_t off, uint32_t& val) {
        if ((off & 3u) || off >= sizeof(regs)) return false;
        val = regs[off / 4];
        return true;
    }
    bool writeReg(uint32_t off, uint32_t val) {
        if ((off & 3u) || off >= sizeof(regs)) return false;
        regs[off / 4] = val;
        return true;
    }
    bool alloc(uint32_t bytes, uint32_t& key, uint32_t& iova, void*& cpu) {
        Buf b;
        b.mem.assign(bytes + 4096u, 0);
        uintptr_t p = (reinterpret_cast<uintptr_t>(b.mem.data()) + 4095u) & ~uintptr_t(4095u);
        b.iova = nextIova;
        nextIova += (bytes + 4095u) & ~4095u;
        b.live = true;
        bufs.push_back(std::move(b));
        key = static_cast<uint32_t>(bufs.size());
        iova = bufs.back().iova;
        cpu = reinterpret_cast<void*>(p);
        return true;
    }
    bool sync(uint32_t key, bool) { return key >= 1 && key <= bufs.size() && bufs[key - 1].live; }
    bool drop(uint32_t key) {
        if (key < 1 || key > bufs.size() || !bufs[key - 1].live) return false;
        bufs[key - 1].live = false;
        return true;
    }
    void barrier() {}
};

static void testRzRingsHwEncrypt() {
    FakeDmaIO io{};
    RzRings rings{};
    assert(rings.setup(io));

    uint8_t frame[64] = {};
    frame[0] = 0x88u; // QoS Data
    frame[1] = 0x41u; // ToDS=1 | Protected=1
    frame[4] = 0x02u; // Unicast RA (BSSID)

    // 1. Fail-closed when fixed-rate (WCID=0): hwEncrypt=true MUST fail
    assert(rings.setUnicastDataRate(0x4bu));
    assert(!rings.submit(io, frame, sizeof(frame), 0, true));

    // 2. Switch to WCID=1 firmware RA
    assert(rings.setUnicastDataRate(RzRings::kAutoRateWcid1Ba));

    // 3. Fail-closed when FC.Protected=0
    frame[1] = 0x01u;
    assert(!rings.submit(io, frame, sizeof(frame), 0, true));

    // 4. Fail-closed when multicast RA
    frame[1] = 0x41u;
    frame[4] = 0x01u;
    assert(!rings.submit(io, frame, sizeof(frame), 0, true));
    frame[4] = 0x02u;

    // 5. Fail-closed for management frame
    frame[0] = 0xd0u;
    assert(!rings.submit(io, frame, sizeof(frame), 0, true));
    frame[0] = 0x88u;

    // 6. Valid WCID=1 unicast protected QoS data with hwEncrypt=true -> sets MT_TXD3_PROTECT_FRAME (BIT(1))
    assert(rings.submit(io, frame, sizeof(frame), 0, true));
    // Token 3 is allocated first; TxWiRegion is allocation key 3 (bufs[2])
    const uintptr_t txwiBase = (reinterpret_cast<uintptr_t>(io.bufs[2].mem.data()) + 4095u) & ~uintptr_t(4095u);
    const uint32_t* txwi3 = reinterpret_cast<const uint32_t*>(txwiBase + 3u * 64u);
    assert((txwi3[1] & 0x3ffu) == 1u);         // WCID=1
    assert((txwi3[3] & (1u << 1)) != 0u);      // MT_TXD3_PROTECT_FRAME set!
    assert((txwi3[3] & (1u << 28)) == 0u);     // BA enabled on TID=0

    // 7. Same frame with hwEncrypt=false (SW crypto) -> MT_TXD3_PROTECT_FRAME MUST be 0
    assert(rings.submit(io, frame, sizeof(frame), 0, false));
    const uint32_t* txwi4 = reinterpret_cast<const uint32_t*>(txwiBase + 4u * 64u);
    assert((txwi4[1] & 0x3ffu) == 1u);
    assert((txwi4[3] & (1u << 1)) == 0u);      // MT_TXD3_PROTECT_FRAME clear!

    assert(rings.retire(io));
}

} // namespace

int main() {
    testKeyUpdateLayouts();
    testRxdSecAndReplay();
    testChSpecAndPrxv();
    testRzRingsHwEncrypt();

    // Verify PendingFrame::submitOrDeferEx & flushEx preserve hwEncrypt across backpressure
    {
        airport_tx::PendingFrame pf{};
        uint8_t f[40] = {};
        f[0] = 0x88u; f[1] = 0x41u;
        bool ringFull = true;
        bool lastHwEnc = false;
        auto sub = [&](const uint8_t*, uint32_t, bool hwEnc) {
            lastHwEnc = hwEnc;
            return !ringFull;
        };
        assert(pf.submitOrDeferEx(100, f, sizeof(f), true, sub) == airport_tx::Result::Deferred);
        assert(pf.active() && pf.hwEncrypt && pf.deferredCount == 1u);
        ringFull = false;
        lastHwEnc = false;
        assert(pf.flushEx(100, sub) == airport_tx::Result::Sent);
        assert(lastHwEnc && !pf.active() && pf.recoveredCount == 1u);
    }

    printf("ALL HWCRYPTO + PRXV + RZRINGS TESTS PASSED\n");
    return 0;
}
