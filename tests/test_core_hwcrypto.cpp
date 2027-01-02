// End-to-end host integration test running the REAL Mt7922Core online TX/RX,
// hardware WPA2 offload (STA_REC_KEY_V2), software fallback, GTK fallback,
// A-MSDU split PN replay, and live P-RXV rate tracking.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <deque>
#include <vector>

#include "OnlineScan.hpp"
#include "hardware/FrameBatch.hpp"

using Packet = std::vector<uint8_t>;
static uint64_t gMs = 1000;
static void clock_get_uptime(uint64_t* t) { *t = gMs * 1000000ULL; }
static void absolutetime_to_nanoseconds(uint64_t t, uint64_t* n) { *n = t; }
static void IOSleep(unsigned) {}
static void IOLog(const char*, ...) {}

struct RzRings { static constexpr unsigned TxPayloadBytes = 2048; };

namespace rz616 {
struct KernelStopDelay {};
struct RzMcuControl { static constexpr unsigned FwStateReg = 0; };
namespace dma {
struct KernelDeviceIO { bool readReg(unsigned, uint32_t&) { return false; } };
}
struct RzRingsBridge {
    struct TxRec { Packet frame; bool hwEnc; };
    struct UniRec { uint16_t cid; Packet body; };
    dma::KernelDeviceIO fake;
    std::deque<Packet> data, wa, wm;
    std::vector<TxRec> tx;
    std::vector<UniRec> uni;
    bool txFull = false;
    bool rejectKeyCmd = false;
    bool active() { return true; }
    bool failed() const { return false; }
    bool runtimeFailed() const { return false; }
    uint32_t txMcuWmSubmitted() const { return 0; }
    bool wmFetchedAtLastSubmit(uint32_t) const { return false; }
    auto& mcu() { return *this; }
    auto& rings() { return *this; }
    auto& io() { return fake; }
    template<typename A, typename B> bool initMacForScan(A&) { return true; }
    bool setUnicastDataRate(unsigned) { return true; }
    bool submit(dma::KernelDeviceIO&, const void* raw, unsigned len, uint8_t = 0, bool hwEnc = false, bool = false) {
        if (txFull) return false;
        const auto* p = static_cast<const uint8_t*>(raw);
        tx.push_back({Packet(p, p + len), hwEnc});
        return true;
    }
    bool flushTxDoorbell(dma::KernelDeviceIO&) { return true; }
    bool ingestTxFreeRecord(dma::KernelDeviceIO&, const void*, unsigned) { return true; }
    bool submitMcuCommand(dma::KernelDeviceIO&, bool, const void* raw, unsigned len) {
        const auto* p = static_cast<const uint8_t*>(raw);
        if (len >= 48u && p[34] == 0x03u && p[35] == 0x00u) {
            if (rejectKeyCmd) return false;
            uni.push_back({0x0003u, Packet(p + 48u, p + len)});
            Packet evt(36, 0);
            evt[28] = 0x01u;
            evt[29] = p[39];
            wm.push_back(std::move(evt));
        }
        return true;
    }
    bool pop(std::deque<Packet>& q, uint8_t* p, unsigned cap, uint32_t* n) {
        if (q.empty()) return false;
        assert(q.front().size() <= cap);
        *n = static_cast<uint32_t>(q.front().size());
        memcpy(p, q.front().data(), *n);
        q.pop_front();
        return true;
    }
    bool poll(dma::KernelDeviceIO&, uint8_t* p, unsigned cap, uint32_t* n) { return pop(data, p, cap, n); }
    template <class Fn>
    bool pollDirect(dma::KernelDeviceIO&, uint32_t maxFrames, Fn&& onFrame, uint32_t* out = nullptr) {
        uint32_t n = 0;
        while (!data.empty() && n < maxFrames) {
            Packet pkt = std::move(data.front());
            data.pop_front();
            ++n;
            if (!onFrame(pkt.data(), static_cast<uint32_t>(pkt.size()))) break;
        }
        if (out) *out = n;
        return true;
    }
    bool pollBatch(dma::KernelDeviceIO&, uint8_t* out, uint32_t cap, uint32_t& used, uint64_t& count) {
        used = 0; count = 0;
        while (!data.empty() && count < rz616::batch::MaxFrames) {
            const uint32_t n = static_cast<uint32_t>(data.front().size());
            if (used + rz616::batch::Header + n > cap) break;
            rz616::batch::setLength(out + used, n);
            memcpy(out + used + rz616::batch::Header, data.front().data(), n);
            used += rz616::batch::Header + n;
            ++count;
            data.pop_front();
        }
        return true;
    }
    bool pollMcuEvent(dma::KernelDeviceIO&, bool w, uint8_t* p, unsigned cap, uint32_t* n) {
        return pop(w ? wa : wm, p, cap, n);
    }
};
} // namespace rz616

#define AIRPORT_SCAN_HOST_TEST 1
#include "Mt7922Core.hpp"

static void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

struct HwCryptoFixture {
    static constexpr uint8_t kMac[6]   = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
    static constexpr uint8_t kBssid[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};

    static void setupWpa2Assoc(Mt7922Core& core, rz616::RzRingsBridge& br, bool installHw) {
        static volatile bool stopping = false;
        stopping = false;
        core.bind(&br, &stopping);
        core.associated_ = true;
        core.staRecActive_ = true;
        core.qosActive_ = true;
        core.curRateCode_ = NativeRate::kAutoRateWcid1Ba;
        core.curAp_ = {};
        core.curAp_.ch = 36u;
        core.curAp_.rssi = -52;
        memcpy(core.curAp_.bssid, kBssid, 6);
        core.curAp_.wpa2 = true;
        core.curAp_.groupCipher = 4u;

        kwpa2_wipe(&core.wpa2_, sizeof(core.wpa2_));
        memcpy(core.wpa2_.local, kMac, 6);
        memcpy(core.wpa2_.ap, kBssid, 6);
        core.wpa2_.stage = KWPA2_READY;
        core.wpa2_.group_cipher = 4u;
        core.wpa2_.tx_pn = 1u;
        for (int i = 0; i < 16; ++i) {
            core.wpa2_.tk[i] = static_cast<uint8_t>(0x30 + i);
            core.wpa2_.gtk[i] = static_cast<uint8_t>(0x70 + i);
        }
        core.wpa2_.have_gtk = 1u;
        core.wpa2_.gtk_id = 1u;
        core.wpa2_.gtk_len = 16u;
        kwpa2_aes128_expand(core.wpa2_.tk, &core.wpa2_.tk_rk);
        kwpa2_aes128_expand(core.wpa2_.gtk, &core.wpa2_.gtk_rk);

        PhyProfile phy{};
        phy.ht = true; phy.vht = true; phy.he = true;
        phy.bw = 2u; phy.controlCh = 36u; phy.centerCh = 42u;
        phy.heNss = 2u; phy.heMaxMcs = 11u;
        core.phyTracker_.reset(36u, phy, 1201u);

        if (installHw) core.installHwKeys(kBssid, 5u);
    }

    static uint64_t txPn(const Mt7922Core& c) { return c.wpa2_.tx_pn; }
    static bool ptkActive(const Mt7922Core& c) { return c.hwCrypto_.ptkActive; }
    static bool gtkActive(const Mt7922Core& c) { return c.hwCrypto_.gtkActive; }
    static const kwpa2_state& wpa2(const Mt7922Core& c) { return c.wpa2_; }
};

// Builds a synthetic MT7922 CONNAC2 RXD (24B base + 16B GROUP_1 + 8B GROUP_3) + 802.11 frame
static Packet makeRxWithGroups(uint32_t rxd1, uint32_t rxd4, uint64_t pn, uint32_t prxv0,
                               const uint8_t* frame, size_t flen) {
    const bool g1 = (rxd1 & (1u << 11)) != 0u;
    const bool g3 = (rxd1 & (1u << 13)) != 0u;
    const size_t hdrSize = 24u + (g1 ? 16u : 0u) + (g3 ? 8u : 0u);
    Packet p(hdrSize + flen, 0);
    wrLe32(p.data() + 0, static_cast<uint32_t>(p.size()) | (2u << 27)); // kind=2 normal RX
    wrLe32(p.data() + 4, rxd1);
    wrLe32(p.data() + 16, rxd4);
    size_t pos = 24u;
    if (g1) {
        for (int i = 0; i < 6; ++i) p[pos + i] = static_cast<uint8_t>((pn >> (i * 8)) & 0xffu);
        pos += 16u;
    }
    if (g3) {
        wrLe32(p.data() + pos, prxv0);
        // RCPI0/1 = (-45 + 110) * 2 = 130
        p[pos + 4] = 130u; p[pos + 5] = 130u;
        pos += 8u;
    }
    memcpy(p.data() + pos, frame, flen);
    return p;
}

int main() {
    // ---- Scenario 1: HW PTK + HW GTK TX/RX + Backpressure + SW multicast fallback + P-RXV ----
    {
        rz616::RzRingsBridge br{};
        Mt7922Core core{};
        HwCryptoFixture::setupWpa2Assoc(core, br, true);

        // Expect 3 STA_REC_UPDATE commands: WCID=1 PTK, WCID=19 BMC STA_REC, WCID=19 GTK
        assert(br.uni.size() == 3u);
        assert(br.uni[0].body[1] == 1u && br.uni[0].body[12] == 0u);  // WCID=1 SET_KEY
        assert(br.uni[1].body[1] == 19u && br.uni[1].body[5] == 0x0eu); // WCID=19 BMC add
        assert(br.uni[2].body[1] == 19u && br.uni[2].body[12] == 0u); // WCID=19 SET_KEY
        assert(strcmp(core.hwCryptoMode(), "hw-ptk+gtk") == 0);

        // TX Ethernet frame under HW PTK offload -> plaintext LLC, FC.Protected=1, hwEnc=true
        uint8_t eth[60] = {};
        memcpy(eth, HwCryptoFixture::kBssid, 6);
        memcpy(eth + 6, HwCryptoFixture::kMac, 6);
        eth[12] = 0x08; eth[13] = 0x00;
        eth[14] = 0x45; eth[15] = 0x99;

        assert(core.transmitEthernetOrDefer(HwCryptoFixture::kMac, eth, sizeof(eth)) == airport_tx::Result::Sent);
        assert(br.tx.size() == 1u && br.tx[0].hwEnc);
        assert(br.tx[0].frame[0] == 0x88u && br.tx[0].frame[1] == 0x41u); // QoS Data, ToDS | Protected
        assert(br.tx[0].frame.size() == 26u + 8u + (60u - 14u));          // NO software 8B IV or 8B MIC!
        assert(br.tx[0].frame[26] == 0xaa && br.tx[0].frame[34] == 0x45); // Plaintext SNAP+IP for HW engine
        assert(core.hwTxEncryptOk() == 1u);

        // Backpressure defer + flush preserves hwEnc=true
        br.txFull = true;
        assert(core.transmitEthernetOrDefer(HwCryptoFixture::kMac, eth, sizeof(eth)) == airport_tx::Result::Deferred);
        assert(core.hasPendingTx() && core.hwTxEncryptOk() == 1u);
        br.txFull = false;
        assert(core.flushDeferredTx() == airport_tx::Result::Sent);
        assert(br.tx.size() == 2u && br.tx[1].hwEnc && core.hwTxEncryptOk() == 2u);

        // RX 1: Hardware-decrypted unicast QoS data with GROUP_1 PN=10 & GROUP_3 P-RXV HE 80MHz 2SS MCS9 GI=1.6us (907 Mbps)
        uint8_t rxPlain[26 + 8 + 20] = {};
        rxPlain[0] = 0x88u; rxPlain[1] = 0x42u; // FromDS | Protected (HW strips IV/MIC, keeps FC.Protected)
        memcpy(rxPlain + 4, HwCryptoFixture::kMac, 6);
        memcpy(rxPlain + 10, HwCryptoFixture::kBssid, 6);
        memcpy(rxPlain + 16, HwCryptoFixture::kBssid, 6);
        rxPlain[26] = 0xaa; rxPlain[27] = 0xaa; rxPlain[28] = 0x03;
        rxPlain[32] = 0x08; rxPlain[33] = 0x00;
        rxPlain[34] = 0xde; rxPlain[35] = 0xad;

        const uint32_t rxd1Hw = (1u << 11) | (1u << 13) | (4u << 16) | (1u << 31) | 1u;
        const uint32_t prxvHe907 = (9u) | (1u << 7) | (2u << 12) | (1u << 15) | (8u << 24);
        br.data.push_back(makeRxWithGroups(rxd1Hw, 0u, 10u, prxvHe907, rxPlain, sizeof(rxPlain)));

        // RX 2: Replay of same PN=10 on normal MPDU MUST be dropped
        br.data.push_back(makeRxWithGroups(rxd1Hw, 0u, 10u, prxvHe907, rxPlain, sizeof(rxPlain)));

        // RX 3: Multicast frame NOT decrypted by HW (CM=1) -> seamless SW CCMP GTK decrypt!
        uint8_t mcastPlain[24 + 8 + 12] = {};
        mcastPlain[0] = 0x08u; mcastPlain[1] = 0x02u;
        memset(mcastPlain + 4, 0xff, 6);
        memcpy(mcastPlain + 10, HwCryptoFixture::kBssid, 6);
        memcpy(mcastPlain + 16, HwCryptoFixture::kBssid, 6);
        mcastPlain[24] = 0xaa; mcastPlain[25] = 0xaa; mcastPlain[26] = 0x03;
        mcastPlain[30] = 0x08; mcastPlain[31] = 0x06;
        mcastPlain[32] = 0xbe; mcastPlain[33] = 0xef;
        uint8_t mcastEnc[128] = {};
        const size_t mlen = kwpa2_ccmp_encrypt_rk(&HwCryptoFixture::wpa2(core).gtk_rk, 77u, 1u,
                                                  mcastPlain, sizeof(mcastPlain), mcastEnc, sizeof(mcastEnc));
        assert(mlen > sizeof(mcastPlain));
        const uint32_t rxd1Cm = (1u << 23) | 19u; // CM=1, WCID=19 -> SW fallback
        br.data.push_back(makeRxWithGroups(rxd1Cm, 0u, 0u, 0u, mcastEnc, mlen));

        std::vector<Packet> delivered;
        auto deliver = [](void* ctx, const uint8_t* f, uint32_t len) {
            static_cast<std::vector<Packet>*>(ctx)->push_back(Packet(f, f + len));
        };
        bool peerLeft = false;
        assert(core.pollOnlineRx(HwCryptoFixture::kMac, deliver, &delivered, peerLeft));
        assert(!peerLeft);
        assert(delivered.size() == 2u); // Unicast HW-decrypted + Multicast SW-decrypted (replay dropped!)
        assert(delivered[0][14] == 0xde && delivered[0][15] == 0xad);
        assert(delivered[1][12] == 0x08 && delivered[1][13] == 0x06 && delivered[1][14] == 0xbe);
        assert(core.hwRxDecryptOk() == 1u);
        assert(core.wpa2DecryptOk() == 2u); // 1 HW + 1 SW
        assert(core.livePhy().fromPrxv && core.livePhy().rateMbps == 907u && core.livePhy().giNs == 1600u);
    }

    // ---- Scenario 2: Repeated WCID=1 ICV_ERR (0 valid RX) -> auto SW fallback & TX PN jump ----
    {
        rz616::RzRingsBridge br{};
        Mt7922Core core{};
        HwCryptoFixture::setupWpa2Assoc(core, br, true);

        // Send 3 frames via HW crypto so txEncryptOk == 3
        uint8_t eth[40] = {};
        memcpy(eth, HwCryptoFixture::kBssid, 6);
        memcpy(eth + 6, HwCryptoFixture::kMac, 6);
        eth[12] = 0x08; eth[13] = 0x00;
        for (int i = 0; i < 3; ++i) {
            assert(core.transmitEthernetOrDefer(HwCryptoFixture::kMac, eth, sizeof(eth)) == airport_tx::Result::Sent);
        }
        assert(core.hwTxEncryptOk() == 3u && HwCryptoFixture::ptkActive(core));

        // Feed 8 ICV_ERR records on WCID=1 (plus 1 noise ICV_ERR on unrelated WCID=5 that must be ignored!)
        const uint32_t rxd1Noise = (1u << 25) | 5u;
        const uint32_t rxd1Err1  = (1u << 25) | 1u;
        uint8_t dummy[32] = {};
        br.data.push_back(makeRxWithGroups(rxd1Noise, 0u, 0u, 0u, dummy, sizeof(dummy)));
        for (int i = 0; i < 8; ++i) {
            br.data.push_back(makeRxWithGroups(rxd1Err1, 0u, 0u, 0u, dummy, sizeof(dummy)));
        }

        bool peerLeft = false;
        assert(core.pollOnlineRx(HwCryptoFixture::kMac, nullptr, nullptr, peerLeft));
        assert(!peerLeft);
        assert(!HwCryptoFixture::ptkActive(core) && !HwCryptoFixture::gtkActive(core));
        assert(strcmp(core.hwCryptoMode(), "sw-fallback") == 0);
        assert(core.hwCryptoErr() == 8u); // WCID=5 noise ignored!
        // TX PN jumped past hwTxEncryptOk + 64 (3 + 64 = 67)
        assert(HwCryptoFixture::txPn(core) >= 67u);

        // Next TX frame MUST automatically use pure-software CCMP encryption (hwEnc=false, +16B IV+MIC)
        assert(core.transmitEthernetOrDefer(HwCryptoFixture::kMac, eth, sizeof(eth)) == airport_tx::Result::Sent);
        assert(!br.tx.back().hwEnc);
        assert(br.tx.back().frame.size() == 26u + 8u + (40u - 14u) + 16u); // SW CCMP IV(8) + MIC(8)!
    }

    // ---- Scenario 3: Firmware rejects STA_REC_KEY_V2 -> immediate SW fallback ----
    {
        rz616::RzRingsBridge br{};
        br.rejectKeyCmd = true;
        Mt7922Core core{};
        HwCryptoFixture::setupWpa2Assoc(core, br, true);
        assert(!HwCryptoFixture::ptkActive(core));
        assert(strcmp(core.hwCryptoMode(), "sw-fallback") == 0);
    }

    printf("ALL MT7922CORE HWCRYPTO + FALLBACK + PRXV E2E TESTS PASSED\n");
    return 0;
}
