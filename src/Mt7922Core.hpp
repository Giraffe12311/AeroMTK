#pragma once
// Self-contained kernel-space MT7922 / AMD RZ616 engine:
// - Embedded firmware downloader + GET_NIC_CAPAB MAC query
// - 38-channel hardware scanner (2.4 GHz 1..13 + 5 GHz 36..165)
// - Open and WPA2 association, HT/VHT/HE (80/160 MHz), two-step STA_REC (WCID=1),
//   bidirectional 64-window ADDBA (A-MPDU), RX A-MSDU unpacking, and direct WFDMA TX/RX.
// Heap-allocated by AeroMTK so large buffers never touch the 16 KB kernel stack.

#if defined(KERNEL) || !defined(AIRPORT_SCAN_HOST_TEST)
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "hardware/RzRingsBridge.hpp"
#endif
#include "hardware/FrameBatch.hpp"
#include "LinkTypes.hpp"
#include "NativeRate.hpp"
#include "KernelWpa2.hpp"
#include "HwCrypto.hpp"
#include "RxRate.hpp"
#include "OnlineScan.hpp"
#include "TxBackpressure.hpp"
#include "KernelRoamAndLink.hpp"

extern const uint8_t kMt7922PatchData[];
extern const uint32_t kMt7922PatchSize;
extern const uint8_t kMt7922RamData[];
extern const uint32_t kMt7922RamSize;

struct Mt7922ScanAp {
    uint8_t  bssid[6];
    uint8_t  ch;
    int8_t   rssi;
    uint64_t seenMs;
    uint16_t beaconInt;
    uint16_t capInfo;
    uint8_t  ssidLen;
    uint8_t  ssid[32];
    uint16_t ieLen;
    uint8_t  ies[1024];
    bool     protectedBss;
    bool     wpa2;
    uint8_t  groupCipher;
    uint8_t  akm;
    uint8_t  pmf;
};

class Mt7922Core {
#if !defined(KERNEL) && defined(AIRPORT_SCAN_HOST_TEST)
    friend struct OnlineFixture;
    friend struct HwCryptoFixture;
    friend struct RoamLinkFixture;
#endif
public:
    static constexpr uint32_t kMaxAps = 64;
    // Leading headroom required before an Ethernet frame for zero-payload-copy
    // in-place 802.11 + LLC/SNAP encapsulation (26B QoS + 6B LLC = 32B ahead of EtherType).
    static constexpr uint32_t kTxHeadroom = 20u;
    using EthDeliverFn = void (*)(void* ctx, const uint8_t* eth, uint32_t len);

    ~Mt7922Core() {
        kwpa2_wipe(&wpa2_, sizeof(wpa2_));
        kwpa2_wipe(roamPmk_, sizeof(roamPmk_));
    }

    void bind(rz616::RzRingsBridge* rb, volatile bool* stopping) {
        rb_ = rb;
        stopping_ = stopping;
    }

    uint32_t apCount() const { return apCount_; }
    uint32_t lastScanRxFrames() const { return lastScanRxFrames_; }
    uint32_t lastScanCompletedChannels() const { return lastScanChans_; }
    uint32_t lastScanDurationMs() const { return lastScanMs_; }
    uint32_t txFreeConsumed() const { return txFreeConsumed_; }
    uint32_t txDeferredCount() const { return txPending_.deferredCount; }
    uint32_t txRecoveredCount() const { return txPending_.recoveredCount; }
    uint32_t txDropSubmitExpired() const { return txPending_.expiredCount; }
    uint32_t txDropSubmitExhausted() const { return txPending_.exhaustedCount; }
    uint32_t txDropSubmitCrypto() const { return txDropSubmitCrypto_; }
    uint32_t txDropSubmitInvalid() const { return txDropSubmitInvalid_; }
    uint32_t wpa2DecryptOk() const { return wpa2_.decrypt_ok; }
    uint32_t wpa2DecryptErr() const { return wpa2_.decrypt_err; }
    const char* hwCryptoMode() const { return hwCrypto_.modeString(wpa2_.stage == KWPA2_READY); }
    uint32_t hwTxEncryptOk() const { return hwCrypto_.txEncryptOk; }
    uint32_t hwRxDecryptOk() const { return hwCrypto_.rxDecryptOk; }
    uint32_t hwCryptoErr() const { return hwCrypto_.totalErr; }
    uint32_t onlineScanDoneCount() const { return onlineScanDoneCount_; }
    uint32_t onlineScanCancelCount() const { return onlineScanCancelCount_; }
    uint32_t onlineScanTimeoutCount() const { return onlineScanTimeoutCount_; }
    uint32_t lastScanEvtDiag() const { return lastScanEvtDiag_; }
    uint32_t lastScanBatches() const { return window_.batches; }
    uint32_t lastScanMismatches() const { return window_.mismatches; }
    uint32_t lastScanInvalidCounts() const { return window_.invalidCounts; }
    uint32_t lastScanDoneEvt() const { return lastScanDoneEvt_; }
    uint32_t txBaActive() const { return txBaActive_ ? 1u : 0u; }
    uint32_t txRateCode() const { return curRateCode_; }
    uint32_t probeAckCount() const { return linkWatch_.ackCount(); }
    uint32_t probeNoAckCount() const { return linkWatch_.noAckCount(); }
    uint32_t csaEventCount() const { return csaEvents_; }
    uint32_t rxOversizeRecovered() const { return rxOversizeRecovered_; }
    const airport_phy::LivePhySnapshot& livePhy() const { return phyTracker_.snapshot(); }
    const Mt7922ScanAp& ap(uint32_t idx) const { return aps_[idx]; }
    bool associated() const { return associated_; }
    bool hasPendingTx() const { return txPending_.active(); }
    const Mt7922ScanAp& currentAp() const { return curAp_; }
    int liveRssi() const { return rssiTracker_.value(curAp_.rssi); }

    bool readFwState(uint32_t& out) {
        if (!rb_ || !rb_->active()) return false;
        return rb_->io().readReg(rz616::RzMcuControl::FwStateReg, out);
    }

    bool loadFirmwareAndMac(uint8_t macOut[6]) {
        if (!rb_ || !rb_->active() || !macOut) return false;
        uint32_t fwState = 0;
        if (!readFwState(fwState)) return false;
        IOLog("AeroMTK: FW initial state=0x%08x (patch=%u B ram=%u B)\n",
              fwState, kMt7922PatchSize, kMt7922RamSize);

        if ((fwState & 7u) == 3u) {
            setDeepSleep(false);
            if (queryMac(macOut)) {
                IOLog("AeroMTK: warm start MAC ok\n");
                return true;
            }
            IOLog("AeroMTK: warm start unresponsive, reloading FW\n");
        }
        if (!downloadFirmware()) return false;
        setDeepSleep(false);
        return queryMac(macOut);
    }

    // A live recovery must never start a firmware download over a running MCU.
    bool verifyWarmSession(const uint8_t expected[6]) {
        uint32_t state = 0;
        uint8_t mac[6] = {};
        if (!expected || !readFwState(state) || (state & 7u) != 3u) return false;
        // Fast path: firmware is already awake and responsive on the rebuilt MCU ring.
        if (queryMac(mac, 1, 900)) return memcmp(mac, expected, sizeof(mac)) == 0;
        // After LPCTL fw_own -> drv_own + WFDMA reset, N9 firmware may require a
        // bounded PowerCtrl(0) wake before answering GET_NIC_CAPAB.
        if (isStopping() || rb_->runtimeFailed() || !readFwState(state) || (state & 7u) != 3u)
            return false;
        setDeepSleep(false, 500);
        if (isStopping() || rb_->runtimeFailed()) return false;
        return queryMac(mac, 1, 900) && memcmp(mac, expected, sizeof(mac)) == 0;
    }

    static uint64_t scanMs() {
        uint64_t t = 0;
        clock_get_uptime(&t);
        absolutetime_to_nanoseconds(t, &t);
        return t / 1000000ULL;
    }

    void expireNeighbors() {
        airport_scan::expire(aps_, apCount_, scanMs(), associated_ ? curAp_.bssid : nullptr);
    }
    bool beginOnlineScan(bool busy, const uint8_t* targetSsid = nullptr,
                         uint8_t targetSsidLen = 0, bool forceDirected = false) {
        if (!associated_ || !rb_ || !rb_->active() || rb_->runtimeFailed() || scanOutstanding_ || isStopping()) return false;
        expireNeighbors();
        const bool started = window_.begin(scanMs(), busy, targetSsid, targetSsidLen,
            [&](uint8_t seq, uint8_t first, const uint8_t* target, uint8_t len) {
                return submitScanWithSeq(seq, true, target, len, first);
            }, forceDirected);
        if (started) {
            lastScanEvtDiag_ = lastScanDoneEvt_ = 0;
            scanTrace_ = {};
        }
        return started;
    }
    bool scanCooling(uint64_t now) const { return window_.cooling(now); }
    bool onlineActive() const { return window_.active(); }
    // When the worker resumes across a deadline, a valid completion may
    // already be queued. Drain one bounded RX pass before deciding to cancel.
    bool scanNeedsFinalPoll() const {
        if (!window_.collecting() || window_.fwDone || isStopping()) return false;
        const auto now = scanMs();
        return now >= window_.issued && now - window_.start < airport_scan::Window::kHardTimeoutMs &&
               window_.due(now);
    }
    // Sweep-local, worker-owned metadata. Never retain frame contents.
    struct ScanTrace {
        uint32_t wm = 0, wa = 0, data = 0, candidates = 0, routed = 0;
        uint32_t padded = 0, wmPreCancel = 0;
        uint32_t rxEvents = 0, normalMcu = 0, badEventLen = 0, doneLen = 0;
        uint32_t last = 0, lastMs = 0, done = 0, doneMs = 0, accepted = 0;
    };
    const ScanTrace& scanTrace() const { return scanTrace_; }
    uint32_t scanDeadlineHits() const { return scanDeadlineHits_; }
    uint32_t scanTxLimit() const {
        return window_.collecting() && !window_.fwDone ? window_.txLimit(scanMs()) : 128u;
    }
    uint32_t scanSubmitRetries() const { return window_.submitRetries; }
    uint32_t scanSubmitTimeouts() const { return window_.submitTimeouts; }
    uint32_t scanAwayNotices() const { return window_.awayNotices; }
    uint32_t scanReturnNotices() const { return window_.returnNotices; }
    uint32_t scanBatchBudgetMs() const { return static_cast<uint32_t>(window_.collectBudget); }
    uint32_t scanShortEvents() const { return scanShort_; }
    uint32_t scanIdleEvents() const { return scanIdle_; }
    uint32_t scanAbsenceEvents() const { return scanAbsence_; }
    bool advanceOnlineScan(bool abort, bool busy = false) {
        return advanceScanAfterCheck(scanMs(), abort, busy);
    }
    bool advanceScanAfterCheck(uint64_t checkedAt, bool abort, bool busy = false) {
        const uint64_t now = scanMs();
        // A deadline can pass between deciding whether to drain RX and
        // advancing the state machine. Let the next pass check the ring
        // before cancelling. Never defer an abort or the hard cutoff.
        if (!abort && window_.collecting() && !window_.fwDone &&
            checkedAt < now && !window_.due(checkedAt) && window_.due(now) &&
            now - window_.start < airport_scan::Window::kHardTimeoutMs)
            return false;
        if (!rb_ || isStopping() || rb_->runtimeFailed()) return false;
        const bool done = window_.advance(now, abort, busy || hasPendingTx(), [&] {
            airport_scan::CancelRequest req{window_.seq, 0, {0, 0}};
            if (!sendCeCmd(kCmdCeCancelScan, &req, sizeof(req), true)) return false;
            scanTrace_.wmPreCancel = rb_->mcu().wmFetchedAtLastSubmit(scanWmTicket_) ? 2u : 1u;
            return true;
        }, [&](uint8_t seq, uint8_t first, const uint8_t* target, uint8_t len) {
            return submitScanWithSeq(seq, true, target, len, first);
        });
        if (done) {
            lastScanRxFrames_ = window_.frames;
            lastScanChans_ = window_.completedChans;
            lastScanMs_ = (now >= window_.start) ? static_cast<uint32_t>(now - window_.start) : 0u;
            const auto out = window_.outcome();
            if (out == airport_scan::Window::Outcome::Done)           ++onlineScanDoneCount_;
            else if (out == airport_scan::Window::Outcome::Cancelled) ++onlineScanCancelCount_;
            else                                                      ++onlineScanTimeoutCount_;
            expireNeighbors();
            IOLog("AeroMTK: online scan done out=%u fwDone=%u chans=%u ms=%u rx=%u aps=%u\n",
                  static_cast<unsigned>(out), window_.fwDone ? 1u : 0u,
                  lastScanChans_, lastScanMs_, lastScanRxFrames_, apCount_);
        }
        return done;
    }

    template<typename Current>
    bool runHardwareScan(const uint8_t mac[6], Current current,
                         const uint8_t* targetSsid = nullptr, uint8_t targetSsidLen = 0) {
        if (!rb_ || !rb_->active() || !mac || associated_ || isStopping() || !current()) return false;
        if (scanOutstanding_ && !finishHardwareScan()) return false;

        // Ensure MT7922 MAC RX filters & DMA routing are initialized before scanning.
        if (!rb_->mcu().initMacForScan<rz616::dma::KernelDeviceIO, rz616::KernelStopDelay>(rb_->io())) {
            IOLog("AeroMTK: initMacForScan failed\n");
            return false;
        }

        // 1. KeepFullPwr 1
        struct __attribute__((packed)) ConnacCfg {
            uint16_t respType, type;
            uint32_t size;
            uint8_t data[320];
        } cfg{};
        strlcpy(reinterpret_cast<char*>(cfg.data), "KeepFullPwr 1", sizeof(cfg.data));
        (void)sendCeCmd(kCmdCeCfg, &cfg, sizeof(cfg));

        // 2. MAC_INIT_CTRL (0x000046ed)
        uint8_t macEn[4] = {1, 0, 0, 0};
        (void)sendCeCmd(kCmdExtMacInit, macEn, sizeof(macEn));

        // 3. EFUSE_BUFFER_MODE (0x000021ed)
        uint8_t eeReq[4] = {0, 1, 0, 0};
        if (!sendCeCmd(kCmdExtEfuseMode, eeReq, sizeof(eeReq))) return false;

        // 4. SET_CHAN_DOMAIN (38 channels: 2.4G 1..13 + 5G 36..165)
        const auto& kChans = airport_scan::channels;
        constexpr uint8_t kN2 = 13, kN5 = 25;
        uint8_t cdom[12 + 38 * 8];
        bzero(cdom, sizeof(cdom));
        cdom[0] = '0'; cdom[1] = '0'; cdom[5] = 3;
        cdom[8] = kN2; cdom[9] = kN5;
        for (uint32_t i = 0; i < 38; ++i) cdom[12 + i * 8] = kChans[i];
        (void)sendCeCmd(kCmdCeChanDomain, cdom, sizeof(cdom));

        // 4b. SET_RATE_TX_POWER (0x0004005d)
        for (uint32_t idx = 0; idx < 38;) {
            const bool is5g = (kChans[idx] > 14);
            const uint32_t end = is5g ? 38u : kN2;
            const uint32_t n = (end - idx > 8u) ? 8u : (end - idx);
            bzero(auxBuf_, 44u + n * 162u);
            auxBuf_[4] = static_cast<uint8_t>(n);
            auxBuf_[5] = static_cast<uint8_t>(is5g ? 2 : 1);
            auxBuf_[6] = static_cast<uint8_t>((idx + n == 38u) ? 1 : 0);
            auxBuf_[8] = '0'; auxBuf_[9] = '0';
            for (uint32_t j = 0; j < n; ++j) {
                uint8_t* sku = auxBuf_ + 44u + j * 162u;
                sku[0] = kChans[idx + j];
                memset(sku + 1, is5g ? 0x20 : 0x28, 161);
            }
            if (isStopping()) return false;
            if (!sendCeCmd(kCmdCeTxPower, auxBuf_, 44u + n * 162u)) return false;
            idx += n;
        }

        // 5. DEV_INFO (teardown+re-add on MAC change), BSS_INFO, EDCA, SNIFFER
        if (!syncDevInfoMac(mac)) return false;

        BssInfoBasicReq bssInfo{};
        bssInfo.basic.tag = 0; bssInfo.basic.len = 32; bssInfo.basic.active = 1;
        bssInfo.basic.connType = 0x00010001u; bssInfo.basic.connState = 1;
        bssInfo.basic.bmcTxWlanIdx = 19; bssInfo.basic.staIdx = 19;
        if (sendUniCmd(kCmdUniBssInfo, 7, &bssInfo, sizeof(bssInfo))) bssActive_ = true;

        struct __attribute__((packed)) EdcaE {
            uint16_t cwMin, cwMax, txop, aifs;
            uint8_t guardtime, acm;
        };
        struct __attribute__((packed)) TxReq {
            EdcaE edca[4];
            uint8_t bssIdx, qos, wmmIdx, pad;
        } txReq{};
        for (int ac = 0; ac < 4; ++ac) {
            txReq.edca[ac].aifs = 2; txReq.edca[ac].cwMin = 5; txReq.edca[ac].cwMax = 10;
        }
        (void)sendCeCmd(kCmdCeEdca, &txReq, sizeof(txReq));

        SnifferModeReq sniffer{};
        sniffer.tag = 0; sniffer.len = 8; sniffer.enable = 0;
        (void)sendUniCmd(kCmdUniSniffer, 7, &sniffer, sizeof(sniffer));
        IOSleep(80);

        // 6. START_HW_SCAN (0x00040003) with 32 primary + 6 ext channels
        const uint8_t scanSeq = 1;
        offlineScanSeq_ = scanSeq;
        if (isStopping() || !current() || !submitScanWithSeq(scanSeq, false, targetSsid, targetSsidLen)) return false;
        scanOutstanding_ = true;
        apCount_ = 0;

        // 7. Collect Beacon / ProbeResp from Data RX + WA RX rings (~3.2 s)
        uint32_t rxFrames = 0, waFrames = 0;
        bool fwDone = false;
        lastScanChans_ = 0;
        const uint64_t started = scanMs();
        while (!isStopping() && !fwDone && !rb_->runtimeFailed() && scanMs() - started < 3200 && current()) {
            bool gotAny = false;
            for (int b = 0; b < 16; ++b) {
                uint32_t rxLen = 0;
                if (!rb_->rings().poll(rb_->io(), rxBuf_, sizeof(rxBuf_), &rxLen) || rxLen == 0)
                    break;
                gotAny = true;
                ++rxFrames;
                parseBeaconOrProbe(rxBuf_, rxLen);
            }
            for (int b = 0; b < 8; ++b) {
                uint32_t rxLen = 0;
                if (!pollWaSkipTxFree(rxBuf_, sizeof(rxBuf_), rxLen) || rxLen == 0)
                    break;
                gotAny = true;
                ++waFrames;
                if (rxLen >= 42u && rxBuf_[28] == 0x0du && (rxBuf_[36] == 0 || rxBuf_[36] == scanSeq)) {
                    lastScanChans_ = rxBuf_[40];
                    fwDone = true;
                    break;
                }
                parseBeaconOrProbe(rxBuf_, rxLen);
            }
            for (int b = 0; b < 4 && !fwDone; ++b) {
                uint32_t wmLen = 0;
                if (!pollControl(false, rxBuf_, sizeof(rxBuf_), &wmLen) || wmLen == 0)
                    break;
                gotAny = true;
                if (wmLen >= 42u && rxBuf_[28] == 0x0du && (rxBuf_[36] == 0 || rxBuf_[36] == scanSeq)) {
                    lastScanChans_ = rxBuf_[40];
                    fwDone = true;
                    break;
                }
            }
            if (!gotAny && !fwDone) {
                IOSleep(2);
            }
        }
        if (fwDone) scanOutstanding_ = false;
        else (void)finishHardwareScan();
        const uint64_t ended = scanMs();
        lastScanMs_ = (ended >= started) ? static_cast<uint32_t>(ended - started) : 0u;
        lastScanRxFrames_ = rxFrames + waFrames;
        IOLog("AeroMTK: kernel scan complete fwDone=%u chans=%u rx=%u wa=%u uniqueAPs=%u\n",
              fwDone ? 1u : 0u, lastScanChans_, rxFrames, waFrames, apCount_);
        return true;
    }

    const Mt7922ScanAp* selectCandidate(const uint8_t* ssid, uint32_t ssidLen,
                                        const uint8_t bssid[6], bool keyed) const {
        static const uint8_t kZero[6] = {};
        const bool pinned = bssid && memcmp(bssid, kZero, 6) != 0;
        const Mt7922ScanAp* best = nullptr;
        int bestScore = -1000;
        for (uint32_t i = 0; i < apCount_; ++i) {
            const Mt7922ScanAp& ap = aps_[i];
            if (ap.ch == 0) continue;
            if (keyed) {
                if (!ap.wpa2 || (ap.groupCipher != 4u && ap.groupCipher != 2u)) continue;
            } else {
                if (ap.wpa2 || ap.protectedBss || (ap.capInfo & 0x0010u)) continue;
            }
            if (pinned && memcmp(ap.bssid, bssid, 6) != 0) continue;
            if (ssid && ssidLen > 0) {
                if (ap.ssidLen != ssidLen || memcmp(ap.ssid, ssid, ssidLen) != 0) continue;
            }
            const int score = static_cast<int>(ap.rssi) + (ap.ch > 14 ? 8 : 0);
            if (!best || score > bestScore) {
                best = &ap;
                bestScore = score;
            }
        }
        return best;
    }

    bool canConnect(const Mt7922ScanAp& target, const uint8_t* key, uint32_t keyLen, uint32_t keyType) const {
        if (target.ch == 0) return false;
        const bool useWpa2 = (key && keyLen > 0);
        if (useWpa2) {
            if (!target.wpa2 || (target.groupCipher != 4u && target.groupCipher != 2u)) {
                IOLog("AeroMTK: unsupported security (only Open & WPA2-Personal CCMP/TKIP supported) ch=%u prot=%u wpa2=%u grp=%u\n",
                      target.ch, target.protectedBss ? 1u : 0u, target.wpa2 ? 1u : 0u, target.groupCipher);
                return false;
            }
            if (keyLen == 32u && (keyType == 6u || keyType == 7u)) return true;
            return kwpa2_valid_passphrase(key, keyLen);
        }
        if (target.wpa2 || target.protectedBss || (target.capInfo & 0x0010u)) {
            IOLog("AeroMTK: refusing unkeyed join to protected BSS ch=%u prot=%u wpa2=%u\n",
                  target.ch, target.protectedBss ? 1u : 0u, target.wpa2 ? 1u : 0u);
            return false;
        }
        return true;
    }

    bool isSameAssociation(const Mt7922ScanAp& target, const uint8_t* key, uint32_t keyLen, uint32_t keyType,
                           const uint8_t* stationMac = nullptr) const {
        if (!associated_) return false;
        if (stationMac && memcmp(curStaMac_, stationMac, 6) != 0) return false;
        if (curAp_.ch != target.ch || memcmp(curAp_.bssid, target.bssid, 6) != 0) return false;
        if (curAp_.ssidLen != target.ssidLen) return false;
        if (curAp_.ssidLen > 0 && memcmp(curAp_.ssid, target.ssid, curAp_.ssidLen) != 0) return false;
        const bool useWpa2 = (key && keyLen > 0);
        if (curAp_.wpa2 != useWpa2 || target.wpa2 != useWpa2) return false;
        if (!useWpa2) return true;
        if (wpa2_.stage != KWPA2_READY) return false;
        uint8_t candPmk[32] = {};
        const bool ok = (kwpa2_derive_pmk(key, keyLen, keyType, target.ssid, target.ssidLen, candPmk) == 0) &&
                        (kwpa2_ct_eq(candPmk, wpa2_.pmk, sizeof(candPmk)) != 0);
        kwpa2_wipe(candPmk, sizeof(candPmk));
        return ok;
    }

    bool connectNetwork(const uint8_t mac[6], const Mt7922ScanAp& target,
                        const uint8_t* key, uint32_t keyLen, uint32_t keyType,
                        rz616_wifi_link_info& linkOut) {
        if (!rb_ || !rb_->active() || !mac || target.ch == 0 || isStopping()) return false;
        txPending_.clear();
        if (associated_) disconnect(mac);
        if (scanOutstanding_ && !finishHardwareScan()) return false;

        const bool useWpa2 = (key && keyLen > 0);
        kwpa2_wipe(&wpa2_, sizeof(wpa2_));
        struct Wpa2Guard {
            kwpa2_state* w;
            ~Wpa2Guard() { if (w) kwpa2_wipe(w, sizeof(*w)); }
        } wpaGuard{&wpa2_};
        if (useWpa2) {
            if (!target.wpa2 || (target.groupCipher != 4u && target.groupCipher != 2u)) {
                IOLog("AeroMTK: WPA2 security mismatch ch=%u wpa2=%u grp=%u\n",
                      target.ch, target.wpa2 ? 1u : 0u, target.groupCipher);
                return false;
            }
            if (kwpa2_init_ex(&wpa2_, target.ssid, target.ssidLen, key, keyLen, keyType,
                              mac, target.bssid,
                              target.groupCipher ? target.groupCipher : 4u,
                              target.akm ? target.akm : 2u, target.pmf) != 0) {
                IOLog("AeroMTK: WPA2 PMK derivation failed keyLen=%u keyType=%u\n", keyLen, keyType);
                kwpa2_wipe(&wpa2_, sizeof(wpa2_));
                return false;
            }
        }

        const uint8_t ch = target.ch;
        const uint8_t band = (ch <= 14) ? 0u : 1u;
        setRateCode(0x4bu); // 6 Mbps OFDM for management & EAPOL frames
        joinSignal_ = {};
        hwCrypto_.reset();
        bmcStaRecActive_ = false;
        curAid_ = 0;
        phyTracker_.clear();

        // 0. Enable sniffer so management replies arrive reliably
        SnifferModeReq sn{};
        sn.tag = 0; sn.len = 8; sn.enable = 1;
        (void)sendUniCmd(kCmdUniSniffer, 7, &sn, sizeof(sn));
        IOSleep(40);

        // 1. SET_RX_PATH + CHANNEL_SWITCH + initMacForScan
        struct __attribute__((packed)) ChanInfoReq {
            uint8_t controlCh, centerCh, bw, txStreams, rxStreams, switchReason, bandIdx, centerCh2;
            uint16_t cacCase;
            uint8_t channelBand, rsv0;
            uint32_t outbandFreq;
            uint8_t txpowerDrop, apBw, apCenterCh, rsv1[57];
        } ci{};
        ci.controlCh = ch; ci.centerCh = ch;
        ci.txStreams = 2; ci.rxStreams = 0x03; ci.channelBand = band;
        if (!sendCeCmd(kCmdExtSetRxPath, &ci, sizeof(ci))) return false;
        ci.rxStreams = 2;
        if (!sendCeCmd(kCmdExtChanSwitch, &ci, sizeof(ci))) return false;
        if (!rb_->mcu().initMacForScan<rz616::dma::KernelDeviceIO, rz616::KernelStopDelay>(rb_->io()))
            return false;

        // 2. DEV_INFO (teardown old OMAC before re-activating on MAC change) + BSS_INFO + RLM
        if (!syncDevInfoMac(mac)) return false;

        BssInfoBasicReq bi{};
        bi.basic.tag = 0; bi.basic.len = 32; bi.basic.active = 1;
        bi.basic.connType = 0x00010001u; bi.basic.connState = 0;
        memcpy(bi.basic.bssid, target.bssid, 6);
        bi.basic.bmcTxWlanIdx = 19; bi.basic.staIdx = 1;
        bi.basic.bcnInterval = 100; bi.basic.dtimPeriod = 2;
        bi.basic.phymode = (band == 0) ? 0x06u : 0x11u;
        bi.basic.nonhtBasicPhy = (band == 0) ? 0x0003u : 0x0008u;
        if (!sendUniCmd(kCmdUniBssInfo, 7, &bi, sizeof(bi))) return false;
        bssActive_ = true;

        struct __attribute__((packed)) BssRlmReq {
            uint8_t bssIdx, pad[3];
            uint16_t tag, len;
            uint8_t controlCh, centerCh, centerCh2, bw, txStreams, rxStreams, shortSt, sco, band, pad2;
            uint16_t htOpInfo;
        } rlm{};
        rlm.tag = 2; rlm.len = static_cast<uint16_t>(sizeof(rlm) - 4);
        rlm.controlCh = ch; rlm.centerCh = ch;
        rlm.txStreams = 2; rlm.rxStreams = 0x03; rlm.shortSt = 1; rlm.band = band;
        if (!sendUniCmd(kCmdUniBssInfo, 7, &rlm, sizeof(rlm))) return false;
        IOSleep(40);

        // 3. Open 802.11 Authentication
        uint8_t authFrame[30];
        bzero(authFrame, sizeof(authFrame));
        authFrame[0] = 0xb0u;
        memcpy(authFrame + 4, target.bssid, 6);
        memcpy(authFrame + 10, mac, 6);
        memcpy(authFrame + 16, target.bssid, 6);
        authFrame[26] = 1;
        bool authOk = false;
        for (int attempt = 0; attempt < 3 && !authOk && !isStopping(); ++attempt) {
            if (!submitDataRetry(authFrame, sizeof(authFrame))) return false;
            authOk = waitMgmtReply(mac, target.bssid, 0xb0u, 1200, nullptr);
        }
        if (!authOk) {
            IOLog("AeroMTK: Open Auth failed ch=%u\n", ch);
            return false;
        }

        // 4. 802.11 Association Request (HT/VHT/WMM/HE)
        PhyProfile phy = PhyProfile::fromIes(target.ies, target.ieLen, ch, band);
        bzero(txBuf_, 512);
        txBuf_[0] = 0x00u;
        memcpy(txBuf_ + 4, target.bssid, 6);
        memcpy(txBuf_ + 10, mac, 6);
        memcpy(txBuf_ + 16, target.bssid, 6);
        size_t o = 24;
        txBuf_[o++] = 0x01; txBuf_[o++] = 0x04;
        txBuf_[o++] = 10;   txBuf_[o++] = 0x00;
        txBuf_[o++] = 0x00; txBuf_[o++] = target.ssidLen;
        if (target.ssidLen > 0) { memcpy(txBuf_ + o, target.ssid, target.ssidLen); o += target.ssidLen; }
        if (band == 1u) {
            static const uint8_t kRates5g[] = {0x01, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c};
            memcpy(txBuf_ + o, kRates5g, sizeof(kRates5g)); o += sizeof(kRates5g);
        } else {
            static const uint8_t kRates2g[] = {0x01, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24};
            static const uint8_t kExtRates2g[] = {0x32, 4, 0x30, 0x48, 0x60, 0x6c};
            memcpy(txBuf_ + o, kRates2g, sizeof(kRates2g)); o += sizeof(kRates2g);
            memcpy(txBuf_ + o, kExtRates2g, sizeof(kExtRates2g)); o += sizeof(kExtRates2g);
        }
        if (useWpa2) {
            memcpy(txBuf_ + o, wpa2_.rsn_ie, sizeof(wpa2_.rsn_ie));
            o += sizeof(wpa2_.rsn_ie);
        }
        o += phy.appendAssocIes(txBuf_ + o, sizeof(txBuf_) - o, band);

        uint16_t aid = 0;
        bool assocOk = false;
        for (int attempt = 0; attempt < 3 && !assocOk && !isStopping(); ++attempt) {
            if (!submitDataRetry(txBuf_, static_cast<uint32_t>(o))) {
                kwpa2_wipe(&wpa2_, sizeof(wpa2_));
                return false;
            }
            assocOk = waitMgmtReply(mac, target.bssid, 0x10u, 1500, &aid);
        }
        if (!assocOk) {
            IOLog("AeroMTK: Assoc failed ch=%u\n", ch);
            kwpa2_wipe(&wpa2_, sizeof(wpa2_));
            return false;
        }

        // 4a. Upgrade channel width + BSS PHY/HE
        if (phy.ht && !isStopping()) {
            if (phy.bw > 0) {
                ChanInfoReq wide{};
                wide.controlCh = ch; wide.centerCh = phy.centerCh; wide.bw = phy.bw;
                wide.txStreams = 2; wide.rxStreams = 0x03; wide.channelBand = band;
                bool wideOk = sendCeCmd(0x00004eedu, &wide, sizeof(wide));
                if (wideOk) {
                    wide.rxStreams = 2;
                    wideOk = sendCeCmd(0x000008edu, &wide, sizeof(wide));
                }
                if (!wideOk) { phy.bw = 0; phy.centerCh = ch; phy.sco = 0; }
            }
            bi.basic.phymode = phy.bssPhymode(band);
            (void)sendUniCmd(0x00020002u, 7, &bi, sizeof(bi));
            rlm.centerCh = phy.centerCh; rlm.bw = phy.bw; rlm.sco = phy.sco;
            (void)sendUniCmd(0x00020002u, 7, &rlm, sizeof(rlm));
            if (phy.he) {
                struct __attribute__((packed)) BssHeReq {
                    uint8_t bssIdx, pad[3];
                    uint16_t heTag, heLen, heRtsThres;
                    uint8_t hePeDuration, suDisable;
                    uint16_t maxNssMcs[3];
                    uint8_t rsv1[2];
                    uint16_t colorTag, colorLen;
                    uint8_t colorEnable, bssColor, rsv2[2];
                } heBss{};
                heBss.heTag = 5u; heBss.heLen = 16u;
                heBss.heRtsThres = phy.heRtsThres ? phy.heRtsThres : 1023u;
                heBss.hePeDuration = phy.hePeDuration ? phy.hePeDuration : 4u;
                heBss.maxNssMcs[0] = 0xfffau;
                heBss.maxNssMcs[1] = (band == 1u && phy.bw == 3u) ? 0xfffau : 0xffffu;
                heBss.maxNssMcs[2] = 0xffffu;
                heBss.colorTag = 4u; heBss.colorLen = 8u;
                heBss.colorEnable = phy.heBssColorEnable ? 1u : 0u;
                heBss.bssColor = phy.heBssColor;
                (void)sendUniCmd(0x00020002u, 7, &heBss, sizeof(heBss));
            }
        }

        // 4a-2. Pure-kernel WPA2 4-Way Handshake (AKM 2 / AKM 6 + PMF + CCMP/TKIP GTK)
        if (useWpa2) {
            if (!runWpa2Handshake(5000)) {
                IOLog("AeroMTK: WPA2 4-Way Handshake FAILED ch=%u akm=%u m1=%u m3=%u\n",
                      ch, wpa2_.akm, wpa2_.m1_count, wpa2_.m3_count);
                sendDeauth(mac, target.bssid);
                kwpa2_wipe(&wpa2_, sizeof(wpa2_));
                return false;
            }
            IOLog("AeroMTK: WPA2 4-Way Handshake PASS akm=%u pmf=%u grp=%u gtk=%u igtk=%u\n",
                  wpa2_.akm, wpa2_.pmf, wpa2_.group_cipher, wpa2_.have_gtk, wpa2_.have_igtk);
        }

        // 4b. Two-step STA_REC (WCID=1) for firmware hardware RA & BlockAck
        const int signal = joinSignal_.current(target.rssi);
        staRecActive_ = false;
        qosActive_ = false;
        txBaActive_ = false;
        if (updateStaRec(target.bssid, aid, band, signal, phy, true)) {
            staRecActive_ = true;
            qosActive_ = (phy.wmm || phy.ht);
        }

        // 4c. MT7922 CONNAC2 hardware WPA2 offload (STA_REC_KEY_V2) with automatic SW fallback
        if (useWpa2 && wpa2_.stage == KWPA2_READY && staRecActive_) {
            installHwKeys(target.bssid, aid);
        }

        // 5. Switch to station RX and configure unicast rate
        sn.enable = 0;
        if (!sendUniCmd(0x00020024u, 7, &sn, sizeof(sn))) {
            clearHwKeys(target.bssid);
            if (staRecActive_) {
                PhyProfile empty{};
                (void)updateStaRec(target.bssid, 0, band, -70, empty, false);
                staRecActive_ = false;
                qosActive_ = false;
                txBaActive_ = false;
            }
            sendDeauth(mac, target.bssid);
            kwpa2_wipe(&wpa2_, sizeof(wpa2_));
            return false;
        }
        NativeRate rate = staRecActive_
            ? NativeRate{NativeRate::kAutoRateWcid1, phy.peakMbps(band)}
            : NativeRate::selectForPhy(signal, phy);
        if (!setRateCode(rate.code)) {
            rate = NativeRate::select(signal);
            (void)setRateCode(rate.code);
            // Hardware TX offload requires WCID=1 firmware-RA mode; fall back to SW if fixed-rate.
            if (hwCrypto_.ptkActive) {
                clearHwKeys(target.bssid);
                hwCrypto_.fellBack = true;
            }
        }

        curAp_ = target;
        curAp_.rssi = static_cast<int8_t>(signal);
        memcpy(curStaMac_, mac, 6);
        curAid_ = aid;
        curPhyHe_ = phy.he;
        associated_ = true;
        resetSeqDedup();
        rssiTracker_.reset(signal);
        phyTracker_.reset(curAp_.ch, phy, rate.mbps);
        linkWatch_.begin(scanMs());
        roamPolicy_.reset(scanMs());
        if (useWpa2 && wpa2_.stage == KWPA2_READY) {
            memcpy(roamPmk_, wpa2_.pmk, sizeof(roamPmk_));
            roamHasPmk_ = true;
        } else {
            kwpa2_wipe(roamPmk_, sizeof(roamPmk_));
            roamHasPmk_ = false;
        }
        const auto& snap = phyTracker_.snapshot();

        // Populate link info for macOS Skywalk
        bzero(&linkOut, sizeof(linkOut));
        linkOut.up = 1;
        memcpy(linkOut.bssid, curAp_.bssid, 6);
        linkOut.channel = curAp_.ch;
        linkOut.chFlags = snap.chFlags;
        linkOut.rssi = static_cast<int16_t>(signal);
        linkOut.rateMbps = snap.rateMbps;
        linkOut.ssidLen = curAp_.ssidLen;
        if (curAp_.ssidLen > 0) memcpy(linkOut.ssid, curAp_.ssid, curAp_.ssidLen);
        memcpy(linkOut.localMac, mac, 6);
        linkOut.reserved[0] = rz616_pack_phy_info(snap.phyMode, snap.nss);
        linkOut.reserved[1] = snap.mcs;

        IOLog("AeroMTK: UP ch=%u bw=%u he=%u wpa2=%u hwcrypto=%s rssi=%d rate=%uMbps wcid1=%u qos=%u\n",
              curAp_.ch, airport_phy::bwToMhz(phy.bw),
              phy.he ? 1u : 0u, useWpa2 ? 1u : 0u, hwCryptoMode(), signal, rate.mbps,
              staRecActive_ ? 1u : 0u, qosActive_ ? 1u : 0u);

        // Initiate TX BlockAck (ADDBA Req) on TID=0 (256-window for HE, 64 for HT/VHT)
        // and arm bounded retry in case AP drops it
        txBaDialogToken_ = 1u;
        txBaRetries_ = 0u;
        txBaNextReqMs_ = scanMs() + 5000ULL;
        if (staRecActive_ && qosActive_ && rate.code == NativeRate::kAutoRateWcid1) {
            uint8_t addbaReq[33];
            buildAddbaReq(addbaReq, curAp_.bssid, mac, txBaDialogToken_, 0u, maxBaWin());
            (void)rb_->rings().submit(rb_->io(), addbaReq, sizeof(addbaReq));
        }
        wpaGuard.w = nullptr;
        return true;
    }

    void disconnect(const uint8_t mac[6]) {
        txPending_.clear();
        kwpa2_wipe(&wpa2_, sizeof(wpa2_));
        kwpa2_wipe(roamPmk_, sizeof(roamPmk_));
        roamHasPmk_ = false;
        phyTracker_.clear();
        linkWatch_.stop();
        if (!associated_) {
            hwCrypto_.reset();
            bmcStaRecActive_ = false;
            curAid_ = 0;
            return;
        }
        if (window_.active()) {
            if (window_.needsCancel()) {
                airport_scan::CancelRequest req{window_.seq, 0, {0, 0}};
                (void)sendCeCmd(0x0004001bu, &req, sizeof(req), true);
            }
            ++onlineScanCancelCount_;
            window_.finish();
        }
        clearHwKeys(curAp_.bssid);
        (void)setRateCode(0x4bu);
        if (staRecActive_) {
            PhyProfile empty{};
            (void)updateStaRec(curAp_.bssid, 0, (curAp_.ch <= 14) ? 0u : 1u, -70, empty, false);
            staRecActive_ = false;
            qosActive_ = false;
            txBaActive_ = false;
        }
        sendDeauth(mac, curAp_.bssid);
        for (int i = 0; i < 20; ++i) {
            uint32_t dummy = 0;
            (void)pollWaSkipTxFree(rxBuf_, sizeof(rxBuf_), dummy);
            IOSleep(1);
        }
        associated_ = false;
        curPhyHe_ = false;
        hwCrypto_.reset();
        bmcStaRecActive_ = false;
        curAid_ = 0;
        txBaRetries_ = 0u;
        txBaNextReqMs_ = 0u;
    }

    // Evaluates conservative weak-signal same-SSID roaming.
    airport_link::RoamPolicy::Decision evaluateRoam(Mt7922ScanAp& targetOut) {
        if (!associated_) return {};
        if (curAp_.wpa2 && !roamHasPmk_) return {};
        const auto dec = roamPolicy_.evaluate(curAp_, liveRssi(), aps_, apCount_, scanMs());
        if (dec.action == airport_link::RoamPolicy::Action::Roam && dec.targetIdx < apCount_) {
            targetOut = aps_[dec.targetIdx];
        }
        return dec;
    }

    void recordRoamProbe() { roamPolicy_.recordProbe(scanMs()); }
    void recordRoamSuccess() { roamPolicy_.recordRoamSuccess(scanMs()); }
    void recordRoamFailure(const uint8_t bssid[6]) { roamPolicy_.recordRoamFailure(bssid, scanMs()); }

    // Attempts same-SSID roam using cached derived PMK (or open), with automatic one-shot
    // fallback restore to prevAp if the new BSSID fails. Always wipes temporary stack PMK.
    bool roamWithRestore(const uint8_t mac[6], const Mt7922ScanAp& target,
                         const Mt7922ScanAp& prevAp, rz616_wifi_link_info& linkOut,
                         bool& restoredOut) {
        restoredOut = false;
        const bool usePmk = target.wpa2;
        if (usePmk && !roamHasPmk_) return false;
        uint8_t pmk[32] = {};
        struct PmkWipe {
            uint8_t* p;
            ~PmkWipe() { kwpa2_wipe(p, 32u); }
        } wipe{pmk};
        if (usePmk) memcpy(pmk, roamPmk_, sizeof(pmk));

        const uint8_t* kptr = usePmk ? pmk : nullptr;
        const uint32_t klen = usePmk ? 32u : 0u;
        const uint32_t ktype = usePmk ? 6u : 0u; // binary PMK

        if (connectNetwork(mac, target, kptr, klen, ktype, linkOut)) {
            return true;
        }
        IOLog("AeroMTK: roam to ch=%u failed, restoring previous AP ch=%u\n",
              target.ch, prevAp.ch);
        if (connectNetwork(mac, prevAp, kptr, klen, ktype, linkOut)) {
            restoredOut = true;
            return true;
        }
        return false;
    }

    // Drives MT7922 TXS NULL-Data silent link loss monitor.
    // Returns true if the link was declared lost and hardware was disconnected.
    bool tickLinkWatch(const uint8_t mac[6]) {
        if (!associated_ || !rb_ || !rb_->active() || !mac) return false;
        const uint64_t now = scanMs();
        if (window_.active()) {
            // Do not probe while off-channel scanning; reset timer cleanly.
            linkWatch_.pause(now);
            return false;
        }
        const auto act = linkWatch_.tick(now);
        if (act == airport_link::LinkWatch::Action::Send) {
            uint8_t probe[rz616::link_probe::Bytes];
            const uint64_t ap = rz616::link_probe::address(curAp_.bssid);
            const uint64_t local = rz616::link_probe::address(mac);
            const uint8_t pid = linkWatch_.probeId();
            if (!rz616::link_probe::make(probe, ap, local, pid) ||
                !rb_->rings().submit(rb_->io(), probe, sizeof(probe), pid)) {
                linkWatch_.pause(now);
            }
            return false;
        }
        if (act == airport_link::LinkWatch::Action::Lost) {
            IOLog("AeroMTK: silent link loss detected (ack=%u noAck=%u)\n",
                  linkWatch_.ackCount(), linkWatch_.noAckCount());
            disconnect(mac);
            return true;
        }
        return false;
    }

    // Re-negotiates TID=0 TX BlockAck after a missed initial ADDBA or peer DELBA
    // (bounded to 3 retries per disconnect/DELBA cycle to avoid spamming non-BA APs).
    void tickTxBa(const uint8_t mac[6]) {
        if (!associated_ || !staRecActive_ || !qosActive_ || txBaActive_ ||
            window_.active() || !rb_ || !rb_->active() || !mac) return;
        if (curRateCode_ != NativeRate::kAutoRateWcid1) return;
        if (txBaRetries_ >= 3u) return;
        const uint64_t now = scanMs();
        if (now < txBaNextReqMs_) return;
        if (++txBaDialogToken_ == 0u) txBaDialogToken_ = 1u;
        ++txBaRetries_;
        txBaNextReqMs_ = now + 10000ULL;
        uint8_t addbaReq[33];
        buildAddbaReq(addbaReq, curAp_.bssid, mac, txBaDialogToken_, 0u, maxBaWin());
        (void)rb_->rings().submit(rb_->io(), addbaReq, sizeof(addbaReq));
    }

    void flushTxDoorbell() {
        if (!rb_ || !rb_->active()) return;
        (void)rb_->rings().flushTxDoorbell(rb_->io());
    }

    airport_tx::Result flushDeferredTx(bool deferDoorbell = false) {
        if (!associated_ || !rb_ || !rb_->active()) {
            txPending_.clear();
            return airport_tx::Result::Idle;
        }
        return txPending_.flushEx(scanMs(), [&](const uint8_t* frame, uint32_t len, bool hwEnc) {
            const bool ok = submitFrame(frame, len, hwEnc, deferDoorbell);
            if (ok && hwEnc) hwCrypto_.onHwTxOk();
            return ok;
        });
    }

    // Encapsulates an Ethernet frame stored at (bufWithHeadroom + kTxHeadroom) into an
    // 802.11 + LLC/SNAP frame in-place without copying the payload bytes.
    airport_tx::Result transmitEthernetInPlace(const uint8_t mac[6], uint8_t* bufWithHeadroom, uint32_t ethLen,
                                               bool deferDoorbell = false) {
        if (!associated_ || !rb_ || !rb_->active() || !bufWithHeadroom || ethLen < 14u || txPending_.active()) {
            ++txDropSubmitInvalid_;
            return airport_tx::Result::Dropped;
        }
        const size_t payloadLen = ethLen - 14u;
        const size_t hdrLen = qosActive_ ? 26u : 24u;
        const size_t totalLen = hdrLen + 8u + payloadLen;
        if (totalLen + 16u > RzRings::TxPayloadBytes || totalLen > sizeof(txBuf_)) {
            ++txDropSubmitInvalid_;
            return airport_tx::Result::Dropped;
        }
        uint8_t da[6];
        memcpy(da, bufWithHeadroom + kTxHeadroom, 6);
        // EtherType (bytes 12..13) + payload (14..ethLen-1) already sit contiguously at
        // offset (kTxHeadroom + 12 = 32); write 802.11 header + 6B LLC prefix immediately before.
        const size_t startOff = (kTxHeadroom + 12u) - (hdrLen + 6u);
        uint8_t* f = bufWithHeadroom + startOff;
        bzero(f, hdrLen + 6u);
        f[0] = qosActive_ ? 0x88u : 0x08u;
        f[1] = 0x01u; // ToDS=1
        memcpy(f + 4, curAp_.bssid, 6);
        memcpy(f + 10, mac, 6);
        memcpy(f + 16, da, 6);
        f[hdrLen + 0] = 0xaa; f[hdrLen + 1] = 0xaa; f[hdrLen + 2] = 0x03;

        const uint8_t* wire = f;
        uint32_t wireLen = static_cast<uint32_t>(totalLen);
        bool useHwEnc = false;
        if (wpa2_.stage == KWPA2_READY) {
            if (canUseHwTxCrypto()) {
                // Hardware CCMP offload: set FC.Protected=1, keep plaintext LLC+payload,
                // and let MT7922 insert the CCMP IV/PN and 8-byte MIC via WCID=1 WTBL.
                f[1] = 0x41u;
                useHwEnc = true;
            } else {
                const size_t elen = kwpa2_ccmp_encrypt_rk(&wpa2_.tk_rk, wpa2_.tx_pn++, 0,
                                                          f, totalLen, cryptoTxBuf_, sizeof(cryptoTxBuf_));
                if (elen < 24u || elen > RzRings::TxPayloadBytes) {
                    ++txDropSubmitCrypto_;
                    return airport_tx::Result::Dropped;
                }
                wire = cryptoTxBuf_;
                wireLen = static_cast<uint32_t>(elen);
            }
        } else if (wpa2_.stage != KWPA2_OFF) {
            ++txDropSubmitCrypto_;
            return airport_tx::Result::Dropped;
        }
        const auto res = txPending_.submitOrDeferEx(scanMs(), wire, wireLen, useHwEnc,
                                                    [&](const uint8_t* frame, uint32_t len, bool hwEnc) {
            const bool ok = submitFrame(frame, len, hwEnc, deferDoorbell);
            if (ok && hwEnc) hwCrypto_.onHwTxOk();
            return ok;
        });
        if (res == airport_tx::Result::Dropped) ++txDropSubmitInvalid_;
        return res;
    }

    airport_tx::Result transmitEthernetOrDefer(const uint8_t mac[6], const uint8_t* eth, uint32_t ethLen) {
        if (!associated_ || !rb_ || !rb_->active() || !eth || ethLen < 14u ||
            kTxHeadroom + ethLen > sizeof(txBuf_) || txPending_.active()) {
            ++txDropSubmitInvalid_;
            return airport_tx::Result::Dropped;
        }
        memcpy(txBuf_ + kTxHeadroom, eth, ethLen);
        return transmitEthernetInPlace(mac, txBuf_, ethLen);
    }

    bool transmitEthernet(const uint8_t mac[6], const uint8_t* eth, uint32_t ethLen) {
        return transmitEthernetOrDefer(mac, eth, ethLen) == airport_tx::Result::Sent;
    }

    // Fast WA ring drain to recycle TX_FREE tokens immediately when TX hits backpressure.
    bool pollWaOnline(const uint8_t mac[6], EthDeliverFn deliver, void* ctx, bool& peerLeftOut) {
        peerLeftOut = false;
        if (!associated_ || !rb_ || !rb_->active()) return false;
        bool didWork = false;
        // Bound by raw descriptors, not just delivered packets. Dense
        // TX_FREE runs must not monopolize the worker while scanning.
        uint32_t budget = window_.active() ? 64u : 128u;
        const uint32_t before = txFreeConsumed_;
        while (budget && associated_ && !isStopping()) {
            uint32_t rxLen = 0;
            if (!pollWaSkipTxFree(rxBuf_, sizeof(rxBuf_), rxLen, &budget) || rxLen == 0) break;
            didWork = true;
            if (processOnlineRxFrame(1, rxBuf_, rxLen, mac, deliver, ctx, peerLeftOut))
                return true;
        }
        return didWork || txFreeConsumed_ != before;
    }

    // In a scan, service the small WM ring first and check WA after a
    // short data burst. At collection expiry allow a single complete data
    // ring traversal, even if an event is behind a burst of ordinary frames.
    bool pollOnlineRx(const uint8_t mac[6], EthDeliverFn deliver, void* ctx, bool& peerLeftOut) {
        peerLeftOut = false;
        if (!associated_ || !rb_ || !rb_->active() || isStopping()) return false;
        const bool pending = window_.collecting() && !window_.fwDone;
        const bool finalPoll = pending && scanNeedsFinalPoll();
        bool didWork = false;
        auto drainWm = [&] {
            for (int i = 0; i < 16 && associated_ && !isStopping(); ++i) {
                uint32_t len = 0;
                if (!pollControl(false, rxBuf_, sizeof(rxBuf_), &len) || !len)
                    break;
                didWork = true;
                (void)observeScanEvent(1u, rxBuf_, len);
            }
        };
        auto drainWa = [&] {
            if (pollWaOnline(mac, deliver, ctx, peerLeftOut)) didWork = true;
        };
        if (pending) drainWm();
        // Keep the non-scanning 2 x 64 fast path. A short first burst
        // advances TX_FREE and scan event handling under RX saturation.
        uint32_t remaining = finalPoll ? 256u : 128u;
        bool checkWa = pending;
        while (remaining && associated_ && !isStopping() && !peerLeftOut) {
            const uint32_t cap = checkWa ? 32u : 64u;
            const uint32_t limit = remaining < cap ? remaining : cap;
            uint32_t processed = 0;
            const bool ok = rb_->rings().pollDirect(rb_->io(), limit,
                [&](const uint8_t* pkt, uint32_t rxLen) -> bool {
                    traceRx(3u, pkt, rxLen);
                    if (rxLen > rz616::batch::RxLimit) ++rxOversizeRecovered_;
                    didWork = true;
                    if (processOnlineRxFrame(0, pkt, rxLen, mac, deliver, ctx, peerLeftOut))
                        return false;
                    return associated_ && !isStopping();
                }, &processed);
            if (peerLeftOut || isStopping() || !associated_) return didWork;
            if (checkWa) {
                checkWa = false;
                drainWa();
                if (peerLeftOut) return true;
            }
            if (!ok || processed != limit) break;
            remaining -= limit;
            if (finalPoll && window_.fwDone) break;
        }
        if (peerLeftOut || isStopping() || !associated_) return didWork;
        if (!pending || (finalPoll && !window_.fwDone)) {
            drainWa();
            if (!peerLeftOut) drainWm();
        }
        if (finalPoll && window_.fwDone) ++scanDeadlineHits_;
        return didWork;
    }

private:
    // CONNAC2 RXD0 bits 31:27 identify RX_EVENT. Bits 19:16 == 1
    // select a normal MCU frame, even if its bytes resemble an event.
    static bool normalMcuFrame(const uint8_t* p) {
        return (p[3] >> 3) == 7u && (p[2] & 15u) == 1u;
    }
    static bool nativeScanEvent(const uint8_t* p, uint32_t n) {
        if (n < 40u || (p[3] >> 3) != 7u || normalMcuFrame(p)) return false;
        const uint32_t bytes = 24u + rdLe16(p + 24);
        if (bytes > n || bytes < 40u) return false;
        if (bytes != n) {
            // Only accept word padding corroborated by both wire lengths.
            if (rdLe16(p) != bytes || ((bytes + 3u) & ~3u) != n) return false;
            for (uint32_t i = bytes; i < n; ++i) if (p[i]) return false;
        }
        return (p[28] == kEvtScanDone && bytes >= 42u) || p[28] == 0x11u;
    }
    // Compatibility path for other WA descriptors.
    static bool waControlKind(uint32_t kind) {
        return kind != 0 && kind != 2 && kind != 6 && kind != 7 && kind != 8;
    }
    static bool scanEnvelope(const uint8_t* p, uint32_t n, bool wa) {
        if (n < 32u) return false;
        if ((p[3] >> 3) == 7u) return nativeScanEvent(p, n);
        if (p[26] != 0) return false;
        if (p[27] == 0xe0u) return true;
        if (p[27] != 0 || (uint32_t(p[24]) | (uint32_t(p[25]) << 8)) != n - 24u)
            return false;
        const uint32_t kind = p[3] >> 3;
        if (wa ? !waControlKind(kind) : kind != 4u) return false;
        return (p[28] == kEvtScanDone && n >= 42u) ||
               (wa && p[28] == 0x11u && n >= 40u);
    }
    void traceRx(uint8_t source, const uint8_t* p, uint32_t n) {
        if (!window_.active()) return;
        auto& t = scanTrace_;
        if (source == 1) ++t.wm;
        else if (source == 2) ++t.wa;
        else ++t.data;
        if (n < 4u) return;
        const uint32_t kind = p[3] >> 3;
        if (kind == 7u) {
            if (normalMcuFrame(p)) { ++t.normalMcu; return; }
            ++t.rxEvents;
        }
        if (n < 29u) return;
        const bool tagged = p[26] == 0 && p[27] == 0xe0u;
        // Mixed rings carry ordinary data and TX_FREE. Do not log arbitrary
        // bytes from a frame, or read a clock for every data packet.
        if (source != 1 && kind != 7u && kind != 4u && !(source == 2 && waControlKind(kind)) &&
            (!tagged || kind == 6u)) return;
        if (p[28] != kEvtScanDone && p[28] != 0x11u && p[28] != 0x23u) return;
        if (kind == 7u && p[28] != 0x23u) {
            if (!nativeScanEvent(p, n)) ++t.badEventLen;
            else if (rdLe16(p + 24) != n - 24u) ++t.padded;
        }
        const uint32_t header = (uint32_t(source) << 24) | (kind << 19) |
            (uint32_t(tagged) << 18) | (uint32_t(p[28]) << 12) | (n > 4095u ? 4095u : n);
        const uint64_t now = scanMs();
        t.last = header;
        t.lastMs = now >= window_.start ? uint32_t(now - window_.start) : 0;
        if (p[28] == kEvtScanDone) {
            ++t.candidates;
            t.doneLen = kind == 7u ? rdLe16(p + 24) : 0u;
            t.done = header;
            t.doneMs = t.lastMs;
        }
    }
    bool pollControl(bool wa, uint8_t* buf, uint32_t cap, uint32_t* n) {
        const bool ok = rb_->mcu().pollMcuEvent(rb_->io(), wa, buf, cap, n);
        if (ok && *n && *n <= cap) traceRx(wa ? 2u : 1u, buf, *n);
        return ok;
    }

    // WM is dedicated to MCU events. WA and data also carry 802.11 frames.
    // Record the last completion separately: later BSS events can overwrite
    // the general diagnostic before the next metrics snapshot.
    bool observeScanEvent(uint8_t source, const uint8_t* p, uint32_t n) {
        if (n < 32u) return false;
        if ((p[3] >> 3) == 7u && !nativeScanEvent(p, n)) return false;
        const bool completion = p[28] == kEvtScanDone;
        if (completion && n < 42u) ++scanShort_;
        if (completion && n >= 42u && !window_.active()) ++scanIdle_;
        if (window_.active()) {
            if (p[28] == 0x11u) {
                ++scanAbsence_;
                // Only the device's BSS 0 on a control ring can change timing.
                if (source != 3u && n >= 40u && p[36] == 0u && p[37] <= 1u &&
                    scanEnvelope(p, n, source == 2u))
                    window_.noteBssState(scanMs(), p[37] != 0u);
            }
            // Only export sequence and channel fields of scan completions.
            const uint8_t seq = completion && n >= 37u ? p[36] : 0u;
            const uint8_t count = completion && n >= 41u ? p[40] : 0u;
            lastScanEvtDiag_ = (static_cast<uint32_t>(source) << 24) |
                               (static_cast<uint32_t>(p[28]) << 16) |
                               (static_cast<uint32_t>(seq) << 8) | count;
            if (completion && n >= 42u) {
                lastScanDoneEvt_ = lastScanEvtDiag_;
                ++scanTrace_.routed;
                const bool pending = window_.collecting() && !window_.fwDone;
                window_.markFirmwareDone(seq, count);
                if (pending && window_.fwDone) ++scanTrace_.accepted;
            }
        }
        return completion;
    }

    // Processes one raw MT7922 RX descriptor record. Returns true iff peerLeftOut triggered.
    bool processOnlineRxFrame(int ring, const uint8_t* pkt, uint32_t rxLen,
                              const uint8_t mac[6], EthDeliverFn deliver, void* ctx,
                              bool& peerLeftOut) {
        if (!pkt || rxLen < 4u) return false;
        const uint32_t kind = rdLe32(pkt) >> 27;
        // Never feed a firmware event to the 802.11 parser. A flag-1
        // frame instead proceeds directly to the ordinary data path.
        if (kind == 7u && !normalMcuFrame(pkt)) {
            (void)observeScanEvent(ring == 1 ? 2u : 3u, pkt, rxLen);
            return false;
        }
        // Check a framed WA completion before the TX status fast path.
        // Require a full CONNAC2 envelope and a consistent MCU payload length.
        if (ring == 1 && kind == 0u && rxLen >= 42u && pkt[26] == 0 &&
            pkt[27] == 0xe0u && pkt[28] == kEvtScanDone &&
            (static_cast<uint32_t>(pkt[24]) | (static_cast<uint32_t>(pkt[25]) << 8)) == rxLen - 24u) {
            (void)observeScanEvent(2u, pkt, rxLen);
            return false;
        }
        if (kind == 0u) {
            linkWatch_.onTxs(pkt, rxLen, scanMs());
            return false;
        }
        if (kind != 7u && (ring == 1 || kind != 2u)) {
            // MT7922 CONNAC2 MCU_EVENT_SCAN_DONE (eid=0x0d) arrives on WA ring
            // (or non-data MCU packet) with pkt_type_id=0xe000. Detect it BEFORE
            // filtering by kind so each command can complete immediately.
            const bool framed = scanEnvelope(pkt, rxLen, ring == 1);
            // The broad WA fallback below must never bypass validation.
            if (rxLen >= 29u && pkt[28] == kEvtScanDone && !framed &&
                (kind == 4u || (ring == 1 && waControlKind(kind)))) return false;
            const bool isMcuPkt = (rxLen >= 32u) &&
                (framed || (pkt[28] != kEvtScanDone && pkt[28] != 0x11u &&
                 ring == 1 && kind != 2u &&
                 (kind != 8u || rxdFrameOffset(pkt, rxLen) == 0u)));
            if (isMcuPkt && observeScanEvent(ring == 1 ? 2u : 3u, pkt, rxLen)) return false;
            if (ring == 1 && kind != 2u && kind != 7u && kind != 8u) return false;
        }
        if (kind != 2u && kind != 7u && kind != 8u) return false;
        if (rxLen >= 24u && wpa2_.stage == KWPA2_READY) {
            const uint32_t rxd1 = rdLe32(pkt + 4u);
            if ((rxd1 & ((1u << 25) | (1u << 26))) && !(rxd1 & (1u << 27))) {
                const uint32_t wcid = rxd1 & 0x3ffu;
                if (wcid == airport_hwcrypto::kWcidAp || wcid == airport_hwcrypto::kWcidBmc) {
                    ++wpa2_.decrypt_err;
                    const bool isBmc = (wcid == airport_hwcrypto::kWcidBmc);
                    const auto act = hwCrypto_.onHwRxError(isBmc);
                    if (act == airport_hwcrypto::RuntimeGuard::FallbackAction::DisableGtkOnly) {
                        disableHwGtkOnly();
                    } else if (act == airport_hwcrypto::RuntimeGuard::FallbackAction::DisableAllToSw) {
                        fallbackToSwCrypto();
                    }
                }
                return false;
            }
        }
        const size_t off = rxdFrameOffset(pkt, rxLen);
        if (off == 0 || rxLen - off < 26) return false;
        const uint8_t* f = pkt + off;
        const size_t flen = rxLen - off;

        // Management traffic shares the existing DATA/WA consumer.
        if (f[0] == 0x80u || f[0] == 0x50u) {
            uint8_t csaCh = 0;
            if (f[0] == 0x80u &&
                airport_link::parseCsaChannel(f, flen, curAp_.bssid, curAp_.ch, csaCh)) {
                ++csaEvents_;
                IOLog("AeroMTK: CSA beacon ch %u -> %u\n", curAp_.ch, csaCh);
                disconnect(mac);
                peerLeftOut = true;
                return true;
            }
            const bool sweeping = window_.collecting();
            if ((!sweeping || window_.frames < 4096) &&
                airport_scan::validNeighbor(f, flen, curAp_.bssid, sweeping ? 0 : curAp_.ch)) {
                if (sweeping) ++window_.frames;
                parseBeaconOrProbe(pkt, rxLen);
            }
            return false;
        }

        // Channel Switch / Extended CSA Action frame from associated AP
        if (f[0] == 0xd0u) {
            uint8_t csaCh = 0;
            if (airport_link::parseCsaChannel(f, flen, curAp_.bssid, curAp_.ch, csaCh)) {
                ++csaEvents_;
                IOLog("AeroMTK: CSA action ch %u -> %u\n", curAp_.ch, csaCh);
                disconnect(mac);
                peerLeftOut = true;
                return true;
            }
        }

        // Deauth (0xc0) / Disassoc (0xa0) from associated AP
        if ((f[0] == 0xc0u || f[0] == 0xa0u) && (f[1] & 0x03u) == 0u &&
            memcmp(f + 10, curAp_.bssid, 6) == 0 &&
            (memcmp(f + 4, mac, 6) == 0 || (f[4] & 1u) != 0)) {
            IOLog("AeroMTK: peer deauth/disassoc fc0=0x%02x reason=%u\n",
                  f[0], rdLe16(f + 24));
            disconnect(mac);
            peerLeftOut = true;
            return true;
        }

        // Bidirectional ADDBA / DELBA (up to 256-window for Wi-Fi 6 HE, 64 for HT/VHT)
        if (staRecActive_) {
            AddbaAction ba{};
            if (parseAddbaAction(f, flen, curAp_.bssid, mac, ba)) {
                const uint16_t capWin = maxBaWin();
                if (ba.action == 0u) {
                    const uint16_t win = (ba.winsize == 0u || ba.winsize > capWin) ? capWin : ba.winsize;
                    if (updateStaRecBa(ba.tid, ba.ssn, win, true, false)) {
                        uint8_t resp[33];
                        buildAddbaResp(resp, curAp_.bssid, mac, ba.token, 0u, ba.tid, win);
                        (void)rb_->rings().submit(rb_->io(), resp, sizeof(resp));
                    }
                } else if (ba.action == 1u && ba.tid == 0u) {
                    if (ba.status == 0u) {
                        const uint16_t win = (ba.winsize == 0u || ba.winsize > capWin) ? capWin : ba.winsize;
                        if (updateStaRecBa(0u, 0u, win, true, true)) {
                            (void)setRateCode(NativeRate::kAutoRateWcid1Ba);
                            txBaActive_ = true;
                            txBaRetries_ = 0u;
                            IOLog("AeroMTK: TX BA active tid=0 win=%u\n", win);
                        }
                    } else {
                        txBaNextReqMs_ = scanMs() + 30000ULL;
                    }
                } else if (ba.action == 2u) {
                    const bool isRxBa = ba.initiator;
                    (void)updateStaRecBa(ba.tid, 0u, 0u, false, !isRxBa);
                    if (!isRxBa && ba.tid == 0u && txBaActive_) {
                        txBaActive_ = false;
                        txBaRetries_ = 0u;
                        txBaNextReqMs_ = scanMs() + 5000ULL;
                        (void)setRateCode(NativeRate::kAutoRateWcid1);
                    }
                }
                return false;
            }
        }

        // Data frames from associated AP (FromDS=1, ToDS=0)
        if ((f[0] != 0x08u && f[0] != 0x88u) || (f[1] & 0x03u) != 0x02u) return false;
        if ((f[22] & 0x0fu) != 0u) return false;
        if (memcmp(f + 10, curAp_.bssid, 6) != 0) return false;
        const bool isMcast = (f[4] & 1u) != 0;
        if (!isMcast && memcmp(f + 4, mac, 6) != 0) return false;

        const auto sec = airport_hwcrypto::parseRxdSec(pkt, rxLen, off);
        const uint8_t* plainF = f;
        size_t plainLen = flen;
        if (wpa2_.stage == KWPA2_OFF) {
            if (f[1] & 0x40u) return false;
        } else if (wpa2_.stage == KWPA2_READY) {
            if (!(f[1] & 0x40u)) {
                if (kwpa2_is_eapol(f, flen)) handleOnlineEapol(f, flen);
                return false;
            }
            if (sec.hwDecrypted) {
                if (!airport_hwcrypto::acceptHwReplay(wpa2_, isMcast, static_cast<uint8_t>(kwpa2_tid(f)),
                                                      sec.hasPn, sec.pn, sec.amsduFmt)) {
                    ++wpa2_.replay_drop;
                    return false;
                }
                hwCrypto_.onHwRxOk(isMcast);
                ++wpa2_.decrypt_ok;
                if (kwpa2_is_eapol(f, flen)) {
                    if (flen <= sizeof(cryptoRxBuf_)) {
                        memcpy(cryptoRxBuf_, f, flen);
                        cryptoRxBuf_[1] &= static_cast<uint8_t>(~0x40u);
                        handleOnlineEapol(cryptoRxBuf_, flen);
                    }
                    return false;
                }
                plainF = f;
                plainLen = flen;
            } else {
                uint64_t pn = 0;
                uint8_t kid = 0;
                size_t decLen = 0;
                if (isMcast) {
                    if (!wpa2_.have_gtk) return false;
                    decLen = (wpa2_.group_cipher == 2u)
                        ? kwpa2_tkip_decrypt(wpa2_.gtk, f, flen, &pn, &kid, cryptoRxBuf_, sizeof(cryptoRxBuf_))
                        : kwpa2_ccmp_decrypt_rk(&wpa2_.gtk_rk, f, flen, &pn, &kid, cryptoRxBuf_, sizeof(cryptoRxBuf_));
                } else {
                    decLen = kwpa2_ccmp_decrypt_rk(&wpa2_.tk_rk, f, flen, &pn, &kid, cryptoRxBuf_, sizeof(cryptoRxBuf_));
                }
                if (decLen == 0) {
                    ++wpa2_.decrypt_err;
                    return false;
                }
                if (isMcast) {
                    if (!pn || pn <= wpa2_.rx_pn_bcast) {
                        ++wpa2_.replay_drop;
                        return false;
                    }
                    wpa2_.rx_pn_bcast = pn;
                } else {
                    if (!kwpa2_unicast_replay_accept(&wpa2_, kwpa2_tid(f), pn)) {
                        ++wpa2_.replay_drop;
                        return false;
                    }
                }
                ++wpa2_.decrypt_ok;
                if (kwpa2_is_eapol(cryptoRxBuf_, decLen)) {
                    handleOnlineEapol(cryptoRxBuf_, decLen);
                    return false;
                }
                plainF = cryptoRxBuf_;
                plainLen = decLen;
            }
        } else {
            return false;
        }

        rssiTracker_.observe(rxdRssi(pkt, rxLen, off));
        linkWatch_.receivedData(scanMs());
        if (!isMcast) {
            phyTracker_.observeUnicastData(airport_phy::parsePrxvRate(pkt, rxLen, off));
        }

        const bool hwSplitAmsdu = (sec.amsduFmt != 0u);
        const bool isQos = (plainF[0] & 0x80u) != 0;
        const uint8_t rxTid = isQos ? static_cast<uint8_t>(plainF[24] & 0x0fu) : 0u;
        const uint16_t seqCtrl = rdLe16(plainF + 22);
        if (!hwSplitAmsdu) {
            uint16_t& prevSeq = isMcast ? lastMcastSeqCtrl_ : lastUcastSeqCtrl_[rxTid];
            if ((plainF[1] & 0x08u) && seqCtrl == prevSeq) return false;
            prevSeq = seqCtrl;
        }
        const size_t hdrLen = (isQos ? 26u : 24u) + ((isQos && (plainF[1] & 0x80u)) ? 4u : 0u);
        if (plainLen < hdrLen + 8u) return false;

        if (isQos && (hwSplitAmsdu || (plainF[24] & 0x80u) != 0)) {
            decodeAmsduSubframes(plainF + hdrLen, plainLen - hdrLen, hwSplitAmsdu,
                [&](const uint8_t* da, const uint8_t* sa, uint8_t hi, uint8_t lo,
                    const uint8_t* payload, size_t plen) {
                    if (14u + plen > sizeof(ethOutBuf_)) return;
                    memcpy(ethOutBuf_, da, 6);
                    memcpy(ethOutBuf_ + 6, sa, 6);
                    ethOutBuf_[12] = hi;
                    ethOutBuf_[13] = lo;
                    memcpy(ethOutBuf_ + 14, payload, plen);
                    if (deliver) deliver(ctx, ethOutBuf_, static_cast<uint32_t>(14u + plen));
                });
            return false;
        }

        const uint8_t* llc = plainF + hdrLen;
        if (llc[0] != 0xaa || llc[1] != 0xaa || llc[2] != 0x03 ||
            llc[3] != 0x00 || llc[4] != 0x00 || llc[5] != 0x00) return false;
        const size_t plen = plainLen - (hdrLen + 8u);
        if (14u + plen > sizeof(ethOutBuf_)) return false;
        memcpy(ethOutBuf_, plainF + 4, 6);
        memcpy(ethOutBuf_ + 6, plainF + 16, 6);
        ethOutBuf_[12] = llc[6];
        ethOutBuf_[13] = llc[7];
        memcpy(ethOutBuf_ + 14, llc + 8u, plen);
        if (deliver) deliver(ctx, ethOutBuf_, static_cast<uint32_t>(14u + plen));
        return false;
    }
    // Centralized MT7922 CONNAC2 MCU command / event IDs
    static constexpr uint32_t kCmdUniDevInfo    = 0x00020001u;
    static constexpr uint32_t kCmdUniBssInfo    = 0x00020002u;
    static constexpr uint32_t kCmdUniStaRec     = 0x00020003u;
    static constexpr uint32_t kCmdUniPowerCtrl  = 0x00020004u;
    static constexpr uint32_t kCmdUniSniffer    = 0x00020024u;
    static constexpr uint32_t kCmdCeStartScan   = 0x00040003u;
    static constexpr uint32_t kCmdCeChanDomain  = 0x0004000fu;
    static constexpr uint32_t kCmdCeCancelScan  = 0x0004001bu;
    static constexpr uint32_t kCmdCeEdca        = 0x0004001du;
    static constexpr uint32_t kCmdCeTxPower     = 0x0004005du;
    static constexpr uint32_t kCmdCeCfg         = 0x000400cau;
    static constexpr uint32_t kCmdExtChanSwitch = 0x000008edu;
    static constexpr uint32_t kCmdExtEfuseMode  = 0x000021edu;
    static constexpr uint32_t kCmdExtMacInit    = 0x000046edu;
    static constexpr uint32_t kCmdExtSetRxPath  = 0x00004eedu;
    static constexpr uint8_t  kEvtScanDone      = 0x0du;

    // Shared packed MT7922 CONNAC2 wire payloads (deduplicated across scan/connect/syncDevInfoMac)
    struct __attribute__((packed)) BssBasicTlv {
        uint16_t tag, len;
        uint8_t  active, omacIdx, hwBssIdx, bandIdx;
        uint32_t connType;
        uint8_t  connState, wmmIdx, bssid[6];
        uint16_t bmcTxWlanIdx, bcnInterval;
        uint8_t  dtimPeriod, phymode;
        uint16_t staIdx, nonhtBasicPhy;
        uint8_t  phymodeExt, pad1;
    };
    struct __attribute__((packed)) BssInfoBasicReq {
        uint8_t     bssIdx, pad[3];
        BssBasicTlv basic;
    };
    struct __attribute__((packed)) SnifferModeReq {
        uint8_t  bandIdx, pad[3];
        uint16_t tag, len;
        uint8_t  enable, pad2[3];
    };
    struct __attribute__((packed)) DevInfoMacReq {
        uint8_t  omacIdx, bandIdx;
        uint16_t pad, tag, len;
        uint8_t  active, pad2, omac[6];
    };
    static_assert(sizeof(BssBasicTlv) == 32u && sizeof(BssInfoBasicReq) == 36u &&
                  sizeof(SnifferModeReq) == 12u && sizeof(DevInfoMacReq) == 16u,
                  "MT7922 CONNAC2 wire struct ABI");

    static inline uint16_t rdLe16(const uint8_t* p) {
        return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
    }
    static inline uint32_t rdLe32(const uint8_t* p) {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    }
    static inline uint32_t rdBe32(const uint8_t* p) {
        return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
    }
    static inline void wrLe16(uint8_t* p, uint16_t v) {
        p[0] = static_cast<uint8_t>(v & 0xffu);
        p[1] = static_cast<uint8_t>(v >> 8);
    }
    static inline void wrLe32(uint8_t* p, uint32_t v) {
        p[0] = static_cast<uint8_t>(v & 0xffu);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
        p[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
        p[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
    }
    static inline uint32_t genRamMode(uint8_t fs) {
        uint32_t m = 0x80000000u;
        if (fs & 1u) m |= 1u | 8u;
        m |= static_cast<uint32_t>((fs >> 1) & 3u) << 1;
        return m;
    }

    bool isStopping() const { return stopping_ && __atomic_load_n(stopping_, __ATOMIC_ACQUIRE); }
    uint8_t nextSeq() { seq_ = static_cast<uint8_t>((seq_ % 15u) + 1u); return seq_; }

    bool submitMcuRetry(bool isFwDl, const void* data, uint32_t len) {
        for (int i = 0; i < 400 && !isStopping(); ++i) {
            if (rb_->mcu().submitMcuCommand(rb_->io(), isFwDl, data, len))
                return true;
            IOSleep(1);
        }
        return false;
    }

    // Polls WA RX ring and ALWAYS feeds MT7922 CONNAC2 kind-6 TX_FREE records
    // into RzRings so the 512 TX tokens are recycled in real time.
    bool pollWaSkipTxFree(uint8_t* buf, uint32_t cap, uint32_t& lenOut, uint32_t* budget = nullptr) {
        lenOut = 0;
        for (int i = 0; i < 128; ++i) {
            if (budget) {
                if (!*budget || isStopping()) return false;
                --*budget;
            }
            uint32_t n = 0;
            if (!pollControl(true, buf, cap, &n) || n == 0)
                return false;
            if (n >= 4 && (buf[3] >> 3) == 6u) {
                if (!rb_->rings().ingestTxFreeRecord(rb_->io(), buf, n)) return false;
                ++txFreeConsumed_;
                txPending_.noteTxFree();
                continue;
            }
            lenOut = n;
            return true;
        }
        return false;
    }

    bool setRateCode(uint32_t code) {
        if (!rb_->rings().setUnicastDataRate(code)) return false;
        curRateCode_ = code;
        return true;
    }

    bool canUseHwTxCrypto() const {
        return hwCrypto_.ptkActive && staRecActive_ &&
               (curRateCode_ == NativeRate::kAutoRateWcid1 ||
                curRateCode_ == NativeRate::kAutoRateWcid1Ba);
    }

    bool submitFrame(const void* data, uint32_t len, bool hwEncrypt, bool deferDoorbell = false) {
        return rb_->rings().submit(rb_->io(), data, len, 0, hwEncrypt, deferDoorbell);
    }

    uint16_t maxBaWin() const { return curPhyHe_ ? 256u : 64u; }

    void installHwKeys(const uint8_t bssid[6], uint16_t aid) {
        hwCrypto_.reset();
        bmcStaRecActive_ = false;
        const size_t ptkLen = airport_hwcrypto::buildKeyUpdate(
            auxBuf_, sizeof(auxBuf_), airport_hwcrypto::kWcidAp, false, true,
            airport_hwcrypto::kCipherAesCcmp, 0u, wpa2_.tk, 16u);
        const bool ptkOk = ptkLen != 0u &&
            sendUniCmd(0x00020003u, 7, auxBuf_, static_cast<uint32_t>(ptkLen));
        kwpa2_wipe(auxBuf_, airport_hwcrypto::kKeyUpdateMsgSize);
        kwpa2_wipe(cmdBuf_, 48u + airport_hwcrypto::kKeyUpdateMsgSize);
        if (!ptkOk) {
            hwCrypto_.fellBack = true;
            IOLog("AeroMTK: STA_REC_KEY_V2 PTK install failed, using SW WPA2\n");
            return;
        }
        hwCrypto_.ptkActive = true;

        if (wpa2_.have_gtk) {
            const size_t bmcLen = airport_hwcrypto::buildBmcStaRecUpdate(
                auxBuf_, sizeof(auxBuf_), bssid, aid, true);
            if (bmcLen != 0u && sendUniCmd(0x00020003u, 7, auxBuf_, static_cast<uint32_t>(bmcLen))) {
                bmcStaRecActive_ = true;
                updateHwGtk();
            }
        }
    }

    void updateHwGtk() {
        if (!bmcStaRecActive_ || !wpa2_.have_gtk) return;
        const bool isTkip = (wpa2_.group_cipher == 2u);
        const uint8_t cipher = isTkip ? airport_hwcrypto::kCipherTkip
                                      : airport_hwcrypto::kCipherAesCcmp;
        const size_t klen = isTkip ? 32u : 16u;
        const size_t msgLen = airport_hwcrypto::buildKeyUpdate(
            auxBuf_, sizeof(auxBuf_), airport_hwcrypto::kWcidBmc, true, true,
            cipher, wpa2_.gtk_id, wpa2_.gtk, klen);
        const bool ok = msgLen != 0u &&
            sendUniCmd(0x00020003u, 7, auxBuf_, static_cast<uint32_t>(msgLen));
        kwpa2_wipe(auxBuf_, airport_hwcrypto::kKeyUpdateMsgSize);
        kwpa2_wipe(cmdBuf_, 48u + airport_hwcrypto::kKeyUpdateMsgSize);
        hwCrypto_.gtkActive = ok;
    }

    void clearHwKeys(const uint8_t bssid[6]) {
        uint8_t kbuf[airport_hwcrypto::kKeyUpdateMsgSize];
        if (hwCrypto_.ptkActive) {
            const size_t n = airport_hwcrypto::buildKeyUpdate(
                kbuf, sizeof(kbuf), airport_hwcrypto::kWcidAp, false, false, 0, 0, nullptr, 0);
            if (n) (void)sendUniCmd(0x00020003u, 7, kbuf, static_cast<uint32_t>(n));
            hwCrypto_.ptkActive = false;
        }
        if (hwCrypto_.gtkActive) {
            const size_t n = airport_hwcrypto::buildKeyUpdate(
                kbuf, sizeof(kbuf), airport_hwcrypto::kWcidBmc, true, false, 0, 0, nullptr, 0);
            if (n) (void)sendUniCmd(0x00020003u, 7, kbuf, static_cast<uint32_t>(n));
            hwCrypto_.gtkActive = false;
        }
        if (bmcStaRecActive_ && bssid) {
            uint8_t bbuf[96];
            const size_t n = airport_hwcrypto::buildBmcStaRecUpdate(bbuf, sizeof(bbuf), bssid, 0, false);
            if (n) (void)sendUniCmd(0x00020003u, 7, bbuf, static_cast<uint32_t>(n));
            bmcStaRecActive_ = false;
        }
    }

    void disableHwGtkOnly() {
        IOLog("AeroMTK: hw-crypto BMC GTK RX err=%u, falling back to SW GTK\n", hwCrypto_.totalErr);
        uint8_t kbuf[airport_hwcrypto::kKeyUpdateMsgSize];
        const size_t n = airport_hwcrypto::buildKeyUpdate(
            kbuf, sizeof(kbuf), airport_hwcrypto::kWcidBmc, true, false, 0, 0, nullptr, 0);
        if (n) (void)sendUniCmd(0x00020003u, 7, kbuf, static_cast<uint32_t>(n));
    }

    void fallbackToSwCrypto() {
        IOLog("AeroMTK: hw-crypto RX err=%u, falling back to SW WPA2\n", hwCrypto_.totalErr);
        uint8_t kbuf[airport_hwcrypto::kKeyUpdateMsgSize];
        const size_t n1 = airport_hwcrypto::buildKeyUpdate(
            kbuf, sizeof(kbuf), airport_hwcrypto::kWcidAp, false, false, 0, 0, nullptr, 0);
        if (n1) (void)sendUniCmd(0x00020003u, 7, kbuf, static_cast<uint32_t>(n1));
        if (bmcStaRecActive_) {
            const size_t n2 = airport_hwcrypto::buildKeyUpdate(
                kbuf, sizeof(kbuf), airport_hwcrypto::kWcidBmc, true, false, 0, 0, nullptr, 0);
            if (n2) (void)sendUniCmd(0x00020003u, 7, kbuf, static_cast<uint32_t>(n2));
        }
        // Advance software TX PN strictly past any hardware-encrypted frames already sent
        // so the AP's unicast CCMP replay window accepts SW frames seamlessly.
        const uint64_t minSwPn = static_cast<uint64_t>(hwCrypto_.txEncryptOk) + 64u;
        if (wpa2_.tx_pn < minSwPn) wpa2_.tx_pn = minSwPn;
        txPending_.clear();
    }

    void handleOnlineEapol(const uint8_t* f, size_t flen) {
        size_t rlen = 0;
        const int ev = kwpa2_on_eapol(&wpa2_, f, flen, keyReplyBuf_, sizeof(keyReplyBuf_), &rlen);
        if (ev == 3) {
            // Update BMC hardware GTK BEFORE replying M2 so AP's next multicast uses the new key.
            if (bmcStaRecActive_) updateHwGtk();
            IOLog("AeroMTK: WPA2 GTK rotated id=%u g1=%u hwGtk=%u\n",
                  wpa2_.gtk_id, wpa2_.g1_count, hwCrypto_.gtkActive ? 1u : 0u);
        }
        if (ev > 0 && rlen >= 24u && rlen <= sizeof(keyReplyBuf_)) {
            if (canUseHwTxCrypto()) {
                keyReplyBuf_[1] |= 0x40u;
                if (submitDataRetry(keyReplyBuf_, static_cast<uint32_t>(rlen), true)) {
                    hwCrypto_.onHwTxOk();
                }
            } else {
                const size_t elen = kwpa2_ccmp_encrypt_rk(&wpa2_.tk_rk, wpa2_.tx_pn++, 0,
                                                          keyReplyBuf_, rlen, cryptoTxBuf_, sizeof(cryptoTxBuf_));
                if (elen >= 24u && elen <= RzRings::TxPayloadBytes) {
                    (void)submitDataRetry(cryptoTxBuf_, static_cast<uint32_t>(elen), false);
                }
            }
        }
        kwpa2_wipe(keyReplyBuf_, sizeof(keyReplyBuf_));
    }

    bool runWpa2Handshake(uint32_t timeoutMs) {
        const uint64_t start = scanMs();
        for (uint32_t ms = 0; ms < timeoutMs && !isStopping() && !rb_->runtimeFailed(); ) {
            // Unrelated sniffer/broadcast frames must not extend the handshake deadline.
            if (scanMs() - start >= timeoutMs) return false;
            bool gotAny = false;
            for (int ring = 0; ring < 2 && !isStopping(); ++ring) {
                for (int b = 0; b < 16 && !isStopping(); ++b) {
                    uint32_t n = 0;
                    const bool ok = (ring == 0)
                        ? rb_->rings().poll(rb_->io(), rxBuf_, sizeof(rxBuf_), &n)
                        : pollWaSkipTxFree(rxBuf_, sizeof(rxBuf_), n);
                    if (!ok || n < 4u) break;
                    gotAny = true;
                    const uint32_t kind = rdLe32(rxBuf_) >> 27;
                    if (kind != 2u && kind != 7u && kind != 8u) continue;
                    const size_t off = rxdFrameOffset(rxBuf_, n);
                    if (off == 0 || n - off < 36u) continue;
                    const uint8_t* f = rxBuf_ + off;
                    const size_t flen = n - off;
                    if ((f[0] != 0x08u && f[0] != 0x88u) || (f[1] & 0x40u)) continue;
                    size_t rlen = 0;
                    const int ev = kwpa2_on_eapol(&wpa2_, f, flen, keyReplyBuf_, sizeof(keyReplyBuf_), &rlen);
                    if (ev == 1 || ev == 2) {
                        const bool sent = (rlen >= 24u && rlen <= sizeof(keyReplyBuf_)) &&
                                          submitDataRetry(keyReplyBuf_, static_cast<uint32_t>(rlen));
                        kwpa2_wipe(keyReplyBuf_, sizeof(keyReplyBuf_));
                        if (!sent) return false;
                        if (ev == 2) return wpa2_.stage == KWPA2_READY;
                    }
                }
            }
            if (!gotAny) { IOSleep(1); ++ms; }
        }
        return false;
    }

    bool submitDataRetry(const void* data, uint32_t len, bool hwEncrypt = false) {
        for (int i = 0; i < 50 && !isStopping(); ++i) {
            if (submitFrame(data, len, hwEncrypt)) return true;
            uint32_t dummy = 0;
            if (pollWaSkipTxFree(rxBuf_, sizeof(rxBuf_), dummy) && window_.active() &&
                scanEnvelope(rxBuf_, dummy, true))
                (void)observeScanEvent(2u, rxBuf_, dummy);
            IOSleep(1);
        }
        return false;
    }

    bool waitEvent(uint8_t wantEid, uint8_t wantSeq, uint32_t timeoutMs,
                   uint8_t* evtOut = nullptr, uint32_t evtCap = 0, uint32_t* evtLenOut = nullptr) {
        const uint64_t start = scanMs();
        for (uint32_t t = 0; t < timeoutMs && !isStopping(); ) {
            // Unrelated MCU traffic must not suppress the timeout.
            if (scanMs() - start >= timeoutMs) return false;
            bool gotAny = false;
            for (int w = 0; w < 2; ++w) {
                uint32_t n = 0;
                const bool ok = (w == 0)
                    ? pollControl(false, rxBuf_, sizeof(rxBuf_), &n)
                    : pollWaSkipTxFree(rxBuf_, sizeof(rxBuf_), n);
                if (ok && n >= 32) {
                    gotAny = true;
                    // A normal MCU frame or malformed native notification
                    // must never be consumed as a wildcard command reply.
                    if (window_.active() && normalMcuFrame(rxBuf_)) continue;
                    if (window_.active() && (rxBuf_[3] >> 3) == 7u &&
                        (rxBuf_[28] == kEvtScanDone || rxBuf_[28] == 0x11u)) {
                        (void)observeScanEvent(w == 0 ? 1u : 2u, rxBuf_, n);
                        continue;
                    }
                    // A command reply can be interleaved with an unsolicited
                    // completion. Route it before filtering by command sequence.
                    if (window_.active() && (w == 0 || scanEnvelope(rxBuf_, n, true)) &&
                        (observeScanEvent(w == 0 ? 1u : 2u, rxBuf_, n) ||
                         rxBuf_[28] == 0x11u)) continue;
                    // A malformed completion cannot satisfy a wildcard reply.
                    if (w == 1 && window_.active() && waControlKind(rxBuf_[3] >> 3) &&
                        rxBuf_[28] == kEvtScanDone) continue;
                    const uint8_t eid = rxBuf_[28];
                    const uint8_t seq = rxBuf_[29];
                    if ((wantEid == 0 || eid == wantEid) && (wantSeq == 0 || seq == wantSeq)) {
                        if (evtOut && evtCap > 0) {
                            const uint32_t cp = (n < evtCap) ? n : evtCap;
                            memcpy(evtOut, rxBuf_, cp);
                            if (evtLenOut) *evtLenOut = cp;
                        }
                        return true;
                    }
                }
            }
            if (!gotAny) { IOSleep(1); ++t; }
        }
        return false;
    }

    bool waitMgmtReply(const uint8_t mac[6], const uint8_t bssid[6], uint8_t wantFc0,
                       uint32_t timeoutMs, uint16_t* aidOut) {
        const uint64_t start = scanMs();
        for (uint32_t t = 0; t < timeoutMs && !isStopping() && !rb_->runtimeFailed(); ) {
            // Unrelated sniffer beacons/frames must not suppress the management timeout.
            if (scanMs() - start >= timeoutMs) return false;
            bool gotAny = false;
            for (int ring = 0; ring < 2; ++ring) {
                uint32_t n = 0;
                const bool ok = (ring == 0)
                    ? rb_->rings().poll(rb_->io(), rxBuf_, sizeof(rxBuf_), &n)
                    : pollWaSkipTxFree(rxBuf_, sizeof(rxBuf_), n);
                if (!ok || n < 4) continue;
                gotAny = true;
                const uint32_t kind = rdLe32(rxBuf_) >> 27;
                if (kind != 2u && kind != 7u && kind != 8u) continue;
                const size_t off = rxdFrameOffset(rxBuf_, n);
                if (off == 0 || n - off < 30) continue;
                const uint8_t* f = rxBuf_ + off;
                if (f[0] != wantFc0) continue;
                if (memcmp(f + 4, mac, 6) != 0 || memcmp(f + 10, bssid, 6) != 0) continue;
                const int sig = rxdRssi(rxBuf_, n, off);
                if (wantFc0 == 0xb0u) {
                    const uint16_t status = rdLe16(f + 28);
                    if (status == 0) { joinSignal_.auth = sig; return true; }
                    return false;
                }
                if (wantFc0 == 0x10u) {
                    const uint16_t status = rdLe16(f + 26);
                    if (status == 0) {
                        if (aidOut) *aidOut = rdLe16(f + 28) & 0x3fffu;
                        joinSignal_.assoc = sig;
                        return true;
                    }
                    return false;
                }
            }
            if (!gotAny) { IOSleep(1); ++t; }
        }
        return false;
    }

    bool sendBootCmd(uint8_t cid, const void* payload, uint32_t len) {
        const uint32_t tot = 64u + len;
        if (tot > sizeof(cmdBuf_)) return false;
        bzero(cmdBuf_, tot);
        wrLe32(cmdBuf_ + 0, (tot & 0xffffu) | (2u << 23) | 0x40000000u);
        wrLe32(cmdBuf_ + 4, 0x80000000u | (1u << 16));
        wrLe16(cmdBuf_ + 32, static_cast<uint16_t>(tot - 32u));
        wrLe16(cmdBuf_ + 34, 0x8000u);
        cmdBuf_[36] = cid;
        cmdBuf_[37] = 0xa0u;
        cmdBuf_[38] = 3u;
        const uint8_t seq = nextSeq();
        cmdBuf_[39] = seq;
        if (len > 0 && payload) memcpy(cmdBuf_ + 64, payload, len);
        if (!submitMcuRetry(false, cmdBuf_, tot)) return false;
        const uint8_t wantEvt = (cid == 0x10u) ? 4u : (cid == 0x04u ? 3u : 1u);
        return waitEvent(wantEvt, seq, 1500);
    }

    bool scatterFwdl(const uint8_t* data, uint32_t len) {
        for (uint32_t off = 0; off < len; ) {
            const uint32_t n = (len - off > 4032u) ? 4032u : (len - off);
            if (!submitMcuRetry(true, data + off, n)) return false;
            off += n;
        }
        return true;
    }

    bool submitScanWithSeq(uint8_t scanSeq, bool online, const uint8_t* target, uint8_t len, uint8_t first = 0) {
        static_assert(sizeof(airport_scan::Request) <= sizeof(auxBuf_));
        auto* req = reinterpret_cast<airport_scan::Request*>(auxBuf_);
        req->fill(scanSeq, online, target, len, first);
        if (!sendCeCmd(kCmdCeStartScan, req, sizeof(*req), online)) return false;
        if (online) scanWmTicket_ = rb_->mcu().txMcuWmSubmitted();
        return true;
    }

    // Exact CONNAC2 CE command framing matching the MT7922 scan protocol
    bool sendCeCmd(uint32_t cmd, const void* payload, uint32_t len, bool nonblocking = false) {
        const uint32_t tot = 64u + len;
        if (tot > sizeof(cmdBuf_)) return false;
        bzero(cmdBuf_, tot);
        wrLe32(cmdBuf_ + 0, (tot & 0xffffu) | (2u << 23) | 0x40000000u);
        wrLe32(cmdBuf_ + 4, 0x80000000u | (1u << 16));
        const uint8_t id = static_cast<uint8_t>(cmd & 0xffu);
        const uint8_t ext = static_cast<uint8_t>((cmd >> 8) & 0xffu);
        const uint8_t query = static_cast<uint8_t>((cmd >> 16) & 1u);
        wrLe16(cmdBuf_ + 32, static_cast<uint16_t>(tot - 32u));
        wrLe16(cmdBuf_ + 34, 0x8000u);
        cmdBuf_[36] = id;
        cmdBuf_[37] = 0xa0u;
        cmdBuf_[38] = query ? 2u : 1u;
        const uint8_t seq = nextSeq();
        cmdBuf_[39] = seq;
        cmdBuf_[41] = ext;
        cmdBuf_[43] = ext ? 1u : 0u;
        if (len > 0 && payload) memcpy(cmdBuf_ + 64, payload, len);
        if (nonblocking)
            return !ext && !isStopping() && rb_->mcu().submitMcuCommand(rb_->io(), false, cmdBuf_, tot);
        if (!submitMcuRetry(false, cmdBuf_, tot)) return false;
        if (ext != 0) return waitEvent(0xedu, seq, 1500);
        return true;
    }

    bool sendUniCmd(uint32_t cid, uint8_t option, const void* payload, uint32_t len,
                    uint32_t timeoutMs = 2000) {
        const uint32_t tot = 48u + len;
        if (tot > sizeof(cmdBuf_)) return false;
        bzero(cmdBuf_, tot);
        wrLe32(cmdBuf_ + 0, (tot & 0xffffu) | (2u << 23) | 0x40000000u);
        wrLe32(cmdBuf_ + 4, 0x80000000u | (1u << 16));
        wrLe16(cmdBuf_ + 32, static_cast<uint16_t>(tot - 32u));
        wrLe16(cmdBuf_ + 34, static_cast<uint16_t>(cid & 0xffffu));
        cmdBuf_[37] = 0xa0u;
        const uint8_t seq = nextSeq();
        cmdBuf_[39] = seq;
        cmdBuf_[43] = option;
        if (len > 0 && payload) memcpy(cmdBuf_ + 48, payload, len);
        if (!submitMcuRetry(false, cmdBuf_, tot)) return false;
        return waitEvent(0x01u, seq, timeoutMs);
    }

    bool updateStaRec(const uint8_t bssid[6], uint16_t aid, uint8_t band, int rssi,
                      const PhyProfile& phy, bool add) {
        const size_t len1 = buildStaRecUpdate(auxBuf_, 512u, bssid, aid, band, rssi, phy, add);
        if (!len1 || !sendUniCmd(kCmdUniStaRec, 7, auxBuf_, static_cast<uint32_t>(len1)))
            return false;
        if (!add) return true;
        const size_t len2 = buildStaRecAssoc(auxBuf_, 512u, bssid, aid, band, rssi, phy);
        return len2 && sendUniCmd(kCmdUniStaRec, 7, auxBuf_, static_cast<uint32_t>(len2));
    }

    bool updateStaRecBa(uint8_t tid, uint16_t ssn, uint16_t win, bool enable, bool tx) {
        const size_t len = buildStaRecBa(auxBuf_, 64u, tid, ssn, win, enable, tx);
        return len && sendUniCmd(kCmdUniStaRec, 7, auxBuf_, static_cast<uint32_t>(len));
    }

    void sendDeauth(const uint8_t mac[6], const uint8_t bssid[6]) {
        uint8_t f[26];
        bzero(f, sizeof(f));
        f[0] = 0xc0u;
        memcpy(f + 4, bssid, 6);
        memcpy(f + 10, mac, 6);
        memcpy(f + 16, bssid, 6);
        f[24] = 3; // Deauth leaving BSS
        (void)rb_->rings().submit(rb_->io(), f, sizeof(f));
    }

    bool syncDevInfoMac(const uint8_t mac[6]) {
        if (!mac) return false;
        if (devActive_ && memcmp(devMac_, mac, 6) == 0) return true;
        // MT7922 CONNAC2 ignores DEV_INFO(active=1) MAC changes on an already-active
        // omacIdx=0 until BSS_INFO and DEV_INFO are explicitly deactivated first.
        if (devActive_) {
            if (bssActive_) {
                BssInfoBasicReq bssOff{};
                bssOff.basic.tag = 0; bssOff.basic.len = 32; bssOff.basic.active = 0;
                bssOff.basic.connType = 0x00010001u; bssOff.basic.connState = 0;
                bssOff.basic.bmcTxWlanIdx = 19; bssOff.basic.staIdx = 19;
                if (!sendUniCmd(kCmdUniBssInfo, 7, &bssOff, sizeof(bssOff))) {
                    IOLog("AeroMTK: syncDevInfoMac failed to deactivate BSS_INFO\n");
                    return false;
                }
                bssActive_ = false;
            }
            DevInfoMacReq devOff{};
            devOff.tag = 0; devOff.len = 12; devOff.active = 0;
            memcpy(devOff.omac, devMac_, 6);
            if (!sendUniCmd(kCmdUniDevInfo, 7, &devOff, sizeof(devOff))) {
                IOLog("AeroMTK: syncDevInfoMac failed to deactivate old DEV_INFO\n");
                return false;
            }
            devActive_ = false;
        }
        DevInfoMacReq devOn{};
        devOn.tag = 0; devOn.len = 12; devOn.active = 1;
        memcpy(devOn.omac, mac, 6);
        if (!sendUniCmd(kCmdUniDevInfo, 7, &devOn, sizeof(devOn))) {
            IOLog("AeroMTK: syncDevInfoMac failed to activate new DEV_INFO\n");
            return false;
        }
        memcpy(devMac_, mac, 6);
        devActive_ = true;
        return true;
    }

    void resetSeqDedup() {
        for (uint32_t i = 0; i < 16u; ++i) lastUcastSeqCtrl_[i] = 0xffffu;
        lastMcastSeqCtrl_ = 0xffffu;
    }

    void setDeepSleep(bool enable, uint32_t timeoutMs = 2000) {
        uint8_t body[16];
        bzero(body, sizeof(body));
        body[4] = 1; body[6] = 12; body[8] = enable ? 1u : 0u;
        (void)sendUniCmd(kCmdUniPowerCtrl, 7, body, sizeof(body), timeoutMs);
    }

    bool downloadFirmware() {
        if (kMt7922PatchSize < 160 || kMt7922RamSize < 128) return false;
        uint8_t pw[4] = {1, 0, 0, 0};
        bool dlReady = false;
        for (int attempt = 0; attempt < 2 && !dlReady && !isStopping(); ++attempt) {
            (void)sendBootCmd(0x04u, pw, 4);
            for (int i = 0; i < 1500 && !isStopping(); ++i) {
                uint32_t st = 0;
                if (readFwState(st) && (st & 7u) == 1u) { dlReady = true; break; }
                IOSleep(1);
            }
        }
        if (!dlReady) return false;

        uint32_t semOp = 1u;
        (void)sendBootCmd(0x10u, &semOp, 4);
        const uint32_t nreg = rdBe32(kMt7922PatchData + 44);
        for (uint32_t i = 0; i < nreg && !isStopping(); ++i) {
            const uint8_t* sec = kMt7922PatchData + 96 + i * 64;
            const uint32_t type = rdBe32(sec);
            const uint32_t offs = rdBe32(sec + 4);
            const uint32_t addr = rdBe32(sec + 12);
            const uint32_t len = rdBe32(sec + 16);
            const uint32_t keyidx = rdBe32(sec + 20);
            if ((type & 0xffffu) != 0x2u || offs + len > kMt7922PatchSize) continue;
            uint32_t mode = 0x80000000u;
            if (keyidx != 0xffffffffu) {
                const uint32_t enc = (keyidx >> 24) & 0xffu;
                if (enc == 1u) mode |= 1u | 8u | ((keyidx << 1) & 0x6u);
                else if (enc == 2u) mode |= 1u | 0x40u | 8u;
            }
            const uint8_t cid = (addr == 0x200000u || addr == 0x900000u) ? 0x05u : 0x01u;
            uint32_t req[3] = {addr, len, mode};
            if (!sendBootCmd(cid, req, 12) || !scatterFwdl(kMt7922PatchData + offs, len))
                return false;
        }
        uint8_t zero4[4] = {};
        if (!sendBootCmd(0x07u, zero4, 4)) return false;
        semOp = 0u;
        (void)sendBootCmd(0x10u, &semOp, 4);

        const uint8_t* tr = kMt7922RamData + kMt7922RamSize - 36;
        const uint32_t rn = tr[2];
        uint32_t off = 0, overrideAddr = 0, option = 0;
        for (uint32_t i = 0; i < rn && !isStopping(); ++i) {
            const uint8_t* reg = kMt7922RamData + (kMt7922RamSize - 36) - (rn - i) * 40;
            const uint32_t addr = rdLe32(reg + 16);
            const uint32_t len = rdLe32(reg + 20);
            const uint8_t fs = reg[24];
            if (fs & (1u << 6)) { off += len; continue; }
            if (fs & (1u << 5)) overrideAddr = addr;
            const uint32_t mode = genRamMode(fs);
            const uint8_t cid = (addr == 0x200000u || addr == 0x900000u) ? 0x05u : 0x01u;
            uint32_t req[3] = {addr, len, mode};
            if (off + len > kMt7922RamSize || !sendBootCmd(cid, req, 12) ||
                !scatterFwdl(kMt7922RamData + off, len))
                return false;
            off += len;
        }
        if (overrideAddr != 0) option |= 1u;
        uint32_t startReq[2] = {option, overrideAddr};
        if (!sendBootCmd(0x02u, startReq, 8)) return false;

        for (int t = 0; t < 1000 && !isStopping(); ++t) {
            uint32_t st = 0;
            if (readFwState(st) && (st & 7u) == 3u) return true;
            IOSleep(10);
        }
        return false;
    }

    bool queryMac(uint8_t macOut[6], int attempts = 3, uint32_t timeoutMs = 1500) {
        for (int attempt = 0; attempt < attempts && !isStopping(); ++attempt) {
            bzero(cmdBuf_, 64);
            wrLe32(cmdBuf_ + 0, (64u & 0xffffu) | (2u << 23) | 0x40000000u);
            wrLe32(cmdBuf_ + 4, 0x80000000u | (1u << 16));
            wrLe16(cmdBuf_ + 32, 32u);
            wrLe16(cmdBuf_ + 34, 0x8000u);
            cmdBuf_[36] = 0x8au; cmdBuf_[37] = 0xa0u; cmdBuf_[38] = 1u;
            const uint8_t seq = nextSeq();
            cmdBuf_[39] = seq;
            if (!submitMcuRetry(false, cmdBuf_, 64)) return false;
            uint32_t evtLen = 0;
            if (waitEvent(0xecu, seq, timeoutMs, auxBuf_, sizeof(auxBuf_), &evtLen) &&
                parseMacFromCap(auxBuf_, evtLen, macOut)) {
                return true;
            }
            IOSleep(100);
        }
        return false;
    }

    static bool parseMacFromCap(const uint8_t* p, uint32_t n, uint8_t macOut[6]) {
        if (!p || !macOut || n < 40) return false;
        const uint16_t count = rdLe16(p + 36);
        uint32_t pos = 40;
        for (uint16_t i = 0; i < count; ++i) {
            if (n - pos < 8) return false;
            const uint32_t tag = rdLe32(p + pos);
            const uint32_t len = rdLe32(p + pos + 4);
            pos += 8;
            if (len > n - pos) return false;
            if (tag == 7u && len >= 6u) {
                if (!rz616_valid_station_mac(p + pos)) return false;
                memcpy(macOut, p + pos, 6);
                return true;
            }
            pos += len;
        }
        return false;
    }

    bool finishHardwareScan() {
        if (!scanOutstanding_) return true;
        airport_scan::CancelRequest req{offlineScanSeq_ ? offlineScanSeq_ : static_cast<uint8_t>(1u), 0, {0, 0}};
        (void)sendCeCmd(0x0004001bu, &req, sizeof(req));
        for (int i = 0; i < 120 && !isStopping(); ++i) {
            uint32_t n = 0;
            (void)rb_->rings().poll(rb_->io(), rxBuf_, sizeof(rxBuf_), &n);
            (void)pollControl(false, rxBuf_, sizeof(rxBuf_), &n);
            (void)pollWaSkipTxFree(rxBuf_, sizeof(rxBuf_), n);
            IOSleep(1);
        }
        scanOutstanding_ = false;
        return true;
    }

    // Exact MT7922 CONNAC2 RXD frame offset (6-word 24B base header + optional groups).
    static size_t rxdFrameOffset(const uint8_t* p, uint32_t n) {
        if (n < 24) return 0;
        const uint32_t a = rdLe32(p + 4);
        const uint32_t b = rdLe32(p + 8);
        if ((a & ((1u << 25) | (1u << 27))) || (b & (1u << 13))) return 0;
        size_t words = 6u + 4u * ((a >> 14) & 1u) + 4u * ((a >> 11) & 1u) +
                       2u * ((a >> 12) & 1u) + 2u * ((a >> 13) & 1u);
        if ((a & (1u << 13)) && (a & (1u << 15)))
            words += 18u;
        const size_t off = words * 4u + 2u * ((b >> 14) & 3u);
        return (off + 24u <= n) ? off : 0u;
    }

    // Exact MT7922 CONNAC2 P-RXV RSSI extraction matching the MT7922 scan protocol.
    static int8_t rxdRssi(const uint8_t* p, uint32_t n, size_t off) {
        if (!p || off < 24 || off > n) return -100;
        const uint32_t groups = rdLe32(p + 4);
        if (!(groups & (1u << 13))) return -100;
        size_t pos = 24u + 16u * ((groups >> 14) & 1u) + 16u * ((groups >> 11) & 1u) +
                     8u * ((groups >> 12) & 1u);
        pos += (groups & (1u << 15)) ? 32u : 4u;
        if (pos + 4u > off) return -100;
        uint8_t best = 0;
        for (unsigned i = 0; i < 2; ++i) {
            if (p[pos + i] <= 220 && p[pos + i] > best) best = p[pos + i];
        }
        if (!best) return -100;
        int dbm = static_cast<int>(best) / 2 - 110;
        if (dbm < -99) dbm = -99;
        if (dbm > -15) dbm = -15;
        return static_cast<int8_t>(dbm);
    }

    void parseBeaconOrProbe(const uint8_t* p, uint32_t n) {
        if (n < 24) return;
        const uint32_t kind = rdLe32(p) >> 27;
        if (kind != 2u && kind != 7u && kind != 8u) return;
        const size_t off = rxdFrameOffset(p, n);
        if (off == 0 || n - off < 36) return;
        const uint8_t* f = p + off;
        const size_t flen = n - off;
        if (f[0] != 0x80u && f[0] != 0x50u) return;
        const uint8_t* bssid = f + 16;
        if (!rz616_valid_station_mac(bssid)) return;

        const uint16_t beaconInt = rdLe16(f + 32);
        const uint16_t capInfo = rdLe16(f + 34);
        uint8_t groupCipher = 4, akm = 2, pmf = 0;
        const bool isWpa2 = (kwpa2_parse_rsn_ex(f, flen, &groupCipher, &akm, &pmf) == 1);
        bool prot = isWpa2 || ((capInfo & 0x0010u) != 0);
        uint8_t ch = 0, ssidLen = 0;
        uint8_t ssid[32] = {};
        for (size_t pos = 36; pos + 2 <= flen; ) {
            const uint8_t id = f[pos], elen = f[pos + 1];
            pos += 2;
            if (elen > flen - pos) break;
            if (id == 48 || (id == 221 && elen >= 4 && memcmp(f + pos, "\x00\x50\xf2\x01", 4) == 0))
                prot = true;
            if (id == 0 && elen <= 32) {
                if (!airport_scan::isHiddenSsid(f + pos, elen)) {
                    ssidLen = elen;
                    memcpy(ssid, f + pos, elen);
                }
            } else if ((id == 3 || id == 61) && elen >= 1) {
                ch = f[pos];
            }
            pos += elen;
        }
        if (ch == 0) return;
        const int8_t rssi = rxdRssi(p, n, off);
        const uint16_t rawIeLen = static_cast<uint16_t>((flen > 36u && flen - 36u > 1024u) ? 1024u : (flen > 36u ? flen - 36u : 0u));

        const uint64_t observed = scanMs();
        uint32_t slot = apCount_;
        bool existingOnline = false;
        uint8_t prevSsid[32] = {};
        uint8_t prevSsidLen = 0;
        for (uint32_t i = 0; i < apCount_; ++i) {
            if (memcmp(aps_[i].bssid, bssid, 6) == 0) {
                // Online observations replace stale channel, security and IE data together,
                // while preserving a previously probed non-empty SSID against hidden beacons.
                if (associated_) {
                    slot = i;
                    existingOnline = true;
                    if (ssidLen == 0u && aps_[i].ssidLen > 0u) {
                        prevSsidLen = aps_[i].ssidLen;
                        memcpy(prevSsid, aps_[i].ssid, prevSsidLen);
                    }
                    break;
                }
                aps_[i].seenMs = observed;
                if (rssi > aps_[i].rssi) aps_[i].rssi = rssi;
                if (aps_[i].ssidLen == 0 && ssidLen > 0) {
                    aps_[i].ssidLen = ssidLen;
                    memcpy(aps_[i].ssid, ssid, ssidLen);
                }
                aps_[i].protectedBss |= prot;
                if (isWpa2) {
                    aps_[i].wpa2 = true;
                    aps_[i].groupCipher = groupCipher;
                    aps_[i].akm = akm;
                    aps_[i].pmf = pmf;
                }
                if (rawIeLen > aps_[i].ieLen) {
                    aps_[i].ieLen = rawIeLen;
                    memcpy(aps_[i].ies, f + 36, rawIeLen);
                }
                return;
            }
        }
        if (slot == kMaxAps) {
            if (!associated_) return;
            // Reuse the oldest unpinned record, without churning fresh results.
            slot = airport_scan::victim(aps_, apCount_, observed, curAp_.bssid);
            if (slot == kMaxAps) return;
        }
        if (slot == apCount_) ++apCount_;
        Mt7922ScanAp& e = aps_[slot];
        bzero(&e, sizeof(e));
        e.seenMs = observed;
        memcpy(e.bssid, bssid, 6);
        e.ch = ch;
        e.rssi = rssi;
        e.beaconInt = beaconInt ? beaconInt : 100u;
        e.capInfo = capInfo;
        e.protectedBss = prot;
        e.wpa2 = isWpa2;
        e.groupCipher = groupCipher;
        e.akm = akm;
        e.pmf = pmf;
        if (ssidLen > 0u) {
            e.ssidLen = ssidLen;
            memcpy(e.ssid, ssid, ssidLen);
        } else if (existingOnline && prevSsidLen > 0u) {
            e.ssidLen = prevSsidLen;
            memcpy(e.ssid, prevSsid, prevSsidLen);
        }
        e.ieLen = rawIeLen;
        if (rawIeLen > 0) memcpy(e.ies, f + 36, rawIeLen);
    }

    rz616::RzRingsBridge* rb_ = nullptr;
    volatile bool* stopping_ = nullptr;
    uint8_t seq_ = 0;
    uint8_t offlineScanSeq_ = 1;
    airport_scan::Window window_{};
    bool scanOutstanding_ = false;
    bool associated_ = false;
    bool devActive_ = false;
    bool bssActive_ = false;
    bool staRecActive_ = false;
    bool bmcStaRecActive_ = false;
    bool qosActive_ = false;
    bool txBaActive_ = false;
    bool curPhyHe_ = false;
    uint64_t txBaNextReqMs_ = 0;
    uint8_t txBaDialogToken_ = 1u;
    uint8_t txBaRetries_ = 0u;
    uint8_t devMac_[6] = {};
    uint32_t curRateCode_ = 0x4bu;
    uint16_t curAid_ = 0;
    uint16_t lastUcastSeqCtrl_[16] = {
        0xffffu, 0xffffu, 0xffffu, 0xffffu, 0xffffu, 0xffffu, 0xffffu, 0xffffu,
        0xffffu, 0xffffu, 0xffffu, 0xffffu, 0xffffu, 0xffffu, 0xffffu, 0xffffu
    };
    uint16_t lastMcastSeqCtrl_ = 0xffffu;
    JoinSignal joinSignal_{};
    RssiTracker rssiTracker_{};
    airport_phy::LivePhyTracker phyTracker_{};
    airport_hwcrypto::RuntimeGuard hwCrypto_{};
    airport_link::LinkWatch linkWatch_{};
    airport_link::RoamPolicy roamPolicy_{};
    uint8_t roamPmk_[32] = {};
    bool roamHasPmk_ = false;
    uint32_t onlineScanDoneCount_ = 0;
    uint32_t onlineScanCancelCount_ = 0;
    uint32_t onlineScanTimeoutCount_ = 0;
    uint32_t lastScanEvtDiag_ = 0, lastScanDoneEvt_ = 0;
    ScanTrace scanTrace_{};
    uint32_t scanWmTicket_ = 0;
    uint32_t scanDeadlineHits_ = 0, scanShort_ = 0, scanIdle_ = 0, scanAbsence_ = 0;
    uint32_t txDropSubmitCrypto_ = 0;
    uint32_t txDropSubmitInvalid_ = 0;
    uint32_t csaEvents_ = 0;
    uint32_t rxOversizeRecovered_ = 0;
    uint8_t  curStaMac_[6] = {};
    Mt7922ScanAp curAp_{};
    uint8_t cmdBuf_[4096] = {};
    uint8_t rxBuf_[4096] = {};
    uint8_t auxBuf_[4096] = {};
    uint8_t txBuf_[2048] = {};
    uint8_t cryptoTxBuf_[2048] = {};
    uint8_t cryptoRxBuf_[4096] = {};
    uint8_t keyReplyBuf_[256] = {};
    uint8_t ethOutBuf_[2048] = {};
    airport_tx::PendingFrame txPending_{};
    kwpa2_state wpa2_{};
    Mt7922ScanAp aps_[kMaxAps] = {};
    uint32_t apCount_ = 0;
    uint32_t lastScanRxFrames_ = 0;
    uint32_t lastScanChans_ = 0;
    uint32_t lastScanMs_ = 0;
    uint32_t txFreeConsumed_ = 0;
};
