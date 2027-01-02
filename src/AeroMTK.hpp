#pragma once
#include <IOKit/IOInterruptEventSource.h>
#include <IOKit/IOLocks.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <kern/thread.h>
#include "IO80211Skywalk27.hpp"
#include "LinkTypes.hpp"
#include "hardware/RzRingsBridge.hpp"
#include "Mt7922Core.hpp"
#include "DataPathRecovery.hpp"
#include "WorkerState.hpp"

class AeroMTK;
class AeroMTKInterface;
class AeroMTKEther;

// Stage 4 monolithic native macOS 27.2 Wi-Fi driver:
// Directly matches PCIe 14c3:0616 (MT7922 / AMD RZ616), owns RzRingsBridge
// (BAR0 + 610-page DMA pool + WFDMA MCU/Data rings), and exposes the verified
// macOS 27.2 IO80211Controller / IO80211InfraProtocol / IOEthernetInterface vtables.
class AeroMTK : public IO80211Controller {
    OSDeclareDefaultStructors(AeroMTK);

public:
    virtual bool init(OSDictionary* properties = nullptr) override;
    virtual void free() override;
    virtual bool start(IOService* provider) override;
    virtual void stop(IOService* provider) override;

    virtual IOWorkLoop* getWorkLoop() const override;
    virtual IONetworkInterface* createInterface() override;
    virtual IOReturn enable(IONetworkInterface* netif) override;
    virtual IOReturn disable(IONetworkInterface* netif) override;
    virtual UInt32 outputPacket(mbuf_t m, void* param) override;
    virtual IOReturn getHardwareAddress(IOEthernetAddress* addr) override;
    virtual IOReturn setPromiscuousMode(bool active) override;
    virtual IOReturn setMulticastMode(bool active) override;
    virtual IOReturn setMulticastList(IOEthernetAddress* addrs, UInt32 count) override;
    virtual IOReturn newUserClient(task_t owningTask, void* securityID, UInt32 type,
                                   OSDictionary* properties, IOUserClient** handler) override;

    // IO80211Controller overrides (exact macOS 27.2 slots)
    virtual bool isCommandProhibited(int cmd) override;
    virtual bool createWorkQueue() override;
    virtual IO80211WorkQueue* getWorkQueue() const override;
    virtual IOReturn handleCardSpecific(IO80211SkywalkInterface* iface, unsigned long cmd,
                                        void* data, bool set) override;
    virtual IOReturn getDRIVER_VERSION(IO80211SkywalkInterface* iface,
                                       apple80211_version_data* data) override;
    virtual IOReturn getHARDWARE_VERSION(IO80211SkywalkInterface* iface,
                                         apple80211_version_data* data) override;
    virtual IOReturn getCARD_CAPABILITIES(IO80211SkywalkInterface* iface,
                                          apple80211_capability_data* data) override;
    virtual IOReturn getPOWER(IO80211SkywalkInterface* iface,
                              apple80211_power_data* data) override;
    virtual IOReturn setPOWER(IO80211SkywalkInterface* iface,
                              apple80211_power_data* data) override;
    virtual IOReturn getCOUNTRY_CODE(IO80211SkywalkInterface* iface,
                                     apple80211_country_code_data* data) override;
    virtual IOReturn setCOUNTRY_CODE(IO80211SkywalkInterface* iface,
                                     apple80211_country_code_data* data) override;
    virtual IOReturn setGET_DEBUG_INFO(IO80211SkywalkInterface* iface,
                                       apple80211_debug_command* data) override;
    virtual IOReturn getLogPipes(CCPipe** p1, CCPipe** p2, CCPipe** p3) override;
    virtual CCLogStream* getLogger() const override;
    virtual IO80211FaultReporter* getFaultReporterFromDriver() override;

    IOCommandGate* familyGate() const { return fGate; }
    IO80211WorkQueue* familyQueue() const { return fWorkQueue; }
    uint32_t linkState() const { return fLinkState; }
    const rz616_wifi_link_info& linkInfo() const { return fLink; }
    uint16_t liveGiNs() const { return fLiveGiNs; }
    bool isPowerOn() const { return __atomic_load_n(&fPowerOn, __ATOMIC_ACQUIRE); }
    void setPowerOn(bool on) { __atomic_store_n(&fPowerOn, on, __ATOMIC_RELEASE); }
    bool stopping() const { return fWorker.stopping(); }
    bool started() const { return __atomic_load_n(&fStarted, __ATOMIC_ACQUIRE); }
    void postAvailable(bool avail);
    void notifyAvailable();
    void postEvent(uint32_t msgType, void* data, size_t len);
    void postLqm();
    void onEtherBound();
    IOReturn getPermanentHardwareAddress(IOEthernetAddress* addr);
    IOReturn applyStationMac(const uint8_t newMac[6]);
    IOReturn restoreHardwareStationMac();
    void syncFromWifiInterfaceMac();
    void snapshotStationMac(uint8_t out[6]);
    IOReturn syncStationMac(ifnet_t ifp, const char* stage);
    IOReturn requestScan();
    void abortScan();
    void storeKey(const uint8_t* keyData);
    void clearStoredKey();
    IOReturn requestJoin(const uint8_t* assocCand);
    void requestLeave();
    IOReturn currentBss(rz616_beacon_msg* outMsg);

private:
    bool buildLogging();
    void releaseLogging();
    bool syncMacProperty(IOService* service, const char* key, bool permanentHw = false);
    void publishInterface();
    void publishEther();
    void setPortLink(bool up);
    void linkUpLocked(const rz616_wifi_link_info& info);
    void linkDownLocked(const char* reason);
    void reportJoinResult(bool success);
    static IOReturn publishPortsGated(OSObject* owner, void*, void*, void*, void*);
    static IOReturn etherBoundGated(OSObject* owner, void*, void*, void*, void*);
    static IOReturn pushScanGated(OSObject* owner, void* a0, void*, void*, void*);
    static IOReturn joinBeginGated(OSObject* owner, void* a0, void*, void*, void*);
    static IOReturn joinReuseGated(OSObject* owner, void* a0, void*, void*, void*);
    static IOReturn roamPauseTxGated(OSObject* owner, void* a0, void*, void*, void*);
    static IOReturn roamCommitGated(OSObject* owner, void* a0, void* a1, void* a2, void*);
    static IOReturn linkUpGated(OSObject* owner, void* a0, void* a1, void*, void*);
    static IOReturn linkDownGated(OSObject* owner, void* a0, void*, void*, void*);
    static IOReturn joinFailGated(OSObject* owner, void* a0, void* a1, void*, void*);
    static IOReturn metricsGated(OSObject* owner, void* a0, void*, void*, void*);
    static void deliverRxEth(void* ctx, const uint8_t* eth, uint32_t len);
    static void workerEntry(void* parameter, wait_result_t waitResult);
    void workerMain();
    IOReturn workerAction(IOCommandGate::Action action, void* a0 = nullptr,
                          void* a1 = nullptr, void* a2 = nullptr, void* a3 = nullptr);
    static IOReturn recoveryGated(OSObject* owner, void* resume, void*, void*, void*);
    bool recoverDataPath(uint32_t* failedStepOut = nullptr);
    bool awaitPowerRetry(bool limited, uint32_t step);
    void pushScanResultsLocked(bool finishScan);
    void drainTxQueue();
    void flushRxQueue();
    void deactivateHardware();

    IOPCIDevice*            fPci = nullptr;
    IOWorkLoop*             fWorkLoop = nullptr;
    IOWorkLoop*             fOwnWorkLoop = nullptr;
    IO80211WorkQueue*       fWorkQueue = nullptr;
    IOCommandGate*          fGate = nullptr;
    AeroMTKInterface*  fWifiIface = nullptr;
    AeroMTKEther*      fEtherIface = nullptr;
    IONetworkMedium*        fMedium = nullptr;

    // Heap-allocated WFDMA + DMA pool + MT7922 MCU/Scan/Data engine
    IOLock*                 fHwLock = nullptr;
    rz616::RzRingsBridge*   fRingBridge = nullptr;
    Mt7922Core*             fCore = nullptr;
    bool                    fHwActive = false;
    bool                    fFwReady = false;
    bool                    fPortPublished = false;

    // Background worker thread for non-blocking FW load, scan, join, and online TX/RX
    thread_t                fWorkerThread = nullptr;
    airport_worker::State   fWorker{};
    airport_scan::Ticket    fScanTicket{}; // protected by fHwLock
    bool                    fJoinRequested = false;
    bool                    fLeaveRequested = false;
    uint32_t                fWorkEvent = 0;
    airport_recovery::PowerRetry fPowerRetry{}; // protected by fHwLock

    struct PendingJoin {
        uint32_t seq;
        uint8_t  ssid[32];
        uint32_t ssidLen;
        uint8_t  bssid[6];
        uint32_t keyType;
        uint32_t keyLen;
        uint8_t  key[64];
    } fPendingJoin = {};
    uint32_t                fCmdSeq = 0;
    uint8_t                 fStoredKey[80] = {};
    uint32_t                fStoredKeyLen = 0;
    uint32_t                fStoredKeyType = 0;

    static constexpr uint32_t kMaxScanCache = 64;
    static constexpr uint32_t kTxRingCap = 1024;
    static constexpr uint32_t kMaxFrameLen = 1600;
    static constexpr uint32_t kTxSlotStride = 1664; // >= kTxHeadroom(20) + kMaxFrameLen(1600), 64B aligned
    static_assert(kTxSlotStride >= Mt7922Core::kTxHeadroom + kMaxFrameLen, "TX slot headroom");
    struct MetricsCache {
        uint32_t    scanTxWait = 0, scanTxResumed = 0;
        bool        valid = false;
        uint32_t    txSent = 0, txDrop = 0, txDropFlush = 0, txDropSubmit = 0;
        uint32_t    txDropEnqueue = 0, txDropInactive = 0, txDropFull = 0, txDropBadLen = 0, txDropCopy = 0;
        uint32_t    txQPeak = 0, rxOk = 0, onlineScanBusy = 0, roamOk = 0, roamFail = 0, roamRestore = 0;
        uint32_t    txFree = 0, txDeferred = 0, txRecovered = 0;
        uint32_t    txSubExpired = 0, txSubExhausted = 0, txSubCrypto = 0, txSubInvalid = 0;
        uint32_t    wpa2Ok = 0, wpa2Err = 0, hwTxEnc = 0, hwRxDec = 0, hwCryptoErr = 0;
        uint32_t    scanRetries = 0, scanSubmitTimeouts = 0, scanAway = 0, scanReturn = 0;
        Mt7922Core::ScanTrace scanTrace{};
        uint32_t    scanDeadline = 0, scanBudget = 0, scanShort = 0, scanIdle = 0, scanAbsence = 0;
        uint32_t    scanBatches = 0, scanMismatch = 0, scanInvalid = 0, scanDoneEvt = 0;
        uint32_t    txBa = 0, txRate = 0;
        uint32_t    scanDone = 0, scanCancel = 0, scanTimeout = 0, lastScanMs = 0, lastScanEvt = 0;
        uint32_t    probeAck = 0, probeNoAck = 0, csaEvents = 0;
        uint32_t    rxScatterDrop = 0, rxOversizeOk = 0;
        uint32_t    phyBw = 0, phyRate = 0, phyGi = 0;
        const char* hwCrypto = nullptr;
        const char* phySource = nullptr;
        const char* phyMode = nullptr;
    };
    struct WorkerScratch {
        Mt7922ScanAp joinTarget;
        Mt7922ScanAp joinPrev;
        Mt7922ScanAp roamTarget;
        uint16_t     txLens[kTxRingCap];
        MetricsCache metricsCache;
    };
    rz616_beacon_msg*       fScanCache = nullptr;
    uint32_t                fScanCount = 0;
    WorkerScratch*          fScratch = nullptr;

    // Kernel-internal TX ring (outputPacket -> workerMain -> WFDMA)
    IOSimpleLock*           fTxLock = nullptr;
    uint8_t*                fTxBuf = nullptr;
    uint32_t                fTxHead = 0;
    uint32_t                fTxCount = 0;
    uint32_t                fRxQueued = 0;
    bool                    fDataActive = false;
    uint32_t                fTxSent = 0;
    uint32_t                fTxFlushed = 0;
    uint32_t                fTxSubmitFailed = 0;
    airport_link::EnqueueDropStats fTxDropStats{};
    uint32_t                fOnlineScans = 0;
    uint32_t                fCachedScans = 0;
    uint32_t                fOnlineScanBusy = 0;
    uint32_t                fScanTxWait = 0, fScanTxResumed = 0;
    uint32_t                fRoamOk = 0;
    uint32_t                fRoamFail = 0;
    uint32_t                fRoamRestore = 0;
    uint32_t                fRxDelivered = 0;

    // CoreCapture logging (required by macOS 27.2 IO80211Controller)
    CCPipe*                 fLogPipe = nullptr;
    CCLogStream*            fLogStream = nullptr;
    CCPipe*                 fFaultPipe = nullptr;
    CCDataStream*           fFaultStream = nullptr;
    CCFaultReporter*        fCCFaultReporter = nullptr;
    IO80211FaultReporter*   fFaultReporter = nullptr;

    bool                    fStarted = false;
    bool                    fPowerOn = true;
    bool                    fMacKnown = false;
    bool                    fFwNotified = false;
    uint32_t                fLinkState = 0; // 0=down, 1=joining, 2=up
    uint8_t                 fHwMac[6] = {};
    uint8_t                 fMac[6] = {};
    uint8_t                 fJoiningBssid[6] = {};
    uint64_t                fLastAvailableNs = 0;
    uint64_t                fLastLqmNs = 0;
    uint32_t                fLastLqmRx = 0;
    uint64_t                fReportedLinkSpeed = 0;
    uint16_t                fLiveGiNs = 0;
    uint16_t                fLiveChSpec = 0;
    rz616_wifi_link_info    fLink = {};
};

class AeroMTKInterface : public IO80211InfraProtocol {
    OSDeclareDefaultStructors(AeroMTKInterface);

public:
    virtual bool init() override;
    virtual void free() override;
    virtual IOReturn enable(unsigned int options) override;
    virtual IOReturn disable(unsigned int options) override;

    bool startWithController(AeroMTK* ctrl);
    bool isStarted() const { return fStarted; }

    // Declare all 201 pure-virtual slots of IO80211InfraProtocol (slots 477..677)
#define RZ616_DECL_PURE(slot, name, sig) virtual IOReturn name sig override;
    RZ616_INFRA_PURE_SLOTS(RZ616_DECL_PURE)
#undef RZ616_DECL_PURE

private:
    AeroMTK* fController = nullptr;
    bool          fStarted = false;
};

class AeroMTKEther : public IOEthernetInterface {
    OSDeclareDefaultStructors(AeroMTKEther);

public:
    bool initWith(AeroMTK* ctrl, AeroMTKInterface* wifiIface);
    virtual void free() override;
    virtual IOReturn attachToDataLinkLayer(IOOptionBits options, void* parameter) override;
    virtual void detachFromDataLinkLayer(IOOptionBits options, void* parameter) override;
    virtual IOService* getProvider() const override;

    bool isBound() const { return bindState() == kBound; }
    IOReturn updateBsdMac(const uint8_t mac[6]);

private:
    void dropBindLoop();
    ifnet_t copyIfnet(uint32_t expected);
    bool currentIfnet(ifnet_t ifp, uint32_t expected);
    IOReturn verifyMac(const char* stage, uint32_t expected);
    static void bindEvent(OSObject* owner, IOInterruptEventSource* src, int count);
    static IOReturn prepareGated(OSObject* owner, void* a0, void* a1, void* a2, void* a3);

    AeroMTK*           fController = nullptr;
    AeroMTKInterface*  fWifiIface = nullptr;
    IOWorkLoop*             fBindLoop = nullptr;
    IOInterruptEventSource* fBindEvent = nullptr;
    enum : uint32_t { kIdle, kQueued, kRunning, kPublishing, kBound, kFailed, kCancelling };
    uint32_t                fBindState = kIdle;
    bool                    fPrepared = false;
    bool                    fWifiRegistered = false;
    IOLock*                 fIfnetLock = nullptr;
    ifnet_t                 fAttachedIfnet = nullptr;
    uint32_t bindState() const { return __atomic_load_n(&fBindState, __ATOMIC_ACQUIRE); }
    bool moveBind(uint32_t from, uint32_t to) {
        return __atomic_compare_exchange_n(&fBindState, &from, to, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    }
    char                    fIfName[16] = {};
};
