#pragma once
// AUTO-GENERATED from macOS 27.2 (26B123) real kernel vtables. DO NOT EDIT BY HAND.
#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOCommandGate.h>
#include <IOKit/network/IOEthernetController.h>
#include <IOKit/network/IOEthernetInterface.h>
#include <IOKit/network/IONetworkMedium.h>
#include <sys/kpi_mbuf.h>
#include <net/kpi_interface.h>
#include <net/ethernet.h>

// Forward declarations for Skywalk / Apple80211 / CoreCapture types
struct ifnet_init_eparams;
struct sockaddr_dl;
struct ifdrv;
struct FlowIdMetadata;
struct IO80211APIUserClient;
struct IO80211FlowQueue;
struct IO80211FlowQueueHash;
struct IO80211InterfaceAVCAdvisory;
struct IO80211NetworkPacket;
struct IO80211Peer;
struct IO80211PeerManager;
struct IO80211VirtualInterface;
struct IOSkywalkLogicalLink;
struct IOSkywalkPacketBufferPool;
struct IOSkywalkPacketQueue;
struct PacketSkywalkScratch;
struct TxCompletionEnqueueStats;
struct TxSubmissionDequeueStats;
struct __va_list_tag;
struct appl80211_chip_diags_data;
struct appl80211_sleep_on_inactivity_config;
struct apple80211AssocCandidates;
struct apple80211ChannelInfo;
struct apple80211ScanRequest;
struct apple80211_ManagementInformationBasedot11_counters;
struct apple80211_apmode_data;
struct apple80211_associated_sleep_config;
struct apple80211_battery_ps_config;
struct apple80211_bcn_mute_config;
struct apple80211_beacon_info_t;
struct apple80211_beacon_msg;
struct apple80211_bg_motion_profile;
struct apple80211_bg_network;
struct apple80211_bg_params;
struct apple80211_bg_scan;
struct apple80211_bgscan_cached_network_data_list;
struct apple80211_btcoex_2g_chain_disable;
struct apple80211_btcoex_ext_profile;
struct apple80211_btcoex_max_nss_for_ap_data;
struct apple80211_btcoex_profile;
struct apple80211_btcoex_profile_active_data;
struct apple80211_bw_change;
struct apple80211_bypass_tx_power_cap;
struct apple80211_capability_data;
struct apple80211_cca_report;
struct apple80211_channel_data;
struct apple80211_channels_info;
struct apple80211_chip_counters_rx;
struct apple80211_chip_counters_tx;
struct apple80211_chip_error_counters_tx;
struct apple80211_chip_power_limit;
struct apple80211_chip_stats;
struct apple80211_congestion_control_indication;
struct apple80211_country_channel_data;
struct apple80211_country_code_data;
struct apple80211_crash_command;
struct apple80211_data_path_interface_stats;
struct apple80211_data_path_peer_stats;
struct apple80211_dbg_guard_time_params;
struct apple80211_debug_command;
struct apple80211_device_accessory_info;
struct apple80211_device_orientation;
struct apple80211_dhcp_renewal_data;
struct apple80211_drbg_entropy;
struct apple80211_dual_power_mode_params;
struct apple80211_dynamic_rssi_window_config;
struct apple80211_dynsar_detail;
struct apple80211_eap_filter_config;
struct apple80211_elna_power_gain;
struct apple80211_extended_bss_info;
struct apple80211_facetime_wificalling_params;
struct apple80211_fastlane;
struct apple80211_feature_flags;
struct apple80211_frame_counters;
struct apple80211_fw_clock_info;
struct apple80211_fw_clock_source;
struct apple80211_fw_hot_channels;
struct apple80211_gas_query_t;
struct apple80211_guard_interval_data;
struct apple80211_he_capability;
struct apple80211_he_counters_ctl;
struct apple80211_host_clock_info;
struct apple80211_hp2p_ctrl;
struct apple80211_ht_capability;
struct apple80211_hw_mac_address;
struct apple80211_ie_data;
struct apple80211_infra_enumerated;
struct apple80211_infra_specific_stats;
struct apple80211_interface_availability;
struct apple80211_interface_setting;
struct apple80211_ipv4_params;
struct apple80211_ipv6_params;
struct apple80211_key;
struct apple80211_latency_all_ac;
struct apple80211_le_scan_params;
struct apple80211_leaky_ap_setting;
struct apple80211_leave_network;
struct apple80211_legacy_roam_profile_config;
struct apple80211_limited_aggregation_config;
struct apple80211_lmtpc_config;
struct apple80211_lqm_config_t;
struct apple80211_lqm_statistics;
struct apple80211_lqm_summary;
struct apple80211_mcs_be_data;
struct apple80211_mcs_data;
struct apple80211_mcs_he_data;
struct apple80211_mcs_vht_data;
struct apple80211_mimo_config;
struct apple80211_mimo_status;
struct apple80211_mws_accessory_power_limit;
struct apple80211_mws_antenna_selection;
struct apple80211_mws_condition_id_config;
struct apple80211_mws_rfem_config;
struct apple80211_mws_scan_freq;
struct apple80211_mws_scan_freq_mode;
struct apple80211_mws_time_sharing;
struct apple80211_mws_wifi_channel_bitmap;
struct apple80211_ndd_data;
struct apple80211_network_data;
struct apple80211_noise_per_ant_t;
struct apple80211_nss_data;
struct apple80211_offload_arp_data;
struct apple80211_offload_ndp_data;
struct apple80211_offload_tcpka_enable_t;
struct apple80211_opmode_data;
struct apple80211_os_eligibility;
struct apple80211_p2p_device_capability;
struct apple80211_platform_config;
struct apple80211_pm_mode;
struct apple80211_pmk;
struct apple80211_power_budget_t;
struct apple80211_power_data;
struct apple80211_power_debug_info;
struct apple80211_power_profile;
struct apple80211_powersave_data;
struct apple80211_powertable_version_data;
struct apple80211_private_mac_data;
struct apple80211_ranging_authenticate_request_t;
struct apple80211_ranging_capabilities_t;
struct apple80211_ranging_enable_request_t;
struct apple80211_ranging_start_request_t;
struct apple80211_rate_data;
struct apple80211_rc2_bt_coex_param;
struct apple80211_reassoc;
struct apple80211_reset_command;
struct apple80211_roam_cache_data;
struct apple80211_roam_profile_all_bands;
struct apple80211_roam_profile_config;
struct apple80211_roam_sleep_history;
struct apple80211_rsdb_capability;
struct apple80211_rsn_xe_data;
struct apple80211_rssi_data;
struct apple80211_rx_data_stall_report;
struct apple80211_scan_data;
struct apple80211_sdb_enable;
struct apple80211_set_property_unserialized_data;
struct apple80211_set_roam_lock;
struct apple80211_sib_coex_status;
struct apple80211_slow_wifi_feature_enabled;
struct apple80211_smartcca_opmode;
struct apple80211_standalone_state;
struct apple80211_stat_report;
struct apple80211_state_data;
struct apple80211_sup_channel_data;
struct apple80211_system_sleep_config;
struct apple80211_thermal_index_t;
struct apple80211_timestamping_en;
struct apple80211_timesync_gpio;
struct apple80211_timesync_info;
struct apple80211_timesync_rx_policy;
struct apple80211_timesync_stats;
struct apple80211_timesync_tx_policy;
struct apple80211_tko_dump;
struct apple80211_tko_params;
struct apple80211_tracker_interface_stats;
struct apple80211_tracker_stats;
struct apple80211_traffic_eng_params;
struct apple80211_trap_info_data;
struct apple80211_trap_mini_dump_data;
struct apple80211_tx_mode_config;
struct apple80211_txpower_data;
struct apple80211_txrx_chain_info;
struct apple80211_usb_host_notification_data;
struct apple80211_user_roam_cache;
struct apple80211_version_data;
struct apple80211_vht_capability;
struct apple80211_virt_if_create_data;
struct apple80211_virtual_if_state;
struct apple80211_voice_ind_state;
struct apple80211_wcl_abort_join;
struct apple80211_wcl_action_frame;
struct apple80211_wcl_advisory_info;
struct apple80211_wcl_arp_mode;
struct apple80211_wcl_low_latency_stats;
struct apple80211_wcl_qos_params;
struct apple80211_wcl_real_time_mode;
struct apple80211_wcl_traffic_counters;
struct apple80211_wcl_tx_rx_latency;
struct apple80211_wcl_ulofdma_state;
struct apple80211_wcl_update_link_state;
struct apple80211_wcl_wnm_config_t;
struct apple80211_wcl_wnm_offload_t;
struct apple80211_wow_low_power_mode;
struct apple80211_wow_test_data;
struct apple82011_postMessage_dps;
struct bss_blacklist;
struct if_link_status;
struct ifnet_traffic_descriptor_common;
struct ipsec_offload_policy;
struct ipsec_offload_sa;
struct mloAddrArray;
struct nicproxy_info_s;
struct packet_info_tag;
struct scanHomeAndAwayTime;
struct triggerCC;
struct userPrintCtx;

// Value enums & structs passed by value in vtable signatures
enum IO80211CountryCodeOp : uint32_t { IO80211CountryCodeOp_Zero = 0 };
enum IO80211FeatureCode : uint32_t { IO80211FeatureCode_Zero = 0 };
enum IO80211LinkState : uint32_t { IO80211LinkState_Zero = 0 };
enum apple80211_wme_ac : uint32_t { apple80211_wme_ac_Zero = 0 };
struct nicproxy_limits_info_s { uint8_t _pad[64]; };
struct apple80211_channel { uint32_t version; uint32_t channel; uint32_t flags; };

// CoreCapture & IO80211WorkQueue minimal declarations
struct CCPipeOptions;
struct CCStreamOptions;
class CCPipe : public IOService {
public:
    static CCPipe* withOwnerNameCapacity(IOService* owner, const char* ownerName, const char* pipeName, const CCPipeOptions* opts);
};
class CCLogStream : public IOService {
public:
    static CCLogStream* withPipeAndName(CCPipe* pipe, const char* name, const CCStreamOptions* opts);
};
class CCDataStream : public IOService {
public:
    static CCDataStream* withPipeAndName(CCPipe* pipe, const char* name, const CCStreamOptions* opts);
};
class CCFaultReporter : public OSObject {
public:
    static CCFaultReporter* withStreamWorkloop(CCDataStream* stream, IOWorkLoop* wl);
};
class IO80211FaultReporter : public OSObject {
public:
    static IO80211FaultReporter* allocWithParams(CCFaultReporter* reporter);
};
class IO80211WorkQueue : public IOWorkLoop {
public:
    static IO80211WorkQueue* workQueue();
};

class IO80211Controller;
class IO80211SkywalkInterface;

class IOSkywalkInterface : public IOService {
    OSDeclareAbstractStructors(IOSkywalkInterface);
public:
    virtual bool didTerminate(IOService*, unsigned int, bool*) override; // slot 129
    virtual bool handleOpen(IOService*, unsigned int, void*) override; // slot 189
    virtual void handleClose(IOService*, unsigned int) override; // slot 190
    virtual bool handleIsOpen(IOService const*) const override; // slot 191
    virtual IOReturn enable(unsigned int); // slot 266
    virtual IOReturn disable(unsigned int); // slot 267
    virtual IOReturn clientConnectWithTask(task*, IOService*, unsigned int); // slot 268
    virtual IOReturn clientDisconnect(IOService*, unsigned int); // slot 269
    virtual bool isTerminating(); // slot 270
    virtual void _RESERVEDIOSkywalkInterface0(); // slot 271
    virtual void _RESERVEDIOSkywalkInterface1(); // slot 272
    virtual void _RESERVEDIOSkywalkInterface2(); // slot 273
    virtual void _RESERVEDIOSkywalkInterface3(); // slot 274
    virtual void _RESERVEDIOSkywalkInterface4(); // slot 275
    virtual void _RESERVEDIOSkywalkInterface5(); // slot 276
    virtual void _RESERVEDIOSkywalkInterface6(); // slot 277
    virtual void _RESERVEDIOSkywalkInterface7(); // slot 278
    virtual void _RESERVEDIOSkywalkInterface8(); // slot 279
    virtual void _RESERVEDIOSkywalkInterface9(); // slot 280
    virtual void _RESERVEDIOSkywalkInterface10(); // slot 281
};

class IOSkywalkNetworkInterface : public IOSkywalkInterface {
    OSDeclareAbstractStructors(IOSkywalkNetworkInterface);
public:
    struct IOSkywalkTSOOptions;
    struct RegistrationInfo;
    virtual bool willTerminate(IOService*, unsigned int) override; // slot 128
    virtual void joinPMtree(IOService*) override; // slot 244
    virtual IOReturn setAggressiveness(unsigned long, unsigned long) override; // slot 248
    virtual IOReturn registerNetworkInterfaceWithLogicalLink(IOSkywalkNetworkInterface::RegistrationInfo const*, IOSkywalkLogicalLink*, IOSkywalkPacketBufferPool*, IOSkywalkPacketBufferPool*, unsigned int); // slot 282
    virtual IOReturn deregisterLogicalLink(); // slot 283
    virtual IOReturn initBSDInterfaceParameters(ifnet_init_eparams*, sockaddr_dl**); // slot 284
    virtual IOReturn prepareBSDInterface(__ifnet*, unsigned int); // slot 285
    virtual void finalizeBSDInterface(__ifnet*, unsigned int); // slot 286
    virtual IOReturn getBSDInterface() const; // slot 287
    virtual IOReturn setBSDName(char const*); // slot 288
    virtual IOReturn getBSDName() const; // slot 289
    virtual IOReturn processBSDCommand(__ifnet*, unsigned int, void*); // slot 290
    virtual IOReturn processInterfaceCommand(ifdrv*); // slot 291
    virtual IOReturn interfaceAdvisoryEnable(bool); // slot 292
    virtual IOReturn setRxFlowSteering(unsigned int, ifnet_traffic_descriptor_common*, unsigned int); // slot 293
    virtual IOReturn setInterfaceEnable(bool); // slot 294
    virtual IOReturn setRunningState(bool); // slot 295
    virtual IOReturn handleChosenMedia(unsigned int); // slot 296
    virtual IOReturn getSupportedMediaArray(unsigned int*, unsigned int*); // slot 297
    virtual IOReturn getPacketTapInfo(unsigned int*, unsigned int*); // slot 298
    virtual IOReturn getUnsentDataByteCount(unsigned int*, unsigned int*, unsigned int) const; // slot 299
    virtual IOReturn getSupportedWakeFlags(unsigned int*); // slot 300
    virtual IOReturn enableNetworkWake(unsigned int); // slot 301
    virtual IOReturn calculateRingSizeForQueue(IOSkywalkPacketQueue const*, unsigned int*) const; // slot 302
    virtual IOReturn getMaxTransferUnit(); // slot 303
    virtual IOReturn setMaxTransferUnit(unsigned int); // slot 304
    virtual IOReturn getMinPacketSize(); // slot 305
    virtual IOReturn getHardwareAssists(); // slot 306
    virtual IOReturn setHardwareAssists(unsigned int, unsigned int); // slot 307
    virtual IOReturn getInterfaceFamily(); // slot 308
    virtual IOReturn getInterfaceSubFamily(); // slot 309
    virtual IOReturn getInitialMedia(); // slot 310
    virtual IOReturn getFeatureFlags(); // slot 311
    virtual IOReturn getTxDataOffset(); // slot 312
    virtual IOReturn captureInterfaceState(unsigned int); // slot 313
    virtual IOReturn restoreInterfaceState(unsigned int); // slot 314
    virtual IOReturn setMTU(unsigned int); // slot 315
    virtual IOReturn bpfTap(unsigned int, unsigned int); // slot 316
    virtual const char* getBSDNamePrefix(); // slot 317
    virtual IOReturn getBSDUnitNumber(); // slot 318
    virtual const char* classNameOverride(); // slot 319
    virtual IOReturn deferBSDAttach(bool); // slot 320
    virtual IOReturn reportDetailedLinkStatus(if_link_status const*); // slot 321
    virtual IOReturn getTSOOptions(IOSkywalkNetworkInterface::IOSkywalkTSOOptions*); // slot 322
    virtual IOReturn ipsecOffloadSAAdd(ipsec_offload_sa*, unsigned long long*); // slot 323
    virtual IOReturn ipsecOffloadSADelete(unsigned long long); // slot 324
    virtual IOReturn ipsecOffloadSAAdvanceESN(unsigned long long, unsigned long long); // slot 325
    virtual IOReturn ipsecOffloadPolicyAdd(ipsec_offload_policy*, unsigned long long*); // slot 326
    virtual IOReturn ipsecOffloadPolicyDelete(unsigned long long); // slot 327
    virtual void _RESERVEDIOSkywalkNetworkInterface0(); // slot 328
    virtual void _RESERVEDIOSkywalkNetworkInterface1(); // slot 329
    virtual void _RESERVEDIOSkywalkNetworkInterface2(); // slot 330
    virtual void _RESERVEDIOSkywalkNetworkInterface3(); // slot 331
    virtual void _RESERVEDIOSkywalkNetworkInterface4(); // slot 332
    virtual void _RESERVEDIOSkywalkNetworkInterface5(); // slot 333
    virtual void _RESERVEDIOSkywalkNetworkInterface6(); // slot 334
    virtual void _RESERVEDIOSkywalkNetworkInterface7(); // slot 335
    virtual void _RESERVEDIOSkywalkNetworkInterface8(); // slot 336
    virtual void _RESERVEDIOSkywalkNetworkInterface9(); // slot 337
};

class IOSkywalkEthernetInterface : public IOSkywalkNetworkInterface {
    OSDeclareAbstractStructors(IOSkywalkEthernetInterface);
public:
    struct RegistrationInfo;
    bool initRegistrationInfo(RegistrationInfo* info, uint32_t version, size_t size);
    IOReturn copyRegistrationInfo(const RegistrationInfo* info);
    virtual bool init(OSDictionary*) override; // slot 73
    virtual IOReturn getPacketTapInfo(unsigned int*, unsigned int*) override; // slot 298
    virtual IOReturn enableNetworkWake(unsigned int) override; // slot 301
    virtual IOReturn getMaxTransferUnit() override; // slot 303
    virtual IOReturn getMinPacketSize() override; // slot 305
    virtual IOReturn getInterfaceFamily() override; // slot 308
    virtual IOReturn getInterfaceSubFamily() override; // slot 309
    virtual IOReturn getInitialMedia() override; // slot 310
    virtual const char* getBSDNamePrefix() override; // slot 317
    virtual IOReturn getHardwareAddress(ether_addr*); // slot 338
    virtual IOReturn setHardwareAddress(ether_addr*); // slot 339
    virtual IOReturn setLinkLayerAddress(ether_addr*); // slot 340
    virtual IOReturn configureMulticastFilter(unsigned int, ether_addr const*, unsigned int); // slot 341
    virtual IOReturn setMulticastAddresses(ether_addr const*, unsigned int); // slot 342
    virtual IOReturn setAllMulticastModeEnable(bool); // slot 343
    virtual IOReturn setPromiscuousModeEnable(bool, unsigned int); // slot 344
    virtual IOReturn reportNicProxyLimits(nicproxy_limits_info_s); // slot 345
    virtual IOReturn hwConfigNicProxyData(nicproxy_info_s*); // slot 346
    virtual void _RESERVEDIOSkywalkEthernetInterface0(); // slot 347
    virtual void _RESERVEDIOSkywalkEthernetInterface1(); // slot 348
    virtual void _RESERVEDIOSkywalkEthernetInterface2(); // slot 349
    virtual void _RESERVEDIOSkywalkEthernetInterface3(); // slot 350
    virtual void _RESERVEDIOSkywalkEthernetInterface4(); // slot 351
    virtual void _RESERVEDIOSkywalkEthernetInterface5(); // slot 352
    virtual void _RESERVEDIOSkywalkEthernetInterface6(); // slot 353
    virtual void _RESERVEDIOSkywalkEthernetInterface7(); // slot 354
    virtual void _RESERVEDIOSkywalkEthernetInterface8(); // slot 355
    virtual void _RESERVEDIOSkywalkEthernetInterface9(); // slot 356
    virtual void _RESERVEDIOSkywalkEthernetInterface10(); // slot 357
};

class IO80211SkywalkInterface : public IOSkywalkEthernetInterface {
    OSDeclareAbstractStructors(IO80211SkywalkInterface);
public:
    void setInterfaceRole(uint32_t role);
    void setInterfaceId(uint32_t id);
    virtual IOReturn newUserClient(task*, void*, unsigned int, OSDictionary*, IOUserClient**) override; // slot 238
    virtual const char* stringFromReturn(int) override; // slot 240
    virtual IOReturn errnoFromReturn(int) override; // slot 241
    virtual unsigned long maxCapabilityForDomainState(unsigned long) override; // slot 254
    virtual unsigned long initialPowerStateForDomainState(unsigned long) override; // slot 255
    virtual IOReturn enable(unsigned int) override; // slot 266
    virtual IOReturn disable(unsigned int) override; // slot 267
    virtual IOReturn setRunningState(bool) override; // slot 295
    virtual IOReturn handleChosenMedia(unsigned int) override; // slot 296
    virtual IOReturn getSupportedMediaArray(unsigned int*, unsigned int*) override; // slot 297
    virtual IOReturn getFeatureFlags() override; // slot 311
    virtual const char* classNameOverride() override; // slot 319
    virtual IOReturn getHardwareAddress(ether_addr*) override; // slot 338
    virtual IOReturn setHardwareAddress(ether_addr*) override; // slot 339
    virtual IOReturn setPromiscuousModeEnable(bool, unsigned int) override; // slot 344
    virtual IOReturn createPeerManager(); // slot 358
    virtual IOReturn createPeer(unsigned char const*, IO80211PeerManager*); // slot 359
    virtual IOReturn postMessage(unsigned int, void*, unsigned long, bool); // slot 360
    virtual IOReturn postMessageOutOfOrder(unsigned int, void*, unsigned long, bool); // slot 361
    virtual IOReturn reportDataPathEvents(unsigned int, void*, unsigned long, bool); // slot 362
    virtual IOReturn recordOutputPackets(TxSubmissionDequeueStats*, TxSubmissionDequeueStats*); // slot 363
    virtual IOReturn recordOutputPacket(apple80211_wme_ac, int, int); // slot 364
    virtual IOReturn logTxPacket(IO80211NetworkPacket*, PacketSkywalkScratch*, apple80211_wme_ac, bool); // slot 365
    virtual IOReturn logTxCompletionPacket(IO80211NetworkPacket*, PacketSkywalkScratch*, unsigned char*, apple80211_wme_ac, int, unsigned int, bool, bool); // slot 366
    virtual IOReturn recordCompletionPackets(TxCompletionEnqueueStats*, TxCompletionEnqueueStats*); // slot 367
    virtual IOReturn inputPacket(IO80211NetworkPacket*, packet_info_tag*, ether_header*, bool*, bool); // slot 368
    virtual IOReturn forwardInfraRelayPackets(IO80211NetworkPacket*, ether_header*); // slot 369
    virtual IOReturn logSkywalkTxReqPacket(IO80211NetworkPacket*, PacketSkywalkScratch*, unsigned char*, apple80211_wme_ac, bool); // slot 370
    virtual IOReturn pendingPackets(unsigned char); // slot 371
    virtual IOReturn packetSpace(unsigned char); // slot 372
    virtual IOReturn isChipInterfaceReady(); // slot 373
    virtual IOReturn isDebounceOnGoing(); // slot 374
    virtual IOReturn linkState(); // slot 375
    virtual IOReturn setScanningState(unsigned int, bool, apple80211_scan_data*, int); // slot 376
    virtual void setDataPathState(bool); // slot 377
    virtual IOReturn getScanManager(); // slot 378
    virtual IO80211Controller* getController(); // slot 379
    virtual IOReturn updateLinkParameters(apple80211_interface_availability*); // slot 380
    virtual IOReturn updateInterfaceCoexRiskPct(unsigned long long); // slot 381
    virtual IOReturn setLQM(unsigned long long); // slot 382
    virtual IOReturn updateLinkStatus(); // slot 383
    virtual IOReturn updateLinkStatusGated(); // slot 384
    virtual IOReturn setInterfaceExtendedCCA(apple80211_channel, apple80211_cca_report*); // slot 385
    virtual IOReturn setInterfaceCCA(apple80211_channel, int); // slot 386
    virtual IOReturn setInterfaceNF(apple80211_channel, long long); // slot 387
    virtual IOReturn setInterfaceOFDMDesense(apple80211_channel, long long); // slot 388
    virtual IOReturn removePacketQueue(IO80211FlowQueueHash*); // slot 389
    virtual IOReturn setDebugFlags(unsigned long long, unsigned int); // slot 390
    virtual IOReturn debugFlags(); // slot 391
    virtual IOReturn setInterfaceChipCounters(apple80211_stat_report*, apple80211_chip_counters_tx*, apple80211_chip_error_counters_tx*, apple80211_chip_counters_rx*); // slot 392
    virtual IOReturn setInterfaceMIBdot11(apple80211_stat_report*, apple80211_ManagementInformationBasedot11_counters*); // slot 393
    virtual IOReturn setFrameStats(apple80211_stat_report*, apple80211_frame_counters*); // slot 394
    virtual IOReturn setInfraSpecificFrameStats(apple80211_stat_report*, apple80211_infra_specific_stats*); // slot 395
    virtual IOReturn setRxDataStallStats(apple80211_stat_report*, apple80211_rx_data_stall_report*); // slot 396
    virtual IOReturn getWmeTxCounters(unsigned long long*); // slot 397
    virtual IOReturn setPeerManagerLogFlag(unsigned int, unsigned int, unsigned int); // slot 398
    virtual IOReturn setWoWEnabled(bool); // slot 399
    virtual IOReturn wowEnabled(); // slot 400
    virtual IOReturn printDataPath(userPrintCtx*); // slot 401
    virtual IOReturn getDataQueueDepth(); // slot 402
    virtual IOReturn findOrCreateFlowQueue(IO80211FlowQueueHash); // slot 403
    virtual IOReturn findOrCreateFlowQueueWithCache(IO80211FlowQueueHash, bool*); // slot 404
    virtual IOReturn findExistingFlowQueue(IO80211FlowQueueHash); // slot 405
    virtual IOReturn removePacketQueue(IO80211FlowQueueHash const*); // slot 406
    virtual IOReturn flushPacketQueues(); // slot 407
    virtual IOReturn cachePeer(ether_addr*, unsigned int*); // slot 408
    virtual IOReturn shouldLog(unsigned long long); // slot 409
    virtual IOReturn vlogDebug(unsigned long long, char const*, __va_list_tag*); // slot 410
    virtual IOReturn vlogDebugBPF(unsigned long long, char const*, __va_list_tag*); // slot 411
    virtual IOReturn createLinkQualityMonitor(IO80211Peer*, bool); // slot 412
    virtual IOReturn releaseLinkQualityMonitor(IO80211Peer*); // slot 413
    virtual IOReturn getP2PSkywalkPeerMgr(); // slot 414
    virtual bool isCommandProhibited(int); // slot 415
    virtual IOReturn findPeer(ether_addr&); // slot 416
    virtual IOReturn setNotificationProperty(OSSymbol const*, OSObject const*); // slot 417
    virtual IOReturn getWorkerMatchingDict(OSString*); // slot 418
    virtual bool init(IOService*, ether_addr*); // slot 419
    virtual IOReturn isInterfaceEnabled(); // slot 420
    virtual IOReturn getSelfMacAddr(); // slot 421
    virtual IOReturn getPacketPool(OSString*); // slot 422
    virtual CCLogStream* getLogger() const; // slot 423
    virtual IOReturn handleSIOCSIFADDR(); // slot 424
    virtual IOReturn debugHandler(apple80211_debug_command*); // slot 425
    virtual IOReturn statsDump(); // slot 426
    virtual IOReturn powerOnNotification(); // slot 427
    virtual IOReturn powerOffNotification(); // slot 428
    virtual IOReturn getTxQueueDepth(); // slot 429
    virtual IOReturn getRxQueueCapacity(); // slot 430
    virtual IOReturn updateRxCounter(unsigned long long); // slot 431
    virtual IOReturn getMultiCastQueue(); // slot 432
    virtual IOReturn getAssocState(); // slot 433
    virtual IOReturn notifyQueueState(apple80211_wme_ac, unsigned short); // slot 434
    virtual IOReturn getTxHeadroom(); // slot 435
    virtual IOReturn getRxCompQueue(); // slot 436
    virtual IOReturn getTxCompQueue(); // slot 437
    virtual IOReturn getTxSubQueue(apple80211_wme_ac); // slot 438
    virtual IOReturn getTxPacketPool(); // slot 439
    virtual IOReturn getRxPacketPool(); // slot 440
    virtual IOReturn enableDatapath(); // slot 441
    virtual IOReturn disableDatapath(); // slot 442
    virtual IOReturn getNumTxQueues(); // slot 443
    virtual IOReturn getLQMSummary(apple80211_lqm_summary*); // slot 444
    virtual IOReturn getEventPipeSize(); // slot 445
    virtual IOReturn createEventPipe(IO80211APIUserClient*); // slot 446
    virtual IOReturn destroyEventPipe(IO80211APIUserClient*); // slot 447
    virtual IOReturn setUserBufferInfo(IOMemoryDescriptor*, unsigned long long); // slot 448
    virtual IOReturn postMessageIOUC(char const*, unsigned int, void*, unsigned long); // slot 449
    virtual IOReturn isIOUCPipeOpened(); // slot 450
    virtual IOReturn getRingMD(IO80211APIUserClient*, unsigned long long); // slot 451
    virtual IOReturn attachPeer(ether_addr*); // slot 452
    virtual IOReturn detachPeer(ether_addr*); // slot 453
    virtual IOReturn postPeerPresenceDone(ether_addr*, bool); // slot 454
    virtual IOReturn setDebugTrafficReport(bool); // slot 455
    virtual IOReturn getDataPathInterfaceStats(apple80211_data_path_interface_stats*); // slot 456
    virtual IOReturn getTotalRxUnicastFrames(apple80211_tracker_interface_stats&); // slot 457
    virtual IOReturn getDataPathPeerStats(apple80211_data_path_peer_stats*); // slot 458
    virtual IOReturn getLastQueuePacketTime(ether_addr*); // slot 459
    virtual IOReturn getLastRxUnicastLinkActivityTime(ether_addr*); // slot 460
    virtual IOReturn updateInterfaceDataStats(apple80211_data_path_interface_stats*); // slot 461
    virtual IOReturn updatePeerDataStats(apple80211_data_path_peer_stats*); // slot 462
    virtual IOReturn logTxLatency(unsigned char*, unsigned int, unsigned long long); // slot 463
    virtual IOReturn logRxLatency(unsigned int, unsigned long long); // slot 464
    virtual IOReturn getNClearTxRxLatency(apple80211_latency_all_ac*, apple80211_latency_all_ac*); // slot 465
    virtual IOReturn getLastTxTimeStamp(unsigned long long&); // slot 466
    virtual IOReturn getLastRxTimeStamp(unsigned long long&); // slot 467
    virtual IOReturn syncDPSStats(apple82011_postMessage_dps*); // slot 468
};

class IO80211InfraInterface : public IO80211SkywalkInterface {
    OSDeclareAbstractStructors(IO80211InfraInterface);
public:
    virtual bool init() override; // slot 17
    virtual void free() override; // slot 18
    virtual IOReturn configureReport(IOReportChannelList*, unsigned int, void*, void*) override; // slot 133
    virtual IOReturn updateReport(IOReportChannelList*, unsigned int, void*, void*) override; // slot 134
    virtual bool start(IOService*) override; // slot 184
    virtual void stop(IOService*) override; // slot 185
    virtual IOReturn setPowerState(unsigned long, IOService*) override; // slot 253
    virtual IOReturn initBSDInterfaceParameters(ifnet_init_eparams*, sockaddr_dl**) override; // slot 284
    virtual IOReturn prepareBSDInterface(__ifnet*, unsigned int) override; // slot 285
    virtual IOReturn processBSDCommand(__ifnet*, unsigned int, void*) override; // slot 290
    virtual IOReturn setInterfaceEnable(bool) override; // slot 294
    virtual IOReturn getHardwareAssists() override; // slot 306
    virtual IOReturn bpfTap(unsigned int, unsigned int) override; // slot 316
    virtual IOReturn hwConfigNicProxyData(nicproxy_info_s*) override; // slot 346
    virtual IOReturn postMessage(unsigned int, void*, unsigned long, bool) override; // slot 360
    virtual IOReturn postMessageOutOfOrder(unsigned int, void*, unsigned long, bool) override; // slot 361
    virtual IOReturn recordOutputPackets(TxSubmissionDequeueStats*, TxSubmissionDequeueStats*) override; // slot 363
    virtual IOReturn logTxPacket(IO80211NetworkPacket*, PacketSkywalkScratch*, apple80211_wme_ac, bool) override; // slot 365
    virtual IOReturn logTxCompletionPacket(IO80211NetworkPacket*, PacketSkywalkScratch*, unsigned char*, apple80211_wme_ac, int, unsigned int, bool, bool) override; // slot 366
    virtual IOReturn recordCompletionPackets(TxCompletionEnqueueStats*, TxCompletionEnqueueStats*) override; // slot 367
    virtual IOReturn inputPacket(IO80211NetworkPacket*, packet_info_tag*, ether_header*, bool*, bool) override; // slot 368
    virtual IOReturn pendingPackets(unsigned char) override; // slot 371
    virtual IOReturn packetSpace(unsigned char) override; // slot 372
    virtual IOReturn isDebounceOnGoing() override; // slot 374
    virtual IOReturn linkState() override; // slot 375
    virtual IOReturn setScanningState(unsigned int, bool, apple80211_scan_data*, int) override; // slot 376
    virtual void setDataPathState(bool) override; // slot 377
    virtual IOReturn getScanManager() override; // slot 378
    virtual IOReturn updateLinkParameters(apple80211_interface_availability*) override; // slot 380
    virtual IOReturn updateInterfaceCoexRiskPct(unsigned long long) override; // slot 381
    virtual IOReturn setLQM(unsigned long long) override; // slot 382
    virtual IOReturn updateLinkStatus() override; // slot 383
    virtual IOReturn updateLinkStatusGated() override; // slot 384
    virtual IOReturn setInterfaceExtendedCCA(apple80211_channel, apple80211_cca_report*) override; // slot 385
    virtual IOReturn setInterfaceCCA(apple80211_channel, int) override; // slot 386
    virtual IOReturn setInterfaceNF(apple80211_channel, long long) override; // slot 387
    virtual IOReturn setInterfaceOFDMDesense(apple80211_channel, long long) override; // slot 388
    virtual IOReturn setDebugFlags(unsigned long long, unsigned int) override; // slot 390
    virtual IOReturn debugFlags() override; // slot 391
    virtual IOReturn setInterfaceChipCounters(apple80211_stat_report*, apple80211_chip_counters_tx*, apple80211_chip_error_counters_tx*, apple80211_chip_counters_rx*) override; // slot 392
    virtual IOReturn setInterfaceMIBdot11(apple80211_stat_report*, apple80211_ManagementInformationBasedot11_counters*) override; // slot 393
    virtual IOReturn setFrameStats(apple80211_stat_report*, apple80211_frame_counters*) override; // slot 394
    virtual IOReturn setInfraSpecificFrameStats(apple80211_stat_report*, apple80211_infra_specific_stats*) override; // slot 395
    virtual IOReturn setRxDataStallStats(apple80211_stat_report*, apple80211_rx_data_stall_report*) override; // slot 396
    virtual IOReturn getWmeTxCounters(unsigned long long*) override; // slot 397
    virtual IOReturn setPeerManagerLogFlag(unsigned int, unsigned int, unsigned int) override; // slot 398
    virtual IOReturn setWoWEnabled(bool) override; // slot 399
    virtual IOReturn wowEnabled() override; // slot 400
    virtual IOReturn createLinkQualityMonitor(IO80211Peer*, bool) override; // slot 412
    virtual IOReturn releaseLinkQualityMonitor(IO80211Peer*) override; // slot 413
    virtual IOReturn getAssocState() override; // slot 433
    virtual IOReturn getLQMSummary(apple80211_lqm_summary*) override; // slot 444
    virtual IOReturn setLinkState(IO80211LinkState, unsigned int, bool, unsigned int, unsigned int); // slot 469
    virtual IOReturn setLinkStateInternal(IO80211LinkState, unsigned int, bool, unsigned int, unsigned int); // slot 470
    virtual IOReturn setCurrentApAddress(ether_addr*); // slot 471
    virtual IOReturn setWCL_ADVISORTY_INFO(apple80211_wcl_advisory_info*); // slot 472
    virtual IOReturn getWCL_TX_RX_LATENCY(apple80211_wcl_tx_rx_latency*); // slot 473
    virtual IOReturn setWCL_LINK_STATE_UPDATE(apple80211_wcl_update_link_state*); // slot 474
    virtual IOReturn createLQMData(); // slot 475
    virtual IOReturn setBT_COEX_FLAGS(apple80211_state_data*); // slot 476
};

class IO80211InfraProtocol : public IO80211InfraInterface {
    OSDeclareAbstractStructors(IO80211InfraProtocol);
public:
    virtual IOReturn setMacAddress(mloAddrArray&) = 0; // slot 477
    virtual IOReturn getCHANNEL(apple80211_channel_data*) = 0; // slot 478
    virtual IOReturn getPOWERSAVE(apple80211_powersave_data*) = 0; // slot 479
    virtual IOReturn getTXPOWER(apple80211_txpower_data*) = 0; // slot 480
    virtual IOReturn getRATE(apple80211_rate_data*) = 0; // slot 481
    virtual IOReturn getOP_MODE(apple80211_opmode_data*) = 0; // slot 482
    virtual IOReturn getRSSI(apple80211_rssi_data*) = 0; // slot 483
    virtual IOReturn getSUPPORTED_CHANNELS(apple80211_sup_channel_data*) = 0; // slot 484
    virtual IOReturn getGUARD_INTERVAL(apple80211_guard_interval_data*) = 0; // slot 485
    virtual IOReturn getMCS(apple80211_mcs_data*) = 0; // slot 486
    virtual IOReturn getPOWER_DEBUG_INFO(apple80211_power_debug_info*) = 0; // slot 487
    virtual IOReturn getHT_CAPABILITY(apple80211_ht_capability*) = 0; // slot 488
    virtual IOReturn getMCS_VHT(apple80211_mcs_vht_data*) = 0; // slot 489
    virtual IOReturn getCHANNELS_INFO(apple80211_channels_info*) = 0; // slot 490
    virtual IOReturn getVHT_CAPABILITY(apple80211_vht_capability*) = 0; // slot 491
    virtual IOReturn getROAM_PROFILE(apple80211_roam_profile_all_bands*) = 0; // slot 492
    virtual IOReturn getCHIP_COUNTER_STATS(apple80211_chip_stats*) = 0; // slot 493
    virtual IOReturn getDBG_GUARD_TIME_PARAMS(apple80211_dbg_guard_time_params*) = 0; // slot 494
    virtual IOReturn getLEAKY_AP_STATS_MODE(apple80211_leaky_ap_setting*) = 0; // slot 495
    virtual IOReturn getCOUNTRY_CHANNELS(apple80211_country_channel_data*) = 0; // slot 496
    virtual IOReturn getPRIVATE_MAC(apple80211_private_mac_data*) = 0; // slot 497
    virtual IOReturn getRANGING_ENABLE(apple80211_ranging_enable_request_t*) = 0; // slot 498
    virtual IOReturn getRANGING_START(apple80211_ranging_start_request_t*) = 0; // slot 499
    virtual IOReturn getAWDL_RSDB_CAPS(apple80211_rsdb_capability*) = 0; // slot 500
    virtual IOReturn getTKO_PARAMS(apple80211_tko_params*) = 0; // slot 501
    virtual IOReturn getTKO_DUMP(apple80211_tko_dump*) = 0; // slot 502
    virtual IOReturn getHW_SUPPORTED_CHANNELS(apple80211_sup_channel_data*) = 0; // slot 503
    virtual IOReturn getBTCOEX_PROFILE(apple80211_btcoex_profile*) = 0; // slot 504
    virtual IOReturn getBTCOEX_PROFILE_ACTIVE(apple80211_btcoex_profile_active_data*) = 0; // slot 505
    virtual IOReturn getTRAP_INFO(apple80211_trap_info_data*) = 0; // slot 506
    virtual IOReturn getTHERMAL_INDEX(apple80211_thermal_index_t*) = 0; // slot 507
    virtual IOReturn getMAX_NSS_FOR_AP(apple80211_btcoex_max_nss_for_ap_data*) = 0; // slot 508
    virtual IOReturn getBTCOEX_2G_CHAIN_DISABLE(apple80211_btcoex_2g_chain_disable*) = 0; // slot 509
    virtual IOReturn getPOWER_BUDGET(apple80211_power_budget_t*) = 0; // slot 510
    virtual IOReturn getOFFLOAD_TCPKA_ENABLE(apple80211_offload_tcpka_enable_t*) = 0; // slot 511
    virtual IOReturn getRANGING_CAPS(apple80211_ranging_capabilities_t*) = 0; // slot 512
    virtual IOReturn getLQM_CONFIG(apple80211_lqm_config_t*) = 0; // slot 513
    virtual IOReturn getTRAP_CRASHTRACER_MINI_DUMP(apple80211_trap_mini_dump_data*) = 0; // slot 514
    virtual IOReturn getBEACON_INFO(apple80211_beacon_info_t*) = 0; // slot 515
    virtual IOReturn getCHIP_POWER_RANGE(apple80211_chip_power_limit*) = 0; // slot 516
    virtual IOReturn getNSS(apple80211_nss_data*) = 0; // slot 517
    virtual IOReturn getHW_ADDR(apple80211_hw_mac_address*) = 0; // slot 518
    virtual IOReturn getCHIP_DIAGS(appl80211_chip_diags_data*) = 0; // slot 519
    virtual IOReturn getHP2P_CTRL(apple80211_hp2p_ctrl*) = 0; // slot 520
    virtual IOReturn getBSS_BLACKLIST(bss_blacklist*) = 0; // slot 521
    virtual IOReturn getTXRX_CHAIN_INFO(apple80211_txrx_chain_info*) = 0; // slot 522
    virtual IOReturn getMIMO_STATUS(apple80211_mimo_status*) = 0; // slot 523
    virtual IOReturn getCUR_PMK(apple80211_pmk*) = 0; // slot 524
    virtual IOReturn getDYNSAR_DETAIL(apple80211_dynsar_detail*) = 0; // slot 525
    virtual IOReturn getCOUNTRY_CHANNELS_INFO(apple80211_channels_info*) = 0; // slot 526
    virtual IOReturn getLQM_SUMMARY(apple80211_lqm_summary*) = 0; // slot 527
    virtual IOReturn getSLOW_WIFI_FEATURE_ENABLED(apple80211_slow_wifi_feature_enabled*) = 0; // slot 528
    virtual IOReturn getTIMESYNC_INFO(apple80211_timesync_info*) = 0; // slot 529
    virtual IOReturn getWCL_FW_HOT_CHANNELS(apple80211_fw_hot_channels*) = 0; // slot 530
    virtual IOReturn getWCL_BSS_INFO(apple80211_beacon_msg*) = 0; // slot 531
    virtual IOReturn getWCL_TRAFFIC_COUNTERS(apple80211_wcl_traffic_counters*) = 0; // slot 532
    virtual IOReturn getWCL_GET_TX_BLANKING_STATUS(unsigned int*) = 0; // slot 533
    virtual IOReturn getHE_COUNTERS(apple80211_he_counters_ctl*) = 0; // slot 534
    virtual IOReturn getWCL_CHANNELS_INFO(apple80211ChannelInfo*) = 0; // slot 535
    virtual IOReturn getRSN_XE(apple80211_rsn_xe_data*) = 0; // slot 536
    virtual IOReturn getSIB_COEX_STATUS(apple80211_sib_coex_status*) = 0; // slot 537
    virtual IOReturn getWCL_EXTENDED_BSS_INFO(apple80211_extended_bss_info*) = 0; // slot 538
    virtual IOReturn getWCL_LOW_LATENCY_INFO_STATS(apple80211_wcl_low_latency_stats*) = 0; // slot 539
    virtual IOReturn getWCL_BGSCAN_CACHE_RESULT(apple80211_bgscan_cached_network_data_list*) = 0; // slot 540
    virtual IOReturn getWCL_WNM_OFFLOAD(apple80211_wcl_wnm_offload_t*) = 0; // slot 541
    virtual IOReturn getWIFI_NOISE_PER_ANT(apple80211_noise_per_ant_t*) = 0; // slot 542
    virtual IOReturn getFW_CLOCK_INFO(apple80211_fw_clock_info*) = 0; // slot 543
    virtual IOReturn getTIMESYNC_STATS(apple80211_timesync_stats*) = 0; // slot 544
    virtual IOReturn getSYSTEM_SLEEP_CONFIG(apple80211_system_sleep_config*) = 0; // slot 545
    virtual IOReturn getSMARTCCA_OPMODE(apple80211_smartcca_opmode*) = 0; // slot 546
    virtual IOReturn getLQM_STATISTICS(apple80211_lqm_statistics*) = 0; // slot 547
    virtual IOReturn getHE_CAPABILITY(apple80211_he_capability*) = 0; // slot 548
    virtual IOReturn getDEVICE_ORIENTATION(apple80211_device_orientation*) = 0; // slot 549
    virtual IOReturn getACCESSORY_STATE(apple80211_device_accessory_info*) = 0; // slot 550
    virtual IOReturn getP2P_DEVICE_CAPABILITY(apple80211_p2p_device_capability*) = 0; // slot 551
    virtual IOReturn getPOWERTABLE_VERSION(apple80211_powertable_version_data*) = 0; // slot 552
    virtual IOReturn getMCS_HE(apple80211_mcs_he_data*) = 0; // slot 553
    virtual IOReturn getMCS_BE(apple80211_mcs_be_data*) = 0; // slot 554
    virtual IOReturn getROAM_SLEEP_HISTORY(apple80211_roam_sleep_history*) = 0; // slot 555
    virtual IOReturn setCIPHER_KEY(apple80211_key*) = 0; // slot 556
    virtual IOReturn setCHANNEL(apple80211_channel_data*) = 0; // slot 557
    virtual IOReturn setPOWERSAVE(apple80211_powersave_data*) = 0; // slot 558
    virtual IOReturn setTXPOWER(apple80211_txpower_data*) = 0; // slot 559
    virtual IOReturn setRATE(apple80211_rate_data*) = 0; // slot 560
    virtual IOReturn setIBSS_MODE(apple80211_network_data*) = 0; // slot 561
    virtual IOReturn setAP_MODE(apple80211_apmode_data*) = 0; // slot 562
    virtual IOReturn setIE(apple80211_ie_data*) = 0; // slot 563
    virtual IOReturn setWOW_TEST(apple80211_wow_test_data*) = 0; // slot 564
    virtual IOReturn setCLEAR_PMKSA_CACHE(void*) = 0; // slot 565
    virtual IOReturn setVIRTUAL_IF_CREATE(apple80211_virt_if_create_data*) = 0; // slot 566
    virtual IOReturn setHT_CAPABILITY(apple80211_ht_capability*) = 0; // slot 567
    virtual IOReturn setOFFLOAD_ARP(apple80211_offload_arp_data*) = 0; // slot 568
    virtual IOReturn setOFFLOAD_NDP(apple80211_offload_ndp_data*) = 0; // slot 569
    virtual IOReturn setGAS_REQ(apple80211_gas_query_t*) = 0; // slot 570
    virtual IOReturn setVHT_CAPABILITY(apple80211_vht_capability*) = 0; // slot 571
    virtual IOReturn setROAM_PROFILE(apple80211_roam_profile_all_bands*) = 0; // slot 572
    virtual IOReturn setDBG_GUARD_TIME_PARAMS(apple80211_dbg_guard_time_params*) = 0; // slot 573
    virtual IOReturn setLEAKY_AP_STATS_MODE(apple80211_leaky_ap_setting*) = 0; // slot 574
    virtual IOReturn setPRIVATE_MAC(apple80211_private_mac_data*) = 0; // slot 575
    virtual IOReturn setRESET_CHIP(apple80211_reset_command*) = 0; // slot 576
    virtual IOReturn setCRASH(apple80211_crash_command*) = 0; // slot 577
    virtual IOReturn setRANGING_ENABLE(apple80211_ranging_enable_request_t*) = 0; // slot 578
    virtual IOReturn setRANGING_START(apple80211_ranging_start_request_t*) = 0; // slot 579
    virtual IOReturn setRANGING_AUTHENTICATE(apple80211_ranging_authenticate_request_t*) = 0; // slot 580
    virtual IOReturn setTKO_PARAMS(apple80211_tko_params*) = 0; // slot 581
    virtual IOReturn setBTCOEX_PROFILE(apple80211_btcoex_profile*) = 0; // slot 582
    virtual IOReturn setBTCOEX_PROFILE_ACTIVE(apple80211_btcoex_profile_active_data*) = 0; // slot 583
    virtual IOReturn setTHERMAL_INDEX(apple80211_thermal_index_t*) = 0; // slot 584
    virtual IOReturn setBTCOEX_2G_CHAIN_DISABLE(apple80211_btcoex_2g_chain_disable*) = 0; // slot 585
    virtual IOReturn setPOWER_BUDGET(apple80211_power_budget_t*) = 0; // slot 586
    virtual IOReturn setOFFLOAD_TCPKA_ENABLE(apple80211_offload_tcpka_enable_t*) = 0; // slot 587
    virtual IOReturn setLQM_CONFIG(apple80211_lqm_config_t*) = 0; // slot 588
    virtual IOReturn setDYNAMIC_RSSI_WINDOW_CONFIG(apple80211_dynamic_rssi_window_config*) = 0; // slot 589
    virtual IOReturn setUSB_HOST_NOTIFICATION(apple80211_usb_host_notification_data*) = 0; // slot 590
    virtual IOReturn setHP2P_CTRL(apple80211_hp2p_ctrl*) = 0; // slot 591
    virtual IOReturn setBSS_BLACKLIST(bss_blacklist*) = 0; // slot 592
    virtual IOReturn setSET_PROPERTY(apple80211_set_property_unserialized_data*) = 0; // slot 593
    virtual IOReturn setROAM_CACHE_UPDATE(apple80211_roam_cache_data*) = 0; // slot 594
    virtual IOReturn setPM_MODE(apple80211_pm_mode*) = 0; // slot 595
    virtual IOReturn setREALTIME_QOS_MSCS(apple80211_state_data*) = 0; // slot 596
    virtual IOReturn setWCL_LEAVE_NETWORK(apple80211_leave_network*) = 0; // slot 597
    virtual IOReturn setWCL_REASSOC(apple80211_reassoc*) = 0; // slot 598
    virtual IOReturn setWCL_SET_ROAM_LOCK(apple80211_set_roam_lock*) = 0; // slot 599
    virtual IOReturn setWCL_LEGACY_ROAM_PROFILE_CONFIG(apple80211_legacy_roam_profile_config*) = 0; // slot 600
    virtual IOReturn setWCL_ROAM_PROFILE_CONFIG(apple80211_roam_profile_config*) = 0; // slot 601
    virtual IOReturn setWCL_ROAM_USER_CACHE(apple80211_user_roam_cache*) = 0; // slot 602
    virtual IOReturn setWCL_SCAN_ABORT(void*) = 0; // slot 603
    virtual IOReturn setWCL_REAL_TIME_MODE(apple80211_wcl_real_time_mode*) = 0; // slot 604
    virtual IOReturn setWCL_ARP_MODE(apple80211_wcl_arp_mode*) = 0; // slot 605
    virtual IOReturn setWCL_JOIN_ABORT(apple80211_wcl_abort_join*) = 0; // slot 606
    virtual IOReturn setWCL_TRIGGER_CC(triggerCC*) = 0; // slot 607
    virtual IOReturn setWCL_SCAN_REQ(apple80211ScanRequest*) = 0; // slot 608
    virtual IOReturn setWCL_ASSOCIATE(apple80211AssocCandidates*) = 0; // slot 609
    virtual IOReturn setWCL_QOS_PARAMS(apple80211_wcl_qos_params*) = 0; // slot 610
    virtual IOReturn setWCL_LINK_UP_DONE(void*) = 0; // slot 611
    virtual IOReturn setWCL_SET_SCAN_HOME_AWAY_TIME(scanHomeAndAwayTime*) = 0; // slot 612
    virtual IOReturn setVOICE_IND_STATE(apple80211_voice_ind_state*) = 0; // slot 613
    virtual IOReturn setRSN_XE(apple80211_rsn_xe_data*) = 0; // slot 614
    virtual IOReturn setMWS_ACCESSORY_POWER_LIMIT_WIFI_ENH(apple80211_mws_accessory_power_limit*) = 0; // slot 615
    virtual IOReturn setWCL_ULOFDMA_STATE(apple80211_wcl_ulofdma_state*) = 0; // slot 616
    virtual IOReturn setWCL_ACTION_FRAME(apple80211_wcl_action_frame*) = 0; // slot 617
    virtual IOReturn setGAS_ABORT(void*) = 0; // slot 618
    virtual IOReturn setOS_FEATURE_FLAGS(apple80211_feature_flags*) = 0; // slot 619
    virtual IOReturn setDHCP_RENEWAL_DATA(apple80211_dhcp_renewal_data*) = 0; // slot 620
    virtual IOReturn setBATTERY_POWERSAVE_CONFIG(apple80211_battery_ps_config*) = 0; // slot 621
    virtual IOReturn setMIMO_CONFIG(apple80211_mimo_config*) = 0; // slot 622
    virtual IOReturn setWCL_CONFIG_BG_MOTIONPROFILE(apple80211_bg_motion_profile*) = 0; // slot 623
    virtual IOReturn setWCL_CONFIG_BG_NETWORK(apple80211_bg_network*) = 0; // slot 624
    virtual IOReturn setWCL_CONFIG_BGSCAN(apple80211_bg_scan*) = 0; // slot 625
    virtual IOReturn setWCL_CONFIG_BG_PARAMS(apple80211_bg_params*) = 0; // slot 626
    virtual IOReturn setPOWER_PROFILE(apple80211_power_profile*) = 0; // slot 627
    virtual IOReturn setHEARTBEAT(void*) = 0; // slot 628
    virtual IOReturn setINTERFACE_SETTING(apple80211_interface_setting*) = 0; // slot 629
    virtual IOReturn setBYPASS_TX_POWER_CAP(apple80211_bypass_tx_power_cap*) = 0; // slot 630
    virtual IOReturn setFACETIME_WIFICALLING_PARAMS(apple80211_facetime_wificalling_params*) = 0; // slot 631
    virtual IOReturn setIPV4_PARAMS(apple80211_ipv4_params*) = 0; // slot 632
    virtual IOReturn setWCL_WNM_OPS(apple80211_wcl_wnm_config_t*) = 0; // slot 633
    virtual IOReturn setWCL_WNM_OFFLOAD(apple80211_wcl_wnm_offload_t*) = 0; // slot 634
    virtual IOReturn setWCL_LIMITED_AGGREGATION(apple80211_limited_aggregation_config*) = 0; // slot 635
    virtual IOReturn setWCL_BCN_MUTE_CONFIG(apple80211_bcn_mute_config*) = 0; // slot 636
    virtual IOReturn setEAP_FILTER_CONFIG(apple80211_eap_filter_config*) = 0; // slot 637
    virtual IOReturn setWOW_LOW_POWER_MODE(apple80211_wow_low_power_mode*) = 0; // slot 638
    virtual IOReturn setDUAL_POWER_MODE(apple80211_dual_power_mode_params*) = 0; // slot 639
    virtual IOReturn setWCL_UPDATE_FAST_LANE(apple80211_fastlane*) = 0; // slot 640
    virtual IOReturn setVIRTUAL_IF_STATE(apple80211_virtual_if_state*) = 0; // slot 641
    virtual IOReturn setWCL_ASSOCIATED_SLEEP(apple80211_associated_sleep_config*) = 0; // slot 642
    virtual IOReturn setCONGESTION_CTRL_IND(apple80211_congestion_control_indication*) = 0; // slot 643
    virtual IOReturn setSTAND_ALONE_MODE_STATE(apple80211_standalone_state*) = 0; // slot 644
    virtual IOReturn setIPV6_PARAMS(apple80211_ipv6_params*) = 0; // slot 645
    virtual IOReturn setINFRA_ENUMERATED(apple80211_infra_enumerated*) = 0; // slot 646
    virtual IOReturn setLMTPC_CONFIG(apple80211_lmtpc_config*) = 0; // slot 647
    virtual IOReturn setTRAFFIC_ENG_PARAMS(apple80211_traffic_eng_params*) = 0; // slot 648
    virtual IOReturn setLE_SCAN_PARAM(apple80211_le_scan_params*) = 0; // slot 649
    virtual IOReturn setTIMESYNC_GPIO(apple80211_timesync_gpio*) = 0; // slot 650
    virtual IOReturn setHOST_CLOCK_INFO(apple80211_host_clock_info*) = 0; // slot 651
    virtual IOReturn setFW_CLOCK_SOURCE(apple80211_fw_clock_source*) = 0; // slot 652
    virtual IOReturn setTIMESYNC_TX_POLICY(apple80211_timesync_tx_policy*) = 0; // slot 653
    virtual IOReturn setTIMESYNC_RX_POLICY(apple80211_timesync_rx_policy*) = 0; // slot 654
    virtual IOReturn setTIMESTAMPING_EN(apple80211_timestamping_en*) = 0; // slot 655
    virtual IOReturn setWCL_SOI_CONFIG(appl80211_sleep_on_inactivity_config*) = 0; // slot 656
    virtual IOReturn setMWS_TIME_SHARING_WIFI_ENH(apple80211_mws_time_sharing*) = 0; // slot 657
    virtual IOReturn setMWS_WIFI_TYPE_7_BITMAP_WIFI_ENH(apple80211_mws_wifi_channel_bitmap*) = 0; // slot 658
    virtual IOReturn setMWS_COEX_BITMAP_WIFI_ENH(apple80211_mws_wifi_channel_bitmap*) = 0; // slot 659
    virtual IOReturn setMWS_DISABLE_OCL_BITMAP_WIFI_ENH(apple80211_mws_wifi_channel_bitmap*) = 0; // slot 660
    virtual IOReturn setMWS_RFEM_CONFIG_WIFI_ENH(apple80211_mws_rfem_config*) = 0; // slot 661
    virtual IOReturn setMWS_ASSOC_PROTECTION_BITMAP_WIFI_ENH(apple80211_mws_wifi_channel_bitmap*) = 0; // slot 662
    virtual IOReturn setMWS_SCAN_FREQ_WIFI_ENH(apple80211_mws_scan_freq*) = 0; // slot 663
    virtual IOReturn setMWS_SCAN_FREQ_MODE_WIFI_ENH(apple80211_mws_scan_freq_mode*) = 0; // slot 664
    virtual IOReturn setMWS_CONDITION_ID_BITMAP_WIFI_ENH(apple80211_mws_condition_id_config*) = 0; // slot 665
    virtual IOReturn setMWS_ANTENNA_SELECTION_WIFI_ENH(apple80211_mws_antenna_selection*) = 0; // slot 666
    virtual IOReturn setNDD_REQ(apple80211_ndd_data*) = 0; // slot 667
    virtual IOReturn setDBRG_ENTROPY(apple80211_drbg_entropy*) = 0; // slot 668
    virtual IOReturn setSDB_ENABLE(apple80211_sdb_enable*) = 0; // slot 669
    virtual IOReturn setBTCOEX_EXT_PROFILE(apple80211_btcoex_ext_profile*) = 0; // slot 670
    virtual IOReturn setDEVICE_ORIENTATION(apple80211_device_orientation*) = 0; // slot 671
    virtual IOReturn setACCESSORY_STATE(apple80211_device_accessory_info*) = 0; // slot 672
    virtual IOReturn setOS_ELIGIBILITY(apple80211_os_eligibility*) = 0; // slot 673
    virtual IOReturn setTX_MODE_CONFIG(apple80211_tx_mode_config*) = 0; // slot 674
    virtual IOReturn setELNA_POWER_GAIN(apple80211_elna_power_gain*) = 0; // slot 675
    virtual IOReturn setBW_CHANGE(apple80211_bw_change*) = 0; // slot 676
    virtual IOReturn setRC2_BT_COEX_PARAM(apple80211_rc2_bt_coex_param*) = 0; // slot 677
private:
    uint8_t _skywalk_pad[0x130 - sizeof(IOService)];
};

class IO80211Controller : public IOEthernetController {
    OSDeclareAbstractStructors(IO80211Controller);
public:
    void postMessage(IO80211SkywalkInterface* iface, uint32_t msgType, void* data, size_t dataLen, bool sync);
    virtual void free() override; // slot 18
    virtual bool init(OSDictionary*) override; // slot 73
    virtual IOReturn configureReport(IOReportChannelList*, unsigned int, void*, void*) override; // slot 133
    virtual IOReturn updateReport(IOReportChannelList*, unsigned int, void*, void*) override; // slot 134
    virtual bool start(IOService*) override; // slot 184
    virtual void stop(IOService*) override; // slot 185
    virtual IOWorkLoop* getWorkLoop() const override; // slot 209
    virtual const char* stringFromReturn(int) override; // slot 240
    virtual IOReturn errnoFromReturn(int) override; // slot 241
    virtual UInt32 getFeatures() const override; // slot 268
    virtual const OSString* newVendorString() const override; // slot 269
    virtual const OSString* newModelString() const override; // slot 270
    virtual bool createWorkLoop() override; // slot 306
    virtual IOReturn getHardwareAddress(IOEthernetAddress*) override; // slot 356
    virtual IOReturn setMulticastMode(bool) override; // slot 358
    virtual IOReturn setPromiscuousMode(bool) override; // slot 360
    virtual bool isCommandProhibited(int) = 0; // slot 394
    virtual bool createWorkQueue(); // slot 395
    virtual IOReturn debugStateInit(); // slot 396
    virtual IO80211WorkQueue* getWorkQueue() const; // slot 397
    virtual IOReturn requestPacketTx(void*, unsigned int); // slot 398
    virtual IOCommandGate* getIO80211CommandGate() const; // slot 399
    virtual IO80211SkywalkInterface* getPrimarySkywalkInterface(); // slot 400
    virtual IOReturn bpfOutputPacket(OSObject*, unsigned int, __mbuf*); // slot 401
    virtual IOReturn monitorModeSetEnabled(bool, unsigned int); // slot 402
    virtual IOReturn handleCardSpecific(IO80211SkywalkInterface*, unsigned long, void*, bool) = 0; // slot 403
    virtual IOReturn hardwareOutputQueueDepth(); // slot 404
    virtual IOReturn performCountryCodeOperation(IO80211CountryCodeOp); // slot 405
    virtual IOReturn dataLinkLayerAttachComplete(); // slot 406
    virtual IOReturn enableFeature(IO80211FeatureCode, void*); // slot 407
    virtual IOReturn getDRIVER_VERSION(IO80211SkywalkInterface*, apple80211_version_data*) = 0; // slot 408
    virtual IOReturn getHARDWARE_VERSION(IO80211SkywalkInterface*, apple80211_version_data*) = 0; // slot 409
    virtual IOReturn getCARD_CAPABILITIES(IO80211SkywalkInterface*, apple80211_capability_data*) = 0; // slot 410
    virtual IOReturn getPOWER(IO80211SkywalkInterface*, apple80211_power_data*) = 0; // slot 411
    virtual IOReturn setPOWER(IO80211SkywalkInterface*, apple80211_power_data*) = 0; // slot 412
    virtual IOReturn getCOUNTRY_CODE(IO80211SkywalkInterface*, apple80211_country_code_data*) = 0; // slot 413
    virtual IOReturn setCOUNTRY_CODE(IO80211SkywalkInterface*, apple80211_country_code_data*) = 0; // slot 414
    virtual IOReturn setGET_DEBUG_INFO(IO80211SkywalkInterface*, apple80211_debug_command*) = 0; // slot 415
    virtual IOReturn getPLATFORM_CONFIG(IO80211SkywalkInterface*, apple80211_platform_config*); // slot 416
    virtual IOReturn enableVirtualInterface(IO80211VirtualInterface*); // slot 417
    virtual IOReturn disableVirtualInterface(IO80211VirtualInterface*); // slot 418
    virtual bool requiresExplicitMBufRelease(); // slot 419
    virtual bool flowIdSupported(); // slot 420
    virtual IOReturn requestFlowQueue(FlowIdMetadata const*); // slot 421
    virtual IOReturn releaseFlowQueue(IO80211FlowQueue*); // slot 422
    virtual IOReturn getLogPipes(CCPipe**, CCPipe**, CCPipe**); // slot 423
    virtual CCLogStream* getLogger() const = 0; // slot 424
    virtual IOReturn enableFeatureForLoggingFlags(unsigned long long); // slot 425
    virtual IOReturn requestQueueSizeAndTimeout(unsigned short*, unsigned short*); // slot 426
    virtual IOReturn enablePacketTimestamping(); // slot 427
    virtual IOReturn disablePacketTimestamping(); // slot 428
    virtual IOReturn getPacketTSCounter(); // slot 429
    virtual IOReturn getDriverTextLog(); // slot 430
    virtual IOReturn selfDiagnosticsReport(int, char const*, unsigned int); // slot 431
    virtual IO80211FaultReporter* getFaultReporterFromDriver() = 0; // slot 432
    virtual IOReturn allocIO80211RecursiveLock(); // slot 433
    virtual IOReturn getDataQueueDepth(OSObject*); // slot 434
    virtual bool wasDynSARInFailSafeMode(); // slot 435
    virtual IOReturn updateAdvisoryScoresIfNeed(); // slot 436
    virtual IOReturn getAVCAdvisoryInfo(IO80211InterfaceAVCAdvisory*); // slot 437
    virtual IOReturn getActionFramePoolCapacity(); // slot 438
    virtual IOReturn getPostOffice(); // slot 439
    virtual IOReturn CreatePostOffice(); // slot 440
    virtual bool attachInterface(OSObject*, IOService*); // slot 441
    virtual bool detachInterface(OSObject*, bool); // slot 442
    virtual IOReturn createVirtualInterface(ether_addr*, unsigned int); // slot 443
    virtual IOReturn attachVirtualInterface(IO80211VirtualInterface**, ether_addr*, unsigned int, bool); // slot 444
    virtual IOReturn detachVirtualInterface(IO80211VirtualInterface*, bool); // slot 445
    virtual void _RESERVEDIO80211Controller0(); // slot 446
    virtual void _RESERVEDIO80211Controller1(); // slot 447
    virtual void _RESERVEDIO80211Controller2(); // slot 448
    virtual void _RESERVEDIO80211Controller3(); // slot 449
    virtual void _RESERVEDIO80211Controller4(); // slot 450
    virtual void _RESERVEDIO80211Controller5(); // slot 451
    virtual void _RESERVEDIO80211Controller6(); // slot 452
    virtual void _RESERVEDIO80211Controller7(); // slot 453
    virtual void _RESERVEDIO80211Controller8(); // slot 454
    virtual void _RESERVEDIO80211Controller9(); // slot 455
    virtual void _RESERVEDIO80211Controller10(); // slot 456
    virtual void _RESERVEDIO80211Controller11(); // slot 457
    virtual void _RESERVEDIO80211Controller12(); // slot 458
    virtual void _RESERVEDIO80211Controller13(); // slot 459
    virtual void _RESERVEDIO80211Controller14(); // slot 460
    virtual void _RESERVEDIO80211Controller15(); // slot 461
    virtual IOReturn setMulticastList(ether_addr const*, unsigned int); // slot 462
    virtual IOReturn getTotalRxUnicastFrames(apple80211_tracker_stats&); // slot 463
    virtual bool reportsPerInterfacePeerCacheLimits(); // slot 464
private:
    uint8_t _io80211_pad[0x128 - sizeof(IOEthernetController)];
};

// All 201 pure-virtual slots of IO80211InfraProtocol (slots 477..677)
#define RZ616_INFRA_PURE_SLOTS(X) \
    X(477, setMacAddress, (mloAddrArray&)) \
    X(478, getCHANNEL, (apple80211_channel_data*)) \
    X(479, getPOWERSAVE, (apple80211_powersave_data*)) \
    X(480, getTXPOWER, (apple80211_txpower_data*)) \
    X(481, getRATE, (apple80211_rate_data*)) \
    X(482, getOP_MODE, (apple80211_opmode_data*)) \
    X(483, getRSSI, (apple80211_rssi_data*)) \
    X(484, getSUPPORTED_CHANNELS, (apple80211_sup_channel_data*)) \
    X(485, getGUARD_INTERVAL, (apple80211_guard_interval_data*)) \
    X(486, getMCS, (apple80211_mcs_data*)) \
    X(487, getPOWER_DEBUG_INFO, (apple80211_power_debug_info*)) \
    X(488, getHT_CAPABILITY, (apple80211_ht_capability*)) \
    X(489, getMCS_VHT, (apple80211_mcs_vht_data*)) \
    X(490, getCHANNELS_INFO, (apple80211_channels_info*)) \
    X(491, getVHT_CAPABILITY, (apple80211_vht_capability*)) \
    X(492, getROAM_PROFILE, (apple80211_roam_profile_all_bands*)) \
    X(493, getCHIP_COUNTER_STATS, (apple80211_chip_stats*)) \
    X(494, getDBG_GUARD_TIME_PARAMS, (apple80211_dbg_guard_time_params*)) \
    X(495, getLEAKY_AP_STATS_MODE, (apple80211_leaky_ap_setting*)) \
    X(496, getCOUNTRY_CHANNELS, (apple80211_country_channel_data*)) \
    X(497, getPRIVATE_MAC, (apple80211_private_mac_data*)) \
    X(498, getRANGING_ENABLE, (apple80211_ranging_enable_request_t*)) \
    X(499, getRANGING_START, (apple80211_ranging_start_request_t*)) \
    X(500, getAWDL_RSDB_CAPS, (apple80211_rsdb_capability*)) \
    X(501, getTKO_PARAMS, (apple80211_tko_params*)) \
    X(502, getTKO_DUMP, (apple80211_tko_dump*)) \
    X(503, getHW_SUPPORTED_CHANNELS, (apple80211_sup_channel_data*)) \
    X(504, getBTCOEX_PROFILE, (apple80211_btcoex_profile*)) \
    X(505, getBTCOEX_PROFILE_ACTIVE, (apple80211_btcoex_profile_active_data*)) \
    X(506, getTRAP_INFO, (apple80211_trap_info_data*)) \
    X(507, getTHERMAL_INDEX, (apple80211_thermal_index_t*)) \
    X(508, getMAX_NSS_FOR_AP, (apple80211_btcoex_max_nss_for_ap_data*)) \
    X(509, getBTCOEX_2G_CHAIN_DISABLE, (apple80211_btcoex_2g_chain_disable*)) \
    X(510, getPOWER_BUDGET, (apple80211_power_budget_t*)) \
    X(511, getOFFLOAD_TCPKA_ENABLE, (apple80211_offload_tcpka_enable_t*)) \
    X(512, getRANGING_CAPS, (apple80211_ranging_capabilities_t*)) \
    X(513, getLQM_CONFIG, (apple80211_lqm_config_t*)) \
    X(514, getTRAP_CRASHTRACER_MINI_DUMP, (apple80211_trap_mini_dump_data*)) \
    X(515, getBEACON_INFO, (apple80211_beacon_info_t*)) \
    X(516, getCHIP_POWER_RANGE, (apple80211_chip_power_limit*)) \
    X(517, getNSS, (apple80211_nss_data*)) \
    X(518, getHW_ADDR, (apple80211_hw_mac_address*)) \
    X(519, getCHIP_DIAGS, (appl80211_chip_diags_data*)) \
    X(520, getHP2P_CTRL, (apple80211_hp2p_ctrl*)) \
    X(521, getBSS_BLACKLIST, (bss_blacklist*)) \
    X(522, getTXRX_CHAIN_INFO, (apple80211_txrx_chain_info*)) \
    X(523, getMIMO_STATUS, (apple80211_mimo_status*)) \
    X(524, getCUR_PMK, (apple80211_pmk*)) \
    X(525, getDYNSAR_DETAIL, (apple80211_dynsar_detail*)) \
    X(526, getCOUNTRY_CHANNELS_INFO, (apple80211_channels_info*)) \
    X(527, getLQM_SUMMARY, (apple80211_lqm_summary*)) \
    X(528, getSLOW_WIFI_FEATURE_ENABLED, (apple80211_slow_wifi_feature_enabled*)) \
    X(529, getTIMESYNC_INFO, (apple80211_timesync_info*)) \
    X(530, getWCL_FW_HOT_CHANNELS, (apple80211_fw_hot_channels*)) \
    X(531, getWCL_BSS_INFO, (apple80211_beacon_msg*)) \
    X(532, getWCL_TRAFFIC_COUNTERS, (apple80211_wcl_traffic_counters*)) \
    X(533, getWCL_GET_TX_BLANKING_STATUS, (unsigned int*)) \
    X(534, getHE_COUNTERS, (apple80211_he_counters_ctl*)) \
    X(535, getWCL_CHANNELS_INFO, (apple80211ChannelInfo*)) \
    X(536, getRSN_XE, (apple80211_rsn_xe_data*)) \
    X(537, getSIB_COEX_STATUS, (apple80211_sib_coex_status*)) \
    X(538, getWCL_EXTENDED_BSS_INFO, (apple80211_extended_bss_info*)) \
    X(539, getWCL_LOW_LATENCY_INFO_STATS, (apple80211_wcl_low_latency_stats*)) \
    X(540, getWCL_BGSCAN_CACHE_RESULT, (apple80211_bgscan_cached_network_data_list*)) \
    X(541, getWCL_WNM_OFFLOAD, (apple80211_wcl_wnm_offload_t*)) \
    X(542, getWIFI_NOISE_PER_ANT, (apple80211_noise_per_ant_t*)) \
    X(543, getFW_CLOCK_INFO, (apple80211_fw_clock_info*)) \
    X(544, getTIMESYNC_STATS, (apple80211_timesync_stats*)) \
    X(545, getSYSTEM_SLEEP_CONFIG, (apple80211_system_sleep_config*)) \
    X(546, getSMARTCCA_OPMODE, (apple80211_smartcca_opmode*)) \
    X(547, getLQM_STATISTICS, (apple80211_lqm_statistics*)) \
    X(548, getHE_CAPABILITY, (apple80211_he_capability*)) \
    X(549, getDEVICE_ORIENTATION, (apple80211_device_orientation*)) \
    X(550, getACCESSORY_STATE, (apple80211_device_accessory_info*)) \
    X(551, getP2P_DEVICE_CAPABILITY, (apple80211_p2p_device_capability*)) \
    X(552, getPOWERTABLE_VERSION, (apple80211_powertable_version_data*)) \
    X(553, getMCS_HE, (apple80211_mcs_he_data*)) \
    X(554, getMCS_BE, (apple80211_mcs_be_data*)) \
    X(555, getROAM_SLEEP_HISTORY, (apple80211_roam_sleep_history*)) \
    X(556, setCIPHER_KEY, (apple80211_key*)) \
    X(557, setCHANNEL, (apple80211_channel_data*)) \
    X(558, setPOWERSAVE, (apple80211_powersave_data*)) \
    X(559, setTXPOWER, (apple80211_txpower_data*)) \
    X(560, setRATE, (apple80211_rate_data*)) \
    X(561, setIBSS_MODE, (apple80211_network_data*)) \
    X(562, setAP_MODE, (apple80211_apmode_data*)) \
    X(563, setIE, (apple80211_ie_data*)) \
    X(564, setWOW_TEST, (apple80211_wow_test_data*)) \
    X(565, setCLEAR_PMKSA_CACHE, (void*)) \
    X(566, setVIRTUAL_IF_CREATE, (apple80211_virt_if_create_data*)) \
    X(567, setHT_CAPABILITY, (apple80211_ht_capability*)) \
    X(568, setOFFLOAD_ARP, (apple80211_offload_arp_data*)) \
    X(569, setOFFLOAD_NDP, (apple80211_offload_ndp_data*)) \
    X(570, setGAS_REQ, (apple80211_gas_query_t*)) \
    X(571, setVHT_CAPABILITY, (apple80211_vht_capability*)) \
    X(572, setROAM_PROFILE, (apple80211_roam_profile_all_bands*)) \
    X(573, setDBG_GUARD_TIME_PARAMS, (apple80211_dbg_guard_time_params*)) \
    X(574, setLEAKY_AP_STATS_MODE, (apple80211_leaky_ap_setting*)) \
    X(575, setPRIVATE_MAC, (apple80211_private_mac_data*)) \
    X(576, setRESET_CHIP, (apple80211_reset_command*)) \
    X(577, setCRASH, (apple80211_crash_command*)) \
    X(578, setRANGING_ENABLE, (apple80211_ranging_enable_request_t*)) \
    X(579, setRANGING_START, (apple80211_ranging_start_request_t*)) \
    X(580, setRANGING_AUTHENTICATE, (apple80211_ranging_authenticate_request_t*)) \
    X(581, setTKO_PARAMS, (apple80211_tko_params*)) \
    X(582, setBTCOEX_PROFILE, (apple80211_btcoex_profile*)) \
    X(583, setBTCOEX_PROFILE_ACTIVE, (apple80211_btcoex_profile_active_data*)) \
    X(584, setTHERMAL_INDEX, (apple80211_thermal_index_t*)) \
    X(585, setBTCOEX_2G_CHAIN_DISABLE, (apple80211_btcoex_2g_chain_disable*)) \
    X(586, setPOWER_BUDGET, (apple80211_power_budget_t*)) \
    X(587, setOFFLOAD_TCPKA_ENABLE, (apple80211_offload_tcpka_enable_t*)) \
    X(588, setLQM_CONFIG, (apple80211_lqm_config_t*)) \
    X(589, setDYNAMIC_RSSI_WINDOW_CONFIG, (apple80211_dynamic_rssi_window_config*)) \
    X(590, setUSB_HOST_NOTIFICATION, (apple80211_usb_host_notification_data*)) \
    X(591, setHP2P_CTRL, (apple80211_hp2p_ctrl*)) \
    X(592, setBSS_BLACKLIST, (bss_blacklist*)) \
    X(593, setSET_PROPERTY, (apple80211_set_property_unserialized_data*)) \
    X(594, setROAM_CACHE_UPDATE, (apple80211_roam_cache_data*)) \
    X(595, setPM_MODE, (apple80211_pm_mode*)) \
    X(596, setREALTIME_QOS_MSCS, (apple80211_state_data*)) \
    X(597, setWCL_LEAVE_NETWORK, (apple80211_leave_network*)) \
    X(598, setWCL_REASSOC, (apple80211_reassoc*)) \
    X(599, setWCL_SET_ROAM_LOCK, (apple80211_set_roam_lock*)) \
    X(600, setWCL_LEGACY_ROAM_PROFILE_CONFIG, (apple80211_legacy_roam_profile_config*)) \
    X(601, setWCL_ROAM_PROFILE_CONFIG, (apple80211_roam_profile_config*)) \
    X(602, setWCL_ROAM_USER_CACHE, (apple80211_user_roam_cache*)) \
    X(603, setWCL_SCAN_ABORT, (void*)) \
    X(604, setWCL_REAL_TIME_MODE, (apple80211_wcl_real_time_mode*)) \
    X(605, setWCL_ARP_MODE, (apple80211_wcl_arp_mode*)) \
    X(606, setWCL_JOIN_ABORT, (apple80211_wcl_abort_join*)) \
    X(607, setWCL_TRIGGER_CC, (triggerCC*)) \
    X(608, setWCL_SCAN_REQ, (apple80211ScanRequest*)) \
    X(609, setWCL_ASSOCIATE, (apple80211AssocCandidates*)) \
    X(610, setWCL_QOS_PARAMS, (apple80211_wcl_qos_params*)) \
    X(611, setWCL_LINK_UP_DONE, (void*)) \
    X(612, setWCL_SET_SCAN_HOME_AWAY_TIME, (scanHomeAndAwayTime*)) \
    X(613, setVOICE_IND_STATE, (apple80211_voice_ind_state*)) \
    X(614, setRSN_XE, (apple80211_rsn_xe_data*)) \
    X(615, setMWS_ACCESSORY_POWER_LIMIT_WIFI_ENH, (apple80211_mws_accessory_power_limit*)) \
    X(616, setWCL_ULOFDMA_STATE, (apple80211_wcl_ulofdma_state*)) \
    X(617, setWCL_ACTION_FRAME, (apple80211_wcl_action_frame*)) \
    X(618, setGAS_ABORT, (void*)) \
    X(619, setOS_FEATURE_FLAGS, (apple80211_feature_flags*)) \
    X(620, setDHCP_RENEWAL_DATA, (apple80211_dhcp_renewal_data*)) \
    X(621, setBATTERY_POWERSAVE_CONFIG, (apple80211_battery_ps_config*)) \
    X(622, setMIMO_CONFIG, (apple80211_mimo_config*)) \
    X(623, setWCL_CONFIG_BG_MOTIONPROFILE, (apple80211_bg_motion_profile*)) \
    X(624, setWCL_CONFIG_BG_NETWORK, (apple80211_bg_network*)) \
    X(625, setWCL_CONFIG_BGSCAN, (apple80211_bg_scan*)) \
    X(626, setWCL_CONFIG_BG_PARAMS, (apple80211_bg_params*)) \
    X(627, setPOWER_PROFILE, (apple80211_power_profile*)) \
    X(628, setHEARTBEAT, (void*)) \
    X(629, setINTERFACE_SETTING, (apple80211_interface_setting*)) \
    X(630, setBYPASS_TX_POWER_CAP, (apple80211_bypass_tx_power_cap*)) \
    X(631, setFACETIME_WIFICALLING_PARAMS, (apple80211_facetime_wificalling_params*)) \
    X(632, setIPV4_PARAMS, (apple80211_ipv4_params*)) \
    X(633, setWCL_WNM_OPS, (apple80211_wcl_wnm_config_t*)) \
    X(634, setWCL_WNM_OFFLOAD, (apple80211_wcl_wnm_offload_t*)) \
    X(635, setWCL_LIMITED_AGGREGATION, (apple80211_limited_aggregation_config*)) \
    X(636, setWCL_BCN_MUTE_CONFIG, (apple80211_bcn_mute_config*)) \
    X(637, setEAP_FILTER_CONFIG, (apple80211_eap_filter_config*)) \
    X(638, setWOW_LOW_POWER_MODE, (apple80211_wow_low_power_mode*)) \
    X(639, setDUAL_POWER_MODE, (apple80211_dual_power_mode_params*)) \
    X(640, setWCL_UPDATE_FAST_LANE, (apple80211_fastlane*)) \
    X(641, setVIRTUAL_IF_STATE, (apple80211_virtual_if_state*)) \
    X(642, setWCL_ASSOCIATED_SLEEP, (apple80211_associated_sleep_config*)) \
    X(643, setCONGESTION_CTRL_IND, (apple80211_congestion_control_indication*)) \
    X(644, setSTAND_ALONE_MODE_STATE, (apple80211_standalone_state*)) \
    X(645, setIPV6_PARAMS, (apple80211_ipv6_params*)) \
    X(646, setINFRA_ENUMERATED, (apple80211_infra_enumerated*)) \
    X(647, setLMTPC_CONFIG, (apple80211_lmtpc_config*)) \
    X(648, setTRAFFIC_ENG_PARAMS, (apple80211_traffic_eng_params*)) \
    X(649, setLE_SCAN_PARAM, (apple80211_le_scan_params*)) \
    X(650, setTIMESYNC_GPIO, (apple80211_timesync_gpio*)) \
    X(651, setHOST_CLOCK_INFO, (apple80211_host_clock_info*)) \
    X(652, setFW_CLOCK_SOURCE, (apple80211_fw_clock_source*)) \
    X(653, setTIMESYNC_TX_POLICY, (apple80211_timesync_tx_policy*)) \
    X(654, setTIMESYNC_RX_POLICY, (apple80211_timesync_rx_policy*)) \
    X(655, setTIMESTAMPING_EN, (apple80211_timestamping_en*)) \
    X(656, setWCL_SOI_CONFIG, (appl80211_sleep_on_inactivity_config*)) \
    X(657, setMWS_TIME_SHARING_WIFI_ENH, (apple80211_mws_time_sharing*)) \
    X(658, setMWS_WIFI_TYPE_7_BITMAP_WIFI_ENH, (apple80211_mws_wifi_channel_bitmap*)) \
    X(659, setMWS_COEX_BITMAP_WIFI_ENH, (apple80211_mws_wifi_channel_bitmap*)) \
    X(660, setMWS_DISABLE_OCL_BITMAP_WIFI_ENH, (apple80211_mws_wifi_channel_bitmap*)) \
    X(661, setMWS_RFEM_CONFIG_WIFI_ENH, (apple80211_mws_rfem_config*)) \
    X(662, setMWS_ASSOC_PROTECTION_BITMAP_WIFI_ENH, (apple80211_mws_wifi_channel_bitmap*)) \
    X(663, setMWS_SCAN_FREQ_WIFI_ENH, (apple80211_mws_scan_freq*)) \
    X(664, setMWS_SCAN_FREQ_MODE_WIFI_ENH, (apple80211_mws_scan_freq_mode*)) \
    X(665, setMWS_CONDITION_ID_BITMAP_WIFI_ENH, (apple80211_mws_condition_id_config*)) \
    X(666, setMWS_ANTENNA_SELECTION_WIFI_ENH, (apple80211_mws_antenna_selection*)) \
    X(667, setNDD_REQ, (apple80211_ndd_data*)) \
    X(668, setDBRG_ENTROPY, (apple80211_drbg_entropy*)) \
    X(669, setSDB_ENABLE, (apple80211_sdb_enable*)) \
    X(670, setBTCOEX_EXT_PROFILE, (apple80211_btcoex_ext_profile*)) \
    X(671, setDEVICE_ORIENTATION, (apple80211_device_orientation*)) \
    X(672, setACCESSORY_STATE, (apple80211_device_accessory_info*)) \
    X(673, setOS_ELIGIBILITY, (apple80211_os_eligibility*)) \
    X(674, setTX_MODE_CONFIG, (apple80211_tx_mode_config*)) \
    X(675, setELNA_POWER_GAIN, (apple80211_elna_power_gain*)) \
    X(676, setBW_CHANGE, (apple80211_bw_change*)) \
    X(677, setRC2_BT_COEX_PARAM, (apple80211_rc2_bt_coex_param*)) \

