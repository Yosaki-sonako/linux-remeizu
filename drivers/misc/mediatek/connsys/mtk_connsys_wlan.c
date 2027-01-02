// SPDX-License-Identifier: GPL-2.0
/*
 * MT6755 CONNSYS AHB HIF Wi-Fi driver (cfg80211 FullMAC)
 *
 * Implements the dedicated MT6755 CONNSYS Wi-Fi AHB HIF (0x180f0000,
 * GIC_SPI 238) used by Meizu M3 Note (M681):
 *   - WMT_FUNC_WIFI power-on & HIF driver-ownership handshake
 *   - MTKW 4-section WIFI_RAM_CODE_6755 encrypted download + MCR_HSTCR
 *   - Factory MAC & NIC capability queries (2.4 GHz + 5 GHz)
 *   - Active 2.4 GHz / 5 GHz cfg80211 scan
 *   - Infrastructure STA connect/disconnect (CH_PRIVILEGE, Auth, Assoc,
 *     STA_RECORD, BSS_INFO, PM_BSS_CONNECTED), WPA/WPA2-PSK PTK/GTK hardware
 *     key installation (CCMP/TKIP/WEP), and 802.3 TX/RX data path
 */

#include <linux/crc32.h>
#include <linux/delay.h>
#include <linux/etherdevice.h>
#include <linux/firmware.h>
#include <linux/ieee80211.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/of_irq.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>
#include <net/cfg80211.h>

#include "connsys.h"

#define CONNSYS_WLAN_NAME		"wlan%d"
#define CONNSYS_WLAN_FW_NAME		"WIFI_RAM_CODE_6755"
#define CONNSYS_WLAN_TX_TIMEOUT		(HZ * 2)

/* MT6755 CONNSYS AHB HIF register offsets (0x180f0000, size 0x5c) */
#define MCR_WCIR			0x0000
#define MCR_WHLPCR			0x0004
#define MCR_WHCR			0x000c
#define MCR_WHISR			0x0010
#define MCR_WHIER			0x0014
#define MCR_WASR			0x0018
#define MCR_WTSR0			0x0020
#define MCR_WTSR1			0x0024
#define MCR_WTDR0			0x0028
#define MCR_WTDR1			0x002c
#define MCR_WRDR0			0x0030
#define MCR_WRDR1			0x0034
#define MCR_WRPLR			0x0050
#define MCR_HSTCR			0x0058

#define HSTCR_AFF_BURST_LEN_SHIFT	24
#define HSTCR_TRANS_TARGET_SHIFT	20
#define HSTCR_HSIF_TRANS_CNT_MASK	0x000ffffc
#define HIF_BURST_4DW			1
#define HIF_TARGET_TXD0			0
#define HIF_TARGET_TXD1			1
#define HIF_TARGET_RXD0			2
#define HIF_TARGET_RXD1			3

#define WCIR_WLAN_READY			BIT(21)
#define WCIR_POR_INDICATOR		BIT(20)
#define WCIR_CHIP_ID_MASK		0xffff

#define WHLPCR_FW_OWN_REQ_CLR		BIT(9)
#define WHLPCR_FW_OWN_REQ_SET		BIT(8)
#define WHLPCR_IS_DRIVER_OWN		BIT(8)
#define WHLPCR_INT_EN_CLR		BIT(1)
#define WHLPCR_INT_EN_SET		BIT(0)

#define WHCR_RX_ENHANCE_MODE_EN		BIT(16)
#define WHCR_W_INT_CLR_CTRL		BIT(1)

#define WHISR_TX_DONE_INT		BIT(0)
#define WHISR_RX0_DONE_INT		BIT(1)
#define WHISR_RX1_DONE_INT		BIT(2)
#define WHISR_ABNORMAL_INT		BIT(3)
#define WHISR_FW_OWN_BACK_INT		BIT(4)

/* Firmware download INIT commands/events */
#define INIT_CMD_ID_DOWNLOAD_BUF	0x01
#define INIT_CMD_ID_WIFI_START		0x02
#define INIT_EVENT_ID_CMD_RESULT	0x01
#define DOWNLOAD_BUF_ENCRYPTION_MODE	BIT(0)
#define DOWNLOAD_BUF_ACK_OPTION		BIT(31)
#define FW_CHUNK_MAX			2048

/* Runtime HIF TX/RX packet types */
#define HIF_TX_PKT_TYPE_DATA		0
#define HIF_TX_PKT_TYPE_CMD		1
#define HIF_TX_PKT_TYPE_MGMT		3

#define HIF_RX_PKT_TYPE_DATA		0
#define HIF_RX_PKT_TYPE_EVENT		1
#define HIF_RX_PKT_TYPE_MGMT		3

#define HIF_TX_TC0			0
#define HIF_TX_TC1			1
#define HIF_TX_TC4			4

#define HIF_TX_HDR_FLAG_1X_FRAME	BIT(6)
#define HIF_TX_HDR_FLAG_802_11_FORMAT	BIT(7)
#define HIF_TX_HDR_NEED_ACK		BIT(0)
#define HIF_TX_HDR_BASIC_RATE		BIT(2)
#define HIF_TX_HDR_NEED_TX_DONE_STATUS	BIT(3)

/* Runtime WLAN command IDs (MT6755 conn_soc gen2) */
#define CMD_ID_POWER_SAVE_MODE		0x06
#define CMD_ID_ADD_REMOVE_KEY		0x08
#define CMD_ID_SET_RX_FILTER		0x0b
#define CMD_ID_SET_DOMAIN_INFO		0x13
#define CMD_ID_BSS_ACTIVATE_CTRL	0x15
#define CMD_ID_SET_BSS_INFO		0x16
#define CMD_ID_UPDATE_STA_RECORD	0x17
#define CMD_ID_REMOVE_STA_RECORD	0x18
#define CMD_ID_INDICATE_PM_BSS_CONN	0x1a
#define CMD_ID_INDICATE_PM_BSS_ABORT	0x1b
#define CMD_ID_SCAN_REQ			0x1e
#define CMD_ID_SCAN_CANCEL		0x1f
#define CMD_ID_CH_PRIVILEGE		0x20
#define CMD_ID_GET_NIC_CAPABILITY	0x80
#define CMD_ID_BASIC_CONFIG		0xc1

/* Runtime WLAN event IDs */
#define EVENT_ID_NIC_CAPABILITY		0x02
#define EVENT_ID_BASIC_CONFIG		0x09
#define EVENT_ID_SCAN_DONE		0x15
#define EVENT_ID_TX_DONE		0x17
#define EVENT_ID_CH_PRIVILEGE		0x18

/* Protocol constants verified against stock MT6755 conn_soc driver */
#define NET_TYPE_AIS			0
#define OP_MODE_INFRA			0
#define MEDIA_STATE_CONNECTED		0
#define MEDIA_STATE_DISCONNECTED	1

#define BAND_2G4			1
#define BAND_5G				2
#define CHNL_EXT_SCN			0
#define CH_ACTION_REQ			0
#define CH_ACTION_ABORT			1
#define CH_REQ_TYPE_JOIN		0

#define STA_TYPE_LEGACY_AP		0x41 /* BIT(0) | BIT(6) */
#define STA_STATE_1			0
#define STA_STATE_2			1
#define STA_STATE_3			2
#define AP_STA_REC_IDX			0

#define PHY_TYPE_SET_802_11BGN		0x0b
#define PHY_TYPE_SET_802_11AN		0x0c
#define RATE_SET_ALL_BG			0x3fcf
#define RATE_SET_BASIC_2G		0x000f
#define RATE_SET_ALL_A			0x3fc0
#define RATE_SET_BASIC_5G		0x0540

#define AUTH_MODE_OPEN			0
#define AUTH_MODE_WPA_PSK		4
#define AUTH_MODE_WPA2_PSK		7

#define ENC_STATUS_DISABLED		1
#define ENC_STATUS_TKIP			4
#define ENC_STATUS_CCMP			6

#define CIPHER_SUITE_NONE		0
#define CIPHER_SUITE_WEP40		1
#define CIPHER_SUITE_TKIP		2
#define CIPHER_SUITE_CCMP		4
#define CIPHER_SUITE_WEP104		5

#define SCAN_TYPE_ACTIVE		1
#define SCAN_CHANNEL_FULL		0
#define SCAN_CHANNEL_2G4		1
#define SCAN_SSID_WILDCARD		BIT(0)
#define SCAN_SSID_SPECIFIED		BIT(2)

#define WLAN_RX_BUF_MAX			4096
#define WLAN_MAX_IE_LEN			256

enum wlan_conn_state {
	WLAN_CONN_IDLE = 0,
	WLAN_CONN_CH_REQ,
	WLAN_CONN_AUTH,
	WLAN_CONN_ASSOC,
	WLAN_CONN_CONNECTED,
};

struct mtkw_section {
	__le32 offset;
	__le32 reserved;
	__le32 len;
	__le32 dest_addr;
} __packed;

struct mtkw_header {
	u8 magic[4];
	__le32 crc32;
	__le32 nsec;
	__le32 flags;
} __packed;

struct init_hif_tx_hdr {
	__le16 tx_byte_count;
	u8 ether_type_offset;
	u8 cs_flags;
	u8 cid;
	u8 seq_num;
	__le16 reserved;
} __packed;

struct init_cmd_download_buf {
	__le32 addr;
	__le32 len;
	__le32 crc32;
	__le32 data_mode;
} __packed;

struct init_cmd_wifi_start {
	__le32 override;
	__le32 addr;
} __packed;

struct init_hif_rx_evt {
	__le16 rx_byte_count;
	u8 eid;
	u8 seq_num;
	u8 status;
	u8 reserved[3];
} __packed;

struct wifi_cmd_hdr {
	__le16 tx_byte_count_up;
	u8 ether_type_offset;
	u8 res_pkttype_cs;
	u8 cid;
	u8 set_query;
	u8 seq_num;
	u8 reserved2;
} __packed;

struct hif_tx_hdr {
	__le16 tx_byte_count_up;
	u8 ether_type_offset;
	u8 res_pkttype_cs;
	u8 wlan_hdr_len;
	u8 pkt_fmt_flags;
	__le16 llh;
	__le16 seq_no;
	u8 sta_rec_idx;
	u8 fwd_session_rsv;
	u8 pkt_seq_no;
	u8 ack_bip_rate;
	u8 reserved[2];
} __packed;

struct wifi_event_hdr {
	__le16 pkt_len;
	__le16 pkt_type;
	u8 eid;
	u8 seq_num;
	u8 reserved2[2];
} __packed;

struct hif_rx_hdr {
	__le16 pkt_len;
	__le16 pkt_type;
	u8 hdr_len_offset;
	u8 flags_netidx;
	__le16 seq_tid;
	u8 sta_rec_idx;
	u8 rcpi;
	u8 hw_channel;
	u8 reserved;
} __packed;

struct cmd_basic_config {
	u8 mac_addr[ETH_ALEN];
	u8 native_80211;
	u8 reserved;
	__le16 rx_csum;
	__le16 tx_csum;
} __packed;

struct event_nic_capability {
	__le16 product_id;
	__le16 fw_version;
	__le16 driver_version;
	u8 hw_5g_disabled;
	u8 eeprom_used;
	u8 efuse_valid;
	u8 mac_addr_valid;
	u8 rf_version;
	u8 phy_version;
	u8 rf_cal_fail;
	u8 bb_cal_fail;
	u8 feature_set;
	u8 reserved;
	u8 date_code[16];
} __packed;

struct cmd_scan_channel {
	u8 band;
	u8 channel;
} __packed;

struct cmd_scan_req {
	u8 seq_num;
	u8 network_type;
	u8 scan_type;
	u8 ssid_type;
	u8 ssid_len;
	u8 reserved;
	__le16 min_dwell_time;
	u8 ssid[IEEE80211_MAX_SSID_LEN];
	__le16 dwell_time;
	u8 channel_type;
	u8 channel_list_num;
	struct cmd_scan_channel channels[32];
	__le16 ie_len;
} __packed;

struct cmd_bss_activate_ctrl {
	u8 net_type_idx;
	u8 active;
	u8 reserved[2];
} __packed;

struct cmd_ps_profile {
	u8 net_type_idx;
	u8 ps_profile;
	u8 reserved[2];
} __packed;

struct cmd_subband_info {
	u8 reg_class;
	u8 band;
	u8 channel_span;
	u8 first_channel_num;
	u8 num_channels;
	u8 reserved[3];
} __packed;

struct cmd_set_domain_info {
	__le16 country_code;
	__le16 is_set_passive_scan;
	struct cmd_subband_info subband[6];
	u8 bw_2g4;
	u8 bw_5g;
	u8 reserved[2];
} __packed;

struct cmd_ch_privilege {
	u8 net_type_idx;
	u8 token_id;
	u8 action;
	u8 primary_ch;
	u8 rf_sco;
	u8 rf_band;
	u8 req_type;
	u8 reserved;
	__le32 max_interval;
	u8 bssid[ETH_ALEN];
	u8 reserved2[2];
} __packed;

struct event_ch_privilege {
	u8 net_type_idx;
	u8 token_id;
	u8 status;
	u8 primary_ch;
	u8 rf_sco;
	u8 rf_band;
	u8 req_type;
	u8 reserved;
	__le32 grant_interval;
} __packed;

struct cmd_set_bss_rlm_param {
	u8 net_type_idx;
	u8 rf_band;
	u8 primary_ch;
	u8 rf_sco;
	u8 erp_protect_mode;
	u8 ht_protect_mode;
	u8 gf_op_mode;
	u8 tx_rifs_mode;
	__le16 ht_op_info3;
	__le16 ht_op_info2;
	u8 ht_op_info1;
	u8 use_short_preamble;
	u8 use_short_slot_time;
	u8 check_id; /* fixed 0x72 */
} __packed;

struct cmd_set_bss_info {
	u8 net_type_idx;
	u8 conn_state;
	u8 cur_op_mode;
	u8 ssid_len;
	u8 ssid[IEEE80211_MAX_SSID_LEN];
	u8 bssid[ETH_ALEN];
	u8 is_qbss;
	u8 reserved1;
	__le16 op_rate_set;
	__le16 bss_basic_rate_set;
	u8 sta_rec_idx_ap;
	u8 reserved2;
	u8 reserved3;
	u8 non_ht_basic_phy_type;
	u8 auth_mode;
	u8 enc_status;
	u8 phy_type_set;
	u8 own_mac[ETH_ALEN];
	u8 wapi_mode;
	u8 is_ap_mode;
	u8 hidden_ssid_mode;
	struct cmd_set_bss_rlm_param rlm;
} __packed;

struct cmd_update_sta_record {
	u8 index;
	u8 sta_type;
	u8 mac_addr[ETH_ALEN];
	__le16 assoc_id;
	__le16 listen_interval;
	u8 net_type_idx;
	u8 desired_phy_type_set;
	__le16 desired_non_ht_rate_set;
	__le16 bss_basic_rate_set;
	u8 is_qos;
	u8 is_uapsd;
	u8 sta_state;
	u8 mcs_set;
	u8 sup_mcs32;
	u8 ampdu_param;
	__le16 ht_cap_info;
	__le16 ht_ext_cap;
	__le32 tx_bf_cap;
	u8 asel_cap;
	u8 rcpi;
	u8 need_resp;
	u8 uapsd_ac;
	u8 uapsd_sp;
	u8 reserved[3];
} __packed;

struct cmd_remove_sta_record {
	u8 index;
	u8 reserved;
	u8 mac_addr[ETH_ALEN];
} __packed;

struct cmd_pm_bss_connected {
	u8 net_type_idx;
	u8 dtim_period;
	__le16 assoc_id;
	__le16 beacon_interval;
	__le16 atim_window;
	u8 is_uapsd;
	u8 bmp_delivery_ac;
	u8 bmp_trigger_ac;
	u8 reserved;
} __packed;

struct cmd_pm_bss_abort {
	u8 net_type_idx;
	u8 reserved[3];
} __packed;

struct cmd_802_11_key {
	u8 add_remove;
	u8 tx_key;
	u8 key_type;
	u8 is_authenticator;
	u8 peer_addr[ETH_ALEN];
	u8 net_type;
	u8 alg_id;
	u8 key_id;
	u8 key_len;
	u8 reserved[2];
	u8 key_material[32];
	u8 key_rsc[16];
} __packed;

struct wlan_connect_req {
	u8 bssid[ETH_ALEN];
	bool has_bssid;
	u8 ssid[IEEE80211_MAX_SSID_LEN];
	u8 ssid_len;
	struct ieee80211_channel *chan;
	u8 auth_mode;
	u8 enc_status;
	u8 ie[WLAN_MAX_IE_LEN];
	size_t ie_len;
	u16 capability;
	u16 beacon_int;
	bool is_qos;
	bool is_ht;
};

struct connsys_wlan {
	struct connsys_dev *cd;
	struct wiphy *wiphy;
	struct net_device *ndev;
	struct net_device *ap;

	void __iomem *hif_base;
	int hif_irq;
	bool irq_requested;

	struct mutex lock;	/* state / cfg80211 serialization */
	struct mutex hif_lock;	/* low-level AHB HIF PIO serialization */
	bool fw_ready;
	bool has_5g;
	u8 seq;
	u8 scan_seq;
	u8 ch_token;
	u8 tx_seq;
	u16 mgmt_seq;
	unsigned int dbg;

	/* TX credit tracking (replenished from MCR_WTSR0/1) */
	u8 tc_free[6];
	struct sk_buff_head tx_queue;
	struct work_struct rx_work;
	struct work_struct tx_work;
	struct work_struct connect_work;
	struct work_struct disconnect_work;
	struct delayed_work scan_timeout_work;

	struct cfg80211_scan_request *scan_req;
	unsigned int scan_bsses;

	/* STA connection state */
	enum wlan_conn_state conn_state;
	struct wlan_connect_req conn_req;
	u8 conn_bssid[ETH_ALEN];
	u8 conn_ssid[IEEE80211_MAX_SSID_LEN];
	u8 conn_ssid_len;
	u8 conn_ch;
	u8 conn_band;
	u16 conn_aid;
	u8 conn_rcpi;
	u16 disconnect_reason;

	struct completion ch_grant_done;
	struct completion auth_done;
	struct completion assoc_done;
	u16 auth_status;
	u16 assoc_status;
	u8 assoc_resp_ie[512];
	size_t assoc_resp_ie_len;

	/* Synchronous command/event wait during runtime */
	struct completion evt_done;
	u8 wait_eid;
	u8 evt_buf[512];
	size_t evt_len;
};

static struct connsys_wlan wlan;

static const u32 connsys_wlan_ciphers[] = {
	WLAN_CIPHER_SUITE_WEP40,
	WLAN_CIPHER_SUITE_WEP104,
	WLAN_CIPHER_SUITE_TKIP,
	WLAN_CIPHER_SUITE_CCMP,
};

/* ------------------------------------------------------------------ */
/* Band descriptions (2.4 GHz + 5 GHz)                                */
/* ------------------------------------------------------------------ */

#define CHAN2G(_ch, _freq) { \
	.band = NL80211_BAND_2GHZ, \
	.center_freq = (_freq), \
	.hw_value = (_ch), \
	.max_power = 20, \
}

#define CHAN5G(_ch, _freq) { \
	.band = NL80211_BAND_5GHZ, \
	.center_freq = (_freq), \
	.hw_value = (_ch), \
	.max_power = 20, \
}

static struct ieee80211_channel connsys_wlan_chans_2g[] = {
	CHAN2G(1, 2412), CHAN2G(2, 2417), CHAN2G(3, 2422), CHAN2G(4, 2427),
	CHAN2G(5, 2432), CHAN2G(6, 2437), CHAN2G(7, 2442), CHAN2G(8, 2447),
	CHAN2G(9, 2452), CHAN2G(10, 2457), CHAN2G(11, 2462),
	CHAN2G(12, 2467), CHAN2G(13, 2472),
};

static struct ieee80211_channel connsys_wlan_chans_5g[] = {
	CHAN5G(36, 5180), CHAN5G(40, 5200), CHAN5G(44, 5220), CHAN5G(48, 5240),
	CHAN5G(52, 5260), CHAN5G(56, 5280), CHAN5G(60, 5300), CHAN5G(64, 5320),
	CHAN5G(100, 5500), CHAN5G(104, 5520), CHAN5G(108, 5540), CHAN5G(112, 5560),
	CHAN5G(116, 5580), CHAN5G(120, 5600), CHAN5G(124, 5620), CHAN5G(128, 5640),
	CHAN5G(132, 5660), CHAN5G(136, 5680), CHAN5G(140, 5700),
	CHAN5G(149, 5745), CHAN5G(153, 5765), CHAN5G(157, 5785),
	CHAN5G(161, 5805), CHAN5G(165, 5825),
};

static struct ieee80211_rate connsys_wlan_rates_2g[] = {
	{ .bitrate = 10,  .hw_value = 0x00 },
	{ .bitrate = 20,  .hw_value = 0x01, .flags = IEEE80211_RATE_SHORT_PREAMBLE },
	{ .bitrate = 55,  .hw_value = 0x02, .flags = IEEE80211_RATE_SHORT_PREAMBLE },
	{ .bitrate = 110, .hw_value = 0x03, .flags = IEEE80211_RATE_SHORT_PREAMBLE },
	{ .bitrate = 60,  .hw_value = 0x04 },
	{ .bitrate = 90,  .hw_value = 0x05 },
	{ .bitrate = 120, .hw_value = 0x06 },
	{ .bitrate = 180, .hw_value = 0x07 },
	{ .bitrate = 240, .hw_value = 0x08 },
	{ .bitrate = 360, .hw_value = 0x09 },
	{ .bitrate = 480, .hw_value = 0x0a },
	{ .bitrate = 540, .hw_value = 0x0b },
};

static struct ieee80211_rate connsys_wlan_rates_5g[] = {
	{ .bitrate = 60,  .hw_value = 0x04 },
	{ .bitrate = 90,  .hw_value = 0x05 },
	{ .bitrate = 120, .hw_value = 0x06 },
	{ .bitrate = 180, .hw_value = 0x07 },
	{ .bitrate = 240, .hw_value = 0x08 },
	{ .bitrate = 360, .hw_value = 0x09 },
	{ .bitrate = 480, .hw_value = 0x0a },
	{ .bitrate = 540, .hw_value = 0x0b },
};

static struct ieee80211_supported_band connsys_wlan_band_2ghz = {
	.band		= NL80211_BAND_2GHZ,
	.channels	= connsys_wlan_chans_2g,
	.n_channels	= ARRAY_SIZE(connsys_wlan_chans_2g),
	.bitrates	= connsys_wlan_rates_2g,
	.n_bitrates	= ARRAY_SIZE(connsys_wlan_rates_2g),
	.ht_cap = {
		.ht_supported = true,
		.cap = IEEE80211_HT_CAP_SGI_20 |
		       (1 << IEEE80211_HT_CAP_RX_STBC_SHIFT) |
		       IEEE80211_HT_CAP_SM_PS,
		.ampdu_factor = IEEE80211_HT_MAX_AMPDU_64K,
		.ampdu_density = IEEE80211_HT_MPDU_DENSITY_4,
		.mcs = { .rx_mask = { 0xff } },
	},
};

static struct ieee80211_supported_band connsys_wlan_band_5ghz = {
	.band		= NL80211_BAND_5GHZ,
	.channels	= connsys_wlan_chans_5g,
	.n_channels	= ARRAY_SIZE(connsys_wlan_chans_5g),
	.bitrates	= connsys_wlan_rates_5g,
	.n_bitrates	= ARRAY_SIZE(connsys_wlan_rates_5g),
	.ht_cap = {
		.ht_supported = true,
		.cap = IEEE80211_HT_CAP_SGI_20 |
		       (1 << IEEE80211_HT_CAP_RX_STBC_SHIFT) |
		       IEEE80211_HT_CAP_SM_PS,
		.ampdu_factor = IEEE80211_HT_MAX_AMPDU_64K,
		.ampdu_density = IEEE80211_HT_MPDU_DENSITY_4,
		.mcs = { .rx_mask = { 0xff } },
	},
};

/* ------------------------------------------------------------------ */
/* Low-level AHB HIF PIO accessors (caller holds hif_lock when live)  */
/* ------------------------------------------------------------------ */

static inline u32 hif_rd(struct connsys_wlan *w, u32 off)
{
	return readl(w->hif_base + off);
}

static inline void hif_wr(struct connsys_wlan *w, u32 off, u32 val)
{
	writel(val, w->hif_base + off);
}

static void hif_conf_transfer(struct connsys_wlan *w, u32 target, size_t len)
{
	u32 cnt = ALIGN(len, 4) & HSTCR_HSIF_TRANS_CNT_MASK;
	u32 hstcr;

	/*
	 * MT6755 AHB HIF silicon erratum (20130315): perform a dummy read of
	 * a non-func0 register between block transfers and program MCR_HSTCR
	 * with target port + aligned byte count before every PIO transfer.
	 */
	(void)hif_rd(w, MCR_WHIER);
	(void)hif_rd(w, MCR_HSTCR);
	hstcr = (HIF_BURST_4DW << HSTCR_AFF_BURST_LEN_SHIFT) |
		(target << HSTCR_TRANS_TARGET_SHIFT) | cnt;
	hif_wr(w, MCR_HSTCR, hstcr);
}

static void hif_port_write_locked(struct connsys_wlan *w, u32 port_off,
				  const void *buf, size_t len)
{
	const u8 *p = buf;
	size_t words = ALIGN(len, 4) / 4;
	size_t i;

	hif_conf_transfer(w, port_off == MCR_WTDR1 ?
			  HIF_TARGET_TXD1 : HIF_TARGET_TXD0, len);

	for (i = 0; i < words; i++) {
		u32 v = 0;
		size_t rem = len - i * 4;

		if (rem >= 4)
			v = get_unaligned_le32(p + i * 4);
		else
			memcpy(&v, p + i * 4, rem);
		hif_wr(w, port_off, v);
	}
}

static void hif_port_read_locked(struct connsys_wlan *w, u32 port_off,
				 void *buf, size_t len)
{
	u8 *p = buf;
	size_t words = ALIGN(len, 4) / 4;
	size_t i;

	hif_conf_transfer(w, port_off == MCR_WRDR1 ?
			  HIF_TARGET_RXD1 : HIF_TARGET_RXD0, len);

	for (i = 0; i < words; i++) {
		u32 v = hif_rd(w, port_off);
		size_t rem = len - i * 4;

		if (rem >= 4)
			put_unaligned_le32(v, p + i * 4);
		else
			memcpy(p + i * 4, &v, rem);
	}
}

static void hif_replenish_tc_locked(struct connsys_wlan *w)
{
	static const u8 tc_max[6] = { 6, 12, 6, 6, 4, 4 };
	u32 wtsr0 = hif_rd(w, MCR_WTSR0);
	u32 wtsr1 = hif_rd(w, MCR_WTSR1);
	u8 rel[6];
	int i;

	rel[0] = wtsr0 & 0xff;
	rel[1] = (wtsr0 >> 8) & 0xff;
	rel[2] = (wtsr0 >> 16) & 0xff;
	rel[3] = (wtsr0 >> 24) & 0xff;
	rel[4] = wtsr1 & 0xff;
	rel[5] = (wtsr1 >> 8) & 0xff;

	for (i = 0; i < 6; i++) {
		u16 sum = w->tc_free[i] + rel[i];

		w->tc_free[i] = min_t(u16, sum, tc_max[i]);
	}
}

static int hif_acquire_tc_locked(struct connsys_wlan *w, u8 tc)
{
	int tries;

	for (tries = 0; tries < 50; tries++) {
		hif_replenish_tc_locked(w);
		if (w->tc_free[tc] > 0) {
			w->tc_free[tc]--;
			return 0;
		}
		usleep_range(500, 1000);
	}
	return -EBUSY;
}

static int hif_claim_driver_own(struct connsys_wlan *w)
{
	unsigned long deadline = jiffies + msecs_to_jiffies(500);
	u32 val;

	val = hif_rd(w, MCR_WHLPCR);
	if (val & WHLPCR_IS_DRIVER_OWN)
		return 0;

	hif_wr(w, MCR_WHLPCR, WHLPCR_FW_OWN_REQ_CLR);
	while (time_before(jiffies, deadline)) {
		if (hif_rd(w, MCR_WHLPCR) & WHLPCR_IS_DRIVER_OWN)
			return 0;
		usleep_range(500, 1000);
	}

	dev_err(w->cd->dev, "WLAN HIF driver-own timeout (WHLPCR=0x%08x)\n",
		hif_rd(w, MCR_WHLPCR));
	return -ETIMEDOUT;
}

static int hif_poll_rx_port_locked(struct connsys_wlan *w, unsigned int port,
				   u8 *buf, size_t max_len, size_t *out_len,
				   unsigned int timeout_ms)
{
	unsigned long deadline = jiffies + msecs_to_jiffies(timeout_ms);
	u32 port_off = port ? MCR_WRDR1 : MCR_WRDR0;

	while (time_before(jiffies, deadline)) {
		u32 wrplr = hif_rd(w, MCR_WRPLR);
		u16 pkt_len = port ? (wrplr >> 16) : (wrplr & 0xffff);

		if (pkt_len) {
			if (pkt_len > max_len) {
				size_t words = ALIGN(pkt_len, 4) / 4;

				hif_conf_transfer(w, port ? HIF_TARGET_RXD1 :
						  HIF_TARGET_RXD0, pkt_len);
				while (words--)
					(void)hif_rd(w, port_off);
				return -EMSGSIZE;
			}
			hif_port_read_locked(w, port_off, buf, pkt_len);
			*out_len = pkt_len;
			return 0;
		}
		usleep_range(100, 300);
	}

	return -ETIMEDOUT;
}

/* ------------------------------------------------------------------ */
/* Firmware download (MTKW 4-section WIFI_RAM_CODE_6755)              */
/* ------------------------------------------------------------------ */

static int wlan_send_init_cmd(struct connsys_wlan *w, u8 cid,
			      const void *payload, size_t payload_len,
			      bool wait_ack)
{
	size_t raw_len = sizeof(struct init_hif_tx_hdr) + payload_len;
	size_t tx_len = ALIGN(raw_len, 4);
	struct init_hif_tx_hdr *hdr;
	u8 *txbuf, rxbuf[64];
	size_t rxlen = 0;
	u8 seq = ++w->seq;
	int ret = 0;

	txbuf = kzalloc(tx_len, GFP_KERNEL);
	if (!txbuf)
		return -ENOMEM;

	hdr = (struct init_hif_tx_hdr *)txbuf;
	hdr->tx_byte_count = cpu_to_le16(tx_len);
	hdr->cid = cid;
	hdr->seq_num = seq;
	if (payload_len)
		memcpy(txbuf + sizeof(*hdr), payload, payload_len);

	hif_port_write_locked(w, MCR_WTDR0, txbuf, tx_len);
	kfree(txbuf);

	if (!wait_ack)
		return 0;

	ret = hif_poll_rx_port_locked(w, 0, rxbuf, sizeof(rxbuf), &rxlen, 1000);
	if (ret) {
		dev_err(w->cd->dev, "WLAN init cmd 0x%02x seq %u ACK timeout\n",
			cid, seq);
		return ret;
	}

	if (rxlen < sizeof(struct init_hif_rx_evt)) {
		dev_err(w->cd->dev, "WLAN init short evt (%zu B)\n", rxlen);
		return -EPROTO;
	}

	{
		struct init_hif_rx_evt *evt = (struct init_hif_rx_evt *)rxbuf;

		if (evt->eid != INIT_EVENT_ID_CMD_RESULT || evt->status != 0) {
			dev_err(w->cd->dev,
				"WLAN init cmd 0x%02x failed (eid=%u seq=%u status=%u)\n",
				cid, evt->eid, evt->seq_num, evt->status);
			return -EIO;
		}
	}

	return 0;
}

static int wlan_download_firmware(struct connsys_wlan *w)
{
	const struct firmware *fw;
	const struct mtkw_header *hdr;
	const struct mtkw_section *secs;
	u32 nsec, i, start_addr = 0;
	u8 *cmd_buf;
	unsigned long deadline;
	int ret;

	ret = request_firmware(&fw, CONNSYS_WLAN_FW_NAME, w->cd->dev);
	if (ret) {
		dev_err(w->cd->dev, "Cannot load %s: %d\n",
			CONNSYS_WLAN_FW_NAME, ret);
		return ret;
	}

	if (fw->size < sizeof(*hdr) + sizeof(*secs)) {
		ret = -EINVAL;
		goto out_fw;
	}

	hdr = (const struct mtkw_header *)fw->data;
	if (memcmp(hdr->magic, "MTKW", 4)) {
		dev_err(w->cd->dev, "%s: bad magic %4ph\n",
			CONNSYS_WLAN_FW_NAME, hdr->magic);
		ret = -EINVAL;
		goto out_fw;
	}

	nsec = le32_to_cpu(hdr->nsec);
	if (!nsec || nsec > 8 ||
	    fw->size < sizeof(*hdr) + nsec * sizeof(*secs)) {
		ret = -EINVAL;
		goto out_fw;
	}

	secs = (const struct mtkw_section *)(fw->data + sizeof(*hdr));
	start_addr = le32_to_cpu(secs[0].dest_addr);

	cmd_buf = kmalloc(sizeof(struct init_cmd_download_buf) + FW_CHUNK_MAX,
			  GFP_KERNEL);
	if (!cmd_buf) {
		ret = -ENOMEM;
		goto out_fw;
	}

	dev_info(w->cd->dev,
		 "WLAN downloading %s (%zu B, %u sections, entry 0x%08x)\n",
		 CONNSYS_WLAN_FW_NAME, fw->size, nsec, start_addr);

	for (i = 0; i < nsec; i++) {
		u32 off = le32_to_cpu(secs[i].offset);
		u32 len = le32_to_cpu(secs[i].len);
		u32 dest = le32_to_cpu(secs[i].dest_addr);
		u32 pos;

		if (off + len > fw->size) {
			dev_err(w->cd->dev, "WLAN section %u out of bounds\n", i);
			ret = -EINVAL;
			goto out_buf;
		}

		for (pos = 0; pos < len; pos += FW_CHUNK_MAX) {
			u32 chunk = min_t(u32, FW_CHUNK_MAX, len - pos);
			const u8 *src = fw->data + off + pos;
			struct init_cmd_download_buf *dl =
				(struct init_cmd_download_buf *)cmd_buf;

			dl->addr = cpu_to_le32(dest + pos);
			dl->len = cpu_to_le32(chunk);
			dl->crc32 = cpu_to_le32(~crc32_le(~0U, src, chunk));
			dl->data_mode = cpu_to_le32(DOWNLOAD_BUF_ACK_OPTION |
						    DOWNLOAD_BUF_ENCRYPTION_MODE);
			memcpy(cmd_buf + sizeof(*dl), src, chunk);

			ret = wlan_send_init_cmd(w, INIT_CMD_ID_DOWNLOAD_BUF,
						 cmd_buf, sizeof(*dl) + chunk,
						 true);
			if (ret) {
				dev_err(w->cd->dev,
					"WLAN section %u offset 0x%x failed: %d\n",
					i, pos, ret);
				goto out_buf;
			}
			(void)hif_rd(w, MCR_WTSR0);
		}
	}

	{
		struct init_cmd_wifi_start start = {
			.override = cpu_to_le32(1),
			.addr = cpu_to_le32(start_addr),
		};

		ret = wlan_send_init_cmd(w, INIT_CMD_ID_WIFI_START,
					 &start, sizeof(start), false);
		if (ret)
			goto out_buf;
	}

	deadline = jiffies + msecs_to_jiffies(2000);
	ret = -ETIMEDOUT;
	while (time_before(jiffies, deadline)) {
		if (hif_rd(w, MCR_WCIR) & WCIR_WLAN_READY) {
			ret = 0;
			break;
		}
		msleep(10);
	}

	if (ret)
		dev_err(w->cd->dev,
			"WLAN firmware ready timeout (WCIR=0x%08x)\n",
			hif_rd(w, MCR_WCIR));
	else
		dev_info(w->cd->dev,
			 "WLAN firmware READY (WCIR=0x%08x)\n",
			 hif_rd(w, MCR_WCIR));

out_buf:
	kfree(cmd_buf);
out_fw:
	release_firmware(fw);
	return ret;
}

/* ------------------------------------------------------------------ */
/* Runtime WLAN command, management TX, and 802.3 data TX             */
/* ------------------------------------------------------------------ */

static int wlan_send_cmd(struct connsys_wlan *w, u8 cid, u8 set_query,
			 const void *payload, size_t payload_len)
{
	size_t raw_len = sizeof(struct wifi_cmd_hdr) + payload_len;
	size_t tx_len = ALIGN(raw_len, 4);
	struct wifi_cmd_hdr *hdr;
	u8 *txbuf;
	int ret;

	txbuf = kzalloc(tx_len, GFP_KERNEL);
	if (!txbuf)
		return -ENOMEM;

	hdr = (struct wifi_cmd_hdr *)txbuf;
	hdr->tx_byte_count_up = cpu_to_le16(tx_len & 0x0fff);
	hdr->ether_type_offset = 0;
	hdr->res_pkttype_cs = (HIF_TX_TC4 << 2) | (HIF_TX_PKT_TYPE_CMD << 6);
	hdr->cid = cid;
	hdr->set_query = set_query;
	hdr->seq_num = ++w->seq;
	if (payload_len)
		memcpy(txbuf + sizeof(*hdr), payload, payload_len);

	mutex_lock(&w->hif_lock);
	ret = hif_acquire_tc_locked(w, HIF_TX_TC4);
	if (!ret)
		hif_port_write_locked(w, MCR_WTDR1, txbuf, tx_len);
	mutex_unlock(&w->hif_lock);

	kfree(txbuf);
	return ret;
}

static int wlan_tx_mgmt(struct connsys_wlan *w, const void *frame,
			size_t frame_len)
{
	size_t raw_len = sizeof(struct hif_tx_hdr) + frame_len;
	size_t tx_len = ALIGN(raw_len, 4);
	struct hif_tx_hdr *hdr;
	u8 *txbuf;
	int ret;

	if (raw_len > 2048)
		return -EMSGSIZE;

	txbuf = kzalloc(tx_len, GFP_KERNEL);
	if (!txbuf)
		return -ENOMEM;

	hdr = (struct hif_tx_hdr *)txbuf;
	hdr->tx_byte_count_up = cpu_to_le16(raw_len & 0x0fff);
	hdr->ether_type_offset = (sizeof(*hdr) + 24) >> 1;
	hdr->res_pkttype_cs = (HIF_TX_TC4 << 2) | (HIF_TX_PKT_TYPE_MGMT << 6);
	hdr->wlan_hdr_len = 24;
	hdr->pkt_fmt_flags = (NET_TYPE_AIS << 4) | HIF_TX_HDR_FLAG_802_11_FORMAT;
	hdr->sta_rec_idx = AP_STA_REC_IDX;
	hdr->pkt_seq_no = ++w->tx_seq;
	hdr->ack_bip_rate = HIF_TX_HDR_NEED_ACK | HIF_TX_HDR_BASIC_RATE |
			    HIF_TX_HDR_NEED_TX_DONE_STATUS;
	memcpy(txbuf + sizeof(*hdr), frame, frame_len);

	mutex_lock(&w->hif_lock);
	ret = hif_acquire_tc_locked(w, HIF_TX_TC4);
	if (!ret)
		hif_port_write_locked(w, MCR_WTDR1, txbuf, tx_len);
	mutex_unlock(&w->hif_lock);

	kfree(txbuf);
	return ret;
}

static int wlan_tx_data_skb(struct connsys_wlan *w, struct sk_buff *skb)
{
	size_t raw_len = sizeof(struct hif_tx_hdr) + skb->len;
	size_t tx_len = ALIGN(raw_len, 4);
	bool is_1x = (skb->protocol == htons(ETH_P_PAE));
	u8 tc = is_1x ? HIF_TX_TC4 : HIF_TX_TC1;
	u32 port = is_1x ? MCR_WTDR1 : MCR_WTDR0;
	struct hif_tx_hdr *hdr;
	u8 *txbuf;
	int ret;
	static unsigned int tx_dbg;

	if (raw_len > 2048 || skb->len < ETH_HLEN)
		return -EINVAL;

	txbuf = kzalloc(tx_len, GFP_KERNEL);
	if (!txbuf)
		return -ENOMEM;

	hdr = (struct hif_tx_hdr *)txbuf;
	hdr->tx_byte_count_up = cpu_to_le16(raw_len & 0x0fff);
	/* ((ETH_HLEN - 2) + sizeof(HIF_TX_HEADER_T)) >> 1 = (12 + 16) >> 1 = 14 */
	hdr->ether_type_offset = 14;
	hdr->res_pkttype_cs = (tc << 2) | (HIF_TX_PKT_TYPE_DATA << 6);
	hdr->wlan_hdr_len = ETH_HLEN;
	hdr->pkt_fmt_flags = (NET_TYPE_AIS << 4) |
			     (is_1x ? HIF_TX_HDR_FLAG_1X_FRAME : 0);
	hdr->sta_rec_idx = AP_STA_REC_IDX;
	hdr->pkt_seq_no = ++w->tx_seq;
	hdr->ack_bip_rate = is_1x ? HIF_TX_HDR_BASIC_RATE : 0;
	memcpy(txbuf + sizeof(*hdr), skb->data, skb->len);

	if (tx_dbg < 12 || is_1x) {
		tx_dbg++;
		dev_info(w->cd->dev,
			 "WLAN TX data len=%u proto=0x%04x 1x=%d tc=%u\n",
			 skb->len, ntohs(skb->protocol), is_1x, tc);
	}

	mutex_lock(&w->hif_lock);
	ret = hif_acquire_tc_locked(w, tc);
	if (!ret)
		hif_port_write_locked(w, port, txbuf, tx_len);
	mutex_unlock(&w->hif_lock);

	kfree(txbuf);
	return ret;
}

static void wlan_tx_work(struct work_struct *work)
{
	struct connsys_wlan *w = container_of(work, struct connsys_wlan, tx_work);
	struct sk_buff *skb;

	while ((skb = skb_dequeue(&w->tx_queue)) != NULL) {
		if (!w->fw_ready || w->conn_state != WLAN_CONN_CONNECTED) {
			w->ndev->stats.tx_dropped++;
			dev_kfree_skb_any(skb);
			continue;
		}
		if (!wlan_tx_data_skb(w, skb)) {
			w->ndev->stats.tx_packets++;
			w->ndev->stats.tx_bytes += skb->len;
		} else {
			w->ndev->stats.tx_dropped++;
		}
		dev_kfree_skb_any(skb);
	}
}

static int wlan_cmd_sync_poll(struct connsys_wlan *w, u8 cid, u8 set_query,
			      const void *payload, size_t payload_len,
			      u8 expected_eid, void *rsp_buf, size_t rsp_max,
			      size_t *rsp_len)
{
	u8 *rxbuf;
	size_t len = 0;
	unsigned long deadline = jiffies + msecs_to_jiffies(1500);
	int ret;

	ret = wlan_send_cmd(w, cid, set_query, payload, payload_len);
	if (ret)
		return ret;

	rxbuf = kmalloc(WLAN_RX_BUF_MAX, GFP_KERNEL);
	if (!rxbuf)
		return -ENOMEM;

	while (time_before(jiffies, deadline)) {
		bool got;

		mutex_lock(&w->hif_lock);
		got = !hif_poll_rx_port_locked(w, 0, rxbuf, WLAN_RX_BUF_MAX, &len, 40) ||
		      !hif_poll_rx_port_locked(w, 1, rxbuf, WLAN_RX_BUF_MAX, &len, 10);
		mutex_unlock(&w->hif_lock);

		if (got) {
			struct wifi_event_hdr *ev = (struct wifi_event_hdr *)rxbuf;
			u8 pkt_type = le16_to_cpu(ev->pkt_type) & 0x03;

			if (pkt_type == HIF_RX_PKT_TYPE_EVENT &&
			    len >= sizeof(*ev) &&
			    ev->eid == expected_eid) {
				size_t copy = min(rsp_max, len - sizeof(*ev));

				if (rsp_buf && copy)
					memcpy(rsp_buf, rxbuf + sizeof(*ev), copy);
				if (rsp_len)
					*rsp_len = copy;
				kfree(rxbuf);
				return 0;
			}
		}
	}

	kfree(rxbuf);
	return -ETIMEDOUT;
}

/* ------------------------------------------------------------------ */
/* RX packet dispatcher (Events, Mgmt: Beacon/Auth/Assoc/Deauth, Data)*/
/* ------------------------------------------------------------------ */

static void wlan_finish_scan(struct connsys_wlan *w, bool aborted)
{
	struct cfg80211_scan_request *req;
	struct cfg80211_scan_info info = { .aborted = aborted };

	mutex_lock(&w->lock);
	req = w->scan_req;
	w->scan_req = NULL;
	mutex_unlock(&w->lock);

	if (req) {
		cancel_delayed_work(&w->scan_timeout_work);
		dev_info(w->cd->dev, "WLAN scan %s (%u BSSes reported)\n",
			 aborted ? "aborted" : "done", w->scan_bsses);
		cfg80211_scan_done(req, &info);
	}
}

static void wlan_scan_timeout_work(struct work_struct *work)
{
	struct connsys_wlan *w = container_of(work, struct connsys_wlan,
					      scan_timeout_work.work);

	wlan_finish_scan(w, true);
}

static void wlan_handle_rx_mgmt(struct connsys_wlan *w, const u8 *buf,
				size_t len)
{
	const struct hif_rx_hdr *hdr = (const struct hif_rx_hdr *)buf;
	const struct ieee80211_mgmt *mgmt;
	struct ieee80211_channel *chan;
	enum nl80211_band band;
	size_t pad, frame_off, frame_len;
	u8 hw_ch;
	int freq;
	s32 signal;
	struct cfg80211_bss *bss;

	if (len <= sizeof(*hdr) + 24)
		return;

	pad = hdr->hdr_len_offset & 0x03;
	frame_off = sizeof(*hdr) + pad;
	if (frame_off + 24 >= len)
		return;

	frame_len = len - frame_off;
	if (le16_to_cpu(hdr->pkt_len) > frame_off) {
		size_t pkt_len = le16_to_cpu(hdr->pkt_len);

		if (pkt_len <= len)
			frame_len = pkt_len - frame_off;
	}

	mgmt = (const struct ieee80211_mgmt *)(buf + frame_off);

	if (ieee80211_is_beacon(mgmt->frame_control) ||
	    ieee80211_is_probe_resp(mgmt->frame_control)) {
		if (w->conn_state == WLAN_CONN_CONNECTED &&
		    ether_addr_equal(mgmt->bssid, w->conn_bssid))
			w->conn_rcpi = hdr->rcpi;

		hw_ch = hdr->hw_channel;
		if (hw_ch <= 14) {
			band = NL80211_BAND_2GHZ;
		} else {
			band = NL80211_BAND_5GHZ;
			if (hw_ch > (255 - 14))
				hw_ch -= (255 - 14);
		}

		freq = ieee80211_channel_to_frequency(hw_ch, band);
		chan = ieee80211_get_channel(w->wiphy, freq);
		if (!chan)
			return;

		signal = (s32)hdr->rcpi * 50 - 11000;
		bss = cfg80211_inform_bss_frame(w->wiphy, chan,
						(struct ieee80211_mgmt *)mgmt,
						frame_len, signal, GFP_KERNEL);
		if (bss) {
			w->scan_bsses++;
			cfg80211_put_bss(w->wiphy, bss);
		}
		return;
	}

	if (ieee80211_is_auth(mgmt->frame_control) &&
	    frame_len >= offsetof(struct ieee80211_mgmt, u.auth.variable)) {
		dev_info(w->cd->dev,
			 "WLAN RX Auth from %pM (want %pM state=%d) status=%u\n",
			 mgmt->bssid, w->conn_bssid, w->conn_state,
			 le16_to_cpu(mgmt->u.auth.status_code));
		if (w->conn_state == WLAN_CONN_AUTH &&
		    ether_addr_equal(mgmt->bssid, w->conn_bssid)) {
			w->auth_status = le16_to_cpu(mgmt->u.auth.status_code);
			complete(&w->auth_done);
		}
		return;
	}

	if ((ieee80211_is_assoc_resp(mgmt->frame_control) ||
	     ieee80211_is_reassoc_resp(mgmt->frame_control)) &&
	    frame_len >= offsetof(struct ieee80211_mgmt, u.assoc_resp.variable)) {
		dev_info(w->cd->dev,
			 "WLAN RX AssocResp from %pM (want %pM state=%d) status=%u\n",
			 mgmt->bssid, w->conn_bssid, w->conn_state,
			 le16_to_cpu(mgmt->u.assoc_resp.status_code));
		if (w->conn_state == WLAN_CONN_ASSOC &&
		    ether_addr_equal(mgmt->bssid, w->conn_bssid)) {
			size_t ie_off = offsetof(struct ieee80211_mgmt,
						 u.assoc_resp.variable);
			size_t ie_len = frame_len > ie_off ? frame_len - ie_off : 0;

			w->assoc_status = le16_to_cpu(mgmt->u.assoc_resp.status_code);
			w->conn_aid = le16_to_cpu(mgmt->u.assoc_resp.aid) & 0x3fff;
			w->conn_rcpi = hdr->rcpi;
			ie_len = min(ie_len, sizeof(w->assoc_resp_ie));
			if (ie_len)
				memcpy(w->assoc_resp_ie,
				       mgmt->u.assoc_resp.variable, ie_len);
			w->assoc_resp_ie_len = ie_len;
			complete(&w->assoc_done);
		}
		return;
	}

	if ((ieee80211_is_deauth(mgmt->frame_control) ||
	     ieee80211_is_disassoc(mgmt->frame_control)) &&
	    frame_len >= 26) {
		if (w->conn_state == WLAN_CONN_CONNECTED &&
		    ether_addr_equal(mgmt->bssid, w->conn_bssid)) {
			w->disconnect_reason = le16_to_cpu(mgmt->u.deauth.reason_code);
			dev_info(w->cd->dev,
				 "WLAN RX Deauth/Disassoc from %pM reason=%u\n",
				 mgmt->bssid, w->disconnect_reason);
			schedule_work(&w->disconnect_work);
		}
		return;
	}

	dev_info(w->cd->dev, "WLAN RX MGMT fc=0x%04x from %pM len=%zu\n",
		 le16_to_cpu(mgmt->frame_control), mgmt->bssid, frame_len);
}

static void wlan_handle_rx_data(struct connsys_wlan *w, const u8 *buf,
				size_t len)
{
	const struct hif_rx_hdr *hdr = (const struct hif_rx_hdr *)buf;
	size_t hdr_off = hdr->hdr_len_offset & 0x03;
	size_t data_off = sizeof(*hdr) + hdr_off;
	size_t pkt_len = le16_to_cpu(hdr->pkt_len);
	size_t data_len;
	struct sk_buff *skb;
	static unsigned int rx_data_dbg;

	if (pkt_len > len)
		pkt_len = len;
	if (pkt_len <= data_off)
		return;

	w->conn_rcpi = hdr->rcpi;
	data_len = pkt_len - data_off;

	if (!(hdr->flags_netidx & BIT(0))) {
		/* Firmware already converted to 802.3 Ethernet II */
		const u8 *eth = buf + data_off;
		u16 proto;

		if (data_len < ETH_HLEN)
			return;
		proto = get_unaligned_be16(eth + 12);
		if (rx_data_dbg < 12 || proto == ETH_P_PAE) {
			rx_data_dbg++;
			dev_info(w->cd->dev,
				 "WLAN RX 802.3 len=%zu proto=0x%04x\n",
				 data_len, proto);
		}

		skb = netdev_alloc_skb_ip_align(w->ndev, data_len);
		if (!skb) {
			w->ndev->stats.rx_dropped++;
			return;
		}
		skb_put_data(skb, eth, data_len);
	} else {
		/* Fallback: unwrap 802.11 Data + RFC1042 LLC/SNAP -> 802.3 */
		const struct ieee80211_hdr *wh =
			(const struct ieee80211_hdr *)(buf + data_off);
		size_t wh_len;
		const u8 *llc;
		u8 da[ETH_ALEN], sa[ETH_ALEN];

		if (data_len < 24 + 8)
			return;
		wh_len = ieee80211_hdrlen(wh->frame_control);
		if (data_len <= wh_len + 8)
			return;
		llc = buf + data_off + wh_len;
		if (llc[0] != 0xaa || llc[1] != 0xaa || llc[2] != 0x03)
			return;
		memcpy(da, ieee80211_get_DA((struct ieee80211_hdr *)wh), ETH_ALEN);
		memcpy(sa, ieee80211_get_SA((struct ieee80211_hdr *)wh), ETH_ALEN);
		data_len -= (wh_len + 6);

		skb = netdev_alloc_skb_ip_align(w->ndev, ETH_HLEN + data_len - 2);
		if (!skb) {
			w->ndev->stats.rx_dropped++;
			return;
		}
		skb_put_data(skb, da, ETH_ALEN);
		skb_put_data(skb, sa, ETH_ALEN);
		skb_put_data(skb, llc + 6, data_len);
	}

	skb->protocol = eth_type_trans(skb, w->ndev);
	w->ndev->stats.rx_packets++;
	w->ndev->stats.rx_bytes += skb->len;
	netif_rx(skb);
}

static void wlan_handle_rx_packet(struct connsys_wlan *w, const u8 *buf,
				  size_t len)
{
	const struct wifi_event_hdr *ev = (const struct wifi_event_hdr *)buf;
	u8 pkt_type;

	if (len < sizeof(*ev))
		return;

	pkt_type = le16_to_cpu(ev->pkt_type) & 0x03;

	switch (pkt_type) {
	case HIF_RX_PKT_TYPE_EVENT:
		if (ev->eid == EVENT_ID_SCAN_DONE) {
			wlan_finish_scan(w, false);
		} else if (ev->eid == EVENT_ID_TX_DONE) {
			if (len >= sizeof(*ev) + 4) {
				u8 tseq = buf[sizeof(*ev)];
				u8 tstat = buf[sizeof(*ev) + 1];

				dev_info(w->cd->dev,
					 "WLAN TX_DONE seq=%u status=%u\n",
					 tseq, tstat);
			}
		} else if (ev->eid == EVENT_ID_CH_PRIVILEGE) {
			if (len >= sizeof(*ev) + sizeof(struct event_ch_privilege)) {
				const struct event_ch_privilege *ch =
					(const struct event_ch_privilege *)(buf + sizeof(*ev));
				dev_info(w->cd->dev,
					 "WLAN CH_PRIVILEGE granted ch=%u band=%u token=%u status=%u\n",
					 ch->primary_ch, ch->rf_band,
					 ch->token_id, ch->status);
			}
			complete(&w->ch_grant_done);
		} else if (w->wait_eid && ev->eid == w->wait_eid) {
			size_t copy = min_t(size_t, sizeof(w->evt_buf),
					    len - sizeof(*ev));
			memcpy(w->evt_buf, buf + sizeof(*ev), copy);
			w->evt_len = copy;
			complete(&w->evt_done);
		}
		break;

	case HIF_RX_PKT_TYPE_MGMT:
		wlan_handle_rx_mgmt(w, buf, len);
		break;

	case HIF_RX_PKT_TYPE_DATA:
		wlan_handle_rx_data(w, buf, len);
		break;

	default:
		break;
	}
}

static void wlan_rx_work(struct work_struct *work)
{
	struct connsys_wlan *w = container_of(work, struct connsys_wlan, rx_work);
	u8 *buf;
	int budget = 64;

	if (!w->hif_base || !w->fw_ready)
		return;

	buf = kmalloc(WLAN_RX_BUF_MAX, GFP_KERNEL);
	if (!buf)
		goto rearm;

	while (budget--) {
		u32 whisr, wrplr;
		u16 len0, len1;
		bool had_rx = false;

		mutex_lock(&w->hif_lock);
		whisr = hif_rd(w, MCR_WHISR);
		if (whisr & WHISR_ABNORMAL_INT)
			(void)hif_rd(w, MCR_WASR);
		if (whisr & WHISR_TX_DONE_INT)
			hif_replenish_tc_locked(w);

		wrplr = hif_rd(w, MCR_WRPLR);
		len0 = wrplr & 0xffff;
		len1 = wrplr >> 16;

		if (len0) {
			if (len0 <= WLAN_RX_BUF_MAX) {
				hif_port_read_locked(w, MCR_WRDR0, buf, len0);
				mutex_unlock(&w->hif_lock);
				wlan_handle_rx_packet(w, buf, len0);
				had_rx = true;
				continue;
			} else {
				size_t words = ALIGN(len0, 4) / 4;

				hif_conf_transfer(w, HIF_TARGET_RXD0, len0);
				while (words--)
					(void)hif_rd(w, MCR_WRDR0);
			}
		}

		if (len1) {
			if (len1 <= WLAN_RX_BUF_MAX) {
				hif_port_read_locked(w, MCR_WRDR1, buf, len1);
				mutex_unlock(&w->hif_lock);
				wlan_handle_rx_packet(w, buf, len1);
				had_rx = true;
				continue;
			} else {
				size_t words = ALIGN(len1, 4) / 4;

				hif_conf_transfer(w, HIF_TARGET_RXD1, len1);
				while (words--)
					(void)hif_rd(w, MCR_WRDR1);
			}
		}
		mutex_unlock(&w->hif_lock);

		if (!had_rx && !(whisr & (WHISR_RX0_DONE_INT | WHISR_RX1_DONE_INT)))
			break;
	}

	kfree(buf);

	if (!skb_queue_empty(&w->tx_queue))
		schedule_work(&w->tx_work);

rearm:
	mutex_lock(&w->hif_lock);
	hif_wr(w, MCR_WHLPCR, WHLPCR_INT_EN_SET);
	mutex_unlock(&w->hif_lock);
}

static irqreturn_t wlan_hif_isr(int irq, void *data)
{
	struct connsys_wlan *w = data;

	if (w->hif_base)
		hif_wr(w, MCR_WHLPCR, WHLPCR_INT_EN_CLR);
	schedule_work(&w->rx_work);
	return IRQ_HANDLED;
}

/* ------------------------------------------------------------------ */
/* STA Infrastructure Join / Leave Helpers                            */
/* ------------------------------------------------------------------ */

static void wlan_fill_bss_info(struct connsys_wlan *w,
			       struct cmd_set_bss_info *bss,
			       u8 conn_state)
{
	bool is_5g = (w->conn_band == BAND_5G);

	memset(bss, 0, sizeof(*bss));
	bss->net_type_idx = NET_TYPE_AIS;
	bss->conn_state = conn_state;
	bss->cur_op_mode = OP_MODE_INFRA;
	bss->ssid_len = w->conn_ssid_len;
	memcpy(bss->ssid, w->conn_ssid, w->conn_ssid_len);
	memcpy(bss->bssid, w->conn_bssid, ETH_ALEN);
	bss->is_qbss = w->conn_req.is_qos ? 1 : 0;
	bss->op_rate_set = cpu_to_le16(is_5g ? RATE_SET_ALL_A : RATE_SET_ALL_BG);
	bss->bss_basic_rate_set = cpu_to_le16(is_5g ? RATE_SET_BASIC_5G : RATE_SET_BASIC_2G);
	bss->sta_rec_idx_ap = AP_STA_REC_IDX;
	bss->non_ht_basic_phy_type = is_5g ? 2 : 0; /* OFDM vs HR/DSSS */
	bss->auth_mode = w->conn_req.auth_mode;
	bss->enc_status = w->conn_req.enc_status;
	bss->phy_type_set = is_5g ? PHY_TYPE_SET_802_11AN : PHY_TYPE_SET_802_11BGN;
	memcpy(bss->own_mac, w->ndev->dev_addr, ETH_ALEN);

	bss->rlm.net_type_idx = NET_TYPE_AIS;
	bss->rlm.rf_band = w->conn_band;
	bss->rlm.primary_ch = w->conn_ch;
	bss->rlm.rf_sco = CHNL_EXT_SCN;
	bss->rlm.use_short_preamble = is_5g ? 0 : 1;
	bss->rlm.use_short_slot_time = 1;
	bss->rlm.check_id = 0x72;
}

static void wlan_fill_sta_rec(struct connsys_wlan *w,
			      struct cmd_update_sta_record *sta,
			      u8 state, u16 aid)
{
	bool is_5g = (w->conn_band == BAND_5G);

	memset(sta, 0, sizeof(*sta));
	sta->index = AP_STA_REC_IDX;
	sta->sta_type = STA_TYPE_LEGACY_AP;
	memcpy(sta->mac_addr, w->conn_bssid, ETH_ALEN);
	sta->assoc_id = cpu_to_le16(aid);
	sta->listen_interval = cpu_to_le16(10);
	sta->net_type_idx = NET_TYPE_AIS;
	sta->desired_phy_type_set = is_5g ? PHY_TYPE_SET_802_11AN : PHY_TYPE_SET_802_11BGN;
	sta->desired_non_ht_rate_set = cpu_to_le16(is_5g ? RATE_SET_ALL_A : RATE_SET_ALL_BG);
	sta->bss_basic_rate_set = cpu_to_le16(is_5g ? RATE_SET_BASIC_5G : RATE_SET_BASIC_2G);
	sta->is_qos = w->conn_req.is_qos ? 1 : 0;
	sta->sta_state = state;
	if (w->conn_req.is_ht) {
		sta->mcs_set = 0xff;
		sta->ampdu_param = 0x17;
		sta->ht_cap_info = cpu_to_le16(0x016e);
	}
	sta->rcpi = w->conn_rcpi ? w->conn_rcpi : 120;
}

static void wlan_ch_privilege(struct connsys_wlan *w, u8 action)
{
	struct cmd_ch_privilege cmd;

	memset(&cmd, 0, sizeof(cmd));
	cmd.net_type_idx = NET_TYPE_AIS;
	cmd.token_id = (action == CH_ACTION_REQ) ? ++w->ch_token : w->ch_token;
	cmd.action = action;
	cmd.primary_ch = w->conn_ch;
	cmd.rf_sco = CHNL_EXT_SCN;
	cmd.rf_band = w->conn_band;
	cmd.req_type = CH_REQ_TYPE_JOIN;
	cmd.max_interval = cpu_to_le32(5000);
	memcpy(cmd.bssid, w->conn_bssid, ETH_ALEN);
	wlan_send_cmd(w, CMD_ID_CH_PRIVILEGE, 1, &cmd, sizeof(cmd));
}

static void wlan_send_deauth_frame(struct connsys_wlan *w, u16 reason)
{
	struct {
		struct ieee80211_hdr_3addr hdr;
		__le16 reason_code;
	} __packed frame;

	memset(&frame, 0, sizeof(frame));
	frame.hdr.frame_control = cpu_to_le16(IEEE80211_FTYPE_MGMT |
					      IEEE80211_STYPE_DEAUTH);
	memcpy(frame.hdr.addr1, w->conn_bssid, ETH_ALEN);
	memcpy(frame.hdr.addr2, w->ndev->dev_addr, ETH_ALEN);
	memcpy(frame.hdr.addr3, w->conn_bssid, ETH_ALEN);
	frame.hdr.seq_ctrl = cpu_to_le16((++w->mgmt_seq & 0x0fff) << 4);
	frame.reason_code = cpu_to_le16(reason);
	wlan_tx_mgmt(w, &frame, sizeof(frame));
}

static void wlan_teardown_connection(struct connsys_wlan *w, u16 reason,
				     bool send_deauth, bool notify_cfg,
				     bool local_gen)
{
	struct cmd_pm_bss_abort abort_cmd = { .net_type_idx = NET_TYPE_AIS };
	struct cmd_set_bss_info bss;
	struct cmd_remove_sta_record rm_sta;
	struct cmd_bss_activate_ctrl act = { .net_type_idx = NET_TYPE_AIS, .active = 0 };
	bool was_connected;

	was_connected = (w->conn_state == WLAN_CONN_CONNECTED);
	w->conn_state = WLAN_CONN_IDLE;
	netif_carrier_off(w->ndev);
	skb_queue_purge(&w->tx_queue);

	if (w->fw_ready && is_valid_ether_addr(w->conn_bssid)) {
		if (send_deauth && was_connected)
			wlan_send_deauth_frame(w, reason);
		wlan_send_cmd(w, CMD_ID_INDICATE_PM_BSS_ABORT, 1,
			      &abort_cmd, sizeof(abort_cmd));
		wlan_fill_bss_info(w, &bss, MEDIA_STATE_DISCONNECTED);
		wlan_send_cmd(w, CMD_ID_SET_BSS_INFO, 1, &bss, sizeof(bss));

		memset(&rm_sta, 0, sizeof(rm_sta));
		rm_sta.index = AP_STA_REC_IDX;
		memcpy(rm_sta.mac_addr, w->conn_bssid, ETH_ALEN);
		wlan_send_cmd(w, CMD_ID_REMOVE_STA_RECORD, 1,
			      &rm_sta, sizeof(rm_sta));
		wlan_send_cmd(w, CMD_ID_BSS_ACTIVATE_CTRL, 1,
			      &act, sizeof(act));
	}

	eth_zero_addr(w->conn_bssid);
	w->conn_aid = 0;

	if (notify_cfg && was_connected)
		cfg80211_disconnected(w->ndev, reason, NULL, 0,
				      local_gen, GFP_KERNEL);
}

static void wlan_disconnect_work(struct work_struct *work)
{
	struct connsys_wlan *w = container_of(work, struct connsys_wlan,
					      disconnect_work);

	mutex_lock(&w->lock);
	wlan_teardown_connection(w, w->disconnect_reason ?: WLAN_REASON_DEAUTH_LEAVING,
				 false, true, false);
	mutex_unlock(&w->lock);
}

static void wlan_connect_work(struct work_struct *work)
{
	struct connsys_wlan *w = container_of(work, struct connsys_wlan,
					      connect_work);
	struct cfg80211_bss *cbss = NULL;
	struct cmd_bss_activate_ctrl act = { .net_type_idx = NET_TYPE_AIS, .active = 1 };
	struct cmd_update_sta_record sta;
	struct cmd_set_bss_info bss;
	struct cmd_pm_bss_connected pm_conn;
	u8 *assoc_buf = NULL;
	size_t assoc_len = 0;
	u16 status = WLAN_STATUS_UNSPECIFIED_FAILURE;
	int attempt;
	bool ch_granted = false;

	mutex_lock(&w->lock);
	if (!w->fw_ready) {
		mutex_unlock(&w->lock);
		cfg80211_connect_bss(w->ndev, NULL, NULL, NULL, 0, NULL, 0,
				     WLAN_STATUS_UNSPECIFIED_FAILURE, GFP_KERNEL,
				     NL80211_TIMEOUT_UNSPECIFIED);
		return;
	}

	if (w->conn_state != WLAN_CONN_IDLE)
		wlan_teardown_connection(w, WLAN_REASON_DEAUTH_LEAVING,
					 true, false, true);

	cbss = cfg80211_get_bss(w->wiphy, w->conn_req.chan,
				w->conn_req.has_bssid ? w->conn_req.bssid : NULL,
				w->conn_req.ssid, w->conn_req.ssid_len,
				IEEE80211_BSS_TYPE_ESS, IEEE80211_PRIVACY_ANY);
	if (!cbss) {
		dev_warn(w->cd->dev, "WLAN connect: BSS not found in scan cache\n");
		goto fail;
	}

	memcpy(w->conn_bssid, cbss->bssid, ETH_ALEN);
	w->conn_ssid_len = w->conn_req.ssid_len;
	memcpy(w->conn_ssid, w->conn_req.ssid, w->conn_ssid_len);
	w->conn_ch = cbss->channel->hw_value;
	w->conn_band = (cbss->channel->band == NL80211_BAND_5GHZ) ?
		       BAND_5G : BAND_2G4;
	w->conn_req.capability = cbss->capability;
	w->conn_req.beacon_int = cbss->beacon_interval ?: 100;

	/* Inspect BSS IEs for WMM/QoS and HT support */
	rcu_read_lock();
	{
		const struct cfg80211_bss_ies *ies = rcu_dereference(cbss->ies);

		if (ies) {
			w->conn_req.is_ht = !!cfg80211_find_ie(WLAN_EID_HT_CAPABILITY,
							       ies->data, ies->len);
			w->conn_req.is_qos = w->conn_req.is_ht ||
					     !!cfg80211_find_vendor_ie(WLAN_OUI_MICROSOFT,
								       WLAN_OUI_TYPE_MICROSOFT_WMM,
								       ies->data, ies->len);
		}
	}
	rcu_read_unlock();

	dev_info(w->cd->dev,
		 "WLAN connecting to '%.*s' (%pM) ch=%u band=%s auth=%u enc=%u qos=%d ht=%d\n",
		 w->conn_ssid_len, w->conn_ssid, w->conn_bssid, w->conn_ch,
		 w->conn_band == BAND_5G ? "5G" : "2.4G",
		 w->conn_req.auth_mode, w->conn_req.enc_status,
		 w->conn_req.is_qos, w->conn_req.is_ht);

	/* 1. Activate AIS BSS & request JOIN channel privilege */
	wlan_send_cmd(w, CMD_ID_BSS_ACTIVATE_CTRL, 1, &act, sizeof(act));
	reinit_completion(&w->ch_grant_done);
	w->conn_state = WLAN_CONN_CH_REQ;
	wlan_ch_privilege(w, CH_ACTION_REQ);
	if (!wait_for_completion_timeout(&w->ch_grant_done, msecs_to_jiffies(1500)))
		dev_warn(w->cd->dev, "WLAN CH_PRIVILEGE timeout, continuing anyway\n");
	ch_granted = true;

	/* 2. Register AP STA_RECORD (STA_STATE_1). Do NOT send SET_BSS_INFO(DISCONNECTED)
	 *    after this, because FW clears STA records when BSS transitions to DISCONNECTED.
	 */
	wlan_fill_sta_rec(w, &sta, STA_STATE_1, 0);
	wlan_send_cmd(w, CMD_ID_UPDATE_STA_RECORD, 1, &sta, sizeof(sta));
	msleep(20);

	/* 3. 802.11 Open System Authentication */
	w->conn_state = WLAN_CONN_AUTH;
	w->auth_status = WLAN_STATUS_UNSPECIFIED_FAILURE;
	for (attempt = 0; attempt < 3; attempt++) {
		struct {
			struct ieee80211_hdr_3addr hdr;
			__le16 auth_alg;
			__le16 auth_transaction;
			__le16 status_code;
		} __packed auth_frame;

		reinit_completion(&w->auth_done);
		memset(&auth_frame, 0, sizeof(auth_frame));
		auth_frame.hdr.frame_control = cpu_to_le16(IEEE80211_FTYPE_MGMT |
							   IEEE80211_STYPE_AUTH);
		memcpy(auth_frame.hdr.addr1, w->conn_bssid, ETH_ALEN);
		memcpy(auth_frame.hdr.addr2, w->ndev->dev_addr, ETH_ALEN);
		memcpy(auth_frame.hdr.addr3, w->conn_bssid, ETH_ALEN);
		auth_frame.hdr.seq_ctrl = cpu_to_le16((++w->mgmt_seq & 0x0fff) << 4);
		auth_frame.auth_alg = cpu_to_le16(WLAN_AUTH_OPEN);
		auth_frame.auth_transaction = cpu_to_le16(1);
		auth_frame.status_code = 0;

		wlan_tx_mgmt(w, &auth_frame, sizeof(auth_frame));
		if (wait_for_completion_timeout(&w->auth_done, msecs_to_jiffies(600)))
			break;
	}

	if (w->auth_status != WLAN_STATUS_SUCCESS) {
		dev_err(w->cd->dev, "WLAN Auth failed (status=%u)\n", w->auth_status);
		status = w->auth_status;
		goto fail;
	}

	/* 4. 802.11 Association Request (with SSID, Rates, HT, WMM, RSN IE) */
	assoc_buf = kzalloc(512, GFP_KERNEL);
	if (!assoc_buf)
		goto fail;

	{
		struct ieee80211_hdr_3addr *hdr = (struct ieee80211_hdr_3addr *)assoc_buf;
		u8 *p = assoc_buf + sizeof(*hdr);
		u16 cap = WLAN_CAPABILITY_ESS | WLAN_CAPABILITY_SHORT_SLOT_TIME;
		static const u8 rates_2g[] = { 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24 };
		static const u8 ext_rates_2g[] = { 0x30, 0x48, 0x60, 0x6c };
		static const u8 rates_5g[] = { 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c };
		static const u8 wmm_ie[] = { 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00 };

		if (w->conn_req.capability & WLAN_CAPABILITY_PRIVACY)
			cap |= WLAN_CAPABILITY_PRIVACY;
		if (w->conn_band == BAND_2G4 &&
		    (w->conn_req.capability & WLAN_CAPABILITY_SHORT_PREAMBLE))
			cap |= WLAN_CAPABILITY_SHORT_PREAMBLE;

		hdr->frame_control = cpu_to_le16(IEEE80211_FTYPE_MGMT |
						 IEEE80211_STYPE_ASSOC_REQ);
		memcpy(hdr->addr1, w->conn_bssid, ETH_ALEN);
		memcpy(hdr->addr2, w->ndev->dev_addr, ETH_ALEN);
		memcpy(hdr->addr3, w->conn_bssid, ETH_ALEN);
		put_unaligned_le16(cap, p); p += 2;
		put_unaligned_le16(10, p);  p += 2; /* listen interval */

		/* SSID IE */
		*p++ = WLAN_EID_SSID;
		*p++ = w->conn_ssid_len;
		memcpy(p, w->conn_ssid, w->conn_ssid_len);
		p += w->conn_ssid_len;

		/* Supported Rates (+ Extended Rates on 2.4 GHz) */
		*p++ = WLAN_EID_SUPP_RATES;
		if (w->conn_band == BAND_5G) {
			*p++ = sizeof(rates_5g);
			memcpy(p, rates_5g, sizeof(rates_5g));
			p += sizeof(rates_5g);
		} else {
			*p++ = sizeof(rates_2g);
			memcpy(p, rates_2g, sizeof(rates_2g));
			p += sizeof(rates_2g);
			*p++ = WLAN_EID_EXT_SUPP_RATES;
			*p++ = sizeof(ext_rates_2g);
			memcpy(p, ext_rates_2g, sizeof(ext_rates_2g));
			p += sizeof(ext_rates_2g);
		}

		/* HT Capabilities IE (20 MHz 1x1 MCS0-7) */
		if (w->conn_req.is_ht) {
			struct ieee80211_ht_cap ht;

			memset(&ht, 0, sizeof(ht));
			ht.cap_info = cpu_to_le16(0x016e);
			ht.ampdu_params_info = 0x17;
			ht.mcs.rx_mask[0] = 0xff;
			*p++ = WLAN_EID_HT_CAPABILITY;
			*p++ = sizeof(ht);
			memcpy(p, &ht, sizeof(ht));
			p += sizeof(ht);
		}

		/* WMM Info IE */
		if (w->conn_req.is_qos) {
			*p++ = WLAN_EID_VENDOR_SPECIFIC;
			*p++ = sizeof(wmm_ie);
			memcpy(p, wmm_ie, sizeof(wmm_ie));
			p += sizeof(wmm_ie);
		}

		/* Append RSN / WPA IEs from wpa_supplicant */
		if (w->conn_req.ie_len && (p - assoc_buf) + w->conn_req.ie_len <= 512) {
			memcpy(p, w->conn_req.ie, w->conn_req.ie_len);
			p += w->conn_req.ie_len;
		}
		assoc_len = p - assoc_buf;
	}

	w->conn_state = WLAN_CONN_ASSOC;
	w->assoc_status = WLAN_STATUS_UNSPECIFIED_FAILURE;
	w->assoc_resp_ie_len = 0;
	for (attempt = 0; attempt < 3; attempt++) {
		struct ieee80211_hdr_3addr *hdr = (struct ieee80211_hdr_3addr *)assoc_buf;

		hdr->seq_ctrl = cpu_to_le16((++w->mgmt_seq & 0x0fff) << 4);
		reinit_completion(&w->assoc_done);
		wlan_tx_mgmt(w, assoc_buf, assoc_len);
		if (wait_for_completion_timeout(&w->assoc_done, msecs_to_jiffies(600)))
			break;
	}
	kfree(assoc_buf);

	if (w->assoc_status != WLAN_STATUS_SUCCESS) {
		dev_err(w->cd->dev, "WLAN Assoc failed (status=%u)\n", w->assoc_status);
		status = w->assoc_status;
		goto fail;
	}

	/* 5. Commit connected state in FW: STA_STATE_3 + BSS CONNECTED + PM */
	wlan_fill_sta_rec(w, &sta, STA_STATE_3, w->conn_aid);
	wlan_send_cmd(w, CMD_ID_UPDATE_STA_RECORD, 1, &sta, sizeof(sta));

	wlan_fill_bss_info(w, &bss, MEDIA_STATE_CONNECTED);
	wlan_send_cmd(w, CMD_ID_SET_BSS_INFO, 1, &bss, sizeof(bss));

	memset(&pm_conn, 0, sizeof(pm_conn));
	pm_conn.net_type_idx = NET_TYPE_AIS;
	pm_conn.dtim_period = 1;
	pm_conn.assoc_id = cpu_to_le16(w->conn_aid);
	pm_conn.beacon_interval = cpu_to_le16(w->conn_req.beacon_int);
	wlan_send_cmd(w, CMD_ID_INDICATE_PM_BSS_CONN, 1, &pm_conn, sizeof(pm_conn));

	/* Release temporary JOIN channel privilege now that BSS is connected */
	wlan_ch_privilege(w, CH_ACTION_ABORT);

	w->conn_state = WLAN_CONN_CONNECTED;
	netif_carrier_on(w->ndev);
	netif_wake_queue(w->ndev);

	dev_info(w->cd->dev, "WLAN CONNECTED to '%.*s' (%pM) AID=%u\n",
		 w->conn_ssid_len, w->conn_ssid, w->conn_bssid, w->conn_aid);

	mutex_unlock(&w->lock);
	cfg80211_connect_bss(w->ndev, w->conn_bssid, cbss,
			     w->conn_req.ie_len ? w->conn_req.ie : NULL,
			     w->conn_req.ie_len,
			     w->assoc_resp_ie_len ? w->assoc_resp_ie : NULL,
			     w->assoc_resp_ie_len,
			     WLAN_STATUS_SUCCESS, GFP_KERNEL,
			     NL80211_TIMEOUT_UNSPECIFIED);
	return;

fail:
	if (ch_granted)
		wlan_ch_privilege(w, CH_ACTION_ABORT);
	wlan_teardown_connection(w, WLAN_REASON_UNSPECIFIED, false, false, true);
	if (cbss)
		cfg80211_put_bss(w->wiphy, cbss);
	mutex_unlock(&w->lock);
	cfg80211_connect_bss(w->ndev, NULL, NULL, NULL, 0, NULL, 0,
			     status, GFP_KERNEL, NL80211_TIMEOUT_UNSPECIFIED);
}

/* ------------------------------------------------------------------ */
/* Hardware bring-up                                                  */
/* ------------------------------------------------------------------ */

static int wlan_hw_start(struct connsys_wlan *w)
{
	struct connsys_dev *cd = w->cd;
	struct cmd_basic_config bcfg;
	struct event_nic_capability cap;
	size_t rlen = 0;
	u32 wcir, whcr;
	int ret;

	if (w->fw_ready)
		return 0;

	if (!w->hif_base) {
		dev_err(cd->dev, "WLAN HIF MMIO not mapped\n");
		return -ENODEV;
	}

	if (!cd->pwr_on_done) {
		dev_info(cd->dev, "WLAN waiting for CONNSYS MCU boot\n");
		return -EAGAIN;
	}

	ret = connsys_func_on(cd, WMT_FUNC_WIFI);
	if (ret) {
		dev_err(cd->dev, "WMT_FUNC_WIFI on failed: %d\n", ret);
		return ret;
	}

	msleep(20);

	mutex_lock(&w->hif_lock);
	ret = hif_claim_driver_own(w);
	if (ret) {
		mutex_unlock(&w->hif_lock);
		goto err_func_off;
	}

	wcir = hif_rd(w, MCR_WCIR);
	dev_info(cd->dev, "WLAN AHB HIF chip_id=0x%04x rev=%u WCIR=0x%08x\n",
		 wcir & WCIR_CHIP_ID_MASK, (wcir >> 16) & 0xf, wcir);

	whcr = hif_rd(w, MCR_WHCR);
	whcr &= ~(WHCR_RX_ENHANCE_MODE_EN | WHCR_W_INT_CLR_CTRL);
	hif_wr(w, MCR_WHCR, whcr);
	hif_wr(w, MCR_WHLPCR, WHLPCR_INT_EN_CLR);
	(void)hif_rd(w, MCR_WHISR);

	ret = wlan_download_firmware(w);
	if (ret) {
		mutex_unlock(&w->hif_lock);
		goto err_func_off;
	}

	(void)hif_rd(w, MCR_WHISR);
	(void)hif_rd(w, MCR_WTSR0);
	(void)hif_rd(w, MCR_WTSR1);
	/* Initialize conservative TX credits per traffic class */
	w->tc_free[0] = 4;
	w->tc_free[1] = 8;
	w->tc_free[2] = 4;
	w->tc_free[3] = 4;
	w->tc_free[4] = 4;
	w->tc_free[5] = 4;
	mutex_unlock(&w->hif_lock);

	/* Query factory MAC address via CMD_ID_BASIC_CONFIG (0xc1) */
	memset(&bcfg, 0, sizeof(bcfg));
	if (!wlan_cmd_sync_poll(w, CMD_ID_BASIC_CONFIG, 0, &bcfg, sizeof(bcfg),
				EVENT_ID_BASIC_CONFIG, &bcfg, sizeof(bcfg),
				&rlen) &&
	    rlen >= ETH_ALEN && is_valid_ether_addr(bcfg.mac_addr)) {
		eth_hw_addr_set(w->ndev, bcfg.mac_addr);
		dev_info(cd->dev, "WLAN factory MAC %pM\n", bcfg.mac_addr);
	} else {
		memcpy(bcfg.mac_addr, w->ndev->dev_addr, ETH_ALEN);
		dev_info(cd->dev, "WLAN using random MAC %pM\n", bcfg.mac_addr);
	}

	/* Query NIC capabilities (FW version, 5 GHz support) */
	memset(&cap, 0, sizeof(cap));
	if (!wlan_cmd_sync_poll(w, CMD_ID_GET_NIC_CAPABILITY, 0, NULL, 0,
				EVENT_ID_NIC_CAPABILITY, &cap, sizeof(cap),
				&rlen) && rlen >= 12) {
		w->has_5g = !cap.hw_5g_disabled;
		dev_info(cd->dev,
			 "WLAN prod=0x%04x fw=0x%04x 5G=%d\n",
			 le16_to_cpu(cap.product_id),
			 le16_to_cpu(cap.fw_version),
			 w->has_5g);
	}

	/* Apply basic config (MAC address + 802.3 hardware translation) */
	bcfg.native_80211 = 0;
	wlan_send_cmd(w, CMD_ID_BASIC_CONFIG, 1, &bcfg, sizeof(bcfg));

	/* Configure active regulatory domain (CN: 2.4G ch 1-13 + 5G UNII-1/3) */
	{
		struct cmd_set_domain_info dom;
		/* ENUM_PSP_FAST_SWITCH (2): yield 2.4G radio cleanly to BT A2DP when idle */
		struct cmd_ps_profile ps = { .net_type_idx = NET_TYPE_AIS, .ps_profile = 2 };
		__le32 rx_filter = cpu_to_le32(0x0000000f); /* DIRECTED|MULTICAST|ALL_MULTICAST|BROADCAST */

		memset(&dom, 0, sizeof(dom));
		dom.country_code = cpu_to_le16(('C' << 8) | 'N');
		dom.is_set_passive_scan = 0;
		dom.subband[0].reg_class = 81;
		dom.subband[0].band = BAND_2G4;
		dom.subband[0].channel_span = 1;
		dom.subband[0].first_channel_num = 1;
		dom.subband[0].num_channels = 13;
		dom.subband[1].reg_class = 115;
		dom.subband[1].band = BAND_5G;
		dom.subband[1].channel_span = 4;
		dom.subband[1].first_channel_num = 36;
		dom.subband[1].num_channels = 4;
		dom.subband[2].reg_class = 124;
		dom.subband[2].band = BAND_5G;
		dom.subband[2].channel_span = 4;
		dom.subband[2].first_channel_num = 149;
		dom.subband[2].num_channels = 5;
		wlan_send_cmd(w, CMD_ID_SET_DOMAIN_INFO, 1, &dom, sizeof(dom));
		wlan_send_cmd(w, CMD_ID_POWER_SAVE_MODE, 1, &ps, sizeof(ps));
		wlan_send_cmd(w, CMD_ID_SET_RX_FILTER, 1, &rx_filter, sizeof(rx_filter));
	}
	msleep(20);

	if (w->hif_irq > 0 && !w->irq_requested) {
		ret = request_irq(w->hif_irq, wlan_hif_isr, IRQF_TRIGGER_LOW,
				  "mtk-connsys-wifi", w);
		if (ret) {
			dev_err(cd->dev, "Cannot request WLAN HIF IRQ %d: %d\n",
				w->hif_irq, ret);
			goto err_func_off;
		}
		w->irq_requested = true;
	}

	w->fw_ready = true;
	mutex_lock(&w->hif_lock);
	hif_wr(w, MCR_WHIER, WHISR_TX_DONE_INT | WHISR_RX0_DONE_INT |
			     WHISR_RX1_DONE_INT | WHISR_ABNORMAL_INT);
	hif_wr(w, MCR_WHLPCR, WHLPCR_INT_EN_SET);
	mutex_unlock(&w->hif_lock);

	return 0;

err_func_off:
	connsys_func_off(cd, WMT_FUNC_WIFI);
	return ret;
}

/* ------------------------------------------------------------------ */
/* net_device & cfg80211 operations                                   */
/* ------------------------------------------------------------------ */

static int connsys_wlan_ndo_open(struct net_device *ndev)
{
	int ret;

	mutex_lock(&wlan.lock);
	ret = wlan_hw_start(&wlan);
	mutex_unlock(&wlan.lock);
	if (ret)
		return ret;

	netif_start_queue(ndev);
	return 0;
}

static int connsys_wlan_ndo_stop(struct net_device *ndev)
{
	netif_stop_queue(ndev);
	wlan_finish_scan(&wlan, true);
	cancel_work_sync(&wlan.connect_work);
	mutex_lock(&wlan.lock);
	if (wlan.conn_state != WLAN_CONN_IDLE)
		wlan_teardown_connection(&wlan, WLAN_REASON_DEAUTH_LEAVING,
					 true, true, true);
	mutex_unlock(&wlan.lock);
	return 0;
}

static netdev_tx_t connsys_wlan_ndo_xmit(struct sk_buff *skb,
					 struct net_device *ndev)
{
	if (!wlan.fw_ready || wlan.conn_state != WLAN_CONN_CONNECTED ||
	    skb_queue_len(&wlan.tx_queue) >= 128) {
		ndev->stats.tx_dropped++;
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	skb_queue_tail(&wlan.tx_queue, skb);
	schedule_work(&wlan.tx_work);
	return NETDEV_TX_OK;
}

static const struct net_device_ops connsys_wlan_netdev_ops = {
	.ndo_open		= connsys_wlan_ndo_open,
	.ndo_stop		= connsys_wlan_ndo_stop,
	.ndo_start_xmit		= connsys_wlan_ndo_xmit,
	.ndo_validate_addr	= eth_validate_addr,
};

static int connsys_wlan_op_change_vif(struct wiphy *wiphy,
				      struct net_device *ndev,
				      enum nl80211_iftype type,
				      struct vif_params *params)
{
	switch (type) {
	case NL80211_IFTYPE_STATION:
		ndev->ieee80211_ptr->iftype = type;
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

static int connsys_wlan_op_scan(struct wiphy *wiphy,
				struct cfg80211_scan_request *request)
{
	struct cmd_scan_req *cmd;
	int ret;

	mutex_lock(&wlan.lock);
	if (!wlan.fw_ready) {
		ret = wlan_hw_start(&wlan);
		if (ret) {
			mutex_unlock(&wlan.lock);
			return ret;
		}
	}
	if (wlan.scan_req) {
		mutex_unlock(&wlan.lock);
		return -EBUSY;
	}

	cmd = kzalloc(sizeof(*cmd), GFP_KERNEL);
	if (!cmd) {
		mutex_unlock(&wlan.lock);
		return -ENOMEM;
	}

	cmd->seq_num = ++wlan.scan_seq;
	cmd->network_type = NET_TYPE_AIS;
	cmd->scan_type = SCAN_TYPE_ACTIVE;
	if (request->n_ssids > 0 && request->ssids[0].ssid_len > 0) {
		cmd->ssid_type = SCAN_SSID_WILDCARD | SCAN_SSID_SPECIFIED;
		cmd->ssid_len = min_t(u8, request->ssids[0].ssid_len,
				      IEEE80211_MAX_SSID_LEN);
		memcpy(cmd->ssid, request->ssids[0].ssid, cmd->ssid_len);
	} else {
		cmd->ssid_type = SCAN_SSID_WILDCARD;
	}
	cmd->channel_type = wlan.has_5g ? SCAN_CHANNEL_FULL : SCAN_CHANNEL_2G4;

	wlan.scan_req = request;
	wlan.scan_bsses = 0;

	ret = wlan_send_cmd(&wlan, CMD_ID_SCAN_REQ, 1, cmd, sizeof(*cmd));
	kfree(cmd);
	if (ret) {
		wlan.scan_req = NULL;
		mutex_unlock(&wlan.lock);
		return ret;
	}

	schedule_delayed_work(&wlan.scan_timeout_work, msecs_to_jiffies(10000));
	mutex_unlock(&wlan.lock);

	dev_info(wlan.cd->dev, "WLAN scan started (seq=%u, 5G=%d)\n",
		 wlan.scan_seq, wlan.has_5g);
	return 0;
}

static int connsys_wlan_op_connect(struct wiphy *wiphy,
				   struct net_device *ndev,
				   struct cfg80211_connect_params *sme)
{
	if (!sme->ssid || !sme->ssid_len ||
	    sme->ssid_len > IEEE80211_MAX_SSID_LEN)
		return -EINVAL;

	mutex_lock(&wlan.lock);
	memset(&wlan.conn_req, 0, sizeof(wlan.conn_req));
	wlan.conn_req.ssid_len = sme->ssid_len;
	memcpy(wlan.conn_req.ssid, sme->ssid, sme->ssid_len);
	if (sme->bssid) {
		memcpy(wlan.conn_req.bssid, sme->bssid, ETH_ALEN);
		wlan.conn_req.has_bssid = true;
	}
	wlan.conn_req.chan = sme->channel;

	if (sme->crypto.wpa_versions & NL80211_WPA_VERSION_2)
		wlan.conn_req.auth_mode = AUTH_MODE_WPA2_PSK;
	else if (sme->crypto.wpa_versions & NL80211_WPA_VERSION_1)
		wlan.conn_req.auth_mode = AUTH_MODE_WPA_PSK;
	else
		wlan.conn_req.auth_mode = AUTH_MODE_OPEN;

	if (sme->crypto.n_ciphers_pairwise > 0) {
		if (sme->crypto.ciphers_pairwise[0] == WLAN_CIPHER_SUITE_CCMP)
			wlan.conn_req.enc_status = ENC_STATUS_CCMP;
		else if (sme->crypto.ciphers_pairwise[0] == WLAN_CIPHER_SUITE_TKIP)
			wlan.conn_req.enc_status = ENC_STATUS_TKIP;
		else
			wlan.conn_req.enc_status = ENC_STATUS_DISABLED;
	} else {
		wlan.conn_req.enc_status = ENC_STATUS_DISABLED;
	}

	if (sme->ie && sme->ie_len) {
		wlan.conn_req.ie_len = min_t(size_t, sme->ie_len,
					     sizeof(wlan.conn_req.ie));
		memcpy(wlan.conn_req.ie, sme->ie, wlan.conn_req.ie_len);
	}
	mutex_unlock(&wlan.lock);

	schedule_work(&wlan.connect_work);
	return 0;
}

static int connsys_wlan_op_disconnect(struct wiphy *wiphy,
				      struct net_device *ndev,
				      u16 reason_code)
{
	cancel_work_sync(&wlan.connect_work);
	mutex_lock(&wlan.lock);
	wlan_teardown_connection(&wlan, reason_code, true, true, true);
	mutex_unlock(&wlan.lock);
	return 0;
}

static int connsys_wlan_op_add_key(struct wiphy *wiphy,
				   struct net_device *ndev, int link_id,
				   u8 key_index, bool pairwise,
				   const u8 *mac_addr,
				   struct key_params *params)
{
	struct cmd_802_11_key cmd;

	if (!wlan.fw_ready)
		return -ENETDOWN;
	if (!params || !params->key || params->key_len > sizeof(cmd.key_material))
		return -EINVAL;

	memset(&cmd, 0, sizeof(cmd));
	cmd.add_remove = 1;
	cmd.net_type = NET_TYPE_AIS;
	cmd.key_id = key_index;
	cmd.key_len = params->key_len;

	if (pairwise) {
		cmd.key_type = 1;
		cmd.tx_key = 1;
		memcpy(cmd.peer_addr, mac_addr ? mac_addr : wlan.conn_bssid, ETH_ALEN);
	} else {
		cmd.key_type = 0;
		cmd.tx_key = 0;
		eth_broadcast_addr(cmd.peer_addr);
	}

	switch (params->cipher) {
	case WLAN_CIPHER_SUITE_CCMP:
		cmd.alg_id = CIPHER_SUITE_CCMP;
		memcpy(cmd.key_material, params->key, params->key_len);
		break;
	case WLAN_CIPHER_SUITE_TKIP:
		cmd.alg_id = CIPHER_SUITE_TKIP;
		memcpy(cmd.key_material, params->key, params->key_len);
		if (params->key_len == 32) {
			/* MT6755 FW expects swapped TKIP TX/RX MIC halves */
			memcpy(&cmd.key_material[16], &params->key[24], 8);
			memcpy(&cmd.key_material[24], &params->key[16], 8);
		}
		break;
	case WLAN_CIPHER_SUITE_WEP40:
		cmd.alg_id = CIPHER_SUITE_WEP40;
		memcpy(cmd.key_material, params->key, params->key_len);
		break;
	case WLAN_CIPHER_SUITE_WEP104:
		cmd.alg_id = CIPHER_SUITE_WEP104;
		memcpy(cmd.key_material, params->key, params->key_len);
		break;
	default:
		return -EOPNOTSUPP;
	}

	if (params->seq && params->seq_len)
		memcpy(cmd.key_rsc, params->seq,
		       min_t(size_t, params->seq_len, sizeof(cmd.key_rsc)));

	dev_info(wlan.cd->dev,
		 "WLAN add_key idx=%u pairwise=%d alg=%u len=%u peer=%pM\n",
		 key_index, pairwise, cmd.alg_id, cmd.key_len, cmd.peer_addr);

	return wlan_send_cmd(&wlan, CMD_ID_ADD_REMOVE_KEY, 1, &cmd, sizeof(cmd));
}

static int connsys_wlan_op_del_key(struct wiphy *wiphy,
				   struct net_device *ndev, int link_id,
				   u8 key_index, bool pairwise,
				   const u8 *mac_addr)
{
	struct cmd_802_11_key cmd;

	if (!wlan.fw_ready)
		return 0;

	memset(&cmd, 0, sizeof(cmd));
	cmd.add_remove = 0;
	cmd.net_type = NET_TYPE_AIS;
	cmd.key_id = key_index;
	cmd.key_type = pairwise ? 1 : 0;
	if (pairwise && mac_addr)
		memcpy(cmd.peer_addr, mac_addr, ETH_ALEN);
	else
		eth_broadcast_addr(cmd.peer_addr);

	return wlan_send_cmd(&wlan, CMD_ID_ADD_REMOVE_KEY, 1, &cmd, sizeof(cmd));
}

static int connsys_wlan_op_set_default_key(struct wiphy *wiphy,
					   struct net_device *ndev, int link_id,
					   u8 key_index, bool unicast,
					   bool multicast)
{
	return 0;
}

static int connsys_wlan_op_get_station(struct wiphy *wiphy,
				       struct net_device *ndev,
				       const u8 *mac,
				       struct station_info *sinfo)
{
	if (wlan.conn_state != WLAN_CONN_CONNECTED ||
	    !ether_addr_equal(mac, wlan.conn_bssid))
		return -ENOENT;

	sinfo->filled = BIT_ULL(NL80211_STA_INFO_SIGNAL) |
			BIT_ULL(NL80211_STA_INFO_TX_PACKETS) |
			BIT_ULL(NL80211_STA_INFO_RX_PACKETS);
	sinfo->signal = (s8)((int)wlan.conn_rcpi / 2 - 110);
	sinfo->tx_packets = ndev->stats.tx_packets;
	sinfo->rx_packets = ndev->stats.rx_packets;
	return 0;
}

static int connsys_wlan_op_set_power_mgmt(struct wiphy *wiphy,
					  struct net_device *ndev,
					  bool enabled, int timeout)
{
	struct cmd_ps_profile ps = {
		.net_type_idx = NET_TYPE_AIS,
		.ps_profile = enabled ? 2 : 0,
	};

	if (!wlan.fw_ready)
		return 0;

	return wlan_send_cmd(&wlan, CMD_ID_POWER_SAVE_MODE, 1, &ps, sizeof(ps));
}

static const struct cfg80211_ops connsys_wlan_cfg80211_ops = {
	.change_virtual_intf	= connsys_wlan_op_change_vif,
	.scan			= connsys_wlan_op_scan,
	.connect		= connsys_wlan_op_connect,
	.disconnect		= connsys_wlan_op_disconnect,
	.add_key		= connsys_wlan_op_add_key,
	.del_key		= connsys_wlan_op_del_key,
	.set_default_key	= connsys_wlan_op_set_default_key,
	.get_station		= connsys_wlan_op_get_station,
	.set_power_mgmt		= connsys_wlan_op_set_power_mgmt,
};

/* ------------------------------------------------------------------ */
/* Registration                                                       */
/* ------------------------------------------------------------------ */

static void connsys_wlan_setup(struct net_device *ndev)
{
	ether_setup(ndev);
	ndev->netdev_ops = &connsys_wlan_netdev_ops;
	ndev->needs_free_netdev = true;
	ndev->watchdog_timeo = CONNSYS_WLAN_TX_TIMEOUT;
	ndev->priv_flags |= IFF_TX_SKB_SHARING;
}

int connsys_wlan_init(struct connsys_dev *cd)
{
	struct device_node *hif_np;
	struct net_device *ndev;
	struct wireless_dev *wdev;
	struct wiphy *wiphy;
	int ret;

	memset(&wlan, 0, sizeof(wlan));
	wlan.cd = cd;
	mutex_init(&wlan.lock);
	mutex_init(&wlan.hif_lock);
	skb_queue_head_init(&wlan.tx_queue);
	init_completion(&wlan.evt_done);
	init_completion(&wlan.ch_grant_done);
	init_completion(&wlan.auth_done);
	init_completion(&wlan.assoc_done);
	INIT_WORK(&wlan.rx_work, wlan_rx_work);
	INIT_WORK(&wlan.tx_work, wlan_tx_work);
	INIT_WORK(&wlan.connect_work, wlan_connect_work);
	INIT_WORK(&wlan.disconnect_work, wlan_disconnect_work);
	INIT_DELAYED_WORK(&wlan.scan_timeout_work, wlan_scan_timeout_work);

	hif_np = of_find_compatible_node(NULL, NULL, "mediatek,mt6755-wifi-hif");
	if (hif_np) {
		wlan.hif_base = of_iomap(hif_np, 0);
		wlan.hif_irq = irq_of_parse_and_map(hif_np, 0);
		of_node_put(hif_np);
		dev_info(cd->dev, "WLAN AHB HIF mapped=%d irq=%d\n",
			 !!wlan.hif_base, wlan.hif_irq);
	}

	wiphy = wiphy_new_nm(&connsys_wlan_cfg80211_ops, 0, "mtk-connsys");
	if (!wiphy)
		return -ENOMEM;

	set_wiphy_dev(wiphy, cd->dev);
	wiphy->interface_modes = BIT(NL80211_IFTYPE_STATION);
	wiphy->bands[NL80211_BAND_2GHZ] = &connsys_wlan_band_2ghz;
	wiphy->bands[NL80211_BAND_5GHZ] = &connsys_wlan_band_5ghz;
	wiphy->cipher_suites = connsys_wlan_ciphers;
	wiphy->n_cipher_suites = ARRAY_SIZE(connsys_wlan_ciphers);
	wiphy->signal_type = CFG80211_SIGNAL_TYPE_MBM;
	wiphy->max_scan_ssids = 1;
	wiphy->max_scan_ie_len = 0;

	ret = wiphy_register(wiphy);
	if (ret) {
		wiphy_free(wiphy);
		return ret;
	}

	ndev = alloc_netdev_mqs(sizeof(struct wireless_dev), CONNSYS_WLAN_NAME,
				NET_NAME_ENUM, connsys_wlan_setup, 1, 1);
	if (!ndev) {
		ret = -ENOMEM;
		goto err_wiphy;
	}

	wdev = netdev_priv(ndev);
	wdev->wiphy = wiphy;
	wdev->iftype = NL80211_IFTYPE_STATION;
	ndev->ieee80211_ptr = wdev;
	eth_hw_addr_random(ndev);
	ndev->addr_assign_type = NET_ADDR_RANDOM;
	SET_NETDEV_DEV(ndev, cd->dev);

	ret = register_netdev(ndev);
	if (ret) {
		free_netdev(ndev);
		goto err_wiphy;
	}

	wlan.wiphy = wiphy;
	wlan.ndev = ndev;
	netif_carrier_off(ndev);

	dev_info(cd->dev, "cfg80211 wlan0 registered (AHB HIF FullMAC)\n");
	return 0;

err_wiphy:
	wiphy_unregister(wiphy);
	wiphy_free(wiphy);
	return ret;
}

void connsys_wlan_exit(struct connsys_dev *cd)
{
	cancel_delayed_work_sync(&wlan.scan_timeout_work);
	cancel_work_sync(&wlan.connect_work);
	cancel_work_sync(&wlan.disconnect_work);
	cancel_work_sync(&wlan.tx_work);
	cancel_work_sync(&wlan.rx_work);
	skb_queue_purge(&wlan.tx_queue);

	if (wlan.irq_requested && wlan.hif_irq > 0) {
		free_irq(wlan.hif_irq, &wlan);
		wlan.irq_requested = false;
	}
	if (wlan.hif_base) {
		iounmap(wlan.hif_base);
		wlan.hif_base = NULL;
	}
	if (wlan.ndev) {
		unregister_netdev(wlan.ndev);
		wlan.ndev = NULL;
	}
	if (wlan.wiphy) {
		wiphy_unregister(wlan.wiphy);
		wiphy_free(wlan.wiphy);
		wlan.wiphy = NULL;
	}
}

void connsys_wlan_rx(struct connsys_dev *cd)
{
	/* MT6755 WLAN uses the dedicated AHB HIF (0x180f0000), not STP */
	connsys_stp_flush(cd, CONNSYS_STP_WIFI);
}

struct net_device *connsys_wlan_netdev(struct connsys_dev *cd)
{
	return wlan.ndev;
}

void connsys_wlan_set_debug_level(unsigned int level)
{
	wlan.dbg = min(level, 3u);
}

int connsys_wlan_set_p2p_mode(struct net_device *ndev, bool enable, bool ap)
{
	return 0;
}
