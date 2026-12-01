/* SPDX-License-Identifier: GPL-3.0-or-later AND BSD-3-Clause-Clear */
/*
 * Device bring-up and MAC programming for MT76x2U.
 *
 * Power-on, firmware load, PHY, calibration and EEPROM handling are the
 * unmodified upstream files in third_party/mt76. The functions here replace
 * the parts of mt76x02_mac.c, mt76x02_util.c and mt76x2/usb_main.c that are
 * tied to mac80211. They are ported from those files (BSD-3-Clause-Clear,
 * Copyright (C) Felix Fietkau, Lorenzo Bianconi, Stanislaw Gruszka).
 */
#include "mt76x2u.h"
#include "mt76x02_eeprom.h"
#include "mt76x02_phy.h"
#include "mt76x02_usb.h"
#include "eeprom.h"

#include "mt_bus.h"
#include "mt_dev.h"
#include "../usb/mt_usb.h"

#define RX_URBS		32
#define RX_URB_SIZE	16384

/* Conservative regulatory ceiling applied on every channel. */
#define MAX_REG_POWER_DBM	20

static const u8 chan_2g[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 };
static const u8 chan_5g[] = {
	36, 40, 44, 48, 52, 56, 60, 64,
	100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
	149, 153, 157, 161, 165,
};

#define N_2G	((int)ARRAY_SIZE(chan_2g))
#define N_5G	((int)ARRAY_SIZE(chan_5g))

struct mt_dev {
	struct mt76x02_dev x; /* must be first */
	struct ieee80211_hw hw;
	struct wiphy wiphy;
	struct device device;
	struct ieee80211_channel channels[N_2G + N_5G];
	u8 mcu_resp[MCU_RESP_URB_SIZE];
	struct mt76_queue tx_queues[5];
	int avg_rssi;
	bool initialized;
};

static mt_dev *to_mt_dev(struct mt76x02_dev *x)
{
	return container_of(x, struct mt_dev, x);
}

/* Hooks called from the vendored usb_init.c */

int mt76x02_init_device(struct mt76x02_dev *dev)
{
	mt_dev *d = to_mt_dev(dev);

	dev->slottime = 9;
	dev->mphy.chainmask = 0x202;
	dev->mphy.antenna_mask = 3;
	dev->mphy.sband_2g.sband.channels = d->channels;
	dev->mphy.sband_2g.sband.n_channels = N_2G;
	dev->mphy.sband_5g.sband.channels = d->channels + N_2G;
	dev->mphy.sband_5g.sband.n_channels = N_5G;
	return 0;
}

int mt76u_alloc_queues(struct mt76_dev *dev)
{
	(void)dev;
	return 0;
}

void mt76u_queues_deinit(struct mt76_dev *dev)
{
	(void)dev;
}

int mt76_register_device(struct mt76_dev *dev, bool vht,
			 struct ieee80211_rate *rates, int n_rates)
{
	(void)dev;
	(void)vht;
	(void)rates;
	(void)n_rates;
	return 0;
}

void mt76x02_init_debugfs(struct mt76x02_dev *dev)
{
	(void)dev;
}

/* A station never sends beacons. */
void mt76x02u_init_beacon_config(struct mt76x02_dev *dev)
{
	(void)dev;
}

/* Only the mt76x2u_ops table in usb_main.c needs the rate table. */
struct ieee80211_rate mt76x02_rates[12];

int mt76_get_min_avg_rssi(struct mt76_dev *dev, u8 phy_idx)
{
	mt_dev *d = to_mt_dev(container_of(dev, struct mt76x02_dev, mt76));

	(void)phy_idx;
	return d->avg_rssi;
}

/* Radar detection is for access points. */
void mt76x02_phy_dfs_adjust_agc(struct mt76x02_dev *dev);
void mt76x02_phy_dfs_adjust_agc(struct mt76x02_dev *dev)
{
	(void)dev;
}

/* MAC tables */

void mt76x02_mac_set_bssid(struct mt76x02_dev *dev, u8 idx, const u8 *addr)
{
	idx &= 7;
	mt76_wr(dev, MT_MAC_APC_BSSID_L(idx), get_unaligned_le32(addr));
	mt76_rmw_field(dev, MT_MAC_APC_BSSID_H(idx), MT_MAC_APC_BSSID_H_ADDR,
		       get_unaligned_le16(addr + 4));
}

void mt76x02_mac_setaddr(struct mt76x02_dev *dev, const u8 *addr)
{
	static const u8 null_addr[ETH_ALEN] = {};
	static const u8 zero[ETH_ALEN] = {};
	int i;

	memcpy(dev->mphy.macaddr, addr, ETH_ALEN);

	if ((dev->mphy.macaddr[0] & 1) ||
	    !memcmp(dev->mphy.macaddr, zero, ETH_ALEN)) {
		arc4random_buf(dev->mphy.macaddr, ETH_ALEN);
		dev->mphy.macaddr[0] &= 0xfe;
		dev->mphy.macaddr[0] |= 0x02;
		mt_log(MT_LOG_WARN, "invalid MAC in EEPROM, using a random one");
	}

	mt76_wr(dev, MT_MAC_ADDR_DW0, get_unaligned_le32(dev->mphy.macaddr));
	mt76_wr(dev, MT_MAC_ADDR_DW1,
		get_unaligned_le16(dev->mphy.macaddr + 4) |
		FIELD_PREP(MT_MAC_ADDR_DW1_U2ME_MASK, 0xff));

	mt76_wr(dev, MT_MAC_BSSID_DW0,
		get_unaligned_le32(dev->mphy.macaddr));
	mt76_wr(dev, MT_MAC_BSSID_DW1,
		get_unaligned_le16(dev->mphy.macaddr + 4) |
		FIELD_PREP(MT_MAC_BSSID_DW1_MBSS_MODE, 3) |
		MT_MAC_BSSID_DW1_MBSS_LOCAL_BIT);
	mt76_rmw_field(dev, MT_MAC_BSSID_DW1, MT_MAC_BSSID_DW1_MBEACON_N, 7);

	for (i = 0; i < 16; i++)
		mt76x02_mac_set_bssid(dev, i, null_addr);
}

void mt76x02_mac_wcid_setup(struct mt76x02_dev *dev, u8 idx, u8 vif_idx,
			    u8 *mac)
{
	u8 addr[8] = {};
	u32 attr;

	attr = FIELD_PREP(MT_WCID_ATTR_BSS_IDX, vif_idx & 7) |
	       FIELD_PREP(MT_WCID_ATTR_BSS_IDX_EXT, !!(vif_idx & 8));

	mt76_wr(dev, MT_WCID_ATTR(idx), attr);

	if (idx >= 128)
		return;

	if (mac)
		memcpy(addr, mac, ETH_ALEN);

	mt76_wr_copy(dev, MT_WCID_ADDR(idx), addr, sizeof(addr));
}

static void shared_key_write(struct mt76x02_dev *dev, u8 vif_idx, u8 key_idx,
			     u32 cipher, const u8 key_data[32])
{
	u32 val;

	val = mt76_rr(dev, MT_SKEY_MODE(vif_idx));
	val &= ~(MT_SKEY_MODE_MASK << MT_SKEY_MODE_SHIFT(vif_idx, key_idx));
	val |= cipher << MT_SKEY_MODE_SHIFT(vif_idx, key_idx);
	mt76_wr(dev, MT_SKEY_MODE(vif_idx), val);

	mt76_wr_copy(dev, MT_SKEY(vif_idx, key_idx), key_data, 32);
}

/* usb_init.c calls this with a NULL key to clear the table. */
int mt76x02_mac_shared_key_setup(struct mt76x02_dev *dev, u8 vif_idx,
				 u8 key_idx, struct ieee80211_key_conf *key)
{
	static const u8 zero[32] = {};

	(void)key;
	shared_key_write(dev, vif_idx, key_idx, MT76X02_CIPHER_NONE, zero);
	return 0;
}

static void mac_reset_counters(struct mt76x02_dev *dev)
{
	int i;

	mt76_rr(dev, MT_RX_STAT_0);
	mt76_rr(dev, MT_RX_STAT_1);
	mt76_rr(dev, MT_RX_STAT_2);
	mt76_rr(dev, MT_TX_STA_0);
	mt76_rr(dev, MT_TX_STA_1);
	mt76_rr(dev, MT_TX_STA_2);

	for (i = 0; i < 16; i++)
		mt76_rr(dev, MT_TX_AGG_CNT(i));

	for (i = 0; i < 16; i++)
		mt76_rr(dev, MT_TX_STAT_FIFO);
}

static void mac_cc_reset(struct mt76x02_dev *dev)
{
	mt76_wr(dev, MT_CH_TIME_CFG,
		MT_CH_TIME_CFG_TIMER_EN |
		MT_CH_TIME_CFG_TX_AS_BUSY |
		MT_CH_TIME_CFG_RX_AS_BUSY |
		MT_CH_TIME_CFG_NAV_AS_BUSY |
		MT_CH_TIME_CFG_EIFS_AS_BUSY |
		MT_CH_CCA_RC_EN |
		FIELD_PREP(MT_CH_TIME_CFG_CH_TIMER_CLR, 1));

	mt76_rr(dev, MT_CH_BUSY);
	mt76_rr(dev, MT_CH_IDLE);
}

/*
 * Called by usb_phy.c after calibration. This port does not run the adaptive
 * energy-detect monitor, so only the static setup of mt76x02_edcca_init().
 */
void mt76x02_edcca_init(struct mt76x02_dev *dev)
{
	u32 data;

	mt76_set(dev, MT_TX_LINK_CFG, MT_TX_CFACK_EN);
	mt76_clear(dev, MT_TXOP_CTRL_CFG, MT_TXOP_ED_CCA_EN);
	mt76_wr(dev, MT_BBP(AGC, 2), 0x00007070);
	mt76_set(dev, MT_TXOP_HLDR_ET, MT_TXOP_HLDR_TX40M_BLK_EN);

	mt76_set(dev, MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX);
	mt76_clear(dev, MT_AUTO_RSP_CFG, MT_AUTO_RSP_EN);
	data = mt76_rr(dev, MT_TX_PIN_CFG);
	data |= MT_TX_PIN_CFG_TXANT | MT_TX_PIN_CFG_RXANT |
		MT_TX_PIN_RFTR_EN | MT_TX_PIN_TRSW_EN;
	mt76_wr(dev, MT_TX_PIN_CFG, data);
}

/* Lifecycle */

static void init_channels(mt_dev *d)
{
	int i;

	for (i = 0; i < N_2G + N_5G; i++) {
		struct ieee80211_channel *c = &d->channels[i];

		if (i < N_2G) {
			c->band = NL80211_BAND_2GHZ;
			c->hw_value = chan_2g[i];
			c->center_freq = 2407 + 5 * c->hw_value;
			if (c->hw_value >= 12)
				c->flags |= IEEE80211_CHAN_NO_IR;
		} else {
			c->band = NL80211_BAND_5GHZ;
			c->hw_value = chan_5g[i - N_2G];
			c->center_freq = 5000 + 5 * c->hw_value;
			if (c->hw_value >= 52 && c->hw_value <= 144)
				c->flags |= IEEE80211_CHAN_RADAR |
					    IEEE80211_CHAN_NO_IR;
		}
		c->dfs_state = NL80211_DFS_USABLE;
		c->max_reg_power = MAX_REG_POWER_DBM;
		c->max_power = MAX_REG_POWER_DBM;
	}
}

int mt_dev_open(mt_dev **out, struct mt_usb *usb,
		mt_dev_rx_cb rx_cb, void *ctx, char *err, size_t errlen)
{
	mt_dev *d = calloc(1, sizeof(*d));
	struct mt76x02_dev *dev;
	u32 rev;
	int ret;

	if (!d)
		return -ENOMEM;
	dev = &d->x;
	init_channels(d);

	d->hw.wiphy = &d->wiphy;
	d->hw.priv = dev;
	dev->mt76.hw = &d->hw;
	dev->mt76.dev = &d->device;
	dev->mt76.phy.dev = &dev->mt76;
	dev->mt76.bus = &mt_usb_bus_ops;
	dev->mt76.transport = usb;
	dev->mt76.usb.data_len = sizeof(dev->mt76.usb.data);
	dev->mt76.usb.mcu.data = d->mcu_resp;
	mt76x02u_init_mcu(&dev->mt76);

	rev = mt76_rr(dev, MT_ASIC_VERSION);
	if (rev == ~0u || rev == 0) {
		snprintf(err, errlen, "cannot read the ASIC version register");
		free(d);
		return -EIO;
	}
	dev->mt76.rev = rev;
	mt_log(MT_LOG_INFO, "ASIC revision %08x", rev);
	if (!is_mt76x2(dev)) {
		snprintf(err, errlen, "chip %04x is not an MT76x2", rev >> 16);
		free(d);
		return -ENODEV;
	}

	ret = mt_usb_rx_start(usb, MT_EP_IN_PKT_RX, RX_URBS, RX_URB_SIZE,
			      rx_cb, ctx);
	if (ret) {
		snprintf(err, errlen, "cannot start USB receive: %s",
			 strerror(-ret));
		free(d);
		return ret;
	}

	/* On failure this already runs mt76x2u_cleanup(). */
	ret = mt76x2u_register_device(dev);
	if (ret < 0) {
		snprintf(err, errlen, "hardware initialisation failed: %s",
			 strerror(-ret));
		mt_usb_rx_stop(usb);
		free(d);
		return ret;
	}
	d->initialized = true;
	set_bit(MT76_STATE_INITIALIZED, &dev->mphy.state);
	mt76x2_init_txpower(dev, &dev->mphy.sband_2g.sband);
	mt76x2_init_txpower(dev, &dev->mphy.sband_5g.sband);

	*out = d;
	return 0;
}

void mt_dev_close(mt_dev *d)
{
	if (!d)
		return;
	if (d->initialized && !mt_dev_gone(d)) {
		clear_bit(MT76_STATE_RUNNING, &d->x.mphy.state);
		mt76x2u_cleanup(&d->x);
	}
	mt_usb_rx_stop(d->x.mt76.transport);
	free(d);
}

bool mt_dev_gone(const mt_dev *d)
{
	return test_bit(MT76_REMOVED, &d->x.mphy.state) ||
	       mt_usb_gone(d->x.mt76.transport);
}

int mt_dev_channel_count(const mt_dev *d)
{
	(void)d;
	return N_2G + N_5G;
}

void mt_dev_channel_info(const mt_dev *d, int i, struct mt_chan_info *out)
{
	const struct ieee80211_channel *c = &d->channels[i];

	out->band = c->band == NL80211_BAND_2GHZ ? MT_BAND_2G : MT_BAND_5G;
	out->number = c->hw_value;
	out->freq = c->center_freq;
	out->radar = c->flags & IEEE80211_CHAN_RADAR;
	out->no_ir = c->flags & IEEE80211_CHAN_NO_IR;
	out->max_power_dbm = c->max_power;
}

static int mt_dev_find_channel(const mt_dev *d, int freq)
{
	int i;

	for (i = 0; i < N_2G + N_5G; i++)
		if (d->channels[i].center_freq == freq)
			return i;
	return -1;
}

int mt_dev_set_channel(mt_dev *d, int freq, enum mt_width width,
		       int center_freq1, bool scanning)
{
	struct mt76x02_dev *dev = &d->x;
	struct cfg80211_chan_def def = {};
	int i = mt_dev_find_channel(d, freq);
	int err;

	if (i < 0)
		return -EINVAL;

	def.chan = &d->channels[i];
	def.width = width == MT_WIDTH_80 ? NL80211_CHAN_WIDTH_80 :
		    width == MT_WIDTH_40 ? NL80211_CHAN_WIDTH_40 :
		    NL80211_CHAN_WIDTH_20;
	def.center_freq1 = center_freq1 ? center_freq1 : freq;

	if (scanning)
		set_bit(MT76_SCANNING, &dev->mphy.state);
	else
		clear_bit(MT76_SCANNING, &dev->mphy.state);

	/* Half the combined power on each of the two chains, in 0.5 dBm. */
	dev->txpower_conf = def.chan->max_power * 2 - 6;

	mt76x2_mac_stop(dev, false);
	dev->mphy.chandef = def;
	err = mt76x2u_phy_set_channel(dev, &dev->mphy.chandef);
	mac_cc_reset(dev);
	mt76x2_mac_resume(dev);

	return err;
}

int mt_dev_start(mt_dev *d)
{
	struct mt76x02_dev *dev = &d->x;

	/*
	 * mac80211 would run configure_filter() for a station: pass beacons
	 * from every BSS, drop control frames and PS-Poll.
	 */
	dev->mt76.rxfilter &= ~MT_RX_FILTR_CFG_OTHER_BSS;
	dev->mt76.rxfilter |= MT_RX_FILTR_CFG_PSPOLL;

	mac_reset_counters(dev);
	mt76_wr(dev, MT_MAC_SYS_CTRL, MT_MAC_SYS_CTRL_ENABLE_TX);
	if (!__mt76_poll(&dev->mt76, MT_WPDMA_GLO_CFG,
			 MT_WPDMA_GLO_CFG_TX_DMA_BUSY |
			 MT_WPDMA_GLO_CFG_RX_DMA_BUSY, 0, 200000))
		return -ETIMEDOUT;
	mt76_clear(dev, MT_AUTO_RSP_CFG, MT_AUTO_RSP_EN);
	mt76_wr(dev, MT_RX_FILTR_CFG, dev->mt76.rxfilter);
	mt76_wr(dev, MT_MAC_SYS_CTRL,
		MT_MAC_SYS_CTRL_ENABLE_TX | MT_MAC_SYS_CTRL_ENABLE_RX);

	set_bit(MT76_STATE_RUNNING, &dev->mphy.state);
	return 0;
}

int mt_dev_parse_rx(mt_dev *d, uint8_t *buf, size_t n, struct mt_rx_info *out)
{
	struct mt76x02_dev *dev = &d->x;
	struct mt76x02_rxwi rxwi;
	size_t dma_len, avail, len, pad_len = 0;
	u32 rxinfo, ctl;
	u8 *frame;
	int i, nstreams = dev->mphy.chainmask & 0xf;
	int signal = -128;

	memset(out, 0, sizeof(*out));

	if (n < MT_DMA_HDR_LEN + sizeof(rxwi) + MT_FCE_INFO_LEN)
		return -EINVAL;
	dma_len = get_unaligned_le16(buf);
	if (!dma_len || dma_len + MT_DMA_HDR_LEN > n || (dma_len & 3) ||
	    dma_len < sizeof(rxwi))
		return -EINVAL;

	memcpy(&rxwi, buf + MT_DMA_HDR_LEN, sizeof(rxwi));
	frame = buf + MT_DMA_HDR_LEN + sizeof(rxwi);
	avail = dma_len - sizeof(rxwi);

	rxinfo = le32_to_cpu(rxwi.rxinfo);
	ctl = le32_to_cpu(rxwi.ctl);

	if (rxinfo & MT_RXINFO_CRCERR)
		return -EBADMSG;
	if (rxinfo & MT_RXINFO_L2PAD)
		pad_len += 2;

	len = FIELD_GET(MT_RXWI_CTL_MPDU_LEN, ctl);
	/* Live consumes unprotected, unfragmented 802.11 beacon advertisements. */
	if (len < 36 || len + pad_len > avail || frame[0] != 0x80 ||
	    (frame[1] & 0x47) || (rxinfo & (MT_RXINFO_ICVERR | MT_RXINFO_MICERR)) ||
	    FIELD_GET(MT_RXINFO_PN_LEN, rxinfo))
		return -EINVAL;
	if (pad_len) {
		memmove(frame + pad_len, frame, 24);
		frame += pad_len;
	}

	for (i = 0; i < nstreams && i < 2; i++) {
		int s = (s8)rxwi.rssi[i] + dev->cal.rx.rssi_offset[i] -
			dev->cal.rx.lna_gain;

		if (s > signal)
			signal = s;
	}

	out->frame = frame;
	out->len = len;
	out->signal = (s8)max(-128, min(0, signal));
	return 0;
}
