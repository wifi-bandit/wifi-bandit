/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The hardware interface the 802.11 layer uses. Everything behind it is
 * MT76x2U specific; nothing in front of it includes a Linux compat header.
 */
#ifndef MT76_OSX_DEV_H
#define MT76_OSX_DEV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct mt_usb;
typedef struct mt_dev mt_dev;

enum mt_band { MT_BAND_2G, MT_BAND_5G };
enum mt_width { MT_WIDTH_20, MT_WIDTH_40, MT_WIDTH_80 };

struct mt_chan_info {
	enum mt_band band;
	uint8_t number;
	uint16_t freq;
	bool radar;		/* DFS channel: never transmit while scanning */
	bool no_ir;		/* do not initiate radiation: passive scan only */
	int max_power_dbm;
};

struct mt_rx_info {
	uint8_t *frame;		/* 802.11 header onwards, padding removed */
	size_t len;
	int8_t signal;		/* dBm, best chain */
};

/*
 * Receive transfers are started before the hardware is initialised and stopped
 * only after the MAC has been shut down: the chip cannot drain its receive
 * queue otherwise, and stays stuck for the next session. rx_cb runs on the USB
 * queue and may be called before mt_dev_open() returns.
 */
typedef void (*mt_dev_rx_cb)(void *ctx, const uint8_t *data, size_t len);
int mt_dev_open(mt_dev **out, struct mt_usb *usb,
		mt_dev_rx_cb rx_cb, void *ctx, char *err, size_t errlen);
void mt_dev_close(mt_dev *d);
bool mt_dev_gone(const mt_dev *d);
int mt_dev_channel_count(const mt_dev *d);
void mt_dev_channel_info(const mt_dev *d, int i, struct mt_chan_info *out);

int mt_dev_start(mt_dev *d);
/* center_freq1 is the centre of the whole 20/40/80 MHz block. */
int mt_dev_set_channel(mt_dev *d, int freq, enum mt_width width,
		       int center_freq1, bool scanning);
/* buf is one bulk IN transfer; it is modified in place. */
int mt_dev_parse_rx(mt_dev *d, uint8_t *buf, size_t len, struct mt_rx_info *out);

#endif
