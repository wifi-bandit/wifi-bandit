/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mt_dev.h"
#include "mt_usb.h"

typedef void (*beacon_cb)(void *, const uint8_t *, size_t, int, int);
struct survey {
	mt_usb *usb;
	mt_dev *dev;
	pthread_mutex_t lock;
	int frequency;
	int next_channel;
	beacon_cb beacon;
	void *context;
};

static void receive(void *context, const uint8_t *bytes, size_t length)
{
	struct survey *s = context;
	uint8_t buffer[16384];
	struct mt_rx_info rx;

	if (length > sizeof(buffer)) return;
	pthread_mutex_lock(&s->lock);
	/* frequency is zero while tuning, initializing, or closing. */
	if (s->frequency) {
		memcpy(buffer, bytes, length);
		if (!mt_dev_parse_rx(s->dev, buffer, length, &rx))
			s->beacon(s->context, rx.frame, rx.len, rx.signal, s->frequency);
	}
	pthread_mutex_unlock(&s->lock);
}

static void set_frequency(struct survey *s, int frequency)
{
	pthread_mutex_lock(&s->lock);
	s->frequency = frequency;
	pthread_mutex_unlock(&s->lock);
}

void survey_close(struct survey *s)
{
	set_frequency(s, 0);
	mt_dev_close(s->dev);
	mt_usb_close(s->usb);
	pthread_mutex_destroy(&s->lock);
	free(s);
}

struct survey *survey_open(beacon_cb beacon, void *ctx, char *error, size_t size)
{
	struct survey *s = calloc(1, sizeof(*s));
	if (!s) return NULL;
	if (pthread_mutex_init(&s->lock, NULL)) { free(s); return NULL; }
	s->beacon = beacon;
	s->context = ctx;
	int ret = mt_usb_open(&s->usb, error, size);
	if (!ret)
		ret = mt_dev_open(&s->dev, s->usb, receive, s, error, size);
	if (!ret) {
		ret = mt_dev_start(s->dev);
		if (ret) snprintf(error, size, "Cannot start the USB radio (%d).", ret);
	}
	if (ret) {
		survey_close(s);
		return NULL;
	}
	return s;
}

int survey_next_channel(struct survey *s, char *error, size_t size)
{
	struct mt_chan_info ch;
	if (mt_dev_gone(s->dev)) {
		snprintf(error, size, "USB adapter disconnected. Reconnect it and retry Live.");
		return -ENODEV;
	}
	mt_dev_channel_info(s->dev, s->next_channel, &ch);
	set_frequency(s, 0);
	int ret = mt_dev_set_channel(s->dev, ch.freq, MT_WIDTH_20, ch.freq, true);
	if (ret) {
		snprintf(error, size, "Cannot tune the USB adapter to %d MHz (%d).", ch.freq, ret);
		return ret;
	}
	set_frequency(s, ch.freq);
	s->next_channel = (s->next_channel + 1) % mt_dev_channel_count(s->dev);
	return 0;
}
