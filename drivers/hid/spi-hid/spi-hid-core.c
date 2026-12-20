// SPDX-License-Identifier: GPL-2.0
/*
 * HID over SPI protocol implementation
 *
 * Copyright (c) 2021 Microsoft Corporation
 * Copyright (c) 2026 Google LLC
 *
 * This code is partly based on "HID over I2C protocol implementation:
 *
 *  Copyright (c) 2012 Benjamin Tissoires <benjamin.tissoires@gmail.com>
 *  Copyright (c) 2012 Ecole Nationale de l'Aviation Civile, France
 *  Copyright (c) 2012 Red Hat, Inc
 *
 *  which in turn is partly based on "USB HID support for Linux":
 *
 *  Copyright (c) 1999 Andreas Gal
 *  Copyright (c) 2000-2005 Vojtech Pavlik <vojtech@suse.cz>
 *  Copyright (c) 2005 Michael Haboustak <mike-@cinci.rr.com> for Concept2, Inc
 *  Copyright (c) 2007-2008 Oliver Neukum
 *  Copyright (c) 2006-2010 Jiri Kosina
 */

#include <linux/cache.h>
#include <linux/completion.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/err.h>
#include <linux/hid.h>
#include <linux/hid-over-spi.h>
#include <linux/input.h>
#include <linux/interrupt.h>
#include <linux/irq.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pm.h>
#include <linux/pm_wakeirq.h>
#include <linux/slab.h>
#include <linux/spi/spi.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/unaligned.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "spi-hid.h"
#include "spi-hid-core.h"

#define CREATE_TRACE_POINTS
#include "spi-hid-trace.h"

/* Protocol constants */
#define SPI_HID_READ_APPROVAL_CONSTANT		0xff
#define SPI_HID_INPUT_HEADER_SYNC_BYTE		0x5a
#define SPI_HID_INPUT_HEADER_VERSION		0x03
#define SPI_HID_SUPPORTED_VERSION		0x0300

#define SPI_HID_OUTPUT_REPORT_CONTENT_ID_DESC_REQUEST	0x00

#define SPI_HID_MAX_RESET_ATTEMPTS	3
#define SPI_HID_RESP_TIMEOUT		1000
#define SPI_HID_RESET_TIMEOUT		1000

/* Protocol message size constants */
#define SPI_HID_READ_APPROVAL_LEN		5
#define SPI_HID_OUTPUT_HEADER_LEN		8

/*
 * SPI_HID_PROTOCOL_V2 constants. The input body header is Content Length
 * (which counts itself and the Content ID) and Content ID; the report type is
 * in the input header. Output reports have a 6-byte header followed by a
 * 4-byte body header: Content Type, Content Length (counting itself and the
 * Content ID) and Content ID.
 */
#define SPI_HID_V2_INPUT_HEADER_VERSION		0x02
#define SPI_HID_V2_OUTPUT_HEADER_VERSION	0x02
#define SPI_HID_V2_SUPPORTED_VERSION		0x0100
#define SPI_HID_V2_INPUT_BODY_HEADER_LEN	3
#define SPI_HID_V2_OUTPUT_HEADER_LEN		6
#define SPI_HID_V2_OUTPUT_BODY_HEADER_LEN	4
#define SPI_HID_V2_CONTENT_LENGTH_OVERHEAD	3

#define SPI_HID_V2_CONTENT_TYPE_COMMAND		0x00
#define SPI_HID_V2_CONTENT_TYPE_SET_FEATURE	0x03
#define SPI_HID_V2_CONTENT_TYPE_GET_FEATURE	0x04
#define SPI_HID_V2_CONTENT_TYPE_OUTPUT_REPORT	0x05

/* SPI_HID_PROTOCOL_V2 device descriptor */
struct spi_hid_v2_dev_descriptor {
	__le16 dev_desc_len;
	__le16 bcd_ver;
	__le16 rep_desc_len;
	__le16 rep_desc_reg;
	__le16 input_reg;
	__le16 max_input_len;
	__le16 output_reg;
	__le16 max_output_len;
	__le16 command_reg;
	__le16 vendor_id;
	__le16 product_id;
	__le16 version_id;
	__le16 flags;
	__le16 reserved;
} __packed;

/* flags */
/*
 * ready flag indicates that the FW is ready to accept commands and
 * requests. The FW becomes ready after sending the report descriptor.
 */
#define SPI_HID_READY	0
/*
 * refresh_in_progress is set to true while the refresh_device worker
 * thread is destroying the old hid device. When this flag is set to
 * true, input reports are dropped.
 */
#define SPI_HID_REFRESH_IN_PROGRESS	1
/*
 * reset_pending indicates that the device is being reset. When this flag
 * is set to true, garbage interrupts triggered during reset will be
 * dropped and will not cause error handling.
 */
#define SPI_HID_RESET_PENDING	2
#define SPI_HID_RESET_RESPONSE	3
#define SPI_HID_CREATE_DEVICE	4
#define SPI_HID_ERROR	5
/*
 * started is set while the HID device is open, i.e. between ll_open and
 * ll_close. Input reports are only forwarded while this flag is set.
 */
#define SPI_HID_STARTED	6
/*
 * dead indicates that the device was powered off after too many failed
 * resets. It stays off until the driver is rebound, even across resume.
 */
#define SPI_HID_DEAD	7

/* Processed data from input report header */
struct spi_hid_input_header {
	u8 version;
	u16 report_length;
	u8 last_fragment_flag;
	u8 sync_const;
};

/* Processed data from an input report */
struct spi_hid_input_report {
	u8 report_type;
	u16 content_length;
	u8 content_id;
	u8 *content;
};

/* Data necessary to send an output report */
struct spi_hid_output_report {
	u8 report_type;
	u16 content_length;
	u8 content_id;
	u8 *content;
};

static struct hid_ll_driver spi_hid_ll_driver;

static void spi_hid_populate_read_approvals(const struct spi_hid_conf *conf,
					    u8 *header_buf, u8 *body_buf)
{
	header_buf[0] = conf->read_opcode;
	put_unaligned_be24(conf->input_report_header_address, &header_buf[1]);
	header_buf[4] = SPI_HID_READ_APPROVAL_CONSTANT;

	body_buf[0] = conf->read_opcode;
	put_unaligned_be24(conf->input_report_body_address, &body_buf[1]);
	body_buf[4] = SPI_HID_READ_APPROVAL_CONSTANT;
}

static void spi_hid_parse_dev_desc(const struct hidspi_dev_descriptor *raw,
				   struct spi_hid_device_descriptor *desc)
{
	desc->hid_version = le16_to_cpu(raw->bcd_ver);
	desc->report_descriptor_length = le16_to_cpu(raw->rep_desc_len);
	desc->max_input_length = le16_to_cpu(raw->max_input_len);
	desc->max_output_length = le16_to_cpu(raw->max_output_len);

	/* FIXME: multi-fragment not supported, field below not used */
	desc->max_fragment_length = le16_to_cpu(raw->max_frag_len);

	desc->vendor_id = le16_to_cpu(raw->vendor_id);
	desc->product_id = le16_to_cpu(raw->product_id);
	desc->version_id = le16_to_cpu(raw->version_id);
	desc->no_output_report_ack = le16_to_cpu(raw->flags) & BIT(0);
}

static bool spi_hid_is_v2(const struct spi_hid *shid)
{
	return shid->conf->protocol == SPI_HID_PROTOCOL_V2;
}

static size_t spi_hid_input_body_header_len(const struct spi_hid *shid)
{
	return spi_hid_is_v2(shid) ? SPI_HID_V2_INPUT_BODY_HEADER_LEN :
				     HIDSPI_INPUT_BODY_HEADER_SIZE;
}

static void spi_hid_populate_input_header(const struct spi_hid *shid,
					  const u8 *buf,
					  struct spi_hid_input_header *header)
{
	if (spi_hid_is_v2(shid)) {
		/*
		 * Byte 0 holds the version and the report type, byte 1 a
		 * fragment ID and the low bits of the length. Fragmented
		 * reports are not supported: treat each report as complete.
		 */
		header->version            = buf[0] & 0xf;
		header->report_length      = ((buf[1] >> 4) | (buf[2] << 4)) * 4;
		header->last_fragment_flag = 1;
		header->sync_const         = buf[3];
		return;
	}

	header->version            = buf[0] & 0xf;
	header->report_length      = (get_unaligned_le16(&buf[1]) & 0x3fff) * 4;
	header->last_fragment_flag = (buf[2] & 0x40) >> 6;
	header->sync_const         = buf[3];
}

static void spi_hid_populate_input_body(const u8 *buf,
					struct spi_hid_input_report *body)
{
	body->report_type = buf[0];
	body->content_length = get_unaligned_le16(&buf[1]);
	body->content_id = buf[3];
}

/* Map a SPI_HID_PROTOCOL_V2 input report type to enum input_report_type. */
static u8 spi_hid_v2_report_type(u8 type)
{
	switch (type) {
	case DATA:
	case RESET_RESPONSE:
	case COMMAND_RESPONSE:
	case GET_FEATURE_RESPONSE:
	case DEVICE_DESCRIPTOR_RESPONSE:
	case REPORT_DESCRIPTOR_RESPONSE:
		/* Same values as in HID over SPI 1.0 */
		return type;
	default:
		return INVALID_INPUT_REPORT_TYPE;
	}
}

static void spi_hid_v2_populate_input_body(const struct spi_hid_input_buf *buf,
					   struct spi_hid_input_report *body)
{
	u16 len = get_unaligned_le16(&buf->body[0]);

	body->report_type = spi_hid_v2_report_type(buf->header[0] >> 4);
	/* A length too small to count itself fails the body length check. */
	body->content_length = len >= SPI_HID_V2_CONTENT_LENGTH_OVERHEAD ?
			       len - SPI_HID_V2_CONTENT_LENGTH_OVERHEAD : U16_MAX;
	body->content_id = buf->body[2];
}

static void spi_hid_input_report_prepare(const struct spi_hid *shid,
					 struct spi_hid_input_buf *buf,
					 struct spi_hid_input_report *report)
{
	if (spi_hid_is_v2(shid)) {
		spi_hid_v2_populate_input_body(buf, report);
		report->content = &buf->body[SPI_HID_V2_INPUT_BODY_HEADER_LEN];
		return;
	}

	spi_hid_populate_input_body(buf->body, report);
	report->content = buf->content;
}

/* Length of the output report header, i.e. the offset of the content. */
static size_t spi_hid_output_header_len(const struct spi_hid *shid)
{
	return spi_hid_is_v2(shid) ? SPI_HID_V2_OUTPUT_HEADER_LEN +
				     SPI_HID_V2_OUTPUT_BODY_HEADER_LEN :
				     SPI_HID_OUTPUT_HEADER_LEN;
}

/* Length of an output report on the bus, including padding. */
static size_t spi_hid_output_len(const struct spi_hid *shid,
				 size_t content_length)
{
	/* SPI_HID_PROTOCOL_V2 pads what follows the 6-byte header. */
	if (spi_hid_is_v2(shid))
		return SPI_HID_V2_OUTPUT_HEADER_LEN +
		       round_up(SPI_HID_V2_OUTPUT_BODY_HEADER_LEN +
				content_length, 4);

	return round_up(SPI_HID_OUTPUT_HEADER_LEN + content_length, 4);
}

/*
 * SPI_HID_PROTOCOL_V2 has no fixed output report address: the device
 * descriptor is requested from the configured address, and other requests go
 * to the registers from the device descriptor.
 */
static u32 spi_hid_v2_output_register(const struct spi_hid *shid,
				      u8 report_type)
{
	switch (report_type) {
	case DEVICE_DESCRIPTOR:
		return shid->conf->output_report_address;
	case REPORT_DESCRIPTOR:
		return shid->desc.report_descriptor_register;
	default:
		return shid->desc.output_register;
	}
}

static u8 spi_hid_v2_content_type(u8 report_type)
{
	switch (report_type) {
	case SET_FEATURE:
		return SPI_HID_V2_CONTENT_TYPE_SET_FEATURE;
	case GET_FEATURE:
		return SPI_HID_V2_CONTENT_TYPE_GET_FEATURE;
	case OUTPUT_REPORT:
		return SPI_HID_V2_CONTENT_TYPE_OUTPUT_REPORT;
	default:
		/* Descriptor requests */
		return SPI_HID_V2_CONTENT_TYPE_COMMAND;
	}
}

static void spi_hid_populate_output_header(u8 *buf,
					   const struct spi_hid *shid,
					   const struct spi_hid_output_report *report,
					   size_t length)
{
	const struct spi_hid_conf *conf = shid->conf;
	size_t body_len;

	if (spi_hid_is_v2(shid)) {
		/* The header carries the padded length of what follows it. */
		body_len = length - SPI_HID_V2_OUTPUT_HEADER_LEN;

		buf[0] = conf->write_opcode;
		put_unaligned_be24(spi_hid_v2_output_register(shid, report->report_type),
				   &buf[1]);
		buf[4] = SPI_HID_V2_OUTPUT_HEADER_VERSION | (body_len & 0xf) << 4;
		buf[5] = body_len >> 4;
		buf[6] = spi_hid_v2_content_type(report->report_type);
		put_unaligned_le16(report->content_length +
				   SPI_HID_V2_CONTENT_LENGTH_OVERHEAD, &buf[7]);
		buf[9] = report->content_id;
		return;
	}

	buf[0] = conf->write_opcode;
	put_unaligned_be24(conf->output_report_address, &buf[1]);
	buf[4] = report->report_type;
	put_unaligned_le16(report->content_length, &buf[5]);
	buf[7] = report->content_id;
}

static int spi_hid_input_sync(struct spi_hid *shid, void *buf, u16 length,
			      bool is_header)
{
	int error;

	shid->input_transfer[0].tx_buf = is_header ?
					 shid->read_approval_header :
					 shid->read_approval_body;
	shid->input_transfer[0].len = SPI_HID_READ_APPROVAL_LEN;

	shid->input_transfer[1].rx_buf = buf;
	shid->input_transfer[1].len = length;

	spi_message_init_with_transfers(&shid->input_message,
					shid->input_transfer, 2);

	/* rx_buf is not filled yet; received data is traced by *_complete. */
	trace_spi_hid_input_sync(shid, shid->input_transfer[0].tx_buf,
				 shid->input_transfer[0].len,
				 shid->input_transfer[1].rx_buf, 0, 0);

	error = spi_sync(shid->spi, &shid->input_message);
	if (error) {
		dev_err(&shid->spi->dev, "Error starting sync transfer: %d\n", error);
		return error;
	}

	return 0;
}

static int spi_hid_output(struct spi_hid *shid, const void *buf, u16 length)
{
	return spi_write(shid->spi, buf, length);
}

static const char *spi_hid_power_mode_string(enum hidspi_power_state power_state)
{
	switch (power_state) {
	case HIDSPI_ON:
		return "d0";
	case HIDSPI_SLEEP:
		return "d2";
	case HIDSPI_OFF:
		return "d3";
	default:
		return "unknown";
	}
}

/*
 * Wait for the device descriptor response after reset; the device then takes
 * requests. Set READY here: the report descriptor check that normally sets it
 * needs power_lock, which callers hold.
 */
static int spi_hid_wait_for_reset(struct spi_hid *shid)
{
	unsigned long timeout = msecs_to_jiffies(SPI_HID_RESET_TIMEOUT +
						 SPI_HID_RESP_TIMEOUT);

	if (!wait_for_completion_timeout(&shid->reset_done, timeout)) {
		dev_warn(&shid->spi->dev,
			 "Device descriptor not received after reset\n");
		return -ETIMEDOUT;
	}

	set_bit(SPI_HID_READY, &shid->flags);
	return 0;
}

static int spi_hid_suspend(struct spi_hid *shid)
{
	int error;
	struct device *dev = &shid->spi->dev;

	/*
	 * Stop reset_work until resume; pending steps keep their flags. The
	 * IRQ stays on so a request in flight gets its response.
	 */
	disable_work_sync(&shid->reset_work);

	/* HID driver suspend may talk to the device; responses need the IRQ. */
	scoped_guard(mutex, &shid->power_lock) {
		if (shid->power_state != HIDSPI_OFF && shid->hid) {
			error = hid_driver_suspend(shid->hid, PMSG_SUSPEND);
			if (error) {
				dev_err(dev, "%s failed to suspend hid driver: %d\n",
					__func__, error);
				/* A follower powers off with the panel anyway. */
				if (!shid->is_panel_follower) {
					enable_work(&shid->reset_work);
					/* Redo a schedule_work() dropped while disabled. */
					schedule_work(&shid->reset_work);
					return error;
				}
			}
		}
	}

	/* disable_irq() waits for a running IRQ thread. */
	disable_irq(shid->spi->irq);

	guard(mutex)(&shid->power_lock);
	if (!device_may_wakeup(dev)) {
		if (shid->power_state != HIDSPI_OFF) {
			/* Device is fully reset on resume; drop stale state. */
			clear_bit(SPI_HID_READY, &shid->flags);
			clear_bit(SPI_HID_RESET_RESPONSE, &shid->flags);
			clear_bit(SPI_HID_CREATE_DEVICE, &shid->flags);
			clear_bit(SPI_HID_ERROR, &shid->flags);
			set_bit(SPI_HID_RESET_PENDING, &shid->flags);

			shid->ops->assert_reset(shid->ops);

			error = shid->ops->power_down(shid->ops);
			if (error)
				dev_err(dev, "%s: could not power down: %d\n", __func__, error);

			/* Held in reset either way; resume resets it. */
			shid->power_state = HIDSPI_OFF;
		}
	}
	return 0;
}

static int spi_hid_resume(struct spi_hid *shid)
{
	int error;
	struct device *dev = &shid->spi->dev;
	bool was_reset = false;

	guard(mutex)(&shid->power_lock);
	enable_work(&shid->reset_work);
	if (test_bit(SPI_HID_DEAD, &shid->flags)) {
		/* Stay off; only balance disable_*() in suspend. */
		enable_irq(shid->spi->irq);
		return 0;
	}

	/*
	 * Check power_state, not device_may_wakeup(): power/wakeup can change
	 * while the device is off.
	 */
	if (shid->power_state == HIDSPI_OFF) {
		shid->ops->assert_reset(shid->ops);

		shid->ops->sleep_minimal_reset_delay(shid->ops);

		error = shid->ops->power_up(shid->ops);
		if (error) {
			dev_err(dev, "%s: could not power up: %d\n", __func__, error);
			/* Suspend runs next even if resume fails. */
			enable_irq(shid->spi->irq);
			return error;
		}
		shid->power_state = HIDSPI_ON;
		reinit_completion(&shid->reset_done);
		error = shid->ops->deassert_reset(shid->ops);
		if (error)
			dev_err(dev, "%s: failed to deassert reset: %d\n",
				__func__, error);
		else
			was_reset = true;
	}

	enable_irq(shid->spi->irq);

	/*
	 * For devices that may wake up, process work that was pending while
	 * suspend had reset_work disabled. Otherwise suspend already dropped it.
	 */
	if (test_bit(SPI_HID_RESET_RESPONSE, &shid->flags) ||
	    test_bit(SPI_HID_CREATE_DEVICE, &shid->flags) ||
	    test_bit(SPI_HID_ERROR, &shid->flags))
		schedule_work(&shid->reset_work);

	if (shid->hid) {
		if (was_reset && spi_hid_wait_for_reset(shid)) {
			/* No reset response: let recovery retry. */
			set_bit(SPI_HID_ERROR, &shid->flags);
			schedule_work(&shid->reset_work);
			return -ETIMEDOUT;
		}
		/* HID requests would fail while the device is not ready. */
		if (!test_bit(SPI_HID_READY, &shid->flags))
			return 0;
		error = hid_driver_reset_resume(shid->hid);
		if (error) {
			dev_err(dev, "%s: failed to reset resume hid driver: %d\n",
				__func__, error);
			return error;
		}
	}
	return 0;
}

static void spi_hid_stop_hid(struct spi_hid *shid)
{
	struct hid_device *hid;

	scoped_guard(mutex, &shid->io_lock) {
		hid = shid->hid;
		shid->hid = NULL;
		clear_bit(SPI_HID_READY, &shid->flags);
	}

	if (hid)
		hid_destroy_device(hid);
}

static void spi_hid_error_handler(struct spi_hid *shid)
{
	struct device *dev = &shid->spi->dev;
	int error;

	trace_spi_hid_error_handler(shid);

	guard(mutex)(&shid->power_lock);
	if (shid->power_state == HIDSPI_OFF)
		return;

	disable_irq(shid->spi->irq);

	if (shid->reset_attempts++ >= SPI_HID_MAX_RESET_ATTEMPTS) {
		dev_err(dev, "unresponsive device, aborting\n");
		spi_hid_stop_hid(shid);
		shid->ops->assert_reset(shid->ops);
		error = shid->ops->power_down(shid->ops);
		if (error)
			dev_err(dev, "failed to disable regulator: %d\n", error);
		shid->power_state = HIDSPI_OFF;
		set_bit(SPI_HID_DEAD, &shid->flags);
		/* Dead device: leave the IRQ permanently disabled. */
		return;
	}

	clear_bit(SPI_HID_READY, &shid->flags);
	set_bit(SPI_HID_RESET_PENDING, &shid->flags);

	shid->ops->assert_reset(shid->ops);

	shid->power_state = HIDSPI_OFF;

	/*
	 * We want to cancel pending reset work as the device is being reset
	 * to recover from an error. cancel_work_sync will put us in a deadlock
	 * because this function is scheduled in 'reset_work' and we should
	 * avoid waiting for itself.
	 */
	cancel_work(&shid->reset_work);

	/* Drop work requested before this reset. */
	clear_bit(SPI_HID_RESET_RESPONSE, &shid->flags);
	clear_bit(SPI_HID_CREATE_DEVICE, &shid->flags);
	clear_bit(SPI_HID_ERROR, &shid->flags);

	shid->ops->sleep_minimal_reset_delay(shid->ops);

	shid->power_state = HIDSPI_ON;

	error = shid->ops->deassert_reset(shid->ops);
	if (error) {
		dev_err(dev, "failed to deassert reset: %d\n", error);
		/*
		 * Without a successful reset the device will not send a reset
		 * response, so no IRQ would trigger another recovery attempt.
		 * Retry from here; reset_attempts bounds the number of tries.
		 */
		set_bit(SPI_HID_ERROR, &shid->flags);
		schedule_work(&shid->reset_work);
	}

	/* Balance disable_irq() above; a retry disables it again. */
	enable_irq(shid->spi->irq);
}

/*
 * Map an output report type to the response type the device sends back, or 0
 * if the device does not answer it.
 */
static u8 spi_hid_response_type(const struct spi_hid *shid, u8 report_type)
{
	/* SPI_HID_PROTOCOL_V2 does not acknowledge SET_FEATURE or output reports. */
	if (spi_hid_is_v2(shid) &&
	    (report_type == SET_FEATURE || report_type == OUTPUT_REPORT))
		return 0;

	switch (report_type) {
	case DEVICE_DESCRIPTOR:
		return DEVICE_DESCRIPTOR_RESPONSE;
	case REPORT_DESCRIPTOR:
		return REPORT_DESCRIPTOR_RESPONSE;
	case SET_FEATURE:
		return SET_FEATURE_RESPONSE;
	case GET_FEATURE:
		return GET_FEATURE_RESPONSE;
	case OUTPUT_REPORT:
		return OUTPUT_REPORT_RESPONSE;
	default:
		return 0;
	}
}

/*
 * If expected_response is non-zero, arm the response tracking under io_lock
 * before the write so that the IRQ path only accepts a response of that type.
 */
static int __spi_hid_send_output_report(struct spi_hid *shid,
					struct spi_hid_output_report *report,
					u8 expected_response)
{
	struct spi_hid_output_buf *buf = shid->output;
	struct device *dev = &shid->spi->dev;
	size_t header_length = spi_hid_output_header_len(shid);
	u8 *content = (u8 *)buf + header_length;
	u16 report_length;
	u16 padded_length;
	u8 padding;
	int error;

	lockdep_assert_held(&shid->output_lock);

	/* While not READY, only (re)init descriptor requests may be sent. */
	if (report->report_type != DEVICE_DESCRIPTOR &&
	    report->report_type != REPORT_DESCRIPTOR &&
	    !test_bit(SPI_HID_READY, &shid->flags))
		return -ENODEV;

	if (report->content_length > shid->desc.max_output_length ||
	    report->content_length > shid->bufsize) {
		dev_err(dev, "Output report too big, content_length 0x%x\n",
			report->content_length);
		return -E2BIG;
	}

	guard(mutex)(&shid->io_lock);
	report_length = header_length + report->content_length;
	padded_length = spi_hid_output_len(shid, report->content_length);
	padding = padded_length - report_length;

	spi_hid_populate_output_header((u8 *)buf, shid, report, padded_length);

	if (report->content_length)
		memcpy(content, report->content, report->content_length);

	memset(&content[report->content_length], 0, padding);

	if (expected_response) {
		reinit_completion(&shid->output_done);
		shid->expected_response = expected_response;
		shid->expected_content_id = report->content_id;
	}

	error = spi_hid_output(shid, buf, padded_length);
	if (error) {
		dev_err(dev, "Failed output transfer: %d\n", error);
		shid->expected_response = 0;
	}

	return error;
}

static int spi_hid_send_output_report(struct spi_hid *shid,
				      struct spi_hid_output_report *report)
{
	guard(mutex)(&shid->output_lock);
	return __spi_hid_send_output_report(shid, report, 0);
}

static int __spi_hid_sync_request(struct spi_hid *shid,
				  struct spi_hid_output_report *report)
{
	struct device *dev = &shid->spi->dev;
	u8 response_type = spi_hid_response_type(shid, report->report_type);
	int error;

	error = __spi_hid_send_output_report(shid, report, response_type);
	if (error || !response_type)
		return error;

	if (wait_for_completion_timeout(&shid->output_done,
					msecs_to_jiffies(SPI_HID_RESP_TIMEOUT)))
		return 0;

	/* Drop late responses and block new HID requests until the reset. */
	scoped_guard(mutex, &shid->io_lock) {
		shid->expected_response = 0;
		clear_bit(SPI_HID_READY, &shid->flags);
	}

	dev_err(dev, "Response timed out\n");
	/* The device may still answer later: resync it with a reset. */
	set_bit(SPI_HID_ERROR, &shid->flags);
	schedule_work(&shid->reset_work);
	return -ETIMEDOUT;
}

static int spi_hid_sync_request(struct spi_hid *shid,
				struct spi_hid_output_report *report)
{
	guard(mutex)(&shid->output_lock);
	return __spi_hid_sync_request(shid, report);
}

/*
 * Handle the reset response from the FW by sending a request for the device
 * descriptor.
 */
static void spi_hid_reset_response(struct spi_hid *shid)
{
	struct device *dev = &shid->spi->dev;
	struct spi_hid_output_report report = {
		.report_type = DEVICE_DESCRIPTOR,
		.content_length = 0x0,
		.content_id = SPI_HID_OUTPUT_REPORT_CONTENT_ID_DESC_REQUEST,
		.content = NULL,
	};
	int error;

	trace_spi_hid_reset_response(shid);

	if (test_bit(SPI_HID_READY, &shid->flags)) {
		dev_err(dev, "Spontaneous FW reset!\n");
		clear_bit(SPI_HID_READY, &shid->flags);
	}

	if (shid->power_state == HIDSPI_OFF)
		return;

	error = spi_hid_sync_request(shid, &report);
	if (error) {
		dev_err(dev, "Failed to send device descriptor request: %d\n",
			error);
		set_bit(SPI_HID_ERROR, &shid->flags);
		schedule_work(&shid->reset_work);
	}
}

static int spi_hid_input_report_handler(struct spi_hid *shid,
					struct spi_hid_input_buf *buf)
{
	struct device *dev = &shid->spi->dev;
	struct hid_device *hid;
	struct spi_hid_input_report r;
	int error = 0;

	scoped_guard(mutex, &shid->io_lock) {
		trace_spi_hid_input_report_handler(shid);

		if (!test_bit(SPI_HID_READY, &shid->flags) ||
		    !test_bit(SPI_HID_STARTED, &shid->flags) ||
		    test_bit(SPI_HID_REFRESH_IN_PROGRESS, &shid->flags) || !shid->hid) {
			dev_dbg(dev, "HID not ready (flags 0x%lx), dropping input report\n",
				shid->flags);
			return 0;
		}

		hid = shid->hid;
		spi_hid_input_report_prepare(shid, buf, &r);
	}

	/*
	 * Safe after dropping io_lock: hid is only freed, and bufsize only
	 * changed, after disable_irq(), which waits for this handler. The
	 * buffer is the content ID byte at r.content - 1 plus bufsize bytes.
	 */
	error = hid_safe_input_report(hid, HID_INPUT_REPORT, r.content - 1,
				      shid->bufsize + 1,
				      r.content_length + 1, 1);

	if (error == -ENODEV || error == -EBUSY) {
		dev_err(dev, "ignoring report --> %d\n", error);
		return 0;
	} else if (error) {
		dev_err(dev, "Bad input report: %d\n", error);
	}

	return error;
}

/* Validate a SPI_HID_PROTOCOL_V2 device descriptor and parse it to shid->desc. */
static int spi_hid_v2_parse_dev_desc(struct spi_hid *shid,
				     const struct spi_hid_input_report *body)
{
	const struct spi_hid_v2_dev_descriptor *raw =
		(const struct spi_hid_v2_dev_descriptor *)body->content;
	struct spi_hid_device_descriptor *desc = &shid->desc;
	struct device *dev = &shid->spi->dev;
	u16 rep_desc_len;

	if (body->content_length < sizeof(*raw)) {
		dev_err(dev, "Invalid content length %d, expected at least %zu\n",
			body->content_length, sizeof(*raw));
		return -EPROTO;
	}

	if (le16_to_cpu(raw->bcd_ver) != SPI_HID_V2_SUPPORTED_VERSION) {
		dev_err(dev, "Unsupported device descriptor version %4x\n",
			le16_to_cpu(raw->bcd_ver));
		return -EPROTONOSUPPORT;
	}

	rep_desc_len = le16_to_cpu(raw->rep_desc_len);
	if (!rep_desc_len || rep_desc_len > HID_MAX_DESCRIPTOR_SIZE) {
		dev_err(dev, "Invalid wReportDescLength %d, max %d\n",
			rep_desc_len, HID_MAX_DESCRIPTOR_SIZE);
		return -EPROTO;
	}

	desc->hid_version = le16_to_cpu(raw->bcd_ver);
	desc->report_descriptor_length = rep_desc_len;
	desc->report_descriptor_register = le16_to_cpu(raw->rep_desc_reg);
	desc->max_input_length = le16_to_cpu(raw->max_input_len);
	desc->output_register = le16_to_cpu(raw->output_reg);
	desc->max_output_length = le16_to_cpu(raw->max_output_len);
	desc->max_fragment_length = 0;
	desc->vendor_id = le16_to_cpu(raw->vendor_id);
	desc->product_id = le16_to_cpu(raw->product_id);
	desc->version_id = le16_to_cpu(raw->version_id);
	desc->no_output_report_ack = 1;

	return 0;
}

/* Validate a HID over SPI 1.0 device descriptor and parse it to shid->desc. */
static int spi_hid_v3_parse_dev_desc(struct spi_hid *shid,
				     const struct spi_hid_input_report *body)
{
	const struct hidspi_dev_descriptor *raw =
		(const struct hidspi_dev_descriptor *)body->content;
	struct device *dev = &shid->spi->dev;

	/* Validate device descriptor length before parsing */
	if (body->content_length != HIDSPI_DEVICE_DESCRIPTOR_SIZE) {
		dev_err(dev, "Invalid content length %d, expected %zu\n",
			body->content_length, HIDSPI_DEVICE_DESCRIPTOR_SIZE);
		return -EPROTO;
	}

	if (le16_to_cpu(raw->dev_desc_len) != HIDSPI_DEVICE_DESCRIPTOR_SIZE) {
		dev_err(dev, "Invalid wDeviceDescLength %d, expected %zu\n",
			le16_to_cpu(raw->dev_desc_len),
			HIDSPI_DEVICE_DESCRIPTOR_SIZE);
		return -EPROTO;
	}

	if (le16_to_cpu(raw->bcd_ver) != SPI_HID_SUPPORTED_VERSION) {
		dev_err(dev, "Unsupported device descriptor version %4x\n",
			le16_to_cpu(raw->bcd_ver));
		return -EPROTONOSUPPORT;
	}

	if (!le16_to_cpu(raw->rep_desc_len) ||
	    le16_to_cpu(raw->rep_desc_len) > HID_MAX_DESCRIPTOR_SIZE) {
		dev_err(dev, "Invalid wReportDescLength %d, max %d\n",
			le16_to_cpu(raw->rep_desc_len),
			HID_MAX_DESCRIPTOR_SIZE);
		return -EPROTO;
	}

	spi_hid_parse_dev_desc(raw, &shid->desc);

	return 0;
}

/*
 * Validate a device descriptor response and, if valid, publish it to
 * shid->desc and request device creation.
 */
static int spi_hid_dev_desc_response(struct spi_hid *shid,
				     struct spi_hid_input_report *body)
{
	int error;

	if (spi_hid_is_v2(shid))
		error = spi_hid_v2_parse_dev_desc(shid, body);
	else
		error = spi_hid_v3_parse_dev_desc(shid, body);
	if (error)
		return error;

	set_bit(SPI_HID_CREATE_DEVICE, &shid->flags);
	schedule_work(&shid->reset_work);
	/* The device can take requests now; see spi_hid_wait_for_reset(). */
	complete(&shid->reset_done);

	return 0;
}

static int spi_hid_response_handler(struct spi_hid *shid,
				    struct spi_hid_input_report *body)
{
	int error = 0;

	guard(mutex)(&shid->io_lock);

	/*
	 * Drop late or unsolicited responses. With no request IDs, also match
	 * the report ID for GET_FEATURE so it can't get another report's data.
	 */
	if (!shid->expected_response ||
	    body->report_type != shid->expected_response ||
	    (body->report_type == GET_FEATURE_RESPONSE &&
	     body->content_id != shid->expected_content_id)) {
		dev_err(&shid->spi->dev, "Unexpected response report 0x%x\n",
			body->report_type);
		return 0;
	}
	shid->expected_response = 0;

	trace_spi_hid_response_handler(shid);

	shid->response_length = body->content_length;
	shid->response_content_id = body->content_id;
	if (body->report_type == REPORT_DESCRIPTOR_RESPONSE ||
	    body->report_type == GET_FEATURE_RESPONSE) {
		memcpy(shid->response->content, body->content,
		       body->content_length);
	} else if (body->report_type == DEVICE_DESCRIPTOR_RESPONSE) {
		/*
		 * Publish the descriptor before complete() so reset_work never
		 * sees a partially written shid->desc.
		 */
		error = spi_hid_dev_desc_response(shid, body);
	}

	/* Wake the waiter even on error so it doesn't wait for the timeout. */
	complete(&shid->output_done);

	return error;
}

/*
 * This function returns the length of the report descriptor, or a negative
 * error code if something went wrong. Caller must hold output_lock.
 */
static int spi_hid_report_descriptor_request(struct spi_hid *shid)
{
	struct device *dev = &shid->spi->dev;
	struct spi_hid_output_report report = {
		.report_type = REPORT_DESCRIPTOR,
		.content_length = 0,
		.content_id = SPI_HID_OUTPUT_REPORT_CONTENT_ID_DESC_REQUEST,
		.content = NULL,
	};
	int ret;

	lockdep_assert_held(&shid->output_lock);

	ret = __spi_hid_sync_request(shid, &report);
	if (ret) {
		dev_err(dev,
			"Expected report descriptor not received: %d\n", ret);
		set_bit(SPI_HID_ERROR, &shid->flags);
		schedule_work(&shid->reset_work);
		return ret;
	}

	ret = shid->response_length;
	if (ret != shid->desc.report_descriptor_length) {
		ret = min_t(unsigned int, ret, shid->desc.report_descriptor_length);
		dev_err(dev, "Received report descriptor length doesn't match device descriptor field, using min of the two: %d\n",
			ret);
	}

	if (!ret) {
		dev_err(dev, "Empty report descriptor\n");
		return -EPROTO;
	}

	return ret;
}

static int spi_hid_create_device(struct spi_hid *shid)
{
	struct hid_device *hid;
	struct device *dev = &shid->spi->dev;
	int error;

	trace_spi_hid_create_device(shid);

	hid = hid_allocate_device();
	error = PTR_ERR_OR_ZERO(hid);
	if (error) {
		dev_err(dev, "Failed to allocate hid device: %d\n", error);
		return error;
	}

	hid->driver_data = shid->spi;
	hid->ll_driver = &spi_hid_ll_driver;
	hid->dev.parent = &shid->spi->dev;
	hid->bus = BUS_SPI;
	hid->version = shid->desc.hid_version;
	hid->vendor = shid->desc.vendor_id;
	hid->product = shid->desc.product_id;

	snprintf(hid->name, sizeof(hid->name), "spi %04X:%04X",
		 hid->vendor, hid->product);
	strscpy(hid->phys, dev_name(&shid->spi->dev), sizeof(hid->phys));

	scoped_guard(mutex, &shid->io_lock) {
		shid->hid = hid;
	}

	error = hid_add_device(hid);
	if (error) {
		dev_err(dev, "Failed to add hid device: %d\n", error);
		/*
		 * We likely got here because report descriptor request timed
		 * out. Let's disconnect and destroy the hid_device structure.
		 */
		scoped_guard(disable_irq, &shid->spi->irq)
			spi_hid_stop_hid(shid);
		return error;
	}

	return 0;
}

/*
 * The device has been reset while a HID device exists, e.g. after resume,
 * after error recovery, or due to a spontaneous firmware reset. Any state
 * set up via the HID device, e.g. the input mode selected by userspace via
 * a SET_FEATURE request, has been lost. Re-create the HID device, so that
 * drivers and userspace re-initialize the device from scratch, similar to a
 * reset-resume of a USB device without reset_resume() support.
 */
static void spi_hid_refresh_device(struct spi_hid *shid)
{
	struct device *dev = &shid->spi->dev;
	int error;

	trace_spi_hid_refresh_device(shid);

	dev_info(dev, "device has been reset, re-creating HID device\n");

	set_bit(SPI_HID_REFRESH_IN_PROGRESS, &shid->flags);

	/*
	 * Disable the IRQ only for tear-down: creation needs it to receive
	 * the report descriptor.
	 */
	scoped_guard(disable_irq, &shid->spi->irq) {
		spi_hid_stop_hid(shid);
	}

	/* Allow input while the new device probes. */
	clear_bit(SPI_HID_REFRESH_IN_PROGRESS, &shid->flags);

	error = spi_hid_create_device(shid);
	if (error)
		dev_err(dev, "%s: Failed to create hid device: %d\n", __func__, error);
}

/*
 * Re-creating the HID device adds and removes children of the SPI device.
 * After system resume, the reset is handled while the PM core is still
 * resuming devices, i.e. before the SPI device has completed its resume.
 * Adding a child at that point triggers a "parent should not be sleeping"
 * warning, and removing the old one may race with the PM core resuming it.
 * This work therefore runs on the freezable workqueue, which defers it
 * until tasks are thawed after resume has completed. Note that reset_work
 * itself must not be deferred like this, as resume waits for the device
 * descriptor that it requests.
 */
static void spi_hid_refresh_work(struct work_struct *work)
{
	struct spi_hid *shid =
		container_of(work, struct spi_hid, refresh_work);

	guard(mutex)(&shid->power_lock);
	if (shid->power_state == HIDSPI_OFF || !shid->hid)
		return;

	spi_hid_refresh_device(shid);
}

static void spi_hid_reset_work(struct work_struct *work)
{
	struct spi_hid *shid =
		container_of(work, struct spi_hid, reset_work);
	struct device *dev = &shid->spi->dev;
	int error = 0;
	bool resched = false;

	if (test_and_clear_bit(SPI_HID_RESET_RESPONSE, &shid->flags)) {
		spi_hid_reset_response(shid);
		resched = true;
	} else if (test_and_clear_bit(SPI_HID_CREATE_DEVICE, &shid->flags)) {
		guard(mutex)(&shid->power_lock);
		if (shid->power_state != HIDSPI_OFF) {
			if (!shid->hid) {
				error = spi_hid_create_device(shid);
				if (error) {
					dev_err(dev, "%s: Failed to create hid device: %d\n",
						__func__, error);
				}
			} else {
				queue_work(system_freezable_wq, &shid->refresh_work);
			}
		} else {
			dev_err(dev, "%s: Powered off, returning\n", __func__);
		}
		resched = true;
	} else if (test_and_clear_bit(SPI_HID_ERROR, &shid->flags)) {
		spi_hid_error_handler(shid);
	}

	/*
	 * If other flags are still pending, safely reschedule ourselves
	 * to process them in the next workqueue cycle.
	 */
	if (resched && (shid->flags & (BIT(SPI_HID_RESET_RESPONSE) |
				       BIT(SPI_HID_CREATE_DEVICE) |
				       BIT(SPI_HID_ERROR)))) {
		schedule_work(&shid->reset_work);
	}
}

static int spi_hid_process_input_report(struct spi_hid *shid,
					struct spi_hid_input_buf *buf)
{
	struct spi_hid_input_header header;
	struct spi_hid_input_report body;
	struct device *dev = &shid->spi->dev;
	size_t body_length;

	trace_spi_hid_process_input_report(shid);

	spi_hid_populate_input_header(shid, buf->header, &header);
	spi_hid_input_report_prepare(shid, buf, &body);

	body_length = spi_hid_input_body_header_len(shid) + body.content_length;
	if (body_length > header.report_length) {
		dev_err(dev, "Bad body length %zu > %u\n",
			body_length, header.report_length);
		return -EPROTO;
	}

	switch (body.report_type) {
	case DATA:
		return spi_hid_input_report_handler(shid, buf);
	case RESET_RESPONSE:
		clear_bit(SPI_HID_RESET_PENDING, &shid->flags);
		set_bit(SPI_HID_RESET_RESPONSE, &shid->flags);
		schedule_work(&shid->reset_work);
		break;
	case DEVICE_DESCRIPTOR_RESPONSE:
		return spi_hid_response_handler(shid, &body);
	case OUTPUT_REPORT_RESPONSE:
		if (shid->desc.no_output_report_ack) {
			dev_err(dev, "Unexpected output report response\n");
			break;
		}
		fallthrough;
	case GET_FEATURE_RESPONSE:
	case SET_FEATURE_RESPONSE:
	case REPORT_DESCRIPTOR_RESPONSE:
		spi_hid_response_handler(shid, &body);
		break;
	/*
	 * FIXME: sending GET_INPUT and COMMAND reports not supported, thus
	 * throw away responses to those, they should never come.
	 */
	case GET_INPUT_REPORT_RESPONSE:
	case COMMAND_RESPONSE:
		dev_err(dev, "Not a supported report type: 0x%x\n",
			body.report_type);
		break;
	default:
		dev_err(dev, "Unknown input report: 0x%x\n", body.report_type);
		return -EPROTO;
	}

	return 0;
}

static int spi_hid_bus_validate_header(struct spi_hid *shid,
				       struct spi_hid_input_header *header)
{
	struct device *dev = &shid->spi->dev;
	/*
	 * Body capacity of shid->input, matching spi_hid_alloc_buffers().
	 * shid->bufsize only changes with the IRQ disabled, so it is stable here.
	 */
	u32 max_body = round_up(sizeof(shid->input->header) +
				sizeof(shid->input->body) + shid->bufsize, 4) -
		       sizeof(shid->input->header);
	u8 version = spi_hid_is_v2(shid) ? SPI_HID_V2_INPUT_HEADER_VERSION :
					   SPI_HID_INPUT_HEADER_VERSION;

	if (header->version != version) {
		dev_err(dev, "Unknown input report version (v 0x%x)\n",
			header->version);
		return -EINVAL;
	}

	/*
	 * report_length is device-provided and is used as the size of the body
	 * transfer, so it must never exceed the input buffer.
	 */
	if (header->report_length > max_body) {
		dev_err(dev, "Input report too big: %u > %u\n",
			header->report_length, max_body);
		return -EMSGSIZE;
	}

	/* The body must at least hold the body header. */
	if (header->report_length < spi_hid_input_body_header_len(shid)) {
		dev_err(dev, "Input report too small: %u < %zu\n",
			header->report_length,
			spi_hid_input_body_header_len(shid));
		return -EMSGSIZE;
	}

	if (header->last_fragment_flag != 1) {
		dev_err(dev, "Multi-fragment reports not supported\n");
		return -EOPNOTSUPP;
	}

	if (header->sync_const != SPI_HID_INPUT_HEADER_SYNC_BYTE) {
		dev_err(dev, "Invalid input report sync constant (0x%x)\n",
			header->sync_const);
		return -EINVAL;
	}

	return 0;
}

static int spi_hid_get_request(struct spi_hid *shid, u8 content_id,
			       u8 *buf, size_t len)
{
	struct device *dev = &shid->spi->dev;
	struct spi_hid_output_report report = {
		.report_type = GET_FEATURE,
		.content_length = 0,
		.content_id = content_id,
		.content = NULL,
	};
	u16 content_len;
	int error, ret;

	/* buf[0] holds the report ID, so there must be room for at least that. */
	if (!len)
		return -EINVAL;

	guard(mutex)(&shid->output_lock);

	error = __spi_hid_sync_request(shid, &report);
	if (error) {
		dev_err(dev,
			"Expected get request response not received! Error %d\n",
			error);
		/*
		 * -ENODEV: the device is not ready (e.g. a reset is in
		 * progress), so the GET_FEATURE request was not sent.
		 * Don't start another reset on top of the one already running.
		 */
		if (error != -ENODEV) {
			set_bit(SPI_HID_ERROR, &shid->flags);
			schedule_work(&shid->reset_work);
		}
		return error;
	}

	/* The response length counts only the payload, not the Content ID. */
	content_len = shid->response_length;
	if (content_len > shid->bufsize) {
		dev_err(dev, "Get report response too big: %u > %u\n",
			content_len, shid->bufsize);
		return -EPROTO;
	}

	/* buf[0] holds the report ID, the payload follows. */
	ret = min_t(size_t, len - 1, content_len);
	buf[0] = shid->response_content_id;
	memcpy(&buf[1], shid->response->content, ret);

	return ret + 1;
}

static int spi_hid_set_request(struct spi_hid *shid, u8 *arg_buf, u16 arg_len,
			       u8 content_id)
{
	struct spi_hid_output_report report = {
		.report_type = SET_FEATURE,
		.content_length = arg_len,
		.content_id = content_id,
		.content = arg_buf,
	};

	return spi_hid_sync_request(shid, &report);
}

/* Schedule a reset to recover from an error in the IRQ handler. */
static irqreturn_t spi_hid_irq_error(struct spi_hid *shid)
{
	set_bit(SPI_HID_ERROR, &shid->flags);
	schedule_work(&shid->reset_work);

	return IRQ_HANDLED;
}

static irqreturn_t spi_hid_dev_irq(int irq, void *_shid)
{
	struct spi_hid *shid = _shid;
	struct device *dev = &shid->spi->dev;
	struct spi_hid_input_header header;
	int error = 0;

	trace_spi_hid_dev_irq(shid, irq);
	trace_spi_hid_header_transfer(shid);

	scoped_guard(mutex, &shid->io_lock) {
		if (shid->power_state == HIDSPI_OFF) {
			dev_warn(dev, "Device is off, ignoring interrupt\n");
			return IRQ_NONE;
		}

		error = spi_hid_input_sync(shid, shid->input->header,
					   sizeof(shid->input->header), true);
		if (error) {
			dev_err(dev, "Failed to transfer header: %d\n", error);
			return spi_hid_irq_error(shid);
		}

		trace_spi_hid_input_header_complete(shid,
						    shid->input_transfer[0].tx_buf,
						    shid->input_transfer[0].len,
						    shid->input_transfer[1].rx_buf,
						    shid->input_transfer[1].len,
						    shid->input_message.status);

		if (shid->input_message.status < 0) {
			dev_warn(dev, "Error reading header: %d\n",
				 shid->input_message.status);
			return spi_hid_irq_error(shid);
		}

		spi_hid_populate_input_header(shid, shid->input->header, &header);

		error = spi_hid_bus_validate_header(shid, &header);
		if (error) {
			if (!test_bit(SPI_HID_RESET_PENDING, &shid->flags)) {
				dev_err(dev, "Failed to validate header: %d\n", error);
				print_hex_dump(KERN_ERR, "spi_hid: header buffer: ",
					       DUMP_PREFIX_NONE, 16, 1, shid->input->header,
					       sizeof(shid->input->header), false);
				return spi_hid_irq_error(shid);
			}
			return IRQ_HANDLED;
		}

		error = spi_hid_input_sync(shid, shid->input->body, header.report_length,
					   false);
		if (error) {
			dev_err(dev, "Failed to transfer body: %d\n", error);
			return spi_hid_irq_error(shid);
		}

		trace_spi_hid_input_body_complete(shid, shid->input_transfer[0].tx_buf,
						  shid->input_transfer[0].len,
						  shid->input_transfer[1].rx_buf,
						  shid->input_transfer[1].len,
						  shid->input_message.status);

		if (shid->input_message.status < 0) {
			dev_warn(dev, "Error reading body: %d\n",
				 shid->input_message.status);
			return spi_hid_irq_error(shid);
		}
	}

	error = spi_hid_process_input_report(shid, shid->input);
	if (error) {
		dev_err(dev, "Failed to process input report: %d\n", error);
		return spi_hid_irq_error(shid);
	}

	return IRQ_HANDLED;
}

static int spi_hid_alloc_buffers(struct spi_hid *shid, size_t report_size)
{
	struct device *dev = &shid->spi->dev;
	int inbufsize = round_up(sizeof(shid->input->header) +
				 sizeof(shid->input->body) + report_size, 4);
	int outbufsize = spi_hid_output_len(shid, report_size);
	void *tmp;

	tmp = devm_krealloc(dev, shid->output, outbufsize, GFP_KERNEL | __GFP_ZERO);
	if (!tmp)
		return -ENOMEM;
	shid->output = tmp;

	tmp = devm_krealloc(dev, shid->input, inbufsize, GFP_KERNEL | __GFP_ZERO);
	if (!tmp)
		return -ENOMEM;
	shid->input = tmp;

	tmp = devm_krealloc(dev, shid->response, inbufsize, GFP_KERNEL | __GFP_ZERO);
	if (!tmp)
		return -ENOMEM;
	shid->response = tmp;

	if (!shid->output || !shid->input || !shid->response)
		return -ENOMEM;

	shid->bufsize = report_size;

	return 0;
}

static int spi_hid_get_report_length(struct hid_report *report)
{
	return DIV_ROUND_UP(report->size, 8) +
		report->device->report_enum[report->type].numbered + 2;
}

/*
 * Traverse the supplied list of reports and find the longest
 */
static void spi_hid_find_max_report(struct hid_device *hid, u32 type,
				    u16 *max)
{
	struct hid_report *report;
	u16 size;

	/*
	 * We should not rely on wMaxInputLength, as some devices may set it to
	 * a wrong length.
	 */
	list_for_each_entry(report, &hid->report_enum[type].report_list, list) {
		size = spi_hid_get_report_length(report);
		if (*max < size)
			*max = size;
	}
}

/* hid_ll_driver interface functions */

static int spi_hid_ll_start(struct hid_device *hid)
{
	struct spi_device *spi = hid->driver_data;
	struct spi_hid *shid = spi_get_drvdata(spi);
	int error = 0;
	/*
	 * HID_MIN_BUFFER_SIZE is the minimum transport buffer size, not a
	 * requirement on the device's report sizes. Use it as a floor so
	 * devices with small reports are still supported.
	 */
	u16 bufsize = HID_MIN_BUFFER_SIZE;

	spi_hid_find_max_report(hid, HID_INPUT_REPORT, &bufsize);
	spi_hid_find_max_report(hid, HID_OUTPUT_REPORT, &bufsize);
	spi_hid_find_max_report(hid, HID_FEATURE_REPORT, &bufsize);

	if (bufsize > shid->bufsize) {
		/* Serialize with requests in flight, e.g. from reset_work. */
		guard(mutex)(&shid->output_lock);
		guard(disable_irq)(&shid->spi->irq);

		error = spi_hid_alloc_buffers(shid, bufsize);
		if (error)
			return error;
	}

	return 0;
}

static void spi_hid_ll_stop(struct hid_device *hid)
{
	hid->claimed = 0;
}

static int spi_hid_ll_open(struct hid_device *hid)
{
	struct spi_device *spi = hid->driver_data;
	struct spi_hid *shid = spi_get_drvdata(spi);

	set_bit(SPI_HID_STARTED, &shid->flags);
	return 0;
}

static void spi_hid_ll_close(struct hid_device *hid)
{
	struct spi_device *spi = hid->driver_data;
	struct spi_hid *shid = spi_get_drvdata(spi);

	clear_bit(SPI_HID_STARTED, &shid->flags);
}

static int spi_hid_ll_power(struct hid_device *hid, int level)
{
	struct spi_device *spi = hid->driver_data;
	struct spi_hid *shid = spi_get_drvdata(spi);
	int error = 0;

	guard(mutex)(&shid->output_lock);
	if (!shid->hid)
		error = -ENODEV;

	return error;
}

static int spi_hid_ll_parse(struct hid_device *hid)
{
	struct spi_device *spi = hid->driver_data;
	struct spi_hid *shid = spi_get_drvdata(spi);
	struct device *dev = &spi->dev;
	unsigned int rsize = shid->desc.report_descriptor_length;
	int error, len;

	if (rsize > HID_MAX_DESCRIPTOR_SIZE) {
		dev_err(dev,
			"Report descriptor size %d is greater than HID_MAX_DESCRIPTOR_SIZE %d\n",
			rsize, HID_MAX_DESCRIPTOR_SIZE);
		return -EINVAL;
	}

	/* Keep shid->response stable until done. */
	guard(mutex)(&shid->output_lock);

	len = spi_hid_report_descriptor_request(shid);
	if (len < 0) {
		dev_err(dev, "Report descriptor request failed, %d\n", len);
		return len;
	}

	error = hid_parse_report(hid, (u8 *)shid->response->content, len);
	if (error) {
		dev_err(dev, "failed parsing report: %d\n", error);
		return error;
	}

	/* Fully initialized: allow a fresh set of reset attempts. */
	shid->reset_attempts = 0;
	set_bit(SPI_HID_READY, &shid->flags);

	return 0;
}

static int spi_hid_ll_output_report(struct hid_device *hid, __u8 *buf,
				    size_t len)
{
	struct spi_device *spi = hid->driver_data;
	struct spi_hid *shid = spi_get_drvdata(spi);
	struct device *dev = &spi->dev;
	struct spi_hid_output_report report = {
		.report_type = OUTPUT_REPORT,
		.content_length = len - 1,
		.content_id = buf[0],
		.content = &buf[1],
	};
	int error;

	if (!test_bit(SPI_HID_READY, &shid->flags)) {
		dev_err(dev, "%s called in unready state\n", __func__);
		return -ENODEV;
	}

	if (shid->desc.no_output_report_ack)
		error = spi_hid_send_output_report(shid, &report);
	else
		error = spi_hid_sync_request(shid, &report);

	if (error) {
		dev_err(dev, "failed to send output report\n");
		return error;
	}

	return len;
}

static int spi_hid_ll_raw_request(struct hid_device *hid,
				  unsigned char reportnum, __u8 *buf,
				  size_t len, unsigned char rtype, int reqtype)
{
	struct spi_device *spi = hid->driver_data;
	struct spi_hid *shid = spi_get_drvdata(spi);
	struct device *dev = &spi->dev;
	int ret;

	switch (reqtype) {
	case HID_REQ_SET_REPORT:
		if (buf[0] != reportnum) {
			dev_err(dev, "report id mismatch\n");
			return -EINVAL;
		}

		if (rtype == HID_OUTPUT_REPORT)
			return spi_hid_ll_output_report(hid, buf, len);

		if (rtype != HID_FEATURE_REPORT)
			return -EINVAL;

		ret = spi_hid_set_request(shid, &buf[1], len - 1,
					  reportnum);
		if (ret) {
			dev_err(dev, "failed to set report\n");
			return ret;
		}

		ret = len;
		break;
	case HID_REQ_GET_REPORT:
		/*
		 * Only feature reports for now: GET_INPUT_REPORT is not
		 * supported.
		 */
		if (rtype != HID_FEATURE_REPORT)
			return -EOPNOTSUPP;

		ret = spi_hid_get_request(shid, reportnum, buf, len);
		if (ret < 0) {
			dev_err(dev, "failed to get report\n");
			return ret;
		}
		break;
	default:
		dev_err(dev, "invalid request type\n");
		return -EIO;
	}

	return ret;
}

static struct hid_ll_driver spi_hid_ll_driver = {
	.start = spi_hid_ll_start,
	.stop = spi_hid_ll_stop,
	.open = spi_hid_ll_open,
	.close = spi_hid_ll_close,
	.power = spi_hid_ll_power,
	.parse = spi_hid_ll_parse,
	.output_report = spi_hid_ll_output_report,
	.raw_request = spi_hid_ll_raw_request,
};

/*
 * At the end of probe we initialize the device:
 *   0) assert reset, bias the interrupt line
 *   1) sleep minimal reset delay
 *   2) power up the device
 *   3) deassert reset (high)
 * After this we expect an IRQ with a reset response.
 */
static int spi_hid_dev_init(struct spi_hid *shid)
{
	struct spi_device *spi = shid->spi;
	struct device *dev = &spi->dev;
	int error;

	guard(mutex)(&shid->power_lock);

	shid->ops->assert_reset(shid->ops);

	shid->ops->sleep_minimal_reset_delay(shid->ops);

	error = shid->ops->power_up(shid->ops);
	if (error) {
		dev_err(dev, "%s: could not power up: %d\n", __func__, error);
		return error;
	}

	shid->power_state = HIDSPI_ON;
	error = shid->ops->deassert_reset(shid->ops);
	if (error) {
		dev_err(dev, "%s: failed to deassert reset: %d\n", __func__, error);
		shid->ops->power_down(shid->ops);
		shid->power_state = HIDSPI_OFF;
		return error;
	}

	enable_irq(spi->irq);

	return 0;
}

static void spi_hid_panel_follower_work(struct work_struct *work)
{
	struct spi_hid *shid = container_of(work, struct spi_hid,
					    panel_follower_work);
	int error;

	/* Also does the first power up: probe leaves the device off. */
	error = spi_hid_resume(shid);
	if (error)
		dev_warn(&shid->spi->dev, "Power on failed: %d\n", error);
	/* Even a failed resume enables the IRQ; let suspend undo it. */
	WRITE_ONCE(shid->panel_follower_work_finished, true);
}

static int spi_hid_panel_follower_resume(struct drm_panel_follower *follower)
{
	struct spi_hid *shid = container_of(follower, struct spi_hid, panel_follower);

	/* Powering on can be slow; don't block the panel's power up. */
	WRITE_ONCE(shid->panel_follower_work_finished, false);
	schedule_work(&shid->panel_follower_work);

	return 0;
}

static int spi_hid_panel_follower_suspend(struct drm_panel_follower *follower)
{
	struct spi_hid *shid = container_of(follower, struct spi_hid, panel_follower);

	cancel_work_sync(&shid->panel_follower_work);

	if (!READ_ONCE(shid->panel_follower_work_finished))
		return 0;

	return spi_hid_suspend(shid);
}

static const struct drm_panel_follower_funcs
				spi_hid_panel_follower_prepare_funcs = {
	.panel_prepared = spi_hid_panel_follower_resume,
	.panel_unpreparing = spi_hid_panel_follower_suspend,
};

static int spi_hid_register_panel_follower(struct spi_hid *shid)
{
	struct device *dev = &shid->spi->dev;

	shid->panel_follower.funcs = &spi_hid_panel_follower_prepare_funcs;

	/*
	 * If we're not in control of our own power up/power down then we can't
	 * do the logic to manage wakeups. Give a warning if a user thought
	 * that was possible then force the capability off.
	 */
	if (device_can_wakeup(dev)) {
		dev_warn(dev, "Can't wakeup if following panel\n");
		device_set_wakeup_capable(dev, false);
	}

	return drm_panel_add_follower(dev, &shid->panel_follower);
}

int spi_hid_core_probe(struct spi_device *spi, struct spihid_ops *ops,
		       struct spi_hid_conf *conf)
{
	struct device *dev = &spi->dev;
	struct spi_hid *shid;
	int error;

	if (spi->irq <= 0)
		return dev_err_probe(dev, spi->irq ?: -EINVAL, "Missing IRQ\n");

	shid = devm_kzalloc(dev, sizeof(*shid), GFP_KERNEL);
	if (!shid)
		return -ENOMEM;

	shid->spi = spi;
	shid->power_state = HIDSPI_OFF;
	shid->ops = ops;
	shid->conf = conf;
	set_bit(SPI_HID_RESET_PENDING, &shid->flags);
	shid->is_panel_follower = drm_is_panel_follower(&spi->dev);

	spi_set_drvdata(spi, shid);

	/* Using now populated conf let's pre-calculate the read approvals */
	spi_hid_populate_read_approvals(shid->conf, shid->read_approval_header,
					shid->read_approval_body);

	mutex_init(&shid->output_lock);
	mutex_init(&shid->power_lock);
	mutex_init(&shid->io_lock);
	init_completion(&shid->output_done);
	init_completion(&shid->reset_done);

	INIT_WORK(&shid->reset_work, spi_hid_reset_work);
	INIT_WORK(&shid->refresh_work, spi_hid_refresh_work);
	INIT_WORK(&shid->panel_follower_work, spi_hid_panel_follower_work);

	/*
	 * we need to allocate the buffer without knowing the maximum
	 * size of the reports. Let's use HID_MAX_DESCRIPTOR_SIZE, then we do the
	 * real computation later.
	 */
	error = spi_hid_alloc_buffers(shid, HID_MAX_DESCRIPTOR_SIZE);
	if (error)
		return error;

	error = devm_request_threaded_irq(dev, spi->irq, NULL, spi_hid_dev_irq,
					  IRQF_ONESHOT | IRQF_NO_AUTOEN, dev_name(&spi->dev), shid);
	if (error) {
		dev_err(dev, "%s: unable to request threaded IRQ\n", __func__);
		return error;
	}

	/*
	 * Use device_can_wakeup(), not device_may_wakeup(): power/wakeup can
	 * change after probe, and the PM core checks it at suspend time.
	 */
	if (device_can_wakeup(dev)) {
		error = devm_pm_set_wake_irq(dev, spi->irq);
		if (error) {
			dev_err(dev, "%s: failed to set wake IRQ\n", __func__);
			return error;
		}
	}

	if (shid->is_panel_follower) {
		/* Like the IRQ: the first panel_prepared resume enables it. */
		disable_work(&shid->reset_work);
		error = spi_hid_register_panel_follower(shid);
		if (error)
			return dev_err_probe(dev, error,
					     "Failed to register panel follower\n");
	} else {
		error = spi_hid_dev_init(shid);
		if (error)
			return error;
	}

	dev_dbg(dev, "%s: d3 -> %s\n", __func__,
		spi_hid_power_mode_string(shid->power_state));

	return 0;
}
EXPORT_SYMBOL_GPL(spi_hid_core_probe);

void spi_hid_core_remove(struct spi_device *spi)
{
	struct spi_hid *shid = spi_get_drvdata(spi);
	struct device *dev = &spi->dev;
	int error;

	if (shid->is_panel_follower) {
		drm_panel_remove_follower(&shid->panel_follower);
		/* Already cancelled by panel_unpreparing; be explicit. */
		cancel_work_sync(&shid->panel_follower_work);
	}

	/*
	 * Follower suspend above can be skipped. Disabling again is
	 * fine: nothing re-enables the IRQ before devres frees it.
	 */
	disable_irq(spi->irq);
	disable_work_sync(&shid->reset_work);
	disable_work_sync(&shid->refresh_work);

	spi_hid_stop_hid(shid);

	if (shid->power_state != HIDSPI_OFF) {
		shid->ops->assert_reset(shid->ops);
		error = shid->ops->power_down(shid->ops);
		if (error)
			dev_err(dev, "failed to disable regulator: %d\n", error);
	}
}
EXPORT_SYMBOL_GPL(spi_hid_core_remove);

static int spi_hid_core_pm_suspend(struct device *dev)
{
	struct spi_hid *shid = dev_get_drvdata(dev);

	if (shid->is_panel_follower)
		return 0;

	return spi_hid_suspend(shid);
}

static int spi_hid_core_pm_resume(struct device *dev)
{
	struct spi_hid *shid = dev_get_drvdata(dev);

	if (shid->is_panel_follower)
		return 0;

	return spi_hid_resume(shid);
}

const struct dev_pm_ops spi_hid_core_pm = {
	SYSTEM_SLEEP_PM_OPS(spi_hid_core_pm_suspend, spi_hid_core_pm_resume)
};
EXPORT_SYMBOL_GPL(spi_hid_core_pm);

MODULE_DESCRIPTION("HID over SPI transport driver");
MODULE_AUTHOR("Dmitry Antipov <dmanti@microsoft.com>");
MODULE_LICENSE("GPL");
