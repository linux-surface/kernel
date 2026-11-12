/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) 2021 Microsoft Corporation
 * Copyright (c) 2026 Google LLC
 */

#ifndef SPI_HID_CORE_H
#define SPI_HID_CORE_H

#include <linux/hid-over-spi.h>
#include <linux/spi/spi.h>

#include <drm/drm_panel.h>

/* Protocol message size constants */
#define SPI_HID_READ_APPROVAL_LEN		5
#define SPI_HID_OUTPUT_HEADER_LEN		8

/* Raw input buffer with data from the bus */
struct spi_hid_input_buf {
	u8 header[HIDSPI_INPUT_HEADER_SIZE];
	u8 body[HIDSPI_INPUT_BODY_HEADER_SIZE];
	u8 content[];
};

/* Raw output report buffer to be put on the bus */
struct spi_hid_output_buf {
	u8 header[SPI_HID_OUTPUT_HEADER_LEN];
	u8 content[];
};

/* Processed data from a device descriptor */
struct spi_hid_device_descriptor {
	u16 hid_version;
	u16 report_descriptor_length;
	u16 max_input_length;
	u16 max_output_length;
	u16 max_fragment_length;
	u16 vendor_id;
	u16 product_id;
	u16 version_id;
	u8 no_output_report_ack;
	/* SPI_HID_PROTOCOL_V2 only: where requests are written */
	u16 report_descriptor_register;
	u16 output_register;
};

/* Driver context */
struct spi_hid {
	struct spi_device	*spi;	/* spi device. */
	struct hid_device	*hid;	/* pointer to corresponding HID dev. */

	struct spi_transfer	input_transfer[2];	/* Transfer buffer for read and write. */
	struct spi_message	input_message;	/* used to execute a sequence of spi transfers. */

	struct spihid_ops	*ops;
	struct spi_hid_conf	*conf;

	struct spi_hid_device_descriptor desc;	/* HID device descriptor. */
	struct spi_hid_output_buf *output;	/* Output buffer. */
	struct spi_hid_input_buf *input;	/* Input buffer. */
	struct spi_hid_input_buf *response;	/* Response buffer. */

	struct drm_panel_follower panel_follower;
	bool	is_panel_follower;
	bool	panel_follower_work_finished;

	u16 response_length;
	u8 response_content_id;
	u16 bufsize;
	/* Response type awaited by a sync request, 0 if none. Protected by io_lock. */
	u8 expected_response;
	/* Content ID of that request. Protected by io_lock. */
	u8 expected_content_id;

	enum hidspi_power_state power_state;

	u8 reset_attempts;	/* The number of reset attempts. */

	unsigned long flags;	/* device flags. */

	struct work_struct reset_work;
	struct work_struct panel_follower_work;

	/*
	 * Serializes request/response transactions: held from sending a
	 * request until its response in shid->response has been consumed.
	 * Taken before io_lock.
	 */
	struct mutex output_lock;
	/* Power lock to make sure one power state change at a time. */
	struct mutex power_lock;
	/*
	 * Serializes SPI bus transfers (output writes vs. IRQ-thread reads) and
	 * protects shid->expected_response, updates to shid->desc and
	 * publication of shid->hid. Held only briefly and never while waiting
	 * for a response, since the IRQ thread needs it to deliver that
	 * response. Nests inside output_lock.
	 *
	 * It does not keep the hid_device alive: the IRQ must be quiesced with
	 * disable_irq() before the hid_device is destroyed.
	 */
	struct mutex io_lock;

	struct completion output_done;
	/* Completed once the device descriptor is received after a reset. */
	struct completion reset_done;

	u32 report_descriptor_crc32;	/* HID report descriptor crc32 checksum. */

	/* DMA-safe transfer buffers */
	u8 read_approval_header[SPI_HID_READ_APPROVAL_LEN] ____cacheline_aligned;
	u8 read_approval_body[SPI_HID_READ_APPROVAL_LEN];
};

#endif /* SPI_HID_CORE_H */
