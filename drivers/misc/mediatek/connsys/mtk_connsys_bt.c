// SPDX-License-Identifier: GPL-2.0-only
/*
 * MediaTek CONSYS native Bluetooth HCI driver over STP channel 0 (CONNSYS_STP_BT).
 *
 * Exposes a standard Linux hci_dev (hci0) directly on top of the CONNSYS
 * BTIF/STP transport so BlueZ and desktop/mobile shells can control Bluetooth
 * without any userspace bridge daemon.
 */

#include <linux/delay.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/unaligned.h>

#include "connsys.h"

#if IS_REACHABLE(CONFIG_BT)

#include <net/bluetooth/bluetooth.h>
#include <net/bluetooth/hci_core.h>

struct connsys_bt {
	struct connsys_dev *cd;
	struct hci_dev *hdev;
	struct mutex rx_lock;
	struct sk_buff *rx_skb;
	size_t rx_expected;
	u8 rx_pkt_type;
	u8 rx_hdr[4];
	size_t rx_hdr_len;
	size_t rx_hdr_pos;
	bool open;
};

static struct connsys_bt connsys_bt;

static void connsys_bt_rx_reset_locked(struct connsys_bt *bt)
{
	kfree_skb(bt->rx_skb);
	bt->rx_skb = NULL;
	bt->rx_expected = 0;
	bt->rx_pkt_type = 0;
	bt->rx_hdr_len = 0;
	bt->rx_hdr_pos = 0;
}

static size_t connsys_bt_hdr_len(u8 pkt_type)
{
	switch (pkt_type) {
	case HCI_EVENT_PKT:
		return HCI_EVENT_HDR_SIZE;
	case HCI_ACLDATA_PKT:
		return HCI_ACL_HDR_SIZE;
	case HCI_SCODATA_PKT:
		return HCI_SCO_HDR_SIZE;
	default:
		return 0;
	}
}

static size_t connsys_bt_payload_len(u8 pkt_type, const u8 *hdr)
{
	switch (pkt_type) {
	case HCI_EVENT_PKT:
		return hdr[1];
	case HCI_ACLDATA_PKT:
		return get_unaligned_le16(hdr + 2);
	case HCI_SCODATA_PKT:
		return hdr[2];
	default:
		return 0;
	}
}

bool connsys_bt_rx(struct connsys_dev *cd, const u8 *data, size_t len)
{
	struct connsys_bt *bt = &connsys_bt;
	static unsigned int bt_rx_log;
	size_t i = 0;

	if (bt_rx_log < 16) {
		bt_rx_log++;
		dev_info(cd->dev, "BT HCI RX[%u] (%zu B, open=%d): %*ph\n",
			 bt_rx_log, len, READ_ONCE(bt->open),
			 (int)min_t(size_t, len, 16), data);
	}

	if (!bt->hdev || !READ_ONCE(bt->open))
		return false;

	mutex_lock(&bt->rx_lock);
	if (!bt->open) {
		mutex_unlock(&bt->rx_lock);
		return false;
	}

	bt->hdev->stat.byte_rx += len;

	while (i < len) {
		if (!bt->rx_pkt_type) {
			u8 type = data[i++];
			size_t hlen = connsys_bt_hdr_len(type);

			if (!hlen) {
				bt->hdev->stat.err_rx++;
				continue;
			}
			bt->rx_pkt_type = type;
			bt->rx_hdr_len = hlen;
			bt->rx_hdr_pos = 0;
			continue;
		}

		if (bt->rx_hdr_pos < bt->rx_hdr_len) {
			size_t need = bt->rx_hdr_len - bt->rx_hdr_pos;
			size_t take = min(need, len - i);

			memcpy(bt->rx_hdr + bt->rx_hdr_pos, data + i, take);
			bt->rx_hdr_pos += take;
			i += take;

			if (bt->rx_hdr_pos == bt->rx_hdr_len) {
				size_t plen = connsys_bt_payload_len(bt->rx_pkt_type,
								     bt->rx_hdr);
				size_t total = bt->rx_hdr_len + plen;

				bt->rx_skb = bt_skb_alloc(total, GFP_KERNEL);
				if (!bt->rx_skb) {
					bt->hdev->stat.err_rx++;
					connsys_bt_rx_reset_locked(bt);
					continue;
				}
				hci_skb_pkt_type(bt->rx_skb) = bt->rx_pkt_type;
				skb_put_data(bt->rx_skb, bt->rx_hdr, bt->rx_hdr_len);
				bt->rx_expected = plen;

				if (!plen) {
					struct sk_buff *skb = bt->rx_skb;

					bt->rx_skb = NULL;
					connsys_bt_rx_reset_locked(bt);
					hci_recv_frame(bt->hdev, skb);
				}
			}
			continue;
		}

		if (bt->rx_skb && bt->rx_expected) {
			size_t take = min(bt->rx_expected, len - i);

			skb_put_data(bt->rx_skb, data + i, take);
			bt->rx_expected -= take;
			i += take;

			if (!bt->rx_expected) {
				struct sk_buff *skb = bt->rx_skb;

				bt->rx_skb = NULL;
				connsys_bt_rx_reset_locked(bt);
				hci_recv_frame(bt->hdev, skb);
			}
		}
	}

	mutex_unlock(&bt->rx_lock);
	return true;
}

static int connsys_bt_open(struct hci_dev *hdev)
{
	struct connsys_bt *bt = hci_get_drvdata(hdev);
	int ret;

	ret = connsys_func_on(bt->cd, WMT_FUNC_BT);
	if (ret)
		return ret;

	/* Let the CONNSYS BT subsystem finish bringing up its HCI mailbox */
	msleep(20);

	mutex_lock(&bt->rx_lock);
	connsys_bt_rx_reset_locked(bt);
	connsys_stp_flush(bt->cd, CONNSYS_STP_BT);
	WRITE_ONCE(bt->open, true);
	mutex_unlock(&bt->rx_lock);

	return 0;
}

static int connsys_bt_close(struct hci_dev *hdev)
{
	struct connsys_bt *bt = hci_get_drvdata(hdev);

	mutex_lock(&bt->rx_lock);
	WRITE_ONCE(bt->open, false);
	connsys_bt_rx_reset_locked(bt);
	mutex_unlock(&bt->rx_lock);

	return connsys_func_off(bt->cd, WMT_FUNC_BT);
}

static int connsys_bt_flush(struct hci_dev *hdev)
{
	struct connsys_bt *bt = hci_get_drvdata(hdev);

	mutex_lock(&bt->rx_lock);
	connsys_bt_rx_reset_locked(bt);
	connsys_stp_flush(bt->cd, CONNSYS_STP_BT);
	mutex_unlock(&bt->rx_lock);

	return 0;
}

static int connsys_bt_send_frame(struct hci_dev *hdev, struct sk_buff *skb)
{
	struct connsys_bt *bt = hci_get_drvdata(hdev);
	u8 pkt_type = hci_skb_pkt_type(skb);
	size_t total = skb->len + 1;
	u8 *buf;
	int ret, tries;

	if (total > CONNSYS_BTIF_MAX_LEN) {
		kfree_skb(skb);
		return -EMSGSIZE;
	}

	buf = kmalloc(total, GFP_KERNEL);
	if (!buf) {
		kfree_skb(skb);
		return -ENOMEM;
	}

	buf[0] = pkt_type;
	memcpy(buf + 1, skb->data, skb->len);

	{
		static unsigned int bt_tx_log;

		if (bt_tx_log < 16) {
			bt_tx_log++;
			dev_info(bt->cd->dev, "BT HCI TX[%u] (%zu B): %*ph\n",
				 bt_tx_log, total,
				 (int)min_t(size_t, total, 16), buf);
		}
	}

	for (tries = 0; tries < 50; tries++) {
		ret = connsys_stp_send(bt->cd, CONNSYS_STP_BT, buf, total);
		if (ret != -EAGAIN)
			break;
		msleep(2);
	}
	kfree(buf);

	if (ret < 0) {
		hdev->stat.err_tx++;
		kfree_skb(skb);
		return ret;
	}

	hdev->stat.byte_tx += total;
	switch (pkt_type) {
	case HCI_COMMAND_PKT:
		hdev->stat.cmd_tx++;
		break;
	case HCI_ACLDATA_PKT:
		hdev->stat.acl_tx++;
		break;
	case HCI_SCODATA_PKT:
		hdev->stat.sco_tx++;
		break;
	}

	kfree_skb(skb);
	return 0;
}

int connsys_bt_init(struct connsys_dev *cd)
{
	struct hci_dev *hdev;
	int ret;

	memset(&connsys_bt, 0, sizeof(connsys_bt));
	connsys_bt.cd = cd;
	mutex_init(&connsys_bt.rx_lock);

	hdev = hci_alloc_dev();
	if (!hdev)
		return -ENOMEM;

	hdev->bus = HCI_SMD;
	hci_set_drvdata(hdev, &connsys_bt);
	SET_HCIDEV_DEV(hdev, cd->dev);

	hdev->open = connsys_bt_open;
	hdev->close = connsys_bt_close;
	hdev->flush = connsys_bt_flush;
	hdev->send = connsys_bt_send_frame;

	/*
	 * MT6755 CONNSYS BT ROM reports max_page = 2 in Extended Features page 1
	 * but returns status 0x11 (-ENOSYS) when page 2 (opcode 0x1004) is read.
	 */
	hci_set_quirk(hdev, HCI_QUIRK_BROKEN_LOCAL_EXT_FEATURES_PAGE_2);

	connsys_bt.hdev = hdev;

	ret = hci_register_dev(hdev);
	if (ret) {
		hci_free_dev(hdev);
		connsys_bt.hdev = NULL;
		return ret;
	}

	dev_info(cd->dev, "Bluetooth %s registered over CONNSYS STP\n",
		 hdev->name);
	return 0;
}

void connsys_bt_exit(struct connsys_dev *cd)
{
	struct hci_dev *hdev = connsys_bt.hdev;

	if (!hdev)
		return;

	hci_unregister_dev(hdev);
	mutex_lock(&connsys_bt.rx_lock);
	WRITE_ONCE(connsys_bt.open, false);
	connsys_bt_rx_reset_locked(&connsys_bt);
	mutex_unlock(&connsys_bt.rx_lock);
	hci_free_dev(hdev);
	connsys_bt.hdev = NULL;
}

#else

bool connsys_bt_rx(struct connsys_dev *cd, const u8 *data, size_t len)
{
	return false;
}

int connsys_bt_init(struct connsys_dev *cd)
{
	return 0;
}

void connsys_bt_exit(struct connsys_dev *cd)
{
}

#endif
