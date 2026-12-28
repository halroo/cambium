// SPDX-License-Identifier: MIT
/*
 * darwin-btd: Native Linux Bluetooth H4 <-> Darwin /dev/cu.BLTH PTY bridge
 * with optional /dev/vhci Dual-Mode Bluetooth 5.2 controller simulator.
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifndef AF_BLUETOOTH
#define AF_BLUETOOTH 31
#endif

#define BTPROTO_HCI       1
#define HCI_CHANNEL_RAW   0
#define HCI_CHANNEL_USER  1

/* Linux include/net/bluetooth/hci_sock.h user ABI. */
#define SOL_HCI             0
#define HCI_FILTER          2
#define HCI_DEV_NONE        0xffff
#define HCI_EV_STACK_INTERNAL 0xfd
#define POLL_DEAD (POLLERR | POLLHUP | POLLNVAL)

struct hci_ufilter {
	uint32_t type_mask;
	uint32_t event_mask[2];
	uint16_t opcode;
};

struct sockaddr_hci {
	sa_family_t    hci_family;
	unsigned short hci_dev;
	unsigned short hci_channel;
};

/* H4 / Linux vhci packet indicators */
#define HCI_COMMAND_PKT   0x01
#define HCI_ACLDATA_PKT   0x02
#define HCI_SCODATA_PKT   0x03
#define HCI_EVENT_PKT     0x04
#define HCI_ISODATA_PKT   0x05
#define HCI_VENDOR_PKT    0xff

/* Linux drivers/bluetooth/hci_vhci.c device creation opcode */
#define VHCI_HCI_PRIMARY  0x00

/* Bluetooth 5.2 Core Spec version code */
#define BT_VER_5_2        0x0b

/* HCI Events */
#define HCI_EV_INQUIRY_COMPLETE         0x01
#define HCI_EV_DISCONN_COMPLETE         0x05
#define HCI_EV_CMD_COMPLETE             0x0e
#define HCI_EV_CMD_STATUS               0x0f
#define HCI_EV_EXTENDED_INQUIRY_RESULT  0x2f
#define HCI_EV_LE_META                  0x3e

/* LE Meta Subevents */
#define HCI_EV_LE_ADVERTISING_REPORT    0x02
#define HCI_EV_LE_EXT_ADV_REPORT        0x0d

/* Maximum H4 frame buffer sizes */
#define H4_MAX_FRAME_SIZE 2048
#define H4_STREAM_BUF_CAP 8192

struct vhci_sim_state {
	int fd;
	int created_dev_id;
	uint8_t bdaddr[6];         /* Wire LE: 10:F7:25:CC:BB:AA -> AA:BB:CC:25:F7:10 */
	uint8_t le_random_addr[6];
	char local_name[248];
	uint8_t dev_class[3];
	uint8_t event_mask[8];
	uint8_t event_mask_page2[8];
	uint8_t le_event_mask[8];
	uint8_t eir[240];
	uint8_t scan_enable;
	uint8_t inquiry_mode;
	uint8_t ssp_mode;
	uint8_t sc_support;
	uint8_t le_host_support;
	uint8_t le_simul_support;
	uint8_t auth_enable;
	uint8_t page_scan_type;
	uint8_t inq_scan_type;
	uint16_t page_scan_interval;
	uint16_t page_scan_window;
	uint16_t inq_scan_interval;
	uint16_t inq_scan_window;
	uint16_t voice_setting;
	uint16_t def_link_policy;
	uint16_t le_def_tx_len;
	uint16_t le_def_tx_time;
	bool inquiry_active;
	bool le_scan_enabled;
	bool le_ext_scan_enabled;
	bool le_adv_enabled;
	bool le_addr_resolv_enabled;
};

struct bridge_stats {
	uint64_t pty_to_hci_frames;
	uint64_t hci_to_pty_frames;
	uint64_t intercepted_vsc_frames;
	uint64_t vhci_cmd_frames;
	uint64_t vhci_evt_frames;
	uint16_t last_cmd_opcode;
};

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static uint64_t monotonic_ms(void)
{
	struct timespec ts = { 0, 0 };

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint16_t get_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static void put_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static int write_full(int fd, const uint8_t *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);

		if (n > 0) {
			off += (size_t)n;
			continue;
		}
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			struct pollfd pfd = {
				.fd = fd,
				.events = POLLOUT,
				.revents = 0,
			};
			int pr = poll(&pfd, 1, 500);

			if (pr <= 0 || (pfd.revents & POLL_DEAD))
				return -1;
			continue;
		}
		return -1;
	}
	return 0;
}

static int write_dgram(int fd, const uint8_t *buf, size_t len)
{
	for (;;) {
		ssize_t n = write(fd, buf, len);

		if (n == (ssize_t)len)
			return 0;
		if (n >= 0)
			return -1;
		if (errno == EINTR)
			continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			struct pollfd pfd = {
				.fd = fd,
				.events = POLLOUT,
				.revents = 0,
			};
			if (poll(&pfd, 1, 500) <= 0)
				return -1;
			if (pfd.revents & POLL_DEAD) {
				errno = EPIPE;
				return -1;
			}
			continue;
		}
		return -1;
	}
}

static bool cmdline_has_token(const char *token)
{
	char buf[4096];
	int fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
	ssize_t n;
	size_t tok_len;
	const char *p;

	if (fd < 0)
		return false;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return false;
	buf[n] = '\0';

	tok_len = strlen(token);
	p = buf;
	while (*p) {
		while (*p && isspace((unsigned char)*p))
			p++;
		if (!*p)
			break;
		const char *start = p;

		while (*p && !isspace((unsigned char)*p))
			p++;
		if ((size_t)(p - start) == tok_len &&
		    memcmp(start, token, tok_len) == 0)
			return true;
	}
	return false;
}

struct device_link {
	char path[PATH_MAX];
	int fd;
};

/* Pin our symlink inode across the session. A replacement (even one
 * pointing at the same PTY) must survive our disconnect cleanup. */
static int publish_link(struct device_link *link, const char *target, const char *path)
{
	char tmp[PATH_MAX];
	int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());

	if (n < 0 || (size_t)n >= sizeof(tmp)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	if (symlink(target, tmp) < 0)
		return -1;
	link->fd = open(tmp, O_PATH | O_NOFOLLOW | O_CLOEXEC);
	if (link->fd < 0 ||
	    renameat2(AT_FDCWD, tmp, AT_FDCWD, path, RENAME_NOREPLACE) < 0) {
		int saved = errno;

		if (link->fd >= 0)
			close(link->fd);
		link->fd = -1;
		unlink(tmp);
		errno = saved;
		return -1;
	}
	strcpy(link->path, path);
	return 0;
}

static void remove_link(struct device_link *link)
{
	struct stat owned, current;

	if (link->fd < 0)
		return;
	if (fstat(link->fd, &owned) == 0 && lstat(link->path, &current) == 0 &&
	    current.st_dev == owned.st_dev && current.st_ino == owned.st_ino)
		(void)unlink(link->path);
	close(link->fd);
	link->fd = -1;
}

static bool same_dir_inode(const char *a, const char *b)
{
	struct stat sta, stb;

	if (stat(a, &sta) < 0 || stat(b, &stb) < 0)
		return false;
	return sta.st_dev == stb.st_dev && sta.st_ino == stb.st_ino;
}

static void mirror_link(struct device_link *link, const char *macos_root,
			const char *slave_path, const char *dev_link)
{
	char macos_dev_dir[PATH_MAX];
	char macos_link[PATH_MAX];
	struct stat st;

	if (!macos_root || !*macos_root || strncmp(dev_link, "/dev/", 5) != 0)
		return;
	if (snprintf(macos_dev_dir, sizeof(macos_dev_dir), "%s/dev", macos_root) >=
	    (int)sizeof(macos_dev_dir))
		return;
	if (stat(macos_dev_dir, &st) < 0 || !S_ISDIR(st.st_mode))
		return;
	if (same_dir_inode("/dev", macos_dev_dir))
		return;
	if (snprintf(macos_link, sizeof(macos_link), "%s%s", macos_root, dev_link) >=
	    (int)sizeof(macos_link))
		return;
	if (publish_link(link, slave_path, macos_link) < 0) {
		fprintf(stderr, "darwin-btd: warning: failed to mirror symlink %s -> %s: %s\n",
			macos_link, slave_path, strerror(errno));
	}
}

static void write_status_snapshot(const char *macos_root, const char *state,
				  int hci_index,
				  bool sim_vhci,
				  const char *pty_cu,
				  const char *slave_path,
				  const struct bridge_stats *stats)
{
	const char *paths[2];
	char macos_status[PATH_MAX], controller[16] = "";
	size_t count = 0;

	if (hci_index >= 0)
		snprintf(controller, sizeof(controller), "hci%d", hci_index);
	paths[count++] = "/run/darwin-net/btd.status";
	if (macos_root && *macos_root) {
		char var_run[PATH_MAX];
		struct stat st;

		if (snprintf(var_run, sizeof(var_run), "%s/private/var/run", macos_root) <
		    (int)sizeof(var_run) &&
		    stat(var_run, &st) == 0 && S_ISDIR(st.st_mode) &&
		    snprintf(macos_status, sizeof(macos_status),
			     "%s/private/var/run/darwin-btd.status", macos_root) <
		    (int)sizeof(macos_status)) {
			paths[count++] = macos_status;
		}
	}

	for (size_t i = 0; i < count; i++) {
		char tmp[PATH_MAX];
		char content[512];
		int fd, len;

		if (snprintf(tmp, sizeof(tmp), "%s.tmp", paths[i]) >= (int)sizeof(tmp))
			continue;
		fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
		if (fd < 0)
			continue;
		len = snprintf(content, sizeof(content),
			       "STATE=%s\n"
			       "HCI_DEV=%s\n"
			       "SIM_VHCI=%d\n"
			       "PTY_CU=%s\n"
			       "PTY_SLAVE=%s\n"
			       "PTY_TO_HCI_FRAMES=%llu\n"
			       "HCI_TO_PTY_FRAMES=%llu\n"
			       "INTERCEPTED_VSC_FRAMES=%llu\n"
			       "VHCI_CMD_FRAMES=%llu\n"
			       "VHCI_EVT_FRAMES=%llu\n"
			       "LAST_CMD_OPCODE=0x%04x\n",
			       state, controller,
			       sim_vhci ? 1 : 0,
			       pty_cu,
			       slave_path,
			       (unsigned long long)stats->pty_to_hci_frames,
			       (unsigned long long)stats->hci_to_pty_frames,
			       (unsigned long long)stats->intercepted_vsc_frames,
			       (unsigned long long)stats->vhci_cmd_frames,
			       (unsigned long long)stats->vhci_evt_frames,
			       (unsigned int)stats->last_cmd_opcode);
		if (len > 0 && (size_t)len < sizeof(content) &&
		    write_full(fd, (const uint8_t *)content, (size_t)len) == 0) {
			close(fd);
			(void)rename(tmp, paths[i]);
		} else {
			close(fd);
			unlink(tmp);
		}
	}
}

/* ==========================================================================
 * Dual-Mode Bluetooth 5.2 Virtual Controller (/dev/vhci)
 * ========================================================================== */

static void vhci_sim_reset_defaults(struct vhci_sim_state *sim)
{
	/* Wire BD_ADDR 10:F7:25:CC:BB:AA -> human-readable AA:BB:CC:25:F7:10 */
	static const uint8_t default_bdaddr[6] = {
		0x10, 0xf7, 0x25, 0xcc, 0xbb, 0xaa
	};
	static const char default_name[] = "Darwin Virtual Bluetooth 5.2";

	memcpy(sim->bdaddr, default_bdaddr, sizeof(sim->bdaddr));
	memset(sim->le_random_addr, 0, sizeof(sim->le_random_addr));
	memset(sim->local_name, 0, sizeof(sim->local_name));
	memcpy(sim->local_name, default_name, sizeof(default_name) - 1);

	/* Desktop/Laptop Computer class of device */
	sim->dev_class[0] = 0x0c;
	sim->dev_class[1] = 0x01;
	sim->dev_class[2] = 0x3e;

	memset(sim->event_mask, 0xff, sizeof(sim->event_mask));
	memset(sim->event_mask_page2, 0, sizeof(sim->event_mask_page2));
	memset(sim->le_event_mask, 0x1f, sizeof(sim->le_event_mask));
	memset(sim->eir, 0, sizeof(sim->eir));

	sim->scan_enable = 0x00;
	sim->inquiry_mode = 0x02; /* Extended Inquiry Result mode */
	sim->ssp_mode = 0x01;
	sim->sc_support = 0x01;
	sim->le_host_support = 0x01;
	sim->le_simul_support = 0x00;
	sim->auth_enable = 0x00;
	sim->page_scan_type = 0x00;
	sim->inq_scan_type = 0x00;
	sim->page_scan_interval = 0x0800;
	sim->page_scan_window = 0x0012;
	sim->inq_scan_interval = 0x0800;
	sim->inq_scan_window = 0x0012;
	sim->voice_setting = 0x0060;
	sim->def_link_policy = 0x0007;
	sim->le_def_tx_len = 251;
	sim->le_def_tx_time = 2120;
	sim->inquiry_active = false;
	sim->le_scan_enabled = false;
	sim->le_ext_scan_enabled = false;
	sim->le_adv_enabled = false;
	sim->le_addr_resolv_enabled = false;
}

static void vhci_fill_local_features_page0(uint8_t out[8])
{
	/* Dual-Mode BR/EDR + LE controller with EIR, SSP, RSSI, and Extended Features */
	out[0] = 0xff; /* 3/5-slot, encryption, slot offset, timing, rswitch, hold, sniff */
	out[1] = 0xfe; /* power ctrl req, CQDDR, SCO, HV2, HV3, u-law, A-law, CVSD */
	out[2] = 0x8d; /* paging neg, power ctrl, transparent sync, AFH periph */
	out[3] = 0xfe; /* EDR 2M/3M, enh/interlaced inq/page scan, RSSI with inq, EV3 */
	out[4] = 0xd8; /* AFH class periph, AFH cap central, BR/EDR supported (bit5=0), LE Supported (bit6=1), 3-slot EDR */
	out[5] = 0x3d; /* 5-slot EDR, pause enc, AFH class central, EDR eSCO 2M/3M */
	out[6] = 0x5b; /* EIR (bit0), Simul LE+BR/EDR (bit1), SSP (bit3), Encap PDU, Non-flush PBF */
	out[7] = 0x87; /* LSTO event, Inq TX power, Enh power ctrl, Extended features (bit7) */
}

static void vhci_fill_supported_commands(uint8_t cmds[64])
{
	memset(cmds, 0, 64);
	cmds[0]  = 0x23; /* Inquiry, Inquiry Cancel, Disconnect */
	cmds[2]  = 0x80; /* Read Remote Version Info */
	cmds[5]  = 0xd0; /* Write Def Link Policy, Set Event Mask, Reset */
	cmds[6]  = 0xa1; /* Set Event Filter, Read Stored Link Key, Delete Stored Link Key */
	cmds[7]  = 0xec; /* Write/Read Local Name, Write Conn Accept Timeout, Write Page Timeout, Write Scan Enable */
	cmds[8]  = 0x3f; /* Read/Write Page Scan Activity, Read/Write Inq Scan Activity, Read/Write Auth Enable */
	cmds[9]  = 0x0f; /* Read/Write Class of Device, Read/Write Voice Setting */
	cmds[10] = 0xc0; /* Host Buffer Size, Host Number of Completed Packets */
	cmds[11] = 0x03; /* Read Num Supported IAC, Read Current IAC LAP */
	cmds[12] = 0x70; /* Read/Write Inquiry Scan Type, Write Inquiry Mode */
	cmds[13] = 0x03; /* Read/Write Page Scan Type */
	cmds[14] = 0xf8; /* Read Local Version, Commands, Features, Ext Features, Buffer Size */
	cmds[15] = 0x22; /* Read BD_ADDR, Read RSSI */
	cmds[17] = 0x33; /* Read/Write EIR, Read/Write Simple Pairing Mode */
	cmds[18] = 0x03; /* Read/Write Inquiry Response Transmit Power Level */
	cmds[22] = 0x04; /* Set Event Mask Page 2 */
	cmds[24] = 0x60; /* Read/Write LE Host Support */
	cmds[25] = 0xf7; /* LE Set Event Mask, Read Buf Size, Read Local Feats, Set Rand Addr, Adv Params/TxPwr/Data */
	cmds[26] = 0xcf; /* LE Scan Rsp Data, Adv Enable, Scan Params, Scan Enable, Read/Clear Filter Accept List */
	cmds[27] = 0x24; /* LE Conn Update, Read Remote Features */
	cmds[28] = 0x08; /* LE Read Supported States */
	cmds[32] = 0x30; /* Read/Write Secure Connections Host Support */
	cmds[33] = 0x30; /* LE Read/Write Suggested Default Data Length */
	cmds[34] = 0x78; /* LE Add/Remove/Clear Resolving List, Read Resolving List Size */
	cmds[35] = 0x67; /* LE Set Addr Resolv, Set RPA Timeout, Read Max Data Len, Set Default PHY, Set PHY */
	cmds[36] = 0x7f; /* LE Set Adv Set Rand Addr, Set Ext Adv Params/Data/ScanRsp/Enable, Read Max Adv Len, Read Num Adv Sets */
	cmds[37] = 0x63; /* LE Remove/Clear Adv Sets, LE Set Ext Scan Params, LE Set Ext Scan Enable */
	cmds[38] = 0x80; /* LE Read Transmit Power */
	cmds[39] = 0x04; /* LE Set Privacy Mode */
}

static void vhci_fill_le_features(uint8_t le_feat[8])
{
	memset(le_feat, 0, 8);
	/* LE Enc, Conn Param Req, Ext Reject, Periph Feat, LE Ping, Data Len Ext, LL Privacy, Ext Scan Filter */
	le_feat[0] = 0xff;
	/* LE 2M PHY (0x01), LE Coded PHY (0x08), LE Extended Advertising (0x10), CSA #2 (0x40) */
	le_feat[1] = 0x59;
}

static int vhci_send_event(struct vhci_sim_state *sim,
			   struct bridge_stats *stats,
			   uint8_t evt_code,
			   const uint8_t *payload,
			   uint8_t plen)
{
	uint8_t frame[3 + 255];

	frame[0] = HCI_EVENT_PKT;
	frame[1] = evt_code;
	frame[2] = plen;
	if (plen > 0 && payload)
		memcpy(frame + 3, payload, plen);
	if (write_dgram(sim->fd, frame, (size_t)3 + plen) < 0)
		return -1;
	stats->vhci_evt_frames++;
	return 0;
}

static int vhci_send_cmd_complete(struct vhci_sim_state *sim,
				  struct bridge_stats *stats,
				  uint16_t opcode,
				  const uint8_t *ret_params,
				  uint8_t ret_len)
{
	uint8_t payload[255];

	if ((size_t)ret_len + 3 > sizeof(payload))
		return -1;
	payload[0] = 0x01; /* Num_HCI_Command_Packets */
	put_le16(payload + 1, opcode);
	if (ret_len > 0 && ret_params)
		memcpy(payload + 3, ret_params, ret_len);
	return vhci_send_event(sim, stats, HCI_EV_CMD_COMPLETE,
			       payload, (uint8_t)(3 + ret_len));
}

static int vhci_send_cmd_complete_status(struct vhci_sim_state *sim,
					 struct bridge_stats *stats,
					 uint16_t opcode,
					 uint8_t status)
{
	return vhci_send_cmd_complete(sim, stats, opcode, &status, 1);
}

static int vhci_send_cmd_status(struct vhci_sim_state *sim,
				struct bridge_stats *stats,
				uint16_t opcode,
				uint8_t status)
{
	uint8_t payload[4];

	payload[0] = status;
	payload[1] = 0x01; /* Num_HCI_Command_Packets */
	put_le16(payload + 2, opcode);
	return vhci_send_event(sim, stats, HCI_EV_CMD_STATUS, payload, 4);
}

static int vhci_emit_simulated_inquiry_peer(struct vhci_sim_state *sim,
					    struct bridge_stats *stats)
{
	/* Simulated Classic Audio peer "Darwin-KVM-Audio" at 11:22:33:44:55:66 */
	static const char peer_name[] = "Darwin-KVM-Audio";
	/* Wire LE BD_ADDR for 11:22:33:44:55:66 */
	static const uint8_t peer_bdaddr[6] = {
		0x66, 0x55, 0x44, 0x33, 0x22, 0x11
	};
	uint8_t payload[255];
	uint8_t *eir;
	size_t name_len = sizeof(peer_name) - 1;

	memset(payload, 0, sizeof(payload));
	payload[0] = 0x01; /* Num_Responses = 1 */
	memcpy(payload + 1, peer_bdaddr, 6);
	payload[7] = 0x01; /* Page_Scan_Repetition_Mode = R1 */
	payload[8] = 0x00; /* Reserved */
	/* Class_Of_Device: Audio/Video Wearable Headset (0x240404) */
	payload[9]  = 0x04;
	payload[10] = 0x04;
	payload[11] = 0x24;
	/* Clock_Offset = 0x0000 */
	payload[12] = 0x00;
	payload[13] = 0x00;
	/* RSSI = -48 dBm */
	payload[14] = (uint8_t)(int8_t)-48;

	/* Extended_Inquiry_Response[240] at payload[15..254] */
	eir = payload + 15;
	eir[0] = (uint8_t)(1 + name_len);
	eir[1] = 0x09; /* Complete Local Name */
	memcpy(eir + 2, peer_name, name_len);
	/* 16-bit Service Class UUIDs: Audio Sink (0x110B), Handsfree (0x111E) */
	eir[2 + name_len] = 0x05;
	eir[3 + name_len] = 0x03;
	eir[4 + name_len] = 0x0b;
	eir[5 + name_len] = 0x11;
	eir[6 + name_len] = 0x1e;
	eir[7 + name_len] = 0x11;

	return vhci_send_event(sim, stats, HCI_EV_EXTENDED_INQUIRY_RESULT,
			       payload, 255);
}

static size_t vhci_build_ble_ad_data(uint8_t out[31])
{
	static const char ble_name[] = "Darwin-KVM-BLE";
	size_t name_len = sizeof(ble_name) - 1;
	size_t off = 0;

	/* Flags: LE General Discoverable + BR/EDR Not Supported */
	out[off++] = 0x02;
	out[off++] = 0x01;
	out[off++] = 0x06;

	/* Complete Local Name */
	out[off++] = (uint8_t)(1 + name_len);
	out[off++] = 0x09;
	memcpy(out + off, ble_name, name_len);
	off += name_len;

	return off;
}

static int vhci_emit_simulated_le_adv_report(struct vhci_sim_state *sim,
					     struct bridge_stats *stats)
{
	/* Simulated BLE peer "Darwin-KVM-BLE" at 22:33:44:55:66:77 (wire LE: 77:66:55:44:33:22) */
	static const uint8_t ble_bdaddr[6] = {
		0x77, 0x66, 0x55, 0x44, 0x33, 0x22
	};
	uint8_t ad[31];
	size_t ad_len = vhci_build_ble_ad_data(ad);
	uint8_t payload[64];
	size_t off = 0;

	payload[off++] = HCI_EV_LE_ADVERTISING_REPORT; /* Subevent_Code = 0x02 */
	payload[off++] = 0x01;                         /* Num_Reports = 1 */
	payload[off++] = 0x00;                         /* Event_Type = ADV_IND */
	payload[off++] = 0x00;                         /* Address_Type = Public */
	memcpy(payload + off, ble_bdaddr, 6);
	off += 6;
	payload[off++] = (uint8_t)ad_len;
	memcpy(payload + off, ad, ad_len);
	off += ad_len;
	payload[off++] = (uint8_t)(int8_t)-45;         /* RSSI = -45 dBm */

	return vhci_send_event(sim, stats, HCI_EV_LE_META, payload, (uint8_t)off);
}

static int vhci_emit_simulated_le_ext_adv_report(struct vhci_sim_state *sim,
						 struct bridge_stats *stats)
{
	/* Simulated BLE peer "Darwin-KVM-BLE" at 22:33:44:55:66:77 (wire LE: 77:66:55:44:33:22) */
	static const uint8_t ble_bdaddr[6] = {
		0x77, 0x66, 0x55, 0x44, 0x33, 0x22
	};
	uint8_t ad[31];
	size_t ad_len = vhci_build_ble_ad_data(ad);
	uint8_t payload[80];
	size_t off = 0;

	payload[off++] = HCI_EV_LE_EXT_ADV_REPORT; /* Subevent_Code = 0x0d */
	payload[off++] = 0x01;                     /* Num_Reports = 1 */
	put_le16(payload + off, 0x0013);           /* Legacy ADV_IND (connectable+scannable+legacy) */
	off += 2;
	payload[off++] = 0x00;                     /* Address_Type = Public */
	memcpy(payload + off, ble_bdaddr, 6);
	off += 6;
	payload[off++] = 0x01;                     /* Primary_PHY = 1M */
	payload[off++] = 0x00;                     /* Secondary_PHY = None */
	payload[off++] = 0xff;                     /* Advertising_SID = N/A */
	payload[off++] = 0x7f;                     /* Tx_Power = N/A */
	payload[off++] = (uint8_t)(int8_t)-45;     /* RSSI = -45 dBm */
	put_le16(payload + off, 0x0000);           /* Periodic_Advertising_Interval = 0 */
	off += 2;
	payload[off++] = 0x00;                     /* Direct_Address_Type */
	memset(payload + off, 0, 6);               /* Direct_Address */
	off += 6;
	payload[off++] = (uint8_t)ad_len;
	memcpy(payload + off, ad, ad_len);
	off += ad_len;

	return vhci_send_event(sim, stats, HCI_EV_LE_META, payload, (uint8_t)off);
}

static void vhci_handle_hci_command(struct vhci_sim_state *sim,
				    struct bridge_stats *stats,
				    const uint8_t *cmd,
				    size_t cmd_len)
{
	uint16_t opcode;
	uint8_t plen;
	const uint8_t *params;

	if (cmd_len < 3)
		return;
	opcode = get_le16(cmd);
	plen = cmd[2];
	if (cmd_len < (size_t)3 + plen)
		plen = (uint8_t)(cmd_len - 3);
	params = cmd + 3;

	stats->vhci_cmd_frames++;
	stats->last_cmd_opcode = opcode;

	switch (opcode) {
	/* --- Link Control Commands (OGF 0x01) --- */
	case 0x0401: /* HCI_Inquiry */
		sim->inquiry_active = true;
		(void)vhci_send_cmd_status(sim, stats, opcode, 0x00);
		(void)vhci_emit_simulated_inquiry_peer(sim, stats);
		sim->inquiry_active = false;
		{
			uint8_t inq_status = 0x00;

			(void)vhci_send_event(sim, stats, HCI_EV_INQUIRY_COMPLETE,
					      &inq_status, 1);
		}
		return;

	case 0x0402: /* HCI_Inquiry_Cancel */
		sim->inquiry_active = false;
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0406: /* HCI_Disconnect */
		(void)vhci_send_cmd_status(sim, stats, opcode, 0x00);
		if (plen >= 2) {
			uint8_t disc[4];

			disc[0] = 0x00;
			disc[1] = params[0];
			disc[2] = params[1];
			disc[3] = plen >= 3 ? params[2] : 0x16;
			(void)vhci_send_event(sim, stats, HCI_EV_DISCONN_COMPLETE, disc, 4);
		}
		return;

	/* --- Link Policy Commands (OGF 0x02) --- */
	case 0x080e: { /* Read_Default_Link_Policy_Settings */
		uint8_t rp[3];

		rp[0] = 0x00;
		put_le16(rp + 1, sim->def_link_policy);
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x080f: /* Write_Default_Link_Policy_Settings */
		if (plen >= 2)
			sim->def_link_policy = get_le16(params);
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	/* --- Controller & Baseband Commands (OGF 0x03) --- */
	case 0x0c01: /* Set_Event_Mask */
		if (plen >= 8)
			memcpy(sim->event_mask, params, 8);
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c03: /* HCI_Reset */
		vhci_sim_reset_defaults(sim);
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c05: /* Set_Event_Filter */
	case 0x0c16: /* Write_Connection_Accept_Timeout */
	case 0x0c18: /* Write_Page_Timeout */
	case 0x0c2f: /* Write_Synchronous_Flow_Control_Enable */
	case 0x0c31: /* Set_Controller_To_Host_Flow_Control */
	case 0x0c33: /* Host_Buffer_Size */
	case 0x0c59: /* Write_Inquiry_Transmit_Power_Level */
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c35: /* Host_Number_Of_Completed_Packets (no Command Complete on success) */
		return;

	case 0x0c0d: { /* Read_Stored_Link_Key */
		uint8_t rp[5] = { 0x00, 0x00, 0x00, 0x00, 0x00 };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c12: { /* Delete_Stored_Link_Key */
		uint8_t rp[3] = { 0x00, 0x00, 0x00 };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c13: /* Write_Local_Name */
		memset(sim->local_name, 0, sizeof(sim->local_name));
		if (plen > 0) {
			size_t copy_len = plen < sizeof(sim->local_name) ?
					  plen : sizeof(sim->local_name);
			memcpy(sim->local_name, params, copy_len);
		}
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c14: { /* Read_Local_Name */
		uint8_t rp[1 + 248];

		rp[0] = 0x00;
		memcpy(rp + 1, sim->local_name, 248);
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c19: { /* Read_Scan_Enable */
		uint8_t rp[2] = { 0x00, sim->scan_enable };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c1a: /* Write_Scan_Enable */
		if (plen >= 1)
			sim->scan_enable = params[0];
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c1b: { /* Read_Page_Scan_Activity */
		uint8_t rp[5];

		rp[0] = 0x00;
		put_le16(rp + 1, sim->page_scan_interval);
		put_le16(rp + 3, sim->page_scan_window);
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c1c: /* Write_Page_Scan_Activity */
		if (plen >= 4) {
			sim->page_scan_interval = get_le16(params);
			sim->page_scan_window = get_le16(params + 2);
		}
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c1d: { /* Read_Inquiry_Scan_Activity */
		uint8_t rp[5];

		rp[0] = 0x00;
		put_le16(rp + 1, sim->inq_scan_interval);
		put_le16(rp + 3, sim->inq_scan_window);
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c1e: /* Write_Inquiry_Scan_Activity */
		if (plen >= 4) {
			sim->inq_scan_interval = get_le16(params);
			sim->inq_scan_window = get_le16(params + 2);
		}
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c1f: { /* Read_Authentication_Enable */
		uint8_t rp[2] = { 0x00, sim->auth_enable };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c20: /* Write_Authentication_Enable */
		if (plen >= 1)
			sim->auth_enable = params[0];
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c23: { /* Read_Class_Of_Device */
		uint8_t rp[4] = {
			0x00,
			sim->dev_class[0],
			sim->dev_class[1],
			sim->dev_class[2],
		};

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c24: /* Write_Class_Of_Device */
		if (plen >= 3)
			memcpy(sim->dev_class, params, 3);
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c25: { /* Read_Voice_Setting */
		uint8_t rp[3];

		rp[0] = 0x00;
		put_le16(rp + 1, sim->voice_setting);
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c26: /* Write_Voice_Setting */
		if (plen >= 2)
			sim->voice_setting = get_le16(params);
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c38: { /* Read_Number_Of_Supported_IAC */
		uint8_t rp[2] = { 0x00, 0x01 };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c39: { /* Read_Current_IAC_LAP (GIAC 0x9e8b33) */
		uint8_t rp[5] = { 0x00, 0x01, 0x33, 0x8b, 0x9e };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c42: { /* Read_Inquiry_Scan_Type */
		uint8_t rp[2] = { 0x00, sim->inq_scan_type };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c43: /* Write_Inquiry_Scan_Type */
		if (plen >= 1)
			sim->inq_scan_type = params[0];
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c44: { /* Read_Inquiry_Mode */
		uint8_t rp[2] = { 0x00, sim->inquiry_mode };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c45: /* Write_Inquiry_Mode */
		if (plen >= 1)
			sim->inquiry_mode = params[0];
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c46: { /* Read_Page_Scan_Type */
		uint8_t rp[2] = { 0x00, sim->page_scan_type };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c47: /* Write_Page_Scan_Type */
		if (plen >= 1)
			sim->page_scan_type = params[0];
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c51: { /* Read_Extended_Inquiry_Response */
		uint8_t rp[2 + 240];

		rp[0] = 0x00;
		rp[1] = 0x00; /* FEC_Required = 0 */
		memcpy(rp + 2, sim->eir, 240);
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c52: /* Write_Extended_Inquiry_Response */
		if (plen >= 1) {
			size_t copy_len = (size_t)(plen - 1);

			if (copy_len > sizeof(sim->eir))
				copy_len = sizeof(sim->eir);
			memset(sim->eir, 0, sizeof(sim->eir));
			memcpy(sim->eir, params + 1, copy_len);
		}
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c55: { /* Read_Simple_Pairing_Mode */
		uint8_t rp[2] = { 0x00, sim->ssp_mode };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c56: /* Write_Simple_Pairing_Mode */
		if (plen >= 1)
			sim->ssp_mode = params[0];
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c58: { /* Read_Inquiry_Response_Transmit_Power_Level */
		uint8_t rp[2] = { 0x00, 0x00 };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c63: /* Set_Event_Mask_Page_2 */
		if (plen >= 8)
			memcpy(sim->event_mask_page2, params, 8);
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c6c: { /* Read_LE_Host_Support */
		uint8_t rp[3] = { 0x00, sim->le_host_support, sim->le_simul_support };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c6d: /* Write_LE_Host_Support */
		if (plen >= 1)
			sim->le_host_support = params[0];
		if (plen >= 2)
			sim->le_simul_support = params[1];
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x0c79: { /* Read_Secure_Connections_Host_Support */
		uint8_t rp[2] = { 0x00, sim->sc_support };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x0c7a: /* Write_Secure_Connections_Host_Support */
		if (plen >= 1)
			sim->sc_support = params[0];
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	/* --- Informational Parameters (OGF 0x04) --- */
	case 0x1001: { /* Read_Local_Version_Information (Bluetooth 5.2 = 0x0b) */
		uint8_t rp[9];

		rp[0] = 0x00;        /* Status */
		rp[1] = BT_VER_5_2;  /* HCI_Version = 0x0b (5.2) */
		put_le16(rp + 2, 0x0052); /* HCI_Revision */
		rp[4] = BT_VER_5_2;  /* LMP_PAL_Version = 0x0b (5.2) */
		put_le16(rp + 5, 0x004c); /* Manufacturer_Name (0x004c) */
		put_le16(rp + 7, 0x0052); /* LMP_PAL_Subversion */
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x1002: { /* Read_Local_Supported_Commands */
		uint8_t rp[1 + 64];

		rp[0] = 0x00;
		vhci_fill_supported_commands(rp + 1);
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x1003: { /* Read_Local_Supported_Features */
		uint8_t rp[1 + 8];

		rp[0] = 0x00;
		vhci_fill_local_features_page0(rp + 1);
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x1004: { /* Read_Local_Extended_Features */
		uint8_t page = plen >= 1 ? params[0] : 0;
		uint8_t rp[11];

		memset(rp, 0, sizeof(rp));
		rp[0] = 0x00;
		rp[1] = page;
		rp[2] = 0x02; /* Maximum_Page_Number = 2 */
		if (page == 0) {
			vhci_fill_local_features_page0(rp + 3);
		} else if (page == 1) {
			uint8_t host_bits = 0;

			if (sim->ssp_mode)
				host_bits |= 0x01;
			if (sim->le_host_support)
				host_bits |= 0x02;
			if (sim->le_simul_support)
				host_bits |= 0x04;
			if (sim->sc_support)
				host_bits |= 0x08;
			rp[3] = host_bits;
		} else if (page == 2) {
			/* Secure Connections (Controller Support) */
			rp[4] = 0x01;
		}
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x1005: { /* Read_Buffer_Size (ACL_MTU=1021, SCO_MTU=64, ACL_pkts=8, SCO_pkts=8) */
		uint8_t rp[8];

		rp[0] = 0x00;
		put_le16(rp + 1, 1021); /* HC_ACL_Data_Packet_Length */
		rp[3] = 64;             /* HC_Synchronous_Data_Packet_Length */
		put_le16(rp + 4, 8);    /* HC_Total_Num_ACL_Data_Packets */
		put_le16(rp + 6, 8);    /* HC_Total_Num_Synchronous_Data_Packets */
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x1009: { /* Read_BD_ADDR (wire 10:F7:25:CC:BB:AA -> AA:BB:CC:25:F7:10) */
		uint8_t rp[7];

		rp[0] = 0x00;
		memcpy(rp + 1, sim->bdaddr, 6);
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}

	/* --- LE Controller Commands (OGF 0x08) --- */
	case 0x2001: /* LE_Set_Event_Mask */
		if (plen >= 8)
			memcpy(sim->le_event_mask, params, 8);
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x2002: { /* LE_Read_Buffer_Size */
		uint8_t rp[4];

		rp[0] = 0x00;
		put_le16(rp + 1, 251); /* LE_ACL_Data_Packet_Length */
		rp[3] = 8;             /* Total_Num_LE_ACL_Data_Packets */
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x2003: { /* LE_Read_Local_Supported_Features */
		uint8_t rp[9];

		rp[0] = 0x00;
		vhci_fill_le_features(rp + 1);
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x2005: /* LE_Set_Random_Address */
		if (plen >= 6)
			memcpy(sim->le_random_addr, params, 6);
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x2006: /* LE_Set_Advertising_Parameters */
	case 0x2008: /* LE_Set_Advertising_Data */
	case 0x2009: /* LE_Set_Scan_Response_Data */
	case 0x200b: /* LE_Set_Scan_Parameters */
	case 0x2010: /* LE_Clear_Filter_Accept_List */
	case 0x2011: /* LE_Add_Device_To_Filter_Accept_List */
	case 0x2012: /* LE_Remove_Device_From_Filter_Accept_List */
	case 0x2027: /* LE_Add_Device_To_Resolving_List */
	case 0x2028: /* LE_Remove_Device_From_Resolving_List */
	case 0x2029: /* LE_Clear_Resolving_List */
	case 0x202e: /* LE_Set_Resolvable_Private_Address_Timeout */
	case 0x2031: /* LE_Set_Default_PHY */
	case 0x2035: /* LE_Set_Advertising_Set_Random_Address */
	case 0x2037: /* LE_Set_Extended_Advertising_Data */
	case 0x2038: /* LE_Set_Extended_Scan_Response_Data */
	case 0x2039: /* LE_Set_Extended_Advertising_Enable */
	case 0x203c: /* LE_Remove_Advertising_Set */
	case 0x203d: /* LE_Clear_Advertising_Sets */
	case 0x2041: /* LE_Set_Extended_Scan_Parameters */
	case 0x204d: /* LE_Write_RF_Path_Compensation */
	case 0x204e: /* LE_Set_Privacy_Mode */
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x2007: { /* LE_Read_Advertising_Physical_Channel_Tx_Power */
		uint8_t rp[2] = { 0x00, 0x04 }; /* +4 dBm */

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x200a: /* LE_Set_Advertising_Enable */
		if (plen >= 1)
			sim->le_adv_enabled = (params[0] != 0);
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x200c: /* LE_Set_Scan_Enable */
		if (plen >= 1)
			sim->le_scan_enabled = (params[0] != 0);
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		if (sim->le_scan_enabled)
			(void)vhci_emit_simulated_le_adv_report(sim, stats);
		return;

	case 0x200f: { /* LE_Read_Filter_Accept_List_Size */
		uint8_t rp[2] = { 0x00, 16 };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x201c: { /* LE_Read_Supported_States */
		uint8_t rp[9] = {
			0x00,
			0xff, 0xff, 0xff, 0xff, 0xff, 0x03, 0x00, 0x00
		};

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x2023: { /* LE_Read_Suggested_Default_Data_Length */
		uint8_t rp[5];

		rp[0] = 0x00;
		put_le16(rp + 1, sim->le_def_tx_len);
		put_le16(rp + 3, sim->le_def_tx_time);
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x2024: /* LE_Write_Suggested_Default_Data_Length */
		if (plen >= 4) {
			sim->le_def_tx_len = get_le16(params);
			sim->le_def_tx_time = get_le16(params + 2);
		}
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x202a: { /* LE_Read_Resolving_List_Size */
		uint8_t rp[2] = { 0x00, 16 };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x202d: /* LE_Set_Address_Resolution_Enable */
		if (plen >= 1)
			sim->le_addr_resolv_enabled = (params[0] != 0);
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		return;

	case 0x202f: { /* LE_Read_Maximum_Data_Length */
		uint8_t rp[9];

		rp[0] = 0x00;
		put_le16(rp + 1, 251);  /* supportedMaxTxOctets */
		put_le16(rp + 3, 2120); /* supportedMaxTxTime */
		put_le16(rp + 5, 251);  /* supportedMaxRxOctets */
		put_le16(rp + 7, 2120); /* supportedMaxRxTime */
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x2036: { /* LE_Set_Extended_Advertising_Parameters */
		uint8_t rp[2] = { 0x00, 0x04 }; /* Selected_Tx_Power = +4 dBm */

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x203a: { /* LE_Read_Maximum_Advertising_Data_Length */
		uint8_t rp[3];

		rp[0] = 0x00;
		put_le16(rp + 1, 251);
		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x203b: { /* LE_Read_Number_Of_Supported_Advertising_Sets */
		uint8_t rp[2] = { 0x00, 4 };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x2042: /* LE_Set_Extended_Scan_Enable */
		if (plen >= 1)
			sim->le_ext_scan_enabled = (params[0] != 0);
		(void)vhci_send_cmd_complete_status(sim, stats, opcode, 0x00);
		if (sim->le_ext_scan_enabled)
			(void)vhci_emit_simulated_le_ext_adv_report(sim, stats);
		return;

	case 0x204b: { /* LE_Read_Transmit_Power */
		uint8_t rp[3] = {
			0x00,
			(uint8_t)(int8_t)-20,
			(uint8_t)(int8_t)10,
		};

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	case 0x204c: { /* LE_Read_RF_Path_Compensation */
		uint8_t rp[5] = { 0x00, 0x00, 0x00, 0x00, 0x00 };

		(void)vhci_send_cmd_complete(sim, stats, opcode, rp, sizeof(rp));
		return;
	}
	default: {
		/*
		 * Vendor opcodes (OGF == 0x3f): return status 0x00.
		 * Other unknown standard opcodes: return 0x01 (Unknown HCI Command)
		 * so bluetoothd always recovers its command credit immediately.
		 */
		uint8_t ogf = (uint8_t)((opcode >> 10) & 0x3fU);
		uint8_t status = (ogf == 0x3fU) ? 0x00U : 0x01U;

		(void)vhci_send_cmd_complete_status(sim, stats, opcode, status);
		return;
	}
	}
}

static void vhci_service_readable(struct vhci_sim_state *sim,
				  struct bridge_stats *stats)
{
	uint8_t buf[H4_MAX_FRAME_SIZE];

	if (sim->fd < 0)
		return;

	for (;;) {
		ssize_t n = read(sim->fd, buf, sizeof(buf));

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;

		if (buf[0] == HCI_VENDOR_PKT) {
			if (n >= 4)
				sim->created_dev_id = (int)get_le16(buf + 2);
			continue;
		}
		if (buf[0] == HCI_COMMAND_PKT && n >= 4) {
			vhci_handle_hci_command(sim, stats, buf + 1, (size_t)(n - 1));
		}
	}
}

static int vhci_sim_init(struct vhci_sim_state *sim, struct bridge_stats *stats)
{
	static const uint8_t create_pkt[2] = { HCI_VENDOR_PKT, VHCI_HCI_PRIMARY };
	uint64_t deadline;

	memset(sim, 0, sizeof(*sim));
	sim->fd = -1;
	sim->created_dev_id = -1;
	vhci_sim_reset_defaults(sim);

	sim->fd = open("/dev/vhci", O_RDWR | O_CLOEXEC | O_NONBLOCK);
	if (sim->fd < 0) {
		fprintf(stderr, "darwin-btd: failed to open /dev/vhci: %s\n",
			strerror(errno));
		return -1;
	}

	if (write_dgram(sim->fd, create_pkt, sizeof(create_pkt)) < 0) {
		fprintf(stderr, "darwin-btd: failed to create vhci primary controller: %s\n",
			strerror(errno));
		close(sim->fd);
		sim->fd = -1;
		return -1;
	}

	deadline = monotonic_ms() + 3000ULL;
	while (sim->created_dev_id < 0 && monotonic_ms() < deadline && !g_stop) {
		struct pollfd pfd = {
			.fd = sim->fd,
			.events = POLLIN,
			.revents = 0,
		};
		if (poll(&pfd, 1, 20) > 0) {
			if (pfd.revents & POLL_DEAD)
				break;
			if (pfd.revents & POLLIN)
				vhci_service_readable(sim, stats);
		}
	}

	if (sim->created_dev_id < 0) {
		fprintf(stderr, "darwin-btd: timed out waiting for vhci device id\n");
		close(sim->fd);
		sim->fd = -1;
		return -1;
	}

	fprintf(stderr, "darwin-btd: created virtual Bluetooth 5.2 controller hci%d via /dev/vhci\n",
		sim->created_dev_id);
	return 0;
}

/* ==========================================================================
 * H4 Stream Re-assembly & Physical-UART Broadcom VSC Filter
 * ========================================================================== */

static bool is_intercepted_uart_brcm_vsc(uint16_t opcode)
{
	switch (opcode) {
	case 0xfc18: /* Broadcom Update UART Baud Rate */
	case 0xfc2e: /* Broadcom Download Minidriver */
	case 0xfc4c: /* Broadcom Write RAM */
	case 0xfc4e: /* Broadcom Launch RAM */
		return true;
	default:
		return false;
	}
}

/*
 * Returns:
 *   > 0 : complete H4 frame length (including leading H4 packet indicator byte)
 *   = 0 : need more bytes
 *   < 0 : invalid leading indicator byte (resync by dropping 1 byte)
 */
static ssize_t h4_parse_frame_len(const uint8_t *buf, size_t avail)
{
	if (avail == 0)
		return 0;

	switch (buf[0]) {
	case HCI_COMMAND_PKT: /* 0x01: 1 (type) + 3 (opcode+plen) + buf[3] */
	case HCI_SCODATA_PKT: /* 0x03: 1 (type) + 3 (handle+dlen) + buf[3] */
		if (avail < 4)
			return 0;
		return (ssize_t)(1U + 3U + (size_t)buf[3]);

	case HCI_ACLDATA_PKT: { /* 0x02: 1 (type) + 4 (handle+dlen16) + le16(buf+3) */
		uint16_t dlen;

		if (avail < 5)
			return 0;
		dlen = get_le16(buf + 3);
		if (1U + 4U + (size_t)dlen > H4_MAX_FRAME_SIZE)
			return -1;
		return (ssize_t)(1U + 4U + (size_t)dlen);
	}

	case HCI_ISODATA_PKT: { /* 0x05: 1 (type) + 4 (handle+slen14) + (le16(buf+3) & 0x3fff) */
		uint16_t slen;

		if (avail < 5)
			return 0;
		slen = (uint16_t)(get_le16(buf + 3) & 0x3fffU);
		if (1U + 4U + (size_t)slen > H4_MAX_FRAME_SIZE)
			return -1;
		return (ssize_t)(1U + 4U + (size_t)slen);
	}

	default:
		return -1;
	}
}

static int configure_raw_termios(int fd)
{
	struct termios tio;

	if (tcgetattr(fd, &tio) < 0)
		return -1;
	cfmakeraw(&tio);
	tio.c_cflag |= (CLOCAL | CREAD | CS8);
	tio.c_cc[VMIN] = 1;
	tio.c_cc[VTIME] = 0;
	return tcsetattr(fd, TCSANOW, &tio);
}

static int setup_pty_pair(int *out_master_fd,
			  int *out_slave_keepalive_fd,
			  char *slave_path,
			  size_t slave_path_sz)
{
	int master_fd, slave_fd, flags;
	const char *pts;

	master_fd = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
	if (master_fd < 0) {
		fprintf(stderr, "darwin-btd: posix_openpt failed: %s\n", strerror(errno));
		return -1;
	}
	if (grantpt(master_fd) < 0 || unlockpt(master_fd) < 0) {
		fprintf(stderr, "darwin-btd: grantpt/unlockpt failed: %s\n", strerror(errno));
		close(master_fd);
		return -1;
	}
	pts = ptsname(master_fd);
	if (!pts || strlen(pts) >= slave_path_sz) {
		fprintf(stderr, "darwin-btd: ptsname failed\n");
		close(master_fd);
		return -1;
	}
	snprintf(slave_path, slave_path_sz, "%s", pts);

	flags = fcntl(master_fd, F_GETFL);
	if (flags >= 0)
		(void)fcntl(master_fd, F_SETFL, flags | O_NONBLOCK);
	(void)configure_raw_termios(master_fd);

	/*
	 * Keep one non-locking slave fd open so raw termios persists across
	 * client open/close cycles and master poll() never spins on POLLHUP.
	 */
	slave_fd = open(slave_path, O_RDWR | O_NOCTTY | O_CLOEXEC);
	if (slave_fd < 0) {
		fprintf(stderr, "darwin-btd: open(%s) failed: %s\n",
			slave_path, strerror(errno));
		close(master_fd);
		return -1;
	}
	if (configure_raw_termios(slave_fd) < 0) {
		fprintf(stderr, "darwin-btd: tcsetattr(%s) failed: %s\n",
			slave_path, strerror(errno));
		close(slave_fd);
		close(master_fd);
		return -1;
	}
	(void)fchmod(slave_fd, 0666);
	if (fchown(slave_fd, 0, 0) < 0) {
		/* Non-fatal if invoked unprivileged during host tests */
	}

	*out_master_fd = master_fd;
	*out_slave_keepalive_fd = slave_fd;
	return 0;
}

static int hci_socket(void)
{
	return socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, BTPROTO_HCI);
}

/* HCI_DEV_NONE receives local HCI_EV_SI_DEVICE notifications, not a
 * controller's data stream. Subscribe before scanning to avoid a lost add.
 * No listener is needed once bound: Linux reports unregister as sk_err. */
static int subscribe_hci(void)
{
	const struct sockaddr_hci addr = {
		.hci_family = AF_BLUETOOTH,
		.hci_dev = HCI_DEV_NONE,
		.hci_channel = HCI_CHANNEL_RAW,
	};
	const struct hci_ufilter filter = {
		.type_mask = 1U << HCI_EVENT_PKT,
		.event_mask = { 0, 1U << (HCI_EV_STACK_INTERNAL & 31) },
	};
	int fd = hci_socket();

	if (fd >= 0 && (setsockopt(fd, SOL_HCI, HCI_FILTER, &filter, sizeof(filter)) < 0 ||
			bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0)) {
		close(fd);
		return -1;
	}
	return fd;
}

static int controller_entry(const struct dirent *entry)
{
	const char *name = entry->d_name;
	const char *p = name + 3;

	if (strncmp(name, "hci", 3) || !*p || (*p == '0' && p[1]))
		return 0;
	return !p[strspn(p, "0123456789")] && strtoul(p, NULL, 10) < HCI_DEV_NONE;
}

/* HCI_CHANNEL_USER is an exclusive readiness check. Linux refuses HCI_SETUP,
 * HCI_INIT, already powered/owned and unavailable controllers. In particular
 * never issue HCIDEVDOWN to take a working controller from another owner. */
static int select_controller(int requested, int *selected, bool *present)
{
	struct dirent **entries;
	int fd = -1;
	int count = scandir("/sys/class/bluetooth", &entries, controller_entry, versionsort);

	*present = false;
	if (count < 0)
		return -1;
	for (int i = 0; i < count; i++) {
		int index = atoi(entries[i]->d_name + 3);
		struct sockaddr_hci addr = {
			.hci_family = AF_BLUETOOTH,
			.hci_dev = (uint16_t)index,
			.hci_channel = HCI_CHANNEL_USER,
		};

		free(entries[i]);
		if (fd >= 0 || (requested >= 0 && index != requested))
			continue;
		*present = true;
		fd = hci_socket();
		if (fd < 0)
			continue;
		if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0) {
			*selected = index;
			continue;
		}
		close(fd);
		fd = -1;
	}
	free(entries);
	return fd;
}

static int wait_for_controller(int requested, int *selected,
			       struct vhci_sim_state *sim, struct bridge_stats *stats)
{
	int notify = -1, fd = -1, retry_ms = 50;

	while (!g_stop) {
		bool present;
		uint64_t until;

		if (notify < 0)
			notify = subscribe_hci();
		fd = select_controller(requested, selected, &present);
		if (fd >= 0)
			break;
		/* Registration precedes firmware setup. Back off while busy and
		 * retain a low-frequency rescan in case a notification was lost. */
		until = monotonic_ms() + (present ? retry_ms : (notify >= 0 ? 30000 : 2000));
		if (present && retry_ms < 3200)
			retry_ms *= 2;
		while (!g_stop) {
			struct pollfd pfds[] = {
				{ .fd = notify, .events = POLLIN },
				{ .fd = sim->fd, .events = POLLIN },
			};
			uint64_t now = monotonic_ms();
			int pr;

			if (now >= until)
				break;
			pr = poll(pfds, 2, (int)(until - now));
			if (pr < 0 && errno == EINTR)
				continue;
			if (pr < 0 || (pfds[1].revents & POLL_DEAD)) {
				fprintf(stderr, "darwin-btd: controller wait failed: %s\n",
					pr < 0 ? strerror(errno) : "virtual controller disconnected");
				goto out;
			}
			if (pfds[1].revents & POLLIN)
				vhci_service_readable(sim, stats);
			if (pfds[0].revents & POLL_DEAD) {
				close(notify);
				notify = -1;
				until = monotonic_ms() + 2000;
			} else if (pfds[0].revents & POLLIN) {
				uint8_t event[32];

				while (read(notify, event, sizeof(event)) > 0)
					;
				retry_ms = 50;
				break;
			}
		}
	}
out:
	if (notify >= 0)
		close(notify);
	return fd;
}

static int register_provider(int hci, int slave, int *provider)
{
	const int32_t binding[2] = { hci, slave };
	ssize_t n;

	*provider = open("/dev/darwin-bt-provider", O_WRONLY | O_CLOEXEC);
	if (*provider < 0)
		return errno == ENOENT ? 0 : -1;
	n = write(*provider, binding, sizeof(binding));
	if (n == sizeof(binding))
		return 0;
	if (n >= 0)
		errno = EIO;
	return -1;
}

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"  --pty-cu PATH      Callout PTY symlink path (default /dev/cu.BLTH)\n"
		"  --pty-tty PATH     Dialin PTY symlink path (default /dev/tty.BLTH)\n"
		"  --macos-root PATH  Optional macOS root directory (e.g. /macos)\n"
		"  --hci-index N      Restrict to one HCI index (default: any ready)\n"
		"  --sim-vhci         Create KVM Bluetooth 5.2 controller via /dev/vhci\n"
		"  --auto-vhci        Enable /dev/vhci only if darwin.bt_vhci=1 is set on /proc/cmdline\n",
		prog);
}

static int run_bridge(int hci_index, int hci_user_fd,
		      const char *pty_cu, const char *pty_tty, const char *macos_root,
		      struct vhci_sim_state *sim, struct bridge_stats *stats)
{
	struct device_link links[4] = { { .fd = -1 }, { .fd = -1 }, { .fd = -1 }, { .fd = -1 } };
	int pty_master_fd = -1, pty_slave_fd = -1, provider = -1;
	char slave_path[PATH_MAX];
	bool sim_vhci = sim->fd >= 0;
	uint8_t pty_buf[H4_STREAM_BUF_CAP];
	size_t pty_buf_len = 0;
	uint64_t last_status_ms, saved_frame_total = 0;
	int rc = -1;

	if (setup_pty_pair(&pty_master_fd, &pty_slave_fd, slave_path, sizeof(slave_path)) < 0)
		goto out;
	if (publish_link(&links[0], slave_path, pty_cu) < 0 ||
	    publish_link(&links[1], slave_path, pty_tty) < 0) {
		fprintf(stderr, "darwin-btd: publish %s / %s: %s\n", pty_cu, pty_tty, strerror(errno));
		goto out;
	}
	mirror_link(&links[2], macos_root, slave_path, pty_cu);
	mirror_link(&links[3], macos_root, slave_path, pty_tty);
	if (register_provider(hci_user_fd, pty_slave_fd, &provider) < 0) {
		fprintf(stderr, "darwin-btd: register hci%d provider: %s\n", hci_index, strerror(errno));
		goto out;
	}
	rc = 0;
	fprintf(stderr,
		"darwin-btd: READY bridge hci%d (HCI_CHANNEL_USER, sim_vhci=%d) <-> %s / %s (%s)\n",
		hci_index, sim_vhci ? 1 : 0, pty_cu, pty_tty, slave_path);
	write_status_snapshot(macos_root, "READY", hci_index, sim_vhci, pty_cu, slave_path, stats);
	last_status_ms = monotonic_ms();

	struct pollfd pfds[] = {
		{ .fd = pty_master_fd, .events = POLLIN },
		{ .fd = hci_user_fd, .events = POLLIN },
		{ .fd = sim->fd, .events = POLLIN },
	};
	nfds_t nfds = sim_vhci ? 3 : 2;
	int poll_timeout_ms = -1;

	while (!g_stop) {
		int pr = poll(pfds, nfds, poll_timeout_ms);

		if (pr < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "darwin-btd: poll failed: %s\n", strerror(errno));
			rc = 1;
			break;
		}

		/* Unregister sets sk_err=EPIPE. Check before consuming pending
		 * input so neither a stale command nor a cleared error survives. */
		if ((pfds[0].revents | pfds[1].revents) & POLL_DEAD) {
			fprintf(stderr, "darwin-btd: hci%d disconnected (pty=0x%x hci=0x%x)\n",
				hci_index, pfds[0].revents, pfds[1].revents);
			break;
		}
		if (sim->fd >= 0 && (pfds[2].revents & POLL_DEAD)) {
			rc = 1;
			break;
		}

		/* 1. Service /dev/vhci virtual Bluetooth 5.2 controller if active */
		if (sim->fd >= 0 && (pfds[2].revents & POLLIN))
			vhci_service_readable(sim, stats);

		/* 2. Forward H4 frames from PTY (/dev/cu.BLTH) -> HCI_CHANNEL_USER */
		if (pfds[0].revents & POLLIN) {
			while (pty_buf_len < sizeof(pty_buf)) {
				ssize_t n = read(pty_master_fd,
						 pty_buf + pty_buf_len,
						 sizeof(pty_buf) - pty_buf_len);

				if (n < 0) {
					if (errno == EINTR)
						continue;
					if (errno == EAGAIN || errno == EWOULDBLOCK)
						break;
					goto out;
				}
				if (n == 0)
					goto out;
				pty_buf_len += (size_t)n;
			}

			while (pty_buf_len > 0) {
				ssize_t flen = h4_parse_frame_len(pty_buf, pty_buf_len);

				if (flen < 0) {
					memmove(pty_buf, pty_buf + 1, pty_buf_len - 1);
					pty_buf_len--;
					continue;
				}
				if (flen == 0 || (size_t)flen > pty_buf_len)
					break;

				if (pty_buf[0] == HCI_COMMAND_PKT && flen >= 4) {
					uint16_t op = get_le16(pty_buf + 1);

					stats->last_cmd_opcode = op;
					if (is_intercepted_uart_brcm_vsc(op)) {
						uint8_t cc[7] = {
							HCI_EVENT_PKT,
							HCI_EV_CMD_COMPLETE,
							0x04,
							0x01,
							pty_buf[1],
							pty_buf[2],
							0x00,
						};

						(void)write_full(pty_master_fd, cc, sizeof(cc));
						stats->intercepted_vsc_frames++;
						fprintf(stderr,
							"darwin-btd: intercepted UART Broadcom VSC 0x%04x\n",
							(unsigned int)op);
						memmove(pty_buf,
							pty_buf + (size_t)flen,
							pty_buf_len - (size_t)flen);
						pty_buf_len -= (size_t)flen;
						continue;
					}
				}

				if (write_dgram(hci_user_fd, pty_buf, (size_t)flen) == 0) {
					stats->pty_to_hci_frames++;
					if (stats->pty_to_hci_frames <= 16) {
						fprintf(stderr,
							"darwin-btd: H4 TX type=0x%02x len=%zd last_op=0x%04x\n",
							(unsigned int)pty_buf[0],
							flen,
							(unsigned int)stats->last_cmd_opcode);
					}
				} else {
					int err = errno;

					fprintf(stderr, "darwin-btd: write(hci%d) failed: %s\n",
						hci_index, strerror(err));
					if (err == EPIPE || err == ENODEV || err == ENETDOWN ||
					    err == EBADFD || err == EIO)
						goto out;
				}

				memmove(pty_buf,
					pty_buf + (size_t)flen,
					pty_buf_len - (size_t)flen);
				pty_buf_len -= (size_t)flen;

				/* Immediately service vhci so synchronous request/response has minimal latency */
				if (sim->fd >= 0)
					vhci_service_readable(sim, stats);
			}
		}

		/* 3. Forward H4 events/ACL datagrams from HCI_CHANNEL_USER -> PTY */
		if (pfds[1].revents & POLLIN) {
			uint8_t hci_pkt[H4_MAX_FRAME_SIZE];

			for (;;) {
				ssize_t n = read(hci_user_fd, hci_pkt, sizeof(hci_pkt));

				if (n < 0) {
					if (errno == EINTR)
						continue;
					if (errno == EAGAIN || errno == EWOULDBLOCK)
						break;
					goto out;
				}
				if (n == 0)
					goto out;
				if (write_full(pty_master_fd, hci_pkt, (size_t)n) == 0) {
					stats->hci_to_pty_frames++;
					if (stats->hci_to_pty_frames <= 16) {
						fprintf(stderr,
							"darwin-btd: H4 RX type=0x%02x len=%zd\n",
							(unsigned int)hci_pkt[0], n);
					}
				}
			}
		}

		{
			uint64_t cur_total = stats->pty_to_hci_frames +
					     stats->hci_to_pty_frames +
					     stats->intercepted_vsc_frames;
			if (cur_total != saved_frame_total) {
				uint64_t now_ms = monotonic_ms();

				if (saved_frame_total == 0 || pr == 0 || now_ms - last_status_ms >= 200) {
					write_status_snapshot(macos_root, "READY", hci_index, sim_vhci,
							      pty_cu, slave_path, stats);
					saved_frame_total = cur_total;
					last_status_ms = now_ms;
					poll_timeout_ms = -1;
				} else {
					poll_timeout_ms = (int)(200 - (now_ms - last_status_ms));
				}
			}
		}
	}

out:
	if (provider >= 0)
		close(provider);
	for (size_t i = 0; i < sizeof(links) / sizeof(links[0]); i++)
		remove_link(&links[i]);
	if (pty_slave_fd >= 0)
		close(pty_slave_fd);
	if (pty_master_fd >= 0)
		close(pty_master_fd);
	close(hci_user_fd);
	return rc;
}

int main(int argc, char **argv)
{
	const char *pty_cu = "/dev/cu.BLTH";
	const char *pty_tty = "/dev/tty.BLTH";
	const char *macos_root = "/macos";
	int hci_index = -1;
	bool sim_vhci = false;
	struct vhci_sim_state sim;
	struct bridge_stats stats;
	int rc = 0;

	setvbuf(stdout, NULL, _IOLBF, 0);
	setvbuf(stderr, NULL, _IOLBF, 0);

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--pty-cu") == 0 && i + 1 < argc) {
			pty_cu = argv[++i];
		} else if (strcmp(argv[i], "--pty-tty") == 0 && i + 1 < argc) {
			pty_tty = argv[++i];
		} else if (strcmp(argv[i], "--macos-root") == 0 && i + 1 < argc) {
			macos_root = argv[++i];
		} else if (strcmp(argv[i], "--hci-index") == 0 && i + 1 < argc) {
			char *end = NULL;
			long v = strtol(argv[++i], &end, 10);

			if (!end || end == argv[i] || *end != '\0' || v < 0 || v > 65534) {
				fprintf(stderr, "darwin-btd: invalid --hci-index\n");
				return 2;
			}
			hci_index = (int)v;
		} else if (strcmp(argv[i], "--sim-vhci") == 0) {
			sim_vhci = true;
		} else if (strcmp(argv[i], "--auto-vhci") == 0) {
			/* Honor explicit kernel cmdline opt-in only */
		} else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			print_usage(argv[0]);
			return 0;
		} else {
			fprintf(stderr, "darwin-btd: unknown argument '%s'\n", argv[i]);
			print_usage(argv[0]);
			return 2;
		}
	}

	/*
	 * Enable /dev/vhci ONLY when explicitly requested via --sim-vhci or
	 * kernel cmdline darwin.bt_vhci=1 so bare-metal controllers (e.g.
	 * MacBook Pro A2251 hci_bcm) never race against a synthetic vhci.
	 */
	if (cmdline_has_token("darwin.bt_vhci=1"))
		sim_vhci = true;

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGPIPE, SIG_IGN);

	memset(&sim, 0, sizeof(sim));
	sim.fd = -1;
	sim.created_dev_id = -1;
	memset(&stats, 0, sizeof(stats));

	if (sim_vhci) {
		if (vhci_sim_init(&sim, &stats) < 0)
			return 1;
		if (hci_index >= 0 && sim.created_dev_id != hci_index) {
			fprintf(stderr, "darwin-btd: vhci index differs from --hci-index\n");
			close(sim.fd);
			return 1;
		}
		hci_index = sim.created_dev_id;
	}

	while (!g_stop) {
		int selected = -1, fd, result;

		write_status_snapshot(macos_root, "WAITING", -1, sim_vhci, "", "", &stats);
		fd = wait_for_controller(hci_index, &selected, &sim, &stats);
		if (fd < 0) {
			rc = g_stop ? 0 : 1;
			break;
		}
		result = run_bridge(selected, fd, pty_cu, pty_tty, macos_root, &sim, &stats);
		memset(&stats, 0, sizeof(stats));
		if (result > 0) {
			rc = 1;
			break;
		}
		if (!g_stop && result < 0)
			(void)poll(NULL, 0, 2000);
	}
	memset(&stats, 0, sizeof(stats));
	write_status_snapshot(macos_root, "STOPPED", -1, sim_vhci, "", "", &stats);
	if (sim.fd >= 0)
		close(sim.fd);
	return rc;
}
