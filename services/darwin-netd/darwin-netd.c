// SPDX-License-Identifier: MIT
/*
 * darwin-netd: Linux-side network interface namer, DHCP manager, and
 * wpa_supplicant / nl80211 bridge for Cambium (/dev/macho-wifi).
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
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
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <linux/macho_wifi.h>
#include <linux/sockios.h>

#define MAX_IFACES 32

struct tracked_iface {
	unsigned int ifindex;
	char name[IFNAMSIZ];
	bool is_wifi;
	bool power_on;
	bool wpa_started;
	bool dhcp_started;
	bool last_assoc;
	bool has_last_flags;
	short last_if_flags;
	bool has_pushed_status;
	struct macho_wifi_status last_pushed_status;
	uint8_t last_bssid[6];
	uint32_t last_freq;
	int32_t last_rssi;
	uint32_t last_auth_upper;
	uint8_t last_ssid_len;
	uint8_t last_ssid[32];
	pid_t dhcp_pid;
	pid_t wpa_pid;
};

static struct tracked_iface g_ifaces[MAX_IFACES];
static size_t g_iface_count;
static const char *g_macos_root = "/macos";
static const char *g_busybox = "/bin/busybox";
static const char *g_wpa_bin = "/sbin/wpa_supplicant";
static const char *g_udhcpc_script = "/darwin-net/udhcpc.script";
static uint32_t g_ctrl_seq = 1;
static volatile sig_atomic_t g_stop = 0;

static void on_sigterm(int sig)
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

static void msleep(unsigned int ms)
{
	struct timespec ts = {
		.tv_sec = ms / 1000,
		.tv_nsec = (long)(ms % 1000) * 1000000L,
	};

	nanosleep(&ts, NULL);
}

static int read_sysfs_int(const char *ifname, const char *attr, int *out)
{
	char path[256], buf[64];
	int fd;
	ssize_t n;

	snprintf(path, sizeof(path), "/sys/class/net/%.*s/%s", IFNAMSIZ - 1, ifname, attr);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = '\0';
	*out = atoi(buf);
	return 0;
}

static int read_sysfs_hex(const char *ifname, const char *attr, unsigned long *out)
{
	char path[256], buf[64];
	int fd;
	ssize_t n;

	snprintf(path, sizeof(path), "/sys/class/net/%.*s/%s", IFNAMSIZ - 1, ifname, attr);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = '\0';
	*out = strtoul(buf, NULL, 0);
	return 0;
}

static bool sysfs_is_wifi(const char *ifname)
{
	char path[256];

	snprintf(path, sizeof(path), "/sys/class/net/%s/phy80211", ifname);
	if (access(path, F_OK) == 0)
		return true;
	snprintf(path, sizeof(path), "/sys/class/net/%s/wireless", ifname);
	return access(path, F_OK) == 0;
}

static bool sysfs_is_internal_bridge(const char *ifname)
{
	char path[256], resolved[PATH_MAX];

	snprintf(path, sizeof(path), "/sys/class/net/%s/device", ifname);
	if (!realpath(path, resolved))
		return false;
	return strstr(resolved, "/apple-bce/") != NULL ||
	       strstr(resolved, "/bce-vhci/") != NULL;
}

static bool should_ignore_ifname(const char *name)
{
	int type = 0;

	if (!name[0] || name[0] == '.')
		return true;
	if (!strcmp(name, "lo") ||
	    !strncmp(name, "hwsim", 5) ||
	    !strncmp(name, "p2p-", 4) ||
	    !strncmp(name, "mon", 3) ||
	    !strncmp(name, "ap", 2) ||
	    !strncmp(name, "sit", 3) ||
	    !strncmp(name, "tunl", 4) ||
	    !strncmp(name, "ip6tnl", 6))
		return true;
	if (read_sysfs_int(name, "type", &type) < 0 || type != 1)
		return true;
	return false;
}

static bool is_darwin_en_name(const char *name, unsigned int *unit_out)
{
	char *end = NULL;
	unsigned long v;

	if (name[0] != 'e' || name[1] != 'n' || !isdigit((unsigned char)name[2]))
		return false;
	v = strtoul(name + 2, &end, 10);
	if (!end || *end != '\0' || v >= 64)
		return false;
	if (unit_out)
		*unit_out = (unsigned int)v;
	return true;
}

static int set_if_up(int sock, const char *ifname, bool up)
{
	struct ifreq ifr;
	short want_flags;

	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
	if (ioctl(sock, SIOCGIFFLAGS, &ifr) < 0)
		return -1;
	want_flags = up ? (short)(ifr.ifr_flags | IFF_UP)
			: (short)(ifr.ifr_flags & ~IFF_UP);
	if (want_flags == ifr.ifr_flags)
		return 0;
	ifr.ifr_flags = want_flags;
	return ioctl(sock, SIOCSIFFLAGS, &ifr);
}

static int rename_if(int sock, const char *oldname, const char *newname)
{
	struct ifreq ifr;
	short orig_flags = 0;

	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", oldname);
	if (ioctl(sock, SIOCGIFFLAGS, &ifr) == 0) {
		orig_flags = ifr.ifr_flags;
		if (orig_flags & IFF_UP) {
			ifr.ifr_flags &= ~IFF_UP;
			(void)ioctl(sock, SIOCSIFFLAGS, &ifr);
		}
	}

	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", oldname);
	snprintf(ifr.ifr_newname, sizeof(ifr.ifr_newname), "%s", newname);
	if (ioctl(sock, SIOCSIFNAME, &ifr) < 0)
		return -1;

	if (orig_flags & IFF_UP)
		(void)set_if_up(sock, newname, true);
	fprintf(stderr, "darwin-netd: renamed %s -> %s\n", oldname, newname);
	return 0;
}

static void unblock_rfkill_sysfs(void)
{
	DIR *d = opendir("/sys/class/rfkill");
	struct dirent *de;

	if (!d)
		return;
	while ((de = readdir(d)) != NULL) {
		char path[512], cur[8];
		int fd;
		ssize_t n;

		if (strncmp(de->d_name, "rfkill", 6) != 0)
			continue;
		snprintf(path, sizeof(path), "/sys/class/rfkill/%s/soft", de->d_name);
		fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd >= 0) {
			n = read(fd, cur, sizeof(cur) - 1);
			close(fd);
			if (n > 0 && cur[0] == '0')
				continue;
		}
		fd = open(path, O_WRONLY | O_CLOEXEC);
		if (fd >= 0) {
			if (write(fd, "0\n", 2) < 0) {
				/* ignore */
			}
			close(fd);
		}
	}
	closedir(d);
}

static void retire_interface(struct tracked_iface *t);

static struct tracked_iface *find_or_add_tracked(const char *name, bool is_wifi)
{
	unsigned int index = if_nametoindex(name);

	if (!index)
		return NULL;
	for (size_t i = 0; i < g_iface_count; i++) {
		if (!strcmp(g_ifaces[i].name, name)) {
			if (index != g_ifaces[i].ifindex) {
				retire_interface(&g_ifaces[i]);
				break;
			}
			g_ifaces[i].is_wifi = is_wifi;
			return &g_ifaces[i];
		}
	}
	if (g_iface_count >= MAX_IFACES)
		return NULL;
	struct tracked_iface *t = &g_ifaces[g_iface_count++];

	memset(t, 0, sizeof(*t));
	snprintf(t->name, sizeof(t->name), "%s", name);
	t->ifindex = index;
	t->is_wifi = is_wifi;
	t->power_on = true;
	return t;
}

static void ensure_darwin_ifnames(bool bring_up)
{
	char pending_wired[MAX_IFACES][IFNAMSIZ];
	char pending_wifi[MAX_IFACES][IFNAMSIZ];
	size_t n_wired = 0, n_wifi = 0;
	uint64_t used_units = 0;
	DIR *d;
	struct dirent *de;
	int sock;

	unblock_rfkill_sysfs();
	d = opendir("/sys/class/net");
	if (!d)
		return;

	while ((de = readdir(d)) != NULL) {
		unsigned int unit = 0;

		if (should_ignore_ifname(de->d_name))
			continue;
		if (is_darwin_en_name(de->d_name, &unit)) {
			used_units |= (1ULL << unit);
			continue;
		}
		if (sysfs_is_wifi(de->d_name)) {
			if (n_wifi < MAX_IFACES)
				snprintf(pending_wifi[n_wifi++], IFNAMSIZ, "%.*s",
					 IFNAMSIZ - 1, de->d_name);
		} else {
			if (n_wired < MAX_IFACES)
				snprintf(pending_wired[n_wired++], IFNAMSIZ, "%.*s",
					 IFNAMSIZ - 1, de->d_name);
		}
	}
	closedir(d);

	sock = -1;
	if (n_wired > 0 || n_wifi > 0) {
		sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (sock < 0)
			return;
	}

	/* Sort consistently so eth0 < eth1 and wlan0 < wlan1. */
	for (size_t i = 0; i < n_wired; i++) {
		for (size_t j = i + 1; j < n_wired; j++) {
			if (strcmp(pending_wired[i], pending_wired[j]) > 0) {
				char tmp[IFNAMSIZ];

				memcpy(tmp, pending_wired[i], IFNAMSIZ);
				memcpy(pending_wired[i], pending_wired[j], IFNAMSIZ);
				memcpy(pending_wired[j], tmp, IFNAMSIZ);
			}
		}
	}
	for (size_t i = 0; i < n_wifi; i++) {
		for (size_t j = i + 1; j < n_wifi; j++) {
			if (strcmp(pending_wifi[i], pending_wifi[j]) > 0) {
				char tmp[IFNAMSIZ];

				memcpy(tmp, pending_wifi[i], IFNAMSIZ);
				memcpy(pending_wifi[i], pending_wifi[j], IFNAMSIZ);
				memcpy(pending_wifi[j], tmp, IFNAMSIZ);
			}
		}
	}

	for (size_t i = 0; i < n_wired; i++) {
		for (unsigned int u = 0; u < 64; u++) {
			char target[IFNAMSIZ];

			if (used_units & (1ULL << u))
				continue;
			snprintf(target, sizeof(target), "en%u", u);
			if (rename_if(sock, pending_wired[i], target) == 0)
				used_units |= (1ULL << u);
			break;
		}
	}
	for (size_t i = 0; i < n_wifi; i++) {
		for (unsigned int u = 0; u < 64; u++) {
			char target[IFNAMSIZ];

			if (used_units & (1ULL << u))
				continue;
			snprintf(target, sizeof(target), "en%u", u);
			if (rename_if(sock, pending_wifi[i], target) == 0)
				used_units |= (1ULL << u);
			break;
		}
	}

	d = opendir("/sys/class/net");
	if (d) {
		while ((de = readdir(d)) != NULL) {
			unsigned int unit;
			bool wifi;
			struct tracked_iface *t;

			if (should_ignore_ifname(de->d_name) || !is_darwin_en_name(de->d_name, &unit))
				continue;
			wifi = sysfs_is_wifi(de->d_name);
			t = find_or_add_tracked(de->d_name, wifi);
			if (bring_up && (!t || !wifi || t->power_on)) {
				unsigned long live_flags = 0;
				bool have_sysfs = read_sysfs_hex(de->d_name, "flags", &live_flags) == 0;

				if (have_sysfs && t) {
					t->last_if_flags = (short)live_flags;
					t->has_last_flags = true;
				}
				if (!have_sysfs || !(live_flags & IFF_UP)) {
					if (sock < 0)
						sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
					if (sock >= 0 && set_if_up(sock, de->d_name, true) == 0 && t) {
						t->last_if_flags |= IFF_UP;
						t->has_last_flags = true;
					}
				}
			}
		}
		closedir(d);
	}
	if (sock >= 0)
		close(sock);
}

static bool pid_alive(pid_t pid)
{
	return pid > 1 && kill(pid, 0) == 0;
}

static void stop_dhcp(struct tracked_iface *t)
{
	char pidfile[128];

	if (t->dhcp_pid > 1) {
		/* udhcpc -R runs deconfig before exiting. Keep the lease in
		 * place until the hook has retired its address and route. */
		uint64_t deadline = monotonic_ms() + 1500;

		kill(t->dhcp_pid, SIGTERM);
		for (;;) {
			pid_t ret = waitpid(t->dhcp_pid, NULL, WNOHANG);

			if (ret > 0 || (ret < 0 && errno != EINTR))
				break;
			if (monotonic_ms() >= deadline) {
				fprintf(stderr, "darwin-netd: DHCP stop timed out on %s\n", t->name);
				kill(t->dhcp_pid, SIGKILL);
				break;
			}
			msleep(10);
		}
		t->dhcp_pid = 0;
	}
	snprintf(pidfile, sizeof(pidfile), "/run/darwin-net/udhcpc.%s.pid", t->name);
	unlink(pidfile);
	t->dhcp_started = false;
}

static void withdraw_lease(const char *name)
{
	char path[128];

	snprintf(path, sizeof(path), "/run/darwin-net/lease.%s", name);
	if (unlink(path) == 0) {
		int fd = creat("/run/darwin-net/scutil.dirty", 0600);

		if (fd >= 0)
			close(fd);
		unlink("/run/darwin-net/scutil.synced");
	}
}

static void retire_interface(struct tracked_iface *t)
{
	stop_dhcp(t);
	if (t->wpa_pid > 1)
		kill(t->wpa_pid, SIGTERM);
	withdraw_lease(t->name);
	*t = g_ifaces[--g_iface_count];
}

static void start_dhcp(struct tracked_iface *t)
{
	char pidfile[128];
	pid_t pid;

	if (t->dhcp_started && pid_alive(t->dhcp_pid)) {
		kill(t->dhcp_pid, SIGUSR1); /* Trigger renew */
		return;
	}
	mkdir("/run", 0755);
	mkdir("/run/darwin-net", 0755);
	snprintf(pidfile, sizeof(pidfile), "/run/darwin-net/udhcpc.%s.pid", t->name);

	pid = fork();
	if (pid < 0)
		return;
	if (pid == 0) {
		char ifindex[16];
		int devnull = open("/dev/null", O_RDWR);

		if (devnull >= 0) {
			dup2(devnull, STDIN_FILENO);
			dup2(devnull, STDOUT_FILENO);
			close(devnull);
		}
		snprintf(ifindex, sizeof(ifindex), "%u", t->ifindex);
		setenv("DARWIN_IFINDEX", ifindex, 1);
		setenv("DARWIN_ROOT", g_macos_root, 1);
		execl(g_busybox, "busybox", "udhcpc",
		      "-i", t->name,
		      "-s", g_udhcpc_script,
		      "-p", pidfile,
		      "-f", "-R", "-t", "5", "-T", "2", "-A", "10",
		      (char *)NULL);
		_exit(127);
	}
	t->dhcp_pid = pid;
	t->dhcp_started = true;
}

/* Direct UNIX SOCK_DGRAM client for wpa_supplicant control socket. */
static int wpa_ctrl_open_sock(const char *ifname, char *local_path, size_t local_sz,
			      struct sockaddr_un *dest_out)
{
	struct sockaddr_un local;
	int fd;

	fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	memset(&local, 0, sizeof(local));
	local.sun_family = AF_UNIX;
	snprintf(local_path, local_sz, "/run/wpa_ctrl_%d_%u", (int)getpid(), g_ctrl_seq++);
	snprintf(local.sun_path, sizeof(local.sun_path), "%s", local_path);
	unlink(local_path);
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		close(fd);
		return -1;
	}
	memset(dest_out, 0, sizeof(*dest_out));
	dest_out->sun_family = AF_UNIX;
	snprintf(dest_out->sun_path, sizeof(dest_out->sun_path),
		 "/run/wpa_supplicant/%s", ifname);
	return fd;
}

static int wpa_ctrl_cmd(const char *ifname, const char *cmd, char *reply,
			size_t reply_sz, int timeout_ms)
{
	char local_path[108];
	struct sockaddr_un dest;
	int fd;
	uint64_t deadline;

	fd = wpa_ctrl_open_sock(ifname, local_path, sizeof(local_path), &dest);
	if (fd < 0)
		return -1;

	if (sendto(fd, cmd, strlen(cmd), 0,
		   (struct sockaddr *)&dest, sizeof(dest)) < 0) {
		unlink(local_path);
		close(fd);
		return -1;
	}

	deadline = monotonic_ms() + (uint64_t)timeout_ms;
	for (;;) {
		uint64_t now = monotonic_ms();
		int rem = (now < deadline) ? (int)(deadline - now) : 0;
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		int pr = poll(&pfd, 1, rem);

		if (pr <= 0)
			break;
		ssize_t n = recv(fd, reply, reply_sz - 1, 0);

		if (n <= 0)
			break;
		reply[n] = '\0';
		if (reply[0] == '<') /* Skip unsolicited event message */
			continue;
		unlink(local_path);
		close(fd);
		return (int)n;
	}
	unlink(local_path);
	close(fd);
	return -1;
}

static bool ensure_wpa_supplicant(struct tracked_iface *t)
{
	char reply[128], conf_path[128], pid_path[128];
	int sock;
	FILE *fp;
	pid_t pid;

	if (access(g_wpa_bin, X_OK) != 0)
		return false;
	if (wpa_ctrl_cmd(t->name, "PING", reply, sizeof(reply), 250) > 0 &&
	    strncmp(reply, "PONG", 4) == 0) {
		t->wpa_started = true;
		return true;
	}

	mkdir("/run", 0755);
	mkdir("/run/wpa_supplicant", 0700);
	if (t->wpa_pid > 1)
		return false;
	sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (sock >= 0) {
		(void)set_if_up(sock, t->name, true);
		close(sock);
	}

	snprintf(conf_path, sizeof(conf_path), "/run/wpa_supplicant/%s.conf", t->name);
	snprintf(pid_path, sizeof(pid_path), "/run/wpa_supplicant/%s.pid", t->name);
	fp = fopen(conf_path, "w");
	if (!fp)
		return false;
	fprintf(fp, "ctrl_interface=/run/wpa_supplicant\n");
	fclose(fp);

	pid = fork();
	if (pid < 0)
		return false;
	if (pid == 0) {
		int devnull = open("/dev/null", O_RDWR);

		if (devnull >= 0) {
			dup2(devnull, STDIN_FILENO);
			dup2(devnull, STDOUT_FILENO);
			close(devnull);
		}
		execl(g_wpa_bin, "wpa_supplicant",
		      "-i", t->name,
		      "-c", conf_path,
		      "-D", "nl80211",
		      "-P", pid_path,
		      (char *)NULL);
		_exit(127);
	}
	t->wpa_pid = pid;

	for (int attempt = 0; attempt < 25; attempt++) {
		if (wpa_ctrl_cmd(t->name, "PING", reply, sizeof(reply), 200) > 0 &&
		    strncmp(reply, "PONG", 4) == 0) {
			t->wpa_started = true;
			/* Warm up BSS scan cache in background upon startup. */
			(void)wpa_ctrl_cmd(t->name, "SCAN", reply, sizeof(reply), 200);
			fprintf(stderr, "darwin-netd: wpa_supplicant ready on %s\n", t->name);
			return true;
		}
		msleep(100);
	}
	return false;
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static uint16_t clamp_ie_tlv_len(const uint8_t *ie, uint16_t ie_len, size_t max_len)
{
	size_t limit = ie_len <= max_len ? ie_len : max_len;
	size_t pos = 0;

	while (pos + 2 <= limit) {
		size_t tlen = ie[pos + 1];

		if (pos + 2 + tlen > limit)
			break;
		pos += 2 + tlen;
	}
	return (uint16_t)pos;
}

static bool wpa_key_mgmt_has(const char *ifname, const char *token)
{
	char cap[512];
	size_t tlen = strlen(token);
	int n = wpa_ctrl_cmd(ifname, "GET_CAPABILITY key_mgmt", cap, sizeof(cap), 300);

	if (n <= 0 || strncmp(cap, "FAIL", 4) == 0)
		return false;
	for (const char *p = cap; *p; ) {
		const char *start;

		while (*p && isspace((unsigned char)*p))
			p++;
		start = p;
		while (*p && !isspace((unsigned char)*p))
			p++;
		if ((size_t)(p - start) == tlen && memcmp(start, token, tlen) == 0)
			return true;
	}
	return false;
}

static bool is_hex_64(const uint8_t *buf, uint32_t len)
{
	if (len != 64)
		return false;
	for (uint32_t i = 0; i < 64; i++) {
		if (hex_nibble((char)buf[i]) < 0)
			return false;
	}
	return true;
}

static void wpa_set_psk_from_cmd(const char *ifname, int net_id,
				 const struct macho_wifi_cmd *cmd)
{
	char wcmd[512], reply[256];

	if (cmd->key_len == 32 && cmd->cipher_type == 6) {
		/* IO80211 passes 32-byte PBKDF2-SHA1 PMK directly. */
		char hex_pmk[65];

		for (int i = 0; i < 32; i++)
			snprintf(hex_pmk + i * 2, 3, "%02x", cmd->key_data[i]);
		snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d psk %s", net_id, hex_pmk);
		(void)wpa_ctrl_cmd(ifname, wcmd, reply, sizeof(reply), 300);
	} else if (cmd->pmk_len == 32) {
		char hex_pmk[65];

		for (int i = 0; i < 32; i++)
			snprintf(hex_pmk + i * 2, 3, "%02x", cmd->pmk[i]);
		snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d psk %s", net_id, hex_pmk);
		(void)wpa_ctrl_cmd(ifname, wcmd, reply, sizeof(reply), 300);
	} else if (is_hex_64(cmd->key_data, cmd->key_len)) {
		snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d psk %.64s",
			 net_id, (const char *)cmd->key_data);
		(void)wpa_ctrl_cmd(ifname, wcmd, reply, sizeof(reply), 300);
	} else if (cmd->key_len >= 8 && cmd->key_len <= 63) {
		char pass[64];

		memcpy(pass, cmd->key_data, cmd->key_len);
		pass[cmd->key_len] = '\0';
		snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d psk \"%s\"", net_id, pass);
		(void)wpa_ctrl_cmd(ifname, wcmd, reply, sizeof(reply), 300);
	}
}

static size_t decode_hex(const char *hex, uint8_t *out, size_t max_out)
{
	size_t n = 0;

	while (hex[0] && hex[1] && n < max_out) {
		int hi = hex_nibble(hex[0]);
		int lo = hex_nibble(hex[1]);

		if (hi < 0 || lo < 0)
			break;
		out[n++] = (uint8_t)((hi << 4) | lo);
		hex += 2;
	}
	return n;
}

static bool parse_mac(const char *s, uint8_t mac[6])
{
	unsigned int b[6];

	if (sscanf(s, "%x:%x:%x:%x:%x:%x",
		   &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
		return false;
	for (int i = 0; i < 6; i++)
		mac[i] = (uint8_t)b[i];
	return true;
}

static bool parse_bss_entry(const char *text, struct macho_wifi_bss *bss)
{
	const char *p = text;
	bool got_bssid = false, got_ssid_from_ie = false;
	char flags_str[256] = {};

	memset(bss, 0, sizeof(*bss));
	bss->noise_dbm = -92;
	bss->beacon_int = 100;
	bss->cap = 0x0401;

	while (*p) {
		const char *nl = strchr(p, '\n');
		size_t len = nl ? (size_t)(nl - p) : strlen(p);
		char line[2560];

		if (len >= sizeof(line))
			len = sizeof(line) - 1;
		memcpy(line, p, len);
		line[len] = '\0';

		if (!strncmp(line, "bssid=", 6)) {
			got_bssid = parse_mac(line + 6, bss->bssid);
		} else if (!strncmp(line, "freq=", 5)) {
			bss->freq_mhz = (uint32_t)strtoul(line + 5, NULL, 10);
		} else if (!strncmp(line, "beacon_int=", 11)) {
			bss->beacon_int = (uint16_t)strtoul(line + 11, NULL, 10);
		} else if (!strncmp(line, "capabilities=", 13)) {
			bss->cap = (uint16_t)strtoul(line + 13, NULL, 0);
		} else if (!strncmp(line, "level=", 6)) {
			bss->rssi_dbm = (int32_t)strtol(line + 6, NULL, 10);
		} else if (!strncmp(line, "noise=", 6)) {
			int32_t nv = (int32_t)strtol(line + 6, NULL, 10);

			if (nv < 0)
				bss->noise_dbm = nv;
		} else if (!strncmp(line, "flags=", 6)) {
			snprintf(flags_str, sizeof(flags_str), "%.*s",
				 (int)(sizeof(flags_str) - 1), line + 6);
		} else if (!strncmp(line, "ie=", 3)) {
			bss->ie_len = (uint16_t)decode_hex(line + 3, bss->ie_data,
							   sizeof(bss->ie_data));
			bss->ie_len = clamp_ie_tlv_len(bss->ie_data, bss->ie_len,
						       sizeof(bss->ie_data));
			/* Extract raw unescaped SSID from IE tag 0 when present. */
			size_t pos = 0;

			while (pos + 2 <= bss->ie_len) {
				uint8_t tag = bss->ie_data[pos];
				uint8_t tlen = bss->ie_data[pos + 1];

				if (pos + 2 + tlen > bss->ie_len)
					break;
				if (tag == 0 && tlen <= sizeof(bss->ssid)) {
					bss->ssid_len = tlen;
					memcpy(bss->ssid, &bss->ie_data[pos + 2], tlen);
					got_ssid_from_ie = true;
					break;
				}
				pos += 2 + tlen;
			}
		} else if (!strncmp(line, "ssid=", 5) && !got_ssid_from_ie) {
			size_t sl = strlen(line + 5);

			if (sl > sizeof(bss->ssid))
				sl = sizeof(bss->ssid);
			bss->ssid_len = (uint8_t)sl;
			memcpy(bss->ssid, line + 5, sl);
		}

		if (!nl)
			break;
		p = nl + 1;
	}

	if (strstr(flags_str, "WPA") || strstr(flags_str, "RSN") ||
	    strstr(flags_str, "SAE") || strstr(flags_str, "WEP"))
		bss->cap |= 0x0010; /* IEEE80211_CAPINFO_PRIVACY */
	if (strstr(flags_str, "[ESS]"))
		bss->cap |= 0x0001;

	return got_bssid;
}

static void handle_wifi_scan(int wifi_fd, struct tracked_iface *t,
			     const struct macho_wifi_cmd *cmd)
{
	struct macho_wifi_bss *list;
	struct macho_wifi_scan_push push;
	char local_path[108], reply[4096], scan_cmd[128];
	struct sockaddr_un dest;
	int mon_fd = -1;
	uint32_t count = 0;

	list = calloc(MACHO_WIFI_MAX_SCAN_BSS, sizeof(*list));
	if (!list)
		return;

	if (ensure_wpa_supplicant(t)) {
		mon_fd = wpa_ctrl_open_sock(t->name, local_path, sizeof(local_path), &dest);
		if (mon_fd >= 0) {
			if (sendto(mon_fd, "ATTACH", 6, 0,
				   (struct sockaddr *)&dest, sizeof(dest)) >= 0) {
				struct pollfd pfd = { .fd = mon_fd, .events = POLLIN };

				if (poll(&pfd, 1, 200) > 0)
					(void)recv(mon_fd, reply, sizeof(reply), 0);
			}
		}

		if (cmd->ssid_len > 0 && cmd->ssid_len <= 32) {
			char hex[65];

			for (uint32_t i = 0; i < cmd->ssid_len; i++)
				snprintf(hex + i * 2, 3, "%02x", cmd->ssid[i]);
			snprintf(scan_cmd, sizeof(scan_cmd), "SCAN ssid %s", hex);
		} else {
			snprintf(scan_cmd, sizeof(scan_cmd), "SCAN");
		}
		int sret = wpa_ctrl_cmd(t->name, scan_cmd, reply, sizeof(reply), 500);

		if (cmd->ssid_len > 0 &&
		    (sret <= 0 || (strncmp(reply, "OK", 2) != 0 &&
				   strncmp(reply, "FAIL-BUSY", 9) != 0))) {
			snprintf(scan_cmd, sizeof(scan_cmd), "SCAN");
			(void)wpa_ctrl_cmd(t->name, scan_cmd, reply, sizeof(reply), 500);
		}

		if (mon_fd >= 0) {
			uint64_t deadline = monotonic_ms() + 8000;

			while (monotonic_ms() < deadline) {
				uint64_t now = monotonic_ms();
				int rem = (now < deadline) ? (int)(deadline - now) : 0;
				struct pollfd pfd = { .fd = mon_fd, .events = POLLIN };

				if (poll(&pfd, 1, rem) <= 0)
					break;
				ssize_t n = recv(mon_fd, reply, sizeof(reply) - 1, 0);

				if (n <= 0)
					break;
				reply[n] = '\0';
				if (strstr(reply, "CTRL-EVENT-SCAN-RESULTS") ||
				    strstr(reply, "CTRL-EVENT-SCAN-FAILED"))
					break;
			}
			(void)sendto(mon_fd, "DETACH", 6, 0,
				     (struct sockaddr *)&dest, sizeof(dest));
			unlink(local_path);
			close(mon_fd);
		} else {
			msleep(400);
		}

		char *scan_buf = malloc(16384);
		int sr_len = scan_buf ?
			wpa_ctrl_cmd(t->name, "SCAN_RESULTS", scan_buf, 16384, 500) : -1;

		if (sr_len > 0) {
			const char *lp = strchr(scan_buf, '\n');

			if (lp)
				lp++;
			while (lp && *lp && count < MACHO_WIFI_MAX_SCAN_BSS) {
				const char *nl = strchr(lp, '\n');
				size_t llen = nl ? (size_t)(nl - lp) : strlen(lp);
				char mac_str[18];
				uint8_t tmp_mac[6];

				if (llen >= 17) {
					memcpy(mac_str, lp, 17);
					mac_str[17] = '\0';
					if (parse_mac(mac_str, tmp_mac)) {
						char bcmd[32];
						struct macho_wifi_bss one;

						snprintf(bcmd, sizeof(bcmd), "BSS %s", mac_str);
						if (wpa_ctrl_cmd(t->name, bcmd, reply,
								 sizeof(reply), 300) > 0 &&
						    parse_bss_entry(reply, &one)) {
							if (cmd->ssid_len == 0 ||
							    (one.ssid_len == cmd->ssid_len &&
							     memcmp(one.ssid, cmd->ssid,
								    cmd->ssid_len) == 0)) {
								list[count++] = one;
							}
						}
					}
				}
				if (!nl)
					break;
				lp = nl + 1;
			}
		}
		free(scan_buf);
	}

	memset(&push, 0, sizeof(push));
	snprintf(push.ifname, sizeof(push.ifname), "%s", t->name);
	push.seq = cmd->seq;
	push.status = 0;
	push.count = count;
	push.bss_ptr = (uint64_t)(uintptr_t)list;
	(void)ioctl(wifi_fd, MACHO_WIFI_IOC_SET_SCAN, &push);
	free(list);
}

static void sync_wifi_status(int wifi_fd, struct tracked_iface *t,
			     int32_t assoc_result, uint32_t extra_events)
{
	struct macho_wifi_status st;
	char reply[4096], bss_cmd[64];
	bool assoc = false, have_state = false;
	uint8_t bssid[6] = {};
	uint32_t freq = 0, rate_mbps = 144;
	int32_t rssi = -55, noise = -92;

	memset(&st, 0, sizeof(st));
	snprintf(st.ifname, sizeof(st.ifname), "%s", t->name);
	st.power_on = t->power_on ? 1 : 0;
	memcpy(st.country, "US", 3);

	if (t->power_on && t->wpa_started &&
	    wpa_ctrl_cmd(t->name, "STATUS", reply, sizeof(reply), 300) > 0) {
		const char *p = reply;

		while (*p) {
			const char *nl = strchr(p, '\n');
			size_t len = nl ? (size_t)(nl - p) : strlen(p);
			char line[256];

			if (len >= sizeof(line))
				len = sizeof(line) - 1;
			memcpy(line, p, len);
			line[len] = '\0';

			if (!strncmp(line, "wpa_state=", 10)) {
				have_state = true;
				assoc = !strcmp(line + 10, "COMPLETED");
			} else if (!strncmp(line, "bssid=", 6))
				(void)parse_mac(line + 6, bssid);
			else if (!strncmp(line, "freq=", 5))
				freq = (uint32_t)strtoul(line + 5, NULL, 10);
			else if (!strncmp(line, "key_mgmt=", 9)) {
				if (strstr(line + 9, "SAE"))
					t->last_auth_upper = 0x1000;
				else if (strstr(line + 9, "WPA2-PSK") || strstr(line + 9, "WPA-PSK"))
					t->last_auth_upper = 8;
				else if (strstr(line + 9, "NONE"))
					t->last_auth_upper = 0;
			}
			if (!nl)
				break;
			p = nl + 1;
		}
	}

	/* A missed STATUS reply is not a link-down event. Reconcile DHCP
	 * on real association changes, including AP loss and auto-reconnect. */
	if (t->power_on && t->wpa_started && !have_state && !extra_events && t->last_assoc)
		return;
	if (assoc && !t->dhcp_started)
		start_dhcp(t);
	if (!assoc && t->last_assoc && have_state) {
		stop_dhcp(t);
		withdraw_lease(t->name);
	}

	if (assoc && wpa_ctrl_cmd(t->name, "SIGNAL_POLL", reply, sizeof(reply), 250) > 0) {
		const char *p = reply;

		while (*p) {
			const char *nl = strchr(p, '\n');
			size_t len = nl ? (size_t)(nl - p) : strlen(p);
			char line[128];

			if (len >= sizeof(line))
				len = sizeof(line) - 1;
			memcpy(line, p, len);
			line[len] = '\0';

			if (!strncmp(line, "RSSI=", 5))
				rssi = (int32_t)strtol(line + 5, NULL, 10);
			else if (!strncmp(line, "NOISE=", 6)) {
				int32_t nv = (int32_t)strtol(line + 6, NULL, 10);

				if (nv < 0 && nv > -120)
					noise = nv;
			} else if (!strncmp(line, "LINKSPEED=", 10)) {
				uint32_t ls = (uint32_t)strtoul(line + 10, NULL, 10);

				if (ls > 0)
					rate_mbps = ls;
			} else if (!strncmp(line, "FREQUENCY=", 10) && !freq) {
				freq = (uint32_t)strtoul(line + 10, NULL, 10);
			}
			if (!nl)
				break;
			p = nl + 1;
		}
	}

	if (assoc) {
		struct macho_wifi_bss bss;

		snprintf(bss_cmd, sizeof(bss_cmd),
			 "BSS %02x:%02x:%02x:%02x:%02x:%02x",
			 bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);
		if (wpa_ctrl_cmd(t->name, bss_cmd, reply, sizeof(reply), 250) > 0 &&
		    parse_bss_entry(reply, &bss)) {
			if (bss.ssid_len > 0) {
				t->last_ssid_len = bss.ssid_len;
				memcpy(t->last_ssid, bss.ssid, bss.ssid_len);
			}
			st.ie_len = clamp_ie_tlv_len(bss.ie_data, bss.ie_len,
						     sizeof(st.ie_data));
			memcpy(st.ie_data, bss.ie_data, st.ie_len);
		}
	}

	st.associated = assoc ? 1 : 0;
	st.assoc_result = assoc_result;
	st.freq_mhz = freq ?: 2412;
	st.auth_upper = assoc ? t->last_auth_upper : 0;
	st.rssi_dbm = rssi;
	st.noise_dbm = noise;
	st.tx_rate_mbps = rate_mbps;
	st.mcs_index = 7;
	st.link_down = assoc ? 0 : 1;
	if (assoc) {
		memcpy(st.bssid, bssid, 6);
		st.ssid_len = t->last_ssid_len;
		memcpy(st.ssid, t->last_ssid, t->last_ssid_len);
	}
	st.events = extra_events;
	if (assoc != t->last_assoc) {
		st.events |= MACHO_WIFI_EV_LINK | MACHO_WIFI_EV_SSID | MACHO_WIFI_EV_BSSID;
		t->last_assoc = assoc;
	}
	memcpy(t->last_bssid, bssid, 6);
	t->last_freq = freq;
	t->last_rssi = rssi;

	{
		struct macho_wifi_status cmp = st;

		cmp.seq = 0;
		cmp.events = 0;
		if (st.events == 0 && t->has_pushed_status &&
		    memcmp(&cmp, &t->last_pushed_status, sizeof(cmp)) == 0)
			return;
		if (ioctl(wifi_fd, MACHO_WIFI_IOC_SET_STATUS, &st) == 0) {
			t->last_pushed_status = cmp;
			t->has_pushed_status = true;
		}
	}
}

static void handle_wifi_assoc(int wifi_fd, struct tracked_iface *t,
			      const struct macho_wifi_cmd *cmd)
{
	char local_path[108], reply[1024], wcmd[512], hex_ssid[65];
	struct sockaddr_un dest;
	int mon_fd = -1, net_id = 0;
	int32_t result = 9; /* Timeout default */

	if (!ensure_wpa_supplicant(t)) {
		sync_wifi_status(wifi_fd, t, 9, 0);
		return;
	}

	t->last_ssid_len = (uint8_t)(cmd->ssid_len <= 32 ? cmd->ssid_len : 32);
	memcpy(t->last_ssid, cmd->ssid, t->last_ssid_len);
	t->last_auth_upper = cmd->auth_upper;

	(void)wpa_ctrl_cmd(t->name, "DISCONNECT", reply, sizeof(reply), 300);
	(void)wpa_ctrl_cmd(t->name, "REMOVE_NETWORK all", reply, sizeof(reply), 300);
	if (wpa_ctrl_cmd(t->name, "ADD_NETWORK", reply, sizeof(reply), 300) <= 0 ||
	    !isdigit((unsigned char)reply[0])) {
		sync_wifi_status(wifi_fd, t, 2, 0);
		return;
	}
	net_id = atoi(reply);

	for (uint32_t i = 0; i < t->last_ssid_len; i++)
		snprintf(hex_ssid + i * 2, 3, "%02x", t->last_ssid[i]);
	hex_ssid[t->last_ssid_len * 2] = '\0';

	snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d ssid %s", net_id, hex_ssid);
	(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
	snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d scan_ssid 1", net_id);
	(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);

	if (cmd->force_bssid &&
	    (cmd->bssid[0] | cmd->bssid[1] | cmd->bssid[2] |
	     cmd->bssid[3] | cmd->bssid[4] | cmd->bssid[5])) {
		snprintf(wcmd, sizeof(wcmd),
			 "SET_NETWORK %d bssid %02x:%02x:%02x:%02x:%02x:%02x",
			 net_id, cmd->bssid[0], cmd->bssid[1], cmd->bssid[2],
			 cmd->bssid[3], cmd->bssid[4], cmd->bssid[5]);
		(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
	}

	if (cmd->auth_upper == 0 && cmd->key_len == 0 && cmd->pmk_len == 0) {
		snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d key_mgmt NONE", net_id);
		(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
	} else if ((cmd->auth_upper & 0x3000) || cmd->cipher_type == 10) {
		bool has_sae = wpa_key_mgmt_has(t->name, "SAE");
		bool is_transition = (cmd->auth_upper & 0x008e) != 0;

		if (has_sae && is_transition) {
			char pass[65];
			uint32_t plen = cmd->key_len < 64 ? cmd->key_len : 63;

			snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d key_mgmt SAE WPA-PSK", net_id);
			if (wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300) <= 0 ||
			    strncmp(reply, "OK", 2) != 0) {
				snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d key_mgmt SAE", net_id);
				(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
			}
			snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d ieee80211w 1", net_id);
			(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
			if (plen > 0 && !(cmd->key_len == 32 && cmd->cipher_type == 6)) {
				memcpy(pass, cmd->key_data, plen);
				pass[plen] = '\0';
				snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d sae_password \"%s\"",
					 net_id, pass);
				(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
			}
			wpa_set_psk_from_cmd(t->name, net_id, cmd);
		} else if (has_sae) {
			char pass[65];
			uint32_t plen = cmd->key_len < 64 ? cmd->key_len : 63;

			memcpy(pass, cmd->key_data, plen);
			pass[plen] = '\0';
			snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d key_mgmt SAE", net_id);
			(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
			snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d ieee80211w 2", net_id);
			(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
			snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d sae_password \"%s\"",
				 net_id, pass);
			(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
		} else {
			/* Driver/wiphy lacks SAE (e.g. brcmfmac BCA); negotiate WPA2-PSK + PMF. */
			t->last_auth_upper = 8;
			snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d key_mgmt WPA-PSK", net_id);
			(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
			snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d ieee80211w 1", net_id);
			(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
			wpa_set_psk_from_cmd(t->name, net_id, cmd);
		}
	} else {
		snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d key_mgmt WPA-PSK", net_id);
		(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
		snprintf(wcmd, sizeof(wcmd), "SET_NETWORK %d ieee80211w 1", net_id);
		(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
		wpa_set_psk_from_cmd(t->name, net_id, cmd);
	}

	mon_fd = wpa_ctrl_open_sock(t->name, local_path, sizeof(local_path), &dest);
	if (mon_fd >= 0) {
		if (sendto(mon_fd, "ATTACH", 6, 0,
			   (struct sockaddr *)&dest, sizeof(dest)) >= 0) {
			struct pollfd pfd = { .fd = mon_fd, .events = POLLIN };

			if (poll(&pfd, 1, 200) > 0)
				(void)recv(mon_fd, reply, sizeof(reply), 0);
		}
	}

	snprintf(wcmd, sizeof(wcmd), "SELECT_NETWORK %d", net_id);
	(void)wpa_ctrl_cmd(t->name, wcmd, reply, sizeof(reply), 300);
	(void)wpa_ctrl_cmd(t->name, "RECONNECT", reply, sizeof(reply), 300);

	uint64_t deadline = monotonic_ms() + 9000;

	while (monotonic_ms() < deadline) {
		if (mon_fd >= 0) {
			struct pollfd pfd = { .fd = mon_fd, .events = POLLIN };

			if (poll(&pfd, 1, 200) > 0) {
				ssize_t n = recv(mon_fd, reply, sizeof(reply) - 1, 0);

				if (n > 0) {
					reply[n] = '\0';
					if (strstr(reply, "CTRL-EVENT-CONNECTED")) {
						result = 1; /* APPLE80211_RESULT_SUCCESS */
						break;
					}
					if (strstr(reply, "WRONG_KEY") ||
					    strstr(reply, "AUTH_FAILED")) {
						result = 8;
						break;
					}
				}
			}
		} else {
			msleep(150);
		}
		if (wpa_ctrl_cmd(t->name, "STATUS", reply, sizeof(reply), 200) > 0 &&
		    strstr(reply, "wpa_state=COMPLETED")) {
			result = 1;
			break;
		}
	}

	if (mon_fd >= 0) {
		(void)sendto(mon_fd, "DETACH", 6, 0,
			     (struct sockaddr *)&dest, sizeof(dest));
		unlink(local_path);
		close(mon_fd);
	}

	sync_wifi_status(wifi_fd, t, result,
			 result == 1 ? (MACHO_WIFI_EV_BSSID | MACHO_WIFI_EV_SSID | MACHO_WIFI_EV_LINK) : 0);
}

static void handle_wifi_disassoc(int wifi_fd, struct tracked_iface *t)
{
	char reply[256];

	stop_dhcp(t);
	withdraw_lease(t->name);
	if (t->wpa_started) {
		(void)wpa_ctrl_cmd(t->name, "DISCONNECT", reply, sizeof(reply), 300);
		(void)wpa_ctrl_cmd(t->name, "REMOVE_NETWORK all", reply, sizeof(reply), 300);
	}
	t->last_assoc = false;
	sync_wifi_status(wifi_fd, t, 0,
			 MACHO_WIFI_EV_BSSID | MACHO_WIFI_EV_SSID | MACHO_WIFI_EV_LINK);
}

static void handle_wifi_power(int wifi_fd, struct tracked_iface *t, bool power_on)
{
	int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	t->power_on = power_on;
	if (!power_on) {
		handle_wifi_disassoc(wifi_fd, t);
		if (sock >= 0)
			(void)set_if_up(sock, t->name, false);
	} else {
		if (sock >= 0)
			(void)set_if_up(sock, t->name, true);
		(void)ensure_wpa_supplicant(t);
	}
	if (sock >= 0)
		close(sock);
	sync_wifi_status(wifi_fd, t, 0, MACHO_WIFI_EV_POWER);
}

#define MACHO_BOOTSTRAP_FD          198
#define MACHO_BOOTSTRAP_PID_SEND_FD _IOW('M', 1, int)

static int acquire_system_bootstrap_fd(const char *spec)
{
	int dev_fd = open("/dev/macho-bootstrap", O_RDONLY | O_CLOEXEC);

	if (dev_fd < 0)
		return -1;

	if (strcmp(spec, "system") != 0) {
		int pid = atoi(spec);
		int sfd = (pid > 0) ? ioctl(dev_fd, MACHO_BOOTSTRAP_PID_SEND_FD, &pid) : -1;

		close(dev_fd);
		return sfd;
	}

	DIR *d = opendir("/proc");
	struct dirent *de;
	int found_fd = -1;

	if (!d) {
		close(dev_fd);
		return -1;
	}
	while ((de = readdir(d)) != NULL) {
		int pid = atoi(de->d_name);
		char spath[64], sbuf[512];
		int fd;
		ssize_t n;

		if (pid <= 1 || !isdigit((unsigned char)de->d_name[0]))
			continue;
		snprintf(spath, sizeof(spath), "/proc/%d/status", pid);
		fd = open(spath, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			continue;
		n = read(fd, sbuf, sizeof(sbuf) - 1);
		close(fd);
		if (n <= 0)
			continue;
		sbuf[n] = '\0';
		if (!strstr(sbuf, "\nPPid:\t1\n") || !strstr(sbuf, "\nUid:\t0\t"))
			continue;
		found_fd = ioctl(dev_fd, MACHO_BOOTSTRAP_PID_SEND_FD, &pid);
		if (found_fd >= 0)
			break;
	}
	closedir(d);
	close(dev_fd);
	return found_fd;
}

static int run_bsexec(const char *spec, const char *root, char **cmd_argv)
{
	int sfd = acquire_system_bootstrap_fd(spec);

	if (sfd < 0) {
		fprintf(stderr, "darwin-netd: bootstrap unavailable for '%s'\n", spec);
		return 125;
	}
	if (dup2(sfd, MACHO_BOOTSTRAP_FD) < 0 ||
	    fcntl(MACHO_BOOTSTRAP_FD, F_SETFD, 0) < 0) {
		perror("darwin-netd: dup2 bootstrap fd");
		close(sfd);
		return 125;
	}
	if (sfd != MACHO_BOOTSTRAP_FD)
		close(sfd);
	if (chroot(root) < 0 || chdir("/") < 0) {
		perror("darwin-netd: chroot");
		return 126;
	}
	execv(cmd_argv[0], cmd_argv);
	perror("darwin-netd: execv");
	return 127;
}

static void maybe_resync_scutil(void)
{
	if (access("/run/darwin-net/scutil.dirty", F_OK) != 0 ||
	    access("/run/darwin-net/scutil.lock", F_OK) == 0)
		return;

	pid_t pid = fork();

	if (pid == 0) {
		execl(g_busybox, "sh", "/darwin-net/sync-scutil.sh", g_macos_root, (char *)NULL);
		_exit(127);
	}
}

static void periodic_housekeeping(int wifi_fd)
{
	pid_t exited;

	while ((exited = waitpid(-1, NULL, WNOHANG)) > 0) {
		for (size_t i = 0; i < g_iface_count; i++) {
			struct tracked_iface *t = &g_ifaces[i];

			if (t->dhcp_pid == exited) {
				t->dhcp_started = false;
				t->dhcp_pid = 0;
			}
			if (t->wpa_pid == exited) {
				t->wpa_started = false;
				t->wpa_pid = 0;
			}
		}
	}
	for (size_t i = 0; i < g_iface_count; ) {
		if (if_nametoindex(g_ifaces[i].name) != g_ifaces[i].ifindex)
			retire_interface(&g_ifaces[i]);
		else
			i++;
	}

	ensure_darwin_ifnames(true);
	maybe_resync_scutil();

	for (size_t i = 0; i < g_iface_count; i++) {
		struct tracked_iface *t = &g_ifaces[i];

		if (!t->is_wifi) {
			int carrier = 0;

			if (sysfs_is_internal_bridge(t->name))
				continue;
			if (read_sysfs_int(t->name, "carrier", &carrier) == 0 && carrier == 1) {
				if (!t->dhcp_started || !pid_alive(t->dhcp_pid))
					start_dhcp(t);
			}
		} else if (t->power_on) {
			if (!t->wpa_started && access(g_wpa_bin, X_OK) == 0)
				(void)ensure_wpa_supplicant(t);
			if (t->wpa_started && wifi_fd >= 0)
				sync_wifi_status(wifi_fd, t, t->last_assoc ? 1 : 0, 0);
		}
	}
}

int main(int argc, char **argv)
{
	bool rename_only = false;
	int wifi_fd = -1;

	if (argc >= 5 && !strcmp(argv[1], "--bsexec"))
		return run_bsexec(argv[2], argv[3], &argv[4]);

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--rename-once"))
			rename_only = true;
		else if (!strcmp(argv[i], "--macos-root") && i + 1 < argc)
			g_macos_root = argv[++i];
		else if (!strcmp(argv[i], "--wpa-bin") && i + 1 < argc)
			g_wpa_bin = argv[++i];
	}

	if (rename_only) {
		ensure_darwin_ifnames(true);
		return 0;
	}

	signal(SIGTERM, on_sigterm);
	signal(SIGINT, on_sigterm);
	signal(SIGPIPE, SIG_IGN);

	mkdir("/run", 0755);
	mkdir("/run/darwin-net", 0755);
	wifi_fd = open("/dev/macho-wifi", O_RDWR | O_CLOEXEC | O_NONBLOCK);
	if (wifi_fd < 0)
		fprintf(stderr, "darwin-netd: /dev/macho-wifi unavailable (%s), running wired-only\n",
			strerror(errno));

	periodic_housekeeping(wifi_fd);
	uint64_t next_tick = monotonic_ms() + 1500;

	while (!g_stop) {
		uint64_t now = monotonic_ms();
		int wait_ms = (now < next_tick) ? (int)(next_tick - now) : 0;
		struct pollfd pfd = { .fd = wifi_fd, .events = POLLIN };
		int pr = (wifi_fd >= 0) ? poll(&pfd, 1, wait_ms) : (msleep((unsigned int)wait_ms), 0);

		if (pr > 0 && (pfd.revents & POLLIN)) {
			struct macho_wifi_cmd cmd;

			while (read(wifi_fd, &cmd, sizeof(cmd)) == (ssize_t)sizeof(cmd)) {
				struct tracked_iface *t = find_or_add_tracked(cmd.ifname, true);

				if (!t)
					continue;
				switch (cmd.cmd) {
				case MACHO_WIFI_CMD_SCAN:
					handle_wifi_scan(wifi_fd, t, &cmd);
					break;
				case MACHO_WIFI_CMD_ASSOC:
					handle_wifi_assoc(wifi_fd, t, &cmd);
					break;
				case MACHO_WIFI_CMD_DISASSOC:
					handle_wifi_disassoc(wifi_fd, t);
					break;
				case MACHO_WIFI_CMD_POWER:
					handle_wifi_power(wifi_fd, t, cmd.power_on != 0);
					break;
				default:
					break;
				}
			}
		}

		if (monotonic_ms() >= next_tick) {
			periodic_housekeeping(wifi_fd);
			next_tick = monotonic_ms() + 2000;
		}
	}

	if (wifi_fd >= 0)
		close(wifi_fd);
	return 0;
}
