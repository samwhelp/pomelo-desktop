/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ioc-util.c — 「被攻擊證據」偵測的共用小工具：白名單、程式名稱分類、「無法檢查」登記、版本比較 */
#include "ioc.h"
#include <ctype.h>
#include <time.h>

static int in_list(const char *const *l, const char *name)
{
	for (; *l; l++) if (!strcmp(*l, name)) return 1;
	return 0;
}

/* 比對時只看程式名稱（comm 最長 15 字元，所以長名稱用前綴比對） */
static int name_is(const char *name, const char *const *exact, const char *const *prefix)
{
	if (!name || !*name) return 0;
	if (exact && in_list(exact, name)) return 1;
	if (prefix) for (; *prefix; prefix++) if (!strncmp(name, *prefix, strlen(*prefix))) return 1;
	return 0;
}

int ioc_is_priv_prog(const char *name)
{
	static const char *const ex[] = { "sshd", "sudo", "sudoedit", "su", "pkexec", "polkitd", "polkit-agent-h", "login", "passwd", "chsh", "chfn", "mount", "umount",
		"newgrp", "gpasswd", "dbus-daemon", "udisksd", "cupsd", "cups-browsed", "nginx", "apache2", "httpd", "php-fpm", "php-fpm8.1", "php-fpm8.2", "php-fpm8.3", "mysqld", "mariadbd",
		"postgres", "dnsmasq", "named", "unbound", "exim4", "exim", "postfix", "master", "smtpd", "smbd", "nmbd", "vsftpd", "proftpd", "dovecot", "redis-server", "memcached",
		"NetworkManager", "wpa_supplicant", "avahi-daemon", "bluetoothd", "crond", "cron", "atd", "rsyslogd", "auditd", "fail2ban-server", "containerd", "dockerd", "sssd", "ntpd", "chronyd", "snapd", "packagekitd", "ModemManager", NULL };
	static const char *const pre[] = { "systemd", "sshd", "pomelo-dm", "pomelo-polkit", "gdm", "lightdm", "sddm", NULL };
	return name_is(name, ex, pre);
}

int ioc_is_jit_prog(const char *name)
{
	static const char *const ex[] = { "chrome", "chromium", "firefox", "firefox-bin", "firefox-esr", "Web Content", "WebKitWebProces", "WebKitNetworkPr", "WebKitGPUProces", "java", "node", "nodejs", "code",
		"electron", "slack", "discord", "teams", "Isolated Web Co", "RDD Process", "Privileged Cont", "GPU Process", "gjs", "gnome-shell", "mutter", "mono", "dotnet", "php", "luajit", "qemu-system-x86",
		"wine", "wine64", "wine-preloader", "steam", "pomelo-browser", "pomelo-doctor", "python3", "python", "ruby", "qjs", "deno", "bun", "libreoffice", "soffice.bin", "thunderbird", "Xwayland", "Xorg", "gimp", NULL };
	static const char *const pre[] = { "chrome", "chromium", "firefox", "Web Content", "WebKit", "java", "node", "electron", "wine", "pomelo-browser", "qemu-system", "Isolated ", "Socket Process", "Utility Process", "ThreadPool", "CrRendererMain", NULL };
	return name_is(name, ex, pre);
}

int ioc_is_dev_prog(const char *name)
{
	static const char *const ex[] = { "gdb", "lldb", "valgrind", "cc1", "cc1plus", "gcc", "g++", "clang", "rustc", "cargo", "go", "make", "ld", "as", "test", "check", "ctest", "pytest", "strace", "ltrace", "perf", "fuzz", "afl-fuzz", NULL };
	static const char *const pre[] = { "test-", "test_", "fuzz", "afl-", "clang", "rustc", "cc1", NULL };
	return name_is(name, ex, pre);
}

int ioc_is_sysexe(const char *exe)
{
	if (!exe || !*exe) return 0;
	/* 使用者自己裝的已知開發工具（VS Code 伺服器、nvm、Flatpak、Playwright 瀏覽器）：node 與瀏覽器放在這些資料夾是正常的 */
	if (intr_starts(exe, "/home/")) {
		static const char *const sub[] = { "/.vscode-server/", "/.vscode/", "/.nvm/", "/.var/app/", "/.cache/ms-playwright/", "/.local/share/JetBrains/", "/.rustup/", "/.cargo/", "/.pyenv/", "/.sdkman/", "/.local/share/flatpak/", "/.config/Code/", NULL };
		for (int i = 0; sub[i]; i++) if (strstr(exe, sub[i])) return 1;
		return 0;
	}
	return intr_starts(exe, "/usr/") || intr_starts(exe, "/opt/") || intr_starts(exe, "/snap/") || intr_starts(exe, "/bin/") || intr_starts(exe, "/sbin/") || intr_starts(exe, "/lib") || intr_starts(exe, "/app/") || intr_starts(exe, "/run/host/usr/");
}

/* ioc-allow.tsv：每行「種類<TAB>名稱」；# 開頭是註解 */
int ioc_allow(const char *kind, const char *name)
{
	const char *d = dr_dir();
	if (!d || !kind || !name || !*name) return 0;
	char p[INTR_PATH];
	snprintf(p, sizeof p, "%s/ioc-allow.tsv", d);
	char *t = intr_slurp_max(p, 1u << 16, NULL);
	if (!t) return 0;
	int hit = 0;
	for (char *l = t; *l && !hit; ) {
		char *nl = strchr(l, '\n');
		if (nl) *nl = 0;
		char *tab = strchr(l, '\t');
		if (l[0] != '#' && tab) {
			*tab = 0;
			char *nm = tab + 1;
			intr_trim(nm);
			if (!strcmp(l, kind) && !strcmp(nm, name)) hit = 1;
		}
		if (!nl) break;
		l = nl + 1;
	}
	free(t);
	return hit;
}

/* ---------------------------------------------------------------- 「無法檢查」 */
static char UNCHK[12][120];
static int nUNCHK;
void ioc_unchecked(const char *what)
{
	for (int i = 0; i < nUNCHK; i++) if (!strcmp(UNCHK[i], what)) return;
	if (nUNCHK < 12) snprintf(UNCHK[nUNCHK++], sizeof UNCHK[0], "%s", what);
}
int ioc_unchecked_count(void) { return nUNCHK; }
void ioc_unchecked_reset(void) { nUNCHK = 0; }
void ioc_unchecked_flush(ICtx *c)
{
	if (!nUNCHK) return;
	IFind *f = intr_add(c->out, "intr.ioc.unchecked", IC_KERNEL, DR_SEV_INFO, 100);
	intr_set_title(f, _("有 %d 項「被攻擊證據」的檢查沒辦法做（沒有權限或沒有資料來源）"), nUNCHK);
	snprintf(f->why, sizeof f->why, "%s", _("「沒辦法檢查」不等於「正常」：沒有看到跡象，是因為根本沒有看。請把下面這些補上（通常是用管理員身分再檢查一次，或開啟對應的日誌）。"));
	for (int i = 0; i < nUNCHK; i++) intr_add_evidence(f, "%s", UNCHK[i]);
	snprintf(f->advice, sizeof f->advice, "%s", _("按「以管理員身分檢查」再跑一次；若系統沒有 journald、auditd 或 rsyslog，這幾項本來就查不到。"));
	snprintf(f->fp, sizeof f->fp, "%s", _("極簡系統、容器、沒有安裝 auditd 的系統，本來就沒有這些資料；這不是問題，只是檢查範圍的說明。"));
	intr_set_subject(f, "ioc-unchecked", 0);
	nUNCHK = 0;
}

char *ioc_ts(time_t t, char *out, size_t n)
{
	struct tm tm;
	localtime_r(&t, &tm);
	strftime(out, n, "%Y-%m-%d %H:%M:%S", &tm);
	return out;
}

/* ---------------------------------------------------------------- 版本比較 */
static int dpkg_order(int c)
{
	if (isdigit((unsigned char)c)) return 0;
	if (isalpha((unsigned char)c)) return c;
	if (c == '~') return -1;
	return c ? c + 256 : 0;
}
static int dpkg_part(const char *a, const char *b)
{
	while (*a || *b) {
		int fd = 0;
		while ((*a && !isdigit((unsigned char)*a)) || (*b && !isdigit((unsigned char)*b))) {
			int ac = dpkg_order((unsigned char)*a), bc = dpkg_order((unsigned char)*b);
			if (ac != bc) return ac - bc;
			if (*a) a++;
			if (*b) b++;
		}
		while (*a == '0') a++;
		while (*b == '0') b++;
		while (isdigit((unsigned char)*a) && isdigit((unsigned char)*b) && !fd) { fd = *a - *b; a++; b++; }
		if (isdigit((unsigned char)*a)) return 1;
		if (isdigit((unsigned char)*b)) return -1;
		if (fd) return fd;
	}
	return 0;
}
int ioc_dpkg_vercmp(const char *a, const char *b)
{
	long ea = 0, eb = 0;
	const char *c = strchr(a, ':');
	if (c) { ea = atol(a); a = c + 1; }
	c = strchr(b, ':');
	if (c) { eb = atol(b); b = c + 1; }
	if (ea != eb) return ea < eb ? -1 : 1;
	char ua[128], ub[128];
	const char *ra = "", *rb = "";
	snprintf(ua, sizeof ua, "%s", a);
	snprintf(ub, sizeof ub, "%s", b);
	char *h = strrchr(ua, '-'); if (h) { *h = 0; ra = h + 1; }
	h = strrchr(ub, '-'); if (h) { *h = 0; rb = h + 1; }
	int r = dpkg_part(ua, ub);
	if (r) return r < 0 ? -1 : 1;
	r = dpkg_part(ra, rb);
	return r < 0 ? -1 : r > 0 ? 1 : 0;
}

int ioc_rpm_vercmp(const char *a, const char *b)
{
	while (*a || *b) {
		while (*a && !isalnum((unsigned char)*a) && *a != '~' && *a != '^') a++;
		while (*b && !isalnum((unsigned char)*b) && *b != '~' && *b != '^') b++;
		if (*a == '~' || *b == '~') { if (*a != '~') return 1; if (*b != '~') return -1; a++; b++; continue; }
		if (*a == '^' || *b == '^') { if (!*a) return -1; if (!*b) return 1; if (*a != '^') return 1; if (*b != '^') return -1; a++; b++; continue; }
		if (!*a || !*b) break;
		const char *sa = a, *sb = b;
		int num = isdigit((unsigned char)*a);
		if (num) { while (isdigit((unsigned char)*a)) a++; while (isdigit((unsigned char)*b)) b++; }
		else { while (isalpha((unsigned char)*a)) a++; while (isalpha((unsigned char)*b)) b++; }
		if (sa == a) return -1;
		if (sb == b) return num ? 1 : -1;
		if (num) {
			while (*sa == '0') sa++;
			while (*sb == '0') sb++;
			size_t la = (size_t)(a - sa), lb = (size_t)(b - sb);
			if (la != lb) return la < lb ? -1 : 1;
		}
		size_t la = (size_t)(a - sa), lb = (size_t)(b - sb);
		int r = strncmp(sa, sb, la < lb ? la : lb);
		if (r) return r < 0 ? -1 : 1;
		if (la != lb) return la < lb ? -1 : 1;
	}
	if (!*a && !*b) return 0;
	return *a ? 1 : -1;
}

/* ---------------------------------------------------------------- 入口 */
static double tnow(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + (double)t.tv_nsec / 1e9; }
#define PHASE(name, call) do { double t0_ = tnow(); call; if (getenv("POMELO_IOC_TIME")) fprintf(stderr, "ioc %-8s %.2f 秒\n", name, tnow() - t0_); } while (0)
void intr_check_ioc(ICtx *c)
{
	ioc_unchecked_reset();
	if (c->o->cancel && *c->o->cancel) return;
	PHASE("logs", ioc_logs_checks(c));
	ioc_logs_cleanup();
	if (c->o->cancel && *c->o->cancel) return;
	PHASE("mem", ioc_mem_checks(c));
	PHASE("priv", ioc_priv_checks(c));
	PHASE("live", ioc_live_checks(c));
	PHASE("vuln", ioc_vuln_checks(c));
	if (ioc_unchecked_count()) {
		c->skipped++;
		if (!c->skip_why[0]) snprintf(c->skip_why, sizeof c->skip_why, "%s", _("部分「被攻擊證據」檢查需要管理員權限或沒有資料來源，見「無法檢查」那一項"));
	}
	ioc_unchecked_flush(c);
}
