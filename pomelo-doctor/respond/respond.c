/* SPDX-License-Identifier: GPL-3.0-or-later */
/* respond.c — 處置的核心：對象導出、預覽、執行、備份、還原、記錄、稽核日誌
 *
 * 安全設計（見 respond.h 與 docs/安全審查.md「處置輔助程式」）：
 *  - 對象只從證據導出（rsp_objects）；執行時必須與導出的清單逐字相同。
 *  - 證據裡的路徑一律用 fd 操作：從根目錄逐層 openat(O_NOFOLLOW|O_DIRECTORY)，任何一層是符號連結就拒絕；
 *    檔案用 openat(O_NOFOLLOW)＋fstat 確認是一般檔案，修改只透過 fchmod／fchown／fremovexattr，移除前用 fstatat 確認檔名仍指向同一個 inode。
 *  - 行程：先驗證 /proc/<pid> 的啟動時間、comm、uid 與證據一致，再 pidfd_open、再驗一次，最後用 pidfd 送訊號（PID 重用擋得住）。
 *  - 外部指令：絕對路徑、清環境、固定 PATH、不經 shell；測試（假根目錄）時只用 POMELO_RESPOND_BIN 底下的假指令。
 *  - 稽核日誌寫不進去就不執行。 */
#define _GNU_SOURCE
#include "respond.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>

/* ---------------------------------------------------------------- 基本工具 */

int rsp_test_mode(void) { return *dr_root() && getenv("POMELO_RESPOND_TEST") != NULL; }
char *rsp_p(char *buf, size_t n, const char *abs) { return dr_path(buf, n, abs); }
static int is_root_ok(void) { return geteuid() == 0 || rsp_test_mode(); }

static const char *ACT_NAMES[RA_N] = { "kill", "kill9", "quarantine", "unsuid", "nocap", "disable", "lock", "remkey", "blockip" };
const char *rsp_act_name(int a) { return a >= 0 && a < RA_N ? ACT_NAMES[a] : "?"; }
int rsp_act_from_name(const char *s)
{
	if (s) for (int i = 0; i < RA_N; i++) if (!strcmp(s, ACT_NAMES[i])) return i;
	return -1;
}
const char *rsp_act_title(int a)
{
	switch (a) {
	case RA_KILL: return _("終止這個行程…");
	case RA_KILL9: return _("強制結束（SIGKILL）…");
	case RA_QUAR: return _("隔離這個檔案…");
	case RA_UNSUID: return _("拿掉 setuid／setgid 位元…");
	case RA_NOCAP: return _("移除危險的 capability…");
	case RA_DISABLE: return _("停用這個自動啟動項目…");
	case RA_LOCK: return _("鎖定這個帳號…");
	case RA_REMKEY: return _("移除這把可疑的 SSH 金鑰…");
	case RA_BLOCKIP: return _("暫時封鎖這個來源 IP…");
	}
	return "";
}

void rsp_handle(const IFind *f, char out[17])
{
	char h[65];
	intr_str_sha256(f->key[0] ? f->key : f->title, h);
	memcpy(out, h, 16);
	out[16] = 0;
}
int rsp_valid_handle(const char *h)
{
	if (!h || strlen(h) != 16) return 0;
	for (; *h; h++) if (!isxdigit((unsigned char)*h) || isupper((unsigned char)*h)) return 0;
	return 1;
}
static int valid_rid(const char *r)
{
	size_t l = r ? strlen(r) : 0;
	if (l < 8 || l > 44 || !isdigit((unsigned char)r[0])) return 0;
	for (; *r; r++) if (!islower((unsigned char)*r) && !isdigit((unsigned char)*r) && *r != '-') return 0;
	return 1;
}


/* ---------------------------------------------------------------- 外部指令 */

static int exe_trusted(const char *p)
{
	struct stat st;
	if (stat(p, &st) || !S_ISREG(st.st_mode) || access(p, X_OK)) return 0;
	if (rsp_test_mode()) return 1;
	return st.st_uid == 0 && !(st.st_mode & 022);
}

/* 回傳結束碼（找不到＝127、逾時＝124）。argv[0] 是指令名稱（不含路徑）或固定的絕對路徑（RSP_FWHELPER） */
int rsp_run(const char *const *argv, char *out, size_t on, int timeout_ms)
{
	char exe[760] = "";
	if (out && on) out[0] = 0;
	if (*dr_root()) {
		const char *bin = getenv("POMELO_RESPOND_BIN");
		if (!rsp_test_mode() || !bin || !*bin) return 127;
		snprintf(exe, sizeof exe, "%s/%s", bin, intr_base(argv[0]));
	} else if (argv[0][0] == '/') {
		snprintf(exe, sizeof exe, "%s", argv[0]);
	} else {
		static const char *const dirs[] = { "/usr/sbin", "/usr/bin", "/sbin", "/bin" };
		for (size_t i = 0; i < LEN(dirs); i++) {
			snprintf(exe, sizeof exe, "%s/%s", dirs[i], argv[0]);
			if (exe_trusted(exe)) break;
			exe[0] = 0;
		}
	}
	if (!exe[0] || !exe_trusted(exe)) return 127;
	int fd[2];
	if (pipe2(fd, O_CLOEXEC)) return 127;
	pid_t p = fork();
	if (p < 0) { close(fd[0]); close(fd[1]); return 127; }
	if (p == 0) {
		int nul = open("/dev/null", O_RDWR);
		dup2(fd[1], 1);
		dup2(fd[1], 2);
		if (nul >= 0) dup2(nul, 0);
		char *keep[8];
		int nk = 0;
		static const char *const pass[] = { "FAKE_ROOT", "FAKE_LOG", "FAKE_STATE", "POMELO_RESPOND_BIN", "FAKE_FW_FAIL", "FAKE_USERMOD_FAIL" };
		if (rsp_test_mode()) for (size_t i = 0; i < LEN(pass); i++) { const char *v = getenv(pass[i]); if (v && nk < 8) { char *e; if (asprintf(&e, "%s=%s", pass[i], v) > 0) keep[nk++] = e; } }
		clearenv();
		for (int i = 0; i < nk; i++) putenv(keep[i]);
		setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1);
		setenv("LC_ALL", "C.UTF-8", 1);
		setenv("SYSTEMD_COLORS", "0", 1);
		setenv("SYSTEMD_PAGER", "", 1);
		execv(exe, (char *const *)argv);
		_exit(127);
	}
	close(fd[1]);
	size_t n = 0;
	char buf[2048];
	struct timespec t0;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	int timed = 0;
	for (;;) {
		struct timespec t1;
		clock_gettime(CLOCK_MONOTONIC, &t1);
		long el = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
		if (el >= timeout_ms) { timed = 1; break; }
		struct pollfd pf = { fd[0], POLLIN, 0 };
		int r = poll(&pf, 1, (int)(timeout_ms - el));
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) { timed = 1; break; }
		ssize_t k = read(fd[0], buf, sizeof buf);
		if (k <= 0) break;
		if (out && n + (size_t)k < on) { memcpy(out + n, buf, (size_t)k); n += (size_t)k; out[n] = 0; }
	}
	close(fd[0]);
	if (timed) kill(p, SIGKILL);
	int st = 0;
	waitpid(p, &st, 0);
	if (timed) return 124;
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

/* ---------------------------------------------------------------- 狀態資料夾、稽核日誌、記錄 */

static int dir_ensure(const char *abs, mode_t mode)
{
	char p[INTR_PATH + 64];
	rsp_p(p, sizeof p, abs);
	struct stat st;
	if (lstat(p, &st)) {
		if (mkdir(p, mode) && errno != EEXIST) return -1;
		if (lstat(p, &st)) return -1;
	}
	if (!S_ISDIR(st.st_mode)) return -1;
	if (!rsp_test_mode() && (st.st_uid != 0 || (st.st_mode & 022))) return -1;   /* 狀態資料夾必須是 root 擁有、別人不能寫 */
	if ((st.st_mode & 07777) != mode && chmod(p, mode)) return -1;
	return 0;
}
static int state_init(void)
{
	if (dir_ensure(RSP_VAR, 0755) || dir_ensure(RSP_STATE, 0755) || dir_ensure(RSP_STATE "/records", 0755) || dir_ensure(RSP_QUAR, 0700)) return -1;
	return 0;
}

static const char *actor(void)
{
	const char *u = getenv("PKEXEC_UID");
	if (!u && rsp_test_mode()) u = getenv("POMELO_RESPOND_UID");
	if (!u) u = getenv("SUDO_UID");
	return u && *u ? u : "root";
}

/* 稽核日誌：只能附加；沒有任何設定可以關閉。回傳 -1＝寫不進去（呼叫者必須拒絕執行） */
int rsp_audit(const char *fmt, ...)
{
	char p[INTR_PATH + 64], msg[1500], line[1700];
	va_list ap;
	va_start(ap, fmt);
	/* 欄位以 TAB 分隔；每個 %s／%d 的內容各自清掉控制字元（含 TAB），資料裡的換行或 TAB 不能偽造欄位或整行 */
	size_t ml = 0;
	for (const char *f = fmt; *f && ml + 8 < sizeof msg; f++) {
		if (*f == '%' && f[1] == 's') {
			const char *a = va_arg(ap, const char *);
			size_t st = ml;
			ml += (size_t)snprintf(msg + ml, sizeof msg - ml, "%s", a ? a : "-");
			if (ml >= sizeof msg) ml = sizeof msg - 1;
			for (size_t k = st; k < ml; k++) if ((unsigned char)msg[k] < 0x20 || msg[k] == 0x7f) msg[k] = ' ';
			f++;
		} else if (*f == '%' && f[1] == 'd') {
			ml += (size_t)snprintf(msg + ml, sizeof msg - ml, "%d", va_arg(ap, int));
			if (ml >= sizeof msg) ml = sizeof msg - 1;
			f++;
		} else msg[ml++] = *f;
	}
	msg[ml] = 0;
	va_end(ap);
	if (state_init()) return -1;
	rsp_p(p, sizeof p, RSP_STATE "/audit.log");
	int fd = open(p, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0) return -1;
	int l = snprintf(line, sizeof line, "%ld\t%s\t%s\n", (long)time(NULL), actor(), msg);
	int ok = write(fd, line, (size_t)l) == l && fsync(fd) == 0;
	close(fd);
	return ok ? 0 : -1;
}

static void kv_put(char *buf, size_t n, const char *k, const char *v)
{
	char e[3000];
	dr_pct_enc(v ? v : "", e, sizeof e);
	size_t l = strlen(buf);
	if (l + strlen(k) + strlen(e) + 3 < n) snprintf(buf + l, n - l, "%s\t%s\n", k, e);
}
static void kv_puti(char *buf, size_t n, const char *k, long long v) { char t[32]; snprintf(t, sizeof t, "%lld", v); kv_put(buf, n, k, t); }
static int kv_get(const char *text, const char *k, char *out, size_t n)
{
	size_t kl = strlen(k);
	out[0] = 0;
	for (const char *l = text; *l; ) {
		const char *nl = strchr(l, '\n');
		if (!strncmp(l, k, kl) && l[kl] == '\t') {
			size_t vl = nl ? (size_t)(nl - l) - kl - 1 : strlen(l + kl + 1);
			char *t = strndup(l + kl + 1, vl);
			if (t) { dr_pct_dec(t, out, n); free(t); }
			return 1;
		}
		if (!nl) break;
		l = nl + 1;
	}
	return 0;
}
static long long kv_geti(const char *text, const char *k) { char t[40]; return kv_get(text, k, t, sizeof t) ? atoll(t) : 0; }

static void new_rid(int act, char *rid, size_t n)
{
	time_t now = time(NULL);
	struct tm tmv;
	localtime_r(&now, &tmv);
	char ts[32];
	strftime(ts, sizeof ts, "%Y%m%d-%H%M%S", &tmv);
	unsigned r = 0;
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (fd >= 0) { if (read(fd, &r, sizeof r) < 0) r = (unsigned)getpid(); close(fd); }
	snprintf(rid, n, "%s-%s-%04x", ts, rsp_act_name(act), r & 0xffff);
}

static int rec_path(const char *rid, char *out, size_t n, const char *file)
{
	if (!valid_rid(rid)) return -1;
	char a[INTR_PATH + 64];
	snprintf(a, sizeof a, RSP_STATE "/records/%s%s%s", rid, file ? "/" : "", file ? file : "");
	rsp_p(out, n, a);
	return 0;
}
static int rec_save(const char *rid, const char *text)
{
	char d[INTR_PATH + 80], f[INTR_PATH + 90], tmp[INTR_PATH + 100];
	if (rec_path(rid, d, sizeof d, NULL)) return -1;
	if (mkdir(d, 0755) && errno != EEXIST) return -1;
	rec_path(rid, f, sizeof f, "rec");
	snprintf(tmp, sizeof tmp, "%s.tmp", f);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0) return -1;
	size_t l = strlen(text);
	int ok = write(fd, text, l) == (ssize_t)l && fsync(fd) == 0;
	if (close(fd)) ok = 0;
	if (!ok || rename(tmp, f)) { unlink(tmp); return -1; }
	return 0;
}
static char *rec_load(const char *rid)
{
	char f[INTR_PATH + 90];
	if (rec_path(rid, f, sizeof f, "rec")) return NULL;
	return dr_slurp(f, NULL);
}

/* ---------------------------------------------------------------- 路徑與 fd 工具 */

static int abs_ok(const char *s)
{
	size_t l = s ? strlen(s) : 0;
	if (l < 2 || l >= INTR_PATH - 8 || s[0] != '/' || s[l - 1] == '/') return 0;
	for (size_t i = 0; i < l; i++) if ((unsigned char)s[i] < 0x20 || s[i] == 0x7f) return 0;
	if (strstr(s, "//") || strstr(s, "/./") || strstr(s, "/../") || !strcmp(s + l - 2, "/.") || (l >= 3 && !strcmp(s + l - 3, "/.."))) return 0;
	return 1;
}
static int split_abs(const char *abs, char *dir, size_t dn, char *name, size_t nn)
{
	if (!abs_ok(abs)) return -1;
	const char *sl = strrchr(abs, '/');
	size_t dl = (size_t)(sl - abs);
	if (!sl[1] || strlen(sl + 1) >= nn || dl >= dn) return -1;
	if (dl == 0) snprintf(dir, dn, "/"); else snprintf(dir, dn, "%.*s", (int)dl, abs);
	snprintf(name, nn, "%s", sl + 1);
	return 0;
}
/* 從（假）根目錄逐層往下開，任何一層是符號連結就失敗（errno＝ELOOP／ENOTDIR） */
static int walk_dir(const char *absdir)
{
	int cur = open(*dr_root() ? dr_root() : "/", O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (cur < 0) return -1;
	char *copy = strdup(absdir), *sp = NULL;
	if (!copy) { close(cur); return -1; }
	for (char *c = strtok_r(copy, "/", &sp); c; c = strtok_r(NULL, "/", &sp)) {
		int nx = openat(cur, c, O_PATH | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
		int e = errno;
		close(cur);
		if (nx < 0) { free(copy); errno = e; return -1; }
		cur = nx;
	}
	free(copy);
	return cur;
}
/* 開啟證據指到的檔案。成功回傳 fd（O_RDONLY），*pfd＝上層資料夾 fd（呼叫者關）；失敗填 err */
static int open_target(const char *abs, int *pfd, char *name, size_t nn, struct stat *st, char *err, size_t en)
{
	char dir[INTR_PATH];
	*pfd = -1;
	if (split_abs(abs, dir, sizeof dir, name, nn)) { snprintf(err, en, "%s", _("路徑不合法（必須是絕對路徑，不含 .. 或連續斜線）")); return -1; }
	int d = walk_dir(dir);
	if (d < 0) { snprintf(err, en, errno == ELOOP || errno == ENOTDIR ? _("路徑中有符號連結或不是資料夾：%s") : _("找不到所在資料夾：%s"), dir); return -1; }
	int fd = openat(d, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
	if (fd < 0) {
		snprintf(err, en, errno == ELOOP ? _("%s 是符號連結，不處理（避免被導到別的檔案）") : _("找不到 %s（可能已被移走）"), abs);
		close(d);
		return -1;
	}
	if (fstat(fd, st) || !S_ISREG(st->st_mode)) { snprintf(err, en, _("%s 不是一般檔案"), abs); close(fd); close(d); return -1; }
	*pfd = d;
	return fd;
}
static int hash_fd(int fd, char hex[65], long long *size)
{
	ISha c;
	unsigned char b[1 << 16], out[32];
	intr_sha_init(&c);
	if (lseek(fd, 0, SEEK_SET) < 0) return -1;
	long long tot = 0;
	for (;;) {
		ssize_t r = read(fd, b, sizeof b);
		if (r < 0) { if (errno == EINTR) continue; return -1; }
		if (!r) break;
		intr_sha_add(&c, b, (size_t)r);
		tot += r;
	}
	intr_sha_end(&c, out);
	intr_hex(out, 32, hex);
	if (size) *size = tot;
	return 0;
}
static int hash_path_nofollow(const char *p, char hex[65])
{
	int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return -1;
	int r = hash_fd(fd, hex, NULL);
	close(fd);
	return r;
}
/* 複製 src fd 到 dst（路徑；新檔 O_EXCL）。回傳 0；hex 是內容的 SHA-256 */
static int copy_to(int src, int dirfd, const char *dpath, mode_t mode, char hex[65], int *dfd_out)
{
	int d = dirfd >= 0 ? openat(dirfd, dpath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode) : open(dpath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
	if (d < 0) return -1;
	ISha c;
	unsigned char b[1 << 16], out[32];
	intr_sha_init(&c);
	if (lseek(src, 0, SEEK_SET) < 0) { close(d); return -1; }
	for (;;) {
		ssize_t r = read(src, b, sizeof b);
		if (r < 0) { if (errno == EINTR) continue; goto bad; }
		if (!r) break;
		intr_sha_add(&c, b, (size_t)r);
		for (ssize_t o = 0; o < r; ) { ssize_t w = write(d, b + o, (size_t)(r - o)); if (w < 0) { if (errno == EINTR) continue; goto bad; } o += w; }
	}
	intr_sha_end(&c, out);
	intr_hex(out, 32, hex);
	if (fsync(d)) goto bad;
	if (dfd_out) *dfd_out = d; else close(d);
	return 0;
bad:
	close(d);
	return -1;
}
static const char *capattr(void) { const char *e = getenv("POMELO_IOC_CAPATTR"); return rsp_test_mode() && e && *e ? e : "security.capability"; }
static void caps_hex(int fd, char *out, size_t n)
{
	unsigned char b[64];
	out[0] = 0;
	ssize_t r = fgetxattr(fd, capattr(), b, sizeof b);
	if (r > 0 && (size_t)r * 2 + 1 <= n) intr_hex(b, (size_t)r, out);
}
static int hexval(int c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; }
static int caps_apply(int fd, const char *hex)
{
	unsigned char b[64];
	size_t l = strlen(hex);
	if (!l || l % 2 || l / 2 > sizeof b) return 0;
	for (size_t i = 0; i < l / 2; i++) { int a = hexval(hex[2 * i]), c = hexval(hex[2 * i + 1]); if (a < 0 || c < 0) return -1; b[i] = (unsigned char)(a * 16 + c); }
	return fsetxattr(fd, capattr(), b, l / 2, 0);
}
static int chown_root_ok(int fd, uid_t u, gid_t g)
{
	if (fchown(fd, u, g) == 0) return 0;
	return rsp_test_mode() && errno == EPERM ? 0 : -1;   /* 測試（非 root）無法 chown */
}
static int pkg_owned(const char *path)
{
	IPkg *p = intr_pkg_open(NULL);
	int r = p ? intr_pkg_owned(p, path) : -1;
	if (p) intr_pkg_close(p);
	return r;
}
static const char *pkg_hint(void)
{
	if (rsp_test_mode()) return _("請用套件管理員重新安裝這個套件（apt reinstall 或 dnf reinstall）");
	return access("/usr/bin/dpkg", X_OK) == 0 ? _("請改用套件管理員重新安裝：apt reinstall 套件名稱（dpkg -S 路徑 可查套件）") : _("請改用套件管理員重新安裝：dnf reinstall 套件名稱（rpm -qf 路徑 可查套件）");
}

/* ---------------------------------------------------------------- 對象導出 */

static int id_is(const char *id, const char *const *tab)
{
	for (; *tab; tab++) {
		size_t l = strlen(*tab);
		if ((*tab)[l - 1] == '.' ? !strncmp(id, *tab, l) : !strcmp(id, *tab)) return 1;
	}
	return 0;
}
static const char *const KILL_NO[] = { "intr.proc.hidden", "intr.proc.hidden.cgroup", "intr.proc.restart", "intr.ioc.rwx.jit", "intr.ioc.crash.", "intr.ioc.unchecked", NULL };
static const char *const QUAR_IDS[] = { "intr.ioc.exploitfile", "intr.ioc.suid.", "intr.ioc.caps.user", "intr.ioc.caps", "intr.fs.suid.", "intr.fs.webshell", "intr.fs.webupload", "intr.fs.obfuscated", "intr.fs.devfile",
	"intr.proc.tmpexec", "intr.proc.hiddenhome", "intr.proc.miner", "intr.proc.masq", "intr.proc.revshell", "intr.proc.ldpreload", NULL };
static const char *const SUID_IDS[] = { "intr.ioc.suid.", "intr.fs.suid.", NULL };
static const char *const CAP_IDS[] = { "intr.ioc.caps", "intr.ioc.caps.user", NULL };
static const char *const DIS_IDS[] = { "intr.unit", "intr.unit.mimic", "intr.unit.unowned", "intr.unit.new", "intr.cron", "intr.cron.new", "intr.cron.path", "intr.autostart", "intr.profiled.new", "intr.ioc.svcwritable", NULL };
static const char *const ACCT_IDS[] = { "intr.acct.uid0", "intr.acct.sysshell", "intr.acct.new", "intr.keys.new", "intr.keys.command", NULL };
static const char *const KEY_IDS[] = { "intr.keys.new", "intr.keys.command", NULL };

static void cut_at(char *s, const char *tok) { char *p = strstr(s, tok); if (p) *p = 0; }
static int add_obj(RObj *o, int n, int max, const char *val, const char *text)
{
	if (n >= max) return n;
	for (int i = 0; i < n; i++) if (!strcmp(o[i].val, val)) return n;
	snprintf(o[n].val, sizeof o[n].val, "%s", val);
	snprintf(o[n].text, sizeof o[n].text, "%s", text ? text : val);
	return n + 1;
}
/* 證據裡的絕對路徑：每行開頭的路徑（到「（」、" = "、" (" 或 tab 為止），以及 subject 本身是一個路徑時 */
static int ev_paths(const IFind *f, RObj *o, int max, int first_only)
{
	int n = 0;
	char *ev = strdup(f->evidence);
	if (!ev) return 0;
	int line = 0;
	for (char *l = ev; *l; line++) {
		char *nl = strchr(l, '\n');
		if (nl) *nl = 0;
		if (l[0] == '/' && !(first_only && line > 0)) {
			char p[INTR_PATH];
			snprintf(p, sizeof p, "%s", l);
			cut_at(p, "（"); cut_at(p, " = "); cut_at(p, " ("); cut_at(p, "\t"); cut_at(p, "：");
			cut_at(p, " → "); cut_at(p, "｜");
			intr_trim(p);
			if (abs_ok(p)) n = add_obj(o, n, max, p, l);
		}
		if (!nl) break;
		l = nl + 1;
	}
	free(ev);
	if (n == 0 && f->subject[0] == '/' && !strchr(f->subject, '\n') && abs_ok(f->subject)) n = add_obj(o, n, max, f->subject, f->subject);
	return n;
}
static int ev_pids(const IFind *f, RObj *o, int max)
{
	int n = 0;
	char *ev = strdup(f->evidence);
	if (f->pid > 1) { char v[16]; snprintf(v, sizeof v, "%d", f->pid); n = add_obj(o, n, max, v, f->subject[0] ? f->subject : v); }
	if (ev) {
		for (char *l = ev; *l; ) {
			char *nl = strchr(l, '\n');
			if (nl) *nl = 0;
			if (!strncmp(l, "PID ", 4) && isdigit((unsigned char)l[4])) { long pid = atol(l + 4); if (pid > 1 && pid < 4194305) { char v[16]; snprintf(v, sizeof v, "%ld", pid); n = add_obj(o, n, max, v, l); } }
			if (!nl) break;
			l = nl + 1;
		}
		free(ev);
	}
	return n;
}
/* 來源 IP：f->ip；證據裡「連到 x.x.x.x」之類不處理（不做模糊比對） */
int rsp_objects(const IFind *f, int act, RObj *o, int max)
{
	if (!f || !f->id[0] || max < 1) return 0;
	switch (act) {
	case RA_KILL: case RA_KILL9:
		if (id_is(f->id, KILL_NO)) return 0;
		return ev_pids(f, o, max);
	case RA_QUAR: return id_is(f->id, QUAR_IDS) ? ev_paths(f, o, max, 0) : 0;
	case RA_UNSUID: return id_is(f->id, SUID_IDS) ? ev_paths(f, o, max, 0) : 0;
	case RA_NOCAP: return id_is(f->id, CAP_IDS) && strcmp(f->id, "intr.ioc.caps.known") ? ev_paths(f, o, max, 0) : 0;
	case RA_DISABLE: return id_is(f->id, DIS_IDS) ? ev_paths(f, o, max, !strcmp(f->id, "intr.ioc.svcwritable") ? 0 : 1) : 0;
	case RA_LOCK: return id_is(f->id, ACCT_IDS) && intr_valid_user(f->user) ? add_obj(o, 0, max, f->user, f->user) : 0;
	case RA_REMKEY: {
		if (!id_is(f->id, KEY_IDS) || !strchr(f->subject, '|') || strncmp(strchr(f->subject, '|') + 1, "SHA256:", 7)) return 0;
		char u[64];
		snprintf(u, sizeof u, "%.*s", (int)(strchr(f->subject, '|') - f->subject), f->subject);
		if (!intr_valid_user(u)) return 0;
		return add_obj(o, 0, max, f->subject, f->evidence[0] ? f->evidence : f->subject);
	}
	case RA_BLOCKIP:
		return f->ip[0] && intr_valid_ip(f->ip) ? add_obj(o, 0, max, f->ip, f->ip) : 0;
	}
	return 0;
}
int rsp_offered(const IFind *f, int *acts, int max)
{
	int n = 0;
	RObj o[8];
	for (int a = 0; a < RA_N && n < max; a++) {
		if (a == RA_KILL9) continue;   /* 強制結束只在一般終止之後才出現 */
		if (rsp_objects(f, a, o, 8) > 0) acts[n++] = a;
	}
	return n;
}
/* 呼叫者指定的對象必須與導出的某一項逐字相同；沒指定且只有一項就用那一項 */
static int pick_obj(const IFind *f, int act, const char *want, char *out, size_t n, char *err, size_t en)
{
	RObj o[16];
	int k = rsp_objects(f, act, o, 16);
	if (k <= 0) { snprintf(err, en, "%s", _("這筆證據不提供這個處置動作")); return -1; }
	if (!want || !*want) {
		if (k == 1) { snprintf(out, n, "%s", o[0].val); return 0; }
		snprintf(err, en, "%s", _("這筆證據指到多個對象，請指定要處理哪一個"));
		return -1;
	}
	for (int i = 0; i < k; i++) if (!strcmp(o[i].val, want)) { snprintf(out, n, "%s", want); return 0; }
	snprintf(err, en, "%s", _("指定的對象不在這筆證據指出的對象裡，拒絕執行"));
	return -1;
}

/* ---------------------------------------------------------------- 通用上下文 */

typedef struct {
	const IFind *f; int act; char obj[INTR_PATH]; const char *bind; int exec; int ttl; int auto_ban;
	RPlan *pl; char rid[48]; char kv[8192]; FILE *out; char msg[700]; int restorable; char expires[24];
} Cx;
static void refuse(Cx *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void refuse(Cx *c, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(c->msg, sizeof c->msg, fmt, ap);
	va_end(ap);
	if (c->pl) { c->pl->ok = 0; snprintf(c->pl->refuse, sizeof c->pl->refuse, "%s", c->msg); }
}
#define PL(c) ((c)->pl)

/* ---------------------------------------------------------------- 終止行程 */

typedef struct { long pid; unsigned long long start; char comm[32]; int ppid; unsigned flags; char exe[INTR_PATH]; int uid; char cmd[300]; } PInfo;
static int proc_info(long pid, PInfo *pi)
{
	char p[INTR_PATH], a[96];
	memset(pi, 0, sizeof *pi);
	snprintf(a, sizeof a, "/proc/%ld/stat", pid);
	char *t = dr_slurp(rsp_p(p, sizeof p, a), NULL);
	if (!t) return -1;
	char *rp = strrchr(t, ')'), *lp = strchr(t, '(');
	if (!rp || !lp) { free(t); return -1; }
	snprintf(pi->comm, sizeof pi->comm, "%.*s", (int)(rp - lp - 1 < 31 ? rp - lp - 1 : 31), lp + 1);
	char *s = rp + 1;
	int fld = 3;
	pi->pid = pid;
	for (char *tok = strtok(s, " "); tok; tok = strtok(NULL, " "), fld++) {
		if (fld == 4) pi->ppid = atoi(tok);
		else if (fld == 9) pi->flags = (unsigned)strtoul(tok, NULL, 10);
		else if (fld == 22) { pi->start = strtoull(tok, NULL, 10); break; }
	}
	free(t);
	if (!pi->start) return -1;
	snprintf(a, sizeof a, "/proc/%ld/exe", pid);
	ssize_t r = readlink(rsp_p(p, sizeof p, a), pi->exe, sizeof pi->exe - 1);
	pi->exe[r > 0 ? r : 0] = 0;
	snprintf(a, sizeof a, "/proc/%ld/status", pid);
	t = dr_slurp(rsp_p(p, sizeof p, a), NULL);
	if (t) { char *u = strstr(t, "\nUid:"); if (u) pi->uid = atoi(u + 5); free(t); }
	snprintf(a, sizeof a, "/proc/%ld/cmdline", pid);
	t = dr_slurp(rsp_p(p, sizeof p, a), NULL);
	if (t) { snprintf(pi->cmd, sizeof pi->cmd, "%s", t); free(t); }
	return 0;
}
static long self_ancestor_check(long pid) { return pid == (long)getpid() || pid == (long)getppid(); }

static int act_kill(Cx *c)
{
	long pid = atol(c->obj);
	char pidtxt[16];
	snprintf(pidtxt, sizeof pidtxt, "%ld", pid);
	if (pid <= 1 || strcmp(pidtxt, c->obj)) { refuse(c, "%s", _("行程編號不合法")); return -1; }
	PInfo pi;
	if (proc_info(pid, &pi)) { refuse(c, _("PID %ld 已經不存在（行程已結束），不需要處理"), pid); return -1; }
	if (self_ancestor_check(pid)) { refuse(c, "%s", _("不能結束處理程式自己或它的上層")); return -1; }
	if ((pi.flags & 0x00200000u) || pi.ppid == 2 || !pi.exe[0]) { refuse(c, "%s", _("這是核心執行緒或看不到執行檔的行程，不處理")); return -1; }
	if (!strncmp(pi.comm, "pomelo-", 7) || !strncmp(intr_base(pi.exe), "pomelo-", 7)) { refuse(c, "%s", _("這是 Pomelo 桌面自己的行程，不處理（避免把你的桌面關掉）")); return -1; }
	/* 與證據一致：證據裡 "PID n 名稱（uid N）" 的名稱與 uid、行程執行檔與 subject */
	char *ev = strdup(c->f->evidence);
	int matched = 0;
	for (char *l = ev; ev && *l; ) {
		char *nl = strchr(l, '\n');
		if (nl) *nl = 0;
		if (!strncmp(l, "PID ", 4) && atol(l + 4) == pid) {
			char comm[48] = "";
			int uid = -1;
			const char *sp = strchr(l + 4, ' ');
			const char *u = strstr(l, "（uid ");
			if (sp) {
				size_t n = strcspn(sp + 1, " ");
				if (u && u > sp + 1 && (size_t)(u - (sp + 1)) < n) n = (size_t)(u - (sp + 1));
				if (n > sizeof comm - 1) n = sizeof comm - 1;
				memcpy(comm, sp + 1, n); comm[n] = 0;
			}
			if (u) uid = atoi(u + strlen("（uid "));
			if (comm[0] && strncmp(comm, pi.comm, 15)) { free(ev); refuse(c, _("PID %ld 現在的名稱是 %s，與證據記錄的 %s 不同（PID 可能被重用），拒絕"), pid, pi.comm, comm); return -1; }
			if (uid >= 0 && uid != pi.uid) { free(ev); refuse(c, _("PID %ld 現在的擁有者 uid %d 與證據的 uid %d 不同，拒絕"), pid, pi.uid, uid); return -1; }
			matched = 1;
		}
		if (!nl) break;
		l = nl + 1;
	}
	free(ev);
	if (!matched && c->f->pid == pid && c->f->subject[0] == '/') {
		char ex[INTR_PATH];
		snprintf(ex, sizeof ex, "%s", pi.exe);
		cut_at(ex, " (deleted)");
		if (strcmp(ex, c->f->subject)) { refuse(c, _("PID %ld 的執行檔現在是 %s，與證據的 %s 不同，拒絕"), pid, ex, c->f->subject); return -1; }
	}
	char bind[40];
	snprintf(bind, sizeof bind, "%llu", pi.start);
	if (PL(c)) {
		snprintf(PL(c)->bind, sizeof PL(c)->bind, "%s", bind);
		snprintf(PL(c)->title, sizeof PL(c)->title, c->act == RA_KILL9 ? _("強制結束 PID %ld（%s）") : _("終止 PID %ld（%s）"), pid, pi.comm);
		snprintf(PL(c)->what, sizeof PL(c)->what, _("對 PID %ld 送出 %s。\n名稱：%s　擁有者 uid：%d\n執行檔：%s\n指令列：%.200s\n啟動識別：%s（執行時會再驗證是同一個行程，PID 被別的行程重用就拒絕）"),
			pid, c->act == RA_KILL9 ? "SIGKILL（無法被攔截，行程來不及清理）" : "SIGTERM（請它正常結束；5 秒後還在就回報，不會自動強制結束）", pi.comm, pi.uid, pi.exe, pi.cmd, bind);
		snprintf(PL(c)->side, sizeof PL(c)->side, "%s", _("行程正在處理的工作會中斷；如果它是你需要的服務（資料庫、網站）會停止服務；被強制結束的行程可能留下不完整的檔案。結束行程不會刪除它的檔案，也不會移除它的自動啟動項目，重新開機或服務重啟後可能又出現。"));
		snprintf(PL(c)->undo, sizeof PL(c)->undo, "%s", _("行程無法還原（結束就是結束）。操作紀錄會保存它的指令列，需要時你可以自己重新啟動。"));
		PL(c)->restorable = 0;
		PL(c)->need_second = c->act == RA_KILL9;
		PL(c)->ok = 1;
		return 0;
	}
	if (!c->bind || !*c->bind) { refuse(c, "%s", _("缺少確認時的行程識別，拒絕")); return -1; }
	if (strcmp(c->bind, bind)) { refuse(c, _("PID %ld 已經不是你確認時看到的那個行程（啟動識別 %s → %s，可能已結束並被別的行程重用），拒絕"), pid, c->bind, bind); return -1; }
	int sig = c->act == RA_KILL9 ? SIGKILL : SIGTERM;
	int pfd = (int)syscall(SYS_pidfd_open, (int)pid, 0);
	PInfo p2;
	if (pfd >= 0) {
		/* 先拿到 pidfd 再驗一次：之後的訊號只會送到這個行程（不是後來的同編號行程） */
		if (proc_info(pid, &p2) || p2.start != pi.start) { close(pfd); refuse(c, _("PID %ld 在驗證的瞬間已經改變，拒絕"), pid); return -1; }
		if (syscall(SYS_pidfd_send_signal, pfd, sig, NULL, 0) < 0) { int e = errno; close(pfd); refuse(c, _("送出訊號失敗：%s"), strerror(e)); return -1; }
		struct pollfd pf = { pfd, POLLIN, 0 };
		int gone = poll(&pf, 1, sig == SIGKILL ? 3000 : 5000) > 0;
		close(pfd);
		snprintf(c->msg, sizeof c->msg, gone ? _("PID %ld（%s）已結束") : _("PID %ld（%s）收到 %s，但 5 秒後還在執行。要強制結束請再按一次「強制結束」（會再確認一次）"), pid, pi.comm, sig == SIGKILL ? "SIGKILL" : "SIGTERM");
	} else {
		if (proc_info(pid, &p2) || p2.start != pi.start) { refuse(c, _("PID %ld 在驗證的瞬間已經改變，拒絕"), pid); return -1; }
		if (kill((pid_t)pid, sig)) { refuse(c, _("送出訊號失敗：%s"), strerror(errno)); return -1; }
		usleep(300000);
		snprintf(c->msg, sizeof c->msg, _("PID %ld（%s）已收到 %s"), pid, pi.comm, sig == SIGKILL ? "SIGKILL" : "SIGTERM");
	}
	kv_put(c->kv, sizeof c->kv, "comm", pi.comm);
	kv_put(c->kv, sizeof c->kv, "exe", pi.exe);
	kv_put(c->kv, sizeof c->kv, "cmd", pi.cmd);
	kv_puti(c->kv, sizeof c->kv, "start", (long long)pi.start);
	kv_puti(c->kv, sizeof c->kv, "uid", pi.uid);
	c->restorable = 0;
	return 0;
}

/* ---------------------------------------------------------------- 隔離檔案、停用（搬到備份區） */

static void mode_txt(mode_t m, char *o, size_t n) { snprintf(o, n, "%04o", (unsigned)(m & 07777)); }

/* 準備檔案類動作的共同部分：驗證路徑、開檔。成功回傳 fd，*pfd、name、st 填好 */
static int file_prep(Cx *c, int *pfd, char *name, size_t nn, struct stat *st)
{
	char err[300];
	if (!abs_ok(c->obj)) { refuse(c, "%s", _("路徑不合法")); return -1; }
	static const char *const bad[] = { "/proc/", "/sys/", "/dev/", RSP_VAR "/quarantine/", RSP_STATE "/" };
	for (size_t i = 0; i < LEN(bad); i++) if (!strncmp(c->obj, bad[i], strlen(bad[i]))) { refuse(c, "%s", _("這個位置不處理")); return -1; }
	int fd = open_target(c->obj, pfd, name, nn, st, err, sizeof err);
	if (fd < 0) { refuse(c, "%s", err); return -1; }
	return fd;
}

static int act_quarantine(Cx *c)
{
	int pfd, fd;
	char name[256];
	struct stat st;
	if ((fd = file_prep(c, &pfd, name, sizeof name, &st)) < 0) return -1;
	int rc = -1;
	if (st.st_size > (1LL << 31)) { refuse(c, "%s", _("檔案超過 2 GB，不在這裡隔離")); goto out; }
	if (pkg_owned(c->obj) == 1) { refuse(c, _("%s 是系統套件提供的檔案，隔離會弄壞系統。%s"), c->obj, pkg_hint()); goto out; }
	if (!strncmp(c->obj, "/usr/libexec/pomelo/", 20) || !strncmp(c->obj, "/usr/bin/pomelo", 15)) { refuse(c, "%s", _("這是 Pomelo 自己的程式，不處理")); goto out; }
	char hex[65];
	long long size = 0;
	if (hash_fd(fd, hex, &size)) { refuse(c, "%s", _("讀不到檔案內容（可能需要管理員權限，預覽時看不到）")); goto out; }
	char mt[24];
	mode_txt(st.st_mode, mt, sizeof mt);
	if (PL(c)) {
		snprintf(PL(c)->bind, sizeof PL(c)->bind, "%.16s", hex);
		snprintf(PL(c)->title, sizeof PL(c)->title, _("隔離檔案 %s"), intr_base(c->obj));
		snprintf(PL(c)->what, sizeof PL(c)->what, _("原檔：%s（%lld 位元組，權限 %s，擁有者 uid %d，SHA-256 %.16s…）\n動作：複製到 %s/<時間>-<雜湊>/ 並驗證雜湊相同；原檔先改成權限 000、root 擁有、移除 capability，再從原位置移走。隔離區的副本權限 0600、資料夾 0700，不可執行；不會刪除任何資料。"),
			c->obj, size, mt, (int)st.st_uid, hex, RSP_QUAR);
		snprintf(PL(c)->side, sizeof PL(c)->side, "%s", _("如果這個檔案其實是你需要的程式（或某個服務正在用它），那個程式或服務會找不到它而失敗。隔離的是這個路徑的檔案，不會處理正在執行的行程（請另外決定要不要終止它）。"));
		snprintf(PL(c)->undo, sizeof PL(c)->undo, "%s", _("在「處置紀錄」按「還原」，或執行 pomelo-doctor --respond-undo 記錄代碼：原檔會以原來的權限、擁有者與位置放回去（原位置已有檔案就拒絕，不覆蓋）。"));
		PL(c)->restorable = 1;
		PL(c)->ok = 1;
		rc = 0;
		goto out;
	}
	if (c->bind && *c->bind && strncmp(c->bind, hex, strlen(c->bind) > 16 ? 16 : strlen(c->bind))) { refuse(c, "%s", _("檔案內容與你確認時看到的不同（可能被改過），拒絕")); goto out; }
	if (state_init()) { refuse(c, _("無法建立隔離區（%s）"), RSP_QUAR); goto out; }
	char qd[INTR_PATH + 80], qrel[160], data[INTR_PATH + 100], when[32];
	time_t now = time(NULL);
	struct tm tmv;
	localtime_r(&now, &tmv);
	strftime(when, sizeof when, "%Y%m%d-%H%M%S", &tmv);
	snprintf(qrel, sizeof qrel, "%s-%.12s", when, hex);
	snprintf(qd, sizeof qd, "%s", RSP_QUAR);
	rsp_p(data, sizeof data, RSP_QUAR);
	snprintf(qd, sizeof qd, "%s/%s", data, qrel);
	if (mkdir(qd, 0700) && errno != EEXIST) { refuse(c, _("無法建立隔離資料夾：%s"), strerror(errno)); goto out; }
	snprintf(data, sizeof data, "%s/data", qd);
	char h2[65];
	if (copy_to(fd, -1, data, 0600, h2, NULL)) { refuse(c, _("複製到隔離區失敗：%s（原檔沒有動）"), strerror(errno)); goto out; }
	char h3[65];
	if (strcmp(h2, hex) || hash_path_nofollow(data, h3) || strcmp(h3, hex)) { unlink(data); rmdir(qd); refuse(c, "%s", _("隔離副本的雜湊與原檔不同（檔案在複製時被改動），已放棄，原檔沒有動")); goto out; }
	char caps[200];
	caps_hex(fd, caps, sizeof caps);
	/* 先把原檔弄成無害（000、root、無 capability），再從原位置移走 */
	if (chown_root_ok(fd, 0, 0) || fchmod(fd, 0)) { refuse(c, _("無法把原檔改成 root 擁有、權限 000：%s（已有隔離副本 %s；原檔沒有移走）"), strerror(errno), qrel); goto out; }
	if (caps[0]) fremovexattr(fd, capattr());
	struct stat s2;
	if (fstatat(pfd, name, &s2, AT_SYMLINK_NOFOLLOW) || s2.st_ino != st.st_ino || s2.st_dev != st.st_dev) { refuse(c, "%s", _("原檔的檔名在處理中被換成別的檔案，沒有移走")); goto out; }
	if (unlinkat(pfd, name, 0)) { refuse(c, _("無法移走原檔：%s（原檔已改成權限 000，隔離副本在 %s）"), strerror(errno), qrel); goto out; }
	kv_put(c->kv, sizeof c->kv, "path", c->obj);
	kv_put(c->kv, sizeof c->kv, "qdir", qrel);
	kv_put(c->kv, sizeof c->kv, "sha256", hex);
	kv_put(c->kv, sizeof c->kv, "mode", mt);
	kv_puti(c->kv, sizeof c->kv, "uid", st.st_uid);
	kv_puti(c->kv, sizeof c->kv, "gid", st.st_gid);
	kv_puti(c->kv, sizeof c->kv, "size", size);
	kv_puti(c->kv, sizeof c->kv, "mtime", st.st_mtime);
	kv_put(c->kv, sizeof c->kv, "caps", caps);
	/* 中繼資料（JSON，給人看與給外部工具用） */
	{
		char mj[INTR_PATH + 80], js[1500];
		snprintf(mj, sizeof mj, "%s/meta.json", qd);
		char ep[INTR_PATH * 2], ef[200];
		int k = 0;
		for (const char *s = c->obj; *s && k < (int)sizeof ep - 3; s++) { if (*s == '"' || *s == '\\') ep[k++] = '\\'; ep[k++] = *s; }
		ep[k] = 0;
		k = 0;
		for (const char *s = c->f->id; *s && k < (int)sizeof ef - 3; s++) { if (*s == '"' || *s == '\\') ep[0] = ep[0]; ef[k++] = *s; }
		ef[k] = 0;
		snprintf(js, sizeof js, "{\n  \"path\": \"%s\",\n  \"mode\": \"%s\",\n  \"uid\": %d,\n  \"gid\": %d,\n  \"size\": %lld,\n  \"mtime\": %ld,\n  \"sha256\": \"%s\",\n  \"capabilities_hex\": \"%s\",\n  \"finding\": \"%s\",\n  \"time\": %ld\n}\n",
			ep, mt, (int)st.st_uid, (int)st.st_gid, size, (long)st.st_mtime, hex, caps, ef, (long)now);
		int mfd = open(mj, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (mfd >= 0) { if (write(mfd, js, strlen(js)) < 0) {} close(mfd); }
	}
	snprintf(c->msg, sizeof c->msg, _("已隔離 %s → 隔離區 %s（原檔已移走，隔離副本可還原）"), c->obj, qrel);
	c->restorable = 1;
	rc = 0;
out:
	close(fd);
	close(pfd);
	return rc;
}

/* 把資料檔放回原路徑：原位置要沒有東西、上層資料夾要存在且沒有符號連結；內容雜湊要對。成功 0，失敗訊息寫進 err */
static int put_back(const char *abs, const char *datafile, const char *sha, mode_t mode, uid_t uid, gid_t gid, const char *caps, char *err, size_t en)
{
	char dir[INTR_PATH], name[256], h[65];
	if (split_abs(abs, dir, sizeof dir, name, sizeof name)) { snprintf(err, en, "%s", _("記錄裡的路徑不合法")); return -1; }
	if (hash_path_nofollow(datafile, h) || strcmp(h, sha)) { snprintf(err, en, "%s", _("備份資料的雜湊與記錄不同（被改過或損壞），拒絕還原")); return -1; }
	int d = walk_dir(dir);
	if (d < 0) { snprintf(err, en, _("原來的資料夾 %s 不存在或含符號連結，無法還原"), dir); return -1; }
	struct stat st;
	if (fstatat(d, name, &st, AT_SYMLINK_NOFOLLOW) == 0) { close(d); snprintf(err, en, _("%s 已經有東西了，不覆蓋（請先處理它再還原）"), abs); return -1; }
	char tmp[320];
	snprintf(tmp, sizeof tmp, ".pomelo-restore.%d.%s", (int)getpid(), name);
	tmp[255] = 0;
	int src = open(datafile, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (src < 0) { close(d); snprintf(err, en, "%s", _("讀不到備份資料")); return -1; }
	int dfd = -1;
	char h2[65];
	if (copy_to(src, d, tmp, 0600, h2, &dfd)) { close(src); close(d); snprintf(err, en, _("寫回失敗：%s"), strerror(errno)); return -1; }
	close(src);
	int ok = !strcmp(h2, sha) && chown_root_ok(dfd, uid, gid) == 0;
	if (ok && caps && *caps) caps_apply(dfd, caps);
	if (ok) ok = fchmod(dfd, mode) == 0 && fsync(dfd) == 0;
	close(dfd);
	if (!ok || linkat(d, tmp, d, name, 0)) {
		int e = errno;
		unlinkat(d, tmp, 0);
		close(d);
		snprintf(err, en, _("寫回失敗：%s"), ok ? strerror(e) : _("無法設定權限或擁有者"));
		return -1;
	}
	unlinkat(d, tmp, 0);
	close(d);
	return 0;
}

static int restore_quar(const char *rid, const char *rec, char *msg, size_t mn)
{
	char path[INTR_PATH], qrel[160], sha[80], mode[16], caps[200], p[INTR_PATH + 120], data[INTR_PATH + 160];
	kv_get(rec, "path", path, sizeof path); kv_get(rec, "qdir", qrel, sizeof qrel); kv_get(rec, "sha256", sha, sizeof sha);
	kv_get(rec, "mode", mode, sizeof mode); kv_get(rec, "caps", caps, sizeof caps);
	(void)rid;
	if (!abs_ok(path) || strchr(qrel, '/') || strstr(qrel, "..") || !qrel[0]) { snprintf(msg, mn, "%s", _("記錄不合法")); return -1; }
	snprintf(p, sizeof p, "%s", RSP_QUAR);
	rsp_p(data, sizeof data, RSP_QUAR);
	snprintf(p, sizeof p, "%s/%s/data", data, qrel);
	return put_back(path, p, sha, (mode_t)strtol(mode, NULL, 8), (uid_t)kv_geti(rec, "uid"), (gid_t)kv_geti(rec, "gid"), caps, msg, mn);
}

/* ---------------------------------------------------------------- setuid／capability */

static int act_perm(Cx *c)
{
	int pfd, fd;
	char name[256];
	struct stat st;
	if ((fd = file_prep(c, &pfd, name, sizeof name, &st)) < 0) return -1;
	int rc = -1;
	int suid = c->act == RA_UNSUID;
	char caps[200];
	caps_hex(fd, caps, sizeof caps);
	if (suid && !(st.st_mode & (S_ISUID | S_ISGID))) { refuse(c, _("%s 現在已經沒有 setuid／setgid 位元"), c->obj); goto out; }
	if (!suid && !caps[0]) { refuse(c, _("%s 現在已經沒有 capability"), c->obj); goto out; }
	mode_t nm = st.st_mode & 07777 & ~(mode_t)(S_ISUID | S_ISGID);
	char om[16], nms[16];
	mode_txt(st.st_mode, om, sizeof om);
	mode_txt(nm, nms, sizeof nms);
	int pk = pkg_owned(c->obj);
	if (PL(c)) {
		snprintf(PL(c)->title, sizeof PL(c)->title, suid ? _("拿掉 %s 的 setuid／setgid 位元") : _("移除 %s 的 capability"), intr_base(c->obj));
		if (suid) snprintf(PL(c)->what, sizeof PL(c)->what, _("檔案：%s（目前權限 %s，擁有者 uid %d）\n動作：權限改成 %s（只拿掉 setuid／setgid 位元，其他權限不變）；記錄原本的權限以便還原。%s"), c->obj, om, (int)st.st_uid, nms,
			pk == 1 ? _("\n注意：這是系統套件提供的檔案，拿掉位元後它可能無法正常運作；如果它是被竄改的，建議用套件管理員重新安裝。") : "");
		else snprintf(PL(c)->what, sizeof PL(c)->what, _("檔案：%s\n動作：移除檔案的 capability（%s）；記錄原值以便還原。%s"), c->obj, caps, pk == 1 ? _("\n注意：這是系統套件提供的檔案。") : "");
		snprintf(PL(c)->side, sizeof PL(c)->side, "%s", suid ? _("需要靠 setuid 才能運作的程式（例如 sudo、passwd、ping 舊版）會失敗；一般使用者將不能用它提權。只動這一個檔案。") : _("靠 capability 運作的程式（例如綁定低編號埠、抓封包）會失敗。只動這一個檔案。"));
		snprintf(PL(c)->undo, sizeof PL(c)->undo, "%s", _("在「處置紀錄」按「還原」：把記錄的原權限（或 capability）放回去；如果你之後又自己改過這個檔案的權限，就不覆蓋。"));
		PL(c)->restorable = 1;
		PL(c)->ok = 1;
		rc = 0;
		goto out;
	}
	if (suid) { if (fchmod(fd, nm)) { refuse(c, _("改權限失敗：%s"), strerror(errno)); goto out; } }
	else if (fremovexattr(fd, capattr())) { refuse(c, _("移除 capability 失敗：%s"), strerror(errno)); goto out; }
	kv_put(c->kv, sizeof c->kv, "path", c->obj);
	kv_puti(c->kv, sizeof c->kv, "dev", (long long)st.st_dev);
	kv_puti(c->kv, sizeof c->kv, "ino", (long long)st.st_ino);
	kv_put(c->kv, sizeof c->kv, "oldmode", om);
	kv_put(c->kv, sizeof c->kv, "newmode", suid ? nms : om);
	kv_put(c->kv, sizeof c->kv, "caps", suid ? "" : caps);
	kv_put(c->kv, sizeof c->kv, "kind", suid ? "suid" : "cap");
	snprintf(c->msg, sizeof c->msg, suid ? _("已拿掉 %s 的 setuid／setgid（%s → %s）") : _("已移除 %s 的 capability"), c->obj, om, nms);
	c->restorable = 1;
	rc = 0;
out:
	close(fd);
	close(pfd);
	return rc;
}
static int restore_perm(const char *rec, char *msg, size_t mn)
{
	char path[INTR_PATH], kind[8], om[16], nm[16], caps[200], err[300];
	kv_get(rec, "path", path, sizeof path); kv_get(rec, "kind", kind, sizeof kind); kv_get(rec, "oldmode", om, sizeof om); kv_get(rec, "newmode", nm, sizeof nm); kv_get(rec, "caps", caps, sizeof caps);
	int pfd, fd;
	char name[256];
	struct stat st;
	if (!abs_ok(path)) { snprintf(msg, mn, "%s", _("記錄不合法")); return -1; }
	if ((fd = open_target(path, &pfd, name, sizeof name, &st, err, sizeof err)) < 0) { snprintf(msg, mn, "%s", err); return -1; }
	int rc = -1;
	if ((long long)st.st_ino != kv_geti(rec, "ino") || (long long)st.st_dev != kv_geti(rec, "dev")) { snprintf(msg, mn, "%s", _("這個路徑現在是另一個檔案，不還原")); goto out; }
	if (!strcmp(kind, "suid")) {
		if ((st.st_mode & 07777) != (mode_t)strtol(nm, NULL, 8)) { snprintf(msg, mn, _("%s 的權限在處置之後被改過（現在是 %04o），不覆蓋"), path, (unsigned)(st.st_mode & 07777)); goto out; }
		if (fchmod(fd, (mode_t)strtol(om, NULL, 8))) { snprintf(msg, mn, _("還原權限失敗：%s"), strerror(errno)); goto out; }
	} else {
		char cur[200];
		caps_hex(fd, cur, sizeof cur);
		if (cur[0]) { snprintf(msg, mn, _("%s 現在又有 capability 了，不覆蓋"), path); goto out; }
		if (caps_apply(fd, caps)) { snprintf(msg, mn, _("還原 capability 失敗：%s"), strerror(errno)); goto out; }
	}
	rc = 0;
out:
	close(fd);
	close(pfd);
	return rc;
}

/* ---------------------------------------------------------------- 停用自動啟動項目 */

enum { DK_FILE, DK_UNIT, DK_LINES };
static int disable_kind(const char *p)
{
	size_t l = strlen(p);
	static const char *const ux[] = { ".service", ".timer", ".socket", ".path" };
	for (size_t i = 0; i < LEN(ux); i++) if (l > strlen(ux[i]) && !strcmp(p + l - strlen(ux[i]), ux[i]) && strstr(p, "systemd")) return DK_UNIT;
	if (!strcmp(p, "/etc/crontab") || !strcmp(p, "/etc/anacrontab") || !strcmp(p, "/etc/rc.local") || !strncmp(p, "/var/spool/cron/", 16)) return DK_LINES;
	const char *b = intr_base(p);
	if (!strcmp(b, ".bashrc") || !strcmp(b, ".profile") || !strcmp(b, ".bash_profile") || !strcmp(b, ".zshrc") || !strcmp(b, ".bash_login")) return DK_LINES;
	return DK_FILE;
}
static int unit_name_ok(const char *n)
{
	if (!n[0] || strlen(n) > 100 || n[0] == '-') return 0;
	for (; *n; n++) if (!isalnum((unsigned char)*n) && !strchr("@._:-\\", *n)) return 0;
	return 1;
}
static int sysctl_unit(const char *cmd, const char *unit, char *out, size_t on)
{
	const char *av[] = { "systemctl", cmd, unit, NULL };
	return rsp_run(av, out, on, 30000);
}

/* 證據裡的「可疑行」（第一行是路徑，之後是內容） */
static int evidence_lines(const IFind *f, char (*out)[260], int max)
{
	int n = 0, first = 1;
	char *ev = strdup(f->evidence);
	for (char *l = ev; ev && *l && n < max; ) {
		char *nl = strchr(l, '\n');
		if (nl) *nl = 0;
		if (first) first = 0;
		else { char t[260]; snprintf(t, sizeof t, "%s", l); intr_trim(t); if (t[0] && strncmp(t, "/", 1)) snprintf(out[n++], 260, "%s", t); }
		if (!nl) break;
		l = nl + 1;
	}
	free(ev);
	return n;
}

static int act_disable(Cx *c)
{
	int pfd, fd;
	char name[256];
	struct stat st;
	if ((fd = file_prep(c, &pfd, name, sizeof name, &st)) < 0) return -1;
	int rc = -1, kind = disable_kind(c->obj);
	char hex[65];
	long long size = 0;
	if (st.st_size > (8 << 20)) { refuse(c, "%s", _("檔案超過 8 MB，不像是自動啟動設定，不處理")); goto out; }
	if (kind != DK_LINES && pkg_owned(c->obj) == 1) { refuse(c, _("%s 是系統套件提供的檔案，不直接移走。%s"), c->obj, pkg_hint()); goto out; }
	if (hash_fd(fd, hex, &size)) { refuse(c, "%s", _("讀不到檔案內容（預覽時可能沒有權限）")); goto out; }
	char mt[24];
	mode_txt(st.st_mode, mt, sizeof mt);
	char unit[110] = "";
	char lines[16][260];
	int nl = 0;
	if (kind == DK_UNIT) {
		snprintf(unit, sizeof unit, "%s", name);
		if (!unit_name_ok(unit)) { refuse(c, "%s", _("單元名稱含有不允許的字元")); goto out; }
	} else if (kind == DK_LINES) {
		nl = evidence_lines(c->f, lines, 16);
		if (!nl) { refuse(c, "%s", _("這筆證據沒有指出具體的可疑行，不處理（避免整個檔案被停用）；請打開檔案自己處理")); goto out; }
	}
	if (PL(c)) {
		snprintf(PL(c)->bind, sizeof PL(c)->bind, "%.16s", hex);
		snprintf(PL(c)->title, sizeof PL(c)->title, _("停用自動啟動項目 %s"), intr_base(c->obj));
		if (kind == DK_UNIT) snprintf(PL(c)->what, sizeof PL(c)->what, _("systemd 單元：%s\n動作：systemctl disable --now %s（記錄原本是否啟用／執行中）；把單元檔移到備份區 %s/records/<代碼>/（不刪除）；執行 daemon-reload。"), c->obj, unit, RSP_STATE);
		else if (kind == DK_LINES) {
			char ls[1200] = "";
			for (int i = 0; i < nl; i++) { size_t l = strlen(ls); snprintf(ls + l, sizeof ls - l, "  %.200s\n", lines[i]); }
			snprintf(PL(c)->what, sizeof PL(c)->what, _("檔案：%s\n動作：先備份整個檔案，再把下列證據指出的行加上「#pomelo-disabled# 」註解（只動完全相同的行，其他行不變）：\n%s"), c->obj, ls);
		} else snprintf(PL(c)->what, sizeof PL(c)->what, _("檔案：%s（%lld 位元組，權限 %s）\n動作：複製到備份區並驗證雜湊相同，再把原檔從原位置移走（不刪除，可還原）。"), c->obj, size, mt);
		snprintf(PL(c)->side, sizeof PL(c)->side, "%s", _("這個項目原本要做的事（開機啟動、排程、登入時執行）以後不會再做；如果它是你需要的，功能會失效。已經在執行中的行程不會被終止（請另外決定）。"));
		snprintf(PL(c)->undo, sizeof PL(c)->undo, "%s", _("在「處置紀錄」按「還原」：檔案放回原位置（原樣的權限與擁有者），systemd 單元會恢復原本的啟用與執行狀態。"));
		PL(c)->restorable = 1;
		PL(c)->ok = 1;
		rc = 0;
		goto out;
	}
	if (c->bind && *c->bind && strncmp(c->bind, hex, strlen(c->bind) > 16 ? 16 : strlen(c->bind))) { refuse(c, "%s", _("檔案內容與你確認時看到的不同（可能被改過），拒絕")); goto out; }
	if (state_init()) { refuse(c, "%s", _("無法建立狀態資料夾")); goto out; }
	char rd[INTR_PATH + 90], data[INTR_PATH + 100];
	rec_path(c->rid, rd, sizeof rd, NULL);
	if (mkdir(rd, 0755) && errno != EEXIST) { refuse(c, _("無法建立備份資料夾：%s"), strerror(errno)); goto out; }
	snprintf(data, sizeof data, "%s/orig", rd);
	char h2[65];
	if (copy_to(fd, -1, data, 0600, h2, NULL) || strcmp(h2, hex)) { unlink(data); refuse(c, "%s", _("備份失敗或雜湊不符（原檔沒有動）")); goto out; }
	kv_put(c->kv, sizeof c->kv, "path", c->obj);
	kv_put(c->kv, sizeof c->kv, "sha256", hex);
	kv_put(c->kv, sizeof c->kv, "mode", mt);
	kv_puti(c->kv, sizeof c->kv, "uid", st.st_uid);
	kv_puti(c->kv, sizeof c->kv, "gid", st.st_gid);
	kv_put(c->kv, sizeof c->kv, "caps", "");
	if (kind == DK_LINES) {
		/* 讀整個檔，註解證據指出的行；用同資料夾暫存檔＋rename，權限與擁有者照舊 */
		char *t = malloc((size_t)size + 1);
		if (!t) { refuse(c, "%s", _("記憶體不足")); goto out; }
		lseek(fd, 0, SEEK_SET);
		ssize_t got = 0, r;
		while (got < size && (r = read(fd, t + got, (size_t)(size - got))) > 0) got += r;
		t[got] = 0;
		char *nt = malloc((size_t)size + 16 * 40 + 64);
		if (!nt) { free(t); refuse(c, "%s", _("記憶體不足")); goto out; }
		size_t o = 0;
		int hits = 0;
		char done[16] = { 0 };
		char hitl[1000] = "";
		for (char *l = t; *l; ) {
			char *e = strchr(l, '\n');
			size_t ll = e ? (size_t)(e - l) : strlen(l);
			char one[1024];
			snprintf(one, sizeof one, "%.*s", (int)(ll < sizeof one - 1 ? ll : sizeof one - 1), l);
			intr_trim(one);
			int hit = -1;
			for (int i = 0; i < nl; i++) if (!done[i] && one[0] && (strlen(one) <= 170 ? !strcmp(one, lines[i]) : (strlen(lines[i]) >= 160 && !strncmp(one, lines[i], strlen(lines[i]))))) { hit = i; break; }
			if (hit >= 0 && one[0] != '#') {
				done[hit] = 1;
				hits++;
				o += (size_t)sprintf(nt + o, "#pomelo-disabled# ");
				if (strlen(hitl) + ll + 4 < sizeof hitl) { snprintf(hitl + strlen(hitl), sizeof hitl - strlen(hitl), "%.*s\n", (int)(ll < 300 ? ll : 300), l); }
			}
			memcpy(nt + o, l, ll);
			o += ll;
			if (e) nt[o++] = '\n';
			l = e ? e + 1 : l + ll;
		}
		nt[o] = 0;
		free(t);
		if (!hits) { free(nt); unlink(data); refuse(c, "%s", _("檔案裡找不到證據指出的那幾行（內容已不同），沒有改任何東西")); goto out; }
		char tmp[300];
		snprintf(tmp, sizeof tmp, ".pomelo-tmp.%d", (int)getpid());
		int nfd = openat(pfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		int ok = nfd >= 0 && write(nfd, nt, o) == (ssize_t)o && chown_root_ok(nfd, st.st_uid, st.st_gid) == 0 && fchmod(nfd, st.st_mode & 07777) == 0 && fsync(nfd) == 0;
		if (nfd >= 0) close(nfd);
		struct stat s2;
		if (ok && (fstatat(pfd, name, &s2, AT_SYMLINK_NOFOLLOW) || s2.st_ino != st.st_ino)) ok = 0;
		if (!ok || renameat(pfd, tmp, pfd, name)) { unlinkat(pfd, tmp, 0); free(nt); unlink(data); refuse(c, "%s", _("改寫檔案失敗，原檔沒有動")); goto out; }
		char nh[65];
		ISha sc; unsigned char ob[32];
		intr_sha_init(&sc); intr_sha_add(&sc, nt, o); intr_sha_end(&sc, ob); intr_hex(ob, 32, nh);
		free(nt);
		kv_put(c->kv, sizeof c->kv, "newsha", nh);
		kv_put(c->kv, sizeof c->kv, "kind", "lines");
		snprintf(c->msg, sizeof c->msg, _("已停用 %s 裡的 %d 行（加上 #pomelo-disabled# 註解；完整備份已存）"), c->obj, hits);
		c->restorable = 1;
		rc = 0;
		goto out;
	}
	if (kind == DK_UNIT) {
		char o1[200] = "", st1[24] = "", st2[24] = "";
		sysctl_unit("is-enabled", unit, o1, sizeof o1);
		snprintf(st1, sizeof st1, "%.20s", o1);
		cut_at(st1, "\n");
		o1[0] = 0;
		sysctl_unit("is-active", unit, o1, sizeof o1);
		snprintf(st2, sizeof st2, "%.20s", o1);
		cut_at(st2, "\n");
		kv_put(c->kv, sizeof c->kv, "kind", "unit");
		kv_put(c->kv, sizeof c->kv, "unit", unit);
		kv_put(c->kv, sizeof c->kv, "was_enabled", st1);
		kv_put(c->kv, sizeof c->kv, "was_active", st2);
		const char *av[] = { "systemctl", "disable", "--now", unit, NULL };
		char out[300];
		rsp_run(av, out, sizeof out, 60000);   /* 失敗（例如單元沒有載入）不阻止移走單元檔 */
	} else kv_put(c->kv, sizeof c->kv, "kind", "file");
	struct stat s2;
	if (fstatat(pfd, name, &s2, AT_SYMLINK_NOFOLLOW) || s2.st_ino != st.st_ino || s2.st_dev != st.st_dev) { unlink(data); refuse(c, "%s", _("原檔的檔名在處理中被換成別的檔案，沒有移走")); goto out; }
	if (unlinkat(pfd, name, 0)) { unlink(data); refuse(c, _("無法移走原檔：%s"), strerror(errno)); goto out; }
	if (kind == DK_UNIT) { const char *av[] = { "systemctl", "daemon-reload", NULL }; rsp_run(av, NULL, 0, 60000); }
	snprintf(c->msg, sizeof c->msg, _("已停用 %s（原檔已移到備份區，可還原）"), c->obj);
	c->restorable = 1;
	rc = 0;
out:
	close(fd);
	close(pfd);
	return rc;
}
static int restore_disable(const char *rid, const char *rec, char *msg, size_t mn)
{
	char path[INTR_PATH], sha[80], mode[16], kind[12], data[INTR_PATH + 100], rd[INTR_PATH + 90], err[300];
	kv_get(rec, "path", path, sizeof path); kv_get(rec, "sha256", sha, sizeof sha); kv_get(rec, "mode", mode, sizeof mode); kv_get(rec, "kind", kind, sizeof kind);
	rec_path(rid, rd, sizeof rd, NULL);
	snprintf(data, sizeof data, "%s/orig", rd);
	if (!abs_ok(path)) { snprintf(msg, mn, "%s", _("記錄不合法")); return -1; }
	if (!strcmp(kind, "lines")) {
		int pfd, fd;
		char name[256];
		struct stat st;
		if ((fd = open_target(path, &pfd, name, sizeof name, &st, err, sizeof err)) < 0) { snprintf(msg, mn, "%s", err); return -1; }
		char cur[65], newsha[80];
		kv_get(rec, "newsha", newsha, sizeof newsha);
		int rc = -1;
		if (hash_fd(fd, cur, NULL) || strcmp(cur, newsha)) { snprintf(msg, mn, _("%s 在處置之後又被改過，不用備份覆蓋（備份在 %s）；請手動把「#pomelo-disabled# 」拿掉"), path, data); goto o2; }
		char hh[65];
		if (hash_path_nofollow(data, hh) || strcmp(hh, sha)) { snprintf(msg, mn, "%s", _("備份雜湊不符，拒絕還原")); goto o2; }
		char tmp[300];
		snprintf(tmp, sizeof tmp, ".pomelo-tmp.%d", (int)getpid());
		int src = open(data, O_RDONLY | O_NOFOLLOW | O_CLOEXEC), nfd = -1;
		char h2[65];
		int ok = src >= 0 && copy_to(src, pfd, tmp, 0600, h2, &nfd) == 0 && !strcmp(h2, sha) && chown_root_ok(nfd, st.st_uid, st.st_gid) == 0 && fchmod(nfd, st.st_mode & 07777) == 0;
		if (src >= 0) close(src);
		if (nfd >= 0) close(nfd);
		if (!ok || renameat(pfd, tmp, pfd, name)) { unlinkat(pfd, tmp, 0); snprintf(msg, mn, "%s", _("還原失敗，沒有改任何東西")); goto o2; }
		rc = 0;
o2:
		close(fd); close(pfd);
		return rc;
	}
	int r = put_back(path, data, sha, (mode_t)strtol(mode, NULL, 8), (uid_t)kv_geti(rec, "uid"), (gid_t)kv_geti(rec, "gid"), "", msg, mn);
	if (r) return r;
	if (!strcmp(kind, "unit")) {
		char unit[110], we[24], wa[24];
		kv_get(rec, "unit", unit, sizeof unit); kv_get(rec, "was_enabled", we, sizeof we); kv_get(rec, "was_active", wa, sizeof wa);
		const char *dr[] = { "systemctl", "daemon-reload", NULL };
		rsp_run(dr, NULL, 0, 60000);
		if (unit_name_ok(unit) && !strcmp(we, "enabled")) sysctl_unit("enable", unit, NULL, 0);
		if (unit_name_ok(unit) && !strcmp(wa, "active")) sysctl_unit("start", unit, NULL, 0);
	}
	return 0;
}

/* ---------------------------------------------------------------- 鎖定帳號 */

static int passwd_entry(const char *user, int *uid, char *shell, size_t sn)
{
	char p[INTR_PATH];
	char *t = dr_slurp(rsp_p(p, sizeof p, "/etc/passwd"), NULL);
	int found = 0;
	if (!t) return 0;
	size_t ul = strlen(user);
	for (char *l = t; *l; ) {
		char *nl = strchr(l, '\n');
		if (nl) *nl = 0;
		if (!strncmp(l, user, ul) && l[ul] == ':') {
			char *f[7] = { 0 };
			int k = 0;
			for (char *s = l; k < 7; ) { f[k++] = s; char *c = strchr(s, ':'); if (!c) break; *c = 0; s = c + 1; }
			if (k >= 7) { *uid = atoi(f[2]); snprintf(shell, sn, "%s", f[6]); found = 1; }
		}
		if (!nl) break;
		l = nl + 1;
	}
	free(t);
	return found;
}
/* /etc/shadow 的密碼欄第一個字元；找不到回傳 0 */
static int shadow_state(const char *user, char *first)
{
	char p[INTR_PATH];
	char *t = dr_slurp(rsp_p(p, sizeof p, "/etc/shadow"), NULL);
	int found = 0;
	if (!t) return 0;
	size_t ul = strlen(user);
	for (char *l = t; *l; ) {
		char *nl = strchr(l, '\n');
		if (nl) *nl = 0;
		if (!strncmp(l, user, ul) && l[ul] == ':') { *first = l[ul + 1]; found = 1; }
		if (!nl) break;
		l = nl + 1;
	}
	free(t);
	return found;
}
static int act_lock(Cx *c)
{
	int uid = -1;
	char shell[100];
	const char *u = c->obj;
	if (!intr_valid_user(u)) { refuse(c, "%s", _("帳號名稱不合法")); return -1; }
	if (!strcmp(u, "root")) { refuse(c, "%s", _("不鎖定 root（鎖了會讓你失去管理員）；請改用其他方式處理")); return -1; }
	if (!passwd_entry(u, &uid, shell, sizeof shell)) { refuse(c, _("系統裡沒有帳號 %s"), u); return -1; }
	const char *me = actor();
	if (strcmp(me, "root") && uid == atoi(me)) { refuse(c, "%s", _("這是你目前使用的帳號，鎖定會讓你登不進去，拒絕")); return -1; }
	char first = 0;
	int have = shadow_state(u, &first);
	if (c->exec && !have) { refuse(c, "%s", _("看不到這個帳號的密碼狀態（/etc/shadow），拒絕")); return -1; }
	if (have && (first == '!' || first == '*')) { refuse(c, _("帳號 %s 的密碼已經是鎖定（或沒有密碼）的狀態，鎖定不會有任何效果。如果擔心金鑰登入，請移除它的可疑 SSH 金鑰"), u); return -1; }
	if (PL(c)) {
		snprintf(PL(c)->title, sizeof PL(c)->title, _("鎖定帳號 %s"), u);
		snprintf(PL(c)->what, sizeof PL(c)->what, _("帳號：%s（uid %d，shell %s）\n動作：usermod -L（等同 passwd -l，在密碼雜湊前加上 !）；記錄原本的狀態。不刪除帳號、不改家目錄、不終止它正在執行的行程。"), u, uid, shell);
		snprintf(PL(c)->side, sizeof PL(c)->side, "%s", _("這個帳號不能再用密碼登入（本機、SSH、sudo、su 都不行）。注意：鎖定密碼不會擋住 SSH 金鑰登入（依 sshd 設定而定），也不會中斷已經登入的工作階段；請另外檢查它的 authorized_keys。"));
		snprintf(PL(c)->undo, sizeof PL(c)->undo, "%s", _("在「處置紀錄」按「還原」：usermod -U 解除鎖定（只有現在仍是我們鎖的狀態才解除）。"));
		PL(c)->restorable = 1;
		PL(c)->ok = 1;
		return 0;
	}
	const char *av[] = { "usermod", "-L", "--", u, NULL };
	char out[300];
	int r = rsp_run(av, out, sizeof out, 30000);
	char f2 = 0;
	if (r || !shadow_state(u, &f2) || f2 != '!') { refuse(c, _("鎖定沒有成功（usermod 結束碼 %d）：%.150s"), r, out); return -1; }
	kv_put(c->kv, sizeof c->kv, "user", u);
	kv_put(c->kv, sizeof c->kv, "was", "unlocked");
	snprintf(c->msg, sizeof c->msg, _("已鎖定帳號 %s"), u);
	c->restorable = 1;
	return 0;
}
static int restore_lock(const char *rec, char *msg, size_t mn)
{
	char u[64], f = 0;
	kv_get(rec, "user", u, sizeof u);
	if (!intr_valid_user(u)) { snprintf(msg, mn, "%s", _("記錄不合法")); return -1; }
	if (!shadow_state(u, &f) || f != '!') { snprintf(msg, mn, _("帳號 %s 現在不是鎖定狀態（或已不存在），不處理"), u); return -1; }
	const char *av[] = { "usermod", "-U", "--", u, NULL };
	char out[300];
	int r = rsp_run(av, out, sizeof out, 30000);
	if (r) { snprintf(msg, mn, _("解除鎖定失敗（結束碼 %d）：%.150s"), r, out); return -1; }
	return 0;
}

/* ---------------------------------------------------------------- 移除可疑 authorized_keys 行 */

static void b64_fp(const char *b64, char *out, size_t n)
{
	static const signed char T[256] = { ['A'] = 0, 0 };
	(void)T;
	unsigned char bin[2048];
	size_t bl = 0;
	int acc = 0, bits = 0;
	out[0] = 0;
	for (const char *s = b64; *s && *s != '='; s++) {
		int v;
		if (*s >= 'A' && *s <= 'Z') v = *s - 'A'; else if (*s >= 'a' && *s <= 'z') v = *s - 'a' + 26; else if (*s >= '0' && *s <= '9') v = *s - '0' + 52;
		else if (*s == '+') v = 62; else if (*s == '/') v = 63; else return;
		acc = (acc << 6) | v;
		bits += 6;
		if (bits >= 8) { bits -= 8; if (bl >= sizeof bin) return; bin[bl++] = (unsigned char)((acc >> bits) & 0xff); }
	}
	if (!bl) return;
	ISha c;
	unsigned char h[32];
	intr_sha_init(&c); intr_sha_add(&c, bin, bl); intr_sha_end(&c, h);
	static const char b[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	char enc[64];
	int o = 0;
	for (int i = 0; i < 32; i += 3) {
		unsigned v = (unsigned)h[i] << 16 | (i + 1 < 32 ? (unsigned)h[i + 1] << 8 : 0) | (i + 2 < 32 ? h[i + 2] : 0u);
		enc[o++] = b[v >> 18 & 63]; enc[o++] = b[v >> 12 & 63];
		if (i + 1 < 32) enc[o++] = b[v >> 6 & 63];
		if (i + 2 < 32) enc[o++] = b[v & 63];
	}
	enc[o] = 0;
	snprintf(out, n, "SHA256:%s", enc);
}
/* 一行 authorized_keys 的指紋（選項在引號外的空白前結束） */
static void line_fp(const char *line, char *fp, size_t n)
{
	const char *p = line;
	int inq = 0;
	const char *q = p;
	while (*q) { if (*q == '"') inq = !inq; if ((*q == ' ' || *q == '\t') && !inq) break; q++; }
	char first[64];
	snprintf(first, sizeof first, "%.*s", (int)(q - p < 63 ? q - p : 63), p);
	int has_type = !strncmp(first, "ssh-", 4) || !strncmp(first, "ecdsa-", 6) || !strncmp(first, "sk-", 3);
	if (!has_type) { p = q; while (*p == ' ' || *p == '\t') p++; }
	char type[48] = "", b64[2048] = "";
	sscanf(p, "%47s %2047s", type, b64);
	b64_fp(b64, fp, n);
}
static int user_home(const char *user, char *home, size_t n)
{
	char p[INTR_PATH];
	char *t = dr_slurp(rsp_p(p, sizeof p, "/etc/passwd"), NULL);
	int found = 0;
	size_t ul = strlen(user);
	for (char *l = t; t && *l; ) {
		char *nl = strchr(l, '\n');
		if (nl) *nl = 0;
		if (!strncmp(l, user, ul) && l[ul] == ':') {
			char *f[7] = { 0 };
			int k = 0;
			for (char *s = l; k < 7; ) { f[k++] = s; char *c = strchr(s, ':'); if (!c) break; *c = 0; s = c + 1; }
			if (k >= 6 && f[5][0] == '/' && abs_ok(f[5])) { snprintf(home, n, "%s", f[5]); found = 1; }
		}
		if (!nl) break;
		l = nl + 1;
	}
	free(t);
	return found;
}
static int act_remkey(Cx *c)
{
	char user[64], fp[100];
	const char *bar = strchr(c->obj, '|');
	if (!bar || bar - c->obj > 40) { refuse(c, "%s", _("金鑰識別不合法")); return -1; }
	snprintf(user, sizeof user, "%.*s", (int)(bar - c->obj), c->obj);
	snprintf(fp, sizeof fp, "%s", bar + 1);
	if (!intr_valid_user(user) || strncmp(fp, "SHA256:", 7) || strlen(fp) > 60) { refuse(c, "%s", _("金鑰識別不合法")); return -1; }
	char home[INTR_PATH];
	if (!user_home(user, home, sizeof home)) { refuse(c, _("找不到帳號 %s 的家目錄"), user); return -1; }
	static const char *const names[] = { "/.ssh/authorized_keys", "/.ssh/authorized_keys2" };
	int hits = 0, which = -1;
	char path[INTR_PATH + 40];
	char hitline[1200] = "";
	for (size_t i = 0; i < LEN(names); i++) {
		snprintf(path, sizeof path, "%s%s", home, names[i]);
		int pfd, fd;
		char name[256], err[300];
		struct stat st;
		if ((fd = open_target(path, &pfd, name, sizeof name, &st, err, sizeof err)) < 0) continue;
		if (st.st_size > (1 << 20)) { close(fd); close(pfd); continue; }
		char *t = malloc((size_t)st.st_size + 1);
		ssize_t got = 0, r;
		while (t && got < st.st_size && (r = read(fd, t + got, (size_t)(st.st_size - got))) > 0) got += r;
		if (t) t[got] = 0;
		for (char *l = t; t && *l; ) {
			char *nl = strchr(l, '\n');
			if (nl) *nl = 0;
			char ln[4096];
			snprintf(ln, sizeof ln, "%s", l);
			intr_trim(ln);
			if (ln[0] && ln[0] != '#') {
				char f2[100];
				line_fp(ln, f2, sizeof f2);
				if (!strcmp(f2, fp)) { hits++; which = (int)i; if (!hitline[0]) snprintf(hitline, sizeof hitline, "%.1000s", ln); }
			}
			if (!nl) break;
			l = nl + 1;
		}
		free(t);
		close(fd);
		close(pfd);
	}
	if (hits == 0) { refuse(c, _("在 %s 的 authorized_keys 找不到這把金鑰（%s），可能已被移除"), user, fp); return -1; }
	if (hits > 1) { refuse(c, _("authorized_keys 裡有 %d 行指紋相同的金鑰，不做模糊處理，請手動處理"), hits); return -1; }
	snprintf(path, sizeof path, "%s%s", home, names[which]);
	int pfd, fd;
	char name[256], err[300];
	struct stat st;
	if ((fd = open_target(path, &pfd, name, sizeof name, &st, err, sizeof err)) < 0) { refuse(c, "%s", err); return -1; }
	int rc = -1;
	char shown[400];
	snprintf(shown, sizeof shown, "%.60s…%.160s", hitline, strlen(hitline) > 60 ? hitline + (strlen(hitline) > 220 ? strlen(hitline) - 160 : 60) : "");
	if (strlen(hitline) <= 220) snprintf(shown, sizeof shown, "%s", hitline);
	if (PL(c)) {
		snprintf(PL(c)->title, sizeof PL(c)->title, _("移除 %s 的可疑 SSH 金鑰"), user);
		snprintf(PL(c)->what, sizeof PL(c)->what, _("檔案：%s\n金鑰指紋：%s\n那一行：%s\n動作：備份整個 authorized_keys，再改寫成不含這一行的版本（其餘各行原封不動；檔案權限與擁有者不變）。"), path, fp, shown);
		snprintf(PL(c)->side, sizeof PL(c)->side, "%s", _("持有這把私鑰的人（可能是你自己的另一台電腦）將不能再用金鑰登入這個帳號。已經登入的工作階段不會被中斷。只動這一行。"));
		snprintf(PL(c)->undo, sizeof PL(c)->undo, "%s", _("在「處置紀錄」按「還原」：把這一行放回去（檔案之後被你改過也只補回這一行，不覆蓋你的修改）。"));
		PL(c)->restorable = 1;
		PL(c)->ok = 1;
		rc = 0;
		goto out;
	}
	if (st.st_uid != 0 && !rsp_test_mode() && (int)st.st_uid != (int)0) {
		struct passwd *pw = getpwnam(user);
		if (!pw || pw->pw_uid != st.st_uid) { refuse(c, "%s", _("authorized_keys 的擁有者不是這個帳號也不是 root，不處理")); goto out; }
	}
	if (state_init()) { refuse(c, "%s", _("無法建立狀態資料夾")); goto out; }
	char hex[65];
	long long size = 0;
	if (hash_fd(fd, hex, &size)) { refuse(c, "%s", _("讀不到檔案")); goto out; }
	char *t = malloc((size_t)size + 1), *nt = malloc((size_t)size + 1);
	ssize_t got = 0, r;
	lseek(fd, 0, SEEK_SET);
	while (t && got < size && (r = read(fd, t + got, (size_t)(size - got))) > 0) got += r;
	if (!t || !nt) { free(t); free(nt); refuse(c, "%s", _("記憶體不足")); goto out; }
	t[got] = 0;
	size_t o = 0;
	int removed = 0;
	char removed_line[4096] = "";
	for (char *l = t; *l; ) {
		char *e = strchr(l, '\n');
		size_t ll = e ? (size_t)(e - l) : strlen(l);
		char ln[4096], f2[100] = "";
		snprintf(ln, sizeof ln, "%.*s", (int)(ll < sizeof ln - 1 ? ll : sizeof ln - 1), l);
		intr_trim(ln);
		if (ln[0] && ln[0] != '#') line_fp(ln, f2, sizeof f2);
		if (f2[0] && !strcmp(f2, fp) && !removed) { removed++; snprintf(removed_line, sizeof removed_line, "%s", ln); }
		else { memcpy(nt + o, l, ll); o += ll; if (e) nt[o++] = '\n'; }
		l = e ? e + 1 : l + ll;
	}
	nt[o] = 0;
	free(t);
	if (!removed) { free(nt); refuse(c, "%s", _("找不到那一行，沒有改任何東西")); goto out; }
	char rd[INTR_PATH + 90], data[INTR_PATH + 100];
	rec_path(c->rid, rd, sizeof rd, NULL);
	if (mkdir(rd, 0755) && errno != EEXIST) { free(nt); refuse(c, _("無法建立備份資料夾：%s"), strerror(errno)); goto out; }
	snprintf(data, sizeof data, "%s/orig", rd);
	char h2[65];
	if (copy_to(fd, -1, data, 0600, h2, NULL) || strcmp(h2, hex)) { free(nt); unlink(data); refuse(c, "%s", _("備份失敗（原檔沒有動）")); goto out; }
	char tmp[300];
	snprintf(tmp, sizeof tmp, ".pomelo-tmp.%d", (int)getpid());
	int nfd = openat(pfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	int ok = nfd >= 0 && write(nfd, nt, o) == (ssize_t)o && chown_root_ok(nfd, st.st_uid, st.st_gid) == 0 && fchmod(nfd, st.st_mode & 07777) == 0 && fsync(nfd) == 0;
	if (nfd >= 0) close(nfd);
	struct stat s2;
	if (ok && (fstatat(pfd, name, &s2, AT_SYMLINK_NOFOLLOW) || s2.st_ino != st.st_ino)) ok = 0;
	if (!ok || renameat(pfd, tmp, pfd, name)) { unlinkat(pfd, tmp, 0); free(nt); unlink(data); refuse(c, "%s", _("改寫失敗，原檔沒有動")); goto out; }
	ISha sc; unsigned char ob[32]; char nh[65];
	intr_sha_init(&sc); intr_sha_add(&sc, nt, o); intr_sha_end(&sc, ob); intr_hex(ob, 32, nh);
	free(nt);
	kv_put(c->kv, sizeof c->kv, "path", path);
	kv_put(c->kv, sizeof c->kv, "user", user);
	kv_put(c->kv, sizeof c->kv, "fp", fp);
	kv_put(c->kv, sizeof c->kv, "sha256", hex);
	kv_put(c->kv, sizeof c->kv, "newsha", nh);
	kv_put(c->kv, sizeof c->kv, "line", removed_line);
	snprintf(c->msg, sizeof c->msg, _("已從 %s 移除金鑰 %s（原檔已備份）"), path, fp);
	c->restorable = 1;
	rc = 0;
out:
	close(fd);
	close(pfd);
	return rc;
}
static int restore_key(const char *rid, const char *rec, char *msg, size_t mn)
{
	char path[INTR_PATH], line[4096], sha[80], newsha[80], err[300], data[INTR_PATH + 100], rd[INTR_PATH + 90];
	kv_get(rec, "path", path, sizeof path); kv_get(rec, "line", line, sizeof line); kv_get(rec, "sha256", sha, sizeof sha); kv_get(rec, "newsha", newsha, sizeof newsha);
	rec_path(rid, rd, sizeof rd, NULL);
	snprintf(data, sizeof data, "%s/orig", rd);
	if (!abs_ok(path) || !line[0]) { snprintf(msg, mn, "%s", _("記錄不合法")); return -1; }
	int pfd, fd;
	char name[256];
	struct stat st;
	if ((fd = open_target(path, &pfd, name, sizeof name, &st, err, sizeof err)) < 0) { snprintf(msg, mn, "%s", err); return -1; }
	int rc = -1;
	char cur[65], hh[65];
	if (hash_fd(fd, cur, NULL)) { snprintf(msg, mn, "%s", _("讀不到檔案")); goto out; }
	if (hash_path_nofollow(data, hh) || strcmp(hh, sha)) { snprintf(msg, mn, "%s", _("備份雜湊不符，拒絕還原")); goto out; }
	char *t = malloc((size_t)st.st_size + strlen(line) + 8);
	ssize_t got = 0, r;
	lseek(fd, 0, SEEK_SET);
	while (t && got < st.st_size && (r = read(fd, t + got, (size_t)(st.st_size - got))) > 0) got += r;
	if (!t) { snprintf(msg, mn, "%s", _("記憶體不足")); goto out; }
	t[got] = 0;
	if (!strcmp(cur, sha)) { free(t); snprintf(msg, mn, "%s", _("檔案已經是處置前的內容，不需要還原")); goto out; }
	/* 檔案在處置之後被改過也只補回那一行；已經有同一行就不重複 */
	int has = 0;
	for (char *l = t; *l; ) {
		char *nl = strchr(l, '\n');
		size_t ll = nl ? (size_t)(nl - l) : strlen(l);
		char ln[4096];
		snprintf(ln, sizeof ln, "%.*s", (int)(ll < sizeof ln - 1 ? ll : sizeof ln - 1), l);
		intr_trim(ln);
		if (!strcmp(ln, line)) has = 1;
		l = nl ? nl + 1 : l + ll;
	}
	if (has) { free(t); snprintf(msg, mn, "%s", _("那一行已經在檔案裡了，不需要還原")); goto out; }
	size_t o = (size_t)got;
	if (o && t[o - 1] != '\n') t[o++] = '\n';
	o += (size_t)sprintf(t + o, "%s\n", line);
	char tmp[300];
	snprintf(tmp, sizeof tmp, ".pomelo-tmp.%d", (int)getpid());
	int nfd = openat(pfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	int ok = nfd >= 0 && write(nfd, t, o) == (ssize_t)o && chown_root_ok(nfd, st.st_uid, st.st_gid) == 0 && fchmod(nfd, st.st_mode & 07777) == 0 && fsync(nfd) == 0;
	if (nfd >= 0) close(nfd);
	free(t);
	if (!ok || renameat(pfd, tmp, pfd, name)) { unlinkat(pfd, tmp, 0); snprintf(msg, mn, "%s", _("還原失敗，沒有改任何東西")); goto out; }
	rc = 0;
out:
	close(fd);
	close(pfd);
	return rc;
}

/* ---------------------------------------------------------------- 暫時封鎖來源 IP */

int rsp_ip_private(const char *ip)
{
	unsigned a, b, c2, d;
	if (!strncmp(ip, "::ffff:", 7)) ip += 7;
	if (strchr(ip, ':')) {
		char l[64];
		snprintf(l, sizeof l, "%s", ip);
		for (char *p = l; *p; p++) *p = (char)tolower((unsigned char)*p);
		return !strcmp(l, "::") || !strcmp(l, "::1") || !strncmp(l, "fe8", 3) || !strncmp(l, "fe9", 3) || !strncmp(l, "fea", 3) || !strncmp(l, "feb", 3) || !strncmp(l, "fc", 2) || !strncmp(l, "fd", 2) || !strncmp(l, "ff", 2) || !strncmp(l, "2001:db8", 8);
	}
	if (sscanf(ip, "%u.%u.%u.%u", &a, &b, &c2, &d) != 4 || a > 255 || b > 255 || c2 > 255 || d > 255) return 1;   /* 不是合法的 IPv4：當作不能封鎖 */
	return a == 0 || a == 10 || a == 127 || (a == 100 && b >= 64 && b <= 127) || (a == 169 && b == 254) || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 192 && b == 0 && c2 == 0) ||
		(a == 198 && (b == 18 || b == 19)) || a >= 224;   /* 文件用的 TEST-NET 位址不會出現在真實流量，不特別排除（測試用） */
}
static int ip_valid_strict(const char *ip)
{
	if (!intr_valid_ip(ip)) return 0;
	unsigned a, b, c2, d;
	char tail;
	if (!strchr(ip, ':')) return sscanf(ip, "%u.%u.%u.%u%c", &a, &b, &c2, &d, &tail) == 4 && a < 256 && b < 256 && c2 < 256 && d < 256;
	int colons = 0;
	for (const char *s = ip; *s; s++) if (*s == ':') colons++;
	return colons >= 2 && colons <= 7 && strstr(ip, ":::") == NULL;
}

int rsp_block_ip(const char *ip, int ttl, const char *why, int auto_ban, const char *fid, FILE *out)
{
	(void)out; (void)fid; (void)auto_ban;
	char out1[300], reason[80], ts[16];
	snprintf(reason, sizeof reason, "doctor-%.40s", why ? why : "respond");
	for (char *p = reason; *p; p++) if (!isalnum((unsigned char)*p) && *p != '-' && *p != '.') *p = '-';
	snprintf(ts, sizeof ts, "%d", ttl);
	const char *fw = RSP_FWHELPER;
	const char *bk[] = { fw, "backup", "doctor-respond", NULL };
	rsp_run(bk, out1, sizeof out1, 60000);   /* 既有防火牆機制的規則備份（失敗不阻止，備份可能因為沒有 iptables 而略過） */
	const char *av[] = { fw, "ban", ip, ts, reason, NULL };
	int r = rsp_run(av, out1, sizeof out1, 60000);
	if (r == 127) return -2;
	return r ? -1 : 0;
}
static int act_blockip(Cx *c)
{
	const char *ip = c->obj;
	if (!ip_valid_strict(ip)) { refuse(c, "%s", _("位址格式不合法")); return -1; }
	if (rsp_ip_private(ip)) { refuse(c, _("%s 是私有、本機或保留位址，不封鎖（避免封到區網或自己）"), ip); return -1; }
	RConf cf;
	rsp_conf_load(&cf);
	if (rsp_ip_allowed(&cf, ip)) { refuse(c, _("%s 在你的白名單裡，不封鎖"), ip); return -1; }
	char cur[16][64];
	int nc = rsp_current_sources(cur, 16);
	for (int i = 0; i < nc; i++) if (!strcmp(cur[i], ip)) { refuse(c, _("%s 目前正連線到這台電腦（或有登入的工作階段），封鎖會把你或正在用的人擋在外面，拒絕"), ip); return -1; }
	int ttl = c->ttl > 0 ? c->ttl : 86400;
	if (ttl < 60 || ttl > 30 * 86400) { refuse(c, "%s", _("封鎖時間要在 1 分鐘到 30 天之間")); return -1; }
	if (PL(c)) {
		snprintf(PL(c)->title, sizeof PL(c)->title, _("暫時封鎖來源 %s"), ip);
		snprintf(PL(c)->what, sizeof PL(c)->what, _("來源位址：%s\n動作：用 Pomelo 防火牆的封鎖清單（pomelo-firewall-helper ban）暫時封鎖進來的連線，時間 %d 小時（預設 24 小時），到期自動解除；封鎖前先做防火牆規則備份。只封鎖這一個位址。"), ip, ttl / 3600);
		snprintf(PL(c)->side, sizeof PL(c)->side, "%s", _("這個位址到這台電腦的新連線會被丟棄。如果它其實是你的雲端服務、公司出口或家裡的對外位址（動態 IP 被別人用到），那一方也會暫時連不上。已經建立的連線不一定立刻中斷。"));
		snprintf(PL(c)->undo, sizeof PL(c)->undo, "%s", _("在「處置紀錄」按「還原」（解除封鎖），或用 pomelo-firewall --unban 位址；沒有動作也會在到期時自動移除。"));
		PL(c)->restorable = 1;
		PL(c)->ok = 1;
		return 0;
	}
	int r = rsp_block_ip(ip, ttl, c->f->id + (strncmp(c->f->id, "intr.", 5) ? 0 : 5), c->auto_ban, c->f->id, c->out);
	if (r == -2) { refuse(c, "%s", _("找不到 Pomelo 防火牆的輔助程式（pomelo-firewall），沒有封鎖。請先安裝 Pomelo 防火牆")); return -1; }
	if (r) { refuse(c, "%s", _("防火牆封鎖失敗（可能沒有 iptables 或 ipset），沒有封鎖")); return -1; }
	time_t exp = time(NULL) + ttl;
	snprintf(c->expires, sizeof c->expires, "%ld", (long)exp);
	kv_put(c->kv, sizeof c->kv, "ip", ip);
	kv_puti(c->kv, sizeof c->kv, "ttl", ttl);
	kv_puti(c->kv, sizeof c->kv, "expires", (long long)exp);
	/* 到期時由 systemd 暫時單元再保險移除（kernel 的 ipset timeout 通常已自動移除；沒有 ipset 的退回規則沒有逾時，靠這個） */
	{
		char u[80], on[24];
		snprintf(u, sizeof u, "--unit=pomelo-respond-unban-%.40s", c->rid);
		snprintf(on, sizeof on, "--on-active=%ds", ttl + 5);
		const char *av[] = { "systemd-run", u, on, "--collect", RSP_ADMIN, "expire", NULL };
		rsp_run(av, NULL, 0, 20000);
	}
	snprintf(c->msg, sizeof c->msg, _("已封鎖 %s，%d 小時後自動解除"), ip, ttl / 3600 > 0 ? ttl / 3600 : 1);
	c->restorable = 1;
	return 0;
}
static int restore_blockip(const char *rec, char *msg, size_t mn)
{
	char ip[64], out1[300];
	kv_get(rec, "ip", ip, sizeof ip);
	if (!ip_valid_strict(ip)) { snprintf(msg, mn, "%s", _("記錄不合法")); return -1; }
	const char *av[] = { RSP_FWHELPER, "unban", ip, NULL };
	int r = rsp_run(av, out1, sizeof out1, 60000);
	if (r) { snprintf(msg, mn, _("解除封鎖失敗（結束碼 %d）"), r); return -1; }
	return 0;
}

/* ---------------------------------------------------------------- 預覽與執行入口 */

typedef int (*actfn)(Cx *);
static actfn act_fn(int a)
{
	switch (a) {
	case RA_KILL: case RA_KILL9: return act_kill;
	case RA_QUAR: return act_quarantine;
	case RA_UNSUID: case RA_NOCAP: return act_perm;
	case RA_DISABLE: return act_disable;
	case RA_LOCK: return act_lock;
	case RA_REMKEY: return act_remkey;
	case RA_BLOCKIP: return act_blockip;
	}
	return NULL;
}

void rsp_plan(const IFind *f, int act, const char *obj, RPlan *p)
{
	memset(p, 0, sizeof *p);
	Cx *c = calloc(1, sizeof *c);
	if (!c) return;
	c->f = f; c->act = act; c->pl = p;
	char err[300];
	if (pick_obj(f, act, obj, c->obj, sizeof c->obj, err, sizeof err)) { snprintf(p->refuse, sizeof p->refuse, "%s", err); free(c); return; }
	actfn fn = act_fn(act);
	if (!fn) { snprintf(p->refuse, sizeof p->refuse, "%s", _("不認得的動作")); free(c); return; }
	if (fn(c) || !p->ok) { p->ok = 0; if (!p->refuse[0]) snprintf(p->refuse, sizeof p->refuse, "%s", c->msg); }
	free(c);
}

int rsp_exec(const IFind *f, int act, const char *obj, const char *bind, const ROpt *opt, FILE *out)
{
	char err[300], fid[64];
	snprintf(fid, sizeof fid, "%s", f->id);
	if (!is_root_ok()) { fprintf(out, "RES\trefuse\t-\t%s\n", _("需要管理員權限")); return 2; }
	actfn fn = act_fn(act);
	Cx *c = calloc(1, sizeof *c);
	if (!c) return 1;
	c->f = f; c->act = act; c->exec = 1; c->bind = bind; c->out = out;
	c->ttl = opt ? opt->ttl : 0; c->auto_ban = opt ? opt->auto_ban : 0;
	if (!fn || pick_obj(f, act, obj, c->obj, sizeof c->obj, err, sizeof err)) {
		rsp_audit("refuse\t%s\t%s\t%s\t%s", rsp_act_name(act), fid, obj ? obj : "-", fn ? err : "unknown-action");
		fprintf(out, "RES\trefuse\t-\t%s\n", fn ? err : _("不認得的動作"));
		free(c);
		return 2;
	}
	new_rid(act, c->rid, sizeof c->rid);
	/* 先寫稽核（意圖）：寫不進去就不做（fail closed） */
	if (rsp_audit("intent\t%s\t%s\t%s\t%s", rsp_act_name(act), fid, c->obj, c->rid)) {
		fprintf(out, "RES\trefuse\t-\t%s\n", _("稽核日誌寫不進去，所以不執行任何處置（稽核日誌不能被關閉）"));
		free(c);
		return 2;
	}
	int r = fn(c);
	if (r) {
		rsp_audit("refused\t%s\t%s\t%s\t%s\t%s", rsp_act_name(act), fid, c->obj, c->rid, c->msg);
		fprintf(out, "RES\trefuse\t-\t%s\n", c->msg);
		/* 失敗時不留備份資料夾的空殼（空資料夾而已） */
		char rd[INTR_PATH + 90];
		rec_path(c->rid, rd, sizeof rd, NULL);
		char rf[INTR_PATH + 100];
		snprintf(rf, sizeof rf, "%s/rec", rd);
		struct stat st;
		if (lstat(rf, &st)) { char o[INTR_PATH + 100]; snprintf(o, sizeof o, "%s/orig", rd); unlink(o); rmdir(rd); }
		free(c);
		return 2;
	}
	char head[1500] = "";
	kv_put(head, sizeof head, "rid", c->rid);
	kv_put(head, sizeof head, "act", rsp_act_name(act));
	kv_puti(head, sizeof head, "ts", (long long)time(NULL));
	kv_put(head, sizeof head, "fid", fid);
	kv_put(head, sizeof head, "obj", c->obj);
	kv_put(head, sizeof head, "status", "done");
	kv_puti(head, sizeof head, "restorable", c->restorable);
	kv_puti(head, sizeof head, "auto", c->auto_ban);
	kv_put(head, sizeof head, "note", c->msg);
	char text[sizeof head + sizeof c->kv];
	snprintf(text, sizeof text, "%s%s", head, c->kv);
	if (rec_save(c->rid, text)) {
		fprintf(out, "RES\tfail\t%s\t%s\n", c->rid, _("動作已完成，但無法寫入處置記錄（還原資訊遺失）"));
		rsp_audit("done-norecord\t%s\t%s\t%s\t%s", rsp_act_name(act), fid, c->obj, c->rid);
		free(c);
		return 1;
	}
	rsp_audit("done\t%s\t%s\t%s\t%s\t%s", rsp_act_name(act), fid, c->obj, c->rid, c->msg);
	fprintf(out, "RES\tok\t%s\t%s\n", c->rid, c->msg);
	free(c);
	return 0;
}

static int rec_set_status(const char *rid, const char *status)
{
	char *t = rec_load(rid);
	if (!t) return -1;
	char *out = malloc(strlen(t) + 80);
	if (!out) { free(t); return -1; }
	size_t o = 0;
	for (char *l = t; *l; ) {
		char *nl = strchr(l, '\n');
		size_t ll = nl ? (size_t)(nl - l) : strlen(l);
		if (!strncmp(l, "status\t", 7)) o += (size_t)sprintf(out + o, "status\t%s\n", status);
		else { memcpy(out + o, l, ll); o += ll; out[o++] = '\n'; }
		l = nl ? nl + 1 : l + ll;
	}
	out[o] = 0;
	int r = rec_save(rid, out);
	free(out);
	free(t);
	return r;
}

int rsp_restore(const char *rid, FILE *out)
{
	char msg[500] = "";
	if (!is_root_ok()) { fprintf(out, "RES\trefuse\t%s\t%s\n", rid ? rid : "-", _("需要管理員權限")); return 2; }
	if (!valid_rid(rid)) { fprintf(out, "RES\trefuse\t-\t%s\n", _("記錄代碼不合法")); return 2; }
	char *rec = rec_load(rid);
	if (!rec) { fprintf(out, "RES\trefuse\t%s\t%s\n", rid, _("找不到這筆處置記錄")); return 2; }
	char act[16], status[16], fid[64], obj[INTR_PATH];
	kv_get(rec, "act", act, sizeof act); kv_get(rec, "status", status, sizeof status); kv_get(rec, "fid", fid, sizeof fid); kv_get(rec, "obj", obj, sizeof obj);
	int a = rsp_act_from_name(act);
	int rc = -1;
	if (strcmp(status, "done")) snprintf(msg, sizeof msg, _("這筆記錄的狀態是 %s，不能再還原"), status);
	else if (!kv_geti(rec, "restorable") || a == RA_KILL || a == RA_KILL9) snprintf(msg, sizeof msg, "%s", _("這個處置無法還原（行程結束就是結束）"));
	else if (rsp_audit("intent\trestore\t%s\t%s\t%s", act, fid, rid)) snprintf(msg, sizeof msg, "%s", _("稽核日誌寫不進去，所以不執行"));
	else {
		switch (a) {
		case RA_QUAR: rc = restore_quar(rid, rec, msg, sizeof msg); break;
		case RA_UNSUID: case RA_NOCAP: rc = restore_perm(rec, msg, sizeof msg); break;
		case RA_DISABLE: rc = restore_disable(rid, rec, msg, sizeof msg); break;
		case RA_LOCK: rc = restore_lock(rec, msg, sizeof msg); break;
		case RA_REMKEY: rc = restore_key(rid, rec, msg, sizeof msg); break;
		case RA_BLOCKIP: rc = restore_blockip(rec, msg, sizeof msg); break;
		default: snprintf(msg, sizeof msg, "%s", _("不認得的記錄")); break;
		}
		if (rc == 0) { rec_set_status(rid, "restored"); snprintf(msg, sizeof msg, "%s", _("已還原")); }
		rsp_audit("%s\trestore\t%s\t%s\t%s\t%s", rc == 0 ? "done" : "refused", act, fid, rid, msg);
	}
	fprintf(out, "RES\t%s\t%s\t%s\n", rc == 0 ? "ok" : "refuse", rid, msg);
	free(rec);
	return rc == 0 ? 0 : 2;
}

int rsp_records(RRec *v, int max)
{
	char d[INTR_PATH + 64];
	rsp_p(d, sizeof d, RSP_STATE "/records");
	DIR *dir = opendir(d);
	if (!dir) return 0;
	int n = 0;
	struct dirent *e;
	while ((e = readdir(dir)) && n < max) {
		if (!valid_rid(e->d_name)) continue;
		char *t = rec_load(e->d_name);
		if (!t) continue;
		RRec *r = &v[n++];
		memset(r, 0, sizeof *r);
		snprintf(r->rid, sizeof r->rid, "%s", e->d_name);
		char a[16];
		kv_get(t, "act", a, sizeof a);
		r->act = rsp_act_from_name(a);
		r->ts = (time_t)kv_geti(t, "ts");
		kv_get(t, "fid", r->fid, sizeof r->fid); kv_get(t, "obj", r->obj, sizeof r->obj); kv_get(t, "status", r->status, sizeof r->status); kv_get(t, "note", r->note, sizeof r->note);
		r->restorable = (int)kv_geti(t, "restorable");
		r->expires = (time_t)kv_geti(t, "expires");
		r->auto_ban = (int)kv_geti(t, "auto");
		free(t);
	}
	closedir(dir);
	for (int i = 1; i < n; i++) { RRec k = v[i]; int j = i - 1; while (j >= 0 && (v[j].ts < k.ts || (v[j].ts == k.ts && strcmp(v[j].rid, k.rid) < 0))) { v[j + 1] = v[j]; j--; } v[j + 1] = k; }
	return n;
}

/* 到期的 IP 封鎖：用記錄裡的 ip 解除（也順便清掉沒有 ipset 逾時的退回規則） */
int rsp_expire(FILE *out)
{
	RRec *v = malloc(sizeof *v * 600);
	if (!v) return 0;
	int n = rsp_records(v, 600), k = 0;
	time_t now = time(NULL);
	for (int i = 0; i < n; i++) {
		if (v[i].act != RA_BLOCKIP || strcmp(v[i].status, "done") || !v[i].expires || v[i].expires > now) continue;
		char *rec = rec_load(v[i].rid);
		char msg[300] = "";
		if (!rec) continue;
		int r = restore_blockip(rec, msg, sizeof msg);
		free(rec);
		if (r == 0) { rec_set_status(v[i].rid, "expired"); rsp_audit("done\texpire\tblockip\t%s\t%s\t%s", v[i].fid, v[i].obj, v[i].rid); k++; if (out) fprintf(out, "RES\tok\t%s\t%s\n", v[i].rid, _("到期，已解除封鎖")); }
		else if (out) fprintf(out, "RES\tfail\t%s\t%s\n", v[i].rid, msg);
	}
	free(v);
	return k;
}
