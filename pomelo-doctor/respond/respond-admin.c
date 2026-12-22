/* SPDX-License-Identifier: GPL-3.0-or-later */
/* respond-admin.c — 管理員那一份（pomelo-doctor --respond-admin 操作…，由 pomelo-doctor-respond-admin 經 pkexec 以 root 執行）
 *
 * 白名單操作（其他一律拒絕，結束碼 2；沒有任何參數能指定指令、範本，也不能直接指定要動的路徑）：
 *   do 動作 證據代碼 [--obj 對象] [--bind 識別] [--deep] [--ttl 秒]
 *        證據代碼（16 碼十六進位）＝入侵檢查某一筆發現；這裡自己重新掃描、找回那一筆，從證據導出可處置的對象清單；
 *        --obj 必須與清單中的某一項逐字相同（只是從多個對象中選一個，不是新的路徑）；--bind 是預覽時的行程啟動時間／檔案雜湊。
 *   restore 記錄代碼        還原某筆處置
 *   expire                  解除到期的 IP 封鎖
 *   list                    列出處置記錄
 *   auto-run                自動防護計時器的一次執行
 *   auto-set 鍵=值…         寫入自動防護設定（ban、fail、window、ttl、notify、allow）；auto-set off 全部關閉
 *   auto-status
 * pkexec 會清環境；這裡也不信任環境（測試旗標之外一律忽略假根目錄與假指令的變數）。 */
#define _GNU_SOURCE
#include "respond.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>

static int plain_arg(const char *s, size_t max)
{
	if (!s || strlen(s) > max) return 0;
	for (; *s; s++) if ((unsigned char)*s < 0x20 || *s == 0x7f) return 0;
	return 1;
}
static int hexdig_arg(const char *s, size_t max)
{
	if (!s || !*s || strlen(s) > max) return 0;
	for (; *s; s++) if (!isxdigit((unsigned char)*s) && !isdigit((unsigned char)*s)) return 0;
	return 1;
}

/* 以管理員權限掃描一次；測試用旗標下可改讀固定的序列化結果 */
int rsp_scan(IResult *r, int deep)
{
	memset(r, 0, sizeof *r);
	const char *fx = getenv("POMELO_RESPOND_FIXTURE");
	if (rsp_test_mode() && fx && *fx) {
		char *t = dr_slurp(fx, NULL);
		if (!t) return -1;
		int rc = intr_result_parse(r, t);
		free(t);
		if (rc) intr_result_free(r);
		return rc;
	}
	if (!rsp_test_mode()) {
		mkdir(RSP_VAR, 0755);
		mkdir(RSP_STATE, 0755);
		mkdir(RSP_STATE "/scan", 0700);
		setenv("POMELO_DOCTOR_DIR", RSP_STATE "/scan", 1);
	}
	IOpts o;
	intr_opts_default(&o);
	o.admin = 1; o.deep = deep; o.no_baseline_write = 1; o.web = deep;
	intr_scan(r, &o);
	return 0;
}

/* 重新掃描並找回證據代碼對應的發現 */
static int resolve(const char *handle, int deep, IFind *out, IResult *r)
{
	if (rsp_scan(r, deep)) return -1;
	for (int i = 0; i < r->f.n; i++) {
		char h[17];
		rsp_handle(&r->f.v[i], h);
		if (!strcmp(h, handle)) { *out = r->f.v[i]; return 0; }
	}
	intr_result_free(r);
	return -1;
}

int rsp_admin_main(int argc, char **argv, FILE *out)
{
	if (!rsp_test_mode()) {
		unsetenv("POMELO_DOCTOR_ROOT"); unsetenv("POMELO_RESPOND_BIN"); unsetenv("POMELO_RESPOND_FIXTURE"); unsetenv("POMELO_RESPOND_TEST");
		unsetenv("POMELO_IOC_CAPATTR"); unsetenv("POMELO_IOC_OWNERMAP"); unsetenv("POMELO_INTR_JOURNAL"); unsetenv("POMELO_DOCTOR_INTR_TEST"); unsetenv("POMELO_RESPOND_UID");
		unsetenv("HOME"); unsetenv("LD_PRELOAD"); unsetenv("LD_LIBRARY_PATH");
	}
	if (argc < 1) return 2;
	if (geteuid() != 0 && !rsp_test_mode()) { fprintf(out, "DONE\terror\tneed-root\n"); return 2; }
	umask(022);
	const char *op = argv[0];
	if (!strcmp(op, "do")) {
		if (argc < 3 || argc > 11) return 2;
		int act = rsp_act_from_name(argv[1]);
		if (act < 0 || !rsp_valid_handle(argv[2])) return 2;
		const char *obj = NULL, *bind = NULL;
		int deep = 0, ttl = 0;
		for (int i = 3; i < argc; i++) {
			if (!strcmp(argv[i], "--obj") && i + 1 < argc && !obj) { obj = argv[++i]; if (!plain_arg(obj, 400)) return 2; }
			else if (!strcmp(argv[i], "--bind") && i + 1 < argc && !bind) { bind = argv[++i]; if (!hexdig_arg(bind, 40)) return 2; }
			else if (!strcmp(argv[i], "--deep") && !deep) deep = 1;
			else if (!strcmp(argv[i], "--ttl") && i + 1 < argc && !ttl) { ttl = atoi(argv[++i]); if (ttl < 60 || ttl > 30 * 86400) return 2; }
			else return 2;
		}
		IFind f;
		IResult r;
		if (resolve(argv[2], deep, &f, &r)) {
			rsp_audit("refused\t%s\t-\t%s\tevidence-not-found", argv[1], argv[2]);
			fprintf(out, "RES\trefuse\t-\t%s\n", _("在現在的檢查結果裡找不到這筆證據（它可能已經消失或改變），沒有做任何事。請重新檢查後再處置"));
			fprintf(out, "DONE\tdo\t0\n");
			return 2;
		}
		ROpt o = { ttl, 0 };
		int rc = rsp_exec(&f, act, obj, bind, &o, out);
		intr_result_free(&r);
		fprintf(out, "DONE\tdo\t%d\n", rc == 0);
		return rc == 0 ? 0 : (rc == 2 ? 3 : 1);
	}
	if (!strcmp(op, "restore")) {
		if (argc != 2 || !plain_arg(argv[1], 60)) return 2;
		int rc = rsp_restore(argv[1], out);
		fprintf(out, "DONE\trestore\t%d\n", rc == 0);
		return rc == 0 ? 0 : 3;
	}
	if (!strcmp(op, "expire")) {
		if (argc != 1) return 2;
		int n = rsp_expire(out);
		fprintf(out, "DONE\texpire\t%d\n", n);
		return 0;
	}
	if (!strcmp(op, "list")) {
		if (argc != 1) return 2;
		RRec *v = malloc(sizeof *v * 300);
		int n = v ? rsp_records(v, 300) : 0;
		for (int i = 0; i < n; i++) fprintf(out, "REC\t%s\t%ld\t%s\t%s\t%s\t%s\t%ld\n", v[i].rid, (long)v[i].ts, rsp_act_name(v[i].act), v[i].status, v[i].fid, v[i].obj, (long)v[i].expires);
		free(v);
		fprintf(out, "DONE\tlist\t%d\n", n);
		return 0;
	}
	if (!strcmp(op, "auto-run")) {
		if (argc != 1) return 2;
		return rsp_auto_run(out);
	}
	if (!strcmp(op, "auto-status")) {
		if (argc != 1) return 2;
		return rsp_auto_status(out);
	}
	if (!strcmp(op, "auto-set")) {
		if (argc < 2 || argc > 8) return 2;
		RConf c;
		rsp_conf_default(&c);
		int off = 0, seen = 0;
		for (int i = 1; i < argc; i++) {
			if (!strcmp(argv[i], "off")) { off = 1; continue; }
			char *eq = strchr(argv[i], '=');
			if (!eq || !plain_arg(argv[i], 700)) return 2;
			char k[16];
			snprintf(k, sizeof k, "%.*s", (int)(eq - argv[i] < 15 ? eq - argv[i] : 15), argv[i]);
			const char *v = eq + 1;
			char *e;
			long n = strtol(v, &e, 10);
			int num = *v && !*e;
			if (!strcmp(k, "ban") && num) c.ban_on = n != 0;
			else if (!strcmp(k, "fail") && num) c.fail_count = (int)n;
			else if (!strcmp(k, "window") && num) c.window_s = (int)n;
			else if (!strcmp(k, "ttl") && num) c.ban_s = (int)n;
			else if (!strcmp(k, "notify") && num) c.notify_on = n != 0;
			else if (!strcmp(k, "allow")) snprintf(c.allow, sizeof c.allow, "%s", v);
			else return 2;
			seen++;
		}
		char err[200];
		if (off) { c.ban_on = 0; c.notify_on = 0; }
		else if (!seen) return 2;
		if (!rsp_conf_valid(&c, err, sizeof err)) { fprintf(out, "RES\trefuse\t-\t%s\n", err); fprintf(out, "DONE\tauto-set\t0\n"); return 3; }
		if (rsp_audit("auto-set\tban=%d\tnotify=%d\tfail=%d\twindow=%d\tttl=%d\tallow=%s", c.ban_on, c.notify_on, c.fail_count, c.window_s, c.ban_s, c.allow)) {
			fprintf(out, "RES\trefuse\t-\t%s\n", _("稽核日誌寫不進去，所以不改設定（稽核日誌不能被關閉）"));
			return 3;
		}
		if (rsp_conf_write(&c)) { fprintf(out, "RES\tfail\t-\t%s\n", _("無法寫入設定檔")); fprintf(out, "DONE\tauto-set\t0\n"); return 1; }
		/* 計時器：任何一項開啟才啟動；全部關閉就停止（失敗不影響設定） */
		const char *av[] = { "systemctl", c.ban_on || c.notify_on ? "enable" : "disable", "--now", "pomelo-doctor-respond-auto.timer", NULL };
		rsp_run(av, NULL, 0, 60000);
		fprintf(out, "RES\tok\t-\t%s\n", c.ban_on || c.notify_on ? _("自動防護已開啟") : _("自動防護已全部關閉"));
		fprintf(out, "DONE\tauto-set\t1\n");
		return 0;
	}
	return 2;
}

/* ---------------------------------------------------------------- 呼叫端：經過 pkexec 同步執行管理員那一份 */

int rsp_run_admin(const char *const *args, int nargs, char **outp)
{
	int fd[2];
	*outp = NULL;
	if (nargs < 1 || nargs > 14 || pipe2(fd, O_CLOEXEC)) return 127;
	const char *ov = getenv("POMELO_DOCTOR_RESPOND_ADMIN");
	void (*old)(int) = signal(SIGCHLD, SIG_DFL);
	pid_t p = fork();
	if (p < 0) { close(fd[0]); close(fd[1]); signal(SIGCHLD, old); return 127; }
	if (p == 0) {
		int nul = open("/dev/null", O_RDWR);
		dup2(fd[1], 1);
		if (nul >= 0) { dup2(nul, 0); dup2(nul, 2); }
		const char *av[24];
		int k = 0;
		if (ov && *ov) { av[k++] = "sh"; av[k++] = "-c"; av[k++] = ov; av[k++] = "sh"; }
		else if (geteuid() == 0) av[k++] = RSP_ADMIN;
		else { av[k++] = "pkexec"; av[k++] = RSP_ADMIN; }
		for (int i = 0; i < nargs; i++) av[k++] = args[i];
		av[k] = NULL;
		execvp(av[0], (char *const *)av);
		_exit(127);
	}
	close(fd[1]);
	size_t cap = 4096, n = 0;
	char *b = malloc(cap);
	for (;;) {
		if (n + 2048 > cap) { cap *= 2; b = realloc(b, cap); }
		ssize_t r = read(fd[0], b + n, cap - n - 1);
		if (r <= 0) break;
		n += (size_t)r;
	}
	b[n] = 0;
	close(fd[0]);
	int st = 0;
	pid_t wr = waitpid(p, &st, 0);
	signal(SIGCHLD, old);
	*outp = b;
	if (wr < 0) return 127;
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}
