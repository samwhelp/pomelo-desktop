/* SPDX-License-Identifier: GPL-3.0-or-later */
/* respond-cli.c — 命令列：處置與自動防護
 *   pomelo-doctor --respond status|enable|disable [選項] [--yes]    自動防護（預設關閉；開啟與關閉都要確認）
 *   pomelo-doctor --respond-targets [--deep] [--admin] [--json]     唯讀：哪些發現可以處置、證據代碼、可處置的對象
 *   pomelo-doctor --respond-plan 動作 代碼 [--obj 對象] [--deep]     唯讀：預覽（會動到什麼、副作用、如何還原）
 *   pomelo-doctor --respond-do 動作 代碼 [--obj 對象] [--deep] [--ttl 秒] [--yes]   執行（經 pkexec；非互動沒有 --yes 一律拒絕，結束碼 3）
 *   pomelo-doctor --respond-undo 記錄代碼 [--yes]                    還原    pomelo-doctor --respond-list [--json]   處置記錄
 *   pomelo-doctor --respond-admin …、--respond-auto-run              管理員那一份、計時器入口（root）
 * 小柚沒有任何工具會帶 --yes，所以它不能代替使用者確認；只能說明與引導（唯讀的 --respond-targets／--respond-plan／--respond status）。 */
#include "../doctor.h"
#include "respond.h"
#include <locale.h>
#include <ctype.h>

static int has(int argc, char **argv, const char *f) { for (int i = 1; i < argc; i++) if (!strcmp(argv[i], f)) return 1; return 0; }
static const char *arg(int argc, char **argv, const char *f) { for (int i = 1; i + 1 < argc; i++) if (!strcmp(argv[i], f)) return argv[i + 1]; return NULL; }

static void jstr(FILE *f, const char *s)
{
	fputc('"', f);
	for (; *s; s++) {
		if (*s == '"' || *s == '\\') { fputc('\\', f); fputc(*s, f); }
		else if (*s == '\n') fputs("\\n", f);
		else if ((unsigned char)*s < 0x20) fprintf(f, "\\u%04x", *s);
		else fputc(*s, f);
	}
	fputc('"', f);
}

static int confirm(int yes, const char *what)
{
	if (yes) return 1;
	if (!isatty(0) || !isatty(1)) {
		fprintf(stderr, "%s\n", _("非互動環境：處置、還原與自動防護的設定需要你明確同意，請加上 --yes（確認你已經看過上面要做的事）。沒有做任何事。"));
		return 0;
	}
	printf("%s\n%s ", what, _("要照這樣做嗎？輸入 yes 確認，其他任何輸入都會取消："));
	fflush(stdout);
	char buf[32] = "";
	if (!fgets(buf, sizeof buf, stdin)) return 0;
	buf[strcspn(buf, "\n")] = 0;
	return !strcmp(buf, "yes");
}

static int load_scan(IResult *r, int deep, int admin)
{
	const char *fx = getenv("POMELO_RESPOND_FIXTURE");
	memset(r, 0, sizeof *r);
	if (rsp_test_mode() && fx && *fx) {
		char *t = dr_slurp(fx, NULL);
		if (!t) return -1;
		int rc = intr_result_parse(r, t);
		free(t);
		return rc;
	}
	IOpts o;
	intr_opts_default(&o);
	o.deep = deep; o.no_baseline_write = 1;
	intr_scan(r, &o);
	if (admin && intr_admin_run_scan(r, &o) != 0) fprintf(stderr, "%s\n", _("管理員那一份沒有取得（沒有授權或取消）；只用一般權限的結果。"));
	return 0;
}
static const IFind *find_handle(const IResult *r, const char *h)
{
	for (int i = 0; i < r->f.n; i++) { char x[17]; rsp_handle(&r->f.v[i], x); if (!strcmp(x, h)) return &r->f.v[i]; }
	return NULL;
}

static int cmd_targets(int argc, char **argv)
{
	IResult r;
	int json = has(argc, argv, "--json");
	if (load_scan(&r, has(argc, argv, "--deep"), has(argc, argv, "--admin"))) return 1;
	int n = 0;
	if (json) printf("{\"targets\":[");
	for (int i = 0; i < r.f.n; i++) {
		const IFind *f = &r.f.v[i];
		int acts[RA_N];
		int na = rsp_offered(f, acts, RA_N);
		if (!na || f->acked) continue;
		char h[17];
		rsp_handle(f, h);
		if (json) {
			printf("%s{\"handle\":\"%s\",\"id\":", n ? "," : "", h); jstr(stdout, f->id);
			printf(",\"title\":"); jstr(stdout, f->title);
			printf(",\"actions\":[");
			for (int a = 0; a < na; a++) {
				RObj o[8];
				int k = rsp_objects(f, acts[a], o, 8);
				printf("%s{\"action\":\"%s\",\"objects\":[", a ? "," : "", rsp_act_name(acts[a]));
				for (int j = 0; j < k; j++) { printf("%s", j ? "," : ""); jstr(stdout, o[j].val); }
				printf("]}");
			}
			printf("]}");
		} else {
			printf("[%s] %s  %s\n    %s\n", dr_sev_name(f->sev), h, f->id, f->title);
			for (int a = 0; a < na; a++) {
				RObj o[8];
				int k = rsp_objects(f, acts[a], o, 8);
				printf("    %s：", rsp_act_name(acts[a]));
				for (int j = 0; j < k; j++) printf("%s%.80s", j ? "、" : "", o[j].val);
				printf("\n");
			}
		}
		n++;
	}
	if (json) printf("]}\n");
	else if (!n) printf("%s\n", _("目前沒有可以處置的發現（沒有發現已知跡象，或是需要用 --admin 才看得到）。"));
	else printf("\n%s\n", _("預覽：pomelo-doctor --respond-plan 動作 代碼；執行：pomelo-doctor --respond-do 動作 代碼 [--obj 對象]（需要管理員密碼與確認）。"));
	intr_result_free(&r);
	return 0;
}

static void print_plan(const RPlan *p)
{
	printf("%s\n\n", p->title);
	printf("%s\n%s\n\n", _("會做什麼："), p->what);
	printf("%s\n%s\n\n", _("可能的副作用："), p->side);
	printf("%s\n%s\n", _("如何還原："), p->undo);
	if (p->need_second) printf("\n%s\n", _("這是強制結束：行程沒有機會清理。請確定一般終止（SIGTERM）沒有效果才這樣做。"));
}

static int cmd_plan_do(int argc, char **argv, int doit)
{
	const char *act_s = NULL, *h = NULL;
	for (int i = 2; i < argc; i++) { if (argv[i][0] == '-') { if (strcmp(argv[i], "--deep") && strcmp(argv[i], "--yes") && strcmp(argv[i], "--admin")) i++; continue; } if (!act_s) act_s = argv[i]; else if (!h) h = argv[i]; }
	int act = act_s ? rsp_act_from_name(act_s) : -1;
	if (act < 0 || !h || !rsp_valid_handle(h)) {
		fprintf(stderr, "%s\n", _("用法：pomelo-doctor --respond-plan|--respond-do 動作 證據代碼 [--obj 對象] [--deep] [--ttl 秒] [--yes]（動作：kill kill9 quarantine unsuid nocap disable lock remkey blockip）"));
		return 2;
	}
	const char *obj = arg(argc, argv, "--obj"), *ttl = arg(argc, argv, "--ttl");
	int deep = has(argc, argv, "--deep");
	IResult r;
	if (load_scan(&r, deep, has(argc, argv, "--admin"))) return 1;
	const IFind *f = find_handle(&r, h);
	if (!f) { fprintf(stderr, "%s\n", _("在現在的檢查結果裡找不到這筆證據（可能需要 --deep 或 --admin，或它已經消失）。沒有做任何事。")); intr_result_free(&r); return 1; }
	RPlan p;
	rsp_plan(f, act, obj, &p);
	int rc = 0;
	if (!p.ok) { printf("%s\n%s\n", _("不能處置："), p.refuse); intr_result_free(&r); return 1; }
	print_plan(&p);
	if (!doit) { intr_result_free(&r); return 0; }
	if (!confirm(has(argc, argv, "--yes"), "")) { intr_result_free(&r); return 3; }
	const char *args[12];
	int k = 0;
	args[k++] = "do"; args[k++] = rsp_act_name(act); args[k++] = h;
	RObj o[16];
	int no = rsp_objects(f, act, o, 16);
	const char *use = obj ? obj : (no == 1 ? o[0].val : NULL);
	if (use) { args[k++] = "--obj"; args[k++] = use; }
	if (p.bind[0]) { args[k++] = "--bind"; args[k++] = p.bind; }
	if (deep) args[k++] = "--deep";
	if (ttl) { args[k++] = "--ttl"; args[k++] = ttl; }
	char *out = NULL;
	int ar = rsp_run_admin(args, k, &out);
	if (ar == 126 || ar == 127) { fprintf(stderr, "%s\n", _("沒有取得管理員權限（取消或沒有輸入密碼），沒有做任何事。")); free(out); rc = 1; }
	else {
		for (char *l = out; out && *l; ) {
			char *nl = strchr(l, '\n');
			if (nl) *nl = 0;
			char st[12] = "", rid[60] = "-", msg[700] = "";
			if (sscanf(l, "RES\t%11[^\t]\t%59[^\t]\t%699[^\n]", st, rid, msg) == 3) printf("%s：%s%s%s\n", !strcmp(st, "ok") ? _("成功") : !strcmp(st, "refuse") ? _("拒絕") : _("失敗"), msg, !strcmp(st, "ok") && strcmp(rid, "-") ? "　（記錄 " : "", !strcmp(st, "ok") && strcmp(rid, "-") ? rid : "");
			if (!strncmp(l, "RES\tok", 6) && strcmp(rid, "-")) printf("）\n");
			if (!nl) break;
			l = nl + 1;
		}
		rc = ar ? 1 : 0;
		free(out);
	}
	intr_result_free(&r);
	return rc;
}

static int cmd_undo(int argc, char **argv)
{
	const char *rid = NULL;
	for (int i = 2; i < argc; i++) if (argv[i][0] != '-') { rid = argv[i]; break; }
	if (!rid) { fprintf(stderr, "%s\n", _("用法：pomelo-doctor --respond-undo 記錄代碼 [--yes]（代碼用 --respond-list 查）")); return 2; }
	RRec *v = malloc(sizeof *v * 300);
	int n = v ? rsp_records(v, 300) : 0, found = -1;
	for (int i = 0; i < n; i++) if (!strcmp(v[i].rid, rid)) found = i;
	if (found < 0) { fprintf(stderr, "%s\n", _("找不到這筆處置記錄")); free(v); return 1; }
	printf(_("要還原這筆處置：%s　%s　對象：%s\n"), rid, rsp_act_name(v[found].act), v[found].obj);
	free(v);
	if (!confirm(has(argc, argv, "--yes"), "")) return 3;
	const char *args[3] = { "restore", rid, NULL };
	char *out = NULL;
	int ar = rsp_run_admin(args, 2, &out);
	if (ar == 126 || ar == 127) { fprintf(stderr, "%s\n", _("沒有取得管理員權限（取消或沒有輸入密碼），沒有做任何事。")); free(out); return 1; }
	int bad = out && strstr(out, "RES\trefuse");
	if (out) { const char *t = strstr(out, "RES\t"); if (t) { char st[12], r2[60], msg[700]; if (sscanf(t, "RES\t%11[^\t]\t%59[^\t]\t%699[^\n]", st, r2, msg) == 3) printf("%s\n", msg); } }
	free(out);
	return ar || bad ? 1 : 0;
}

static int cmd_list(int argc, char **argv)
{
	RRec *v = malloc(sizeof *v * 300);
	int n = v ? rsp_records(v, 300) : 0;
	int json = has(argc, argv, "--json");
	if (json) printf("{\"records\":[");
	for (int i = 0; i < n; i++) {
		char tb[32];
		struct tm tmv;
		localtime_r(&v[i].ts, &tmv);
		strftime(tb, sizeof tb, "%Y-%m-%d %H:%M:%S", &tmv);
		if (json) { printf("%s{\"rid\":", i ? "," : ""); jstr(stdout, v[i].rid); printf(",\"time\":%ld,\"action\":\"%s\",\"status\":\"%s\",\"restorable\":%s,\"object\":", (long)v[i].ts, rsp_act_name(v[i].act), v[i].status, v[i].restorable ? "true" : "false"); jstr(stdout, v[i].obj); printf("}"); }
		else printf("%s  %s  %-10s %-9s %s\n", v[i].rid, tb, rsp_act_name(v[i].act), v[i].status, v[i].obj);
	}
	if (json) printf("]}\n");
	else if (!n) printf("%s\n", _("還沒有處置記錄。"));
	free(v);
	return 0;
}

static void conf_text(const RConf *c, char *out, size_t n)
{
	snprintf(out, n, _("將寫入 %s 並啟用 systemd 計時器 pomelo-doctor-respond-auto.timer（每 2 分鐘醒來一次，做完就結束，沒有常駐行程）：\n"
		"  ・暴力登入來源暫時封鎖：%s（SSH 在 %d 分鐘內失敗 %d 次 → 用 Pomelo 防火牆封鎖該來源 %d 分鐘，到期自動解除）\n"
		"      永不封鎖：私有網段與保留位址、你的白名單（%s）、目前連進來的來源與已登入工作階段的來源。一次最多封鎖 20 個來源。\n"
		"  ・高風險偵測只通知：%s（入侵檢查發現高風險的 intr.ioc.* 證據時只發通知，不自動終止行程、不自動隔離、不自動鎖帳號，由你決定）\n"
		"每一次動作都寫入稽核日誌 /var/lib/pomelo/respond/audit.log（無法關閉；寫不進去就不動作）。隨時可用 pomelo-doctor --respond disable 一鍵關閉，已封鎖的來源到期自動移除。\n"),
		RSP_CONF, c->ban_on ? _("開") : _("關"), c->window_s / 60, c->fail_count, c->ban_s / 60, c->allow[0] ? c->allow : _("沒有"), c->notify_on ? _("開") : _("關"));
}

static int cmd_respond(int argc, char **argv)
{
	const char *sub = argc > 2 ? argv[2] : "status";
	int yes = has(argc, argv, "--yes");
	if (!strcmp(sub, "status")) {
		RConf c;
		int have = rsp_conf_load(&c);
		printf("%s\n", have && (c.ban_on || c.notify_on) ? _("自動防護：已開啟") : _("自動防護：關閉（預設）"));
		printf("  %s：%s　（%d 分鐘內失敗 %d 次 → 封鎖 %d 分鐘）\n", _("暴力登入來源暫時封鎖"), c.ban_on ? _("開") : _("關"), c.window_s / 60, c.fail_count, c.ban_s / 60);
		printf("  %s：%s\n", _("高風險偵測只通知"), c.notify_on ? _("開") : _("關"));
		printf("  %s：%s\n", _("白名單"), c.allow[0] ? c.allow : _("沒有"));
		RRec *v = malloc(sizeof *v * 300);
		int n = v ? rsp_records(v, 300) : 0, act = 0;
		for (int i = 0; i < n; i++) if (v[i].act == RA_BLOCKIP && !strcmp(v[i].status, "done")) act++;
		free(v);
		printf("  %s：%d\n", _("目前有效的 IP 封鎖"), act);
		return 0;
	}
	if (!strcmp(sub, "enable")) {
		RConf c;
		rsp_conf_default(&c);
		c.ban_on = !has(argc, argv, "--no-ban");
		c.notify_on = !has(argc, argv, "--no-notify");
		const char *v;
		if ((v = arg(argc, argv, "--ban-fail"))) c.fail_count = atoi(v);
		if ((v = arg(argc, argv, "--ban-window"))) c.window_s = atoi(v);
		if ((v = arg(argc, argv, "--ban-time"))) c.ban_s = atoi(v);
		if ((v = arg(argc, argv, "--allow"))) snprintf(c.allow, sizeof c.allow, "%s", v);
		char err[200];
		if (!rsp_conf_valid(&c, err, sizeof err)) { fprintf(stderr, "%s\n", err); return 2; }
		if (!c.ban_on && !c.notify_on) { fprintf(stderr, "%s\n", _("兩項都關掉等於沒有開啟；要關閉請用 --respond disable")); return 2; }
		char t[2400];
		conf_text(&c, t, sizeof t);
		printf("%s", t);
		if (!confirm(yes, "")) return 3;
		char a1[20], a2[24], a3[24], a4[24], a5[24], a6[640];
		snprintf(a1, sizeof a1, "ban=%d", c.ban_on); snprintf(a2, sizeof a2, "fail=%d", c.fail_count); snprintf(a3, sizeof a3, "window=%d", c.window_s);
		snprintf(a4, sizeof a4, "ttl=%d", c.ban_s); snprintf(a5, sizeof a5, "notify=%d", c.notify_on); snprintf(a6, sizeof a6, "allow=%s", c.allow);
		const char *args[8] = { "auto-set", a1, a2, a3, a4, a5, a6, NULL };
		char *out = NULL;
		int ar = rsp_run_admin(args, 7, &out);
		if (ar == 126 || ar == 127) { fprintf(stderr, "%s\n", _("沒有取得管理員權限（取消或沒有輸入密碼），沒有做任何事。")); free(out); return 1; }
		printf("%s\n", out && strstr(out, "RES\tok") ? _("自動防護已開啟。") : _("沒有成功。"));
		int ok = out && strstr(out, "RES\tok") != NULL;
		free(out);
		return ok ? 0 : 1;
	}
	if (!strcmp(sub, "disable")) {
		printf("%s\n", _("將關閉自動防護：停止計時器、把設定檔改成全部關閉。已經封鎖的來源會在到期時自動移除（或在處置記錄裡一鍵解除）；稽核日誌與處置記錄保留。"));
		if (!confirm(yes, "")) return 3;
		const char *args[2] = { "auto-set", "off" };
		char *out = NULL;
		int ar = rsp_run_admin(args, 2, &out);
		if (ar == 126 || ar == 127) { fprintf(stderr, "%s\n", _("沒有取得管理員權限（取消或沒有輸入密碼），沒有做任何事。")); free(out); return 1; }
		int ok = out && strstr(out, "RES\tok") != NULL;
		printf("%s\n", ok ? _("自動防護已關閉。") : _("沒有成功。"));
		free(out);
		return ok ? 0 : 1;
	}
	fprintf(stderr, "%s\n", _("用法：pomelo-doctor --respond status|enable|disable [--no-ban] [--no-notify] [--ban-fail 次數] [--ban-window 秒] [--ban-time 秒] [--allow IP,CIDR…] [--yes]"));
	return 2;
}

int dr_respond_cli(int argc, char **argv)
{
	if (argc >= 2 && !strcmp(argv[1], "--respond-admin")) return rsp_admin_main(argc - 2, argv + 2, stdout);
	if (argc >= 2 && !strcmp(argv[1], "--respond-auto-run")) return rsp_admin_main(1, (char *[]){ "auto-run" }, stdout);
	if (argc < 2) return -1;
	const char *a = argv[1];
	if (strncmp(a, "--respond", 9)) return -1;
	setlocale(LC_ALL, "");
	if (!strcmp(a, "--respond")) return cmd_respond(argc, argv);
	if (!strcmp(a, "--respond-targets")) return cmd_targets(argc, argv);
	if (!strcmp(a, "--respond-plan")) return cmd_plan_do(argc, argv, 0);
	if (!strcmp(a, "--respond-do")) return cmd_plan_do(argc, argv, 1);
	if (!strcmp(a, "--respond-undo")) return cmd_undo(argc, argv);
	if (!strcmp(a, "--respond-list")) return cmd_list(argc, argv);
	return -1;
}
