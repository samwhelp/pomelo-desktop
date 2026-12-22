/* SPDX-License-Identifier: GPL-3.0-or-later */
/* gui-respond.h — 入侵檢查卡片上的「處置」按鈕、確認視窗、處置紀錄與還原、自動防護開關（0.43）
 *
 * 規則（與 respond.h 同）：
 *  - 按鈕只出現在「這筆證據指出具體對象」的卡片上（rsp_offered）；按下去先預覽（會動到什麼、副作用、如何還原），不會直接做。
 *  - 確認視窗要用滑鼠按「確定處置」才算同意；Enter 鍵不算；超過 RSP_DIALOG_TIMEOUT 秒沒按＝自動拒絕。程式與小柚不能代按。
 *  - 按下確定後才經 pkexec 執行管理員那一份（polkit 每次都問密碼）；等密碼的時候在背景執行緒，畫面不卡。
 *  - 處置紀錄可一鍵還原；自動防護預設關閉，開啟與關閉都要確認，稽核日誌不能關。 */

#include "respond.h"

typedef struct {
	int on, kind;            /* kind：1 處置、2 還原、3 開啟自動防護、4 關閉自動防護 */
	int stage;               /* 0 等確認、1 執行中、2 結果 */
	time_t opened;
	int act, deep;
	char handle[17], obj[INTR_PATH], bind[64], rid[48];
	RPlan pl;
	char title[200], what[1700], side[900], undo[700];
	char res[900];
	int res_ok, can_kill9;
	RConf rc;
	IFind f;                 /* 強制結束要用同一筆發現重新預覽 */
} RqAsk;
static RqAsk rq;
static struct { pthread_t th; volatile int running, done; char *args[16]; int nargs; char *out; int rc; } rqj;
static RRec rq_recs[24];
static int rq_nrec, rq_loaded;
static RConf rq_conf;
static int rq_conf_have;

static int rq_modal_open(void) { return rq.on; }
static int rq_busy(void) { return rqj.running; }

static void rq_reload(void)
{
	rq_nrec = rsp_records(rq_recs, 24);
	rq_conf_have = rsp_conf_load(&rq_conf);
	rq_loaded = 1;
}

static void *rq_main(void *a)
{
	(void)a;
	rqj.rc = rsp_run_admin((const char *const *)rqj.args, rqj.nargs, &rqj.out);
	__atomic_store_n(&rqj.done, 1, __ATOMIC_RELEASE);
	return NULL;
}

static void rq_args_add(const char *s) { if (rqj.nargs < 15) rqj.args[rqj.nargs++] = strdup(s); }

static void rq_start_job(void)
{
	if (rqj.running) return;
	for (int i = 0; i < rqj.nargs; i++) { free(rqj.args[i]); rqj.args[i] = NULL; }
	rqj.nargs = 0; rqj.out = NULL; rqj.done = 0; rqj.rc = 0;
	if (rq.kind == 1) {
		rq_args_add("do");
		rq_args_add(rsp_act_name(rq.act));
		rq_args_add(rq.handle);
		if (rq.obj[0]) { rq_args_add("--obj"); rq_args_add(rq.obj); }
		if (rq.bind[0]) { rq_args_add("--bind"); rq_args_add(rq.bind); }
		if (rq.deep) rq_args_add("--deep");
	} else if (rq.kind == 2) {
		rq_args_add("restore");
		rq_args_add(rq.rid);
	} else if (rq.kind == 3) {
		char b[700];
		rq_args_add("auto-set");
		rq_args_add(rq.rc.ban_on ? "ban=1" : "ban=0");
		rq_args_add(rq.rc.notify_on ? "notify=1" : "notify=0");
		snprintf(b, sizeof b, "fail=%d", rq.rc.fail_count); rq_args_add(b);
		snprintf(b, sizeof b, "window=%d", rq.rc.window_s); rq_args_add(b);
		snprintf(b, sizeof b, "ttl=%d", rq.rc.ban_s); rq_args_add(b);
		snprintf(b, sizeof b, "allow=%s", rq.rc.allow); rq_args_add(b);
	} else {
		rq_args_add("auto-set");
		rq_args_add("off");
	}
	rq.stage = 1;
	rqj.running = 1;
	if (pthread_create(&rqj.th, NULL, rq_main, NULL)) { rqj.running = 0; rq.stage = 2; rq.res_ok = 0; snprintf(rq.res, sizeof rq.res, "%s", _("無法開始")); }
}

static int rq_tick(void)
{
	int ch = 0;
	if (rqj.running && __atomic_load_n(&rqj.done, __ATOMIC_ACQUIRE)) {
		pthread_join(rqj.th, NULL);
		rqj.running = 0;
		rq.stage = 2;
		rq.res_ok = 0;
		rq.can_kill9 = 0;
		const char *o = rqj.out ? rqj.out : "";
		const char *p = strstr(o, "RES\t");
		if (rqj.rc == 126 || rqj.rc == 127) snprintf(rq.res, sizeof rq.res, "%s", _("已取消（沒有取得管理員權限），沒有做任何事。"));
		else if (p) {
			char kind[16] = "", rid[64] = "", msg[800] = "";
			p += 4;
			const char *t1 = strchr(p, '\t');
			if (t1) {
				snprintf(kind, sizeof kind, "%.*s", (int)(t1 - p < 15 ? t1 - p : 15), p);
				const char *t2 = strchr(t1 + 1, '\t');
				if (t2) {
					snprintf(rid, sizeof rid, "%.*s", (int)(t2 - t1 - 1 < 63 ? t2 - t1 - 1 : 63), t1 + 1);
					snprintf(msg, sizeof msg, "%.*s", (int)strcspn(t2 + 1, "\n"), t2 + 1);
				}
			}
			rq.res_ok = !strcmp(kind, "ok");
			snprintf(rq.res, sizeof rq.res, "%s%s", rq.res_ok ? "" : _("沒有處置：\n"), msg);
			if (rq.res_ok && rq.kind == 1 && rq.act == RA_KILL && strstr(msg, "SIGTERM")) rq.can_kill9 = 1;
			if (rq.res_ok && rid[0] && rid[0] != '-' && (rq.kind == 1 && rq.pl.restorable)) {
				size_t l = strlen(rq.res);
				snprintf(rq.res + l, sizeof rq.res - l, "\n%s", _("可以在「處置」頁的「處置紀錄」按「還原」改回來。"));
			}
		} else snprintf(rq.res, sizeof rq.res, "%s", _("管理員那一份沒有回應，沒有確認結果；請到「處置」頁看處置紀錄。"));
		free(rqj.out);
		rqj.out = NULL;
		rq_reload();
		ch = 1;
	}
	if (rq.on && rq.stage == 0 && time(NULL) - rq.opened > RSP_DIALOG_TIMEOUT) {
		rq.on = 0;
		toast("%s", _("確認視窗逾時，沒有做任何事"));
		ch = 1;
	}
	if (rq.on) ch = 1;
	return ch || rqj.running;
}

/* ---------------------------------------------------------------- 開啟確認視窗 */

static void rq_open_plan(const IFind *f, int act, const char *obj, int deep)
{
	if (rq.on || rqj.running) return;
	memset(&rq, 0, sizeof rq);
	rq.f = *f;
	rq.act = act; rq.deep = deep; rq.kind = 1;
	rsp_handle(f, rq.handle);
	snprintf(rq.obj, sizeof rq.obj, "%s", obj ? obj : "");
	rsp_plan(f, act, obj, &rq.pl);
	rq.opened = time(NULL);
	snprintf(rq.title, sizeof rq.title, "%s", rq.pl.ok ? rq.pl.title : rsp_act_title(act));
	snprintf(rq.bind, sizeof rq.bind, "%s", rq.pl.bind);
	snprintf(rq.what, sizeof rq.what, "%s", rq.pl.ok ? rq.pl.what : rq.pl.refuse);
	snprintf(rq.side, sizeof rq.side, "%s", rq.pl.ok ? rq.pl.side : "");
	snprintf(rq.undo, sizeof rq.undo, "%s", rq.pl.ok ? rq.pl.undo : "");
	rq.on = 1;
}

static void rq_open_restore(const RRec *r)
{
	if (rq.on || rqj.running) return;
	memset(&rq, 0, sizeof rq);
	rq.kind = 2;
	snprintf(rq.rid, sizeof rq.rid, "%s", r->rid);
	rq.opened = time(NULL);
	char at[120];
	snprintf(at, sizeof at, "%s", rsp_act_title(r->act));
	{ size_t al = strlen(at); if (al > 3 && !strcmp(at + al - 3, "…")) at[al - 3] = 0; }
	snprintf(rq.title, sizeof rq.title, _("還原：%s"), at);
	snprintf(rq.what, sizeof rq.what, _("要還原的處置：%s\n對象：%s\n記錄代碼：%s\n%s"), at, r->obj, r->rid, r->note);
	snprintf(rq.side, sizeof rq.side, "%s", r->act == RA_BLOCKIP ? _("這個 IP 會恢復可以連線。") : _("會照備份把檔案、權限、帳號或服務改回處置之前的樣子；處置之後你自己改過的地方不會被蓋掉（遇到就停下來告訴你）。"));
	snprintf(rq.undo, sizeof rq.undo, "%s", _("還原也會寫進稽核日誌。"));
	rq.pl.ok = 1;
	rq.on = 1;
}

static void rq_open_auto(int enable)
{
	if (rq.on || rqj.running) return;
	memset(&rq, 0, sizeof rq);
	rq.kind = enable ? 3 : 4;
	rq.opened = time(NULL);
	rsp_conf_default(&rq.rc);
	if (enable) {
		RConf cur;
		rsp_conf_load(&cur);
		rq.rc = cur;
		rq.rc.ban_on = 1; rq.rc.notify_on = 1;
		snprintf(rq.title, sizeof rq.title, "%s", _("開啟自動防護"));
		snprintf(rq.what, sizeof rq.what, _("開啟之後，系統每隔幾分鐘會自動做兩件事（以管理員身分、由 systemd 計時器執行）：\n1. 暴力登入防護：同一個來源在 %d 秒內登入 SSH 失敗 %d 次，就用既有的 Pomelo 防火牆暫時封鎖這個 IP %d 秒，到期自動解除。永遠不封私有網段、你加入白名單的位址，以及現在連線進來的來源。\n2. 高風險偵測只通知：發現高風險的入侵跡象時只發通知，不會自動終止行程、隔離檔案或鎖定帳號（那些都要你自己按按鈕確認）。"),
			rq.rc.window_s, rq.rc.fail_count, rq.rc.ban_s);
		snprintf(rq.side, sizeof rq.side, "%s", _("風險：如果有人偽造你的來源位址連續送出失敗登入，你的位址可能被暫時封鎖（所以請把你常用的位址加進白名單：pomelo-doctor --respond enable --allow 位址）。封鎖有時限，不會永久。"));
		snprintf(rq.undo, sizeof rq.undo, "%s", _("隨時可以在這一頁按「全部關閉」；被封鎖的 IP 也可以在處置紀錄按「還原」解除。每次動作都會寫進稽核日誌，稽核日誌不能被關閉。"));
	} else {
		snprintf(rq.title, sizeof rq.title, "%s", _("關閉自動防護"));
		snprintf(rq.what, sizeof rq.what, "%s", _("停止自動防護的計時器並把設定改成全部關閉。已經封鎖的 IP 會照原定時間到期解除（也可以在處置紀錄按「還原」提早解除）。"));
		snprintf(rq.side, sizeof rq.side, "%s", _("關閉之後不會再自動封鎖暴力登入的來源，也不會再發自動防護的通知。"));
		snprintf(rq.undo, sizeof rq.undo, "%s", _("可以隨時再開啟。"));
	}
	rq.pl.ok = 1;
	rq.on = 1;
}

/* ---------------------------------------------------------------- 確認視窗 */

static void rq_draw_modal(cairo_t *cr)
{
	if (!rq.on) return;
	dr_fillc(cr, 0x000000, P.dark ? 0.55 : 0.32);
	cairo_rectangle(cr, 0, 0, W_, H_);
	cairo_fill(cr);
	double w = 640, pad = 24, lh = 20;
	char sec[40] = "";
	int left = RSP_DIALOG_TIMEOUT - (int)(time(NULL) - rq.opened);
	if (left < 0) left = 0;
	snprintf(sec, sizeof sec, _("%d 秒內沒按會自動取消"), left);
	char hd_[200];
	snprintf(hd_, sizeof hd_, "%s", rq.stage == 2 ? (rq.res_ok ? _("完成") : _("結果")) : rq.stage == 1 ? _("執行中…") : rq.pl.ok || rq.kind != 1 ? rq.title : _("這一項現在不能處置"));
	const char *body = rq.stage == 2 ? rq.res : rq.stage == 1 ? _("等待管理員密碼與執行結果…（關掉密碼視窗＝取消，不會做任何事）") : rq.what;
	double bh = para(cr, 0, 0, w - pad * 2, 13, P.text, lh, body, 0);
	double sh = rq.stage == 0 && rq.side[0] ? para(cr, 0, 0, w - pad * 2, 12.5, P.dim, 19, rq.side, 0) + 24 : 0;
	double uh = rq.stage == 0 && rq.undo[0] ? para(cr, 0, 0, w - pad * 2, 12.5, P.dim, 19, rq.undo, 0) + 24 : 0;
	double h = pad + 28 + 14 + bh + sh + uh + 34 + 36 + pad;
	if (h > H_ - 40) h = H_ - 40;
	double x = (W_ - w) / 2, y = (H_ - h) / 2;
	card(cr, x, y, w, h);
	txt(cr, x + pad, y + pad + 12, 17, 1, rq.kind == 1 && rq.stage == 0 && rq.pl.ok && (rq.act == RA_KILL9) ? P.bad : P.text, hd_);
	double yy = y + pad + 40;
	yy += para(cr, x + pad, yy, w - pad * 2, 13, P.text, lh, body, 1) + 6;
	if (rq.stage == 0 && rq.side[0]) {
		txt(cr, x + pad, yy + 9, 11.5, 1, P.warn, _("可能的副作用"));
		yy += 18;
		yy += para(cr, x + pad, yy, w - pad * 2, 12.5, P.dim, 19, rq.side, 1) + 6;
	}
	if (rq.stage == 0 && rq.undo[0]) {
		txt(cr, x + pad, yy + 9, 11.5, 1, P.accent, _("如何還原"));
		yy += 18;
		yy += para(cr, x + pad, yy, w - pad * 2, 12.5, P.dim, 19, rq.undo, 1) + 6;
	}
	double by = y + h - pad - 36, bw = 96;
	int old = modal_open;
	modal_open = 0;
	if (rq.stage == 0) {
		txt(cr, x + pad, by + 20, 12, 0, P.dim, sec);
		const char *ok = rq.kind == 1 ? (rq.act == RA_KILL9 ? _("確定強制結束") : _("確定處置")) : rq.kind == 2 ? _("確定還原") : rq.kind == 3 ? _("確定開啟") : _("確定關閉");
		double okw = btn_w(cr, ok) < 110 ? 110 : btn_w(cr, ok);
		int canok = rq.pl.ok;
		if (canok) {
			int clicked = button(cr, x + w - pad - okw, by, okw, 36, ok, rq.kind == 1 ? B_DANGER : B_PRIMARY);
			if (rsp_dialog_ok(clicked, rq.opened, time(NULL), RSP_DIALOG_TIMEOUT)) { rq_start_job(); pm_ui_redraw(U); }
			else if (clicked) { rq.on = 0; toast("%s", _("確認視窗逾時，沒有做任何事")); pm_ui_redraw(U); }
		}
		if (button(cr, x + w - pad - (canok ? okw + 12 + bw : bw), by, bw, 36, canok ? _("取消") : _("關閉"), B_NORMAL) || U->key == XK_Escape) { rq.on = 0; pm_ui_redraw(U); }
	} else if (rq.stage == 2) {
		double okw = 96;
		if (rq.can_kill9) {
			const char *k9 = _("強制結束…");
			double kw = btn_w(cr, k9);
			if (button(cr, x + w - pad - okw - 12 - kw, by, kw, 36, k9, B_DANGER)) {
				IFind f = rq.f;
				int dp = rq.deep;
				char ob[INTR_PATH];
				snprintf(ob, sizeof ob, "%s", rq.obj);
				rq.on = 0;
				rq_open_plan(&f, RA_KILL9, ob, dp);
				pm_ui_redraw(U);
			}
		}
		if (button(cr, x + w - pad - okw, by, okw, 36, _("關閉"), B_PRIMARY) || U->key == XK_Escape) { if (rq.on) rq.on = 0; pm_ui_redraw(U); }
	}
	modal_open = old;
	if (U->clicked) U->claimed = 1;
}

/* ---------------------------------------------------------------- 卡片上的處置按鈕 */

static int rq_card_rows(const IFind *f)
{
	int acts[RA_N];
	return rsp_offered(f, acts, RA_N) > 0 ? 1 : 0;
}

/* 畫（draw＝0 只量）一排處置按鈕；回傳用掉的高度（含間距） */
static double rq_card_buttons(cairo_t *cr, double x, double y, double w, const IFind *f, int deep, int draw)
{
	int acts[RA_N];
	int na = rsp_offered(f, acts, RA_N);
	if (na <= 0) return 0;
	if (!draw) return 62;
	txt(cr, x, y + 9, 11.5, 1, P.bad, _("處置（先預覽，你確認後才執行；大多可以還原）"));
	double bx = x, by = y + 20;
	for (int i = 0; i < na; i++) {
		RObj os[6];
		int no = rsp_objects(f, acts[i], os, 6);
		for (int k = 0; k < no; k++) {
			char lab[160];
			if (no > 1) {
				const char *v = os[k].val;
				const char *b = strrchr(v, '/');
				snprintf(lab, sizeof lab, "%s：%.24s", rsp_act_title(acts[i]), b && b[1] ? b + 1 : v);
			} else snprintf(lab, sizeof lab, "%s", rsp_act_title(acts[i]));
			double bw2 = btn_w(cr, lab);
			if (bx + bw2 > x + w) { bx = x; by += 38; }
			if (button(cr, bx, by, bw2, 32, lab, B_DANGER)) { rq_open_plan(f, acts[i], os[k].val, deep); pm_ui_redraw(U); }
			bx += bw2 + 8;
		}
	}
	return (by - y) + 42;
}

/* ---------------------------------------------------------------- 「處置」頁的紀錄與自動防護區塊 */

static double rq_page_block(cairo_t *cr, double x, double y, double w)
{
	if (!rq_loaded) rq_reload();
	double y0 = y;
	/* 處置紀錄 */
	int shown = rq_nrec > 6 ? 6 : rq_nrec;
	double h = 30 + 30 + (shown ? shown * 40 : 30) + 34;
	card(cr, x, y, w, h);
	txt(cr, x + 24, y + 30, 16, 1, P.text, _("處置紀錄與還原"));
	txt(cr, x + 24, y + 52, 12, 0, P.dim, _("在入侵檢查的卡片上按「處置」做過的事都在這裡；大多可以一鍵還原。稽核日誌 /var/lib/pomelo/respond/audit.log 不能被關閉。"));
	double yy = y + 70;
	if (!shown) txt(cr, x + 24, yy + 14, 13, 0, P.dim, _("還沒有處置過任何項目。"));
	for (int i = 0; i < shown; i++) {
		const RRec *r = &rq_recs[i];
		char tm[40], ln[400];
		struct tm t;
		localtime_r(&r->ts, &t);
		strftime(tm, sizeof tm, "%m-%d %H:%M", &t);
		const char *st = !strcmp(r->status, "done") ? _("已處置") : !strcmp(r->status, "restored") ? _("已還原") : !strcmp(r->status, "expired") ? _("已到期解除") : _("失敗");
		char at[120];
		snprintf(at, sizeof at, "%s", rsp_act_title(r->act));
		{ size_t al = strlen(at); if (al > 3 && !strcmp(at + al - 3, "…")) at[al - 3] = 0; }   /* 按鈕標籤結尾的「…」在清單裡不需要 */
		snprintf(ln, sizeof ln, "%s　%s　%s　（%s）", tm, at, r->obj, st);
		int canr = !strcmp(r->status, "done") && r->restorable;
		double bwr = canr ? btn_w(cr, _("還原")) : 0;
		txte(cr, x + 24, yy + 18, w - 48 - (canr ? bwr + 16 : 0), 13, 0, !strcmp(r->status, "done") ? P.text : P.dim, ln);
		if (canr && button(cr, x + w - 24 - bwr, yy + 2, bwr, 32, _("還原"), B_NORMAL)) { rq_open_restore(r); pm_ui_redraw(U); }
		yy += 40;
	}
	y += h + 14;
	/* 自動防護 */
	RConf c = rq_conf;
	int on = rq_conf_have && (c.ban_on || c.notify_on);
	double h2 = 164;
	card(cr, x, y, w, h2);
	txt(cr, x + 24, y + 30, 16, 1, P.text, _("自動防護（選用，預設關閉）"));
	char st[400];
	if (on) snprintf(st, sizeof st, _("目前：已開啟（暴力登入暫時封鎖：%s；高風險只通知：%s；連續失敗 %d 次、%d 秒內、封鎖 %d 秒）"), c.ban_on ? _("開") : _("關"), c.notify_on ? _("開") : _("關"), c.fail_count, c.window_s, c.ban_s);
	else snprintf(st, sizeof st, "%s", _("目前：關閉。"));
	txte(cr, x + 24, y + 54, w - 48, 13, 0, on ? P.accent : P.dim, st);
	para(cr, x + 24, y + 66, w - 48, 12.5, P.dim, 19, _("開啟後，系統會自動暫時封鎖暴力登入 SSH 的來源（到期自動解除，不封私有網段、白名單與現在連線的來源），並在發現高風險跡象時通知你。它不會自動終止行程、隔離檔案或鎖定帳號。"), 1);
	const char *b1 = on ? _("全部關閉…") : _("開啟…");
	double bw1 = btn_w(cr, b1);
	if (button(cr, x + 24, y + h2 - 50, bw1, 34, b1, on ? B_NORMAL : B_PRIMARY)) { rq_open_auto(!on); pm_ui_redraw(U); }
	y += h2 + 14;
	(void)rq_card_rows;
	return y - y0;
}
