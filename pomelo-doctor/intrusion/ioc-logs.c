/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ioc-logs.c — 日誌裡的「被攻擊證據」
 *
 *  A. 記憶體攻擊與崩潰痕跡：stack smashing、buffer overflow detected、double free、corrupted size、general protection、invalid opcode、
 *     CET（control protection／shadow stack／IBT）違規、SIGSEGV／SIGILL；同一程式短時間內重複崩潰（暴力猜 ASLR／canary 的形態）
 *  C. 提權嘗試：pkexec 的利用痕跡（CVE-2021-4034）、pkexec／sudo／su 的失敗與成功次數、短時間大量；audit／AppArmor／SELinux 拒絕突增
 *
 * 資料來源：journald、auth.log／secure、syslog／messages／kern.log、dmesg、audit.log（用日誌檢視器的索引，格式差異由它處理）。
 * 讀不到（沒有權限、沒有那個來源）時登記為「無法檢查」，不當作正常。
 * 誠實：這些只是日誌文字比對。日誌可以被入侵者刪除；程式有 bug 也會 segfault。多半是「值得看一眼」，不是定罪。 */
#include "ioc.h"
#include <ctype.h>

/* ---------------------------------------------------------------- 分類一行日誌 */
static const char *ci_strstr(const char *h, const char *n)
{
	size_t nl = strlen(n);
	for (; *h; h++) if (!strncasecmp(h, n, nl)) return h;
	return NULL;
}

/* 從「name[123]: segfault」、「traps: name[123] general…」、「Process 123 (name) of user」取程式名稱 */
static void prog_from(const char *ident, const char *msg, char *prog, size_t pn, int *pid)
{
	prog[0] = 0;
	if (pid) *pid = 0;
	const char *p = strstr(msg, "traps: ");
	if (p) {
		p += 7;
		size_t k = strcspn(p, "[ ");
		if (k && k < pn) { memcpy(prog, p, k); prog[k] = 0; if (pid && p[k] == '[') *pid = atoi(p + k + 1); return; }
	}
	p = strstr(msg, "segfault at");
	if (p) {
		/* 往回找「name[pid]:」（前面可能有 dmesg 的 [ 123.4] 時間） */
		const char *q = p;
		while (q > msg && (q[-1] == ' ' || q[-1] == ':')) q--;
		if (q > msg && q[-1] == ']') {
			const char *close = q - 1, *open = close;
			while (open > msg && *open != '[') open--;
			if (*open == '[' && open > msg) {
				const char *st = open;
				while (st > msg && st[-1] != ' ' && st[-1] != ':') st--;
				size_t k = (size_t)(open - st);
				if (k && k < pn) { memcpy(prog, st, k); prog[k] = 0; if (pid) *pid = atoi(open + 1); return; }
			}
		}
	}
	p = strstr(msg, "Process ");
	if (p) {
		const char *o = strchr(p, '(');
		const char *e = o ? strchr(o, ')') : NULL;
		if (o && e && e - o - 1 > 0 && (size_t)(e - o - 1) < pn) { memcpy(prog, o + 1, (size_t)(e - o - 1)); prog[e - o - 1] = 0; if (pid) *pid = atoi(p + 8); return; }
	}
	if (ident && *ident) snprintf(prog, pn, "%.*s", (int)pn - 1, ident);
	else snprintf(prog, pn, "?");
	char *br = strchr(prog, '[');
	if (br) *br = 0;
}

int ioc_log_classify(const char *ident, const char *msg, char *prog, size_t pn)
{
	char dummy[64];
	if (!prog) { prog = dummy; pn = sizeof dummy; }
	prog[0] = 0;
	if (!msg || !*msg) return IOCL_NONE;
	if (!ident) ident = "";
	int pk = !strcmp(ident, "pkexec") || strstr(msg, "pkexec");
	/* pkexec 利用（PwnKit）：利用程式用不合法的環境變數與參數呼叫 pkexec，pkexec 會把這兩種訊息寫進日誌 */
	if (pk && (strstr(msg, "The value for the SHELL variable was not found the /etc/shells file") || strstr(msg, "The value for environment variable") || strstr(msg, "contains suspicious content"))) { snprintf(prog, pn, "pkexec"); return IOCL_PKEXEC_EXPLOIT; }
	if (pk && (strstr(msg, "Error executing command as another user") || strstr(msg, "Not authorized") || strstr(msg, "authentication failure") || strstr(msg, "Error getting authority"))) { snprintf(prog, pn, "pkexec"); return IOCL_PKEXEC_FAIL; }
	int sudo = !strcmp(ident, "sudo") || !strcmp(ident, "sudoedit");
	if (sudo) {
		if (strstr(msg, "NOT in sudoers") || strstr(msg, "incorrect password attempt") || strstr(msg, "authentication failure") || strstr(msg, "not allowed to execute") || strstr(msg, "user NOT")) { snprintf(prog, pn, "sudo"); return IOCL_SUDO_FAIL; }
		if (strstr(msg, "COMMAND=")) { snprintf(prog, pn, "sudo"); return IOCL_SUDO_OK; }
	}
	if (!strcmp(ident, "su") || !strcmp(ident, "su-l")) {
		if (strstr(msg, "FAILED SU") || strstr(msg, "authentication failure") || strstr(msg, "FAILED su")) { snprintf(prog, pn, "su"); return IOCL_SU_FAIL; }
		if (strstr(msg, "Successful su") || strstr(msg, "session opened")) { snprintf(prog, pn, "su"); return IOCL_SUDO_OK; }
	}
	/* 強制存取控制的拒絕與審計異常 */
	if (strstr(msg, "apparmor=\"DENIED\"") || strstr(msg, "type=AVC") || strstr(msg, "avc:  denied") || strstr(msg, "type=ANOMALY") || strstr(msg, "audit: type=1400") || strstr(msg, "audit: type=1326")) {
		const char *pf = strstr(msg, "profile=\"");
		const char *cm = strstr(msg, "comm=\"");
		const char *pick = cm ? cm + 6 : pf ? pf + 9 : NULL;
		if (pick) { size_t k = strcspn(pick, "\""); if (k >= pn) k = pn - 1; memcpy(prog, pick, k); prog[k] = 0; }
		else snprintf(prog, pn, "?");
		return IOCL_MAC;
	}
	/* 記憶體攻擊／崩潰 */
	int cls = IOCL_NONE;
	if (strstr(msg, "control protection") || strstr(msg, "shadow stack") || strstr(msg, "Shadow stack") || ci_strstr(msg, "ibt violation") || ci_strstr(msg, "indirect branch tracking") || ci_strstr(msg, "CET violation") || strstr(msg, "#CP")) cls = IOCL_CET;
	else if (strstr(msg, "stack smashing detected") || strstr(msg, "buffer overflow detected") || strstr(msg, "double free") || strstr(msg, "corrupted size vs. prev_size") || strstr(msg, "corrupted double-linked list")
		|| strstr(msg, "malloc(): corrupted") || strstr(msg, "malloc(): invalid") || strstr(msg, "free(): invalid") || strstr(msg, "free(): corrupted") || strstr(msg, "munmap_chunk(): invalid")
		|| strstr(msg, "realloc(): invalid") || strstr(msg, "corrupted top size") || strstr(msg, "malloc_consolidate(): invalid") || strstr(msg, "free(): double free")) cls = IOCL_MEM;
	else if (strstr(msg, "general protection fault") || strstr(msg, "general protection ip:")) cls = IOCL_GPF;
	else if (strstr(msg, "trap invalid opcode") || strstr(msg, "invalid opcode:") || strstr(msg, "SIGILL") || strstr(msg, "Signal: 4 (ILL)")) cls = IOCL_ILL;
	else if (strstr(msg, " segfault at ") || strstr(msg, "SIGSEGV") || strstr(msg, "Signal: 11 (SEGV)")) cls = IOCL_SEGV;
	if (cls == IOCL_NONE) return IOCL_NONE;
	prog_from(ident, msg, prog, pn, NULL);
	if (!strncmp(prog, "kernel", 6) || (!strcmp(ident, "kernel") && !strstr(msg, "traps:") && !strstr(msg, "segfault at"))) snprintf(prog, pn, "kernel");
	return cls;
}

/* ---------------------------------------------------------------- 收集 */
typedef struct { int kind; time_t ts; char prog[40]; int pid; unsigned th; char text[200]; } Hit;
static Hit *HV;
static int nHV, capHV;
static int hits_ready;
static IView *LV;
static long loaded_lines;

static unsigned fnv(const char *s)
{
	unsigned h = 2166136261u;
	for (; *s; s++) { h ^= (unsigned char)*s; h *= 16777619u; }
	return h;
}

static void hit_add(int kind, time_t ts, const char *prog, const char *msg, int pid)
{
	if (nHV == capHV) { capHV = capHV ? capHV * 2 : 512; HV = realloc(HV, (size_t)capHV * sizeof *HV); }
	Hit *h = &HV[nHV++];
	memset(h, 0, sizeof *h);
	h->kind = kind; h->ts = ts;
	snprintf(h->prog, sizeof h->prog, "%s", prog);
	h->pid = kind == IOCL_MAC ? 0 : pid;
	h->th = fnv(msg);
	snprintf(h->text, sizeof h->text, "%.199s", msg);
	intr_utf8_fix(h->text);
}

static int hit_cmp(const void *a, const void *b)
{
	const Hit *x = a, *y = b;
	if (x->kind != y->kind) return x->kind - y->kind;
	int r = strcmp(x->prog, y->prog);
	if (r) return r;
	if (x->ts != y->ts) return x->ts < y->ts ? -1 : 1;
	if (x->pid != y->pid) return x->pid - y->pid;
	return x->th < y->th ? -1 : x->th > y->th;
}

void ioc_logs_cleanup(void)
{
	free(HV); HV = NULL; nHV = capHV = 0;
	if (LV) intr_view_free(LV);
	LV = NULL; hits_ready = 0; loaded_lines = 0;
}

static int count_kind(int kind) { int n = 0; for (int i = 0; i < nHV; i++) if (HV[i].kind == kind) n++; return n; }

static int log_collect(ICtx *c)
{
	if (hits_ready) return 0;
	hits_ready = 1;
	IFilter f;
	intr_filter_default(&f);
	int days = c->o->days > 7 ? c->o->days : 7;
	f.from = c->now - (time_t)days * DR_DAY;
	f.time_limit = c->o->light ? 4 : 30;
	f.journal_lines = c->o->light ? 30000 : 400000;
	f.max_lines = 600000;
	ISource srcs[LS_N];
	int ns = intr_sources(srcs, LS_N);
	unsigned mask = 0;
	int kern_ok = 0, auth_ok = 0, jd_admin = 0;
	for (int i = 0; i < ns; i++) {
		const ISource *s = &srcs[i];
		int ok = s->avail && !s->need_admin;
		if (s->id == LS_JOURNAL && s->avail && s->need_admin && !c->o->admin) jd_admin = 1;
		if (s->avail && s->need_admin && !c->o->admin) continue;
		if (!ok && !c->o->admin) continue;
		if (s->id == LS_JOURNAL || s->id == LS_KERN || s->id == LS_SYSLOG || s->id == LS_MESSAGES) { mask |= 1u << s->id; kern_ok = 1; }
		if (s->id == LS_AUTH || s->id == LS_SECURE) { mask |= 1u << s->id; auth_ok = 1; }
		if (s->id == LS_AUDIT) mask |= 1u << s->id;
	}
	/* dmesg 是核心環形緩衝：journald 只讀最近一部分時，它補上自開機以來的崩潰；重複的事件下面去重（時間差 2 秒內視為同一筆） */
	for (int i = 0; i < ns; i++) if (srcs[i].id == LS_DMESG && srcs[i].avail) { mask |= 1u << LS_DMESG; kern_ok = 1; }
	if (!mask) {
		ioc_unchecked(_("崩潰與記憶體攻擊痕跡、提權嘗試紀錄：沒有可讀的日誌（需要管理員，或系統沒有 journald／rsyslog）"));
		return -1;
	}
	if (jd_admin && !auth_ok) ioc_unchecked(_("journald 需要管理員（或加入 adm／systemd-journal 群組）才讀得到；auth.log 也讀不到"));
	if (!kern_ok) ioc_unchecked(_("核心訊息（segfault、general protection、CET）：讀不到 journald、kern.log、syslog、dmesg"));
	f.src_mask = mask;
	LV = intr_view_new();
	if (intr_view_load(LV, &f, NULL, c->o->cancel, NULL)) { intr_view_free(LV); LV = NULL; ioc_unchecked(_("日誌：讀取失敗或被取消")); return -1; }
	loaded_lines = intr_view_total(LV);
	{
		/* journald 很大時只讀最近一部分：誠實說明覆蓋到哪裡，更早的沒看 */
		long jl = 0;
		if (intr_view_partial(LV, &jl) && loaded_lines > 0) {
			ILine first;
			char tb[32], msg[200];
			if (!intr_view_raw(LV, 0, &first)) { snprintf(msg, sizeof msg, _("日誌只讀了最近 %ld 行（涵蓋到 %s），更早的崩潰與提權紀錄沒有看"), jl, ioc_ts(first.ts, tb, sizeof tb)); ioc_unchecked(msg); }
		}
	}
	for (long i = 0; i < loaded_lines; i++) {
		if (c->o->cancel && *c->o->cancel) break;
		ILine l;
		if (intr_view_raw(LV, i, &l)) continue;
		/* 先用便宜的字串過濾掉絕大多數行 */
		const char *t = l.text;
		if (!(strstr(t, "seg") || strstr(t, "SIG") || strstr(t, "smash") || strstr(t, "overflow") || strstr(t, "free") || strstr(t, "malloc") || strstr(t, "corrupt") || strstr(t, "protection") || strstr(t, "opcode") || strstr(t, "shadow") || strstr(t, "pkexec") || strstr(t, "sudo") || strstr(t, "su ") || strstr(t, "FAILED") || strstr(t, "apparmor") || strstr(t, "AVC") || strstr(t, "avc:") || strstr(t, "audit") || strstr(t, "ANOMALY") || strstr(t, "dumped core") || strstr(t, "IBT") || strstr(t, "ibt") || strstr(t, "Signal") || strstr(t, "#CP") || strstr(t, "branch") || strstr(t, "CET") || strstr(t, "COMMAND") || strstr(t, "session opened") || strstr(t, "authentication") || strstr(t, "Successful"))) continue;
		char prog[40];
		int k = ioc_log_classify(l.unit, l.text, prog, sizeof prog);
		if (k == IOCL_NONE) continue;
		{ int pid = 0; char pp[40]; prog_from(l.unit, l.text, pp, sizeof pp, &pid); hit_add(k, l.ts, prog, l.text, pid); }
	}
	qsort(HV, (size_t)nHV, sizeof *HV, hit_cmp);
	if (getenv("POMELO_IOC_TIME")) { char nm[24 * LS_N] = ""; char (*un)[24] = malloc(sizeof *un * LS_N); int k = intr_view_sources_used(LV, un, LS_N); for (int i = 0; i < k; i++) snprintf(nm + strlen(nm), sizeof nm - strlen(nm), "%s ", un[i]); free(un); fprintf(stderr, "ioc logs: 讀了 %ld 行（來源：%s）、命中 %d 筆（SEGV %d、MEM %d、CET %d、GPF %d、ILL %d、pkexec利用 %d、pkexec失敗 %d、sudo失敗 %d、su失敗 %d、sudo成功 %d、MAC %d）\n", loaded_lines, nm, nHV, count_kind(IOCL_SEGV), count_kind(IOCL_MEM), count_kind(IOCL_CET), count_kind(IOCL_GPF), count_kind(IOCL_ILL), count_kind(IOCL_PKEXEC_EXPLOIT), count_kind(IOCL_PKEXEC_FAIL), count_kind(IOCL_SUDO_FAIL), count_kind(IOCL_SU_FAIL), count_kind(IOCL_SUDO_OK), count_kind(IOCL_MAC)); }
	/* 去重：同一事件在 journald、kern.log、syslog、dmesg 各出現一次（時間可能差 1～2 秒） */
	int w = 0;
	for (int i = 0; i < nHV; i++) {
		int dup = 0;
		for (int j = w - 1; j >= 0 && j >= w - 6 && !dup; j--) {
			if (HV[j].kind != HV[i].kind || strcmp(HV[j].prog, HV[i].prog)) break;
			long dt = (long)(HV[i].ts - HV[j].ts);
			if (HV[i].pid ? (dt <= 2 && HV[j].pid == HV[i].pid) : (dt == 0 && !HV[j].pid && HV[j].th == HV[i].th)) dup = 1;
		}
		if (!dup) HV[w++] = HV[i];
	}
	nHV = w;
	return 0;
}

static void list_prog_counts(IFind *f, int kind_lo, int kind_hi, int maxn)
{
	/* 同一程式合併成「名稱 ×次數（最近時間）」 */
	char shown[8][40]; int cnt[8]; time_t last[8]; int n = 0, more = 0;
	for (int i = 0; i < nHV; i++) {
		if (HV[i].kind < kind_lo || HV[i].kind > kind_hi) continue;
		int j;
		for (j = 0; j < n; j++) if (!strcmp(shown[j], HV[i].prog)) break;
		if (j == n) { if (n >= maxn || n >= 8) { more++; continue; } snprintf(shown[n], sizeof shown[n], "%s", HV[i].prog); cnt[n] = 0; last[n] = 0; n++; }
		cnt[j]++;
		if (HV[i].ts > last[j]) last[j] = HV[i].ts;
	}
	for (int j = 0; j < n; j++) { char tb[32]; intr_add_evidence(f, "%s ×%d（%s %s）", shown[j], cnt[j], _("最近"), ioc_ts(last[j], tb, sizeof tb)); }
	if (more) intr_add_evidence(f, _("…還有 %d 筆其他程式"), more);
}

/* 單一事件的原文（最多 2 行當範例） */
static void sample_lines(IFind *f, int kind_lo, int kind_hi, int maxn)
{
	int shown = 0;
	for (int i = nHV - 1; i >= 0 && shown < maxn; i--) {
		if (HV[i].kind < kind_lo || HV[i].kind > kind_hi) continue;
		char tb[32];
		intr_add_evidence(f, "%s  %.150s", ioc_ts(HV[i].ts, tb, sizeof tb), HV[i].text);
		shown++;
	}
}

/* 以時間排序的任意一組 kind（沒有 prog 區分）視窗計數：用來找「短時間大量」 */
static int window_any(const int *kinds, int nk, int win, time_t *t0, time_t *t1)
{
	/* HV 以 kind、prog 排序；這裡重新收集時間戳再排 */
	time_t *ts = malloc((size_t)(nHV + 1) * sizeof *ts);
	int n = 0;
	for (int i = 0; i < nHV; i++) for (int k = 0; k < nk; k++) if (HV[i].kind == kinds[k]) { ts[n++] = HV[i].ts; break; }
	for (int i = 1; i < n; i++) { time_t v = ts[i]; int j = i - 1; while (j >= 0 && ts[j] > v) { ts[j + 1] = ts[j]; j--; } ts[j + 1] = v; if (n > 5000 && i > 5000) break; }
	int best = 0, lo = 0;
	for (int i = 0; i < n; i++) {
		while (ts[i] - ts[lo] > win) lo++;
		if (i - lo + 1 > best) { best = i - lo + 1; *t0 = ts[lo]; *t1 = ts[i]; }
	}
	free(ts);
	return best;
}


void ioc_logs_checks(ICtx *c)
{
	ioc_logs_cleanup();
	if (log_collect(c)) { ioc_logs_cleanup(); return; }
	char tb[32], tb2[32];
	/* ---- A1：CET 違規 ---- */
	int ncet = count_kind(IOCL_CET);
	if (ncet) {
		int priv = 0, benign = 1;
		for (int i = 0; i < nHV; i++) if (HV[i].kind == IOCL_CET) { if (ioc_is_priv_prog(HV[i].prog) || !strcmp(HV[i].prog, "kernel")) priv = 1; if (!ioc_is_jit_prog(HV[i].prog) && !ioc_is_dev_prog(HV[i].prog)) benign = 0; }
		IFind *f = intr_add(c->out, "intr.ioc.crash.cet", IC_KERNEL, priv ? DR_SEV_CRIT : benign ? DR_SEV_MED : DR_SEV_HIGH, priv ? 70 : benign ? 35 : 60);
		intr_set_title(f, _("日誌裡有 %d 筆 CET（控制流程保護）違規：有程式的返回位址或跳轉目標被改過"), ncet);
		snprintf(f->why, sizeof f->why, "%s", _("CET 的 shadow stack／IBT 會在程式的返回位址或間接跳轉目標被竄改時中斷程式——這正是 ROP／JOP 之類記憶體漏洞利用的特徵。正常軟體幾乎不會觸發；少數是舊版程式碼或 JIT 與 CET 不相容。"));
		list_prog_counts(f, IOCL_CET, IOCL_CET, 6);
		sample_lines(f, IOCL_CET, IOCL_CET, 2);
		snprintf(f->advice, sizeof f->advice, "%s", _("看是哪個程式：若是對外服務或特權程式，立刻保存日誌與證據、更新該軟體、檢查它的網路來源；若只是你剛裝的桌面軟體，回報給開發者。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("Wine、舊版 JIT 與少數遊戲、模擬器不相容 CET，會產生同樣的訊息；那種情形程式名稱會一直是同一個，而且是你自己執行的。"));
		intr_set_subject(f, "ioc-cet", 0);
		f->when = HV[nHV - 1].ts;
		for (int i = 0; i < nHV; i++) if (HV[i].kind == IOCL_CET) f->when = HV[i].ts;
	}
	/* ---- A1：記憶體損毀／GPF／invalid opcode ---- */
	int nmem = count_kind(IOCL_MEM), ngpf = count_kind(IOCL_GPF), nill = count_kind(IOCL_ILL);
	if (nmem + ngpf + nill) {
		int priv = 0, userprog = 0, onlyjit = 1, kern = 0;
		for (int i = 0; i < nHV; i++) {
			if (HV[i].kind != IOCL_MEM && HV[i].kind != IOCL_GPF && HV[i].kind != IOCL_ILL) continue;
			if (!strcmp(HV[i].prog, "kernel")) { kern = 1; continue; }
			if (ioc_allow("crash", HV[i].prog)) continue;
			if (ioc_is_priv_prog(HV[i].prog)) priv = 1; else userprog = 1;
			if (!ioc_is_jit_prog(HV[i].prog) && !ioc_is_dev_prog(HV[i].prog)) onlyjit = 0;
		}
		int n = nmem + ngpf + nill;
		int sev = DR_SEV_LOW, conf = 30;
		if (priv) { sev = nmem ? DR_SEV_HIGH : DR_SEV_MED; conf = nmem ? 65 : 45; }
		else if (nmem && !onlyjit) { sev = DR_SEV_MED; conf = 40; }
		else if (kern) { sev = DR_SEV_MED; conf = 35; }
		if (nmem >= 5 && !onlyjit) { if (sev < DR_SEV_HIGH) sev = DR_SEV_HIGH; conf = conf < 55 ? 55 : conf; }
		if (!priv && !kern && !nmem && n < 3) sev = DR_SEV_LOW;
		(void)userprog;
		IFind *f = intr_add(c->out, "intr.ioc.crash.mem", IC_KERNEL, sev, conf);
		intr_set_title(f, _("日誌裡有 %d 筆記憶體損毀或非法指令的崩潰紀錄（stack smashing／double free／general protection…）"), n);
		snprintf(f->why, sizeof f->why, "%s", _("這類訊息代表程式的記憶體被寫壞（緩衝區溢位、重複釋放、堆疊 canary 被蓋掉）或執行了不存在的指令。多半是程式 bug，但記憶體漏洞利用（含 ROP）在失敗時也會留下一模一樣的紀錄。若出現在 sshd、sudo、網頁伺服器這類對外或特權程式上，要當成可能的攻擊。"));
		list_prog_counts(f, IOCL_MEM, IOCL_ILL, 6);
		sample_lines(f, IOCL_MEM, IOCL_ILL, 2);
		snprintf(f->advice, sizeof f->advice, "%s", _("先看是哪個程式、什麼時間；對外服務或特權程式請更新到最新版、保存日誌，並看同時間有沒有陌生的登入或連線（日誌檢視器、時間線）。桌面軟體偶發的崩潰可以忽略。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("程式 bug、硬體記憶體錯誤、超頻、瀏覽器與 Java 的 JIT、除錯與測試過程都會產生同樣的訊息。同一個桌面程式偶發一兩次不用在意；可在 ioc-allow.tsv 以「crash<TAB>程式名」標為正常。"));
		intr_set_subject(f, "ioc-mem", 0);
		for (int i = 0; i < nHV; i++) if (HV[i].kind >= IOCL_MEM && HV[i].kind <= IOCL_ILL && HV[i].ts > f->when) f->when = HV[i].ts;
	}
	/* ---- A2：同一程式短時間重複崩潰 ---- */
	{
		/* 每個 prog 在 10 分鐘內的 segfault（含 GPF／ILL）數；逐一程式 */
		char done[16][40]; int nd = 0;
		for (int i = 0; i < nHV && nd < 16; i++) {
			int k = HV[i].kind;
			if (k != IOCL_SEGV && k != IOCL_GPF && k != IOCL_ILL) continue;
			int seen = 0;
			for (int j = 0; j < nd; j++) if (!strcmp(done[j], HV[i].prog)) seen = 1;
			if (seen || !strcmp(HV[i].prog, "kernel")) continue;
			/* 該程式所有崩潰類事件，以 10 分鐘視窗計 */
			time_t *ts = malloc((size_t)nHV * sizeof *ts);
			int n = 0, total = 0;
			for (int j = 0; j < nHV; j++) if ((HV[j].kind == IOCL_SEGV || HV[j].kind == IOCL_GPF || HV[j].kind == IOCL_ILL) && !strcmp(HV[j].prog, HV[i].prog)) { ts[n++] = HV[j].ts; total++; }
			for (int a = 1; a < n; a++) { time_t v = ts[a]; int b = a - 1; while (b >= 0 && ts[b] > v) { ts[b + 1] = ts[b]; b--; } ts[b + 1] = v; }
			int best = 0, lo = 0; time_t t0 = 0, t1 = 0;
			for (int a = 0; a < n; a++) { while (ts[a] - ts[lo] > 600) lo++; if (a - lo + 1 > best) { best = a - lo + 1; t0 = ts[lo]; t1 = ts[a]; } }
			free(ts);
			snprintf(done[nd++], sizeof done[0], "%s", HV[i].prog);
			int priv = ioc_is_priv_prog(HV[i].prog), jit = ioc_is_jit_prog(HV[i].prog), dev = ioc_is_dev_prog(HV[i].prog);
			int th = priv ? 8 : 15;
			if (best < th || ioc_allow("crash", HV[i].prog)) continue;
			int sev = priv ? (best >= 30 ? DR_SEV_CRIT : DR_SEV_HIGH) : (best >= 40 ? DR_SEV_MED : DR_SEV_LOW);
			int conf = priv ? (best >= 30 ? 75 : 60) : 30;
			if (jit || dev) { sev = DR_SEV_LOW; conf = 20; }
			IFind *f = intr_add(c->out, "intr.ioc.crash.repeat", IC_KERNEL, sev, conf);
			intr_set_title(f, _("程式「%s」在 %d 分鐘內連續崩潰 %d 次"), HV[i].prog, (int)((t1 - t0) / 60) + 1, best);
			snprintf(f->why, sizeof f->why, "%s", _("暴力猜測位址隨機化（ASLR）或堆疊 canary 的典型樣子：一個會自己分出子行程的伺服器（sshd、網頁伺服器），攻擊者一次次試不同的位址，每猜錯一次子行程就崩潰一次。次數越多、程式越對外，越可疑。"));
			intr_add_evidence(f, "%s ×%d，%s ～ %s（%s ×%d）", HV[i].prog, best, ioc_ts(t0, tb, sizeof tb), ioc_ts(t1, tb2, sizeof tb2), _("這段期間共崩潰"), total);
			for (int j = nHV - 1, s = 0; j >= 0 && s < 1; j--) if (!strcmp(HV[j].prog, HV[i].prog) && (HV[j].kind == IOCL_SEGV || HV[j].kind == IOCL_GPF || HV[j].kind == IOCL_ILL)) { intr_add_evidence(f, "%.180s", HV[j].text); s++; }
			snprintf(f->advice, sizeof f->advice, "%s", _("若是對外服務：立刻看那段時間的連線來源（防火牆與連線紀錄），先封鎖來源 IP 或暫時關閉服務，更新軟體，並保存日誌。若是你自己的程式，檢查是不是它 bug 造成迴圈重啟。"));
			snprintf(f->fp, sizeof f->fp, "%s", _("服務因設定或相依檔案錯誤而被 systemd 反覆重啟、瀏覽器分頁壞掉、模糊測試與壓力測試，都會短時間連續崩潰；那種情形每次崩潰的位址通常相同。"));
			intr_set_subject(f, HV[i].prog, 0);
			f->when = t1;
		}
	}
	/* ---- A：崩潰概況（資訊） ---- */
	int nsegv = count_kind(IOCL_SEGV);
	if (nsegv) {
		IFind *f = intr_add(c->out, "intr.ioc.crash.summary", IC_KERNEL, DR_SEV_INFO, 100);
		intr_set_title(f, _("最近有 %d 次程式崩潰（SIGSEGV）的紀錄，沒有重複崩潰的程式"), nsegv);
		snprintf(f->why, sizeof f->why, "%s", _("偶發的崩潰多半是程式 bug，本身不是入侵跡象；這裡列出來讓你知道哪些程式不穩定。若同一個程式短時間大量崩潰，會另外出現「連續崩潰」那一項。"));
		list_prog_counts(f, IOCL_SEGV, IOCL_SEGV, 6);
		snprintf(f->fp, sizeof f->fp, "%s", _("桌面軟體、遊戲、測試程式偶發崩潰很常見。"));
		intr_set_subject(f, "ioc-segv-summary", 0);
	}
	/* ---- C：pkexec 利用痕跡 ---- */
	int nex = count_kind(IOCL_PKEXEC_EXPLOIT);
	if (nex) {
		IFind *f = intr_add(c->out, "intr.ioc.pkexec.exploit", IC_KERNEL, DR_SEV_CRIT, 80);
		intr_set_title(f, _("日誌裡有 %d 筆 pkexec 被用不正常的環境呼叫的紀錄（CVE-2021-4034「PwnKit」利用程式的特徵）"), nex);
		snprintf(f->why, sizeof f->why, "%s", _("PwnKit 利用程式會用空的參數與刻意構造的環境變數呼叫 pkexec，pkexec 因此寫下「The value for the SHELL variable was not found」或「contains suspicious content」。正常使用幾乎不會出現——有人在這台機器上試過本機提權。"));
		sample_lines(f, IOCL_PKEXEC_EXPLOIT, IOCL_PKEXEC_EXPLOIT, 3);
		snprintf(f->advice, sizeof f->advice, "%s", _("先確認 polkit 已更新到修補版（見「已知漏洞暴露」），再看那個時間點是誰登入、跑了什麼（日誌檢視器、時間線）；已更新前就出現的話，要當成可能已被提權，用證據包保存並從乾淨環境檢查。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("你自己或資安人員為了驗證修補而執行過公開的測試程式時，也會留下同樣紀錄。"));
		intr_set_subject(f, "ioc-pkexec-exploit", 0);
		for (int i = 0; i < nHV; i++) if (HV[i].kind == IOCL_PKEXEC_EXPLOIT) f->when = HV[i].ts;
	}
	/* ---- C：提權失敗與成功次數 ---- */
	{
		int npk = count_kind(IOCL_PKEXEC_FAIL), nsu = count_kind(IOCL_SUDO_FAIL), nsf = count_kind(IOCL_SU_FAIL);
		if (npk + nsu + nsf) {
			int sev = DR_SEV_LOW, conf = 25;
			if (npk >= 3 || nsu >= 5 || nsf >= 5) { sev = DR_SEV_MED; conf = 40; }
			time_t t0 = 0, t1 = 0;
			static const int fk[] = { IOCL_PKEXEC_FAIL, IOCL_SUDO_FAIL, IOCL_SU_FAIL };
			int burst = window_any(fk, 3, 600, &t0, &t1);
			if (burst >= 10 || npk + nsu + nsf >= 40) { sev = DR_SEV_HIGH; conf = 55; }
			IFind *f = intr_add(c->out, "intr.ioc.privfail", IC_KERNEL, sev, conf);
			intr_set_title(f, _("最近有 %d 次提權失敗的紀錄（pkexec %d、sudo %d、su %d）"), npk + nsu + nsf, npk, nsu, nsf);
			snprintf(f->why, sizeof f->why, "%s", _("有人（或某個程式）想用 sudo、su、pkexec 取得 root 但被拒絕：\"NOT in sudoers\"、密碼錯誤、\"Error executing command as another user\"。偶爾打錯密碼很正常；短時間大量嘗試，是入侵後在試提權或猜密碼的樣子。"));
			if (npk) intr_add_evidence(f, "pkexec ×%d", npk);
			if (nsu) intr_add_evidence(f, "sudo ×%d", nsu);
			if (nsf) intr_add_evidence(f, "su ×%d", nsf);
			if (burst >= 5) intr_add_evidence(f, _("最密集：10 分鐘內 %d 次（%s ～ %s）"), burst, ioc_ts(t0, tb, sizeof tb), ioc_ts(t1, tb2, sizeof tb2));
			sample_lines(f, IOCL_PKEXEC_FAIL, IOCL_SU_FAIL, 2);
			snprintf(f->advice, sizeof f->advice, "%s", _("看是誰、從哪裡：用日誌檢視器看那個時間前後有沒有陌生的 SSH 登入；你自己的帳號打錯密碼就不用處理。不認得的帳號大量失敗，請改密碼並檢查登入來源。"));
			snprintf(f->fp, sizeof f->fp, "%s", _("打錯密碼、腳本或自動化工具用錯帳號、一般使用者不小心執行 sudo，都會留下紀錄；次數少而且是你自己的帳號通常不是問題。"));
			intr_set_subject(f, "ioc-privfail", 0);
			f->when = t1;
		}
		int nok = count_kind(IOCL_SUDO_OK);
		if (nok >= 60) {
			time_t t0 = 0, t1 = 0;
			static const int ok[] = { IOCL_SUDO_OK };
			int b = window_any(ok, 1, 300, &t0, &t1);
			if (b >= 60) {
				IFind *f = intr_add(c->out, "intr.ioc.privburst", IC_KERNEL, DR_SEV_LOW, 25);
				intr_set_title(f, _("5 分鐘內有 %d 次 sudo／su 提權成功的紀錄（短時間大量）"), b);
				snprintf(f->why, sizeof f->why, "%s", _("短時間大量以 root 執行指令，可能是自動化腳本、安裝程式，也可能是入侵者拿到殼層後在逐項探索與動手。"));
				intr_add_evidence(f, "%s ～ %s", ioc_ts(t0, tb, sizeof tb), ioc_ts(t1, tb2, sizeof tb2));
				snprintf(f->advice, sizeof f->advice, "%s", _("確認那段時間你有沒有在跑自動化、安裝或維護腳本；沒有的話，用日誌檢視器看那些 sudo 指令的內容。"));
				snprintf(f->fp, sizeof f->fp, "%s", _("套件安裝、Ansible 之類的自動化工具、桌面程式反覆呼叫 sudo，都會造成短時間大量成功紀錄。"));
				intr_set_subject(f, "ioc-privburst", 0);
				f->when = t1;
			}
		}
	}
	/* ---- C：MAC 拒絕突增 ---- */
	{
		static const int mk[] = { IOCL_MAC };
		time_t t0 = 0, t1 = 0;
		int nm = count_kind(IOCL_MAC);
		int b = nm >= 200 ? window_any(mk, 1, 600, &t0, &t1) : 0;
		if (b >= 200) {
			IFind *f = intr_add(c->out, "intr.ioc.macburst", IC_KERNEL, b >= 1000 ? DR_SEV_HIGH : DR_SEV_MED, b >= 1000 ? 45 : 30);
			intr_set_title(f, _("10 分鐘內有 %d 筆 AppArmor／SELinux／audit 拒絕紀錄（突增）"), b);
			snprintf(f->why, sizeof f->why, "%s", _("強制存取控制（AppArmor、SELinux）拒絕了大量操作：被限制的程式一直在做它不該做的事——可能是程式被利用後在試探系統，也可能只是設定檔過時。"));
			list_prog_counts(f, IOCL_MAC, IOCL_MAC, 5);
			intr_add_evidence(f, "%s ～ %s", ioc_ts(t0, tb, sizeof tb), ioc_ts(t1, tb2, sizeof tb2));
			snprintf(f->advice, sizeof f->advice, "%s", _("看是哪個程式（上面的名稱）。如果是你剛裝或剛更新的軟體，多半是設定檔問題；如果是網路服務或不認得的程式，請保存日誌並檢查它的來源。"));
			snprintf(f->fp, sizeof f->fp, "%s", _("snap／Flatpak 應用程式、剛升級的系統、第一次啟動新服務，常一口氣產生幾百筆拒絕紀錄。"));
			intr_set_subject(f, "ioc-macburst", 0);
			f->when = t1;
		}
	}
	/* 沒有資料時的誠實說明：有載入但完全沒有任何來源行（例如日誌是空的） */
	if (loaded_lines == 0) ioc_unchecked(_("日誌是空的，沒有可比對的紀錄（可能被清除，或剛開機、剛換新日誌）"));
}
