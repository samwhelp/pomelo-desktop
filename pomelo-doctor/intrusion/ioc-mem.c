/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ioc-mem.c — 記憶體攻擊的「環境」證據：ASLR 被關掉、特權程式的 coredump、可執行的堆疊與 rwx 記憶體區段
 *
 * 這三項不是「已被攻擊」的證明，而是「攻擊比較容易成功」或「曾經有程式被打崩潰」的跡象：
 *   ASLR 關閉 → 攻擊者不用猜位址，ROP 鏈可以直接用固定位址；
 *   coredump  → 特權或網路服務崩潰時留下的檔案（攻擊失敗的殘骸）；
 *   rwx 區段  → 堆疊或堆積可寫又可執行，shellcode 可以直接跑；瀏覽器／Java／Node 的 JIT 也會有，所以有白名單。 */
#include "ioc.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>

/* ---------------------------------------------------------------- ASLR */
static void check_aslr(ICtx *c)
{
	char p[INTR_PATH];
	char *t = intr_slurp_max(intr_R(p, sizeof p, "/proc/sys/kernel/randomize_va_space"), 16, NULL);
	if (!t) { ioc_unchecked(_("ASLR 狀態（/proc/sys/kernel/randomize_va_space 讀不到）")); return; }
	int v = atoi(t);
	free(t);
	char *cl = intr_slurp_max(intr_R(p, sizeof p, "/proc/cmdline"), 4096, NULL);
	int norand = 0;
	if (cl) {
		for (char *q = cl; (q = strstr(q, "norandmaps")); q += 10) if ((q == cl || q[-1] == ' ') && (q[10] == 0 || q[10] == ' ' || q[10] == '\n')) norand = 1;
		free(cl);
	}
	if (v >= 2 && !norand) return;
	int off = v == 0 || norand;
	IFind *f = intr_add(c->out, "intr.ioc.aslr", IC_KERNEL, off ? DR_SEV_HIGH : DR_SEV_MED, off ? 85 : 70);
	if (off) intr_set_title(f, "%s", _("位址空間隨機化（ASLR）被關閉"));
	else intr_set_title(f, _("位址空間隨機化（ASLR）只開了一部分（randomize_va_space = %d）"), v);
	snprintf(f->why, sizeof f->why, "%s", _("ASLR 讓每次執行的程式、函式庫、堆疊位址都不一樣，是擋 ROP 與緩衝區溢位利用的基本防線。關掉之後攻擊者能用固定位址，記憶體漏洞變得很好用；入侵後為了讓自己的利用程式穩定，有人會順手關掉它。"));
	intr_add_evidence(f, "kernel.randomize_va_space = %d%s", v, norand ? _("；開機參數有 norandmaps") : "");
	snprintf(f->advice, sizeof f->advice, "%s", _("把 kernel.randomize_va_space 設回 2（sysctl -w kernel.randomize_va_space=2，並檢查 /etc/sysctl.conf、/etc/sysctl.d、開機參數有沒有 norandmaps）；想一下是誰、什麼時候關掉的。"));
	snprintf(f->fp, sizeof f->fp, "%s", _("為了除錯或相容很舊的軟體（某些舊資料庫、嵌入式工具鏈），管理員可能刻意關閉；那種情形請改成只對單一程式用 setarch -R。"));
	intr_set_subject(f, "aslr", 0);
	char sp[INTR_PATH];
	struct stat st;
	f->when = !stat(intr_R(sp, sizeof sp, "/etc/sysctl.conf"), &st) ? st.st_mtime : 0;
}

/* ---------------------------------------------------------------- coredump */
static int all_digits(const char *s) { if (!*s) return 0; for (; *s; s++) if (!isdigit((unsigned char)*s)) return 0; return 1; }

typedef struct { char comm[48]; int uid; int pid; time_t ts; } Core;

/* core.COMM.UID.BOOTID.PID.USEC.zst（comm 可能含點：從右邊切） */
static int parse_core_name(const char *name, Core *o)
{
	if (strncmp(name, "core.", 5)) return 0;
	char b[256];
	snprintf(b, sizeof b, "%s", name + 5);
	char *tok[16]; int n = 0;
	for (char *s = b; n < 16; ) { tok[n++] = s; char *d = strchr(s, '.'); if (!d) break; *d = 0; s = d + 1; }
	int e = n - 1;
	if (e >= 0 && !all_digits(tok[e]) && e >= 5) e--;        /* 去掉副檔名 zst／xz／lz4 */
	if (e < 4) return 0;
	if (!all_digits(tok[e]) || !all_digits(tok[e - 1])) return 0;
	o->ts = (time_t)(strtoull(tok[e], NULL, 10) / 1000000ULL);
	o->pid = atoi(tok[e - 1]);
	o->uid = atoi(tok[e - 3]);
	size_t used = 0;
	o->comm[0] = 0;
	for (int i = 0; i < e - 3; i++) used += (size_t)snprintf(o->comm + used, sizeof o->comm - used, "%s%s", i ? "." : "", tok[i]);
	return 1;
}

static void check_coredump(ICtx *c)
{
	static const char *dirs[] = { "/var/lib/systemd/coredump", "/var/crash", "/var/lib/apport/coredump" };
	Core cores[64]; int nc = 0, denied = 0, exist = 0;
	time_t cut = c->now - (time_t)(c->o->days > 14 ? c->o->days : 14) * DR_DAY;
	for (size_t i = 0; i < LEN(dirs); i++) {
		char full[INTR_PATH];
		intr_R(full, sizeof full, dirs[i]);
		DIR *d = opendir(full);
		if (!d) { if (errno == EACCES) denied = 1; continue; }
		exist = 1;
		struct dirent *e;
		while ((e = readdir(d)) && nc < 64) {
			Core k;
			memset(&k, 0, sizeof k);
			char fp[INTR_PATH + 300];
			snprintf(fp, sizeof fp, "%s/%s", full, e->d_name);
			if (parse_core_name(e->d_name, &k)) { if (k.ts < cut) continue; cores[nc++] = k; continue; }
			/* apport：_usr_bin_sshd.0.crash（路徑的 / 換成 _，第二欄是 uid） */
			size_t l = strlen(e->d_name);
			if (l > 6 && !strcmp(e->d_name + l - 6, ".crash") && e->d_name[0] == '_') {
				char b[256];
				snprintf(b, sizeof b, "%s", e->d_name);
				b[l - 6] = 0;
				char *dot = strrchr(b, '.');
				if (!dot) continue;
				k.uid = atoi(dot + 1);
				*dot = 0;
				const char *base = strrchr(b, '_');
				snprintf(k.comm, sizeof k.comm, "%s", base ? base + 1 : b);
				struct stat st;
				k.ts = !lstat(fp, &st) ? st.st_mtime : 0;
				if (k.ts < cut) continue;
				cores[nc++] = k;
			}
		}
		closedir(d);
	}
	if (denied && !exist) { ioc_unchecked(_("coredump（/var/lib/systemd/coredump 需要管理員才讀得到）")); return; }
	if (!nc) return;
	/* 只看特權（root）或特權／網路服務；一般使用者的桌面程式崩潰不算 */
	int npriv = 0, nsetuid = 0, same_max = 0;
	char list[560] = "";
	time_t last = 0;
	for (int i = 0; i < nc; i++) {
		int priv = cores[i].uid == 0 || ioc_is_priv_prog(cores[i].comm);
		if (!priv || ioc_allow("crash", cores[i].comm)) continue;
		npriv++;
		if (cores[i].ts > last) last = cores[i].ts;
		static const char *const su[] = { "sudo", "sudoedit", "su", "pkexec", "passwd", "mount", "umount", "chsh", "chfn", "newgrp", "gpasswd", "polkit-agent-h", "login", NULL };
		for (int k = 0; su[k]; k++) if (!strcmp(cores[i].comm, su[k])) { nsetuid++; break; }
		int same = 0;
		for (int j = 0; j < nc; j++) if (!strcmp(cores[j].comm, cores[i].comm)) same++;
		if (same > same_max) same_max = same;
		char tb[32];
		if (strlen(list) < sizeof list - 120) snprintf(list + strlen(list), sizeof list - strlen(list), "%s%s（uid %d、PID %d、%s）", list[0] ? "\n" : "", cores[i].comm, cores[i].uid, cores[i].pid, ioc_ts(cores[i].ts, tb, sizeof tb));
	}
	if (!npriv) return;
	int sev = nsetuid ? DR_SEV_HIGH : same_max >= 5 ? DR_SEV_HIGH : DR_SEV_MED;
	IFind *f = intr_add(c->out, "intr.ioc.coredump", IC_KERNEL, sev, nsetuid ? 65 : same_max >= 5 ? 55 : 40);
	intr_set_title(f, _("有 %d 個特權程式或網路服務的 coredump（崩潰時留下的記憶體傾印）"), npriv);
	snprintf(f->why, sizeof f->why, "%s", _("sudo、su、pkexec、sshd、網頁伺服器這類特權或對外的程式崩潰並留下 coredump，是記憶體漏洞利用失敗時最典型的殘骸（Baron Samedit、PwnKit 的利用程式在不符合的版本上就會這樣）。coredump 裡可能含密碼與金鑰，請妥善保存、不要外傳。"));
	snprintf(f->evidence, sizeof f->evidence, "%s", list);
	snprintf(f->advice, sizeof f->advice, "%s", _("用 coredumpctl info 看崩潰的指令列與時間，對照日誌檢視器同時間的登入；先別刪除，建立證據包保存。更新該程式到最新版。"));
	snprintf(f->fp, sizeof f->fp, "%s", _("服務自身的 bug、記憶體不足或硬體問題也會讓特權服務崩潰；同一個服務只有一兩次、而且升級或重啟前後發生，多半是 bug。"));
	intr_set_subject(f, "ioc-coredump", 0);
	f->when = last;
}

/* ---------------------------------------------------------------- rwx 區段 */
typedef struct { int pid, uid; char comm[24]; char exe[256]; int stack, heap, anon, memfd, file; } Rwx;

static int numeric(const char *s) { return all_digits(s); }

static void check_rwx(ICtx *c)
{
	if (!c->o->deep || c->o->light) return;
	char proc[INTR_PATH];
	intr_R(proc, sizeof proc, "/proc");
	DIR *d = opendir(proc);
	if (!d) { ioc_unchecked(_("rwx 記憶體區段（/proc 讀不到）")); return; }
	struct dirent *e;
	Rwx *v = NULL; int nv = 0, cap = 0, unreadable = 0, scanned = 0;
	while ((e = readdir(d))) {
		if (!numeric(e->d_name)) continue;
		if (c->o->cancel && *c->o->cancel) break;
		char path[INTR_PATH + 64];
		snprintf(path, sizeof path, "%s/%s/maps", proc, e->d_name);
		FILE *fm = fopen(path, "r");
		if (!fm) { if (errno == EACCES) unreadable++; continue; }
		scanned++;
		Rwx r;
		memset(&r, 0, sizeof r);
		r.pid = atoi(e->d_name);
		char line[1024];
		while (fgets(line, sizeof line, fm)) {
			/* 位址 權限 偏移 裝置 inode 路徑 */
			char *sp = strchr(line, ' ');
			if (!sp || strncmp(sp + 1, "rwx", 3)) continue;
			char *pathcol = sp;
			for (int k = 0; k < 4 && pathcol; k++) { pathcol = strchr(pathcol + 1, ' '); }
			while (pathcol && *pathcol == ' ') pathcol++;
			if (pathcol) pathcol[strcspn(pathcol, "\n")] = 0;
			if (!pathcol || !*pathcol) r.anon++;
			else if (!strcmp(pathcol, "[stack]")) r.stack++;
			else if (!strcmp(pathcol, "[heap]")) r.heap++;
			else if (!strncmp(pathcol, "/memfd:", 7)) r.memfd++;
			else if (!strncmp(pathcol, "[", 1)) continue;   /* [vdso] 之類，不算 */
			else r.file++;
		}
		fclose(fm);
		if (!(r.stack + r.heap + r.anon + r.memfd + r.file)) continue;
		char sp2[INTR_PATH + 64], buf[256];
		snprintf(sp2, sizeof sp2, "%s/%s/comm", proc, e->d_name);
		FILE *fc = fopen(sp2, "r");
		if (fc) { if (fgets(r.comm, sizeof r.comm, fc)) r.comm[strcspn(r.comm, "\n")] = 0; fclose(fc); }
		snprintf(sp2, sizeof sp2, "%s/%s/exe", proc, e->d_name);
		ssize_t l = readlink(sp2, r.exe, sizeof r.exe - 1);
		if (l > 0) r.exe[l] = 0; else r.exe[0] = 0;
		snprintf(sp2, sizeof sp2, "%s/%s/status", proc, e->d_name);
		fc = fopen(sp2, "r");
		while (fc && fgets(buf, sizeof buf, fc)) if (!strncmp(buf, "Uid:", 4)) { r.uid = atoi(buf + 4); break; }
		if (fc) fclose(fc);
		if (nv == cap) { cap = cap ? cap * 2 : 32; v = realloc(v, (size_t)cap * sizeof *v); }
		v[nv++] = r;
	}
	closedir(d);
	if (unreadable > 0 && !c->o->admin && geteuid() != 0) ioc_unchecked(_("其他使用者的行程記憶體映射（rwx 區段）：需要管理員才讀得到"));
	c->nproc += scanned;
	/* 分類：有 JIT 白名單且執行檔在系統目錄 → 已知；使用者白名單 → 已知 */
	char known[300] = "", stk[500] = "", anon[500] = "";
	int nknown = 0, nstk = 0, nanon = 0, stk_root = 0, anon_root = 0;
	for (int i = 0; i < nv; i++) {
		Rwx *r = &v[i];
		int benign = ((ioc_is_jit_prog(r->comm) || ioc_is_jit_prog(intr_base(r->exe))) && ioc_is_sysexe(r->exe)) || ioc_allow("rwx", r->comm);
		if (benign) {
			nknown++;
			if (strlen(known) < sizeof known - 50 && !strstr(known, r->comm)) snprintf(known + strlen(known), sizeof known - strlen(known), "%s%s", known[0] ? "、" : "", r->comm);
			continue;
		}
		char one[200];
		const char *kind = r->stack ? _("堆疊可執行") : r->heap ? _("堆積可執行") : r->memfd ? _("memfd 可執行") : r->anon ? _("匿名記憶體可執行") : _("檔案映射可寫可執行");
		snprintf(one, sizeof one, "PID %d %s%s%s（uid %d）— %s", r->pid, r->comm, r->exe[0] ? " " : "", r->exe, r->uid, kind);
		if (r->stack) { nstk++; if (r->uid == 0 || ioc_is_priv_prog(r->comm)) stk_root++; if (strlen(stk) < sizeof stk - 220) snprintf(stk + strlen(stk), sizeof stk - strlen(stk), "%s%s", stk[0] ? "\n" : "", one); }
		else { nanon++; if (r->uid == 0 || ioc_is_priv_prog(r->comm)) anon_root++; if (strlen(anon) < sizeof anon - 220) snprintf(anon + strlen(anon), sizeof anon - strlen(anon), "%s%s", anon[0] ? "\n" : "", one); }
	}
	if (nstk) {
		IFind *f = intr_add(c->out, "intr.ioc.rwx.stack", IC_PROC, stk_root ? DR_SEV_HIGH : DR_SEV_MED, stk_root ? 60 : 45);
		intr_set_title(f, _("有 %d 個行程的堆疊是「可寫又可執行」"), nstk);
		snprintf(f->why, sizeof f->why, "%s", _("現代程式的堆疊只能讀寫、不能執行（NX）。堆疊可執行代表攻擊者放進堆疊的程式碼（shellcode）可以直接跑；也可能是很舊或編譯時要求「可執行堆疊」的程式，或被人用 execstack 改過。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", stk);
		snprintf(f->advice, sizeof f->advice, "%s", _("確認這個程式是你知道的（舊的商用軟體、嵌套函式的程式）。不認得、尤其是 root 或網路服務，請保存證據並檢查它的來源；用 readelf -lW 看它的 GNU_STACK 是不是 RWE。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("某些舊版專有程式、Wine、使用 GCC 嵌套函式的程式、部分 Java／Mono 的原生函式庫需要可執行堆疊。瀏覽器與 Java 的 JIT 屬於匿名記憶體，不是這一項。可在 ioc-allow.tsv 以「rwx<TAB>程式名」標為正常。"));
		intr_set_subject(f, stk, 0);
	}
	if (nanon) {
		IFind *f = intr_add(c->out, "intr.ioc.rwx.anon", IC_PROC, anon_root ? DR_SEV_MED : DR_SEV_LOW, anon_root ? 40 : 30);
		intr_set_title(f, _("有 %d 個不在 JIT 白名單的行程，有可寫又可執行的記憶體區段"), nanon);
		snprintf(f->why, sizeof f->why, "%s", _("正常程式把「寫入」與「執行」分開（W^X）。同一塊記憶體又能寫又能執行，是 JIT 編譯器（瀏覽器、Java、Node）的特徵，也是 shellcode 注入與無檔案惡意程式常見的做法。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", anon);
		snprintf(f->advice, sizeof f->advice, "%s", _("看程式名稱與路徑：是你裝的軟體（遊戲、模擬器、腳本語言的 JIT）就可以用「標為正常」；不認得、在 /tmp 或家目錄隱藏資料夾的，保存證據並檢查。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("瀏覽器、Java、Node、.NET、Wine、模擬器、部分腳本語言與繪圖驅動（LLVM 軟體算圖）都會有，這些在系統目錄的已列入白名單；沒列到的 JIT 軟體會出現在這裡，請標為正常。"));
		intr_set_subject(f, anon, 0);
	}
	if (nknown) {
		IFind *f = intr_add(c->out, "intr.ioc.rwx.jit", IC_PROC, DR_SEV_INFO, 100);
		intr_set_title(f, _("有 %d 個行程有 rwx 記憶體，但是已知會用 JIT 的軟體（正常）"), nknown);
		snprintf(f->why, sizeof f->why, "%s", _("瀏覽器、Java、Node 等程式在執行時產生機器碼，需要又能寫又能執行的記憶體，這是它們的正常行為；執行檔在系統目錄才算已知（放在 /tmp 或家目錄的同名程式不會被放過）。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", known);
		snprintf(f->fp, sizeof f->fp, "%s", _("這些是白名單內的正常情況。"));
		intr_set_subject(f, "ioc-rwx-jit", 0);
	}
	free(v);
}

void ioc_mem_checks(ICtx *c)
{
	check_aslr(c);
	check_coredump(c);
	check_rwx(c);
}
