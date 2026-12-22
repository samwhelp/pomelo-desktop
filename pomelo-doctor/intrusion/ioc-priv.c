/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ioc-priv.c — 提權與持久化的證據（檔案系統面）
 *
 *   suid.recent／suid.replaced／suid.writable／suid.odd  新近被改或被換掉的 setuid／setgid、任何人可改的 setuid、放在網頁或掛載點的 setuid
 *   caps／caps.user            檔案 capabilities（cap_setuid、cap_sys_admin…）：不屬於套件的、放在使用者可寫位置的、直譯器帶 capability
 *   procmount                  /proc/<pid> 被別的掛載蓋住（行程隱藏）
 *   rootfile                   root 擁有、放在使用者家目錄的登入啟動檔（有人以 root 身分動過）
 *   authperm                   passwd／shadow／sudoers 等帳號檔的權限不對
 *   svcwritable                由 root 執行（服務、cron）的程式或腳本，一般人改得動
 * 全部只讀。套件比對：dpkg 讀 md5sums（不執行外部程式）；rpm 用 rpm -Vf（rpm 是系統自己的工具，只讀）。
 * 測試用：POMELO_IOC_OWNERMAP＝檔案，每行「路徑 uid」，假根目錄裡覆寫擁有者（測試無法 chown）；POMELO_IOC_CAPATTR＝改讀的 xattr 名稱。 */
#include "ioc.h"
#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/xattr.h>

/* ---------------------------------------------------------------- 擁有者（含測試覆寫） */
static int uid_of(const char *disp, const struct stat *st)
{
	const char *m = getenv("POMELO_IOC_OWNERMAP");
	if (!m || !*dr_root()) return (int)st->st_uid;
	char *t = intr_slurp_max(m, 1u << 16, NULL);
	int r = (int)st->st_uid;
	if (t) {
		size_t dl = strlen(disp);
		for (char *l = t; *l; ) {
			char *nl = strchr(l, '\n');
			if (nl) *nl = 0;
			if (!strncmp(l, disp, dl) && l[dl] == ' ') { r = atoi(l + dl + 1); break; }
			if (!nl) break;
			l = nl + 1;
		}
		free(t);
	}
	return r;
}
/* 真的以 root 執行或測試覆寫時，擁有者才有意義 */
static int owner_known(void) { return (!*dr_root() && geteuid() == 0) || getenv("POMELO_IOC_OWNERMAP") || getenv("POMELO_INTR_OWNER"); }

/* ---------------------------------------------------------------- 走訪 */
typedef void (*walk_cb)(ICtx *c, const char *disp, const char *full, const struct stat *st, void *ud);
static int skip_tree(const char *d)
{
	/* 容器映像與套件沙箱的內容很大、而且不是這台主機自己的系統檔案 */
	return !strcmp(d, "/var/lib/docker") || !strcmp(d, "/var/lib/containers") || !strcmp(d, "/var/lib/snapd") || !strncmp(d, "/snap", 5) || !strcmp(d, "/var/lib/lxd")
		|| !strcmp(d, "/var/lib/libvirt") || !strcmp(d, "/usr/share") || !strcmp(d, "/usr/src") || !strcmp(d, "/usr/include") || !strcmp(d, "/var/lib/flatpak") || !strcmp(d, "/var/lib/kubelet") || !strcmp(d, "/var/lib/rancher");
}
static void walk(ICtx *c, const char *disp, int depth, int maxd, walk_cb cb, void *ud)
{
	if (c->o->cancel && *c->o->cancel) return;
	char full[INTR_PATH];
	intr_R(full, sizeof full, disp);
	DIR *d = opendir(full);
	if (!d) return;
	struct dirent *e;
	while ((e = readdir(d))) {
		if (e->d_name[0] == '.' && (!e->d_name[1] || (e->d_name[1] == '.' && !e->d_name[2]))) continue;
		char child[INTR_PATH + 300], cdisp[INTR_PATH + 300];
		snprintf(child, sizeof child, "%s/%s", full, e->d_name);
		snprintf(cdisp, sizeof cdisp, "%s/%s", strcmp(disp, "/") ? disp : "", e->d_name);
		struct stat st;
		if (lstat(child, &st)) continue;
		c->nfiles++;
		if (S_ISDIR(st.st_mode)) {
			if (depth + 1 < maxd && !skip_tree(cdisp)) walk(c, cdisp, depth + 1, maxd, cb, ud);
		} else if (S_ISREG(st.st_mode)) cb(c, cdisp, child, &st, ud);
		if (c->o->cancel && *c->o->cancel) break;
	}
	closedir(d);
}

/* ---------------------------------------------------------------- dpkg 的 md5sums（不執行外部程式） */
typedef struct { char path[INTR_PATH]; char want[33]; int found; } Md5Q;
static void dpkg_md5_lookup(Md5Q *q, int n)
{
	char dir[INTR_PATH];
	intr_R(dir, sizeof dir, "/var/lib/dpkg/info");
	DIR *d = opendir(dir);
	struct dirent *e;
	while (d && (e = readdir(d))) {
		size_t l = strlen(e->d_name);
		if (l < 8 || strcmp(e->d_name + l - 8, ".md5sums")) continue;
		char fp[INTR_PATH + 300];
		snprintf(fp, sizeof fp, "%s/%s", dir, e->d_name);
		char *t = intr_slurp_max(fp, 8u << 20, NULL);
		if (!t) continue;
		for (int i = 0; i < n; i++) {
			if (q[i].found) continue;
			char key[INTR_PATH + 4];
			snprintf(key, sizeof key, "  %s\n", q[i].path + 1);
			char *h = strstr(t, key);
			if (h && h - t >= 32 && (h == t + 32 || h[-33] == '\n')) { snprintf(q[i].want, sizeof q[i].want, "%.32s", h - 32); q[i].found = 1; }
		}
		free(t);
	}
	if (d) closedir(d);
}

/* ---------------------------------------------------------------- setuid／setgid */
typedef struct { char disp[INTR_PATH]; time_t mtime; mode_t mode; int uid; int pkg; } Suid;
typedef struct { Suid *v; int n, cap; } SuidSet;

static void suid_cb(ICtx *c, const char *disp, const char *full, const struct stat *st, void *ud)
{
	(void)full;
	SuidSet *s = ud;
	if (!(st->st_mode & (S_ISUID | S_ISGID))) return;
	if (s->n == s->cap) { s->cap = s->cap ? s->cap * 2 : 64; s->v = realloc(s->v, (size_t)s->cap * sizeof *s->v); }
	Suid *x = &s->v[s->n++];
	snprintf(x->disp, sizeof x->disp, "%s", disp);
	x->mtime = st->st_mtime; x->mode = st->st_mode; x->uid = uid_of(disp, st);
	x->pkg = c->pkg ? intr_pkg_owned(c->pkg, disp) : -1;
}

static void analyze_suid(ICtx *c, SuidSet s)
{
	time_t cut = c->now - (time_t)(c->o->days > 7 ? c->o->days : 7) * DR_DAY;
	char wlist[560] = "", odd[560] = "", rec[560] = "", repl[560] = "";
	int nw = 0, no = 0, nr = 0, nrepl = 0;
	Md5Q q[24]; int nq = 0, qi[24];
	int rpm = c->pkg && intr_pkg_kind(c->pkg) == 2;
	for (int i = 0; i < s.n; i++) {
		Suid *x = &s.v[i];
		char tb[32];
		if (x->mode & 0022) { nw++; if (strlen(wlist) < sizeof wlist - 160) snprintf(wlist + strlen(wlist), sizeof wlist - strlen(wlist), "%s%s（%o）", wlist[0] ? "\n" : "", x->disp, (unsigned)(x->mode & 07777)); continue; }
		int oddloc = !strncmp(x->disp, "/var/www/", 9) || !strncmp(x->disp, "/srv/", 5) || !strncmp(x->disp, "/mnt/", 5) || !strncmp(x->disp, "/media/", 7);
		int userown = (x->mode & S_ISUID) && owner_known() && x->uid >= 1000 && x->uid < 60000;
		if (oddloc || userown) { no++; if (strlen(odd) < sizeof odd - 160) snprintf(odd + strlen(odd), sizeof odd - strlen(odd), "%s%s（%o%s）", odd[0] ? "\n" : "", x->disp, (unsigned)(x->mode & 07777), userown ? _("，擁有者是一般使用者") : ""); continue; }
		if (x->mtime >= cut) {
			if (x->pkg == 0) { nr++; if (strlen(rec) < sizeof rec - 160) snprintf(rec + strlen(rec), sizeof rec - strlen(rec), "%s%s（%s，%s）", rec[0] ? "\n" : "", x->disp, ioc_ts(x->mtime, tb, sizeof tb), _("不屬於任何套件")); }
			else if (x->pkg == 1 && nq < 24) {
				if (rpm) {
					const char *av[] = { "rpm", "-Vf", x->disp, NULL };
					char *o = intr_run(av, 8000, c->o->cancel, 1);
					int bad = 0;
					if (o) { for (char *l = o; *l; ) { char *nl = strchr(l, '\n'); if (nl) *nl = 0; char *sp = strchr(l, ' '); if (sp && sp - l >= 3 && memchr(l, '5', (size_t)(sp - l)) && strstr(l, x->disp)) bad = 1; if (!nl) break; l = nl + 1; } free(o); }
					if (bad) { nrepl++; if (strlen(repl) < sizeof repl - 160) snprintf(repl + strlen(repl), sizeof repl - strlen(repl), "%s%s（%s）", repl[0] ? "\n" : "", x->disp, ioc_ts(x->mtime, tb, sizeof tb)); }
				} else { snprintf(q[nq].path, sizeof q[nq].path, "%s", x->disp); q[nq].found = 0; qi[nq] = i; nq++; }
			} else if (x->pkg < 0) { nr++; if (strlen(rec) < sizeof rec - 160) snprintf(rec + strlen(rec), sizeof rec - strlen(rec), "%s%s（%s，%s）", rec[0] ? "\n" : "", x->disp, ioc_ts(x->mtime, tb, sizeof tb), _("無法與套件比對")); }
		}
	}
	if (nq) {
		dpkg_md5_lookup(q, nq);
		for (int k = 0; k < nq; k++) {
			char full[INTR_PATH], got[33];
			intr_R(full, sizeof full, q[k].path);
			if (!q[k].found) continue;   /* 套件沒有記雜湊（例如設定檔）：不判斷 */
			if (intr_file_md5(full, got, c->o->cancel, NULL) == 0 && strcmp(got, q[k].want)) {
				nrepl++;
				char tb[32];
				if (strlen(repl) < sizeof repl - 160) snprintf(repl + strlen(repl), sizeof repl - strlen(repl), "%s%s（%s）", repl[0] ? "\n" : "", q[k].path, ioc_ts(s.v[qi[k]].mtime, tb, sizeof tb));
			}
		}
	}
	if (nw) {
		IFind *f = intr_add(c->out, "intr.ioc.suid.writable", IC_FS, DR_SEV_CRIT, 85);
		intr_set_title(f, _("有 %d 個 setuid／setgid 檔案，一般人也能改寫"), nw);
		snprintf(f->why, sizeof f->why, "%s", _("setuid 檔案執行時帶著擁有者（通常是 root）的權限。如果其他人也能寫入，任何人都能把它換成自己的程式，直接變 root。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", wlist);
		snprintf(f->advice, sizeof f->advice, "%s", _("立刻 chmod go-w 取消寫入權限，並用套件管理員重裝它（apt install --reinstall／dnf reinstall）；之後檢查是誰、何時改過（見證據與日誌）。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("幾乎沒有正當情形；除非是你自己測試用的檔案。"));
		intr_set_subject(f, wlist, 0);
	}
	if (no) {
		IFind *f = intr_add(c->out, "intr.ioc.suid.odd", IC_FS, DR_SEV_HIGH, 70);
		intr_set_title(f, _("有 %d 個 setuid 檔案放在網頁、共用目錄或屬於一般使用者"), no);
		snprintf(f->why, sizeof f->why, "%s", _("正常的 setuid 程式只在系統目錄，而且屬於 root。放在網頁目錄、/srv、/mnt，或擁有者是一般使用者的，多半是入侵者留下的提權後門（例如把 shell 複製一份加上 setuid）。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", odd);
		snprintf(f->advice, sizeof f->advice, "%s", _("不要執行它；用 ls -l 與 sha256sum 記錄後保存證據，再移除 setuid 位元（chmod u-s）。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("極少數：你自己放在共用目錄的 setuid 工具；容器映像或掛載進來的外部磁碟（FAT 以外的 Linux 檔案系統）也可能帶 setuid 檔案。"));
		intr_set_subject(f, odd, 0);
	}
	if (nrepl) {
		IFind *f = intr_add(c->out, "intr.ioc.suid.replaced", IC_FS, DR_SEV_CRIT, 80);
		intr_set_title(f, _("有 %d 個 setuid 檔案的內容跟套件記錄不一樣，而且最近被改過"), nrepl);
		snprintf(f->why, sizeof f->why, "%s", _("sudo、su、passwd、mount 之類的 setuid 程式被換成別的內容，是最直接的提權後門：下次有人執行它就變 root。套件管理員記錄的雜湊與現在的檔案不符。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", repl);
		snprintf(f->advice, sizeof f->advice, "%s", _("別再執行這個檔案；保存證據（證據包），再用套件管理員重裝，並從乾淨環境檢查整台機器。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("你自己用 dpkg-divert 或手動編譯、替換過這個程式時會如此；套件更新中途被打斷也可能暫時不符。"));
		intr_set_subject(f, repl, 0);
	}
	if (nr) {
		IFind *f = intr_add(c->out, "intr.ioc.suid.recent", IC_FS, DR_SEV_HIGH, 60);
		intr_set_title(f, _("最近 %d 天內新增或被改過的 setuid／setgid 檔案有 %d 個，而且沒辦法確認是套件裝的"), c->o->days > 7 ? c->o->days : 7, nr);
		snprintf(f->why, sizeof f->why, "%s", _("setuid 程式不屬於任何套件、又是最近才出現或修改，是提權後門的典型樣子。新增的 setuid 檔案是入侵後留下「隨時可以變 root」的常見手法。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", rec);
		snprintf(f->advice, sizeof f->advice, "%s", _("確認你有沒有自己裝過軟體（手動編譯、.run 安裝檔）；不是的話不要執行它，保存證據，並看同時間的登入與 sudo 紀錄。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("手動安裝的軟體（Steam、Chrome 沙箱、VirtualBox 的 .run 安裝檔）會自帶 setuid 檔案；那種情形標為正常即可。"));
		intr_set_subject(f, rec, 0);
	}
	free(s.v);
}

/* ---------------------------------------------------------------- capabilities */
typedef struct { char list[620]; int nuser, nsys, nknown; char ulist[400]; char klist[300]; int interp; } CapAcc;
static const char *CAPN[] = { "cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner", "cap_fsetid", "cap_kill", "cap_setgid", "cap_setuid", "cap_setpcap", "cap_linux_immutable",
	"cap_net_bind_service", "cap_net_broadcast", "cap_net_admin", "cap_net_raw", "cap_ipc_lock", "cap_ipc_owner", "cap_sys_module", "cap_sys_rawio", "cap_sys_chroot", "cap_sys_ptrace",
	"cap_sys_pacct", "cap_sys_admin", "cap_sys_boot", "cap_sys_nice", "cap_sys_resource", "cap_sys_time", "cap_sys_tty_config", "cap_mknod", "cap_lease", "cap_audit_write", "cap_audit_control", "cap_setfcap" };
#define DANGER_MASK ((1u << 0) | (1u << 1) | (1u << 2) | (1u << 3) | (1u << 6) | (1u << 7) | (1u << 16) | (1u << 17) | (1u << 19) | (1u << 21) | (1u << 31))

static int is_interp(const char *base)
{
	static const char *const p[] = { "python", "perl", "ruby", "node", "php", "lua", "vim", "vi", "nano", "tar", "find", "awk", "gawk", "gdb", "openssl", "cp", "bash", "dash", "sh", "zsh", "env", "tclsh", "wish", "rsync", "less", "more", "busybox", "gcc", "cc", "ld", NULL };
	for (int i = 0; p[i]; i++) if (!strncmp(base, p[i], strlen(p[i]))) { char n = base[strlen(p[i])]; if (!n || isdigit((unsigned char)n) || n == '.') return 1; }
	return 0;
}

typedef struct { CapAcc *a; const char *attr; ICtx *c; } CapCtx;
static void cap_cb(ICtx *c, const char *disp, const char *full, const struct stat *st, void *ud)
{
	CapCtx *cc = ud;
	(void)st;
	unsigned char b[64];
	ssize_t n = getxattr(full, cc->attr, b, sizeof b);
	if (n < 12) return;
	unsigned magic = (unsigned)b[0] | (unsigned)b[1] << 8 | (unsigned)b[2] << 16 | (unsigned)b[3] << 24;
	unsigned perm = (unsigned)b[4] | (unsigned)b[5] << 8 | (unsigned)b[6] << 16 | (unsigned)b[7] << 24;
	(void)magic;
	unsigned dang = perm & DANGER_MASK;
	if (!dang) return;
	char names[200] = "";
	for (int i = 0; i < 32; i++) if (dang & (1u << i)) snprintf(names + strlen(names), sizeof names - strlen(names), "%s%s", names[0] ? "," : "", CAPN[i]);
	const char *base = intr_base(disp);
	int user = intr_is_tmpdir(disp) || !strncmp(disp, "/home/", 6) || !strncmp(disp, "/var/www/", 9) || !strncmp(disp, "/srv/", 5) || !strncmp(disp, "/mnt/", 5);
	int pk = c->pkg ? intr_pkg_owned(c->pkg, disp) : -1;
	char line[420];
	snprintf(line, sizeof line, "%s = %s", disp, names);
	CapAcc *a = cc->a;
	int interp = is_interp(base);
	if (user) { a->nuser++; if (strlen(a->ulist) < sizeof a->ulist - 200) snprintf(a->ulist + strlen(a->ulist), sizeof a->ulist - strlen(a->ulist), "%s%s", a->ulist[0] ? "\n" : "", line); }
	else if (pk == 1 && !interp) { a->nknown++; if (strlen(a->klist) < sizeof a->klist - 200) snprintf(a->klist + strlen(a->klist), sizeof a->klist - strlen(a->klist), "%s%s", a->klist[0] ? "\n" : "", line); }
	else { a->nsys++; if (interp) a->interp++; if (strlen(a->list) < sizeof a->list - 200) snprintf(a->list + strlen(a->list), sizeof a->list - strlen(a->list), "%s%s%s", a->list[0] ? "\n" : "", line, pk == 1 ? _("（套件提供，但這類程式不該帶 capability）") : pk == 0 ? _("（不屬於任何套件）") : ""); }
}

static void analyze_caps(ICtx *c, CapAcc a)
{
	if (a.nuser) {
		IFind *f = intr_add(c->out, "intr.ioc.caps.user", IC_FS, DR_SEV_CRIT, 85);
		intr_set_title(f, _("使用者可寫的位置有 %d 個檔案帶著危險的 capability（cap_setuid、cap_sys_admin…）"), a.nuser);
		snprintf(f->why, sizeof f->why, "%s", _("檔案 capability 跟 setuid 一樣，會讓程式執行時帶著特權（例如 cap_setuid 可以直接變成 root）。放在 /tmp、家目錄、網頁目錄的檔案帶這種能力，幾乎一定是提權後門。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", a.ulist);
		snprintf(f->advice, sizeof f->advice, "%s", _("不要執行它。用 getcap 確認，保存證據，再用 setcap -r 移除（建議先建立證據包）。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("你自己為了開發（例如讓自己編譯的程式綁定 80 埠，那是 cap_net_bind_service，不在這一項）而設的特權工具；請確認它是你自己放的。"));
		intr_set_subject(f, a.ulist, 0);
	}
	if (a.nsys) {
		IFind *f = intr_add(c->out, "intr.ioc.caps", IC_FS, a.interp ? DR_SEV_CRIT : DR_SEV_HIGH, a.interp ? 80 : 55);
		intr_set_title(f, _("有 %d 個系統檔案帶著危險的 capability，不是套件正常提供的"), a.nsys);
		snprintf(f->why, sizeof f->why, "%s", _("capability 是 root 權限的零件：cap_setuid 可以變成任何使用者、cap_dac_override 可以讀寫任何檔案、cap_sys_admin 幾乎等於 root。直譯器（python、perl、vim…）被設上這些，任何人都能用它直接提權；這是常見的持久化與提權手法。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", a.list);
		snprintf(f->advice, sizeof f->advice, "%s", _("確認是你或廠商刻意設的；不認得就用 getcap -r 看來源，保存證據後以 setcap -r 移除。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("手動安裝的專有軟體（防毒、備份代理、網路工具）常需要自己的 capability；請確認後標為正常。"));
		intr_set_subject(f, a.list, 0);
	}
	if (a.nknown) {
		IFind *f = intr_add(c->out, "intr.ioc.caps.known", IC_FS, DR_SEV_INFO, 100);
		intr_set_title(f, _("有 %d 個套件提供的檔案帶著 capability（正常）"), a.nknown);
		snprintf(f->why, sizeof f->why, "%s", _("newuidmap、newgidmap 這類由套件提供、需要特權的工具，會帶 cap_setuid／cap_setgid；這是設計如此。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", a.klist);
		snprintf(f->fp, sizeof f->fp, "%s", _("套件提供的 capability 屬於正常設定。"));
		intr_set_subject(f, "ioc-caps-known", 0);
	}
}

/* setuid 與 capabilities 共用同一次走訪（/usr 很大，只走一遍） */
typedef struct { SuidSet s; CapAcc a; CapCtx cc; int do_suid, do_caps; } Both;
static void both_cb(ICtx *c, const char *disp, const char *full, const struct stat *st, void *ud)
{
	Both *b = ud;
	if (b->do_suid) suid_cb(c, disp, full, st, &b->s);
	if (b->do_caps) cap_cb(c, disp, full, st, &b->cc);
}
static void check_suid_caps(ICtx *c)
{
	int do_suid = !c->o->light, do_caps = c->o->deep && !c->o->light;
	if (!do_suid && !do_caps) return;
	static const struct { const char *p; int suid, caps, depth; } roots[] = {
		{ "/usr/bin", 1, 1, 4 }, { "/usr/sbin", 1, 1, 4 }, { "/bin", 1, 1, 4 }, { "/sbin", 1, 1, 4 }, { "/usr/lib", 1, 1, 4 }, { "/usr/libexec", 1, 1, 4 }, { "/usr/local", 1, 1, 4 }, { "/opt", 1, 1, 4 },
		{ "/var/www", 1, 1, 4 }, { "/srv", 1, 1, 4 }, { "/mnt", 1, 0, 4 }, { "/media", 1, 0, 4 }, { "/var/lib", 1, 0, 3 },
		{ "/tmp", 0, 1, 4 }, { "/var/tmp", 0, 1, 4 }, { "/dev/shm", 0, 1, 4 }, { "/home", 0, 1, 3 },
	};
	Both b;
	memset(&b, 0, sizeof b);
	b.cc = (CapCtx){ &b.a, getenv("POMELO_IOC_CAPATTR") && *dr_root() ? getenv("POMELO_IOC_CAPATTR") : "security.capability", c };
	for (size_t i = 0; i < LEN(roots); i++) {
		b.do_suid = do_suid && roots[i].suid; b.do_caps = do_caps && roots[i].caps;
		if (!b.do_suid && !b.do_caps) continue;
		char full[INTR_PATH]; struct stat st;
		intr_R(full, sizeof full, roots[i].p);
		if (lstat(full, &st) || S_ISLNK(st.st_mode)) continue;
		walk(c, roots[i].p, 0, roots[i].depth, both_cb, &b);
	}
	if (do_suid) analyze_suid(c, b.s);
	if (do_caps) analyze_caps(c, b.a);
}

/* ---------------------------------------------------------------- /proc/<pid> 被蓋住 */
static void check_procmount(ICtx *c)
{
	char p[INTR_PATH];
	char *t = intr_slurp_max(intr_R(p, sizeof p, "/proc/self/mountinfo"), 4u << 20, NULL);
	if (!t) t = intr_slurp_max(intr_R(p, sizeof p, "/proc/1/mountinfo"), 4u << 20, NULL);
	if (!t) { ioc_unchecked(_("/proc/<pid> 被蓋住的偵測（讀不到 mountinfo）")); return; }
	char list[400] = ""; int n = 0;
	for (char *l = t; *l; ) {
		char *nl = strchr(l, '\n');
		if (nl) *nl = 0;
		/* 欄位 5 是掛載點 */
		const char *q = l;
		for (int k = 0; k < 4 && q; k++) { q = strchr(q, ' '); if (q) q++; }
		if (q && !strncmp(q, "/proc/", 6) && isdigit((unsigned char)q[6])) {
			char mp[128];
			snprintf(mp, sizeof mp, "%.*s", (int)strcspn(q, " "), q);
			const char *dash = strstr(q, " - ");
			n++;
			if (strlen(list) < sizeof list - 200) snprintf(list + strlen(list), sizeof list - strlen(list), "%s%s（%s）", list[0] ? "\n" : "", mp, dash ? dash + 3 : "?");
		}
		if (!nl) break;
		l = nl + 1;
	}
	free(t);
	if (!n) return;
	IFind *f = intr_add(c->out, "intr.ioc.procmount", IC_PROC, DR_SEV_CRIT, 80);
	intr_set_title(f, _("有 %d 個行程目錄（/proc/<pid>）被別的掛載蓋住：行程被刻意藏起來"), n);
	snprintf(f->why, sizeof f->why, "%s", _("把一個空目錄用 mount --bind 蓋在 /proc/<pid> 上，ps、top 與 /proc 就看不到那個行程了。這是 rootkit 與挖礦木馬最常用的「簡單隱藏行程」手法；正常系統不會有人這樣做（容器引擎的遮罩在容器自己的命名空間內，不會出現在主機）。"));
	snprintf(f->evidence, sizeof f->evidence, "%s", list);
	snprintf(f->advice, sizeof f->advice, "%s", _("先保存證據（不要 umount，會讓對方察覺）；從乾淨的外部環境檢查這台機器，並檢查 /etc/rc.local、systemd 單元有沒有負責掛載它的項目。"));
	snprintf(f->fp, sizeof f->fp, "%s", _("沙箱工具（某些 Flatpak、Bubblewrap、lxcfs 的設定）會在自己的命名空間覆蓋 /proc/<pid>，但那不會出現在主機的 mountinfo；在容器裡面執行本檢查時才可能看到。"));
	intr_set_subject(f, list, 0);
	(void)c;
}

/* ---------------------------------------------------------------- root 擁有、放在使用者家目錄的啟動檔 */
static void check_rootfile(ICtx *c)
{
	if (c->o->light) return;
	char hp[INTR_PATH];
	intr_R(hp, sizeof hp, "/home");
	DIR *d = opendir(hp);
	struct dirent *e;
	static const char *names[] = { ".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".zshrc", ".zprofile", ".zshenv", ".ssh/authorized_keys", ".ssh/rc", ".ssh", ".pam_environment", ".config/autostart", ".xprofile", ".xinitrc", ".xsessionrc" };
	char list[560] = ""; int n = 0, recent = 0;
	time_t cut = c->now - (time_t)(c->o->days > 7 ? c->o->days : 7) * DR_DAY;
	while (d && (e = readdir(d))) {
		if (e->d_name[0] == '.') continue;
		for (size_t i = 0; i < LEN(names); i++) {
			char disp[INTR_PATH + 300], full[INTR_PATH + 400];
			snprintf(disp, sizeof disp, "/home/%s/%s", e->d_name, names[i]);
			intr_R(full, sizeof full, disp);
			struct stat st;
			if (lstat(full, &st) || S_ISLNK(st.st_mode)) continue;
			if (uid_of(disp, &st) != 0) continue;
			/* 家目錄本身的擁有者就是 root 的帳號（例如 /home/backup 是 root 的）不算 */
			char hd[INTR_PATH + 300], hfull[INTR_PATH + 400];
			snprintf(hd, sizeof hd, "/home/%s", e->d_name);
			intr_R(hfull, sizeof hfull, hd);
			struct stat hs;
			if (!lstat(hfull, &hs) && uid_of(hd, &hs) == 0) continue;
			n++;
			if (st.st_mtime >= cut) recent++;
			char tb[32];
			if (strlen(list) < sizeof list - 160) snprintf(list + strlen(list), sizeof list - strlen(list), "%s%s（%s）", list[0] ? "\n" : "", disp, ioc_ts(st.st_mtime, tb, sizeof tb));
		}
	}
	if (d) closedir(d);
	if (!n) return;
	IFind *f = intr_add(c->out, "intr.ioc.rootfile", IC_PERSIST, recent ? DR_SEV_MED : DR_SEV_LOW, recent ? 45 : 30);
	intr_set_title(f, _("使用者家目錄裡有 %d 個登入啟動檔屬於 root"), n);
	snprintf(f->why, sizeof f->why, "%s", _("使用者每次登入都會執行 .bashrc、.profile、autostart；這些檔案屬於 root，代表是用 root 身分放進去或改過的——入侵者拿到 root 後常這樣替使用者「植入」登入時執行的指令。使用者自己通常改得動，所以這項只是線索。"));
	snprintf(f->evidence, sizeof f->evidence, "%s", list);
	snprintf(f->advice, sizeof f->advice, "%s", _("看一下內容（intr.shellrc 那一項會抓可疑指令）；確認是你用 sudo 編輯過的，再用 chown 還給使用者。"));
	snprintf(f->fp, sizeof f->fp, "%s", _("用 sudo 編輯器、sudo cp、sudo tee 改使用者設定檔，是最常見的原因，毫無惡意。"));
	intr_set_subject(f, list, 0);
	(void)owner_known;
}

/* ---------------------------------------------------------------- 帳號檔權限 */
static void check_authperm(ICtx *c)
{
	static const struct { const char *p; unsigned bad; const char *what; } F[] = {
		{ "/etc/passwd", 0022, N_("任何人可寫") }, { "/etc/group", 0022, N_("任何人可寫") }, { "/etc/shadow", 0027, N_("其他人可讀或群組可寫") }, { "/etc/gshadow", 0027, N_("其他人可讀或群組可寫") },
		{ "/etc/sudoers", 0022, N_("任何人可寫") }, { "/etc/ld.so.preload", 0022, N_("任何人可寫") }, { "/etc/crontab", 0022, N_("任何人可寫") }, { "/etc/ssh/sshd_config", 0022, N_("任何人可寫") },
	};
	char list[500] = ""; int n = 0;
	for (size_t i = 0; i < LEN(F); i++) {
		char full[INTR_PATH]; struct stat st;
		intr_R(full, sizeof full, F[i].p);
		if (lstat(full, &st) || !S_ISREG(st.st_mode)) continue;
		if (st.st_mode & F[i].bad) { n++; if (strlen(list) < sizeof list - 120) snprintf(list + strlen(list), sizeof list - strlen(list), "%s%s（%o，%s）", list[0] ? "\n" : "", F[i].p, (unsigned)(st.st_mode & 07777), _(F[i].what)); }
	}
	char pat[INTR_PATH];
	intr_R(pat, sizeof pat, "/etc/sudoers.d");
	DIR *d = opendir(pat);
	struct dirent *e;
	while (d && (e = readdir(d))) {
		if (e->d_name[0] == '.') continue;
		char fp[INTR_PATH + 300]; struct stat st;
		snprintf(fp, sizeof fp, "%s/%s", pat, e->d_name);
		if (lstat(fp, &st) || !S_ISREG(st.st_mode)) continue;
		if (st.st_mode & 0022) { n++; if (strlen(list) < sizeof list - 120) snprintf(list + strlen(list), sizeof list - strlen(list), "%s/etc/sudoers.d/%s（%o，%s）", list[0] ? "\n" : "", e->d_name, (unsigned)(st.st_mode & 07777), _("任何人可寫")); }
	}
	if (d) closedir(d);
	if (!n) return;
	IFind *f = intr_add(c->out, "intr.ioc.authperm", IC_FS, DR_SEV_HIGH, 80);
	intr_set_title(f, _("有 %d 個帳號或授權設定檔的權限太寬鬆"), n);
	snprintf(f->why, sizeof f->why, "%s", _("passwd、shadow、sudoers 決定誰能登入、誰是 root。一般人能改寫就能新增 root 帳號或給自己 sudo；shadow 被其他人讀到，密碼雜湊就能被離線破解。入侵者常把這些檔案改寬鬆，方便日後再進來。"));
	snprintf(f->evidence, sizeof f->evidence, "%s", list);
	snprintf(f->advice, sizeof f->advice, "%s", _("改回標準權限：passwd／group 644、shadow／gshadow 640（或 600）、sudoers 與 sudoers.d 內的檔案 440；並檢查檔案內容有沒有被動過。"));
	snprintf(f->fp, sizeof f->fp, "%s", _("某些容器映像或舊系統的 shadow 群組設定為 640 屬群組 shadow，這是正常的（本項只在其他人可讀或群組可寫時才報）。"));
	intr_set_subject(f, list, 0);
}

/* ---------------------------------------------------------------- root 執行的目標被一般人改得動 */
static int check_target(ICtx *c, const char *tok, const char *src, char *list, size_t ln, int *n)
{
	if (tok[0] != '/') return 0;
	char t[INTR_PATH];
	snprintf(t, sizeof t, "%s", tok);
	t[strcspn(t, " \t;|&<>\"'")] = 0;
	char full[INTR_PATH];
	intr_R(full, sizeof full, t);
	struct stat st;
	if (stat(full, &st) || !S_ISREG(st.st_mode)) return 0;
	int bad = (st.st_mode & 0022) != 0;
	const char *why = bad ? _("任何人或群組可寫") : "";
	if (!bad && owner_known() && uid_of(t, &st) >= 1000 && uid_of(t, &st) < 60000) { bad = 1; why = _("擁有者是一般使用者"); }
	if (!bad) {
		/* 所在資料夾任何人可寫（沒有 sticky）：可以把檔案換掉 */
		char dir[INTR_PATH];
		snprintf(dir, sizeof dir, "%s", full);
		char *sl = strrchr(dir, '/');
		if (sl) { *sl = 0; struct stat ds; if (!stat(dir, &ds) && (ds.st_mode & 0002) && !(ds.st_mode & S_ISVTX)) { bad = 1; why = _("所在資料夾任何人可寫"); } }
	}
	(void)c;
	if (bad) { (*n)++; if (strlen(list) < ln - 200) snprintf(list + strlen(list), ln - strlen(list), "%s%s（%s；%s %s）", list[0] ? "\n" : "", t, why, _("被這裡執行："), src); }
	return bad;
}

static void scan_text_for_targets(ICtx *c, const char *text, const char *src, int crontab, char *list, size_t ln, int *n)
{
	for (const char *l = text; *l; ) {
		const char *nl = strchr(l, '\n');
		size_t len = nl ? (size_t)(nl - l) : strlen(l);
		char line[1024];
		snprintf(line, sizeof line, "%.*s", (int)(len < sizeof line - 1 ? len : sizeof line - 1), l);
		char *s = line;
		while (*s == ' ' || *s == '\t') s++;
		if (*s && *s != '#') {
			if (crontab) {
				/* 時間 5 欄（或 @reboot）＋ 使用者 ＋ 指令 */
				char *p = s;
				int skip = *p == '@' ? 1 : 5;
				for (int k = 0; k < skip && p; k++) { while (*p && *p != ' ' && *p != '\t') p++; while (*p == ' ' || *p == '\t') p++; }
				if (p && *p && strncmp(s, "SHELL=", 6) && strncmp(s, "PATH=", 5) && strncmp(s, "MAILTO=", 7)) {
					while (*p && *p != ' ' && *p != '\t') p++;   /* 使用者欄 */
					while (*p == ' ' || *p == '\t') p++;
					int cnt = 0;
					for (char *tk = strtok(p, " \t"); tk && cnt < 4; tk = strtok(NULL, " \t"), cnt++) check_target(c, tk, src, list, ln, n);
				}
			} else if (!strncmp(s, "ExecStart", 9) || !strncmp(s, "ExecStop", 8) || !strncmp(s, "ExecReload", 10)) {
				char *eq = strchr(s, '=');
				if (eq) {
					eq++;
					while (*eq == '-' || *eq == '@' || *eq == '+' || *eq == '!' || *eq == ':' || *eq == ' ') eq++;
					int cnt = 0;
					for (char *tk = strtok(eq, " \t"); tk && cnt < 3; tk = strtok(NULL, " \t"), cnt++) check_target(c, tk, src, list, ln, n);
				}
			}
		}
		if (!nl) break;
		l = nl + 1;
	}
}

static void check_svcwritable(ICtx *c)
{
	char list[620] = ""; int n = 0;
	static const char *units[] = { "/etc/systemd/system", "/etc/systemd/system/multi-user.target.wants" };
	for (size_t u = 0; u < LEN(units); u++) {
		char dir[INTR_PATH];
		intr_R(dir, sizeof dir, units[u]);
		DIR *d = opendir(dir);
		struct dirent *e;
		while (d && (e = readdir(d))) {
			size_t l = strlen(e->d_name);
			if (l < 9 || strcmp(e->d_name + l - 8, ".service")) continue;
			char fp[INTR_PATH + 300];
			snprintf(fp, sizeof fp, "%s/%s", dir, e->d_name);
			struct stat st;
			if (lstat(fp, &st) || !S_ISREG(st.st_mode)) continue;
			/* 單元檔本身任何人可寫 */
			if (st.st_mode & 0022) { n++; if (strlen(list) < sizeof list - 200) snprintf(list + strlen(list), sizeof list - strlen(list), "%s%s/%s（%s）", list[0] ? "\n" : "", units[u], e->d_name, _("單元檔任何人可寫")); }
			char *t = intr_slurp_max(fp, 1u << 16, NULL);
			if (t) { scan_text_for_targets(c, t, e->d_name, 0, list, sizeof list, &n); free(t); }
		}
		if (d) closedir(d);
	}
	/* cron */
	char p[INTR_PATH];
	char *t = intr_slurp_max(intr_R(p, sizeof p, "/etc/crontab"), 1u << 16, NULL);
	if (t) { scan_text_for_targets(c, t, "/etc/crontab", 1, list, sizeof list, &n); free(t); }
	intr_R(p, sizeof p, "/etc/cron.d");
	DIR *d = opendir(p);
	struct dirent *e;
	while (d && (e = readdir(d))) {
		if (e->d_name[0] == '.') continue;
		char fp[INTR_PATH + 300];
		snprintf(fp, sizeof fp, "%s/%s", p, e->d_name);
		t = intr_slurp_max(fp, 1u << 16, NULL);
		if (t) { scan_text_for_targets(c, t, e->d_name, 1, list, sizeof list, &n); free(t); }
	}
	if (d) closedir(d);
	/* cron.hourly／daily／weekly／monthly 與 init.d 裡的腳本：本身任何人可寫 */
	static const char *sd[] = { "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/init.d", "/etc/rc.local" };
	for (size_t i = 0; i < LEN(sd); i++) {
		char full[INTR_PATH]; struct stat st;
		intr_R(full, sizeof full, sd[i]);
		if (!lstat(full, &st) && S_ISREG(st.st_mode)) { if (st.st_mode & 0022) { n++; if (strlen(list) < sizeof list - 160) snprintf(list + strlen(list), sizeof list - strlen(list), "%s%s（%o）", list[0] ? "\n" : "", sd[i], (unsigned)(st.st_mode & 07777)); } continue; }
		DIR *dd = opendir(full);
		while (dd && (e = readdir(dd))) {
			if (e->d_name[0] == '.') continue;
			char fp[INTR_PATH + 300];
			snprintf(fp, sizeof fp, "%s/%s", full, e->d_name);
			if (lstat(fp, &st) || !S_ISREG(st.st_mode)) continue;
			if (st.st_mode & 0022) { n++; if (strlen(list) < sizeof list - 160) snprintf(list + strlen(list), sizeof list - strlen(list), "%s%s/%s（%o）", list[0] ? "\n" : "", sd[i], e->d_name, (unsigned)(st.st_mode & 07777)); }
		}
		if (dd) closedir(dd);
	}
	if (!n) return;
	IFind *f = intr_add(c->out, "intr.ioc.svcwritable", IC_PERSIST, DR_SEV_HIGH, 75);
	intr_set_title(f, _("有 %d 個由 root 執行的程式或腳本，一般人也改得動"), n);
	snprintf(f->why, sizeof f->why, "%s", _("systemd 服務、cron、開機腳本都是以 root 執行的。如果它們執行的檔案（或所在資料夾）一般使用者能改，任何人把內容換成自己的指令，下次服務重啟或排程時間到，就以 root 執行——這是最常見的本機提權之一。"));
	snprintf(f->evidence, sizeof f->evidence, "%s", list);
	snprintf(f->advice, sizeof f->advice, "%s", _("把檔案與所在資料夾改成 root 擁有、其他人不可寫（chown root:root、chmod go-w）；再看內容有沒有被動過。"));
	snprintf(f->fp, sizeof f->fp, "%s", _("開發機上把服務指到自己專案資料夾的 ExecStart，會被標出來；正式環境不建議這樣做，改成 root 擁有的安裝目錄。"));
	intr_set_subject(f, list, 0);
}

void ioc_priv_checks(ICtx *c)
{
	check_authperm(c);
	check_procmount(c);
	check_svcwritable(c);
	check_rootfile(c);
	check_suid_caps(c);
}
