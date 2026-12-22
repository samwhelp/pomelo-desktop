/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ioc-vuln.c — 已知本機提權漏洞的「暴露」判斷（D 組）
 *
 * 這不是漏洞掃描器：只拿「核心版本」與「sudo／polkit／glibc 的套件版本」對一張內建的小表，判斷「有沒有落在公開漏洞的受影響範圍」。
 * 發行版會把修補回補（backport）到舊版本號，所以只看版本號一定有誤報；因此：
 *   1. 版本在範圍內時，先看套件的變更紀錄（dpkg 的 changelog.Debian.gz、rpm 的 --changelog）有沒有提到那個 CVE 編號——有提到＝已回補修補；
 *   2. 沒有套件資料庫或看不到變更紀錄時，標示「無法判斷」，不假裝正常也不假裝中獎；
 *   3. 核心：Ubuntu／RHEL 系的 uname 版本號沒有真正的修補層級，只能靠變更紀錄；Debian 用 /proc/version 的真實版本；主線、Arch、Fedora 直接用版本。
 * 全部標示「僅供參考」。表格是公開資料整理（NVD 與各項公告），不是發行版的安全公告，也不完整。 */
#include "ioc.h"
#include <ctype.h>
#include <dirent.h>

const IocKernVuln ioc_kvulns[] = {
	{ "CVE-2016-5195", "Dirty COW", N_("寫入時複製（copy-on-write）競爭條件：一般使用者可改寫唯讀檔案，直接提權"), { 2, 6, 22 }, { 4, 8, 3 }, 5, { { 4, 7, 9 }, { 4, 4, 26 }, { 4, 1, 35 }, { 3, 18, 44 }, { 3, 16, 39 } } },
	{ "CVE-2019-13272", "ptrace_link", N_("ptrace 的 PTRACE_TRACEME 處理錯誤，一般使用者可提權成 root"), { 4, 10, 0 }, { 5, 1, 17 }, 3, { { 4, 19, 58 }, { 4, 14, 133 }, { 4, 9, 185 } } },
	{ "CVE-2021-22555", "netfilter 堆積溢位", N_("netfilter 的 xt_compat 堆積越界寫入，可提權（需要可用 user namespace）"), { 2, 6, 19 }, { 5, 12, 0 }, 0, { { 0 } } },
	{ "CVE-2022-0185", "fsconfig 堆積溢位", N_("legacy_parse_param 整數溢位，可在 user namespace 內提權"), { 5, 1, 0 }, { 5, 16, 2 }, 3, { { 5, 15, 16 }, { 5, 10, 93 }, { 5, 4, 173 } } },
	{ "CVE-2022-0847", "Dirty Pipe", N_("pipe 緩衝區旗標未初始化：一般使用者可覆寫唯讀檔案（/etc/passwd、setuid 程式），直接提權"), { 5, 8, 0 }, { 5, 16, 11 }, 2, { { 5, 15, 25 }, { 5, 10, 102 } } },
	{ "CVE-2023-0386", "OverlayFS 提權", N_("OverlayFS 複製 setuid 檔案時權限檢查不足，可提權"), { 5, 11, 0 }, { 6, 2, 0 }, 0, { { 0 } } },
	{ "CVE-2023-32233", "nf_tables 匿名集合", N_("nf_tables 的 anonymous set 處理 use-after-free，可提權"), { 4, 1, 0 }, { 6, 4, 0 }, 6, { { 6, 3, 2 }, { 6, 2, 15 }, { 6, 1, 28 }, { 5, 15, 111 }, { 5, 10, 180 }, { 5, 4, 243 } } },
	{ "CVE-2024-1086", "nf_tables use-after-free", N_("nf_tables 的 verdict 處理 use-after-free，公開利用程式成功率很高，可提權成 root"), { 3, 15, 0 }, { 6, 8, 0 }, 7, { { 6, 7, 3 }, { 6, 6, 15 }, { 6, 1, 76 }, { 5, 15, 149 }, { 5, 10, 210 }, { 5, 4, 269 }, { 4, 19, 307 } } },
};
const int ioc_nkvulns = (int)(sizeof ioc_kvulns / sizeof ioc_kvulns[0]);

int ioc_parse_kernel(const char *rel, int *maj, int *min, int *pat)
{
	int a = 0, b = 0, c = 0;
	if (!rel || sscanf(rel, "%d.%d.%d", &a, &b, &c) < 2) return 0;
	if (sscanf(rel, "%d.%d.%d", &a, &b, &c) == 2) c = 0;
	*maj = a; *min = b; *pat = c;
	return 1;
}

static int cmp3(int a1, int a2, int a3, const int *b)
{
	if (a1 != b[0]) return a1 < b[0] ? -1 : 1;
	if (a2 != b[1]) return a2 < b[1] ? -1 : 1;
	if (a3 != b[2]) return a3 < b[2] ? -1 : 1;
	return 0;
}
/* 0＝不受影響；1＝受影響（這個穩定分支的修補版已知，而且版本比它舊）；2＝在主線範圍內，但這個穩定分支有沒有回補修補表裡沒有記錄（不確定） */
int ioc_kernel_affected(const IocKernVuln *v, int maj, int min, int pat)
{
	if (cmp3(maj, min, pat, v->lo) < 0) return 0;
	if (cmp3(maj, min, pat, v->hi) >= 0) return 0;
	for (int i = 0; i < v->nfix; i++) if (v->fix[i][0] == maj && v->fix[i][1] == min) return pat < v->fix[i][2] ? 1 : 0;
	if (v->hi[0] == maj && v->hi[1] == min) return pat < v->hi[2] ? 1 : 0;   /* hi 本身就是它那個分支的第一個修補版 */
	return 2;
}

/* ---------------------------------------------------------------- 套件版本 */
static char *rd_all(const char *disp, size_t max) { char p[INTR_PATH]; return intr_slurp_max(intr_R(p, sizeof p, disp), max, NULL); }

static char *DST; static int dst_loaded;
static void dpkg_free(void) { free(DST); DST = NULL; dst_loaded = 0; }
static int dpkg_version(const char *name, char *out, size_t n)
{
	char *st = DST;
	if (!dst_loaded) { dst_loaded = 1; st = DST = rd_all("/var/lib/dpkg/status", 64u << 20); }
	if (!st) return 0;
	size_t nl = strlen(name);
	for (char *p = st; (p = strstr(p, "Package: ")); p += 9) {
		if ((p != st && p[-1] != '\n') || strncmp(p + 9, name, nl) || p[9 + nl] != '\n') continue;
		char *end = strstr(p, "\n\n");
		size_t len = end ? (size_t)(end - p) : strlen(p);
		char para[4096];
		snprintf(para, sizeof para, "%.*s", (int)(len < sizeof para - 1 ? len : sizeof para - 1), p);
		if (!strstr(para, "Status: install ok installed")) return 0;
		char *v = strstr(para, "\nVersion: ");
		if (!v) return 0;
		v += 10;
		snprintf(out, n, "%.*s", (int)strcspn(v, "\n"), v);
		return 1;
	}
	return 0;
}

static int rpm_version(const char *name, char *out, size_t n)
{
	const char *av[] = { "rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}\\n", name, NULL };
	char *o = intr_run(av, 8000, NULL, 1);
	if (!o) return 0;
	int ok = o[0] && !strstr(o, "not installed") && !strstr(o, "未安裝") && isdigit((unsigned char)o[0]);
	if (ok) snprintf(out, n, "%.*s", (int)strcspn(o, "\n"), o);
	free(o);
	return ok;
}

/* 「1.9.5p2-3ubuntu1」→ 上游 [1,9,5,2] */
static int upstream_vec(const char *ver, int *v, int max)
{
	const char *p = strchr(ver, ':');
	p = p ? p + 1 : ver;
	int n = 0;
	while (*p && n < max) {
		if (isdigit((unsigned char)*p)) { v[n++] = atoi(p); while (isdigit((unsigned char)*p)) p++; }
		else if ((*p == '.' || *p == 'p') && n > 0) p++;
		else break;
	}
	return n;
}
static int vcmp(const int *a, int na, const int *b, int nb)
{
	for (int i = 0; i < (na > nb ? na : nb); i++) { int x = i < na ? a[i] : 0, y = i < nb ? b[i] : 0; if (x != y) return x < y ? -1 : 1; }
	return 0;
}
static int in_range(const int *v, int n, const int *lo, int nlo, const int *hi, int nhi)   /* lo <= v <= hi */
{
	return vcmp(v, n, lo, nlo) >= 0 && vcmp(v, n, hi, nhi) <= 0;
}

/* 變更紀錄有沒有提到某個 CVE：1＝提到（已回補）、0＝看了沒有、-1＝看不到 */
static int changelog_mentions(int kind, const char *pkgs, const char *cve)
{
	if (kind == 1) {
		char names[200];
		snprintf(names, sizeof names, "%s", pkgs);
		int seen = 0;
		for (char *nm = strtok(names, ","); nm; nm = strtok(NULL, ",")) {
			static const char *const fn[] = { "/usr/share/doc/%s/changelog.Debian.gz", "/usr/share/doc/%s/changelog.gz", "/usr/share/doc/%s/changelog.Debian", NULL };
			for (int i = 0; fn[i]; i++) {
				char rel[300], full[INTR_PATH + 300];
				snprintf(rel, sizeof rel, fn[i], nm);
				intr_R(full, sizeof full, rel);
				if (access(full, R_OK)) continue;
				char *t;
				size_t l = strlen(full);
				if (l > 3 && !strcmp(full + l - 3, ".gz")) { const char *av[] = { "zcat", full, NULL }; t = intr_run(av, 10000, NULL, 1); }
				else t = intr_slurp_max(full, 32u << 20, NULL);
				if (!t) continue;
				seen = 1;
				int hit = strstr(t, cve) != NULL;
				free(t);
				if (hit) return 1;
			}
		}
		return seen ? 0 : -1;
	}
	if (kind == 2) {
		const char *av[] = { "rpm", "-q", "--changelog", pkgs, NULL };
		char *t = intr_run(av, 15000, NULL, 1);
		if (!t || !*t) { free(t); return -1; }
		int hit = strstr(t, cve) != NULL;
		free(t);
		return hit;
	}
	return -1;
}

typedef struct { const char *cve, *name, *what; const char *dpkg, *rpm; int (*vuln)(const int *v, int n); const char *exe; } PkgVuln;
static int v_sudo1(const int *v, int n) { static const int a[] = { 1, 8, 2 }, b[] = { 1, 8, 31, 2 }, c[] = { 1, 9, 0 }, d[] = { 1, 9, 5, 1 }; return in_range(v, n, a, 3, b, 4) || in_range(v, n, c, 3, d, 4); }
static int v_sudo2(const int *v, int n) { static const int a[] = { 1, 9, 14 }, b[] = { 1, 9, 17 }; return in_range(v, n, a, 3, b, 3); }
static int v_pk(const int *v, int n) { int x = n >= 1 && v[0] == 0 && n >= 2 ? v[1] : v[0]; return x < 121; }
static int v_pk2(const int *v, int n) { int x = n >= 1 && v[0] == 0 && n >= 2 ? v[1] : v[0]; return x >= 113 && x <= 118; }
static int v_glibc(const int *v, int n) { static const int a[] = { 2, 34 }, b[] = { 2, 38 }; return in_range(v, n, a, 2, b, 2); }
static const PkgVuln PV[] = {
	{ "CVE-2021-3156", "Baron Samedit（sudo）", N_("sudoedit 的堆積緩衝區溢位：任何本機使用者不需密碼就能變 root"), "sudo", "sudo", v_sudo1, "/usr/bin/sudo" },
	{ "CVE-2025-32463", "sudo --chroot", N_("sudo 的 -R／--chroot 選項會從使用者可控的目錄載入 nsswitch.conf：任何本機使用者可變 root"), "sudo", "sudo", v_sudo2, "/usr/bin/sudo" },
	{ "CVE-2021-4034", "PwnKit（polkit pkexec）", N_("pkexec 的參數處理越界：任何本機使用者不需密碼就能變 root（2009 年起的版本都受影響）"), "pkexec,policykit-1,polkitd", "polkit", v_pk, "/usr/bin/pkexec" },
	{ "CVE-2021-3560", "polkit 驗證繞過", N_("polkit 在特定時機中斷 D-Bus 請求，可繞過驗證建立管理員帳號"), "polkitd,policykit-1", "polkit", v_pk2, "/usr/lib/polkit-1/polkitd" },
	{ "CVE-2023-4911", "Looney Tunables（glibc）", N_("動態連結器處理 GLIBC_TUNABLES 環境變數的緩衝區溢位：任何本機使用者可變 root"), "libc6", "glibc", v_glibc, "/lib/x86_64-linux-gnu/libc.so.6" },
};

static const char *distro_id(char *out, size_t n)
{
	char *t = rd_all("/etc/os-release", 8192);
	out[0] = 0;
	if (t) {
		char *i = strstr(t, "\nID=");
		if (!i && !strncmp(t, "ID=", 3)) i = t - 1;
		if (i) { i += 4; if (*i == '"') i++; snprintf(out, n, "%.*s", (int)strcspn(i, "\"\n"), i); }
		free(t);
	}
	return out;
}

void ioc_vuln_checks(ICtx *c)
{
	int kind = c->pkg ? intr_pkg_kind(c->pkg) : 0;
	char did[48];
	distro_id(did, sizeof did);
	char state[700] = "";
	char list[620] = "", unk[500] = "", klist[620] = "", unkk[300] = "";
	int nvuln = 0, nunk = 0, nk = 0, maxsev_pkg = 0, nunkk = 0;
	/* ---- 套件 ---- */
	for (size_t i = 0; i < LEN(PV); i++) {
		const PkgVuln *p = &PV[i];
		char full[INTR_PATH];
		/* 沒有這個程式（例如沒裝 polkit）就沒有暴露 */
		const char *chk = p->exe;
		if (strcmp(p->cve, "CVE-2023-4911")) { intr_R(full, sizeof full, chk); if (access(full, F_OK)) continue; }
		char ver[128] = "", pname[80] = "";
		if (kind == 1) {
			char names[200];
			snprintf(names, sizeof names, "%s", p->dpkg);
			for (char *nm = strtok(names, ","); nm; nm = strtok(NULL, ",")) if (dpkg_version(nm, ver, sizeof ver)) { snprintf(pname, sizeof pname, "%s", nm); break; }
		} else if (kind == 2 && rpm_version(p->rpm, ver, sizeof ver)) snprintf(pname, sizeof pname, "%s", p->rpm);
		if (!pname[0]) {
			if (kind == 0) { nunk++; if (strlen(unk) < sizeof unk - 120) snprintf(unk + strlen(unk), sizeof unk - strlen(unk), "%s%s（%s）", unk[0] ? "\n" : "", p->cve, _("沒有套件資料庫可查版本")); }
			continue;
		}
		if (strlen(state) < sizeof state - 120 && !strstr(state, pname)) snprintf(state + strlen(state), sizeof state - strlen(state), "%s%s %s", state[0] ? "\n" : "", pname, ver);
		int uv[8], un = upstream_vec(ver, uv, 8);
		if (un < 1 || !p->vuln(uv, un)) continue;
		int ch = changelog_mentions(kind, kind == 1 ? p->dpkg : p->rpm, p->cve);
		if (ch == 1) continue;                    /* 變更紀錄提到：已回補修補 */
		char line[300];
		if (ch == 0) {
			nvuln++; if (maxsev_pkg < 2) maxsev_pkg = 2;
			snprintf(line, sizeof line, "%s %s｜%s %s：%s", p->cve, p->name, pname, ver, _("變更紀錄沒有提到修補"));
			if (strlen(list) < sizeof list - 320) snprintf(list + strlen(list), sizeof list - strlen(list), "%s%s", list[0] ? "\n" : "", line);
		} else {
			nunk++;
			snprintf(line, sizeof line, "%s %s｜%s %s：%s", p->cve, p->name, pname, ver, _("看不到變更紀錄，無法判斷"));
			if (strlen(unk) < sizeof unk - 320) snprintf(unk + strlen(unk), sizeof unk - strlen(unk), "%s%s", unk[0] ? "\n" : "", line);
		}
	}
	/* ---- 核心 ---- */
	char rel[100] = "";
	{
		char *t = rd_all("/proc/sys/kernel/osrelease", 100);
		if (t) { snprintf(rel, sizeof rel, "%.90s", t); rel[strcspn(rel, "\n")] = 0; free(t); }
	}
	int maj, min, pat;
	if (rel[0] && ioc_parse_kernel(rel, &maj, &min, &pat)) {
		char *pv = rd_all("/proc/version", 1024);
		int backport = 0, reliable = 1;
		if (pv && strstr(pv, "Ubuntu")) backport = 1;
		else if (pv && (strstr(pv, "Debian ") || strstr(pv, "Debian-"))) {
			const char *d = strstr(pv, "Debian ");
			int a, b, cc;
			if (d && sscanf(d + 7, "%d.%d.%d", &a, &b, &cc) == 3) { maj = a; min = b; pat = cc; }
			else if (d && sscanf(d + 7, "%d.%d", &a, &b) == 2) { maj = a; min = b; pat = 0; }
		}
		if (strstr(rel, ".el") || strstr(rel, ".oe") || strstr(rel, "amzn") || strstr(rel, "-default") || strstr(rel, "azure")) backport = 1;
		if (!strncmp(did, "rhel", 4) || !strncmp(did, "centos", 6) || !strncmp(did, "rocky", 5) || !strncmp(did, "almalinux", 9) || !strncmp(did, "ol", 2) || !strncmp(did, "sles", 4) || strstr(did, "suse")) backport = 1;
		if (backport) reliable = 0;
		char ks[120];
		snprintf(ks, sizeof ks, "kernel %s%s", rel, backport ? _("（發行版核心，修補層級由變更紀錄決定）") : "");
		if (strlen(state) < sizeof state - 160) snprintf(state + strlen(state), sizeof state - strlen(state), "%s%s", state[0] ? "\n" : "", ks);
		for (int i = 0; i < ioc_nkvulns; i++) {
			const IocKernVuln *v = &ioc_kvulns[i];
			int aff = ioc_kernel_affected(v, maj, min, pat);
			if (!aff) continue;
			char kp[300];
			int ch = -1;
			if (backport || !reliable) {
				if (kind == 1) { snprintf(kp, sizeof kp, "linux-image-%s,linux-modules-%s,linux-image-unsigned-%s", rel, rel, rel); ch = changelog_mentions(1, kp, v->cve); }
				else if (kind == 2) ch = changelog_mentions(2, "kernel", v->cve);
				if (ch == 1) continue;
			}
			char line[160];
			snprintf(line, sizeof line, "%s %s", v->cve, v->name);
			if (reliable && aff == 1) {
				nk++; if (strlen(klist) < sizeof klist - 160) snprintf(klist + strlen(klist), sizeof klist - strlen(klist), "%s%s", klist[0] ? "\n" : "", line);
			} else if (!reliable && ch == 0) {
				nk++; if (strlen(klist) < sizeof klist - 160) snprintf(klist + strlen(klist), sizeof klist - strlen(klist), "%s%s", klist[0] ? "\n" : "", line);
			} else {
				nunkk++; if (strlen(unkk) < sizeof unkk - 60) snprintf(unkk + strlen(unkk), sizeof unkk - strlen(unkk), "%s%s", unkk[0] ? "、" : "", v->cve);
			}
		}
		free(pv);
	} else if (rel[0]) {
		nunk++; if (strlen(unk) < sizeof unk - 100) snprintf(unk + strlen(unk), sizeof unk - strlen(unk), "%s%s", unk[0] ? "\n" : "", _("核心版本號看不懂，沒辦法對照"));
	}
	if (nvuln) {
		IFind *f = intr_add(c->out, "intr.ioc.vuln.pkg", IC_KERNEL, DR_SEV_HIGH, 55);
		intr_set_title(f, _("有 %d 個已知的本機提權漏洞，軟體版本在受影響範圍（僅供參考）"), nvuln);
		snprintf(f->why, sizeof f->why, "%s", _("這些漏洞有公開的利用程式：任何能在這台機器執行程式的人（含被入侵的網站帳號）都能變成 root。版本落在範圍內，而套件變更紀錄沒有提到修補——很可能還沒更新。這只是版本對照，發行版有時用別的方式修補，請以發行版安全公告為準。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", list);
		snprintf(f->advice, sizeof f->advice, "%s", _("立刻更新套件（apt update && apt upgrade／dnf upgrade）；再到發行版的安全公告（USN、DSA、RHSA）查那個 CVE 編號確認已修補。更新之前，這台機器上的所有本機帳號都視為有提權風險。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("發行版把修補回補進舊版本號，變更紀錄也可能寫得不含 CVE 編號（常見於自行編譯、第三方來源、舊的長期支援版本）；已用發行版公告確認修補的，可標為正常。"));
		intr_set_subject(f, list, 0);
	}
	if (nk) {
		IFind *f = intr_add(c->out, "intr.ioc.vuln.kernel", IC_KERNEL, DR_SEV_HIGH, 50);
		intr_set_title(f, _("核心版本落在 %d 個已知本機提權漏洞的受影響範圍（僅供參考）"), nk);
		snprintf(f->why, sizeof f->why, "%s", _("這些核心漏洞有公開的利用程式，一般使用者可以直接提權成 root（Dirty COW、Dirty Pipe、nf_tables…）。這是用核心版本號對內建表格判斷的，不是實際測試；發行版常把修補回補到舊版本號。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", klist);
		snprintf(f->advice, sizeof f->advice, "%s", _("更新核心並重新開機（apt upgrade／dnf upgrade）。暫時降低風險：關閉非特權使用者命名空間（kernel.unprivileged_userns_clone=0 或 user.max_user_namespaces=0），可擋掉一部分 nf_tables／netfilter 類漏洞。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("用的是發行版核心而版本號看起來舊，通常已經回補修補；請用發行版的安全公告確認。"));
		intr_set_subject(f, klist, 0);
	}
	if (nunkk) {
		nunk += nunkk;
		if (strlen(unk) < sizeof unk - 200) snprintf(unk + strlen(unk), sizeof unk - strlen(unk), "%s%s：%s", unk[0] ? "\n" : "", unkk, _("核心版本在範圍內，但無法由版本號判斷（發行版會回補修補、穩定分支的修補版不在表裡）"));
	}
	if (nunk) {
		IFind *f = intr_add(c->out, "intr.ioc.vuln.unknown", IC_KERNEL, DR_SEV_INFO, 100);
		intr_set_title(f, _("有 %d 個已知本機提權漏洞「無法判斷」有沒有暴露"), nunk);
		snprintf(f->why, sizeof f->why, "%s", _("版本落在範圍內，或沒有套件資料庫可以查版本，也看不到變更紀錄來確認是否已回補。不能說安全，也不能說有問題。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", unk);
		snprintf(f->advice, sizeof f->advice, "%s", _("用發行版的安全公告網頁，以 CVE 編號查你的版本；或直接把套件與核心更新到最新。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("Ubuntu、RHEL 系的核心版本號不含真正的修補層級，所以一定會有這一項，不代表有問題。"));
		intr_set_subject(f, "ioc-vuln-unknown", 0);
	}
	if (state[0]) {
		IFind *f = intr_add(c->out, "intr.ioc.vuln.state", IC_KERNEL, DR_SEV_INFO, 100);
		intr_set_title(f, "%s", _("提權相關軟體的版本（參考）"));
		snprintf(f->why, sizeof f->why, "%s", _("sudo、polkit（pkexec）、glibc 與核心是本機提權漏洞最常出現的地方；列出版本，方便對照發行版的安全公告。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", state);
		snprintf(f->fp, sizeof f->fp, "%s", _("資訊項目，不是問題。"));
		intr_set_subject(f, "ioc-vuln-state", 0);
	}
	(void)maxsev_pkg;
	dpkg_free();
}
