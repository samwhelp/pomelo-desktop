/* SPDX-License-Identifier: GPL-3.0-or-later */
/* respond-auto.c — 選用的自動防護（預設關閉）
 *
 * 範圍只限「小、可逆、自動到期」的動作：
 *   1. 暴力登入來源 IP 暫時封鎖：SSH 在 window 秒內失敗 fail_count 次 → 封鎖 ban_s 秒（預設 10 分鐘 5 次 → 1 小時）。
 *      永不封鎖：私有網段、使用者白名單、目前連進來的來源與已登入工作階段的來源（避免把自己鎖在外面）。
 *   2. 高風險 intr.ioc.* 偵測只通知（寫進 alerts.tsv，使用者那一份的通知程式讀它）；不自動終止行程、不隔離、不鎖帳號。
 * 由 systemd 計時器 pomelo-doctor-respond-auto.timer 觸發 pomelo-doctor --respond-auto-run（root，沙箱）；沒有常駐行程。
 * 設定檔 /etc/pomelo/respond.conf；寫入設定只經過 respond-admin auto-set（pkexec＋確認）；稽核日誌不能關閉。 */
#define _GNU_SOURCE
#include "respond.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>

void rsp_conf_default(RConf *c)
{
	memset(c, 0, sizeof *c);
	c->fail_count = 5; c->window_s = 600; c->ban_s = 3600;
}
int rsp_conf_load(RConf *c)
{
	rsp_conf_default(c);
	char p[INTR_PATH + 32];
	char *t = dr_slurp(rsp_p(p, sizeof p, RSP_CONF), NULL);
	if (!t) return 0;
	for (char *l = t; *l; ) {
		char *nl = strchr(l, '\n');
		if (nl) *nl = 0;
		char *eq = strchr(l, '=');
		if (eq && l[0] != '#') {
			*eq = 0;
			const char *k = l, *v = eq + 1;
			char *e;
			long n = strtol(v, &e, 10);
			int num = *v && !*e;
			if (!strcmp(k, "ban")) { if (num && (n == 0 || n == 1)) c->ban_on = (int)n; }
			else if (!strcmp(k, "fail_count")) { if (num && n >= 2 && n <= 100) c->fail_count = (int)n; }
			else if (!strcmp(k, "window_s")) { if (num && n >= 60 && n <= 86400) c->window_s = (int)n; }
			else if (!strcmp(k, "ban_s")) { if (num && n >= 60 && n <= 30 * 86400) c->ban_s = (int)n; }
			else if (!strcmp(k, "notify")) { if (num && (n == 0 || n == 1)) c->notify_on = (int)n; }
			else if (!strcmp(k, "allow")) { RConf t2 = *c; snprintf(t2.allow, sizeof t2.allow, "%s", v); if (rsp_conf_valid(&t2, NULL, 0)) snprintf(c->allow, sizeof c->allow, "%s", v); }
		}
		if (!nl) break;
		l = nl + 1;
	}
	free(t);
	return 1;
}
static int cidr_ok(const char *s)
{
	char t[64];
	snprintf(t, sizeof t, "%s", s);
	char *sl = strchr(t, '/');
	if (sl) {
		*sl = 0;
		char *e;
		long m = strtol(sl + 1, &e, 10);
		if (*e || !sl[1] || m < 0 || m > (strchr(t, ':') ? 128 : 32)) return 0;
	}
	if (!intr_valid_ip(t)) return 0;
	if (strchr(t, ':')) return 1;
	unsigned a, b, c, d;
	char tail;
	return sscanf(t, "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) == 4 && a < 256 && b < 256 && c < 256 && d < 256;
}
int rsp_conf_valid(const RConf *c, char *err, size_t n)
{
	if (c->fail_count < 2 || c->fail_count > 100) { if (err) snprintf(err, n, "%s", _("失敗次數要在 2～100")); return 0; }
	if (c->window_s < 60 || c->window_s > 86400) { if (err) snprintf(err, n, "%s", _("計算時間要在 1 分鐘到 24 小時")); return 0; }
	if (c->ban_s < 60 || c->ban_s > 30 * 86400) { if (err) snprintf(err, n, "%s", _("封鎖時間要在 1 分鐘到 30 天")); return 0; }
	if (strlen(c->allow) > 590) { if (err) snprintf(err, n, "%s", _("白名單太長")); return 0; }
	char t[600];
	snprintf(t, sizeof t, "%s", c->allow);
	if (t[0]) for (char *sp = NULL, *s = strtok_r(t, ",", &sp); s; s = strtok_r(NULL, ",", &sp)) if (!cidr_ok(s)) { if (err) snprintf(err, n, _("白名單裡的「%.40s」不是合法的 IP 或 CIDR"), s); return 0; }
	return 1;
}
int rsp_conf_write(const RConf *c)
{
	char err[200];
	if (!rsp_conf_valid(c, err, sizeof err)) return -1;
	char d[INTR_PATH + 32], p[INTR_PATH + 48], tmp[INTR_PATH + 64];
	rsp_p(d, sizeof d, "/etc/pomelo");
	if (mkdir(d, 0755) && errno != EEXIST) return -1;
	rsp_p(p, sizeof p, RSP_CONF);
	snprintf(tmp, sizeof tmp, "%s.tmp", p);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0) return -1;
	char buf[1400];
	int l = snprintf(buf, sizeof buf, "# pomelo-doctor 自動防護設定（由「pomelo-doctor --respond enable」寫入；預設關閉）\n# ban＝暴力登入來源暫時封鎖；notify＝高風險偵測只通知。稽核日誌不能關閉。\nban=%d\nfail_count=%d\nwindow_s=%d\nban_s=%d\nnotify=%d\nallow=%s\n",
		c->ban_on, c->fail_count, c->window_s, c->ban_s, c->notify_on, c->allow);
	int ok = write(fd, buf, (size_t)l) == l && fchmod(fd, 0644) == 0 && fsync(fd) == 0;
	if (close(fd)) ok = 0;
	if (!ok || rename(tmp, p)) { unlink(tmp); return -1; }
	return 0;
}

static int ip4_parse(const char *s, unsigned *out)
{
	unsigned a, b, c, d;
	char tail;
	if (sscanf(s, "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4 || a > 255 || b > 255 || c > 255 || d > 255) return 0;
	*out = a << 24 | b << 16 | c << 8 | d;
	return 1;
}
int rsp_ip_allowed(const RConf *c, const char *ip)
{
	char t[600];
	snprintf(t, sizeof t, "%s", c->allow);
	if (!t[0]) return 0;
	for (char *sp = NULL, *s = strtok_r(t, ",", &sp); s; s = strtok_r(NULL, ",", &sp)) {
		char *sl = strchr(s, '/');
		if (!sl) { if (!strcasecmp(s, ip)) return 1; continue; }
		*sl = 0;
		int m = atoi(sl + 1);
		unsigned a, b;
		if (strchr(s, ':') || strchr(ip, ':')) { if (!strcasecmp(s, ip) && m >= 128) return 1; continue; }   /* IPv6 的網段比對不做，只做完全相同 */
		if (!ip4_parse(s, &a) || !ip4_parse(ip, &b)) continue;
		unsigned mask = m <= 0 ? 0 : m >= 32 ? 0xffffffffu : ~((1u << (32 - m)) - 1);
		if ((a & mask) == (b & mask)) return 1;
	}
	return 0;
}

/* 目前連進來的來源：對「我們自己在聽的埠」的連線（ESTABLISHED）與 utmp 的登入來源 */
static int add_src(char (*out)[64], int n, int max, const char *ip)
{
	char t[64];
	snprintf(t, sizeof t, "%s", !strncmp(ip, "::ffff:", 7) ? ip + 7 : ip);
	if (!t[0] || !strcmp(t, "0.0.0.0") || !strcmp(t, "::") || !intr_valid_ip(t)) return n;
	for (int i = 0; i < n; i++) if (!strcmp(out[i], t)) return n;
	if (n < max) snprintf(out[n++], 64, "%s", t);
	return n;
}
typedef struct { char (*out)[64]; int n, max; } UC;
static int utmp_cb(const IUtmp *u, void *ud)
{
	UC *c = ud;
	if (u->type == 7 && u->addr[0]) c->n = add_src(c->out, c->n, c->max, u->addr);
	return 0;
}
int rsp_current_sources(char (*out)[64], int max)
{
	DrSocks s;
	memset(&s, 0, sizeof s);
	static const struct { const char *f, *proto; int v6; } src[] = { { "/proc/net/tcp", "tcp", 0 }, { "/proc/net/tcp6", "tcp6", 1 } };
	for (size_t i = 0; i < LEN(src); i++) {
		char p[INTR_PATH];
		char *t = intr_slurp_max(intr_R(p, sizeof p, src[i].f), 16u << 20, NULL);
		if (!t) continue;
		dr_net_parse(t, src[i].proto, src[i].v6, &s);
		free(t);
	}
	int n = 0;
	for (int i = 0; i < s.n; i++) {
		const DrSock *k = &s.v[i];
		if (k->listen || strcmp(k->state, "ESTABLISHED")) continue;
		int ours = 0;
		for (int j = 0; j < s.n; j++) if (s.v[j].listen && s.v[j].lport == k->lport) { ours = 1; break; }
		if (ours) n = add_src(out, n, max, k->raddr);
	}
	free(s.v);
	char p[INTR_PATH];
	size_t len = 0;
	char *ut = intr_slurp_max(intr_R(p, sizeof p, "/var/run/utmp"), 4u << 20, &len);
	if (!ut) ut = intr_slurp_max(intr_R(p, sizeof p, "/run/utmp"), 4u << 20, &len);
	if (ut) { UC c = { out, n, max }; intr_utmp_parse((unsigned char *)ut, len, 0, utmp_cb, &c); n = c.n; free(ut); }
	return n;
}

/* ---------------------------------------------------------------- 計時器每次執行 */

static char *tail_file(const char *path, size_t maxb)
{
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return NULL;
	struct stat st;
	if (fstat(fd, &st) || !S_ISREG(st.st_mode)) { close(fd); return NULL; }
	off_t off = st.st_size > (off_t)maxb ? st.st_size - (off_t)maxb : 0;
	size_t len = (size_t)(st.st_size - off);
	char *b = malloc(len + 1);
	if (!b) { close(fd); return NULL; }
	ssize_t got = 0, r;
	if (off) lseek(fd, off, SEEK_SET);
	while ((size_t)got < len && (r = read(fd, b + got, len - (size_t)got)) > 0) got += r;
	b[got] = 0;
	close(fd);
	return b;
}
static char *recent_auth_text(int window_s)
{
	char p[INTR_PATH];
	static const char *const files[] = { "/var/log/auth.log", "/var/log/secure" };
	for (size_t i = 0; i < LEN(files); i++) {
		char *t = tail_file(rsp_p(p, sizeof p, files[i]), 4u << 20);
		if (t) return t;
	}
	char since[40], out[1];
	(void)out;
	snprintf(since, sizeof since, "@%ld", (long)(time(NULL) - window_s - 60));
	const char *av[] = { "journalctl", "--no-pager", "-q", "-o", "short-iso", "-t", "sshd", "-t", "sshd-session", "--since", since, NULL };
	char *buf = malloc(2u << 20);
	if (!buf) return NULL;
	int r = rsp_run(av, buf, 2u << 20, 30000);
	if (r) { free(buf); return NULL; }
	return buf;
}
static int already_banned(const char *ip)
{
	RRec *v = malloc(sizeof *v * 600);
	if (!v) return 0;
	int n = rsp_records(v, 600), hit = 0;
	time_t now = time(NULL);
	for (int i = 0; i < n && !hit; i++) if (v[i].act == RA_BLOCKIP && !strcmp(v[i].status, "done") && !strcmp(v[i].obj, ip) && (!v[i].expires || v[i].expires > now)) hit = 1;
	free(v);
	return hit;
}

typedef struct { char ip[64]; int n; } IpN;
static int notify_scan(const RConf *c, FILE *out);

int rsp_auto_run(FILE *out)
{
	RConf c;
	if (!rsp_conf_load(&c) || (!c.ban_on && !c.notify_on)) { fprintf(out, "AUTO\toff\n"); return 0; }
	if (geteuid() != 0 && !rsp_test_mode()) { fprintf(out, "AUTO\tneed-root\n"); return 2; }
	int banned = 0;
	rsp_expire(out);   /* 順便清掉到期的封鎖 */
	if (c.ban_on) {
		char *text = recent_auth_text(c.window_s);
		if (text) {
			DrLogins lg;
			memset(&lg, 0, sizeof lg);
			dr_parse_authlog(text, 0, &lg);
			free(text);
			time_t now = time(NULL);
			IpN *tab = calloc(256, sizeof *tab);
			int nt = 0;
			for (int i = 0; tab && i < lg.n; i++) {
				const DrLogin *l = &lg.v[i];
				if (l->ok || l->kind != 0 || !intr_valid_ip(l->from) || !strpbrk(l->from, ".:") || l->ts < now - c.window_s || l->ts > now + 300) continue;
				int k;
				for (k = 0; k < nt; k++) if (!strcmp(tab[k].ip, l->from)) break;
				if (k == nt) { if (nt >= 256) continue; snprintf(tab[nt].ip, sizeof tab[nt].ip, "%s", l->from); nt++; }
				tab[k].n++;
			}
			dr_logins_free(&lg);
			char cur[32][64];
			int nc = rsp_current_sources(cur, 32);
			for (int k = 0; k < nt && banned < 20; k++) {
				if (tab[k].n < c.fail_count) continue;
				const char *ip = tab[k].ip;
				int skip = rsp_ip_private(ip) || rsp_ip_allowed(&c, ip) || already_banned(ip);
				for (int j = 0; j < nc && !skip; j++) if (!strcmp(cur[j], ip)) skip = 1;
				if (skip) { fprintf(out, "AUTO\tskip\t%s\t%d\n", ip, tab[k].n); continue; }
				IFind f;
				memset(&f, 0, sizeof f);
				snprintf(f.id, sizeof f.id, "auto.bruteforce");
				snprintf(f.title, sizeof f.title, "SSH brute force");
				snprintf(f.ip, sizeof f.ip, "%s", ip);
				snprintf(f.key, sizeof f.key, "auto.bruteforce|%s", ip);
				ROpt o = { c.ban_s, 1 };
				if (rsp_exec(&f, RA_BLOCKIP, ip, NULL, &o, out) == 0) banned++;
			}
			free(tab);
		}
	}
	if (c.notify_on) notify_scan(&c, out);
	fprintf(out, "AUTO\tdone\t%d\n", banned);
	return 0;
}

/* ---------------------------------------------------------------- 只通知 */

static int notified(const char *h)
{
	char p[INTR_PATH];
	char *t = dr_slurp(rsp_p(p, sizeof p, RSP_STATE "/alerts.tsv"), NULL);
	int r = t && strstr(t, h) != NULL;
	free(t);
	return r;
}
static int notify_scan(const RConf *c, FILE *out)
{
	(void)c;
	char p[INTR_PATH + 32];
	rsp_p(p, sizeof p, RSP_STATE "/auto-scan.ts");
	char *ts = dr_slurp(p, NULL);
	time_t last = ts ? (time_t)atol(ts) : 0;
	free(ts);
	if (time(NULL) - last < 6 * 3600 && !getenv("POMELO_RESPOND_FORCE_SCAN")) return 0;
	IResult r;
	if (rsp_scan(&r, 0)) return 0;
	int n = 0;
	for (int i = 0; i < r.f.n && n < 5; i++) {
		const IFind *f = &r.f.v[i];
		if (strncmp(f->id, "intr.ioc.", 9) || f->sev < DR_SEV_HIGH || f->acked || !strcmp(f->id, "intr.ioc.unchecked")) continue;
		char h[17];
		rsp_handle(f, h);
		if (notified(h)) continue;
		char ap[INTR_PATH + 32];
		rsp_p(ap, sizeof ap, RSP_STATE "/alerts.tsv");
		if (rsp_audit("notify\t%s\t%s", f->id, h)) break;
		int fd = open(ap, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
		if (fd < 0) break;
		char title[300];
		snprintf(title, sizeof title, "%.250s", f->title);
		for (char *q = title; *q; q++) if (*q == '\t' || *q == '\n') *q = ' ';
		char line[420];
		int l = snprintf(line, sizeof line, "%ld\t%s\t%s\t%s\n", (long)time(NULL), h, f->id, title);
		if (write(fd, line, (size_t)l) < 0) {}
		close(fd);
		fprintf(out, "AUTO\tnotify\t%s\t%s\n", h, f->id);
		n++;
	}
	intr_result_free(&r);
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd >= 0) { char b[24]; int l = snprintf(b, sizeof b, "%ld\n", (long)time(NULL)); if (write(fd, b, (size_t)l) < 0) {} close(fd); }
	return n;
}
int rsp_alerts_append(DrAlert *out, int n, int max)
{
	RConf c;
	if (!rsp_conf_load(&c) || !c.notify_on) return n;
	char p[INTR_PATH];
	char *t = dr_slurp(rsp_p(p, sizeof p, RSP_STATE "/alerts.tsv"), NULL);
	time_t now = time(NULL);
	for (char *l = t; t && *l && n < max; ) {
		char *nl = strchr(l, '\n');
		if (nl) *nl = 0;
		char *f[4] = { 0 };
		int k = 0;
		for (char *s = l; k < 4; ) { f[k++] = s; char *tb = strchr(s, '\t'); if (!tb) break; *tb = 0; s = tb + 1; }
		if (k == 4 && now - atol(f[0]) < 3 * 86400 && rsp_valid_handle(f[1])) {
			DrAlert *a = &out[n++];
			memset(a, 0, sizeof *a);
			snprintf(a->key, sizeof a->key, "respond.%s", f[1]);
			snprintf(a->title, sizeof a->title, "%s", _("入侵檢查：發現高風險的被攻擊證據"));
			snprintf(a->body, sizeof a->body, "%.250s", f[3]);
			snprintf(a->page, sizeof a->page, "%s", "intrusion");
		}
		if (!nl) break;
		l = nl + 1;
	}
	free(t);
	return n;
}

int rsp_auto_status(FILE *out)
{
	RConf c;
	int have = rsp_conf_load(&c);
	fprintf(out, "ban\t%d\nnotify\t%d\nfail_count\t%d\nwindow_s\t%d\nban_s\t%d\nallow\t%s\nconf\t%d\n", c.ban_on, c.notify_on, c.fail_count, c.window_s, c.ban_s, c.allow, have);
	return 0;
}
