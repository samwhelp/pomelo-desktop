/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ioc-live.c — 「正在進行」的攻擊行為：行程與連線的組合特徵、已知提權工具的檔名
 *
 *   rootnet     root 或網路服務底下的 shell，跑出 wget／curl／nc／socat（遠端指令執行與反向連線的典型）
 *   privconn    特權（root）行程連到不尋常的外部埠
 *   exploitfile /tmp、家目錄、網頁目錄裡檔名像已知提權工具或漏洞利用程式的檔案（只比對檔名與路徑，不讀內容、不執行）
 * 與既有的 intr.proc.*（挖礦名稱、反向 shell、/tmp 執行、已刪除的執行檔、memfd）互補，不重複判斷。 */
#include "ioc.h"
#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>

typedef struct { int pid, ppid, uid, tty; char comm[24]; char cmd[300]; char unit[64]; int in_ct; } LP;
static LP *PV; static int nPV;

static int numeric(const char *s) { if (!*s) return 0; for (; *s; s++) if (!isdigit((unsigned char)*s)) return 0; return 1; }
static int rd(const char *path, char *out, size_t n)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) return -1;
	ssize_t r = read(fd, out, n - 1);
	close(fd);
	if (r < 0) return -1;
	out[r] = 0;
	return (int)r;
}

static void procs_load(ICtx *c)
{
	free(PV); PV = NULL; nPV = 0;
	char proc[INTR_PATH];
	intr_R(proc, sizeof proc, "/proc");
	DIR *d = opendir(proc);
	struct dirent *e;
	int cap = 0;
	while (d && (e = readdir(d))) {
		if (!numeric(e->d_name)) continue;
		if (c->o->cancel && *c->o->cancel) break;
		char path[INTR_PATH + 64], buf[4096];
		LP p;
		memset(&p, 0, sizeof p);
		p.pid = atoi(e->d_name);
		snprintf(path, sizeof path, "%s/%s/stat", proc, e->d_name);
		int n = rd(path, buf, sizeof buf);
		if (n <= 0) continue;
		char *rp = strrchr(buf, ')');
		char *lp = strchr(buf, '(');
		if (!rp || !lp) continue;
		snprintf(p.comm, sizeof p.comm, "%.*s", (int)(rp - lp - 1 < (int)sizeof p.comm - 1 ? rp - lp - 1 : (int)sizeof p.comm - 1), lp + 1);
		int ppid = 0, pg = 0, ss = 0, tty = 0; char st;
		if (sscanf(rp + 1, " %c %d %d %d %d", &st, &ppid, &pg, &ss, &tty) < 5) continue;
		p.ppid = ppid; p.tty = tty;
		snprintf(path, sizeof path, "%s/%s/status", proc, e->d_name);
		if (rd(path, buf, sizeof buf) > 0) { char *u = strstr(buf, "\nUid:"); if (u) p.uid = atoi(u + 5); }
		snprintf(path, sizeof path, "%s/%s/cmdline", proc, e->d_name);
		int cn = rd(path, p.cmd, sizeof p.cmd);
		if (cn > 0) { for (int i = 0; i < cn - 1; i++) if (!p.cmd[i]) p.cmd[i] = ' '; } else p.cmd[0] = 0;
		snprintf(path, sizeof path, "%s/%s/cgroup", proc, e->d_name);
		if (rd(path, buf, sizeof buf) > 0) {
			if (strstr(buf, "/docker/") || strstr(buf, "docker-") || strstr(buf, "kubepods") || strstr(buf, "/lxc") || strstr(buf, "libpod") || strstr(buf, "containerd")) p.in_ct = 1;
			/* 最後一個「xxx.service」的名稱 */
			char *s = strstr(buf, ".service");
			if (s) { char *b = s; while (b > buf && b[-1] != '/') b--; snprintf(p.unit, sizeof p.unit, "%.*s", (int)(s + 8 - b < 63 ? s + 8 - b : 63), b); }
		}
		if (nPV == cap) { cap = cap ? cap * 2 : 128; PV = realloc(PV, (size_t)cap * sizeof *PV); }
		PV[nPV++] = p;
	}
	if (d) closedir(d);
}
static LP *by_pid(int pid) { for (int i = 0; i < nPV; i++) if (PV[i].pid == pid) return &PV[i]; return NULL; }

static int in_set(const char *n, const char *const *s) { for (; *s; s++) if (!strcmp(n, *s)) return 1; return 0; }
static int starts_set(const char *n, const char *const *s) { for (; *s; s++) if (!strncmp(n, *s, strlen(*s))) return 1; return 0; }

static const char *const NETTOOLS[] = { "wget", "curl", "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat", "tftp", NULL };
static const char *const SHELLS[] = { "sh", "bash", "dash", "zsh", "ksh", "ash", "csh", "tcsh", "fish", NULL };
static const char *const WEBP[] = { "apache2", "httpd", "nginx", "php-fpm", "php-cgi", "php", "lighttpd", "tomcat", "gunicorn", "uwsgi", "mysqld", "mariadbd", "postgres", "redis-server", "jenkins", "memcached", "node", NULL };
static const char *const WEBU[] = { "apache2", "httpd", "nginx", "php", "lighttpd", "tomcat", "mysql", "mariadb", "postgresql", "redis", "jenkins", "gunicorn", "uwsgi", NULL };

static void check_rootnet(ICtx *c)
{
	char hi[620] = "", mid[620] = ""; int nhi = 0, nmid = 0, hipid = 0, midpid = 0;
	for (int i = 0; i < nPV; i++) {
		LP *p = &PV[i];
		if (!in_set(p->comm, NETTOOLS) || p->in_ct) continue;
		if (ioc_allow("exec", p->comm)) continue;
		/* 祖先 */
		int web = 0, shell = 0, cron = 0, sshd = 0;
		int cur = p->ppid, depth = 0;
		char chain[200] = "";
		while (cur > 1 && depth < 10) {
			LP *a = by_pid(cur);
			if (!a) break;
			if (in_set(a->comm, SHELLS)) shell = 1;
			if (in_set(a->comm, WEBP) || starts_set(a->comm, WEBP) || starts_set(a->unit, WEBU)) web = 1;
			if (!strcmp(a->comm, "cron") || !strcmp(a->comm, "CRON") || !strcmp(a->comm, "crond") || !strcmp(a->comm, "atd") || !strcmp(a->comm, "anacron")) cron = 1;
			if (!strncmp(a->comm, "sshd", 4)) sshd = 1;
			if (strlen(chain) < sizeof chain - 40) snprintf(chain + strlen(chain), sizeof chain - strlen(chain), "%s%s", chain[0] ? " ← " : "", a->comm);
			cur = a->ppid; depth++;
		}
		if (starts_set(p->unit, WEBU)) web = 1;
		char red[300];
		snprintf(red, sizeof red, "%s", p->cmd);
		intr_redact(red);
		int hot = strstr(p->cmd, "/tmp/") || strstr(p->cmd, "/dev/shm") || strstr(p->cmd, "/var/tmp") || strstr(p->cmd, "| sh") || strstr(p->cmd, "|sh") || strstr(p->cmd, "| bash") || strstr(p->cmd, "|bash") || strstr(p->cmd, " -e /bin") || strstr(p->cmd, "exec:") || strstr(p->cmd, "-O-");
		char line[480];
		snprintf(line, sizeof line, "PID %d %s（uid %d）%.150s｜%s", p->pid, p->comm, p->uid, red, chain);
		if (web && (p->uid == 0 || shell || hot)) {
			nhi++; if (!hipid) hipid = p->pid;
			if (strlen(hi) < sizeof hi - 480) snprintf(hi + strlen(hi), sizeof hi - strlen(hi), "%s%s", hi[0] ? "\n" : "", line);
		} else if (p->uid == 0 && shell && p->tty == 0 && !p->unit[0] && !cron && !(sshd && !hot)) {
			nmid++; if (!midpid) midpid = p->pid;
			if (strlen(mid) < sizeof mid - 480) snprintf(mid + strlen(mid), sizeof mid - strlen(mid), "%s%s", mid[0] ? "\n" : "", line);
		} else if (p->uid == 0 && hot && shell && p->tty == 0 && !cron) {
			nmid++; if (!midpid) midpid = p->pid;
			if (strlen(mid) < sizeof mid - 480) snprintf(mid + strlen(mid), sizeof mid - strlen(mid), "%s%s", mid[0] ? "\n" : "", line);
		}
	}
	if (nhi) {
		IFind *f = intr_add(c->out, "intr.ioc.rootnet.web", IC_PROC, DR_SEV_HIGH, 65);
		intr_set_title(f, _("網路服務底下跑出 wget／curl／nc／socat（%d 個）：像是遠端指令執行"), nhi);
		snprintf(f->why, sizeof f->why, "%s", _("網頁伺服器、資料庫、PHP 等服務正常不會叫出命令列下載工具。攻擊者利用網頁漏洞（遠端指令執行）後，第一件事常是用 wget／curl 抓後門，或用 nc／socat 開反向 shell；這時行程樹就會是「服務 → shell → 下載工具」。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", hi);
		snprintf(f->advice, sizeof f->advice, "%s", _("先別重啟服務（會丟掉證據）；記下 PID 與指令列，建立證據包，檢查網站目錄有沒有新檔案（網頁木馬）、服務的存取日誌，再隔離這台機器的網路。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("某些網站程式（WordPress 外掛、CI 工具、備份腳本）確實會呼叫 curl；若是你知道的排程或更新機制，可在 ioc-allow.tsv 以「exec<TAB>curl」略過。"));
		intr_set_subject(f, hi, 0);
		f->pid = hipid;
	}
	if (nmid) {
		IFind *f = intr_add(c->out, "intr.ioc.rootnet", IC_PROC, DR_SEV_MED, 35);
		intr_set_title(f, _("沒有終端機的 root shell 正在執行 wget／curl／nc／socat（%d 個）"), nmid);
		snprintf(f->why, sizeof f->why, "%s", _("root 的 shell 在沒有人坐在終端機前的情況下（不是排程、不是系統服務）執行下載或連線工具，可能是入侵者拿到 root 後下載工具、外傳資料或開反向連線；也可能是你正在用 ssh 遠端下指令或自動化腳本。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", mid);
		snprintf(f->advice, sizeof f->advice, "%s", _("確認是不是你自己（或你的自動化工具）正在做；不是的話，看指令列的網址與輸出位置，並用日誌檢視器看是誰登入。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("Ansible、遠端部署腳本、sudo 的非互動使用都會這樣；這種情形每次的指令列都一樣，可用 ioc-allow.tsv 的 exec 項略過。"));
		intr_set_subject(f, mid, 0);
		f->pid = midpid;
	}
}

/* ---------------------------------------------------------------- 特權行程的外部連線 */
typedef struct { unsigned long ino; char ip[64]; int port; int v6; } Conn;

static int hexv(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static unsigned long hex_n(const char *s, int n) { unsigned long v = 0; for (int i = 0; i < n; i++) { int h = hexv(s[i]); if (h < 0) return 0; v = v * 16 + (unsigned long)h; } return v; }

static int public_v4(unsigned a, unsigned b)
{
	if (a == 0 || a == 10 || a == 127 || a >= 224) return 0;
	if (a == 169 && b == 254) return 0;
	if (a == 192 && b == 168) return 0;
	if (a == 172 && b >= 16 && b <= 31) return 0;
	if (a == 100 && b >= 64 && b <= 127) return 0;
	return 1;
}

static int load_conns(const char *file, int v6, Conn *out, int max, int n)
{
	char p[INTR_PATH];
	char *t = intr_slurp_max(intr_R(p, sizeof p, file), 4u << 20, NULL);
	if (!t) return n;
	char *l = strchr(t, '\n');
	while (l && *l && n < max) {
		l++;
		char *nl = strchr(l, '\n');
		if (nl) *nl = 0;
		char loc[64], rem[64], stt[8];
		unsigned long tx, rx, tr, retr, uid, to, inode;
		unsigned tmr, idx;
		(void)loc;
		int k = sscanf(l, " %u: %63s %63s %7s %lx:%lx %x:%lx %lx %lu %lu %lu", &idx, loc, rem, stt, &tx, &rx, &tmr, &tr, &retr, &uid, &to, &inode);
		if (k == 12 && !strcmp(stt, "01")) {
			char *colon = strchr(rem, ':');
			if (colon) {
				int port = (int)hex_n(colon + 1, 4);
				Conn *c = &out[n];
				int pub = 0;
				if (!v6 && colon - rem == 8) {
					unsigned long a = hex_n(rem, 8);
					unsigned o1 = a & 255, o2 = (a >> 8) & 255, o3 = (a >> 16) & 255, o4 = (a >> 24) & 255;
					pub = public_v4(o1, o2);
					snprintf(c->ip, sizeof c->ip, "%u.%u.%u.%u", o1, o2, o3, o4);
				} else if (v6 && colon - rem == 32) {
					/* ::ffff:a.b.c.d（IPv4 對映）以 IPv4 判斷；其他全域位址（2000::/3）算外部 */
					if (!strncmp(rem, "0000000000000000FFFF0000", 24) || !strncmp(rem, "0000000000000000ffff0000", 24)) {
						unsigned long a = hex_n(rem + 24, 8);
						unsigned o1 = a & 255, o2 = (a >> 8) & 255, o3 = (a >> 16) & 255, o4 = (a >> 24) & 255;
						pub = public_v4(o1, o2);
						snprintf(c->ip, sizeof c->ip, "%u.%u.%u.%u", o1, o2, o3, o4);
					} else {
						int first = hexv(rem[6]) * 16 + hexv(rem[7]);   /* 第一個位元組（小端：每 4 位元組一組，最高位元組在每組最後） */
						pub = (first & 0xe0) == 0x20;
						snprintf(c->ip, sizeof c->ip, "[%.32s]", rem);
					}
				}
				if (pub && port > 0) { c->ino = inode; c->port = port; c->v6 = v6; n++; }
			}
		}
		if (!nl) break;
		l = nl;
	}
	free(t);
	return n;
}

static void check_privconn(ICtx *c)
{
	Conn cn[256];
	int n = load_conns("/proc/net/tcp", 0, cn, 256, 0);
	n = load_conns("/proc/net/tcp6", 1, cn, 256, n);
	if (!n) return;
	if (!c->o->admin && geteuid() != 0 && !*dr_root()) { ioc_unchecked(_("特權（root）行程的對外連線：需要管理員才看得到別人的行程")); return; }
	static const int COMMON[] = { 22, 25, 53, 80, 123, 389, 443, 465, 514, 587, 636, 853, 873, 993, 995, 1883, 3128, 5222, 5228, 5671, 8080, 8443, 8883, 9418, 11371, 0 };
	static const int BAD[] = { 4444, 4445, 1337, 31337, 5555, 6666, 6667, 6697, 9001, 9030, 12345, 54321, 1234, 7777, 8888, 9999, 0 };
	static const char *const OKP[] = { "NetworkManager", "tailscaled", "containerd", "dockerd", "k3s", "kubelet", "snapd", "unattended-upgr", "fwupd", "packagekitd", "openvpn", "zerotier-one", "teamviewerd", "anydesk", "rustdesk", "nebula", "cloudflared", "ssh", "scp", "sftp", "rsync", "git", "apt", "apt-get", "dpkg", "dnf", "yum", "pomelo-", "systemd-", "chronyd", "ntpd", "tor", "frpc", "wg", "pomelo-vpn", NULL };
	char hi[620] = "", mid[620] = ""; int nhi = 0, nmid = 0, pid0 = 0, pid1 = 0;
	for (int i = 0; i < nPV; i++) {
		LP *p = &PV[i];
		if (p->uid != 0 || p->in_ct || !p->comm[0]) continue;
		if (starts_set(p->comm, OKP) || ioc_allow("net", p->comm)) continue;
		char fdp[INTR_PATH + 64];
		char proc[INTR_PATH];
		intr_R(proc, sizeof proc, "/proc");
		snprintf(fdp, sizeof fdp, "%s/%d/fd", proc, p->pid);
		DIR *d = opendir(fdp);
		struct dirent *e;
		while (d && (e = readdir(d))) {
			if (!isdigit((unsigned char)e->d_name[0])) continue;
			char fp[INTR_PATH + 128], tgt[64];
			snprintf(fp, sizeof fp, "%s/%s", fdp, e->d_name);
			ssize_t k = readlink(fp, tgt, sizeof tgt - 1);
			if (k <= 8) continue;
			tgt[k] = 0;
			if (strncmp(tgt, "socket:[", 8)) continue;
			unsigned long ino = strtoul(tgt + 8, NULL, 10);
			for (int j = 0; j < n; j++) {
				if (cn[j].ino != ino) continue;
				int common = 0, bad = 0;
				for (int q = 0; COMMON[q]; q++) if (COMMON[q] == cn[j].port) common = 1;
				for (int q = 0; BAD[q]; q++) if (BAD[q] == cn[j].port) bad = 1;
				if (common) continue;
				char line[200];
				snprintf(line, sizeof line, "PID %d %s → %s:%d", p->pid, p->comm, cn[j].ip, cn[j].port);
				if (bad) { nhi++; if (!pid0) pid0 = p->pid; if (strlen(hi) < sizeof hi - 220) snprintf(hi + strlen(hi), sizeof hi - strlen(hi), "%s%s", hi[0] ? "\n" : "", line); }
				else { nmid++; if (!pid1) pid1 = p->pid; if (strlen(mid) < sizeof mid - 220) snprintf(mid + strlen(mid), sizeof mid - strlen(mid), "%s%s", mid[0] ? "\n" : "", line); }
			}
		}
		if (d) closedir(d);
	}
	if (nhi) {
		IFind *f = intr_add(c->out, "intr.ioc.privconn.bad", IC_NET, DR_SEV_HIGH, 60);
		intr_set_title(f, _("有 %d 個 root 行程連到常見的後門／殭屍網路埠（4444、1337、6667、9001…）"), nhi);
		snprintf(f->why, sizeof f->why, "%s", _("這些埠是反向 shell（Metasploit 預設 4444）、IRC 殭屍網路、Tor 與常見後門的慣用埠。root 行程連到這類埠的外部位址，可能是被控制的機器在回連。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", hi);
		snprintf(f->advice, sizeof f->advice, "%s", _("記下 PID 與對方位址，建立證據包，再到「連線」頁看該行程的來源與父行程；確認不是你自己的服務後隔離網路。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("你自己的服務（遊戲伺服器、開發中的程式）剛好用到這些埠；對方是你認得的位址時可標為正常。"));
		intr_set_subject(f, hi, 0);
		f->pid = pid0;
	}
	if (nmid) {
		IFind *f = intr_add(c->out, "intr.ioc.privconn", IC_NET, DR_SEV_MED, 30);
		intr_set_title(f, _("有 %d 個 root 行程連到外部的不尋常埠"), nmid);
		snprintf(f->why, sizeof f->why, "%s", _("系統服務（更新、時間同步、DNS）通常只連 53、80、123、443 這些常見埠。root 行程連到其他的外部埠，值得確認它是什麼、為什麼要連——被入侵後的後門與資料外傳常用自訂埠。"));
		snprintf(f->evidence, sizeof f->evidence, "%s", mid);
		snprintf(f->advice, sizeof f->advice, "%s", _("確認該程式是你裝的（VPN、遠端桌面、同步軟體、資料庫複寫）；不認得就查它的檔案來源與父行程。"));
		snprintf(f->fp, sizeof f->fp, "%s", _("VPN、遠端桌面（RustDesk、AnyDesk）、郵件與資料庫複寫、自訂埠的 SSH 都會用到不尋常埠；可在 ioc-allow.tsv 以「net<TAB>程式名」略過。"));
		intr_set_subject(f, mid, 0);
		f->pid = pid1;
	}
}

/* ---------------------------------------------------------------- 已知提權工具的檔名 */
static int has_cve(const char *l)
{
	for (const char *p = strstr(l, "cve-"); p; p = strstr(p + 4, "cve-")) {
		if (isdigit((unsigned char)p[4]) && isdigit((unsigned char)p[5]) && isdigit((unsigned char)p[6]) && isdigit((unsigned char)p[7]) && p[8] == '-' && isdigit((unsigned char)p[9]) && isdigit((unsigned char)p[10]) && isdigit((unsigned char)p[11]) && isdigit((unsigned char)p[12])) return 1;
	}
	return 0;
}
static int doc_ext(const char *l)
{
	static const char *e[] = { ".pdf", ".txt", ".md", ".html", ".htm", ".json", ".png", ".jpg", ".jpeg", ".rst", ".log", ".csv", ".xml", ".yaml", ".yml", ".odt", ".docx", ".gif", ".webp", ".svg", ".nasl", ".rules", ".snort", ".sigma", ".patch", ".diff", NULL };
	size_t n = strlen(l);
	for (int i = 0; e[i]; i++) { size_t k = strlen(e[i]); if (n > k && !strcmp(l + n - k, e[i])) return 1; }
	return 0;
}
static const char *ext_of(const char *l) { const char *d = strrchr(l, '.'); return d ? d : ""; }
static int script_ext(const char *l)
{
	const char *e = ext_of(l);
	return !*e || !strcmp(e, ".c") || !strcmp(e, ".py") || !strcmp(e, ".sh") || !strcmp(e, ".pl") || !strcmp(e, ".rb") || !strcmp(e, ".go") || !strcmp(e, ".so") || !strcmp(e, ".elf") || !strcmp(e, ".bin") || !strcmp(e, ".out") || !strcmp(e, ".x") || !strcmp(e, ".cpp") || !strcmp(e, ".rs") || !strcmp(e, ".ko");
}
int ioc_exploit_name(const char *name, int is_dir, int exec)
{
	char l[256];
	size_t k = 0;
	for (; name[k] && k < sizeof l - 1; k++) l[k] = (char)tolower((unsigned char)name[k]);
	l[k] = 0;
	static const char *const tools[] = { "linpeas", "linenum", "linux-exploit-suggester", "les.sh", "pspy32", "pspy64", "pspy.", "dirtycow", "dirty_cow", "dirtypipe", "dirty_pipe", "dirtycred", "pwnkit", "gconv_path=", "polkit-exploit", "looneytunables", "looney-tunables",
		"baron_samedit", "baron-samedit", "sudoedit-exploit", "linuxprivchecker", "unix-privesc-check", "linux-smart-enumeration", "lse.sh", "linux-privesc", "privesc.sh", "getroot", "local_root", "localroot", "rootkit", "suidshell", "rootshell", "gameover", "cowroot", "overlayfs-exploit", NULL };
	for (int i = 0; tools[i]; i++) if (strstr(l, tools[i])) { if (!is_dir && doc_ext(l)) return 0; return 1; }
	if (has_cve(l)) return !doc_ext(l) && (is_dir || exec || script_ext(l));
	if (strstr(l, "exploit") && !is_dir && !doc_ext(l) && (exec || script_ext(l))) return 1;
	return 0;
}

typedef struct { char list[620]; int n, tmp; } ExpAcc;
static void exp_dir(ICtx *c, const char *disp, int depth, int maxd, ExpAcc *a)
{
	char full[INTR_PATH];
	intr_R(full, sizeof full, disp);
	DIR *d = opendir(full);
	struct dirent *e;
	if (!d) return;
	while ((e = readdir(d))) {
		if (e->d_name[0] == '.' && (!e->d_name[1] || (e->d_name[1] == '.' && !e->d_name[2]))) continue;
		if (c->o->cancel && *c->o->cancel) break;
		char child[INTR_PATH + 300], cd[INTR_PATH + 300];
		snprintf(child, sizeof child, "%s/%s", full, e->d_name);
		snprintf(cd, sizeof cd, "%s/%s", disp, e->d_name);
		struct stat st;
		if (lstat(child, &st) || S_ISLNK(st.st_mode)) continue;
		c->nfiles++;
		int isd = S_ISDIR(st.st_mode);
		if (ioc_exploit_name(e->d_name, isd, !isd && (st.st_mode & 0111) != 0) && !ioc_allow("exec", cd)) {
			a->n++;
			if (intr_is_tmpdir(cd) || !strncmp(cd, "/var/www/", 9)) a->tmp++;
			if (strlen(a->list) < sizeof a->list - 300) snprintf(a->list + strlen(a->list), sizeof a->list - strlen(a->list), "%s%s%s", a->list[0] ? "\n" : "", cd, isd ? "/" : "");
		}
		if (isd && depth + 1 < maxd && strcmp(e->d_name, "node_modules") && strcmp(e->d_name, ".git") && strcmp(e->d_name, ".cache") && strcmp(e->d_name, ".local") && strcmp(e->d_name, "snap")) exp_dir(c, cd, depth + 1, maxd, a);
	}
	closedir(d);
}

static void check_exploitfile(ICtx *c)
{
	ExpAcc a;
	memset(&a, 0, sizeof a);
	static const char *tmp[] = { "/tmp", "/var/tmp", "/dev/shm" };
	for (size_t i = 0; i < LEN(tmp); i++) exp_dir(c, tmp[i], 0, 3, &a);
	if (!c->o->light) {
		exp_dir(c, "/var/www", 0, 3, &a);
		exp_dir(c, "/root", 0, 2, &a);
		char hp[INTR_PATH];
		intr_R(hp, sizeof hp, "/home");
		DIR *d = opendir(hp);
		struct dirent *e;
		while (d && (e = readdir(d))) {
			if (e->d_name[0] == '.') continue;
			char hd[INTR_PATH + 300];
			snprintf(hd, sizeof hd, "/home/%s", e->d_name);
			exp_dir(c, hd, 0, 3, &a);
		}
		if (d) closedir(d);
	}
	if (!a.n) return;
	IFind *f = intr_add(c->out, "intr.ioc.exploitfile", IC_FS, a.tmp ? DR_SEV_HIGH : DR_SEV_MED, a.tmp ? 55 : 35);
	intr_set_title(f, _("有 %d 個檔案或資料夾的名稱像已知的提權工具或漏洞利用程式（PwnKit、Dirty Pipe、linpeas…）"), a.n);
	snprintf(f->why, sizeof f->why, "%s", _("入侵者拿到一般帳號後，會把本機提權工具（列舉弱點的 linpeas、pspy，或 PwnKit、Dirty Pipe、Dirty COW 的利用程式）放在 /tmp、/dev/shm 或網站目錄執行。這裡只比對檔名與路徑，沒有讀內容、也沒有執行；名稱像不代表真的是。"));
	snprintf(f->evidence, sizeof f->evidence, "%s", a.list);
	snprintf(f->advice, sizeof f->advice, "%s", _("不要執行。用 ls -l、file、sha256sum 記錄後保存證據；檢查是誰、什麼時候放的（檔案時間與日誌）。若是你自己下載來研究的，確認後標為正常。"));
	snprintf(f->fp, sizeof f->fp, "%s", _("資安研究、CTF、滲透測試與修補驗證會刻意下載這些工具；放在家目錄的下載資料夾通常是這種情形。放在 /tmp、/dev/shm、網站目錄就很可疑。"));
	intr_set_subject(f, a.list, 0);
}

void ioc_live_checks(ICtx *c)
{
	procs_load(c);
	check_rootnet(c);
	check_privconn(c);
	free(PV); PV = NULL; nPV = 0;
	check_exploitfile(c);
}
