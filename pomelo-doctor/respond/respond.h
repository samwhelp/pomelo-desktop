/* SPDX-License-Identifier: GPL-3.0-or-later */
/* respond.h — 主機醫生「處置與自動防護」（0.43）的介面
 *
 * 兩層：
 *   A. 一鍵處置：入侵檢查發現可疑跡象後，使用者按卡片上的按鈕、看過確認視窗、輸入管理員密碼才執行。
 *      終止行程、隔離檔案、拿掉 setuid／capability、停用自動啟動項目、鎖定帳號、移除可疑 authorized_keys 行、暫時封鎖來源 IP。
 *   B. 選用的自動防護（預設關閉）：暴力登入來源 IP 暫時封鎖（到期自動解除）、高風險偵測只通知。
 *
 * 不可違反的規則：
 *   1. 每個動作只作用在「該筆偵測證據指出的具體對象」：管理員那一份（pomelo-doctor --respond-admin）自己重新掃描、
 *      用證據代碼（handle）找回那一筆發現，再從證據裡導出可處置的對象清單；呼叫者給的對象必須與清單逐字相同，否則拒絕。
 *      它不接受任意路徑、指令或範本。
 *   2. 所有寫入、修改、刪除、停止都要使用者確認；polkit 動作 tw.fedora.pomelo.doctor-respond 是 auth_admin（每次輸入密碼），
 *      程式（包括小柚）不能代按；逾時或取消＝拒絕。
 *   3. 動作前備份、可還原（行程無法還原，會明說）；不自動刪除檔案（只隔離，原檔留在隔離區）。
 *   4. 稽核日誌 /var/lib/pomelo/respond/audit.log 不能被設定關閉：寫不進去就拒絕執行（fail closed）。
 *   5. 外部指令只用絕對路徑、固定 PATH、清環境，不經 shell。
 * 假根目錄（POMELO_DOCTOR_ROOT）＋ POMELO_RESPOND_TEST：測試用，/proc、/etc、/var、/home 都從假根目錄讀寫，外部指令只用 POMELO_RESPOND_BIN 底下的假指令。 */
#ifndef RESPOND_H
#define RESPOND_H
#include "../intrusion/intr.h"

#define RSP_VAR     "/var/lib/pomelo"
#define RSP_STATE   RSP_VAR "/respond"
#define RSP_QUAR    RSP_VAR "/quarantine"
#define RSP_CONF    "/etc/pomelo/respond.conf"
#define RSP_FWHELPER "/usr/libexec/pomelo/pomelo-firewall-helper"
#define RSP_ADMIN    "/usr/libexec/pomelo/pomelo-doctor-respond-admin"

/* 動作 */
enum { RA_KILL, RA_KILL9, RA_QUAR, RA_UNSUID, RA_NOCAP, RA_DISABLE, RA_LOCK, RA_REMKEY, RA_BLOCKIP, RA_N };
const char *rsp_act_name(int a);                 /* kill kill9 quarantine unsuid nocap disable lock remkey blockip */
int rsp_act_from_name(const char *s);            /* -1＝不認得 */
const char *rsp_act_title(int a);                /* 按鈕與對話框標題（已翻譯） */

/* 證據代碼：sha256(發現的 key) 的前 16 碼（只含 0-9a-f） */
void rsp_handle(const IFind *f, char out[17]);
int rsp_valid_handle(const char *h);

/* 一個發現可處置的對象（只從證據導出） */
typedef struct { char val[INTR_PATH]; char text[320]; } RObj;
int rsp_objects(const IFind *f, int act, RObj *out, int max);   /* 回傳個數；0＝這筆發現不提供這個動作 */
int rsp_offered(const IFind *f, int *acts, int max);            /* 卡片上要出現哪些按鈕 */

/* 預覽（唯讀，一般使用者就能跑；看得到的部分才驗證，其餘留給管理員那一份執行時驗證） */
typedef struct {
	int ok;                    /* 1＝可以處置；0＝不行（refuse 說明原因） */
	int restorable;            /* 1＝可以一鍵還原 */
	char title[160];
	char what[1600];           /* 會動到什麼（逐項） */
	char side[800];            /* 可能的副作用 */
	char undo[600];            /* 如何還原 */
	char refuse[400];          /* ok＝0 時的原因與建議 */
	char bind[64];             /* 預覽當下對象的識別（行程啟動時間、檔案雜湊…），執行時要一致 */
	int need_second;           /* 1＝這是強制結束，要再次確認 */
} RPlan;
void rsp_plan(const IFind *f, int act, const char *obj, RPlan *p);

/* 執行（root；測試用旗標下可非 root）。輸出機器可讀的行：RES\tok|fail|refuse\t記錄代碼\t訊息、最後 DONE。回傳 0＝成功 */
typedef struct { int ttl; int auto_ban; } ROpt;
int rsp_exec(const IFind *f, int act, const char *obj, const char *bind, const ROpt *opt, FILE *out);
int rsp_restore(const char *rid, FILE *out);

/* 記錄（/var/lib/pomelo/respond/records/<代碼>/rec；一般使用者可讀） */
typedef struct {
	char rid[48]; time_t ts; int act; char fid[40]; char obj[INTR_PATH]; char status[16];   /* done／restored／expired／failed */
	time_t expires; int restorable; char note[200]; int auto_ban;
} RRec;
int rsp_records(RRec *v, int max);               /* 新的在前 */
int rsp_expire(FILE *out);                       /* 到期的 IP 封鎖解除；回傳解除幾筆 */

/* 確認對話框：只有「在時限內按下確定」才算同意；逾時或沒按＝拒絕。小柚與任何自動化程序不經過這裡，也不能代按。 */
#define RSP_DIALOG_TIMEOUT 120
static inline int rsp_dialog_ok(int clicked, time_t opened, time_t now, int timeout_s) { return clicked && opened > 0 && now >= opened && now - opened <= timeout_s; }
/* 取得掃描結果（管理員那一份用 admin＝1；測試用旗標下可改讀 POMELO_RESPOND_FIXTURE 的序列化結果） */
int rsp_scan(IResult *r, int deep);

/* 管理員那一份：pomelo-doctor --respond-admin 操作…（白名單：do、restore、expire、list、auto-run、auto-set） */
int rsp_admin_main(int argc, char **argv, FILE *out);
int rsp_run_admin(const char *const *args, int nargs, char **out);   /* 同步經過 pkexec 執行；126／127＝沒有取得權限 */

/* ---------------------------------------------------------------- 自動防護（respond-auto.c） */
typedef struct {
	int ban_on;                /* 暴力登入來源暫時封鎖 */
	int fail_count, window_s, ban_s;
	int notify_on;             /* 高風險偵測只通知 */
	char allow[600];           /* 使用者白名單（逗號分隔的 IP 或 IPv4 CIDR） */
} RConf;
void rsp_conf_default(RConf *c);
int rsp_conf_load(RConf *c);                     /* 讀 /etc/pomelo/respond.conf（壞掉的欄位回預設）；回傳 1＝檔案存在 */
int rsp_conf_valid(const RConf *c, char *err, size_t n);
int rsp_conf_write(const RConf *c);              /* root；原子寫入 */
int rsp_ip_private(const char *ip);              /* 私有、loopback、link-local、保留、多點 */
int rsp_ip_allowed(const RConf *c, const char *ip);   /* 在使用者白名單裡 */
int rsp_current_sources(char (*out)[64], int max);    /* 目前連進來的來源（連線與工作階段） */
int rsp_auto_run(FILE *out);                     /* 計時器每次執行：讀日誌、封鎖、通知 */
int rsp_auto_status(FILE *out);
int rsp_alerts_append(DrAlert *out, int n, int max);   /* 自動防護的提示（給使用者那一份的通知用） */
int rsp_audit(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
/* 內部共用（respond.c 與 respond-auto.c） */
int rsp_test_mode(void);
char *rsp_p(char *buf, size_t n, const char *abs);
int rsp_block_ip(const char *ip, int ttl, const char *why, int auto_ban, const char *fid, FILE *out);
int rsp_run(const char *const *argv, char *out, size_t on, int timeout_ms);
#endif
