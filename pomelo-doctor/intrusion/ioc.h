/* SPDX-License-Identifier: GPL-3.0-or-later */
/* ioc.h — 「被攻擊證據」偵測（0.43）的內部介面
 *
 * 偵測分四組（每組一個 ioc-*.c；全部由 intr_check_ioc() 呼叫，掛在「核心」那一類的最後）：
 *   ioc-logs.c  A／C：日誌裡的記憶體攻擊與崩潰痕跡（segfault、stack smashing、CET 違規…）、同一程式重複崩潰、
 *                    提權嘗試的紀錄（pkexec／sudo／su）、audit／AppArmor／SELinux 拒絕突增
 *   ioc-mem.c   A：ASLR 狀態、coredump、rwx 記憶體區段（堆疊可執行）
 *   ioc-priv.c  B：setuid／capabilities／被蓋住的 /proc/<pid>／root 擁有的使用者持久化檔案／可被一般人改的 root 執行目標
 *   ioc-live.c  C：行程與連線的行為（root 底下的下載／連線工具、特權行程連到不尋常埠）、已知提權工具的檔名
 *   ioc-vuln.c  D：已知本機提權漏洞的暴露（核心範圍表、sudo／polkit／glibc 版本）
 * 原則：只讀；不需要網路；不執行可疑的東西；沒有資料來源時誠實登記「無法檢查」（intr.ioc.unchecked），不說「正常」。
 * 白名單：使用者可在主機醫生資料夾的 ioc-allow.tsv 補（每行「種類<TAB>名稱」，種類 rwx／net／exec／crash），見 ioc_allow()。 */
#ifndef IOC_H
#define IOC_H
#include "intr.h"
void intr_check_ioc(ICtx *c);
void ioc_logs_checks(ICtx *c);
void ioc_logs_cleanup(void);
void ioc_mem_checks(ICtx *c);
void ioc_priv_checks(ICtx *c);
void ioc_live_checks(ICtx *c);
void ioc_vuln_checks(ICtx *c);
/* 共用 */
int ioc_allow(const char *kind, const char *name);            /* 使用者白名單（ioc-allow.tsv） */
int ioc_is_priv_prog(const char *name);                       /* 特權程式或網路服務（崩潰時要特別在意） */
int ioc_is_jit_prog(const char *name);                        /* 瀏覽器、Java、Node…（有 JIT：rwx 與崩潰較常見） */
int ioc_is_dev_prog(const char *name);                        /* 編譯器、除錯器、測試執行器（崩潰是日常） */
int ioc_is_sysexe(const char *exe);                           /* 執行檔在系統目錄（/usr、/opt、/snap、/bin、/lib…） */
void ioc_unchecked(const char *what);                         /* 登記一項「無法檢查」 */
int ioc_unchecked_count(void);
void ioc_unchecked_flush(ICtx *c);                            /* 輸出 intr.ioc.unchecked 並清空 */
void ioc_unchecked_reset(void);
char *ioc_ts(time_t t, char *out, size_t n);                  /* 本地時間 YYYY-MM-DD HH:MM:SS */
/* 版本比較（測試也用）：dpkg 與 rpm 的規則；回傳 <0、0、>0 */
int ioc_dpkg_vercmp(const char *a, const char *b);
int ioc_rpm_vercmp(const char *a, const char *b);
/* 核心版本對照表。ioc_kernel_affected：0＝不受影響、1＝受影響（穩定分支的修補版已知）、2＝主線範圍內但這個分支的修補版不在表裡（不確定） */
typedef struct { const char *cve, *name, *what; int lo[3], hi[3]; int nfix; int fix[8][3]; } IocKernVuln;
extern const IocKernVuln ioc_kvulns[]; extern const int ioc_nkvulns;
int ioc_kernel_affected(const IocKernVuln *v, int maj, int min, int pat);
int ioc_parse_kernel(const char *rel, int *maj, int *min, int *pat);
/* 日誌行分類（ioc-logs.c；測試直接用） */
enum { IOCL_NONE, IOCL_SEGV, IOCL_MEM, IOCL_CET, IOCL_GPF, IOCL_ILL, IOCL_PKEXEC_EXPLOIT, IOCL_PKEXEC_FAIL, IOCL_SUDO_FAIL, IOCL_SU_FAIL, IOCL_SUDO_OK, IOCL_MAC };
int ioc_exploit_name(const char *name, int is_dir, int exec);   /* ioc-live.c：檔名像已知提權工具 */
int ioc_log_classify(const char *ident, const char *msg, char *prog, size_t pn);
#endif
