# SPDX-License-Identifier: GPL-3.0-or-later
# 處置與自動防護：核心的獨立編譯（不需要 libpomelo、顯示器）
#   make test     編並跑單元測試（假根目錄、假指令；絕不碰真的系統）
# 編譯旗標沿用 pomelo-doctor/Makefile 的同一段（編譯期記憶體攻擊防護；見 docs/安全審查.md）。
CC ?= cc
CFLAGS ?= -O1 -g -pipe -Wall -Wextra -Wno-unused-parameter -Wno-format-truncation
hardok = $(shell $(or $(CC),cc) -Werror $(1) -x c -c -o /dev/null /dev/null >/dev/null 2>&1 && echo $(1))
HARD_CF := $(foreach f,-fcf-protection=full -mbranch-protection=standard -fno-plt -ftrivial-auto-var-init=zero,$(call hardok,$(f)))
override CFLAGS += -fstack-protector-strong -fstack-clash-protection -D_FORTIFY_SOURCE=3 -fPIE -pie \
                   -Wformat -Wformat-security -Werror=format-security $(HARD_CF)
override LDFLAGS += -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,-z,separate-code
override CFLAGS += -fstack-protector-all
DR = ..
IN = $(DR)/intrusion
DRCORE = $(DR)/store.c $(DR)/util.c $(DR)/logparse.c $(DR)/sec.c
INTR_SRC = $(addprefix $(IN)/,intr-util.c intr-data.c intr-persist.c intr-procs.c intr-kmod.c intr-fs.c intr-integrity.c intrusion.c intr-admin.c utmp.c logclass.c logview.c logcli.c timeline.c crosstool.c evidence.c intr-cli.c ioc-util.c ioc-logs.c ioc-mem.c ioc-priv.c ioc-live.c ioc-vuln.c)
RESP_SRC = respond.c respond-auto.c respond-admin.c
STUB = $(IN)/test/stub-sample.c

test/test-respond: test/test-respond.c $(RESP_SRC) $(INTR_SRC) $(DRCORE) $(STUB) respond.h
	$(CC) $(CFLAGS) -DDR_CORE_TEST -I. -o $@ test/test-respond.c $(RESP_SRC) $(INTR_SRC) $(DRCORE) $(STUB) -lm $(LDFLAGS)

test: test/test-respond
	TESTTMP=$${TESTTMP:-/tmp} TZ=Asia/Taipei test/test-respond test

clean:
	rm -f test/test-respond

.PHONY: test clean
