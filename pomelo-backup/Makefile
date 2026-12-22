# SPDX-License-Identifier: GPL-3.0-or-later
# pomelo-backup — Pomelo 備份（rsync 硬連結快照＋排程＋還原＋偵測既有備份）
PREFIX ?= /usr/local
CFLAGS ?= -Os -pipe -Wall -Wextra -Wno-unused-parameter -Wno-format-truncation
# 編譯期記憶體攻擊防護（docs/安全審查.md「編譯期防護」；每個 Makefile 用同一段，改動請全部一起改）
# 堆疊保護、堆疊碰撞保護、FORTIFY、PIE、完整 RELRO；另加 CET／BTI 控制流程保護、noexecstack、separate-code、
# -fno-plt（GOT 可唯讀）、堆疊變數歸零、格式字串錯誤即失敗。編譯器不支援的旗標用試編自動跳過
# （Rocky 9 的 gcc 11 沒有 -ftrivial-auto-var-init；arm64 與 x86-64 的控制流程旗標互斥）。
hardok = $(shell $(or $(CC),cc) -Werror $(1) -x c -c -o /dev/null /dev/null >/dev/null 2>&1 && echo $(1))
IBT_LD := -Wl,-z,ibt -Wl,-z,shstk
HARD_CF := $(foreach f,-fcf-protection=full -mbranch-protection=standard -fno-plt -ftrivial-auto-var-init=zero,$(call hardok,$(f)))
override CFLAGS += -fstack-protector-strong -fstack-clash-protection -D_FORTIFY_SOURCE=3 -fPIE -pie \
                   -Wformat -Wformat-security -Werror=format-security $(HARD_CF)
override LDFLAGS += -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,-z,separate-code $(if $(findstring -fcf-protection=full,$(HARD_CF)),$(IBT_LD))
# 特權程式（root 或 setuid／pkexec 執行）：所有函式都加堆疊保護
override CFLAGS += -fstack-protector-all
POMELO_CFLAGS ?= $(shell pkg-config --cflags pomelo)
POMELO_LIBS   ?= $(shell pkg-config --libs pomelo)
DBUS_CFLAGS ?= $(shell pkg-config --cflags dbus-1 2>/dev/null)
DBUS_LIBS   ?= $(shell pkg-config --libs dbus-1 2>/dev/null)
ifneq ($(DBUS_LIBS),)
DBUSDEF = -DBK_DBUS
endif

# 核心：不需要 libpomelo 與顯示器（命令列、systemd 服務、單元測試、helper 共用）
CORE = util.c plan.c sched.c retain.c dest.c engine.c restore.c detect.c notify.c status.c cli.c
GUI  = gui.c
HDR  = bk.h
DBG  = -g -O1 -Wall -Wextra -Wno-unused-parameter -Wno-format-truncation
BINDIR_DEF = -DBINDIR='"$(PREFIX)/bin"'

all: pomelo-backup pomelo-backup-admin pomelo-backup.png

GUIH = gui-kit.h gui-modal.h gui-home.h gui-wiz.h gui-restore.h

pomelo-backup: $(CORE) $(GUI) main.c $(HDR) $(GUIH)
	$(CC) $(CFLAGS) $(POMELO_CFLAGS) $(DBUS_CFLAGS) $(DBUSDEF) $(BINDIR_DEF) -DBK_USE_PM_TR -D'_(s)=pm_tr(s)' -o $@ $(CORE) $(GUI) main.c $(POMELO_LIBS) $(DBUS_LIBS) -lm -lpthread $(LDFLAGS)

# 特權輔助程式：只接受固定的子命令，不連 libpomelo
pomelo-backup-admin: admin.c $(HDR)
	$(CC) $(CFLAGS) -o $@ admin.c $(LDFLAGS)

pomelo-backup.png: pomelo-backup
	LD_LIBRARY_PATH="$(LD_LIBRARY_PATH)" ./pomelo-backup --icon $@

# 沒有圖形介面的版本（測試、伺服器）
test/pbk: $(CORE) main.c $(HDR)
	$(CC) $(DBG) -DBK_NO_GUI $(BINDIR_DEF) -o $@ $(CORE) main.c

test/test-bk: test/test-bk.c $(CORE) $(HDR)
	$(CC) $(DBG) -DBK_NO_GUI -o $@ test/test-bk.c $(CORE)
test: test/test-bk test/pbk
	test/test-bk

install: all
	install -Dm755 pomelo-backup $(DESTDIR)$(PREFIX)/bin/pomelo-backup
	install -Dm644 pomelo-backup.desktop $(DESTDIR)$(PREFIX)/share/applications/pomelo-backup.desktop
	install -Dm644 pomelo-backup.png $(DESTDIR)$(PREFIX)/share/icons/hicolor/256x256/apps/pomelo-backup.png
	install -Dm755 pomelo-backup-admin $(DESTDIR)$(PREFIX)/libexec/pomelo/pomelo-backup-admin
	install -Dm644 tw.fedora.pomelo.backup.policy $(DESTDIR)$(PREFIX)/share/polkit-1/actions/tw.fedora.pomelo.backup.policy
	sed -i 's|/usr/libexec/pomelo|$(PREFIX)/libexec/pomelo|' $(DESTDIR)$(PREFIX)/share/polkit-1/actions/tw.fedora.pomelo.backup.policy
	# systemd 使用者單元範本（預設不啟用；使用者在精靈裡建立計畫時才由程式 enable）
	install -Dm644 systemd/pomelo-backup@.service $(DESTDIR)$(PREFIX)/lib/systemd/user/pomelo-backup@.service
	install -Dm644 systemd/pomelo-backup@.timer $(DESTDIR)$(PREFIX)/lib/systemd/user/pomelo-backup@.timer
	sed -i 's|/usr/bin|$(PREFIX)/bin|' $(DESTDIR)$(PREFIX)/lib/systemd/user/pomelo-backup@.service

clean:
	rm -f pomelo-backup pomelo-backup-admin pomelo-backup.png *.o test/pbk test/test-bk

.PHONY: all clean test install
