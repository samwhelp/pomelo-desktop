# SPDX-License-Identifier: GPL-3.0-or-later
# pomelo-archive — Pomelo 壓縮管理員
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
POMELO_CFLAGS ?= $(shell pkg-config --cflags pomelo)
POMELO_LIBS   ?= $(shell pkg-config --libs pomelo)
ARCHIVE_CFLAGS ?= $(shell pkg-config --cflags libarchive)
ARCHIVE_LIBS   ?= $(shell pkg-config --libs libarchive)

# ac-*.c 是核心（不 #include <pomelo.h>：那邊有 dpy、T、sh 之類的巨集），cli.c 是命令列，gui-*.c 是介面
CORE = ac-util.c ac-read.c ac-write.c cli.c
GUI  = gui-common.c gui-dialogs.c gui-browse.c
HDRS = ac.h ac-int.h cli.h gui.h

all: pomelo-archive pomelo-archive.png

pomelo-archive: pomelo-archive.c $(CORE) $(GUI) $(HDRS)
	$(CC) $(CFLAGS) $(POMELO_CFLAGS) $(ARCHIVE_CFLAGS) -o $@ pomelo-archive.c $(CORE) $(GUI) $(POMELO_LIBS) $(ARCHIVE_LIBS) -lpthread -lm $(LDFLAGS)

pomelo-archive.png: pomelo-archive
	LD_LIBRARY_PATH="$(LD_LIBRARY_PATH)" ./pomelo-archive --icon $@

# 測試：核心（往返、加密、跨工具、編碼、惡意封存檔…）；PA 可以指定要測哪個執行檔
test: pomelo-archive
	PA=$(CURDIR)/pomelo-archive bash test/test-core.sh

install: all
	install -Dm755 pomelo-archive $(DESTDIR)$(PREFIX)/bin/pomelo-archive
	install -Dm644 pomelo-archive.desktop $(DESTDIR)$(PREFIX)/share/applications/pomelo-archive.desktop
	install -Dm644 pomelo-archive.png $(DESTDIR)$(PREFIX)/share/icons/hicolor/256x256/apps/pomelo-archive.png

clean:
	rm -f pomelo-archive pomelo-archive.png

.PHONY: all test install clean
