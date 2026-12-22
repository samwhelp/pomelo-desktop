# SPDX-License-Identifier: GPL-3.0-or-later
# pomelo-files — Pomelo 檔案管理員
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

all: pomelo-files pomelo-files.png

pomelo-files: pomelo-files.c files-config.h
	$(CC) $(CFLAGS) $(POMELO_CFLAGS) -o $@ pomelo-files.c $(POMELO_LIBS) -lm $(LDFLAGS)

pomelo-files.png: pomelo-files
	LD_LIBRARY_PATH="$(LD_LIBRARY_PATH)" ./pomelo-files --icon $@

install: all
	install -Dm755 pomelo-files $(DESTDIR)$(PREFIX)/bin/pomelo-files
	install -Dm644 pomelo-files.desktop $(DESTDIR)$(PREFIX)/share/applications/pomelo-files.desktop
	install -Dm644 pomelo-files.png $(DESTDIR)$(PREFIX)/share/icons/hicolor/256x256/apps/pomelo-files.png

clean:
	rm -f pomelo-files pomelo-files.png

.PHONY: all install clean
