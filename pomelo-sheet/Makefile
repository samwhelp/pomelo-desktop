# SPDX-License-Identifier: GPL-3.0-or-later
# pomelo-sheet — Pomelo 試算表（開啟、編輯、存檔 .xlsx／.ods）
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
SHEET_CFLAGS ?= $(shell pkg-config --cflags zlib)
SHEET_LIBS   ?= $(shell pkg-config --libs zlib) -lm

OBJS = zip.o xml.o sheet.o formula.o tools.o xlsx.o ods.o pomelo-sheet.o

all: pomelo-sheet pomelo-sheet.png

%.o: %.c formula_funcs.inc zip.h xml.h sheet.h formula.h tools.h xlsx.h ods.h
	$(CC) $(CFLAGS) $(SHEET_CFLAGS) $(POMELO_CFLAGS) -c -o $@ $<

pomelo-sheet: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(POMELO_LIBS) $(SHEET_LIBS) $(LDFLAGS)

pomelo-sheet.png: pomelo-sheet
	LD_LIBRARY_PATH="$(LD_LIBRARY_PATH)" ./pomelo-sheet --icon $@

install: all
	install -Dm755 pomelo-sheet $(DESTDIR)$(PREFIX)/bin/pomelo-sheet
	install -Dm644 pomelo-sheet.desktop $(DESTDIR)$(PREFIX)/share/applications/pomelo-sheet.desktop
	install -Dm644 pomelo-sheet.png $(DESTDIR)$(PREFIX)/share/icons/hicolor/256x256/apps/pomelo-sheet.png

clean:
	rm -f pomelo-sheet pomelo-sheet.png *.o

.PHONY: all install clean
