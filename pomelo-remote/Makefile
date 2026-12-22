# SPDX-License-Identifier: GPL-3.0-or-later
# pomelo-remote — Pomelo 遠端桌面（RDP：連到 Windows 的遠端桌面）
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
# RDP 協定用 FreeRDP 函式庫：FreeRDP 3（Ubuntu 24.04 起、Fedora）或 FreeRDP 2（Ubuntu 22.04、Rocky 9）
RDP_PC     := $(shell pkg-config --exists freerdp-client3 && echo freerdp-client3 freerdp3 winpr3 || echo freerdp-client2 freerdp2 winpr2)
RDP_CFLAGS ?= $(shell pkg-config --cflags $(RDP_PC) xcursor xfixes dbus-1) -DWITHOUT_FREERDP_3x_DEPRECATED -DWITHOUT_WINPR_3x_DEPRECATED
RDP_LIBS   ?= $(shell pkg-config --libs $(RDP_PC) xcursor xfixes dbus-1)

all: pomelo-remote pomelo-remote.png

pomelo-remote: pomelo-remote.c session.c secret.c
	$(CC) $(CFLAGS) $(RDP_CFLAGS) $(POMELO_CFLAGS) -o $@ pomelo-remote.c $(POMELO_LIBS) $(RDP_LIBS) -lm $(LDFLAGS)

pomelo-remote.png: pomelo-remote
	LD_LIBRARY_PATH="$(LD_LIBRARY_PATH)" ./pomelo-remote --icon $@

install: all
	install -Dm755 pomelo-remote $(DESTDIR)$(PREFIX)/bin/pomelo-remote
	install -Dm644 pomelo-remote.desktop $(DESTDIR)$(PREFIX)/share/applications/pomelo-remote.desktop
	install -Dm644 pomelo-remote.png $(DESTDIR)$(PREFIX)/share/icons/hicolor/256x256/apps/pomelo-remote.png

clean:
	rm -f pomelo-remote pomelo-remote.png

.PHONY: all install clean
