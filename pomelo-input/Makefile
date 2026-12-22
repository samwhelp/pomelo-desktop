# SPDX-License-Identifier: GPL-3.0-or-later
# pomelo-input — Pomelo 輸入法（XIM 伺服器＋給 Qt 程式的 IBus 協定；注音用 libchewing，其他引擎執行時才 dlopen）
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
PKGS = xcb xcb-shape xcb-keysyms xcb-imdkit cairo-xcb chewing dbus-1 wayland-client xkbcommon
WAYLAND_SCANNER ?= $(shell pkg-config --variable=wayland_scanner wayland-scanner)
DEP_CFLAGS ?= $(shell pkg-config --cflags $(PKGS))
DEP_LIBS   ?= $(shell pkg-config --libs $(PKGS))
CHEWING_VER ?= $(shell pkg-config --modversion chewing 2>/dev/null || echo ?)
VER_FLAGS = -DCHEWING_VERSION=\"$(CHEWING_VER)\"

all: pomelo-input

SRCS = pomelo-input.c ibus.c wl.c eng-chewing.c eng-hangul.c eng-rime.c eng-anthy.c eng-viet.c eng-thai.c eng-translit.c
# 原生 Wayland 程式用的兩個協定（wlroots 原始碼附的 XML，放在 protocol/，建置時產生程式碼）
PROTOS = input-method-unstable-v2 virtual-keyboard-unstable-v1
PROTO_HDR = $(PROTOS:%=protocol/%-client-protocol.h)
PROTO_SRC = $(PROTOS:%=protocol/%-protocol.c)

tables.gen.h: tables/gen.awk $(wildcard tables/*.tsv)
	awk -f tables/gen.awk tables/*.tsv > $@.tmp && mv $@.tmp $@

pomelo-input: $(SRCS) tables.gen.h engine.h ic.h third-party/rime_api.h $(PROTO_HDR) $(PROTO_SRC)
	$(CC) $(CFLAGS) $(VER_FLAGS) $(POMELO_CFLAGS) $(DEP_CFLAGS) -Iprotocol -o $@ $(SRCS) $(PROTO_SRC) $(POMELO_LIBS) $(DEP_LIBS) -ldl -lm $(LDFLAGS)

protocol/%-client-protocol.h: protocol/%.xml
	$(WAYLAND_SCANNER) client-header $< $@

protocol/%-protocol.c: protocol/%.xml
	$(WAYLAND_SCANNER) private-code $< $@

install: all
	install -Dm755 pomelo-input $(DESTDIR)$(PREFIX)/bin/pomelo-input
	install -Dm755 ibus-daemon.stub $(DESTDIR)$(PREFIX)/lib/pomelo-input/qt-ibus/ibus-daemon

clean:
	rm -f pomelo-input tables.gen.h $(PROTO_HDR) $(PROTO_SRC)

.PHONY: all install clean
