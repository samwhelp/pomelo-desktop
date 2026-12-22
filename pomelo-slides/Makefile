# SPDX-License-Identifier: GPL-3.0-or-later
# pomelo-slides — Pomelo 簡報（開啟、編輯、存檔 .pptx／.odp）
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
SLIDES_CFLAGS ?= $(shell pkg-config --cflags zlib cairo)
SLIDES_LIBS   ?= $(shell pkg-config --libs zlib) -lm

OBJS = zip.o xml.o slide.o design.o pptx.o odp.o pomelo-slides.o

all: pomelo-slides pomelo-slides.png

%.o: %.c zip.h xml.h slide.h design.h pptx.h odp.h
	$(CC) $(CFLAGS) $(SLIDES_CFLAGS) $(POMELO_CFLAGS) -c -o $@ $<

pomelo-slides: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(POMELO_LIBS) $(SLIDES_LIBS) $(LDFLAGS)

pomelo-slides.png: pomelo-slides
	LD_LIBRARY_PATH="$(LD_LIBRARY_PATH)" ./pomelo-slides --icon $@

install: all
	install -Dm755 pomelo-slides $(DESTDIR)$(PREFIX)/bin/pomelo-slides
	install -Dm644 pomelo-slides.desktop $(DESTDIR)$(PREFIX)/share/applications/pomelo-slides.desktop
	install -Dm644 pomelo-slides.png $(DESTDIR)$(PREFIX)/share/icons/hicolor/256x256/apps/pomelo-slides.png

clean:
	rm -f pomelo-slides pomelo-slides.png *.o

.PHONY: all install clean
