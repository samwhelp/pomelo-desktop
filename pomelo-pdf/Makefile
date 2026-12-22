# SPDX-License-Identifier: GPL-3.0-or-later
# pomelo-pdf — Pomelo PDF 閱讀器（自己寫的 PDF 核心）
PREFIX ?= /usr/local
CFLAGS ?= -O2 -pipe -Wall -Wextra -Wno-unused-parameter -Wno-format-truncation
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
PDF_CFLAGS ?= $(shell pkg-config --cflags cairo freetype2 fontconfig zlib libcrypto)
PDF_LIBS   ?= $(shell pkg-config --libs cairo freetype2 fontconfig zlib libcrypto) -ljpeg -ldl -lpthread -lm

CORE = pdf-obj.c pdf-tables.c pdf-cmap.c pdf-font.c pdf-func.c pdf-image.c pdf-render.c pdf-doc.c pdf-write.c pdf-edit.c pdf-sign.c pdf-p11.c pdf-form.c pdf-content.c pdf-cli.c
OBJS = $(CORE:.c=.o)

all: pomelo-pdf pomelo-pdf.png

%.o: %.c pdf.h
	$(CC) $(CFLAGS) $(PDF_CFLAGS) -c -o $@ $<

pdf-test: $(OBJS) pdf-test.c
	$(CC) $(CFLAGS) $(PDF_CFLAGS) -o $@ pdf-test.c $(OBJS) $(PDF_LIBS) $(LDFLAGS)

pomelo-pdf: $(OBJS) pomelo-pdf.c
	$(CC) $(CFLAGS) $(POMELO_CFLAGS) $(PDF_CFLAGS) -o $@ pomelo-pdf.c $(OBJS) $(POMELO_LIBS) $(PDF_LIBS) $(LDFLAGS)

pomelo-pdf.png: pomelo-pdf
	LD_LIBRARY_PATH="$(LD_LIBRARY_PATH)" ./pomelo-pdf --icon $@

install: all
	install -Dm755 pomelo-pdf $(DESTDIR)$(PREFIX)/bin/pomelo-pdf
	install -Dm644 pomelo-pdf.desktop $(DESTDIR)$(PREFIX)/share/applications/pomelo-pdf.desktop
	install -Dm644 pomelo-pdf.png $(DESTDIR)$(PREFIX)/share/icons/hicolor/256x256/apps/pomelo-pdf.png

# 跟 pdftoppm 比對（開發用；需要 poppler-utils 與 ImageMagick）
pdf-tables.c: gen-tables.py
	python3 gen-tables.py > $@

clean:
	rm -f pomelo-pdf pomelo-pdf.png pdf-test *.o

.PHONY: all install clean
