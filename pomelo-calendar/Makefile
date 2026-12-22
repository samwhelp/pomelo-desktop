# SPDX-License-Identifier: GPL-3.0-or-later
# pomelo-calendar — Pomelo 行事曆（月／週／日／議程、iCalendar、提醒、CalDAV）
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
DBUS_CFLAGS ?= $(shell pkg-config --cflags dbus-1)
DBUS_LIBS   ?= $(shell pkg-config --libs dbus-1)

CORE = cal.o ics.o store.o lunar.o holiday.o holiday-data.o
APP  = app.o cli.o caldav.o gui.o main.o

all: pomelo-calendar pomelo-calendar.png

cal.o ics.o store.o lunar.o holiday.o holiday-data.o: cal.h
%.o: %.c cal.h app.h
	$(CC) $(CFLAGS) $(POMELO_CFLAGS) $(DBUS_CFLAGS) -c -o $@ $<

pomelo-calendar: $(CORE) $(APP)
	$(CC) $(CFLAGS) -o $@ $(CORE) $(APP) $(POMELO_LIBS) $(DBUS_LIBS) -lm $(LDFLAGS)

pomelo-calendar.png: pomelo-calendar
	LD_LIBRARY_PATH="$(LD_LIBRARY_PATH)" ./pomelo-calendar --icon $@

# 單元測試（核心不需要 libpomelo 與顯示器）：make test
test/test-cal: test/test-cal.c $(CORE:.o=.c) cal.h
	$(CC) -g -O1 -Wall -Wextra -Wno-unused-parameter -Wno-format-truncation -o $@ test/test-cal.c $(CORE:.o=.c) -lm

test: test/test-cal
	TZ=Asia/Taipei test/test-cal test/fixtures $(BIG)

install: all
	install -Dm755 pomelo-calendar $(DESTDIR)$(PREFIX)/bin/pomelo-calendar
	install -Dm644 pomelo-calendar.desktop $(DESTDIR)$(PREFIX)/share/applications/pomelo-calendar.desktop
	install -Dm644 pomelo-calendar.png $(DESTDIR)$(PREFIX)/share/icons/hicolor/256x256/apps/pomelo-calendar.png

clean:
	rm -f pomelo-calendar pomelo-calendar.png *.o test/test-cal

.PHONY: all install clean test
