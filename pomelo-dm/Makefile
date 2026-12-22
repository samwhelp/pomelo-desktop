# SPDX-License-Identifier: GPL-3.0-or-later
# pomelo-dm — Pomelo 登入管理員（只需要 libc 與 libpam）
# PAM 設定的寫法：debian（@include common-*）或 redhat（include system-auth、password-auth）
PAMSTYLE ?= debian
PAMSUFFIX = $(if $(filter redhat,$(PAMSTYLE)),.redhat,)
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
VERSION ?= $(shell sed -n 's/.*POMELO_VERSION "\(.*\)"/\1/p' ../libpomelo/pomelo.h)

pomelo-dm: pomelo-dm.c
	$(CC) $(CFLAGS) -DVERSION='"$(VERSION)"' -o $@ pomelo-dm.c -lpam $(LDFLAGS)

install: pomelo-dm
	install -Dm755 pomelo-dm $(DESTDIR)$(PREFIX)/sbin/pomelo-dm
	install -Dm755 pomelo-dm-switch $(DESTDIR)$(PREFIX)/sbin/pomelo-dm-switch
	install -Dm644 pomelo-dm.pam$(PAMSUFFIX) $(DESTDIR)/etc/pam.d/pomelo-dm
	install -Dm644 pomelo-dm-autologin.pam$(PAMSUFFIX) $(DESTDIR)/etc/pam.d/pomelo-dm-autologin
	install -Dm644 dm.conf $(DESTDIR)/etc/pomelo/dm.conf
	install -Dm644 pomelo-dm.service $(DESTDIR)/usr/lib/systemd/system/pomelo-dm.service
	install -Dm644 10-pomelo.conf $(DESTDIR)/usr/share/X11/xorg.conf.d/10-pomelo.conf

clean:
	rm -f pomelo-dm

.PHONY: install clean
