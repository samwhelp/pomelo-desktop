# SPDX-License-Identifier: GPL-3.0-or-later
# pomelo-keyring — Pomelo 鑰匙圈（Secret Service）與登入自動解鎖的 PAM 模組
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
POMELO_CFLAGS ?= $(shell pkg-config --cflags pomelo)
POMELO_LIBS   ?= $(shell pkg-config --libs pomelo)
MULTIARCH := $(shell $(CC) -print-multiarch)
# PAM 模組不管 PREFIX 是什麼，都要放在 PAM 找得到的地方
PAMDIR ?= /usr/lib/$(MULTIARCH)/security

all: pomelo-keyring pam_pomelo_keyring.so pomelo-keyring.png

pomelo-keyring: pomelo-keyring.c service.c store.c store.h service.h
	$(CC) $(CFLAGS) $(POMELO_CFLAGS) $$(pkg-config --cflags dbus-1 libcrypto) -o $@ pomelo-keyring.c service.c store.c \
		$(POMELO_LIBS) $$(pkg-config --libs dbus-1 libcrypto) -lm $(LDFLAGS)

pam_pomelo_keyring.so: pam_pomelo_keyring.c
	$(CC) $(CFLAGS) -fPIC -shared -o $@ pam_pomelo_keyring.c -lpam $(LDFLAGS)

pomelo-keyring.png: pomelo-keyring
	LD_LIBRARY_PATH="$(LD_LIBRARY_PATH)" ./pomelo-keyring --icon $@

install: all
	install -Dm755 pomelo-keyring $(DESTDIR)$(PREFIX)/bin/pomelo-keyring
	install -Dm644 pam_pomelo_keyring.so $(DESTDIR)$(PAMDIR)/pam_pomelo_keyring.so
	# Debian／Ubuntu：交給 pam-auth-update 加進 common-auth；Fedora／RHEL 系由 pomelo-dm 的 PAM 設定直接載入
	if [ "$(PAMSTYLE)" != redhat ]; then install -Dm644 pomelo-keyring.pam-config $(DESTDIR)/usr/share/pam-configs/pomelo-keyring; fi
	install -Dm644 pomelo-keyring.desktop $(DESTDIR)$(PREFIX)/share/applications/pomelo-keyring.desktop
	install -Dm644 pomelo-keyring.png $(DESTDIR)$(PREFIX)/share/icons/hicolor/256x256/apps/pomelo-keyring.png

clean:
	rm -f pomelo-keyring pam_pomelo_keyring.so pomelo-keyring.png

.PHONY: all install clean
