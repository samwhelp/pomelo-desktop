# SPDX-License-Identifier: GPL-3.0-or-later
# respond.mk — 處置與自動防護（pomelo-doctor/respond/）併入主機醫生的編譯、測試與安裝
# 由 pomelo-doctor/Makefile 在 hard.mk 之後 include。
RESP_SRC = respond/respond.c respond/respond-auto.c respond/respond-admin.c respond/respond-cli.c
OBJ += $(RESP_SRC:.c=.o)
INC += respond/gui-respond.h respond/respond.h

install: install-resp
test: test-resp
clean: clean-resp

install-resp:
	# 管理員那一份（會終止行程、隔離檔案…，經過 pkexec；固定只做 pomelo-doctor --respond-admin，操作有白名單；polkit 每次都要輸入密碼）
	install -Dm755 respond/pomelo-doctor-respond-admin $(DESTDIR)$(PREFIX)/libexec/pomelo/pomelo-doctor-respond-admin
	sed -i 's|/usr/bin/pomelo-doctor|$(PREFIX)/bin/pomelo-doctor|' $(DESTDIR)$(PREFIX)/libexec/pomelo/pomelo-doctor-respond-admin
	install -Dm644 respond/tw.fedora.pomelo.doctor-respond.policy $(DESTDIR)$(PREFIX)/share/polkit-1/actions/tw.fedora.pomelo.doctor-respond.policy
	sed -i 's|/usr/libexec/pomelo|$(PREFIX)/libexec/pomelo|' $(DESTDIR)$(PREFIX)/share/polkit-1/actions/tw.fedora.pomelo.doctor-respond.policy
	# 選用的自動防護（systemd 系統單元；安裝後預設不啟用，沒有設定檔 /etc/pomelo/respond.conf 時 Condition 也不會執行）
	install -Dm644 respond/systemd/pomelo-doctor-respond-auto.service $(DESTDIR)$(PREFIX)/lib/systemd/system/pomelo-doctor-respond-auto.service
	install -Dm644 respond/systemd/pomelo-doctor-respond-auto.timer $(DESTDIR)$(PREFIX)/lib/systemd/system/pomelo-doctor-respond-auto.timer
	sed -i 's|/usr/bin/pomelo-doctor|$(PREFIX)/bin/pomelo-doctor|' $(DESTDIR)$(PREFIX)/lib/systemd/system/pomelo-doctor-respond-auto.service

# 引擎的單元測試（假根目錄、假指令；不碰真的系統）與命令列測試
test-resp:
	$(MAKE) -C respond test
	sh respond/test/respond-cli-test.sh

clean-resp:
	rm -f respond/*.o respond/test/test-respond

.PHONY: install-resp test-resp clean-resp
