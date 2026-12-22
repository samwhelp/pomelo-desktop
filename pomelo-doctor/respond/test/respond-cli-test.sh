#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# 處置與自動防護的命令列測試：用編好的 pomelo-doctor（make 之後）＋假根目錄＋假指令（respond/test/fakes）＋固定的掃描結果（POMELO_RESPOND_FIXTURE）。
# 只讀的 --respond-targets／--respond-plan／--respond status、確認規則（非互動沒有 --yes 一律拒絕，結束碼 3、什麼都不動）、
# 經過管理員那一份的流程（假 pkexec 只記錄呼叫方式；POMELO_DOCTOR_RESPOND_ADMIN 接到測試用入口）、參數白名單、稽核日誌不能關。
# 絕不碰真的 /etc、防火牆、行程，也絕不呼叫真的 pkexec。
# 用法：sh respond/test/respond-cli-test.sh [暫存資料夾]
HERE=$(cd "$(dirname "$0")/../.." && pwd); L=${LIBPOMELO:-$HERE/../libpomelo}
T=${1:-${TESTTMP:-${TMPDIR:-/tmp}}/resp-cli-test}
rm -rf "$T"; mkdir -p "$T"
R=$T/root; mkdir -p "$R/etc/pomelo" "$R/proc/net" "$R/tmp" "$R/usr/bin" "$R/var/lib/dpkg/info" "$R/home/u" "$T/state" "$T/hist" "$T/bin"
printf 'root:x:0:0:root:/root:/bin/bash\nu:x:1000:1000:u:/home/u:/bin/bash\n' > "$R/etc/passwd"
cp -r "$HERE/respond/test/fakes" "$T/fakes"; : > "$T/cmd.log"
printf 'evil payload\n' > "$R/tmp/m1"; chmod 755 "$R/tmp/m1"
# 固定的掃描結果：一筆挖礦連線（IP）、一筆惡意檔案（隔離）、一筆系統設定被改（不提供任何處置）
K1='intr.net.minerport|x|0000000000000000'; K2='intr.ioc.exploitfile|/tmp/m1|0000000000000000'
H1=$(printf '%s' "$K1" | sha256sum | cut -c1-16); H2=$(printf '%s' "$K2" | sha256sum | cut -c1-16)
H3=$(printf '%s' 'intr.integ.config|x|0000000000000000' | sha256sum | cut -c1-16)
printf 'M\t0\t0\t0\t0\t0\t0\t0\t0.00\t0.00\t0\t\nF\t0\t3\t80\t0\t0\t0\tintr.net.minerport\t\tintr.net.minerport%%7Cx%%7C0000000000000000\tx\ttest\t\tx\t\t\t\t198.51.100.7\nF\t0\t3\t80\t0\t0\t0\tintr.ioc.exploitfile\t\tintr.ioc.exploitfile%%7C/tmp/m1%%7C0000000000000000\t/tmp/m1\ttest\t\t/tmp/m1\t\t\t\t\nF\t0\t3\t80\t0\t0\t0\tintr.integ.config\t\tintr.integ.config%%7Cx%%7C0000000000000000\tx\ttest\t\t/etc/ssh/sshd_config\t\t\t\t\ndone\t1\n' > "$T/fixture.txt"
# 假的 pkexec：只記錄參數，然後說「沒有取得權限」（結束碼 126）
printf '#!/bin/sh\necho "pkexec $*" >> "%s/pkexec.log"\nexit 126\n' "$T" > "$T/bin/pkexec"; chmod +x "$T/bin/pkexec"
export POMELO_DOCTOR_ROOT=$R POMELO_RESPOND_TEST=1 POMELO_RESPOND_BIN=$T/fakes POMELO_RESPOND_FIXTURE=$T/fixture.txt \
  FAKE_ROOT=$R FAKE_LOG=$T/cmd.log FAKE_STATE=$T/state HOME=$R/home/u POMELO_DOCTOR_DIR=$T/hist POMELO_DOCTOR_NOSAMPLE=1 POMELO_RESPOND_UID=1000 \
  LD_LIBRARY_PATH=$L POMELO_I18N_DIR=$L/i18n LANG=zh_TW.UTF-8 LC_ALL=zh_TW.UTF-8 PATH="$T/bin:$PATH"
unset DISPLAY WAYLAND_DISPLAY POMELO_DOCTOR_RESPOND_ADMIN
D=$HERE/pomelo-doctor
npass=0; nfail=0
chk() { if eval "$2"; then npass=$((npass+1)); else nfail=$((nfail+1)); echo "  失敗：$1"; fi; }
echo "== 唯讀"
"$D" --respond status > "$T/out.txt" 2>&1; rc=$?
chk "--respond status：預設關閉、結束碼 0" '[ $rc = 0 ] && grep -q "關閉（預設）" "$T/out.txt"'
"$D" --respond-targets > "$T/out.txt" 2>&1; rc=$?
chk "--respond-targets：列出可處置的發現與證據代碼" '[ $rc = 0 ] && grep -q "$H1" "$T/out.txt" && grep -q "$H2" "$T/out.txt"'
chk "--respond-targets：系統設定被改那一筆沒有處置" '! grep -q "$H3" "$T/out.txt"'
"$D" --respond-targets --json > "$T/out.json" 2>&1
chk "--respond-targets --json 合法" 'python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert len(d[\"targets\"])==2" "$T/out.json"'
"$D" --respond-plan blockip "$H1" > "$T/out.txt" 2>&1; rc=$?
chk "--respond-plan blockip：預覽有會做什麼、副作用、如何還原" '[ $rc = 0 ] && grep -q "會做什麼" "$T/out.txt" && grep -q "可能的副作用" "$T/out.txt" && grep -q "如何還原" "$T/out.txt" && grep -q "198.51.100.7" "$T/out.txt"'
"$D" --respond-plan quarantine "$H2" > "$T/out.txt" 2>&1; rc=$?
chk "--respond-plan quarantine：預覽含檔案與雜湊" '[ $rc = 0 ] && grep -q "/tmp/m1" "$T/out.txt" && grep -q "SHA-256" "$T/out.txt"'
chk "預覽是唯讀：沒有指令被呼叫、檔案還在、沒有狀態資料夾" '[ ! -s "$T/cmd.log" ] && [ -f "$R/tmp/m1" ] && [ ! -e "$R/var/lib/pomelo/quarantine" ] || [ -z "$(ls -A "$R/var/lib/pomelo/quarantine" 2>/dev/null)" ]'
"$D" --respond-plan blockip 0000000000000000 > /dev/null 2>&1; chk "找不到的證據代碼：結束碼 1" '[ $? = 1 ]'
"$D" --respond-plan blockip ../../etc/passwd > /dev/null 2>&1; chk "路徑樣的證據代碼：結束碼 2" '[ $? = 2 ]'
"$D" --respond-plan rm -rf "$H1" > /dev/null 2>&1; chk "不認得的動作：結束碼 2" '[ $? = 2 ]'
"$D" --respond-plan kill "$H1" > "$T/out.txt" 2>&1; chk "這筆證據沒有提供的動作（IP 不能終止行程）：不能處置" '[ $? != 0 ]'
echo "== 確認規則：非互動沒有 --yes 一律拒絕"
"$D" --respond-do blockip "$H1" < /dev/null > "$T/out.txt" 2>&1; rc=$?
chk "blockip 沒有 --yes：結束碼 3，並說明要加 --yes" '[ $rc = 3 ] && grep -q -- "--yes" "$T/out.txt"'
"$D" --respond-do quarantine "$H2" < /dev/null > "$T/out.txt" 2>&1; rc=$?
chk "quarantine 沒有 --yes：結束碼 3、檔案沒動" '[ $rc = 3 ] && [ -f "$R/tmp/m1" ]'
"$D" --respond enable < /dev/null > "$T/out.txt" 2>&1; rc=$?
chk "--respond enable 沒有 --yes：結束碼 3、沒有寫設定" '[ $rc = 3 ] && [ ! -e "$R/etc/pomelo/respond.conf" ]'
"$D" --respond disable < /dev/null > "$T/out.txt" 2>&1; rc=$?
chk "--respond disable 沒有 --yes：結束碼 3" '[ $rc = 3 ]'
"$D" --respond-undo 20260101-000000-blockip-aaaa < /dev/null > "$T/out.txt" 2>&1; rc=$?
chk "--respond-undo 找不到的記錄：結束碼 1" '[ $rc = 1 ]'
chk "拒絕時：沒有呼叫 pkexec、沒有呼叫任何指令" '[ ! -e "$T/pkexec.log" ] && [ ! -s "$T/cmd.log" ]'
"$D" --respond enable --ban-fail 0 --yes > /dev/null 2>&1; chk "--respond enable 不合法的次數：結束碼 2" '[ $? = 2 ]'
"$D" --respond enable --no-ban --no-notify --yes > /dev/null 2>&1; chk "--respond enable 兩項都關：結束碼 2" '[ $? = 2 ]'
echo "== 管理員流程（假 pkexec）"
"$D" --respond-do blockip "$H1" --yes > "$T/out.txt" 2>&1; rc=$?
chk "有 --yes 但沒有取得管理員權限（假 pkexec 126）：結束碼 1、說明沒有做任何事" '[ $rc = 1 ] && grep -q "沒有取得管理員權限" "$T/out.txt"'
chk "呼叫的是 pkexec 加固定路徑的輔助程式，參數只有操作、動作、證據代碼、對象" 'grep -q "^pkexec /usr/libexec/pomelo/pomelo-doctor-respond-admin do blockip $H1 --obj 198.51.100.7" "$T/pkexec.log"'
chk "pkexec 路徑沒有動作" '[ ! -s "$T/cmd.log" ]'
"$D" --respond enable --yes > /dev/null 2>&1
chk "--respond enable --yes 經過 pkexec（auto-set）、沒有取得權限不寫設定" 'grep -q "do-not-match" /dev/null || grep -q "pomelo-doctor-respond-admin auto-set ban=1" "$T/pkexec.log" && [ ! -e "$R/etc/pomelo/respond.conf" ]'
echo "== 執行（測試用的管理員入口，取代 pkexec）"
export POMELO_DOCTOR_RESPOND_ADMIN="exec $D --respond-admin \"\$@\""
"$D" --respond-do blockip "$H1" --yes > "$T/out.txt" 2>&1; rc=$?
chk "blockip：成功、結束碼 0" '[ $rc = 0 ] && grep -q "成功" "$T/out.txt"'
chk "呼叫了防火牆輔助程式（先備份規則、再封鎖，預設 24 小時）" 'grep -q "pomelo-firewall-helper backup doctor-respond" "$T/cmd.log" && grep -q "pomelo-firewall-helper ban 198.51.100.7 86400" "$T/cmd.log"'
RID=$("$D" --respond-list | awk '/blockip/ {print $1; exit}')
"$D" --respond-list --json > "$T/out.json" 2>&1
chk "--respond-list --json 合法、有一筆 blockip 且可還原" 'python3 -c "import json,sys; d=json.load(open(sys.argv[1])); r=d[\"records\"] if isinstance(d,dict) else d; assert len(r)==1 and r[0][\"action\"]==\"blockip\" and r[0][\"restorable\"] is True" "$T/out.json"'
chk "稽核日誌有意圖與完成" 'grep -q "intent	blockip" "$R/var/lib/pomelo/respond/audit.log" && grep -q "done	blockip" "$R/var/lib/pomelo/respond/audit.log"'
"$D" --respond status > "$T/out.txt" 2>&1
chk "--respond status 顯示目前有效的 IP 封鎖 1 筆" 'grep -q "：1" "$T/out.txt"'
"$D" --respond-undo "$RID" < /dev/null > "$T/out.txt" 2>&1; rc=$?
chk "還原沒有 --yes：結束碼 3、沒有 unban" '[ $rc = 3 ] && ! grep -q "firewall-helper unban" "$T/cmd.log"'
"$D" --respond-undo "$RID" --yes > "$T/out.txt" 2>&1; rc=$?
chk "還原有 --yes：成功、呼叫 unban" '[ $rc = 0 ] && grep -q "firewall-helper unban 198.51.100.7" "$T/cmd.log"'
"$D" --respond-undo "$RID" --yes > /dev/null 2>&1; chk "同一筆不能還原第二次" '[ $? != 0 ]'
"$D" --respond-do quarantine "$H2" --yes > "$T/out.txt" 2>&1; rc=$?
chk "quarantine：成功、原檔從原位置移走" '[ $rc = 0 ] && [ ! -e "$R/tmp/m1" ]'
Q=$(ls "$R/var/lib/pomelo/quarantine" | head -1)
chk "隔離區有副本（0700 資料夾、不可執行）" '[ -n "$Q" ] && [ "$(stat -c %a "$R/var/lib/pomelo/quarantine/$Q")" = 700 ]'
RID=$("$D" --respond-list | awk '/quarantine/ {print $1; exit}')
"$D" --respond-undo "$RID" --yes > /dev/null 2>&1
chk "還原：檔案放回原位置、內容相同、權限相同" '[ "$(cat "$R/tmp/m1")" = "evil payload" ] && [ "$(stat -c %a "$R/tmp/m1")" = 755 ]'
echo "== 管理員入口白名單（--respond-admin）"
"$D" --respond-admin do bogus "$H1" > /dev/null 2>&1; chk "不認得的動作：結束碼 2" '[ $? = 2 ]'
"$D" --respond-admin do blockip ../../x > /dev/null 2>&1; chk "路徑樣的證據代碼：結束碼 2" '[ $? = 2 ]'
"$D" --respond-admin do blockip "$H1" --exec id > /dev/null 2>&1; chk "多出來的選項：結束碼 2" '[ $? = 2 ]'
"$D" --respond-admin do quarantine "$H2" /etc/shadow > /dev/null 2>&1; chk "多出來的路徑參數：結束碼 2" '[ $? = 2 ]'
"$D" --respond-admin do quarantine "$H2" --obj /etc/passwd > "$T/out.txt" 2>&1; rc=$?
chk "對象不是證據指出的那一個：拒絕、檔案沒動" '[ $rc != 0 ] && grep -q "refuse" "$T/out.txt" && [ -f "$R/etc/passwd" ] && [ -f "$R/tmp/m1" ]'
"$D" --respond-admin do blockip 0123456789abcdef > "$T/out.txt" 2>&1; chk "找不到的證據：拒絕" '[ $? = 2 ] && grep -q "找不到這筆證據" "$T/out.txt"'
"$D" --respond-admin system "id" > /dev/null 2>&1; chk "不在白名單的操作：結束碼 2" '[ $? = 2 ]'
echo "== 自動防護開啟與關閉"
"$D" --respond enable --yes --allow 203.0.113.0/24 > "$T/out.txt" 2>&1; rc=$?
chk "enable --yes：成功、寫設定、啟用計時器" '[ $rc = 0 ] && grep -q "^ban=1" "$R/etc/pomelo/respond.conf" && grep -q "systemctl enable --now pomelo-doctor-respond-auto.timer" "$T/cmd.log"'
"$D" --respond status > "$T/out.txt" 2>&1
chk "status：已開啟、白名單有寫" 'grep -q "已開啟" "$T/out.txt" && grep -q "203.0.113.0/24" "$T/out.txt"'
chk "稽核日誌有 auto-set" 'grep -q "auto-set	ban=1" "$R/var/lib/pomelo/respond/audit.log"'
"$D" --respond disable --yes > "$T/out.txt" 2>&1; rc=$?
chk "disable --yes：成功、停用計時器、設定全關" '[ $rc = 0 ] && grep -q "systemctl disable --now pomelo-doctor-respond-auto.timer" "$T/cmd.log" && grep -q "^ban=0" "$R/etc/pomelo/respond.conf" && grep -q "^notify=0" "$R/etc/pomelo/respond.conf"'
echo "== 稽核日誌不能關：寫不進去就不動作"
rm -f "$R/var/lib/pomelo/respond/audit.log"; mkdir "$R/var/lib/pomelo/respond/audit.log"
: > "$T/cmd.log"
"$D" --respond-do blockip "$H1" --yes > "$T/out.txt" 2>&1; rc=$?
chk "稽核日誌寫不進去：拒絕、沒有呼叫防火牆" '[ $rc != 0 ] && ! grep -q "firewall-helper ban" "$T/cmd.log" && grep -q "稽核日誌" "$T/out.txt"'
"$D" --respond enable --yes > "$T/out.txt" 2>&1; rc=$?
chk "稽核日誌寫不進去：自動防護也不能開啟" '[ $rc != 0 ] && ! grep -q "enable --now" "$T/cmd.log"'
rmdir "$R/var/lib/pomelo/respond/audit.log"
echo "通過 $npass 項，失敗 $nfail 項"
[ $nfail = 0 ]
