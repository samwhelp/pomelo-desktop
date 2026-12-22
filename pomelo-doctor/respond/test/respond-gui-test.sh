#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# 「處置」按鈕、確認視窗、處置紀錄與還原、自動防護卡的畫面測試：headless compositor（libpomelo/tests/wl-apps/lib.sh）
# ＋假根目錄＋假指令＋固定的掃描結果＋假的管理員入口（取代 pkexec）。絕不碰真的系統，也不呼叫真的 pkexec。
# 用法：POMELO_ROOT=… POMELO_TEST_DIR=… sh respond/test/respond-gui-test.sh [dark] [lang]
#   事前：POMELO_TEST_DIR/bin 要有 vptr（sh libpomelo/tests/wl-apps/setup.sh）。截圖放在 $POMELO_TEST_DIR/shots/
HERE=$(cd "$(dirname "$0")/../.." && pwd)
POMELO_ROOT=${POMELO_ROOT:-$(cd "$HERE/.." && pwd)}
. "$POMELO_ROOT/libpomelo/tests/wl-apps/lib.sh"
MODE=${1:-light}; LNG=${2:-zh_TW}
fresh; start; unset DISPLAY
T=$P/rs-gui; rm -rf "$T"; mkdir -p "$T"
R=$T/root; mkdir -p "$R/etc/pomelo" "$R/proc/net" "$R/tmp" "$R/usr/bin" "$R/var/lib/dpkg/info" "$R/home/u/.config/pomelo" "$T/state" "$T/hist"
printf 'root:x:0:0:root:/root:/bin/bash\nu:x:1000:1000:u:/home/u:/bin/bash\nevil:x:1001:1001:e:/home/evil:/bin/bash\n' > "$R/etc/passwd"
printf 'root:$6$a:19000::::::\nu:$6$b:19000::::::\nevil:$6$c:19000::::::\n' > "$R/etc/shadow"
printf 'evil payload\n' > "$R/tmp/.x-payload"; chmod 755 "$R/tmp/.x-payload"
cp -r "$HERE/respond/test/fakes" "$T/fakes"; : > "$T/cmd.log"
# 一個真的睡覺行程當被攻擊的行程（只結束我自己啟動的這個），再給它假的 /proc 資料
sleep 600 & SP=$!
mkdir -p "$R/proc/$SP"; printf '%s (xmrig-x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 424242 0 0\n' "$SP" > "$R/proc/$SP/stat"
printf 'Name:\txmrig-x\nUid:\t1001\t1001\t1001\t1001\n' > "$R/proc/$SP/status"; printf '/tmp/.x-payload --pool x\n' > "$R/proc/$SP/cmdline"; ln -s /tmp/.x-payload "$R/proc/$SP/exe"
FX=$T/fixture.txt
printf 'M\t0\t0\t0\t0\t0\t0\t0\t0.00\t0.00\t0\t\nF\t3\t3\t90\t0\t%s\t0\tintr.proc.tmpexec\t\tintr.proc.tmpexec%%7C/tmp/.x-payload%%7C0000000000000000\t/tmp/.x-payload\t可疑：從 /tmp 執行且連到挖礦礦池的行程\t這個行程的執行檔放在 /tmp，而且連到常見的挖礦礦池連接埠；一般程式不會這樣。\tPID %s xmrig-x（uid 1001）/tmp/.x-payload｜--pool x\t先確認是不是你自己啟動的；不是就終止它並隔離檔案。\t\tuid1001\t\nF\t4\t3\t85\t0\t0\t0\tintr.net.minerport\t\tintr.net.minerport%%7Cx%%7C0000000000000000\tx\t可疑：挖礦連接埠有外部位址連入\t有外部位址連到這台電腦的挖礦連接埠。\t203.0.113.50:3333\t先確認這個連線是不是你預期的。\t\t\t203.0.113.50\ndone\t1\n' "$SP" "$SP" > "$FX"
cp "$FX" "$T/hist/intr-last.tsv"
export POMELO_DOCTOR_ROOT=$R POMELO_RESPOND_TEST=1 POMELO_RESPOND_BIN=$T/fakes POMELO_RESPOND_FIXTURE=$FX POMELO_RESPOND_UID=1000 \
  FAKE_ROOT=$R FAKE_LOG=$T/cmd.log FAKE_STATE=$T/state HOME=$R/home/u XDG_CONFIG_HOME=$R/home/u/.config POMELO_DOCTOR_DIR=$T/hist POMELO_DOCTOR_NOSAMPLE=1 \
  LANG=$LNG.UTF-8 LC_ALL=$LNG.UTF-8 LD_LIBRARY_PATH=$POMELO_ROOT/libpomelo POMELO_I18N_DIR=$POMELO_ROOT/libpomelo/i18n
[ "$MODE" = dark ] && printf 'appearance.dark = 1\n' > "$R/home/u/.config/pomelo/settings.conf"
export POMELO_DOCTOR_RESPOND_ADMIN="exec $HERE/pomelo-doctor --respond-admin \"\$@\""
[ -n "$DENY" ] && export POMELO_DOCTOR_RESPOND_ADMIN="exit 126"
cd "$HERE"
./pomelo-doctor --page ${PAGE:-intrusion} > "$T/app.log" 2>&1 & FP=$!
sleep 3
snap rs-$MODE-1-page
echo "SP=$SP FP=$FP T=$T"
[ -n "$STOP_AFTER_FIRST" ] && { kill $FP $SP 2>/dev/null; stop; exit 0; }
click 421 598; sleep 0.8; snap rs-$MODE-2-kill-confirm
[ "$STOP_AT" = 2 ] && { kill $FP $SP 2>/dev/null; stop; exit 0; }
click 880 534; sleep 4; snap rs-$MODE-3-kill-result
[ "$STOP_AT" = 3 ] && { echo "--- 行程還在嗎："; kill -0 $SP && echo 還活著 || echo 已結束; kill $FP $SP 2>/dev/null; stop; exit 0; }
click 888 422; sleep 0.6
click 549 598; sleep 0.8; snap rs-$MODE-4-quarantine-confirm
click 880 514; sleep 3; snap rs-$MODE-5-quarantine-result
click 888 422; sleep 0.6
echo "--- 原檔還在嗎（隔離後應該不在）："; ls -l "$R/tmp/.x-payload" 2>&1; ls -l "$R/var/lib/pomelo/quarantine" 2>&1 | tail -3
echo "--- 行程還在嗎（SIGTERM 後應該不在）："; kill -0 $SP 2>&1 && echo "還活著" || echo "已結束"
[ "$STOP_AT" = 5 ] && { kill $FP $SP 2>/dev/null; stop; exit 0; }
click 146 450; sleep 1; snap rs-$MODE-6-respond-page
[ "$STOP_AT" = 6 ] && { kill $FP $SP 2>/dev/null; stop; exit 0; }
click 1120 290; sleep 0.8; snap rs-$MODE-7-restore-confirm
[ "$STOP_AT" = 7 ] && { kill $FP $SP 2>/dev/null; stop; exit 0; }
click 880 505; sleep 3; snap rs-$MODE-8-restore-result
click 888 422; sleep 0.6; snap rs-$MODE-9-after-restore
echo "--- 還原後原檔："; ls -l "$R/tmp/.x-payload" 2>&1
[ "$STOP_AT" = 9 ] && { kill $FP $SP 2>/dev/null; stop; exit 0; }
click 401 521; sleep 0.8; snap rs-$MODE-10-auto-confirm
click 880 ${AUTO_OK_Y:-520}; sleep 3; snap rs-$MODE-11-auto-result
click 888 ${AUTO_CLOSE_Y:-422}; sleep 0.6; snap rs-$MODE-12-auto-on
echo "--- 設定檔："; cat "$R/etc/pomelo/respond.conf" 2>&1 | tail -6; grep -c "enable --now pomelo-doctor-respond-auto.timer" "$T/cmd.log"
kill $FP $SP 2>/dev/null; stop
