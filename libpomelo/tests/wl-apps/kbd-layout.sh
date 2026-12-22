# SPDX-License-Identifier: GPL-3.0-or-later
# 各語言鍵盤配置在原生 Wayland（pomelo-compositor）下是否生效。用法：POMELO_TEST_DIR=… sh kbd-layout.sh [舊|新]
#   舊：只用 setxkbmap 設在 compositor 的 XWayland 上（0.43 之前 pomelo-language 的做法）
#   新：用 pomelo-msg keyboard set（協定 pomelo_workspace_v1 版本 2）
# compositor 以 POMELO_TEST_KBD=<fifo> 開一支假的實體鍵盤（headless 沒有真鍵盤；wtype／vkbd 自帶 keymap，測不到 compositor 的配置）。
# fifo 每行「evdev碼 1|0」；Alt+Shift 切換群組＝56 1／42 1／42 0／56 0。pomelo-edit 當輸入目標，grim 截圖。
. "$(dirname "$0")/lib.sh"
MODE=${1:-新}
kk() { for c in "$@"; do echo "$c 1" > $P/kbd.fifo; sleep 0.08; echo "$c 0" > $P/kbd.fifo; sleep 0.08; done; }
swap() { echo "56 1" > $P/kbd.fifo; sleep 0.08; echo "42 1" > $P/kbd.fifo; sleep 0.08; echo "42 0" > $P/kbd.fifo; sleep 0.08; echo "56 0" > $P/kbd.fifo; sleep 0.3; }
setlay() {   # setlay LAYOUT [OPTIONS]
  if [ "$MODE" = 舊 ]; then
    if [ -n "$2" ]; then setxkbmap -display $XD -layout "$1" -option "$2"; else setxkbmap -display $XD "$1"; fi
  else pomelo-msg keyboard set "$1" "" "$2"; fi
  sleep 0.6; }
rm -f $P/kbd.fifo; mkfifo $P/kbd.fifo
export POMELO_TEST_KBD=$P/kbd.fifo
start; fresh; XD=$DISPLAY
export PATH=$POMELO_ROOT/pomelo-compositor:$PATH
H=$P/home; printf '' > $H/t.txt
# XCLIENT=1：輸入目標改成 X11 後端的 pomelo-edit（走 compositor 的 XWayland），驗 X 程式也跟著換
if [ "${XCLIENT:-0}" = 1 ]; then DISPLAY=$XD POMELO_BACKEND=x11 $POMELO_ROOT/pomelo-edit/pomelo-edit $H/t.txt > $P/edit.log 2>&1 & FP=$!
else env -u DISPLAY $POMELO_ROOT/pomelo-edit/pomelo-edit $H/t.txt > $P/edit.log 2>&1 & FP=$!; fi
sleep 2; click 640 300
echo "== $MODE：預設（us）打 QWERTY"; kk 16 17 18 19 20 21; snap kbd-$MODE${XCLIENT:+-x11client}-0-us
for L in ru:us,ru ara:us,ara il:us,il th:us,th in:us,in; do
  n=${L%%:*}; l=${L#*:}
  setlay $l grp:alt_shift_toggle
  echo "== $n：Alt+Shift 切到第 2 群組後打 QWERTY"; swap; kk 16 17 18 19 20 21; sleep 0.3; snap kbd-$MODE${XCLIENT:+-x11client}-1-$n
  echo "== $n：Alt+Shift 切回英文"; swap; kk 16 17 18 19 20 21; sleep 0.3; snap kbd-$MODE${XCLIENT:+-x11client}-2-$n-back
  kk 28
done
stop
