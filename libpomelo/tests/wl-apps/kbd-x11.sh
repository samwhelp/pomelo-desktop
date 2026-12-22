# SPDX-License-Identifier: GPL-3.0-or-later
# X11 路徑（舊 pomelo-wm＋Xorg／Xvfb）：pomelo-language 與 pomelo-session 在沒有 WAYLAND_DISPLAY 時用 setxkbmap。
# 用法：POMELO_TEST_DIR=… sh kbd-x11.sh [顯示編號，預設 97] [語言:配置 …，預設 ru:us,ru ar:us,ara he:us,il th:us,th hi:us,in]
# xdotool 送 X 的鍵碼（evdev 碼＋8；q w e r t y＝24..29）；Alt+Shift 用 keydown／keyup。只結束自己啟動的 PID。
. "$(dirname "$0")/lib.sh"
DN=${1:-97}; shift 2>/dev/null
LANGS=${*:-ru:us,ru ar:us,ara he:us,il th:us,th hi:us,in}
OUT=${KBD_SHOTS:-$P/shots}
Xvfb :$DN -dpi 96 -screen 0 1280x720x24 >/dev/null 2>&1 & XP=$!
sleep 1
export DISPLAY=:$DN POMELO_BACKEND=x11 HOME=$P/home XDG_CONFIG_HOME=$P/cfg XDG_DATA_HOME=$P/data LD_LIBRARY_PATH=$POMELO_ROOT/libpomelo POMELO_I18N_DIR=$POMELO_ROOT/libpomelo/i18n GTK_IM_MODULE=gtk-im-context-simple
unset WAYLAND_DISPLAY
fresh; : > $P/home/t.txt
$POMELO_ROOT/pomelo-edit/pomelo-edit $P/home/t.txt > $P/editx$DN.log 2>&1 & EP=$!
sleep 2; xdotool search --class pomelo-edit | head -1 | xargs -I{} xdotool windowfocus {}; xclick 640 300
swapx() { xdotool keydown Alt_L keydown Shift_L keyup Shift_L keyup Alt_L; sleep 0.3; }
xsnap2() { import -window root "$OUT/$1.png" && echo "$OUT/$1.png"; }
echo "== X11 :$DN 預設"; xdotool key --delay 80 24 25 26 27 28 29 Return; xsnap2 x11-$DN-0-us
for L in $LANGS; do
  n=${L%%:*}; l=${L#*:}
  setxkbmap -layout $l -option grp:alt_shift_toggle; sleep 0.4
  echo "== X11 :$DN $n 切到第 2 群組"; swapx; xdotool key --delay 80 24 25 26 27 28 29; sleep 0.3; xsnap2 x11-$DN-1-$n
  echo "== X11 :$DN $n 切回"; swapx; xdotool key --delay 80 24 25 26 27 28 29 Return; sleep 0.3; xsnap2 x11-$DN-2-$n-back
done
kill $EP $XP 2>/dev/null
