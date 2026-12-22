# SPDX-License-Identifier: GPL-3.0-or-later
# 鍵盤變體（us:intl、tr:f、us,ru:phonetic、us,th:pat）與三種切換鍵（Ctrl+Shift、Super+空白鍵、Caps Lock）在原生 Wayland 下是否生效。
# 用法：POMELO_ROOT=… POMELO_TEST_DIR=… sh kbd-variants.sh
# 做法同 kbd-layout.sh：compositor 的假實體鍵盤（POMELO_TEST_KBD fifo，每行「evdev碼 1|0」）→ pomelo-edit，Ctrl+S 存檔後讀檔案內容，
# 所以結果是文字比對，不只是截圖。
. "$(dirname "$0")/lib.sh"
kk() { for c in "$@"; do echo "$c 1" > $P/kbd.fifo; sleep 0.08; echo "$c 0" > $P/kbd.fifo; sleep 0.08; done; }
kd() { echo "$1 1" > $P/kbd.fifo; sleep 0.08; }
ku() { echo "$1 0" > $P/kbd.fifo; sleep 0.08; }
chord() { for c in "$@"; do kd $c; done; for c in $(echo "$@" | tr ' ' '\n' | tac); do ku $c; done; sleep 0.3; }
# 回到第 1 個群組（compositor 換成同一個配置時會保留目前群組）
grp0() { for i in 1 2 3; do set -- $(pomelo-msg keyboard current); [ "${2:-0}" = 0 ] && return; pomelo-msg keyboard next; sleep 0.3; done; }
setlay() { CL=$1; CV=$2; CO=$3; pomelo-msg keyboard set "$1" "$2" "$3"; sleep 0.6; grp0; }
# Ctrl+S 跟著配置走（tr:f 的 S 不在原位、俄文群組沒有 s），存檔前先換成 us，存完換回原配置（群組回到第 1 個）
save() { pomelo-msg keyboard set us "" ""; sleep 0.5; chord 29 31; sleep 0.5; pomelo-msg keyboard set "$CL" "$CV" "$CO"; sleep 0.5; grp0; }
rm -f $P/kbd.fifo; mkfifo $P/kbd.fifo
export POMELO_TEST_KBD=$P/kbd.fifo
start; fresh
export PATH=$POMELO_ROOT/pomelo-compositor:$PATH
H=$P/home; printf '' > $H/t.txt
env -u DISPLAY $POMELO_ROOT/pomelo-edit/pomelo-edit $H/t.txt > $P/edit.log 2>&1 & FP=$!
sleep 2; click 640 300
Q="16 17 18 19 20 21"
# 結果記在 $P/result.txt（每項：名稱｜實際輸出）
: > $P/result.txt
OFF=0
# 每項測試前記下檔案目前大小，只印這一項新增的文字（pomelo-edit 游標一直在檔尾）
mark() { OFF=$(wc -c < $H/t.txt); }
rec() { save; printf '%s｜%s\n' "$1" "$(tail -c +$((OFF + 1)) $H/t.txt | tr '\n' '/')" | tee -a $P/result.txt; mark; }

echo "== us:intl：' + e → é、\" + a → ä、~ + n → ñ、' + 空白 → '"
setlay us intl ""
kk 40 18 ; kd 42; kk 40; ku 42; kk 30; kd 42; kk 41; ku 42; kk 49; kk 40 57
snap kbd-var-intl; rec "us:intl（' e / \" a / ~ n / ' 空白）"

echo "== tr:f：第一排 f g ğ ı o d r n h p q w x（evdev 16..27、28 不含）"
setlay tr f ""
kk 16 17 18 19 20 21 22 23 24 25 26 27
snap kbd-var-trf; rec "tr:f 第一排 q..]"
kk 30 31 32 33 34 35 36 37 38 39 40
rec "tr:f 第二排 a..'"
kk 44 45 46 47 48 49 50 51 52
rec "tr:f 第三排 z..."
setlay tr "" ""
kk 16 17 18 19 20 21
mark; rec "tr（預設 Q 鍵盤）q w e r t y"

echo "== us,ru:phonetic（第 2 群組 Alt+Shift）"
setlay us,ru ,phonetic grp:alt_shift_toggle
kk 30 ; chord 56 42 ; kk 30 48 31 35 26 27 ; kd 42; kk 46; ku 42 ; kk 46 35
chord 56 42
rec "us,ru:phonetic（a / Alt+Shift / a b s h [ ] / C / c h）"
setlay us,ru "" grp:alt_shift_toggle
chord 56 42; kk 30 48 31 35
rec "us,ru 標準 a b s h"

echo "== 切換鍵三種"
for T in grp:ctrl_shift_toggle:"29 42" grp:win_space_toggle:"125 57" grp:caps_toggle:"58"; do
  opt=${T%%:*}; opt=grp:${T#grp:}; opt=${opt%%:*}
  name=$(echo "$T" | sed 's/^grp:\([a-z_]*\):.*/grp:\1/'); keys=${T#$name:}
    setlay us,ru ,phonetic $name
  echo "起始群組：$(pomelo-msg keyboard current)"
  kk 30; chord $keys; kk 30 ; chord $keys; kk 30
  snap kbd-var-toggle-$(echo $name | sed 's/grp://; s/_toggle//')
  rec "$name：a / 切 / a / 切回 / a"
done
stop
echo; cat $P/result.txt
