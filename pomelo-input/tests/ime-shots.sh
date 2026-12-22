# 在 headless 的 pomelo-compositor 上實測音譯引擎：用 wtype 打字、pomelo-edit 接收、grim 截圖。
# 用法：POMELO_TEST_DIR=/home/pake/.p4 POMELO_INPUT=<pomelo-input 路徑> sh pomelo-input/tests/ime-shots.sh [hi ar ru th …]
# 只在私有的 XDG_RUNTIME_DIR 開行程（lib.sh），結束時只結束那裡的行程。
. "$(dirname "$0")/../../libpomelo/tests/wl-apps/lib.sh"
SHOTS=$POMELO_ROOT/pomelo-input/shots
mkdir -p $SHOTS
run_one() {   # 引擎 id、截圖名稱、要打的字串、（選用）打字前先切換輸入法
	eng=$1; name=$2; text=$3
	start; fresh; H=$P/home; mkdir -p $H/docs; : > $H/docs/a.txt; cd $H
	printf 'input.engines=%s\ninput.engine=%s\n' "$eng" "$eng" > $P/cfg/pomelo/settings.conf
	export POMELO_INPUT_DEBUG=1
	LD_LIBRARY_PATH=$POMELO_ROOT/libpomelo:${POMELO_EXTRA_LD:-} ${POMELO_INPUT:-$POMELO_ROOT/pomelo-input/pomelo-input} > $P/im.log 2>&1 &
	sleep 1.5
	env -u DISPLAY $POMELO_ROOT/pomelo-edit/pomelo-edit $H/docs/a.txt > $P/edit.log 2>&1 &
	FP=$!
	sleep 2; click 640 300
	wtype -k Control_L -d 30; sleep 0.4   # 讓虛擬鍵盤的 keymap 先換好（不能用 Shift：輕點 Shift 會切換輸入法）
	n=0; total=$(echo $text | wc -w)
	for w in $text; do
		n=$((n + 1))
		wtype -d 60 "$w"; sleep 0.5
		if [ $n = $total ]; then   # 最後一個字：先拍組字區（還沒送出），再送出
			grim $P/shots/$name.png; cp $P/shots/$name.png $SHOTS/$name.png; echo "$SHOTS/$name.png（組字中）"
		fi
		wtype -k space; sleep 0.3
	done
	sleep 0.4
	grim $P/shots/$name-done.png; cp $P/shots/$name-done.png $SHOTS/$name-done.png; echo "$SHOTS/$name-done.png"
	sleep 0.3; ctrl s; sleep 0.8
	echo "--- $name 檔案內容："; cat $H/docs/a.txt; echo
	grep -a "吃掉\|轉回" $P/im.log | head -3
	stop
}
for e in "${@:-hi ar ru th}"; do
	case $e in
	hi) run_one translit-hi hi-namaste "namaste bhaarat" ;;
	ar) run_one translit-ar ar-marhaba "mar7abaa 3arabee" ;;
	ru) run_one translit-ru ru-privet "privet mir" ;;
	th) run_one thai th-check "กา น้ำ ก้่า" ;;
	esac
done
