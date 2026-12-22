#!/bin/sh
# 單元測試：音譯引擎與泰文檢查。用法：sh pomelo-input/tests/run.sh
set -e
D=$(cd "$(dirname "$0")/.." && pwd)
B=${TMPDIR:-/tmp}/pomelo-input-test.$$
mkdir -p "$B"
awk -f "$D/tables/gen.awk" "$D"/tables/*.tsv > "$D/tables.gen.h"
${CC:-cc} -Wall -Wextra -Wno-unused-parameter -I"$D" -o "$B/t" "$D/tests/test-engines.c" "$D/eng-translit.c" "$D/eng-thai.c" $(pkg-config --cflags --libs xkbcommon)
"$B/t"
rm -rf "$B"
