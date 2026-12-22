# SPDX-License-Identifier: GPL-3.0-or-later
# gen.awk — 把 tables/*.tsv（音譯規則表）轉成 C（tables.gen.h，由 eng-translit.c 引用）。格式見 docs/輸入法.md。
# 用法：awk -f tables/gen.awk tables/*.tsv > tables.gen.h
function q(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); return "\"" s "\"" }
function finish_table(   i) {
	if (!nt) return
	printf "static const Rule R%d[] = {\n", nt - 1
	for (i = 0; i < nr; i++) printf "\t{ %s, %s, '%s', %s },\n", q(rk[i]), q(ro[i]), rkind[i], q(rm[i])
	printf "};\n"
	printf "static const char *const F%d[][2] = { %s{ 0, 0 } };\n", nt - 1, fin
	printf "static const Table T%d = { %s, %s, %s, %d, %d, %d, %s, R%d, %d, F%d };\n", nt - 1, q(id), q(nm), q(bd), indic, fold, dig, q(vir), nt - 1, nr, nt - 1
	names[nt - 1] = nm; ids[nt - 1] = id; badges[nt - 1] = bd
	nr = 0; fin = ""
}
BEGIN { FS = "\t"; nt = 0; nr = 0; print "/* 由 tables/gen.awk 從 tables 資料夾的 tsv 產生，不要手改 */" }
FNR == 1 { finish_table(); nt++; id = nm = bd = vir = ""; indic = fold = dig = 0; fin = "" }
{ sub(/\r$/, "") }
/^#/ || /^[ \t]*$/ { next }
$1 == "@id" { id = $2; next }
$1 == "@name" { nm = $2; next }
$1 == "@badge" { bd = $2; next }
$1 == "@mode" { indic = ($2 == "indic"); next }
$1 == "@case" { fold = ($2 == "fold"); next }
$1 == "@virama" { vir = $2; next }
$1 == "@digits" { dig = 1; next }
$1 == "@final" { fin = fin "{ " q($2) ", " q($3) " }, "; next }
/^@/ { print "#error 不認得的指令 " $1 " (" FILENAME ")"; next }
{
	kind = ($3 == "" ? "T" : $3)
	if (kind !~ /^[TSPCVMH]$/) { print "#error 不認得的種類 " kind " (" FILENAME ":" FNR ")"; next }
	rk[nr] = $1; ro[nr] = $2; rkind[nr] = kind; rm[nr] = $4; nr++
}
END {
	finish_table()
	printf "static const Table *const TABLES[] = {"
	for (i = 0; i < nt; i++) printf " &T%d,", i
	printf " 0 };\n#define NTABLES %d\n", nt
	for (i = 0; i < nt; i++) {
		printf "static void *create_%d(void) { return tcreate(&T%d); }\n", i, i
		printf "static const Engine E%d = { %s, N_(%s), %s, load, create_%d, destroy, conf, key, view, commit, flush, reset, choose };\n", i, q(ids[i]), q(names[i]), q(badges[i]), i
	}
	printf "const Engine *const translit_engines[] = {"
	for (i = 0; i < nt; i++) printf " &E%d,", i
	printf " 0 };\nconst int translit_count = %d;\n", nt
}
