/* SPDX-License-Identifier: GPL-3.0-or-later */
/* eng-translit.c — 音譯／對照表引擎（印地文、孟加拉文、阿拉伯文、希伯來文、俄文、烏克蘭文…）
 *
 * 打拉丁字母，整個單字放在組字區（即時顯示轉好的字），打空白、標點、Enter 這些不是單字的鍵時送出。
 * 規則放在 tables 資料夾的 tsv，編譯時由 tables/gen.awk 轉成 tables.gen.h（格式見 docs/輸入法.md）；
 * 不需要函式庫，也不讀執行時的檔案。每次按鍵都把「整個單字的拉丁字母」從頭轉一次（translit_run），
 * 所以 Backspace 就是刪最後一個拉丁字母，不用處理各種反向狀態。
 */
#include "engine.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <X11/keysym.h>

typedef struct { const char *key, *out; char kind; const char *matra; } Rule;
typedef struct {
	const char *id, *name, *badge;
	int indic, fold, digits;
	const char *virama;
	const Rule *rules;
	int nrules;
	const char *const (*fin)[2];   /* 詞尾字形，{0,0} 結尾 */
} Table;

#define RAW_MAX 40

typedef struct {
	const Table *t;
	char raw[RAW_MAX + 1];
	int n;
	unsigned char word[128];   /* 哪些字元算單字的一部分 */
	char out[1024];            /* 等著送出的 */
} Ctx;

/* 西里爾字母的大寫（俄文、烏克蘭文）：把第一個字元轉大寫 */
static void upcase_first(char *s)
{
	unsigned char *u = (unsigned char *)s;
	if (u[0] != 0xD0 && u[0] != 0xD1 && u[0] != 0xD2) return;
	unsigned cp = ((u[0] & 0x1Fu) << 6) | (u[1] & 0x3Fu);
	if (cp >= 0x430 && cp <= 0x44F) cp -= 32;
	else if (cp >= 0x450 && cp <= 0x45F) cp -= 80;
	else if (cp >= 0x490 && cp <= 0x4BF && (cp & 1)) cp -= 1;
	else return;
	u[0] = (unsigned char)(0xC0 | (cp >> 6));
	u[1] = (unsigned char)(0x80 | (cp & 0x3F));
}

static int match_at(const Table *t, const Rule *r, const char *raw, int i)
{
	size_t kl = strlen(r->key);
	if (!kl) return 0;
	for (size_t k = 0; k < kl; k++) {
		char a = raw[i + (int)k], b = r->key[k];
		if (!a) return 0;
		if (t->fold) { a = (char)tolower((unsigned char)a); b = (char)tolower((unsigned char)b); }
		if (a != b) return 0;
	}
	return 1;
}

static void cat(char *out, size_t n, const char *s)
{
	size_t l = strlen(out);
	if (l + strlen(s) + 1 <= n) memcpy(out + l, s, strlen(s) + 1);
}

/* 去掉結尾的連接符；回傳 1＝真的有去掉 */
static int strip_virama(const Table *t, char *out)
{
	size_t l = strlen(out), v = t->virama ? strlen(t->virama) : 0;
	if (!v || l < v || memcmp(out + l - v, t->virama, v)) return 0;
	out[l - v] = 0;
	return 1;
}

/* 把拉丁字母 raw 轉成目標文字（final＝1：單字結束，送出前的最後處理）。回傳輸出的位元組數 */
int translit_run(const void *table, const char *raw, int final, char *out, size_t n);
int translit_run(const void *table, const char *raw, int final, char *out, size_t n)
{
	const Table *t = table;
	out[0] = 0;
	int all_digits = raw[0] != 0;
	for (const char *p = raw; *p; p++) if (!isdigit((unsigned char)*p)) all_digits = 0;
	if (t->digits && all_digits) { snprintf(out, n, "%s", raw); return (int)strlen(out); }

	int halant = 0;   /* 目前結尾是子音＋連接符 */
	for (int i = 0; raw[i]; ) {
		if (raw[i] == '_') { i++; continue; }   /* 分隔：只切斷最長比對 */
		const Rule *best = NULL;
		size_t bl = 0;
		for (int k = 0; k < t->nrules; k++) {
			const Rule *r = &t->rules[k];
			if (r->kind == 'P' || (r->kind == 'S' && i != 0)) continue;
			if (!match_at(t, r, raw, i)) continue;
			if (strlen(r->key) > bl || (strlen(r->key) == bl && r->kind == 'S' && best->kind != 'S')) { best = r; bl = strlen(r->key); }
		}
		if (!best) {   /* 沒有規則：原樣 */
			char one[2] = { raw[i], 0 };
			cat(out, n, one);
			halant = 0;
			i++;
			continue;
		}
		char piece[96];
		snprintf(piece, sizeof piece, "%s", best->out);
		if (t->fold && isupper((unsigned char)raw[i])) upcase_first(piece);
		switch (best->kind) {
		case 'C':
			cat(out, n, piece);
			cat(out, n, t->virama);
			halant = 1;
			break;
		case 'V':
			if (halant) {
				strip_virama(t, out);
				if (best->matra[0] && strcmp(best->matra, "-")) cat(out, n, best->matra);
			} else cat(out, n, piece);
			halant = 0;
			break;
		case 'M':
			if (halant) strip_virama(t, out);
			cat(out, n, piece);
			halant = 0;
			break;
		case 'H':
			if (!halant) cat(out, n, t->virama);
			halant = 0;
			break;
		default:   /* T、S */
			cat(out, n, piece);
			halant = 0;
		}
		i += (int)bl;
	}
	if (final && halant) strip_virama(t, out);
	/* 詞尾字形（希伯來文的 ך ם ן ף ץ） */
	if (t->fin && out[0]) {
		size_t l = strlen(out), s = l;
		while (s > 0 && ((unsigned char)out[s - 1] & 0xC0) == 0x80) s--;
		if (s > 0) s--;
		for (int k = 0; t->fin[k][0]; k++)
			if (strlen(t->fin[k][0]) == l - s && !memcmp(out + s, t->fin[k][0], l - s)) {
				out[s] = 0;
				cat(out, n, t->fin[k][1]);
				break;
			}
	}
	return (int)strlen(out);
}

/* ---- 引擎 ---- */
static void *tcreate(const Table *t)
{
	Ctx *c = calloc(1, sizeof *c);
	if (!c) return NULL;
	c->t = t;
	for (int k = 0; k < t->nrules; k++) {
		if (t->rules[k].kind == 'P') continue;
		for (const char *p = t->rules[k].key; *p; p++) if ((unsigned char)*p < 128) {
				c->word[(unsigned char)*p] = 1;
				if (t->fold) { c->word[tolower((unsigned char)*p)] = 1; c->word[toupper((unsigned char)*p)] = 1; }
			}
	}
	c->word['_'] = 1;
	return c;
}
static int load(void) { return 1; }
static void destroy(void *c) { free(c); }
static void conf(void *c) { (void)c; }

/* 把組字區的單字轉好，放進等著送出的 out */
static void commit_word(Ctx *c)
{
	if (c->n) {
		char buf[512];
		translit_run(c->t, c->raw, 1, buf, sizeof buf);
		cat(c->out, sizeof c->out, buf);
	}
	c->n = 0;
	c->raw[0] = 0;
}

static int key(void *cx, unsigned ks, unsigned state)
{
	Ctx *c = cx;
	if (state & (4 | 8 | 64)) { commit_word(c); return 0; }   /* Ctrl、Alt、Super 組合鍵 */
	if (ks == XK_BackSpace) {
		if (!c->n) return 0;
		c->raw[--c->n] = 0;
		return 1;
	}
	if (ks == XK_Escape) {
		if (!c->n) return 0;
		c->n = 0; c->raw[0] = 0;
		return 1;
	}
	if (ks >= 0x21 && ks < 0x7f && c->word[ks]) {
		if (c->n >= RAW_MAX) commit_word(c);
		c->raw[c->n++] = (char)ks;
		c->raw[c->n] = 0;
		return 1;
	}
	commit_word(c);   /* 空白、標點、Enter、方向鍵…：先送出單字 */
	if (ks >= 0x21 && ks < 0x7f) {   /* 標點對照（阿拉伯文的逗號、問號） */
		for (int k = 0; k < c->t->nrules; k++) {
			const Rule *r = &c->t->rules[k];
			if (r->kind == 'P' && r->key[0] == (char)ks && !r->key[1]) { cat(c->out, sizeof c->out, r->out); return 1; }
		}
	}
	return 0;
}

static void view(void *cx, View *v)
{
	Ctx *c = cx;
	if (c->n) translit_run(c->t, c->raw, 0, v->comp, sizeof v->comp);
}

static int commit(void *cx, char *out, size_t n)
{
	Ctx *c = cx;
	if (!c->out[0]) return 0;
	snprintf(out, n, "%s", c->out);
	c->out[0] = 0;
	return 1;
}

static void flush(void *cx) { commit_word(cx); }
static void reset(void *cx) { Ctx *c = cx; c->n = 0; c->raw[0] = 0; c->out[0] = 0; }
static void choose(void *c, int i) { (void)c; (void)i; }

#include "tables.gen.h"
