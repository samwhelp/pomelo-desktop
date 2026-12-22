/* SPDX-License-Identifier: GPL-3.0-or-later */
/* eng-thai.c — 泰文輸入檢查（配合 xkb 的 th 鍵盤＝Kedmanee）
 *
 * 泰文字母本身由鍵盤配置（xkb th）直接打出，這個引擎只做「組字檢查」：泰文的母音、聲調符號是疊在子音上面或下面的
 * 組合字元，鍵盤上很容易連按兩次或打在空白後面，變成沒有子音可以疊的「孤兒」符號，文字顯示會壞掉。檢查規則（照打的順序）：
 *   - 上面的母音（ั ิ ี ึ ื ็）、下面的母音（ ุ ู ฺ）：前一個字元要是子音；
 *   - 聲調符號（ ่ ้ ๊ ๋）：前一個要是子音或母音（上面或下面）；
 *   - ์ ํ ๎：前一個要是子音、母音或聲調；ำ：前一個要是子音或聲調；
 *   - 不符合的鍵直接吃掉不輸出（不會出現連續兩個聲調、空白後面的聲調）。
 * 前一個字元只記這個引擎自己送出的；打了別的鍵（空白、Backspace、方向鍵、英文字母…）就忘掉，所以不會誤擋。
 * 泰文字母由引擎自己送出（吃掉原來的鍵），其他鍵原樣轉給程式。keysym 轉 Unicode 用 xkbcommon。
 */
#include "engine.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <xkbcommon/xkbcommon.h>
#include <X11/keysym.h>

typedef struct { unsigned prev; char out[16]; } Th;

enum { K_OTHER, K_CONS, K_ABOVE, K_BELOW, K_TONE, K_MARK, K_AM };

static int klass(unsigned cp)
{
	if (cp >= 0xE01 && cp <= 0xE2E) return K_CONS;
	if (cp == 0xE31 || (cp >= 0xE34 && cp <= 0xE37) || cp == 0xE47) return K_ABOVE;   /* ั ิ ี ึ ื ็ */
	if (cp >= 0xE38 && cp <= 0xE3A) return K_BELOW;                                  /* ุ ู ฺ */
	if (cp >= 0xE48 && cp <= 0xE4B) return K_TONE;                                   /* ่ ้ ๊ ๋ */
	if (cp >= 0xE4C && cp <= 0xE4E) return K_MARK;                                   /* ์ ํ ๎ */
	if (cp == 0xE33) return K_AM;                                                    /* ำ */
	return K_OTHER;
}

/* 這個字元可不可以接在 prev 後面（0＝沒有前一個字元） */
int thai_allowed(unsigned prev, unsigned cp);
int thai_allowed(unsigned prev, unsigned cp)
{
	int p = prev ? klass(prev) : K_OTHER;
	switch (klass(cp)) {
	case K_ABOVE: case K_BELOW: return p == K_CONS;
	case K_TONE: return p == K_CONS || p == K_ABOVE || p == K_BELOW;
	case K_MARK: return p == K_CONS || p == K_ABOVE || p == K_BELOW || p == K_TONE;
	case K_AM: return p == K_CONS || p == K_TONE;
	}
	return 1;
}

static int load(void) { return 1; }
static void *create(void) { return calloc(1, sizeof(Th)); }
static void destroy(void *c) { free(c); }
static void conf(void *c) { (void)c; }

static int key(void *c, unsigned ks, unsigned state)
{
	Th *t = c;
	if (state & (4 | 8 | 64)) { t->prev = 0; return 0; }
	if (ks < 0x80 || (ks >= 0xff00 && ks < 0xffff)) { t->prev = 0; return 0; }   /* 英文字母、BackSpace、方向鍵… */
	unsigned cp = xkb_keysym_to_utf32(ks);
	if (cp < 0xE01 || cp > 0xE5B) { t->prev = 0; return 0; }   /* 不是泰文字母 */
	if (!thai_allowed(t->prev, cp)) return 1;                  /* 吃掉：沒有可以疊的子音 */
	unsigned s[2] = { cp, 0 };
	t->out[0] = 0;
	utf8_append(t->out, sizeof t->out, s);
	t->prev = cp;
	return 1;
}

static void view(void *c, View *v) { (void)c; (void)v; }

static int commit(void *c, char *out, size_t n)
{
	Th *t = c;
	if (!t->out[0]) return 0;
	snprintf(out, n, "%s", t->out);
	t->out[0] = 0;
	return 1;
}

static void flush(void *c) { Th *t = c; t->prev = 0; }
static void reset(void *c) { Th *t = c; t->prev = 0; t->out[0] = 0; }
static void choose(void *c, int i) { (void)c; (void)i; }

const Engine eng_thai = { "thai", N_("泰文（組字檢查）"), "ก", load, create, destroy, conf, key, view, commit, flush, reset, choose };
