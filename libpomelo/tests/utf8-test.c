/* SPDX-License-Identifier: GPL-3.0-or-later */
/* utf8-test.c — pm_utf8_cut（截斷不切在 UTF-8 字元／字簇中間）與 pm_ellipsize 的單元測試
 * 編譯執行：make test（libpomelo/Makefile） */
#include <cairo/cairo.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../pomelo.h"

static int fails, runs;
#define CHECK(c, ...) do { runs++; if (!(c)) { fails++; printf("失敗 %s:%d：", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* 字串是合法 UTF-8（沒有被切斷的多位元組） */
static int valid_utf8(const char *s)
{
	const unsigned char *p = (const unsigned char *)s;
	while (*p) {
		int n = *p < 0x80 ? 1 : (*p & 0xe0) == 0xc0 ? 2 : (*p & 0xf0) == 0xe0 ? 3 : (*p & 0xf8) == 0xf0 ? 4 : 0;
		if (!n) return 0;
		for (int i = 1; i < n; i++) if ((p[i] & 0xc0) != 0x80) return 0;
		p += n;
	}
	return 1;
}

int main(void)
{
	const char *samples[] = {
		"之後每週檢查，走勢會畫在這裡", "এখন থেকে প্রতি সপ্তাহে একটি হালকা পরীক্ষা চলবে",
		"ไม่พบเครือข่าย ที่ต้องการเชื่อมต่อ", "नमस्ते दुनिया क्षत्रिय", "Việt Nam đẹp lắm", "😀👍🏽 emoji", "ab",
	};
	/* 每個位元組長度都試一遍：結果必須是合法 UTF-8、不超過上限 */
	for (size_t k = 0; k < sizeof samples / sizeof *samples; k++) {
		const char *s = samples[k];
		size_t len = strlen(s);
		for (size_t m = 0; m <= len + 2; m++) {
			size_t c = pm_utf8_cut(s, m);
			char buf[512];
			memcpy(buf, s, c);
			buf[c] = 0;
			CHECK(c <= m && c <= len, "樣本 %zu 上限 %zu 回傳 %zu 超過", k, m, c);
			CHECK(valid_utf8(buf), "樣本 %zu 上限 %zu 切在字元中間", k, m);
			if (m >= len) CHECK(c == len, "樣本 %zu 放得下卻被截斷", k);
		}
	}
	/* 不拆印度系連字：「সপ্তাহে」＝স প ্ ত া হ ে（每個碼位 3 位元組）；প ্ ত 是一個連字，া 跟著 ত */
	{
		const char *s = "প্রতি সপ্তাহে";
		size_t sp = strlen("প্রতি ");
		size_t c = pm_utf8_cut(s, sp + 3 * 3);   /* 恰在連字符號「্」之後、「ত」之前 */
		CHECK(c == sp + 3, "孟加拉連字被拆開：回傳 %zu 應為 %zu", c, sp + 3);
		c = pm_utf8_cut(s, sp + 3 * 4);          /* 「ত」之後、母音符號「া」之前 */
		CHECK(c == sp + 3, "孟加拉文子音與母音符號被拆開：回傳 %zu 應為 %zu", c, sp + 3);
		c = pm_utf8_cut(s, sp + 3 * 5);          /* 「া」之後、「হ」之前：可以斷 */
		CHECK(c == sp + 3 * 5, "可斷的位置被退太多：回傳 %zu", c);
	}
	/* 組合符號：e + U+0301 */
	{
		const char *s = "ae\xcc\x81z";
		CHECK(pm_utf8_cut(s, 2) == 1, "e+組合重音被拆開（%zu）", pm_utf8_cut(s, 2));
		CHECK(pm_utf8_cut(s, 4) == 4, "放得下組合字卻退太多（%zu）", pm_utf8_cut(s, 4));
	}
	/* 泰文：子音＋上標母音，前面還有字就退到前面；開頭就是的話退回字元邊界 */
	{
		const char *s = "ขก\xe0\xb8\xb4ข";
		CHECK(pm_utf8_cut(s, 6) == 3, "泰文母音符號被拆開（%zu）", pm_utf8_cut(s, 6));
	}
	/* 整串一個字簇比上限還長：退回字元邊界 */
	{
		const char *s = "\xcc\x81\xcc\x81\xcc\x81";
		size_t c = pm_utf8_cut(s, 3);
		CHECK(c == 2, "單一字簇應退回字元邊界（%zu）", c);
	}
	/* pm_ellipsize：輸出緩衝區比字串小也不能切壞 */
	cairo_surface_t *sf = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, 10, 10);
	cairo_t *cr = cairo_create(sf);
	cairo_set_font_size(cr, 13);
	for (size_t n = 2; n < 80; n++) {
		for (size_t k = 0; k < sizeof samples / sizeof *samples; k++) {
			char out[96];
			memset(out, 'X', sizeof out);
			pm_ellipsize(cr, samples[k], 1e6, out, n);
			CHECK(strlen(out) < n, "樣本 %zu n=%zu 寫超過緩衝區", k, n);
			CHECK(valid_utf8(out), "樣本 %zu n=%zu 緩衝區太小切在字元中間", k, n);
			pm_ellipsize(cr, samples[k], 40, out, n);
			CHECK(strlen(out) < n && valid_utf8(out), "樣本 %zu n=%zu 窄寬度截斷不合法", k, n);
		}
	}
	/* 窄寬度：以「…」結尾、沒有替代字元、不在連字符號後面直接接「…」 */
	{
		char out[256];
		pm_ellipsize(cr, "এখন থেকে প্রতি সপ্তাহে একটি হালকা পরীক্ষা চলবে", 70, out, sizeof out);
		size_t l = strlen(out);
		CHECK(l >= 3 && !strcmp(out + l - 3, "…"), "沒有以 … 結尾：%s", out);
		CHECK(valid_utf8(out), "孟加拉文截斷不合法");
		CHECK(!strstr(out, "\xef\xbf\xbd"), "出現替代字元");
		if (l >= 6) CHECK(strncmp(out + l - 6, "\xe0\xa7\x8d", 3) != 0, "連字符號後面直接接 …：%s", out);
	}
	cairo_destroy(cr);
	cairo_surface_destroy(sf);
	printf("utf8-test：%d 項，失敗 %d\n", runs, fails);
	return fails != 0;
}
