/* SPDX-License-Identifier: GPL-3.0-or-later */
/* test-engines.c — 音譯引擎（tables 資料夾的 tsv）與泰文檢查的單元測試：輸入序列 → 程式收到的文字
 * 編譯與執行：sh tests/run.sh   （不需要 X、Wayland 或任何函式庫，只要 xkbcommon 的標頭檔）
 * 序列裡的 <BS> Backspace、<ESC> Esc、<CR> Enter、<C-x> Ctrl+x；其餘每個字元是一個鍵。
 * 模擬程式的行為：引擎先送出的字照收，沒吃掉的鍵原樣加在後面（Enter 加換行）。 */
#include "../engine.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <X11/keysym.h>

char conf_kb[32], conf_hangul_kb[16], conf_viet[8];
int conf_space_select, conf_cand_n;
const char *tr(const char *s) { return s; }
void utf8_append(char *out, size_t n, const unsigned *s)
{
	size_t l = strlen(out);
	for (; *s && l + 5 < n; s++) {
		unsigned c = *s;
		if (c < 0x80) out[l++] = (char)c;
		else if (c < 0x800) { out[l++] = (char)(0xC0 | (c >> 6)); out[l++] = (char)(0x80 | (c & 0x3F)); }
		else if (c < 0x10000) { out[l++] = (char)(0xE0 | (c >> 12)); out[l++] = (char)(0x80 | ((c >> 6) & 0x3F)); out[l++] = (char)(0x80 | (c & 0x3F)); }
		else { out[l++] = (char)(0xF0 | (c >> 18)); out[l++] = (char)(0x80 | ((c >> 12) & 0x3F)); out[l++] = (char)(0x80 | ((c >> 6) & 0x3F)); out[l++] = (char)(0x80 | (c & 0x3F)); }
	}
	out[l] = 0;
}

static const Engine *find(const char *id)
{
	if (!strcmp(id, "thai")) return &eng_thai;
	for (int i = 0; i < translit_count; i++) if (!strcmp(translit_engines[i]->id, id)) return translit_engines[i];
	return NULL;
}

static int fails, total;

static unsigned utf8_next(const char **p)
{
	const unsigned char *s = (const unsigned char *)*p;
	unsigned c = *s;
	int n = c < 0x80 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4;
	if (n > 1) c &= (0xFFu >> (n + 1));
	for (int i = 1; i < n; i++) c = (c << 6) | (s[i] & 0x3F);
	*p += n;
	return c;
}

/* 跑一個序列。thai 用 Unicode keysym（0x1000000 + 碼位）；其他用 ASCII */
static void run(const char *id, const char *seq, char *res, size_t rn, char *view_last, size_t vn)
{
	const Engine *e = find(id);
	void *c = e->create();
	res[0] = 0; view_last[0] = 0;
	int unicode = !strcmp(id, "thai");
	for (const char *p = seq; *p; ) {
		unsigned ks = 0, st = 0;
		if (!strncmp(p, "<BS>", 4)) { ks = XK_BackSpace; p += 4; }
		else if (!strncmp(p, "<ESC>", 5)) { ks = XK_Escape; p += 5; }
		else if (!strncmp(p, "<CR>", 4)) { ks = XK_Return; p += 4; }
		else if (!strncmp(p, "<C-", 3)) { ks = (unsigned char)p[3]; st = 4; p += 5; }
		else {
			unsigned cp = utf8_next(&p);
			ks = (unicode && cp >= 0x80) ? 0x1000000 + cp : cp;
		}
		int ate = e->key(c, ks, st);
		char out[1024];
		if (e->commit(c, out, sizeof out)) strncat(res, out, rn - strlen(res) - 1);
		if (!ate) {
			if (ks == XK_Return) strncat(res, "\n", rn - strlen(res) - 1);
			else if (ks < 0x80 && ks >= 0x20 && !st) { char one[2] = { (char)ks, 0 }; strncat(res, one, rn - strlen(res) - 1); }
			else if (ks >= 0x1000000) { unsigned s[2] = { ks - 0x1000000, 0 }; char b[8] = ""; utf8_append(b, sizeof b, s); strncat(res, b, rn - strlen(res) - 1); }
		}
		View v;
		memset(&v, 0, sizeof v);
		e->view(c, &v);
		snprintf(view_last, vn, "%s", v.comp);
	}
	e->destroy(c);
}

static void t(const char *id, const char *seq, const char *want)
{
	char res[2048], vw[512];
	total++;
	run(id, seq, res, sizeof res, vw, sizeof vw);
	if (strcmp(res, want)) { fails++; printf("失敗 [%s] 「%s」→「%s」，要的是「%s」\n", id, seq, res, want); }
}
/* 組字區：打完序列之後選字列上顯示的字 */
static void tv(const char *id, const char *seq, const char *want)
{
	char res[2048], vw[512];
	total++;
	run(id, seq, res, sizeof res, vw, sizeof vw);
	if (strcmp(vw, want)) { fails++; printf("失敗(組字區) [%s] 「%s」→「%s」，要的是「%s」\n", id, seq, vw, want); }
}

int main(void)
{
	/* ---- 印地文 ---- */
	t("translit-hi", "namaste ", "नमस्ते ");
	t("translit-hi", "namaste<CR>", "नमस्ते\n");
	t("translit-hi", "bharat ", "भरत ");
	t("translit-hi", "bhaarat ", "भारत ");
	t("translit-hi", "hindii ", "हिन्दी ");
	t("translit-hi", "hindI ", "हिन्दी ");
	t("translit-hi", "dhanyavaad ", "धन्यवाद ");
	t("translit-hi", "shukriyaa ", "शुक्रिया ");
	t("translit-hi", "kaisaa ", "कैसा ");
	t("translit-hi", "kaise ", "कैसे ");
	t("translit-hi", "kaisee ", "कैसी ");
	t("translit-hi", "ram ", "रम ");
	t("translit-hi", "raam ", "राम ");
	t("translit-hi", "jagat^ ", "जगत् ");
	t("translit-hi", "k ", "क ");
	t("translit-hi", "kh ", "ख ");
	t("translit-hi", "k_h ", "क्ह ");
	t("translit-hi", "k_ha ", "क्ह ");
	t("translit-hi", "a ", "अ ");
	t("translit-hi", "aa ", "आ ");
	t("translit-hi", "ai ", "ऐ ");
	t("translit-hi", "au ", "औ ");
	t("translit-hi", "ka ", "क ");
	t("translit-hi", "kaa ", "का ");
	t("translit-hi", "ki ", "कि ");
	t("translit-hi", "kii ", "की ");
	t("translit-hi", "ku ", "कु ");
	t("translit-hi", "kuu ", "कू ");
	t("translit-hi", "ke ", "के ");
	t("translit-hi", "kai ", "कै ");
	t("translit-hi", "ko ", "को ");
	t("translit-hi", "kau ", "कौ ");
	t("translit-hi", "kRi ", "कृ ");
	t("translit-hi", "kM ", "कं ");
	t("translit-hi", "kaM ", "कं ");
	t("translit-hi", "kaH ", "कः ");
	t("translit-hi", "kaMM ", "कँ ");
	t("translit-hi", "ksha ", "क्ष ");
	t("translit-hi", "gyaan ", "ज्ञान ");
	t("translit-hi", "chaay ", "चाय ");
	t("translit-hi", "chhaa ", "छा ");
	t("translit-hi", "tamaatar ", "तमातर ");
	t("translit-hi", "duniyaa ", "दुनिया ");
	t("translit-hi", "aap ", "आप ");
	t("translit-hi", "mera naam ", "मेर नाम ");
	t("translit-hi", "|| ", "॥ ");
	t("translit-hi", "| ", "। ");
	t("translit-hi", "OM ", "ॐ ");
	t("translit-hi", "123 ", "123 ");
	t("translit-hi", "ka<BS> ", "क ");
	t("translit-hi", "kaa<BS> ", "क ");
	t("translit-hi", "kaa<ESC>s ", "स ");
	t("translit-hi", "<BS>", "");
	t("translit-hi", "ka<C-c>", "क");
	t("translit-hi", "namaste, duniyaa.", "नमस्ते, दुनिया.");
	tv("translit-hi", "k", "क्");
	tv("translit-hi", "ka", "क");
	tv("translit-hi", "kaa", "का");
	tv("translit-hi", "namast", "नमस्त्");
	tv("translit-hi", "namaste", "नमस्ते");
	tv("translit-hi", "ka ", "");

	/* ---- 孟加拉文 ---- */
	t("translit-bn", "ami ", "আমি ");
	t("translit-bn", "tumi ", "তুমি ");
	t("translit-bn", "bangla ", "বাংলা ");
	t("translit-bn", "amar ", "আমার ");
	t("translit-bn", "aamaar ", "আআমাআর ");
	t("translit-bn", "sOnar ", "সোনার ");
	t("translit-bn", "kolom ", "কলম ");
	t("translit-bn", "ko ", "ক ");
	t("translit-bn", "kO ", "কো ");
	t("translit-bn", "ka ", "কা ");
	t("translit-bn", "ki ", "কি ");
	t("translit-bn", "kI ", "কী ");
	t("translit-bn", "ku ", "কু ");
	t("translit-bn", "kU ", "কূ ");
	t("translit-bn", "ke ", "কে ");
	t("translit-bn", "koi ", "কৈ ");
	t("translit-bn", "kou ", "কৌ ");
	t("translit-bn", "krri ", "কৃ ");
	t("translit-bn", "o ", "অ ");
	t("translit-bn", "a ", "আ ");
	t("translit-bn", "i ", "ই ");
	t("translit-bn", "O ", "ও ");
	t("translit-bn", "kk ", "ক্ক ");
	t("translit-bn", "kkh ", "ক্ষ ");
	t("translit-bn", "kkha ", "ক্ষা ");
	t("translit-bn", "kh ", "খ ");
	t("translit-bn", "k,, ", "ক্ ");
	t("translit-bn", "kng ", "কং ");
	t("translit-bn", "kH ", "কঃ ");
	t("translit-bn", "k^ ", "কঁ ");
	t("translit-bn", "kaa. ", "কাআ। ");
	t("translit-bn", "ami.", "আমি।");
	t("translit-bn", "123 ", "123 ");
	t("translit-bn", "ba<BS>a ", "বা ");
	t("translit-bn", "ta<ESC>", "");
	tv("translit-bn", "bangl", "বাংল্");
	tv("translit-bn", "k", "ক্");
	tv("translit-bn", "ko", "ক");

	/* ---- 阿拉伯文 ---- */
	t("translit-ar", "mar7aba ", "مرحب ");
	t("translit-ar", "mar7abaa ", "مرحبا ");
	t("translit-ar", "marhaba ", "مرهب ");
	t("translit-ar", "salaam ", "سلام ");
	t("translit-ar", "3arabi ", "عرب ");
	t("translit-ar", "3arabee ", "عربي ");
	t("translit-ar", "7abibi ", "حبب ");
	t("translit-ar", "7abiibi ", "حبيب ");
	t("translit-ar", "shukran ", "شكرن ");
	t("translit-ar", "shukraan ", "شكران ");
	t("translit-ar", "kitaab ", "كتاب ");
	t("translit-ar", "ana ", "ان ");
	t("translit-ar", "anaa ", "انا ");
	t("translit-ar", "ahlan ", "اهلن ");
	t("translit-ar", "Sabaa7 ", "صباح ");
	t("translit-ar", "Dar ", "ضر ");
	t("translit-ar", "Tabeeb ", "طبيب ");
	t("translit-ar", "Zuhr ", "ظهر ");
	t("translit-ar", "khubz ", "خبز ");
	t("translit-ar", "dhahab ", "ذهب ");
	t("translit-ar", "ghareeb ", "غريب ");
	t("translit-ar", "3'areeb ", "غريب ");
	t("translit-ar", "thalj ", "ثلج ");
	t("translit-ar", "qamar ", "قمر ");
	t("translit-ar", "9amar ", "قمر ");
	t("translit-ar", "wallah ", "ولله ");
	t("translit-ar", "mu2min ", "مءمن ");
	t("translit-ar", "madrasat' ", "مدرسة ");
	t("translit-ar", "ja ", "ج ");
	t("translit-ar", "123 ", "123 ");
	t("translit-ar", "3 ", "3 ");
	t("translit-ar", "3a ", "ع ");
	t("translit-ar", "anaa, wa nta? ", "انا، و نت؟ ");
	t("translit-ar", "anaa;", "انا؛");
	t("translit-ar", "k<BS>b ", "ب ");
	t("translit-ar", "kitaab<ESC>", "");
	tv("translit-ar", "3ar", "عر");
	tv("translit-ar", "sh", "ش");

	/* ---- 希伯來文 ---- */
	t("translit-he", "shalom ", "שלום ");
	t("translit-he", "toda ", "תוד ");
	t("translit-he", "3bryt ", "עברית ");
	t("translit-he", "ivrit ", "אורית ");
	t("translit-he", "yshrl ", "ישרל ");
	t("translit-he", "melech ", "מלח ");
	t("translit-he", "k ", "ך ");
	t("translit-he", "m ", "ם ");
	t("translit-he", "n ", "ן ");
	t("translit-he", "p ", "ף ");
	t("translit-he", "ts ", "ץ ");
	t("translit-he", "kk ", "כך ");
	t("translit-he", "ba ", "ב ");
	t("translit-he", "a ", "א ");
	t("translit-he", "e ", "א ");
	t("translit-he", "ab ", "אב ");
	t("translit-he", "chaim ", "חים ");
	t("translit-he", "xaim ", "חים ");
	t("translit-he", "tov ", "תוו ");
	t("translit-he", "gadol ", "גדול ");
	t("translit-he", "123 ", "123 ");
	t("translit-he", "'ani ", "אני ");
	t("translit-he", "k<BS> ", " ");
	t("translit-he", "kal<BS>m ", "כם ");
	t("translit-he", "shalom<ESC>", "");
	tv("translit-he", "shalom", "שלום");
	t("translit-he", "dag ", "דג ");
	t("translit-he", "gan ", "גן ");
	t("translit-he", "sefer ", "ספר ");
	t("translit-he", "kipah ", "כיפה ");
	t("translit-he", "ben ", "בן ");
	t("translit-he", "tzaddik ", "צדדיך ");
	t("translit-he", "Tov ", "טוו ");

	tv("translit-he", "shalo", "שלו");

	/* ---- 俄文 ---- */
	t("translit-ru", "privet ", "привет ");
	t("translit-ru", "Privet ", "Привет ");
	t("translit-ru", "PRIVET ", "ПРИВЕТ ");
	t("translit-ru", "spasibo ", "спасибо ");
	t("translit-ru", "zdravstvujte ", "здравствуйте ");
	t("translit-ru", "shchi ", "щи ");
	t("translit-ru", "Shchi ", "Щи ");
	t("translit-ru", "chaj ", "чай ");
	t("translit-ru", "zhizn' ", "жизнь ");
	t("translit-ru", "ob''yekt ", "объект ");
	t("translit-ru", "yozh ", "ёж ");
	t("translit-ru", "Yozh ", "Ёж ");
	t("translit-ru", "yabloko ", "яблоко ");
	t("translit-ru", "ehto ", "это ");
	t("translit-ru", "kh ", "х ");
	t("translit-ru", "ts ", "ц ");
	t("translit-ru", "s_h ", "сх ");
	t("translit-ru", "sh ", "ш ");
	t("translit-ru", "Sh ", "Ш ");
	t("translit-ru", "SH ", "Ш ");
	t("translit-ru", "x ", "кс ");
	t("translit-ru", "ij ", "ий ");
	t("translit-ru", "dobryj dyen' ", "добрый день ");
	t("translit-ru", "moskva, rossiya.", "москва, россия.");
	t("translit-ru", "123 ", "123 ");
	t("translit-ru", "mama<BS>a ", "мама ");
	t("translit-ru", "mama<ESC>", "");
	tv("translit-ru", "Pri", "При");
	t("translit-ru", "Rossiya ", "Россия ");
	t("translit-ru", "kosmos ", "космос ");
	t("translit-ru", "ju ", "ю ");

	tv("translit-ru", "sh", "ш");

	/* ---- 烏克蘭文 ---- */
	t("translit-uk", "pryvit ", "привіт ");
	t("translit-uk", "Pryvit ", "Привіт ");
	t("translit-uk", "dyakuyu ", "дякую ");
	t("translit-uk", "Ukrayina ", "Україна ");
	t("translit-uk", "Kyyiv ", "Київ ");
	t("translit-uk", "yi ", "ї ");
	t("translit-uk", "Yi ", "Ї ");
	t("translit-uk", "ye ", "є ");
	t("translit-uk", "Ye ", "Є ");
	t("translit-uk", "i ", "і ");
	t("translit-uk", "y ", "и ");
	t("translit-uk", "g ", "ґ ");
	t("translit-uk", "G ", "Ґ ");
	t("translit-uk", "h ", "г ");
	t("translit-uk", "shch ", "щ ");
	t("translit-uk", "zh ", "ж ");
	t("translit-uk", "Zh ", "Ж ");
	t("translit-uk", "kh ", "х ");
	t("translit-uk", "ts ", "ц ");
	t("translit-uk", "ch ", "ч ");
	t("translit-uk", "yu ", "ю ");
	t("translit-uk", "ya ", "я ");
	t("translit-uk", "sim''ya ", "сімʼя ");
	t("translit-uk", "pam''yat' ", "памʼять ");
	t("translit-uk", "j ", "й ");
	t("translit-uk", "dobryj ", "добрий ");
	t("translit-uk", "123 ", "123 ");
	t("translit-uk", "ab<BS> ", "а ");
	t("translit-uk", "ab<ESC>", "");
	tv("translit-uk", "Yi", "Ї");

	/* ---- 泰文組字檢查（keysym 用 Unicode 碼位） ---- */
	t("thai", "กา", "กา");
	t("thai", "ก้า", "ก้า");
	t("thai", "น้ำ", "น้ำ");
	t("thai", "ที่", "ที่");
	t("thai", "ก่่", "ก่");        /* 連續兩個聲調：第二個吃掉 */
	t("thai", "ก้่", "ก้");
	t("thai", "ก้้า", "ก้า");
	t("thai", "กิิ", "กิ");        /* 連續兩個上面的母音 */
	t("thai", "กิี", "กิ");
	t("thai", "กุุ", "กุ");
	t("thai", "กุิ", "กุ");
	t("thai", " ่", " ");           /* 空白後面的聲調 */
	t("thai", "่", "");             /* 一開始就是聲調 */
	t("thai", "ิ", "");
	t("thai", "ุ", "");
	t("thai", "กี่", "กี่");        /* 上面母音＋聲調 */
	t("thai", "กู่", "กู่");        /* 下面母音＋聲調 */
	t("thai", "ก่ิ", "ก่");         /* 聲調後面再接上面母音：不行 */
	t("thai", "เก", "เก");          /* 前置母音 */
	t("thai", "เเ", "เเ");          /* 兩個前置母音（เเ 是合法的鍵入） */
	t("thai", "ก ่", "ก ");         /* 空白切斷 */
	t("thai", "ก<BS>่", "ก");        /* Backspace 之後不知道前面是什麼：這裡 BS 交給程式，之後的聲調吃掉 */
	t("thai", "กา่", "กา");          /* 聲調疊在 า 上：不行 */
	t("thai", "ก์", "ก์");
	t("thai", "กี์", "กี์");
	t("thai", "กำ", "กำ");
	t("thai", "ก่ำ", "ก่ำ");
	t("thai", "กำำ", "กำ");
	t("thai", "ำ", "");
	t("thai", "abc", "abc");
	t("thai", "ก1", "ก1");
	t("thai", "๑๒๓", "๑๒๓");
	t("thai", "ก<CR>่", "ก\n");
	t("thai", "ก<C-a>่", "ก");
	t("thai", "กก่", "กก่");
	t("thai", "ก็", "ก็");
	t("thai", "ก็่", "ก็่");
	t("thai", "ฺ", "");

	printf("%d 組，失敗 %d\n", total, fails);
	return fails != 0;
}
