/* SPDX-License-Identifier: GPL-3.0-or-later */
/* pomelo-msg — 對 pomelo-compositor 下指令的命令列工具（多桌面）。
 *
 *   pomelo-msg workspace current          印出目前的桌面編號（從 1 起算）
 *   pomelo-msg workspace count            印出桌面數量
 *   pomelo-msg workspace next | prev      切到下一個／上一個桌面
 *   pomelo-msg workspace goto N           切到第 N 個桌面
 *   pomelo-msg workspace move N [--stay]  把目前的視窗移到第 N 個桌面並跟過去（--stay：留在原桌面）
 *   pomelo-msg workspace stick | unstick | toggle-stick   目前的視窗：在所有桌面顯示／取消／切換
 *   pomelo-msg workspace add              新增一個桌面（最多 10 個）
 *   pomelo-msg workspace remove N         關掉第 N 個桌面（要是空的）
 *   pomelo-msg overview                   開／關桌面總覽
 *   pomelo-msg keyboard set LAYOUT [VARIANT [OPTIONS]]   換鍵盤配置（LAYOUT 可用逗號放多個，例如 us,ru；OPTIONS 例如 grp:alt_shift_toggle）
 *   pomelo-msg keyboard next              切到下一個鍵盤群組（同按 Alt+Shift）
 *   pomelo-msg keyboard current           印出「短代碼 群組 群組數」，例如「RU 1 2」
 *
 * 走 Wayland 的自訂協定 pomelo_workspace_v1（protocol/pomelo-workspace-v1.xml）：不需要 X，沙箱裡的程式連不到。
 * 離開代碼：0 成功、1 用法錯誤、2 連不上 compositor 或它沒有多桌面。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wayland-client.h>
#include "pomelo-workspace-v1-client-protocol.h"

static struct pomelo_workspace_manager_v1 *mgr;
static int count, cur = -1;
static unsigned kb_group, kb_count; static char kb_code[16] = "";

static void on_state(void *d, struct pomelo_workspace_manager_v1 *m, uint32_t c, uint32_t n) { (void)d; (void)m; count = (int)c; cur = (int)n; }
static void on_window(void *d, struct pomelo_workspace_manager_v1 *m, uint32_t id, uint32_t ws) { (void)d; (void)m; (void)id; (void)ws; }
static void on_keyboard(void *d, struct pomelo_workspace_manager_v1 *m, uint32_t g, uint32_t n, const char *code)
{ (void)d; (void)m; kb_group = g; kb_count = n; snprintf(kb_code, sizeof kb_code, "%s", code); }
static const struct pomelo_workspace_manager_v1_listener lis = { on_state, on_window, on_keyboard };

static void reg(void *d, struct wl_registry *r, uint32_t name, const char *iface, uint32_t ver)
{
	(void)d;
	if (!strcmp(iface, pomelo_workspace_manager_v1_interface.name)) {
		mgr = wl_registry_bind(r, name, &pomelo_workspace_manager_v1_interface, ver < 2 ? ver : 2);
		pomelo_workspace_manager_v1_add_listener(mgr, &lis, NULL);
	}
}
static void unreg(void *d, struct wl_registry *r, uint32_t n) { (void)d; (void)r; (void)n; }
static const struct wl_registry_listener rl = { reg, unreg };

static int usage(void)
{
	fputs("用法：pomelo-msg workspace current|count|next|prev|goto N|move N [--stay]|stick|unstick|toggle-stick|add|remove N\n"
	      "      pomelo-msg overview\n"
	      "      pomelo-msg keyboard set LAYOUT [VARIANT [OPTIONS]]|next|current\n", stderr);
	return 1;
}

static int number(const char *s, int *out)
{
	char *e;
	long v = strtol(s, &e, 10);
	if (e == s || *e || v < 1 || v > 10) { fprintf(stderr, "pomelo-msg: 桌面編號要在 1 到 10 之間：%s\n", s); return 0; }
	*out = (int)v - 1;
	return 1;
}

int main(int argc, char **argv)
{
	if (argc < 2) return usage();
	struct wl_display *d = wl_display_connect(NULL);
	if (!d) { fputs("pomelo-msg: 連不上 compositor（WAYLAND_DISPLAY）\n", stderr); return 2; }
	struct wl_registry *r = wl_display_get_registry(d);
	wl_registry_add_listener(r, &rl, NULL);
	wl_display_roundtrip(d);
	wl_display_roundtrip(d);
	if (!mgr) { fputs("pomelo-msg: 這個 compositor 沒有多桌面\n", stderr); return 2; }

	const char *a = argv[1], *b = argc > 2 ? argv[2] : "";
	int n, rc = 0;
	if (!strcmp(a, "overview")) pomelo_workspace_manager_v1_overview(mgr);
	else if (!strcmp(a, "keyboard") && argc > 2) {
		if (pomelo_workspace_manager_v1_get_version(mgr) < 2) { fputs("pomelo-msg: 這個 compositor 沒有鍵盤配置協定（太舊）\n", stderr); return 2; }
		if (!strcmp(b, "current")) printf("%s %u %u\n", kb_code, kb_group, kb_count);
		else if (!strcmp(b, "next")) pomelo_workspace_manager_v1_next_keyboard_group(mgr);
		else if (!strcmp(b, "set") && argc > 3)
			pomelo_workspace_manager_v1_set_keyboard(mgr, argv[3], argc > 4 ? argv[4] : "", argc > 5 ? argv[5] : "");
		else rc = usage();
	} else if (!strcmp(a, "workspace") && argc > 2) {
		if (!strcmp(b, "current")) printf("%d\n", cur + 1);
		else if (!strcmp(b, "count")) printf("%d\n", count);
		else if (!strcmp(b, "next")) pomelo_workspace_manager_v1_step(mgr, 1);
		else if (!strcmp(b, "prev")) pomelo_workspace_manager_v1_step(mgr, -1);
		else if (!strcmp(b, "goto") && argc > 3 && number(argv[3], &n)) pomelo_workspace_manager_v1_switch_to(mgr, (uint32_t)n);
		else if (!strcmp(b, "move") && argc > 3 && number(argv[3], &n))
			pomelo_workspace_manager_v1_move_window(mgr, 0, (uint32_t)n, argc > 4 && !strcmp(argv[4], "--stay") ? 0 : 1);
		else if (!strcmp(b, "stick")) pomelo_workspace_manager_v1_set_sticky(mgr, 0, 1);
		else if (!strcmp(b, "unstick")) pomelo_workspace_manager_v1_set_sticky(mgr, 0, 0);
		else if (!strcmp(b, "toggle-stick")) pomelo_workspace_manager_v1_set_sticky(mgr, 0, 2);
		else if (!strcmp(b, "add")) pomelo_workspace_manager_v1_add(mgr);
		else if (!strcmp(b, "remove") && argc > 3 && number(argv[3], &n)) pomelo_workspace_manager_v1_remove(mgr, (uint32_t)n);
		else rc = usage();
	} else rc = usage();
	wl_display_roundtrip(d);
	wl_display_disconnect(d);
	return rc;
}
