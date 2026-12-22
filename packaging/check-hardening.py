#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# check-hardening.py — 檢查已打好的套件（或任何資料夾）裡每個 ELF 的編譯期記憶體攻擊防護
#
#   packaging/check-hardening.py dist/rocky9.8            # 資料夾內的 .deb／.rpm 自動解開檢查
#   packaging/check-hardening.py /usr/local/bin ./build   # 直接檢查資料夾裡的 ELF
#   packaging/check-hardening.py --require-cet --require-canary dist/ubuntu24.04
#   packaging/check-hardening.py -q dist/*/               # 只印統計與有問題的檔案
#
# 檢查項目（用 readelf，不需要 root，不執行任何被檢查的程式）：
#   PIE      可執行檔是 ET_DYN（位址隨機化）；共用函式庫本來就是 ET_DYN
#   RELRO    有 GNU_RELRO 且 BIND_NOW（完整 RELRO：GOT 在載入後唯讀）
#   NX       GNU_STACK 沒有 X（堆疊不可執行）
#   TEXTREL  沒有文字段重定位（會讓程式碼段可寫）
#   RPATH    RPATH／RUNPATH 只指向預期位置（$ORIGIN、/usr/lib*/pomelo*、/usr/lib*/…/pomelo-wlroots 等）
#   CANARY   用到 __stack_chk_fail（堆疊保護；沒有陣列的小程式本來就可能沒有，預設只警告）
#   FORTIFY  用到 *_chk 函式（_FORTIFY_SOURCE；沒有危險函式呼叫的程式也可能沒有，預設只警告）
#   CET      .note.gnu.property 含 IBT 與 SHSTK（x86-64；arm64 看 BTI／PAC，其他架構顯示 -）
# 結束碼：0 全部通過；1 有「必要」項目不過（PIE、RELRO、NX、TEXTREL、RPATH，加上 --require-* 指定的）；2 用法錯誤。
import argparse, os, re, shutil, struct, subprocess, sys, tempfile

OK, BAD, NA = "ok", "NO", "-"

def run(cmd, **kw):
    env = dict(os.environ, LC_ALL="C", LANG="C")  # readelf 的輸出會被翻譯，固定用英文才剖析得動
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", env=env, **kw).stdout

def is_elf(p):
    try:
        with open(p, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False

# ---- 解開 .deb／.rpm（不需要 rpm2cpio：RPM 的檔頭自己剖析，內容交給 zstd／xz／gzip＋cpio）----
def extract_deb(p, dest):
    subprocess.run(["dpkg-deb", "-x", p, dest], check=True, capture_output=True)

def extract_rpm(p, dest):
    with open(p, "rb") as f:
        d = f.read()
    def hdr(o):
        if d[o:o + 3] != b"\x8e\xad\xe8":
            raise ValueError("不是 RPM 檔頭")
        n, sz = struct.unpack(">II", d[o + 8:o + 16])
        return o + 16 + n * 16 + sz
    o = hdr(96)
    o = (o + 7) & ~7
    o = hdr(o)
    pay = d[o:]
    if pay[:4] == b"\x28\xb5\x2f\xfd": dec = ["zstd", "-dc"]
    elif pay[:6] == b"\xfd7zXZ\x00": dec = ["xz", "-dc"]
    elif pay[:2] == b"\x1f\x8b": dec = ["gzip", "-dc"]
    else: raise ValueError("不認得的 RPM 壓縮格式")
    raw = subprocess.run(dec, input=pay, capture_output=True, check=True).stdout
    subprocess.run(["cpio", "-idm", "--quiet", "--no-absolute-filenames"], input=raw, cwd=dest,
                   capture_output=True, check=True)

# ---- 單一 ELF 的檢查 ----
SAFE_RPATH = re.compile(r"^(\$ORIGIN(/.*)?|\$\{ORIGIN\}(/.*)?|/usr/(local/)?lib(64|/[a-z0-9_-]+-linux-gnu)?(/pomelo[a-z0-9._-]*|/pomelo-wlroots[a-z0-9._-]*)?)$")

def check(path, extra_rpath=()):
    hdr = run(["readelf", "-hW", path])
    typ = re.search(r"Type:\s+(\w+)", hdr)
    mach = re.search(r"Machine:\s+(.+)", hdr)
    typ = typ.group(1) if typ else "?"
    mach = mach.group(1).strip() if mach else "?"
    seg = run(["readelf", "-lW", path])
    dyn = run(["readelf", "-dW", path])
    syms = run(["readelf", "--dyn-syms", "-W", path])
    notes = run(["readelf", "-nW", path])
    r = {"path": path, "arch": mach, "type": typ}
    has_interp = "INTERP" in seg
    r["kind"] = "exe" if (has_interp or typ == "EXEC") else "lib"
    r["PIE"] = OK if (typ == "DYN") else (BAD if r["kind"] == "exe" else OK)
    stack = re.search(r"GNU_STACK\s+(?:\S+\s+){5}(\S+)", seg)
    r["NX"] = OK if (stack and "E" not in stack.group(1)) else BAD
    relro = "GNU_RELRO" in seg
    now = "BIND_NOW" in dyn or re.search(r"FLAGS_1.*\bNOW\b", dyn) is not None
    if not dyn.strip():
        r["RELRO"] = NA  # 靜態連結
    else:
        r["RELRO"] = OK if (relro and now) else BAD
    r["TEXTREL"] = BAD if ("TEXTREL" in dyn) else OK
    rp = re.findall(r"\((?:RPATH|RUNPATH)\)\s+Library (?:rpath|runpath): \[(.*?)\]", dyn)
    paths = [x for s in rp for x in s.split(":") if x]
    r["rpaths"] = paths
    bad = [x for x in paths if not SAFE_RPATH.match(x) and x not in extra_rpath]
    r["RPATH"] = BAD if bad else OK
    r["rpath_bad"] = bad
    r["CANARY"] = OK if "__stack_chk_fail" in syms else BAD
    r["FORTIFY"] = OK if re.search(r"\w+_chk(@|\s)", syms) else BAD
    if "x86-64" in mach or "80386" in mach or "X86-64" in mach:
        r["CET"] = OK if ("IBT" in notes and "SHSTK" in notes) else BAD
    elif "AArch64" in mach:
        r["CET"] = OK if ("BTI" in notes) else BAD
    else:
        r["CET"] = NA
    return r

REQUIRED = ["PIE", "RELRO", "NX", "TEXTREL", "RPATH"]
COLS = ["PIE", "RELRO", "NX", "TEXTREL", "RPATH", "CANARY", "FORTIFY", "CET"]

def collect(paths, tmp, verbose):
    """回傳 [(顯示名稱, ELF 實際路徑)]"""
    out = []
    for arg in paths:
        if os.path.isfile(arg) and arg.endswith((".deb", ".rpm")):
            items = [arg]
        elif os.path.isdir(arg):
            items = []
            for root, _, files in os.walk(arg):
                for fn in sorted(files):
                    items.append(os.path.join(root, fn))
        elif os.path.isfile(arg):
            items = [arg]
        else:
            print(f"找不到：{arg}", file=sys.stderr); sys.exit(2)
        for it in items:
            if it.endswith((".deb", ".rpm")):
                if "debuginfo" in it or it.endswith(".src.rpm"):
                    continue
                d = tempfile.mkdtemp(prefix="x", dir=tmp)
                try:
                    (extract_deb if it.endswith(".deb") else extract_rpm)(it, d)
                except Exception as e:
                    print(f"解開失敗 {it}：{e}", file=sys.stderr); continue
                pkg = os.path.basename(it)
                for root, _, files in os.walk(d):
                    for fn in files:
                        p = os.path.join(root, fn)
                        if not os.path.islink(p) and is_elf(p):
                            out.append((pkg + ":" + os.path.relpath(p, d), p))
            elif not os.path.islink(it) and is_elf(it):
                out.append((os.path.relpath(it, arg) if os.path.isdir(arg) else it, it))
    return out

def main():
    ap = argparse.ArgumentParser(description="檢查 ELF 的編譯期記憶體攻擊防護")
    ap.add_argument("paths", nargs="+", help="資料夾、.deb、.rpm 或 ELF 檔")
    ap.add_argument("--require-cet", action="store_true", help="CET（IBT＋SHSTK）也算必要項目")
    ap.add_argument("--require-canary", action="store_true", help="堆疊保護也算必要項目")
    ap.add_argument("--require-fortify", action="store_true", help="FORTIFY 也算必要項目")
    ap.add_argument("--allow-rpath", action="append", default=[], help="額外允許的 RPATH／RUNPATH（可重複）")
    ap.add_argument("-q", "--quiet", action="store_true", help="只印有問題的檔案與統計")
    ap.add_argument("--tmp", default=os.environ.get("TMPDIR"), help="暫存資料夾（預設 TMPDIR；/tmp 不可執行也沒關係，這裡只解開不執行）")
    a = ap.parse_args()
    for t in ("readelf", "dpkg-deb", "cpio", "zstd", "xz", "gzip"):
        if shutil.which(t) is None and t in ("readelf",):
            print("缺少 readelf（binutils）", file=sys.stderr); sys.exit(2)
    req = list(REQUIRED)
    if a.require_cet: req.append("CET")
    if a.require_canary: req.append("CANARY")
    if a.require_fortify: req.append("FORTIFY")
    tmp = tempfile.mkdtemp(prefix="pomelo-hard-", dir=a.tmp)
    try:
        elfs = collect(a.paths, tmp, not a.quiet)
        rows = []
        for name, p in elfs:
            r = check(p, a.allow_rpath); r["name"] = name; rows.append(r)
        if not rows:
            print("沒有找到 ELF 檔", file=sys.stderr); sys.exit(2)
        w = max(len(r["name"]) for r in rows)
        w = min(w, 78)
        print(f"{'檔案':<{w}}  類型 " + " ".join(f"{c:>7}" for c in COLS))
        fail_files = 0
        for r in sorted(rows, key=lambda r: r["name"]):
            failed = [c for c in req if r[c] == BAD]
            if failed: fail_files += 1
            if a.quiet and not any(r[c] == BAD for c in COLS):
                continue
            nm = r["name"] if len(r["name"]) <= w else "…" + r["name"][-(w - 1):]
            mark = "  <-- " + ",".join(failed) if failed else ""
            print(f"{nm:<{w}}  {r['kind']:<4} " + " ".join(f"{r[c]:>7}" for c in COLS) + mark)
            if r["rpath_bad"]:
                print(f"{'':<{w}}       RPATH 可疑：{':'.join(r['rpath_bad'])}")
        n = len(rows)
        print(f"\n統計：共 {n} 個 ELF（可執行檔 {sum(r['kind']=='exe' for r in rows)}、共用函式庫 {sum(r['kind']=='lib' for r in rows)}）")
        for c in COLS:
            bad = sum(r[c] == BAD for r in rows)
            na = sum(r[c] == NA for r in rows)
            tag = "必要" if c in req else "建議"
            print(f"  {c:<8}{tag}  缺少 {bad:>4} / {n}" + (f"（不適用 {na}）" if na else ""))
        rp = sorted({x for r in rows for x in r["rpaths"]})
        if rp:
            print("  出現過的 RPATH／RUNPATH：" + "、".join(rp))
        print(f"必要項目不過的檔案：{fail_files}")
        sys.exit(1 if fail_files else 0)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    main()
