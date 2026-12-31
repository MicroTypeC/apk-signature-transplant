#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# -*- coding: utf-8 -*-
r"""签名完全替换 · 一键版

把「原版 APK」的整套签名（V1 的 META-INF 证书 + APK Signing Block 里的
v2 / v3 / v3.1 / verity-padding / source-stamp）原样移植到「改版 APK」上。

用法（任选其一）:
  1) 双击 签名替换.cmd 或 签名替换.exe，按屏幕提示选文件
  2) 把两个 .apk 放进本文件夹（或 输入\ 子文件夹），双击即可自动识别
  3) 拖两个 .apk 到 签名替换.cmd 上：无签名块的那个当「改版」，有 v2/v3 块的那个当「原版」
  4) 命令行: 签名替换.exe 原版.apk 改版.apk [输出.apk] [-y]

不会过签（没有原私钥，摘要必然不匹配）——需要设备有核心破解。
"""

import os
import sys
import struct
import zipfile
import hashlib
import shutil
import subprocess
import tempfile
import argparse
import time

MAGIC = b"APK Sig Block 42"
PAIR_NAMES = {
    0x7109871A: "v2",
    0xF05368C0: "v3",
    0x1B93AD61: "v3.1",
    0x6DFF800D: "source-stamp",
    0x42726577: "verity-padding",
    0x504B4453: "dependency-info",
}
SIG_EXT = (".SF", ".RSA", ".DSA", ".EC")
OUT_SUFFIX = "_已替换签名.apk"

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass


def here():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


BASE = here()


# ----------------------------------------------------------------------
# 低层: ZIP / APK Signing Block 解析
# ----------------------------------------------------------------------

def is_sig_meta(name):
    if not name.startswith("META-INF/") or name.endswith("/"):
        return False
    base = name[len("META-INF/"):]
    if "/" in base:
        return False
    up = base.upper()
    return up == "MANIFEST.MF" or up.endswith(SIG_EXT)


def eocd_offset(data):
    pos = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if pos < 0:
        raise ValueError("不是有效 ZIP/APK (找不到 EOCD)")
    return pos


def cd_info(data):
    e = eocd_offset(data)
    cd_size = struct.unpack_from("<I", data, e + 12)[0]
    cd_off = struct.unpack_from("<I", data, e + 16)[0]
    return e, cd_off, cd_size


def find_block(data):
    """返回 (block_offset, block_bytes)；没有签名块返回 (None, None)。"""
    try:
        _, cd, _ = cd_info(data)
    except ValueError:
        return None, None
    if cd < 24 or cd > len(data):
        return None, None
    if data[cd - 16:cd] != MAGIC:
        return None, None
    size2 = struct.unpack_from("<Q", data, cd - 24)[0]
    start = cd - size2 - 8
    if start < 0 or start >= cd:
        return None, None
    if struct.unpack_from("<Q", data, start)[0] != size2:
        return None, None
    return start, bytes(data[start:cd])


def block_pairs(block):
    pairs, pos = [], 8
    end = len(block) - 24
    while pos + 12 <= end:
        plen = struct.unpack_from("<Q", block, pos)[0]
        if plen < 4 or pos + 8 + plen > end:
            break
        pid = struct.unpack_from("<I", block, pos + 8)[0]
        pairs.append(PAIR_NAMES.get(pid, hex(pid)))
        pos += 8 + plen
    return pairs


def apk_info(path):
    with open(path, "rb") as f:
        data = f.read()
    with zipfile.ZipFile(path) as z:
        v1 = sorted(n for n in z.namelist() if is_sig_meta(n))
    _, blk = find_block(data)
    return {
        "path": path,
        "size": len(data),
        "v1": v1,
        "block": blk,
        "pairs": block_pairs(blk) if blk else [],
        "sha": hashlib.sha256(data).hexdigest(),
    }


def is_source_like(info):
    return any(p in ("v2", "v3", "v3.1") for p in info["pairs"])


# ----------------------------------------------------------------------
# 修改动作
# ----------------------------------------------------------------------

def strip_sig_meta(src, dst):
    dropped = []
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
        for info in zin.infolist():
            if is_sig_meta(info.filename):
                dropped.append(info.filename)
                continue
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type if info.compress_type in (
                zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) else zipfile.ZIP_DEFLATED
            zi.external_attr = info.external_attr
            zi.internal_attr = info.internal_attr
            zi.create_system = info.create_system
            zi.comment = info.comment
            zout.writestr(zi, zin.read(info.filename))
    return dropped


def read_meta(orig):
    with zipfile.ZipFile(orig) as z:
        return [(i, z.read(i.filename)) for i in z.infolist() if is_sig_meta(i.filename)]


def append_meta(stage, meta):
    with zipfile.ZipFile(stage, "a") as zf:
        for info, data in meta:
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zi.internal_attr = info.internal_attr
            zi.create_system = info.create_system
            zi.comment = info.comment
            zf.writestr(zi, data)


def find_zipalign():
    cands = [os.path.join(BASE, "zipalign.exe")]
    if getattr(sys, "frozen", False):
        cands.append(os.path.join(getattr(sys, "_MEIPASS", BASE), "zipalign.exe"))
    cands += [
        r"D:\Android\build-tools-34\zipalign.exe",
        r"D:\Android\build-tools-35\zipalign.exe",
    ]
    w = shutil.which("zipalign")
    if w:
        cands.append(w)
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


def zipalign_file(stage, workdir):
    tool = find_zipalign()
    if not tool:
        print("  [WARN] 找不到 zipalign，跳过对齐（可能影响部分 ROM 安装）")
        return False
    out = os.path.join(workdir, "_aligned.apk")
    for flags in (["-p", "-f", "4"], ["-f", "4"]):
        res = subprocess.run([tool] + flags + [stage, out], capture_output=True, text=True)
        if res.returncode == 0:
            shutil.move(out, stage)
            return True
    print("  [WARN] zipalign 失败: " + (res.stdout + res.stderr).strip()[:300])
    return False


def inject_block(out_path, block):
    with open(out_path, "rb") as f:
        data = bytearray(f.read())
    e, cd, _ = cd_info(data)
    new = data[:cd] + block + data[cd:]
    ne = e + len(block)          # EOCD 在文件里的新位置
    struct.pack_into("<I", new, ne + 16, cd + len(block))
    with open(out_path, "wb") as f:
        f.write(new)


def transplant(orig, mod, out_path, verbose=True):
    """执行签名移植，返回报告 dict。"""
    # 注意: 不能用 tempfile.mkdtemp (0o700 的目录在本机沙箱下会 Access denied)
    work = os.path.join(os.path.dirname(out_path) or ".",
                        "_sigwork_%d_%d" % (os.getpid(), int(time.time() * 1000)))
    os.makedirs(work, exist_ok=True)
    try:
        stage = os.path.join(work, "_stage.apk")
        dropped = strip_sig_meta(mod, stage)
        aligned = zipalign_file(stage, work)
        meta = read_meta(orig)
        if meta:
            append_meta(stage, meta)

        with open(orig, "rb") as f:
            orig_data = f.read()
        _, block = find_block(orig_data)
        shutil.copyfile(stage, out_path)
        if block:
            inject_block(out_path, block)
        if verbose:
            print("  剔除目标旧 V1 文件: " + (", ".join(dropped) if dropped else "无"))
            print("  zipalign: " + ("完成" if aligned else "跳过"))
            print("  写入原版 V1 文件: %d 个" % len(meta))
            print("  写入签名块: %s" % ("%d 字节" % len(block) if block else "原版没有签名块 (仅V1)"))

        # ---- 自检 ----
        oi, ni = apk_info(orig), apk_info(out_path)
        checks = []
        v1_ok = True
        with zipfile.ZipFile(orig) as zo, zipfile.ZipFile(out_path) as zn:
            for n in ni["v1"]:
                if n not in zo.namelist() or zo.read(n) != zn.read(n):
                    v1_ok = False
        checks.append(("V1 签名文件与原版字节一致", v1_ok))
        checks.append(("签名块与原件逐字节一致", (oi["block"] == ni["block"]) if oi["block"] else None))
        checks.append(("签名方案 pair 一致", oi["pairs"] == ni["pairs"]))
        try:
            with zipfile.ZipFile(out_path) as zz:
                checks.append(("ZIP 完整性", zz.testzip() is None))
        except Exception:
            checks.append(("ZIP 完整性", False))
        return {"checks": checks, "pairs": ni["pairs"], "v1": ni["v1"],
                "dropped": dropped, "block_len": len(block) if block else 0,
                "out": out_path}
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ----------------------------------------------------------------------
# 交互
# ----------------------------------------------------------------------

def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return "%.1f %s" % (n, unit)
        n /= 1024.0


def show_table(infos, title="文件夹里的 APK"):
    print("\n" + title + ":")
    print("  %-4s %-40s %9s  %-10s %s" % ("编号", "文件名", "大小", "V1", "签名块"))
    for i, inf in enumerate(infos, 1):
        name = os.path.basename(inf["path"])
        if len(name) > 40:
            name = name[:37] + "..."
        v1 = "有(%d)" % len(inf["v1"]) if inf["v1"] else "无"
        pairs = ",".join(inf["pairs"]) if inf["pairs"] else "无"
        print("  %-4d %-40s %9s  %-10s %s" % (i, name, human_size(inf["size"]), v1, pairs))


def collect_apks():
    dirs = [BASE, os.path.join(BASE, "输入")]
    cwd = os.getcwd()
    if os.path.normcase(os.path.abspath(cwd)) != os.path.normcase(os.path.abspath(BASE)):
        dirs.append(cwd)
    seen, out = set(), []
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for n in sorted(os.listdir(d), key=str.lower):
            p = os.path.join(d, n)
            if not os.path.isfile(p) or not n.lower().endswith(".apk"):
                continue
            if n.endswith(OUT_SUFFIX) or n.startswith("_sig"):
                continue
            rp = os.path.abspath(p)
            if rp in seen:
                continue
            seen.add(rp)
            try:
                out.append(apk_info(rp))
            except Exception as exc:
                print("  [跳过] %s: %s" % (n, exc))
    return out


def pick_interactive(infos):
    show_table(infos)
    n = len(infos)
    print("")
    a = input("请输入【原版 / 签名来源】的编号 (1-%d，直接回车取消): " % n).strip()
    if not a:
        return None, None
    try:
        i = int(a) - 1
        if not (0 <= i < n):
            raise ValueError
    except ValueError:
        print("编号无效。")
        return None, None
    print("")
    print("已选原版: " + os.path.basename(infos[i]["path"]))
    rest = [x for k, x in enumerate(infos) if k != i]
    for k, inf in enumerate(rest, 1):
        print("  %d) %s  [%s]" % (k, os.path.basename(inf["path"]), ",".join(inf["pairs"]) or "无签名块"))
    b = input("请输入【改版 / 要被替换签名】的编号 (1-%d): " % len(rest)).strip()
    try:
        j = int(b) - 1
        if not (0 <= j < len(rest)):
            raise ValueError
    except ValueError:
        print("编号无效。")
        return None, None
    return infos[i], rest[j]


def default_out(infos_mod_path):
    outdir = os.path.join(BASE, "输出")
    os.makedirs(outdir, exist_ok=True)
    stem = os.path.splitext(os.path.basename(infos_mod_path))[0]
    out = os.path.join(outdir, stem + OUT_SUFFIX)
    if os.path.exists(out):
        out = os.path.join(outdir, "%s%s_%s.apk" % (stem, OUT_SUFFIX[:-4],
                                                   time.strftime("%m%d_%H%M%S")))
    return out


def pause():
    try:
        if sys.stdin and sys.stdin.isatty():
            input("\n按回车键退出...")
    except Exception:
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(description="APK 签名完全替换 (V1 + V2/V3 移植)")
    ap.add_argument("files", nargs="*", help="[原版.apk 改版.apk] 或 [原版.apk 改版.apk 输出.apk]")
    ap.add_argument("-o", "--output", default=None, help="输出 APK 路径")
    ap.add_argument("-y", "--yes", action="store_true", help="不做确认")
    ap.add_argument("--list", action="store_true", help="只列出可识别的 APK 信息")
    args = ap.parse_args(argv)

    print("=" * 62)
    print("  签名完全替换  —  APK V1 + V2/V3 签名移植")
    print("=" * 62)

    if args.list:
        infos = collect_apks()
        if not infos:
            print("没有找到 .apk 文件（把原版与改版放进本文件夹）。")
            return 1
        show_table(infos)
        return 0

    # 1) 参数 / 拖拽文件 -> 候选
    files = [os.path.abspath(f) for f in args.files if os.path.isfile(f)]
    if args.files and not files:
        print("找不到输入文件: " + " ".join(args.files))
        return 1

    orig_inf = mod_inf = None
    if len(files) == 2:
        a, b = apk_info(files[0]), apk_info(files[1])
        if is_source_like(a) and not is_source_like(b):
            orig_inf, mod_inf = a, b
        elif is_source_like(b) and not is_source_like(a):
            orig_inf, mod_inf = b, a
        else:
            orig_inf, mod_inf = a, b
            print("两个文件都像/都不像签名来源，按拖拽顺序: 第1个=原版，第2个=改版")
    elif len(files) == 1:
        inf = apk_info(files[0])
        pool = [x for x in collect_apks() if os.path.abspath(x["path"]) != os.path.abspath(inf["path"])]
        if len(pool) == 1 and (is_source_like(inf) != is_source_like(pool[0])):
            if is_source_like(inf):
                orig_inf, mod_inf = inf, pool[0]
            else:
                orig_inf, mod_inf = pool[0], inf
        else:
            print("只给了一个文件，且无法自动配对，进入选择模式。")
            infos = collect_apks()
            orig_inf, mod_inf = pick_interactive(infos)
    elif len(files) == 0:
        infos = collect_apks()
        if not infos:
            print("\n没有找到 .apk 文件。")
            print("请把【原版.apk】和【改版.apk】放进这个文件夹，然后再双击本程序。")
            pause()
            return 1
        if len(infos) == 2:
            srcs = [x for x in infos if is_source_like(x)]
            if len(srcs) == 1:
                orig_inf = srcs[0]
                mod_inf = [x for x in infos if x is not orig_inf][0]
                print("\n自动识别: 有 v2/v3 签名块的是原版，另一个是改版。")
            else:
                orig_inf, mod_inf = pick_interactive(infos)
        else:
            orig_inf, mod_inf = pick_interactive(infos)
    else:
        print("参数太多: 最多 原版.apk 改版.apk [输出.apk]")
        return 1

    if not orig_inf or not mod_inf:
        print("已取消。")
        pause()
        return 2
    if os.path.abspath(orig_inf["path"]) == os.path.abspath(mod_inf["path"]):
        print("原版和改版不能是同一个文件。")
        return 1

    out_path = args.output or (files[2] if len(files) > 2 else None) or default_out(mod_inf["path"])
    out_path = os.path.abspath(out_path)
    if os.path.abspath(out_path) in (os.path.abspath(orig_inf["path"]), os.path.abspath(mod_inf["path"])):
        print("输出路径不能覆盖输入文件，请换一个输出名。")
        return 1
    if os.path.dirname(out_path) and not os.path.isdir(os.path.dirname(out_path)):
        os.makedirs(os.path.dirname(out_path), exist_ok=True)

    print("")
    print("  原版(签名来源): " + orig_inf["path"])
    print("     大小 %s | V1: %s | 签名块: %s" % (
        human_size(orig_inf["size"]),
        ("%d 个" % len(orig_inf["v1"])) if orig_inf["v1"] else "无",
        ",".join(orig_inf["pairs"]) or "无"))
    print("  改版(目标):     " + mod_inf["path"])
    print("     大小 %s | V1: %s | 签名块: %s" % (
        human_size(mod_inf["size"]),
        ("%d 个" % len(mod_inf["v1"])) if mod_inf["v1"] else "无",
        ",".join(mod_inf["pairs"]) or "无"))
    print("  输出:           " + out_path)
    print("")
    if not is_source_like(orig_inf):
        print("  [注意] 原版里没有 v2/v3 签名块，只能移植 V1。")
    if not args.yes:
        ans = input("确认执行? [回车=继续 / n=取消]: ").strip().lower()
        if ans in ("n", "no", "q"):
            print("已取消。")
            pause()
            return 2

    print("\n执行中 ...")
    try:
        rep = transplant(orig_inf["path"], mod_inf["path"], out_path)
    except Exception as exc:
        print("\n[失败] " + repr(exc))
        pause()
        return 1

    print("\n验证:")
    allok = True
    for label, ok in rep["checks"]:
        if ok is None:
            print("  [SKIP] " + label)
        else:
            print("  [%s] %s" % ("PASS" if ok else "FAIL", label))
            if not ok:
                allok = False
    print("\n  输出: " + out_path)
    print("  签名方案: " + (", ".join(rep["pairs"]) or "仅 V1"))
    if allok:
        print("\n完成。把上面的输出文件拿去装即可（需要核心破解开着）。")
        print("注: apksigner verify 会报 digest mismatch —— 这是没有原私钥时的必然，正常。")
    else:
        print("\n有检查未通过，请勿使用该文件。")
    pause()
    return 0 if allok else 1


if __name__ == "__main__":
    sys.exit(main())
