#!/usr/bin/env python3
"""让 KSU 的 SELinux 隐藏钩子与 stock selinuxfs 的解析/时序语义一致。

Duck Detector 报的是 `SELinuxFS /access ignored-tail anomaly`：
stock 用 sscanf("%s %s %u") 解析 /access，只吃 scon/tcon/tclass 三个字段，
且遇到第一个 NUL 就停；KSU 的 matcher 却按原始 size 扫，于是 NUL 之后、
或类字段之后的隐藏 type token 也会命中 —— ":ksu:" 返回 EINVAL 而
":inv:" 返回判决，这个行为差异本身就是指纹。

三处改动：
  1. setprocattr / setxattr 两处 matcher：扫描窗口收敛到 strnlen(str, size)
  2. /access 的 transaction wrapper：先算「stock 视角的有效长度」
     （NUL 截断 + 只取前两个空白分隔字段），再交给 matcher
  3. 拒绝路径改为「先让 stock 跑完 write（同一个 fd 只能写一次，第二次必须
     -EBUSY），再把应答抹空后返回 -EINVAL」，与 stock 解析失败时的
     ar->size == 0 完全对齐

用法：python3 nova_selinux_fidelity_fix.py --src <KernelSU checkout>
锚点缺失/数量不对直接非 0 退出。
"""

from __future__ import annotations

import argparse
import pathlib
import sys

# ---------------------------------------------------------------- hunk 1 ----
M1_OLD = "\tif (!ksu_should_destroy_context(str, size))\n"
M1_NEW = "\tif (!ksu_should_destroy_context(str, strnlen(str, size)))\n"
M1_MARK = "ksu_should_destroy_context(str, strnlen(str, size))"
M1_EXPECT = 2

# ---------------------------------------------------------------- hunk 2 ----
M2_OLD = (
    "\tkbuf[len] = '\\0';\n"
    "\tif (ksu_should_destroy_context(kbuf, len)) {\n"
    '\t\tpr_info("selinux_hide: selinux_transaction_write: destroy: %s \\n", kbuf);\n'
    "\t\tbuf = (const char __user *)current->mm->start_stack;\n"
    "\t}\n"
    "\n"
    "\tssize_t ret = selinux_transaction_write_fn(file, buf, size, pos);\n"
)

M2_NEW = (
    "\tkbuf[len] = '\\0';\n"
    "\n"
    "\t/*\n"
    "\t * stock 视角的有效长度：sscanf 遇到第一个 NUL 就停，/access 只吃\n"
    "\t * scon/tcon/tclass 三个字段，类之后的内容全部丢弃。按原始 size 扫\n"
    "\t * 会让这些被忽略的字节也进 matcher，形成可观测的行为差异。\n"
    "\t */\n"
    "\tsize_t view = strnlen(kbuf, len);\n"
    "\tif (ino == SEL_ACCESS) {\n"
    "\t\tsize_t i, seps = 0;\n"
    "\t\tfor (i = 0; i < view; i++) {\n"
    "\t\t\tif (kbuf[i] == ' ' || kbuf[i] == '\\t' || kbuf[i] == '\\n') {\n"
    "\t\t\t\tif (++seps == 2) {\n"
    "\t\t\t\t\tview = i;\n"
    "\t\t\t\t\tbreak;\n"
    "\t\t\t\t}\n"
    "\t\t\t}\n"
    "\t\t}\n"
    "\t}\n"
    "\n"
    "\tif (ksu_should_destroy_context(kbuf, view)) {\n"
    "\t\t/*\n"
    "\t\t * 先委托真 write：stock 也是先 simple_transaction_get() 再解析，\n"
    "\t\t * 所以被拒请求同样会烧掉 fd（第二次写返回 -EBUSY）。之后把应答\n"
    "\t\t * 抹空 —— stock 解析失败时 ar->size 就是 0。\n"
    "\t\t */\n"
    "\t\tssize_t tx = selinux_transaction_write_fn(file, buf, size, pos);\n"
    "\n"
    '\t\tpr_info("selinux_hide: selinux_transaction_write: destroy: %s \\n", kbuf);\n'
    "\t\tif (tx < 0)\n"
    "\t\t\treturn tx;\n"
    "\n"
    "\t\tif (file->private_data) {\n"
    "\t\t\tstruct simple_transaction_argresp *ar = file->private_data;\n"
    "\t\t\tar->size = 0;\n"
    "\t\t}\n"
    "\t\treturn -EINVAL;\n"
    "\t}\n"
    "\n"
    "\tssize_t ret = selinux_transaction_write_fn(file, buf, size, pos);\n"
)

M2_MARK = "size_t view = strnlen(kbuf, len);"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()

    path = pathlib.Path(a.src) / "kernel" / "feature" / "selinux_hide.c"
    if not path.is_file():
        print(f"ERROR: missing {path}", file=sys.stderr)
        return 1

    crlf = "\r\n" in path.read_text(encoding="utf-8", newline="")
    text = path.read_text(encoding="utf-8")

    done = (M1_MARK in text) and (M2_MARK in text)
    if done:
        print(f"{path.name}: already patched")
        return 0

    if M1_MARK not in text:
        n = text.count(M1_OLD)
        if n != M1_EXPECT:
            print(f"ERROR: hunk1 anchor count {n}, expected {M1_EXPECT}", file=sys.stderr)
            return 1
        text = text.replace(M1_OLD, M1_NEW)

    if M2_MARK not in text:
        if M2_OLD not in text:
            print("ERROR: hunk2 anchor (transaction wrapper) not found", file=sys.stderr)
            return 1
        if text.count(M2_OLD) != 1:
            print("ERROR: hunk2 anchor not unique", file=sys.stderr)
            return 1
        text = text.replace(M2_OLD, M2_NEW, 1)

    # 结构自检：拒绝路径必须还保留 -EINVAL，且不能残留 start_stack 那个 hack
    if "current->mm->start_stack" in text and "ksu_should_destroy_context(kbuf, view)" in text:
        print("ERROR: start_stack hack survived the patch", file=sys.stderr)
        return 1

    if a.check:
        print(f"{path.name}: patch needed")
        return 0

    path.write_text(text, encoding="utf-8", newline="\r\n" if crlf else "\n")
    print(f"{path.name}: selinuxfs 解析/拒绝语义已对齐 stock")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
