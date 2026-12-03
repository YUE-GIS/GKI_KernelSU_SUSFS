#!/usr/bin/env python3
"""在 CONFIG_KSU_SUSFS 分支里补上 /access 的 transaction 写钩子（seqno=1）。

背景：
  SukiSU-Nova / SukiSU-Ultra 的 builtin 分支只在非 SUSFS 时才调用
  ksu_init_hook_transaction_ops_write()；而 SUSFS 会替换 selinuxfs 的
  write_op[] 表（保留 transaction_ops->write），恰好就绕过了 KSU 的
  /access 处理器。结果 App 探 /access 时拿到真实 epoch（5），而 fake
  status 页报 0/0，两者矛盾，DirtySepolicy / 春秋 会直接报出来。

  这个 harness 只做一件事：把 builtin-new 里已有的 wrapper
  ksu_init_hook_transaction_ops_write() 也在 SUSFS 分支里调一次。
  它内部会把 ar->data 的第五个字段改回 1（stock 单次加载的值）。

用法：
  python3 nova_susfs_seqno_fix.py --src <KernelSU checkout>
锚点缺失直接非 0 退出，CI 不会静默跳过。
"""

from __future__ import annotations

import argparse
import pathlib
import sys

ANCHOR = "\n#else\n\tksu_init_hook_sel_handle_status_ops_open();\n"

REPLACEMENT = (
    "\n"
    "\t/*\n"
    "\t * SUSFS 只换了 write_op[]，transaction_ops->write 仍是 stock，\n"
    "\t * 所以这个 wrapper 能在 SUSFS 处理器之前看到请求，并把 /access\n"
    "\t * 应答里的 seqno 改回 1（否则是真实 epoch，和 fake status 的 0/0 矛盾）。\n"
    "\t */\n"
    "\tksu_init_hook_transaction_ops_write();\n"
    "#else\n"
    "\tksu_init_hook_sel_handle_status_ops_open();\n"
)

MARK = "ksu_init_hook_transaction_ops_write();\n#else"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="KernelSU/SukiSU checkout root")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()

    path = pathlib.Path(a.src) / "kernel" / "feature" / "selinux_hide.c"
    if not path.is_file():
        print(f"ERROR: missing {path}", file=sys.stderr)
        return 1

    # 通用换行：Windows 上 core.autocrlf 会把工作区变 CRLF，CI 上是 LF
    text = path.read_text(encoding="utf-8")

    if MARK in text:
        print(f"{path.name}: already patched")
        return 0

    if ANCHOR not in text:
        print("ERROR: page_ok/#else anchor not found (source moved?)", file=sys.stderr)
        return 1

    if text.count(ANCHOR) != 1:
        print(f"ERROR: anchor matched {text.count(ANCHOR)} times, refusing", file=sys.stderr)
        return 1

    # wrapper 本体必须已经存在，否则这行会编译失败
    if "static void ksu_init_hook_transaction_ops_write(" not in text:
        print("ERROR: transaction wrapper missing, wrong branch?", file=sys.stderr)
        return 1

    if a.check:
        print(f"{path.name}: patch needed")
        return 0

    crlf = "\r\n" in path.read_text(encoding="utf-8", newline="")
    path.write_text(text.replace(ANCHOR, REPLACEMENT, 1), encoding="utf-8",
                    newline="\r\n" if crlf else "\n")
    print(f"{path.name}: SUSFS branch now installs the /access seqno hook")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
