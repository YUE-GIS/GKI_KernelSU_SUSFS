#!/usr/bin/env python3
"""Silence the two timing fingerprints that live in KernelSU's hot paths.

1) SELinux: ksu_selinux_transaction_write() / ksu_hide_setprocattr_inline() /
   ksu_hide_setxattr_inline() each call pr_info() for every *rejected*
   request. A scanner that times "hidden context vs never-existed context"
   -- both rejected, so both should cost the same -- measures the printk
   instead: 13k ring-buffer writes per run, median +7.0us on the hidden side
   (Duck reports A>B 13426/13500). Demote them to pr_debug so they cost
   nothing unless dynamic debug is enabled.

2) Native root: the susfs4ksu kernel patch calls ksu_handle_faccessat() and
   ksu_handle_stat() on every lookup, and the handler compares the caller's
   path against "/system/bin/su" via strncpy_from_user(). Sandboxed apps
   never hit that path (the masquerade only materialises inside the root
   profile), so for them the copy is pure overhead on a syscall a scanner
   ranks against fchownat, which carries no hook. Skip the copy when the
   caller runs under seccomp -- i.e. every real app -- and keep the legacy
   behaviour for non-sandboxed callers.

Both edits are behaviour-preserving for the paths that matter; anchors that
do not match exit non-zero so CI fails loudly instead of shipping a kernel
that still leaks.
"""

from __future__ import annotations

import argparse
import pathlib
import sys

# (relative path, marker that proves the file is already patched, [(anchor, replacement)])
SELINUX = pathlib.Path("kernel/feature/selinux_hide.c")
SUCOMPAT = pathlib.Path("kernel/feature/sucompat.c")

PRINTK_SITES = [
    (
        '\tpr_info("selinux_hide: setprocattr: destroy: %.*s\\n", size, str);\n',
        '\tpr_debug("selinux_hide: setprocattr: destroy: %.*s\\n", size, str);\n',
    ),
    (
        '\tpr_info("selinux_hide: inode_setxattr: destroy: %.*s\\n", size, str);\n',
        '\tpr_debug("selinux_hide: inode_setxattr: destroy: %.*s\\n", size, str);\n',
    ),
    (
        '\t\tpr_info("selinux_hide: selinux_transaction_write: destroy: %s \\n", kbuf);\n',
        '\t\tpr_debug("selinux_hide: selinux_transaction_write: destroy: %s \\n", kbuf);\n',
    ),
]

SUCOMPAT_ANCHOR = (
    "\tif (likely(!ksu_su_compat_active()))\n"
    "\t\treturn;\n"
    "\n"
    "\tif (!ksu_legacy_is_su_user(*filename_user))\n"
    "\t\treturn;\n"
)

SUCOMPAT_REPLACEMENT = (
    "\tif (likely(!ksu_su_compat_active()))\n"
    "\t\treturn;\n"
    "\n"
    "\t/*\n"
    "\t * Sandboxed callers never observe the masquerade: /system/bin/su only\n"
    "\t * materialises inside the root profile, so for them this lookup is a\n"
    "\t * strncpy_from_user() that always fails to match. That copy is what a\n"
    "\t * faccessat/fchownat rank probe reads as a KernelSU timing anomaly,\n"
    "\t * because fchownat carries no hook at all. Skip it for seccomp\n"
    "\t * callers (every real app); non-sandboxed callers keep the old path.\n"
    "\t */\n"
    "\tif (likely(ksu_is_seccomp_enabled()))\n"
    "\t\treturn;\n"
    "\n"
    "\tif (!ksu_legacy_is_su_user(*filename_user))\n"
    "\t\treturn;\n"
)

SELINUX_MARK = '\tpr_debug("selinux_hide: setprocattr: destroy: %.*s\\n", size, str);\n'
SUCOMPAT_MARK = "if (likely(ksu_is_seccomp_enabled()))\n\t\treturn;\n"


def read(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


def write(path: pathlib.Path, text: str) -> None:
    crlf = "\r\n" in path.read_text(encoding="utf-8", newline="")
    path.write_text(text, encoding="utf-8", newline="\r\n" if crlf else "\n")


def patch_file(path: pathlib.Path, edits, mark: str) -> str:
    if not path.is_file():
        raise SystemExit(f"ERROR: missing {path}")

    text = read(path)
    if mark in text:
        return "already patched"

    changed = 0
    for anchor, replacement in edits:
        count = text.count(anchor)
        if count != 1:
            raise SystemExit(
                f"ERROR: {path.name}: anchor matched {count} times, refusing\n"
                f"       anchor: {anchor!r}"
            )
        text = text.replace(anchor, replacement, 1)
        changed += 1

    write(path, text)
    return f"{changed} site(s) patched"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="KernelSU/SukiSU checkout root")
    ap.add_argument("--check", action="store_true", help="report only, do not write")
    a = ap.parse_args()

    root = pathlib.Path(a.src)
    jobs = [
        (root / SELINUX, PRINTK_SITES, SELINUX_MARK),
        (root / SUCOMPAT, [(SUCOMPAT_ANCHOR, SUCOMPAT_REPLACEMENT)], SUCOMPAT_MARK),
    ]

    if a.check:
        for path, _, mark in jobs:
            if not path.is_file():
                print(f"ERROR: missing {path}", file=sys.stderr)
                return 1
            state = "already patched" if mark in read(path) else "patch needed"
            print(f"{path.name}: {state}")
        return 0

    for path, edits, mark in jobs:
        print(f"{path.name}: {patch_file(path, edits, mark)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
