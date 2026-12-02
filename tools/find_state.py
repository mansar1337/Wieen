#!/usr/bin/env python3
"""Locate the global_State of the running client and dump its layout.

The agent identifies the state by a callback Roblox stores inside it
(the "userthread" callback, at a fixed RVA of the build).  When the client
moves, the *offset of that field inside global_State* moves too, and the
agent starts reporting "could not find the global state of Luau".

This tool does the same search from the outside, but instead of assuming
the field offset it prints every place the callback pointer appears and a
window of words around it, so the new layout can be read off directly.

Usage:
    find_state.py [--pid PID] [--anchor 0x23bc897] [--window 0x100]
"""
from __future__ import annotations

import argparse
import os
import re
import struct
import subprocess
import sys

ANCHOR_OFF = 0x23BC897  # userthread callback of build 2.748.0.1527


def read_maps(pid: int):
    out = []
    for line in open(f"/proc/{pid}/maps"):
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        lo, hi = (int(x, 16) for x in parts[0].split("-"))
        path = parts[5].strip() if len(parts) > 5 else ""
        out.append((lo, hi, parts[1], path))
    return out


def children(pid: int):
    out = []
    try:
        for t in os.listdir(f"/proc/{pid}/task"):
            try:
                out += open(f"/proc/{pid}/task/{t}/children").read().split()
            except Exception:
                pass
    except Exception:
        pass
    return out


def walk(pid: int, depth: int = 0):
    yield pid, depth
    for c in children(pid):
        yield from walk(c, depth + 1)


def has_client(pid: int) -> bool:
    try:
        maps = open(f"/proc/{pid}/maps").read()
    except Exception:
        return False
    return "memfd" in maps and any(
        "x" in line.split()[1] for line in maps.splitlines() if "memfd" in line)


def find_pid() -> int:
    """The process inside the sandbox that maps the client image."""
    try:
        pids = subprocess.run(["flatpak", "ps", "--columns=pid"],
                              capture_output=True, text=True).stdout.split()
    except Exception:
        pids = []
    seen = set()
    for p in pids:
        for pid, _ in walk(int(p)):
            if pid in seen:
                continue
            seen.add(pid)
            if has_client(pid):
                return pid
    raise SystemExit("the client is not running")


def image_base(pid: int) -> int:
    best = None
    for lo, hi, perm, path in read_maps(pid):
        if "x" not in perm or "memfd" not in path:
            continue
        if best is None or hi - lo > best[1] - best[0]:
            best = (lo, hi)
    if best is None:
        raise SystemExit("the client image is not mapped")
    return best[0]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--anchor", type=lambda s: int(s, 0), default=ANCHOR_OFF)
    ap.add_argument("--window", type=lambda s: int(s, 0), default=0x100)
    ap.add_argument("--hits", type=int, default=8)
    args = ap.parse_args()

    pid = args.pid or find_pid()
    base = image_base(pid)
    anchor = base + args.anchor
    print(f"pid {pid}, image {base:#x}, anchor {anchor:#x}")

    mem = open(f"/proc/{pid}/mem", "rb", 0)
    needle = struct.pack("<Q", anchor)
    hits = []
    for lo, hi, perm, path in read_maps(pid):
        if "r" not in perm or "x" in perm:
            continue
        size = hi - lo
        if size > 1 << 30:
            continue
        try:
            mem.seek(lo)
            data = mem.read(size)
        except Exception:
            continue
        i = data.find(needle)
        while i >= 0 and len(hits) < args.hits:
            hits.append((lo + i, perm, path))
            i = data.find(needle, i + 1)

    if not hits:
        raise SystemExit("the callback pointer is nowhere in memory")

    w = args.window
    for addr, perm, path in hits:
        print(f"\n== hit at {addr:#x} ({perm} {path or '[anon]'})")
        try:
            mem.seek(addr - w)
            blob = mem.read(2 * w + 8)
        except Exception as e:
            print(f"   cannot read the window: {e}")
            continue
        for off in range(0, len(blob) - 7, 8):
            v = struct.unpack_from("<Q", blob, off)[0]
            here = addr - w + off
            mark = ">>" if here == addr else "  "
            note = ""
            if base <= v < base + 0x10000000:
                note = "  <- text"
            elif 0x1000 < v < 0x800000000000:
                note = "  <- ptr"
            print(f"{mark} {here:#012x} {v:#018x}{note}")


if __name__ == "__main__":
    main()
