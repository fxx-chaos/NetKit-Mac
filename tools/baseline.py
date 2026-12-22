"""Validate locally reviewed LuLu policies. No network, no changes to LuLu."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import plistlib
import re
import runpy
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIREWALL = runpy.run_path(str(ROOT / "bundle/firewall.py"))
STATE = Path.home() / "Library/Application Support/org.netkitmac.monitor"
FIELDS = ("uuid", "key", "type", "action", "scope", "path", "endpointAddr",
          "endpointPort", "isEndpointAddrRegex", "csInfo", "endpointHost",
          "expiration", "isDisabled", "pid")


def select(rows):
    wanted = FIREWALL["CHATGPT_IDS"] | FIREWALL["CLAUDE_IDS"] | {FIREWALL["CUA_ID"]}
    result = defaultdict(list)
    directory = re.compile(r"^(?:/Volumes/[^/]+)?/Applications/(?:ChatGPT|Claude)\.app/\*$")
    helper = str(Path.home() / ".codex/skydive/Skydive.app/*")
    for row in rows:
        if row.get("type") != 3:
            continue
        path = row.get("path") or ""
        signed = (row.get("csInfo") or {}).get("signatureIdentifier") in wanted
        if signed or directory.fullmatch(path) or path == helper:
            result[row["key"]].append({k: row[k] for k in FIELDS if row.get(k) is not None})
    return dict(result)


def review():
    folder = FIREWALL["folder"]
    def plist(name):
        return plistlib.loads((folder / name).read_bytes())
    prefs = plist("preferences.plist")
    rows = list(FIREWALL["ordered"](plist("rules.plist")))
    selected = select(rows)
    FIREWALL["validate_baseline"](selected)
    FIREWALL["audit"](prefs, rows, selected)
    return selected


def store(data, directory=STATE):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    meta = directory.lstat()
    if directory.is_symlink() or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        raise ValueError("本地基准目录必须自有且仅本人可读写。")
    target = directory / "required.json"
    with tempfile.NamedTemporaryFile("w", dir=directory, encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(f.fileno())
        os.link(f.name, target)  # create new baseline only, no clobber or symlink traversal


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save-reviewed", action="store_true",
                        help="将已人工审核且通过验证的规则设为本机首次基准。已有基准不会被覆盖。")
    args = parser.parse_args()
    data = review()
    print("已核对 LuLu 规则组", len(data), "共", sum(map(len, data.values())), "条")
    if args.save_reviewed:
        if not sys.stdin.isatty() or input("已在 LuLu 审核规则范围和顺序？输入 SAVE 保存本机基准。 ").strip() != "SAVE":
            raise SystemExit("已取消。")
        if review() != data:
            raise SystemExit("规则已变化，请重新审核。")
        store(data)
        print("已保存到本机应用支持目录。请勿将基准加入 Git。")
    else:
        print("只读检查通过，未写入任何文件。")


if __name__ == "__main__":
    try:
        main()
    except FileExistsError:
        raise SystemExit("已有本机基准，请先手动核对并备份。")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, plistlib.InvalidFileException):
        raise SystemExit("无法核验 LuLu 规则。请检查访问权限、规则内容及软件版本。")
