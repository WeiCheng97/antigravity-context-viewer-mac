#!/usr/bin/env python3
r"""Antigravity 桌面端上下文上限三档切换器：256K / 512K / 983K（支持 macOS Mach-O arm64 & Windows PE x86-64）。

改的是后端子进程 resources/bin/language_server（Windows 为 language_server.exe，macOS 为 Contents/Resources/bin/language_server），
不是 asar，不是 agy CLI。任意档位之间可直接互切，等长替换不动偏移；
切档前自动备份，macOS 上自动保留 entitlements 完成 codesign 重签名（含外层 .app 封条），幂等可重跑。

用法：
  python3 patch-language_server.py --check             # 只看当前档位，不改文件
  python3 patch-language_server.py                     # 切到 512K（默认档）
  python3 patch-language_server.py --mode 983k         # 切到 983K（动态透传）
  python3 patch-language_server.py --mode 512k --limit 786432
  python3 patch-language_server.py --mode 256k         # 完全还原官方 256K
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from datetime import datetime, timezone


def _default_binary():
    home = os.path.expanduser("~")
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
        cands = [os.path.join(local, "Programs", "antigravity", "resources", "bin", "language_server.exe")]
    elif sys.platform == "darwin":
        cands = [
            "/Applications/Antigravity.app/Contents/Resources/bin/language_server",
            os.path.join(home, "Applications", "Antigravity.app", "Contents", "Resources", "bin", "language_server"),
        ]
    else:
        cands = [
            "/opt/antigravity/resources/bin/language_server",
            "/usr/lib/antigravity/resources/bin/language_server",
            os.path.join(home, ".local", "share", "antigravity", "resources", "bin", "language_server"),
        ]
    for c in cands:
        if os.path.isfile(c):
            return c
    return cands[0]


DEFAULT = _default_binary()


def _state_dir():
    override = os.environ.get("AG_LS_STATE_DIR")
    if override:
        return override
    home = os.path.expanduser("~")
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    elif sys.platform == "darwin":
        base = os.path.join(home, "Library", "Application Support")
    else:
        base = os.environ.get("XDG_STATE_HOME") or os.path.join(home, ".local", "state")
    return os.path.join(base, "AntigravityContextMeter")


STATE_DIR = _state_dir()
BACKUP_ROOT = os.environ.get("AG_LS_BACKUP_DIR") or os.path.join(STATE_DIR, "backups", "language-server")
MODE_FILE = os.path.join(STATE_DIR, "context-mode.json")
GATE3B_FILE = os.path.join(STATE_DIR, "gate3b.json")

FLOOR_983K = 983040
FLOOR_512K_DEFAULT = 524288
IMM_MIN, IMM_MAX = 16384, 16 * 1024 * 1024
KNOWN_PRESETS = {256000, 512000, 524288, 900000, 983040, 1000000}

# ── x86-64 Gate 3A 字节模式 ──────────────────────────────────────────────────
CLAMP_ORIG_X64 = bytes.fromhex("81fa00e80300be00e803000f42f2")
CLAMP_LEN_X64 = 14
CLAMP_DYN_X64 = b"\x89\xd6" + b"\x90" * 12
DEF_ORIG_X64 = b"\xc7\x40\x0c" + (256000).to_bytes(4, "little")
DEF_LEN_X64 = 7

RE_CLAMP_ORIG_X64 = re.compile(re.escape(CLAMP_ORIG_X64))
RE_CLAMP_DYN_X64 = re.compile(re.escape(CLAMP_DYN_X64))
RE_CLAMP_CONST_X64 = re.compile(rb"\xbe(.{4})\x90{9}", re.DOTALL)
RE_DEF_ORIG_X64 = re.compile(re.escape(DEF_ORIG_X64))

# ── ARM64 Gate 3A 字节模式（对齐上游 meter-context-unlock.js） ──────────────
NOP_ARM64 = bytes([0x1F, 0x20, 0x03, 0xD5])
CLAMP_ORIG_ARM64 = bytes.fromhex("04009dd26400a0f27f00046b04009dd26400a0f26330849a")
CLAMP_LEN_ARM64 = 24
CLAMP_DYN_ARM64 = NOP_ARM64 * 6
DEF_ORIG_ARM64 = bytes.fromhex("03009dd26300a0f2030c00b9")
DEF_LEN_ARM64 = 12
STR_W3_X0_0C_ARM64 = 0xB9000C03

# ── Go 符号表（Gate 3A + Gate 3B） ───────────────────────────────────────────
PCLN_MAGIC = b"\xf1\xff\xff\xff\x00\x00"
FUNC_CHECKPOINT = "utils.GetCheckpointConfig"
FUNC_EXP_CHECKPOINT = "config.applyFeatureProviderCheckpointOverrideConfig"
FUNC_SELECT_EXP_KEY = "config.selectCheckpointExperimentKey"


def encode_movz64_arm64(reg: int, imm16: int) -> int:
    return (0xD2800000 | ((imm16 & 0xFFFF) << 5) | (reg & 0x1F)) & 0xFFFFFFFF


def encode_movk64_lsl16_arm64(reg: int, imm16: int) -> int:
    return (0xF2A00000 | ((imm16 & 0xFFFF) << 5) | (reg & 0x1F)) & 0xFFFFFFFF


def decode_mov32_arm64(w0: int, w1: int, expected_reg: int):
    mask = 0xFFE0001F
    exp_z = 0xD2800000 | (expected_reg & 0x1F)
    exp_k = 0xF2A00000 | (expected_reg & 0x1F)
    if (w0 & mask) != exp_z or (w1 & mask) != exp_k:
        return None
    lo = (w0 >> 5) & 0xFFFF
    hi = (w1 >> 5) & 0xFFFF
    return ((hi << 16) | lo) & 0xFFFFFFFF


def clamp_const_x64(imm: int) -> bytes:
    return b"\xbe" + int(imm).to_bytes(4, "little") + b"\x90" * (CLAMP_LEN_X64 - 5)


def def_const_x64(imm: int) -> bytes:
    return b"\xc7\x40\x0c" + int(imm).to_bytes(4, "little")


def clamp_const_arm64(imm: int) -> bytes:
    val = int(imm) & 0xFFFFFFFF
    w0 = encode_movz64_arm64(3, val & 0xFFFF)
    w1 = encode_movk64_lsl16_arm64(3, (val >> 16) & 0xFFFF)
    return struct.pack("<II", w0, w1) + NOP_ARM64 * 4


def def_const_arm64(imm: int) -> bytes:
    val = int(imm) & 0xFFFFFFFF
    w0 = encode_movz64_arm64(3, val & 0xFFFF)
    w1 = encode_movk64_lsl16_arm64(3, (val >> 16) & 0xFFFF)
    return struct.pack("<III", w0, w1, STR_W3_X0_0C_ARM64)


def find_text_section(data: bytearray):
    """返回 (textVA, textOff, arch)，支持 Mach-O 64 与 PE64"""
    if bytes(data[:4]) == b"\xcf\xfa\xed\xfe":
        cputype = struct.unpack_from("<I", data, 4)[0]
        arch = "arm64" if cputype == 0x0100000C else ("x86-64" if cputype == 0x01000007 else None)
        if not arch:
            return None
        ncmds = struct.unpack_from("<I", data, 16)[0]
        off = 32
        for _ in range(ncmds):
            if off + 8 > len(data):
                break
            cmd, size = struct.unpack_from("<II", data, off)
            if size < 8 or off + size > len(data):
                break
            if cmd == 0x19:  # LC_SEGMENT_64
                nsects = struct.unpack_from("<I", data, off + 64)[0]
                sect = off + 72
                for _ in range(nsects):
                    if sect + 80 > off + size:
                        break
                    if bytes(data[sect:sect + 16]).rstrip(b"\x00") == b"__text":
                        addr, _sz, offset = struct.unpack_from("<QQI", data, sect + 32)
                        return addr, offset, arch
                    sect += 80
            off += size
        return None

    if bytes(data[:2]) == b"MZ":
        pe_off = int.from_bytes(data[0x3C:0x40], "little")
        if pe_off + 24 > len(data) or bytes(data[pe_off:pe_off + 4]) != b"PE\x00\x00":
            return None
        machine = int.from_bytes(data[pe_off + 4:pe_off + 6], "little")
        arch = {0x8664: "x86-64", 0xAA64: "arm64"}.get(machine)
        if not arch:
            return None
        nsec = int.from_bytes(data[pe_off + 6:pe_off + 8], "little")
        opt_size = int.from_bytes(data[pe_off + 20:pe_off + 22], "little")
        opt = pe_off + 24
        image_base = int.from_bytes(data[opt + 24:opt + 32], "little")
        sect = opt + opt_size
        for _ in range(nsec):
            name = bytes(data[sect:sect + 8]).rstrip(b"\x00")
            if name == b".text":
                vaddr = int.from_bytes(data[sect + 12:sect + 16], "little")
                rawptr = int.from_bytes(data[sect + 20:sect + 24], "little")
                return image_base + vaddr, rawptr, arch
            sect += 40
    return None


def find_pclntab(data: bytearray):
    pos = 0
    limit = len(data) - 64
    while pos < limit:
        idx = data.find(PCLN_MAGIC, pos)
        if idx < 0 or idx >= limit:
            return None
        pos = idx + 1
        min_lc, ptr_size = data[idx + 6], data[idx + 7]
        if min_lc not in (1, 2, 4) or ptr_size != 8:
            continue
        nfunc = int.from_bytes(data[idx + 8:idx + 16], "little")
        if not (1000 < nfunc < 5_000_000):
            continue
        fn_off = int.from_bytes(data[idx + 32:idx + 40], "little")
        if idx + fn_off + 16 > len(data):
            continue
        head = data[idx + fn_off:idx + fn_off + 16]
        if all((0x20 <= b < 0x7F) or b == 0 for b in head):
            return idx, nfunc
    return None


def find_symbols(data: bytearray, targets: set):
    found = find_pclntab(data)
    if found is None:
        return None
    base, nfunc = found
    fnstart = base + int.from_bytes(data[base + 32:base + 40], "little")
    pcln = base + int.from_bytes(data[base + 64:base + 72], "little")
    funcs = {}
    for i in range(nfunc):
        off = pcln + i * 8
        if off + 16 > len(data):
            break
        entryoff = int.from_bytes(data[off:off + 4], "little")
        funcoff = int.from_bytes(data[off + 4:off + 8], "little")
        next_entry = int.from_bytes(data[off + 8:off + 12], "little")
        rec = pcln + funcoff
        if rec + 8 > len(data):
            continue
        nameoff = int.from_bytes(data[rec + 4:rec + 8], "little", signed=True)
        s = fnstart + nameoff
        e = data.find(b"\x00", s)
        if e < 0 or e - s > 500:
            continue
        full = bytes(data[s:e]).decode("ascii", "replace")
        short = full.rsplit("/", 1)[-1]
        if short in targets and short not in funcs:
            funcs[short] = (entryoff, max(0, next_entry - entryoff), full)
    return funcs


def narrow(hits: list, anchor_off, window: int = 8192):
    near = [h for h in hits if abs(h[2] - anchor_off) <= window]
    return near[0] if len(near) == 1 else None


def detect_sites_x64(data: bytearray, candidate_extra_imms: list):
    clamp_hits = [("ORIG", None, m.start()) for m in RE_CLAMP_ORIG_X64.finditer(data)]
    clamp_hits += [("DYN", None, m.start()) for m in RE_CLAMP_DYN_X64.finditer(data)]
    for m in RE_CLAMP_CONST_X64.finditer(data):
        imm = int.from_bytes(m.group(1), "little")
        if IMM_MIN <= imm <= IMM_MAX:
            clamp_hits.append(("CONST", imm, m.start()))

    clamp_imms = [h[1] for h in clamp_hits if h[0] == "CONST" and h[1]]
    cand_imms = set(KNOWN_PRESETS) | set(clamp_imms) | set(candidate_extra_imms)
    default_hits = [("ORIG", 256000, m.start()) for m in RE_DEF_ORIG_X64.finditer(data)]
    for imm in sorted(cand_imms - {256000}):
        pat = re.compile(re.escape(def_const_x64(imm)))
        for m in pat.finditer(data):
            default_hits.append(("CONST", imm, m.start()))

    clamp_hit = clamp_hits[0] if len(clamp_hits) == 1 else None
    default_hit = default_hits[0] if len(default_hits) == 1 else None

    def narrow_def_x64(hits, anchor):
        exact = [h for h in hits if h[2] >= 6 and bytes(data[h[2] - 6:h[2]]) == b"\x83\x7a\x14\x00\x7f\x07"]
        if len(exact) == 1:
            return exact[0]
        guarded = [h for h in hits if h[2] >= 2 and 0x70 <= data[h[2] - 2] <= 0x7F and data[h[2] - 1] == 0x07]
        if len(guarded) == 1:
            return guarded[0]
        return narrow(hits, anchor) if anchor is not None else None

    if len(default_hits) > 1:
        default_hit = narrow_def_x64(default_hits, clamp_hit[2] if clamp_hit else None)
    if len(clamp_hits) > 1 and default_hit:
        clamp_hit = narrow(clamp_hits, default_hit[2])
    if len(default_hits) > 1 and not default_hit and clamp_hit:
        default_hit = narrow_def_x64(default_hits, clamp_hit[2])
    return clamp_hit, default_hit, clamp_hits, default_hits


def detect_sites_arm64(data: bytearray, text_off: int, funcs: dict, candidate_extra_imms: list):
    cp_sym = funcs.get(FUNC_CHECKPOINT) if funcs else None
    if cp_sym:
        fn_off = text_off + cp_sym[0]
        fn_size = cp_sym[1] or 0x600
        scan_start = fn_off
        scan_end = min(len(data), fn_off + fn_size)
    else:
        scan_start = 0
        scan_end = len(data)
    body = memoryview(data)[scan_start:scan_end]

    clamp_hits = []
    for i in range(0, max(0, len(body) - 24 + 1), 4):
        sl = bytes(body[i:i + 24])
        if sl == CLAMP_ORIG_ARM64:
            clamp_hits.append(("ORIG", None, scan_start + i))
        elif sl == CLAMP_DYN_ARM64:
            clamp_hits.append(("DYN", None, scan_start + i))
        elif sl[8:24] == NOP_ARM64 * 4:
            w0, w1 = struct.unpack_from("<II", sl, 0)
            imm = decode_mov32_arm64(w0, w1, 3)
            if imm is not None and IMM_MIN <= imm <= IMM_MAX:
                clamp_hits.append(("CONST", imm, scan_start + i))

    cand_imms = set(KNOWN_PRESETS) | set(candidate_extra_imms)
    for h in clamp_hits:
        if h[0] == "CONST" and h[1]:
            cand_imms.add(h[1])

    default_hits = []
    for i in range(0, max(0, len(body) - 12 + 1), 4):
        w2 = struct.unpack_from("<I", body, i + 8)[0]
        if w2 == STR_W3_X0_0C_ARM64:
            w0, w1 = struct.unpack_from("<II", body, i)
            imm = decode_mov32_arm64(w0, w1, 3)
            if imm is not None and imm in cand_imms:
                default_hits.append(("ORIG" if imm == 256000 else "CONST", imm, scan_start + i))

    clamp_hit = clamp_hits[0] if len(clamp_hits) == 1 else None
    default_hit = default_hits[0] if len(default_hits) == 1 else None

    if len(default_hits) > 1:
        guarded = [
            d for d in default_hits
            if d[2] >= scan_start + 8
            and struct.unpack_from("<II", data, d[2] - 8) == (0x7100007F, 0x5400008C)
        ]
        if len(guarded) == 1:
            default_hit = guarded[0]
        elif clamp_hit:
            default_hit = narrow(default_hits, clamp_hit[2])
    if len(clamp_hits) > 1 and default_hit:
        clamp_hit = narrow(clamp_hits, default_hit[2])
    return clamp_hit, default_hit, clamp_hits, default_hits


def check_gate3b(data: bytearray, text_va: int, text_off: int, arch: str, funcs: dict) -> dict:
    exp = funcs.get(FUNC_EXP_CHECKPOINT)
    sel = funcs.get(FUNC_SELECT_EXP_KEY)
    if not exp or not sel:
        return {"status": "unknown", "reason": "缺符号（applyFeatureProvider/selectCheckpointExperimentKey）"}
    fn_off = text_off + exp[0]
    fn_size = exp[1] or 0x200
    fn_va = text_va + exp[0]
    sel_va = text_va + sel[0]
    body = data[fn_off:fn_off + fn_size]
    n = len(body)

    if arch == "arm64":
        hits = []
        for rel in range(0, max(0, n - 8 + 1), 4):
            ins = struct.unpack_from("<I", body, rel)[0]
            if (ins & 0xFC000000) != 0x94000000:
                continue
            imm26 = ins & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            if fn_va + rel + imm26 * 4 != sel_va:
                continue
            win_end = min(n - 4, rel + 128)
            for j in range(rel + 4, win_end + 1, 4):
                w = struct.unpack_from("<I", body, j)[0]
                is_tbz_tbnz = (w & 0x7E000000) == 0x36000000
                is_cbz_cbnz = (w & 0x7E000000) == 0x34000000
                if is_tbz_tbnz or is_cbz_cbnz:
                    hits.append({
                        "status": "unpatched",
                        "off": fn_off + j,
                        "len": 4,
                        "arch": "arm64",
                        "orig": bytes(body[j:j + 4]),
                    })
                    break
                if w == 0xD503201F:
                    hits.append({
                        "status": "patched",
                        "off": fn_off + j,
                        "len": 4,
                        "arch": "arm64",
                    })
                    break
        if len(hits) == 1:
            return hits[0]
        if len(hits) > 1:
            return {"status": "unknown", "reason": f"检测到 {len(hits)} 个 ARM64 Gate 3B 候选站点"}
        return {"status": "unknown", "reason": "未找到 ARM64 bl->selectCheckpointExperimentKey 分支特征"}

    for rel in range(0, max(0, n - 12)):
        if body[rel] != 0xE8:
            continue
        disp = int.from_bytes(body[rel + 1:rel + 5], "little", signed=True)
        if fn_va + rel + 5 + disp != sel_va:
            continue
        win = body[rel + 5:min(n, rel + 5 + 100)]
        t = win.find(b"\x84\xc0")
        if t < 0:
            continue
        j = rel + 5 + t + 2
        b1, b2 = body[j], body[j + 1]
        if b1 == 0x75:
            return {"status": "unpatched", "off": fn_off + j, "len": 2, "arch": "x86-64", "orig": bytes(body[j:j + 2])}
        if b1 == 0x0F and b2 == 0x85:
            return {"status": "unpatched", "off": fn_off + j, "len": 6, "arch": "x86-64", "orig": bytes(body[j:j + 6])}
        if b1 == 0x90 and b2 == 0x90:
            run = 2 if body[j + 2] != 0x90 else 6
            return {"status": "patched", "off": fn_off + j, "len": run, "arch": "x86-64"}
        return {"status": "unknown", "reason": "jcc 形状不识别"}
    return {"status": "unknown", "reason": "体内未找到 call->selectCheckpointExperimentKey 形状"}


def fmt_state(state: str, imm) -> str:
    if state == "ORIG":
        return "ORIG(256K)" if imm in (256000, None) else f"ORIG({imm})"
    if state == "CONST":
        return f"CONST({imm:,})"
    return "DYN(透传)"


def infer_mode(clamp_hit, default_hit) -> str:
    if clamp_hit is None:
        return "未知"
    state = clamp_hit[0]
    if state == "CONST":
        return "512k" if clamp_hit[1] == FLOOR_512K_DEFAULT else f"512k(自定义 {clamp_hit[1]:,})"
    if state == "DYN":
        return "983k"
    return "256k" if (default_hit and default_hit[0] == "ORIG") else "256k(default 未定位)"


def fmt_gate3b(g: dict) -> str:
    if g["status"] == "unpatched":
        if g.get("arch") == "arm64":
            return "UNPATCHED(arm64 条件分支，实验覆盖可踩回 256K)"
        return f"UNPATCHED(jne {'rel8' if g['len'] == 2 else 'rel32'}，实验覆盖可踩回 256K)"
    if g["status"] == "patched":
        return f"PATCHED(nop×{1 if g.get('arch') == 'arm64' else g['len']}，实验覆盖已阻断)"
    return f"未定位（{g.get('reason', '?')}）"


def extract_entitlements_xml(target_path: str):
    try:
        res = subprocess.run(["codesign", "-d", "--entitlements", "-", "--xml", target_path],
                             capture_output=True, text=True)
        combined = (res.stdout or "") + (res.stderr or "")
        idx = combined.find("<?xml")
        if idx < 0:
            idx = combined.find("<plist")
        if idx >= 0:
            return combined[idx:]
    except Exception:
        pass
    return None


def resolve_enclosing_mac_app(target_path: str):
    norm = os.path.abspath(target_path).replace("\\", "/")
    m = re.match(r"^(.*?\.app)/Contents(?:/|$)", norm, re.IGNORECASE)
    return m.group(1) if m else None


def codesign_with_entitlements(path_to_sign: str, ent_xml, runtime_flag: bool = True):
    ent_file = None
    try:
        cmd = ["codesign", "--force", "--sign", "-"]
        if runtime_flag:
            cmd.extend(["--options", "runtime"])
        if ent_xml:
            fd, ent_file = tempfile.mkstemp(prefix="ag-ls-ent-", suffix=".plist")
            with os.fdopen(fd, "w", encoding="utf-8") as ef:
                ef.write(ent_xml)
            cmd.extend(["--entitlements", ent_file])
        cmd.append(path_to_sign)
        subprocess.run(cmd, check=True, capture_output=True)
        subprocess.run(["codesign", "--verify", "--deep", "--strict", "--verbose=1", path_to_sign],
                       check=True, capture_output=True)
    finally:
        if ent_file and os.path.exists(ent_file):
            try:
                os.unlink(ent_file)
            except OSError:
                pass


def load_gate3b_orig() -> bytes:
    try:
        with open(GATE3B_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        return bytes.fromhex(cfg.get("orig", ""))
    except (OSError, ValueError):
        return b""


def save_gate3b_orig(orig: bytes, sha8: str):
    os.makedirs(STATE_DIR, exist_ok=True)
    payload = {"orig": orig.hex(), "len": len(orig), "sha8": sha8,
               "updatedAt": datetime.now(timezone.utc).isoformat()}
    with open(GATE3B_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    print(f"[i] Gate3B 原始字节 -> {GATE3B_FILE}")


def drop_gate3b_file():
    try:
        os.remove(GATE3B_FILE)
    except OSError:
        pass


def state_writable(p: str) -> bool:
    if os.environ.get("AG_LS_STATE_DIR"):
        return True
    return os.path.abspath(p) == os.path.abspath(DEFAULT)


def write_mode_file(mode: str, floor: int):
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        effective_mode = "dynamic" if mode == "983k" else ("fixed" if mode == "512k" else "default")
        payload = {
            "mode": mode,
            "effectiveMode": effective_mode,
            "limitTokens": floor if mode == "512k" else None,
            "floor": floor,
            "updatedAt": datetime.now(timezone.utc).isoformat(),
        }
        if mode == "512k":
            payload["limit"] = floor
        with open(MODE_FILE, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        print(f"[i] 模式文件 -> {MODE_FILE}")
    except OSError as e:
        print(f"[!] 模式文件写入失败: {e}")


def is_valid_gate3b_orig(orig: bytes, arch: str) -> bool:
    if arch == "arm64":
        if len(orig) != 4:
            return False
        w = struct.unpack_from("<I", orig, 0)[0]
        return (w & 0x7E000000) in (0x36000000, 0x34000000)
    return len(orig) in (2, 6) and (orig[0] == 0x75 or orig[:2] == b"\x0f\x85")


def main() -> int:
    ap = argparse.ArgumentParser(description="language_server 上下文上限三档切换器 (macOS arm64 & Windows x64)")
    ap.add_argument("--binary", default=DEFAULT)
    ap.add_argument("--mode", choices=["256k", "512k", "983k"], default="512k")
    ap.add_argument("--limit", type=int, default=None,
                    help=f"512k 档目标上限（{IMM_MIN:,}~{IMM_MAX:,}），默认 {FLOOR_512K_DEFAULT:,}")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--no-backup", action="store_true")
    a = ap.parse_args()

    if a.limit is not None and not (IMM_MIN <= a.limit <= IMM_MAX):
        sys.exit(f"[x] --limit 超出合理范围（{IMM_MIN:,}~{IMM_MAX:,}）")
    if a.mode != "512k" and a.limit is not None:
        print("[!] --limit 只对 512k 档生效，本次忽略")

    limit = a.limit if (a.mode == "512k" and a.limit is not None) else FLOOR_512K_DEFAULT

    p = a.binary
    if not os.path.isfile(p):
        sys.exit(f"[x] 找不到: {p}（可先跑 --check 看探测到的默认路径，或用 --binary 显式指定）")

    data = bytearray(open(p, "rb").read())
    sha_before = hashlib.sha256(data).hexdigest()
    ts = find_text_section(data)
    arch = ts[2] if ts else "x86-64"
    funcs = find_symbols(data, {FUNC_CHECKPOINT, FUNC_EXP_CHECKPOINT, FUNC_SELECT_EXP_KEY}) if ts else None

    print(f"[i] {p}")
    print(f"[i] arch={arch}  size={len(data):,}  sha256={sha_before[:16]}")

    if arch == "arm64":
        clamp_hit, default_hit, clamp_hits, default_hits = detect_sites_arm64(
            data, ts[1] if ts else 0, funcs or {}, [FLOOR_512K_DEFAULT, limit]
        )
        clamp_len, def_len = CLAMP_LEN_ARM64, DEF_LEN_ARM64
    else:
        clamp_hit, default_hit, clamp_hits, default_hits = detect_sites_x64(data, [FLOOR_512K_DEFAULT, limit])
        clamp_len, def_len = CLAMP_LEN_X64, DEF_LEN_X64

    if clamp_hit:
        print(f"[*] clamp   off=0x{clamp_hit[2]:x}  {fmt_state(clamp_hit[0], clamp_hit[1])}")
    elif len(clamp_hits) > 1:
        print(f"[!] clamp   多处候选（{len(clamp_hits)} 个），锚点无法收窄")
    else:
        print("[!] clamp   未找到任何已知模式")
    if default_hit:
        print(f"[*] default off=0x{default_hit[2]:x}  {fmt_state(default_hit[0], default_hit[1])}")
    elif len(default_hits) > 1:
        print(f"[!] default 多处候选（{len(default_hits)} 个），锚点无法收窄")
    else:
        print("[!] default 未定位（可能已被别的方式覆盖或 imm 不在已知集合）")

    print(f"[i] 当前档位: {infer_mode(clamp_hit, default_hit)}")

    if ts is None:
        g3b = {"status": "unknown", "reason": "未能识别可执行文件节区（仅支持 Mach-O 64 与 PE64）"}
    elif funcs is None:
        g3b = {"status": "unknown", "reason": "未检测到 gopclntab 符号表"}
    elif FUNC_EXP_CHECKPOINT not in funcs or FUNC_SELECT_EXP_KEY not in funcs:
        g3b = {"status": "unknown", "reason": "符号表缺 Gate 3B 目标函数"}
    else:
        g3b = check_gate3b(data, ts[0], ts[1], arch, funcs)
    if g3b["status"] in ("patched", "unpatched"):
        print(f"[*] gate3b  off=0x{g3b['off']:x}  {fmt_gate3b(g3b)}")
    else:
        print(f"[!] gate3b  {fmt_gate3b(g3b)}")

    if a.check:
        return 0

    if arch == "arm64":
        if a.mode == "256k":
            clamp_target, default_target, floor = CLAMP_ORIG_ARM64, DEF_ORIG_ARM64, 0
        elif a.mode == "983k":
            clamp_target, default_target, floor = CLAMP_DYN_ARM64, DEF_ORIG_ARM64, FLOOR_983K
        else:
            clamp_target, default_target, floor = clamp_const_arm64(limit), def_const_arm64(limit), limit
    else:
        if a.mode == "256k":
            clamp_target, default_target, floor = CLAMP_ORIG_X64, DEF_ORIG_X64, 0
        elif a.mode == "983k":
            clamp_target, default_target, floor = CLAMP_DYN_X64, DEF_ORIG_X64, FLOOR_983K
        else:
            clamp_target, default_target, floor = clamp_const_x64(limit), def_const_x64(limit), limit

    clamp_done = clamp_hit is not None and (
        (a.mode != "512k" and clamp_hit[0] == ("DYN" if a.mode == "983k" else "ORIG"))
        or (a.mode == "512k" and clamp_hit[0] == "CONST" and clamp_hit[1] == limit)
    )
    default_done = default_hit is not None and (
        (a.mode != "512k" and default_hit[0] == "ORIG")
        or (a.mode == "512k" and default_hit[0] == "CONST" and default_hit[1] == limit)
    )
    want_3b = a.mode in ("512k", "983k")
    if want_3b:
        gate3b_done = g3b["status"] in ("patched", "unknown")
    else:
        gate3b_done = g3b["status"] in ("unpatched", "unknown")

    if clamp_done and (default_done or default_hit is None) and gate3b_done:
        print("[=] 已是目标档位，无需变更")
        return 0

    if clamp_hit is None:
        sys.exit("[x] clamp 站点定位失败：版本可能变了，或请从备份还原原版后重试")

    changed = False
    if not clamp_done:
        data[clamp_hit[2]:clamp_hit[2] + clamp_len] = clamp_target
        print(f"[*] clamp   off=0x{clamp_hit[2]:x}  -> {a.mode} 档目标字节")
        changed = True
    if default_hit is not None and not default_done:
        data[default_hit[2]:default_hit[2] + def_len] = default_target
        print(f"[*] default off=0x{default_hit[2]:x}  -> {a.mode} 档目标字节")
        changed = True
    elif default_hit is None:
        print("[!] default 站点未定位，跳过（仅 clamp 生效）")

    gate3b_orig_bytes = b""
    gate3b_write = False
    if want_3b and g3b["status"] == "unpatched":
        gate3b_orig_bytes = g3b["orig"]
        nop_patch = NOP_ARM64 if arch == "arm64" else (b"\x90" * g3b["len"])
        data[g3b["off"]:g3b["off"] + g3b["len"]] = nop_patch
        print(f"[*] gate3b  off=0x{g3b['off']:x}  -> NOP（实验覆盖阻断）")
        changed = True
        gate3b_write = True
    elif not want_3b and g3b["status"] == "patched":
        gate3b_orig_bytes = load_gate3b_orig()
        if not gate3b_orig_bytes:
            print("[!] gate3b 已 NOP 但缺 sidecar 原始字节，无法自动还原；如需完全还原官方请用 _ls_backup_* 备份覆盖")
        elif not is_valid_gate3b_orig(gate3b_orig_bytes, arch):
            print(f"[!] gate3b sidecar 原始字节形状不合法（{gate3b_orig_bytes.hex()}），跳过还原")
        else:
            data[g3b["off"]:g3b["off"] + len(gate3b_orig_bytes)] = gate3b_orig_bytes
            print(f"[*] gate3b  off=0x{g3b['off']:x}  -> 还原 {gate3b_orig_bytes.hex()}")
            changed = True
            gate3b_write = True

    if not changed:
        print("[=] 无需变更")
        return 0

    is_macho = bytes(data[:4]) == b"\xcf\xfa\xed\xfe"
    if not is_macho:
        try:
            with open(p, "r+b"):
                pass
        except PermissionError:
            sys.exit("[x] language_server 被占用（客户端在运行）。请完全退出 Antigravity 后重试。")
        except OSError as e:
            sys.exit(f"[x] 文件无法写入: {e}")

    if not a.no_backup:
        bk = os.path.join(BACKUP_ROOT, f"_ls_backup_{datetime.now():%Y%m%d_%H%M}_{sha_before[:8]}")
        os.makedirs(bk, exist_ok=True)
        orig_name = "language_server.orig.exe" if p.lower().endswith(".exe") else "language_server.orig"
        shutil.copy2(p, os.path.join(bk, orig_name))
        with open(os.path.join(bk, "sha256.txt"), "w", encoding="utf-8") as f:
            f.write(f"{sha_before}  {orig_name}\n")
        print(f"[i] 备份 -> {bk}")

    if is_macho and sys.platform == "darwin":
        ls_ent = extract_entitlements_xml(p)
        enclosing_app = resolve_enclosing_mac_app(p)
        app_ent = extract_entitlements_xml(enclosing_app) if enclosing_app else None
        tmp_dst = f"{p}.tmp.{os.getpid()}"
        try:
            with open(tmp_dst, "wb") as fh:
                fh.write(data)
            os.chmod(tmp_dst, 0o755)
            codesign_with_entitlements(tmp_dst, ls_ent, runtime_flag=True)
            os.replace(tmp_dst, p)
            if enclosing_app and os.path.isfile(os.path.join(enclosing_app, "Contents", "Info.plist")):
                codesign_with_entitlements(enclosing_app, app_ent, runtime_flag=False)
                print(f"[*] 已完成 language_server 与外层应用包重签名 ({enclosing_app})")
            else:
                print("[*] 已完成 language_server 本地 ad-hoc 重签名（保留 entitlements）")
        finally:
            if os.path.exists(tmp_dst):
                try:
                    os.unlink(tmp_dst)
                except OSError:
                    pass
        sha_after = hashlib.sha256(open(p, "rb").read()).hexdigest()
    else:
        with open(p, "wb") as fh:
            fh.write(data)
        sha_after = hashlib.sha256(data).hexdigest()

    print(f"[*] 写入完成  sha256 {sha_before[:12]} -> {sha_after[:12]}")

    if state_writable(p):
        if gate3b_write:
            if want_3b and gate3b_orig_bytes:
                save_gate3b_orig(gate3b_orig_bytes, sha_before[:8])
            elif not want_3b:
                drop_gate3b_file()
        write_mode_file(a.mode, floor)
    print("[!] 需要完全退出并重开 Antigravity 才生效")
    return 0


if __name__ == "__main__":
    sys.exit(main())
