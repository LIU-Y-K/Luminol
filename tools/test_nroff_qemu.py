#!/usr/bin/env python3
"""L2 QEMU verification for nroff.s5p (video NR/sharpening disable).

The plugin is boot-time-only: the UI switch records intent, and
on_config_ready() applies the 12-halfword S5 V2.90 RAM patch before the video
pipeline is live. This suite verifies:

  1. Boot with the switch OFF leaves all 12 stock halfwords untouched.
  2. Enabling + on_config_ready() applies the exact S5 Unlocker CINEMA_U16
     replacement values.
  3. Re-running apply is idempotent (`ALREADY`), not a second blind write.
  4. on_deinit() while recording refuses to rewrite live video code.
  5. on_deinit() after recording restores all 12 stock halfwords.
  6. Disabled boot restores a previously applied patch.
  7. An unknown halfword fails closed: no write, anchor error reported.
  8. A boot-replay set_val() (s_ready=0) does not write or flush the KV store.
  9. on_deinit(POWER_OFF) restores even with Live-View telemetry set.
 10. on_deinit(UNLOAD) in Live View skips the restore; after leaving Live
     View, the next unload restores stock.
 11. A wrong model string fails closed with MODEL_BAD and no writes.

All addresses are low-alias S5 V2.90 addresses from 03_program.bin.
"""
from __future__ import annotations

import argparse
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

TOOLS_DIR = Path(__file__).resolve().parent
DEVKIT_ROOT = TOOLS_DIR.parent
sys.path.insert(0, str(TOOLS_DIR))

import verify_qemu as vq  # noqa: E402

RET_TRAP = 0x0A002FF0
TRIGGER = 0x0A003000
PROG_BASE = 0x06280000
REC_FLAG_VA = 0x0B3939D8
DIAG_MAGIC = 0x3146524E

RC_APPLIED = 1
RC_RESTORED = 2
RC_ALREADY = 3
RC_DISABLED = 4
RC_MODEL_BAD = 10
RC_ANCHOR_BAD = 11
RC_DEINIT_RESTORED = 20
RC_DEINIT_SKIP_REC = 21
RC_DEINIT_SKIP_LIVE = 22

MODEL_VA = 0x0647F5DC
VA_GUI_SCREEN_ID = 0x08A9288C
VA_GUI_LV_ACTIVE = 0x08A928B4
VA_GUI_DISP_EN = 0x08AA0F96
VA_GUI_DISP_SUPP = 0x08AA0FF8
VA_UI_MODE_REC = 0x08AA1110
VA_UI_MODE_BUSY = 0x08AA1120
VA_LV_DISP_MODE = 0x08AA0CA7

SITES = [
    (0x06514FBC, [0xD006], [0xE006]),
    (0x0652DA84, [0x201D], [0x200B]),
    (0x067CD284, [0x201E], [0x200B]),
    (0x065256B4, [0x4879, 0xF24D, 0x433C], [0x2301, 0xE7F9, 0xBF00]),
    (0x067C936A, [0x488B, 0xF64D, 0x734E], [0x2001, 0xE0B5, 0xBF00]),
    (0x06524AA8, [0x4891, 0xF64E, 0x61F4], [0x2001, 0xE006, 0xBF00]),
]


def elf_syms(path: Path) -> dict[str, int]:
    out: dict[str, int] = {}
    with path.open("rb") as f:
        ef = ELFFile(f)
        st = ef.get_section_by_name(".symtab")
        if not st:
            return out
        for sym in st.iter_symbols():
            if sym.name:
                out[sym.name] = int(sym["st_value"])
    return out


def read_bytes(g: vq.GDB, va: int, count: int) -> bytes:
    return g.rmem(va, count * 2)


def assert_stock(g: vq.GDB, label: str) -> None:
    for idx, (va, stock, _patch) in enumerate(SITES):
        got = list(struct.unpack("<" + "H" * len(stock), read_bytes(g, va, len(stock))))
        assert got == stock, f"{label}: site {idx} @0x{va:08X} is {got}, expected stock {stock}"


def assert_patched(g: vq.GDB, label: str) -> None:
    for idx, (va, _stock, patch) in enumerate(SITES):
        got = list(struct.unpack("<" + "H" * len(patch), read_bytes(g, va, len(patch))))
        assert got == patch, f"{label}: site {idx} @0x{va:08X} is {got}, expected patch {patch}"


def read_diag(g: vq.GDB, va: int) -> dict:
    raw = g.rmem(va, 32)
    magic, enabled, applied, rc, bad, ready, deinit, restore = struct.unpack("<8I", raw)
    assert magic == DIAG_MAGIC, f"Bad nroff diag magic 0x{magic:08X} @0x{va:08X}"
    return {
        "enabled": enabled, "applied": applied, "rc": rc, "bad_site": bad,
        "ready": ready, "deinit": deinit, "restore": restore,
    }


def kv_entry_count(g: vq.GDB, va: int) -> int:
    raw = g.rmem(va, 40)
    return struct.unpack_from("<I", raw, 16)[0]


def kv_flush_count(g: vq.GDB, va: int) -> int:
    raw = g.rmem(va, 40)
    return struct.unpack_from("<I", raw, 28)[0]


def set_live_view(g: vq.GDB, on: bool) -> None:
    """Populate the stock GUI telemetry that s5_key_get_screen_state() reads."""
    if on:
        g.wmem(VA_GUI_SCREEN_ID, struct.pack("<H", 0x1001))
        g.wmem(VA_UI_MODE_REC, struct.pack("<I", 1))
        g.wmem(VA_UI_MODE_BUSY, struct.pack("<I", 0))
        g.wmem(VA_GUI_LV_ACTIVE, struct.pack("<I", 1))
        g.wmem(VA_GUI_DISP_EN, b"\x01")
        g.wmem(VA_GUI_DISP_SUPP, struct.pack("<I", 0))
        g.wmem(VA_LV_DISP_MODE, b"\x01")
    else:
        g.wmem(VA_UI_MODE_REC, struct.pack("<I", 0))


def main() -> None:
    ap = argparse.ArgumentParser(description="L2 QEMU verification for nroff.s5p")
    ap.add_argument("--firmware", type=Path, required=True)
    ap.add_argument("--mod-bin", type=Path, required=True)
    ap.add_argument("--mods-dir", type=Path, required=True)
    ap.add_argument("--mod-manifest", type=Path, required=True)
    ap.add_argument("--qemu", type=Path, default=None)
    args = ap.parse_args()

    manifest = json.loads(args.mod_manifest.read_text(encoding="utf-8"))
    core_syms = manifest["exported_symbols"]
    ledger_addr = int(core_syms["g_plugin_ledger"], 16)
    ui_state_addr = int(core_syms["g_ui_state"], 16)
    kv_state_addr = int(core_syms["g_kv_state"], 16)

    nroff_s5p = args.mods_dir / "nroff.s5p"
    nroff_elf = DEVKIT_ROOT / "build" / "plg_nroff.elf"
    assert nroff_s5p.is_file(), f"Missing {nroff_s5p}"
    assert nroff_elf.is_file(), f"Missing {nroff_elf}"
    plg = elf_syms(nroff_elf)
    for name in ("s_enabled", "s_ready", "g_nrof_diag", "nrof_set_enabled",
                 "nrof_on_config_ready", "nrof_on_deinit"):
        assert name in plg, f"Missing plugin symbol {name} in {nroff_elf}"

    qemu_bin = vq.resolve_qemu_bin(args.qemu)
    with tempfile.TemporaryDirectory(prefix="s5-nroff-qemu-") as td:
        tdp = Path(td)
        unpacked = tdp / "unpacked"
        subprocess.run([
            "node", str(DEVKIT_ROOT / "tools" / "pack_from_safe_updater.mjs"),
            "--unpack", "--in", str(args.firmware), "--out-dir", str(unpacked), "--indices", "3,5,7",
        ], check=True)

        loads = [
            (unpacked / "03_program.bin", PROG_BASE),
            (unpacked / "05_postboot1.bin", 0x07267000),
            (unpacked / "07_postboot3.bin", 0x07707000),
        ]
        sd = {
            "A:\\S5_DK.BIN": args.mod_bin.read_bytes(),
            "A:\\MODS\\LIST.TXT": b"nroff.s5p\n",
            "A:\\MODS\\nroff.s5p": nroff_s5p.read_bytes(),
        }

        with vq.QemuBox(qemu_bin, "3G", loads, tdp / "run") as qb:
            g = qb.gdb
            g.wmem(RET_TRAP, b"\x00\xbf\x00\xbf")
            g.bp(RET_TRAP)
            vq.enable_normal_mmu(g, trap=RET_TRAP)

            h, _counts, _canvas = vq.make_hle(sd, None)
            for a in list(h) + [0x064759CA, 0x06642F60, 0x0685942E]:
                g.bp(a)

            g.wmem(TRIGGER, struct.pack("<II", 3, 1))
            vq.run_thumb(g, 0x064759C6, RET_TRAP, {0x064759CA}, h, r0=TRIGGER)

            led = vq.read_ledger(g, ledger_addr)
            ui = vq.read_ui_state(g, ui_state_addr)
            assert led["loaded_count"] == 1 and led["failed_count"] == 0, f"Boot ledger: {led}"
            rec = led["records"][0]
            assert rec["name"] == "nroff.s5p" and rec["status"] == 0 and rec["init_rc"] == 0, rec
            assert ui["item_count"] >= 3, f"nroff registered too few UI items: {ui}"
            base = rec["load_base"]
            diag_va = base + plg["g_nrof_diag"]
            set_en_va = (base + plg["nrof_set_enabled"]) | 1
            ready_va = (base + plg["nrof_on_config_ready"]) | 1
            deinit_va = (base + plg["nrof_on_deinit"]) | 1

            d = read_diag(g, diag_va)
            assert d["ready"] == 1 and d["enabled"] == 0 and d["applied"] == 0, d
            assert d["rc"] == RC_DISABLED, d
            assert_stock(g, "boot default OFF")
            print("[PASS] 1. Boot default OFF: 12/12 stock halfwords, UI items registered")

            # 2. Set the persisted request, then run the boot-time apply hook.
            kv_before = kv_entry_count(g, kv_state_addr)
            vq.run_thumb(g, set_en_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=1, lr=RET_TRAP)
            kv_after = kv_entry_count(g, kv_state_addr)
            assert kv_after > kv_before, (
                f"nroff toggle did not persist to KV: {kv_before} -> {kv_after}"
            )
            vq.run_thumb(g, ready_va, RET_TRAP, {RET_TRAP}, h, r0=0, lr=RET_TRAP)
            d = read_diag(g, diag_va)
            assert d["enabled"] == 1 and d["applied"] == 1 and d["rc"] == RC_APPLIED, d
            assert_patched(g, "enabled")
            print("[PASS] 2. Enabled: exact 12-halfword NR/sharpening patch applied")

            # 3. Apply again: no second blind write, idempotent ALREADY.
            vq.run_thumb(g, ready_va, RET_TRAP, {RET_TRAP}, h, r0=0, lr=RET_TRAP)
            d = read_diag(g, diag_va)
            assert d["applied"] == 1 and d["rc"] == RC_ALREADY, d
            assert_patched(g, "idempotent")
            print("[PASS] 3. Second apply is idempotent (ALREADY), bytes unchanged")

            # 4. Recording guard: deinit must not rewrite live video code.
            g.wmem(REC_FLAG_VA, b"\x01")
            vq.run_thumb(g, deinit_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=0, lr=RET_TRAP)
            d = read_diag(g, diag_va)
            assert d["rc"] == RC_DEINIT_SKIP_REC and d["applied"] == 1, d
            assert_patched(g, "recording guard")
            print("[PASS] 4. Recording guard: deinit skipped restore, patch still present")

            # 5. Stop recording and deinit: stock restored.
            g.wmem(REC_FLAG_VA, b"\x00")
            vq.run_thumb(g, deinit_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=0, lr=RET_TRAP)
            d = read_diag(g, diag_va)
            assert d["rc"] == RC_DEINIT_RESTORED and d["applied"] == 0 and d["restore"] == 1, d
            assert_stock(g, "deinit restore")
            print("[PASS] 5. Deinit restore: 12/12 stock halfwords back")

            # 6. Disabled boot restores a patch left in RAM.
            vq.run_thumb(g, set_en_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=1, lr=RET_TRAP)
            vq.run_thumb(g, ready_va, RET_TRAP, {RET_TRAP}, h, r0=0, lr=RET_TRAP)
            assert_patched(g, "re-enable")
            vq.run_thumb(g, set_en_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=0, lr=RET_TRAP)
            vq.run_thumb(g, ready_va, RET_TRAP, {RET_TRAP}, h, r0=0, lr=RET_TRAP)
            d = read_diag(g, diag_va)
            assert d["enabled"] == 0 and d["applied"] == 0 and d["rc"] == RC_RESTORED, d
            assert_stock(g, "disabled boot restore")
            print("[PASS] 6. Disabled boot restores stock (RESTORED)")

            # 7. Unknown byte at one site: fail closed, no write anywhere.
            g.wmem(SITES[0][0], b"\x00\x00")
            vq.run_thumb(g, ready_va, RET_TRAP, {RET_TRAP}, h, r0=0, lr=RET_TRAP)
            d = read_diag(g, diag_va)
            assert d["rc"] == RC_ANCHOR_BAD and d["bad_site"] == 0 and d["applied"] == 0, d
            assert list(struct.unpack("<H", read_bytes(g, SITES[0][0], 1))) == [0x0000]
            for idx, (va, stock, _patch) in enumerate(SITES[1:], start=1):
                got = list(struct.unpack("<" + "H" * len(stock), read_bytes(g, va, len(stock))))
                assert got == stock, f"anchor failure wrote site {idx}: {got}"
            print("[PASS] 7. Anchor mismatch fails closed (no writes)")
            g.wmem(SITES[0][0], struct.pack("<H", SITES[0][1][0]))

            # 8. Boot-replay set_val (s_ready=0) must not touch the KV store.
            #    s5_ui_cfg_load() calls set_val() before on_config_ready().
            ready_flag_va = base + plg["s_ready"]
            g.wmem(ready_flag_va, struct.pack("<i", 0))
            flush0 = kv_flush_count(g, kv_state_addr)
            entries0 = kv_entry_count(g, kv_state_addr)
            vq.run_thumb(g, set_en_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=1, lr=RET_TRAP)
            assert kv_flush_count(g, kv_state_addr) == flush0, \
                "boot-replay set_val flushed the KV wire image to SD"
            assert kv_entry_count(g, kv_state_addr) == entries0, \
                "boot-replay set_val wrote a KV entry"
            g.wmem(ready_flag_va, struct.pack("<i", 1))
            vq.run_thumb(g, ready_va, RET_TRAP, {RET_TRAP}, h, r0=0, lr=RET_TRAP)
            d = read_diag(g, diag_va)
            assert d["applied"] == 1 and d["rc"] == RC_APPLIED, d
            assert_patched(g, "boot-replay apply")
            print("[PASS] 8. Boot-replay set_val makes no KV write/flush")

            # 9. POWER_OFF deinit restores even with Live-View telemetry set.
            set_live_view(g, True)
            g.wmem(REC_FLAG_VA, b"\x00")
            vq.run_thumb(g, deinit_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=1, lr=RET_TRAP)
            d = read_diag(g, diag_va)
            assert d["rc"] == RC_DEINIT_RESTORED and d["applied"] == 0, d
            assert_stock(g, "POWER_OFF restore")
            set_live_view(g, False)
            print("[PASS] 9. POWER_OFF restore (Live-View telemetry ignored)")

            # 10. Hot-unload in Live View skips; leaving Live View restores.
            vq.run_thumb(g, set_en_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=1, lr=RET_TRAP)
            vq.run_thumb(g, ready_va, RET_TRAP, {RET_TRAP}, h, r0=0, lr=RET_TRAP)
            assert_patched(g, "re-apply before Live-View unload")
            set_live_view(g, True)
            vq.run_thumb(g, deinit_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=0, lr=RET_TRAP)
            d = read_diag(g, diag_va)
            assert d["rc"] == RC_DEINIT_SKIP_LIVE and d["applied"] == 1, d
            assert_patched(g, "Live-View unload skip")
            set_live_view(g, False)
            vq.run_thumb(g, deinit_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=0, lr=RET_TRAP)
            d = read_diag(g, diag_va)
            assert d["rc"] == RC_DEINIT_RESTORED and d["applied"] == 0, d
            assert_stock(g, "restore after leaving Live View")

            # The Luminol panel is an overlay; the firmware Live View pipeline
            # keeps running behind it, so an open panel must also skip restore.
            vq.run_thumb(g, set_en_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=1, lr=RET_TRAP)
            vq.run_thumb(g, ready_va, RET_TRAP, {RET_TRAP}, h, r0=0, lr=RET_TRAP)
            assert_patched(g, "re-apply before panel-open unload")
            g.wmem(ui_state_addr + 4, b"\x01")  # g_ui_state.visible
            vq.run_thumb(g, deinit_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=0, lr=RET_TRAP)
            d = read_diag(g, diag_va)
            assert d["rc"] == RC_DEINIT_SKIP_LIVE and d["applied"] == 1, d
            assert_patched(g, "panel-open unload skip")
            g.wmem(ui_state_addr + 4, b"\x00")
            vq.run_thumb(g, deinit_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=0, lr=RET_TRAP)
            d = read_diag(g, diag_va)
            assert d["rc"] == RC_DEINIT_RESTORED and d["applied"] == 0, d
            assert_stock(g, "restore after closing panel")
            print("[PASS] 10. Live-View / panel unload skip, then restore")

            # 11. Wrong model string fails closed before any write.
            g.wmem(MODEL_VA, b"MC800\x00")
            vq.run_thumb(g, set_en_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=1, lr=RET_TRAP)
            vq.run_thumb(g, ready_va, RET_TRAP, {RET_TRAP}, h, r0=0, lr=RET_TRAP)
            d = read_diag(g, diag_va)
            assert d["rc"] == RC_MODEL_BAD and d["applied"] == 0, d
            assert_stock(g, "model mismatch")
            g.wmem(MODEL_VA, b"MC801\x00")
            vq.run_thumb(g, set_en_va, RET_TRAP, {RET_TRAP}, h, r0=0, r1=0, lr=RET_TRAP)
            vq.run_thumb(g, ready_va, RET_TRAP, {RET_TRAP}, h, r0=0, lr=RET_TRAP)
            print("[PASS] 11. Wrong model fails closed (no writes)")

    print("ALL 11 NROFF QEMU TESTS PASSED!")


if __name__ == "__main__":
    main()
