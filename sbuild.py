#!/usr/bin/env python3
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / "build"
OS_DIR = ROOT / "os"
PROGRAM_BUILD = BUILD / "programs"
SASM_CMD = [sys.executable, str(ROOT / "sasm.py")]

FLOPPY_SIZE = 1_474_560
SFS_SIZE = 65_536


def run(cmd: list[str]) -> None:
    print("[RUN]", " ".join(cmd))
    subprocess.run(cmd, cwd=ROOT, check=True)


def ensure_build_dirs() -> None:
    BUILD.mkdir(parents=True, exist_ok=True)
    PROGRAM_BUILD.mkdir(parents=True, exist_ok=True)


def cmd_asm() -> None:
    ensure_build_dirs()
    run([sys.executable, "-m", "py_compile", str(ROOT / "sasm.py"), str(ROOT / "sasm" / "sasm.py")])
    print("[OK] sasm is ready")


def assemble(input_file: Path, output_file: Path) -> None:
    output_file.parent.mkdir(parents=True, exist_ok=True)
    run(SASM_CMD + [str(input_file), "-o", str(output_file)])


def cmd_os() -> None:
    ensure_build_dirs()
    cmd_asm()

    assemble(OS_DIR / "boot" / "stage1.sasm", BUILD / "stage1.bin")
    assemble(OS_DIR / "boot" / "stage2.sasm", BUILD / "stage2.bin")
    assemble(OS_DIR / "kernel" / "kmain.sasm", BUILD / "kernel.bin")
    assemble(OS_DIR / "shell" / "svsh.sasm", BUILD / "shell.bin")

    assemble(OS_DIR / "programs" / "hello.sasm", PROGRAM_BUILD / "hello.bin")
    assemble(OS_DIR / "programs" / "counter.sasm", PROGRAM_BUILD / "counter.bin")
    assemble(OS_DIR / "programs" / "snake.sasm", PROGRAM_BUILD / "snake.bin")

    print("[OK] OS binaries built")


def build_sovietfs_image() -> bytes:
    files: list[tuple[str, bytes, int]] = []

    for path in sorted((OS_DIR / "data").glob("*")):
        if not path.is_file():
            continue
        files.append((path.name, path.read_bytes(), 0x1))

    for path in sorted(PROGRAM_BUILD.glob("*.bin")):
        if not path.is_file():
            continue
        files.append((path.name, path.read_bytes(), 0x2))

    count = len(files)
    table_size = count * 64
    data_offset = 512 + table_size
    cursor = data_offset

    image = bytearray(SFS_SIZE)

    # superblock
    image[0:4] = (0x53465321).to_bytes(4, "little")
    image[4:8] = count.to_bytes(4, "little")
    image[8:12] = SFS_SIZE.to_bytes(4, "little")

    for i, (name, blob, flags) in enumerate(files):
        entry_off = 512 + i * 64
        encoded = name.encode("utf-8")[:31]
        image[entry_off : entry_off + len(encoded)] = encoded
        image[entry_off + len(encoded)] = 0

        if cursor + len(blob) > SFS_SIZE:
            raise RuntimeError("SovietFS image overflow: too many files")

        image[entry_off + 32 : entry_off + 36] = cursor.to_bytes(4, "little")
        image[entry_off + 36 : entry_off + 40] = len(blob).to_bytes(4, "little")
        image[entry_off + 40 : entry_off + 44] = flags.to_bytes(4, "little")

        image[cursor : cursor + len(blob)] = blob
        cursor += len(blob)

    return bytes(image)


def cmd_fs() -> None:
    ensure_build_dirs()
    if not PROGRAM_BUILD.exists() or not any(PROGRAM_BUILD.glob("*.bin")):
        cmd_os()

    fs_blob = build_sovietfs_image()
    out = BUILD / "sovietfs.img"
    out.write_bytes(fs_blob)
    print(f"[OK] SovietFS image built: {out} ({len(fs_blob)} bytes)")


def cmd_image() -> None:
    ensure_build_dirs()

    needed = [BUILD / "stage1.bin", BUILD / "stage2.bin", BUILD / "kernel.bin", BUILD / "sovietfs.img"]
    if any(not p.exists() for p in needed):
        cmd_os()
        cmd_fs()

    stage1 = (BUILD / "stage1.bin").read_bytes()
    stage2 = (BUILD / "stage2.bin").read_bytes()
    kernel = (BUILD / "kernel.bin").read_bytes()
    fs_img = (BUILD / "sovietfs.img").read_bytes()

    if len(stage1) != 512:
        raise RuntimeError(f"stage1 must be exactly 512 bytes, got {len(stage1)}")
    if len(stage2) > 15 * 512:
        raise RuntimeError(f"stage2 too large: {len(stage2)} bytes (max {15*512})")
    if len(kernel) > 112 * 512:
        raise RuntimeError(f"kernel too large: {len(kernel)} bytes (max {112*512})")
    if len(fs_img) != 64 * 1024:
        raise RuntimeError(f"SovietFS image must be 65536 bytes, got {len(fs_img)}")

    image = bytearray(FLOPPY_SIZE)

    image[0x00000 : 0x00000 + len(stage1)] = stage1
    image[0x00200 : 0x00200 + len(stage2)] = stage2
    image[0x02000 : 0x02000 + len(kernel)] = kernel
    image[0x10000 : 0x10000 + len(fs_img)] = fs_img

    out = BUILD / "sovietos.img"
    out.write_bytes(image)
    print(f"[OK] Disk image built: {out} ({len(image)} bytes)")


def _run_qemu(extra: list[str]) -> None:
    img = BUILD / "sovietos.img"
    if not img.exists():
        cmd_image()

    cmd = [
        "qemu-system-i386",
        "-drive",
        f"file={img},format=raw,if=floppy",
        "-monitor",
        "stdio",
        "-display",
        "none",
        *extra,
    ]
    run(cmd)


def cmd_run() -> None:
    _run_qemu([])


def cmd_debug() -> None:
    _run_qemu(["-s", "-S"])


def cmd_clean() -> None:
    if BUILD.exists():
        shutil.rmtree(BUILD)
    BUILD.mkdir(parents=True, exist_ok=True)
    print("[OK] build artifacts removed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sbuild", description="SovietOS build tool")
    parser.add_argument(
        "command",
        choices=["all", "asm", "os", "fs", "image", "run", "debug", "clean"],
        help="build command",
    )
    args = parser.parse_args(argv)

    try:
        if args.command == "asm":
            cmd_asm()
        elif args.command == "os":
            cmd_os()
        elif args.command == "fs":
            cmd_fs()
        elif args.command == "image":
            cmd_image()
        elif args.command == "run":
            cmd_run()
        elif args.command == "debug":
            cmd_debug()
        elif args.command == "clean":
            cmd_clean()
        elif args.command == "all":
            cmd_asm()
            cmd_os()
            cmd_fs()
            cmd_image()
            cmd_run()
        else:
            raise RuntimeError(f"unknown command {args.command}")
    except subprocess.CalledProcessError as exc:
        print(f"[ERROR] command failed with code {exc.returncode}")
        return exc.returncode
    except FileNotFoundError as exc:
        print(f"[ERROR] executable not found: {exc}")
        return 127
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] {exc}")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
