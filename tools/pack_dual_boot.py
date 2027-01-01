#!/usr/bin/env python3
"""Pack, verify and unpack the sheng pre-UEFI dual-boot Android boot image.

Two released baselines are supported:

legacy (UniXNU-sheng 367aba2)
    stock boot is v4 with an empty ramdisk and the official payload is a
    BootShim image that already carries the UNXNFAT1 volume.

huanmeng (zus12873/unixnu-huanmeng)
    stock boot carries the HyperOS ramdisk and the official payload is only
    BootShim + Silicium FD; the UNXNFAT1 volume sits in the ramdisk slot, so
    it has to be embedded in the kernel region instead and the selector has
    to point /chosen linux,initrd-* at it.

Layout of the produced boot_a image:

    Android boot header (stock page, kernel_size/ramdisk_size updated)
    kernel section = gzip( stock kernel + selector + FD [+ packed volume] )
                     + appended DTB (copied from the official image)
    ramdisk section = stock ramdisk, copied verbatim

The selector branches from the stock Linux Image's second instruction and
either restores the original branch (HyperOS) or jumps to the embedded
official UEFI payload.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_STOCK = ROOT / "device" / ".cache" / "firmware" / "sheng" / "porting-inputs" / "boot.img"
DEFAULT_OFFICIAL = Path("/Users/apple/Developer/UniXNU/boot-12gb.img")
DEFAULT_SELECTOR = ROOT / "firmware" / "selector" / "build" / "selector.bin"
DEFAULT_OUTPUT = ROOT / "out" / "boot-dualboot.img"
DEFAULT_REPORT = ROOT / "out" / "report.json"

PAGE = 4096
V0_HEADER_SIZE = 2048
V4_HEADER_SIZE = 1584
META_MAGIC = b"PIANO-UEFI-SEL1\0"
SEL_TAG = b"PIANO-SW-SEL-V1\0"
SELECTOR_ARGS = b"bootmonitor.bootmode=recovery\0bootmonitor.bootmode=poweroff_cg\0"
SELECTOR_STACK = 8192
SELECTOR_LIMIT = 81920
BRANCH_RANGE = 1 << 27
ABL_KERNEL_BASE = 0xA8010000
KERNEL_RESERVED_END = 0xA8000000 + (256 << 20)
STOCK_PARTITION = 192 << 20  # 192 MiB boot_a/boot_b on sheng (OS4)
LEGACY_PARTITION = 96 << 20  # OS3 layout, kept for the legacy baseline
DTB_MAGIC = b"\xd0\x0d\xfe\xed"
UNXNFAT_MAGIC = b"UNXNFAT1"


class PackError(RuntimeError):
    pass


def align(n: int, a: int = PAGE) -> int:
    return (n + a - 1) // a * a


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def u64(data: bytes, off: int) -> int:
    return struct.unpack_from("<Q", data, off)[0]


def avb_orig_size(data: bytes) -> int:
    if len(data) < 64:
        return len(data)
    footer = data[-64:]
    if footer[:4] != b"AVBf":
        return len(data)
    _, _, orig, vb_off, vb_size = struct.unpack_from(">IIQQQ", footer, 4)
    if not (0 < orig <= vb_off and vb_off + vb_size <= len(data) - 64):
        raise PackError("Malformed AVB footer on stock boot image")
    return orig


def read_boot(data: bytes, what: str = "image") -> dict:
    """Parse an AOSP boot image with header version 0, 3 or 4."""
    if len(data) < PAGE or data[:8] != b"ANDROID!":
        raise PackError(f"{what}: not a valid ANDROID! boot image")
    version = u32(data, 40)
    if version == 0:
        kernel_size = u32(data, 8)
        ramdisk_size = u32(data, 16)
        page = u32(data, 36)
        if page not in (2048, 4096):
            page = PAGE
        header_size = V0_HEADER_SIZE
        sig_size = 0
    elif version in (3, 4):
        kernel_size = u32(data, 8)
        ramdisk_size = u32(data, 12)
        header_size = u32(data, 20)
        page = PAGE
        if version == 4 and header_size != V4_HEADER_SIZE:
            raise PackError(f"{what}: v4 header must be {V4_HEADER_SIZE} B, got {header_size}")
        if version == 3 and header_size != 1580:
            raise PackError(f"{what}: v3 header must be 1580 B, got {header_size}")
        sig_size = u32(data, header_size - 4)
    else:
        raise PackError(f"{what}: unsupported boot header version {version}")
    if page > len(data):
        raise PackError(f"{what}: page size {page} larger than image")
    kernel_off = page
    ramdisk_off = kernel_off + align(kernel_size, page)
    sig_off = ramdisk_off + align(ramdisk_size, page)
    end = sig_off + align(sig_size, page)
    if end > len(data):
        raise PackError(f"{what}: boot image truncated: need {end} B, have {len(data)} B")
    return {
        "version": version,
        "page": page,
        "header": bytearray(data[:page]),
        "header_size": header_size,
        "kernel": data[kernel_off : kernel_off + kernel_size],
        "ramdisk": data[ramdisk_off : ramdisk_off + ramdisk_size],
        "kernel_size": kernel_size,
        "ramdisk_size": ramdisk_size,
        "sig_size": sig_size,
        "end": end,
    }


def gunzip_with_trailer(section: bytes, what: str) -> tuple[bytes, bytes]:
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = dec.decompress(section)
        out += dec.flush()
    except zlib.error as exc:
        raise PackError(f"{what}: gzip decompression failed: {exc}") from exc
    if not dec.eof:
        raise PackError(f"{what}: gzip stream did not terminate")
    return out, dec.unused_data


def validate_dtb(dtb: bytes, what: str = "DTB") -> None:
    if len(dtb) < 40 or dtb[:4] != DTB_MAGIC:
        raise PackError(f"{what}: missing FDT magic")
    total = struct.unpack_from(">I", dtb, 4)[0]
    if total != len(dtb):
        raise PackError(f"{what}: FDT total size {total} != appended length {len(dtb)}")
    if b"cont_splash_region" not in dtb:
        raise PackError(f"{what}: lacks cont_splash_region; cannot provide selector framebuffer")


def validate_payload(payload: bytes, what: str = "official UEFI payload") -> None:
    if len(payload) < 64:
        raise PackError(f"{what}: too small ({len(payload)} B)")
    if payload[56:60] != b"ARM\x64":
        raise PackError(f"{what}: missing BootShim ARM64 header magic")
    _, code1 = struct.unpack_from("<II", payload, 0)
    if (code1 >> 26) != 0b000101:
        raise PackError(f"{what}: BootShim header instruction 1 is not an AArch64 B branch")
    image_size = struct.unpack_from("<Q", payload, 16)[0]
    if image_size != len(payload):
        raise PackError(f"{what}: BootShim image_size {image_size} != payload length {len(payload)}")
    if b"_FVH" not in payload:
        raise PackError(f"{what}: SILICIUM_UEFI firmware volume not found")


def validate_stock_kernel(kernel: bytes) -> tuple[int, int]:
    if len(kernel) < 64 or kernel[:2] != b"MZ" or kernel[56:60] != b"ARM\x64":
        raise PackError("stock kernel is not a raw ARM64 Linux Image (missing MZ / ARMd)")
    _, code1 = struct.unpack_from("<II", kernel, 0)
    image_size = struct.unpack_from("<Q", kernel, 16)[0]
    if (code1 >> 26) != 0b000101:
        raise PackError(f"stock kernel second instruction {code1:#x} is not an AArch64 B branch")
    if image_size < len(kernel):
        raise PackError("stock kernel image_size smaller than the image itself")
    if META_MAGIC in kernel:
        raise PackError("stock kernel already contains PIANO-UEFI-SEL1 metadata")
    return code1, image_size


def validate_selector(selector: bytes) -> int:
    if not (SELECTOR_STACK < len(selector) <= SELECTOR_LIMIT) or (len(selector) % 4) != 0:
        raise PackError(f"invalid selector binary size: {len(selector)}")
    m = selector.find(META_MAGIC)
    if m < 0 or selector.find(META_MAGIC, m + 1) >= 0:
        raise PackError("selector must contain exactly one PIANO-UEFI-SEL1 metadata block")
    if m % 16:
        raise PackError("selector metadata block is not 16-byte aligned")
    if selector[m + 80 : m + 96] != SEL_TAG:
        raise PackError("selector version tag mismatch (expected PIANO-SW-SEL-V1)")
    if any(selector[m + 16 : m + 80]):
        raise PackError("selector metadata fields must be zero before packing")
    args_off = m + 96
    args_end = args_off + len(SELECTOR_ARGS)
    if selector[args_off:args_end] != SELECTOR_ARGS:
        raise PackError("selector bootmode args mismatch")
    stack_off = align(args_end, 16)
    if stack_off + SELECTOR_STACK > len(selector):
        raise PackError("selector stack exceeds binary bounds")
    if any(selector[stack_off : stack_off + SELECTOR_STACK]):
        raise PackError("selector stack area is not zero-filled")
    return m


def extract_official(official_boot: bytes) -> tuple[bytes, bytes, dict]:
    orig_size = avb_orig_size(official_boot)
    boot = read_boot(official_boot[:orig_size], "official boot image")
    payload, dtb = gunzip_with_trailer(boot["kernel"], "official boot kernel")
    validate_payload(payload)
    validate_dtb(dtb, "official appended DTB")
    packed = boot["ramdisk"]
    if packed and packed[:8] != UNXNFAT_MAGIC:
        raise PackError(
            f"official ramdisk is not an UNXNFAT1 volume: {packed[:8]!r}"
        )
    if not packed and UNXNFAT_MAGIC not in payload:
        raise PackError("official image carries no UNXNFAT1 volume at all")
    return payload, dtb, {
        "official_boot_version": boot["version"],
        "official_container_bytes": len(official_boot),
        "official_kernel_section_bytes": len(boot["kernel"]),
        "official_payload_bytes": len(payload),
        "official_payload_sha256": sha256_bytes(payload),
        "official_dtb_bytes": len(dtb),
        "official_dtb_sha256": sha256_bytes(dtb),
        "official_ramdisk_bytes": len(packed),
        "official_ramdisk_is_unxnfat1": bool(packed),
        "official_payload_carries_unxnfat1": UNXNFAT_MAGIC in payload,
    }


def build_kernel_blob(
    stock_kernel: bytes, selector: bytes, payload: bytes, packed: bytes
) -> tuple[bytes, dict]:
    code1, image_size = validate_stock_kernel(stock_kernel)
    m = validate_selector(selector)
    sel_off = align(image_size)
    payload_off = align(sel_off + len(selector), 0x10000)
    payload_end = payload_off + len(payload)
    packed_off = align(payload_end, 0x10000) if packed else 0
    end = packed_off + len(packed) if packed else payload_end
    total = align(end)
    if sel_off - 4 >= BRANCH_RANGE:
        raise PackError(f"selector offset {sel_off:#x} exceeds +/-128 MiB B branch range")
    if ABL_KERNEL_BASE + total > KERNEL_RESERVED_END:
        raise PackError(
            f"combined kernel {total:#x} B exceeds ABL 256 MiB window "
            f"(end {ABL_KERNEL_BASE + total:#x})"
        )

    out = bytearray(total)
    out[: len(stock_kernel)] = stock_kernel
    out[sel_off : sel_off + len(selector)] = selector
    out[payload_off:payload_end] = payload
    if packed:
        out[packed_off : packed_off + len(packed)] = packed
    struct.pack_into(
        "<QIIQQQQQQ",
        out,
        sel_off + m + 16,
        sel_off,
        code1,
        image_size & 0xFFFFFFFF,
        image_size,
        payload_off,
        len(payload),
        len(stock_kernel),
        packed_off,
        len(packed),
    )
    struct.pack_into("<I", out, 4, 0x14000000 | ((sel_off - 4) // 4))
    struct.pack_into("<Q", out, 16, total)

    check = bytearray(out[: len(stock_kernel)])
    struct.pack_into("<I", check, 4, code1)
    struct.pack_into("<Q", check, 16, image_size)
    if bytes(check) != stock_kernel:
        raise PackError("internal error: stock kernel round-trip recovery failed")

    return bytes(out), {
        "selector_meta_offset": m,
        "selector_offset": sel_off,
        "selector_bytes": len(selector),
        "uefi_offset": payload_off,
        "uefi_bytes": len(payload),
        "packed_volume_offset": packed_off,
        "packed_volume_bytes": len(packed),
        "orig_kernel_bytes": len(stock_kernel),
        "orig_image_size": image_size,
        "orig_code1": code1,
        "wrapped_kernel_bytes": total,
    }


def pack_image(
    stock_boot: bytes, selector: bytes, payload: bytes, dtb: bytes, packed: bytes,
    partition: int,
) -> tuple[bytes, dict]:
    validate_payload(payload)
    validate_dtb(dtb)
    orig_size = avb_orig_size(stock_boot)
    stock = read_boot(stock_boot[:orig_size], "stock boot image")
    if not stock["ramdisk"]:
        raise PackError(
            "stock boot image has an empty ramdisk; the huanmeng layout needs the "
            "HyperOS ramdisk from the device dump"
        )

    if stock["kernel"][:2] == b"\x1f\x8b":
        stock_kernel, stock_trailer = gunzip_with_trailer(stock["kernel"], "stock boot kernel")
        stock_compressed = True
    else:
        stock_kernel, stock_trailer = stock["kernel"], b""
        stock_compressed = False
    blob, info = build_kernel_blob(stock_kernel, selector, payload, packed)
    kernel_section = gzip.compress(blob, compresslevel=9, mtime=0) + dtb
    unpacked, trailer = gunzip_with_trailer(kernel_section, "packed kernel")
    if unpacked != blob or trailer != dtb:
        raise PackError("internal error: gzip + appended DTB round-trip failed")

    header = bytearray(stock["header"])
    struct.pack_into("<I", header, 8, len(kernel_section))
    if stock["version"] == 0:
        struct.pack_into("<I", header, 16, len(stock["ramdisk"]))
    else:
        struct.pack_into("<I", header, 12, len(stock["ramdisk"]))
        struct.pack_into("<I", header, stock["header_size"] - 4, 0)
    image = bytes(header) + kernel_section
    if len(image) % stock["page"]:
        image += b"\0" * (stock["page"] - (len(image) % stock["page"]))
    image += stock["ramdisk"]
    if len(image) % stock["page"]:
        image += b"\0" * (stock["page"] - (len(image) % stock["page"]))
    if len(image) > partition:
        raise PackError(
            f"combined boot image {len(image)} B ({len(image) / 1048576:.2f} MiB) "
            f"exceeds partition {partition} B ({partition / 1048576:.0f} MiB)"
        )
    info.update(
        {
            "stock_boot_version": stock["version"],
            "stock_kernel_compressed": stock_compressed,
            "stock_kernel_raw_bytes": len(stock_kernel),
            "stock_kernel_trailer_bytes": len(stock_trailer),
            "gzip_kernel_bytes": len(kernel_section) - len(dtb),
            "dtb_bytes": len(dtb),
            "kernel_section_bytes": len(kernel_section),
            "ramdisk_section_bytes": len(stock["ramdisk"]),
            "ramdisk_sha256": sha256_bytes(stock["ramdisk"]),
            "boot_image_bytes": len(image),
            "boot_image_sha256": sha256_bytes(image),
            "dtb_sha256": sha256_bytes(dtb),
            "selector_sha256": sha256_bytes(selector),
            "payload_sha256": sha256_bytes(payload),
            "packed_volume_sha256": sha256_bytes(packed) if packed else "",
        }
    )
    return image, info


def verify_image(image: bytes, partition: int = STOCK_PARTITION) -> dict:
    if len(image) > partition:
        raise PackError(f"boot image {len(image)} B exceeds {partition / 1048576:.0f} MiB partition")
    boot = read_boot(image, "combined image")
    if boot["sig_size"] != 0:
        raise PackError("combined image has unexpected boot signature")
    if boot["end"] != len(image):
        raise PackError(f"combined image length {len(image)} != parsed end {boot['end']}")
    if not boot["ramdisk"]:
        raise PackError("combined image has an empty ramdisk section")

    blob, dtb = gunzip_with_trailer(boot["kernel"], "combined kernel")
    validate_dtb(dtb, "combined appended DTB")
    if len(blob) < 64 or blob[:2] != b"MZ" or blob[56:60] != b"ARM\x64":
        raise PackError("combined kernel missing MZ/ARMd header")
    branch_insn = struct.unpack_from("<I", blob, 4)[0]
    image_size = struct.unpack_from("<Q", blob, 16)[0]
    if (branch_insn >> 26) != 0b000101:
        raise PackError(f"combined kernel instruction 1 is not B: {branch_insn:#x}")
    if image_size != len(blob):
        raise PackError(
            f"combined kernel image_size {image_size:#x} != wrapper size {len(blob):#x}"
        )
    sel_off = 4 + ((branch_insn & 0x3FFFFFF) - (0x4000000 if branch_insn & 0x2000000 else 0)) * 4
    if not (64 <= sel_off < len(blob)):
        raise PackError(f"selector branch target {sel_off:#x} out of range")

    m = blob.find(META_MAGIC, sel_off, min(len(blob), sel_off + SELECTOR_LIMIT))
    if m < 0 or m % 16:
        raise PackError("selector metadata PIANO-UEFI-SEL1 missing or unaligned")
    if blob[m + 80 : m + 96] != SEL_TAG:
        raise PackError("selector tag PIANO-SW-SEL-V1 mismatch")
    (
        sel_field,
        orig_code1,
        image_size_lo,
        orig_image_size,
        payload_off,
        payload_size,
        orig_kernel_size,
        packed_off,
        packed_size,
    ) = struct.unpack_from("<QIIQQQQQQ", blob, m + 16)
    if sel_field != sel_off:
        raise PackError(f"selector_offset {sel_field:#x} != branch target {sel_off:#x}")
    if (orig_code1 >> 26) != 0b000101:
        raise PackError("stored original kernel instruction 1 is not B")
    if (orig_image_size & 0xFFFFFFFF) != image_size_lo:
        raise PackError("inconsistent original image_size_lo")
    if orig_image_size < orig_kernel_size or orig_kernel_size > len(blob):
        raise PackError("invalid original kernel size metadata")
    if not (sel_off < payload_off and payload_off + payload_size <= len(blob)):
        raise PackError("UEFI payload span outside combined kernel")
    if packed_size:
        if not (payload_off + payload_size <= packed_off and packed_off + packed_size <= len(blob)):
            raise PackError("packed volume span outside combined kernel")
        if blob[packed_off : packed_off + 8] != UNXNFAT_MAGIC:
            raise PackError("packed volume is not an UNXNFAT1 blob")
    elif packed_off:
        raise PackError("packed volume offset set without a size")

    args_off = m + 96
    if blob[args_off : args_off + len(SELECTOR_ARGS)] != SELECTOR_ARGS:
        raise PackError("selector bootmode args missing in packed selector")
    stack_off = align(args_off + len(SELECTOR_ARGS), 16)
    if stack_off + SELECTOR_STACK > len(blob):
        raise PackError("selector stack outside combined kernel")
    if any(blob[stack_off : stack_off + SELECTOR_STACK]):
        raise PackError("selector stack area is not zero-filled")

    payload = blob[payload_off : payload_off + payload_size]
    validate_payload(payload)

    kernel = bytearray(blob[:orig_kernel_size])
    struct.pack_into("<I", kernel, 4, orig_code1)
    struct.pack_into("<Q", kernel, 16, orig_image_size)

    return {
        "boot_image_bytes": len(image),
        "boot_image_sha256": sha256_bytes(image),
        "stock_boot_version": boot["version"],
        "kernel_section_bytes": len(boot["kernel"]),
        "gzip_kernel_bytes": len(boot["kernel"]) - len(dtb),
        "dtb_bytes": len(dtb),
        "dtb_sha256": sha256_bytes(dtb),
        "has_splash_region_label": b"cont_splash_region" in dtb,
        "wrapped_kernel_bytes": len(blob),
        "selector_offset": sel_off,
        "selector_meta_offset": m,
        "uefi_offset": payload_off,
        "uefi_bytes": payload_size,
        "uefi_sha256": sha256_bytes(payload),
        "packed_volume_offset": packed_off,
        "packed_volume_bytes": packed_size,
        "orig_kernel_bytes": orig_kernel_size,
        "orig_image_size": orig_image_size,
        "orig_code1": orig_code1,
        "ramdisk_section_bytes": len(boot["ramdisk"]),
        "ramdisk_sha256": sha256_bytes(boot["ramdisk"]),
        "recovered_kernel_sha256": sha256_bytes(bytes(kernel)),
    }


def unpack_stock_boot(image: bytes, partition: int = STOCK_PARTITION) -> bytes:
    info = verify_image(image, partition)
    boot = read_boot(image, "combined image")
    blob, _ = gunzip_with_trailer(boot["kernel"], "combined kernel")
    kernel = bytearray(blob[: info["orig_kernel_bytes"]])
    struct.pack_into("<I", kernel, 4, info["orig_code1"])
    struct.pack_into("<Q", kernel, 16, info["orig_image_size"])
    header = bytearray(boot["header"])
    struct.pack_into("<I", header, 8, len(kernel))
    if boot["version"] == 0:
        struct.pack_into("<I", header, 16, len(boot["ramdisk"]))
    else:
        struct.pack_into("<I", header, 12, len(boot["ramdisk"]))
        struct.pack_into("<I", header, boot["header_size"] - 4, 0)
    out = bytes(header) + bytes(kernel)
    if len(out) % boot["page"]:
        out += b"\0" * (boot["page"] - (len(out) % boot["page"]))
    out += boot["ramdisk"]
    if len(out) % boot["page"]:
        out += b"\0" * (boot["page"] - (len(out) % boot["page"]))
    return out


def cmd_pack(args: argparse.Namespace) -> int:
    for label, path in (
        ("stock boot", args.stock_boot),
        ("official boot", args.official_boot),
        ("selector", args.selector),
    ):
        if not path.is_file():
            raise PackError(f"{label} not found: {path}")
    stock_boot = args.stock_boot.read_bytes()
    official_boot = args.official_boot.read_bytes()
    selector = args.selector.read_bytes()
    payload, dtb, official_info = extract_official(official_boot)
    packed = read_boot(official_boot, "official boot image")["ramdisk"]
    image, info = pack_image(
        stock_boot, selector, payload, dtb, packed, args.partition_bytes
    )
    verified = verify_image(image, args.partition_bytes)
    if verified["boot_image_sha256"] != info["boot_image_sha256"]:
        raise PackError("internal error: verification hash mismatch")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(image)
    report = {
        "schema": "unxnu-sheng-preuefi-dualboot-v2",
        "output": str(args.output),
        "verified": True,
        "hardware_tested": False,
        "sources": {
            "stock_boot": {
                "path": str(args.stock_boot),
                "bytes": len(stock_boot),
                "sha256": sha256_bytes(stock_boot),
            },
            "official_boot": {
                "path": str(args.official_boot),
                "bytes": len(official_boot),
                "sha256": sha256_bytes(official_boot),
            },
            "selector": {
                "path": str(args.selector),
                "bytes": len(selector),
                "sha256": sha256_bytes(selector),
            },
        },
        "official_extracted": official_info,
        "layout": info,
        "verified_image": verified,
        "notes": [
            "Official UEFI payload, appended DTB and packed volume are copied byte-for-byte.",
            "Host verification covers container, gzip, metadata, selector stack, packed volume and lossless stock kernel recovery.",
            "The selector rewrites /chosen linux,initrd-* to the packed volume on the UniXNU path only; the HyperOS path is untouched.",
            "Real-device framebuffer orientation/stride, key EV bits and ABL acceptance remain to be tested on hardware.",
        ],
    }
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(
        f"PACKED {args.output}: {len(image)} bytes ({len(image) / 1048576:.2f} MiB), "
        f"selector@{info['selector_offset']:#x}, uefi@{info['uefi_offset']:#x}+{info['uefi_bytes']}, "
        f"volume@{info['packed_volume_offset']:#x}+{info['packed_volume_bytes']}, "
        f"ramdisk={info['ramdisk_section_bytes']} B, dtb={len(dtb)} B, "
        f"sha256={info['boot_image_sha256']}"
    )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    info = verify_image(args.image.read_bytes(), args.partition_bytes)
    print(f"VERIFIED {args.image}:")
    print(json.dumps(info, indent=2))
    return 0


def cmd_unpack(args: argparse.Namespace) -> int:
    stock = unpack_stock_boot(args.image.read_bytes(), args.partition_bytes)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(stock)
    print(f"UNPACKED stock boot ({len(stock)} bytes) -> {args.output}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_pack = sub.add_parser("pack", help="build combined boot_a image")
    p_pack.add_argument("--stock-boot", type=Path, default=DEFAULT_STOCK)
    p_pack.add_argument("--official-boot", type=Path, default=DEFAULT_OFFICIAL)
    p_pack.add_argument("--selector", type=Path, default=DEFAULT_SELECTOR)
    p_pack.add_argument("-o", "--output", type=Path, default=DEFAULT_OUTPUT)
    p_pack.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    p_pack.add_argument("--partition-bytes", type=int, default=STOCK_PARTITION)
    p_pack.set_defaults(func=cmd_pack)

    p_ver = sub.add_parser("verify", help="verify a combined boot_a image")
    p_ver.add_argument("image", type=Path)
    p_ver.add_argument("--partition-bytes", type=int, default=STOCK_PARTITION)
    p_ver.set_defaults(func=cmd_verify)

    p_unp = sub.add_parser("unpack", help="recover stock boot image for rollback")
    p_unp.add_argument("image", type=Path)
    p_unp.add_argument("-o", "--output", type=Path, required=True)
    p_unp.add_argument("--partition-bytes", type=int, default=STOCK_PARTITION)
    p_unp.set_defaults(func=cmd_unpack)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except PackError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
