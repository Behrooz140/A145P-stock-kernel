#!/usr/bin/env python3
"""Put the freshly built kernel into boot.img and built modules into vendor_dlkm.img."""
import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

BOOT_MAGIC = b"ANDROID!"
BOOT_HEADER_PAGE = 4096
EROFS_SUPER_OFFSET = 1024


def align(value, size):
    return (value + size - 1) // size * size


def read_boot_header(data):
    if data[:8] != BOOT_MAGIC:
        raise SystemExit("boot.img: bad magic")
    kernel_size, ramdisk_size, os_version, header_size = struct.unpack_from("<4I", data, 8)
    header_version = struct.unpack_from("<I", data, 40)[0]
    if header_version not in (3, 4):
        raise SystemExit("boot.img: unsupported header version %d" % header_version)
    return {
        "kernel_size": kernel_size,
        "ramdisk_size": ramdisk_size,
        "os_version": os_version,
        "header_size": header_size,
        "header_version": header_version,
    }


def repack_boot(stock_path, image_gz, image_raw, out_path):
    data = Path(stock_path).read_bytes()
    info = read_boot_header(data)
    orig_size = len(data)

    kernel_off = BOOT_HEADER_PAGE
    old_kernel = data[kernel_off:kernel_off + info["kernel_size"]]
    is_gzip = old_kernel[:2] == b"\x1f\x8b"
    kernel_path = image_gz if is_gzip else image_raw
    if not kernel_path:
        raise SystemExit("kernel is %s but matching built image is missing" %
                         ("gzip" if is_gzip else "raw"))
    new_kernel = Path(kernel_path).read_bytes()
    if is_gzip and new_kernel[:2] != b"\x1f\x8b":
        raise SystemExit("%s is not a gzip kernel" % kernel_path)
    if not is_gzip and new_kernel[:4] == b"\x1f\x8b\x08\x00":
        raise SystemExit("%s is gzip but stock kernel is raw" % kernel_path)

    ramdisk_off = align(kernel_off + info["kernel_size"], BOOT_HEADER_PAGE)
    ramdisk = data[ramdisk_off:ramdisk_off + info["ramdisk_size"]]
    if len(ramdisk) != info["ramdisk_size"]:
        raise SystemExit("boot.img: truncated ramdisk")

    trailing_off = align(ramdisk_off + info["ramdisk_size"], BOOT_HEADER_PAGE)
    samsung_marker = b""
    if data[trailing_off:trailing_off + 16] == b"SEANDROIDENFORCE":
        samsung_marker = b"SEANDROIDENFORCE"

    header = bytearray(data[:info["header_size"]])
    struct.pack_into("<I", header, 8, len(new_kernel))

    out = bytearray()
    out += header + b"\x00" * (BOOT_HEADER_PAGE - len(header))
    out += new_kernel
    out += b"\x00" * (align(len(out), BOOT_HEADER_PAGE) - len(out))
    out += ramdisk
    out += b"\x00" * (align(len(out), BOOT_HEADER_PAGE) - len(out))
    out += samsung_marker

    if len(out) > orig_size:
        raise SystemExit("repacked boot.img (%d) is larger than stock (%d)" %
                         (len(out), orig_size))
    out += b"\x00" * (orig_size - len(out))
    Path(out_path).write_bytes(out)
    print("boot: kernel %d -> %d bytes (%s), ramdisk %d bytes, image %d bytes" %
          (len(old_kernel), len(new_kernel), "Image.gz" if is_gzip else "Image",
           len(ramdisk), len(out)))


def erofs_super(img):
    data = Path(img).read_bytes()
    sb = data[EROFS_SUPER_OFFSET:EROFS_SUPER_OFFSET + 128]
    if sb[:4] != b"\xe2\xe1\xf5\xe0":
        raise SystemExit("%s: not an EROFS image" % img)
    build_time = struct.unpack_from("<Q", sb, 24)[0]
    return {"build_time": build_time, "uuid": str(uuid.UUID(bytes=sb[48:64]))}


SIG_MARKER = b"~Module signature appended~\n"


def strip_module(strip_tool, ko):
    """Strip debug info and BTF from a module copy; skip signed modules."""
    data = ko.read_bytes()
    if data.endswith(SIG_MARKER):
        print("warning: %s is signed, not stripping it" % ko.name)
        return
    base = os.path.basename(strip_tool)
    cmd = [strip_tool, "--strip-debug", "--remove-section=.BTF", "--remove-section=.BTF.ext"]
    if base.endswith("strip"):
        subprocess.run(cmd + [str(ko)], check=True)
    else:
        tmp = ko.with_name(ko.name + ".strip")
        subprocess.run(cmd + [str(ko), str(tmp)], check=True)
        os.replace(tmp, ko)


def repack_vendor_dlkm(stock_path, modules_dir, strip_tool, out_path):
    stock_size = Path(stock_path).stat().st_size
    meta = erofs_super(stock_path)
    work = Path(tempfile.mkdtemp(prefix="vdlkm_"))
    root = work / "root"
    root.mkdir()
    try:
        os.umask(0o022)
        subprocess.run(["fsck.erofs", "--extract=%s" % root, "--no-preserve", stock_path],
                       check=True, stdout=subprocess.DEVNULL)
        built = {}
        for p in sorted(Path(modules_dir).rglob("*.ko")):
            if p.name in built:
                print("warning: duplicate built module %s, using %s" % (p.name, p))
                continue
            built[p.name] = p
        replaced = []
        missing = []
        for ko in sorted((root / "lib" / "modules").glob("*.ko")):
            src = built.get(ko.name)
            if src is None:
                missing.append(ko.name)
                continue
            shutil.copyfile(src, ko)
            os.chmod(ko, 0o644)
            if strip_tool:
                strip_module(strip_tool, ko)
            replaced.append(ko.name)
        if not replaced:
            raise SystemExit("no module in vendor_dlkm.img matched the built modules")
        total = sum(p.stat().st_size for p in (root / "lib" / "modules").glob("*.ko"))
        print("vendor_dlkm: replaced %d modules (CPU_DVFS.ko: %s), %d stock modules have no built match, modules total %d bytes" %
              (len(replaced), "yes" if "CPU_DVFS.ko" in replaced else "NO", len(missing), total))
        if "CPU_DVFS.ko" in built and "CPU_DVFS.ko" not in replaced:
            raise SystemExit("CPU_DVFS.ko was built but not found in vendor_dlkm.img")

        contexts = work / "file_contexts"
        contexts.write_text(
            "/lib/modules(/.*)? u:object_r:vendor_file:s0\n"
            "/etc(/.*)? u:object_r:vendor_configs_file:s0\n")
        tmp_img = work / "repacked.img"
        cmd = ["mkfs.erofs", "-b", "4096", "--all-root",
               "-U", meta["uuid"], "-T", str(meta["build_time"]),
               "--ignore-mtime", "--file-contexts=%s" % contexts,
               "--quiet", str(tmp_img), str(root)]
        subprocess.run(cmd, check=True)
        subprocess.run(["fsck.erofs", str(tmp_img)], check=True,
                       stdout=subprocess.DEVNULL)
        img = tmp_img.read_bytes()
        # Samsung keeps SignerVer metadata before the EROFS superblock; keep it.
        img = Path(stock_path).read_bytes()[:EROFS_SUPER_OFFSET] + img[EROFS_SUPER_OFFSET:]
        if len(img) > stock_size:
            raise SystemExit("repacked vendor_dlkm.img (%d) is larger than stock (%d)" %
                             (len(img), stock_size))
        img += b"\x00" * (stock_size - len(img))
        Path(out_path).write_bytes(img)
        print("vendor_dlkm: image %d bytes (stock %d)" % (len(img), stock_size))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stock-boot", required=True)
    ap.add_argument("--image-gz", default="")
    ap.add_argument("--image-raw", default="")
    ap.add_argument("--stock-vendor-dlkm", required=True)
    ap.add_argument("--modules-dir", required=True)
    ap.add_argument("--strip-tool", default="")
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    repack_boot(args.stock_boot, args.image_gz, args.image_raw, out_dir / "boot.img")
    repack_vendor_dlkm(args.stock_vendor_dlkm, args.modules_dir,
                       args.strip_tool, out_dir / "vendor_dlkm.img")


if __name__ == "__main__":
    sys.exit(main())
