import struct
import subprocess
from pathlib import Path

SIGNATURES = [
    (b"\x27\x05\x19\x56", "U-Boot uImage Header"),
    (b"\xd0\x0d\xfe\xed", "Flattened Device Tree (.dtb)"),
    (b"hsqs", "SquashFS (Little Endian)"),
    (b"sqsh", "SquashFS (Big Endian)"),
    (b"070701", "CPIO New ASCII Archive (initramfs)"),
    (b"\x19\x85", "JFFS2 Filesystem Node"),
    (b"\x1f\x8b\x08", "Gzip Compressed Stream"),
    (b"\xfd7zXZ\x00", "XZ Compressed Stream"),
    (b"\x18\x28\x6f\x01", "Linux ARM zImage Magic"),
]

def map_and_unpack_firmware(data: bytes, work_dir: Path) -> dict:
    work_dir.mkdir(parents=True, exist_ok=True)
    partitions = []
    audit = []

    for sig, label in SIGNATURES:
        pos = 0
        hits = 0
        while (pos := data.find(sig, pos)) != -1 and hits < 25:
            partitions.append({"type": label, "offset": f"0x{pos:X}", "offset_int": pos})
            hits += 1
            pos += max(len(sig), 4)

    partitions.sort(key=lambda x: x["offset_int"])

    # Attempt SquashFS extraction + RootFS audit
    sq_hits = [p for p in partitions if "SquashFS" in p["type"]]
    if sq_hits:
        sq_off = sq_hits[0]["offset_int"]
        sq_blob = work_dir / "rootfs.squashfs"
        sq_out = work_dir / "squashfs-root"
        sq_blob.write_bytes(data[sq_off:])
        subprocess.run(["unsquashfs", "-f", "-d", str(sq_out), str(sq_blob)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if sq_out.exists():
            files = [str(p.relative_to(sq_out)) for p in sq_out.rglob("*")][:300]
            audit.append({"item": "SquashFS Extracted", "detail": f"Unpacked at offset 0x{sq_off:X} ({len(files)}+ entries)"})
            for cfg in ("etc/passwd", "etc/shadow", "etc/os-release", "etc/init.d/rcS"):
                target = sq_out / cfg
                if target.is_file():
                    preview = target.read_text(errors="ignore")[:400].strip()
                    audit.append({"item": f"RootFS /{cfg}", "detail": preview})

    # Attempt Device Tree (.dtb) decompilation via dtc
    dtb_hits = [p for p in partitions if "Device Tree" in p["type"]]
    if dtb_hits:
        dtb_off = dtb_hits[0]["offset_int"]
        if dtb_off + 8 <= len(data):
            dtb_size = struct.unpack(">I", data[dtb_off+4:dtb_off+8])[0]
            if 64 <= dtb_size <= len(data) - dtb_off:
                dtb_file = work_dir / "extracted.dtb"
                dtb_file.write_bytes(data[dtb_off : dtb_off + dtb_size])
                res = subprocess.run(["dtc", "-I", "dtb", "-O", "dts", str(dtb_file)], capture_output=True, text=True)
                if res.returncode == 0:
                    audit.append({"item": f"Decompiled Device Tree (0x{dtb_off:X})", "detail": res.stdout[:1200]})

    return {"partitions": partitions, "audit": audit}
