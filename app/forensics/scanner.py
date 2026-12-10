import re, struct, subprocess
from pathlib import Path
EDID_MAGIC = b"\x00\xff\xff\xff\xff\xff\xff\x00"

def carve_images(data: bytes, out_dir: Path) -> list[dict]:
    out_dir.mkdir(parents=True, exist_ok=True)
    carved, idx = [], 0
    for sig, end_mark, ext, label in (
        (b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82", "png", "PNG"),
        (b"\xff\xd8\xff", b"\xff\xd9", "jpg", "JPEG"),
        (b"GIF89a", b"\x00\x3b", "gif", "GIF"),
    ):
        pos = 0
        while (pos := data.find(sig, pos)) != -1:
            end = data.find(end_mark, pos + len(sig))
            if end != -1 and 64 <= (end + len(end_mark) - pos) <= 15_000_000:
                blob = data[pos : end + len(end_mark)]
                fname = f"carved_{idx:03d}_0x{pos:X}.{ext}"
                (out_dir / fname).write_bytes(blob)
                carved.append({"type": label, "offset": f"0x{pos:X}", "size": len(blob), "filename": fname})
                idx += 1; pos = end + len(end_mark); continue
            pos += len(sig)
    return carved

def carve_and_encode_audio(data: bytes, out_dir: Path) -> list[dict]:
    out_dir.mkdir(parents=True, exist_ok=True)
    results, idx, pos = [], 0, 0
    while (pos := data.find(b"RIFF", pos)) != -1:
        if pos + 12 <= len(data) and data[pos+1:pos+2] != b"" and data[pos+8:pos+12] == b"WAVE":
            total = struct.unpack("<I", data[pos+4:pos+8])[0] + 8
            if 44 < total <= len(data) - pos:
                raw_n = f"audio_{idx:03d}_0x{pos:X}.wav"
                web_n = f"audio_{idx:03d}_0x{pos:X}_web.wav"
                (out_dir / raw_n).write_bytes(data[pos:pos+total])
                subprocess.run(["ffmpeg","-y","-i",str(out_dir/raw_n),"-acodec","pcm_s16le","-ar","22050",str(out_dir/web_n)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                play = web_n if (out_dir / web_n).exists() else raw_n
                results.append({"type": "WAV", "offset": f"0x{pos:X}", "size": total, "filename": play})
                idx += 1; pos += total; continue
        pos += 4
    return results

def encode_raw_audio_slice(data: bytes, offset: int, length: int, out_wav: Path, codec: str = "u8", rate: int = 8000) -> str:
    raw_tmp = out_wav.with_suffix(".raw")
    raw_tmp.write_bytes(data[offset : offset + length])
    subprocess.run(["ffmpeg","-y","-f",codec,"-ar",str(rate),"-ac","1","-i",str(raw_tmp),str(out_wav)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    return out_wav.name

def scan_edid_blocks(data: bytes) -> list[dict]:
    blocks, pos = [], 0
    while (pos := data.find(EDID_MAGIC, pos)) != -1:
        if pos + 128 > len(data): break
        base = data[pos : pos + 128]
        valid = (sum(base) % 256) == 0
        ext = base[126]
        total = 128 * (1 + ext) if (pos + 128 * (1 + ext) <= len(data)) else 128
        raw_id = struct.unpack(">H", base[8:10])[0]
        mfg = "".join(chr(((raw_id >> s) & 0x1F) + 64) for s in (10, 5, 0))
        blocks.append({"offset": f"0x{pos:X}", "size": total, "manufacturer": mfg, "version": f"{base[18]}.{base[19]}", "monitor_name": "EDI Panel", "native_resolution": "Detected", "checksum_valid": valid, "extensions": ext})
        pos += total
    return blocks

def scan_secrets_and_strings(data: bytes) -> dict:
    findings, pos = [], 0
    while (pos := data.find(b"MSDM", pos)) != -1:
        if pos + 85 <= len(data):
            cand = data[pos+56:pos+85].decode("ascii", errors="ignore")
            if re.match(rb"^[A-Z0-9]{5}(-[A-Z0-9]{5}){4}$", cand.encode()):
                findings.append({"category": "Windows ACPI MSDM Key", "offset": f"0x{pos:X}", "value": cand})
        pos += 4
    for m in re.finditer(rb"-----BEGIN [A-Z0-9 ]+-----", data):
        findings.append({"category": "PEM Header", "offset": f"0x{m.start():X}", "value": m.group(0).decode()})
    strings = [{"offset": f"0x{m.start():X}", "text": m.group(0).decode("ascii")} for m in re.finditer(rb"[\x20-\x7e]{6,160}", data[:2_000_000])][:600]
    return {"secrets": findings, "strings": strings}
