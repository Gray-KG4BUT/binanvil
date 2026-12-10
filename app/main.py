from fastapi.responses import PlainTextResponse
import os
import uuid
import hashlib
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException, Query
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from app.core.isa_registry import ISA_REGISTRY
from app.core.arch_detect import detect_architecture
from app.decoders.engine import disassemble_binary, decompile_pseudo_c
from app.forensics.scanner import carve_images, carve_and_encode_audio, encode_raw_audio_slice, scan_edid_blocks, scan_secrets_and_strings
from app.unpackers.linux_fw import map_and_unpack_firmware

DATA_DIR = Path(os.getenv("BINANVIL_DATA_DIR", "/opt/binanvil/data"))
UPLOADS_DIR = DATA_DIR / "uploads"
WORKSPACE_DIR = DATA_DIR / "workspace"
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="BinAnvil Firmware Workbench", version="1.0.0")
app.mount("/static", StaticFiles(directory="/opt/binanvil/app/static"), name="static")
app.mount("/artifacts", StaticFiles(directory=str(WORKSPACE_DIR)), name="artifacts")

@app.get("/")
def index():
    return FileResponse("/opt/binanvil/app/static/index.html")

@app.get("/api/architectures")
def list_architectures():
    return [
        {"id": k, "name": v.name, "family": v.family, "endian": v.endian, "bits": v.bits}
        for k, v in ISA_REGISTRY.items()
    ]

@app.post("/api/analyze")
async def analyze_firmware(file: UploadFile = File(...)):
    raw = await file.read()
    if not raw:
        raise HTTPException(400, "Empty file uploaded.")
    job_id = uuid.uuid4().hex[:12]
    job_dir = WORKSPACE_DIR / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    bin_path = UPLOADS_DIR / f"{job_id}.bin"
    bin_path.write_bytes(raw)

    det = detect_architecture(raw)
    disasm = disassemble_binary(raw, det.arch_id, offset=0, full=True)
    images = carve_images(raw, job_dir / "images")
    audio = carve_and_encode_audio(raw, job_dir / "audio")
    edid = scan_edid_blocks(raw)
    sec_str = scan_secrets_and_strings(raw)
    fw_map = map_and_unpack_firmware(raw, job_dir / "unpacked")

    return {
        "job_id": job_id,
        "filename": file.filename,
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "detection": {
            "arch_id": det.arch_id,
            "arch_name": det.arch_name,
            "endian": det.endian,
            "bits": det.bits,
            "container": det.container,
            "entry_offset": det.entry_offset,
            "confidence": det.confidence,
            "candidates": det.candidates,
        },
        "disassembly": disasm,
        "images": images,
        "audio": audio,
        "edid": edid,
        "secrets": sec_str["secrets"],
        "strings": sec_str["strings"],
        "firmware_map": fw_map,
    }

@app.get("/api/disasm/{job_id}")
def redisassemble(job_id: str, arch_id: str = Query(...), offset: int = Query(0), base_addr: int = Query(0), full: bool = Query(False)):
    bin_path = UPLOADS_DIR / f"{job_id}.bin"
    if not bin_path.exists():
        raise HTTPException(404, "Job not found.")
    raw = bin_path.read_bytes()
    return {"lines": disassemble_binary(raw, arch_id, offset=offset, base_addr=base_addr, full=full)}

@app.get("/api/decompile/{job_id}")
def decompile_c(job_id: str, arch_id: str = Query(...), offset: int = Query(0)):
    bin_path = UPLOADS_DIR / f"{job_id}.bin"
    if not bin_path.exists():
        raise HTTPException(404, "Job not found.")
    raw = bin_path.read_bytes()
    return {"pseudo_c": decompile_pseudo_c(raw, arch_id, offset=offset)}

@app.get("/api/hex/{job_id}")
def hex_view(job_id: str, offset: int = Query(0), length: int = Query(512)):
    bin_path = UPLOADS_DIR / f"{job_id}.bin"
    if not bin_path.exists():
        raise HTTPException(404, "Job not found.")
    raw = bin_path.read_bytes()
    slice_bytes = raw[offset : offset + min(length, 4096)]
    rows = []
    for i in range(0, len(slice_bytes), 16):
        chunk = slice_bytes[i:i+16]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        rows.append({"offset": f"0x{(offset + i):08X}", "hex": hex_part, "ascii": ascii_part})
    return {"rows": rows, "total_size": len(raw)}

@app.post("/api/encode-raw-audio/{job_id}")
def encode_raw_audio(job_id: str, offset: int = Query(0), length: int = Query(32768), codec: str = Query("u8"), rate: int = Query(8000)):
    bin_path = UPLOADS_DIR / f"{job_id}.bin"
    if not bin_path.exists():
        raise HTTPException(404, "Job not found.")
    raw = bin_path.read_bytes()
    audio_dir = WORKSPACE_DIR / job_id / "audio"
    audio_dir.mkdir(parents=True, exist_ok=True)
    out_wav = audio_dir / f"manual_0x{offset:X}_{codec}_{rate}hz.wav"
    fname = encode_raw_audio_slice(raw, offset, min(length, 2_000_000), out_wav, codec=codec, rate=rate)
    return {"url": f"/artifacts/{job_id}/audio/{fname}"}

@app.get("/api/disasm-export/{job_id}")
def export_full_asm(job_id: str, arch_id: str = Query(...), offset: int = Query(0), base_addr: int = Query(0)):
    bin_path = UPLOADS_DIR / f"{job_id}.bin"
    raw = bin_path.read_bytes()
    lines = disassemble_binary(raw, arch_id, offset=offset, base_addr=base_addr, full=True)
    out = "\n".join(f"{l['address']}:  {l['bytes']:<14} {l['mnemonic']:<8} {l['operands']}" for l in lines)
    return PlainTextResponse(out, headers={"Content-Disposition": f"attachment; filename=binanvil_{job_id}_{arch_id}.asm"})
