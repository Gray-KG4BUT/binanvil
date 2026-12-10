import tempfile, rzpipe
from capstone import (
    Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_ARCH_ARM, CS_MODE_ARM,
    CS_MODE_THUMB, CS_MODE_BIG_ENDIAN, CS_ARCH_ARM64, CS_ARCH_MIPS,
    CS_MODE_MIPS32, CS_ARCH_RISCV, CS_MODE_RISCV32, CS_MODE_RISCV64,
    CS_ARCH_PPC, CS_ARCH_M68K, CS_ARCH_SH, CS_MODE_SH4, CS_ARCH_SPARC
)
from app.core.isa_registry import ISA_REGISTRY
from app.decoders.retro_8bit import decode_retro_8bit

CS_ARCH_MAP = {
    "CS_ARCH_X86": CS_ARCH_X86, "CS_ARCH_ARM": CS_ARCH_ARM,
    "CS_ARCH_ARM64": CS_ARCH_ARM64, "CS_ARCH_MIPS": CS_ARCH_MIPS,
    "CS_ARCH_RISCV": CS_ARCH_RISCV, "CS_ARCH_PPC": CS_ARCH_PPC,
    "CS_ARCH_M68K": CS_ARCH_M68K, "CS_ARCH_SH": CS_ARCH_SH,
    "CS_ARCH_SPARC": CS_ARCH_SPARC,
}
CS_MODE_MAP = {
    "CS_MODE_32": CS_MODE_32, "CS_MODE_64": CS_MODE_64,
    "CS_MODE_ARM": CS_MODE_ARM, "CS_MODE_THUMB": CS_MODE_THUMB,
    "CS_MODE_BIG_ENDIAN": CS_MODE_BIG_ENDIAN, "CS_MODE_MIPS32": CS_MODE_MIPS32,
    "CS_MODE_RISCV32": CS_MODE_RISCV32, "CS_MODE_RISCV64": CS_MODE_RISCV64,
    "CS_MODE_SH4": CS_MODE_SH4,
}


def collapse_padding_runs(lines: list[dict], min_run: int = 16) -> list[dict]:
    out = []
    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        b = ln.get("bytes", "").strip().upper()
        if ln.get("mnemonic") in (".byte", "invalid") and set(b.replace(" ", "")) <= {"F", "0"} and len(b) >= 2:
            j = i + 1
            while j < n and lines[j].get("mnemonic") in (".byte", "invalid") and set(lines[j].get("bytes", "").replace(" ", "").upper()) == set(b.replace(" ", "")):
                j += 1
            run_len = j - i
            if run_len >= min_run:
                end_addr = lines[j - 1]["address"]
                out.append({
                    "address": ln["address"],
                    "bytes": f"{b} .. {b}",
                    "mnemonic": ".fill",
                    "operands": f"{run_len:,} bytes of ${b} ({ln['address']} - {end_addr})"
                })
                i = j
                continue
        out.append(ln)
        i += 1
    return out

def disassemble_binary(data: bytes, arch_id: str, offset: int = 0, base_addr: int = 0, max_bytes: int = 0, full: bool = True) -> list[dict]:
    isa = ISA_REGISTRY.get(arch_id, ISA_REGISTRY["arm32_le"])
    chunk = data[offset:] if (full or max_bytes <= 0) else data[offset : offset + max_bytes]
    if not chunk:
        return []
    if isa.backend == "custom_py":
        return collapse_padding_runs(decode_retro_8bit(chunk, isa.backend_arch, base_addr=0x8000 if base_addr == 0 else base_addr, max_insns=0))
    if isa.backend == "capstone":
        try:
            mv = 0
            for p in (isa.backend_mode or "").split("|"):
                if p in CS_MODE_MAP:
                    mv |= CS_MODE_MAP[p]
            md = Cs(CS_ARCH_MAP[isa.backend_arch], mv)
            md.skipdata = True
            return collapse_padding_runs([{"address": f"0x{x.address:08X}", "bytes": x.bytes.hex(" ").upper(), "mnemonic": x.mnemonic, "operands": x.op_str} for x in md.disasm(chunk, base_addr + offset)])
        except Exception:
            pass
    return collapse_padding_runs(_disasm_with_rizin(chunk, isa.backend_arch, isa.backend_mode, isa.endian, base_addr + offset))
def _disasm_with_rizin(chunk: bytes, rz_arch: str, rz_bits: str | None, endian: str, base_addr: int) -> list[dict]:
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=True) as tmp:
        tmp.write(chunk); tmp.flush()
        try:
            rz = rzpipe.open(tmp.name, flags=["-2"])
        except Exception as e:
            return [{"address": f"0x{(base_addr+i):08X}", "bytes": f"{b:02X}", "mnemonic": ".byte", "operands": f"0x{b:02X} ; rizin unavailable: {e}"} for i, b in enumerate(chunk[:2048])]
        try:
            rz.cmd(f"e asm.arch={rz_arch}")
            if rz_bits: rz.cmd(f"e asm.bits={rz_bits}")
            rz.cmd(f"e cfg.bigendian={'true' if endian == 'big' else 'false'}")
            lines, pos, total = [], 0, len(chunk)
            while pos < total:
                rz.cmd(f"s {pos}")
                ops = rz.cmdj("pdj 1000") or []
                if not ops:
                    b = chunk[pos]
                    lines.append({"address": f"0x{(base_addr+pos):08X}", "bytes": f"{b:02X}", "mnemonic": ".byte", "operands": f"0x{b:02X}"})
                    pos += 1; continue
                moved = False
                for op in ops:
                    off = op.get("offset", pos)
                    if off < pos: continue
                    hx = op.get("bytes", "")
                    parts = op.get("opcode", "invalid").split(" ", 1)
                    lines.append({"address": f"0x{(base_addr+off):08X}", "bytes": hx.upper(), "mnemonic": parts[0], "operands": parts[1] if len(parts)>1 else ""})
                    pos = off + max(len(hx)//2, 1); moved = True
                    if pos >= total: break
                if not moved: pos += 1
            return lines
        finally:
            rz.quit()

def decompile_pseudo_c(data: bytes, arch_id: str, offset: int = 0, max_bytes: int = 32768) -> str:
    isa = ISA_REGISTRY.get(arch_id, ISA_REGISTRY["arm32_le"])
    chunk = data[offset : offset + max_bytes]
    if not chunk: return "// No code bytes at selected offset."
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=True) as tmp:
        tmp.write(chunk); tmp.flush()
        try:
            rz = rzpipe.open(tmp.name, flags=["-2"])
        except Exception as e:
            return [{"address": f"0x{(base_addr+i):08X}", "bytes": f"{b:02X}", "mnemonic": ".byte", "operands": f"0x{b:02X} ; rizin unavailable: {e}"} for i, b in enumerate(chunk[:2048])]
        try:
            rz.cmd(f"e asm.arch={isa.backend_arch if isa.backend == 'rizin' else isa.family}")
            rz.cmd(f"e asm.bits={isa.bits}")
            rz.cmd(f"e cfg.bigendian={'true' if isa.endian == 'big' else 'false'}")
            rz.cmd("af")
            out = rz.cmd("pdc")
            return out.strip() if out and out.strip() else "// Pseudo-C unavailable for this slice."
        except Exception as e:
            return f"// Decompiler notice: {e}"
        finally:
            rz.quit()
