import hashlib
import os
import struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

DLL_PATH = r"D:\MyProjects\AI\0_Workbench\ra3fix_v3\d3d9.dll"
GAME_PATH = r"D:\Games\Red Alert 3\Data\ra3_1.12.game"
LIVE_DLL_PATH = r"D:\Games\Red Alert 3\Data\d3d9.dll"

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def main():
    assert os.path.exists(DLL_PATH), f"Missing {DLL_PATH}"
    dll_bytes = open(DLL_PATH, "rb").read()
    dll_sha = sha256_file(DLL_PATH)
    pe = pefile.PE(data=dll_bytes)

    print("=== 1. PE Header & Integrity ===")
    machine = pe.FILE_HEADER.Machine
    magic = pe.OPTIONAL_HEADER.Magic
    print(f"Path: {DLL_PATH}")
    print(f"Size: {len(dll_bytes)} bytes")
    print(f"SHA256: {dll_sha}")
    print(f"Machine: 0x{machine:04X} ({'OK PE32 x86' if machine == 0x14C else 'FAIL'})")
    print(f"OptionalHeader.Magic: 0x{magic:04X} ({'OK PE32' if magic == 0x10B else 'FAIL'})")
    assert machine == 0x14C and magic == 0x10B

    print("\n=== 2. Exports ===")
    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = exp.name.decode() if exp.name else f"ord_{exp.ordinal}"
            exports.append((exp.ordinal, name, exp.address))
            print(f"  ord={exp.ordinal} name={name} rva=0x{exp.address:08X}")
    exp_names = [e[1] for e in exports]
    assert exp_names == ["Direct3DCreate9", "Direct3DCreate9Ex"], f"Unexpected exports: {exp_names}"
    print("Exports check: PASS")

    print("\n=== 3. Imports (Static CRT /MT Check) ===")
    imp_dlls = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            d = entry.dll.decode()
            imp_dlls.append(d)
            print(f"  {d} ({len(entry.imports)} functions)")
    for d in imp_dlls:
        assert "VCRUNTIME" not in d.upper() and "MSVCP" not in d.upper() and "UCRT" not in d.upper(), f"Dynamic CRT leaked: {d}"
    print("Static CRT check: PASS")

    print("\n=== 4. Hook Byte Patterns vs ra3_1.12.game (Read-Only Cross-Check) ===")
    game_bytes = open(GAME_PATH, "rb").read()
    hooks = [
        ("AptTarget::SetNext", 0x201620, bytes.fromhex("53 8B D9 57 8B 7B 14")),
        ("StateMachine::~StateMachine", 0x209990, bytes.fromhex("53 55 8B D9 8B 4B 04")),
        ("StateMachine::internalSetState+0x59", 0x209B79, bytes.fromhex("8B 4E 04 85 C9 74 09 8B 01 8B 50 1C 6A 00")),
        ("PresentWrap", 0x5C6480, bytes.fromhex("8B 41 0C 8B 08")),
        ("lua_setglobal", 0x00ACA0, bytes.fromhex("8B 44 24 08 56")),
        ("lua_gettop", 0x00A3D0, bytes.fromhex("8B 4C 24 04 8B 01")),
        ("AptRouter::Dispatch (R1)", 0x518D20, bytes.fromhex("8B 44 24 04 83 EC 10")),
        ("AptRouter2 (R2)", 0x518DE0, bytes.fromhex("83 EC 10 56 57")),
        ("AptRouter3 (R3)", 0x519040, bytes.fromhex("83 EC 14 56 57")),
        ("PathfindOpt (sub_68E960)", 0x28ED00, bytes.fromhex("39 48 08 74 08 8B 00 85 C0 75 F5 EB 04 C6 42 08 01")),
        ("CrcSample (getCRC store)", 0x226782, bytes.fromhex("89 44 24 08 EB 08")),
        ("DesyncLog (DesyncCheck)", 0x204498, bytes.fromhex("68 28 D5 C0 00")),
    ]
    all_ok = True
    for name, rva, expected in hooks:
        in_game = game_bytes[rva:rva + len(expected)]
        if name.startswith("DesyncLog"):
            # v4.3 builds expDs dynamically from g_addr->desyncFmtStrVA (0x00C0D528 on Retail)
            in_dll = (struct.pack("<I", 0x00C0D528) in dll_bytes)
        else:
            in_dll = (expected in dll_bytes)
        rva_le = struct.pack("<I", rva) in dll_bytes
        game_match = (in_game == expected)
        status = "PASS" if (game_match and in_dll and rva_le) else "FAIL"
        if status != "PASS":
            all_ok = False
        print(f"  [{status}] {name:36s} RVA=0x{rva:06X} game_match={game_match} bytes_in_dll={in_dll} rva_in_dll={rva_le}")
    assert all_ok

    # Check key VAs embedded in DLL
    for label, val in [
        ("lua_dostring VA", 0x004040E0),
        ("ScriptEngine ptr", 0x00CDD17C),
        ("TheGameLogic ptr", 0x00CD8CE4),
        ("TheAptUI ptr", 0x00CEBD54),
    ]:
        found = struct.pack("<I", val) in dll_bytes
        print(f"  [{'PASS' if found else 'FAIL'}] {label:36s} 0x{val:08X} in_dll={found}")
        assert found

    print("\n=== 5. Disassemble Compiled Naked ASM Detours in .text ===")
    text_sec = [s for s in pe.sections if s.Name.startswith(b".text")][0]
    text_data = text_sec.get_data()
    text_va = pe.OPTIONAL_HEADER.ImageBase + text_sec.VirtualAddress
    md = Cs(CS_ARCH_X86, CS_MODE_32)

    # 5a. SmDetourSetState
    idx_ss = -1
    pos = 0
    while True:
        p = text_data.find(b"\x50\x8B\x4E\x04\x85\xC9\x74", pos)
        if p == -1:
            break
        if p >= 6 and text_data[p - 6] == 0x56 and text_data[p - 5] == 0xE8:
            idx_ss = p - 6
            break
        pos = p + 1
    assert idx_ss != -1, "SmDetourSetState pattern not found!"
    print(f"--- SmDetourSetState @ VA 0x{text_va + idx_ss:08X} ---")
    jmps_seen = 0
    for ins in md.disasm(text_data[idx_ss:idx_ss + 140], text_va + idx_ss):
        print(f"  0x{ins.address:08X}: {ins.bytes.hex():16s} {ins.mnemonic} {ins.op_str}")
        if ins.mnemonic == "jmp" and "dword ptr" in ins.op_str:
            jmps_seen += 1
            if jmps_seen >= 4:
                break

    # 5b. PfEarlyExitDetour: 39 48 08 74 ?? 8B 00 85 C0 75 F5
    idx_pf = text_data.find(b"\x39\x48\x08\x74")
    assert idx_pf != -1, "PfEarlyExitDetour pattern not found!"
    print(f"\n--- PfEarlyExitDetour @ VA 0x{text_va + idx_pf:08X} ---")
    jmps_seen = 0
    for ins in md.disasm(text_data[idx_pf:idx_pf + 64], text_va + idx_pf):
        print(f"  0x{ins.address:08X}: {ins.bytes.hex():16s} {ins.mnemonic} {ins.op_str}")
        if ins.mnemonic == "jmp" and "dword ptr" in ins.op_str:
            jmps_seen += 1
            if jmps_seen >= 2:
                break

    # 5c. CrcSampleDetour: 89 44 24 08 60 9C 83 EC 08 50 E8
    idx_crc = text_data.find(b"\x89\x44\x24\x08\x60\x9C\x83\xEC\x08\x50\xE8")
    assert idx_crc != -1, "CrcSampleDetour pattern not found!"
    print(f"\n--- CrcSampleDetour @ VA 0x{text_va + idx_crc:08X} ---")
    for ins in md.disasm(text_data[idx_crc:idx_crc + 40], text_va + idx_crc):
        print(f"  0x{ins.address:08X}: {ins.bytes.hex():16s} {ins.mnemonic} {ins.op_str}")
        if ins.mnemonic == "jmp" and "dword ptr" in ins.op_str:
            break

    # 5d. DesyncDetour: 60 9C 83 EC 08 8B 16 52 50 E8
    idx_ds = text_data.find(b"\x60\x9C\x83\xEC\x08\x8B\x16\x52\x50\xE8")
    assert idx_ds != -1, "DesyncDetour pattern not found!"
    print(f"\n--- DesyncDetour @ VA 0x{text_va + idx_ds:08X} ---")
    for ins in md.disasm(text_data[idx_ds:idx_ds + 48], text_va + idx_ds):
        print(f"  0x{ins.address:08X}: {ins.bytes.hex():16s} {ins.mnemonic} {ins.op_str}")
        if ins.mnemonic == "jmp" and "dword ptr" in ins.op_str:
            break

    print("\n=== 6. Deployed Game Directory Check ===")
    if os.path.exists(LIVE_DLL_PATH):
        live_sha = sha256_file(LIVE_DLL_PATH)
        print(f"Live {LIVE_DLL_PATH}: {os.path.getsize(LIVE_DLL_PATH)} bytes, SHA256={live_sha}")
        print(f"Matches built DLL: {live_sha == dll_sha}")
    print("\nALL STATIC CHECKS PASSED!")

if __name__ == "__main__":
    main()
