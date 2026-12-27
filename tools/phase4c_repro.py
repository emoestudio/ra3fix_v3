import sys, os, time, ctypes, ctypes.wintypes as wt, psutil
from collections import Counter

PERF_CSV = r"C:\Games\Red Alert 3\Data\RA3Fix_perf.csv"
RA3_LOG  = r"C:\Games\Red Alert 3\Data\RA3Fix.log"
LUA_CMD  = r"C:\Games\Red Alert 3\Data\RA3Bench_cmd.lua"

# High-congestion cross-map pathfinding & overlap stress scenario (~760 units)
SCENARIO_F_LUA = r"""
for i = 1, 120 do
    ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "SovietAntiVehicleVehicleTech3", "Player_1/teamPlayer_1", "Player_1_Start")
end
for i = 1, 120 do
    ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "JapanAntiVehicleVehicleTech1", "Player_1/teamPlayer_1", "Player_1_Start")
end
for i = 1, 80 do
    ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "SovietAntiVehicleVehicleTech1", "Player_1/teamPlayer_1", "Player_1_Start")
end
for i = 1, 60 do
    ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "SovietAntiNavyShipTech3", "Player_1/teamPlayer_1", "Player_1_Start")
end
for i = 1, 120 do
    ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "AlliedAntiVehicleVehicleTech1", "Player_6/teamPlayer_6", "Player_6_Start")
end
for i = 1, 120 do
    ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "SovietAntiVehicleVehicleTech3", "Player_6/teamPlayer_6", "Player_6_Start")
end
for i = 1, 80 do
    ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "AlliedAntiInfantryVehicle", "Player_6/teamPlayer_6", "Player_6_Start")
end
for i = 1, 60 do
    ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "SovietAntiNavyShipTech3", "Player_6/teamPlayer_6", "Player_6_Start")
end
ExecuteAction("TEAM_ATTACK_MOVE", "Player_1/teamPlayer_1", "Player_6_Start")
ExecuteAction("TEAM_ATTACK_MOVE", "Player_6/teamPlayer_6", "Player_1_Start")
"""

REISSUE_LUA = r"""
ExecuteAction("TEAM_ATTACK_MOVE", "Player_1/teamPlayer_1", "Player_6_Start")
ExecuteAction("TEAM_ATTACK_MOVE", "Player_6/teamPlayer_6", "Player_1_Start")
"""

# Dispersed 6-waypoint cross-map march & combat (~480 units, zero single-pixel stacking)
SCENARIO_G_LUA = r"""
local wps = {"Player_1_Start", "Player_2_Start", "Player_3_Start", "Player_4_Start", "Player_5_Start", "Player_6_Start"}
for w = 1, 3 do
    for i = 1, 25 do
        ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "SovietAntiVehicleVehicleTech3", "Player_1/teamPlayer_1", wps[w])
        ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "JapanAntiVehicleVehicleTech1", "Player_1/teamPlayer_1", wps[w])
        ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "SovietAntiVehicleVehicleTech1", "Player_1/teamPlayer_1", wps[w])
    end
end
for w = 4, 6 do
    for i = 1, 25 do
        ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "AlliedAntiVehicleVehicleTech1", "Player_6/teamPlayer_6", wps[w])
        ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "SovietAntiVehicleVehicleTech3", "Player_6/teamPlayer_6", wps[w])
        ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "AlliedAntiInfantryVehicle", "Player_6/teamPlayer_6", wps[w])
    end
end
ExecuteAction("TEAM_ATTACK_MOVE", "Player_1/teamPlayer_1", "Player_6_Start")
ExecuteAction("TEAM_ATTACK_MOVE", "Player_6/teamPlayer_6", "Player_1_Start")
"""

REISSUE_G_LUA = r"""
ExecuteAction("TEAM_ATTACK_MOVE", "Player_1/teamPlayer_1", "Player_5_Start")
ExecuteAction("TEAM_ATTACK_MOVE", "Player_6/teamPlayer_6", "Player_2_Start")
"""

# Heavy dispersed 6-waypoint cross-map march & combat (~810 units, saturates sim_hz < 12 Hz)
SCENARIO_G_HEAVY_LUA = r"""
local wps = {"Player_1_Start", "Player_2_Start", "Player_3_Start", "Player_4_Start", "Player_5_Start", "Player_6_Start"}
for w = 1, 3 do
    for i = 1, 45 do
        ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "SovietAntiVehicleVehicleTech3", "Player_1/teamPlayer_1", wps[w])
        ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "JapanAntiVehicleVehicleTech1", "Player_1/teamPlayer_1", wps[w])
        ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "SovietAntiVehicleVehicleTech1", "Player_1/teamPlayer_1", wps[w])
    end
end
for w = 4, 6 do
    for i = 1, 45 do
        ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "AlliedAntiVehicleVehicleTech1", "Player_6/teamPlayer_6", wps[w])
        ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "SovietAntiVehicleVehicleTech3", "Player_6/teamPlayer_6", wps[w])
        ExecuteAction("CREATE_UNNAMED_ON_TEAM_AT_WAYPOINT", "AlliedAntiInfantryVehicle", "Player_6/teamPlayer_6", wps[w])
    end
end
ExecuteAction("TEAM_ATTACK_MOVE", "Player_1/teamPlayer_1", "Player_6_Start")
ExecuteAction("TEAM_ATTACK_MOVE", "Player_6/teamPlayer_6", "Player_1_Start")
"""

class WOW64_FLOATING_SAVE_AREA(ctypes.Structure):
    _fields_ = [("ControlWord", wt.DWORD), ("StatusWord", wt.DWORD), ("TagWord", wt.DWORD),
                ("ErrorOffset", wt.DWORD), ("ErrorSelector", wt.DWORD), ("DataOffset", wt.DWORD),
                ("DataSelector", wt.DWORD), ("RegisterArea", ctypes.c_ubyte * 80), ("Cr0NpxState", wt.DWORD)]

class WOW64_CONTEXT(ctypes.Structure):
    _fields_ = [("ContextFlags", wt.DWORD), ("Dr0", wt.DWORD), ("Dr1", wt.DWORD), ("Dr2", wt.DWORD),
                ("Dr3", wt.DWORD), ("Dr6", wt.DWORD), ("Dr7", wt.DWORD),
                ("FloatSave", WOW64_FLOATING_SAVE_AREA),
                ("SegGs", wt.DWORD), ("SegFs", wt.DWORD), ("SegEs", wt.DWORD), ("SegDs", wt.DWORD),
                ("Edi", wt.DWORD), ("Esi", wt.DWORD), ("Ebx", wt.DWORD), ("Edx", wt.DWORD),
                ("Ecx", wt.DWORD), ("Eax", wt.DWORD), ("Ebp", wt.DWORD), ("Eip", wt.DWORD),
                ("SegCs", wt.DWORD), ("EFlags", wt.DWORD), ("Esp", wt.DWORD), ("SegSs", wt.DWORD),
                ("ExtendedRegisters", ctypes.c_ubyte * 512)]

class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("th32ModuleID", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("GlblcntUsage", wt.DWORD), ("ProccntUsage", wt.DWORD), ("modBaseAddr", ctypes.c_void_p),
                ("modBaseSize", wt.DWORD), ("hModule", wt.HMODULE),
                ("szModule", wt.WCHAR * 256), ("szExePath", wt.WCHAR * 260)]

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k32.CreateToolhelp32Snapshot.restype  = wt.HANDLE
k32.Module32FirstW.argtypes           = [wt.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
k32.Module32FirstW.restype            = wt.BOOL
k32.Module32NextW.argtypes            = [wt.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
k32.Module32NextW.restype             = wt.BOOL
k32.OpenThread.argtypes               = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.OpenThread.restype                = wt.HANDLE
k32.OpenProcess.argtypes              = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.OpenProcess.restype               = wt.HANDLE
k32.CloseHandle.argtypes              = [wt.HANDLE]
k32.CloseHandle.restype               = wt.BOOL
k32.Wow64SuspendThread.argtypes       = [wt.HANDLE]
k32.Wow64SuspendThread.restype        = wt.DWORD
k32.ResumeThread.argtypes             = [wt.HANDLE]
k32.ResumeThread.restype              = wt.DWORD
k32.Wow64GetThreadContext.argtypes    = [wt.HANDLE, ctypes.POINTER(WOW64_CONTEXT)]
k32.Wow64GetThreadContext.restype     = wt.BOOL
k32.ReadProcessMemory.argtypes        = [wt.HANDLE, wt.LPCVOID, wt.LPVOID, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.ReadProcessMemory.restype         = wt.BOOL

INVALID_HANDLE_VALUE = wt.HANDLE(-1).value

def get_modules(pid):
    snap = k32.CreateToolhelp32Snapshot(0x18, pid)
    if not snap or snap == INVALID_HANDLE_VALUE:
        raise OSError(f"CreateToolhelp32Snapshot failed: err={ctypes.get_last_error()}")
    me = MODULEENTRY32W(); me.dwSize = ctypes.sizeof(me)
    mods = []
    try:
        if k32.Module32FirstW(snap, ctypes.byref(me)):
            while True:
                b = me.modBaseAddr or 0
                mods.append((b, b + me.modBaseSize, me.szModule))
                if not k32.Module32NextW(snap, ctypes.byref(me)):
                    break
    finally:
        k32.CloseHandle(snap)
    return mods

def find_mod(mods, eip):
    for b, e, name in mods:
        if b <= eip < e:
            return name, eip - b
    return "unknown", eip

def inject_lua(code):
    tmp = LUA_CMD + ".tmp"
    with open(tmp, "w", encoding="ascii") as f:
        f.write(code)
    os.replace(tmp, LUA_CMD)

def sample_cpu(duration_s=15.0, target_pid=None):
    if target_pid is not None:
        pid = int(target_pid)
        p = psutil.Process(pid)
        if p.name().lower() != 'ra3_1.12.game':
            raise RuntimeError(f"PID {pid} is '{p.name()}', expected ra3_1.12.game")
    else:
        matches = [proc.pid for proc in psutil.process_iter(['name']) if (proc.info['name'] or '').lower() == 'ra3_1.12.game']
        if len(matches) != 1:
            raise RuntimeError(f"Expected exactly 1 ra3_1.12.game process, found {len(matches)}: {matches}")
        pid = matches[0]
        p = psutil.Process(pid)
    t0 = {t.id: t.user_time for t in p.threads()}
    time.sleep(0.4)
    t1 = {t.id: t.user_time for t in p.threads()}
    if not t1:
        raise RuntimeError(f"No threads found for PID {pid}")
    main_tid = max(t1.keys(), key=lambda tid: t1[tid] - t0.get(tid, 0.0))
    mods = get_modules(pid)
    # THREAD_SUSPEND_RESUME (0x0002) | THREAD_GET_CONTEXT (0x0008) | THREAD_QUERY_INFORMATION (0x0040)
    ht = k32.OpenThread(0x004A, False, main_tid)
    if not ht:
        raise OSError(f"OpenThread(0x004A, tid={main_tid}) failed: err={ctypes.get_last_error()}")
    hp = k32.OpenProcess(0x0410, False, pid)
    if not hp:
        k32.CloseHandle(ht)
        raise OSError(f"OpenProcess(0x0410, pid={pid}) failed: err={ctypes.get_last_error()}")
    ctx = WOW64_CONTEXT(); ctx.ContextFlags = 0x00010001

    def rd32_strict(a, label):
        v = wt.DWORD(0); rd = ctypes.c_size_t(0)
        if not k32.ReadProcessMemory(hp, ctypes.c_void_p(a), ctypes.byref(v), 4, ctypes.byref(rd)) or rd.value != 4:
            raise OSError(f"ReadProcessMemory failed for {label} @ 0x{a:08X}: err={ctypes.get_last_error()}")
        return v.value

    try:
        gl = rd32_strict(0x00CD8CE4, "TheGameLogic")
        if gl == 0:
            raise RuntimeError("TheGameLogic pointer is NULL")
        fr0 = rd32_strict(gl + 0x50, "frame_start")
        b256 = Counter()
        b4k = Counter()
        func_hits = Counter()
        FUNC_RANGES = [
            (0x009945D0, 0x00994622, "Partition_SiftUp_Max"),
            (0x00994630, 0x00994686, "Partition_SiftUp_Min"),
            (0x00994690, 0x009946AE, "Partition_DistHelper1"),
            (0x009946B0, 0x0099473A, "Partition_DistHelper2"),
            (0x00994740, 0x0099476A, "Partition_DistSq3D"),
            (0x00994770, 0x00994814, "Partition_DistHelper3"),
            (0x00995110, 0x0099518D, "Partition_AdjustHeap_Max"),
            (0x00995190, 0x0099520D, "Partition_AdjustHeap_Min"),
            (0x008ED070, 0x008ED35F, "Terrain_getGroundHeight"),
            (0x006A2350, 0x006A26BA, "PfJobWorker_6A2350"),
            (0x006B3C90, 0x006B412E, "PfSyncFind_6B3C90"),
            (0x0069B5E0, 0x0069B6A8, "AStar_Search_69B5E0"),
            (0x0069B6B0, 0x0069B703, "AStar_Cleanup_69B6B0"),
            (0x0069D770, 0x0069D8F0, "PfQueueCheck_69D770"),
            (0x00698960, 0x00698A3E, "PfRecalcSegment_698960"),
        ]
        total = 0; active = 0
        suspend_fails = 0
        t_start = time.perf_counter()
        t_end = t_start + duration_s
        while time.perf_counter() < t_end:
            prev_cnt = k32.Wow64SuspendThread(ht)
            if prev_cnt != 0xFFFFFFFF:
                try:
                    if k32.Wow64GetThreadContext(ht, ctypes.byref(ctx)):
                        eip = ctx.Eip
                        m, rva = find_mod(mods, eip)
                        total += 1
                        if m.lower() != "ntdll.dll":
                            active += 1
                            addr = eip if m.lower() == "ra3_1.12.game" else rva
                            b256[(m, addr & ~0xFF)] += 1
                            b4k[(m, addr & ~0xFFF)] += 1
                            if m.lower() == "ra3_1.12.game":
                                for lo, hi, fname in FUNC_RANGES:
                                    if lo <= eip < hi:
                                        func_hits[fname] += 1
                                        break
                finally:
                    if k32.ResumeThread(ht) == 0xFFFFFFFF:
                        raise OSError(f"ResumeThread(tid={main_tid}) failed: err={ctypes.get_last_error()}")
            else:
                suspend_fails += 1
            time.sleep(0.0005)
        elapsed = time.perf_counter() - t_start
        fr1 = rd32_strict(gl + 0x50, "frame_end")
    finally:
        k32.CloseHandle(ht)
        k32.CloseHandle(hp)
    if total == 0:
        raise RuntimeError(f"CPU sampling captured 0 valid samples (suspend_fails={suspend_fails})")
    if fr1 < fr0:
        raise RuntimeError(f"Invalid sim frame delta: fr0={fr0}, fr1={fr1}")
    sim_hz = (fr1 - fr0) / elapsed if elapsed > 0 else 0.0
    print(f"PROFILE: elapsed={elapsed:.2f}s sim_frames={fr1-fr0} sim_hz={sim_hz:.2f} samples={total} active={active} ({100.0*active/max(total,1):.1f}%)")
    print("--- TOP 20 256B BUCKETS (active%) ---")
    for (m, a), c in b256.most_common(20):
        print(f"  {100.0*c/max(active,1):5.2f}%  ({c:4d})  {m}+0x{a:08X}")
    print("--- EXACT FUNCTION ATTRIBUTION (active%) ---")
    for lo, hi, fname in FUNC_RANGES:
        c = func_hits.get(fname, 0)
        if c > 0:
            print(f"  {100.0*c/max(active,1):5.2f}%  ({c:4d})  {fname} [0x{lo:08X}..0x{hi:08X})")

def main():
    args = sys.argv[1:]
    target_pid = None
    pos = []
    i = 0
    while i < len(args):
        if args[i] == "--pid":
            if i + 1 >= len(args):
                raise ValueError("--pid requires an integer argument")
            target_pid = int(args[i + 1])
            i += 2
        else:
            pos.append(args[i])
            i += 1
    mode = pos[0] if pos else "spawn_and_profile"
    if mode == "spawn_and_profile":
        print("Injecting SCENARIO_F_LUA (~760 mixed ground/amphib/naval cross-map)...")
        inject_lua(SCENARIO_F_LUA)
        time.sleep(10.0)
        print("Re-issuing cross-map AttackMove...")
        inject_lua(REISSUE_LUA)
        time.sleep(4.0)
        sample_cpu(15.0, target_pid=target_pid)
    elif mode == "scenario_g":
        print("Injecting SCENARIO_G_LUA (~450 dispersed 6-waypoint cross-map march)...")
        inject_lua(SCENARIO_G_LUA)
        time.sleep(12.0)
        print("Re-issuing SCENARIO_G cross-map AttackMove...")
        inject_lua(REISSUE_G_LUA)
        time.sleep(4.0)
        sample_cpu(15.0, target_pid=target_pid)
    elif mode == "scenario_g_heavy":
        print("Injecting SCENARIO_G_HEAVY_LUA (~810 dispersed 6-waypoint cross-map march)...")
        inject_lua(SCENARIO_G_HEAVY_LUA)
        time.sleep(14.0)
        print("Re-issuing SCENARIO_G_HEAVY cross-map AttackMove...")
        inject_lua(REISSUE_G_LUA)
        time.sleep(4.0)
        sample_cpu(15.0, target_pid=target_pid)
    elif mode == "profile_only":
        sample_cpu(15.0, target_pid=target_pid)
    else:
        raise ValueError(f"Unknown scenario mode: {mode}")

if __name__ == "__main__":
    main()
