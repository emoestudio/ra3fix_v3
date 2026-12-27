# RA3Fix Architecture & Hook Map

Proxy DLL: `d3d9.dll` (32-bit x86 MSVC `/O2 /MT /LD`, chain-loads `d3d9_dxvk.dll` or system `d3d9.dll`).
Target binary: `RA3_1.12.game` (Retail/Origin `0x4A53BB67` & Steam `0x50185C01`, ImageBase `0x00400000`, optional 4GB LAA patch at file offset `0x126`).

## Feature & Hook Summary

| Feature | Config Key | Target VAs (`RA3_1.12.game` / Win32) | Purpose |
| :--- | :--- | :--- | :--- |
| F1–F11 | Core / DXVK / Topology Affinity / Perf / Diag | D3D9 proxy + `GetLogicalProcessorInformationEx`/`GetProcessGroupAffinity` (`BindCCD0` + `AffinityMask`) + `RA3Fix_perf.csv` + `RA3Bench_cmd.lua` + `RA3Apt_cmd.txt` | 4K DXVK chain, universal topology-aware CPU affinity (hybrid Intel P-cores / AMD multi-L3 & 3D V-Cache / manual `AffinityMask`), crash minidump, 20s hang watchdog, telemetry, CLI Lua/Apt automation |
| F12 `SapPairOpt` | `SapPairOpt=1` | `0x00997C20`, `0x00997C60`, `0x00997CD0`, `0x00998250` | BroadPhase Table #1 (`BP+0x18`) 262,144-bucket hash |
| F13 `AllocBinOpt` | `AllocBinOpt=1` | `0x00A6CD00`, `0x00A6E52B` | Engine allocator O(1) large-bin link & scan |
| F14A/B `PathfindOverlapOpt` | `PathfindOverlapOpt=1` | `0x00693000` (+ 12 mutators), `0x0068EC39` | `CheckGoalOverlap` 16,384-slot 64B-aligned SSE2 generation-counter cache + skip dup lookup |
| F15 `LanNicFix` | `LanNicFix=1` | `ws2_32!gethostbyname`, `ws2_32!sendto`, `ws2_32!bind` | Physical NIC ranking, LAN `bind` steering (`8086..8093`), directed subnet broadcast |
| F16 `ActivePairOpt` | `ActivePairOpt=1` | `0x00998010` (naked `ECX` thunk), `0x009980E0`, `0x009982B0`, `0x009985E0`, `0x00997D60`, `0x00998330` | BroadPhase Table #2 (`BP+0xAE10`) 65,536-bucket + 64B dense array + L1 `states[]` 16-wide SSE2 fast-skip + prefetch |
| F17 `LanExtRule` | `LanExtRule=1` | `ws2_32!recvfrom`, `ws2_32!sendto`, `EnhancerCorona.dll` (`0x47345C` mtx, `0x2E3D15`/`0x2E3D79`, `0x1932C0`/`0x19AC60`, `0x47A774`) | Corona Mod extended rules in LAN lobbies + 48B `RA3EXTR1` UDP sideband sync (frame-0 only, `g_extRuleApplyLock` serialized) |
| F18 `ObjFilterOpt` | `ObjFilterOpt=1` | `0x004DC740`, `0x004D9280`, `0x004E39C0` (`KindOf`/`Status`/`TestObject`) | Lockstep-safe SSE2 `ObjectFilter` bitmask acceleration |
| F19 `AudioNullFix` | `AudioNullFix=1` | Pure `.text` 33-byte AOB (`0x009CF281` Retail / `0x0096D821` Steam) | Guards `rw::audio` async stream worker-thread null dereference (`[esi+0x1AC] == NULL`) |

## Safety & Audit Invariants
1. Every inline code hook verifies 12 expected bytes and `RangeReadable` before patching.
2. 5-byte JMPs at 8-byte-aligned entries use atomic `lock cmpxchg8b` (`AtomicWriteJmp`).
3. Multi-hook data-structure migrations always patch the sole writer (`Insert`) **last**, with full legacy fallback in all consumers.
4. Every major DLL change is jointly audited by **Kimi k3.2 flash high** (`dsh-deepseek-flash`) and **GPT low** (`codex-astra-6.3-low`) to **0 P0 / 0 P1** and live verified at 4K UltraHigh on `TS-ASTATION` + dual-machine LAN (`desync = 0`).
