# RA3Fix Architecture & Hook Map

Proxy DLL: `d3d9.dll` (32-bit x86 MSVC `/O2 /MT /LD`, chain-loads `d3d9_dxvk.dll` or system `d3d9.dll`).
Target binary: `RA3_1.12.game` (Retail/Origin `0x4A53BB67` & Steam `0x50185C01`, ImageBase `0x00400000`, optional 4GB LAA patch at file offset `0x126`).

## Feature & Hook Summary

| Feature | Config Key | Target VAs (`RA3_1.12.game` / Win32) | Purpose |
| :--- | :--- | :--- | :--- |
| F1–F11 | Core / DXVK / Topology Affinity / Perf / Diag | D3D9 proxy + `GetLogicalProcessorInformationEx`/`GetProcessGroupAffinity` (`BindCCD0` + `AffinityMask`) + `RA3Fix_perf.csv` + `RA3Bench_cmd.lua` + `RA3Apt_cmd.txt` + `NtQuerySystemInformation` deadlock-free thread suspension | 4K DXVK chain, universal topology-aware CPU affinity (hybrid Intel P-cores / AMD multi-L3 & 3D V-Cache / manual `AffinityMask`), crash minidump, hang watchdog, telemetry, CLI Lua/Apt automation |
| F11B `HashLookupOpt` (24B) | `HashOpt=1` | `0x00869D00` (Retail) / `0x008A78F0` (Steam) | Bit-exact fastmod for `eastl::hash_map::find` (`next @ +0x24`) |
| F12 `SapPairOpt` | `SapPairOpt=1` | `0x00997C20`, `0x00997C60`, `0x00997CD0`, `0x00998250` | BroadPhase Table #1 (`BP+0x18`) 262,144-bucket hash |
| F13 `AllocBinOpt` | `AllocBinOpt=0` | `0x00A6CD00`, `0x00A6E52B` | Optional engine allocator O(1) large-bin link & scan |
| F14A/B `PathfindOverlapOpt` | `PfOverlapOpt=1` | `0x00693000` (+ 64×64 per-chunk mutators & dirty-skip), `0x0068EC39` | `CheckGoalOverlap` 16,384-slot 64B-aligned SSE2 per-chunk generation cache + skip dup lookup (Retail & Steam) |
| F15 `LanNicFix` | `LanNicFix=1` | `ws2_32!gethostbyname`, `ws2_32!sendto`, `ws2_32!bind` | Physical NIC ranking, LAN `bind` steering (`8086..8093`), directed subnet broadcast |
| F16 `ActivePairOpt` | `ActivePairOpt=1` | `0x00998010` (naked `ECX` thunk), `0x009980E0`, `0x009982B0`, `0x009985E0`, `0x00997D60`, `0x00998330` | BroadPhase Table #2 (`BP+0xAE10`) 65,536-bucket + 524,288-node 64B dense array + L1 `states[]` 16-wide SSE2 fast-skip + prefetch |
| F17 `LanExtRule` | `LanExtRule=0` | `ws2_32!recvfrom`, `ws2_32!sendto`, `EnhancerCorona.dll` (`0x47345C` mtx, `0x2E3D15`/`0x2E3D79`, `0x1932C0`/`0x19AC60`, `0x47A774`) | Optional Corona Mod extended rules in LAN lobbies + 48B `RA3EXTR1` UDP sideband sync (frame-0 only, `g_extRuleApplyLock` serialized) |
| F18 `ObjFilterOpt` | `ObjFilterOpt=1` | `0x004DC740`, `0x004D9280`, `0x004E39C0` (`KindOf`/`Status`/`TestObject`) | Lockstep-safe SSE2 `ObjectFilter` bitmask acceleration |
| F19 `AudioNullFix` | `AudioNullFix=1` | Pure `.text` 33-byte AOB (`0x009CF281` Retail / `0x0096D821` Steam) | Guards `rw::audio` async stream worker-thread null dereference (`[esi+0x1AC] == NULL`) |
| F20 `AStarOpt` | `AStarOpt=1` | `0x006969D0`, `0x0068AA20`, `0x0068D340` (Retail + Steam port) | Bit-exact O(K) OpenClear, coalesced ClosedClear, SSE2 512-ring QueueDedup |
| F21 `PfStrategyPoolOpt` | `PfStrategyPoolOpt=1` | `0x006A2350` (Retail + Steam port) | Bit-exact 8-slot lock-free strategy pool + Open Heap vector capacity reuse |
| F22 `PathBackoff` | `PathBackoff=0` | `0x0069D8CE` (Retail + Steam port) | INI-gated deterministic congestion backoff (hard-bypassed in MP) |
| F23 `TeamUafFix` | `TeamUafFix=1` | `0x0084EC65` Retail / `0x0088CCA5` Steam (+ 23A–D, 23F AOB guards) | Root-cause fix for `Team::~Team()` `0xDDDDDDDD` UAF + defense-in-depth guards |
| F24 `ObjLookupNullFix` | `ObjLookupNullFix=1` | Pure `.text` AOB (`0x00845F7C` Retail / `0x00883FEC` Steam) | Guards `NULL` `Object*` after `findObjectByID` (`0x00000374` crash) |
| F25 `PfQueueExpand` | `PfQueueExpand=0` | `Path_Manager` q1/q2 rings (Retail + Steam port) | INI-gated behavior-changing 512 -> 4096 ring expansion + configurable `PfQueueQ2PerFrame` |
| F27 `GridScanOpt` | `GridScanOpt=1` | `0x009902A0` (Retail + Steam port) | Bit-exact circle-grid broadphase scanline linker |
| F28 `HeapSortOpt` | `HeapSortOpt=0` | `_Push_heap` / pair sort (Retail + Steam port) | Optional bit-exact inlined `_Push_heap` + 64-bit pair copy |
| F29 `AIGroupOpt` (v3) | `AIGroupOpt=1` | `AIGroup::add`/`remove`/`size` (Retail + Steam port) | Bit-exact O(1) `AIGroup::remove` shadow map + O(1) `size==1` check |
| F30 `QuadtreeQueryOpt` | `QuadtreeQueryOpt=1` | Retail v3: `0x00996AD0` + `0x00994BB0`/`4C70`/`4CF0` + `0x00994690`; Steam v2: `0x00B27D60` | Retail: order-preserving flat cell shadow array + silent re-arm + sim-thread owner latch; Steam: batched live-link v2 |
| F31 `WeaponTargetScanOpt` (v2) | `WeaponTargetScanOpt=1` | `0x006F7D90` (Retail + Steam port) | Bit-exact devirtualized weapon target scan + prefetch + all-zero early-out |
| F32 `AllyAssistTargetOpt` (v3) | `AllyAssistTargetOpt=1` | `0x006FC780`, `0x00837BA4` (Retail + Steam port) | Bit-exact `Object::getCurrentVictim` + hoisted ally loop |
| F33 `TeamIdleGroupOpt` | `TeamIdleGroupOpt=1` | `0x0070CAC0` (Retail + Steam port) | Bit-exact O(1) `AIGroup` reuse in `TeamIdleCheck` |

## Safety & Audit Invariants
1. Every inline code hook verifies expected prologue bytes, `RangeReadable`, and strict `E8` CALL rel32 target validation (`CheckRel32Target` / `CheckRel32TargetOrExec`) before patching.
2. 5-byte JMPs at 8-byte-aligned entries use atomic `lock cmpxchg8b` (`AtomicWriteJmp`); multi-byte patches run under deadlock-free `NtQuerySystemInformation` thread suspension (`SuspendOtherThreadsAndPatch`).
3. Multi-hook data-structure migrations always patch the sole writer (`Insert`) **last**, with full legacy fallback in all consumers.
4. Every major DLL change is independently dual-audited by **Kimi K3.2 Flash high** and **DeepSeek V4.1 Flash high** to **0 P0 / 0 P1** and regression-benchmarked on `TS-ASTATION` (20-minute 6P Skirmish).
