# RA3Fix Changelog

Target: Command & Conquer: Red Alert 3 v1.12 (`RA3_1.12.game` — Retail/Origin & Steam dual-build auto-detection) + Corona Mod 3.259 (`EnhancerCorona.dll`).

## v4.6.1 (2027-01-02) — DrawModNullFix Hotfix & PerfLog Default On
- **Feature 34 (`DrawModNullFix=1`, pure `.text` AOB scan, Retail + Steam, 100% Lockstep-Safe)**:
  - Integrates `61cc06e` guarding the late-game `0xC0000005` NULL-pointer dereference reading `[eax+0x04]` (`0x00000004`, Retail `0x0077C853` / Steam `0x007BABF3`) in the `Drawable::DrawModule` model-switch loop, unwinding cleanly to the dual-verified stack-cleanup epilog (`hit - 0x11`).
  - Adds empty-vector guard (`eax == [esp+0x2C]`) and `E8` destructor target code-section validation before patching.
- **Default Telemetry (`PerfLog=1`)**:
  - Enabled `PerfLog=1` by default in `d3d9proxy.cpp` and `RA3Fix.ini.template` so real matches always record `RA3Fix_perf.csv` unless explicitly disabled.

## v4.6.0 (2027-01-01) — Late-Game Deterministic Optimization Suite (F27–F33, F30 v3) + Retail/Steam Unified Port
- **Feature 30 (`QuadtreeQueryOpt=1`, Step 2J v3 on Retail / v2 on Steam, 100% Bit-Exact)**:
  - Retail-1.12 upgrades `QuadtreeQueryImpl` (`0x00996AD0`) to an order-preserving flat cell shadow array (`InsertIntoQuadtree` `0x00994BB0`, `RemoveFromQuadtree` `0x00994C70`, `ClearQuadtree` `0x00994CF0`) with silent map-transition re-arm, Render!=Sim simulation-thread owner latch, and exact x87 80-bit `Dist2DSq` (`0x00994690`).
  - Steam-1.12 runs `QuadtreeQueryOpt v2` (`0x00B27D60` batched live-link traversal; Steam F30 v3 deferred to `v4.6.1`).
- **Steps 2A–2I Deterministic Late-Game Optimizations (100% Bit-Exact, Retail + Steam Unified)**:
  - **Feature 27 (`GridScanOpt=1`)**: Circle-grid broadphase scanline linker optimization.
  - **Feature 28 (`HeapSortOpt=0`)**: Optional inlined `_Push_heap` + 64-bit pair copy (disabled by default).
  - **Feature 29 (`AIGroupOpt=1`, v3)**: O(1) `AIGroup::remove` shadow map + O(1) `size==1` check.
  - **Feature 31 (`WeaponTargetScanOpt=1`, v2)**: Devirtualized target scan + prefetch + all-zero early-out.
  - **Feature 32 (`AllyAssistTargetOpt=1`, v3)**: `Object::getCurrentVictim` fast path + hoisted ally target loop.
  - **Feature 33 (`TeamIdleGroupOpt=1`)**: O(1) `AIGroup` reuse in `TeamIdleCheck`.
- **Steam-1.12 Full Port & E8 CALL Signature Tightening (`d37809e`, `48d52ad`, `c9fdbea`)**:
  - Ported `F11B`, `F14A` (64×64 chunked + dirty-skip), `F20 AStarOpt`, `F21 PfStrategyPoolOpt`, `F22 PathBackoff`, `F25 PfQueueExpand`, and `F27–F33` to Steam-1.12 (`0x50185C01`).
  - Restricted `CheckRel32Target` to `0xE8` CALL only and added `CheckRel32TargetOrExec` (exact VA on Retail, committed executable page on Steam) across F22/F29/F30/F33.
- **Configuration & Documentation Alignment**:
  - Aligned `RA3Fix.ini.template` 1:1 with `d3d9proxy.cpp` code defaults (`AllocBinOpt=0`, `PfQueueExpand=0`, `PfQueueQ2PerFrame=2`, `HeapSortOpt=0`, `PathBackoff=0`, `LanExtRule=0`), added F25–F33 keys, and removed the obsolete `0x00CE2F5A` `-verifyClientCRC` claim (which crashes Corona frame 0 at `0x0098FAB4`).
- **Verification & Release Status**:
  - Dual-audited by **Kimi K3.2 Flash high** + **DeepSeek V4.1 Flash high** (**0 P0 / 0 P1**); VS x86 build **0 error / 0 warning**.
  - **TS-ASTATION 20-minute 6P Skirmish (`elapsed_s >= 60.0`, Retail-1.12, `PfQueueExpand=0, q2=2`)**:
    - `v46_clean_base_20m`: `all=20.34`, `l5=10.02`, `e1=7.85`, `l5_p99=135.13 ms`, `e1_p99max=160.30 ms`
    - `v46_steam_merge_20m` (F30 v2): `all=21.15`, `l5=11.38`, `e1=8.67`, `l5_p99=126.53 ms`, `e1_p99max=179.95 ms`
    - `v46_step2j_r3_20m` (**v4.6.0**, F30 v3): **`all=21.43`**, **`l5=14.56`**, **`e1=9.50`**, **`l5_p99=107.26 ms`**, **`e1_p99max=151.41 ms`** (`shadowHits=127,140,144`, hit rate `99.99875%`, `genBreaks=0`, `disabled=0`, 0 SKIP / 0 WARN / 0 ERROR).
  - **Artifact**: `d3d9.dll` (`246,272` bytes, SHA-256 `2F45D1D1AF287BFD602E28CD41F1547EE188AF59C5B726D8F7BED30E290FC909`).
  - **Known Verification Caveats**: (1) Steam-1.12 runtime hooks are ported and signature-hardened but have not yet been smoke-tested on a live Steam `RA3_1.12.game` client (treat Steam runtime as beta until verified); (2) full dual-machine LAN regression with `DesyncLog=1` (`Feature9 installed`) is recommended before extended competitive LAN play.

## v4.5 (2026-12-29) — Plan A (`F11B` + `F14A` Dirty-Skip) & Plan B (`F25 PfQueueExpand`)
- **Feature 11B (`HashOpt=1`, 100% Bit-Exact)**: Fastmod optimization for `eastl::hash_map::find` (`next @ +0x24`, Retail `0x00869D00` / Steam `0x008A78F0`).
- **Feature 14A Dirty-Skip (`PfOverlapOpt=1`, 100% Bit-Exact)**: Skips redundant chunk generation bumps when cell occupancy is unchanged.
- **Feature 25 (`PfQueueExpand=0`, `PfQueueQ2PerFrame=2`, INI-gated Behavior-Changing)**: Optional 512 -> 4096 `Path_Manager` q1/q2 ring expansion with O(1) dedup and configurable Q2 per-frame budget (off by default for vanilla MP lockstep compatibility).

## v4.4 (2026-12-27 / 2026-12-28) — Phase 4C Tier 1 & Tier 2 Pathfind Opts + `TeamUafFix` & `ObjLookupNullFix` + Startup Deadlock Fix
- **Startup Deadlock Fix (`SuspendOtherThreadsAndPatch`)**:
  - Replaced `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)` (whose second convergence snapshot ran while all other threads were suspended, deadlocking on `ProcessHeap`/`LdrpLoaderLock` when cold-boot NVIDIA Vulkan/DXVK init threads held user-mode locks) with direct `ntdll!NtQuerySystemInformation(SystemProcessInformation)` into a pre-allocated `VirtualAlloc` buffer (`QueryProcessThreadIdsNoAlloc`), touching zero user-mode locks or allocations while threads are suspended.
- **Feature 20 (`AStarOpt=1`, Retail-only, 100% Bit-Exact)** & **Per-Chunk `PfOverlapOpt=1`**:
  - A* Open Clear $O(K\log K) \to O(K)$ (`0x006969D0`), A* Closed Clear coalesced reset (`0x0068AA20`), `Path_Manager` 512-ring queue SSE2 dedup (`0x0068D340`).
  - Upgraded `PfOverlapOpt=1` to 64×64 per-chunk (16×16 cell) versioning (`g_pfChunkGen[4096]`) covering all 5 cell mutators on Retail (with transparent global-gen fallback on Steam / `PfOverlapOpt=2`), lifting `scenario_g_heavy` cache hit rate to **98.9%–99.0%**.
  - `ActivePairOpt` (`Feature 16`): `ACT_MAX_NODES` headroom expanded `262144 -> 524288` with atomic pre-count migration fix.
- **Feature 21 (`PfStrategyPoolOpt=1`, Tier 2A, Retail-only, 100% Bit-Exact)**:
  - 8-slot lock-free CAS strategy pool + Open Heap `std::vector` capacity reuse (capped at `<= 4096` ptrs = 16 KiB) at `0x006A2350`, reaching **99.1% Open Heap reuse** (`poolHits=116 heapReuse=115 fallback=0`) on `scenario_g_heavy`.
- **Feature 22 (`PathBackoff=0`, Tier 2B, Retail-only, INI-gated Behavior-Changing)**:
  - Deterministic `(ObjectID, m_frame, occA >= PathBackoffQueueMin)` callsite hook at `0x0069D8CE` with hard `IsMultiplayerMode` bypass (never active in multiplayer) and direct `theGameLogicVA` read.
- **Feature 23 (`TeamUafFix=1`, dual-build + pure `.text` AOB scan, 100% Lockstep-Safe)**:
  - Fixes the engine `Team*` Use-After-Free crash in `Team::has1F8` (Steam `0x0087AC68` / Retail `0x0083CBB8`) and `Team::getRelationship` (Steam `0x00889C3C` / Retail `0x0084BC00`) reading `0xDDDDDDED` on script-heavy maps (e.g., Zion).
  - **Root-cause fix (`23E`)**: Patches the `Team::~Team()` poison site (`0x0088CCA5` Steam / `0x0084EC65` Retail, entry `0x0084EAE0+0x185`, unique 23-byte AOB, patched via `SuspendOtherThreadsAndPatch`) from `mov eax, 0xDDDDDDDD` to `xor eax, eax; nop*3` so freed `Team` memory keeps `+0x1F8/+0x1FC` zeroed, fixing all **38 inlined** `if (team->m_1f8 != 0)` sites across `RA3_1.12.game`.
  - **Defense-in-depth (`23A–23D`, `23F`)**: Guards `Object::getTeam()`, inlined `Module::getTeam()`, `Team::has1F8`, `Team::has1FC`, and `Team::getRelationship()` (falling back cleanly to `Player::getRelationship` / `NEUTRAL`).
- **Feature 24 (`ObjLookupNullFix=1`, pure `.text` AOB scan, 100% Lockstep-Safe)**:
  - Fixes the late-game NULL-pointer dereference reading `0x00000374` (`0x00883FEC` Steam / `0x00845F7C` Retail) when iterating a player's `ObjectID` list (`[ebp+0x12F4..0x12F8]`) and `TheGameLogic->findObjectByID()` returns `NULL` for an already-destroyed object (`EDI == 0`).

## v4.3 (2026-12-27) — Dual-Build Steam/Retail Unlock, `AudioNullFix`, Topology-Aware CPU Affinity & Zero-Click LAN Closed-Loop
- **Dual-Build Auto-Detection (`Retail-1.12` `0x4A53BB67` & `Steam-1.12` `0x50185C01`)**:
  - Added `GameBuildAddrs` lookup table and PE `TimeDateStamp` + byte-prologue auto-selector (`SelectGameBuild`), unlocking **100% of all 18 v4.2 fixes & optimizations** (`SetNext`, `StateMachine UAF`, `PresentWrap`, `PathfindOpt`, `HashLookupOpt`, `SapPairOpt`, `AllocBinOpt`, `PathfindOverlapOpt` + 12 mutators + `dupSkip`, `ActivePairOpt`, `ObjFilterOpt`, `DesyncLog` + CRC ring buffer, `LanNicFix`/`LanExtRule`, `CrashDiag`) on **Steam `RA3_1.12.game`** with zero regression on Retail/Origin builds.
  - Retail and Steam peers can now run the exact same `d3d9.dll` in LAN multiplayer with identical lockstep semantics.
- **Feature 19 (`AudioNullFix=1`, pure `.text` AOB scan)**:
  - Guards the `rw::audio` async stream worker-thread dispatch (`[esi+0x1AC] == NULL`) that caused random skirmish/MP crashes reading `[eax+0x0C]` (`0x0096D821` on Steam / `0x009CF281` on Retail).
  - Locates the dispatch site uniquely via 33-byte AOB signature on both Retail and Steam, safely cleans up the 7 pre-pushed stack arguments (`add esp, 0x1C`), logs the prevented crash, and jumps cleanly to function epilog.
- **Universal Topology-Aware CPU Affinity (`BindCCD0=1` + `AffinityMask=0`, `68bb938`)**:
  - Replaced legacy hardcoded `0xFFFF` (`cpus >= 24`) with `ApplyCpuAffinity()` using `GetLogicalProcessorInformationEx` + `GetProcessGroupAffinity` (strict fail-closed on >32 logical CPUs or multi-group CPUs):
    - Optional manual `AffinityMask` (hex `0xFFFF`/`0x0FFF` or decimal) overrides auto mode, intersected with current process affinity; invalid/truncated values skip pinning.
    - Hybrid Intel (12th–14th Gen / Core Ultra): automatically pins to P-cores (`EfficiencyClass`).
    - Multi-CCD / 3D V-Cache AMD (7900X / 7945HX / 7950X / 7950X3D / 9950X3D): automatically pins to largest L3 cache domain (e.g. 96 MiB 3D V-Cache CCD), tie-breaking deterministically to CCD0.
    - Single-L3 CPUs (e.g. Ryzen 5 5600 / 7800X3D / 9800X3D): skips pinning cleanly.
  - Live-verified on `@luse` (Ryzen 9 7945HX -> `Multi-L3-CCD0`, `0x0000FFFF`) and `TS-ASTATION` (Ryzen 5 5600 -> `single-L3`, skipped); passed Round-3 Kimi k3.2 flash high + GPT low joint review (`0 P0 / 0 P1 / 0 P2`).
- **Zero-Click CLI Dual-Machine LAN Closed-Loop (`@luse` <-> `TS-ASTATION`)**:
  - Verified full zero-click room creation, join, live `EXTRULE` sync (`sw=1, pve=0, ore=1, cheat=2.0, aiCheat=1.5`), native `AsciiString::format` map selection (`[corore]battlebasebeta`), and `RequestGameStart` across **6h 46m / 368,000+ lockstep frames (`desync = 0`, no `RA3Fix_desync_crc.log`)**.
- **Phase 4B Micro-Optimizations (Zero-Lockstep-Risk Hot-Path Tuning)**:
  - `FastModU32` / `FastHashFind` (`HashOpt`): Added `bucketCount == 0` guard and restricted `g_fastDivCache` to non-pow2 divisors (`d > 1`), eliminating pow2 slot pollution and hot-path branches.
  - `PfMemoEntry` / `HookedCheckGoalOverlap` (`PfOverlapOpt`): Preserved `PF_MEMO_SIZE = 16384` (1 MB) with 64-byte cache-line alignment (`__declspec(align(64))`, `sizeof == 64`) and SSE2 8-DWORD key compare (`_mm_load_si128` + `_mm_xor_si128` + `_mm_or_si128`), achieving **99.4%–99.5% hit rate** at 960 units.
  - `ActPairProcessCollisions` (`ActivePairOpt`): Upgraded `states[]` fast-skip from 4-wide to 16-wide SSE2 (`_mm_loadu_si128` + `_mm_cmpeq_epi8` + `_mm_movemask_epi8 == 0xFFFF`), replaced unaligned `DWORD*` cast in 4-wide tail with `memcpy`, and added `_mm_prefetch(&nodes[i + 2u], _MM_HINT_T0)`.
  - **4K UltraHigh A/B on `TS-ASTATION` (3840x2160, RTX 3070 + Ryzen 5 5600)**: `C_shield_tower` (280u) `29.51–29.57 FPS` (`sim_hz 14.83/15.0`, `d3d9.dll` 6.5% -> 6.0%); `+D_combined` (~660u) `16.74–18.33` -> **`18.04–18.69 FPS`** (`p50 67.65–72.77` -> `65.95–67.34 ms`, `p99 76.45–144.67` -> `74.70–88.26 ms`, `sim_hz 9.07` -> `9.22/15.0`); `+300u` (~960u) exclusive CPU drops in `ActivePairOpt` (`5.9%` -> `4.9%`), `HashOpt` (`4.3%` -> `3.5%`), `PfOverlapOpt` (`4.1%` -> `3.8%`).
  - **Verification**: Passed Round-2 Kimi k3.2 flash high + GPT low joint audit (**0 P0 / 0 P1**) + dual-machine 4K LAN lockstep regression (`@luse` 3,359 / `TS-ASTATION` 3,381 frames, live `EXTRULE`, `desync = 0`, no `RA3Fix_desync_crc.log`). Final `d3d9.dll`: `195,072` bytes, SHA-256 `C7D20584F77FA43D9C53DDC430DD5928D57248C13D891B791AA16CB53BB8234E`.
- **Build Toolchain**: Added `build_vs.bat` to auto-detect VS 2022 Community or VS 2019 BuildTools x86 toolchains (alongside `build.ps1` for VS 2022 Community).

## v4.2 (2026-12-26) — Phase 4: SSE2 `ObjectFilter` Acceleration (`ObjFilterOpt`) + Phase 3B Hardening
- **Feature 18 (`ObjFilterOpt=1`)**: Lockstep-safe SSE2 acceleration of `ObjectFilter` hot paths (`0x004DC740` / `0x004D9280` / `0x004E39C0`: `KindOf` / `Status` / `TestObject`) with bit-exact semantic equivalence (100% deterministic in multiplayer).
  - **4K UltraHigh live verification on TS-ASTATION (3840x2160, RTX 3070, 380-unit `D_combined`)**: locked at **30.19–30.30 FPS** (p50 `33.0 ms`, p99 `34.0 ms`, 0 crashes).
- **Feature 17 (`LanExtRule`) & Feature 15B (`HookedBind`) Security/Lockstep Hardening**:
  - Acquires `EnhancerCorona.dll` internal `std::mutex` (`RVA 0x47345C`) via ABI-signature-gated `__cdecl` lock/unlock (`0x2E3D15` / `0x2E3D79`) with `vecBegin`/`vecEnd` bounds & `count <= 256` checks, all-or-nothing 5-slot SSO pre-validation, and post-unlock `syncSW` (`0x1932C0`) / `syncPVE` (`0x19AC60`) refresh of cached globals (`0x47A71C` / `0x47A7A4`).
  - Dedicated `g_extRuleApplyLock` serializing `snapshot -> Enhancer write -> syncSW/syncPVE -> appliedSeq commit` (eliminates Present/recvfrom TOCTOU race).
  - Canonical `originatorIp` carried at `RA3EXTR1` wire offset `40` (covered by SAGE CRC32 over `[0..43]`) for deterministic `(seq, host-order originatorIp)` tie-breaking across multi-NIC / fallback topologies; TX strictly gated on `appliedSeq == seq && seq > 0`; hard frame-0 freeze (`frame > 0` rejects all mutations).
  - `HookedRecvfrom` scoped to `SO_TYPE == SOCK_DGRAM` LAN ports `8086..8093`, bypasses `MSG_PEEK`/NULL `from`/`fromlen`, SEH-protects all `from`/`fromlen` accesses, and probes once after 16 consecutive sideband packets with `*fromlen` restoration.
  - `HookedBind` restricts fallback strictly to `WSAEADDRNOTAVAIL` and restores `WSASetLastError(wsaErr)` after logging.
  - `tools/ra3_lan_cli.py`: strict numeric/length validation matching C++ `IsValidRuleNumStr`, `originator_ip` encode/decode, `--only-ext-rule`, `--repeat >= 1` / `--interval >= 0` guards on both `ext-rule` and `announce-peer`, `time.monotonic()` timing.
- **Audit**: Kimi k3.2 flash high — Feature 18 Round 1 (`job-20261226-043733-3d125a7d4b5a57fca12e446c2eb6fb17`) **`SIGN-OFF: PASS` (0 P0 / 0 P1)**; Feature 17 + 15B + CLI Round 3 (`job-20261226-050856-e1b92ccc516b5707f21692b74ef94349`) **`SIGN-OFF: PASS` (0 P0 / 0 P1)**.

## v4.1 (2026-12-26) — Phase 3A Dual-Machine Closed-Loop + Phase 3B: LAN Extended Mode (`LanExtRule`)
- **Feature 15B (`HookedBind`)**: Hooks `ws2_32!bind` on LAN ports `8086..8093` to steer `INADDR_ANY`/loopback/virtual-NIC binds onto the selected physical LAN IP (`LanBindIP` or top-ranked physical NIC).
- **Phase 3A Dual-Machine Closed-Loop Verification (`TS-ASTATION` `192.168.31.35` <-> `@luse` `192.168.31.145`)**:
  - Verified bidirectional RA3 LAN UDP 8086 discovery & `LusePeer01` room announcement via `tools/ra3_lan_cli.py`.
- **Feature 17 (`LanExtRule=1`)**: Brings Corona Mod BattleNet extended rules (`DisableSuperWeapon`, `CoronaPVE`, `ScatterOre`, `CheatMultiplier`, `AICheatMultiplier`) to LAN lobbies via `RA3Fix.ini`, `AptCli EXTRULE` commands (`STATUS`/`RESET`/`SW=`/`PVE=`/`Ore=`/`Cheat=`/`AICheat=`), and 48-byte `RA3EXTR1` UDP sideband sync piggybacked on LAN UDP `8086..8093` broadcasts. Dual-machine RX + TX verified live on `TS-ASTATION` <-> `@luse`.

## v4.0 (2026-12-26) — Phase 2: BroadPhase Table #2 (`ActivePairOpt`)
- **Feature 16 (`ActivePairOpt=1`)**: Replaced BroadPhase Table #2 (`ActivePairTable` @ `BP+0xAE10`, 1,171-bucket linked list consuming 22%–25% CPU at 4K UltraHigh) with:
  - 65,536-bucket avalanche hash (`ACT_EXT_MAGIC0=0x52413352u`, `ACT_EXT_MAGIC2=0xA55A3352u`).
  - 64-byte cache-line-packed `ActivePairNode` dense array (`VirtualAlloc` 16 MB reserve, 4,096-node incremental commit).
  - Parallel L1-resident `BYTE states[262144]` with 4-wide (`0x02020202u`) skip for ignored pairs (`state == 2`).
  - O(1) doubly-linked hash unlink + dense swap-remove (or tombstone `state=3` during `iterating` + post-loop compaction).
  - Bit-exact IEEE-754 normal negation (`-0.0f - normal[k]`, `subss` matching `[0x00BE91A8]`).
  - `__declspec(naked) ActPairUpdateDirty` thunk preserving `ECX` for MSVC LTCG caller `0x00999012 -> 0x00999017 (0x00998880)`.
- **Hooked RVAs (all 6 Table #2 entry points)**: `0x598010` (`UpdateDirty`, 6B), `0x5980E0` (`ProcessCollisions`, 5B), `0x5982B0` (`Remove`, 5B), `0x5985E0` (`Insert`, 10B, patched last), `0x597D60` (`Clear`, 7B), `0x598330` (`Destroy`, 5B).
- **4K UltraHigh A/B on TS-ASTATION (3840x2160, RTX 3070)**:
  - `A_slava` (225u): `15.6–18.9` -> **`24.7–26.2 FPS` (+45%)**, 1% low `8.4–8.7` -> **`19.9–20.8` (+138%)**, Table #2 CPU `14.8%` -> **`0.0%`**.
  - `B_sukhoi_airfield` (404u): `16.8–18.7` -> **`20.5–21.6 FPS` (+20%)**, 1% low `8.1–12.3` -> **`17.5–17.7` (+65%)**, GPU `29%` -> **`42%`**, Table #2 CPU `19.2%` -> **`0.0%`**.
  - `C_shield_tower` (564u): `11.1–14.3` -> **`16.8–17.1 FPS` (+45%–51%)**, 1% low `3.9–8.1` -> **`12.7–13.1` (+60%–220%)**, GPU `26%` -> **`37%`**, Table #2 CPU `20.8%` -> **`0.0%`**.
- **Audit**: Kimi k3.2 flash high (`job-20261226-015049-ee15e79dfc1cb4a695f610a507a89f8f`) — **`SIGN-OFF: PASS` (0 P0 / 0 P1)**, isolated rebuild `.text` SHA-256 bit-identical (`8215b30564a1fb7f...`).

## v3.9 (2026-12-26) — Phase 3A: LAN Multi-NIC Discovery Fix (`LanNicFix`)
- **Feature 15 (`LanNicFix=1`)**: Hooks `ws2_32!gethostbyname` and `ws2_32!sendto`:
  - Ranks UP IPv4 adapters preferring physical NICs with default gateway over virtual/VPN/loopback adapters (`Tailscale`, `Npcap`, `VMware`, `Hyper-V`, `WSL`, etc.).
  - Redirects `255.255.255.255` LAN discovery broadcasts to the selected physical NIC's subnet directed broadcast (e.g. `192.168.31.255`).
  - Supports optional `LanBindIP=` override in `RA3Fix.ini`.
- **Audit**: Kimi k3.2 flash high (`job-20261226-012008-000b7d9ce3925c892e4a83849a9731ae`) — **`SIGN-OFF: PASS` (0 P0 / 0 P1)**.
- **Status**: Single-machine NIC selection verified on TS-ASTATION; dual-machine LAN broadcast/discovery closed-loop verification in progress.

## v3.8 (2026-12-25) — Phase 1: Pathfinding Overlap Memoization (`PathfindOverlapOpt`)
- **Feature 14A (`0x00693000`)**: Generation-counter memoization for `CheckGoalOverlap` with all 12 cell-list mutators hooked (`99.2%` hit rate in 564-unit combat).
- **Feature 14B (`0x0068EC39`)**: Skip redundant duplicate lookup in `sub_68E960`.
- **Audit**: Kimi k3.2 flash high — **`SIGN-OFF: PASS` (0 P0 / 0 P1)**.

## v3.6–v3.7 — Phase 1: BroadPhase Table #1 (`SapPairOpt`) & Allocator (`AllocBinOpt`)
- **Feature 12 (`SapPairOpt`)**: 262,144-bucket hash replacement for BroadPhase Table #1 (`0x00997C20`/`00997C60`/`00997CD0`/`00998250`), eliminating the 84% CPU stall in 430+ unit battles.
- **Feature 13 (`AllocBinOpt`)**: O(1) large-bin link + scan (`0x00A6CD00`/`0x00A6E52B`).
- **Features 1–11**: DXVK chain-loading, 4K stability, CCD0 affinity, priority boost, shader/SM fix, pathfind/hash micro-opts, crash minidump + 20s watchdog, perf CSV logger, Lua bench bridge, Apt CLI bridge.
