# RA3Fix v4.6.0 — Red Alert 3 (1.12 零售/Steam 双版) + Corona Mod 4K 性能优化、局域网修复与防崩补丁

本工作区（`D:\MyProjects\AI\0_Workbench\ra3fix_v3\`）面向 **Red Alert 3 v1.12（自动识别 Retail/Origin `0x4A53BB67` 与 Steam `0x50185C01` 双版本）+ 日冕 Mod (Corona 3.259)**，通过 `d3d9.dll` 代理层实现 4K 超高画质大兵团全链路性能优化（F1–F33）、防崩保护（音频空指针 / `Team` UAF / 空对象指针）、无死锁线程挂起热补丁、拓扑自适应 CPU 绑核、DXVK 链式加载、局域网多网卡修复与扩展规则同步，经 **Kimi K3.2 Flash high + DeepSeek V4.1 Flash high 双重独立审计** 签收通过（**0 P0 / 0 P1**）。

## 1. 核心特性总览（v4.6.0）

- **双版本自动识别 + 三重防崩 + 启动无死锁**：自动匹配 Retail/Origin 与 Steam 版 `RA3_1.12.game` 地址表，并对 `E8` CALL 目标实施严格签名校验；集成 `AudioNullFix`（F19）、`TeamUafFix`（F23，根治 `Team::~Team()` `0xDDDDDDDD` UAF）、`ObjLookupNullFix`（F24）以及基于 `NtQuerySystemInformation` 的无死锁热补丁挂起。
- **Phase 4C + v4.6 后期大兵团确定性优化套组（100% Bit-Exact）**：
  - `PfOverlapOpt`（F14A/B，64×64 分块版本 + 脏跳过，Retail/Steam 双端）、`AStarOpt`（F20）、`PfStrategyPoolOpt`（F21）、`HashOpt`（F11 + F11B `eastl::hash_map::find`）；
  - `GridScanOpt`（F27）、`AIGroupOpt v3`（F29）、`QuadtreeQueryOpt`（F30：Retail 端为保序扁平阴影数组 v3 + 切图静默重武装 + 仿真线程属主锁存，Steam 端为 v2 批预取链表）、`WeaponTargetScanOpt v2`（F31）、`AllyAssistTargetOpt v3`（F32）、`TeamIdleGroupOpt`（F33）；
  - INI 门控行为变更项默认关闭以保障纯原版联机锁步一致：`PfQueueExpand=0`（F25，`PfQueueQ2PerFrame=2`）、`PathBackoff=0`（F22，联机自动旁路）、`LanExtRule=0`（F17）。
- **通用拓扑自适应 CPU 绑核 (`BindCCD0=1` + `AffinityMask=0`)**：使用 `GetLogicalProcessorInformationEx` + `GetProcessGroupAffinity` 动态识别拓扑（单组 ≤32 逻辑核下生效，>32 线程或多组自动交还 OS 调度）：Intel 大小核自动绑 P-Core；AMD 多 CCD / 3D V-Cache 优先绑最大 L3 域（同容量选 CCD0）；单 L3 CPU 自动跳过；支持 `AffinityMask` 手动覆盖。
- **Phase 1–4B 基础优化与局域网修复**：`SapPairOpt`（F12）、`ActivePairOpt`（F16，524,288 节点 + 16 宽 SSE2）、`ObjFilterOpt`（F18，SSE2 对象过滤器）、`LanNicFix`（F15，多网卡物理优先与定向广播）。

## 2. 目录结构与核心文件

| 文件 | 用途 |
| :--- | :--- |
| `d3d9proxy.cpp` | 核心代理 DLL 源码（x86, MSVC `/O2 /MT /LD`，v4.6.0），输出 `d3d9.dll`（246,272 字节） |
| `d3d9.def` | 导出表（`Direct3DCreate9`, `Direct3DCreate9Ex`） |
| `build.ps1` | PowerShell 编译脚本（VS2022 Community MSVC 14.44 x86 + WinSDK 10.0.26100.0） |
| `build_vs.bat` | 批处理编译脚本（自动探测 VS2022 Community / VS2019 BuildTools x86） |
| `tools/ra3_lan_cli.py` | 局域网双机监听、伪 Peer 广播与 `RA3EXTR1` 扩展规则发包/校验 CLI |
| `RA3Fix.ini.template` | 配置文件模板（部署至 `<RA3>\Data\RA3Fix.ini`，与代码默认值逐项对齐） |
| `安装说明.txt` | 面向联机好友的 v4.6.0 安装、校验与日志反馈说明 |
| `CHANGELOG.md` / `docs/ARCHITECTURE.md` | 完整版本变更记录、F1–F33 Hook 地址表与 20 分钟压测数据 |
| `docs/PHASE4C_5_RESEARCH_AND_ROADMAP.md` | Phase 4C/4D/5 调研与 V5 路线图 |

## 3. 编译与部署流程

1. **编译**：
   ```powershell
   cd D:\MyProjects\AI\0_Workbench\ra3fix_v3
   cmd /c build_vs.bat
   ```
   确认 0 error / 0 warning，输出 `d3d9.dll`（246,272 字节，`/MT` 静态 CRT，无额外 VC 运行库依赖）。
2. **部署**：
   - 将 `d3d9.dll` 复制到 `D:\Games\Red Alert 3\Data\d3d9.dll`（游戏目录内可保留 `d3d9_dxvk.dll` 供 `ChainDXVK=1` 链式加载；`CrashDiag=1` 已自动优先加载系统 `System32\dbghelp.dll`，不依赖游戏目录老版 2005 `dbghelp.dll`）。
   - 复制 `RA3Fix.ini.template` 为 `D:\Games\Red Alert 3\Data\RA3Fix.ini`。
3. **日常与联机安全配置**（v4.6.0 推荐模板，所有锁步/优化键与代码默认值 1:1 对齐）：
   ```ini
   [RA3Fix]
   ChainDXVK=1
   BindCCD0=1
   AffinityMask=0
   HighPriority=1
   EnableSMFix=1
   PathfindOpt=1
   HashOpt=1
   SapPairOpt=1
   AllocBinOpt=0
   PfOverlapOpt=1
   AStarOpt=1
   PfStrategyPoolOpt=1
   PfQueueExpand=0
   PfQueueQ2PerFrame=2
   GridScanOpt=1
   HeapSortOpt=0
   PathBackoff=0
   LanNicFix=1
   LanFilterVirtual=1
   LanBindIP=
   LanExtRule=0
   ActivePairOpt=1
   AIGroupOpt=1
   QuadtreeQueryOpt=1
   WeaponTargetScanOpt=1
   AllyAssistTargetOpt=1
   TeamIdleGroupOpt=1
   ObjFilterOpt=1
   AudioNullFix=1
   TeamUafFix=1
   ObjLookupNullFix=1
   DesyncLog=1
   CrashDiag=1
   HangWatchdogSec=20
   PerfLog=0
   LuaBench=0
   AptLog=0
   AptCli=0
   ```
   > **注意**：`RA3Fix.log` 为追加写入；验证多次运行结果时应只读取文件末尾若干行。多人模式（`gameMode ∈ {1,4,6,7}`）下已硬拦截 `LuaBench`、对局中 `AptCli` 与 `PathBackoff`。`DesyncLog=1` 仅安全挂载逐帧 CRC 环形缓冲（`0x00626782`）与不同步转储（`0x00604498`），**刻意不强制置位 `0x00CE2F5A`（`-verifyClientCRC`）**，避免日冕 Mod 第 0 帧在 `0x0098FAB4` 触发 `XferSave::openBlock` 空指针崩溃。**多人联机时所有玩家应使用同一版 `d3d9.dll` 并保持全部仿真/优化开关一致（尤其 `PfQueueExpand`、`PfQueueQ2PerFrame`、`LanExtRule`、`EnableSMFix`、`PathfindOpt`）。**

## 4. TS-ASTATION 20 分钟 6P 遭遇战实测对比（Retail-1.12，`elapsed_s >= 60.0`）

| 版本 / 压测标签 | 全程均帧 `all` | 末 5 分钟 `l5` | 末 1 分钟 `e1` | `l5_p99` | `e1_p99max` | 备注 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `v46_clean_base_20m` | `20.34` | `10.02` | `7.85` | `135.13 ms` | `160.30 ms` | v4.6 基线 |
| `v46_step2i_20m` (F30 v2) | `21.07` | `11.64` | `9.05` | `133.51 ms` | `170.35 ms` | Steps 2A–2I |
| `v46_steam_merge_20m` (beta.2) | `21.15` | `11.38` | `8.67` | `126.53 ms` | `179.95 ms` | 双端合入 + 签名收紧 |
| **`v46_step2j_r3_20m` (v4.6.0, F30 v3)** | **`21.43`** | **`14.56`** | **`9.50`** | **`107.26 ms`** | **`151.41 ms`** | `shadowHits=127.1M` (`99.99875%`), `0 SKIP` |

> **验证边界说明**：Steam-1.12 全量移植已完成编译与签名校验收紧（F30 在 Steam 端运行 v2），但尚未在 Steam 实机客户端完成运行态冒烟；建议与 Steam 好友联机前先进行一次安装日志与跨端 LAN 冒烟核验。

## 3. 混合自动化开房与压测流程（房间内 `AptCli` + `LuaBench`）

> **边界说明**：当前冷启动（`CoronaLauncher`）仍使用 UI Automation，进入局域网大厅/建房/入房/准备仍需混合 UI 点击；`RA3Apt_cmd.txt` 的 `.done` 文件仅表示主线程已原子认领并入队，不代表目标游戏状态已达成（需结合 `LAN STATUS` 日志核验）。

1. 在 `RA3Fix.ini` 中临时开启 `PerfLog=1`、`LuaBench=1`、`AptCli=1`。
2. 启动游戏进入遭遇战房间后，向 `D:\Games\Red Alert 3\Data\RA3Apt_cmd.txt` 写入指令（`PollAptCliFromPresent` 每 250ms 轮询并重命名为 `.done`，逐条间隔 80ms 调用 `AptDispatch @ 0x008E6340`）：
   ```text
   CallGameFunction|%SetMap?Map=1003
   SLEEP 300
   CallGameFunction|%ToggleCoronaPVE
   SLEEP 300
   CallGameFunction|%SetPlayerTemplate?Slot=0|Template=9
   CallGameFunction|%SetTeam?Slot=0|Team=0
   CallGameFunction|%SetPlayerStatus?Slot=1|Status=4
   CallGameFunction|%SetPlayerTemplate?Slot=1|Template=4
   CallGameFunction|%SetTeam?Slot=1|Team=0
   CallGameFunction|%SetPlayerStatus?Slot=2|Status=4
   CallGameFunction|%SetPlayerTemplate?Slot=2|Template=2
   CallGameFunction|%SetTeam?Slot=2|Team=0
   CallGameFunction|%SetPlayerStatus?Slot=3|Status=4
   CallGameFunction|%SetPlayerTemplate?Slot=3|Template=8
   CallGameFunction|%SetTeam?Slot=3|Team=0
   CallGameFunction|%SetPlayerStatus?Slot=4|Status=4
   CallGameFunction|%SetPlayerTemplate?Slot=4|Template=9
   CallGameFunction|%SetTeam?Slot=4|Team=0
   CallGameFunction|%SetPlayerStatus?Slot=5|Status=4
   CallGameFunction|%SetPlayerTemplate?Slot=5|Template=2
   CallGameFunction|%SetTeam?Slot=5|Team=1
   SLEEP 500
   CallGameFunction|%StartGame
   ```
3. **关键约束**：
   - 日冕 3.259 实测有效阵营 `Template` ID：`2=苏联`、`4=盟军`、`8=旭日帝国`、`9=神州`、`7=随机`。**严禁传入 `1/3/5`**（内部非可选模板，载图刷单位时必在 `0x00605439` 触发 `0xC0000005` 崩溃）。
   - 遭遇战必须至少包含两个不同队伍（`Team=0` 与 `Team=1`），否则开始按钮不可用。
   - `%SetMap?Map=1003` 对应 `【lhy】神战-v2.0__mix_加强版`；`%ToggleCoronaPVE` 写入 `Skirmish.ini` 的 `EXTCOR`（启用阵营拓展）。
4. 进图后使用 `python run_wave.py <数量>` 注入 `RA3Bench_cmd.lua` 刷出铁锤坦克并移动至 `Player_6_Start`，同时用 `python profile_eip.py` 采样主线程 EIP。

## 4. 压测实测对比（v3.2 vs v3.3，`【lhy】神战-v2.0__mix_加强版` 5+1）

| 波次 / 方案 | 平均 FPS (1% Low) | 平均帧时 | 私有内存 | 寻路热点占比 (`0x68ED00` / detour) |
| :--- | :--- | :--- | :--- | :--- |
| Wave 0 基线 · v3.2 DXVK | `8.72` (`5.04–5.33`) | `115 ms` | `1,374 MB` | `0.0%` |
| Wave 0 基线 · v3.2 原生 D3D9 | `9.44–9.76` (`5.28–5.60`) | `103 ms` | `1,567 MB` | `0.0%` |
| Wave 3 (+500) · v3.2 DXVK (`PathfindOpt=0`) | `1.37` (`1.30–1.31`) | `730 ms` | `1,436 MB` | `32.8%`（占游戏本体 CPU `80.3%`） |
| Wave 3 (+500) · v3.2 原生 D3D9 | `1.47` (`1.45`) | `680 ms` | `1,624 MB` | `40.6%` |
| Wave 3 (+500) · **v3.3 DXVK (`PathfindOpt=1`)** | **`1.60–1.72`** (`1.14–1.20`) | **`581–625 ms`** | **`1,343 MB`** | **`15.0%`**（提前退出 `19.85M` 次 / 未命中 `6` 次） |

- **DXVK** 比原生 D3D9 稳定节省 **190–280 MB** 32 位私有内存，对防止长局 4 GB 虚拟地址耗尽（OOM）至关重要。
- **PathfindOpt (`0x0068ED00`)** 在 +500 单位高压下将寻路热点 CPU 占比砍半（`32.8% -> 15.0%`），平均帧率提升 **+22.6%**，且 99.99997% 命中提前退出，联机锁步 100% 等价。
- 剩余主线程耗时主要位于 `ntdll.dll`（同步/等待 `74.0%`）及游戏其余小分散函数（单项 `<1.0%`）。
