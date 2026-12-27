# RA3Fix v4.3 — Red Alert 3 (1.12 零售/Steam 双版) + Corona Mod 4K 性能优化、局域网修复与扩展规则同步

本工作区（`D:\MyProjects\AI\0_Workbench\ra3fix_v3\`）面向 **Red Alert 3 v1.12（自动识别 Retail/Origin `0x4A53BB67` 与 Steam `0x50185C01` 双版本）+ 日冕 Mod (Corona 3.259)**，通过 `d3d9.dll` 代理层实现 4K 超高画质大兵团性能优化、双防崩保护、拓扑自适应 CPU 绑核、DXVK 链式加载、局域网多网卡修复、局域网日冕扩展模式规则同步、零点击 CLI 联机与 Lua 压测，并经 **Kimi k3.2 flash high + GPT low 双重独立审计** 签收通过（**0 P0 / 0 P1**）。

## 1. 核心特性总览（v4.3）

- **双版本自动识别 + 音频空指针防崩 (`AudioNullFix=1`)**：自动匹配 Retail/Origin 与 Steam 版 `RA3_1.12.game` 地址表（同一份 `d3d9.dll` 跨平台联机锁步一致）；新增纯 `.text` AOB 特征定位的 `rw::audio` 异步流空指针防崩（Feature 19）。
- **通用拓扑自适应 CPU 绑核 (`BindCCD0=1` + `AffinityMask=0`)**：使用 `GetLogicalProcessorInformationEx` + `GetProcessGroupAffinity` 动态识别拓扑（单组 ≤32 逻辑核下生效，>32 线程或多组自动交还 OS 调度）：Intel 大小核自动绑 P-Core；AMD 多 CCD / 3D V-Cache 优先绑最大 L3 域（如 7950X3D/9950X3D 的 96 MiB 3D V-Cache CCD），同容量确定性选 CCD0；单 L3 CPU（如 5600/7800X3D/9800X3D）自动跳过；支持 `AffinityMask` 手动十六进制/十进制覆盖。
- **Phase 1 — 寻路、碰撞表 #1 与内存分配器优化**：`SapPairOpt`（262,144 桶 Hash 替代 `0x00997C40` 84% CPU 瓶颈）、`AllocBinOpt`（O(1) 大块分配）、`PathfindOpt` + `PfOverlapOpt`（`CheckGoalOverlap` 12 处写入口代际缓存，564 单位命中率 99.2%）。
- **Phase 2 — BroadPhase 碰撞表 #2 优化 (`ActivePairOpt=1`)**：65,536 桶雪崩哈希 + 64B 缓存行致密数组 + L1 并行 `states[]` 4 宽快跳（Phase 4B 已升级为 16 宽 SSE2），彻底消除 22%–25% CPU 热点，4K UltraHigh 实测帧率 **+45%～+51%**，1% Low **+65%～+220%**。
- **Phase 3A — 局域网多网卡发现修复 (`LanNicFix=1`)**：Hook `ws2_32!gethostbyname` / `sendto` / `bind`，自动屏蔽虚拟网卡（Tailscale/WSL/Hyper-V/VMware/VPN 等）、优先物理局域网网卡并将 `255.255.255.255` 广播定向到目标子网；配套 `tools/ra3_lan_cli.py` 与 `tools/run_lan_closedloop.ps1` 实现零点击双机联机闭环（实测 6h46m / 368,000+ 帧 `desync = 0`）。
- **Phase 3B — 局域网日冕扩展模式同步 (`LanExtRule=1`)**：将日冕战网扩展规则（`DisableSuperWeapon` / `CoronaPVE` / `ScatterOre` / `CheatMultiplier` / `AICheatMultiplier`）引入局域网大厅，通过 48 字节 `RA3EXTR1` UDP 边带协议在 8086–8093 广播中自动同步，严格加锁 `EnhancerCorona.dll` 内部 `std::mutex (0x47345C)` 并在解锁后刷新缓存全局量（`0x47A71C`/`0x47A7A4`），`frame > 0` 硬冻结保证联机锁步安全。
- **Phase 4 / 4B — SSE2 对象过滤器加速 (`ObjFilterOpt=1`) + 热路径微优化**：对 `ObjectFilter` 热路径（`0x004DC740` / `0x004D9280` / `0x004E39C0`：`KindOf`/`Status`/`TestObject`）实施锁步等价 SSE2 向量化，并在 Phase 4B 为 `ActivePairOpt`（16 宽 SSE2 `states[]` 快跳 + `_mm_prefetch`）、`PfOverlapOpt`（64B 缓存行对齐 + SSE2 8-DWORD 键比对，960 单位实测 99.4%–99.5% 命中率）与 `HashOpt`（非 2 次幂除数缓存 + `bucketCount==0` 保护）完成零锁步风险微调；4K 380 单位混战稳锁 **30.19–30.30 FPS**，660 单位超重压场景提升至 **18.04–18.69 FPS**（p50 `65.95–67.34 ms`，p99 `74.70–88.26 ms`）。

## 2. 目录结构与核心文件

| 文件 | 用途 |
| :--- | :--- |
| `d3d9proxy.cpp` | 核心代理 DLL 源码（x86, MSVC `/O2 /MT /LD`，v4.3），输出 `d3d9.dll`（195,072 字节） |
| `d3d9.def` | 导出表（`Direct3DCreate9`, `Direct3DCreate9Ex`） |
| `build.ps1` | PowerShell 编译脚本（VS2022 Community MSVC 14.44 x86 + WinSDK 10.0.26100.0） |
| `build_vs.bat` | 批处理编译脚本（自动探测 VS2022 Community / VS2019 BuildTools x86） |
| `tools/ra3_lan_cli.py` | 局域网双机监听、伪 Peer 广播与 `RA3EXTR1` 扩展规则发包/校验 CLI |
| `RA3Fix.ini.template` | 配置文件模板（部署至 `<RA3>\Data\RA3Fix.ini`） |
| `RA3Fix_v4.3_MP_Patch.zip` | 面向联机好友分发的干净补丁包（`d3d9.dll` + `RA3Fix.ini` + `安装说明.txt` + `README.md` + `CHANGELOG.md`） |
| `CHANGELOG.md` / `docs/ARCHITECTURE.md` | 完整版本变更记录、Hook 地址表、4K A/B 数据与审计签收记录 |
| `REVERSE_ENGINEERING.md` | 逆向地址表、汇编证据、`AptCli` 协议与联机锁步审计 |

## 2. 编译与部署流程

1. **编译与静态核验**：
   ```powershell
   cd D:\MyProjects\AI\0_Workbench\ra3fix_v3
   .\build.ps1
   ```
   另开一个 Shell（`build.ps1` 会重置 `$env:PATH`）运行：
   ```powershell
   python verify_v3_dll.py
   ```
   确认退出码为 0、零警告、仅依赖 `KERNEL32.dll` 与 `USER32.dll`（`/MT` 静态 CRT，无动态 VC 运行库依赖）且 Hook 校验全通过。
2. **部署**：
   - 将 `d3d9.dll` 复制到 `D:\Games\Red Alert 3\Data\d3d9.dll`（游戏目录内可保留 `d3d9_dxvk.dll` 供 `ChainDXVK=1` 链式加载；`CrashDiag=1` 已自动优先加载系统 `System32\dbghelp.dll`，不依赖游戏目录老版 2005 `dbghelp.dll`）。
   - 编辑 `D:\Games\Red Alert 3\Data\RA3Fix.ini` 控制开关。
3. **日常安全配置**（v4.3 默认值，非压测/调试状态必须恢复为此配置）：
   ```ini
   [RA3Fix]
   ChainDXVK=1
   BindCCD0=1
   HighPriority=1
   EnableSMFix=1
   PathfindOpt=1
   DesyncLog=1
   CrashDiag=1
   HangWatchdogSec=20
   PerfLog=0
   LuaBench=0
   AptLog=0
   AptCli=0
   ```
   > **注意**：`RA3Fix.log` 为追加写入；验证多次运行结果时应只读取文件末尾若干行。v3.4 在多人模式（`gameMode ∈ {1,4,6,7}`）下已硬拦截 `LuaBench` 与对局中 `AptCli`，并自动置位 `0x00CE2F5A` 启用 `-verifyClientCRC` 逐帧 CRC 采集与不同步检测。**多人联机时所有玩家应使用同一版 `d3d9.dll` 并保持 `EnableSMFix`、`PathfindOpt`、`DesyncLog` 配置一致。**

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
