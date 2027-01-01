# RA3Fix v4.3+ 后续调研与工程路线图（Phase 4C / 4D 备选 / Phase 5）

本文档沉淀 2026-12-26 至 2026-12-27 完成的二进制实证、引擎架构调研、日冕 Mod AI 生态分析、4K 可见范围渲染评估，以及珍珠港（Pearl Harbor）实测与索敌/炮台偏转问题分析，作为 Phase 4C 及后续迭代的长期基准文档。

> 适用目标：`RA3_1.12.game` Retail/Origin (`0x4A53BB67`, `ImageBase=0x00400000`, SHA-256 `EC230C6AE1EAEE30B0B4FA6BA29D417C974ECAE46D6715DFBE786A815935C165`) & Steam (`0x50185C01`) + 日冕 Mod (Corona Mod 3.259)。
> 严格原则：区分 **Bit-Exact（位级等价，联机零脱同步风险）** 与 **Behavior-Changing（改变逻辑行为，必须 INI 开关门控且联机全员一致）**。

## 1. 总路线图总览

| 阶段 | 定位 | 联机属性 | 核心目标 | 当前状态 |
| :--- | :--- | :--- | :--- | :--- |
| **Phase 4B** | 已交付基线 (`v4.3`, `d47709a`) | Bit-Exact | 19 项稳定性与微架构优化（`PfOverlapOpt`, `HashOpt`, `ActivePairOpt`, `AllocOpt` 等） | 已通过双审与双机 LAN 0 desync，珍珠港实战验证通过 |
| **Phase 4C** | 寻路深度与后期确定性优化 (`v4.4–v4.6.0`) | Tier 1 Bit-Exact；Tier 2/3 部分 INI 门控 | F14A 64×64 分块+脏跳过、F20 `AStarOpt`、F21 `PfStrategyPoolOpt`、F22 `PathBackoff`、F25 `PfQueueExpand`、F27–F33（含 F30 v3 四叉树扁平阴影数组） | **已完成并发布 `v4.6.0`**（Retail 20m 压测通过，Steam F30 v3 延后至 `v4.6.1`） |
| **Phase 4D [备选]** | 纯客户端 4K 渲染减负与视锥/迷雾裁剪 | **Pure-Client（不改仿真，单端可开）** | 4K 全高大兵团场景下降低 DrawCall/阴影/反射/粒子开销，同时杜绝视口回切“热加载卡顿” | 备选路线（启用前先补采渲染线程 `TID=49344` 与 `present_ms`） |
| **Phase 5（方向 E）** | 通用 SAGE AI 性能 + 日冕 AI 专项 + 索敌/炮台聚焦 | 性能优化尽量 Bit-Exact；策略/索敌改动须 INI 门控 | SkirmishAI 评估节流、日冕特殊单位/技能 AI 降耗、**`TurretFocusOpt` 扫描前确定性早退（跳过 `AllyAssist` ~11.3%）、Bit-Exact `PartitionManager` 邻域查询+排序缓存（覆盖 `0x996AD0`/`0x996D30`）、`AIGroup` 跨组搬家风暴治理** | **下一阶段主力方向**（注：`0x880500` 为栈残留伪影，需精确返回地址重采） |

## 2. Phase 4C-0：寻路引擎双审二进制实证记录

已由 **GPT medium** (`codex-astra-6.3-low`) 与 **Kimi k3.2 flash high** (`office/kimi-code/k3.2-flash`) 独立反汇编 `RA3_1.12.game` Retail (`ImageBase=0x00400000`) 交叉核实，以下为已证伪假设与实证结论：

### 2.1 关键结构与函数实证（Retail 1.12）

1. **Open List 与二叉最小堆**
   - 容器：`std::vector<PathfindCellInfo*>` 位于 `strategy + 0xA8` (`begin`) / `+0xAC` (`end`) / `+0xB0` (`cap`)。
   - 堆实现：MSVC STL 标准二叉最小堆 — `_Adjust_heap` (`0x0068DE70`)、`__push_heap` (`0x0068A370`)、`make_heap` (`0x00692C00`)、`push` (`0x006A5B30`)、`pop` (`0x00696950`)。
   - 比较键：纯 `uint16 f = min(0xFFFF, g + h)`（`node + 0x0A`），**无次级 tie-break**。每次搜索每个 cell 最多入堆一次（`state` 位于 `node + 0x15`，状态机 `0 -> 2 -> 1`）。
2. **Open Clear（`0x006969D0`）—— 真实 $O(K\log K)$ 热点**
   - 现状：循环调用 `0x0068DE70` (`pop_heap`) 逐个弹出剩余 Open 节点并清零 7 个字段，清理阶段复杂度为 $O(K\log K)$。
   - 入口前 11 字节：`51 53 56 8B F1 8B 86 A8 00 00 00`。
   - **优化**：改为对 `[begin, end)` 线性顺序扫描清零 7 个字段后直接置 `end = begin`，复杂度降至 $O(K)$，**100% Bit-Exact**。
3. **Closed List（`0x0068AA20`）**
   - 现状：侵入式单向链表（`node + 0x1C` 指针，表头 `strategy + 0xBC`），通过 `state (+0x15)` 实现 $O(1)$ 访问判定；`vt+0x40` (`0x0069FA40`) 也会把被阻塞拒绝的邻格压入 Closed 链表。
   - 入口前 8 字节：`33 D2 39 91 BC 00 00 00`。
   - **优化**：合并写回操作（如 `+0x08/+0x0A` 合并为 DWORD 清零、`+0x14/+0x15` 使用 `word & 0x00FE` 保留 bits 1..5 layer 标志），**100% Bit-Exact**。
4. **`PathfindCellInfo`（32B）与文档勘误**
   - `PathfindCellInfo` 内联嵌入于 48B (`0x30`) 网格单元的 `gridCell + 0x10`（寻址 `colPtrs[x] + y * 48`），延迟初始化。
   - **勘误**：`REVERSE_ENGINEERING.md:29` 原标注 `0x00CE3E20` 有误，实证为每 slab 256 项、单项 52B (`0x34`) 的占用链表节点动态池。
5. **512 环形寻路队列（`PATHFIND_QUEUE_LEN = 512 = 0x200`）**
   - `Path_Manager`（`[ThePathfinder + 0x2C]`）维护 Queue A（`+0x24`，存 `ObjectID`）与 Queue B（`+0x82C`，在 `0x006B4734` 硬限 **每帧最多处理 2 个**）。
   - 入队函数 `0x00692830` / `0x006928A0` 会调用 `0x0068D340` 做 **$O(Q)$ 线性扫描去重**（最坏 511 次比较），满 511 项直接丢弃返回 `al=0`。
   - **优化**：旁路小哈希/位图索引把去重降为 $O(1)$，完全 Bit-Exact。
6. **Union-Find（连通分量 DSU）**
   - **已证伪早期猜测**：引擎内部已是完整的路径压缩 + 按秩合并 + 环形链表 DSU（`0x00689E20`, `0x0068D440`/`0x0068D4B0`, `0x00689E70`, `0x0068A050`，以及栈上 256 项局部 UF `0x00698CE0`），且不在 A* 内层热循环，**无需重写**。
7. **真实 A* 驱动与两阶段开销**
   - 真实主驱动为 `0x0069B5E0`（`0x006A1DB0` 实为 16×16 占位 bitmask 辅助函数）。默认单阶段搜索节点预算 `[0x00CB11BC] = 500` (`0x1F4`)。
   - `0x006A2350` / `0x006B3C90` 会**连续执行两次 A***（先 `Hierarchical` `0x0069B880`，再类型化如 `NORMAL - DEFAULT` `0x0069B9A0`），每次均执行 `new -> 0x69B5E0 -> 0x69B6B0 -> delete`。
8. **`PfOverlapOpt` 在 Phase 4B 后的残余瓶颈**
   - 960 单位基准下仍占 3.8% exclusive CPU（`CHANGELOG.md:25`）；本地实测缓存命中率仅 `50.0%`。
   - 根因：`PresentWrap` (`d3d9proxy.cpp:1409`) 每渲染帧无条件 `g_pfCellGen += 2`，叠加 12 个修改函数全局 `lock add [g_pfCellGen], 2`，导致区域未变动也被整表失效。
   - **优化**：改为按逻辑帧（`GameLogic` frame）而非渲染帧失效，并升级为分块/粗网格（如 8×8 或 16×16 cell chunk）版本号，可将命中率显著拉升。

### 2.2 Phase 4C 修订实施分层

- **Tier 1（纯 Bit-Exact，联机零风险，优先实施）**
  1. `Open Clear (0x006969D0)` $O(K\log K) \to O(K)$ 线性清理。
  2. `Closed List (0x0068AA20)` 合并写回 + 分块版本号改进 `PfOverlapOpt` 缓存命中率。
  3. `Path_Manager` 入队去重 (`0x0068D340`) $O(Q) \to O(1)$ 旁路索引。
  4. 复用两阶段 A* 的 `strategy` 堆对象，消除高频 `new/delete`。
- **Tier 2（算法与拥挤缓解，需评估/INI 门控）**
  1. 同帧同目标大队移动的 **Goal/Corridor 共享缓存**（参考现代 RTS Flow-Field / 走廊复用思想，按目标区域与通行层分组）。
  2. `PathfindOpt` (`0x0068ED00`) 在大水面/两栖图（如珍珠港，实测 `pfMiss` 高达 79.4%）下的早停条件优化。
  3. 拥挤卡死重算退避（Congestion Backoff）：对无法前进的单位引入确定性帧号退避，避免每帧重复轰炸 512 寻路队列。
- **Tier 3（仅限高收益验证后）**
  1. 评估 4-ary heap 替换二叉堆（须严格保证同 `f` 值的出堆顺序等价，否则须列为 Behavior-Changing）。

## 3. Phase 4D [备选]：纯客户端 4K 渲染减负与零热加载卡顿方案

> 定位：作为 **备选路线**。仅在逻辑帧（15 Hz `GameLogic`）足够充裕、但 4K 全高 + 超大兵团单屏内导致 GPU/DXVK 提交（`present_ms`）成为瓶颈时启用。

### 3.1 现状与上限评估

- **战争迷雾（Shroud/Fog of War）**：SAGE 通过 `TheShroudManager` (`0x00CE2FA0`) 已跳过完全未探索/不可见单位的完整渲染提交，但**单位的 `GameLogic`（AI、寻路、碰撞、武器冷却、状态机）仍全图 15 Hz 运行**，因此“仅可见范围渲染”无法突破 15 Hz 逻辑天花板，也无法减少单屏挤满数百单位时的逻辑开销。
- **4K 全高（UltraHigh）单屏超多单位能否稳定 30 FPS**：
  - RA3 逻辑与渲染强耦合（标准渲染上限 30 FPS，与 15 Hz 逻辑 2:1 插值）。
  - 4K 全高下每个单位通常消耗 **3–6 个 DrawCall**（主网格、阴影贴图 Pass、大水面反射 Pass、高光/法线/阵营色、粒子尾迹）。在单屏数百单位 + 珍珠港等大面积水面地图上，即使逻辑跑满 15 Hz，渲染线程（D3D9 + DXVK 命令录制）仍会把 `present_ms` 顶破 33.3 ms。
  - **结论**：通过纯客户端渲染减负（阴影/反射/远距或高密度粒子分级裁剪 + LOD 降级），在单屏超大兵团下逼近 4K 30 FPS 具备可行性，且 **100% 纯客户端安全（不影响联机 CRC）**。

### 3.2 联机锁步红线（SAGE 特殊陷阱）

- **绝对禁止跳过 `Drawable` 的骨骼/逻辑同步查询**：SAGE 中武器开火点（Muzzle Bone）、炮塔朝向插值与部分弹道起点可能回读 `Drawable` 矩阵。任何视锥/距离裁剪**只能跳过 D3D9 DrawCall / Shadow Pass / Reflection Pass / 纯视觉粒子发射**，绝不能屏蔽 `Drawable::update()` 中会影响骨骼矩阵或逻辑查询的状态更新。

### 3.3 杜绝“视口移回热加载卡顿（Hot-Reload Stutter）”的四条硬规则

如果简单“屏幕外停更、进屏幕恢复”，镜头猛拉回大部队时会触发严重掉帧（甚至瞬时卡顿 100–300 ms）。Phase 4D 如落地，必须同时满足：

1. **禁止卸载贴图/网格/Shader，只裁剪提交**：显存资源常驻，防止进入视野时触发 I/O 或显存重传。
2. **禁止粒子系统积压补算（Catch-Up Burst）**：屏幕外粒子只推进生命期计数器或直接丢弃新建非关键视觉粒子，镜头移回时**不补发**滞后粒子。
3. **骨骼动画按逻辑帧轻量步进，避免进屏瞬间全员重算**：只跳过蒙皮顶点提交与阴影绘制，保留轻量时间步进。
4. **预热与分帧恢复（Staggered Ramp-up）+ 规避 DXVK PSO/RT 抖动**：固定 RenderTarget 分配，不对动态物体按屏幕内外频繁切换 Shader 变体，防止触发 DXVK PSO 编译卡顿。

## 4. Phase 5（方向 E）：通用 SAGE AI 优化与日冕 Mod AI 生态调研

### 4.1 通用 SAGE `SkirmishAI` 架构与优化点

参考社区逆向与 SAGE 源码公开议题（[CNCNZ KW AI Schemas](https://forums.cncnz.com/topic/21564-kanes-wrath-skirmish-ai-schemas/)、[GameReplays Editing Skirmish AI](https://www.gamereplays.org/community/Editing_Skirmish_AI-t1011247.html)、[GeneralsGameCode #3316](https://github.com/TheSuperHackers/GeneralsGameCode/issues/3316)、[#3746](https://github.com/TheSuperHackers/GeneralsGameCode/issues/3746)、[#100](https://github.com/TheSuperHackers/GeneralsGameCode/issues/100)）：

- **战略层（Strategic AI）**：`AIPersonalityDefinition`、`AIStrategicStateDefinition`、`AITargetHeuristic`、`AIBudgetStateDefinition`、`AIBuildStateDefinition`。后期全图单位与建筑数量激增时，目标启发式打分（遍历全图敌方对象计算威胁/价值）和战术小队（Team）拆分/重组呈近似 $O(N^2)$ 膨胀。
- **通用优化方向**：
  1. **只读评估缓存与按阵营分帧（Staggered Evaluation）**：将每帧重复计算的威胁图、兵力统计、经济/电力比缓存 5–15 逻辑帧，多个 AI 玩家错峰在 `frame % numAI == aiIndex` 更新。
  2. **无效技能/建造判定早退**：对冷却中、资金不足或前置科技未就绪的技能与生产队列提前短路，减少重复遍历 `Object` 列表。
  3. **联机约束**：上述任何改变 AI 决策时机的优化，在含 AI 的联机局（Co-op / PvE / 含电脑遭遇战）中均会改变指令流，必须 **INI 门控 + 联机全员一致**；纯单人遭遇战/战役可直接受益。

### 4.2 日冕 Mod（Corona Mod 3.259）AI 特征与专项优化边界

基于日冕官方发布日志（[v3.256](https://cor-games.com/release-3256/)、[v3.255](https://cor-games.com/release-3255/)、[v3.252](https://cor-games.com/release-3252/)、[v3.251](https://cor-games.com/release-3251/)、[v3.228](https://cor-games.com/release-3228/)、[v3.224](https://cor-games.com/release-3224/)、[v3.221](https://cor-games.com/release-3221/)）、资料页（[萌娘百科-日冕](https://zh.moegirl.org.cn/%E6%97%A5%E5%86%95(%E7%BA%A2%E8%89%B2%E8%AD%A6%E6%88%923mod))、[神州协议](https://zh.moegirl.org.cn/%E6%97%A5%E5%86%95(%E7%BA%A2%E8%89%B2%E8%AD%A6%E8%88%923mod)/%E7%A5%9E%E5%B7%9E%E5%8D%8F%E8%AE%AE)、[联盟重型坦克](https://zh.moegirl.org.cn/%E8%81%94%E7%9B%9F%E9%87%8D%E5%9E%8B%E5%9D%A6%E5%85%8B)、[破军金甲](https://zh.moegirl.org.cn/%E7%A0%B4%E5%86%9B%E9%87%91%E7%94%B2)、[玄冥级战列巡洋舰](https://zh.moegirl.org.cn/%E7%8E%84%E5%86%A5%E7%BA%A7%E6%88%98%E5%88%97%E5%B7%A1%E6%B4%8B%E8%88%B0)、[盟军建筑与科技](https://zh.moegirl.org.cn/%E6%97%A5%E5%86%95(%E7%BA%A2%E8%89%B2%E8%AD%A6%E6%88%923mod)/%E7%9B%9F%E5%86%9B%E5%BB%BA%E7%AD%91%E4%B8%8E%E7%A7%91%E6%8A%80)、[太刀重巡洋舰](https://zh.moegirl.org.cn/%E5%A4%AA%E5%88%80%E9%87%8D%E5%B7%A1%E6%B4%8B%E8%88%B0)、[CnCSaga](https://www.cncsaga.com/en/mods/red-alert-3-corona)、[Bilibili v3.202](https://www.bilibili.com/read/cv31422022)）及扩展生态（[Ra3ModXmlExt](https://github.com/RA3CoronaDevelopers/Ra3ModXmlExt)、[Ra3CoronaMapLuaLib](https://github.com/dreamness-dnalm/Ra3CoronaMapLuaLib)）：

- **高频触发源**：
  1. **海量主动/切换/蓄能技能与协议**：神州阵营协议与多形态单位（如破军金甲、玄冥级战列巡洋舰）、旭日重型舰船（太刀重巡洋舰）、盟/苏新增重型载具（如联盟重型坦克/麦克阿瑟、多步兵载员堡垒等）广泛依赖 `LuaEventList`、`AttributeModifier`、高频 `FireWeaponUpdate` 与 `SpecialPowerUpdate` 状态轮询。
  2. **海空两栖与多炮塔复合体**：大地图海战单位数量多、射程大、多武器槽位并行索敌，使 `WeaponSetUpdate`、`TurretAI`、`PartitionManager` 范围查询与寻路两栖切换开销远高于原版 RA3。
  3. **Lua 脚本与地图扩展**：日冕广泛通过 XML + Lua 驱动复杂机制（护盾、蓄能、弹幕、特殊 AI 触发），原生 Lua 解释器及对象遍历查询在后期成为可观开销。
- **通用 vs 专用拆分**：
  - **通用层（优先）**：优化引擎级 `PartitionManager` 邻域查询缓存、AI 威胁评估节流、`TurretAI` 索敌稳定化、Lua/脚本高频空转短路——同时惠及原版与所有 Mod。
  - **日冕专用层（可选）**：针对已定位的日冕高频热脚本/特定大单位多炮塔重复扫描做精准门控，不硬编码破坏 Mod 玩法数值。

## 5. 2026-12-27 珍珠港实战日志与索敌/炮台偏转问题分析

### 5.1 珍珠港（Pearl Harbor）24 分钟实战日志诊断

数据来源：`D:\Games\Red Alert 3\Data\RA3Fix.log`（`12:37:56` – `13:02:41`，`Retail-1.12`，DXVK，19 项功能全开，`PerfLog=0`）。

- **稳定性与内存**：`0 crashes`、`0 desyncs`、`setNextSkips=0`、`smUaf=0`，24 分钟结束时剩余虚拟地址空间 `freeVA = 2,010 MB`（最大连续块 `maxContig = 1,747 MB`），32 位内存碎片风险极低。
- **寻路早停统计**：`pfEarly = 534,719`，`pfMiss = 2,060,358`（**全表扫描 miss 率高达 79.4%**）。
  - 珍珠港是大面积海陆交界 + 狭窄海峡/登陆点 + 后期大量舰船/两栖单位的典型地图，导致 `PathfindOpt` 早停命中率低于纯陆地图，同时 `PfOverlapOpt` 在高密度交战下缓存反复失效。
- **后期轻微卡顿的可能双源**：
  1. **逻辑侧**：珍珠港后期海空陆混战导致 A* 两阶段搜索、`pfMiss`（206 万次）、`PfOverlapOpt` 50% 失效、以及大量多武器舰船/重坦的 `TurretAI` / `PartitionManager` 扫描叠加。
  2. **渲染侧**：珍珠港拥有超大面积高精度水面（4K 全高下水面反射 Pass + 阴影 + 海战爆炸特效粒子）。
- **下步定位准备（已就绪）**：已于 2026-12-27 在 `@luse` 的 `D:\Games\Red Alert 3\Data\RA3Fix.ini` 中启用 `PerfLog=1`（每 5 秒写 1 行，约 720 行/小时、< 100 KB/小时，无硬盘撑爆风险），后续实测完直接解析 `RA3Fix_perf.csv` 即可精确拆分 `sim_hz < 15`（逻辑）与 `present_ms > 33ms`（4K 水面/DXVK 渲染）。

### 5.2 联盟重型坦克（麦克阿瑟）及全单位自动索敌反复跳目标问题分析

用户反馈：走路基本不卡顿，但以**麦克阿瑟（联盟重型坦克）**为代表的重型单位在周围敌人密集时自动索敌不专注、反复跳目标，浪费大量时间在偏转炮台上。

#### 现象拆解：这是全单位共性缺陷，在特定单位上被急剧放大

SAGE 引擎的自动索敌核心（`AIUpdateInterface` / `TurretAI` / `WeaponSetUpdate` 内的 `ChooseVictim` 逻辑）存在**两层耦合缺陷**：

1. **第一层：目标优先级与“手动指定对象 vs 自动重选”的边界问题**
   - 正常期望优先级应为：**玩家显式右键指定具体目标（Explicit Manual Attack Target，区别于 Attack-Move/A 地面）最高**（除非目标死亡、脱离射程且不可追击、隐身/不可选中或超出武器允许目标类型） > **自动索敌综合威胁评分**。
   - SAGE 原生机制中，即使玩家下达了攻击指令，当出现：
     - 目标短暂进入不可攻击状态/被友军阻挡微调位置，或
     - **复合/多武器载具**（如联盟重型坦克自带主炮 + 内部 5 格步兵载员射击孔 / 副武器）的主炮与载员/副武器共享或互相干扰 `currentTarget` / `TurretAI` 重选周期时，
     引擎会过早回退到周期性自动 `ChooseVictim` 扫描，导致手动锁定丢失或被新进入射程的近距单位抢占。
2. **第二层：无迟滞（Zero-Hysteresis）重评估 + 忽略“炮台转向代价”的算法冲突**
   - SAGE 的 `TurretAI` 会每隔若干逻辑帧重新扫描射程内敌人并按 `Threat` / 距离 / 武器克制系数打分，**但原版算法对“当前正在瞄准/开火的目标”几乎没有黏性加成（Hysteresis Bonus），也完全不把“炮台当前朝向到候选目标的夹角 $\Delta\theta$ 所需转向时间 $t_{\text{turn}} = \Delta\theta / \omega_{\text{turret}}$”计入切换成本**。
   - 后果：当周围有多个敌人移动时，目标 A 与目标 B 的综合评分（尤其距离项）在边界上来回反超：
     - 第 $T$ 帧：B 分数比 A 高 1% $\to$ 炮台放弃快转到位的 A，转向 B；
     - 第 $T+k$ 帧：炮台转到一半，A 稍微靠近或 B 稍微拉远，A 分数又反超 B $\to$ 炮台掉头转回 A；
     - 循环往复，单位陷入“**原地摇头不发射（Turret Oscillation / Livelock）**”。
   - **为什么联盟重型坦克（麦克阿瑟）最明显？**
     - **全单位都有此底层机制**，但小单位/快炮塔（如步兵、轻坦、防空车）`TurnRate` 极高、开火前摇短，还没等下一轮重选就已经开火完毕，所以不易察觉。
     - **慢炮塔 + 长射程 + 长装填/前摇 + 多武器/载员单位**（如联盟重型坦克、天启、鬼王、玄冥/太刀等重型战舰）的 `TurnRate` 慢，单次大幅偏转耗时远大于索敌重评估周期，从而把无迟滞缺陷彻底放大成肉眼可见的“反复摇头不开火”。

#### 可落地的工程优化策略（纳入 Phase 5 候选）

在反汇编定位 `RA3_1.12.game` 的 `TurretAI::update` / `WeaponSetUpdate`（已知附近区域 `0x006F7D90`）与 `ChooseVictim` 评分函数后，可设计一套轻量、确定性的**目标聚焦策略（Target Focus / Hysteresis Patch）**：

1. **硬规则 1：显式手动目标强锁定（Explicit Manual Target Lock）**
   - 区分 `AttackObject`（点选具体敌方单位）与 `AttackMove`（A 地面）。
   - 只要玩家显式指定的目标仍存活、可见、处于可攻击状态且在射程/追击允许范围内，**禁止自动 `ChooseVictim` 覆盖该目标**。
2. **硬规则 2：当前目标黏性迟滞（Target Hysteresis Margin）**
   - 仅当新候选目标 $B$ 满足 $\text{Score}(B) > \text{Score}(A) \times (1 + \delta)$（例如 $\delta = 0.20\sim 0.30$）或当前目标 $A$ 失效/出射程/被更好克制覆盖时才允许换目标。
   - 若炮台正处于开火前摇（Pre-attack）或即将对准（如 $|\Delta\theta_A| < 15^\circ$），进一步提高换目标阈值，防止“临门一脚被拉偏”。
3. **硬规则 3：炮台转向时间代价惩罚（Angular Turn-Cost Penalty）**
   - 在候选目标评分中扣除预计转向耗时：$\text{EffectiveScore}(X) = \text{BaseScore}(X) - w \cdot \frac{\Delta\theta(X)}{\omega_{\text{turret}}}$。
   - 对慢炮塔单位，位于炮口正前方的目标天然获得高优先级，避免为背后稍近一点的单位做 $180^\circ$ 大幅空转；而对快炮塔/无炮塔步兵，$\frac{\Delta\theta}{\omega}$ 极小，几乎不改变原有灵敏度。
4. **联机与安全边界**
   - 该优化会直接改变单位开火目标与 DPS，属于 **Behavior-Changing**，**必须由 `RA3Fix.ini` 独立开关控制（如 `TurretFocusOpt=0/1`，默认在纯原版联机配置下关闭，或要求联机全员一致开启）**，且全程严格使用定点数/确定性运算，绝不引入客户端浮点差异或随机性。

### 5.3 载具受硬控时的载员行为与“施控源优先解控”机制

针对实战中机械载具（含多步兵载员位载具，如联盟重型坦克 5 格步兵位）遭遇硬控/打断时的载员表现：

- **不同控制类型的引擎机制差异**：
  1. **恐怖机器人（蜘蛛）静电定身射线（Electro-Stasis Ray）**：仅锁死载具移动（`HELD` / `IMMOBILIZED`），载具主武器与车内载员均**不会被硬控**，均可正常开火。
  2. **火箭天使麻痹鞭（Paralysis Whip）**：对载具施加完整麻痹/EMP 禁用（移动与载具主武器均停摆）；在 SAGE `TransportContain` 中，载员为独立子对象，是否连带禁火取决于 XML 是否将宿主的 `DISABLED` 状态传播给载员；即便未被连带禁火，载具被控瞬间也会清空宿主攻击指令，使载员退回各自自由索敌。
  3. **鬼王冲锋撞击（Bull Rush）**：属瞬时击退/打断，非持续硬控，但位移会打断坦克本体的攻击状态与寻路，实战中主要靠提高反重甲/高危目标攻击优先级提前集火。
- **载员 AI 视角隔离问题**：车内步兵独立运行 `ChooseVictim`，并不知道“宿主载具正被谁定身/麻痹”，因此不会主动优先集火站在射程边缘的蜘蛛或空中的火箭天使。
- **Phase 5 候选扩展（`TurretFocusOpt` 子项，INI 门控）**：在确认游戏机制允许载员开火的前提下，若检测到当前对象处于 `CONTAINED` 状态且其宿主 `Container` 带有定身/麻痹等硬控状态，对其施控源单位施加高威胁权重加成，让车内机枪手本能优先集火解控。

### 5.4 后期卡顿时联盟重型坦克“无法攻击常规建筑”根因分析

用户反馈：联盟重型坦克在后期卡顿时几乎无法攻击常规建筑（只能打炮塔和敌方单位），但不卡顿时一般恢复正常。

- **机制核实**：日冕中联盟重型坦克主炮为持续特斯拉线圈炮，**可以正常攻击建筑**（仅对建筑无闪电链传导，见[萌娘百科-联盟重型坦克](https://zh.moegirl.org.cn/%E8%81%94%E7%9B%9F%E9%87%8D%E5%9E%8B%E5%9D%A6%E5%85%8B)）；内部基础步兵/磁暴步兵获 200% 射程加成、其余步兵获 150% 射程加成。
- **卡顿期失效的三重引擎缺陷叠加**：
  1. **大建筑贴边寻路撞上 512 队列溢出丢单（主因）**：炮塔和敌方单位体积小、往往已落入射程，无需寻路即可直接开火；常规建筑占地几何体大，右键攻击时 `AttackState` 常需向 `Path_Manager`（硬上限 512）请求贴近建筑边缘的合法射击位。后期寻路拥堵队列满载时，`0x00692830` 会**静默丢弃请求（返回 `al=0`）**，导致坦克停在原地或放弃该攻击指令，随即自动转打射程内的炮塔和兵。
  2. **无武装建筑威胁度垫底 + 低帧率指令间隙被抢占**：无 `FS_BASE_DEFENSE` 的常规建筑在自动索敌中优先级最低；卡顿期手动右键建筑后在炮台转向/贴近间隙，极易被无迟滞 `ChooseVictim` 重新抢回高威胁的炮塔或步兵。
  3. **主炮与载员射程差**：卡顿丢寻路导致本体停在主炮射程外，但享有 150%–200% 射程加成的车内载员持续攻击周边单位/炮塔，体感表现为“只打塔和兵、完全不打常规建筑”。
- **修复路线映射**：主因由 **Phase 4C**（寻路队列提效、防拥堵丢单）解决，次因由 **Phase 5**（显式手动目标强锁 + 索敌迟滞）闭环。

## 6. 下一轮工程实施前准备清单

1. **实测采样（随时进行）**：`@luse` 已开启 `PerfLog=1`，跑完一局中后期大地图后提取 `D:\Games\Red Alert 3\Data\RA3Fix_perf.csv`，定量确认后期瓶颈中 `sim_hz` 与 `present_ms` 的占比，决定 Phase 4D 是否需要提前激活。
2. **Phase 4C（优先实施）**：先落地 Tier 1 全量 **Bit-Exact** 寻路优化（`Open Clear 0x006969D0` 线性化、`Closed List 0x0068AA20` 合并写回、分块版 `PfOverlapOpt`、`Path_Manager` 去重 $O(1)$、两阶段 `strategy` 对象复用），通过双审（Kimi k3.2 flash high + GPT low）与双机 LAN 0 desync 验证。
3. **Phase 5（方向 E + `TurretFocusOpt`）**：在 `RA3_1.12.game` 反汇编定点核实 `TurretAI::update` / `WeaponSetUpdate` (`0x006F7D90` 邻域) / `ChooseVictim` 与 `TransportContain` 宿主状态结构，所有改行为项严格以独立 INI 开关门控。
