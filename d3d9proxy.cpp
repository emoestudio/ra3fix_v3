// ============================================================================
// RA3Fix v3.4 - d3d9 proxy DLL for Red Alert 3 (1.12.3444.25830 + Corona Mod)
//
// Fix 1: AptTarget::SetNext walk guard (RVA 0x201620, 7B) -- ABI-safe int* out,
//        RangeWritable check, rate-limited logging + MP DESYNC_SUSPECT tag.
// Fix 2: MSVCR80!exit / _exit / abort IAT hook -> forensic log/dump + Terminate.
// Fix 3: StateMachine UAF guard with verified 1.12.3444.25830 RVAs:
//        - StateMachine::~StateMachine @ RVA 0x209990 (7B) + active-dtor guard
//        - StateMachine::internalSetState+0x59 @ RVA 0x209B79 (14B check, 35B patch)
// Feature 4: Optional DXVK chaining (<dll_dir>\d3d9_dxvk.dll) + CCD0 + HighPrio.
// Feature 5: Engine-native PresentWrap (RVA 0x5C6480, 5B) frame-time telemetry
//            to RA3Fix_perf.csv + main-thread heartbeat for HangWatchdog.
// Feature 6: Optional Lua 4.0.1 VM capture & logic-thread stress-test runner
//            (hard-blocked in multiplayer game modes).
// Feature 7: Optional APT command logger (R1 0x518D20, R2 0x518DE0, R3 0x519040)
//            & main-thread CLI injector (hard-blocked in active MP matches).
// Feature 8: PathfindOpt (RVA 0x28ED00, 17B) -- lockstep-safe early-exit in
//            sub_68E960 cell-occupant scan + telemetry counters.
// Feature 9: DesyncLog (RVA 0x204498, 5B) + Per-Frame CRC Ring Buffer
//            (RVA 0x226782, 6B) -- rate-limited multiplayer CRC mismatch
//            forensics (localCRC / remoteCRC / MXCSR / FPCW / 256-frame dump).
// Feature 10: CrashDiag + MiniDump + 32-bit VA Watermark (hysteresis) + HangWatchdog.
// Feature 15: LanNicFix (ws2_32 IAT gethostbyname + sendto) -- filters virtual
//             NICs / honors LanBindIP and rewrites 255.255.255.255 broadcasts
//             to the target NIC's subnet-directed broadcast.
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <dbghelp.h>
#include <intrin.h>
#include <xmmintrin.h>
#include <emmintrin.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static HMODULE g_self = NULL;
static HMODULE g_realD3D9 = NULL;
typedef void* (WINAPI *PFN_Direct3DCreate9)(unsigned int sdk);
typedef HRESULT (WINAPI *PFN_Direct3DCreate9Ex)(unsigned int sdk, void** out);
static PFN_Direct3DCreate9 g_realCreate9 = NULL;
static PFN_Direct3DCreate9Ex g_realCreate9Ex = NULL;

static char g_dllDir[MAX_PATH] = {0};
static int g_cfgChainDXVK = 1;
static int g_cfgBindCCD0 = 1;
static char g_cfgAffinityMaskStr[64] = "0";
static bool g_cfgAffinityMaskTruncated = false;
static int g_cfgHighPrio = 1;
static int g_cfgEnableSMFix = 1;
static int g_cfgPerfLog = 1;
static int g_cfgLuaBench = 0;
static int g_cfgLuaBenchIntervalMs = 1000;
static int g_cfgLuaBenchLoop = 0;
static int g_cfgAptLog = 0;
static int g_cfgAptCli = 0;
static int g_cfgPathfindOpt = 1;
static int g_cfgHashOpt = 1;
static int g_cfgSapPairOpt = 1;
static int g_cfgAllocBinOpt = 0;
static int g_cfgPfOverlapOpt = 1;
static int g_cfgAStarOpt = 1;
static int g_cfgPfStrategyPoolOpt = 1;
static int g_cfgPfQueueExpand = 0;
static int g_cfgPfQueueQ2PerFrame = 2;
static int g_cfgGridScanOpt = 1;
static int g_cfgHeapSortOpt = 0;
static int g_cfgPathBackoff = 0;
static int g_cfgPathBackoffPeriod = 8;
static int g_cfgPathBackoffQueueMin = 96;
static int g_cfgLanNicFix = 1;
static int g_cfgLanFilterVirtual = 1;
static char g_cfgLanBindIP[64] = {0};
static int g_cfgLanExtRule = 0;
static int g_cfgExtDisableSW = 0;
static int g_cfgExtCoronaPVE = 0;
static int g_cfgExtScatterOre = 0;
static char g_cfgExtCheatMult[16] = "1.0";
static char g_cfgExtAICheatMult[16] = "-1.0";
static int g_cfgActivePairOpt = 1;
static int g_cfgAIGroupOpt = 1;
static int g_cfgQuadtreeQueryOpt = 1;
static int g_cfgWeaponTargetScanOpt = 1;
static int g_cfgAllyAssistTargetOpt = 1;
static int g_cfgTeamIdleGroupOpt = 1;
static volatile DWORD g_aiGrpOwnerTid = 0;
static volatile LONG g_aiGrpNonOwnerCalls = 0;
static unsigned __int64 g_aiGrpFastHits = 0;
static unsigned __int64 g_aiGrpSameHits = 0;
static unsigned __int64 g_aiGrpMoveHits = 0;
static unsigned __int64 g_aiGrpReenterHits = 0;
static unsigned __int64 g_aiGrpFallbacks = 0;
static unsigned __int64 g_aiGrpClears = 0;
static int g_cfgObjFilterOpt = 1;
static int g_cfgAudioNullFix = 1;
static int g_cfgTeamUafFix = 1;
static int g_cfgObjLookupNullFix = 1;
static int g_cfgDrawModNullFix = 1;
static int g_cfgDesyncLog = 0;
static int g_cfgCrashDiag = 1;
static int g_cfgHangWatchdogSec = 0;

// ---------------------------------------------------------------------------
// Multi-build address table: Retail/Origin (0x4A53BB67) & Steam (0x50185C01)
// ---------------------------------------------------------------------------
struct PfStrategyAddrs {
    DWORD strAssignCstrVA;
    DWORD strAssignLenVA;
    DWORD stratRun1VA;
    DWORD stratRun2VA;
    DWORD ctorHierVA;
    DWORD strHierVA;
    DWORD ctorCase0VA;
    DWORD strCase0VA;
    DWORD ctorCase1VA;
    DWORD strCase1VA;
    DWORD ctorCase3VA;
    DWORD strCase3VA;
    DWORD ctorCase4VA;
    DWORD strCase4VA;
    DWORD ctorCase5VA;
    DWORD strCase5VA;
    DWORD ctorCase7VA;
    DWORD strCase7VA;
    DWORD ctorCase8VA;
    DWORD strCase8VA;
    DWORD ctorCase10VA;
    DWORD strCase10VA;
    DWORD strDefaultVA;
};

static const PfStrategyAddrs kRetailPfStrat = {
    0x004181E0u, 0x004CBFB0u, 0x0069B5E0u, 0x0069B6B0u,
    0x0069B880u, 0x00C18D6Cu,
    0x0069B9A0u, 0x00BD60E0u,
    0x0069B740u, 0x00C18D64u,
    0x0069BA50u, 0x00C18D5Cu,
    0x0069B940u, 0x00C18D50u,
    0x0069BA10u, 0x00C18D48u,
    0x0069B970u, 0x00C18D38u,
    0x0069B820u, 0x00C18D28u,
    0x0069B850u, 0x00C18D10u,
    0x00C18CFCu
};

static const PfStrategyAddrs kSteamPfStrat = {
    0x00418270u, 0x004CC330u, 0x006D9FC0u, 0x006DA090u,
    0x006DA260u, 0x00C2008Cu,
    0x006DA330u, 0x00BD60D8u,
    0x006DA120u, 0x00C20084u,
    0x006DA3E0u, 0x00C2007Cu,
    0x006DA2D0u, 0x00C20070u,
    0x006DA3A0u, 0x00C20068u,
    0x006DA300u, 0x00C20058u,
    0x006DA200u, 0x00C20048u,
    0x006DA230u, 0x00C20030u,
    0x00C2001Cu
};

struct Phase5Addrs {
    // F25: PfQueueExpand internal VAs
    DWORD pfXferErrStrVA;
    DWORD pfXferObjIdVA;
    DWORD pfObjMapLockVA;
    DWORD pfObjMapUnlockVA;
    DWORD pfObjMapMtxVA;
    DWORD pfObjMapLockTagVA;
    DWORD pfPreUpdateVA;
    DWORD theGlobalDataVA;
    DWORD pfAiRecomputeVA;
    DWORD pfPathRecomputeVA;

    // F27: GridScanOpt
    DWORD gridScanLineRva;

    // F28: HeapSortOpt
    DWORD pushHeap8Rva;
    DWORD adjustHeap8Rva;

    // F29: AIGroupOpt v3
    DWORD theAIVA;
    DWORD aiGroupOnEmptyVA;
    DWORD aiGroupAllocVA;
    DWORD aiGroupAddRva;
    DWORD aiGroupRemoveRva;
    DWORD aiGroupDtorRva;
    DWORD objLeaveGroupRva;
    DWORD objEnterGroupRva;
    DWORD aiGroupSize1Rva;

    // F30: QuadtreeQueryOpt v2
    DWORD quadtreeQueryRva;
    DWORD quadResultsAppendRva;
    DWORD quadPdataGetObjRva;
    DWORD quadFilterChainPassVA;
    DWORD quadDefaultDistFnVA;
    DWORD quadAppendGrowVA;

    // F31: WeaponTargetScanOpt v2
    DWORD weaponTargetScanRva;
    DWORD weaponSlotGetC4Rva;
    DWORD weaponSlotRetNullRva;
    DWORD trackerGetTargetRva;
    DWORD trackerInnerRva;
    DWORD trackerFA70Rva;
    DWORD tracker66D0Rva;

    // F32: AllyAssistTargetOpt v3
    DWORD objGetVictimRva;
    DWORD objGetAiTtRva;
    DWORD allyAssistLoopRva;
    DWORD allyAssistAcceptRva;

    // F33: TeamIdleGroupOpt
    DWORD teamIdleCheckRva;
    DWORD modGetTeamRva;
    DWORD getTeamMembersRva;
    DWORD objKindOfMaskRva;
    DWORD aiGroupPred5410Rva;
    DWORD aiGroupPred5460Rva;
    DWORD createGroupRva;
    DWORD populateTeamGroupRva;
    DWORD aiGroupVtableVA;
    DWORD float10Rva;
    DWORD teamIdleHelperVA;
};

static const Phase5Addrs kRetailP5 = {
    // F25
    0x00C1889Cu, 0x00545BE0u, 0x00A2AF50u, 0x00A2B000u, 0x00CD8D80u,
    0x00C187ACu, 0x006B4160u, 0x00CE3E2Cu, 0x0070D950u, 0x006B1F50u,
    // F27
    0x5902A0u,
    // F28
    0x5945D0u, 0x595110u,
    // F29
    0x00CE8908u, 0x008139F0u, 0x004169E0u,
    0x4217C0u, 0x415020u, 0x414FA0u, 0x2DDED0u, 0x2FCD20u, 0x415131u,
    // F30
    0x596AD0u, 0x5968A0u, 0x3C25A0u, 0x00994280u, 0x00994690u, 0x004E4B70u,
    // F31
    0x2F7D90u, 0x323E10u, 0x4805C0u, 0x429810u, 0x429640u, 0x41FA70u, 0x4266D0u,
    // F32
    0x2FC780u, 0x2DDC10u, 0x437BA4u, 0x437BDDu,
    // F33
    0x30CAC0u, 0x2EF740u, 0x4351E0u, 0x3DF6C0u,
    0x405410u, 0x405460u, 0x4211E0u, 0x43C8D0u,
    0x00C5A00Cu, 0x7E66D4u, 0x00838810u
};

static const Phase5Addrs kSteamP5 = {
    // F25
    0x00C1FBC4u, 0x005871E0u, 0x009C9880u, 0x009C9930u, 0x00CDDF20u,
    0x00C1FAD4u, 0x006F2AF0u, 0x00CE8FBCu, 0x0074BD60u, 0x006F08E0u,
    // F27
    0x721540u,
    // F28
    0x725860u, 0x7263A0u,
    // F29
    0x00CEDA98u, 0x00851BD0u, 0u,
    0x45F950u, 0x453200u, 0x453180u, 0x31C410u, 0x33B130u, 0x453311u,
    // F30
    0x727D60u, 0x727B30u, 0x4008F0u, 0x00B25520u, 0x00B25920u, 0u,
    // F31
    0x3361A0u, 0x6FD530u, 0x6F8B40u, 0x467980u, 0x4677B0u, 0x45DC00u, 0x464860u,
    // F32
    0x33AB90u, 0x31C150u, 0x475D44u, 0x475D7Du,
    // F33
    0x34AED0u, 0x32DAF0u, 0x473350u, 0x41D9E0u,
    0x4435D0u, 0x443620u, 0x45F370u, 0x47A980u,
    0x00C60F94u, 0x7E6684u, 0u
};

struct GameBuildAddrs {
    const char* name;
    DWORD timeDateStamp;
    bool  isSteam;

    // Data globals (VAs)
    DWORD theGameLogicVA;
    DWORD thePathfindMgrVA;
    DWORD objFilterGforbVA;
    DWORD theLanVA;
    DWORD desyncFmtStrVA;

    // Engine helper functions (VAs)
    DWORD engineAllocVA;
    DWORD engineFreeVA;
    DWORD objGetTeamVA;
    DWORD playerGetRelVA;
    DWORD objFilterTestTplVA;

    // Hook RVAs (relative to exe base)
    DWORD setNextRva;
    DWORD smDtorRva;
    DWORD smSetStateRva;
    DWORD presentWrapRva;
    DWORD pfOptRva;
    DWORD crcSampleRva;
    DWORD desyncLogRva;
    DWORD hashLookupRva;
    DWORD sapFindRva;
    DWORD sapInsertRva;
    DWORD sapClearRva;
    DWORD sapDestroyRva;
    DWORD allocLinkRva;
    DWORD allocScanRva;
    DWORD pfAllocRva;
    DWORD pfRemRva;
    DWORD pfSetTypeRva;
    DWORD pfUpdTypeRva;
    DWORD pfClrTypeRva;
    DWORD pfDirtyRva;
    DWORD pfSubRbdRva;
    DWORD pfDescRbdRva;
    DWORD pfPostUpdRva;
    DWORD pfResetRva;
    DWORD pfInitRva;
    DWORD pfTearRva;
    DWORD pfChkRva;
    DWORD pfDupRva;
    DWORD actUpdateRva;
    DWORD actProcRva;
    DWORD actRemoveRva;
    DWORD actInsertRva;
    DWORD actClearRva;
    DWORD actDestroyRva;
    DWORD objKindOfRva;
    DWORD objStatusRva;
    DWORD objFilterRva;
    DWORD astarOpenClearRva;
    DWORD astarClosedClearRva;
    DWORD pfQueueContainsRva;
    DWORD pfJobWorkerRva;
    DWORD pfBackoffCallRva;
    DWORD pfBackoffTargetRva;
    DWORD pfAddObjCallRva;
    DWORD pfCellPoolVA;
    const PfStrategyAddrs* pfStrat;
    DWORD hashLookup24Rva;
    DWORD pfMgrDtorRva;
    DWORD pfMgrEnqQ1Rva;
    DWORD pfMgrEnqQ2Rva;
    DWORD pfMgrQueueXferRva;
    DWORD pfMgrProcQueuesRva;
    const Phase5Addrs* p5;
};

static const GameBuildAddrs kRetailAddrs = {
    "Retail-1.12", 0x4A53BB67u, false,
    0x00CD8CE4u, 0x00CE3E30u, 0x00CDBCD4u, 0x00CE3A80u, 0x00C0D528u,
    0x004169A0u, 0x00416830u, 0x006DE1E0u, 0x00849840u, 0x004DFF50u,
    0x201620u, 0x209990u, 0x209B79u, 0x5C6480u,
    0x28ED00u, 0x226782u, 0x204498u, 0x104E10u,
    0x597C20u, 0x597C60u, 0x597CD0u, 0x598250u,
    0x66CD00u, 0x66E52Bu,
    0x293360u, 0x2982C0u, 0x288610u, 0x2A7900u, 0x294BD0u, 0x2A54A0u,
    0x294DE0u, 0x298520u, 0x2A4430u, 0x2ADA80u, 0x2ADB10u, 0x294C80u,
    0x293000u, 0x28EC39u,
    0x598010u, 0x5980E0u, 0x5982B0u, 0x5985E0u, 0x597D60u, 0x598330u,
    0x0DC740u, 0x0D9280u, 0x0E39C0u,
    0x2969D0u, 0x28AA20u, 0x28D340u,
    0x2A2350u, 0x29D8CEu, 0x298960u,
    0x2A7895u, 0x00CE3EB4u, &kRetailPfStrat,
    0x469D00u,
    0x2927D0u, 0x292830u, 0x2928A0u, 0x28D380u, 0x2B45F0u,
    &kRetailP5
};

static const GameBuildAddrs kSteamAddrs = {
    "Steam-1.12", 0x50185C01u, true,
    0x00CDDE84u, 0x00CE8FC0u, 0x00CE0E74u, 0x00CE8C10u, 0x00C149A8u,
    0x00416970u, 0x00416A00u, 0x0071C720u, 0x00887870u, 0x00521950u,
    0x240480u, 0x248880u, 0x248A69u, 0x0F33F0u,
    0x2CD750u, 0x2656B2u, 0x243318u, 0x11F110u,
    0x728EB0u, 0x728EF0u, 0x728F60u, 0x7294E0u,
    0x6015D0u, 0x602DFBu,
    0x2D1D30u, 0x2D6CA0u, 0x2C6FF0u, 0x2E6290u, 0x2D3560u, 0x2E3E30u,
    0x2D3770u, 0x2D6F00u, 0x2E2DC0u, 0x2EC410u, 0x2EC4A0u, 0x2D3610u,
    0x2D19D0u, 0x2CD689u,
    0x7292A0u, 0x729370u, 0x729540u, 0x729870u, 0x728FF0u, 0x7295C0u,
    0x11E0F0u, 0x11B060u, 0x1253F0u,
    0x2D53B0u, 0x2C9450u, 0x2CBD90u,
    0x2E0CE0u, 0x2DC25Eu, 0x2D7340u,
    0x2E6225u, 0x00CE9044u, &kSteamPfStrat,
    0x4A78F0u,
    0x2D11A0u, 0x2D1200u, 0x2D1270u, 0x2CBDD0u, 0x2F2F80u,
    &kSteamP5
};

static const GameBuildAddrs* g_addr = NULL;
static DWORD g_desyncFmtStrVA = 0x00C0D528u;
static volatile LONG g_audioNullPrevented = 0;
static volatile LONG g_teamUafPrevented = 0;

static volatile LONG g_setNextSkips = 0;
static volatile LONG g_smUafPrevented = 0;
static volatile LONG g_smFrameExhausted = 0;
static volatile LONG g_luaExecCount = 0;
static volatile LONG g_pfEarlyExits = 0;
static volatile LONG g_pfMisses = 0;
static volatile LONG g_pfMemoHits = 0;
static volatile LONG g_pfMemoMisses = 0;
static volatile DWORD g_pfCellGen = 1;
static volatile LONG g_pfStratPoolHits = 0;
static volatile LONG g_pfStratPoolFallback = 0;
static volatile LONG g_pfStratHeapReuse = 0;
static volatile LONG g_pfBackoffPass = 0;
static volatile LONG g_pfBackoffSkip = 0;
static volatile LONG g_pfBackoffMpBypass = 0;
static volatile LONG g_pfBackoffMpLogged = 0;
static volatile LONG g_pfBackoffMaxOccA = 0;
static DWORD g_peStamp = 0;
static volatile LONG g_desyncCount = 0;
static volatile LONG g_dumpSeq = 0;
static volatile LONG g_luaMpBlockLogged = 0;
static volatile LONG g_aptMpBlockLogged = 0;

static volatile DWORD g_mainThreadId = 0;
static volatile LONG  g_presentSeq = 0;
static volatile DWORD g_lastPresentTick = 0;
static volatile LONG  g_mainStackGuarDone = 0;

static int FmtBuf(char* dst, size_t cap, const char* fmt, ...)
{
    if (!dst || cap == 0) return 0;
    va_list ap;
    va_start(ap, fmt);
    int n = _vsnprintf(dst, cap - 1, fmt, ap);
    va_end(ap);
    dst[cap - 1] = '\0';
    return (n < 0 || (size_t)n >= cap) ? (int)(cap - 1) : n;
}

static void InitDllDir(HMODULE hMod)
{
    DWORD n = GetModuleFileNameA(hMod, g_dllDir, MAX_PATH);
    while (n > 0 && g_dllDir[n - 1] != '\\') g_dllDir[--n] = 0;
}

static void LoadConfig()
{
    char ini[MAX_PATH];
    FmtBuf(ini, sizeof(ini), "%sRA3Fix.ini", g_dllDir);
    g_cfgChainDXVK          = GetPrivateProfileIntA("RA3Fix", "ChainDXVK", 1, ini);
    g_cfgBindCCD0           = GetPrivateProfileIntA("RA3Fix", "BindCCD0", 1, ini);
    {
        DWORD affLen = GetPrivateProfileStringA("RA3Fix", "AffinityMask", "0", g_cfgAffinityMaskStr, sizeof(g_cfgAffinityMaskStr), ini);
        g_cfgAffinityMaskTruncated = (affLen >= sizeof(g_cfgAffinityMaskStr) - 1);
    }
    g_cfgHighPrio           = GetPrivateProfileIntA("RA3Fix", "HighPriority", 1, ini);
    g_cfgEnableSMFix        = GetPrivateProfileIntA("RA3Fix", "EnableSMFix", 1, ini);
    g_cfgPerfLog            = GetPrivateProfileIntA("RA3Fix", "PerfLog", 1, ini);
    g_cfgLuaBench           = GetPrivateProfileIntA("RA3Fix", "LuaBench", 0, ini);
    g_cfgLuaBenchIntervalMs = GetPrivateProfileIntA("RA3Fix", "LuaBenchIntervalMs", 1000, ini);
    g_cfgLuaBenchLoop       = GetPrivateProfileIntA("RA3Fix", "LuaBenchLoop", 0, ini);
    g_cfgAptLog             = GetPrivateProfileIntA("RA3Fix", "AptLog", 0, ini);
    g_cfgAptCli             = GetPrivateProfileIntA("RA3Fix", "AptCli", 0, ini);
    g_cfgPathfindOpt        = GetPrivateProfileIntA("RA3Fix", "PathfindOpt", 1, ini);
    g_cfgHashOpt            = GetPrivateProfileIntA("RA3Fix", "HashOpt", 1, ini);
    g_cfgSapPairOpt         = GetPrivateProfileIntA("RA3Fix", "SapPairOpt", 1, ini);
    g_cfgAllocBinOpt        = GetPrivateProfileIntA("RA3Fix", "AllocBinOpt", 0, ini);
    g_cfgPfOverlapOpt       = GetPrivateProfileIntA("RA3Fix", "PfOverlapOpt", 1, ini);
    g_cfgAStarOpt           = GetPrivateProfileIntA("RA3Fix", "AStarOpt", 1, ini);
    g_cfgPfStrategyPoolOpt  = GetPrivateProfileIntA("RA3Fix", "PfStrategyPoolOpt", 1, ini);
    g_cfgPfQueueExpand      = GetPrivateProfileIntA("RA3Fix", "PfQueueExpand", 0, ini);
    g_cfgPfQueueQ2PerFrame  = GetPrivateProfileIntA("RA3Fix", "PfQueueQ2PerFrame", 2, ini);
    if (g_cfgPfQueueQ2PerFrame < 1) g_cfgPfQueueQ2PerFrame = 1;
    if (g_cfgPfQueueQ2PerFrame > 32) g_cfgPfQueueQ2PerFrame = 32;
    g_cfgGridScanOpt        = GetPrivateProfileIntA("RA3Fix", "GridScanOpt", 1, ini);
    g_cfgHeapSortOpt        = GetPrivateProfileIntA("RA3Fix", "HeapSortOpt", 0, ini);
    g_cfgPathBackoff        = GetPrivateProfileIntA("RA3Fix", "PathBackoff", 0, ini);
    g_cfgPathBackoffPeriod  = GetPrivateProfileIntA("RA3Fix", "PathBackoffPeriod", 8, ini);
    g_cfgPathBackoffQueueMin = GetPrivateProfileIntA("RA3Fix", "PathBackoffQueueMin", 96, ini);
    g_cfgLanNicFix          = GetPrivateProfileIntA("RA3Fix", "LanNicFix", 1, ini);
    g_cfgLanFilterVirtual   = GetPrivateProfileIntA("RA3Fix", "LanFilterVirtual", 1, ini);
    GetPrivateProfileStringA("RA3Fix", "LanBindIP", "", g_cfgLanBindIP, sizeof(g_cfgLanBindIP), ini);
    g_cfgLanExtRule         = GetPrivateProfileIntA("RA3Fix", "LanExtRule", 0, ini);
    g_cfgExtDisableSW       = GetPrivateProfileIntA("RA3Fix", "ExtDisableSuperWeapon", 0, ini) ? 1 : 0;
    g_cfgExtCoronaPVE       = GetPrivateProfileIntA("RA3Fix", "ExtCoronaPVE", 0, ini) ? 1 : 0;
    g_cfgExtScatterOre      = GetPrivateProfileIntA("RA3Fix", "ExtScatterOre", 0, ini) ? 1 : 0;
    GetPrivateProfileStringA("RA3Fix", "ExtCheatMultiplier", "1.0", g_cfgExtCheatMult, sizeof(g_cfgExtCheatMult), ini);
    GetPrivateProfileStringA("RA3Fix", "ExtAICheatMultiplier", "-1.0", g_cfgExtAICheatMult, sizeof(g_cfgExtAICheatMult), ini);
    g_cfgActivePairOpt      = GetPrivateProfileIntA("RA3Fix", "ActivePairOpt", 1, ini);
    g_cfgAIGroupOpt         = GetPrivateProfileIntA("RA3Fix", "AIGroupOpt", 1, ini);
    g_cfgQuadtreeQueryOpt   = GetPrivateProfileIntA("RA3Fix", "QuadtreeQueryOpt", 1, ini);
    g_cfgWeaponTargetScanOpt = GetPrivateProfileIntA("RA3Fix", "WeaponTargetScanOpt", 1, ini);
    g_cfgAllyAssistTargetOpt = GetPrivateProfileIntA("RA3Fix", "AllyAssistTargetOpt", 1, ini);
    g_cfgTeamIdleGroupOpt   = GetPrivateProfileIntA("RA3Fix", "TeamIdleGroupOpt", 1, ini);
    g_cfgObjFilterOpt       = GetPrivateProfileIntA("RA3Fix", "ObjFilterOpt", 1, ini);
    g_cfgAudioNullFix       = GetPrivateProfileIntA("RA3Fix", "AudioNullFix", 1, ini);
    g_cfgTeamUafFix         = GetPrivateProfileIntA("RA3Fix", "TeamUafFix", 1, ini);
    g_cfgObjLookupNullFix   = GetPrivateProfileIntA("RA3Fix", "ObjLookupNullFix", 1, ini);
    g_cfgDrawModNullFix     = GetPrivateProfileIntA("RA3Fix", "DrawModNullFix", 1, ini);
    g_cfgDesyncLog          = GetPrivateProfileIntA("RA3Fix", "DesyncLog", 0, ini);
    g_cfgCrashDiag          = GetPrivateProfileIntA("RA3Fix", "CrashDiag", 1, ini);
    g_cfgHangWatchdogSec    = GetPrivateProfileIntA("RA3Fix", "HangWatchdogSec", 0, ini);
    if (g_cfgLuaBenchIntervalMs < 100) g_cfgLuaBenchIntervalMs = 100;
    if (g_cfgHangWatchdogSec < 0) g_cfgHangWatchdogSec = 0;
    if (g_cfgPathBackoffQueueMin < 1) g_cfgPathBackoffQueueMin = 1;
    if (g_cfgPathBackoffQueueMin > 511) g_cfgPathBackoffQueueMin = 511;
    {
        int p = g_cfgPathBackoffPeriod;
        if (p < 2) p = 2;
        else if (p > 32) p = 32;
        else {
            int po2 = 2;
            while ((po2 << 1) <= p) po2 <<= 1;
            p = po2;
        }
        g_cfgPathBackoffPeriod = p;
    }
}

static void LogToFile(const char* fileName, const char* fmt, va_list ap)
{
    char line[896];
    SYSTEMTIME st;
    GetLocalTime(&st);
    int off = FmtBuf(line, sizeof(line), "[%04u-%02u-%02u %02u:%02u:%02u.%03u] ",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    if (off > 0 && (size_t)off < sizeof(line) - 3) {
        _vsnprintf(line + off, sizeof(line) - (size_t)off - 3, fmt, ap);
    }
    line[sizeof(line) - 3] = '\0';
    lstrcatA(line, "\r\n");

    char path[MAX_PATH];
    FmtBuf(path, sizeof(path), "%s%s", g_dllDir, fileName);
    HANDLE f = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w;
        WriteFile(f, line, (DWORD)lstrlenA(line), &w, NULL);
        CloseHandle(f);
    }
}

static void Log(const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    LogToFile("RA3Fix.log", fmt, ap);
    va_end(ap);
}

static void LogHang(const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    LogToFile("RA3Fix_hang.log", fmt, ap);
    va_end(ap);
}

static bool RangeReadable(DWORD addr, DWORD size)
{
    if (!addr || !size) return false;
    MEMORY_BASIC_INFORMATION mbi;
    while (size) {
        if (!VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi))) return false;
        if (mbi.State != MEM_COMMIT) return false;
        if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
        DWORD regionEnd = (DWORD)((BYTE*)mbi.BaseAddress + mbi.RegionSize);
        DWORD chunk = regionEnd - addr;
        if (chunk >= size) return true;
        addr += chunk;
        size -= chunk;
    }
    return true;
}

static bool RangeWritable(DWORD addr, DWORD size)
{
    if (!addr || !size) return false;
    MEMORY_BASIC_INFORMATION mbi;
    const DWORD writeMask = PAGE_READWRITE | PAGE_WRITECOPY |
                            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    while (size) {
        if (!VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi))) return false;
        if (mbi.State != MEM_COMMIT) return false;
        if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
        if ((mbi.Protect & writeMask) == 0) return false;
        DWORD regionEnd = (DWORD)((BYTE*)mbi.BaseAddress + mbi.RegionSize);
        DWORD chunk = regionEnd - addr;
        if (chunk >= size) return true;
        addr += chunk;
        size -= chunk;
    }
    return true;
}

static bool TryGetGameFrameAndMode(DWORD* frameOut, DWORD* modeOut)
{
    DWORD frame = 0, mode = 0;
    bool ok = false;
    if (g_addr) {
        __try {
            DWORD gl = *(DWORD*)(g_addr->theGameLogicVA);
            if (gl >= 0x10000u) {
                frame = *(DWORD*)(gl + 0x50);
                mode  = *(DWORD*)(gl + 0x148);
                ok = true;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            frame = 0;
            mode = 0;
            ok = false;
        }
    }
    if (frameOut) *frameOut = frame;
    if (modeOut)  *modeOut  = mode;
    return ok;
}

static void GetGameFrameAndMode(DWORD* frameOut, DWORD* modeOut)
{
    TryGetGameFrameAndMode(frameOut, modeOut);
}

static DWORD GetCurrentGameFrame()
{
    DWORD frame = 0;
    GetGameFrameAndMode(&frame, NULL);
    return frame;
}

static DWORD GetCurrentGameMode()
{
    DWORD mode = 0;
    GetGameFrameAndMode(NULL, &mode);
    return mode;
}

static bool IsMultiplayerMode(DWORD mode)
{
    // Exact set checked by DesyncCheck @ 0x00604478..0x0060448A
    return (mode == 1 || mode == 4 || mode == 6 || mode == 7);
}

static void ReadFpControlWords(DWORD* mxcsrOut, WORD* fpcwOut)
{
    DWORD mx = 0;
    WORD cw = 0;
    __try {
        mx = _mm_getcsr();
        __asm fnstcw cw
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    if (mxcsrOut) *mxcsrOut = mx;
    if (fpcwOut)  *fpcwOut  = cw;
}

static void QueryVirtualMemoryStats(SIZE_T* totalFreeOut, SIZE_T* largestFreeOut)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    BYTE* cur = (BYTE*)si.lpMinimumApplicationAddress;
    BYTE* hi  = (BYTE*)si.lpMaximumApplicationAddress;
    SIZE_T totalFree = 0;
    SIZE_T largestFree = 0;
    MEMORY_BASIC_INFORMATION mbi;
    while (cur < hi) {
        if (!VirtualQuery(cur, &mbi, sizeof(mbi)) || mbi.RegionSize == 0) break;
        if (mbi.State == MEM_FREE) {
            totalFree += mbi.RegionSize;
            if (mbi.RegionSize > largestFree) largestFree = mbi.RegionSize;
        }
        BYTE* next = (BYTE*)mbi.BaseAddress + mbi.RegionSize;
        if (next <= cur) break;
        cur = next;
    }
    if (totalFreeOut) *totalFreeOut = totalFree;
    if (largestFreeOut) *largestFreeOut = largestFree;
}

static void FormatAddrWithModule(DWORD addr, char* out, int outSize)
{
    HMODULE hMod = NULL;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)(DWORD_PTR)addr, &hMod) && hMod) {
        char modPath[MAX_PATH] = {0};
        GetModuleFileNameA(hMod, modPath, MAX_PATH);
        const char* base = modPath;
        for (const char* p = modPath; *p; p++) {
            if (*p == '\\' || *p == '/') base = p + 1;
        }
        _snprintf(out, (size_t)outSize, "%s+0x%06X", base, addr - (DWORD)hMod);
    } else {
        _snprintf(out, (size_t)outSize, "0x%08X", addr);
    }
    out[outSize - 1] = '\0';
}

static volatile LONG g_resumeFailCount = 0;
static volatile LONG g_resumeFirstErr  = 0;

static bool ResumeAndCloseThreads(HANDLE* suspended, int nSusp)
{
    bool allResumed = true;
    for (int i = 0; i < nSusp; i++) {
        bool ok = (ResumeThread(suspended[i]) != (DWORD)-1);
        if (!ok) {
            // Bounded retry once for transient failure before classifying as live resume failure.
            ok = (ResumeThread(suspended[i]) != (DWORD)-1);
        }
        if (!ok) {
            DWORD err = GetLastError();
            bool exited = (WaitForSingleObject(suspended[i], 0) == WAIT_OBJECT_0);
            if (!exited) {
                allResumed = false;
                if (InterlockedIncrement(&g_resumeFailCount) == 1) {
                    InterlockedExchange(&g_resumeFirstErr, (LONG)err);
                }
            }
        }
    }
    for (int i = 0; i < nSusp; i++) {
        CloseHandle(suspended[i]);
    }
    return allResumed;
}

typedef NTSTATUS (NTAPI *PFN_NtQuerySystemInformation)(
    SYSTEM_INFORMATION_CLASS SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

static_assert(sizeof(SYSTEM_PROCESS_INFORMATION) == 0xB8, "x86 SYSTEM_PROCESS_INFORMATION size mismatch");
static_assert(sizeof(SYSTEM_THREAD_INFORMATION) == 0x40, "x86 SYSTEM_THREAD_INFORMATION size mismatch");

// Uses NtQuerySystemInformation(SystemProcessInformation) into a caller-owned pre-allocated
// VirtualAlloc buffer so no caller-side allocations or CreateToolhelp32Snapshot heap/loader
// locks are taken while other threads in the process are suspended.
static bool QueryProcessThreadIdsNoAlloc(
    PFN_NtQuerySystemInformation fnNtQsi,
    BYTE* buf, ULONG bufSize,
    DWORD pid, DWORD selfTid,
    DWORD* outTids, int maxTids, int* outCount,
    bool* outNeedMoreBuf)
{
    *outCount = 0;
    *outNeedMoreBuf = false;
    ULONG retLen = 0;
    NTSTATUS st = fnNtQsi(SystemProcessInformation, buf, bufSize, &retLen);
    if (st == (NTSTATUS)0xC0000004L) { // STATUS_INFO_LENGTH_MISMATCH
        *outNeedMoreBuf = true;
        return false;
    }
    if (st < 0) return false;
    if (retLen == 0 || retLen > bufSize) return false;

    ULONG validLen = retLen;
    ULONG offset = 0;
    while (offset <= validLen && (validLen - offset) >= sizeof(SYSTEM_PROCESS_INFORMATION)) {
        const SYSTEM_PROCESS_INFORMATION* spi = (const SYSTEM_PROCESS_INFORMATION*)(buf + offset);
        ULONG nextOff = spi->NextEntryOffset;
        ULONG recLen = validLen - offset;
        if (nextOff != 0) {
            if (nextOff < sizeof(SYSTEM_PROCESS_INFORMATION) ||
                (nextOff & 7u) != 0 ||
                nextOff > validLen - offset) {
                return false;
            }
            recLen = nextOff;
        }
        if ((DWORD)(uintptr_t)spi->UniqueProcessId == pid) {
            ULONG nThreads = spi->NumberOfThreads;
            ULONG availAfterHdr = recLen - (ULONG)sizeof(SYSTEM_PROCESS_INFORMATION);
            if (nThreads > availAfterHdr / (ULONG)sizeof(SYSTEM_THREAD_INFORMATION)) {
                return false;
            }
            const SYSTEM_THREAD_INFORMATION* threads = (const SYSTEM_THREAD_INFORMATION*)(spi + 1);
            int count = 0;
            for (ULONG i = 0; i < nThreads; i++) {
                DWORD tid = (DWORD)(uintptr_t)threads[i].ClientId.UniqueThread;
                if (tid == 0 || tid == selfTid) continue;
                if (count >= maxTids) return false;
                outTids[count++] = tid;
            }
            *outCount = count;
            return true;
        }
        if (nextOff == 0) break;
        offset += nextOff;
    }
    return false;
}

static bool SuspendOtherThreadsAndPatchBytes(BYTE* t, const BYTE* code, int codeLen, int patchLen)
{
    if (!t || !code || codeLen <= 0 || patchLen < codeLen) return false;
    // Global circuit breaker: if any prior patch left a live thread unresumed, refuse further
    // suspend/patch rounds to avoid deadlocking on locks held by that thread.
    if (InterlockedCompareExchange(&g_resumeFailCount, 0, 0) != 0) return false;

    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    PFN_NtQuerySystemInformation fnNtQsi = hNtdll
        ? (PFN_NtQuerySystemInformation)GetProcAddress(hNtdll, "NtQuerySystemInformation")
        : NULL;
    if (!fnNtQsi) return false;

    DWORD addr = (DWORD)t;
    DWORD pid = GetCurrentProcessId();
    DWORD selfTid = GetCurrentThreadId();

    // Allocate snapshot buffer BEFORE suspending any threads (never allocate while suspended).
    ULONG bufSize = 2u * 1024u * 1024u;
    BYTE* buf = (BYTE*)VirtualAlloc(NULL, bufSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) return false;

    bool patched = false;
    for (int attempt = 0; attempt < 8; attempt++) {
        DWORD firstTids[256];
        int nFirst = 0;
        bool needMore = false;
        bool ok1 = false;
        for (int grow = 0; grow < 5; grow++) {
            ok1 = QueryProcessThreadIdsNoAlloc(fnNtQsi, buf, bufSize, pid, selfTid,
                                               firstTids, 256, &nFirst, &needMore);
            if (ok1 || !needMore || bufSize >= 32u * 1024u * 1024u) break;
            VirtualFree(buf, 0, MEM_RELEASE);
            bufSize *= 2u;
            buf = (BYTE*)VirtualAlloc(NULL, bufSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!buf) return false;
        }
        if (!ok1) {
            Sleep(1);
            continue;
        }

        HANDLE suspended[256];
        DWORD suspendedTids[256];
        int nSusp = 0;
        bool enumOk = true;

        for (int i = 0; i < nFirst; i++) {
            DWORD tid = firstTids[i];
            HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                                  THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                                  FALSE, tid);
            if (!h) {
                if (GetLastError() == ERROR_INVALID_PARAMETER) {
                    continue; // Thread exited between snapshot and OpenThread
                }
                enumOk = false;
                break;
            }
            // Verify TID still belongs to our process (guards against cross-process TID reuse).
            if (GetProcessIdOfThread(h) != pid) {
                CloseHandle(h);
                continue;
            }
            if (SuspendThread(h) == (DWORD)-1) {
                CloseHandle(h);
                enumOk = false;
                break;
            }
            suspended[nSusp] = h;
            suspendedTids[nSusp] = tid;
            nSusp++;
        }

        if (!enumOk) {
            ResumeAndCloseThreads(suspended, nSusp);
            break;
        }

        // Synchronously confirm every suspended thread has actually stopped (SuspendThread is async;
        // GetThreadContext acts as the stop barrier) AND verify no EIP lies in the patch range.
        bool clear = true;
        for (int i = 0; i < nSusp; i++) {
            CONTEXT ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_CONTROL;
            if (!GetThreadContext(suspended[i], &ctx)) {
                clear = false;
                break;
            }
            if (ctx.Eip >= addr && ctx.Eip < addr + (DWORD)patchLen) {
                clear = false;
                break;
            }
        }

        if (!clear) {
            bool resumed = ResumeAndCloseThreads(suspended, nSusp);
            if (!resumed) break; // Never stack another suspend round if a live thread failed to resume
            Sleep(1);
            continue;
        }

        // Second snapshot convergence check AFTER all suspended threads are confirmed stopped,
        // using the ALREADY-ALLOCATED buffer (zero caller-side locks/allocs).
        DWORD secondTids[256];
        int nSecond = 0;
        bool needMore2 = false;
        bool converged = QueryProcessThreadIdsNoAlloc(fnNtQsi, buf, bufSize, pid, selfTid,
                                                      secondTids, 256, &nSecond, &needMore2);
        if (converged) {
            for (int i = 0; i < nSecond; i++) {
                bool known = false;
                for (int j = 0; j < nSusp; j++) {
                    if (suspendedTids[j] == secondTids[i]) {
                        known = true;
                        break;
                    }
                }
                if (!known) {
                    converged = false;
                    break;
                }
            }
        }

        if (!converged) {
            bool resumed = ResumeAndCloseThreads(suspended, nSusp);
            if (!resumed) break;
            if (needMore2 && bufSize < 32u * 1024u * 1024u) {
                VirtualFree(buf, 0, MEM_RELEASE);
                bufSize *= 2u;
                buf = (BYTE*)VirtualAlloc(NULL, bufSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (!buf) return false;
            }
            Sleep(1);
            continue;
        }

        memcpy(t, code, (SIZE_T)codeLen);
        for (int i = codeLen; i < patchLen; i++) t[i] = 0x90;
        FlushInstructionCache(GetCurrentProcess(), t, (SIZE_T)patchLen);
        // Preserve patched=true even if ResumeAndCloseThreads records a live resume failure
        // (so callers never free a live trampoline); g_resumeFailCount trips the global circuit
        // breaker for subsequent patches, and we avoid calling Log() here while a thread may be stuck.
        ResumeAndCloseThreads(suspended, nSusp);
        patched = true;
        break;
    }

    VirtualFree(buf, 0, MEM_RELEASE);
    return patched;
}

static bool SuspendOtherThreadsAndPatch(BYTE* t, const BYTE jmp5[5], int patchLen)
{
    if (!jmp5 || patchLen < 5) return false;
    return SuspendOtherThreadsAndPatchBytes(t, jmp5, 5, patchLen);
}

static bool AtomicWriteJmp(void* target, void* dest, int patchLen)
{
    if (!target || patchLen < 5) return false;
    BYTE* t = (BYTE*)target;
    DWORD addr = (DWORD)target;

    BYTE jmp5[5];
    jmp5[0] = 0xE9;
    *(DWORD*)(jmp5 + 1) = (DWORD)dest - (addr + 5);

    // Always suspend other threads, verify snapshot convergence, and verify EIP outside patch range
    return SuspendOtherThreadsAndPatch(t, jmp5, patchLen);
}

static const int MAX_EXE_CODE_SECTIONS = 16;
static DWORD g_exeCodeLo[MAX_EXE_CODE_SECTIONS];
static DWORD g_exeCodeHi[MAX_EXE_CODE_SECTIONS];
static int   g_exeCodeCount = 0;
static LONG  g_exeCodeInited = 0; // 0=not tried, 1=ok, -1=failed

static bool InitExeCodeSections(BYTE* exe, DWORD* minLoOut, DWORD* maxHiOut)
{
    if (!exe) return false;
    DWORD loArr[MAX_EXE_CODE_SECTIONS];
    DWORD hiArr[MAX_EXE_CODE_SECTIONS];
    int count = 0;
    DWORD minLo = 0xFFFFFFFFu;
    DWORD maxHi = 0;
    __try {
        IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)exe;
        if (!RangeReadable((DWORD)dos, sizeof(IMAGE_DOS_HEADER)) ||
            dos->e_magic != IMAGE_DOS_SIGNATURE ||
            dos->e_lfanew < 0 || dos->e_lfanew > 0x10000) {
            return false;
        }
        IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(exe + dos->e_lfanew);
        if (!RangeReadable((DWORD)nt, sizeof(IMAGE_NT_HEADERS)) ||
            nt->Signature != IMAGE_NT_SIGNATURE ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
            return false;
        }
        WORD optSz = nt->FileHeader.SizeOfOptionalHeader;
        if (optSz < sizeof(IMAGE_OPTIONAL_HEADER32) || optSz > 0x1000) return false;
        WORD nSec = nt->FileHeader.NumberOfSections;
        if (nSec == 0 || nSec > 96) return false;
        IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        if (!RangeReadable((DWORD)sec, (DWORD)nSec * sizeof(IMAGE_SECTION_HEADER))) return false;
        DWORD sizeOfImage = nt->OptionalHeader.SizeOfImage;
        if (sizeOfImage < 0x1000) return false;

        for (WORD s = 0; s < nSec; s++) {
            if ((sec[s].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) continue;
            DWORD vaddr = sec[s].VirtualAddress;
            DWORD vsize = sec[s].Misc.VirtualSize ? sec[s].Misc.VirtualSize : sec[s].SizeOfRawData;
            if (vsize == 0 || vaddr >= sizeOfImage || vsize > sizeOfImage - vaddr) continue;
            if (vaddr > 0xFFFFFFFFu - (DWORD)exe) continue;
            DWORD lo = (DWORD)exe + vaddr;
            if (vsize > 0xFFFFFFFFu - lo) continue;
            DWORD hi = lo + vsize;
            if (hi <= lo) continue;
            if (count >= MAX_EXE_CODE_SECTIONS) return false;
            loArr[count] = lo;
            hiArr[count] = hi;
            count++;
            if (lo < minLo) minLo = lo;
            if (hi > maxHi) maxHi = hi;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    if (count == 0 || minLo >= maxHi) return false;
    for (int i = 0; i < count; i++) {
        g_exeCodeLo[i] = loArr[i];
        g_exeCodeHi[i] = hiArr[i];
    }
    g_exeCodeCount = count;
    InterlockedExchange(&g_exeCodeInited, 1);
    if (minLoOut) *minLoOut = minLo;
    if (maxHiOut) *maxHiOut = maxHi;
    return true;
}

static bool IsAddrInCachedExeCode(DWORD addr)
{
    LONG st = InterlockedCompareExchange(&g_exeCodeInited, 0, 0);
    if (st == 0) {
        BYTE* exe = (BYTE*)GetModuleHandleA(NULL);
        if (!InitExeCodeSections(exe, NULL, NULL)) {
            InterlockedCompareExchange(&g_exeCodeInited, -1, 0);
            return false;
        }
        st = 1;
    }
    if (st != 1) return false;
    for (int i = 0; i < g_exeCodeCount; i++) {
        if (addr >= g_exeCodeLo[i] && addr < g_exeCodeHi[i]) return true;
    }
    return false;
}

static bool ValidatePeImportDir(BYTE* base, IMAGE_IMPORT_DESCRIPTOR** impOut,
                                DWORD* impMaxCountOut, DWORD* sizeOfImageOut)
{
    if (!base) return false;
    __try {
        IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
        if (!RangeReadable((DWORD)dos, sizeof(IMAGE_DOS_HEADER)) ||
            dos->e_magic != IMAGE_DOS_SIGNATURE ||
            dos->e_lfanew < 0 || dos->e_lfanew > 0x10000) {
            return false;
        }
        IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
        if (!RangeReadable((DWORD)nt, sizeof(IMAGE_NT_HEADERS)) ||
            nt->Signature != IMAGE_NT_SIGNATURE ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
            return false;
        }
        WORD optSz = nt->FileHeader.SizeOfOptionalHeader;
        if (optSz < sizeof(IMAGE_OPTIONAL_HEADER32) || optSz > 0x1000) return false;
        if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_IMPORT) return false;
        DWORD sizeOfImage = nt->OptionalHeader.SizeOfImage;
        if (sizeOfImage < 0x1000 || sizeOfImage > 0x7FFFFFFFu) return false;
        if ((DWORD)base > 0xFFFFFFFFu - sizeOfImage) return false;
        IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (!dir.VirtualAddress || dir.VirtualAddress >= sizeOfImage) {
            return false;
        }
        DWORD maxBytes = sizeOfImage - dir.VirtualAddress;
        if (dir.Size < maxBytes) {
            maxBytes = dir.Size;
        }
        if (maxBytes < sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            return false;
        }
        IMAGE_IMPORT_DESCRIPTOR* imp = (IMAGE_IMPORT_DESCRIPTOR*)(base + dir.VirtualAddress);
        if (!RangeReadable((DWORD)imp, sizeof(IMAGE_IMPORT_DESCRIPTOR))) return false;
        if (impOut) *impOut = imp;
        if (impMaxCountOut) *impMaxCountOut = maxBytes / sizeof(IMAGE_IMPORT_DESCRIPTOR);
        if (sizeOfImageOut) *sizeOfImageOut = sizeOfImage;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool PeStrEqA(const BYTE* base, DWORD sizeOfImage, DWORD rva, const char* target, bool caseInsensitive)
{
    if (!base || !target || rva >= sizeOfImage) return false;
    DWORD need = (DWORD)lstrlenA(target) + 1; // include NUL terminator
    if (need > sizeOfImage - rva) return false;
    const char* s = (const char*)(base + rva);
    if (!RangeReadable((DWORD)s, need)) return false;
    for (DWORD i = 0; i < need; i++) {
        unsigned char c1 = (unsigned char)s[i];
        unsigned char c2 = (unsigned char)target[i];
        if (caseInsensitive) {
            if (c1 >= 'A' && c1 <= 'Z') c1 = (unsigned char)(c1 + ('a' - 'A'));
            if (c2 >= 'A' && c2 <= 'Z') c2 = (unsigned char)(c2 + ('a' - 'A'));
        }
        if (c1 != c2) return false;
    }
    return true;
}

static bool IsAddrInExeCode(BYTE* exe, DWORD addr)
{
    if (!exe || addr < (DWORD)exe) return false;
    __try {
        IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)exe;
        if (!RangeReadable((DWORD)dos, sizeof(IMAGE_DOS_HEADER)) ||
            dos->e_magic != IMAGE_DOS_SIGNATURE ||
            dos->e_lfanew < 0 || dos->e_lfanew > 0x10000) {
            return false;
        }
        IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(exe + dos->e_lfanew);
        if (!RangeReadable((DWORD)nt, sizeof(IMAGE_NT_HEADERS)) ||
            nt->Signature != IMAGE_NT_SIGNATURE ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
            return false;
        }
        WORD optSz = nt->FileHeader.SizeOfOptionalHeader;
        if (optSz < sizeof(IMAGE_OPTIONAL_HEADER32) || optSz > 0x1000) return false;
        WORD nSec = nt->FileHeader.NumberOfSections;
        if (nSec == 0 || nSec > 96) return false;
        IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        if (!RangeReadable((DWORD)sec, (DWORD)nSec * sizeof(IMAGE_SECTION_HEADER))) return false;
        DWORD sizeOfImage = nt->OptionalHeader.SizeOfImage;
        if (sizeOfImage < 0x1000) return false;

        for (WORD s = 0; s < nSec; s++) {
            if ((sec[s].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) continue;
            DWORD vaddr = sec[s].VirtualAddress;
            DWORD vsize = sec[s].Misc.VirtualSize ? sec[s].Misc.VirtualSize : sec[s].SizeOfRawData;
            if (vsize == 0 || vaddr >= sizeOfImage || vsize > sizeOfImage - vaddr) continue;
            if (vaddr > 0xFFFFFFFFu - (DWORD)exe) continue;
            DWORD lo = (DWORD)exe + vaddr;
            if (vsize > 0xFFFFFFFFu - lo) continue;
            DWORD hi = lo + vsize;
            if (hi <= lo) continue;
            if (addr >= lo && addr < hi) return true;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return false;
}

static bool InstallInlineHook(void* target, void* hookFn, int copyLen, void** origOut)
{
    if (copyLen < 5 || copyLen > 16) return false;
    DWORD alignedAddr = ((DWORD)target) & ~7u;
    SIZE_T protLen = (SIZE_T)(((DWORD)target - alignedAddr) + (DWORD)(copyLen < 8 ? 8 : copyLen) + 8);
    if (!RangeReadable(alignedAddr, (DWORD)protLen)) return false;
    BYTE* tramp = (BYTE*)VirtualAlloc(NULL, 32, MEM_COMMIT | MEM_RESERVE,
                                      PAGE_EXECUTE_READWRITE);
    if (!tramp) return false;

    DWORD oldProt;
    if (!VirtualProtect((void*)alignedAddr, protLen, PAGE_EXECUTE_READWRITE, &oldProt)) {
        VirtualFree(tramp, 0, MEM_RELEASE);
        return false;
    }
    memcpy(tramp, target, (SIZE_T)copyLen);
    tramp[copyLen] = 0xE9;
    *(DWORD*)(tramp + copyLen + 1) =
        (DWORD)target + (DWORD)copyLen - ((DWORD)tramp + (DWORD)copyLen + 5);
    *origOut = tramp;

    bool patched = AtomicWriteJmp(target, hookFn, copyLen);

    VirtualProtect((void*)alignedAddr, protLen, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), (void*)alignedAddr, protLen);
    if (!patched) {
        *origOut = NULL;
        VirtualFree(tramp, 0, MEM_RELEASE);
        return false;
    }
    return true;
}

static bool InstallRawJmp(void* target, void* detourFn, int patchLen)
{
    if (patchLen < 5) return false;
    DWORD alignedAddr = ((DWORD)target) & ~7u;
    SIZE_T protLen = (SIZE_T)(((DWORD)target - alignedAddr) + (DWORD)(patchLen < 8 ? 8 : patchLen));
    if (!RangeReadable(alignedAddr, (DWORD)protLen)) return false;
    DWORD oldProt;
    if (!VirtualProtect((void*)alignedAddr, protLen, PAGE_EXECUTE_READWRITE, &oldProt))
        return false;
    bool patched = AtomicWriteJmp(target, detourFn, patchLen);
    VirtualProtect((void*)alignedAddr, protLen, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), (void*)alignedAddr, protLen);
    return patched;
}

static bool InstallRawCall(void* target, void* detourFn)
{
    if (!target) return false;
    DWORD alignedAddr = ((DWORD)target) & ~7u;
    SIZE_T protLen = (SIZE_T)(((DWORD)target - alignedAddr) + 8u);
    if (!RangeReadable(alignedAddr, (DWORD)protLen)) return false;
    DWORD oldProt;
    if (!VirtualProtect((void*)alignedAddr, protLen, PAGE_EXECUTE_READWRITE, &oldProt))
        return false;
    BYTE call5[5];
    call5[0] = 0xE8;
    *(DWORD*)(call5 + 1) = (DWORD)detourFn - ((DWORD)target + 5);
    bool patched = SuspendOtherThreadsAndPatch((BYTE*)target, call5, 5);
    VirtualProtect((void*)alignedAddr, protLen, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), (void*)alignedAddr, protLen);
    return patched;
}

static bool InstallInlinePatch(void* target, const BYTE* code, int codeLen, int patchLen)
{
    if (!target || !code || codeLen <= 0 || patchLen < codeLen) return false;
    DWORD alignedAddr = ((DWORD)target) & ~7u;
    SIZE_T protLen = (SIZE_T)(((DWORD)target - alignedAddr) + (DWORD)(patchLen < 8 ? 8 : patchLen));
    if (!RangeReadable(alignedAddr, (DWORD)protLen)) return false;
    DWORD oldProt;
    if (!VirtualProtect((void*)alignedAddr, protLen, PAGE_EXECUTE_READWRITE, &oldProt))
        return false;
    bool patched = SuspendOtherThreadsAndPatchBytes((BYTE*)target, code, codeLen, patchLen);
    VirtualProtect((void*)alignedAddr, protLen, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), (void*)alignedAddr, protLen);
    return patched;
}

// Forward declaration for Fix 2 -> CrashDiag minidump integration
static void WriteMiniDumpSafe(EXCEPTION_POINTERS* ep, const char* tag);

// ---------------------------------------------------------------------------
// Fix 1: AptTarget::SetNext walk guard (RVA 0x201620, 7B)
//   Verified ABI: void __thiscall SetNext(void* self, int* outParam)
//   Narrow SEH to validation reads only; never wrap g_origSetNext in __try.
// ---------------------------------------------------------------------------
typedef void (__thiscall *PFN_SetNext)(void* self, int* outParam);
static PFN_SetNext g_origSetNext = NULL;

static void LogSetNextSkip(const char* fmt, ...)
{
    LONG cnt = InterlockedIncrement(&g_setNextSkips);
    if (cnt <= 20 || (cnt % 100) == 0) {
        DWORD frame = 0, mode = 0;
        GetGameFrameAndMode(&frame, &mode);
        char msg[384];
        va_list ap;
        va_start(ap, fmt);
        _vsnprintf(msg, sizeof(msg) - 1, fmt, ap);
        va_end(ap);
        msg[sizeof(msg) - 1] = '\0';
        Log("SetNext[#%ld frame=%u mode=%u%s]: %s",
            cnt, frame, mode, IsMultiplayerMode(mode) ? " DESYNC_SUSPECT" : "", msg);
    }
}

static bool ValidateSetNext(void* self, int* outParam)
{
    if ((DWORD)self < 0x10000) {
        LogSetNextSkip("NULL/low self=%p -> skip", self);
        return false;
    }
    __try {
        DWORD count = *(DWORD*)((BYTE*)self + 0x14);
        DWORD array = *(DWORD*)((BYTE*)self + 0x10);

        if (count > 0x4000) {
            LogSetNextSkip("bogus count=%u self=%p array=0x%08X -> skip", count, self, array);
            return false;
        }
        if (count == 0)
            return true;

        if ((DWORD)outParam < 0x10000 || array < 0x10000) {
            LogSetNextSkip("bad outParam=%p or array=0x%08X -> skip", outParam, array);
            return false;
        }

        if (InterlockedCompareExchange(&g_exeCodeInited, 0, 0) == 0) {
            BYTE* exe = (BYTE*)GetModuleHandleA(NULL);
            if (!InitExeCodeSections(exe, NULL, NULL)) {
                InterlockedCompareExchange(&g_exeCodeInited, -1, 0);
                LogSetNextSkip("failed to resolve PE code sections -> skip");
                return false;
            }
        }
        if (InterlockedCompareExchange(&g_exeCodeInited, 0, 0) != 1) {
            LogSetNextSkip("PE code sections unavailable -> skip");
            return false;
        }
        for (DWORD i = 0; i < count; i++) {
            DWORD fn = *(DWORD*)(array + i * 16);
            if (!IsAddrInCachedExeCode(fn)) {
                LogSetNextSkip("entry[%u] fn=0x%08X outside executable PE sections, self=%p array=0x%08X count=%u -> skip",
                    i, fn, self, array, count);
                return false;
            }
        }
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        LogSetNextSkip("validation exception 0x%08X -> skip", GetExceptionCode());
        return false;
    }
}

static void __fastcall HookedSetNext(void* self, void* /*edx*/, int* outParam)
{
    if (!ValidateSetNext(self, outParam)) {
        if ((DWORD)outParam >= 0x10000) {
            __try { *outParam = -1; } __except (EXCEPTION_EXECUTE_HANDLER) {}
        }
        return;
    }
    g_origSetNext(self, outParam);
}

// ---------------------------------------------------------------------------
// Fix 2: IAT hook MSVCR80!exit / _exit / abort -> forensic log + dump + Terminate
// ---------------------------------------------------------------------------
static void __cdecl HookedExit(int code)
{
    DWORD frame = 0, mode = 0;
    GetGameFrameAndMode(&frame, &mode);
    SIZE_T freeVa = 0, maxFree = 0;
    QueryVirtualMemoryStats(&freeVa, &maxFree);
    Log("exit(%d) intercepted -> TerminateProcess (frame=%u mode=%u freeVA=%uMB maxContig=%uMB setNextSkips=%ld smUaf=%ld pfEarly=%ld pfMiss=%ld desyncs=%ld luaExec=%ld)",
        code, frame, mode, (unsigned)(freeVa >> 20), (unsigned)(maxFree >> 20),
        g_setNextSkips, g_smUafPrevented, g_pfEarlyExits, g_pfMisses, g_desyncCount, g_luaExecCount);
    if (code != 0 && g_cfgCrashDiag) {
        WriteMiniDumpSafe(NULL, "crt_exit");
    }
    TerminateProcess(GetCurrentProcess(), (UINT)(code < 0 ? 1 : code));
    for (;;) Sleep(INFINITE);
}

static void __cdecl HookedAbort()
{
    DWORD frame = 0, mode = 0;
    GetGameFrameAndMode(&frame, &mode);
    SIZE_T freeVa = 0, maxFree = 0;
    QueryVirtualMemoryStats(&freeVa, &maxFree);
    Log("abort() intercepted -> TerminateProcess (frame=%u mode=%u freeVA=%uMB maxContig=%uMB setNextSkips=%ld smUaf=%ld pfEarly=%ld pfMiss=%ld desyncs=%ld)",
        frame, mode, (unsigned)(freeVa >> 20), (unsigned)(maxFree >> 20),
        g_setNextSkips, g_smUafPrevented, g_pfEarlyExits, g_pfMisses, g_desyncCount);
    if (g_cfgCrashDiag) {
        WriteMiniDumpSafe(NULL, "crt_abort");
    }
    TerminateProcess(GetCurrentProcess(), 3);
    for (;;) Sleep(INFINITE);
}

static void PatchExitIat()
{
    BYTE* base = (BYTE*)GetModuleHandleA(NULL);
    IMAGE_IMPORT_DESCRIPTOR* imp = NULL;
    DWORD impMaxCount = 0;
    DWORD sizeOfImage = 0;
    if (!ValidatePeImportDir(base, &imp, &impMaxCount, &sizeOfImage)) return;

    __try {
        for (DWORD d = 0; d < impMaxCount; d++) {
            IMAGE_IMPORT_DESCRIPTOR* cur = &imp[d];
            if (!RangeReadable((DWORD)cur, sizeof(IMAGE_IMPORT_DESCRIPTOR))) break;
            if (!cur->Name) break;
            if (cur->Name >= sizeOfImage || !cur->FirstThunk || cur->FirstThunk >= sizeOfImage) continue;
            if (cur->OriginalFirstThunk >= sizeOfImage) continue;
            if (!PeStrEqA(base, sizeOfImage, cur->Name, "MSVCR80.dll", true)) continue;

            IMAGE_THUNK_DATA* oft = cur->OriginalFirstThunk
                ? (IMAGE_THUNK_DATA*)(base + cur->OriginalFirstThunk) : NULL;
            IMAGE_THUNK_DATA* ft = (IMAGE_THUNK_DATA*)(base + cur->FirstThunk);
            for (DWORD i = 0; ; i++) {
                if ((DWORD)((BYTE*)&ft[i] - base) + sizeof(IMAGE_THUNK_DATA) > sizeOfImage) break;
                if (!RangeReadable((DWORD)&ft[i], sizeof(IMAGE_THUNK_DATA)) || !ft[i].u1.Function) break;
                if (!oft) continue;
                if ((DWORD)((BYTE*)&oft[i] - base) + sizeof(IMAGE_THUNK_DATA) > sizeOfImage) break;
                if (!RangeReadable((DWORD)&oft[i], sizeof(IMAGE_THUNK_DATA))) break;
                if (oft[i].u1.Ordinal & IMAGE_ORDINAL_FLAG) continue;
                DWORD nameRva = oft[i].u1.AddressOfData;
                if (nameRva >= sizeOfImage || sizeOfImage - nameRva <= 2) continue;
                DWORD strRva = nameRva + 2;
                DWORD replacement = 0;
                const char* matchedName = NULL;
                if (PeStrEqA(base, sizeOfImage, strRva, "exit", false)) {
                    replacement = (DWORD)&HookedExit; matchedName = "exit";
                } else if (PeStrEqA(base, sizeOfImage, strRva, "_exit", false)) {
                    replacement = (DWORD)&HookedExit; matchedName = "_exit";
                } else if (PeStrEqA(base, sizeOfImage, strRva, "_amsg_exit", false)) {
                    replacement = (DWORD)&HookedExit; matchedName = "_amsg_exit";
                } else if (PeStrEqA(base, sizeOfImage, strRva, "abort", false)) {
                    replacement = (DWORD)&HookedAbort; matchedName = "abort";
                }
                if (replacement) {
                    DWORD oldProt;
                    if (VirtualProtect(&ft[i].u1.Function, sizeof(DWORD),
                                       PAGE_READWRITE, &oldProt)) {
                        InterlockedExchange((volatile LONG*)&ft[i].u1.Function, (LONG)replacement);
                        VirtualProtect(&ft[i].u1.Function, sizeof(DWORD), oldProt, &oldProt);
                        Log("IAT patched: MSVCR80!%s -> hook (slot %p)", matchedName, &ft[i].u1.Function);
                    }
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Log("PatchExitIat: exception 0x%08X", GetExceptionCode());
    }
}

// ---------------------------------------------------------------------------
// Fix 3: StateMachine UAF guard (1.12.3444.25830 verified RVAs)
//   - StateMachine::~StateMachine        @ RVA 0x209990 (7B)  -> ret 0x209997
//   - StateMachine::internalSetState+59h @ RVA 0x209B79 (35B) -> ret 0x209B9C / 0x209BD6
// ---------------------------------------------------------------------------
struct SmFrame {
    void* sm;
    int   destroyed;
    int   inUse;
};

static const int SM_MAX_FRAMES = 512;
static const int SM_MAX_DTORS  = 64;
static SmFrame g_smFrames[SM_MAX_FRAMES];
static void*   g_smActiveDtors[SM_MAX_DTORS];
static int     g_smActiveDtorCount = 0;
static CRITICAL_SECTION g_smLock;

typedef void (__thiscall *PFN_SmDtor)(void* self);
static PFN_SmDtor g_origSmDtor = NULL;
static DWORD g_smSetStateRet = 0;
static DWORD g_smSetStateNullRet = 0;

static int __stdcall SmPushFrame(void* sm)
{
    int slot = -1;
    bool inActiveDtor = false;
    EnterCriticalSection(&g_smLock);
    for (int d = 0; d < g_smActiveDtorCount; d++) {
        if (g_smActiveDtors[d] == sm) {
            inActiveDtor = true;
            break;
        }
    }
    for (int i = 0; i < SM_MAX_FRAMES; i++) {
        if (!g_smFrames[i].inUse) {
            g_smFrames[i].sm = sm;
            g_smFrames[i].destroyed = inActiveDtor ? 1 : 0;
            g_smFrames[i].inUse = 1;
            slot = i;
            break;
        }
    }
    LeaveCriticalSection(&g_smLock);
    if (slot < 0) {
        LONG ex = InterlockedIncrement(&g_smFrameExhausted);
        if (ex == 1 || (ex % 100) == 0) {
            Log("WARNING: StateMachine frame table exhausted (cap=%d, count=%ld)!", SM_MAX_FRAMES, ex);
        }
    }
    return slot;
}

static void SmOnDestroyEnter(void* sm)
{
    if (!sm) return;
    EnterCriticalSection(&g_smLock);
    for (int i = 0; i < SM_MAX_FRAMES; i++) {
        if (g_smFrames[i].inUse && g_smFrames[i].sm == sm) {
            g_smFrames[i].destroyed = 1;
        }
    }
    if (g_smActiveDtorCount < SM_MAX_DTORS) {
        g_smActiveDtors[g_smActiveDtorCount++] = sm;
    }
    LeaveCriticalSection(&g_smLock);
}

static void SmOnDestroyLeave(void* sm)
{
    if (!sm) return;
    EnterCriticalSection(&g_smLock);
    for (int d = g_smActiveDtorCount - 1; d >= 0; d--) {
        if (g_smActiveDtors[d] == sm) {
            g_smActiveDtors[d] = g_smActiveDtors[--g_smActiveDtorCount];
            break;
        }
    }
    LeaveCriticalSection(&g_smLock);
}

static void __fastcall HookedSmDtor(void* self, void* /*edx*/)
{
    SmOnDestroyEnter(self);
    __try {
        g_origSmDtor(self);
    } __finally {
        SmOnDestroyLeave(self);
    }
}

static int __stdcall SmIsDestroyed(int slot)
{
    if (slot < 0 || slot >= SM_MAX_FRAMES) return 0;
    int d = 0;
    EnterCriticalSection(&g_smLock);
    if (g_smFrames[slot].inUse) d = g_smFrames[slot].destroyed;
    LeaveCriticalSection(&g_smLock);
    return d;
}

static int __stdcall SmPopFrame(int slot)
{
    if (slot < 0 || slot >= SM_MAX_FRAMES) return 0;
    int d = 0;
    EnterCriticalSection(&g_smLock);
    if (g_smFrames[slot].inUse) {
        d = g_smFrames[slot].destroyed;
        g_smFrames[slot].inUse = 0;
        g_smFrames[slot].sm = NULL;
        g_smFrames[slot].destroyed = 0;
    }
    LeaveCriticalSection(&g_smLock);
    return d;
}

static void __stdcall SmLogPrevented(void* sm, int phase)
{
    LONG cnt = InterlockedIncrement(&g_smUafPrevented);
    if (cnt <= 20 || (cnt % 100) == 0) {
        DWORD frame = 0, mode = 0;
        GetGameFrameAndMode(&frame, &mode);
        Log("PREVENTED StateMachine UAF! sm=%p phase=%s count=%ld frame=%u mode=%u%s",
            sm, phase == 1 ? "onExit" : "onEnter", cnt, frame, mode,
            IsMultiplayerMode(mode) ? " [DESYNC_SUSPECT]" : "");
    }
}

// Naked detour 2: StateMachine::internalSetState+0x59 @ 0x00609B79 (35B)
// Register state on entry: esi = StateMachine* this, edi = State* newState
static void __declspec(naked) SmDetourSetState()
{
    __asm {
        push esi
        call SmPushFrame
        push eax                        ; [esp] = slot

        mov ecx, dword ptr [esi + 4]    ; oldState = this->m_currentState
        test ecx, ecx
        je L_after_exit
        mov eax, dword ptr [ecx]
        mov edx, dword ptr [eax + 0x1c] ; oldState->onExit(0)
        push 0
        call edx

        mov eax, dword ptr [esp]
        push eax
        call SmIsDestroyed
        test eax, eax
        je L_after_exit

        call SmPopFrame                 ; consumes slot from [esp]
        push 1
        push esi
        call SmLogPrevented
        xor ecx, ecx
        jmp dword ptr [g_smSetStateRet]

    L_after_exit:
        test edi, edi
        mov dword ptr [esi + 4], edi
        jne L_enter
        call SmPopFrame                 ; consumes slot from [esp]
        jmp dword ptr [g_smSetStateNullRet]

    L_enter:
        mov eax, dword ptr [edi]
        mov edx, dword ptr [eax + 0x10] ; newState->onEnter()
        mov ecx, edi
        call edx

        xchg dword ptr [esp], eax       ; [esp] = onEnter retval, eax = slot
        push eax
        call SmPopFrame
        test eax, eax
        jne L_enter_uaf

        pop eax
        mov ecx, dword ptr [esi + 4]
        jmp dword ptr [g_smSetStateRet]

    L_enter_uaf:
        pop eax
        push 2
        push esi
        call SmLogPrevented
        xor ecx, ecx
        jmp dword ptr [g_smSetStateRet]
    }
}

static void InstallStateMachineFix(BYTE* exe)
{
    const DWORD dtorRva = g_addr->smDtorRva;
    const DWORD ssRva   = g_addr->smSetStateRva;
    static const BYTE expDtor[7] = { 0x53, 0x55, 0x8B, 0xD9, 0x8B, 0x4B, 0x04 };
    static const BYTE expSS[14]  = {
        0x8B, 0x4E, 0x04, 0x85, 0xC9, 0x74, 0x09,
        0x8B, 0x01, 0x8B, 0x50, 0x1C, 0x6A, 0x00
    };

    if (!RangeReadable((DWORD)(exe + dtorRva), 16) ||
        memcmp(exe + dtorRva, expDtor, sizeof(expDtor)) != 0) {
        Log("Fix3 SKIP: StateMachine::~StateMachine bytes mismatch at %p", exe + dtorRva);
        return;
    }
    if (!RangeReadable((DWORD)(exe + ssRva), 40) ||
        memcmp(exe + ssRva, expSS, sizeof(expSS)) != 0) {
        Log("Fix3 SKIP: StateMachine::internalSetState+0x59 bytes mismatch at %p", exe + ssRva);
        return;
    }

    g_smSetStateRet     = (DWORD)(exe + ssRva + 0x23);
    g_smSetStateNullRet = (DWORD)(exe + ssRva + 0x5D);

    if (InstallInlineHook(exe + dtorRva, (void*)&HookedSmDtor, 7, (void**)&g_origSmDtor) &&
        InstallRawJmp(exe + ssRva, (void*)&SmDetourSetState, 0x23)) {
        Log("Fix3 installed: StateMachine UAF guard @ %p (dtor tramp %p) & %p (setState+59h)",
            exe + dtorRva, g_origSmDtor, exe + ssRva);
    } else {
        Log("Fix3 install FAILED");
    }
}

// ---------------------------------------------------------------------------
// Feature 5: Engine-native PresentWrap (RVA 0x5C6480, 5B) FPS/FrameTime logger
//   0x009C6480: 8B 41 0C (mov eax,[ecx+0xC]) 8B 08 (mov ecx,[eax]) ... ret 4
// ---------------------------------------------------------------------------
typedef BYTE (__thiscall *PFN_PresentWrap)(void* self, int arg);
static PFN_PresentWrap g_origPresentWrap = NULL;

static LARGE_INTEGER g_qpcFreq = {0};
static LARGE_INTEGER g_lastQpc = {0};
static LARGE_INTEGER g_winStartQpc = {0};
static LARGE_INTEGER g_firstQpc = {0};
static double g_ftBuf[2048];
static int g_ftCount = 0;
static int g_ftExcludedLong = 0;
static int g_ftExcludedOther = 0;
static bool g_csvHeaderDone = false;

static int CmpDouble(const void* a, const void* b)
{
    double da = *(const double*)a, db = *(const double*)b;
    return (da > db) - (da < db);
}

static void LogPfQueueExpandStats();
static void LogQuadtreeQueryOptStats();

static void FlushPerfWindow(LARGE_INTEGER now)
{
    if (g_ftCount < 2) {
        if (g_ftExcludedLong > 0) {
            Log("PerfLog: window skipped (frames=%d, excluded_long_ge10s=%d, excluded_other=%d)",
                g_ftCount, g_ftExcludedLong, g_ftExcludedOther);
        }
        g_ftCount = 0;
        g_ftExcludedLong = 0;
        g_ftExcludedOther = 0;
        g_winStartQpc = now;
        return;
    }
    double sum = 0.0;
    for (int i = 0; i < g_ftCount; i++) sum += g_ftBuf[i];
    double avgMs = sum / g_ftCount;
    double avgFps = avgMs > 0.0 ? 1000.0 / avgMs : 0.0;

    qsort(g_ftBuf, (size_t)g_ftCount, sizeof(double), CmpDouble);
    double p50 = g_ftBuf[g_ftCount / 2];
    double p95 = g_ftBuf[(int)((g_ftCount - 1) * 0.95)];
    double p99 = g_ftBuf[(int)((g_ftCount - 1) * 0.99)];
    double maxMs = g_ftBuf[g_ftCount - 1];
    // True 1% low FPS: 1000 / mean(slowest ceil(N * 1%) frames), so extreme hitches are never hidden.
    int low1N = (g_ftCount + 99) / 100;
    if (low1N < 1) low1N = 1;
    if (low1N > g_ftCount) low1N = g_ftCount;
    double low1Sum = 0.0;
    for (int i = g_ftCount - low1N; i < g_ftCount; i++) low1Sum += g_ftBuf[i];
    double low1AvgMs = low1Sum / low1N;
    double low1Fps = low1AvgMs > 0.0 ? 1000.0 / low1AvgMs : 0.0;
    double elapsedS = (double)(now.QuadPart - g_firstQpc.QuadPart) / (double)g_qpcFreq.QuadPart;

    static const char* kPerfCsvHdrNoEol =
        "time,elapsed_s,frames,avg_fps,low1_fps,avg_ms,p50_ms,p95_ms,p99_ms,max_ms,"
        "setnext_skips,sm_uaf_skips,pf_early_exits,pf_misses,desyncs,excluded_long";
    static const char* kPerfCsvHdr =
        "time,elapsed_s,frames,avg_fps,low1_fps,avg_ms,p50_ms,p95_ms,p99_ms,max_ms,"
        "setnext_skips,sm_uaf_skips,pf_early_exits,pf_misses,desyncs,excluded_long\r\n";

    char path[MAX_PATH];
    FmtBuf(path, sizeof(path), "%sRA3Fix_perf.csv", g_dllDir);
    bool csvReady = true;
    if (!g_csvHeaderDone) {
        // Rotate existing CSV if its header schema differs (e.g., legacy 12/15-column files).
        HANDLE rf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (rf != INVALID_HANDLE_VALUE) {
            char firstLine[256];
            DWORD nr = 0;
            BOOL ok = ReadFile(rf, firstLine, sizeof(firstLine) - 1, &nr, NULL);
            CloseHandle(rf);
            if (ok && nr > 0) {
                firstLine[nr] = '\0';
                DWORD lineLen = 0;
                while (lineLen < nr && firstLine[lineLen] != '\r' && firstLine[lineLen] != '\n') lineLen++;
                DWORD hdrLen = (DWORD)lstrlenA(kPerfCsvHdrNoEol);
                if (lineLen != hdrLen || memcmp(firstLine, kPerfCsvHdrNoEol, hdrLen) != 0) {
                    char bakPath[MAX_PATH];
                    FmtBuf(bakPath, sizeof(bakPath), "%sRA3Fix_perf.prev.csv", g_dllDir);
                    if (MoveFileExA(path, bakPath, MOVEFILE_REPLACE_EXISTING)) {
                        Log("PerfLog: rotated legacy-schema RA3Fix_perf.csv -> RA3Fix_perf.prev.csv");
                    } else {
                        Log("PerfLog: rotate legacy CSV failed err=%lu (skipping append to avoid schema mix)", GetLastError());
                        csvReady = false;
                    }
                }
            }
        }
    }
    HANDLE f = csvReady ? CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                      OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL)
                        : INVALID_HANDLE_VALUE;
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w;
        if (!g_csvHeaderDone) {
            LARGE_INTEGER sz = {0};
            GetFileSizeEx(f, &sz);
            if (sz.QuadPart == 0) {
                WriteFile(f, kPerfCsvHdr, (DWORD)lstrlenA(kPerfCsvHdr), &w, NULL);
            }
            g_csvHeaderDone = true;
        }
        SYSTEMTIME st;
        GetLocalTime(&st);
        char row[352];
        int len = _snprintf(row, sizeof(row),
            "%02u:%02u:%02u,%.1f,%d,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%ld,%ld,%ld,%ld,%ld,%d\r\n",
            st.wHour, st.wMinute, st.wSecond, elapsedS, g_ftCount,
            avgFps, low1Fps, avgMs, p50, p95, p99, maxMs,
            g_setNextSkips, g_smUafPrevented, g_pfEarlyExits, g_pfMisses, g_desyncCount,
            g_ftExcludedLong);
        if (len > 0) WriteFile(f, row, (DWORD)len, &w, NULL);
        CloseHandle(f);
    }
    if (g_ftExcludedLong > 0) {
        Log("PerfLog: excluded %d frame interval(s) >= 10000ms in 5s window (other=%d)",
            g_ftExcludedLong, g_ftExcludedOther);
    }
    static int s_pfLogTick = 0;
    if ((++s_pfLogTick % 6) == 0) {
        if (g_cfgPfOverlapOpt) {
            LONG hits = g_pfMemoHits;
            LONG misses = g_pfMemoMisses;
            LONG tot = hits + misses;
            if (tot > 0) {
                Log("PfOverlapOpt: hits=%ld misses=%ld hitRate=%.1f%% gen=%u",
                    hits, misses, 100.0 * (double)hits / (double)tot, (unsigned)g_pfCellGen);
            }
        }
        if (g_cfgPfStrategyPoolOpt) {
            LONG ph = g_pfStratPoolHits;
            LONG pf = g_pfStratPoolFallback;
            LONG hr = g_pfStratHeapReuse;
            if (ph + pf > 0) {
                Log("PfStrategyPoolOpt: poolHits=%ld heapReuse=%ld fallback=%ld", ph, hr, pf);
            }
        }
        if (g_cfgAIGroupOpt) {
            unsigned __int64 fh = g_aiGrpFastHits;
            unsigned __int64 sh = g_aiGrpSameHits;
            unsigned __int64 mh = g_aiGrpMoveHits;
            unsigned __int64 rh = g_aiGrpReenterHits;
            unsigned __int64 fb = g_aiGrpFallbacks;
            unsigned __int64 cl = g_aiGrpClears;
            LONG no = g_aiGrpNonOwnerCalls;
            if (fh + sh + mh + fb > 0) {
                Log("AIGroupOpt: fastHits=%llu sameHits=%llu moveHits=%llu reenterHits=%llu fallbacks=%llu clears=%llu nonOwner=%ld ownerTid=%lu",
                    fh, sh, mh, rh, fb, cl, no, (unsigned long)g_aiGrpOwnerTid);
            }
        }
        if (g_cfgPathBackoff) {
            LONG bp = g_pfBackoffPass;
            LONG bs = g_pfBackoffSkip;
            LONG bm = g_pfBackoffMpBypass;
            LONG mo = g_pfBackoffMaxOccA;
            if (bp + bs + bm > 0) {
                Log("PathBackoff: pass=%ld skip=%ld mpBypass=%ld maxOccA=%ld (period=%d qMin=%d)",
                    bp, bs, bm, mo, g_cfgPathBackoffPeriod, g_cfgPathBackoffQueueMin);
            }
        }
        LogPfQueueExpandStats();
        LogQuadtreeQueryOptStats();
    }
    g_ftCount = 0;
    g_ftExcludedLong = 0;
    g_ftExcludedOther = 0;
    g_winStartQpc = now;
}

static void PollLuaBenchFromPresent();
static void PollAptCliFromPresent();
static void PollLanExtRuleFromPresent();
static bool HandleAptCliExtRule(const char* args);

struct EnhancerExtRuleSnapshot {
    bool  enhLoaded;
    bool  abiOk;
    bool  liveOk;
    DWORD count;
    DWORD cachedSW;
    DWORD cachedPVE;
    char  vSW[16];
    char  vPVE[16];
    char  vOre[16];
    char  vCheat[24];
    char  vAI[24];
    bool  active;
    DWORD seq;
    DWORD appliedSeq;
};
static void ReadEnhancerExtRuleSnapshot(EnhancerExtRuleSnapshot* out, DWORD frame);

static BYTE __fastcall HookedPresentWrap(void* self, void* /*edx*/, int arg)
{
    g_mainThreadId = GetCurrentThreadId();
    if (g_cfgHangWatchdogSec > 0) {
        g_lastPresentTick = GetTickCount();
        InterlockedIncrement(&g_presentSeq);
    }
    // Keep per-frame belt-and-suspenders bump on Steam (Retail mutator coverage is fully audited)
    if (g_cfgPfOverlapOpt && (!g_addr || g_addr->isSteam)) {
        InterlockedExchangeAdd((volatile LONG*)&g_pfCellGen, 2);
    }

    if (g_cfgCrashDiag && !g_mainStackGuarDone &&
        InterlockedCompareExchange(&g_mainStackGuarDone, 1, 0) == 0) {
        ULONG guar = 65536;
        SetThreadStackGuarantee(&guar);
    }

    if (g_cfgPerfLog) {
        LARGE_INTEGER now;
        QueryPerformanceCounter(&now);
        if (g_lastQpc.QuadPart == 0) {
            g_lastQpc = now;
            g_winStartQpc = now;
            g_firstQpc = now;
        } else {
            double dtMs = (double)(now.QuadPart - g_lastQpc.QuadPart) * 1000.0 / (double)g_qpcFreq.QuadPart;
            g_lastQpc = now;
            if (dtMs > 0.1 && dtMs < 10000.0 && g_ftCount < 2048) {
                g_ftBuf[g_ftCount++] = dtMs;
            } else if (dtMs >= 10000.0) {
                g_ftExcludedLong++;
            } else {
                g_ftExcludedOther++;
            }
            double winS = (double)(now.QuadPart - g_winStartQpc.QuadPart) / (double)g_qpcFreq.QuadPart;
            if (winS >= 5.0) {
                FlushPerfWindow(now);
            }
        }
    }
    if (g_cfgLuaBench && g_addr && !g_addr->isSteam) {
        PollLuaBenchFromPresent();
    }
    if (g_cfgAptCli) {
        PollAptCliFromPresent();
    }
    if (g_cfgLanExtRule) {
        PollLanExtRuleFromPresent();
    }
    return g_origPresentWrap(self, arg);
}

static void InstallPresentTelemetry(BYTE* exe)
{
    const DWORD presentRva = g_addr->presentWrapRva;
    static const BYTE expPresent[5] = { 0x8B, 0x41, 0x0C, 0x8B, 0x08 };
    if (!RangeReadable((DWORD)(exe + presentRva), 16) ||
        memcmp(exe + presentRva, expPresent, sizeof(expPresent)) != 0) {
        Log("Feature5 SKIP: PresentWrap bytes mismatch at %p", exe + presentRva);
        return;
    }
    QueryPerformanceFrequency(&g_qpcFreq);
    if (InstallInlineHook(exe + presentRva, (void*)&HookedPresentWrap,
                          5, (void**)&g_origPresentWrap)) {
        Log("Feature5 installed: PresentWrap telemetry @ %p (tramp %p)",
            exe + presentRva, g_origPresentWrap);
    } else {
        Log("Feature5 install FAILED @ %p", exe + presentRva);
    }
}

// ---------------------------------------------------------------------------
// Feature 6: Lua 4.0.1 VM capture & file-triggered stress-test runner
//   - ScriptEngine singleton ptr: VA 0x00CDD17C -> main objects VM at [S + 0x24]
//   - lua_setglobal: VA 0x0040ACA0 (5B: 8B 44 24 08 56)
//   - lua_gettop:    VA 0x0040A3D0 (6B: 8B 4C 24 04 8B 01)
//   - lua_dostring:  VA 0x004040E0 (int __cdecl(void* L, const char* code))
// ---------------------------------------------------------------------------
typedef void (__cdecl *PFN_LuaSetGlobal)(void* L, const char* name);
typedef int  (__cdecl *PFN_LuaGetTop)(void* L);
typedef int  (__cdecl *PFN_LuaDoString)(void* L, const char* code);

static PFN_LuaSetGlobal g_origLuaSetGlobal = NULL;
static PFN_LuaGetTop    g_origLuaGetTop    = NULL;
static void*            g_capturedMainL    = NULL;
static DWORD            g_lastLuaPollTick  = 0;
static volatile LONG    g_inLuaCallback    = 0;

static void* GetMainObjectsLuaState()
{
    __try {
        DWORD s = *(DWORD*)0x00CDD17C;
        if (!s || !RangeReadable(s + 0x24, 4)) return NULL;
        return *(void**)(s + 0x24);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return NULL;
    }
}

static bool ReadTextFileLimited(const char* path, char* buf, DWORD maxLen, DWORD* outLen, bool* outTruncated = NULL)
{
    if (outTruncated) *outTruncated = false;
    if (!buf || maxLen < 2) return false;
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER fsz;
    if (GetFileSizeEx(f, &fsz) && fsz.QuadPart >= (LONGLONG)maxLen) {
        CloseHandle(f);
        if (outTruncated) *outTruncated = true;
        return false;
    }
    DWORD got = 0;
    BOOL ok = ReadFile(f, buf, maxLen - 1, &got, NULL);
    CloseHandle(f);
    if (!ok || got == 0) return false;
    buf[got] = '\0';
    // Strip UTF-8 BOM if present
    if (got >= 3 && (BYTE)buf[0] == 0xEF && (BYTE)buf[1] == 0xBB && (BYTE)buf[2] == 0xBF) {
        memmove(buf, buf + 3, got - 2);
        got -= 3;
    }
    if (got == 0) return false;
    if (outLen) *outLen = got;
    return true;
}

static void RunLuaScriptOnMainThread(void* L, const char* tag, const char* code)
{
    LARGE_INTEGER t0, t1, freq;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    int rc = -999;
    __try {
        PFN_LuaDoString fnDoString = (PFN_LuaDoString)0x004040E0;
        rc = fnDoString(L, code);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        rc = (int)GetExceptionCode();
    }

    QueryPerformanceCounter(&t1);
    LONG seq = InterlockedIncrement(&g_luaExecCount);
    DWORD elapsedUs = (DWORD)((t1.QuadPart - t0.QuadPart) * 1000000LL / freq.QuadPart);
    Log("LuaBench[%ld] %s L=%p rc=%d time=%u.%03ums",
        seq, tag, L, rc, elapsedUs / 1000, elapsedUs % 1000);
}

static void __cdecl HookedLuaSetGlobal(void* L, const char* name)
{
    g_origLuaSetGlobal(L, name);
    if (L && name && name[0] == 'E' && lstrcmpA(name, "ExecuteAction") == 0) {
        void* mainL = GetMainObjectsLuaState();
        if (mainL && L == mainL && L != g_capturedMainL) {
            g_capturedMainL = L;
            Log("LuaBench: captured main objects VM L=%p (ExecuteAction registered)", L);
        }
    }
}

static void PollLuaBenchForState(void* L)
{
    if (!L)
        return;

    DWORD now = GetTickCount();
    if ((DWORD)(now - g_lastLuaPollTick) < (DWORD)g_cfgLuaBenchIntervalMs)
        return;

    if (InterlockedCompareExchange(&g_inLuaCallback, 1, 0) != 0)
        return;

    DWORD mode = 0;
    bool gmOk = TryGetGameFrameAndMode(NULL, &mode);
    if (!gmOk || IsMultiplayerMode(mode)) {
        g_lastLuaPollTick = now;
        if (gmOk && InterlockedCompareExchange(&g_luaMpBlockLogged, 1, 0) == 0) {
            Log("LuaBench: BLOCKED in multiplayer session (gameMode=%u) for lockstep safety", mode);
        }
        InterlockedExchange(&g_inLuaCallback, 0);
        return;
    }

    if ((DWORD)(now - g_lastLuaPollTick) >= (DWORD)g_cfgLuaBenchIntervalMs) {
        void* mainL = GetMainObjectsLuaState();
        if (!mainL) {
            g_lastLuaPollTick = now;
        } else if (L != mainL) {
            g_lastLuaPollTick = now;
        } else {
            if (mainL != g_capturedMainL) {
                g_capturedMainL = mainL;
                Log("LuaBench: main objects VM ready L=%p", mainL);
            }
            g_lastLuaPollTick = now;
            static char s_codeBuf[65536];
            char cmdPath[MAX_PATH], donePath[MAX_PATH];
            FmtBuf(cmdPath,  sizeof(cmdPath),  "%sRA3Bench_cmd.lua",      g_dllDir);
            FmtBuf(donePath, sizeof(donePath), "%sRA3Bench_cmd.lua.done", g_dllDir);

            if (GetFileAttributesA(cmdPath) != INVALID_FILE_ATTRIBUTES) {
                if (!MoveFileExA(cmdPath, donePath, MOVEFILE_REPLACE_EXISTING)) {
                    Log("LuaBench: claim MoveFileExA failed err=%lu (skipping)", GetLastError());
                } else {
                    DWORD len = 0;
                    if (ReadTextFileLimited(donePath, s_codeBuf, sizeof(s_codeBuf), &len)) {
                        RunLuaScriptOnMainThread(L, "cmd", s_codeBuf);
                    }
                }
            } else if (g_cfgLuaBenchLoop) {
                char loopPath[MAX_PATH];
                FmtBuf(loopPath, sizeof(loopPath), "%sRA3Bench_loop.lua", g_dllDir);
                DWORD len = 0;
                if (GetFileAttributesA(loopPath) != INVALID_FILE_ATTRIBUTES &&
                    ReadTextFileLimited(loopPath, s_codeBuf, sizeof(s_codeBuf), &len)) {
                    RunLuaScriptOnMainThread(L, "loop", s_codeBuf);
                }
            }
        }
    }

    InterlockedExchange(&g_inLuaCallback, 0);
}

static void PollLuaBenchFromPresent()
{
    if (!g_addr || g_addr->isSteam) return;
    void* mainL = GetMainObjectsLuaState();
    if (mainL) PollLuaBenchForState(mainL);
}

static int __cdecl HookedLuaGetTop(void* L)
{
    int top = g_origLuaGetTop(L);
    PollLuaBenchForState(L);
    return top;
}

static void InstallLuaBenchHooks(BYTE* exe)
{
    if (!g_addr || g_addr->isSteam) {
        Log("Feature6 SKIP: LuaBench is Retail-only (build=%s)", g_addr ? g_addr->name : "unknown");
        return;
    }
    const DWORD setGlobalRva = 0x00ACA0;
    const DWORD getTopRva    = 0x00A3D0;
    static const BYTE expSetGlobal[5] = { 0x8B, 0x44, 0x24, 0x08, 0x56 };
    static const BYTE expGetTop[6]    = { 0x8B, 0x4C, 0x24, 0x04, 0x8B, 0x01 };

    if (!RangeReadable((DWORD)(exe + setGlobalRva), 16) ||
        memcmp(exe + setGlobalRva, expSetGlobal, sizeof(expSetGlobal)) != 0) {
        Log("Feature6 SKIP: lua_setglobal bytes mismatch at %p", exe + setGlobalRva);
        return;
    }
    if (!RangeReadable((DWORD)(exe + getTopRva), 16) ||
        memcmp(exe + getTopRva, expGetTop, sizeof(expGetTop)) != 0) {
        Log("Feature6 SKIP: lua_gettop bytes mismatch at %p", exe + getTopRva);
        return;
    }

    bool ok1 = InstallInlineHook(exe + setGlobalRva, (void*)&HookedLuaSetGlobal,
                                 5, (void**)&g_origLuaSetGlobal);
    bool ok2 = InstallInlineHook(exe + getTopRva, (void*)&HookedLuaGetTop,
                                 6, (void**)&g_origLuaGetTop);
    if (ok1 && ok2) {
        Log("Feature6 installed: LuaBench hooks @ %p (setglobal) & %p (gettop), interval=%dms loop=%d",
            exe + setGlobalRva, exe + getTopRva, g_cfgLuaBenchIntervalMs, g_cfgLuaBenchLoop);
    } else {
        Log("Feature6 partial/FAILED: setglobal=%d gettop=%d", ok1 ? 1 : 0, ok2 ? 1 : 0);
    }
}

// ---------------------------------------------------------------------------
// Feature 7: APT Command Logger (R1 0x518D20, R2 0x518DE0, R3 0x519040)
//            & Main-Thread CLI Injector (hard-blocked in active MP matches)
//   - AptDispatch (__cdecl): VA 0x008E6340 (hooked by EnhancerCorona.dll!)
//   - R1 AptRouter::Dispatch (__thiscall): VA 0x00918D20 (7B: 8B 44 24 04 83 EC 10)
//   - R2 AptRouter2 (__thiscall):          VA 0x00918DE0 (5B: 83 EC 10 56 57)
//   - R3 AptRouter3 (__thiscall, 1 arg):   VA 0x00919040 (5B: 83 EC 14 56 57)
// ---------------------------------------------------------------------------
typedef void  (__fastcall *PFN_AptRouterDispatch)(void* self, void* edx, const char* cmd, const char* arg);
typedef void* (__fastcall *PFN_AptRouterQuery)(void* self, void* edx, const char* key);
typedef void  (__cdecl *PFN_AptDispatch)(const char* cmd, const char* arg);

static PFN_AptRouterDispatch g_origAptDispatch  = NULL;
static PFN_AptRouterDispatch g_origAptRouter2   = NULL;
static PFN_AptRouterQuery    g_origAptRouter3   = NULL;
static volatile LONG g_inAptCli = 0;

static void SafeCopyPrintable(const char* src, char* dst, int maxLen)
{
    dst[0] = '\0';
    if (!src) { lstrcpynA(dst, "<NULL>", maxLen); return; }
    __try {
        int i = 0;
        for (; i < maxLen - 1; i++) {
            unsigned char c = (unsigned char)src[i];
            if (c == 0) break;
            if (c < 0x20 || c >= 0x7F) {
                FmtBuf(dst, (size_t)maxLen, "<ptr:%p>", src);
                return;
            }
            dst[i] = (char)c;
        }
        dst[i] = '\0';
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        FmtBuf(dst, (size_t)maxLen, "<bad:%p>", src);
    }
}

static void __fastcall HookedAptRouterDispatch(void* self, void* edx, const char* cmd, const char* arg)
{
    if (g_cfgAptLog >= 1) {
        char cBuf[160], aBuf[160];
        SafeCopyPrintable(cmd, cBuf, sizeof(cBuf));
        SafeCopyPrintable(arg, aBuf, sizeof(aBuf));
        Log("AptCmd[R1] cmd='%s' arg='%s'", cBuf, aBuf);
    }
    g_origAptDispatch(self, edx, cmd, arg);
}

static void __fastcall HookedAptRouter2(void* self, void* edx, const char* cmd, const char* arg)
{
    if (g_cfgAptLog >= 1) {
        char cBuf[160], aBuf[160];
        SafeCopyPrintable(cmd, cBuf, sizeof(cBuf));
        SafeCopyPrintable(arg, aBuf, sizeof(aBuf));
        Log("AptCmd[R2] cmd='%s' arg='%s'", cBuf, aBuf);
    }
    g_origAptRouter2(self, edx, cmd, arg);
}

static void* __fastcall HookedAptRouter3(void* self, void* edx, const char* key)
{
    if (g_cfgAptLog >= 2) {
        char kBuf[160];
        SafeCopyPrintable(key, kBuf, sizeof(kBuf));
        Log("AptCmd[R3] key='%s'", kBuf);
    }
    return g_origAptRouter3(self, edx, key);
}

static void InstallAptLogHook(BYTE* exe)
{
    if (!g_addr || g_addr->isSteam) {
        Log("Feature7 SKIP: AptLog is Retail-only (build=%s)", g_addr ? g_addr->name : "unknown");
        return;
    }
    const DWORD aptR1Rva = 0x518D20;
    const DWORD aptR2Rva = 0x518DE0;
    const DWORD aptR3Rva = 0x519040;
    static const BYTE expR1[7] = { 0x8B, 0x44, 0x24, 0x04, 0x83, 0xEC, 0x10 };
    static const BYTE expR2[5] = { 0x83, 0xEC, 0x10, 0x56, 0x57 };
    static const BYTE expR3[5] = { 0x83, 0xEC, 0x14, 0x56, 0x57 };

    if (!RangeReadable((DWORD)(exe + aptR1Rva), 16) ||
        memcmp(exe + aptR1Rva, expR1, sizeof(expR1)) != 0) {
        Log("Feature7 SKIP: AptRouter R1 bytes mismatch at %p", exe + aptR1Rva);
    } else if (InstallInlineHook(exe + aptR1Rva, (void*)&HookedAptRouterDispatch,
                                 7, (void**)&g_origAptDispatch)) {
        Log("Feature7 installed: AptRouter R1 logger @ %p (tramp %p)",
            exe + aptR1Rva, g_origAptDispatch);
    } else {
        Log("Feature7 R1 install FAILED @ %p", exe + aptR1Rva);
    }

    if (!RangeReadable((DWORD)(exe + aptR2Rva), 16) ||
        memcmp(exe + aptR2Rva, expR2, sizeof(expR2)) != 0) {
        Log("Feature7 SKIP: AptRouter R2 bytes mismatch at %p", exe + aptR2Rva);
    } else if (InstallInlineHook(exe + aptR2Rva, (void*)&HookedAptRouter2,
                                 5, (void**)&g_origAptRouter2)) {
        Log("Feature7 installed: AptRouter R2 logger @ %p (tramp %p)",
            exe + aptR2Rva, g_origAptRouter2);
    } else {
        Log("Feature7 R2 install FAILED @ %p", exe + aptR2Rva);
    }

    if (g_cfgAptLog >= 2) {
        if (!RangeReadable((DWORD)(exe + aptR3Rva), 16) ||
            memcmp(exe + aptR3Rva, expR3, sizeof(expR3)) != 0) {
            Log("Feature7 SKIP: AptRouter R3 bytes mismatch at %p", exe + aptR3Rva);
        } else if (InstallInlineHook(exe + aptR3Rva, (void*)&HookedAptRouter3,
                                     5, (void**)&g_origAptRouter3)) {
            Log("Feature7 installed: AptRouter R3 query logger @ %p (tramp %p)",
                exe + aptR3Rva, g_origAptRouter3);
        } else {
            Log("Feature7 R3 install FAILED @ %p", exe + aptR3Rva);
        }
    }
}

static char g_aptQueueBuf[16384] = {0};
static char* g_aptQueuePos = NULL;
static DWORD g_aptNextTick = 0;
static DWORD g_lastAptPollTick = 0;
static HWND  g_cachedGameHwnd = NULL;

struct FindHwndCtx {
    DWORD pid;
    HWND  best;
    LONG  bestArea;
};

static BOOL CALLBACK EnumGameHwndProc(HWND hwnd, LPARAM lp)
{
    FindHwndCtx* ctx = (FindHwndCtx*)lp;
    DWORD wpid = 0;
    GetWindowThreadProcessId(hwnd, &wpid);
    if (wpid != ctx->pid || !IsWindowVisible(hwnd)) return TRUE;
    RECT rc;
    if (GetClientRect(hwnd, &rc)) {
        LONG area = (rc.right - rc.left) * (rc.bottom - rc.top);
        if (area > ctx->bestArea) {
            ctx->bestArea = area;
            ctx->best = hwnd;
        }
    }
    return TRUE;
}

static HWND GetGameMainHwnd()
{
    if (g_cachedGameHwnd && IsWindow(g_cachedGameHwnd) && IsWindowVisible(g_cachedGameHwnd)) {
        return g_cachedGameHwnd;
    }
    FindHwndCtx ctx;
    ctx.pid = GetCurrentProcessId();
    ctx.best = NULL;
    ctx.bestArea = 0;
    EnumWindows(EnumGameHwndProc, (LPARAM)&ctx);
    g_cachedGameHwnd = ctx.best;
    return g_cachedGameHwnd;
}

static DWORD g_aptCmdBatchSeq = 0;
static char  g_aptCmdLastResult[32] = "idle";
static char  g_aptCmdLastId[48] = "";
static char  g_aptCurBatchId[48] = "";
static bool  g_aptBatchActive = false;
static bool  g_aptBatchHadError = false;
static DWORD g_lastStatusJsonTick = 0;
static bool  g_statusJsonDirty = false;
static DWORD g_statusJsonErrLogTick = 0;

static void SanitizeJsonAscii(const char* src, char* dst, size_t dstCap)
{
    if (!dst || dstCap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1 < dstCap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c >= 0x20 && c <= 0x7E && c != '"' && c != '\\') {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

static bool WriteStatusJson(DWORD frame, DWORD mode, DWORD cmdSeq, const char* cmdResult, const char* cmdId)
{
    DWORD theLan = 0, theNetwork = 0, theAptUI = 0;
    if (g_addr) {
        __try { theLan = *(DWORD*)(g_addr->theLanVA); } __except (EXCEPTION_EXECUTE_HANDLER) { theLan = 0; }
        if (!g_addr->isSteam) {
            __try { theNetwork = *(DWORD*)0x00CE3A8C; } __except (EXCEPTION_EXECUTE_HANDLER) { theNetwork = 0; }
            __try { theAptUI   = *(DWORD*)0x00CEBD54; } __except (EXCEPTION_EXECUTE_HANDLER) { theAptUI = 0; }
        }
    }
    HWND hwnd = GetGameMainHwnd();
    RECT rc = {0, 0, 0, 0};
    if (hwnd) GetClientRect(hwnd, &rc);
    LONG clientW = rc.right - rc.left;
    LONG clientH = rc.bottom - rc.top;
    LONG desync  = InterlockedCompareExchange(&g_desyncCount, 0, 0);

    EnhancerExtRuleSnapshot snap;
    ReadEnhancerExtRuleSnapshot(&snap, frame);

    char sRes[32], sId[48], sSW[16], sPVE[16], sOre[16], sCheat[24], sAI[24];
    SanitizeJsonAscii(cmdResult ? cmdResult : "idle", sRes, sizeof(sRes));
    SanitizeJsonAscii(cmdId ? cmdId : "",             sId,  sizeof(sId));
    SanitizeJsonAscii(snap.vSW,    sSW,    sizeof(sSW));
    SanitizeJsonAscii(snap.vPVE,   sPVE,   sizeof(sPVE));
    SanitizeJsonAscii(snap.vOre,   sOre,   sizeof(sOre));
    SanitizeJsonAscii(snap.vCheat, sCheat, sizeof(sCheat));
    SanitizeJsonAscii(snap.vAI,    sAI,    sizeof(sAI));

    char jsonBuf[1024];
    int n = FmtBuf(jsonBuf, sizeof(jsonBuf),
        "{\n"
        "  \"pid\": %lu,\n"
        "  \"tickMs\": %lu,\n"
        "  \"frame\": %lu,\n"
        "  \"mode\": %lu,\n"
        "  \"theLan\": \"0x%08X\",\n"
        "  \"theNetwork\": \"0x%08X\",\n"
        "  \"theAptUI\": \"0x%08X\",\n"
        "  \"desync\": %ld,\n"
        "  \"clientW\": %ld,\n"
        "  \"clientH\": %ld,\n"
        "  \"lastCmdSeq\": %lu,\n"
        "  \"lastCmdId\": \"%s\",\n"
        "  \"lastCmdResult\": \"%s\",\n"
        "  \"extRule\": {\n"
        "    \"enabled\": %d,\n"
        "    \"enhLoaded\": %d,\n"
        "    \"liveOk\": %d,\n"
        "    \"active\": %d,\n"
        "    \"seq\": %lu,\n"
        "    \"appliedSeq\": %lu,\n"
        "    \"count\": %lu,\n"
        "    \"cachedSW\": %lu,\n"
        "    \"cachedPVE\": %lu,\n"
        "    \"sw\": \"%s\",\n"
        "    \"pve\": \"%s\",\n"
        "    \"ore\": \"%s\",\n"
        "    \"cheat\": \"%s\",\n"
        "    \"aiCheat\": \"%s\"\n"
        "  }\n"
        "}\n",
        (unsigned long)GetCurrentProcessId(),
        (unsigned long)GetTickCount(),
        (unsigned long)frame,
        (unsigned long)mode,
        (unsigned int)theLan,
        (unsigned int)theNetwork,
        (unsigned int)theAptUI,
        (long)desync,
        (long)clientW,
        (long)clientH,
        (unsigned long)cmdSeq,
        sId,
        sRes,
        g_cfgLanExtRule ? 1 : 0,
        snap.enhLoaded ? 1 : 0,
        snap.liveOk ? 1 : 0,
        snap.active ? 1 : 0,
        (unsigned long)snap.seq,
        (unsigned long)snap.appliedSeq,
        (unsigned long)snap.count,
        (unsigned long)snap.cachedSW,
        (unsigned long)snap.cachedPVE,
        sSW, sPVE, sOre, sCheat, sAI);
    if (n <= 0 || n >= (int)sizeof(jsonBuf) - 1) return false;

    char tmpPath[MAX_PATH], dstPath[MAX_PATH];
    int tmpLen = FmtBuf(tmpPath, sizeof(tmpPath), "%sRA3Fix_status.json.tmp", g_dllDir);
    int dstLen = FmtBuf(dstPath, sizeof(dstPath), "%sRA3Fix_status.json",     g_dllDir);
    if (tmpLen <= 0 || tmpLen >= MAX_PATH - 1 || dstLen <= 0 || dstLen >= MAX_PATH - 1) return false;

    HANDLE hf = CreateFileA(tmpPath, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL wOk = WriteFile(hf, jsonBuf, (DWORD)n, &written, NULL);
    CloseHandle(hf);
    if (!wOk || written != (DWORD)n) return false;
    if (!MoveFileExA(tmpPath, dstPath, MOVEFILE_REPLACE_EXISTING)) {
        DWORD err = GetLastError();
        DWORD nowTick = GetTickCount();
        if ((DWORD)(nowTick - g_statusJsonErrLogTick) >= 5000) {
            g_statusJsonErrLogTick = nowTick;
            Log("AptCli: WriteStatusJson MoveFileExA failed err=%lu (will retry)", err);
        }
        return false;
    }
    return true;
}

static void PublishStatusJson(DWORD frame, DWORD mode, DWORD now)
{
    if (WriteStatusJson(frame, mode, g_aptCmdBatchSeq, g_aptCmdLastResult, g_aptCmdLastId)) {
        g_statusJsonDirty = false;
    } else {
        g_statusJsonDirty = true;
    }
    g_lastStatusJsonTick = now;
}

static void HandleAptCliLanStatus(DWORD frame, DWORD mode)
{
    DWORD theLan = 0, theNetwork = 0;
    if (g_addr) {
        __try { theLan = *(DWORD*)(g_addr->theLanVA); } __except (EXCEPTION_EXECUTE_HANDLER) { theLan = 0; }
        if (!g_addr->isSteam) {
            __try { theNetwork = *(DWORD*)0x00CE3A8C; } __except (EXCEPTION_EXECUTE_HANDLER) { theNetwork = 0; }
        }
    }
    HWND hwnd = GetGameMainHwnd();
    RECT rc = {0, 0, 0, 0};
    if (hwnd) GetClientRect(hwnd, &rc);
    Log("AptCli LAN_STATUS: TheLAN=0x%08X TheNet=0x%08X frame=%u mode=%u desync=%ld hwnd=0x%p client=%ldx%ld",
        theLan, theNetwork, frame, mode, InterlockedCompareExchange(&g_desyncCount, 0, 0),
        hwnd, rc.right - rc.left, rc.bottom - rc.top);
    HandleAptCliExtRule("STATUS");
}

static void PollAptCliFromPresent()
{
    if (InterlockedCompareExchange(&g_inAptCli, 1, 0) != 0) return;

    __try {
        DWORD frame = 0, mode = 0;
        bool gmOk = TryGetGameFrameAndMode(&frame, &mode);
        bool inActiveMp = (!gmOk || (IsMultiplayerMode(mode) && frame > 0));

        DWORD now = GetTickCount();

        if (!g_aptQueuePos) {
            if ((DWORD)(now - g_lastAptPollTick) >= 250) {
                g_lastAptPollTick = now;
                char cmdPath[MAX_PATH], donePath[MAX_PATH];
                int cLen = FmtBuf(cmdPath,  sizeof(cmdPath),  "%sRA3Apt_cmd.txt",      g_dllDir);
                int dLen = FmtBuf(donePath, sizeof(donePath), "%sRA3Apt_cmd.txt.done", g_dllDir);
                if (cLen > 0 && cLen < MAX_PATH - 1 && dLen > 0 && dLen < MAX_PATH - 1 &&
                    GetFileAttributesA(cmdPath) != INVALID_FILE_ATTRIBUTES) {
                    if (!MoveFileExA(cmdPath, donePath, MOVEFILE_REPLACE_EXISTING)) {
                        Log("AptCli: claim MoveFileExA failed err=%lu (skipping)", GetLastError());
                    } else {
                        DWORD len = 0;
                        bool truncated = false;
                        if (ReadTextFileLimited(donePath, g_aptQueueBuf, sizeof(g_aptQueueBuf), &len, &truncated)) {
                            g_aptQueuePos = g_aptQueueBuf;
                            g_aptNextTick = now;
                            g_aptBatchActive = true;
                            g_aptBatchHadError = false;
                            g_aptCurBatchId[0] = '\0';
                            Log("AptCli: claimed & queued %u bytes from RA3Apt_cmd.txt", len);
                        } else {
                            g_aptCmdBatchSeq++;
                            g_aptCmdLastId[0] = '\0';
                            lstrcpynA(g_aptCmdLastResult, truncated ? "truncated" : "empty_or_read_error",
                                      sizeof(g_aptCmdLastResult));
                            Log("AptCli: rejected RA3Apt_cmd.txt (%s)", g_aptCmdLastResult);
                            PublishStatusJson(frame, mode, now);
                        }
                    }
                }
            }
        }

        if (g_aptQueuePos && (int)(now - g_aptNextTick) >= 0) {
            while (*g_aptQueuePos == '\r' || *g_aptQueuePos == '\n' || *g_aptQueuePos == ' ' || *g_aptQueuePos == '\t')
                g_aptQueuePos++;
            if (*g_aptQueuePos == '\0') {
                g_aptQueuePos = NULL;
                if (g_aptBatchActive) {
                    g_aptBatchActive = false;
                    g_aptCmdBatchSeq++;
                    lstrcpynA(g_aptCmdLastId, g_aptCurBatchId, sizeof(g_aptCmdLastId));
                    lstrcpynA(g_aptCmdLastResult, g_aptBatchHadError ? "error" : "ok", sizeof(g_aptCmdLastResult));
                    PublishStatusJson(frame, mode, now);
                }
            } else {
                char* line = g_aptQueuePos;
                char* eol = line;
                while (*eol && *eol != '\r' && *eol != '\n') eol++;
                if (*eol) { *eol = '\0'; g_aptQueuePos = eol + 1; }
                else      { g_aptQueuePos = eol; }

                if (line[0] == '#' || line[0] == ';') {
                    // skip comment
                } else if (strncmp(line, "BATCH ", 6) == 0) {
                    if (g_aptCurBatchId[0] == '\0') {
                        const char* idStr = line + 6;
                        while (*idStr == ' ' || *idStr == '\t') idStr++;
                        SanitizeJsonAscii(idStr, g_aptCurBatchId, sizeof(g_aptCurBatchId));
                    } else {
                        g_aptBatchHadError = true;
                        Log("AptCli: rejected duplicate BATCH header in active batch");
                    }
                } else if (_stricmp(line, "LAN STATUS") == 0 || _stricmp(line, "STATUS") == 0) {
                    HandleAptCliLanStatus(frame, mode);
                    g_aptNextTick = now + 50;
                } else if (inActiveMp) {
                    if (InterlockedCompareExchange(&g_aptMpBlockLogged, 1, 0) == 0) {
                        Log("AptCli: BLOCKED during active multiplayer match (gameMode=%u frame=%u)", mode, frame);
                    }
                    g_aptQueuePos = NULL;
                    if (g_aptBatchActive) {
                        g_aptBatchActive = false;
                        g_aptCmdBatchSeq++;
                        lstrcpynA(g_aptCmdLastId, g_aptCurBatchId, sizeof(g_aptCmdLastId));
                        lstrcpynA(g_aptCmdLastResult, "blocked_mp", sizeof(g_aptCmdLastResult));
                        PublishStatusJson(frame, mode, now);
                    }
                } else if (strncmp(line, "SLEEP ", 6) == 0) {
                    int ms = atoi(line + 6);
                    if (ms < 0) ms = 0;
                    if (ms > 10000) ms = 10000;
                    g_aptNextTick = now + (DWORD)ms;
                    Log("AptCli: SLEEP %dms", ms);
                } else if (strncmp(line, "EXTRULE", 7) == 0 &&
                           (line[7] == ' ' || line[7] == '\t' || line[7] == '|' || line[7] == '\0')) {
                    const char* args = line[7] ? (line + 8) : "";
                    while (*args == ' ' || *args == '\t') args++;
                    if (!HandleAptCliExtRule(args)) {
                        g_aptBatchHadError = true;
                    }
                    g_aptNextTick = now + 80;
                } else {
                    const char* cmd = line;
                    const char* arg = "";
                    char* sep = strchr(line, '|');
                    if (sep) { *sep = '\0'; arg = sep + 1; }
                    if (!g_addr || g_addr->isSteam) {
                        g_aptBatchHadError = true;
                        Log("AptCli: SKIP raw APT dispatch on %s build (unmapped) cmd='%s'",
                            g_addr ? g_addr->name : "unknown", cmd);
                    } else {
                        DWORD aptObj = 0;
                        __try { aptObj = *(DWORD*)0x00CEBD54; } __except (EXCEPTION_EXECUTE_HANDLER) { aptObj = 0; }
                        if (aptObj) {
                            __try {
                                PFN_AptDispatch fn = (PFN_AptDispatch)0x008E6340;
                                fn(cmd, arg);
                                Log("AptCli: exec cmd='%s' arg='%s'", cmd, arg);
                            } __except (EXCEPTION_EXECUTE_HANDLER) {
                                g_aptBatchHadError = true;
                                Log("AptCli: EXCEPTION 0x%08X on cmd='%s'", GetExceptionCode(), cmd);
                            }
                        } else {
                            g_aptBatchHadError = true;
                            Log("AptCli: SKIP (TheAptUI NULL) cmd='%s'", cmd);
                        }
                    }
                    g_aptNextTick = now + 80;
                }
            }
        }

        // Periodic status refresh (backoff 1000ms on failed publish to avoid rename storm)
        if ((g_statusJsonDirty && (DWORD)(now - g_lastStatusJsonTick) >= 1000) ||
            (DWORD)(now - g_lastStatusJsonTick) >= 2000) {
            PublishStatusJson(frame, mode, now);
        }
    } __finally {
        InterlockedExchange(&g_inAptCli, 0);
    }
}

// ---------------------------------------------------------------------------
// Feature 8: PathfindOpt (RVA 0x28ED00, 17B) -- lockstep-safe early-exit
//   Verified in sub_68E960: when [eax+8] == ecx, [edx+8]=1 is the ONLY
//   non-stack write in 0x68EB70..0x68EE3F, so jumping directly to epilogue
//   0x68EE3F is 100% semantically identical and lockstep-safe.
// ---------------------------------------------------------------------------
static DWORD g_pfContAddr = 0;
static DWORD g_pfEarlyRetAddr = 0;

static void __declspec(naked) PfEarlyExitDetour()
{
    __asm {
    L_pf_loop:
        cmp dword ptr [eax + 8], ecx
        je  L_pf_match
        mov eax, dword ptr [eax]
        test eax, eax
        je  L_pf_miss
        cmp dword ptr [eax + 8], ecx
        je  L_pf_match
        mov eax, dword ptr [eax]
        test eax, eax
        je  L_pf_miss
        cmp dword ptr [eax + 8], ecx
        je  L_pf_match
        mov eax, dword ptr [eax]
        test eax, eax
        je  L_pf_miss
        cmp dword ptr [eax + 8], ecx
        je  L_pf_match
        mov eax, dword ptr [eax]
        test eax, eax
        jne L_pf_loop
    L_pf_miss:
        inc dword ptr [g_pfMisses]
        jmp dword ptr [g_pfContAddr]
    L_pf_match:
        mov byte ptr [edx + 8], 1
        inc dword ptr [g_pfEarlyExits]
        jmp dword ptr [g_pfEarlyRetAddr]
    }
}

static void InstallPathfindOpt(BYTE* exe)
{
    const DWORD pfRva = g_addr->pfOptRva;
    static const BYTE expPf[17] = {
        0x39, 0x48, 0x08, 0x74, 0x08, 0x8B, 0x00, 0x85, 0xC0,
        0x75, 0xF5, 0xEB, 0x04, 0xC6, 0x42, 0x08, 0x01
    };
    if (!RangeReadable((DWORD)(exe + pfRva), 24) ||
        memcmp(exe + pfRva, expPf, sizeof(expPf)) != 0) {
        Log("Feature8 SKIP: PathfindOpt bytes mismatch at %p", exe + pfRva);
        return;
    }
    g_pfContAddr     = (DWORD)(exe + pfRva + 0x11);
    g_pfEarlyRetAddr = (DWORD)(exe + pfRva + 0x13F);
    if (InstallRawJmp(exe + pfRva, (void*)&PfEarlyExitDetour, 17)) {
        Log("Feature8 installed: PathfindOpt 4x-unrolled early-exit @ %p (cont=%p, ret=%p)",
            exe + pfRva, (void*)g_pfContAddr, (void*)g_pfEarlyRetAddr);
    } else {
        Log("Feature8 install FAILED @ %p", exe + pfRva);
    }
}

// ---------------------------------------------------------------------------
// Feature 11: HashLookupOpt (RVA 0x104E10, 100% bit-exact)
//   Replaces 32-bit `div edi` (~30 cycles) in HashMap::find @ 0x00504E10 with
//   cached Granlund-Montgomery reciprocal multiply (__emulu, ~5 cycles).
// ---------------------------------------------------------------------------
struct HashIter32 {
    void*  node;
    void** bucket;
};

struct FastDivSlot {
    volatile LONG state; // 0 = empty, 1 = init, 2 = ready
    DWORD d;
    DWORD m;
    BYTE  s;
    BYTE  add;
    BYTE  isPow2;
    BYTE  pad;
};

static const int FAST_DIV_CACHE_SZ = 1024;
static FastDivSlot g_fastDivCache[FAST_DIV_CACHE_SZ];

static void ComputeMagicU32(DWORD d, DWORD* outM, BYTE* outS, BYTE* outAdd, BYTE* outPow2)
{
    if ((d & (d - 1)) == 0) {
        *outM = 0; *outS = 0; *outAdd = 0; *outPow2 = 1;
        return;
    }
    const unsigned __int64 two31 = 1ULL << 31;
    const unsigned __int64 two32 = 1ULL << 32;
    unsigned __int64 ud = (unsigned __int64)d;
    unsigned __int64 nc = (two32 - 1ULL) - (two32 % ud);
    int p = 31;
    unsigned __int64 q1 = two31 / nc;
    unsigned __int64 r1 = two31 - q1 * nc;
    unsigned __int64 q2 = (two31 - 1ULL) / ud;
    unsigned __int64 r2 = (two31 - 1ULL) - q2 * ud;
    unsigned __int64 delta = 0;
    do {
        p++;
        if (r1 >= nc - r1) {
            q1 = 2ULL * q1 + 1ULL;
            r1 = 2ULL * r1 - nc;
        } else {
            q1 = 2ULL * q1;
            r1 = 2ULL * r1;
        }
        if (r2 + 1ULL >= ud - r2) {
            q2 = 2ULL * q2 + 1ULL;
            r2 = 2ULL * r2 + 1ULL - ud;
        } else {
            q2 = 2ULL * q2;
            r2 = 2ULL * r2 + 1ULL;
        }
        delta = ud - 1ULL - r2;
    } while (p < 64 && (q1 < delta || (q1 == delta && r1 == 0ULL)));

    unsigned __int64 m64 = q2 + 1ULL;
    BYTE add = (m64 >= two32) ? 1 : 0;
    *outM = (DWORD)(m64 & 0xFFFFFFFFULL);
    *outAdd = add;
    *outS = (BYTE)(p - 32 - add);
    *outPow2 = 0;
}

static __forceinline DWORD FastModU32(DWORD key, DWORD d)
{
    // Direct-mapped 1024-entry cache checked FIRST: only non-pow2 divisors (d > 1)
    // are cached, so a hit guarantees d > 1 and skips d==0 / pow2 / isPow2 branches
    // on the prime-bucket hot path without polluting slots with power-of-2 divisors.
    FastDivSlot* slot = &g_fastDivCache[(d * 2654435761u) >> 22];
    LONG st = slot->state;
    if (st == 2 && slot->d == d) {
        DWORD t = (DWORD)(__emulu(key, slot->m) >> 32);
        DWORD q = !slot->add ? (t >> slot->s) : ((((key - t) >> 1) + t) >> slot->s);
        return key - q * d;
    }
    if (d == 0) return 0; // caller guards bucketCount == 0; avoid UB / #DE
    if ((d & (d - 1)) == 0) return key & (d - 1);
    if (st == 0 && InterlockedCompareExchange(&slot->state, 1, 0) == 0) {
        DWORD m = 0; BYTE s = 0, add = 0, isPow2 = 0;
        ComputeMagicU32(d, &m, &s, &add, &isPow2);
        slot->d = d;
        slot->m = m;
        slot->s = s;
        slot->add = add;
        slot->isPow2 = isPow2;
        InterlockedExchange(&slot->state, 2);
        DWORD t = (DWORD)(__emulu(key, m) >> 32);
        DWORD q = add ? ((((key - t) >> 1) + t) >> s) : (t >> s);
        return key - q * d;
    }
    return key % d;
}

static HashIter32* __fastcall FastHashFind(void* self, void* /*edx*/, HashIter32* outIter, const DWORD* keyPtr)
{
    DWORD key = *keyPtr;
    DWORD bucketCount = *(DWORD*)((BYTE*)self + 8);
    void** buckets = *(void***)((BYTE*)self + 4);
    if (bucketCount == 0) {
        outIter->node = buckets ? *buckets : NULL;
        outIter->bucket = buckets;
        return outIter;
    }
    DWORD idx = FastModU32(key, bucketCount);
    void** bptr = buckets + idx;
    BYTE* node = (BYTE*)(*bptr);
    while (node) {
        if (*(DWORD*)node == key) {
            outIter->node = node;
            outIter->bucket = bptr;
            return outIter;
        }
        node = *(BYTE**)(node + 8);
    }
    void** endBucket = buckets + bucketCount;
    outIter->node = *endBucket;
    outIter->bucket = endBucket;
    return outIter;
}

static HashIter32* __fastcall FastHashFindNext24(void* self, void* /*edx*/, HashIter32* outIter, const DWORD* keyPtr)
{
    DWORD key = *keyPtr;
    DWORD bucketCount = *(DWORD*)((BYTE*)self + 8);
    void** buckets = *(void***)((BYTE*)self + 4);
    if (bucketCount == 0) {
        outIter->node = buckets ? *buckets : NULL;
        outIter->bucket = buckets;
        return outIter;
    }
    DWORD idx = FastModU32(key, bucketCount);
    void** bptr = buckets + idx;
    BYTE* node = (BYTE*)(*bptr);
    while (node) {
        if (*(DWORD*)node == key) {
            outIter->node = node;
            outIter->bucket = bptr;
            return outIter;
        }
        node = *(BYTE**)(node + 0x24);
    }
    void** endBucket = buckets + bucketCount;
    outIter->node = *endBucket;
    outIter->bucket = endBucket;
    return outIter;
}

static void InstallHashLookupOpt(BYTE* exe)
{
    const DWORD hashRva = g_addr->hashLookupRva;
    static const BYTE expHash[16] = {
        0x8B, 0x44, 0x24, 0x08, 0x83, 0xEC, 0x08, 0x56,
        0x8B, 0x30, 0x33, 0xD2, 0x57, 0x8B, 0x79, 0x08
    };
    if (!RangeReadable((DWORD)(exe + hashRva), 16) ||
        memcmp(exe + hashRva, expHash, sizeof(expHash)) != 0) {
        Log("Feature11 SKIP: HashLookupOpt bytes mismatch at %p", exe + hashRva);
    } else if (InstallRawJmp(exe + hashRva, (void*)&FastHashFind, 7)) {
        Log("Feature11 installed: HashLookupOpt (bit-exact fastmod) @ %p", exe + hashRva);
    } else {
        Log("Feature11 install FAILED @ %p", exe + hashRva);
    }

    // Feature 11B: eastl::hash_map::find (next @ +0x24, Retail 0x00869D00 / Steam 0x008A78F0, bit-exact fastmod)
    const DWORD hash24Rva = g_addr->hashLookup24Rva;
    if (hash24Rva && g_peStamp == g_addr->timeDateStamp) {
        BYTE* p24 = exe + hash24Rva;
        static const BYTE expDivEdi[2] = { 0xF7, 0xF7 };
        static const BYTE expNext24[3] = { 0x8B, 0x40, 0x24 };
        static const BYTE expRet8[3]   = { 0xC2, 0x08, 0x00 };
        if (!RangeReadable((DWORD)p24, 0x54) ||
            memcmp(p24, expHash, sizeof(expHash)) != 0 ||
            memcmp(p24 + 0x12, expDivEdi, sizeof(expDivEdi)) != 0 ||
            memcmp(p24 + 0x25, expNext24, sizeof(expNext24)) != 0 ||
            memcmp(p24 + 0x50, expRet8, sizeof(expRet8)) != 0) {
            Log("Feature11B SKIP: HashLookupOpt24 bytes mismatch at %p", p24);
        } else if (InstallRawJmp(p24, (void*)&FastHashFindNext24, 7)) {
            Log("Feature11B installed: HashLookupOpt24 (bit-exact fastmod, next+0x24) @ %p", p24);
        } else {
            Log("Feature11B install FAILED @ %p", p24);
        }
    }
}

// ---------------------------------------------------------------------------
// Feature 12: SapPairOpt (Sweep-and-Prune LargePairTable @ mgr+0x18)
//   Replaces the fixed 0x2B7B (11,131)-bucket table + `(id1<<16)+id2 % 0x2B7B`
//   hash (which degrades to 45-100+ node chains and 84% CPU in 400+ unit
//   pileups) with a 262,144-bucket (2^18, 1MB) power-of-2 external bucket
//   array + avalanche hash.
//   Verified lockstep-safe: LargePairTable is NEVER iterated (pure key-value
//   lookup); Remove (0x997D10) & inlined Remove (0x9984FF) unlink purely via
//   node->prevPtr ([node+0x2C]) / node->next ([node+0x30]) and freelist
//   ([tbl+0xADEC]), so they remain 100% compatible without extra hooks.
//   Hooks (all 4 installed atomically after byte verification):
//     - Find    @ RVA 0x597C20 (6B)
//     - Insert  @ RVA 0x597C60 (10B)
//     - Clear   @ RVA 0x597CD0 (7B)
//     - Destroy @ RVA 0x598250 (7B)
// ---------------------------------------------------------------------------
static const DWORD SAP_EXT_MAGIC0   = 0x52413351u; // odd sentinel (never a valid aligned heap ptr)
static const DWORD SAP_EXT_MAGIC2   = 0xA55A3351u; // second odd sentinel
static const DWORD SAP_BUCKET_COUNT = 1u << 18;    // 262,144 buckets (1.0 MB)
static const DWORD SAP_BUCKET_MASK  = (1u << 18) - 1u;
static const DWORD SAP_ORIG_BUCKETS = 0x2B7Bu;     // 11,131 original inline buckets
static volatile LONG g_sapAllocFailed = 0;

typedef void* (__cdecl *PFN_EngineAlloc)(size_t sz);
typedef void  (__cdecl *PFN_EngineFree)(void* p);

static __forceinline DWORD SapPairHash(DWORD id1, DWORD id2)
{
    DWORD h = (id1 * 0x9E3779B1u) ^ (id2 * 0x85EBCA77u);
    h ^= h >> 16;
    h *= 0x21F0AAADu;
    h ^= h >> 15;
    return h & SAP_BUCKET_MASK;
}

static void* __fastcall SapPairFind(void* tbl, void* /*edx*/, const void* pairKey)
{
    DWORD id1 = *((const DWORD*)pairKey + 2);
    DWORD id2 = *((const DWORD*)pairKey + 3);
    DWORD* hdr = (DWORD*)tbl;
    BYTE* node;
    if (hdr[0] == SAP_EXT_MAGIC0 && hdr[2] == SAP_EXT_MAGIC2) {
        void** buckets = (void**)hdr[1];
        node = (BYTE*)buckets[SapPairHash(id1, id2)];
    } else {
        DWORD h = ((id1 << 16) + id2) % SAP_ORIG_BUCKETS;
        node = (BYTE*)((void**)tbl)[h];
    }
    while (node) {
        if (*(DWORD*)(node + 8) == id1 && *(DWORD*)(node + 12) == id2)
            return node;
        node = *(BYTE**)(node + 0x30);
    }
    return NULL;
}

static void* __fastcall SapPairInsert(void* tbl, void* /*edx*/, const void* pairData)
{
    void** freelistPtr = (void**)((BYTE*)tbl + 0xADEC);
    BYTE* node = (BYTE*)(*freelistPtr);
    if (node) {
        *freelistPtr = *(void**)(node + 0x30);
    } else {
        node = (BYTE*)((PFN_EngineAlloc)(g_addr->engineAllocVA))(0x34);
        if (!node) return NULL;
    }
    memcpy(node, pairData, 0x2C);

    DWORD id1 = *(DWORD*)(node + 8);
    DWORD id2 = *(DWORD*)(node + 12);
    DWORD* hdr = (DWORD*)tbl;

    void** bucketSlot;
    if (hdr[0] == SAP_EXT_MAGIC0 && hdr[2] == SAP_EXT_MAGIC2) {
        bucketSlot = &((void**)hdr[1])[SapPairHash(id1, id2)];
    } else if (hdr[0] != SAP_EXT_MAGIC0) {
        void** ext = (void**)VirtualAlloc(NULL, SAP_BUCKET_COUNT * sizeof(void*),
                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (ext) {
            // Migrate any pre-existing inline nodes before stamping hdr[0..2]
            void** orig = (void**)tbl;
            for (DWORD i = 0; i < SAP_ORIG_BUCKETS; i++) {
                BYTE* cur = (BYTE*)orig[i];
                if (cur) {
                    orig[i] = NULL;
                    while (cur) {
                        BYTE* nxt = *(BYTE**)(cur + 0x30);
                        DWORD c1 = *(DWORD*)(cur + 8);
                        DWORD c2 = *(DWORD*)(cur + 12);
                        void** dst = &ext[SapPairHash(c1, c2)];
                        BYTE* oldH = (BYTE*)(*dst);
                        *(void***)(cur + 0x2C) = dst;
                        *(BYTE**)(cur + 0x30) = oldH;
                        if (oldH) *(void***)(oldH + 0x2C) = (void**)(cur + 0x30);
                        *dst = cur;
                        cur = nxt;
                    }
                }
            }
            hdr[1] = (DWORD)ext;
            hdr[2] = SAP_EXT_MAGIC2;
            hdr[0] = SAP_EXT_MAGIC0;
            bucketSlot = &ext[SapPairHash(id1, id2)];
        } else {
            bucketSlot = &((void**)tbl)[((id1 << 16) + id2) % SAP_ORIG_BUCKETS];
        }
    } else {
        bucketSlot = &((void**)tbl)[((id1 << 16) + id2) % SAP_ORIG_BUCKETS];
    }

    BYTE* oldHead = (BYTE*)(*bucketSlot);
    *(void***)(node + 0x2C) = bucketSlot;
    *(BYTE**)(node + 0x30) = oldHead;
    if (oldHead) {
        *(void***)(oldHead + 0x2C) = (void**)(node + 0x30);
    }
    *bucketSlot = node;
    return node;
}

static void __fastcall SapPairClear(void* tbl, void* /*edx*/)
{
    DWORD* hdr = (DWORD*)tbl;
    void** freelistPtr = (void**)((BYTE*)tbl + 0xADEC);
    void** buckets;
    DWORD count;
    if (hdr[0] == SAP_EXT_MAGIC0 && hdr[2] == SAP_EXT_MAGIC2) {
        buckets = (void**)hdr[1];
        count = SAP_BUCKET_COUNT;
    } else {
        buckets = (void**)tbl;
        count = SAP_ORIG_BUCKETS;
    }
    for (DWORD i = 0; i < count; i++) {
        BYTE* node = (BYTE*)buckets[i];
        if (node) {
            do {
                BYTE* next = *(BYTE**)(node + 0x30);
                *(void**)(node + 0x30) = *freelistPtr;
                *freelistPtr = node;
                node = next;
            } while (node);
            buckets[i] = NULL;
        }
    }
}

static void __fastcall SapPairDestroy(void* tbl, void* /*edx*/)
{
    PFN_EngineFree fnFree = (PFN_EngineFree)(g_addr->engineFreeVA);
    DWORD* hdr = (DWORD*)tbl;
    if (hdr[0] == SAP_EXT_MAGIC0 && hdr[2] == SAP_EXT_MAGIC2) {
        void** buckets = (void**)hdr[1];
        for (DWORD i = 0; i < SAP_BUCKET_COUNT; i++) {
            BYTE* node = (BYTE*)buckets[i];
            while (node) {
                BYTE* next = *(BYTE**)(node + 0x30);
                fnFree(node);
                node = next;
            }
        }
        VirtualFree(buckets, 0, MEM_RELEASE);
        hdr[0] = 0;
        hdr[1] = 0;
        hdr[2] = 0;
    } else {
        void** buckets = (void**)tbl;
        for (DWORD i = 0; i < SAP_ORIG_BUCKETS; i++) {
            BYTE* node = (BYTE*)buckets[i];
            while (node) {
                BYTE* next = *(BYTE**)(node + 0x30);
                fnFree(node);
                node = next;
            }
            buckets[i] = NULL;
        }
    }
    void** freelistPtr = (void**)((BYTE*)tbl + 0xADEC);
    BYTE* node = (BYTE*)(*freelistPtr);
    while (node) {
        BYTE* next = *(BYTE**)(node + 0x30);
        fnFree(node);
        node = next;
    }
    *freelistPtr = NULL;
}

static void InstallSapPairOpt(BYTE* exe)
{
    const DWORD findRva    = g_addr->sapFindRva;
    const DWORD insertRva  = g_addr->sapInsertRva;
    const DWORD clearRva   = g_addr->sapClearRva;
    const DWORD destroyRva = g_addr->sapDestroyRva;

    static const BYTE expFind[16]    = { 0x8B, 0x44, 0x24, 0x04, 0x53, 0x56, 0x8B, 0x70, 0x08, 0x57, 0x8B, 0x78, 0x0C, 0x8B, 0xC6, 0xC1 };
    static const BYTE expInsert[16]  = { 0x53, 0x55, 0x8B, 0xE9, 0x8B, 0x9D, 0xEC, 0xAD, 0x00, 0x00, 0x85, 0xDB, 0x74, 0x0B, 0x8B, 0x43 };
    static const BYTE expClear[16]   = { 0x56, 0x57, 0x33, 0xF6, 0x8B, 0x04, 0xB1, 0x85, 0xC0, 0x74, 0x1D, 0xEB, 0x03, 0x8D, 0x49, 0x00 };
    static const BYTE expDestroy[16] = { 0x53, 0x56, 0x57, 0x8B, 0xD9, 0x33, 0xFF, 0x8B, 0x04, 0xBB, 0x85, 0xC0, 0x74, 0x14, 0x8B, 0xFF };

    if (!RangeReadable((DWORD)(exe + findRva), 16)    || memcmp(exe + findRva, expFind, 16) != 0 ||
        !RangeReadable((DWORD)(exe + insertRva), 16)  || memcmp(exe + insertRva, expInsert, 16) != 0 ||
        !RangeReadable((DWORD)(exe + clearRva), 16)   || memcmp(exe + clearRva, expClear, 16) != 0 ||
        !RangeReadable((DWORD)(exe + destroyRva), 16) || memcmp(exe + destroyRva, expDestroy, 16) != 0) {
        Log("Feature12 SKIP: SapPairOpt bytes mismatch");
        return;
    }

    // Install consumers/destructors first, then Find, then Insert (which stamps ext magic)
    if (InstallRawJmp(exe + destroyRva, (void*)&SapPairDestroy, 7) &&
        InstallRawJmp(exe + clearRva,   (void*)&SapPairClear,   7) &&
        InstallRawJmp(exe + findRva,    (void*)&SapPairFind,    6) &&
        InstallRawJmp(exe + insertRva,  (void*)&SapPairInsert, 10)) {
        Log("Feature12 installed: SapPairOpt (262144-bucket hash) @ %p/%p/%p/%p",
            exe + findRva, exe + insertRva, exe + clearRva, exe + destroyRva);
    } else {
        Log("Feature12 install FAILED");
    }
}

// ---------------------------------------------------------------------------
// Feature 13: AllocBinOpt (PPMalloc::GeneralAllocator large-bin O(N^2) fix)
//   Under 4K UltraHigh + 400+ unit combat, EA's GeneralAllocator::LinkChunk
//   (0x00A6CD00) walks a sorted doubly-linked large-bin free list linearly
//   (0x00A6CD70), causing 4-21s per-frame stalls while holding the allocator
//   CRITICAL_SECTION.
//   Fix:
//     13A) FastLinkChunk @ RVA 0x66CD00 (5B): O(1) head/tail checks +
//          bounded 16-step backward walk with sentinel guard (pBk != pBin).
//          Keeps smallest chunk at head and largest chunk at tail.
//     13B) MallocLargeBinScanDetour @ RVA 0x66E52B (5B): bounds forward scan
//          in Malloc to 32 chunks, checks tail (largest in bin) once, then
//          falls through to 0x00A6E570 (next larger non-empty bin via bitmap).
// ---------------------------------------------------------------------------
static DWORD g_mallocBinNextAddr = 0;
static DWORD g_mallocBinHitAddr  = 0;

static __forceinline DWORD GetLargeBinIndex(DWORD sz)
{
    DWORD c = sz >> 6;
    if (c <= 0x20u) return c + 0x38u;
    c = sz >> 9;
    if (c <= 0x14u) return c + 0x5Bu;
    c = sz >> 12;
    if (c <= 0x0Au) return c + 0x6Eu;
    c = sz >> 15;
    if (c <= 0x04u) return c + 0x77u;
    c = sz >> 18;
    if (c <= 0x02u) return c + 0x7Cu;
    return 0x7Eu;
}

static void __fastcall FastLinkChunk(void* self, void* /*edx*/, void* pChunk, DWORD nChunkSize, DWORD bRemoveFromUnsorted)
{
    BYTE* alloc = (BYTE*)self;
    BYTE* chunk = (BYTE*)pChunk;

    if ((bRemoveFromUnsorted & 0xFFu) != 0) {
        BYTE* next = *(BYTE**)(chunk + 8);
        BYTE* unsorted = alloc + 0x30;
        *(BYTE**)(unsorted + 8) = next;
        *(BYTE**)(next + 0xC) = unsorted;
    }

    DWORD binIdx;
    BYTE* pBin;
    BYTE* pBk;
    BYTE* pFwd;

    if (nChunkSize < 0x200u) {
        binIdx = nChunkSize >> 3;
        pBin = alloc + binIdx * 8 + 0x28;
        pBk  = *(BYTE**)(pBin + 0xC);
        pFwd = pBin;
    } else {
        binIdx = GetLargeBinIndex(nChunkSize);
        pBin = alloc + binIdx * 8 + 0x28;
        pBk  = *(BYTE**)(pBin + 0xC);
        pFwd = pBin;
        if (pBin != pBk) {
            BYTE* first = *(BYTE**)(pBin + 8);
            DWORD firstSz = (*(DWORD*)(first + 4)) & 0x7FFFFFF8u;
            if (nChunkSize <= firstSz) {
                // Smallest (or tied) -> insert at front in O(1)
                pBk  = pBin;
                pFwd = first;
            } else {
                DWORD tailSz = (*(DWORD*)(pBk + 4)) & 0x7FFFFFF8u;
                if (nChunkSize >= tailSz) {
                    // Largest (or tied) -> insert at back in O(1)
                    pFwd = *(BYTE**)(pBk + 8);
                } else {
                    // Bounded backward walk (<= 16 steps) with sentinel guard
                    int steps = 16;
                    do {
                        pBk = *(BYTE**)(pBk + 0xC);
                        if (pBk == pBin) break;
                        DWORD curSz = (*(DWORD*)(pBk + 4)) & 0x7FFFFFF8u;
                        if (nChunkSize >= curSz) break;
                    } while (--steps > 0);
                    pFwd = *(BYTE**)(pBk + 8);
                }
            }
        }
    }

    *(DWORD*)(alloc + (binIdx >> 5) * 4 + 0x430) |= (1u << (binIdx & 31u));
    *(BYTE**)(chunk + 8) = pFwd;
    *(BYTE**)(chunk + 0xC) = pBk;
    *(BYTE**)(pBk + 8) = chunk;
    *(BYTE**)(pFwd + 0xC) = chunk;
}

static void __declspec(naked) MallocLargeBinScanDetour()
{
    __asm {
        cmp ecx, esi
        je mlbs_not_found
        mov edi, 32
    mlbs_loop:
        mov edx, dword ptr [ecx + 4]
        and edx, 0x7FFFFFF8
        cmp edx, ebx
        jb mlbs_next
        mov eax, dword ptr [ebp + 0x468]
        test eax, eax
        je mlbs_found
        cmp dword ptr [esp + 0x1C], 0
        je mlbs_low
        lea eax, [ecx + edx]
        cmp eax, dword ptr [ebp + 0x468]
        jae mlbs_found
        jmp mlbs_next
    mlbs_low:
        cmp ecx, eax
        jb mlbs_found
    mlbs_next:
        mov ecx, dword ptr [ecx + 8]
        cmp ecx, esi
        je mlbs_not_found
        dec edi
        jnz mlbs_loop
        // Forward scan capped at 32 -> check tail (largest chunk in bin) once
        mov ecx, dword ptr [esi + 0xC]
        cmp ecx, esi
        je mlbs_not_found
        mov edx, dword ptr [ecx + 4]
        and edx, 0x7FFFFFF8
        cmp edx, ebx
        jb mlbs_not_found
        mov eax, dword ptr [ebp + 0x468]
        test eax, eax
        je mlbs_found
        cmp dword ptr [esp + 0x1C], 0
        je mlbs_tail_low
        lea eax, [ecx + edx]
        cmp eax, dword ptr [ebp + 0x468]
        jae mlbs_found
        jmp mlbs_not_found
    mlbs_tail_low:
        cmp ecx, eax
        jb mlbs_found
    mlbs_not_found:
        jmp dword ptr [g_mallocBinNextAddr]
    mlbs_found:
        jmp dword ptr [g_mallocBinHitAddr]
    }
}

static void InstallAllocBinOpt(BYTE* exe)
{
    const DWORD linkRva = g_addr->allocLinkRva;
    const DWORD scanRva = g_addr->allocScanRva;
    static const BYTE expLink[16] = {
        0x80, 0x7C, 0x24, 0x0C, 0x00, 0x53, 0x55, 0x8B,
        0x6C, 0x24, 0x0C, 0x56, 0x57, 0x8B, 0xD9, 0x74
    };
    static const BYTE expScan[16] = {
        0x3B, 0xCE, 0x74, 0x41, 0x90, 0x8B, 0x51, 0x04,
        0x81, 0xE2, 0xF8, 0xFF, 0xFF, 0x7F, 0x3B, 0xD3
    };
    if (!RangeReadable((DWORD)(exe + linkRva), 16) || memcmp(exe + linkRva, expLink, 16) != 0 ||
        !RangeReadable((DWORD)(exe + scanRva), 16) || memcmp(exe + scanRva, expScan, 16) != 0) {
        Log("Feature13 SKIP: AllocBinOpt bytes mismatch");
        return;
    }
    g_mallocBinNextAddr = (DWORD)(exe + scanRva + 0x45);
    g_mallocBinHitAddr  = (DWORD)(exe + scanRva + 0x3B0);
    if (InstallRawJmp(exe + linkRva, (void*)&FastLinkChunk, 5) &&
        InstallRawJmp(exe + scanRva, (void*)&MallocLargeBinScanDetour, 5)) {
        Log("Feature13 installed: AllocBinOpt (O(1) large-bin link+scan) @ %p/%p",
            exe + linkRva, exe + scanRva);
    } else {
        Log("Feature13 install FAILED");
    }
}

// ---------------------------------------------------------------------------
// Feature 14: PathfindOverlapOpt (100% bit-exact, lockstep-safe)
//   Live 4K profiling showed 47.3% of total CPU in SmallPairTable collision
//   dispatch (0x009980E0) calling onCollide(A,B) + onCollide(B,A) ->
//   0x006EF7A0 -> 0x00694AA0 -> CheckGoalOverlap (0x00693000) -> sub_68E960.
//   14A: Generation-keyed 16384-slot direct-mapped memoization cache on
//        CheckGoalOverlap (RVA 0x293000, sole caller 0x00694BAC, void __cdecl).
//        Invalidated atomically (g_pfCellGen += 2, always odd, never 0) by
//        ALL cell-list, cell-type (bridge/deck type==5), dirty-region rebuild,
//        and grid-teardown mutators in the binary:
//          - CellNodeAlloc        (RVA 0x293360, 7B, sole caller 0x006A789A)
//          - RemoveObjFromCells   (RVA 0x2982C0, 7B, sole caller of ClearCellsRange)
//          - SetCellType          (RVA 0x288610, 5B, writes type==5 / type==0)
//          - UpdateCellType       (RVA 0x2A7900, 6B, mutates cell type nibble)
//          - ClearCellType        (RVA 0x294BD0, 6B, clears cell type nibble)
//          - DirtyRegionRebuild   (RVA 0x2A54A0, 6B, rebuilds layer subgrids)
//          - SubgridRebuild       (RVA 0x294DE0, 6B, direct subgrid rebuild via 0x695E40)
//          - SubgridDescRebuild   (RVA 0x298520, 7B, subgrid descriptor/bounds/array rebuild via 0x699C60)
//          - GridPostUpdate       (RVA 0x2A4430, 6B, deferred dirty-flag grid update)
//          - GridReset            (RVA 0x2ADA80, 6B, clears grid+8 active flag & resets grid)
//          - GridInit             (RVA 0x2ADB10, 6B, initializes grid & sets grid+8=1)
//          - GridTeardown         (RVA 0x294C80, 7B, tears down pathfind grid)
//        plus grid pointer in cache key, bypass caching when grid==NULL or grid[8]==0,
//        and Steam-only per-frame bump in HookedPresentWrap (Retail mutators are fully audited).
//   14B: Skip redundant double cell lookup in sub_68E960 (RVA 0x28EC39, 8B)
//        when ownerLayer ([ctx->ownerObj + 0x454]) == queryLayer ([esp+0x58]).
// ---------------------------------------------------------------------------
struct PfOverlapCtx {
    void* ownerObj;   // +0x00
    DWORD otherObj;   // +0x04
    BYTE  found;      // +0x08
    BYTE  pad[3];
};

struct __declspec(align(64)) PfMemoEntry {
    volatile DWORD gen; // 0 = empty; always odd when populated (global gen)
    DWORD gridPtr;
    BYTE  found;
    BYTE  pad0[3];
    DWORD chunkGen0;
    // 16-byte aligned 8-DWORD key: [cx, cy, sx, sy, angleBits, layer, ownerLayer, otherObj]
    DWORD key[8];
    DWORD chunkGen1;
    DWORD chunkGen2;
    DWORD chunkGen3;
    volatile LONG seq;  // per-slot seqlock: odd = writer active, even = published (monotonic, ABA-free)
};
typedef char PfMemoEntry_SizeCheck[(sizeof(PfMemoEntry) == 64) ? 1 : -1];

static const DWORD PF_MEMO_SIZE = 16384; // 1 MB, 64B cache-line aligned (zero line straddling, identical eviction to v4.3)
static PfMemoEntry g_pfMemoTable[PF_MEMO_SIZE];
static volatile DWORD g_pfChunkGen[4096]; // 64x64 chunks of 16x16 cells (16 KB, L1d-resident)
static DWORD g_pfAddObjRetAddr = 0;       // Retail 0x006A789F (sole caller of CellNodeAlloc)
static bool  g_pfChunkEnabled  = false;

static __forceinline DWORD PfChunkIndex(int cx, int cy)
{
    return (((DWORD)(cy >> 4) & 63u) << 6) | ((DWORD)(cx >> 4) & 63u);
}

typedef void (__cdecl *PFN_CheckGoalOverlap)(
    const DWORD* center, const DWORD* shape, DWORD angleBits, DWORD layer, PfOverlapCtx* ctx);
typedef void (__thiscall *PFN_RemoveObjFromCells)(void* thisObj, void* cellRecord);
typedef BYTE (__thiscall *PFN_SetCellType)(void* gridCell, DWORD arg1);
typedef BYTE (__thiscall *PFN_UpdateCellType)(void* gridCell, DWORD arg1, DWORD arg2, DWORD arg3);
typedef BYTE (__thiscall *PFN_ClearCellType)(void* gridCell, DWORD arg1);
static PFN_CheckGoalOverlap g_origCheckGoalOverlap = NULL;
static void* g_origCellNodeAlloc = NULL;
static PFN_RemoveObjFromCells g_origRemoveObjFromCells = NULL;
static PFN_SetCellType g_origSetCellType = NULL;
static PFN_UpdateCellType g_origUpdateCellType = NULL;
static PFN_ClearCellType g_origClearCellType = NULL;
static void* g_origDirtyRegionRebuild = NULL;
static void* g_origSubgridRebuild = NULL;
static void* g_origSubgridDescRebuild = NULL;
static void* g_origGridPostUpdate = NULL;
static void* g_origGridReset = NULL;
static void* g_origGridInit = NULL;
static void* g_origGridTeardown = NULL;

static void __declspec(naked) HookedCellNodeAlloc()
{
    __asm {
        mov  eax, dword ptr [esp]
        cmp  eax, dword ptr [g_pfAddObjRetAddr]
        jne  L_alloc_global
        test esi, esi
        jz   L_alloc_global
        mov  eax, dword ptr [esi]
        test eax, eax
        jz   L_alloc_global
        push edx
        mov  edx, dword ptr [eax + 4]
        mov  eax, dword ptr [eax]
        sar  edx, 4
        sar  eax, 4
        and  edx, 63
        and  eax, 63
        shl  edx, 6
        or   eax, edx
        lock add dword ptr [g_pfChunkGen + eax*4], 2
        pop  edx
        jmp  dword ptr [g_origCellNodeAlloc]
    L_alloc_global:
        lock add dword ptr [g_pfCellGen], 2
        jmp  dword ptr [g_origCellNodeAlloc]
    }
}

static void __declspec(naked) HookedRemoveObjFromCellsGlobal()
{
    __asm {
        lock add dword ptr [g_pfCellGen], 2
        jmp dword ptr [g_origRemoveObjFromCells]
    }
}

static void __declspec(naked) HookedSetCellTypeGlobal()
{
    __asm {
        lock add dword ptr [g_pfCellGen], 2
        jmp dword ptr [g_origSetCellType]
    }
}

static void __declspec(naked) HookedUpdateCellTypeGlobal()
{
    __asm {
        lock add dword ptr [g_pfCellGen], 2
        jmp dword ptr [g_origUpdateCellType]
    }
}

static void __declspec(naked) HookedClearCellTypeGlobal()
{
    __asm {
        lock add dword ptr [g_pfCellGen], 2
        jmp dword ptr [g_origClearCellType]
    }
}

static void __fastcall HookedRemoveObjFromCells(void* thisObj, void* /*edx*/, void* cellRecord)
{
    if (g_pfChunkEnabled && thisObj && cellRecord) {
        const BYTE* rec = (const BYTE*)cellRecord;
        void* gridCell = *(void* const*)(rec + 0x18);
        if (gridCell) {
            DWORD objId    = *(const DWORD*)thisObj;
            DWORD layerIdx = *(const DWORD*)(rec + 0x10);
            if (layerIdx >= 5u) {
                InterlockedExchangeAdd((volatile LONG*)&g_pfCellGen, 2);
            } else {
                int steps = 0;
                while (gridCell) {
                    if (++steps > 256) {
                        InterlockedExchangeAdd((volatile LONG*)&g_pfCellGen, 2);
                        break;
                    }
                    const BYTE* occList = *(const BYTE* const*)gridCell;
                    if (!occList) break; // matches 0x6982E4: je 0x698456
                    int cx = *(const int*)(occList + 0x00);
                    int cy = *(const int*)(occList + 0x04);
                    DWORD cidx = PfChunkIndex(cx, cy);
                    InterlockedExchangeAdd((volatile LONG*)&g_pfChunkGen[cidx], 2);

                    const BYTE* node = *(const BYTE* const*)(occList + layerIdx * 4 + 0x0C);
                    int innerSteps = 0;
                    while (node && *(const DWORD*)(node + 8) != objId) {
                        if (++innerSteps > 4096) {
                            node = NULL;
                            break;
                        }
                        node = *(const BYTE* const*)node;
                    }
                    if (!node) {
                        // Rare fallback (0x698467): full 5-layer ClearCellsRange or loop-cap safety
                        InterlockedExchangeAdd((volatile LONG*)&g_pfCellGen, 2);
                        break;
                    }
                    gridCell = *(void* const*)(node + 4);
                }
            }
        }
    } else {
        InterlockedExchangeAdd((volatile LONG*)&g_pfCellGen, 2);
    }
    g_origRemoveObjFromCells(thisObj, cellRecord);
}

static __forceinline void PfBumpGridCellOrGlobal(
    const BYTE* occBefore, int cxBefore, int cyBefore, const void* gridCell)
{
    const BYTE* occAfter = *(const BYTE* const*)gridCell;
    bool bumped = false;
    if (occBefore) {
        InterlockedExchangeAdd((volatile LONG*)&g_pfChunkGen[PfChunkIndex(cxBefore, cyBefore)], 2);
        bumped = true;
    }
    if (occAfter && occAfter != occBefore) {
        int cx = *(const int*)(occAfter + 0x00);
        int cy = *(const int*)(occAfter + 0x04);
        InterlockedExchangeAdd((volatile LONG*)&g_pfChunkGen[PfChunkIndex(cx, cy)], 2);
        bumped = true;
    }
    if (!bumped && g_addr && !g_addr->isSteam && gridCell) {
        const BYTE* pfMgr = *(const BYTE* const*)(g_addr->thePathfindMgrVA);
        const BYTE* grid  = pfMgr ? *(const BYTE* const*)(pfMgr + 0x28) : NULL;
        if (grid) {
            const BYTE* slab = *(const BYTE* const*)(grid + 0x00);
            int maxX = *(const int*)(grid + 0x14);
            int maxY = *(const int*)(grid + 0x18);
            if (slab && maxX >= 0 && maxY >= 0 && maxX < 4096 && maxY < 4096) {
                DWORD height = (DWORD)(maxY + 1);
                DWORD totalCells = (DWORD)(maxX + 1) * height;
                DWORD ptr  = (DWORD)gridCell;
                DWORD base = (DWORD)slab;
                if (ptr >= base) {
                    DWORD diff = ptr - base;
                    if (diff < totalCells * 0x30u && (diff % 0x30u) == 0) {
                        DWORD cellIdx = diff / 0x30u;
                        int cx = (int)(cellIdx / height);
                        int cy = (int)(cellIdx % height);
                        InterlockedExchangeAdd((volatile LONG*)&g_pfChunkGen[PfChunkIndex(cx, cy)], 2);
                        bumped = true;
                    }
                }
            }
        }
    }
    if (!bumped) {
        InterlockedExchangeAdd((volatile LONG*)&g_pfCellGen, 2);
    }
}

static BYTE __fastcall HookedSetCellType(void* gridCell, void* /*edx*/, DWORD arg1)
{
    if (!g_pfChunkEnabled || !gridCell) {
        InterlockedExchangeAdd((volatile LONG*)&g_pfCellGen, 2);
        return g_origSetCellType(gridCell, arg1);
    }
    const BYTE* occBefore = *(const BYTE* const*)gridCell;
    DWORD oldFlags = *(const DWORD*)((const BYTE*)gridCell + 0x0C);
    int cx = 0, cy = 0;
    if (occBefore) {
        cx = *(const int*)(occBefore + 0x00);
        cy = *(const int*)(occBefore + 0x04);
    }
    BYTE changed = g_origSetCellType(gridCell, arg1);
    if (changed || *(const DWORD*)((const BYTE*)gridCell + 0x0C) != oldFlags ||
        *(const BYTE* const*)gridCell != occBefore) {
        PfBumpGridCellOrGlobal(occBefore, cx, cy, gridCell);
    }
    return changed;
}

static BYTE __fastcall HookedUpdateCellType(void* gridCell, void* /*edx*/, DWORD arg1, DWORD arg2, DWORD arg3)
{
    if (!g_pfChunkEnabled || !gridCell) {
        InterlockedExchangeAdd((volatile LONG*)&g_pfCellGen, 2);
        return g_origUpdateCellType(gridCell, arg1, arg2, arg3);
    }
    const BYTE* occBefore = *(const BYTE* const*)gridCell;
    DWORD oldFlags = *(const DWORD*)((const BYTE*)gridCell + 0x0C);
    int cx = 0, cy = 0;
    if (occBefore) {
        cx = *(const int*)(occBefore + 0x00);
        cy = *(const int*)(occBefore + 0x04);
    }
    BYTE changed = g_origUpdateCellType(gridCell, arg1, arg2, arg3);
    if (changed || *(const DWORD*)((const BYTE*)gridCell + 0x0C) != oldFlags ||
        *(const BYTE* const*)gridCell != occBefore) {
        PfBumpGridCellOrGlobal(occBefore, cx, cy, gridCell);
    }
    return changed;
}

static BYTE __fastcall HookedClearCellType(void* gridCell, void* /*edx*/, DWORD arg1)
{
    if (!g_pfChunkEnabled || !gridCell) {
        InterlockedExchangeAdd((volatile LONG*)&g_pfCellGen, 2);
        return g_origClearCellType(gridCell, arg1);
    }
    const BYTE* occBefore = *(const BYTE* const*)gridCell;
    DWORD oldFlags = *(const DWORD*)((const BYTE*)gridCell + 0x0C);
    int cx = 0, cy = 0;
    if (occBefore) {
        cx = *(const int*)(occBefore + 0x00);
        cy = *(const int*)(occBefore + 0x04);
    }
    BYTE changed = g_origClearCellType(gridCell, arg1);
    if (changed || *(const DWORD*)((const BYTE*)gridCell + 0x0C) != oldFlags ||
        *(const BYTE* const*)gridCell != occBefore) {
        PfBumpGridCellOrGlobal(occBefore, cx, cy, gridCell);
    }
    return changed;
}

static void __declspec(naked) HookedDirtyRegionRebuild()
{
    __asm {
        lock add dword ptr [g_pfCellGen], 2
        jmp dword ptr [g_origDirtyRegionRebuild]
    }
}

static void __declspec(naked) HookedSubgridRebuild()
{
    __asm {
        lock add dword ptr [g_pfCellGen], 2
        jmp dword ptr [g_origSubgridRebuild]
    }
}

static void __declspec(naked) HookedSubgridDescRebuild()
{
    __asm {
        lock add dword ptr [g_pfCellGen], 2
        jmp dword ptr [g_origSubgridDescRebuild]
    }
}

static DWORD g_pfPostUpdCheckFlags = 0;

static void __declspec(naked) HookedGridPostUpdate()
{
    __asm {
        cmp  dword ptr [g_pfPostUpdCheckFlags], 0
        je   L_gpu_bump
        test ecx, ecx
        je   L_gpu_bump
        cmp  byte ptr [ecx + 0x14CE5], 0
        jne  L_gpu_bump
        cmp  byte ptr [ecx + 0x14CE4], 0
        je   L_gpu_skip
    L_gpu_bump:
        lock add dword ptr [g_pfCellGen], 2
    L_gpu_skip:
        jmp  dword ptr [g_origGridPostUpdate]
    }
}

static void __declspec(naked) HookedGridReset()
{
    __asm {
        lock add dword ptr [g_pfCellGen], 2
        jmp dword ptr [g_origGridReset]
    }
}

static void __declspec(naked) HookedGridInit()
{
    __asm {
        lock add dword ptr [g_pfCellGen], 2
        jmp dword ptr [g_origGridInit]
    }
}

static void __declspec(naked) HookedGridTeardown()
{
    __asm {
        lock add dword ptr [g_pfCellGen], 2
        jmp dword ptr [g_origGridTeardown]
    }
}

static void __cdecl HookedCheckGoalOverlap(
    const DWORD* center, const DWORD* shape, DWORD angleBits, DWORD layer, PfOverlapCtx* ctx)
{
    const BYTE* pfMgr = *(const BYTE* const*)(g_addr->thePathfindMgrVA);
    const BYTE* grid  = pfMgr ? *(const BYTE* const*)(pfMgr + 0x28) : NULL;
    if (!center || !shape || !ctx || !ctx->ownerObj || !grid || *(grid + 8) == 0) {
        g_origCheckGoalOverlap(center, shape, angleBits, layer, ctx);
        return;
    }

    DWORD cx         = center[0];
    DWORD cy         = center[1];
    DWORD sx         = shape[0];
    DWORD sy         = shape[1];
    int   icx        = (int)cx;
    int   icy        = (int)cy;
    int   isx        = (int)sx;
    int   isy        = (int)sy;

    DWORD idx00 = 0, idx10 = 0, idx01 = 0, idx11 = 0;
    DWORD g00 = 0, g10 = 0, g01 = 0, g11 = 0;
    bool  singleChunk = true;

    if (g_pfChunkEnabled) {
        if (isx <= 0 || isy <= 0 || isx > 32 || isy > 32) {
            // Invalid or giant footprint (>32 cells): bypass cache for 100% exactness & overflow safety
            g_origCheckGoalOverlap(center, shape, angleBits, layer, ctx);
            return;
        }
        long long cx0, cx1, cy0, cy1;
        if (isx == 1 && isy == 1) {
            cx0 = cx1 = ((long long)icx) >> 4;
            cy0 = cy1 = ((long long)icy) >> 4;
        } else {
            // Conservative bounding radius for both axis-aligned and rotated shapes:
            // max(|sin|*sx/2 + |cos|*sy/2) <= (sx + sy)/2, +1 cell margin for rasterizer/truncation
            long long r = ((long long)(isx + isy) >> 1) + 1;
            cx0 = ((long long)icx - r) >> 4;
            cx1 = ((long long)icx + r) >> 4;
            cy0 = ((long long)icy - r) >> 4;
            cy1 = ((long long)icy + r) >> 4;
            if ((cx1 - cx0) > 1 || (cy1 - cy0) > 1) {
                // Giant footprint (>16 cells across): bypass cache for 100% exactness
                g_origCheckGoalOverlap(center, shape, angleBits, layer, ctx);
                return;
            }
        }
        idx00 = (((DWORD)(cy0 & 63)) << 6) | (DWORD)(cx0 & 63);
        if (cx0 == cx1 && cy0 == cy1) {
            idx10 = idx01 = idx11 = idx00;
            g00 = g10 = g01 = g11 = g_pfChunkGen[idx00];
        } else {
            singleChunk = false;
            idx10 = (((DWORD)(cy0 & 63)) << 6) | (DWORD)(cx1 & 63);
            idx01 = (((DWORD)(cy1 & 63)) << 6) | (DWORD)(cx0 & 63);
            idx11 = (((DWORD)(cy1 & 63)) << 6) | (DWORD)(cx1 & 63);
            g00 = g_pfChunkGen[idx00];
            g10 = g_pfChunkGen[idx10];
            g01 = g_pfChunkGen[idx01];
            g11 = g_pfChunkGen[idx11];
        }
    }

    DWORD gen        = g_pfCellGen;
    DWORD gridPtr    = (DWORD)grid;
    DWORD ownerLayer = *(const DWORD*)((const BYTE*)ctx->ownerObj + 0x454);
    DWORD otherObj   = ctx->otherObj;

    DWORD h = (cx * 0x9E3779B1u) ^ (cy * 0x85EBCA77u) ^ (otherObj * 0xC2B2AE3Du);
    h ^= (sx * 0x27D4EB2Fu) ^ (sy * 0x165667B1u) ^ angleBits;
    h ^= (layer << 16) ^ ownerLayer ^ (gridPtr >> 4);
    h ^= h >> 16;
    h *= 0x85EBCA6Bu;
    h ^= h >> 13;

    PfMemoEntry& e = g_pfMemoTable[h & (PF_MEMO_SIZE - 1)];
    LONG s0 = e.seq;
    _ReadBarrier();
    if ((s0 & 1) == 0 && e.gen == gen && e.gridPtr == gridPtr &&
        e.chunkGen0 == g00 && e.chunkGen1 == g10 &&
        e.chunkGen2 == g01 && e.chunkGen3 == g11) {
        __m128i k0 = _mm_set_epi32((int)sy, (int)sx, (int)cy, (int)cx);
        __m128i k1 = _mm_set_epi32((int)otherObj, (int)ownerLayer, (int)layer, (int)angleBits);
        __m128i d0 = _mm_xor_si128(_mm_load_si128((const __m128i*)&e.key[0]), k0);
        __m128i d1 = _mm_xor_si128(_mm_load_si128((const __m128i*)&e.key[4]), k1);
        __m128i diff = _mm_or_si128(d0, d1);
        if (_mm_movemask_epi8(_mm_cmpeq_epi32(diff, _mm_setzero_si128())) == 0xFFFF) {
            BYTE hitFound = e.found;
            _ReadBarrier();
            if (e.seq == s0 &&
                g_pfCellGen == gen &&
                (!g_pfChunkEnabled || (singleChunk ? (g_pfChunkGen[idx00] == g00)
                    : (g_pfChunkGen[idx00] == g00 && g_pfChunkGen[idx10] == g10 &&
                       g_pfChunkGen[idx01] == g01 && g_pfChunkGen[idx11] == g11)))) {
                g_pfMemoHits++;
                if (hitFound) ctx->found = 1;
                return;
            }
        }
    }

    g_pfMemoMisses++;
    BYTE prevFound = ctx->found;
    ctx->found = 0;
    g_origCheckGoalOverlap(center, shape, angleBits, layer, ctx);
    BYTE resFound = ctx->found;
    if (prevFound) ctx->found = 1;

    if (g_pfCellGen == gen &&
        (!g_pfChunkEnabled || (singleChunk ? (g_pfChunkGen[idx00] == g00)
            : (g_pfChunkGen[idx00] == g00 && g_pfChunkGen[idx10] == g10 &&
               g_pfChunkGen[idx01] == g01 && g_pfChunkGen[idx11] == g11)))) {
        LONG ws = e.seq;
        if ((ws & 1) == 0 && InterlockedCompareExchange(&e.seq, ws + 1, ws) == ws) {
            e.gen       = gen;
            e.gridPtr   = gridPtr;
            e.chunkGen0 = g00;
            e.chunkGen1 = g10;
            e.chunkGen2 = g01;
            e.chunkGen3 = g11;
            e.key[0]    = cx;
            e.key[1]    = cy;
            e.key[2]    = sx;
            e.key[3]    = sy;
            e.key[4]    = angleBits;
            e.key[5]    = layer;
            e.key[6]    = ownerLayer;
            e.key[7]    = otherObj;
            e.found     = resFound;
            _WriteBarrier();
            e.seq       = ws + 2;
        }
    }
}

static DWORD g_pfCellSlowAddr = 0;
static DWORD g_pfCellFastAddr = 0;
static DWORD g_pfCellSkipAddr = 0;

static void __declspec(naked) PfSkipDupLookupDetour()
{
    __asm {
        test eax, eax
        je   L_skip
        mov  ecx, dword ptr [esp + 0x5C]
        mov  ecx, dword ptr [ecx]
        mov  edx, dword ptr [ecx + 0x454]
        cmp  edx, dword ptr [esp + 0x58]
        je   L_fast
        jmp  dword ptr [g_pfCellSlowAddr]
    L_fast:
        jmp  dword ptr [g_pfCellFastAddr]
    L_skip:
        jmp  dword ptr [g_pfCellSkipAddr]
    }
}

static void InstallPathfindOverlapOpt(BYTE* exe)
{
    // 14A: Memoization on CheckGoalOverlap + ALL mutator invalidators
    const DWORD allocRva   = g_addr->pfAllocRva;
    const DWORD remRva     = g_addr->pfRemRva;
    const DWORD setTypeRva = g_addr->pfSetTypeRva;
    const DWORD updTypeRva = g_addr->pfUpdTypeRva;
    const DWORD clrTypeRva = g_addr->pfClrTypeRva;
    const DWORD dirtyRva   = g_addr->pfDirtyRva;
    const DWORD subRbdRva  = g_addr->pfSubRbdRva;
    const DWORD descRbdRva = g_addr->pfDescRbdRva;
    const DWORD postUpdRva = g_addr->pfPostUpdRva;
    const DWORD resetRva   = g_addr->pfResetRva;
    const DWORD initRva    = g_addr->pfInitRva;
    const DWORD tearRva    = g_addr->pfTearRva;
    const DWORD chkRva     = g_addr->pfChkRva;
    static const BYTE expAlloc[7]   = { 0x55, 0x56, 0x8B, 0xF1, 0x8D, 0x6E, 0x10 };
    static const BYTE expRem[7]     = { 0x51, 0x53, 0x56, 0x8B, 0x74, 0x24, 0x10 };
    static const BYTE expSetType[5] = { 0x56, 0x8B, 0x31, 0x85, 0xF6 };
    static const BYTE expUpdType[6] = { 0x56, 0x8B, 0xF1, 0x8B, 0x46, 0x0C };
    static const BYTE expClrType[6] = { 0x8B, 0x51, 0x0C, 0x56, 0x8B, 0xF2 };
    static const BYTE expDirty[6]   = { 0x53, 0x55, 0x56, 0x57, 0x8B, 0xF9 };
    static const BYTE expSubRbd[6]  = { 0x81, 0xEC, 0xC0, 0x00, 0x00, 0x00 };
    static const BYTE expDescRbd[7] = { 0x83, 0xEC, 0x20, 0x53, 0x56, 0x8B, 0xF1 };
    static const BYTE expPostUpd[6] = { 0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF8 };
    static const BYTE expReset[6]   = { 0x53, 0x56, 0x8B, 0xF1, 0x8B, 0x0E };
    static const BYTE expInit[6]    = { 0x83, 0xEC, 0x1C, 0x53, 0x55, 0x56 };
    static const BYTE expTear[7]    = { 0x83, 0xEC, 0x08, 0x53, 0x57, 0x8B, 0xD9 };
    BYTE expChk[5] = { 0xA1, 0, 0, 0, 0 };
    *(DWORD*)(expChk + 1) = g_addr->thePathfindMgrVA;

    bool ok14A = false;
    if (!RangeReadable((DWORD)(exe + allocRva),   16) || memcmp(exe + allocRva,   expAlloc,   7) != 0 ||
        !RangeReadable((DWORD)(exe + remRva),     16) || memcmp(exe + remRva,     expRem,     7) != 0 ||
        !RangeReadable((DWORD)(exe + setTypeRva), 16) || memcmp(exe + setTypeRva, expSetType, 5) != 0 ||
        !RangeReadable((DWORD)(exe + updTypeRva), 16) || memcmp(exe + updTypeRva, expUpdType, 6) != 0 ||
        !RangeReadable((DWORD)(exe + clrTypeRva), 16) || memcmp(exe + clrTypeRva, expClrType, 6) != 0 ||
        !RangeReadable((DWORD)(exe + dirtyRva),   16) || memcmp(exe + dirtyRva,   expDirty,   6) != 0 ||
        !RangeReadable((DWORD)(exe + subRbdRva),  16) || memcmp(exe + subRbdRva,  expSubRbd,  6) != 0 ||
        !RangeReadable((DWORD)(exe + descRbdRva), 16) || memcmp(exe + descRbdRva, expDescRbd, 7) != 0 ||
        !RangeReadable((DWORD)(exe + postUpdRva), 16) || memcmp(exe + postUpdRva, expPostUpd, 6) != 0 ||
        !RangeReadable((DWORD)(exe + resetRva),   16) || memcmp(exe + resetRva,   expReset,   6) != 0 ||
        !RangeReadable((DWORD)(exe + initRva),    16) || memcmp(exe + initRva,    expInit,    6) != 0 ||
        !RangeReadable((DWORD)(exe + tearRva),    16) || memcmp(exe + tearRva,    expTear,    7) != 0 ||
        !RangeReadable((DWORD)(exe + chkRva),     16) || memcmp(exe + chkRva,     expChk,     5) != 0) {
        Log("Feature14A SKIP: PathfindOverlapOpt bytes mismatch");
    } else {
        // Enable 64x64 per-chunk (16x16 cell) versioning and dirty-flag skip on exact Retail & Steam
        // when PfOverlapOpt=1 and AddObjToCell callsite bytes match (PfOverlapOpt=2 uses global-gen hooks)
        const bool exactBuild = (g_peStamp == g_addr->timeDateStamp);
        BYTE expAddObjCall[10] = { 0xB9, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0 };
        const DWORD addCallRva = g_addr->pfAddObjCallRva;
        if (addCallRva && g_addr->pfCellPoolVA && g_cfgPfOverlapOpt == 1) {
            *(DWORD*)(expAddObjCall + 1) = g_addr->pfCellPoolVA;
            *(DWORD*)(expAddObjCall + 6) = allocRva - (addCallRva + 10u);
        }
        if (exactBuild && addCallRva && g_addr->pfCellPoolVA &&
            g_cfgPfOverlapOpt == 1 &&
            RangeReadable((DWORD)(exe + addCallRva), 16) &&
            memcmp(exe + addCallRva, expAddObjCall, 10) == 0) {
            g_pfAddObjRetAddr = (DWORD)(exe + addCallRva + 10u);
            g_pfChunkEnabled  = true;
        } else {
            g_pfAddObjRetAddr = 0;
            g_pfChunkEnabled  = false;
        }
        g_pfPostUpdCheckFlags = g_pfChunkEnabled ? 1u : 0u;

        void* fnRem     = g_pfChunkEnabled ? (void*)&HookedRemoveObjFromCells : (void*)&HookedRemoveObjFromCellsGlobal;
        void* fnSetType = g_pfChunkEnabled ? (void*)&HookedSetCellType        : (void*)&HookedSetCellTypeGlobal;
        void* fnUpdType = g_pfChunkEnabled ? (void*)&HookedUpdateCellType     : (void*)&HookedUpdateCellTypeGlobal;
        void* fnClrType = g_pfChunkEnabled ? (void*)&HookedClearCellType      : (void*)&HookedClearCellTypeGlobal;

        // Install ALL mutator invalidators FIRST so CheckGoalOverlap never sees an unhooked mutator
        if (InstallInlineHook(exe + allocRva,   (void*)&HookedCellNodeAlloc,      7, &g_origCellNodeAlloc) &&
            InstallInlineHook(exe + remRva,     fnRem,                            7, (void**)&g_origRemoveObjFromCells) &&
            InstallInlineHook(exe + setTypeRva, fnSetType,                        5, (void**)&g_origSetCellType) &&
            InstallInlineHook(exe + updTypeRva, fnUpdType,                        6, (void**)&g_origUpdateCellType) &&
            InstallInlineHook(exe + clrTypeRva, fnClrType,                        6, (void**)&g_origClearCellType) &&
            InstallInlineHook(exe + dirtyRva,   (void*)&HookedDirtyRegionRebuild, 6, &g_origDirtyRegionRebuild) &&
            InstallInlineHook(exe + subRbdRva,  (void*)&HookedSubgridRebuild,     6, &g_origSubgridRebuild) &&
            InstallInlineHook(exe + descRbdRva, (void*)&HookedSubgridDescRebuild, 7, &g_origSubgridDescRebuild) &&
            InstallInlineHook(exe + postUpdRva, (void*)&HookedGridPostUpdate,     6, &g_origGridPostUpdate) &&
            InstallInlineHook(exe + resetRva,   (void*)&HookedGridReset,          6, &g_origGridReset) &&
            InstallInlineHook(exe + initRva,    (void*)&HookedGridInit,           6, &g_origGridInit) &&
            InstallInlineHook(exe + tearRva,    (void*)&HookedGridTeardown,       7, &g_origGridTeardown) &&
            InstallInlineHook(exe + chkRva,     (void*)&HookedCheckGoalOverlap,   5, (void**)&g_origCheckGoalOverlap)) {
            ok14A = true;
            Log("Feature14A installed: CheckGoalOverlap memoization @ %p (12 mutators hooked, chunked=%d)",
                exe + chkRva, g_pfChunkEnabled ? 1 : 0);
        } else {
            Log("Feature14A install FAILED");
        }
    }

    // 14B: Skip redundant double cell lookup in sub_68E960 (8B)
    const DWORD dupRva = g_addr->pfDupRva;
    static const BYTE expDup[8] = { 0x85, 0xC0, 0x0F, 0x84, 0xD0, 0x00, 0x00, 0x00 };
    bool ok14B = false;
    if (!RangeReadable((DWORD)(exe + dupRva), 16) || memcmp(exe + dupRva, expDup, 8) != 0) {
        Log("Feature14B SKIP: sub_68E960 dup-lookup bytes mismatch at %p", exe + dupRva);
    } else {
        g_pfCellSlowAddr = (DWORD)(exe + dupRva + 0x08);
        g_pfCellFastAddr = (DWORD)(exe + dupRva + 0xAF);
        g_pfCellSkipAddr = (DWORD)(exe + dupRva + 0xD8);
        if (InstallRawJmp(exe + dupRva, (void*)&PfSkipDupLookupDetour, 8)) {
            ok14B = true;
            Log("Feature14B installed: sub_68E960 skip-dup-lookup @ %p (fast=%p)",
                exe + dupRva, (void*)g_pfCellFastAddr);
        } else {
            Log("Feature14B install FAILED");
        }
    }
    (void)ok14A;
    (void)ok14B;
}

// ---------------------------------------------------------------------------
// Feature 20: AStarOpt (Phase 4C Tier 1, 100% bit-exact, lockstep-safe)
//   20A: A* Open Clear (Retail RVA 0x2969D0, 11B prologue, patchLen=5)
//        Replaces O(K log K) pop_heap loop calling 0x0068DE70 with an O(K)
//        linear pass over [begin, end), coalescing the 7 PathfindCellInfo
//        reset stores to 5, setting end=begin, and returning cleared count.
//   20B: A* Closed Clear (Retail RVA 0x28AA20, 8B prologue, patchLen=8)
//        Register-resident singly-linked list walk (node+0x1C), coalescing
//        the 7 reset stores to 5 and writing strategy+0xBC=NULL once.
//   20C: Path_Manager 512-Ring Queue Dedup (Retail RVA 0x28D340, 12B prologue, patchLen=6)
//        Stateless SSE2 4-way scan over [head, tail) or [head, 512)+[0, tail).
// ---------------------------------------------------------------------------
static DWORD __fastcall HookedAStarOpenClear(BYTE* strategy, void* /*edx*/)
{
    BYTE** begin = *(BYTE***)(strategy + 0xA8);
    BYTE** end   = *(BYTE***)(strategy + 0xAC);
    if (begin == end) return 0;
    DWORD count = (DWORD)(end - begin);
    for (BYTE** it = begin; it != end; ++it) {
        BYTE* n = *it;
        *(DWORD*)(n + 0x04) = 0;
        *(DWORD*)(n + 0x08) = 0;
        *(WORD*)(n + 0x10)  = 0;
        *(WORD*)(n + 0x14) &= 0x00FEu;
        *(DWORD*)(n + 0x18) = 0;
    }
    *(BYTE***)(strategy + 0xAC) = begin;
    return count;
}

static void __fastcall HookedAStarClosedClear(BYTE* strategy, void* /*edx*/)
{
    BYTE* n = *(BYTE**)(strategy + 0xBC);
    if (!n) return;
    *(BYTE**)(strategy + 0xBC) = NULL;
    do {
        BYTE* next = *(BYTE**)(n + 0x1C);
        *(DWORD*)(n + 0x04) = 0;
        *(DWORD*)(n + 0x08) = 0;
        *(WORD*)(n + 0x10)  = 0;
        *(WORD*)(n + 0x14) &= 0x00FEu;
        *(DWORD*)(n + 0x18) = 0;
        *(DWORD*)(n + 0x1C) = 0;
        n = next;
    } while (n);
}

static __forceinline bool PfQueueScanRangeSSE2(const DWORD* buf, DWORD lo, DWORD hi, DWORD target)
{
    __m128i needle = _mm_set1_epi32((int)target);
    DWORD i = lo;
    while (i + 4u <= hi) {
        __m128i v = _mm_loadu_si128((const __m128i*)(buf + i));
        if (_mm_movemask_epi8(_mm_cmpeq_epi32(v, needle)) != 0) return true;
        i += 4u;
    }
    while (i < hi) {
        if (buf[i] == target) return true;
        ++i;
    }
    return false;
}

// Forward declaration for Feature 25 (PfQueueExpand) O(1) contains hook
static bool PfExpTryContains(const BYTE* queue, DWORD target, BYTE* outFound);

static BYTE __fastcall HookedPfQueueContains(const BYTE* queue, void* /*edx*/, const DWORD* pVal)
{
    BYTE expFound = 0;
    if (PfExpTryContains(queue, *pVal, &expFound)) return expFound;
    DWORD head = *(const DWORD*)(queue + 0x800);
    DWORD tail = *(const DWORD*)(queue + 0x804);
    if (head == tail) return 0;
    DWORD target = *pVal;
    const DWORD* buf = (const DWORD*)queue;
    if (head < 512u && tail < 512u) {
        if (head < tail) {
            return PfQueueScanRangeSSE2(buf, head, tail, target) ? 1 : 0;
        }
        if (PfQueueScanRangeSSE2(buf, head, 512u, target)) return 1;
        return PfQueueScanRangeSSE2(buf, 0u, tail, target) ? 1 : 0;
    }
    DWORD idx = head & 0x1FFu;
    DWORD tailMasked = tail & 0x1FFu;
    for (DWORD steps = 0; steps < 512u; ++steps) {
        if (buf[idx] == target) return 1;
        idx = (idx == 0x1FFu) ? 0u : (idx + 1u);
        if (idx == tailMasked) break;
    }
    return 0;
}

static void InstallAStarOpt(BYTE* exe, bool skipQueueDedup)
{
    // 20A: OpenClear (11B prologue check, 5B JMP)
    if (g_addr->astarOpenClearRva) {
        BYTE* p = exe + g_addr->astarOpenClearRva;
        static const BYTE expOpen[11] = { 0x51, 0x53, 0x56, 0x8B, 0xF1, 0x8B, 0x86, 0xA8, 0x00, 0x00, 0x00 };
        if (!RangeReadable((DWORD)p, 16) || memcmp(p, expOpen, sizeof(expOpen)) != 0) {
            Log("Feature20A SKIP: OpenClear bytes mismatch at %p", p);
        } else if (InstallRawJmp(p, (void*)&HookedAStarOpenClear, 5)) {
            Log("Feature20A installed: AStarOpenClear O(K) @ %p", p);
        } else {
            Log("Feature20A install FAILED @ %p", p);
        }
    }

    // 20B: ClosedClear (8B prologue check, 8B JMP)
    if (g_addr->astarClosedClearRva) {
        BYTE* p = exe + g_addr->astarClosedClearRva;
        static const BYTE expClosed[8] = { 0x33, 0xD2, 0x39, 0x91, 0xBC, 0x00, 0x00, 0x00 };
        if (!RangeReadable((DWORD)p, 16) || memcmp(p, expClosed, sizeof(expClosed)) != 0) {
            Log("Feature20B SKIP: ClosedClear bytes mismatch at %p", p);
        } else if (InstallRawJmp(p, (void*)&HookedAStarClosedClear, 8)) {
            Log("Feature20B installed: AStarClosedClear coalesced @ %p", p);
        } else {
            Log("Feature20B install FAILED @ %p", p);
        }
    }

    // 20C: Path_Manager 512-ring queue dedup (12B prologue check, 6B JMP)
    if (skipQueueDedup) {
        Log("Feature20C SKIP: superseded by Feature25 PfQueueExpand");
    } else if (g_addr->pfQueueContainsRva) {
        BYTE* p = exe + g_addr->pfQueueContainsRva;
        static const BYTE expQ[12] = { 0x8B, 0x81, 0x00, 0x08, 0x00, 0x00, 0x8B, 0x91, 0x04, 0x08, 0x00, 0x00 };
        if (!RangeReadable((DWORD)p, 16) || memcmp(p, expQ, sizeof(expQ)) != 0) {
            Log("Feature20C SKIP: PfQueueContains bytes mismatch at %p", p);
        } else if (InstallRawJmp(p, (void*)&HookedPfQueueContains, 6)) {
            Log("Feature20C installed: PfQueueContains SSE2 @ %p", p);
        } else {
            Log("Feature20C install FAILED @ %p", p);
        }
    }
}

// ---------------------------------------------------------------------------
// Feature 21: PfStrategyPoolOpt (Phase 4C Tier 2A-1, 100% bit-exact, lockstep-safe)
//   Replaces Path_Manager worker job @ Retail RVA 0x2A2350 (0x006A2350, __cdecl,
//   12B check, 5B JMP) with an 8-slot lock-free CAS strategy + Open Heap vector
//   capacity pool (max obj size 0xE4 -> 0xE8 alignas(16), cached Open Heap cap
//   bounded to <= 4096 ptrs = 16 KiB). Properly invokes vt[0](flags=0) so
//   [S+0x68] refcount is released without freeing slot storage or cached Open Heap,
//   and keeps 0x69B5E0 / 0x69B6B0 (Feature 20A/20B) fully intact.
//   Falls back to native engineAlloc/vt[0](1) when all 8 slots are busy.
// ---------------------------------------------------------------------------
struct PfStrategySlot {
    volatile LONG busy;
    BYTE* openVecBegin;
    BYTE* openVecCap;
    alignas(16) BYTE storage[0xE8];
};

static const int kPfStratSlotCount = 8;
static const SIZE_T kPfStratMaxOpenCapBytes = 4096u * sizeof(void*);
static PfStrategySlot g_pfStratSlots[kPfStratSlotCount];

static PfStrategySlot* AcquirePfStratSlot()
{
    for (int i = 0; i < kPfStratSlotCount; ++i) {
        if (InterlockedCompareExchange(&g_pfStratSlots[i].busy, 1, 0) == 0) {
            return &g_pfStratSlots[i];
        }
    }
    return NULL;
}

static void RunPfStrategy(
    DWORD ctorVA,
    DWORD objSize,
    BYTE* pathfindMap,
    BYTE* request,
    void* hierBounds,
    BYTE* debugRec,
    DWORD dbgStrVA,
    DWORD dbgLen)
{
    typedef void* (__cdecl* EngineAllocFn)(SIZE_T);
    typedef void* (__thiscall* StratCtorFn)(void*, void*, void*, void*);
    typedef void  (__thiscall* StratMethodFn)(void*);
    typedef void* (__thiscall* StratDtorFn)(void*, DWORD);
    typedef void  (__thiscall* StrAssignCstrFn)(void*, const char*);
    typedef void  (__thiscall* StrAssignLenFn)(void*, const char*, DWORD);

    PfStrategySlot* slot = AcquirePfStratSlot();
    BYTE* S = NULL;
    if (slot) {
        S = slot->storage;
        memset(S, 0, sizeof(slot->storage));
        ((StratCtorFn)ctorVA)(S, pathfindMap, request, hierBounds);

        // Transfer cached Open Heap vector buffer ownership to S before search
        if (slot->openVecBegin) {
            *(BYTE**)(S + 0xA8) = slot->openVecBegin;
            *(BYTE**)(S + 0xAC) = slot->openVecBegin;
            *(BYTE**)(S + 0xB0) = slot->openVecCap;
            slot->openVecBegin = NULL;
            slot->openVecCap   = NULL;
            InterlockedIncrement(&g_pfStratHeapReuse);
        }
    } else {
        void* mem = ((EngineAllocFn)g_addr->engineAllocVA)(objSize);
        if (mem) {
            S = (BYTE*)((StratCtorFn)ctorVA)(mem, pathfindMap, request, hierBounds);
        }
        InterlockedIncrement(&g_pfStratPoolFallback);
    }

    const PfStrategyAddrs* st = g_addr->pfStrat;

    if (debugRec) {
        if (dbgLen == 0) {
            ((StrAssignCstrFn)st->strAssignCstrVA)(debugRec + 0x74, (const char*)dbgStrVA);
        } else {
            ((StrAssignLenFn)st->strAssignLenVA)(debugRec + 0x74, (const char*)dbgStrVA, dbgLen);
        }
    }

    if (S) {
        ((StratMethodFn)st->stratRun1VA)(S);
        ((StratMethodFn)st->stratRun2VA)(S);

        if (slot) {
            // Reclaim Open Heap backing buffer if within 16 KiB cap
            BYTE* vb = *(BYTE**)(S + 0xA8);
            BYTE* vc = *(BYTE**)(S + 0xB0);
            SIZE_T capBytes = (vb && vc >= vb) ? (SIZE_T)(vc - vb) : 0;
            if (vb && capBytes > 0 && capBytes <= kPfStratMaxOpenCapBytes) {
                slot->openVecBegin = vb;
                slot->openVecCap   = vc;
                *(BYTE**)(S + 0xA8) = NULL;
                *(BYTE**)(S + 0xAC) = NULL;
                *(BYTE**)(S + 0xB0) = NULL;
            }
            // flags=0: releases [S+0x68] refcount (and oversized Open Heap if left non-NULL),
            // without calling engineFree(S)
            void** vtbl = *(void***)S;
            ((StratDtorFn)vtbl[0])(S, 0);
            InterlockedExchange(&slot->busy, 0);
            InterlockedIncrement(&g_pfStratPoolHits);
        } else {
            void** vtbl = *(void***)S;
            ((StratDtorFn)vtbl[0])(S, 1);
        }
    } else if (slot) {
        InterlockedExchange(&slot->busy, 0);
    }
}

static void __cdecl HookedPfJobWorker(BYTE* request, void* hierBounds, BYTE* stage2DebugRec, BYTE* stage1DebugRec)
{
    const PfStrategyAddrs* st = g_addr->pfStrat;
    BYTE* pfMgr = *(BYTE**)g_addr->thePathfindMgrVA;
    BYTE* pfMap = *(BYTE**)(pfMgr + 0x28);

    // Stage 1: hierarchical corridor search when request+0xA4 == 0
    if (*(DWORD*)(request + 0xA4) == 0) {
        RunPfStrategy(st->ctorHierVA, 0xE0u, pfMap, request, hierBounds, stage1DebugRec, st->strHierVA, 0);
    }

    // Stage 2: exact strategy dispatch on request+0x08 (all 11 types + default)
    DWORD stype = *(DWORD*)(request + 0x08);
    DWORD ctorVA = st->ctorCase0VA;
    DWORD objSize = 0xE0u;
    DWORD dbgStrVA = st->strDefaultVA;
    DWORD dbgLen = 0x10u;

    switch (stype) {
        case 0:  ctorVA = st->ctorCase0VA;  objSize = 0xE0u; dbgStrVA = st->strCase0VA;  dbgLen = 0; break;
        case 1:  ctorVA = st->ctorCase1VA;  objSize = 0xE4u; dbgStrVA = st->strCase1VA;  dbgLen = 0; break;
        case 3:  ctorVA = st->ctorCase3VA;  objSize = 0xC8u; dbgStrVA = st->strCase3VA;  dbgLen = 0; break;
        case 4:  ctorVA = st->ctorCase4VA;  objSize = 0xC0u; dbgStrVA = st->strCase4VA;  dbgLen = 0; break;
        case 5:  ctorVA = st->ctorCase5VA;  objSize = 0xC8u; dbgStrVA = st->strCase5VA;  dbgLen = 0; break;
        case 7:  ctorVA = st->ctorCase7VA;  objSize = 0xC8u; dbgStrVA = st->strCase7VA;  dbgLen = 0; break;
        case 8:  ctorVA = st->ctorCase8VA;  objSize = 0xC0u; dbgStrVA = st->strCase8VA;  dbgLen = 0; break;
        case 10: ctorVA = st->ctorCase10VA; objSize = 0xC0u; dbgStrVA = st->strCase10VA; dbgLen = 0; break;
        default: break; // cases 2, 6, 9, >10
    }

    RunPfStrategy(ctorVA, objSize, pfMap, request, hierBounds, stage2DebugRec, dbgStrVA, dbgLen);
}

static void InstallPfStrategyPoolOpt(BYTE* exe)
{
    if (!g_addr->pfJobWorkerRva || !g_addr->pfStrat) return;
    if (g_peStamp != g_addr->timeDateStamp) {
        Log("Feature21 SKIP: requires exact %s TimeDateStamp 0x%08X (got 0x%08X)",
            g_addr->name, g_addr->timeDateStamp, g_peStamp);
        return;
    }
    BYTE* p = exe + g_addr->pfJobWorkerRva;
    static const BYTE expWorker[12] = {
        0x56, 0x8B, 0x74, 0x24, 0x08, 0x83, 0xBE, 0xA4, 0x00, 0x00, 0x00, 0x00
    };
    if (!RangeReadable((DWORD)p, 16) || memcmp(p, expWorker, sizeof(expWorker)) != 0) {
        Log("Feature21 SKIP: PfJobWorker bytes mismatch at %p", p);
        return;
    }
    if (InstallRawJmp(p, (void*)&HookedPfJobWorker, 5)) {
        Log("Feature21 installed: PfStrategyPoolOpt (8-slot CAS + OpenHeap reuse) @ %p", p);
    } else {
        Log("Feature21 install FAILED @ %p", p);
    }
}

// ---------------------------------------------------------------------------
// Feature 22: PathBackoff (Phase 4C Tier 2B-1, INI-gated Behavior-Changing)
//   Hooks 5B callsite at Retail RVA 0x29D8CE (0x0069D8CE: call 0x00698960) inside
//   0x0069D770 (9 call sites: general segment recalc / target update).
//   When Queue A occupancy >= PathBackoffQueueMin (default 96), applies a stateless
//   deterministic (ObjectID, m_frame) gate (1 pass per PathBackoffPeriod frames,
//   default 8), returning al=1 (ret 8) on skip so BOTH Queue A enqueue (0x00698960)
//   AND Queue B fallback (0x0069D8D9) are skipped for that call.
//   Note: Per-frame callers wait at most Period-1 frames; non-every-frame callers
//   may experience phase aliasing if called at multiples of Period.
//   Hard-bypassed (fail-closed) whenever TheGameLogic is NULL or in Multiplayer
//   modes (IsMultiplayerMode).
// ---------------------------------------------------------------------------
static DWORD g_pfBackoffOrigVA = 0x00698960u;

static BYTE __fastcall HookedPathBackoffCall(BYTE* ai, void* /*edx*/, DWORD arg1, DWORD arg2)
{
    typedef BYTE (__thiscall* OrigRecalcFn)(BYTE*, DWORD, DWORD);
    OrigRecalcFn origFn = (OrigRecalcFn)g_pfBackoffOrigVA;

    // Fast direct read (no VirtualQuery syscall on hot path); fail-closed if NULL
    DWORD gl = *(DWORD*)(g_addr->theGameLogicVA);
    if (!gl) {
        return origFn(ai, arg1, arg2);
    }
    DWORD mode  = *(DWORD*)(gl + 0x148);
    if (IsMultiplayerMode(mode)) {
        InterlockedIncrement(&g_pfBackoffMpBypass);
        if (InterlockedCompareExchange(&g_pfBackoffMpLogged, 1, 0) == 0) {
            Log("PathBackoff: multiplayer mode=%u detected -> hard-bypassed (pass-through)", mode);
        }
        return origFn(ai, arg1, arg2);
    }
    DWORD frame = *(DWORD*)(gl + 0x50);

    BYTE* pfMgr = *(BYTE**)g_addr->thePathfindMgrVA;
    BYTE* pm = pfMgr ? *(BYTE**)(pfMgr + 0x2C) : NULL;
    if (pm) {
        DWORD head = *(DWORD*)(pm + 0x824);
        DWORD tail = *(DWORD*)(pm + 0x828);
        DWORD occA = (tail - head) & 0x1FFu;
        LONG prevMax = g_pfBackoffMaxOccA;
        if ((LONG)occA > prevMax) {
            g_pfBackoffMaxOccA = (LONG)occA;
        }
        if (occA >= (DWORD)g_cfgPathBackoffQueueMin) {
            BYTE* obj = *(BYTE**)(ai + 0x3C);
            DWORD objectId = obj ? *(DWORD*)(obj + 0x0C) : 0;
            if (objectId != 0) {
                DWORD h = objectId ^ (objectId >> 16);
                h *= 0x7FEB352Du;
                h ^= h >> 15;
                DWORD mask = (DWORD)(g_cfgPathBackoffPeriod - 1);
                if (((frame + (h & mask)) & mask) != 0) {
                    InterlockedIncrement(&g_pfBackoffSkip);
                    return 1;
                }
            }
        }
    }

    InterlockedIncrement(&g_pfBackoffPass);
    return origFn(ai, arg1, arg2);
}

static __forceinline bool CheckRel32Target(const BYTE* callSite, const BYTE* expectedTarget)
{
    if (callSite[0] != 0xE8) return false;
    INT32 rel = 0;
    memcpy(&rel, callSite + 1, 4);
    return (const BYTE*)((uintptr_t)(callSite + 5) + (intptr_t)rel) == expectedTarget;
}

static __forceinline bool CheckRel32TargetOrExec(const BYTE* callSite, DWORD expectedVA)
{
    if (callSite[0] != 0xE8) return false;
    INT32 rel = 0;
    memcpy(&rel, callSite + 1, 4);
    uintptr_t target = (uintptr_t)(callSite + 5) + (intptr_t)rel;
    if (expectedVA != 0u) {
        return target == (uintptr_t)expectedVA;
    }
    MEMORY_BASIC_INFORMATION mbi;
    return VirtualQuery((LPCVOID)target, &mbi, sizeof(mbi)) == sizeof(mbi) &&
           mbi.State == MEM_COMMIT &&
           (mbi.Protect & PAGE_GUARD) == 0 &&
           (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

static void InstallPathBackoff(BYTE* exe)
{
    if (!g_addr->pfBackoffCallRva || !g_addr->pfBackoffTargetRva) return;
    if (g_peStamp != g_addr->timeDateStamp) {
        Log("Feature22 SKIP: requires exact %s TimeDateStamp 0x%08X (got 0x%08X)",
            g_addr->name, g_addr->timeDateStamp, g_peStamp);
        return;
    }
    BYTE* callSite = exe + g_addr->pfBackoffCallRva;
    BYTE* expectedTarget = exe + g_addr->pfBackoffTargetRva;
    // Verify 11B context (Retail 0x0069D8CC..0x0069D8D6 / Steam 0x006DC25C..0x006DC266):
    //   8B CE                mov ecx, esi
    //   E8 ?? ?? ?? ??       call RecalcPath_QueueA (Retail 0x00698960 / Steam 0x006D7340)
    //   84 C0                test al, al
    //   75 07                jne +7
    static const BYTE expHead[3] = { 0x8B, 0xCE, 0xE8 };
    static const BYTE expTail[4] = { 0x84, 0xC0, 0x75, 0x07 };
    if (!RangeReadable((DWORD)(callSite - 2), 16) ||
        memcmp(callSite - 2, expHead, sizeof(expHead)) != 0 ||
        !CheckRel32Target(callSite, expectedTarget) ||
        memcmp(callSite + 5, expTail, sizeof(expTail)) != 0) {
        Log("Feature22 SKIP: PathBackoff callsite bytes mismatch at %p", callSite);
        return;
    }
    g_pfBackoffOrigVA = (DWORD)(uintptr_t)expectedTarget;
    if (InstallRawCall(callSite, (void*)&HookedPathBackoffCall)) {
        Log("Feature22 installed: PathBackoff (period=%d qMin=%d, MP-bypassed) @ %p (orig=%p)",
            g_cfgPathBackoffPeriod, g_cfgPathBackoffQueueMin, callSite, (void*)g_pfBackoffOrigVA);
    } else {
        Log("Feature22 install FAILED @ %p", callSite);
    }
}

// ---------------------------------------------------------------------------
// Feature 9: DesyncLog (RVA 0x204498, 5B) + Per-Frame CRC Ring Buffer
//            (RVA 0x226782, 6B) -- rate-limited multiplayer CRC forensics
//   - 0x00626782: 89 44 24 08 EB 08 (mov [esp+8], eax; jmp 0x626790)
//   - 0x00604498: 68 28 D5 C0 00 (push L"GameLogic...")
//   On DesyncCheck entry: EAX = localCRC, [ESI] = remoteCRC
// ---------------------------------------------------------------------------
struct CrcRingEntry {
    DWORD frame;
    DWORD crc;
    DWORD mode;
};
static const int CRC_RING_SIZE = 4096;
static CrcRingEntry g_crcRing[CRC_RING_SIZE];
static volatile LONG g_crcRingIdx = 0;

static DWORD g_crcSampleRetAddr = 0;
static DWORD g_desyncRetAddr = 0;
static DWORD g_lastDesyncLogFrame = 0;
static DWORD g_lastDesyncDumpFrame = 0;

// ---------------------------------------------------------------------------
// Feature 25: PfQueueExpand (Path_Manager q1/q2 512 -> 4096 ring + O(1) dedup)
//   Replaces the engine's fixed 512-entry Path_Manager queues (q1 @ +0x24,
//   q2 @ +0x82C) with 4096-entry shadow ring buffers and an 8192-slot open-
//   addressed dedup table (Knuth Algorithm R backward-shift deletion, zero
//   tombstones). Eliminates silent path-request drops under heavy late-game
//   congestion while preserving full determinism, XferCRC, and Save/Load.
//   Note: requires all MP peers to run the same PfQueueExpand and PfQueueQ2PerFrame settings.
// ---------------------------------------------------------------------------
static const DWORD PF_EXP_CAP        = 4096u; // ring buffer size (max 4095 active items)
static const DWORD PF_EXP_MASK       = PF_EXP_CAP - 1u;
static const DWORD PF_EXP_DEDUP_SZ   = 8192u;
static const DWORD PF_EXP_DEDUP_MASK = PF_EXP_DEDUP_SZ - 1u;

struct PfExpQueue {
    DWORD items[PF_EXP_CAP];
    DWORD head;
    DWORD tail;
    DWORD dedupKey[PF_EXP_DEDUP_SZ];
    DWORD dedupGen[PF_EXP_DEDUP_SZ];
    DWORD gen;
    volatile LONG enqCount;
    volatile LONG dupCount;
    volatile LONG dropCount;
    volatile LONG maxOcc;
};

static PfExpQueue    g_pfExpQ1;
static PfExpQueue    g_pfExpQ2;
static void*         g_pfExpOwnerPm = NULL;
static DWORD         g_pfExpOwnerGen = 0;
static volatile LONG g_pfExpInstalled = 0;

typedef void (__thiscall *PFN_PathMgrDtor)(void* pm);
typedef BYTE (__thiscall *PFN_PfMgrEnq)(void* pm, DWORD objId);
typedef void (__thiscall *PFN_CircularQueueXfer)(void* queue, void* xfer);
typedef void (__thiscall *PFN_PfMgrProcQueues)(void* pm, DWORD arg);
static PFN_PathMgrDtor       g_origPathMgrDtor = NULL;
static PFN_PfMgrEnq          g_origPfMgrEnqQ1 = NULL;
static PFN_PfMgrEnq          g_origPfMgrEnqQ2 = NULL;
static PFN_CircularQueueXfer g_origCircularQueueXfer = NULL;
static PFN_PfMgrProcQueues   g_origPfMgrProcQueues = NULL;

static void PfExpQueueReset(PfExpQueue* q)
{
    q->head = 0;
    q->tail = 0;
    q->gen++;
    if (q->gen == 0) {
        memset(q->dedupGen, 0, sizeof(q->dedupGen));
        q->gen = 1;
    }
}

static __forceinline bool PfExpDedupContains(const PfExpQueue* q, DWORD id)
{
    DWORD slot = (id * 2654435761u) & PF_EXP_DEDUP_MASK;
    DWORD gen = q->gen;
    while (q->dedupGen[slot] == gen) {
        if (q->dedupKey[slot] == id) return true;
        slot = (slot + 1u) & PF_EXP_DEDUP_MASK;
    }
    return false;
}

static __forceinline void PfExpDedupInsert(PfExpQueue* q, DWORD id)
{
    DWORD slot = (id * 2654435761u) & PF_EXP_DEDUP_MASK;
    DWORD gen = q->gen;
    while (q->dedupGen[slot] == gen) {
        if (q->dedupKey[slot] == id) return;
        slot = (slot + 1u) & PF_EXP_DEDUP_MASK;
    }
    q->dedupGen[slot] = gen;
    q->dedupKey[slot] = id;
}

static __forceinline void PfExpDedupRemove(PfExpQueue* q, DWORD id)
{
    DWORD slot = (id * 2654435761u) & PF_EXP_DEDUP_MASK;
    DWORD gen = q->gen;
    while (q->dedupGen[slot] == gen) {
        if (q->dedupKey[slot] == id) {
            DWORD hole = slot;
            DWORD cur = (hole + 1u) & PF_EXP_DEDUP_MASK;
            while (q->dedupGen[cur] == gen) {
                DWORD home = (q->dedupKey[cur] * 2654435761u) & PF_EXP_DEDUP_MASK;
                if (((cur - home) & PF_EXP_DEDUP_MASK) >= ((cur - hole) & PF_EXP_DEDUP_MASK)) {
                    q->dedupKey[hole] = q->dedupKey[cur];
                    hole = cur;
                }
                cur = (cur + 1u) & PF_EXP_DEDUP_MASK;
            }
            q->dedupGen[hole] = 0;
            return;
        }
        slot = (slot + 1u) & PF_EXP_DEDUP_MASK;
    }
}

static void PfExpQueueRebuildDedup(PfExpQueue* q)
{
    q->gen++;
    if (q->gen == 0) {
        memset(q->dedupGen, 0, sizeof(q->dedupGen));
        q->gen = 1;
    }
    DWORD i = q->head;
    DWORD steps = 0;
    while (i != q->tail && steps < PF_EXP_CAP) {
        PfExpDedupInsert(q, q->items[i]);
        i = (i + 1u) & PF_EXP_MASK;
        steps++;
    }
}

static __forceinline void PfExpBind(void* pm)
{
    if (pm != g_pfExpOwnerPm) {
        PfExpQueueReset(&g_pfExpQ1);
        PfExpQueueReset(&g_pfExpQ2);
        g_pfExpOwnerPm = pm;
        g_pfExpOwnerGen++;
    }
}

static bool PfExpTryContains(const BYTE* queue, DWORD target, BYTE* outFound)
{
    if (!g_pfExpInstalled || !g_pfExpOwnerPm) return false;
    const BYTE* pm = (const BYTE*)g_pfExpOwnerPm;
    if (queue == pm + 0x24) {
        *outFound = PfExpDedupContains(&g_pfExpQ1, target) ? 1 : 0;
        return true;
    }
    if (queue == pm + 0x82C) {
        *outFound = PfExpDedupContains(&g_pfExpQ2, target) ? 1 : 0;
        return true;
    }
    return false;
}

static BYTE PfExpEnqueue(PfExpQueue* q, DWORD objId)
{
    if (PfExpDedupContains(q, objId)) {
        q->dupCount++;
        return 1;
    }
    DWORD nextTail = (q->tail + 1u) & PF_EXP_MASK;
    if (nextTail == q->head) {
        q->dropCount++;
        return 0;
    }
    q->items[q->tail] = objId;
    q->tail = nextTail;
    PfExpDedupInsert(q, objId);
    q->enqCount++;
    LONG occ = (LONG)((q->tail - q->head) & PF_EXP_MASK);
    if (occ > q->maxOcc) q->maxOcc = occ;
    return 1;
}

static __forceinline bool PfExpPop(PfExpQueue* q, DWORD* outId)
{
    if (q->head == q->tail) return false;
    DWORD id = q->items[q->head];
    q->head = (q->head + 1u) & PF_EXP_MASK;
    PfExpDedupRemove(q, id);
    *outId = id;
    return true;
}

static void __fastcall HookedPathMgrDtor(void* pm, void* /*edx*/)
{
    if (g_pfExpInstalled && pm && pm == g_pfExpOwnerPm) {
        PfExpQueueReset(&g_pfExpQ1);
        PfExpQueueReset(&g_pfExpQ2);
        g_pfExpOwnerPm = NULL;
        g_pfExpOwnerGen++;
    }
    g_origPathMgrDtor(pm);
}

static BYTE __fastcall HookedPfMgrEnqQ1(void* pm, void* /*edx*/, DWORD objId)
{
    if (!g_pfExpInstalled) return g_origPfMgrEnqQ1(pm, objId);
    PfExpBind(pm);
    return PfExpEnqueue(&g_pfExpQ1, objId);
}

static BYTE __fastcall HookedPfMgrEnqQ2(void* pm, void* /*edx*/, DWORD objId)
{
    if (!g_pfExpInstalled) return g_origPfMgrEnqQ2(pm, objId);
    PfExpBind(pm);
    return PfExpEnqueue(&g_pfExpQ2, objId);
}

static void __fastcall HookedCircularQueueXfer(void* queue, void* /*edx*/, void* xfer)
{
    if (!g_pfExpInstalled) {
        g_origCircularQueueXfer(queue, xfer);
        return;
    }

    // Check queue ownership against live Path_Manager BEFORE binding/resetting shadow state
    BYTE* pfMgr = *(BYTE* const*)(g_addr->thePathfindMgrVA);
    BYTE* livePm = pfMgr ? *(BYTE* const*)(pfMgr + 0x2C) : NULL;
    PfExpQueue* q = NULL;
    if (livePm) {
        if (queue == livePm + 0x24) q = &g_pfExpQ1;
        else if (queue == livePm + 0x82C) q = &g_pfExpQ2;
    }
    if (!q) {
        g_origCircularQueueXfer(queue, xfer);
        return;
    }
    PfExpBind(livePm);

    if (!xfer || *(const BYTE*)((const BYTE*)xfer + 8) != 0) return;

    typedef void  (__thiscall *XferVerFn)(void* x, BYTE* verAndMax);
    typedef void* (__thiscall *XferUintFn)(void* x, DWORD* val);
    typedef void  (__cdecl    *XferErrFn)(void* x, const char* msg);
    typedef void  (__cdecl    *XferObjIdFn)(void* x, DWORD* objId);

    void** vt = *(void***)xfer;
    BYTE ver[2] = { 1, 2 }; // minSupported=1 (legacy 512), maxSupported=2 (expanded 4096)
    ((XferVerFn)vt[0x18 / 4])(xfer, ver);

    if (ver[1] == 1) {
        // Legacy v1 Load (native 512-entry ring): migrate FIFO items into expanded ring
        DWORD lHead = 0, lTail = 0, lCap = 0x200u;
        void* xfer2 = ((XferUintFn)vt[0x6C / 4])(xfer, &lHead);
        void** vt2 = *(void***)xfer2;
        ((XferUintFn)vt2[0x6C / 4])(xfer2, &lTail);
        ((XferUintFn)vt[0x6C / 4])(xfer, &lCap);
        PfExpQueueReset(q);
        if (lCap != 0x200u || lHead >= 512u || lTail >= 512u) {
            ((XferErrFn)vt[0x8C / 4])(xfer, (const char*)(uintptr_t)g_addr->p5->pfXferErrStrVA);
            return;
        }
        XferObjIdFn xferObjId = (XferObjIdFn)(uintptr_t)g_addr->p5->pfXferObjIdVA;
        DWORD idx = lHead;
        while (idx != lTail) {
            DWORD id = 0;
            xferObjId(xfer, &id);
            PfExpEnqueue(q, id);
            idx = (idx + 1u) & 0x1FFu;
        }
        return;
    }
    if (ver[1] != 2) {
        PfExpQueueReset(q);
        return;
    }

    // v2 Save/CRC/Load (4096-entry shadow ring); bit0 of *(xfer+4) == 0 means Load
    const bool isLoad = ((*(const BYTE*)((const BYTE*)xfer + 4) & 1u) == 0u);
    void* xfer2 = ((XferUintFn)vt[0x6C / 4])(xfer, &q->head);
    void** vt2 = *(void***)xfer2;
    ((XferUintFn)vt2[0x6C / 4])(xfer2, &q->tail);

    DWORD cap = PF_EXP_CAP;
    ((XferUintFn)vt[0x6C / 4])(xfer, &cap);
    if (cap != PF_EXP_CAP || q->head >= PF_EXP_CAP || q->tail >= PF_EXP_CAP) {
        PfExpQueueReset(q);
        ((XferErrFn)vt[0x8C / 4])(xfer, (const char*)(uintptr_t)g_addr->p5->pfXferErrStrVA);
        return;
    }

    XferObjIdFn xferObjId = (XferObjIdFn)(uintptr_t)g_addr->p5->pfXferObjIdVA;
    DWORD i = q->head;
    while (i != q->tail) {
        xferObjId(xfer, &q->items[i]);
        i = (i + 1u) & PF_EXP_MASK;
    }
    if (isLoad) {
        PfExpQueueRebuildDedup(q);
    }
}

static BYTE* PfExpFindObjectById(DWORD objId)
{
    if (objId == 0) return NULL;
    BYTE* gameLogic = *(BYTE* const*)(g_addr->theGameLogicVA);
    if (!gameLogic) return NULL;

    const Phase5Addrs* p5 = g_addr->p5;
    typedef void (__thiscall *LockFn)(void* mtx, const char* tag);
    typedef void (__thiscall *UnlockFn)(void* mtx, int arg);
    LockFn   lockFn   = (LockFn)(uintptr_t)p5->pfObjMapLockVA;
    UnlockFn unlockFn = (UnlockFn)(uintptr_t)p5->pfObjMapUnlockVA;
    void*    mtx      = (void*)(uintptr_t)p5->pfObjMapMtxVA;

    lockFn(mtx, (const char*)(uintptr_t)p5->pfObjMapLockTagVA);
    BYTE* foundObj = NULL;
    DWORD bucketCount = *(const DWORD*)(gameLogic + 0xC4);
    void** buckets    = *(void***)(gameLogic + 0xC0);
    if (bucketCount != 0 && buckets) {
        DWORD idx = FastModU32(objId, bucketCount);
        BYTE* node = (BYTE*)buckets[idx];
        while (node) {
            if (*(const DWORD*)node == objId) {
                foundObj = *(BYTE**)(node + 4);
                break;
            }
            node = *(BYTE**)(node + 8);
        }
    }
    unlockFn(mtx, 1);
    return foundObj;
}

static volatile LONG  g_pfExpQ2DeqCount = 0;
static volatile LONG  g_pfExpQ2BudgetSkipCount = 0;
static volatile LONG  g_pfExpQ2LastBudget = 0;
static volatile LONG  g_pfExpQ2LastUsedBeforeQ2 = 0;

static volatile LONG  g_objMapWriterTotal[3] = { 0, 0, 0 };
static volatile LONG  g_objMapWriterNonSim[3] = { 0, 0, 0 };
static volatile DWORD g_objMapWriterLastNonSimTid[3] = { 0, 0, 0 };
static void*          g_origObjMapWriter[3] = { NULL, NULL, NULL };
static volatile LONG  g_step0WriterDiagInstalled = 0;

static void __stdcall RecordObjMapWriterTid(int idx)
{
    InterlockedIncrement(&g_objMapWriterTotal[idx]);
    DWORD simTid = g_mainThreadId;
    if (simTid != 0) {
        DWORD tid = GetCurrentThreadId();
        if (tid != simTid) {
            InterlockedIncrement(&g_objMapWriterNonSim[idx]);
            g_objMapWriterLastNonSimTid[idx] = tid;
        }
    }
}

static __declspec(naked) void HookedObjMapWriter0()
{
    __asm {
        pushfd
        push eax
        push ecx
        push edx
        push 0
        call RecordObjMapWriterTid
        pop edx
        pop ecx
        pop eax
        popfd
        jmp dword ptr [g_origObjMapWriter + 0]
    }
}

static __declspec(naked) void HookedObjMapWriter1()
{
    __asm {
        pushfd
        push eax
        push ecx
        push edx
        push 1
        call RecordObjMapWriterTid
        pop edx
        pop ecx
        pop eax
        popfd
        jmp dword ptr [g_origObjMapWriter + 4]
    }
}

static __declspec(naked) void HookedObjMapWriter2()
{
    __asm {
        pushfd
        push eax
        push ecx
        push edx
        push 2
        call RecordObjMapWriterTid
        pop edx
        pop ecx
        pop eax
        popfd
        jmp dword ptr [g_origObjMapWriter + 8]
    }
}

static void InstallStep0WriterTidDiag(BYTE* exe)
{
    if (g_addr != &kRetailAddrs || g_peStamp != kRetailAddrs.timeDateStamp) return;
    BYTE* p0 = exe + 0x000DEAF0; // 0x004DEAF0 hash_map::erase (8-permit writer)
    BYTE* p1 = exe + 0x000E60F0; // 0x004E60F0 hash_map::insert (8-permit writer)
    BYTE* p2 = exe + 0x000E2F60; // 0x004E2F60 batch erase (8-permit writer)
    static const BYTE exp0[7] = { 0x51, 0x56, 0x57, 0x8B, 0x7C, 0x24, 0x10 };
    static const BYTE exp1[7] = { 0x51, 0x53, 0x56, 0x8B, 0x74, 0x24, 0x10 };
    static const BYTE exp2[6] = { 0x83, 0xEC, 0x08, 0x53, 0x55, 0x56 };
    if (!RangeReadable((DWORD)p0, 16) || memcmp(p0, exp0, sizeof(exp0)) != 0 ||
        !RangeReadable((DWORD)p1, 16) || memcmp(p1, exp1, sizeof(exp1)) != 0 ||
        !RangeReadable((DWORD)p2, 16) || memcmp(p2, exp2, sizeof(exp2)) != 0) {
        Log("Step0WriterDiag SKIP: bytes mismatch");
        return;
    }
    bool ok =
        InstallInlineHook(p0, (void*)&HookedObjMapWriter0, 7, &g_origObjMapWriter[0]) &&
        InstallInlineHook(p1, (void*)&HookedObjMapWriter1, 7, &g_origObjMapWriter[1]) &&
        InstallInlineHook(p2, (void*)&HookedObjMapWriter2, 6, &g_origObjMapWriter[2]);
    if (ok) {
        InterlockedExchange(&g_step0WriterDiagInstalled, 1);
        Log("Step0WriterDiag installed @ erase=%p insert=%p batch=%p", p0, p1, p2);
    }
}

static void __fastcall HookedPfMgrProcessQueues(void* pmVoid, void* /*edx*/, DWORD unusedArg)
{
    if (!g_pfExpInstalled) {
        g_origPfMgrProcQueues(pmVoid, unusedArg);
        return;
    }

    BYTE* pm = (BYTE*)pmVoid;
    PfExpBind(pm);
    const DWORD startGen = g_pfExpOwnerGen;

    *(DWORD*)(pm + 0x18) = 0;
    *(DWORD*)(pm + 0x1C) = 0;
    *(DWORD*)(pm + 0x20) = 0;

    const Phase5Addrs* p5 = g_addr->p5;
    typedef void (__thiscall *PreUpdateFn)(void* pmPtr);
    typedef void (__thiscall *AIRecomputeFn)(void* ai);
    typedef void (__thiscall *PathRecomputeFn)(void* path);

    ((PreUpdateFn)(uintptr_t)p5->pfPreUpdateVA)(pm);
    if (g_pfExpOwnerPm != pm || g_pfExpOwnerGen != startGen) return;

    // Drain Q1 (high-priority / player & new path requests) up to per-frame budget
    while (g_pfExpQ1.head != g_pfExpQ1.tail) {
        BYTE* globalData = *(BYTE* const*)(uintptr_t)p5->theGlobalDataVA;
        if (!globalData || *(const DWORD*)(pm + 0x18) >= *(const DWORD*)(globalData + 4)) break;
        DWORD objId = 0;
        if (!PfExpPop(&g_pfExpQ1, &objId)) break;
        if (objId != 0) {
            BYTE* obj = PfExpFindObjectById(objId);
            if (obj) {
                void* ai = *(void**)(obj + 0x374);
                if (ai) {
                    ((AIRecomputeFn)(uintptr_t)p5->pfAiRecomputeVA)(ai);
                    if (g_pfExpOwnerPm != pm || g_pfExpOwnerGen != startGen) return;
                }
            }
        }
    }

    // Drain Q2 (obstacle avoidance / repath queue) with deterministic floor (q2Min=2) + cap
    {
        BYTE* gd0 = *(BYTE* const*)(uintptr_t)p5->theGlobalDataVA;
        g_pfExpQ2LastBudget = gd0 ? (LONG)*(const DWORD*)(gd0 + 4) : 0;
        g_pfExpQ2LastUsedBeforeQ2 = (LONG)*(const DWORD*)(pm + 0x18);
    }
    int q2Done = 0;
    int q2Cap  = g_cfgPfQueueQ2PerFrame;
    int q2Min  = (q2Cap >= 2) ? 2 : q2Cap;
    while (g_pfExpQ2.head != g_pfExpQ2.tail) {
        BYTE* globalData = *(BYTE* const*)(uintptr_t)p5->theGlobalDataVA;
        if (!globalData) break;
        if (q2Done >= q2Cap) break;
        if (q2Done >= q2Min && *(const DWORD*)(pm + 0x18) >= *(const DWORD*)(globalData + 4)) {
            InterlockedIncrement(&g_pfExpQ2BudgetSkipCount);
            break;
        }
        DWORD objId = 0;
        if (!PfExpPop(&g_pfExpQ2, &objId)) break;
        if (objId != 0) {
            BYTE* obj = PfExpFindObjectById(objId);
            if (obj) {
                BYTE* ai = *(BYTE**)(obj + 0x374);
                if (ai) {
                    void* path = *(void**)(ai + 0x150);
                    if (path) {
                        ((PathRecomputeFn)(uintptr_t)p5->pfPathRecomputeVA)(path);
                        if (g_pfExpOwnerPm != pm || g_pfExpOwnerGen != startGen) return;
                        q2Done++;
                        InterlockedIncrement(&g_pfExpQ2DeqCount);
                    }
                }
            }
        }
    }
}

static void LogPfQueueExpandStats()
{
    if (g_pfExpInstalled) {
        LONG occ1 = (LONG)((g_pfExpQ1.tail - g_pfExpQ1.head) & PF_EXP_MASK);
        LONG occ2 = (LONG)((g_pfExpQ2.tail - g_pfExpQ2.head) & PF_EXP_MASK);
        if (g_pfExpQ1.enqCount + g_pfExpQ2.enqCount > 0) {
            Log("PfQueueExpand: cap=%u q2Cap=%d q2Min=2 q1(enq=%ld dup=%ld drop=%ld max=%ld occ=%ld) q2(enq=%ld deq=%ld bskip=%ld bud=%ld/%ld dup=%ld drop=%ld max=%ld occ=%ld)",
                (unsigned)PF_EXP_CAP, g_cfgPfQueueQ2PerFrame,
                g_pfExpQ1.enqCount, g_pfExpQ1.dupCount, g_pfExpQ1.dropCount, g_pfExpQ1.maxOcc, occ1,
                g_pfExpQ2.enqCount, g_pfExpQ2DeqCount, g_pfExpQ2BudgetSkipCount,
                g_pfExpQ2LastUsedBeforeQ2, g_pfExpQ2LastBudget,
                g_pfExpQ2.dupCount, g_pfExpQ2.dropCount, g_pfExpQ2.maxOcc, occ2);
        }
    }
    if (g_step0WriterDiagInstalled) {
        Log("Step0ObjMapWriters: simTid=%lu erase=%ld(nonSim=%ld tid=%lu) insert=%ld(nonSim=%ld tid=%lu) batch=%ld(nonSim=%ld tid=%lu)",
            (unsigned long)g_mainThreadId,
            g_objMapWriterTotal[0], g_objMapWriterNonSim[0], (unsigned long)g_objMapWriterLastNonSimTid[0],
            g_objMapWriterTotal[1], g_objMapWriterNonSim[1], (unsigned long)g_objMapWriterLastNonSimTid[1],
            g_objMapWriterTotal[2], g_objMapWriterNonSim[2], (unsigned long)g_objMapWriterLastNonSimTid[2]);
    }
}

static void InstallPfQueueExpand(BYTE* exe)
{
    if (!g_addr->p5 || g_peStamp != g_addr->timeDateStamp) {
        Log("Feature25 SKIP: PfQueueExpand requires exact %s TimeDateStamp 0x%08X",
            g_addr->name, g_addr->timeDateStamp);
        return;
    }
    if (!g_addr->pfMgrDtorRva || !g_addr->pfMgrEnqQ1Rva || !g_addr->pfMgrEnqQ2Rva ||
        !g_addr->pfMgrQueueXferRva || !g_addr->pfMgrProcQueuesRva) {
        return;
    }

    BYTE* pDtor = exe + g_addr->pfMgrDtorRva;
    BYTE* pQ1   = exe + g_addr->pfMgrEnqQ1Rva;
    BYTE* pQ2   = exe + g_addr->pfMgrEnqQ2Rva;
    BYTE* pXfer = exe + g_addr->pfMgrQueueXferRva;
    BYTE* pProc = exe + g_addr->pfMgrProcQueuesRva;

    static const BYTE expDtor[7] = { 0x53, 0x8B, 0xD9, 0x56, 0x8D, 0x73, 0x14 };
    static const BYTE expQ1[8]   = { 0x56, 0x8D, 0x71, 0x24, 0x8D, 0x44, 0x24, 0x08 };
    static const BYTE expQ2[7]   = { 0x56, 0x8D, 0xB1, 0x2C, 0x08, 0x00, 0x00 };
    static const BYTE expXfer[7] = { 0x51, 0x55, 0x56, 0x8B, 0x74, 0x24, 0x10 };
    static const BYTE expProc[6] = { 0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF8 };

    if (!RangeReadable((DWORD)pDtor, 16) || memcmp(pDtor, expDtor, sizeof(expDtor)) != 0 ||
        !RangeReadable((DWORD)pQ1,   16) || memcmp(pQ1,   expQ1,   sizeof(expQ1))   != 0 ||
        !RangeReadable((DWORD)pQ2,   16) || memcmp(pQ2,   expQ2,   sizeof(expQ2))   != 0 ||
        !RangeReadable((DWORD)pXfer, 16) || memcmp(pXfer, expXfer, sizeof(expXfer)) != 0 ||
        !RangeReadable((DWORD)pProc, 16) || memcmp(pProc, expProc, sizeof(expProc)) != 0) {
        Log("Feature25 SKIP: PfQueueExpand bytes mismatch");
        return;
    }

    PfExpQueueReset(&g_pfExpQ1);
    PfExpQueueReset(&g_pfExpQ2);
    g_pfExpOwnerPm = NULL;

    // Install all 5 as inline hooks with saved trampolines; hooks pass through to orig
    // until InterlockedExchange(&g_pfExpInstalled, 1) publishes atomic all-or-nothing activation.
    bool ok =
        InstallInlineHook(pDtor, (void*)&HookedPathMgrDtor,        7, (void**)&g_origPathMgrDtor) &&
        InstallInlineHook(pXfer, (void*)&HookedCircularQueueXfer,  7, (void**)&g_origCircularQueueXfer) &&
        InstallInlineHook(pQ1,   (void*)&HookedPfMgrEnqQ1,         8, (void**)&g_origPfMgrEnqQ1) &&
        InstallInlineHook(pQ2,   (void*)&HookedPfMgrEnqQ2,         7, (void**)&g_origPfMgrEnqQ2) &&
        InstallInlineHook(pProc, (void*)&HookedPfMgrProcessQueues, 6, (void**)&g_origPfMgrProcQueues);

    if (ok) {
        InterlockedExchange(&g_pfExpInstalled, 1);
        Log("Feature25 installed: PfQueueExpand (cap=%u q2PerFrame=%d O(1) dedup; MP peers must match both) @ q1=%p q2=%p proc=%p",
            (unsigned)PF_EXP_CAP, g_cfgPfQueueQ2PerFrame, pQ1, pQ2, pProc);
    } else {
        Log("Feature25 install FAILED (all hooks remain in pass-through to native queues)");
    }
}

// ---------------------------------------------------------------------------
// Feature 27: GridScanOpt (Retail-1.12 RVA 0x5902A0, 100% bit-exact)
//   Replaces the broadphase circle-grid scanline linker (0x009902A0) and
//   inlines its bounds-clipping helper (0x0098FFD0). Eliminates repeated
//   imul 0x34, per-iteration ctx->cur writebacks, and per-iteration pool-end
//   branches while preserving exact partial-link and clipped-flag semantics.
// ---------------------------------------------------------------------------
struct GridScanCtx {
    BYTE* grid;     // +0x00: grid->+0x3C = W, +0x40 = H, +0x44 = cells (stride 0x34)
    BYTE* cur;      // +0x04: current free node pointer (stride 0x10)
    BYTE* end;      // +0x08: pool end pointer
    BYTE* clipped;  // +0x0C: byte flag set to 1 when clipped / out-of-bounds
};

static bool __fastcall FastGridScanLine(GridScanCtx* ctx, void* /*edx*/, int x0, int x1, int y)
{
    const BYTE* grid = ctx->grid;
    const int gridW = *(const int*)(grid + 0x3C);
    const int gridH = *(const int*)(grid + 0x40);
    if (x1 < 0 || x0 >= gridW || y < 0 || y >= gridH) {
        *ctx->clipped = 1;
        return true;
    }

    bool inBounds = true;
    if (x1 < x0) x1 = x0;

    int cx0 = x0;
    if (cx0 <= 0) {
        cx0 = 0;
        inBounds = false;
    }
    int cx1Excl;
    if (x1 < gridW) {
        cx1Excl = x1 + 1;
    } else {
        cx1Excl = gridW;
        inBounds = false;
    }
    if (!inBounds) {
        *ctx->clipped = 1;
    }

    const int count = cx1Excl - cx0;
    if (count <= 0) return true;

    BYTE* node = ctx->cur;
    BYTE* const end = ctx->end;
    const size_t avail = (node < end) ? (((size_t)(end - node) + 0x0Fu) >> 4) : 0u;
    const bool exhausted = ((size_t)count > avail);
    const int n = exhausted ? (int)avail : count;
    if (n == 0) return false;

    const ptrdiff_t cellIdx = (ptrdiff_t)y * (ptrdiff_t)gridW + (ptrdiff_t)cx0;
    BYTE* cell = *(BYTE* const*)(grid + 0x44) + ((cellIdx << 5) + (cellIdx << 4) + (cellIdx << 2));

    for (int i = 0; i < n; ++i) {
        if (i + 2 < n) _mm_prefetch((const char*)(cell + 0x68), _MM_HINT_T0);
        BYTE* head = *(BYTE**)cell;
        *(BYTE**)node = cell;
        BYTE* prevSlot = node + 0x0C;
        *(BYTE**)prevSlot = head;
        if (head) *(BYTE**)(head + 0x08) = prevSlot;
        *(BYTE**)(node + 0x08) = cell;
        *(BYTE**)cell = node;
        node += 0x10;
        cell += 0x34;
    }

    ctx->cur = node;
    return !exhausted;
}

static void InstallGridScanOpt(BYTE* exe)
{
    if (!g_addr->p5 || g_peStamp != g_addr->timeDateStamp || !g_addr->p5->gridScanLineRva) return;
    BYTE* pScan = exe + g_addr->p5->gridScanLineRva;
    static const BYTE expScan[16] = {
        0x51, 0x8B, 0x44, 0x24, 0x10, 0x53, 0x55, 0x56,
        0x57, 0x50, 0x8B, 0xD9, 0x8D, 0x4C, 0x24, 0x20
    };
    if (!RangeReadable((DWORD)(uintptr_t)pScan, 0x28) || memcmp(pScan, expScan, sizeof(expScan)) != 0) {
        Log("Feature27 SKIP: GridScanLine signature mismatch @ %p", pScan);
        return;
    }
    // Verify call helper at +0x22 (E8 09 FD FF FF, disp -0x2F7 on both Retail & Steam)
    if (pScan[0x22] != 0xE8 || *(const int*)(pScan + 0x23) != -0x2F7) {
        Log("Feature27 SKIP: GridScanLine helper call mismatch @ %p", pScan + 0x22);
        return;
    }
    if (InstallRawJmp(pScan, (void*)&FastGridScanLine, 5)) {
        Log("Feature27 installed: GridScanOpt (inlined clip + batched pool check) @ %p", pScan);
    }
}

// ---------------------------------------------------------------------------
// Feature 28: HeapSortOpt (Retail-1.12 / Steam-1.12, bit-exact)
//   Inlines MSVC std::_Push_heap into std::_Adjust_heap
//   and uses 64-bit DWORD64 copies for 8-byte {ptr, dist} elements.
// ---------------------------------------------------------------------------
struct HeapItem8 {
    DWORD ptr;
    float dist;
};

static __forceinline void FastPushHeap8Impl(HeapItem8* base, int top, int hole, DWORD valPtr, float valDist)
{
    int parent = (hole - 1) >> 1;
    while (hole > top && valDist > base[parent].dist) {
        *(DWORD64*)&base[hole] = *(const DWORD64*)&base[parent];
        hole = parent;
        parent = (hole - 1) >> 1;
    }
    base[hole].ptr  = valPtr;
    base[hole].dist = valDist;
}

static void __cdecl FastPushHeap8(HeapItem8* base, int top, int hole, DWORD valPtr, float valDist, DWORD /*pred*/)
{
    FastPushHeap8Impl(base, top, hole, valPtr, valDist);
}

static void __cdecl FastAdjustHeap8(HeapItem8* base, int top, int bottom, int hole, DWORD valPtr, float valDist, DWORD /*pred*/)
{
    int child = (hole << 1) + 2;
    while (child < bottom) {
        if (base[child - 1].dist > base[child].dist) {
            child -= 1;
        }
        *(DWORD64*)&base[hole] = *(const DWORD64*)&base[child];
        hole = child;
        child = (hole << 1) + 2;
    }
    if (child == bottom) {
        *(DWORD64*)&base[hole] = *(const DWORD64*)&base[child - 1];
        hole = child - 1;
    }
    FastPushHeap8Impl(base, top, hole, valPtr, valDist);
}

static void InstallHeapSortOpt(BYTE* exe)
{
    if (!g_addr->p5 || g_peStamp != g_addr->timeDateStamp ||
        !g_addr->p5->pushHeap8Rva || !g_addr->p5->adjustHeap8Rva) return;
    BYTE* pPush = exe + g_addr->p5->pushHeap8Rva;
    BYTE* pAdj  = exe + g_addr->p5->adjustHeap8Rva;
    static const BYTE expPush[16] = {
        0x8B, 0x4C, 0x24, 0x0C, 0x8B, 0x54, 0x24, 0x04,
        0x56, 0x8B, 0x74, 0x24, 0x0C, 0x8D, 0x41, 0xFF
    };
    static const BYTE expAdj[16] = {
        0x8B, 0x54, 0x24, 0x10, 0x8B, 0x4C, 0x24, 0x04,
        0x56, 0x8B, 0x74, 0x24, 0x10, 0x8D, 0x44, 0x12
    };
    if (!RangeReadable((DWORD)(uintptr_t)pPush, 0x52) || memcmp(pPush, expPush, sizeof(expPush)) != 0 ||
        !RangeReadable((DWORD)(uintptr_t)pAdj,  0x7D) || memcmp(pAdj,  expAdj,  sizeof(expAdj))  != 0) {
        Log("Feature28 SKIP: HeapSortOpt signature mismatch @ push=%p adj=%p", pPush, pAdj);
        return;
    }
    bool ok1 = InstallRawJmp(pPush, (void*)&FastPushHeap8, 8);
    bool ok2 = InstallRawJmp(pAdj,  (void*)&FastAdjustHeap8, 8);
    if (ok1 && ok2) {
        Log("Feature28 installed: HeapSortOpt (inlined push_heap + 64b copy) @ push=%p adj=%p", pPush, pAdj);
    } else {
        Log("Feature28 partial/FAILED: pushOk=%d adjOk=%d", (int)ok1, (int)ok2);
    }
}

// ---------------------------------------------------------------------------
// Feature 30: QuadtreeQueryOpt (Retail-1.12 VA 0x00996AD0, bit-exact)
//   Replaces recursive PartitionManager::quadtreeQuery (__thiscall, ret 0x2C,
//   11 stack args) with an iterative DFS stack (reverse push Q3..Q0 for exact
//   Q0->Q1->Q2->Q3 order), hoisted mode dispatch, exact 80-bit x87 inline
//   distance for distFn == 0x00994690, exact SSE Mode 2 AABB/dist, and
//   hint-only software prefetch of entry->next.
// ---------------------------------------------------------------------------
struct QuadQueryParams {
    const float* center;     // +0x00 (NULL => Mode 2 AABB)
    float        maxDistSq;  // +0x04
    float        radius;     // +0x08 (3rd float arg to distFn)
    const float* aabb;       // +0x0C (aabb[0], aabb[1], aabb[3], aabb[4])
    DWORD        modeIdx;    // +0x10 (unused in 0x00996AD0)
    DWORD        distFn;     // +0x14 (__cdecl float(const float*, void*, float), returns in ST(0))
    void*        filter;     // +0x18 (NULL or filter chain head)
};

struct QuadStackFrame {
    BYTE* node;
    DWORD stride;
    int   originX;
    int   originY;
    int   cellSize;
};

static __forceinline BYTE QuadMode0DistCheck(
    const float* pos, const float* center, float maxDistSq, float* outDist32)
{
    BYTE accept;
    __asm {
        mov    eax, pos
        mov    ecx, center
        mov    edx, outDist32
        fld    dword ptr [eax]
        fsub   dword ptr [ecx]
        fld    dword ptr [eax + 4]
        fsub   dword ptr [ecx + 4]
        fmul   st(0), st(0)
        fld    st(1)
        fmulp  st(2), st(0)
        faddp  st(1), st(0)
        fst    dword ptr [edx]
        fld    dword ptr [maxDistSq]
        fxch   st(1)
        fcomip st(0), st(1)
        fstp   st(0)
        setbe  al
        mov    accept, al
    }
    return accept;
}

static __forceinline BYTE QuadMode1DistCheck(
    DWORD distFn, const float* center, void* pdata, float radius, float maxDistSq, float* outDist32)
{
    BYTE accept;
    __asm {
        fld    dword ptr [radius]
        mov    eax, pdata
        mov    ecx, center
        mov    edx, distFn
        sub    esp, 4
        fstp   dword ptr [esp]
        push   eax
        push   ecx
        call   edx
        add    esp, 0Ch
        mov    edx, outDist32
        fst    dword ptr [edx]
        fld    dword ptr [maxDistSq]
        fxch   st(1)
        fcomip st(0), st(1)
        fstp   st(0)
        setbe  al
        mov    accept, al
    }
    return accept;
}

static bool g_f30InlineResultsAppend = false;
static bool g_f30DevirtPdataGetObj   = false;
static void* g_f30PdataGetObjFn      = NULL;
static void* g_f30ResultsAppendFn    = NULL;
static bool g_f30DevirtMode0         = false;

// ---------------------------------------------------------------------------
// Feature 30 v3: 100% Order-Preserving Flat Cell Shadow Array (Step 2J)
//   Tracks multi-entry cells (count >= 2) in tail-to-head contiguous arrays
//   so QuadtreeQueryImpl iterates head-to-tail (i = n-1..0) with zero serial
//   pointer-chasing while preserving 100% bit-exact order and determinism.
// ---------------------------------------------------------------------------
enum {
    QUAD_SHADOW_MAX_CELLS  = 4096,
    QUAD_SHADOW_HASH_SIZE  = 16384,
    QUAD_SHADOW_HASH_MASK  = 16383,
    QUAD_SHADOW_INLINE_CAP = 16
};
static const WORD  QUAD_SHADOW_EMPTY    = 0xFFFFu;
static const DWORD QUAD_SHADOW_FREE_END = 0xFFFFFFFFu;

struct QuadShadowItem {
    BYTE* entry;
    void* pdata;
};

struct QuadShadowCell {
    BYTE*           curNode;
    BYTE*           headEntry;
    DWORD           count;
    DWORD           cap;
    QuadShadowItem* items;
    QuadShadowItem* overflowBuf;
    DWORD           overflowCap;
    DWORD           nextFree;
    QuadShadowItem  inlineBuf[QUAD_SHADOW_INLINE_CAP];
};

static QuadShadowCell     g_f30Cells[QUAD_SHADOW_MAX_CELLS];
static WORD               g_f30Hash[QUAD_SHADOW_HASH_SIZE];
static DWORD              g_f30FreeHead       = QUAD_SHADOW_FREE_END;
static DWORD              g_f30LiveCells      = 0;
static volatile LONG      g_f30ShadowEnabled    = 0;
static volatile LONG      g_f30ShadowDisabled   = 0;
static volatile LONG      g_f30ShadowDirty      = 0;
static volatile LONG      g_f30NonOwnerInFlight = 0;
static volatile LONG      g_f30OwnerTid         = 0;
static volatile DWORD     g_f30ShadowGen        = 1;
static volatile DWORD     g_f30LastNonOwnerTick = 0;
static int                g_f30QueryDepth       = 0;
static DWORD              g_f30RearmCount       = 0;
static volatile LONG      g_f30NonOwnerLogged   = 0;

static unsigned __int64   g_f30ShadowHits      = 0;
static unsigned __int64   g_f30ShadowMisses    = 0;
static unsigned __int64   g_f30ShadowGenBreaks = 0;
static unsigned __int64   g_f30ShadowEvicts    = 0;
static unsigned __int64   g_f30ShadowFlushes   = 0;
static unsigned __int64   g_f30ShadowGrows     = 0;
static unsigned __int64   g_f30ShadowPoolFull  = 0;
static volatile LONG      g_f30NonOwnerCalls   = 0;

typedef void (__thiscall *PFN_QuadInsertRemove)(void* self, BYTE* entry);
typedef void (__thiscall *PFN_QuadClear)(void* self);
static PFN_QuadInsertRemove g_origQuadInsert = NULL;
static PFN_QuadInsertRemove g_origQuadRemove = NULL;
static PFN_QuadClear        g_origQuadClear  = NULL;

struct QuadQueryDepthGuard {
    bool active;
    __forceinline QuadQueryDepthGuard(bool a) : active(a) { if (active) ++g_f30QueryDepth; }
    __forceinline ~QuadQueryDepthGuard() { if (active) --g_f30QueryDepth; }
};

static __forceinline DWORD QuadShadowHashKey(BYTE* node)
{
    DWORD x = ((DWORD)(uintptr_t)node) >> 3;
    x *= 0x9E3779B1u;
    return (x >> 18) & QUAD_SHADOW_HASH_MASK;
}

static void QuadShadowResetAll()
{
    memset(g_f30Hash, 0xFF, sizeof(g_f30Hash));
    for (DWORD i = 0; i < QUAD_SHADOW_MAX_CELLS; ++i) {
        QuadShadowCell* c = &g_f30Cells[i];
        c->curNode   = NULL;
        c->headEntry = NULL;
        c->count     = 0;
        c->cap       = QUAD_SHADOW_INLINE_CAP;
        c->items     = c->inlineBuf;
        // Preserve c->overflowBuf / c->overflowCap for UAF-free reuse
        c->nextFree  = (i + 1u < QUAD_SHADOW_MAX_CELLS) ? (i + 1u) : QUAD_SHADOW_FREE_END;
    }
    g_f30FreeHead  = 0;
    g_f30LiveCells = 0;
}

static void QuadShadowInit()
{
    g_f30ShadowEnabled    = 0;
    g_f30ShadowDisabled   = 0;
    g_f30ShadowDirty      = 0;
    g_f30NonOwnerInFlight = 0;
    g_f30OwnerTid         = 0;
    g_f30ShadowGen        = 1;
    g_f30LastNonOwnerTick = 0;
    g_f30QueryDepth       = 0;
    g_f30RearmCount       = 0;
    g_f30NonOwnerLogged   = 0;
    for (DWORD i = 0; i < QUAD_SHADOW_MAX_CELLS; ++i) {
        g_f30Cells[i].overflowBuf = NULL;
        g_f30Cells[i].overflowCap = 0;
    }
    QuadShadowResetAll();
}

static void QuadShadowFlushAll()
{
    InterlockedIncrement((volatile LONG*)&g_f30ShadowGen);
    QuadShadowResetAll();
    ++g_f30ShadowFlushes;
}

static void QuadShadowTryRearmOnOwner()
{
    if (g_f30QueryDepth > 0 || g_f30ShadowDisabled || !g_f30ShadowDirty) return;
    if (InterlockedCompareExchange(&g_f30NonOwnerInFlight, 0, 0) != 0) return;
    LONG callsSnap = InterlockedCompareExchange(&g_f30NonOwnerCalls, 0, 0);
    DWORD now = GetTickCount();
    DWORD lastTick = g_f30LastNonOwnerTick;
    if ((DWORD)(now - lastTick) < 200u) return;
    if (g_f30RearmCount >= 16u) {
        LONG prevDis = InterlockedExchange(&g_f30ShadowDisabled, 1);
        InterlockedIncrement((volatile LONG*)&g_f30ShadowGen);
        if (prevDis == 0) {
            Log("Feature30 WARN: QuadtreeQueryOpt v3 shadow permanently disabled after %lu non-owner re-arms (nonOwner=%ld)",
                (unsigned long)g_f30RearmCount, (long)g_f30NonOwnerCalls);
        }
        return;
    }
    QuadShadowFlushAll();
    ++g_f30RearmCount;
    InterlockedExchange(&g_f30ShadowDirty, 0);
    if (InterlockedCompareExchange(&g_f30NonOwnerInFlight, 0, 0) != 0 ||
        InterlockedCompareExchange(&g_f30NonOwnerCalls, 0, 0) != callsSnap) {
        InterlockedExchange(&g_f30ShadowDirty, 1);
        InterlockedIncrement((volatile LONG*)&g_f30ShadowGen);
    } else {
        Log("Feature30 INFO: QuadtreeQueryOpt v3 shadow flushed & re-armed on owner thread (rearm=%lu nonOwner=%ld)",
            (unsigned long)g_f30RearmCount, (long)callsSnap);
    }
}

struct QuadMutatorGuard {
    bool isOwner;
    bool activeNonOwner;
    __forceinline QuadMutatorGuard() : isOwner(false), activeNonOwner(false) {
        if (!g_f30ShadowEnabled || g_f30ShadowDisabled) return;
        DWORD tid = __readfsdword(0x24);
        LONG owner = g_f30OwnerTid;
        if (owner != 0 && owner == (LONG)tid) {
            if (g_f30ShadowDirty) {
                QuadShadowTryRearmOnOwner();
                if (g_f30ShadowDirty || g_f30ShadowDisabled) return;
            }
            isOwner = true;
            return;
        }
        // Non-owner or pre-owner mutation (e.g. map loader thread before %StartGame):
        // publish in-flight + dirty + gen BEFORE g_origQuad* so owner queries cannot see stale state.
        activeNonOwner = true;
        InterlockedIncrement(&g_f30NonOwnerInFlight);
        InterlockedIncrement(&g_f30NonOwnerCalls);
        InterlockedExchange((volatile LONG*)&g_f30LastNonOwnerTick, (LONG)GetTickCount());
        InterlockedExchange(&g_f30ShadowDirty, 1);
        InterlockedIncrement((volatile LONG*)&g_f30ShadowGen);
        if (owner != 0 && InterlockedCompareExchange(&g_f30NonOwnerLogged, 1, 0) == 0) {
            Log("Feature30 INFO: QuadtreeQueryOpt v3 non-owner mutation (tid=%lu owner=%ld), pausing shadow until quiescence",
                (unsigned long)tid, (long)owner);
        }
    }
    __forceinline ~QuadMutatorGuard() {
        if (activeNonOwner) {
            // Publish post-mutation timestamp + calls + dirty + gen BEFORE clearing in-flight.
            InterlockedExchange((volatile LONG*)&g_f30LastNonOwnerTick, (LONG)GetTickCount());
            InterlockedIncrement(&g_f30NonOwnerCalls);
            InterlockedExchange(&g_f30ShadowDirty, 1);
            InterlockedIncrement((volatile LONG*)&g_f30ShadowGen);
            InterlockedDecrement(&g_f30NonOwnerInFlight);
        }
    }
};

static __forceinline QuadShadowCell* QuadShadowLookup(BYTE* curNode)
{
    DWORD slot = QuadShadowHashKey(curNode);
    for (DWORD step = 0; step < QUAD_SHADOW_HASH_SIZE; ++step) {
        WORD idx = g_f30Hash[slot];
        if (idx == QUAD_SHADOW_EMPTY) return NULL;
        if (g_f30Cells[idx].curNode == curNode) return &g_f30Cells[idx];
        slot = (slot + 1u) & QUAD_SHADOW_HASH_MASK;
    }
    return NULL;
}

static bool QuadShadowHashInsert(BYTE* curNode, WORD cellIdx)
{
    DWORD slot = QuadShadowHashKey(curNode);
    for (DWORD step = 0; step < QUAD_SHADOW_HASH_SIZE; ++step) {
        if (g_f30Hash[slot] == QUAD_SHADOW_EMPTY) {
            g_f30Hash[slot] = cellIdx;
            return true;
        }
        slot = (slot + 1u) & QUAD_SHADOW_HASH_MASK;
    }
    return false;
}

static void QuadShadowEvictCell(QuadShadowCell* sc)
{
    BYTE* key = sc->curNode;
    if (key != NULL) {
        DWORD slot = QuadShadowHashKey(key);
        for (DWORD step = 0; step < QUAD_SHADOW_HASH_SIZE; ++step) {
            WORD idx = g_f30Hash[slot];
            if (idx == QUAD_SHADOW_EMPTY) break;
            if (g_f30Cells[idx].curNode == key) {
                DWORD hole = slot;
                DWORD cur  = (hole + 1u) & QUAD_SHADOW_HASH_MASK;
                while (g_f30Hash[cur] != QUAD_SHADOW_EMPTY) {
                    DWORD home = QuadShadowHashKey(g_f30Cells[g_f30Hash[cur]].curNode);
                    if (((cur - home) & QUAD_SHADOW_HASH_MASK) >= ((cur - hole) & QUAD_SHADOW_HASH_MASK)) {
                        g_f30Hash[hole] = g_f30Hash[cur];
                        hole = cur;
                    }
                    cur = (cur + 1u) & QUAD_SHADOW_HASH_MASK;
                }
                g_f30Hash[hole] = QUAD_SHADOW_EMPTY;
                break;
            }
            slot = (slot + 1u) & QUAD_SHADOW_HASH_MASK;
        }
    }
    DWORD cellIdx = (DWORD)(sc - g_f30Cells);
    sc->curNode   = NULL;
    sc->headEntry = NULL;
    sc->count     = 0;
    sc->cap       = QUAD_SHADOW_INLINE_CAP;
    sc->items     = sc->inlineBuf;
    sc->nextFree  = g_f30FreeHead;
    g_f30FreeHead = cellIdx;
    if (g_f30LiveCells > 0) --g_f30LiveCells;
    ++g_f30ShadowEvicts;
}

static bool QuadShadowGrowCell(QuadShadowCell* sc)
{
    // Never realloc while an outer query on this thread may hold an items pointer
    if (g_f30QueryDepth > 0) return false;
    if (sc->items == sc->inlineBuf && sc->overflowBuf != NULL && sc->overflowCap > sc->cap) {
        memcpy(sc->overflowBuf, sc->inlineBuf, sc->count * sizeof(QuadShadowItem));
        sc->items = sc->overflowBuf;
        sc->cap   = sc->overflowCap;
        return true;
    }
    DWORD newCap = (sc->cap < 32u) ? 32u : (sc->cap * 2u);
    if (newCap <= sc->cap || newCap > 65536u) return false;
    HANDLE hHeap = GetProcessHeap();
    if (!hHeap) return false;
    if (sc->overflowBuf == NULL) {
        QuadShadowItem* tmp = (QuadShadowItem*)HeapAlloc(hHeap, 0, newCap * sizeof(QuadShadowItem));
        if (!tmp) return false;
        memcpy(tmp, sc->items, sc->count * sizeof(QuadShadowItem));
        sc->overflowBuf = tmp;
        sc->overflowCap = newCap;
        sc->items       = tmp;
        sc->cap         = newCap;
        ++g_f30ShadowGrows;
        return true;
    }
    QuadShadowItem* tmp = (QuadShadowItem*)HeapReAlloc(hHeap, 0, sc->overflowBuf, newCap * sizeof(QuadShadowItem));
    if (!tmp) return false;
    if (sc->items == sc->inlineBuf) {
        memcpy(tmp, sc->inlineBuf, sc->count * sizeof(QuadShadowItem));
    }
    sc->overflowBuf = tmp;
    sc->overflowCap = newCap;
    sc->items       = tmp;
    sc->cap         = newCap;
    ++g_f30ShadowGrows;
    return true;
}

// Pure bit-walk mirroring 0x00994C8B..0x00994CE2 WITHOUT decrementing subtree counts
static __forceinline BYTE* QuadComputeCellNode(BYTE* self, BYTE* entry)
{
    DWORD lp1    = *(DWORD*)(entry + 0x20);
    BYTE* node   = *(BYTE**)(self + 0x18 + (lp1 << 4));
    int   diffB  = (int)(*(BYTE**)(self + 0x1C) - *(BYTE**)(self + 0x18)); // vector 0
    DWORD stride = (DWORD)(diffB >> 3) >> 2;
    DWORD mask   = *(DWORD*)(self + 0x180) >> 1;
    while (stride != 0) {
        if (*(DWORD*)(entry + 0x24) & mask) break;
        DWORD q = ((*(DWORD*)(entry + 0x28) & mask) != 0 ? 1u : 0u)
                | ((*(DWORD*)(entry + 0x2C) & mask) != 0 ? 2u : 0u);
        node   = node + 8u + q * stride * 8u;
        stride >>= 2;
        mask   >>= 1;
    }
    return node;
}

static void __fastcall HookedQuadInsert(void* thisPtr, void* /*edx*/, BYTE* entry)
{
    QuadMutatorGuard guard;
    g_origQuadInsert(thisPtr, entry);
    if (!guard.isOwner || g_f30ShadowDisabled || g_f30ShadowDirty) return;

    BYTE* linkSlot = *(BYTE**)(entry + 0x10);
    BYTE* oldHead  = *(BYTE**)(entry + 0x14);
    if (linkSlot == NULL || oldHead == NULL) return; // single-entry cell

    BYTE* curNode = linkSlot - 4;
    InterlockedIncrement((volatile LONG*)&g_f30ShadowGen);

    QuadShadowCell* sc = QuadShadowLookup(curNode);
    if (sc != NULL) {
        if (sc->count < 1u || sc->count > sc->cap ||
            sc->headEntry != oldHead || sc->items[sc->count - 1u].entry != oldHead) {
            QuadShadowEvictCell(sc);
            return;
        }
        if (sc->count == sc->cap && !QuadShadowGrowCell(sc)) {
            QuadShadowEvictCell(sc);
            return;
        }
        sc->items[sc->count].entry = entry;
        sc->items[sc->count].pdata = *(void**)(entry + 4);
        sc->count++;
        sc->headEntry = entry;
        return;
    }

    if (*(BYTE**)(oldHead + 0x14) == NULL) {
        if (g_f30FreeHead == QUAD_SHADOW_FREE_END) {
            ++g_f30ShadowPoolFull;
            return;
        }
        DWORD cellIdx = g_f30FreeHead;
        QuadShadowCell* nc = &g_f30Cells[cellIdx];
        g_f30FreeHead = nc->nextFree;
        nc->nextFree  = QUAD_SHADOW_FREE_END;
        nc->curNode   = curNode;
        nc->headEntry = entry;
        nc->items     = nc->inlineBuf;
        nc->cap       = QUAD_SHADOW_INLINE_CAP;
        nc->count     = 2u;
        nc->items[0].entry = oldHead;
        nc->items[0].pdata = *(void**)(oldHead + 4);
        nc->items[1].entry = entry;
        nc->items[1].pdata = *(void**)(entry + 4);
        if (!QuadShadowHashInsert(curNode, (WORD)cellIdx)) {
            nc->curNode   = NULL;
            nc->headEntry = NULL;
            nc->count     = 0;
            nc->nextFree  = g_f30FreeHead;
            g_f30FreeHead = cellIdx;
            return;
        }
        ++g_f30LiveCells;
    } else if (g_f30FreeHead != QUAD_SHADOW_FREE_END) {
        // Lazy-populate pre-existing multi-entry cell (e.g. map props loaded before re-arm)
        BYTE* walk[QUAD_SHADOW_INLINE_CAP];
        DWORD n = 0;
        BYTE* cur = entry;
        while (cur != NULL && n < QUAD_SHADOW_INLINE_CAP) {
            walk[n++] = cur;
            cur = *(BYTE**)(cur + 0x14);
        }
        if (cur == NULL && n >= 2u) {
            DWORD cellIdx = g_f30FreeHead;
            QuadShadowCell* nc = &g_f30Cells[cellIdx];
            g_f30FreeHead = nc->nextFree;
            nc->nextFree  = QUAD_SHADOW_FREE_END;
            nc->curNode   = curNode;
            nc->headEntry = entry;
            nc->items     = nc->inlineBuf;
            nc->cap       = QUAD_SHADOW_INLINE_CAP;
            nc->count     = n;
            for (DWORD k = 0; k < n; ++k) {
                BYTE* e = walk[n - 1u - k];
                nc->items[k].entry = e;
                nc->items[k].pdata = *(void**)(e + 4);
            }
            if (!QuadShadowHashInsert(curNode, (WORD)cellIdx)) {
                nc->curNode   = NULL;
                nc->headEntry = NULL;
                nc->count     = 0;
                nc->nextFree  = g_f30FreeHead;
                g_f30FreeHead = cellIdx;
                return;
            }
            ++g_f30LiveCells;
        }
    }
}

static void __fastcall HookedQuadRemove(void* thisPtr, void* /*edx*/, BYTE* entry)
{
    QuadMutatorGuard guard;
    BYTE* curNode     = NULL;
    bool  badPreState = false;
    if (guard.isOwner && g_f30LiveCells > 0) {
        if (entry != NULL) {
            BYTE* linkSlot = *(BYTE**)(entry + 0x10);
            if (linkSlot != NULL && *(BYTE**)linkSlot == entry) {
                curNode = QuadComputeCellNode((BYTE*)thisPtr, entry);
            } else {
                badPreState = true;
            }
        } else {
            badPreState = true;
        }
    }

    g_origQuadRemove(thisPtr, entry);

    if (!guard.isOwner || g_f30ShadowDisabled || g_f30ShadowDirty) return;
    if (badPreState) {
        QuadShadowFlushAll();
        return;
    }
    if (curNode != NULL) {
        QuadShadowCell* sc = QuadShadowLookup(curNode);
        if (sc != NULL) {
            InterlockedIncrement((volatile LONG*)&g_f30ShadowGen);
            int found = -1;
            for (int i = (int)sc->count - 1; i >= 0; --i) {
                if (sc->items[i].entry == entry) {
                    found = i;
                    break;
                }
            }
            if (found < 0) {
                QuadShadowFlushAll();
                return;
            }
            if ((DWORD)found < sc->count - 1u) {
                memmove(&sc->items[found], &sc->items[found + 1],
                        (sc->count - 1u - (DWORD)found) * sizeof(QuadShadowItem));
            }
            sc->count--;
            sc->headEntry = *(BYTE**)(curNode + 4);
            if (sc->count <= 1u || sc->headEntry == NULL || sc->items[sc->count - 1u].entry != sc->headEntry) {
                QuadShadowEvictCell(sc);
            }
        }
    }
}

static void __fastcall HookedQuadClear(void* thisPtr, void* /*edx*/)
{
    QuadMutatorGuard guard;
    g_origQuadClear(thisPtr);
    if (!guard.isOwner || g_f30ShadowDisabled || g_f30ShadowDirty) return;
    g_f30RearmCount = 0;
    QuadShadowFlushAll();
}

static void LogQuadtreeQueryOptStats()
{
    if (!g_cfgQuadtreeQueryOpt || !g_f30ShadowEnabled) return;
    unsigned __int64 sh = g_f30ShadowHits;
    unsigned __int64 sm = g_f30ShadowMisses;
    LONG no = g_f30NonOwnerCalls;
    LONG ot = g_f30OwnerTid;
    if (sh + sm > 0 || no > 0 || ot != 0) {
        Log("QuadtreeQueryOpt: shadowHits=%llu shadowMisses=%llu genBreaks=%llu evicts=%llu flushes=%llu grows=%llu poolFull=%llu liveCells=%lu rearms=%lu dirty=%ld disabled=%ld nonOwner=%ld ownerTid=%ld mainTid=%lu",
            sh, sm, g_f30ShadowGenBreaks, g_f30ShadowEvicts, g_f30ShadowFlushes,
            g_f30ShadowGrows, g_f30ShadowPoolFull, (unsigned long)g_f30LiveCells,
            (unsigned long)g_f30RearmCount, (long)g_f30ShadowDirty,
            (long)g_f30ShadowDisabled, (long)no, (long)ot, (unsigned long)g_mainThreadId);
    }
}

static __forceinline void* QuadPdataGetObj(void* pdata, bool devirtGetObj)
{
    typedef void* (__thiscall *PdataGetObjFn)(void* pdata);
    void* fn = (*(void***)pdata)[2]; // vtable + 8
    if (devirtGetObj && fn == g_f30PdataGetObjFn) {
        return (void*)((BYTE*)pdata - 0x6C);
    }
    return ((PdataGetObjFn)fn)(pdata);
}

static __forceinline void QuadResultsAppend(void* results, void* obj, float dist32, bool inlineAppend)
{
    typedef void (__thiscall *ResultsAppendFn)(void* results, void* obj, float dist);
    if (inlineAppend) {
        DWORD* vec = *(DWORD**)results;
        DWORD  end = vec[1];
        DWORD  cap = vec[2];
        if (end < cap && end != 0) {
            vec[1] = end + 8u;
            *(void**)(uintptr_t)end = obj;
            DWORD distBits;
            memcpy(&distBits, &dist32, sizeof(DWORD));
            *(DWORD*)(uintptr_t)(end + 4u) = distBits;
            vec[4] = vec[0];
            return;
        }
    }
    ((ResultsAppendFn)g_f30ResultsAppendFn)(results, obj, dist32);
}

static void QuadtreeQueryImpl(
    void* results, BYTE* rootNode, DWORD rootStride,
    int minX, int minY, int maxX, int maxY,
    int rootOriginX, int rootOriginY, int rootCellSize,
    const QuadQueryParams* q)
{
    typedef BYTE (__thiscall *FilterChainPassFn)(void* filter, void* obj);

    const Phase5Addrs* const p5     = g_addr->p5;
    const FilterChainPassFn filterPassFn = (FilterChainPassFn)(uintptr_t)p5->quadFilterChainPassVA;
    const float* const center       = q->center;
    const float        maxDistSq    = q->maxDistSq;
    const float        radius       = q->radius;
    const float* const aabb         = q->aabb;
    const DWORD        distFn       = q->distFn;
    void* const        filter       = q->filter;
    const bool         inlineAppend = g_f30InlineResultsAppend;
    const bool         devirtGetObj = g_f30DevirtPdataGetObj;
    bool useShadow = false;
    if (g_f30ShadowEnabled && !g_f30ShadowDisabled) {
        DWORD tid = __readfsdword(0x24);
        LONG owner = g_f30OwnerTid;
        if (owner == 0) {
            // RA3 runs PresentWrap on the render thread (g_mainThreadId) and simulation/quadtree queries
            // on the dedicated simulation thread (same thread that latches g_aiGrpOwnerTid).
            // Latch owner on first QuadtreeQueryImpl call (matching Feature29 AIGroupOpt).
            LONG prev = InterlockedCompareExchange(&g_f30OwnerTid, (LONG)tid, 0);
            owner = (prev == 0) ? (LONG)tid : prev;
        }
        if (owner != 0 && owner == (LONG)tid) {
            if (g_f30ShadowDirty && g_f30QueryDepth == 0) {
                QuadShadowTryRearmOnOwner();
            }
            useShadow = (!g_f30ShadowDirty && !g_f30ShadowDisabled);
        }
    }
    QuadQueryDepthGuard depthGuard(useShadow);

    const int mode = (center == NULL) ? 2 : ((g_f30DevirtMode0 && distFn == p5->quadDefaultDistFnVA) ? 0 : 1);

    float aabbMinX = 0.0f, aabbMinY = 0.0f, aabbMaxX = 0.0f, aabbMaxY = 0.0f;
    float aabbCx = 0.0f, aabbCy = 0.0f;
    if (mode == 2 && aabb != NULL) {
        aabbMinX = aabb[0];
        aabbMinY = aabb[1];
        aabbMaxX = aabb[3];
        aabbMaxY = aabb[4];
        __m128 vHalf = _mm_set_ss(0.5f);
        aabbCx = _mm_cvtss_f32(_mm_mul_ss(_mm_add_ss(_mm_load_ss(&aabbMaxX), _mm_load_ss(&aabbMinX)), vHalf));
        aabbCy = _mm_cvtss_f32(_mm_mul_ss(_mm_add_ss(_mm_load_ss(&aabbMaxY), _mm_load_ss(&aabbMinY)), vHalf));
    }

    QuadStackFrame stack[64];
    int sp = 0;
    stack[sp].node     = rootNode;
    stack[sp].stride   = rootStride;
    stack[sp].originX  = rootOriginX;
    stack[sp].originY  = rootOriginY;
    stack[sp].cellSize = rootCellSize;
    sp++;

    while (sp > 0) {
        sp--;
        BYTE* const curNode     = stack[sp].node;
        const DWORD curStride   = stack[sp].stride;
        const int   curOriginX  = stack[sp].originX;
        const int   curOriginY  = stack[sp].originY;
        const int   curCellSize = stack[sp].cellSize;

        BYTE* entry = *(BYTE**)(curNode + 4);
        if (entry != NULL) {
            if (mode == 0) {
                if (*(BYTE**)(entry + 0x14) == NULL) {
                    void* pdata = *(void**)(entry + 4);
                    const float* pos = *(const float**)((const BYTE*)pdata + 4);
                    float dist32;
                    if (QuadMode0DistCheck(pos, center, maxDistSq, &dist32)) {
                        void* pdata2 = *(void**)(entry + 4);
                        void* obj = QuadPdataGetObj(pdata2, devirtGetObj);
                        if (obj != NULL) {
                            if (filter == NULL || filterPassFn(filter, obj)) {
                                QuadResultsAppend(results, obj, dist32, inlineAppend);
                            }
                        }
                    }
                } else {
                    if (useShadow && !g_f30ShadowDisabled && !g_f30ShadowDirty) {
                        QuadShadowCell* sc = QuadShadowLookup(curNode);
                        if (sc != NULL && sc->curNode == curNode && sc->headEntry == entry &&
                            sc->count >= 2u && sc->count <= sc->cap &&
                            sc->items[sc->count - 1u].entry == entry) {
                            ++g_f30ShadowHits;
                            const DWORD gen = g_f30ShadowGen;
                            const QuadShadowItem* const items = sc->items;
                            const int n = (int)sc->count;
                            for (int j = n - 1; j >= 0 && j >= n - 6; --j) {
                                BYTE* pd = (BYTE*)items[j].pdata;
                                if (pd != NULL) {
                                    _mm_prefetch((const char*)pd, _MM_HINT_T0);
                                    _mm_prefetch((const char*)(pd + 4), _MM_HINT_T0);
                                }
                            }
                            for (int j = n - 1; j >= 0 && j >= n - 3; --j) {
                                BYTE* pd = (BYTE*)items[j].pdata;
                                if (pd != NULL) {
                                    const float* posHint = *(const float**)(pd + 4);
                                    if (posHint != NULL) _mm_prefetch((const char*)posHint, _MM_HINT_T0);
                                }
                            }
                            BYTE* liveResume = NULL;
                            for (int i = n - 1; i >= 0; --i) {
                                if (i >= 6) {
                                    BYTE* pfPd = (BYTE*)items[i - 6].pdata;
                                    if (pfPd != NULL) {
                                        _mm_prefetch((const char*)pfPd, _MM_HINT_T0);
                                        _mm_prefetch((const char*)(pfPd + 4), _MM_HINT_T0);
                                    }
                                }
                                if (i >= 3) {
                                    BYTE* pfPosPd = (BYTE*)items[i - 3].pdata;
                                    if (pfPosPd != NULL) {
                                        const float* posHint = *(const float**)(pfPosPd + 4);
                                        if (posHint != NULL) _mm_prefetch((const char*)posHint, _MM_HINT_T0);
                                    }
                                }
                                BYTE* curEntry = items[i].entry;
                                void* pdata    = items[i].pdata;
                                const float* pos = *(const float**)((const BYTE*)pdata + 4);
                                float dist32;
                                if (QuadMode0DistCheck(pos, center, maxDistSq, &dist32)) {
                                    void* obj = QuadPdataGetObj(pdata, devirtGetObj);
                                    if (obj != NULL) {
                                        if (filter == NULL || filterPassFn(filter, obj)) {
                                            QuadResultsAppend(results, obj, dist32, inlineAppend);
                                        }
                                    }
                                }
                                if (g_f30ShadowGen != gen || g_f30ShadowDisabled || g_f30ShadowDirty) {
                                    liveResume = *(BYTE**)(curEntry + 0x14);
                                    ++g_f30ShadowGenBreaks;
                                    break;
                                }
                            }
                            entry = liveResume;
                        } else {
                            ++g_f30ShadowMisses;
                        }
                    }
                    while (entry != NULL) {
                        BYTE* batchEntry[16];
                        int n = 0;
                        BYTE* cur = entry;
                        while (cur != NULL && n < 16) {
                            batchEntry[n] = cur;
                            BYTE* pd = *(BYTE**)(cur + 4);
                            if (pd != NULL) {
                                _mm_prefetch((const char*)pd, _MM_HINT_T0);
                                _mm_prefetch((const char*)(pd + 4), _MM_HINT_T0);
                            }
                            cur = *(BYTE**)(cur + 0x14);
                            n++;
                        }
                        for (int i = 0; i < n; ++i) {
                            BYTE* pd = *(BYTE**)(batchEntry[i] + 4);
                            if (pd != NULL) {
                                const float* posHint = *(const float**)(pd + 4);
                                if (posHint != NULL) {
                                    _mm_prefetch((const char*)posHint, _MM_HINT_T0);
                                }
                            }
                        }
                        for (int i = 0; i < n && entry != NULL; ++i) {
                            void* pdata = *(void**)(entry + 4);
                            const float* pos = *(const float**)((const BYTE*)pdata + 4);
                            float dist32;
                            if (QuadMode0DistCheck(pos, center, maxDistSq, &dist32)) {
                                void* pdata2 = *(void**)(entry + 4);
                                void* obj = QuadPdataGetObj(pdata2, devirtGetObj);
                                if (obj != NULL) {
                                    if (filter == NULL || filterPassFn(filter, obj)) {
                                        QuadResultsAppend(results, obj, dist32, inlineAppend);
                                    }
                                }
                            }
                            entry = *(BYTE**)(entry + 0x14);
                        }
                    }
                }
            } else if (mode == 1) {
                if (*(BYTE**)(entry + 0x14) == NULL) {
                    void* pdata = *(void**)(entry + 4);
                    float dist32;
                    if (QuadMode1DistCheck(distFn, center, pdata, radius, maxDistSq, &dist32)) {
                        void* pdata2 = *(void**)(entry + 4);
                        void* obj = QuadPdataGetObj(pdata2, devirtGetObj);
                        if (obj != NULL) {
                            if (filter == NULL || filterPassFn(filter, obj)) {
                                QuadResultsAppend(results, obj, dist32, inlineAppend);
                            }
                        }
                    }
                } else {
                    if (useShadow && !g_f30ShadowDisabled && !g_f30ShadowDirty) {
                        QuadShadowCell* sc = QuadShadowLookup(curNode);
                        if (sc != NULL && sc->curNode == curNode && sc->headEntry == entry &&
                            sc->count >= 2u && sc->count <= sc->cap &&
                            sc->items[sc->count - 1u].entry == entry) {
                            ++g_f30ShadowHits;
                            const DWORD gen = g_f30ShadowGen;
                            const QuadShadowItem* const items = sc->items;
                            const int n = (int)sc->count;
                            for (int j = n - 1; j >= 0 && j >= n - 6; --j) {
                                BYTE* pd = (BYTE*)items[j].pdata;
                                if (pd != NULL) {
                                    _mm_prefetch((const char*)pd, _MM_HINT_T0);
                                    _mm_prefetch((const char*)(pd + 4), _MM_HINT_T0);
                                }
                            }
                            BYTE* liveResume = NULL;
                            for (int i = n - 1; i >= 0; --i) {
                                if (i >= 6) {
                                    BYTE* pfPd = (BYTE*)items[i - 6].pdata;
                                    if (pfPd != NULL) {
                                        _mm_prefetch((const char*)pfPd, _MM_HINT_T0);
                                        _mm_prefetch((const char*)(pfPd + 4), _MM_HINT_T0);
                                    }
                                }
                                BYTE* curEntry = items[i].entry;
                                void* pdata    = items[i].pdata;
                                float dist32;
                                if (QuadMode1DistCheck(distFn, center, pdata, radius, maxDistSq, &dist32)) {
                                    void* obj = QuadPdataGetObj(pdata, devirtGetObj);
                                    if (obj != NULL) {
                                        if (filter == NULL || filterPassFn(filter, obj)) {
                                            QuadResultsAppend(results, obj, dist32, inlineAppend);
                                        }
                                    }
                                }
                                if (g_f30ShadowGen != gen || g_f30ShadowDisabled || g_f30ShadowDirty) {
                                    liveResume = *(BYTE**)(curEntry + 0x14);
                                    ++g_f30ShadowGenBreaks;
                                    break;
                                }
                            }
                            entry = liveResume;
                        } else {
                            ++g_f30ShadowMisses;
                        }
                    }
                    while (entry != NULL) {
                        int n = 0;
                        BYTE* cur = entry;
                        while (cur != NULL && n < 16) {
                            BYTE* pd = *(BYTE**)(cur + 4);
                            if (pd != NULL) {
                                _mm_prefetch((const char*)pd, _MM_HINT_T0);
                                _mm_prefetch((const char*)(pd + 4), _MM_HINT_T0);
                            }
                            cur = *(BYTE**)(cur + 0x14);
                            n++;
                        }
                        for (int i = 0; i < n && entry != NULL; ++i) {
                            void* pdata = *(void**)(entry + 4);
                            float dist32;
                            if (QuadMode1DistCheck(distFn, center, pdata, radius, maxDistSq, &dist32)) {
                                void* pdata2 = *(void**)(entry + 4);
                                void* obj = QuadPdataGetObj(pdata2, devirtGetObj);
                                if (obj != NULL) {
                                    if (filter == NULL || filterPassFn(filter, obj)) {
                                        QuadResultsAppend(results, obj, dist32, inlineAppend);
                                    }
                                }
                            }
                            entry = *(BYTE**)(entry + 0x14);
                        }
                    }
                }
            } else {
                if (*(BYTE**)(entry + 0x14) == NULL) {
                    void* pdata = *(void**)(entry + 4);
                    const float* pos = *(const float**)((const BYTE*)pdata + 4);
                    __m128 vPx = _mm_load_ss(&pos[0]);
                    if (!_mm_comigt_ss(_mm_load_ss(&aabbMinX), vPx) &&
                        !_mm_comigt_ss(vPx, _mm_load_ss(&aabbMaxX))) {
                        __m128 vPy = _mm_load_ss(&pos[1]);
                        if (!_mm_comigt_ss(_mm_load_ss(&aabbMinY), vPy) &&
                            !_mm_comigt_ss(vPy, _mm_load_ss(&aabbMaxY))) {
                            __m128 vDx = _mm_sub_ss(vPx, _mm_load_ss(&aabbCx));
                            __m128 vDy = _mm_sub_ss(vPy, _mm_load_ss(&aabbCy));
                            float dist32 = _mm_cvtss_f32(_mm_add_ss(_mm_mul_ss(vDx, vDx), _mm_mul_ss(vDy, vDy)));
                            void* pdata2 = *(void**)(entry + 4);
                            void* obj = QuadPdataGetObj(pdata2, devirtGetObj);
                            if (obj != NULL) {
                                if (filter == NULL || filterPassFn(filter, obj)) {
                                    QuadResultsAppend(results, obj, dist32, inlineAppend);
                                }
                            }
                        }
                    }
                } else {
                    if (useShadow && !g_f30ShadowDisabled && !g_f30ShadowDirty) {
                        QuadShadowCell* sc = QuadShadowLookup(curNode);
                        if (sc != NULL && sc->curNode == curNode && sc->headEntry == entry &&
                            sc->count >= 2u && sc->count <= sc->cap &&
                            sc->items[sc->count - 1u].entry == entry) {
                            ++g_f30ShadowHits;
                            const DWORD gen = g_f30ShadowGen;
                            const QuadShadowItem* const items = sc->items;
                            const int n = (int)sc->count;
                            for (int j = n - 1; j >= 0 && j >= n - 6; --j) {
                                BYTE* pd = (BYTE*)items[j].pdata;
                                if (pd != NULL) {
                                    _mm_prefetch((const char*)pd, _MM_HINT_T0);
                                    _mm_prefetch((const char*)(pd + 4), _MM_HINT_T0);
                                }
                            }
                            for (int j = n - 1; j >= 0 && j >= n - 3; --j) {
                                BYTE* pd = (BYTE*)items[j].pdata;
                                if (pd != NULL) {
                                    const float* posHint = *(const float**)(pd + 4);
                                    if (posHint != NULL) _mm_prefetch((const char*)posHint, _MM_HINT_T0);
                                }
                            }
                            BYTE* liveResume = NULL;
                            for (int i = n - 1; i >= 0; --i) {
                                if (i >= 6) {
                                    BYTE* pfPd = (BYTE*)items[i - 6].pdata;
                                    if (pfPd != NULL) {
                                        _mm_prefetch((const char*)pfPd, _MM_HINT_T0);
                                        _mm_prefetch((const char*)(pfPd + 4), _MM_HINT_T0);
                                    }
                                }
                                if (i >= 3) {
                                    BYTE* pfPosPd = (BYTE*)items[i - 3].pdata;
                                    if (pfPosPd != NULL) {
                                        const float* posHint = *(const float**)(pfPosPd + 4);
                                        if (posHint != NULL) _mm_prefetch((const char*)posHint, _MM_HINT_T0);
                                    }
                                }
                                BYTE* curEntry = items[i].entry;
                                void* pdata    = items[i].pdata;
                                const float* pos = *(const float**)((const BYTE*)pdata + 4);
                                __m128 vPx = _mm_load_ss(&pos[0]);
                                if (!_mm_comigt_ss(_mm_load_ss(&aabbMinX), vPx) &&
                                    !_mm_comigt_ss(vPx, _mm_load_ss(&aabbMaxX))) {
                                    __m128 vPy = _mm_load_ss(&pos[1]);
                                    if (!_mm_comigt_ss(_mm_load_ss(&aabbMinY), vPy) &&
                                        !_mm_comigt_ss(vPy, _mm_load_ss(&aabbMaxY))) {
                                        __m128 vDx = _mm_sub_ss(vPx, _mm_load_ss(&aabbCx));
                                        __m128 vDy = _mm_sub_ss(vPy, _mm_load_ss(&aabbCy));
                                        float dist32 = _mm_cvtss_f32(_mm_add_ss(_mm_mul_ss(vDx, vDx), _mm_mul_ss(vDy, vDy)));
                                        void* obj = QuadPdataGetObj(pdata, devirtGetObj);
                                        if (obj != NULL) {
                                            if (filter == NULL || filterPassFn(filter, obj)) {
                                                QuadResultsAppend(results, obj, dist32, inlineAppend);
                                            }
                                        }
                                    }
                                }
                                if (g_f30ShadowGen != gen || g_f30ShadowDisabled || g_f30ShadowDirty) {
                                    liveResume = *(BYTE**)(curEntry + 0x14);
                                    ++g_f30ShadowGenBreaks;
                                    break;
                                }
                            }
                            entry = liveResume;
                        } else {
                            ++g_f30ShadowMisses;
                        }
                    }
                    while (entry != NULL) {
                        BYTE* batchEntry[16];
                        int n = 0;
                        BYTE* cur = entry;
                        while (cur != NULL && n < 16) {
                            batchEntry[n] = cur;
                            BYTE* pd = *(BYTE**)(cur + 4);
                            if (pd != NULL) {
                                _mm_prefetch((const char*)pd, _MM_HINT_T0);
                                _mm_prefetch((const char*)(pd + 4), _MM_HINT_T0);
                            }
                            cur = *(BYTE**)(cur + 0x14);
                            n++;
                        }
                        for (int i = 0; i < n; ++i) {
                            BYTE* pd = *(BYTE**)(batchEntry[i] + 4);
                            if (pd != NULL) {
                                const float* posHint = *(const float**)(pd + 4);
                                if (posHint != NULL) {
                                    _mm_prefetch((const char*)posHint, _MM_HINT_T0);
                                }
                            }
                        }
                        for (int i = 0; i < n && entry != NULL; ++i) {
                            void* pdata = *(void**)(entry + 4);
                            const float* pos = *(const float**)((const BYTE*)pdata + 4);
                            __m128 vPx = _mm_load_ss(&pos[0]);
                            if (!_mm_comigt_ss(_mm_load_ss(&aabbMinX), vPx) &&
                                !_mm_comigt_ss(vPx, _mm_load_ss(&aabbMaxX))) {
                                __m128 vPy = _mm_load_ss(&pos[1]);
                                if (!_mm_comigt_ss(_mm_load_ss(&aabbMinY), vPy) &&
                                    !_mm_comigt_ss(vPy, _mm_load_ss(&aabbMaxY))) {
                                    __m128 vDx = _mm_sub_ss(vPx, _mm_load_ss(&aabbCx));
                                    __m128 vDy = _mm_sub_ss(vPy, _mm_load_ss(&aabbCy));
                                    float dist32 = _mm_cvtss_f32(_mm_add_ss(_mm_mul_ss(vDx, vDx), _mm_mul_ss(vDy, vDy)));
                                    void* pdata2 = *(void**)(entry + 4);
                                    void* obj = QuadPdataGetObj(pdata2, devirtGetObj);
                                    if (obj != NULL) {
                                        if (filter == NULL || filterPassFn(filter, obj)) {
                                            QuadResultsAppend(results, obj, dist32, inlineAppend);
                                        }
                                    }
                                }
                            }
                            entry = *(BYTE**)(entry + 0x14);
                        }
                    }
                }
            }
        }

        if (*(DWORD*)curNode != 0) {
            const int   half        = curCellSize / 2;
            const int   midX        = curOriginX + half;
            const int   midY        = curOriginY + half;
            const DWORD childStride = curStride >> 2;
            BYTE* const base        = curNode + 8;

            if (sp <= 60) {
                // Reverse push Q3 -> Q2 -> Q1 -> Q0 so LIFO pop visits Q0 -> Q1 -> Q2 -> Q3
                if (maxY >= midY) {
                    if (maxX >= midX) {
                        stack[sp].node     = base + curStride * 24u;
                        stack[sp].stride   = childStride;
                        stack[sp].originX  = midX;
                        stack[sp].originY  = midY;
                        stack[sp].cellSize = half;
                        sp++;
                    }
                    if (minX < midX) {
                        stack[sp].node     = base + curStride * 16u;
                        stack[sp].stride   = childStride;
                        stack[sp].originX  = curOriginX;
                        stack[sp].originY  = midY;
                        stack[sp].cellSize = half;
                        sp++;
                    }
                }
                if (minY < midY) {
                    if (maxX >= midX) {
                        stack[sp].node     = base + curStride * 8u;
                        stack[sp].stride   = childStride;
                        stack[sp].originX  = midX;
                        stack[sp].originY  = curOriginY;
                        stack[sp].cellSize = half;
                        sp++;
                    }
                    if (minX < midX) {
                        stack[sp].node     = base;
                        stack[sp].stride   = childStride;
                        stack[sp].originX  = curOriginX;
                        stack[sp].originY  = curOriginY;
                        stack[sp].cellSize = half;
                        sp++;
                    }
                }
            } else {
                // Defensive recursive fallback (unreachable on legal level <= 11 trees)
                if (minY < midY) {
                    if (minX < midX) {
                        QuadtreeQueryImpl(results, base, childStride, minX, minY, maxX, maxY, curOriginX, curOriginY, half, q);
                    }
                    if (maxX >= midX) {
                        QuadtreeQueryImpl(results, base + curStride * 8u, childStride, minX, minY, maxX, maxY, midX, curOriginY, half, q);
                    }
                }
                if (maxY >= midY) {
                    if (minX < midX) {
                        QuadtreeQueryImpl(results, base + curStride * 16u, childStride, minX, minY, maxX, maxY, curOriginX, midY, half, q);
                    }
                    if (maxX >= midX) {
                        QuadtreeQueryImpl(results, base + curStride * 24u, childStride, minX, minY, maxX, maxY, midX, midY, half, q);
                    }
                }
            }
        }
    }
}

static void __fastcall QuadtreeQueryDetour(
    void* /*thisPtr*/, DWORD /*edxUnused*/,
    void* results, BYTE* node, DWORD stride,
    int minX, int minY, int maxX, int maxY,
    int originX, int originY, int cellSize,
    const QuadQueryParams* q)
{
    QuadtreeQueryImpl(results, node, stride, minX, minY, maxX, maxY, originX, originY, cellSize, q);
}

static void InstallQuadtreeQueryOpt(BYTE* exe)
{
    if (!g_addr->p5 || g_peStamp != g_addr->timeDateStamp || !g_addr->p5->quadtreeQueryRva) return;
    const Phase5Addrs* p5 = g_addr->p5;
    BYTE* pFn     = exe + p5->quadtreeQueryRva;
    BYTE* pAppend = exe + p5->quadResultsAppendRva; // 104 bytes
    BYTE* pGetObj = exe + p5->quadPdataGetObjRva;   // 4 bytes: lea eax,[ecx-0x6C]; ret
    BYTE* pDist2D = (p5->quadDefaultDistFnVA != 0) ? (BYTE*)(uintptr_t)p5->quadDefaultDistFnVA : NULL;
    // Retail-verified mutator hooks for v3 flat shadow array (Steam gracefully stays on v2 until RVAs verified)
    const bool isRetail = (g_addr == &kRetailAddrs && g_peStamp == kRetailAddrs.timeDateStamp);
    BYTE* pInsert = isRetail ? (exe + 0x594BB0) : NULL; // 0x00994BB0 (184 bytes: InsertIntoQuadtree)
    BYTE* pRemove = isRetail ? (exe + 0x594C70) : NULL; // 0x00994C70 (122 bytes: RemoveFromQuadtree)
    BYTE* pClear  = isRetail ? (exe + 0x594CF0) : NULL; // 0x00994CF0 (219 bytes: ClearQuadtree)
    static const BYTE expPrologue[20] = {
        0x51, 0x53, 0x8B, 0x5C, 0x24, 0x10, 0x55, 0x8B, 0x6C, 0x24,
        0x34, 0x56, 0x8B, 0x74, 0x24, 0x3C, 0x57, 0x8B, 0x7C, 0x24
    };
    static const BYTE expResultsAppend104[104] = {
        0x83, 0xEC, 0x08, 0x56, 0x33, 0xC0, 0x8B, 0xF1, 0x8B, 0x0E, 0x57, 0x8B,
        0xD0, 0x8B, 0xF8, 0x8B, 0x41, 0x04, 0x3B, 0x41, 0x08, 0x89, 0x54, 0x24,
        0x08, 0x89, 0x7C, 0x24, 0x0C, 0x73, 0x13, 0x85, 0xC0, 0x53, 0x8D, 0x58,
        0x08, 0x89, 0x59, 0x04, 0x5B, 0x74, 0x12, 0x89, 0x10, 0x89, 0x78, 0x04,
        0xEB, 0x0B, 0x8D, 0x54, 0x24, 0x08, 0x52, 0x50, 0xE8, 0x93, 0xE2, 0xB4,
        0xFF, 0x8B, 0x06, 0x8B, 0x48, 0x04, 0x8B, 0x54, 0x24, 0x14, 0xF3, 0x0F,
        0x10, 0x44, 0x24, 0x18, 0x89, 0x51, 0xF8, 0x8B, 0x06, 0x8B, 0x48, 0x04,
        0xF3, 0x0F, 0x11, 0x41, 0xFC, 0x8B, 0x36, 0x8B, 0x16, 0x5F, 0x89, 0x56,
        0x10, 0x5E, 0x83, 0xC4, 0x08, 0xC2, 0x08, 0x00
    };
    static const BYTE expPdataGetObj4[4] = { 0x8D, 0x41, 0x94, 0xC3 };
    static const BYTE expDist2D30[30] = {
        0x8B, 0x44, 0x24, 0x08, 0x8B, 0x40, 0x04, 0x8B, 0x4C, 0x24, 0x04, 0xD9,
        0x00, 0xD8, 0x21, 0xD9, 0x40, 0x04, 0xD8, 0x61, 0x04, 0xDC, 0xC8, 0xD9,
        0xC1, 0xDE, 0xCA, 0xDE, 0xC1, 0xC3
    };
    static const BYTE expInsert184[184] = {
        0x53, 0x55, 0x56, 0x57, 0x8B, 0x7C, 0x24, 0x14, 0x8D, 0x47, 0x24, 0x50,
        0x8B, 0xD9, 0x8D, 0x6F, 0x2C, 0x55, 0x8D, 0x4F, 0x28, 0x51, 0x57, 0x8B,
        0xCB, 0xE8, 0x52, 0xFE, 0xFF, 0xFF, 0x8B, 0x4F, 0x04, 0x8B, 0x01, 0x8B,
        0x50, 0x18, 0xFF, 0xD2, 0x83, 0xF8, 0xFF, 0x89, 0x44, 0x24, 0x14, 0x7C,
        0x05, 0x83, 0xF8, 0x15, 0x7C, 0x07, 0x83, 0xC8, 0xFF, 0x89, 0x44, 0x24,
        0x14, 0x8B, 0xB3, 0x80, 0x01, 0x00, 0x00, 0x8B, 0xC8, 0xC1, 0xE1, 0x04,
        0x8B, 0x54, 0x19, 0x28, 0x8B, 0x4B, 0x1C, 0x2B, 0x4B, 0x18, 0xD1, 0xEE,
        0xC1, 0xF9, 0x03, 0xC1, 0xE9, 0x02, 0x74, 0x39, 0x8D, 0x64, 0x24, 0x00,
        0x85, 0x77, 0x24, 0x75, 0x30, 0x83, 0x02, 0x01, 0x8B, 0x47, 0x28, 0x8B,
        0x5D, 0x00, 0x23, 0xC6, 0xF7, 0xD8, 0x1B, 0xC0, 0x23, 0xDE, 0xF7, 0xD8,
        0xF7, 0xDB, 0x1B, 0xDB, 0x83, 0xE3, 0x02, 0x03, 0xC3, 0x0F, 0xAF, 0xC1,
        0xC1, 0xE9, 0x02, 0xD1, 0xEE, 0x85, 0xC9, 0x8D, 0x54, 0xC2, 0x08, 0x8B,
        0x44, 0x24, 0x14, 0x75, 0xCB, 0x83, 0xC2, 0x04, 0x89, 0x57, 0x10, 0x8B,
        0x0A, 0x85, 0xC9, 0x8D, 0x77, 0x14, 0x89, 0x0E, 0x74, 0x03, 0x89, 0x71,
        0x10, 0x89, 0x3A, 0x83, 0xC0, 0x01, 0x89, 0x47, 0x20, 0x5F, 0x5E, 0x5D,
        0x5B, 0xC2, 0x04, 0x00
    };
    static const BYTE expRemove122[122] = {
        0x56, 0x8B, 0x74, 0x24, 0x08, 0x8B, 0x46, 0x14, 0x85, 0xC0, 0x57, 0x74,
        0x06, 0x8B, 0x56, 0x10, 0x89, 0x50, 0x10, 0x8B, 0x46, 0x10, 0x8B, 0x56,
        0x14, 0x89, 0x10, 0x8B, 0x46, 0x20, 0xC1, 0xE0, 0x04, 0xC7, 0x46, 0x10,
        0x00, 0x00, 0x00, 0x00, 0x8B, 0x7C, 0x08, 0x18, 0x8B, 0x41, 0x1C, 0x2B,
        0x41, 0x18, 0x8B, 0x91, 0x80, 0x01, 0x00, 0x00, 0xC1, 0xF8, 0x03, 0xD1,
        0xEA, 0xC1, 0xE8, 0x02, 0x74, 0x33, 0x53, 0x85, 0x56, 0x24, 0x75, 0x2C,
        0x83, 0x07, 0xFF, 0x8B, 0x4E, 0x2C, 0x8B, 0x5E, 0x28, 0x23, 0xCA, 0xF7,
        0xD9, 0x1B, 0xC9, 0x23, 0xDA, 0x83, 0xE1, 0x02, 0xF7, 0xDB, 0x1B, 0xDB,
        0xF7, 0xDB, 0x03, 0xCB, 0x0F, 0xAF, 0xC8, 0xC1, 0xE8, 0x02, 0xD1, 0xEA,
        0x85, 0xC0, 0x8D, 0x7C, 0xCF, 0x08, 0x75, 0xCF, 0x5B, 0x5F, 0x5E, 0xC2,
        0x04, 0x00
    };
    static const BYTE expClear219[219] = {
        0x83, 0xEC, 0x08, 0x55, 0x8B, 0xE9, 0x8B, 0x85, 0x78, 0x01, 0x00, 0x00,
        0x33, 0xC9, 0x3B, 0xC1, 0x74, 0x0F, 0x8B, 0x50, 0x10, 0x89, 0x0A, 0x89,
        0x48, 0x10, 0x8B, 0x40, 0x0C, 0x3B, 0xC1, 0x75, 0xF1, 0x8B, 0x4D, 0x1C,
        0x2B, 0x4D, 0x18, 0x8D, 0x45, 0x18, 0xF7, 0xC1, 0xF8, 0xFF, 0xFF, 0xFF,
        0x0F, 0x84, 0xA0, 0x00, 0x00, 0x00, 0x53, 0x56, 0x89, 0x44, 0x24, 0x0C,
        0xC7, 0x44, 0x24, 0x10, 0x15, 0x00, 0x00, 0x00, 0x57, 0x8B, 0x45, 0x1C,
        0x2B, 0x45, 0x18, 0x8B, 0x54, 0x24, 0x10, 0x8B, 0x12, 0xC1, 0xF8, 0x03,
        0xC1, 0xE8, 0x02, 0x83, 0x3A, 0x00, 0x74, 0x2A, 0xC7, 0x02, 0x00, 0x00,
        0x00, 0x00, 0x8B, 0xF0, 0x83, 0xC2, 0x08, 0xC1, 0xEE, 0x02, 0x8D, 0x1C,
        0xC5, 0x00, 0x00, 0x00, 0x00, 0xBF, 0x04, 0x00, 0x00, 0x00, 0x56, 0x52,
        0x8B, 0xCD, 0xE8, 0x81, 0xF5, 0xFF, 0xFF, 0x03, 0xD3, 0x83, 0xEF, 0x01,
        0x75, 0xF0, 0x83, 0x44, 0x24, 0x10, 0x10, 0x83, 0x6C, 0x24, 0x14, 0x01,
        0x75, 0xB3, 0x8B, 0x45, 0x1C, 0x2B, 0x45, 0x18, 0x8B, 0x95, 0x68, 0x01,
        0x00, 0x00, 0xC1, 0xF8, 0x03, 0xC1, 0xE8, 0x02, 0x83, 0x3A, 0x00, 0x74,
        0x2A, 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00, 0x8B, 0xF0, 0x83, 0xC2, 0x08,
        0xC1, 0xEE, 0x02, 0x8D, 0x1C, 0xC5, 0x00, 0x00, 0x00, 0x00, 0xBF, 0x04,
        0x00, 0x00, 0x00, 0x56, 0x52, 0x8B, 0xCD, 0xE8, 0x34, 0xF5, 0xFF, 0xFF,
        0x03, 0xD3, 0x83, 0xEF, 0x01, 0x75, 0xF0, 0x5F, 0x5E, 0x5B, 0x5D, 0x83,
        0xC4, 0x08, 0xC3
    };

    if (!RangeReadable((DWORD)(uintptr_t)pFn, 0x260) || memcmp(pFn, expPrologue, sizeof(expPrologue)) != 0) {
        Log("Feature30 SKIP: QuadtreeQueryOpt signature mismatch @ %p", pFn);
        return;
    }
    g_f30PdataGetObjFn       = (void*)pGetObj;
    g_f30ResultsAppendFn     = (void*)pAppend;
    QuadShadowInit();
    // Verify vector-growth call target at +56 (exact on Retail; executable page on Steam if unpinned)
    g_f30InlineResultsAppend = RangeReadable((DWORD)(uintptr_t)pAppend, sizeof(expResultsAppend104)) &&
                               memcmp(pAppend, expResultsAppend104, 56) == 0 &&
                               CheckRel32TargetOrExec(pAppend + 56, p5->quadAppendGrowVA) &&
                               memcmp(pAppend + 61, expResultsAppend104 + 61, sizeof(expResultsAppend104) - 61) == 0;
    g_f30DevirtPdataGetObj   = RangeReadable((DWORD)(uintptr_t)pGetObj, sizeof(expPdataGetObj4)) &&
                               memcmp(pGetObj, expPdataGetObj4, sizeof(expPdataGetObj4)) == 0;
    g_f30DevirtMode0         = (pDist2D != NULL) &&
                               RangeReadable((DWORD)(uintptr_t)pDist2D, sizeof(expDist2D30)) &&
                               memcmp(pDist2D, expDist2D30, sizeof(expDist2D30)) == 0;

    if (!InstallRawJmp(pFn, (void*)&QuadtreeQueryDetour, 6)) {
        g_f30InlineResultsAppend = false;
        g_f30DevirtPdataGetObj   = false;
        g_f30DevirtMode0         = false;
        Log("Feature30 FAILED: QuadtreeQueryOpt @ %p", pFn);
        return;
    }

    if (pInsert && pRemove && pClear) {
        bool sigOk = RangeReadable((DWORD)(uintptr_t)pInsert, sizeof(expInsert184)) &&
                     memcmp(pInsert, expInsert184, sizeof(expInsert184)) == 0 &&
                     RangeReadable((DWORD)(uintptr_t)pRemove, sizeof(expRemove122)) &&
                     memcmp(pRemove, expRemove122, sizeof(expRemove122)) == 0 &&
                     RangeReadable((DWORD)(uintptr_t)pClear, sizeof(expClear219)) &&
                     memcmp(pClear, expClear219, sizeof(expClear219)) == 0;
        if (sigOk) {
            bool okIns = InstallInlineHook(pInsert, (void*)&HookedQuadInsert, 8, (void**)&g_origQuadInsert);
            bool okRem = okIns && InstallInlineHook(pRemove, (void*)&HookedQuadRemove, 5, (void**)&g_origQuadRemove);
            bool okClr = okRem && InstallInlineHook(pClear, (void*)&HookedQuadClear, 6, (void**)&g_origQuadClear);
            if (okIns && okRem && okClr) {
                InterlockedExchange(&g_f30ShadowEnabled, 1);
                Log("Feature30 installed: QuadtreeQueryOpt v3 (shadowArray=%d mode0=%d devirt=%d inlineAppend=%d) @ %p/%p/%p/%p",
                    1, g_f30DevirtMode0 ? 1 : 0, g_f30DevirtPdataGetObj ? 1 : 0,
                    g_f30InlineResultsAppend ? 1 : 0, pFn, pInsert, pRemove, pClear);
                return;
            }
            Log("Feature30 WARN: QuadtreeQueryOpt v3 shadow hook failed (ins=%d rem=%d clr=%d), degrading to v2",
                okIns ? 1 : 0, okRem ? 1 : 0, okClr ? 1 : 0);
        } else {
            Log("Feature30 WARN: QuadtreeQueryOpt v3 mutator signature mismatch, degrading to v2");
        }
    }
    Log("Feature30 installed: QuadtreeQueryOpt v2 (batched-16 live-link + mode0=%d + devirt=%d + inlineAppend=%d) @ %p",
        g_f30DevirtMode0 ? 1 : 0, g_f30DevirtPdataGetObj ? 1 : 0, g_f30InlineResultsAppend ? 1 : 0, pFn);
}

// ---------------------------------------------------------------------------
// Feature 31: WeaponTargetScanOpt v2 (Retail-1.12 VA 0x006F7D90, bit-exact)
//   Guarded devirtualization of [vtable+0x10] (0x00723E10 -> [slot+0xC4],
//   0x008805C0 -> NULL, exact fallback for any other target), next-slot
//   prefetch, and side-effect-free early-outs from 0x00829810 -> 0x00829640
//   (including all-zero tracker IDs (id24|id88|d28)==0, A0!=0 && id24==0,
//   and dead owner[0x471]&1).
// ---------------------------------------------------------------------------
typedef void* (__fastcall *PFN_ThisRetPtr)(void* self, void* edx);

static PFN_ThisRetPtr g_f31TrackerGetTargetFn = NULL;
static void*          g_f31WeaponScanFn       = NULL;
static void*          g_f31GetC4Fn            = NULL;
static void*          g_f31RetNullFn          = NULL;

static __forceinline void* FastGetTrackerTarget(BYTE* tracker)
{
    DWORD id24 = *(DWORD*)(tracker + 0x24);
    DWORD id88 = *(DWORD*)(tracker + 0x88);
    DWORD d28  = *(DWORD*)(tracker + 0x28);
    if ((id24 | id88 | d28) == 0) return NULL;
    if (tracker[0xA0] != 0 && id24 == 0) return NULL;
    BYTE* owner = *(BYTE**)(tracker + 0x80);
    if (owner[0x471] & 1) return NULL;
    return g_f31TrackerGetTargetFn(tracker, NULL);
}

static bool VerifyTrackerEarlyOutSignatures(BYTE* exe)
{
    const Phase5Addrs* p5 = g_addr->p5;
    if (!p5 || !p5->trackerGetTargetRva || !p5->trackerInnerRva ||
        !p5->trackerFA70Rva || !p5->tracker66D0Rva) return false;

    BYTE* p810   = exe + p5->trackerGetTargetRva;
    BYTE* p881   = p810 + 0x71;
    BYTE* p640   = exe + p5->trackerInnerRva;
    BYTE* p664   = p640 + 0x24;
    BYTE* p681   = p640 + 0x41;
    BYTE* p6CD   = p640 + 0x8D;
    BYTE* p724   = p640 + 0xE4;
    BYTE* p73F   = p640 + 0xFF;
    BYTE* pFA70  = exe + p5->trackerFA70Rva;
    BYTE* pFAEC  = pFA70 + 0x7C;
    BYTE* p66D0  = exe + p5->tracker66D0Rva;
    BYTE* p685E  = p66D0 + 0x18E;
    BYTE* p699D  = p66D0 + 0x2CD;

    static const BYTE exp810[18] = {
        0x83, 0xEC, 0x0C, 0x53, 0x56, 0x8B, 0xF1, 0xE8, 0x24, 0xFE, 0xFF, 0xFF,
        0x8B, 0xD8, 0x85, 0xDB, 0x74, 0x5F
    };
    static const BYTE exp881[6] = {
        0x5E, 0x5B, 0x83, 0xC4, 0x0C, 0xC3
    };
    static const BYTE exp640[36] = {
        0x83, 0xEC, 0x0C, 0x56, 0x57, 0x8B, 0xF9, 0x8B, 0x87, 0x80, 0x00, 0x00,
        0x00, 0xF6, 0x80, 0x71, 0x04, 0x00, 0x00, 0x01, 0x0F, 0x85, 0xE5, 0x00,
        0x00, 0x00, 0x80, 0xBF, 0xA0, 0x00, 0x00, 0x00, 0x00, 0x53, 0x75, 0x69
    };
    static const BYTE exp664[29] = {
        0xE8, 0x07, 0x64, 0xFF, 0xFF, 0x85, 0xC0, 0x75, 0x14, 0x6A, 0x01, 0x8B,
        0xCF, 0xE8, 0x5A, 0xD0, 0xFF, 0xFF, 0x85, 0xC0, 0x74, 0x07, 0x8B, 0xF0,
        0xE9, 0xA5, 0x00, 0x00, 0x00
    };
    static const BYTE exp681[23] = {
        0x8B, 0x47, 0x24, 0x8B, 0x35, 0xE4, 0x8C, 0xCD, 0x00, 0x33, 0xDB, 0x85,
        0xC0, 0x89, 0x44, 0x24, 0x0C, 0x0F, 0x84, 0x8C, 0x00, 0x00, 0x00
    };
    static const BYTE exp6CD[19] = {
        0x8B, 0x47, 0x24, 0x8B, 0x35, 0xE4, 0x8C, 0xCD, 0x00, 0x33, 0xDB, 0x85,
        0xC0, 0x89, 0x44, 0x24, 0x0C, 0x74, 0x44
    };
    static const BYTE exp724[7] = {
        0x8B, 0xF3, 0x85, 0xF6, 0x5B, 0x74, 0x14
    };
    static const BYTE exp73F[8] = {
        0x5F, 0x33, 0xC0, 0x5E, 0x83, 0xC4, 0x0C, 0xC3
    };
    static const BYTE expFA70[16] = {
        0x83, 0xEC, 0x0C, 0x53, 0x8B, 0xD9, 0x8B, 0x83, 0x88, 0x00, 0x00, 0x00,
        0x85, 0xC0, 0x74, 0x6C
    };
    static const BYTE expFAEC[8] = {
        0x8B, 0x43, 0x70, 0x5B, 0x83, 0xC4, 0x0C, 0xC3
    };
    static const BYTE exp66D0[45] = {
        0x83, 0xEC, 0x08, 0x53, 0x55, 0x56, 0x33, 0xED, 0x80, 0x7C, 0x24, 0x18,
        0x00, 0x57, 0x8B, 0xD9, 0x0F, 0x84, 0xC4, 0x01, 0x00, 0x00, 0x39, 0x6B,
        0x28, 0x0F, 0x85, 0x6F, 0x01, 0x00, 0x00, 0x8B, 0x83, 0x88, 0x00, 0x00,
        0x00, 0x85, 0xC0, 0x0F, 0x84, 0x61, 0x01, 0x00, 0x00
    };
    static const BYTE exp685E[11] = {
        0x8B, 0x43, 0x28, 0x85, 0xC0, 0x0F, 0x84, 0x34, 0x01, 0x00, 0x00
    };
    static const BYTE exp699D[12] = {
        0x5F, 0x5E, 0x8B, 0xC5, 0x5D, 0x5B, 0x83, 0xC4, 0x08, 0xC2, 0x04, 0x00
    };

    const DWORD glVA = g_addr->theGameLogicVA;
    bool ok =
        RangeReadable((DWORD)(uintptr_t)p810,  sizeof(exp810))  && memcmp(p810,  exp810,  sizeof(exp810))  == 0 &&
        RangeReadable((DWORD)(uintptr_t)p881,  sizeof(exp881))  && memcmp(p881,  exp881,  sizeof(exp881))  == 0 &&
        RangeReadable((DWORD)(uintptr_t)p640,  sizeof(exp640))  && memcmp(p640,  exp640,  sizeof(exp640))  == 0 &&
        RangeReadable((DWORD)(uintptr_t)p664,  sizeof(exp664))  &&
            CheckRel32Target(p664, pFA70) &&
            memcmp(p664 + 5, exp664 + 5, 8) == 0 &&
            CheckRel32Target(p664 + 13, p66D0) &&
            memcmp(p664 + 18, exp664 + 18, sizeof(exp664) - 18) == 0 &&
        RangeReadable((DWORD)(uintptr_t)p681,  sizeof(exp681))  &&
            memcmp(p681, exp681, 5) == 0 && *(const DWORD*)(p681 + 5) == glVA &&
            memcmp(p681 + 9, exp681 + 9, sizeof(exp681) - 9) == 0 &&
        RangeReadable((DWORD)(uintptr_t)p6CD,  sizeof(exp6CD))  &&
            memcmp(p6CD, exp6CD, 5) == 0 && *(const DWORD*)(p6CD + 5) == glVA &&
            memcmp(p6CD + 9, exp6CD + 9, sizeof(exp6CD) - 9) == 0 &&
        RangeReadable((DWORD)(uintptr_t)p724,  sizeof(exp724))  && memcmp(p724,  exp724,  sizeof(exp724))  == 0 &&
        RangeReadable((DWORD)(uintptr_t)p73F,  sizeof(exp73F))  && memcmp(p73F,  exp73F,  sizeof(exp73F))  == 0 &&
        RangeReadable((DWORD)(uintptr_t)pFA70, sizeof(expFA70)) && memcmp(pFA70, expFA70, sizeof(expFA70)) == 0 &&
        RangeReadable((DWORD)(uintptr_t)pFAEC, sizeof(expFAEC)) && memcmp(pFAEC, expFAEC, sizeof(expFAEC)) == 0 &&
        RangeReadable((DWORD)(uintptr_t)p66D0, sizeof(exp66D0)) && memcmp(p66D0, exp66D0, sizeof(exp66D0)) == 0 &&
        RangeReadable((DWORD)(uintptr_t)p685E, sizeof(exp685E)) && memcmp(p685E, exp685E, sizeof(exp685E)) == 0 &&
        RangeReadable((DWORD)(uintptr_t)p699D, sizeof(exp699D)) && memcmp(p699D, exp699D, sizeof(exp699D)) == 0;
    if (ok) {
        g_f31TrackerGetTargetFn = (PFN_ThisRetPtr)p810;
    }
    return ok;
}

static __forceinline void* WeaponTargetScanBody(void* self)
{
    void** it  = *(void***)((BYTE*)self + 0x24);
    void** end = *(void***)((BYTE*)self + 0x28);
    void* const fnGetC4   = g_f31GetC4Fn;
    void* const fnRetNull = g_f31RetNullFn;
    while (it != end) {
        if (it + 1 < end) {
            _mm_prefetch((const char*)it[1], _MM_HINT_T0);
        }
        void* slot = *it;
        void* fn = (*(void***)slot)[4]; // vtable + 0x10
        void* weapon;
        if (fn == fnGetC4) {
            weapon = *(void**)((BYTE*)slot + 0xC4);
        } else if (fn == fnRetNull) {
            ++it;
            continue;
        } else {
            weapon = ((PFN_ThisRetPtr)fn)(slot, NULL);
        }
        if (weapon) {
            BYTE* tracker = *(BYTE**)((BYTE*)weapon + 0x90);
            if (tracker) {
                void* res = FastGetTrackerTarget(tracker);
                if (res) return res;
            }
        }
        ++it;
    }
    return NULL;
}

static void* __fastcall WeaponTargetScanDetour(void* self, void* /*edx*/)
{
    return WeaponTargetScanBody(self);
}

static bool g_f31Installed = false;

static const BYTE kExpWeaponTargetScan62[62] = {
    0x56, 0x8B, 0x71, 0x24, 0x57, 0x8B, 0x79, 0x28, 0x3B, 0xF7, 0x74, 0x2D,
    0x8D, 0x64, 0x24, 0x00, 0x8B, 0x0E, 0x8B, 0x01, 0x8B, 0x50, 0x10, 0xFF,
    0xD2, 0x85, 0xC0, 0x74, 0x15, 0x8B, 0x80, 0x90, 0x00, 0x00, 0x00, 0x85,
    0xC0, 0x74, 0x0B, 0x8B, 0xC8, 0xE8, 0x52, 0x1A, 0x13, 0x00, 0x85, 0xC0,
    0x75, 0x09, 0x83, 0xC6, 0x04, 0x3B, 0xF7, 0x75, 0xD7, 0x33, 0xC0, 0x5F,
    0x5E, 0xC3
};

static bool CheckWeaponTargetScan62(const BYTE* pFn, const BYTE* expectedTrackerFn)
{
    return RangeReadable((DWORD)(uintptr_t)pFn, sizeof(kExpWeaponTargetScan62)) &&
           memcmp(pFn, kExpWeaponTargetScan62, 41) == 0 &&
           CheckRel32Target(pFn + 41, expectedTrackerFn) &&
           memcmp(pFn + 46, kExpWeaponTargetScan62 + 46, sizeof(kExpWeaponTargetScan62) - 46) == 0;
}

static void InstallWeaponTargetScanOpt(BYTE* exe)
{
    if (!g_addr->p5 || g_peStamp != g_addr->timeDateStamp || !g_addr->p5->weaponTargetScanRva) return;
    const Phase5Addrs* p5 = g_addr->p5;
    BYTE* pFn      = exe + p5->weaponTargetScanRva;
    BYTE* pGetC4   = exe + p5->weaponSlotGetC4Rva;
    BYTE* pRetNull = exe + p5->weaponSlotRetNullRva;
    BYTE* pTrk810  = exe + p5->trackerGetTargetRva;

    static const BYTE expGetC4[7] = {
        0x8B, 0x81, 0xC4, 0x00, 0x00, 0x00, 0xC3
    };
    static const BYTE expRetNull[3] = {
        0x33, 0xC0, 0xC3
    };

    if (!CheckWeaponTargetScan62(pFn, pTrk810) ||
        !RangeReadable((DWORD)(uintptr_t)pGetC4, sizeof(expGetC4)) || memcmp(pGetC4, expGetC4, sizeof(expGetC4)) != 0 ||
        !RangeReadable((DWORD)(uintptr_t)pRetNull, sizeof(expRetNull)) || memcmp(pRetNull, expRetNull, sizeof(expRetNull)) != 0 ||
        !VerifyTrackerEarlyOutSignatures(exe)) {
        Log("Feature31 SKIP: WeaponTargetScanOpt signature mismatch @ %p", pFn);
        return;
    }
    g_f31WeaponScanFn = (void*)pFn;
    g_f31GetC4Fn      = (void*)pGetC4;
    g_f31RetNullFn    = (void*)pRetNull;
    if (InstallRawJmp(pFn, (void*)&WeaponTargetScanDetour, 5)) {
        g_f31Installed = true;
        Log("Feature31 installed: WeaponTargetScanOpt v2 (devirt + prefetch + all-zero early-out) @ %p", pFn);
    } else {
        Log("Feature31 FAILED: WeaponTargetScanOpt @ %p", pFn);
    }
}

// ---------------------------------------------------------------------------
// Feature 32: AllyAssistTargetOpt (Retail-1.12 VA 0x006FC780 & 0x00837BA4)
//   1) Hooks Object::getCurrentVictim (0x006FC780) with dead-check + fast
//      tracker early-out + empty weapon-slot early-out (honors F31 switch
//      by calling 0x006F7D90 on non-empty ws).
//   2) Replaces ally-assist candidate pre-filter loop body (0x00837BA4..0x837BDC)
//      with a single __fastcall helper that hoists ai_tt[0x9C] != 0 before
//      victim lookup (zero XferCRC/logic side effects) and skips redundant
//      0x6DDC10/0x6FC780/0x829810 calls.
//   3) Corona Mod (RA3LuaBridge.dll) compatibility: relaxes only the 4-byte
//      rel32 of `call 0x826310` at 0x837BE8 (exp837BDD[12..15]) while keeping
//      the 0xE8 opcode, surrounding bytes, and executable-page target check.
// ---------------------------------------------------------------------------
static __declspec(noinline) void* __fastcall HookedObjGetCurrentVictim(void* obj, void* /*edx*/)
{
    if (((BYTE*)obj)[0x471] & 1) return NULL;
    BYTE* ai = *(BYTE**)((BYTE*)obj + 0x374);
    if (ai) {
        BYTE* tt = *(BYTE**)(ai + 0x484);
        if (tt) {
            void* victim = FastGetTrackerTarget(tt);
            if (victim) return victim;
        }
    }
    BYTE* ws = *(BYTE**)((BYTE*)obj + 0x37C);
    if (ws && *(void**)(ws + 0x24) != *(void**)(ws + 0x28)) {
        return ((PFN_ThisRetPtr)g_f31WeaponScanFn)(ws, NULL);
    }
    return NULL;
}

static __declspec(noinline) void* __fastcall AllyAssistFindNextEligible(
    void** it, void** end, void* selfOwner, void*** outIt)
{
    const bool  inlineWeaponScan = g_f31Installed;
    void* const fnGetC4          = g_f31GetC4Fn;
    for (; it != end; ++it) {
        const size_t remain = (size_t)(end - it);
        // 6-stage software-pipelined lookahead prefetch (strictly bounds + NULL guarded;
        // prefetched values are never used for logic decisions or reused across iterations).
        if (remain > 8) {
            BYTE* m8 = (BYTE*)it[8];
            if (m8) {
                _mm_prefetch((const char*)(m8 + 0x374), _MM_HINT_T0);
                _mm_prefetch((const char*)(m8 + 0x471), _MM_HINT_T0);
            }
        }
        if (remain > 6) {
            BYTE* m6 = (BYTE*)it[6];
            if (m6 && m6 != (BYTE*)selfOwner && !(m6[0x471] & 1)) {
                BYTE* ai6 = *(BYTE**)(m6 + 0x374);
                BYTE* ws6 = *(BYTE**)(m6 + 0x37C);
                if (ai6) _mm_prefetch((const char*)(ai6 + 0x484), _MM_HINT_T0);
                if (ws6) _mm_prefetch((const char*)(ws6 + 0x24), _MM_HINT_T0);
            }
        }
        if (remain > 4) {
            BYTE* m4 = (BYTE*)it[4];
            if (m4 && m4 != (BYTE*)selfOwner && !(m4[0x471] & 1)) {
                BYTE* ai4 = *(BYTE**)(m4 + 0x374);
                if (ai4) {
                    BYTE* tt4 = *(BYTE**)(ai4 + 0x484);
                    if (tt4) {
                        _mm_prefetch((const char*)(tt4 + 0x24), _MM_HINT_T0);
                        _mm_prefetch((const char*)(tt4 + 0x80), _MM_HINT_T0);
                        _mm_prefetch((const char*)(tt4 + 0x88), _MM_HINT_T0);
                    }
                }
                BYTE* ws4 = *(BYTE**)(m4 + 0x37C);
                if (ws4) {
                    void** sb4 = *(void***)(ws4 + 0x24);
                    void** se4 = *(void***)(ws4 + 0x28);
                    if (sb4 && sb4 != se4) {
                        _mm_prefetch((const char*)sb4, _MM_HINT_T0);
                    }
                }
            }
        }
        if (remain > 3) {
            BYTE* m3 = (BYTE*)it[3];
            if (m3 && m3 != (BYTE*)selfOwner && !(m3[0x471] & 1)) {
                BYTE* ai3 = *(BYTE**)(m3 + 0x374);
                BYTE* tt3 = ai3 ? *(BYTE**)(ai3 + 0x484) : NULL;
                if (tt3 && tt3[0x9C] == 0) {
                    BYTE* ws3 = *(BYTE**)(m3 + 0x37C);
                    if (ws3) {
                        void** sb3 = *(void***)(ws3 + 0x24);
                        void** se3 = *(void***)(ws3 + 0x28);
                        if (sb3 && sb3 != se3) {
                            BYTE* slot0_3 = (BYTE*)sb3[0];
                            if (slot0_3) {
                                _mm_prefetch((const char*)slot0_3, _MM_HINT_T0);
                                _mm_prefetch((const char*)(slot0_3 + 0xC4), _MM_HINT_T0);
                            }
                        }
                    }
                }
            }
        }
        if (inlineWeaponScan && remain > 2) {
            BYTE* m2 = (BYTE*)it[2];
            if (m2 && m2 != (BYTE*)selfOwner && !(m2[0x471] & 1)) {
                BYTE* ai2 = *(BYTE**)(m2 + 0x374);
                BYTE* tt2 = ai2 ? *(BYTE**)(ai2 + 0x484) : NULL;
                if (tt2 && tt2[0x9C] == 0) {
                    BYTE* ws2 = *(BYTE**)(m2 + 0x37C);
                    if (ws2) {
                        void** sb2 = *(void***)(ws2 + 0x24);
                        void** se2 = *(void***)(ws2 + 0x28);
                        if (sb2 && sb2 != se2) {
                            BYTE* slot0_2 = (BYTE*)sb2[0];
                            if (slot0_2) {
                                void** vt2 = *(void***)slot0_2;
                                if (vt2 && vt2[4] == fnGetC4) {
                                    BYTE* weapon2 = *(BYTE**)(slot0_2 + 0xC4);
                                    if (weapon2) {
                                        _mm_prefetch((const char*)(weapon2 + 0x90), _MM_HINT_T0);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if (inlineWeaponScan && remain > 1) {
            BYTE* m1 = (BYTE*)it[1];
            if (m1 && m1 != (BYTE*)selfOwner && !(m1[0x471] & 1)) {
                BYTE* ai1 = *(BYTE**)(m1 + 0x374);
                BYTE* tt1 = ai1 ? *(BYTE**)(ai1 + 0x484) : NULL;
                if (tt1 && tt1[0x9C] == 0) {
                    BYTE* ws1 = *(BYTE**)(m1 + 0x37C);
                    if (ws1) {
                        void** sb1 = *(void***)(ws1 + 0x24);
                        void** se1 = *(void***)(ws1 + 0x28);
                        if (sb1 && sb1 != se1) {
                            BYTE* slot0_1 = (BYTE*)sb1[0];
                            if (slot0_1) {
                                void** vt1 = *(void***)slot0_1;
                                if (vt1 && vt1[4] == fnGetC4) {
                                    BYTE* weapon1 = *(BYTE**)(slot0_1 + 0xC4);
                                    if (weapon1) {
                                        BYTE* trk1 = *(BYTE**)(weapon1 + 0x90);
                                        if (trk1) {
                                            _mm_prefetch((const char*)(trk1 + 0x24), _MM_HINT_T0);
                                            _mm_prefetch((const char*)(trk1 + 0x80), _MM_HINT_T0);
                                            _mm_prefetch((const char*)(trk1 + 0x88), _MM_HINT_T0);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        BYTE* m = (BYTE*)*it;
        if (!m || m == (BYTE*)selfOwner) continue;
        if (m[0x471] & 1) continue;
        BYTE* ai = *(BYTE**)(m + 0x374);
        if (!ai) continue;
        BYTE* ai_tt = *(BYTE**)(ai + 0x484);
        if (!ai_tt) continue;
        if (ai_tt[0x9C] != 0) continue;

        void* victim = FastGetTrackerTarget(ai_tt);
        if (!victim) {
            BYTE* ws = *(BYTE**)(m + 0x37C);
            if (ws && *(void**)(ws + 0x24) != *(void**)(ws + 0x28)) {
                victim = inlineWeaponScan ? WeaponTargetScanBody(ws)
                                          : ((PFN_ThisRetPtr)g_f31WeaponScanFn)(ws, NULL);
            }
        }
        if (!victim) continue;
        if (((BYTE*)victim)[0x471] & 1) continue;
        *outIt = it;
        return victim;
    }
    *outIt = end;
    return NULL;
}

static void InstallAllyAssistTargetOpt(BYTE* exe)
{
    if (!g_addr->p5 || g_peStamp != g_addr->timeDateStamp || !g_addr->p5->objGetVictimRva) return;
    const Phase5Addrs* p5 = g_addr->p5;
    BYTE* pFn62         = exe + p5->weaponTargetScanRva;
    BYTE* pTrk810       = exe + p5->trackerGetTargetRva;
    BYTE* pObjGetVictim = exe + p5->objGetVictimRva;
    BYTE* pGetAiTt      = exe + p5->objGetAiTtRva;
    BYTE* pLoop         = exe + p5->allyAssistLoopRva;
    BYTE* pLoopAccept   = exe + p5->allyAssistAcceptRva;

    static const BYTE exp6FC780[64] = {
        0x56, 0x8B, 0xF1, 0xF6, 0x86, 0x71, 0x04, 0x00, 0x00, 0x01, 0x75, 0x30,
        0x8B, 0x86, 0x74, 0x03, 0x00, 0x00, 0x85, 0xC0, 0x74, 0x13, 0x8B, 0x88,
        0x84, 0x04, 0x00, 0x00, 0x85, 0xC9, 0x74, 0x09, 0xE8, 0x6B, 0xD0, 0x12,
        0x00, 0x85, 0xC0, 0x75, 0x15, 0x8B, 0x8E, 0x7C, 0x03, 0x00, 0x00, 0x85,
        0xC9, 0x74, 0x09, 0xE8, 0xD8, 0xB5, 0xFF, 0xFF, 0x85, 0xC0, 0x75, 0x02,
        0x33, 0xC0, 0x5E, 0xC3
    };
    static const BYTE exp6DDC10[20] = {
        0x8B, 0x81, 0x74, 0x03, 0x00, 0x00, 0x85, 0xC0, 0x74, 0x07, 0x8B, 0x80,
        0x84, 0x04, 0x00, 0x00, 0xC3, 0x33, 0xC0, 0xC3
    };
    static const BYTE exp837BA4[57] = {
        0x8B, 0x0F, 0x3B, 0x8E, 0x80, 0x00, 0x00, 0x00, 0x74, 0x45, 0xE8, 0x5D,
        0x60, 0xEA, 0xFF, 0x85, 0xC0, 0x74, 0x3C, 0x8B, 0x0F, 0xE8, 0xC2, 0x4B,
        0xEC, 0xFF, 0x8B, 0xE8, 0x85, 0xED, 0x74, 0x2D, 0xF6, 0x85, 0x71, 0x04,
        0x00, 0x00, 0x01, 0x75, 0x24, 0x8B, 0x0F, 0xE8, 0x3C, 0x60, 0xEA, 0xFF,
        0x80, 0xB8, 0x9C, 0x00, 0x00, 0x00, 0x00, 0x75, 0x14
    };
    static const BYTE exp837BDD[31] = {
        0x6A, 0x01, 0x6A, 0x01, 0x6A, 0x01, 0x6A, 0x00, 0x55, 0x8B, 0xCE, 0xE8,
        0x23, 0xE7, 0xFE, 0xFF, 0x84, 0xC0, 0x75, 0x0B, 0x33, 0xED, 0x83, 0xC7,
        0x04, 0x3B, 0xFB, 0x75, 0xAA, 0xEB, 0x17
    };

    bool okTracker    = VerifyTrackerEarlyOutSignatures(exe);
    bool okFn62       = g_f31Installed || CheckWeaponTargetScan62(pFn62, pTrk810);
    bool ok6FC780     = RangeReadable((DWORD)(uintptr_t)pObjGetVictim, sizeof(exp6FC780)) &&
                        memcmp(pObjGetVictim, exp6FC780, 32) == 0 &&
                        CheckRel32Target(pObjGetVictim + 32, pTrk810) &&
                        memcmp(pObjGetVictim + 37, exp6FC780 + 37, 14) == 0 &&
                        CheckRel32Target(pObjGetVictim + 51, pFn62) &&
                        memcmp(pObjGetVictim + 56, exp6FC780 + 56, sizeof(exp6FC780) - 56) == 0;
    bool ok6DDC10     = RangeReadable((DWORD)(uintptr_t)pGetAiTt, sizeof(exp6DDC10)) &&
                        memcmp(pGetAiTt, exp6DDC10, sizeof(exp6DDC10)) == 0;
    bool ok837BA4     = RangeReadable((DWORD)(uintptr_t)pLoop, sizeof(exp837BA4)) &&
                        memcmp(pLoop, exp837BA4, 10) == 0 &&
                        CheckRel32Target(pLoop + 10, pGetAiTt) &&
                        memcmp(pLoop + 15, exp837BA4 + 15, 6) == 0 &&
                        CheckRel32Target(pLoop + 21, pObjGetVictim) &&
                        memcmp(pLoop + 26, exp837BA4 + 26, 17) == 0 &&
                        CheckRel32Target(pLoop + 43, pGetAiTt) &&
                        memcmp(pLoop + 48, exp837BA4 + 48, sizeof(exp837BA4) - 48) == 0;
    bool ok837BDDRead = RangeReadable((DWORD)(uintptr_t)pLoopAccept, sizeof(exp837BDD));
    bool ok837BDDHead = ok837BDDRead && memcmp(pLoopAccept, exp837BDD, 12) == 0;
    bool ok837BDDTail = ok837BDDRead && memcmp(pLoopAccept + 16, exp837BDD + 16, 15) == 0;
    uintptr_t callTarget = 0;
    bool okCallTarget = false;
    if (ok837BDDHead) {
        INT32 callRel = 0;
        memcpy(&callRel, pLoopAccept + 12, 4);
        callTarget = (uintptr_t)(pLoopAccept + 16) + (intptr_t)callRel;
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((LPCVOID)callTarget, &mbi, sizeof(mbi)) == sizeof(mbi) &&
            mbi.State == MEM_COMMIT &&
            (mbi.Protect & PAGE_GUARD) == 0 &&
            (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0) {
            okCallTarget = true;
        }
    }

    if (!okTracker || !okFn62 || !ok6FC780 || !ok6DDC10 || !ok837BA4 ||
        !ok837BDDHead || !ok837BDDTail || !okCallTarget) {
        Log("Feature32 SKIP: AllyAssistTargetOpt sig mismatch (tracker=%d fn62=%d 6FC780=%d 6DDC10=%d 837BA4=%d 837BDD_h=%d 837BDD_t=%d target=%d@0x%08X)",
            okTracker ? 1 : 0, okFn62 ? 1 : 0, ok6FC780 ? 1 : 0, ok6DDC10 ? 1 : 0,
            ok837BA4 ? 1 : 0, ok837BDDHead ? 1 : 0, ok837BDDTail ? 1 : 0,
            okCallTarget ? 1 : 0, (unsigned)callTarget);
        return;
    }
    g_f31WeaponScanFn = (void*)pFn62;

    bool okVictim = InstallRawJmp(pObjGetVictim, (void*)&HookedObjGetCurrentVictim, 10);

    BYTE patch26[26];
    patch26[0]  = 0x57;                                                               // push edi ([esp] = it slot for *outIt)
    patch26[1]  = 0x54;                                                               // push esp (arg4: void*** outIt = &slot)
    patch26[2]  = 0xFF; patch26[3]  = 0xB6; patch26[4] = 0x80; patch26[5] = 0x00;
    patch26[6]  = 0x00; patch26[7]  = 0x00;                                           // push dword ptr [esi+0x80] (arg3: selfOwner)
    patch26[8]  = 0x8B; patch26[9]  = 0xCF;                                           // mov ecx, edi (arg1: it)
    patch26[10] = 0x8B; patch26[11] = 0xD3;                                           // mov edx, ebx (arg2: end)
    patch26[12] = 0xE8;                                                               // call AllyAssistFindNextEligible (__fastcall, ret 8)
    DWORD rel32 = (DWORD)(uintptr_t)&AllyAssistFindNextEligible - (DWORD)(uintptr_t)(pLoop + 17);
    memcpy(patch26 + 13, &rel32, 4);
    patch26[17] = 0x5F;                                                               // pop edi (updated it from slot)
    patch26[18] = 0x8B; patch26[19] = 0xE8;                                           // mov ebp, eax
    patch26[20] = 0x85; patch26[21] = 0xED;                                           // test ebp, ebp
    patch26[22] = 0x74; patch26[23] = 0x57;                                           // je short 0x837C13 (0x837BBC + 0x57)
    patch26[24] = 0xEB; patch26[25] = 0x1F;                                           // jmp short 0x837BDD (0x837BBE + 0x1F)

    bool okLoop = InstallInlinePatch(pLoop, patch26, sizeof(patch26), 57);
    if (okVictim && okLoop) {
        Log("Feature32 installed: AllyAssistTargetOpt v3 (6-stage weapon/tracker prefetch + inline F31=%d, 837BE8->0x%08X) @ %p / %p",
            g_f31Installed ? 1 : 0, (unsigned)callTarget, pObjGetVictim, pLoop);
    } else {
        Log("Feature32 PARTIAL/FAILED: AllyAssistTargetOpt v3 victim=%d loop=%d @ %p / %p",
            okVictim ? 1 : 0, okLoop ? 1 : 0, pObjGetVictim, pLoop);
    }
}

// ---------------------------------------------------------------------------
// Feature 33: TeamIdleGroupOpt (Retail-1.12 VA 0x0070CAC0)
//   Eliminates per-tick O(N) AIGroup tear-down/re-creation churn in
//   TeamIdleCheck (0x0070CAC0) when all eligible members of `team` already
//   form an identical, 1-to-1 ordered AIGroup `G` in `TheAI->m_groupList`.
//   Preserves 100% vanilla XferCRC & Save/Load semantics:
//     - Moves `G`'s m_groupList node to tail (matching createGroup + onEmpty).
//     - Increments `TheAI+0x38` (m_nextGroupID) and assigns post-increment ID
//       to `G+0x18`.
//     - Resets all ctor/post-add fields (`0x10..0x30`, byte `0x14=1`, `0x38/3C=0`)
//       after verifying `G` is live in `TheAI->m_groupList`, vtable == 0xC5A00C,
//       and `G+0x34 == 0` (empty cached ObjectID vector).
//     - Keeps `G`'s member list nodes untouched, preserving Feature 29 shadow map.
//     - Falls back verbatim to vanilla `createGroup + 0x83C8D0` on any mismatch,
//       empty eligible set, NULL `G`, non-NULL `obj[0x38C]`, or dirty wrapper.
// ---------------------------------------------------------------------------
typedef void*  (__thiscall *PFN_F33_ModGetTeam)(void* modOrAI);
typedef void*  (__thiscall *PFN_F33_CreateGroup)(void* theAI);
typedef void** (__thiscall *PFN_F33_GetTeamMembers)(void* wrapper);
typedef void   (__thiscall *PFN_F33_PopulateTeamGroup)(void* team, void* grp);
typedef BYTE   (__thiscall *PFN_F33_AIGroupPred)(void* grp);
typedef BYTE   (__thiscall *PFN_F33_ObjKindOfMask)(void* obj, const DWORD* mask);
typedef BYTE   (__thiscall *PFN_F33_AIVirt208)(void* ai);

static const DWORD kF33AIGroupAddKindOfMask[9] = {
    0x00000200u, 0x08000000u, 0x00000000u, 0x02000000u,
    0u, 0u, 0u, 0u, 0u
};

static BYTE* g_f33ExeBase = NULL;

static __declspec(noinline) void __fastcall HookedTeamIdleCheck(void* self, void* /*edx*/)
{
    BYTE* s = (BYTE*)self;
    if (s[0xB] != 0) {
        s[0x8] = 1;
        s[0xB] = 0;
    }
    if (s[0x8] != 0 || s[0xA] != 0) return;

    if (s[0x9] == 0) {
        // Single-unit path (exact C++ rewrite of 0x0070CB73..0x0070CB93)
        void* ai = *(void**)s;
        void** vt = *(void***)ai;
        if (((PFN_F33_AIVirt208)vt[0x208 / 4])(ai) != 0) {
            if (*(BYTE*)((BYTE*)ai + 0x449) == 0) {
                s[0xB] = 1;
            }
        }
        return;
    }

    // Team path (s[0x9] != 0)
    const Phase5Addrs* p5 = g_addr->p5;
    BYTE* const exe = g_f33ExeBase;
    void* theAI = *(void**)(uintptr_t)p5->theAIVA;
    if (!theAI) return;

    void* team = ((PFN_F33_ModGetTeam)(exe + p5->modGetTeamRva))(*(void**)s);
    if (!team) {
        // Matches 0x0070CB19 + 0x0070CB45: createGroup (increments TheAI+0x38
        // and appends empty group to m_groupList) then return without touching s[0xB].
        ((PFN_F33_CreateGroup)(exe + p5->createGroupRva))(theAI);
        return;
    }

    BYTE* grpToCheck = NULL;
    BYTE* wrapper = *(BYTE**)((BYTE*)team + 0x10);
    if (wrapper) {
        void** vecPair = ((PFN_F33_GetTeamMembers)(exe + p5->getTeamMembersRva))(wrapper);
        void** it  = (void**)vecPair[0];
        void** end = (void**)vecPair[1];

        // Step 1: Locate first eligible member (without dereferencing any AIGroup)
        BYTE* firstObj = NULL;
        bool abortFast = false;
        while (it != end) {
            BYTE* obj = (BYTE*)(*it);
            if (obj && ((*(const DWORD*)(obj + 0x80)) & 0x4u) == 0) {
                if (*(void**)(obj + 0x38C) != NULL) {
                    // Never invoke obj[0x38C]->vtbl[0]() in fast path; defer to vanilla fallback.
                    abortFast = true;
                    break;
                }
                if (*(void**)(obj + 0x374) != NULL ||
                    ((PFN_F33_ObjKindOfMask)(exe + p5->objKindOfMaskRva))(obj, kF33AIGroupAddKindOfMask) != 0) {
                    firstObj = obj;
                    break;
                }
            }
            ++it;
        }

        // Step 2: Validate G != NULL and G is live in TheAI->m_groupList BEFORE dereferencing G
        if (!abortFast && firstObj) {
            BYTE* G = *(BYTE**)(firstObj + 0x238);
            if (G) {
                BYTE* mSentinel = (BYTE*)theAI + 0x28;
                BYTE* listNode = NULL;
                BYTE* tailNode = *(BYTE**)(mSentinel + 4); // [TheAI + 0x2C]
                if (tailNode != mSentinel && *(BYTE**)(tailNode + 8) == G) {
                    listNode = tailNode;
                } else {
                    for (BYTE* cur = *(BYTE**)mSentinel; cur != mSentinel; cur = *(BYTE**)cur) {
                        if (*(BYTE**)(cur + 8) == G) {
                            listNode = cur;
                            break;
                        }
                    }
                }

                // Step 3: G is proven live; verify vtable == aiGroupVtableVA and empty ObjectID cache vector
                if (listNode &&
                    *(const DWORD*)G == p5->aiGroupVtableVA &&
                    *(const DWORD*)(G + 0x34) == 0u) {
                    // Step 4: Verify exact 1-to-1 ordered match with G's member list [G+4]
                    BYTE* gSentinel = G + 4;
                    BYTE* gNode = *(BYTE**)gSentinel;
                    bool matched = (gNode != gSentinel && *(BYTE**)(gNode + 8) == firstObj);
                    if (matched) {
                        gNode = *(BYTE**)gNode;
                        ++it;
                        while (it != end) {
                            BYTE* obj = (BYTE*)(*it);
                            if (obj && ((*(const DWORD*)(obj + 0x80)) & 0x4u) == 0) {
                                if (*(void**)(obj + 0x38C) != NULL) {
                                    matched = false;
                                    break;
                                }
                                if (*(void**)(obj + 0x374) != NULL ||
                                    ((PFN_F33_ObjKindOfMask)(exe + p5->objKindOfMaskRva))(obj, kF33AIGroupAddKindOfMask) != 0) {
                                    if (*(BYTE**)(obj + 0x238) != G ||
                                        gNode == gSentinel ||
                                        *(BYTE**)(gNode + 8) != obj) {
                                        matched = false;
                                        break;
                                    }
                                    gNode = *(BYTE**)gNode;
                                }
                            }
                            ++it;
                        }
                    }

                    // Step 5: Exact list exhaustion + post-scan dirty check -> commit O(1) reuse
                    if (matched && gNode == gSentinel && wrapper[0x18] == 0) {
                        // Move listNode to tail of TheAI->m_groupList if not already tail
                        if (listNode != *(BYTE**)(mSentinel + 4)) {
                            BYTE* prev = *(BYTE**)(listNode + 4);
                            BYTE* next = *(BYTE**)(listNode + 0);
                            *(BYTE**)(prev + 0) = next;
                            *(BYTE**)(next + 4) = prev;
                            BYTE* last = *(BYTE**)(mSentinel + 4);
                            *(BYTE**)(listNode + 0) = mSentinel;
                            *(BYTE**)(listNode + 4) = last;
                            *(BYTE**)(last + 0) = listNode;
                            *(BYTE**)(mSentinel + 4) = listNode;
                        }

                        // Increment TheAI+0x38 and assign post-increment group ID to G+0x18
                        DWORD newId = *(DWORD*)((BYTE*)theAI + 0x38) + 1u;
                        *(DWORD*)((BYTE*)theAI + 0x38) = newId;

                        // Reset ctor + post-add fields (never touching vtable +0x00 or sentinel +0x04/+0x08)
                        *(DWORD*)(G + 0x10) = 0u;
                        *(BYTE*) (G + 0x14) = 1u; // byte store: dirty=1 after >=1 member added
                        *(DWORD*)(G + 0x18) = newId;
                        *(DWORD*)(G + 0x1C) = 0u;
                        *(DWORD*)(G + 0x20) = 0u;
                        *(DWORD*)(G + 0x24) = 0u;
                        *(DWORD*)(G + 0x28) = *(const DWORD*)(exe + p5->float10Rva); // 10.0f
                        *(DWORD*)(G + 0x2C) = 0u;
                        *(DWORD*)(G + 0x30) = 0u;
                        // G+0x34 is already 0u by precondition
                        *(DWORD*)(G + 0x38) = 0u;
                        *(DWORD*)(G + 0x3C) = 0u;

                        grpToCheck = G;
                    }
                }
            }
        }
    }

    if (!grpToCheck) {
        grpToCheck = (BYTE*)((PFN_F33_CreateGroup)(exe + p5->createGroupRva))(theAI);
        if (!grpToCheck) return;
        ((PFN_F33_PopulateTeamGroup)(exe + p5->populateTeamGroupRva))(team, grpToCheck);
    }

    // Shared epilogue for both fast path and fallback (exact match to 0x0070CB56..0x0070CB6F)
    if (((PFN_F33_AIGroupPred)(exe + p5->aiGroupPred5410Rva))(grpToCheck) != 0) {
        if (((PFN_F33_AIGroupPred)(exe + p5->aiGroupPred5460Rva))(grpToCheck) == 0) {
            s[0xB] = 1;
        }
    }
}

static void InstallTeamIdleGroupOpt(BYTE* exe)
{
    if (!g_addr->p5 || g_peStamp != g_addr->timeDateStamp || !g_addr->p5->teamIdleCheckRva) return;
    const Phase5Addrs* p5 = g_addr->p5;

    BYTE* pFn         = exe + p5->teamIdleCheckRva;
    BYTE* pModGetTeam = exe + p5->modGetTeamRva;
    BYTE* pGetMem     = exe + p5->getTeamMembersRva;
    BYTE* pKindOf     = exe + p5->objKindOfMaskRva;
    BYTE* pPred5410   = exe + p5->aiGroupPred5410Rva;
    BYTE* pPred5460   = exe + p5->aiGroupPred5460Rva;
    BYTE* pCreateGrp  = exe + p5->createGroupRva;
    BYTE* pPopTeam    = exe + p5->populateTeamGroupRva;
    BYTE* pFloat10    = exe + p5->float10Rva;

    static const BYTE exp70CAC0[212] = {
        0x56, 0x8B, 0xF1, 0x80, 0x7E, 0x0B, 0x00, 0x74, 0x08, 0xC6, 0x46, 0x08, 0x01, 0xC6, 0x46, 0x0B,
        0x00, 0x80, 0x7E, 0x08, 0x00, 0x0F, 0x85, 0x96, 0x00, 0x00, 0x00, 0x80, 0x7E, 0x0A, 0x00, 0x0F,
        0x85, 0x8C, 0x00, 0x00, 0x00, 0x80, 0x7E, 0x09, 0x00, 0x0F, 0x84, 0x84, 0x00, 0x00, 0x00, 0x8B,
        0x06, 0x8B, 0x48, 0x08, 0x8B, 0x81, 0x14, 0x04, 0x00, 0x00, 0x85, 0xC0, 0x74, 0x14, 0x83, 0xB8,
        0xF8, 0x01, 0x00, 0x00, 0x00, 0x75, 0x0B, 0x8B, 0x89, 0x18, 0x04, 0x00, 0x00, 0xE8, 0xFE, 0xBC,
        0x12, 0x00, 0x8B, 0x0D, 0x08, 0x89, 0xCE, 0x00, 0x57, 0xE8, 0xC2, 0x46, 0x11, 0x00, 0x8B, 0x0E,
        0x8B, 0x49, 0x08, 0x8B, 0xF8, 0x8B, 0x81, 0x14, 0x04, 0x00, 0x00, 0x85, 0xC0, 0x74, 0x41, 0x83,
        0xB8, 0xF8, 0x01, 0x00, 0x00, 0x00, 0x75, 0x0B, 0x8B, 0x89, 0x18, 0x04, 0x00, 0x00, 0xE8, 0xCD,
        0xBC, 0x12, 0x00, 0x85, 0xC0, 0x74, 0x29, 0x8B, 0x0E, 0x57, 0xE8, 0xF1, 0x2B, 0xFE, 0xFF, 0x8B,
        0xC8, 0xE8, 0x7A, 0xFD, 0x12, 0x00, 0x8B, 0xCF, 0xE8, 0xB3, 0x88, 0x0F, 0x00, 0x84, 0xC0, 0x74,
        0x0F, 0x8B, 0xCF, 0xE8, 0xF8, 0x88, 0x0F, 0x00, 0x84, 0xC0, 0x75, 0x04, 0xC6, 0x46, 0x0B, 0x01,
        0x5F, 0x5E, 0xC3, 0x8B, 0x0E, 0x8B, 0x11, 0x8B, 0x82, 0x08, 0x02, 0x00, 0x00, 0xFF, 0xD0, 0x84,
        0xC0, 0x74, 0xEE, 0x8B, 0x0E, 0x80, 0xB9, 0x49, 0x04, 0x00, 0x00, 0x00, 0x75, 0xE3, 0xC6, 0x46,
        0x0B, 0x01, 0x5E, 0xC3
    };
    static const BYTE exp6EF740[29] = {
        0x8B, 0x49, 0x08,
        0x8B, 0x81, 0x14, 0x04, 0x00, 0x00,
        0x85, 0xC0, 0x74, 0x14,
        0x83, 0xB8, 0xF8, 0x01, 0x00, 0x00, 0x00,
        0x75, 0x0B,
        0x8B, 0x89, 0x18, 0x04, 0x00, 0x00,
        0xE9
    };
    static const BYTE exp8351E0[13] = {
        0x56, 0x8B, 0xF1, 0xE8, 0xE8, 0xFE, 0xFF, 0xFF, 0x8D, 0x46, 0x1C, 0x5E, 0xC3
    };
    static const BYTE exp7DF6C0[10] = {
        0x8B, 0x49, 0x04, 0x8B, 0x01, 0x8B, 0x40, 0x08, 0xFF, 0xE0
    };
    static const BYTE exp805410[12] = {
        0x55, 0x56, 0x8D, 0x69, 0x04, 0x57, 0x8B, 0x7D, 0x00, 0x3B, 0xFD, 0x74
    };
    static const BYTE exp805460[12] = {
        0x8B, 0x41, 0x04, 0x8D, 0x51, 0x04, 0x3B, 0xC2, 0x74, 0x26, 0x8D, 0x9B
    };
    static const BYTE exp8211E0[12] = {
        0x56, 0x57, 0x6A, 0x44, 0x8B, 0xF1, 0xE8, 0xB5, 0x57, 0xBF, 0xFF, 0x83
    };
    static const BYTE exp83C8D0[12] = {
        0x53, 0x8B, 0x5C, 0x24, 0x08, 0x85, 0xDB, 0x57, 0x8B, 0xF9, 0x74, 0x60
    };

    bool okIdle =
        RangeReadable((DWORD)(uintptr_t)pFn, sizeof(exp70CAC0)) &&
        memcmp(pFn, exp70CAC0, 77) == 0 &&
        CheckRel32TargetOrExec(pFn + 77, p5->teamIdleHelperVA) &&
        memcmp(pFn + 82, exp70CAC0 + 82, 2) == 0 &&
        *(const DWORD*)(pFn + 84) == p5->theAIVA &&
        pFn[88] == exp70CAC0[88] &&
        CheckRel32Target(pFn + 89, pCreateGrp) &&
        memcmp(pFn + 94, exp70CAC0 + 94, 32) == 0 &&
        CheckRel32TargetOrExec(pFn + 126, p5->teamIdleHelperVA) &&
        memcmp(pFn + 131, exp70CAC0 + 131, 7) == 0 &&
        CheckRel32Target(pFn + 138, pModGetTeam) &&
        memcmp(pFn + 143, exp70CAC0 + 143, 2) == 0 &&
        CheckRel32Target(pFn + 145, pPopTeam) &&
        memcmp(pFn + 150, exp70CAC0 + 150, 2) == 0 &&
        CheckRel32Target(pFn + 152, pPred5410) &&
        memcmp(pFn + 157, exp70CAC0 + 157, 6) == 0 &&
        CheckRel32Target(pFn + 163, pPred5460) &&
        memcmp(pFn + 168, exp70CAC0 + 168, sizeof(exp70CAC0) - 168) == 0;

    bool okCreateGrp =
        RangeReadable((DWORD)(uintptr_t)pCreateGrp, sizeof(exp8211E0)) &&
        memcmp(pCreateGrp, exp8211E0, 6) == 0 &&
        CheckRel32Target(pCreateGrp + 6, (const BYTE*)(uintptr_t)g_addr->engineAllocVA) &&
        pCreateGrp[11] == exp8211E0[11];

    if (!okIdle || !okCreateGrp ||
        !RangeReadable((DWORD)(uintptr_t)pModGetTeam, sizeof(exp6EF740)) || memcmp(pModGetTeam, exp6EF740, sizeof(exp6EF740)) != 0 ||
        !RangeReadable((DWORD)(uintptr_t)pGetMem, sizeof(exp8351E0)) || memcmp(pGetMem, exp8351E0, sizeof(exp8351E0)) != 0 ||
        !RangeReadable((DWORD)(uintptr_t)pKindOf, sizeof(exp7DF6C0)) || memcmp(pKindOf, exp7DF6C0, sizeof(exp7DF6C0)) != 0 ||
        !RangeReadable((DWORD)(uintptr_t)pPred5410, sizeof(exp805410)) || memcmp(pPred5410, exp805410, sizeof(exp805410)) != 0 ||
        !RangeReadable((DWORD)(uintptr_t)pPred5460, sizeof(exp805460)) || memcmp(pPred5460, exp805460, sizeof(exp805460)) != 0 ||
        !RangeReadable((DWORD)(uintptr_t)pPopTeam, sizeof(exp83C8D0)) || memcmp(pPopTeam, exp83C8D0, sizeof(exp83C8D0)) != 0 ||
        !RangeReadable((DWORD)(uintptr_t)pFloat10, 4) || *(const DWORD*)pFloat10 != 0x41200000u) {
        Log("Feature33 SKIP: TeamIdleGroupOpt signature mismatch @ %p", pFn);
        return;
    }

    g_f33ExeBase = exe;
    if (InstallRawJmp(pFn, (void*)&HookedTeamIdleCheck, 7)) {
        Log("Feature33 installed: TeamIdleGroupOpt (O(1) AIGroup reuse) @ %p", pFn);
    } else {
        Log("Feature33 FAILED: TeamIdleGroupOpt @ %p", pFn);
    }
}

static void __stdcall RecordFrameCrc(DWORD crc)
{
    DWORD frame = 0, mode = 0;
    GetGameFrameAndMode(&frame, &mode);
    LONG idx = InterlockedIncrement(&g_crcRingIdx) - 1;
    CrcRingEntry& e = g_crcRing[(DWORD)idx & (CRC_RING_SIZE - 1)];
    e.frame = frame;
    e.crc   = crc;
    e.mode  = mode;
    if (g_cfgPerfLog) {
        static DWORD s_lastPerfCrcFrame = 0xFFFFFFFFu;
        if (frame != s_lastPerfCrcFrame && (frame == 100 || frame == 300 || (frame > 0 && (frame % 500) == 0))) {
            s_lastPerfCrcFrame = frame;
            Log("PerfCRC: frame=%u crc=0x%08X mode=%u", frame, crc, mode);
        }
    }
}

static void __declspec(naked) CrcSampleDetour()
{
    __asm {
        mov dword ptr [esp + 8], eax
        pushad
        pushfd
        sub esp, 8
        push eax
        call RecordFrameCrc
        add esp, 8
        popfd
        popad
        jmp dword ptr [g_crcSampleRetAddr]
    }
}

static void DumpCrcRingToFile(LONG desyncSeq, DWORD frame, DWORD mode,
                              DWORD localCrc, DWORD remoteCrc, DWORD mxcsr, WORD fpcw)
{
    char path[MAX_PATH];
    FmtBuf(path, sizeof(path), "%sRA3Fix_desync_crc.log", g_dllDir);
    HANDLE f = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;

    SYSTEMTIME st;
    GetLocalTime(&st);
    char hdr[512];
    int hlen = FmtBuf(hdr, sizeof(hdr),
        "\r\n=== DESYNC #%ld [%04u-%02u-%02u %02u:%02u:%02u.%03u] frame=%u mode=%u curCRC=0x%08X refCRC=0x%08X mxcsr=0x%08X fpcw=0x%04X smUaf=%ld setNext=%ld pfEarly=%ld pfMiss=%ld ===\r\n",
        desyncSeq, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
        frame, mode, localCrc, remoteCrc, mxcsr, (unsigned)fpcw,
        g_smUafPrevented, g_setNextSkips, g_pfEarlyExits, g_pfMisses);
    DWORD w;
    WriteFile(f, hdr, (DWORD)hlen, &w, NULL);

    LONG total = g_crcRingIdx;
    int count = (total < 256) ? (int)total : 256;
    LONG start = total - count;
    char line[96];
    for (int i = 0; i < count; i++) {
        const CrcRingEntry& e = g_crcRing[(DWORD)(start + i) & (CRC_RING_SIZE - 1)];
        int llen = FmtBuf(line, sizeof(line), "frame=%u crc=0x%08X mode=%u\r\n",
                          e.frame, e.crc, e.mode);
        WriteFile(f, line, (DWORD)llen, &w, NULL);
    }
    CloseHandle(f);
}

static void __stdcall LogDesyncEvent(DWORD curCrc, DWORD refCrc)
{
    LONG cnt = InterlockedIncrement(&g_desyncCount);
    DWORD frame = 0, mode = 0;
    GetGameFrameAndMode(&frame, &mode);
    if (cnt <= 10 || (frame >= g_lastDesyncLogFrame + 300) || (frame < g_lastDesyncLogFrame)) {
        g_lastDesyncLogFrame = frame;
        DWORD mxcsr = 0;
        WORD fpcw = 0;
        ReadFpControlWords(&mxcsr, &fpcw);
        SIZE_T freeVa = 0, maxFree = 0;
        QueryVirtualMemoryStats(&freeVa, &maxFree);
        Log("DESYNC #%ld! frame=%u mode=%u curCRC=0x%08X refCRC=0x%08X mxcsr=0x%08X fpcw=0x%04X freeVA=%uMB maxContig=%uMB smUaf=%ld setNext=%ld pfEarly=%ld",
            cnt, frame, mode, curCrc, refCrc, mxcsr, (unsigned)fpcw,
            (unsigned)(freeVa >> 20), (unsigned)(maxFree >> 20),
            g_smUafPrevented, g_setNextSkips, g_pfEarlyExits);
        if (g_lastDesyncDumpFrame == 0 || frame < g_lastDesyncDumpFrame || (frame - g_lastDesyncDumpFrame) >= 900) {
            g_lastDesyncDumpFrame = frame;
            DumpCrcRingToFile(cnt, frame, mode, curCrc, refCrc, mxcsr, fpcw);
            Log("DESYNC #%ld CRC history (up to 256 frames) dumped to RA3Fix_desync_crc.log", cnt);
        }
    }
}

static void __declspec(naked) DesyncDetour()
{
    __asm {
        pushad
        pushfd
        sub esp, 8
        mov edx, dword ptr [esi]
        push edx
        push eax
        call LogDesyncEvent
        add esp, 8
        popfd
        popad
        push dword ptr [g_desyncFmtStrVA]
        jmp dword ptr [g_desyncRetAddr]
    }
}

static void InstallDesyncLogHook(BYTE* exe)
{
    bool crcOk = false;
    bool dsOk = false;

    const DWORD crcRva = g_addr->crcSampleRva;
    static const BYTE expCrc[6] = { 0x89, 0x44, 0x24, 0x08, 0xEB, 0x08 };
    if (!RangeReadable((DWORD)(exe + crcRva), 16) ||
        memcmp(exe + crcRva, expCrc, sizeof(expCrc)) != 0) {
        Log("Feature9 SKIP: CrcSample bytes mismatch at %p", exe + crcRva);
    } else {
        g_crcSampleRetAddr = (DWORD)(exe + crcRva + 0x0E);
        if (InstallRawJmp(exe + crcRva, (void*)&CrcSampleDetour, 6)) {
            crcOk = true;
            Log("Feature9 installed: Per-frame CRC ring buffer @ %p (ret=%p)",
                exe + crcRva, (void*)g_crcSampleRetAddr);
        } else {
            Log("Feature9 CrcSample install FAILED @ %p", exe + crcRva);
        }
    }

    const DWORD dsRva = g_addr->desyncLogRva;
    g_desyncFmtStrVA = g_addr->desyncFmtStrVA;
    BYTE expDs[5] = { 0x68, 0, 0, 0, 0 };
    *(DWORD*)(expDs + 1) = g_desyncFmtStrVA;
    if (!RangeReadable((DWORD)(exe + dsRva), 16) ||
        memcmp(exe + dsRva, expDs, sizeof(expDs)) != 0) {
        Log("Feature9 SKIP: DesyncLog bytes mismatch at %p", exe + dsRva);
    } else {
        g_desyncRetAddr = (DWORD)(exe + dsRva + 5);
        if (InstallRawJmp(exe + dsRva, (void*)&DesyncDetour, 5)) {
            dsOk = true;
            Log("Feature9 installed: DesyncLog @ %p (ret=%p)", exe + dsRva, (void*)g_desyncRetAddr);
        } else {
            Log("Feature9 install FAILED @ %p", exe + dsRva);
        }
    }

    // NOTE: Do NOT force 0x00CE2F5A (-verifyClientCRC) = 1: in Corona skirmish/MP
    // maps that debug flag triggers XferSave::openBlock (0x0098FAA0) with NULL File*
    // and crashes at 0x0098FAB4 on frame=0. MP desyncs still trigger 0x00604498 naturally.
    (void)crcOk;
    (void)dsOk;
}

// ---------------------------------------------------------------------------
// Feature 10: CrashDiag + MiniDump + 32-bit VA Watermark + HangWatchdog
// ---------------------------------------------------------------------------
typedef BOOL (WINAPI *PFN_MiniDumpWriteDump)(
    HANDLE hProcess, DWORD ProcessId, HANDLE hFile, MINIDUMP_TYPE DumpType,
    PMINIDUMP_EXCEPTION_INFORMATION ExceptionParam,
    PMINIDUMP_USER_STREAM_INFORMATION UserStreamParam,
    PMINIDUMP_CALLBACK_INFORMATION CallbackParam);

static HMODULE g_hDbgHelp = NULL;
static PFN_MiniDumpWriteDump g_pfnMiniDumpWriteDump = NULL;
static LPTOP_LEVEL_EXCEPTION_FILTER g_prevExceptionFilter = NULL;
static volatile LONG g_inCrash = 0;
static volatile LONG g_inDump  = 0;

static void PreloadDbgHelp()
{
    // Prefer modern System32\dbghelp.dll over the 2005-era dbghelp.dll bundled in RA3\Data.
    char sysDir[MAX_PATH] = {0};
    char dbgPath[MAX_PATH + 32] = {0};
    const char* src = "none";
    UINT n = GetSystemDirectoryA(sysDir, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        FmtBuf(dbgPath, sizeof(dbgPath), "%s\\dbghelp.dll", sysDir);
        g_hDbgHelp = LoadLibraryA(dbgPath);
        if (g_hDbgHelp) src = "System32";
    }
    if (!g_hDbgHelp) {
        FmtBuf(dbgPath, sizeof(dbgPath), "%sdbghelp.dll", g_dllDir);
        if (GetFileAttributesA(dbgPath) != INVALID_FILE_ATTRIBUTES) {
            g_hDbgHelp = LoadLibraryA(dbgPath);
            if (g_hDbgHelp) src = "local";
        }
    }
    if (!g_hDbgHelp) {
        g_hDbgHelp = LoadLibraryA("dbghelp.dll");
        if (g_hDbgHelp) src = "default";
    }
    if (g_hDbgHelp) {
        g_pfnMiniDumpWriteDump = (PFN_MiniDumpWriteDump)GetProcAddress(g_hDbgHelp, "MiniDumpWriteDump");
    }
    Log("Feature10: dbghelp=%p (%s) MiniDumpWriteDump=%p", g_hDbgHelp, src, g_pfnMiniDumpWriteDump);
}

static void WriteMiniDumpSafe(EXCEPTION_POINTERS* ep, const char* tag)
{
    if (!g_pfnMiniDumpWriteDump) return;
    if (InterlockedCompareExchange(&g_inDump, 1, 0) != 0) return;

    HANDLE hf = INVALID_HANDLE_VALUE;
    __try {
        __try {
            SYSTEMTIME st;
            GetLocalTime(&st);
            LONG seq = InterlockedIncrement(&g_dumpSeq);
            char dmpPath[MAX_PATH];
            FmtBuf(dmpPath, sizeof(dmpPath), "%sRA3Fix_%s_%04u%02u%02u_%02u%02u%02u_%03u_%ld.dmp",
                g_dllDir, tag, st.wYear, st.wMonth, st.wDay,
                st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, seq);
            hf = CreateFileA(dmpPath, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                             CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                MINIDUMP_EXCEPTION_INFORMATION mei;
                mei.ThreadId = GetCurrentThreadId();
                mei.ExceptionPointers = ep;
                mei.ClientPointers = FALSE;
                MINIDUMP_TYPE mtype = (MINIDUMP_TYPE)(MiniDumpNormal | MiniDumpWithThreadInfo);
                BOOL ok = g_pfnMiniDumpWriteDump(
                    GetCurrentProcess(), GetCurrentProcessId(), hf, mtype,
                    ep ? &mei : NULL, NULL, NULL);
                Log("MiniDump(%s) ok=%d path=%s", tag, ok ? 1 : 0, dmpPath);
            }
        } __finally {
            if (hf != INVALID_HANDLE_VALUE) {
                CloseHandle(hf);
                hf = INVALID_HANDLE_VALUE;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Log("MiniDump(%s) FAILED with exception 0x%08X", tag, GetExceptionCode());
    }
    InterlockedExchange(&g_inDump, 0);
}

static LONG WINAPI CrashExceptionFilter(EXCEPTION_POINTERS* ep)
{
    if (InterlockedCompareExchange(&g_inCrash, 1, 0) != 0) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    __try {
        DWORD code = ep && ep->ExceptionRecord ? ep->ExceptionRecord->ExceptionCode : 0;
        DWORD addr = ep && ep->ExceptionRecord ? (DWORD)(DWORD_PTR)ep->ExceptionRecord->ExceptionAddress : 0;
        char loc[128];
        FormatAddrWithModule(addr, loc, sizeof(loc));
        DWORD frame = 0, mode = 0;
        GetGameFrameAndMode(&frame, &mode);
        SIZE_T freeVa = 0, maxFree = 0;
        QueryVirtualMemoryStats(&freeVa, &maxFree);

        Log("CRASH! exc=0x%08X addr=0x%08X (%s) tid=%u frame=%u mode=%u freeVA=%uMB maxContig=%uMB setNext=%ld smUaf=%ld pfEarly=%ld desyncs=%ld",
            code, addr, loc, GetCurrentThreadId(), frame, mode,
            (unsigned)(freeVa >> 20), (unsigned)(maxFree >> 20),
            g_setNextSkips, g_smUafPrevented, g_pfEarlyExits, g_desyncCount);
        if (ep && ep->ContextRecord) {
            CONTEXT* c = ep->ContextRecord;
            Log("CRASH REGS: EIP=0x%08X ESP=0x%08X EBP=0x%08X EAX=0x%08X EBX=0x%08X ECX=0x%08X EDX=0x%08X ESI=0x%08X EDI=0x%08X",
                c->Eip, c->Esp, c->Ebp, c->Eax, c->Ebx, c->Ecx, c->Edx, c->Esi, c->Edi);
        }
        WriteMiniDumpSafe(ep, "crash");
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    LONG prevRet = EXCEPTION_CONTINUE_SEARCH;
    __try {
        if (g_prevExceptionFilter) {
            prevRet = g_prevExceptionFilter(ep);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        prevRet = EXCEPTION_CONTINUE_SEARCH;
    }
    if (prevRet == EXCEPTION_CONTINUE_EXECUTION) {
        prevRet = EXCEPTION_CONTINUE_SEARCH;
    }
    return prevRet;
}

static bool SampleThreadEip(HANDLE hThread, DWORD* eipOut, DWORD* espOut, ULONGLONG* cpu100nsOut)
{
    FILETIME ftCreate, ftExit, ftKernel, ftUser;
    if (cpu100nsOut) {
        *cpu100nsOut = 0;
        if (GetThreadTimes(hThread, &ftCreate, &ftExit, &ftKernel, &ftUser)) {
            ULARGE_INTEGER k, u;
            k.LowPart = ftKernel.dwLowDateTime; k.HighPart = ftKernel.dwHighDateTime;
            u.LowPart = ftUser.dwLowDateTime;   u.HighPart = ftUser.dwHighDateTime;
            *cpu100nsOut = k.QuadPart + u.QuadPart;
        }
    }
    DWORD susp = SuspendThread(hThread);
    if (susp == (DWORD)-1) return false;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    BOOL ok = FALSE;
    __try {
        ok = GetThreadContext(hThread, &ctx);
    } __finally {
        ResumeThread(hThread);
    }
    if (!ok) return false;
    if (eipOut) *eipOut = ctx.Eip;
    if (espOut) *espOut = ctx.Esp;
    return true;
}

static void QuerySystemMemStats(DWORD* memLoadPctOut, DWORD* availPageMbOut)
{
    MEMORYSTATUSEX ms;
    memset(&ms, 0, sizeof(ms));
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        if (memLoadPctOut)  *memLoadPctOut  = ms.dwMemoryLoad;
        if (availPageMbOut) *availPageMbOut = (DWORD)(ms.ullAvailPageFile >> 20);
    } else {
        if (memLoadPctOut)  *memLoadPctOut  = 0;
        if (availPageMbOut) *availPageMbOut = 0;
    }
}

static DWORD WINAPI WatchdogThread(LPVOID)
{
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    HANDLE hMain = NULL;
    DWORD hMainTid = 0;
    DWORD lastVaTick = 0;
    DWORD lastHangLogTick = 0;
    bool vaWarn512 = false;
    bool vaWarn256 = false;

    for (;;) {
        Sleep(2000);
        DWORD now = GetTickCount();

        // 1. 32-bit VA watermark check every 30s (with hysteresis reset)
        if (g_cfgCrashDiag && (DWORD)(now - lastVaTick) >= 30000) {
            lastVaTick = now;
            SIZE_T freeVa = 0, maxFree = 0;
            QueryVirtualMemoryStats(&freeVa, &maxFree);
            DWORD memLoad = 0, availPageMb = 0;
            if (freeVa < (512u * 1024u * 1024u)) {
                QuerySystemMemStats(&memLoad, &availPageMb);
            }
            if (!vaWarn512 && freeVa < (512u * 1024u * 1024u)) {
                vaWarn512 = true;
                Log("VA-WARN: 32-bit free VA < 512MB (freeVA=%uMB maxContig=%uMB sysMem=%u%% availPage=%uMB frame=%u)",
                    (unsigned)(freeVa >> 20), (unsigned)(maxFree >> 20),
                    memLoad, availPageMb, GetCurrentGameFrame());
            } else if (vaWarn512 && freeVa > (640u * 1024u * 1024u)) {
                vaWarn512 = false;
            }
            if (!vaWarn256 && freeVa < (256u * 1024u * 1024u)) {
                vaWarn256 = true;
                Log("VA-CRIT: 32-bit free VA < 256MB (freeVA=%uMB maxContig=%uMB sysMem=%u%% availPage=%uMB frame=%u)",
                    (unsigned)(freeVa >> 20), (unsigned)(maxFree >> 20),
                    memLoad, availPageMb, GetCurrentGameFrame());
            } else if (vaWarn256 && freeVa > (384u * 1024u * 1024u)) {
                vaWarn256 = false;
            }
        }

        // 2. Main-thread hang watchdog
        DWORD curMainTid = g_mainThreadId;
        if (g_cfgHangWatchdogSec > 0 && g_presentSeq > 10 && curMainTid != 0) {
            if (hMain && (hMainTid != curMainTid || WaitForSingleObject(hMain, 0) != WAIT_TIMEOUT)) {
                CloseHandle(hMain);
                hMain = NULL;
                hMainTid = 0;
            }
            if (!hMain) {
                hMain = OpenThread(SYNCHRONIZE | THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                                   FALSE, curMainTid);
                if (hMain) hMainTid = curMainTid;
            }
            DWORD lastTick = g_lastPresentTick;
            _ReadBarrier();
            DWORD nowHang = GetTickCount();
            int deltaHang = (int)(nowHang - lastTick);
            DWORD stallMs = (deltaHang > 0) ? (DWORD)deltaHang : 0;
            if (hMain && stallMs >= (DWORD)g_cfgHangWatchdogSec * 1000 &&
                (lastHangLogTick == 0 || (DWORD)(nowHang - lastHangLogTick) >= 30000)) {
                LONG seqBefore = g_presentSeq;
                DWORD eip1 = 0, esp1 = 0, eip2 = 0, esp2 = 0;
                ULONGLONG cpu1 = 0, cpu2 = 0;
                bool ok1 = SampleThreadEip(hMain, &eip1, &esp1, &cpu1);
                Sleep(2000);
                if (g_presentSeq == seqBefore) {
                    bool ok2 = SampleThreadEip(hMain, &eip2, &esp2, &cpu2);
                    lastHangLogTick = GetTickCount();
                    DWORD frame = 0, mode = 0;
                    GetGameFrameAndMode(&frame, &mode);
                    SIZE_T freeVa = 0, maxFree = 0;
                    QueryVirtualMemoryStats(&freeVa, &maxFree);
                    DWORD memLoad = 0, availPageMb = 0;
                    QuerySystemMemStats(&memLoad, &availPageMb);
                    char loc1[128] = "?", loc2[128] = "?";
                    if (ok1) FormatAddrWithModule(eip1, loc1, sizeof(loc1));
                    if (ok2) FormatAddrWithModule(eip2, loc2, sizeof(loc2));
                    DWORD cpuDeltaMs = (ok1 && ok2 && cpu2 >= cpu1) ? (DWORD)((cpu2 - cpu1) / 10000ULL) : 0;
                    LogHang("HANG? stall=%us frame=%u mode=%u cpuDelta2s=%ums eip1=%s esp1=0x%08X eip2=%s esp2=0x%08X freeVA=%uMB maxContig=%uMB sysMem=%u%% availPage=%uMB pfEarly=%ld smUaf=%ld",
                            (unsigned)(stallMs / 1000), frame, mode, cpuDeltaMs,
                            loc1, esp1, loc2, esp2,
                            (unsigned)(freeVa >> 20), (unsigned)(maxFree >> 20),
                            memLoad, availPageMb,
                            g_pfEarlyExits, g_smUafPrevented);
                    Log("HANG detected (%us, frame=%u, mode=%u, cpu2s=%ums): eip1=%s eip2=%s (see RA3Fix_hang.log)",
                        (unsigned)(stallMs / 1000), frame, mode, cpuDeltaMs, loc1, loc2);
                }
            }
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Feature 15: LanNicFix (ws2_32.dll IAT hook: gethostbyname + sendto)
//   - Filters virtual NICs (WSL/Hyper-V/Tailscale/VMware/VPN/etc.) or pins
//     explicit RA3Fix.ini LanBindIP= in gethostbyname(localHostname).
//   - Rewrites UDP broadcasts sent to 255.255.255.255 to the bound/selected
//     interface's subnet-directed broadcast so multi-NIC LAN discovery works
//     without disabling virtual adapters.
// ---------------------------------------------------------------------------
typedef hostent* (WSAAPI *PFN_gethostbyname)(const char* name);
typedef int      (WSAAPI *PFN_sendto)(SOCKET s, const char* buf, int len, int flags,
                                      const struct sockaddr* to, int tolen);
typedef int      (WSAAPI *PFN_recvfrom)(SOCKET s, char* buf, int len, int flags,
                                        struct sockaddr* from, int* fromlen);
typedef int      (WSAAPI *PFN_bind)(SOCKET s, const struct sockaddr* name, int namelen);
typedef int      (WSAAPI *PFN_gethostname)(char* name, int namelen);
typedef int      (WSAAPI *PFN_getsockname)(SOCKET s, struct sockaddr* name, int* namelen);
typedef int      (WSAAPI *PFN_getsockopt)(SOCKET s, int level, int optname, char* optval, int* optlen);
typedef int      (WSAAPI *PFN_WSAGetLastError)(void);
typedef void     (WSAAPI *PFN_WSASetLastError)(int iError);
typedef int      (WSAAPI *PFN_WSAStartup)(WORD wVersionRequested, LPWSADATA lpWSAData);
typedef int      (WSAAPI *PFN_WSACleanup)(void);
typedef SOCKET   (WSAAPI *PFN_socket)(int af, int type, int protocol);
typedef int      (WSAAPI *PFN_closesocket)(SOCKET s);
typedef int      (WSAAPI *PFN_setsockopt)(SOCKET s, int level, int optname, const char* optval, int optlen);
typedef int      (WSAAPI *PFN_select)(int nfds, fd_set* readfds, fd_set* writefds, fd_set* exceptfds,
                                      const struct timeval* timeout);
typedef ULONG    (WINAPI *PFN_GetAdaptersAddresses)(ULONG Family, ULONG Flags, PVOID Reserved,
                                                    PIP_ADAPTER_ADDRESSES AdapterAddresses,
                                                    PULONG SizePointer);

static PFN_gethostbyname        g_origGetHostByName = NULL;
static PFN_sendto               g_origSendto = NULL;
static PFN_recvfrom             g_origRecvfrom = NULL;
static PFN_bind                 g_origBind = NULL;
static PFN_sendto               g_pfnSendto = NULL;
static PFN_recvfrom             g_pfnRecvfrom = NULL;
static PFN_bind                 g_pfnBind = NULL;
static PFN_gethostname          g_pfnGethostname = NULL;
static PFN_getsockname          g_pfnGetsockname = NULL;
static PFN_getsockopt           g_pfnGetsockopt = NULL;
static PFN_WSAGetLastError      g_pfnWSAGetLastError = NULL;
static PFN_WSASetLastError      g_pfnWSASetLastError = NULL;
static PFN_WSAStartup           g_pfnWSAStartup = NULL;
static PFN_WSACleanup           g_pfnWSACleanup = NULL;
static PFN_socket               g_pfnSocket = NULL;
static PFN_closesocket          g_pfnClosesocket = NULL;
static PFN_setsockopt           g_pfnSetsockopt = NULL;
static PFN_select               g_pfnSelect = NULL;
static PFN_GetAdaptersAddresses g_pfnGetAdaptersAddresses = NULL;

static volatile LONG            g_lanBindLogCount = 0;
static volatile LONG            g_lanGethostLogCount = 0;

static CRITICAL_SECTION g_lanLock;
static DWORD g_lanBindIpNet = 0;

struct LanAdapterInfo {
    DWORD ipNet;
    DWORD bcastNet;
    UINT8 prefixLen;
    int   score;
    bool  isVirtual;
    bool  hasGateway;
    char  name[64];
};

static const int LAN_MAX_ADAPTERS = 32;
static LanAdapterInfo g_lanAdapters[LAN_MAX_ADAPTERS];
static int   g_lanAdapterCount = 0;
static bool  g_lanCacheValid = false;
static DWORD g_lanCacheTick = 0;
static DWORD g_lanLastLoggedPrimaryIp = 0;
static bool  g_lanWarnedMissingBindIp = false;
static DWORD g_lanLastBcastLoggedIp = 0;
static WORD  g_lanLastBcastLoggedPort = 0;

static inline DWORD Swap32(DWORD v)
{
    return ((v & 0x000000FFu) << 24) |
           ((v & 0x0000FF00u) << 8)  |
           ((v & 0x00FF0000u) >> 8)  |
           ((v & 0xFF000000u) >> 24);
}

static inline WORD Swap16(WORD v)
{
    return (WORD)((v << 8) | (v >> 8));
}

static void FmtIPv4(DWORD ipNet, char* out, size_t cap)
{
    const BYTE* b = (const BYTE*)&ipNet;
    FmtBuf(out, cap, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

static bool ParseIPv4Net(const char* s, DWORD* outNet)
{
    if (!s || !outNet) return false;
    while (*s == ' ' || *s == '\t') s++;
    if (!*s) return false;
    BYTE oct[4];
    for (int i = 0; i < 4; i++) {
        if (*s < '0' || *s > '9') return false;
        unsigned int val = 0;
        int digits = 0;
        while (*s >= '0' && *s <= '9') {
            val = val * 10u + (unsigned int)(*s - '0');
            if (val > 255u) return false;
            s++;
            digits++;
        }
        if (digits == 0) return false;
        oct[i] = (BYTE)val;
        if (i < 3) {
            if (*s != '.') return false;
            s++;
        }
    }
    while (*s == ' ' || *s == '\t') s++;
    if (*s != '\0') return false;
    DWORD net = (DWORD)oct[0] | ((DWORD)oct[1] << 8) | ((DWORD)oct[2] << 16) | ((DWORD)oct[3] << 24);
    if (net == 0 || net == INADDR_BROADCAST) return false;
    *outNet = net;
    return true;
}

static bool WideContainsAsciiI(const wchar_t* hay, const char* needle)
{
    if (!hay || !needle || !*needle) return false;
    for (; *hay; hay++) {
        const wchar_t* h = hay;
        const char* n = needle;
        while (*h && *n) {
            wchar_t hc = *h;
            char nc = *n;
            if (hc >= L'A' && hc <= L'Z') hc = (wchar_t)(hc - L'A' + L'a');
            if (nc >= 'A' && nc <= 'Z') nc = (char)(nc - 'A' + 'a');
            if (hc != (wchar_t)(unsigned char)nc) break;
            h++;
            n++;
        }
        if (*n == '\0') return true;
    }
    return false;
}

static bool IsVirtualAdapter(const IP_ADAPTER_ADDRESSES* aa, DWORD ipHost)
{
    if (!aa) return true;
    if (aa->IfType == IF_TYPE_TUNNEL ||
        aa->IfType == IF_TYPE_PROP_VIRTUAL ||
        aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
        return true;
    }
    // 100.64.0.0/10 (CGNAT / Tailscale)
    if ((ipHost & 0xFFC00000u) == 0x64400000u) return true;

    static const char* const kVirtTokens[] = {
        "vEthernet", "Hyper-V", "WSL", "VMware", "VirtualBox", "Host-Only",
        "Tailscale", "WireGuard", "ZeroTier", "TAP-", "Wintun", "Radmin",
        "Hamachi", "Clash", "Mihomo", "Sing-box", "Npcap", "Bluetooth",
        "Loopback", "Pseudo", "Virtual", "VPN", "Tunnel", "OpenVPN"
    };
    for (size_t i = 0; i < sizeof(kVirtTokens) / sizeof(kVirtTokens[0]); i++) {
        if (WideContainsAsciiI(aa->FriendlyName, kVirtTokens[i]) ||
            WideContainsAsciiI(aa->Description, kVirtTokens[i])) {
            return true;
        }
    }
    return false;
}

static void RefreshLanAdaptersLocked()
{
    DWORD now = GetTickCount();
    if (g_lanCacheValid && (DWORD)(now - g_lanCacheTick) < 5000u) return;

    if (!g_pfnGetAdaptersAddresses) {
        HMODULE hIp = GetModuleHandleA("iphlpapi.dll");
        if (!hIp) hIp = LoadLibraryA("iphlpapi.dll");
        if (hIp) {
            g_pfnGetAdaptersAddresses = (PFN_GetAdaptersAddresses)GetProcAddress(hIp, "GetAdaptersAddresses");
        }
        if (!g_pfnGetAdaptersAddresses) return;
    }

    ULONG bufLen = 16384;
    IP_ADAPTER_ADDRESSES* addrs = NULL;
    ULONG ret = ERROR_BUFFER_OVERFLOW;
    const ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS |
                        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    for (int attempt = 0; attempt < 3; attempt++) {
        if (bufLen > 1024u * 1024u) break;
        addrs = (IP_ADAPTER_ADDRESSES*)HeapAlloc(GetProcessHeap(), 0, bufLen);
        if (!addrs) break;
        ret = g_pfnGetAdaptersAddresses(AF_INET, flags, NULL, addrs, &bufLen);
        if (ret == ERROR_SUCCESS) break;
        HeapFree(GetProcessHeap(), 0, addrs);
        addrs = NULL;
        if (ret != ERROR_BUFFER_OVERFLOW) break;
    }
    if (ret != ERROR_SUCCESS || !addrs) return;

    int count = 0;
    for (IP_ADAPTER_ADDRESSES* aa = addrs; aa && count < LAN_MAX_ADAPTERS; aa = aa->Next) {
        if (aa->OperStatus != IfOperStatusUp) continue;
        if (aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;

        bool hasGw = (aa->FirstGatewayAddress != NULL);
        for (IP_ADAPTER_UNICAST_ADDRESS* ua = aa->FirstUnicastAddress;
             ua && count < LAN_MAX_ADAPTERS; ua = ua->Next) {
            if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET) continue;
            DWORD ipNet = ((const sockaddr_in*)ua->Address.lpSockaddr)->sin_addr.s_addr;
            DWORD ipHost = Swap32(ipNet);
            if (ipHost == 0 || (ipHost >> 24) == 127u) continue;

            UINT8 prefix = ua->OnLinkPrefixLength;
            DWORD bcastNet = 0;
            if (prefix >= 1 && prefix <= 30) {
                DWORD maskHost = 0xFFFFFFFFu << (32u - prefix);
                bcastNet = Swap32(ipHost | ~maskHost);
            }

            bool isVirt = IsVirtualAdapter(aa, ipHost);
            int score = 0;
            if (hasGw) score += 100;
            if (aa->IfType == IF_TYPE_ETHERNET_CSMACD) score += 40;
            else if (aa->IfType == IF_TYPE_IEEE80211) score += 30;
            // RFC1918 private LAN ranges
            if ((ipHost & 0xFFFF0000u) == 0xC0A80000u ||
                (ipHost & 0xFF000000u) == 0x0A000000u ||
                (ipHost & 0xFFF00000u) == 0xAC100000u) {
                score += 20;
            }
            // APIPA 169.254.0.0/16
            if ((ipHost & 0xFFFF0000u) == 0xA9FE0000u) score -= 300;
            if (isVirt) score -= 200;
            if (g_lanBindIpNet != 0 && ipNet == g_lanBindIpNet) score += 1000;

            LanAdapterInfo& info = g_lanAdapters[count++];
            info.ipNet = ipNet;
            info.bcastNet = bcastNet;
            info.prefixLen = prefix;
            info.score = score;
            info.isVirtual = isVirt;
            info.hasGateway = hasGw;
            info.name[0] = '\0';
            if (aa->FriendlyName) {
                WideCharToMultiByte(CP_ACP, 0, aa->FriendlyName, -1, info.name, sizeof(info.name), NULL, NULL);
                info.name[sizeof(info.name) - 1] = '\0';
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, addrs);

    // Insertion sort descending by score
    for (int i = 1; i < count; i++) {
        LanAdapterInfo key = g_lanAdapters[i];
        int j = i - 1;
        while (j >= 0 && g_lanAdapters[j].score < key.score) {
            g_lanAdapters[j + 1] = g_lanAdapters[j];
            j--;
        }
        g_lanAdapters[j + 1] = key;
    }

    g_lanAdapterCount = count;
    g_lanCacheValid = true;
    g_lanCacheTick = now;

    DWORD primaryIp = (count > 0) ? g_lanAdapters[0].ipNet : 0;
    if (primaryIp != g_lanLastLoggedPrimaryIp) {
        g_lanLastLoggedPrimaryIp = primaryIp;
        if (count == 0) {
            Log("LanNicFix: no active non-loopback IPv4 adapters found");
        } else {
            char ipStr[32], bcStr[32];
            FmtIPv4(g_lanAdapters[0].ipNet, ipStr, sizeof(ipStr));
            FmtIPv4(g_lanAdapters[0].bcastNet, bcStr, sizeof(bcStr));
            Log("LanNicFix: %d UP IPv4 adapters; primary=%s/%u bcast=%s (score=%d virt=%d gw=%d name='%s' filterVirt=%d)",
                count, ipStr, (unsigned)g_lanAdapters[0].prefixLen, bcStr,
                g_lanAdapters[0].score, g_lanAdapters[0].isVirtual ? 1 : 0,
                g_lanAdapters[0].hasGateway ? 1 : 0, g_lanAdapters[0].name, g_cfgLanFilterVirtual);
            for (int i = 1; i < count && i < 8; i++) {
                FmtIPv4(g_lanAdapters[i].ipNet, ipStr, sizeof(ipStr));
                Log("LanNicFix:   alt[%d]=%s/%u (score=%d virt=%d gw=%d name='%s')",
                    i, ipStr, (unsigned)g_lanAdapters[i].prefixLen,
                    g_lanAdapters[i].score, g_lanAdapters[i].isVirtual ? 1 : 0,
                    g_lanAdapters[i].hasGateway ? 1 : 0, g_lanAdapters[i].name);
            }
        }
    }
}

static __declspec(thread) hostent g_tlsHostent;
static __declspec(thread) char    g_tlsHostName[256];
static __declspec(thread) char*   g_tlsAliases[1];
static __declspec(thread) char*   g_tlsAddrList[LAN_MAX_ADAPTERS + 1];
static __declspec(thread) DWORD   g_tlsAddrs[LAN_MAX_ADAPTERS];

static hostent* WSAAPI HookedGetHostByName(const char* name)
{
    bool isLocal = (name == NULL || name[0] == '\0');
    char localHost[256] = {0};
    if (!isLocal && g_pfnGethostname) {
        if (g_pfnGethostname(localHost, (int)sizeof(localHost) - 1) == 0) {
            localHost[sizeof(localHost) - 1] = '\0';
            if (lstrcmpiA(name, localHost) == 0) {
                isLocal = true;
            }
        }
    }
    if (!isLocal) {
        return g_origGetHostByName ? g_origGetHostByName(name) : NULL;
    }

    DWORD selIps[LAN_MAX_ADAPTERS];
    int selCount = 0;

    EnterCriticalSection(&g_lanLock);
    RefreshLanAdaptersLocked();
    if (g_lanBindIpNet != 0) {
        bool foundBind = false;
        for (int i = 0; i < g_lanAdapterCount; i++) {
            if (g_lanAdapters[i].ipNet == g_lanBindIpNet) {
                selIps[selCount++] = g_lanAdapters[i].ipNet;
                foundBind = true;
                break;
            }
        }
        if (!foundBind && !g_lanWarnedMissingBindIp) {
            g_lanWarnedMissingBindIp = true;
            Log("LanNicFix: LanBindIP='%s' not found on any UP adapter, falling back to auto", g_cfgLanBindIP);
        }
    }
    if (selCount == 0 && g_cfgLanFilterVirtual) {
        for (int i = 0; i < g_lanAdapterCount && selCount < LAN_MAX_ADAPTERS; i++) {
            if (!g_lanAdapters[i].isVirtual) {
                selIps[selCount++] = g_lanAdapters[i].ipNet;
            }
        }
    }
    if (selCount == 0) {
        for (int i = 0; i < g_lanAdapterCount && selCount < LAN_MAX_ADAPTERS; i++) {
            selIps[selCount++] = g_lanAdapters[i].ipNet;
        }
    }
    LeaveCriticalSection(&g_lanLock);

    if (selCount == 0) {
        return g_origGetHostByName ? g_origGetHostByName(name) : NULL;
    }

    if (name && name[0]) {
        FmtBuf(g_tlsHostName, sizeof(g_tlsHostName), "%s", name);
    } else if (localHost[0]) {
        FmtBuf(g_tlsHostName, sizeof(g_tlsHostName), "%s", localHost);
    } else {
        FmtBuf(g_tlsHostName, sizeof(g_tlsHostName), "localhost");
    }
    g_tlsAliases[0] = NULL;
    for (int i = 0; i < selCount; i++) {
        g_tlsAddrs[i] = selIps[i];
        g_tlsAddrList[i] = (char*)&g_tlsAddrs[i];
    }
    g_tlsAddrList[selCount] = NULL;

    g_tlsHostent.h_name = g_tlsHostName;
    g_tlsHostent.h_aliases = g_tlsAliases;
    g_tlsHostent.h_addrtype = AF_INET;
    g_tlsHostent.h_length = 4;
    g_tlsHostent.h_addr_list = g_tlsAddrList;
    if (InterlockedIncrement(&g_lanGethostLogCount) <= 8) {
        char ipStr[32];
        FmtIPv4(selIps[0], ipStr, sizeof(ipStr));
        Log("LanNicFix: gethostbyname('%s') -> %d IP(s), primary=%s",
            g_tlsHostName, selCount, ipStr);
    }
    return &g_tlsHostent;
}

static int WSAAPI HookedBind(SOCKET s, const struct sockaddr* name, int namelen)
{
    if (!g_origBind) return SOCKET_ERROR;
    if (!name || namelen < (int)sizeof(sockaddr_in) || name->sa_family != AF_INET) {
        return g_origBind(s, name, namelen);
    }

    const sockaddr_in* sin = (const sockaddr_in*)name;
    WORD port = Swap16(sin->sin_port);
    DWORD reqIp = sin->sin_addr.s_addr;
    // Cover both LAN Lobby (8086..8093) and LAN Match P2P UDP sockets (base+8+slot = 8094..8106)
    bool isUdp = false;
    if (g_pfnGetsockopt) {
        int sockType = 0;
        int optLen = sizeof(sockType);
        if (g_pfnGetsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&sockType, &optLen) == 0 &&
            sockType == SOCK_DGRAM) {
            isUdp = true;
        }
    }
    bool isLanPort = isUdp && (port >= 8086 && port <= 8106);

    DWORD targetIp = reqIp;
    bool rewrote = false;

    if (isLanPort) {
        EnterCriticalSection(&g_lanLock);
        RefreshLanAdaptersLocked();
        DWORD preferredIp = 0;
        if (g_lanBindIpNet != 0) {
            for (int i = 0; i < g_lanAdapterCount; i++) {
                if (g_lanAdapters[i].ipNet == g_lanBindIpNet) {
                    preferredIp = g_lanBindIpNet;
                    break;
                }
            }
        }
        if (preferredIp == 0) {
            for (int i = 0; i < g_lanAdapterCount; i++) {
                if (!g_cfgLanFilterVirtual || !g_lanAdapters[i].isVirtual) {
                    preferredIp = g_lanAdapters[i].ipNet;
                    break;
                }
            }
            if (preferredIp == 0 && g_lanAdapterCount > 0) {
                preferredIp = g_lanAdapters[0].ipNet;
            }
        }

        bool reqIsVirtual = false;
        bool reqIsKnownUp = false;
        for (int i = 0; i < g_lanAdapterCount; i++) {
            if (g_lanAdapters[i].ipNet == reqIp) {
                reqIsKnownUp = true;
                reqIsVirtual = g_lanAdapters[i].isVirtual;
                break;
            }
        }
        LeaveCriticalSection(&g_lanLock);

        bool reqIsLoopback = ((Swap32(reqIp) >> 24) == 127u);
        bool shouldRewrite = false;
        if (preferredIp != 0 && reqIp != preferredIp) {
            if (g_lanBindIpNet != 0 && preferredIp == g_lanBindIpNet) shouldRewrite = true;
            else if (reqIp == 0 || reqIsLoopback) shouldRewrite = true;
            else if (g_cfgLanFilterVirtual && reqIsVirtual) shouldRewrite = true;
            else if (!reqIsKnownUp) shouldRewrite = true;
        }
        if (shouldRewrite) {
            targetIp = preferredIp;
            rewrote = true;
        }
    }

    sockaddr_in mod = *sin;
    mod.sin_addr.s_addr = targetIp;
    int r = g_origBind(s, (const sockaddr*)&mod, (int)sizeof(mod));
    int wsaErr = (r == SOCKET_ERROR && g_pfnWSAGetLastError) ? g_pfnWSAGetLastError() : 0;

    if (r == SOCKET_ERROR && rewrote && wsaErr == WSAEADDRNOTAVAIL) {
        r = g_origBind(s, name, namelen);
        wsaErr = (r == SOCKET_ERROR && g_pfnWSAGetLastError) ? g_pfnWSAGetLastError() : 0;
        rewrote = false;
        targetIp = reqIp;
    }

    if (isLanPort || InterlockedIncrement(&g_lanBindLogCount) <= 12) {
        char reqStr[32], tgtStr[32];
        FmtIPv4(reqIp, reqStr, sizeof(reqStr));
        FmtIPv4(targetIp, tgtStr, sizeof(tgtStr));
        Log("LanNicFix: bind(%s:%u -> %s:%u, rewrite=%d) ret=%d wsaErr=%d",
            reqStr, (unsigned)port, tgtStr, (unsigned)port, rewrote ? 1 : 0, r, wsaErr);
    }
    if (r == SOCKET_ERROR && g_pfnWSASetLastError) {
        g_pfnWSASetLastError(wsaErr);
    }
    return r;
}

// ---------------------------------------------------------------------------
// Feature 17: LanExtRule (Corona Mod Extended Rules in LAN + UDP Sideband Sync)
//   - Manages EnhancerCorona.dll's 5 custom rules (g_ruleValues vector) in LAN
//     lobbies via RA3Fix.ini, AptCli EXTRULE commands, and 48B "RA3EXTR1" UDP
//     sideband packets piggybacked on LAN UDP 8086..8093 broadcasts.
//   - Acquires EnhancerCorona.dll's internal std::mutex (RVA 0x47345C) around
//     g_ruleValues reads/writes, performs all-or-nothing 5-slot SSO updates,
//     and invokes syncSW (0x1932C0) + syncPVE (0x19AC60) after unlock.
//   - Deterministic convergence: monotonic seq + higher-IP tie-breaker; TX is
//     strictly gated on local appliedSeq == seq; never mutates at frame > 0.
// ---------------------------------------------------------------------------
#pragma pack(push, 1)
struct LanExtRulePacket {
    char  magic[8];        // "RA3EXTR1"
    DWORD seq;             // monotonic sequence
    DWORD flags;           // bit0=DisableSW, bit1=CoronaPVE, bit2=ScatterOre
    char  cheatMult[12];   // null-terminated ASCII e.g. "1.0"
    char  aiCheatMult[12]; // null-terminated ASCII e.g. "-1.0"
    DWORD originatorIp;    // canonical originator IPv4 (network byte order; 0 => fallback to srcIpNet)
    DWORD crc32;           // exact SAGE sub_92F110 rolling checksum over [0..43]
};
#pragma pack(pop)
static_assert(sizeof(LanExtRulePacket) == 48, "LanExtRulePacket must be 48 bytes");

struct ExtRuleState {
    DWORD seq;
    DWORD appliedSeq;
    DWORD originatorIp;    // network byte order (0 = local primary LAN IP)
    int   disableSW;
    int   coronaPVE;
    int   scatterOre;
    char  cheatMult[12];
    char  aiCheatMult[12];
    bool  active;
    bool  isOriginator;
};

static CRITICAL_SECTION g_extRuleLock;
static CRITICAL_SECTION g_extRuleApplyLock;
static ExtRuleState     g_extRule = { 0, 0, 0, 0, 0, 0, "1.0", "-1.0", false, false };
static volatile LONG    g_extRuleDirty = 0;
static DWORD            g_extRuleLastPollTick = 0;
static DWORD            g_extRuleLastTxTick = 0;
static DWORD            g_extRuleLastTxSeq = 0;
static DWORD            g_extRuleLastRxSeq = 0;
static DWORD            g_extRuleLastRxIp = 0;
static volatile LONG    g_extRuleThreadStarted = 0;
static volatile LONG    g_extRuleStop = 0;
// Dedicated sideband UDP port outside RA3 LAN lobby (8086..8093) AND LAN match P2P (8094..8106)
static const WORD       RA3_EXT_RULE_SIDEBAND_PORT = 18095;
static HMODULE          g_enhVerifiedMod = NULL;
static bool             g_enhAbiMismatchLogged = false;

typedef int  (__cdecl *CoronaMtxFn)(void* mtx);
typedef void (__cdecl *CoronaSyncFn)(void);

static bool VerifyEnhancerCoronaAbi(HMODULE hEnh)
{
    if (!hEnh) return false;
    if (hEnh == g_enhVerifiedMod) return true;
    BYTE* enhBase = (BYTE*)hEnh;
    static const BYTE sigLock[8]    = { 0x55, 0x8B, 0xEC, 0x6A, 0x00, 0xFF, 0x75, 0x08 };
    static const BYTE sigUnlock[8]  = { 0x55, 0x8B, 0xEC, 0x51, 0x8B, 0x4D, 0x08, 0x83 };
    static const BYTE sigSyncSW[6]  = { 0x83, 0xEC, 0x08, 0x8D, 0x04, 0x24 };
    static const BYTE sigSyncPVE[6] = { 0x83, 0xEC, 0x08, 0x8D, 0x04, 0x24 };
    bool ok = false;
    __try {
        ok = (memcmp(enhBase + 0x002E3D15, sigLock,    sizeof(sigLock))    == 0) &&
             (memcmp(enhBase + 0x002E3D79, sigUnlock,  sizeof(sigUnlock))  == 0) &&
             (memcmp(enhBase + 0x001932C0, sigSyncSW,  sizeof(sigSyncSW))  == 0) &&
             (memcmp(enhBase + 0x0019AC60, sigSyncPVE, sizeof(sigSyncPVE)) == 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = false;
    }
    if (ok) {
        g_enhVerifiedMod = hEnh;
    } else if (!g_enhAbiMismatchLogged) {
        g_enhAbiMismatchLogged = true;
        Log("LanExtRule: EnhancerCorona.dll ABI signature mismatch (base=%p), disabling memory writes", enhBase);
    }
    return ok;
}

static DWORD GetPrimaryLanIpNet()
{
    DWORD ip = 0;
    EnterCriticalSection(&g_lanLock);
    RefreshLanAdaptersLocked();
    if (g_lanBindIpNet != 0) {
        for (int i = 0; i < g_lanAdapterCount; i++) {
            if (g_lanAdapters[i].ipNet == g_lanBindIpNet) {
                ip = g_lanBindIpNet;
                break;
            }
        }
    }
    if (ip == 0) {
        for (int i = 0; i < g_lanAdapterCount; i++) {
            if (!g_cfgLanFilterVirtual || !g_lanAdapters[i].isVirtual) {
                ip = g_lanAdapters[i].ipNet;
                break;
            }
        }
        if (ip == 0 && g_lanAdapterCount > 0) {
            ip = g_lanAdapters[0].ipNet;
        }
    }
    LeaveCriticalSection(&g_lanLock);
    return ip;
}

static int GetLanBroadcastTargets(DWORD* outTargets, int maxTargets)
{
    if (!outTargets || maxTargets <= 0) return 0;
    int count = 0;
    EnterCriticalSection(&g_lanLock);
    RefreshLanAdaptersLocked();
    if (g_lanBindIpNet != 0) {
        for (int i = 0; i < g_lanAdapterCount; i++) {
            if (g_lanAdapters[i].ipNet == g_lanBindIpNet && g_lanAdapters[i].bcastNet != 0) {
                outTargets[count++] = g_lanAdapters[i].bcastNet;
                break;
            }
        }
    }
    if (count == 0) {
        for (int i = 0; i < g_lanAdapterCount && count < maxTargets; i++) {
            if (g_cfgLanFilterVirtual && g_lanAdapters[i].isVirtual) continue;
            DWORD bc = g_lanAdapters[i].bcastNet;
            if (bc == 0) continue;
            bool dup = false;
            for (int j = 0; j < count; j++) {
                if (outTargets[j] == bc) { dup = true; break; }
            }
            if (!dup) outTargets[count++] = bc;
        }
        if (count == 0 && !g_cfgLanFilterVirtual && g_lanAdapterCount > 0 && g_lanAdapters[0].bcastNet != 0) {
            outTargets[count++] = g_lanAdapters[0].bcastNet;
        }
    }
    LeaveCriticalSection(&g_lanLock);
    if (count == 0) {
        outTargets[count++] = INADDR_BROADCAST;
    }
    return count;
}

static DWORD SageCrc32(const BYTE* data, int len)
{
    DWORD crc = 0;
    for (int i = 0; i < len; i++) {
        DWORD hib = (crc >> 31) & 1u;
        crc = ((crc << 1) + hib + (DWORD)data[i]);
    }
    return crc;
}

static bool IsValidRuleNumStr(const char* s, int maxLen)
{
    if (!s || !s[0]) return false;
    int len = 0;
    bool hasDigit = false;
    bool hasDot = false;
    for (int i = 0; s[i]; i++) {
        char c = s[i];
        len++;
        if (len > maxLen) return false;
        if (c >= '0' && c <= '9') {
            hasDigit = true;
        } else if (c == '.') {
            if (hasDot) return false;
            hasDot = true;
        } else if (c == '-' || c == '+') {
            if (i != 0) return false;
        } else {
            return false;
        }
    }
    return hasDigit;
}

static bool ParseStrictBoolArg(const char* v, int* outVal)
{
    if (!v || !outVal) return false;
    if (lstrcmpA(v, "0") == 0 || _stricmp(v, "false") == 0) {
        *outVal = 0;
        return true;
    }
    if (lstrcmpA(v, "1") == 0 || _stricmp(v, "true") == 0) {
        *outVal = 1;
        return true;
    }
    return false;
}

static void InitExtRuleFromConfig()
{
    EnterCriticalSection(&g_extRuleLock);
    g_extRule.disableSW  = g_cfgExtDisableSW ? 1 : 0;
    g_extRule.coronaPVE  = g_cfgExtCoronaPVE ? 1 : 0;
    g_extRule.scatterOre = g_cfgExtScatterOre ? 1 : 0;
    if (IsValidRuleNumStr(g_cfgExtCheatMult, 11)) {
        lstrcpynA(g_extRule.cheatMult, g_cfgExtCheatMult, sizeof(g_extRule.cheatMult));
    } else {
        lstrcpynA(g_extRule.cheatMult, "1.0", sizeof(g_extRule.cheatMult));
    }
    if (IsValidRuleNumStr(g_cfgExtAICheatMult, 11)) {
        lstrcpynA(g_extRule.aiCheatMult, g_cfgExtAICheatMult, sizeof(g_extRule.aiCheatMult));
    } else {
        lstrcpynA(g_extRule.aiCheatMult, "-1.0", sizeof(g_extRule.aiCheatMult));
    }
    bool nonDefault = (g_extRule.disableSW != 0) || (g_extRule.coronaPVE != 0) ||
                      (g_extRule.scatterOre != 0) ||
                      (lstrcmpA(g_extRule.cheatMult, "1.0") != 0) ||
                      (lstrcmpA(g_extRule.aiCheatMult, "-1.0") != 0);
    g_extRule.active = nonDefault;
    g_extRule.isOriginator = nonDefault;
    g_extRule.seq = nonDefault ? 1u : 0u;
    g_extRule.appliedSeq = 0u;
    g_extRule.originatorIp = 0u;
    if (nonDefault) InterlockedExchange(&g_extRuleDirty, 1);
    LeaveCriticalSection(&g_extRuleLock);
}

static bool ReadMsvcStdStringSafe(const BYTE* strObj, char* outBuf, size_t outCap)
{
    if (!strObj || !outBuf || outCap == 0) return false;
    outBuf[0] = '\0';
    __try {
        DWORD len = *(const DWORD*)(strObj + 0x10);
        DWORD cap = *(const DWORD*)(strObj + 0x14);
        if (cap > 4096 || len > cap) return false;
        const char* src = (cap <= 15) ? (const char*)strObj : *(const char* const*)strObj;
        if (!src) return false;
        size_t copyLen = (len < outCap - 1) ? (size_t)len : (outCap - 1);
        memcpy(outBuf, src, copyLen);
        outBuf[copyLen] = '\0';
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        outBuf[0] = '\0';
        return false;
    }
}

static bool CanWriteMsvcStdStringSafe(const BYTE* strObj, const char* val)
{
    if (!strObj || !val) return false;
    size_t slen = strlen(val);
    if (slen > 15) return false;
    __try {
        DWORD curLen = *(const DWORD*)(strObj + 0x10);
        DWORD cap    = *(const DWORD*)(strObj + 0x14);
        if (cap > 4096 || curLen > cap || slen > cap) return false;
        const char* dst = (cap <= 15) ? (const char*)strObj : *(const char* const*)strObj;
        return dst != NULL;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool WriteMsvcStdStringSafe(BYTE* strObj, const char* val, bool* changedOut)
{
    if (changedOut) *changedOut = false;
    if (!strObj || !val) return false;
    size_t slen = strlen(val);
    if (slen > 15) return false;
    __try {
        DWORD curLen = *(DWORD*)(strObj + 0x10);
        DWORD cap    = *(DWORD*)(strObj + 0x14);
        if (cap > 4096 || curLen > cap) return false;
        char* dst = (cap <= 15) ? (char*)strObj : *(char**)strObj;
        if (!dst || slen > cap) return false;
        if (curLen == (DWORD)slen && memcmp(dst, val, slen) == 0 && dst[slen] == '\0') {
            return true;
        }
        memcpy(dst, val, slen);
        dst[slen] = '\0';
        *(DWORD*)(strObj + 0x10) = (DWORD)slen;
        if (changedOut) *changedOut = true;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool ApplyExtRulesToEnhancer(bool logAlways)
{
    DWORD frame = 0, mode = 0;
    if (!TryGetGameFrameAndMode(&frame, &mode) || frame > 0) return false; // Fail-closed: never mutate mid-match or if unreadable

    HMODULE hEnh = GetModuleHandleA("EnhancerCorona.dll");
    if (!VerifyEnhancerCoronaAbi(hEnh)) return false;
    BYTE* enhBase = (BYTE*)hEnh;

    // Serialize snapshot -> Enhancer write -> syncSW/syncPVE -> appliedSeq commit
    // so concurrent Present/recvfrom threads can never overwrite newer rules with a stale snapshot.
    EnterCriticalSection(&g_extRuleApplyLock);

    if (!TryGetGameFrameAndMode(&frame, &mode) || frame > 0) {
        LeaveCriticalSection(&g_extRuleApplyLock);
        return false;
    }

    ExtRuleState st;
    EnterCriticalSection(&g_extRuleLock);
    st = g_extRule;
    LeaveCriticalSection(&g_extRuleLock);

    CoronaMtxFn mtxLock   = (CoronaMtxFn)(enhBase + 0x002E3D15);
    CoronaMtxFn mtxUnlock = (CoronaMtxFn)(enhBase + 0x002E3D79);
    void* coronaMtx       = (void*)(enhBase + 0x0047345C);

    bool ok = false;
    bool anyChanged = false;
    DWORD count = 0;
    bool locked = false;

    __try {
        if (mtxLock(coronaMtx) == 0) {
            locked = true;
            DWORD vecBegin   = *(DWORD*)(enhBase + 0x0047A774);
            DWORD vecEnd     = *(DWORD*)(enhBase + 0x0047A778);
            DWORD idxCheat   = *(DWORD*)(enhBase + 0x00473050);
            DWORD idxAICheat = *(DWORD*)(enhBase + 0x00473054);
            DWORD idxSW      = *(DWORD*)(enhBase + 0x00473418);
            DWORD idxPVE     = *(DWORD*)(enhBase + 0x004734B4);
            DWORD idxOre     = *(DWORD*)(enhBase + 0x0047361C);

            if (vecBegin != 0 && vecEnd > vecBegin && ((vecEnd - vecBegin) % 24) == 0) {
                count = (vecEnd - vecBegin) / 24;
                if (count >= 5 && count <= 256 &&
                    idxCheat < count && idxAICheat < count && idxSW < count && idxPVE < count && idxOre < count) {
                    BYTE* arr = (BYTE*)vecBegin;
                    const char* sSW  = st.disableSW  ? "1" : "0";
                    const char* sPVE = st.coronaPVE  ? "1" : "0";
                    const char* sOre = st.scatterOre ? "1" : "0";
                    // All-or-nothing pre-validation before mutating any slot
                    if (CanWriteMsvcStdStringSafe(arr + idxCheat   * 24, st.cheatMult) &&
                        CanWriteMsvcStdStringSafe(arr + idxAICheat * 24, st.aiCheatMult) &&
                        CanWriteMsvcStdStringSafe(arr + idxSW      * 24, sSW) &&
                        CanWriteMsvcStdStringSafe(arr + idxPVE     * 24, sPVE) &&
                        CanWriteMsvcStdStringSafe(arr + idxOre     * 24, sOre)) {
                        bool c0 = false, c1 = false, c2 = false, c3 = false, c4 = false;
                        bool wOk = true;
                        wOk &= WriteMsvcStdStringSafe(arr + idxCheat   * 24, st.cheatMult, &c0);
                        wOk &= WriteMsvcStdStringSafe(arr + idxAICheat * 24, st.aiCheatMult, &c1);
                        wOk &= WriteMsvcStdStringSafe(arr + idxSW      * 24, sSW, &c2);
                        wOk &= WriteMsvcStdStringSafe(arr + idxPVE     * 24, sPVE, &c3);
                        wOk &= WriteMsvcStdStringSafe(arr + idxOre     * 24, sOre, &c4);
                        ok = wOk;
                        anyChanged = (c0 || c1 || c2 || c3 || c4);
                    }
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = false;
    }
    if (locked) {
        __try { mtxUnlock(coronaMtx); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }

    if (ok) {
        // Refresh EnhancerCorona cached globals g_cachedSW (0x47A71C) & g_cachedPVE (0x47A7A4)
        // AFTER releasing coronaMtx (syncSW/syncPVE acquire coronaMtx internally).
        __try {
            CoronaSyncFn syncSW  = (CoronaSyncFn)(enhBase + 0x001932C0);
            CoronaSyncFn syncPVE = (CoronaSyncFn)(enhBase + 0x0019AC60);
            syncSW();
            syncPVE();
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            ok = false;
        }
    }

    if (ok) {
        EnterCriticalSection(&g_extRuleLock);
        if (g_extRule.seq == st.seq) {
            g_extRule.appliedSeq = st.seq;
        } else {
            // A newer state arrived mid-apply; ensure Poll re-applies immediately.
            InterlockedExchange(&g_extRuleDirty, 1);
        }
        LeaveCriticalSection(&g_extRuleLock);
    }

    LeaveCriticalSection(&g_extRuleApplyLock);

    if (ok) {
        if (anyChanged || logAlways) {
            Log("LanExtRule: applied seq=%u sw=%d pve=%d ore=%d cheat=%s ai=%s (enhBase=%p count=%u)",
                st.seq, st.disableSW, st.coronaPVE, st.scatterOre,
                st.cheatMult, st.aiCheatMult, enhBase, count);
        }
    } else if (logAlways) {
        Log("LanExtRule: apply deferred/failed seq=%u (enhBase=%p count=%u)", st.seq, enhBase, count);
    }
    return ok;
}

static EnhancerExtRuleSnapshot g_cachedExtRuleSnap = {};

static void ReadEnhancerExtRuleSnapshot(EnhancerExtRuleSnapshot* out, DWORD frame)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));

    ExtRuleState st;
    EnterCriticalSection(&g_extRuleLock);
    st = g_extRule;
    LeaveCriticalSection(&g_extRuleLock);

    if (!g_cfgLanExtRule) {
        out->active     = st.active;
        out->seq        = st.seq;
        out->appliedSeq = st.appliedSeq;
        return;
    }

    // Never acquire EnhancerCorona's mutex on the render thread mid-match (frame > 0):
    // return the cached lobby snapshot only if its seq/appliedSeq still matches live state.
    if (frame > 0) {
        *out = g_cachedExtRuleSnap;
        if (g_cachedExtRuleSnap.seq != st.seq || g_cachedExtRuleSnap.appliedSeq != st.appliedSeq) {
            out->liveOk = false;
        }
        out->active     = st.active;
        out->seq        = st.seq;
        out->appliedSeq = st.appliedSeq;
        return;
    }

    out->active     = st.active;
    out->seq        = st.seq;
    out->appliedSeq = st.appliedSeq;

    HMODULE hEnh = GetModuleHandleA("EnhancerCorona.dll");
    if (!hEnh) return;
    out->enhLoaded = true;
    if (!VerifyEnhancerCoronaAbi(hEnh)) return;
    out->abiOk = true;

    BYTE* enhBase = (BYTE*)hEnh;
    CoronaMtxFn mtxLock   = (CoronaMtxFn)(enhBase + 0x002E3D15);
    CoronaMtxFn mtxUnlock = (CoronaMtxFn)(enhBase + 0x002E3D79);
    void* coronaMtx       = (void*)(enhBase + 0x0047345C);

    bool ok = false;
    bool locked = false;

    __try {
        if (mtxLock(coronaMtx) == 0) {
            locked = true;
            DWORD vecBegin   = *(DWORD*)(enhBase + 0x0047A774);
            DWORD vecEnd     = *(DWORD*)(enhBase + 0x0047A778);
            DWORD idxCheat   = *(DWORD*)(enhBase + 0x00473050);
            DWORD idxAICheat = *(DWORD*)(enhBase + 0x00473054);
            DWORD idxSW      = *(DWORD*)(enhBase + 0x00473418);
            DWORD idxPVE     = *(DWORD*)(enhBase + 0x004734B4);
            DWORD idxOre     = *(DWORD*)(enhBase + 0x0047361C);
            out->cachedSW    = *(DWORD*)(enhBase + 0x0047A71C);
            out->cachedPVE   = *(DWORD*)(enhBase + 0x0047A7A4);
            if (vecBegin != 0 && vecEnd > vecBegin && ((vecEnd - vecBegin) % 24) == 0) {
                out->count = (vecEnd - vecBegin) / 24;
                if (out->count >= 5 && out->count <= 256 &&
                    idxCheat < out->count && idxAICheat < out->count &&
                    idxSW < out->count && idxPVE < out->count && idxOre < out->count) {
                    const BYTE* arr = (const BYTE*)vecBegin;
                    bool r1 = ReadMsvcStdStringSafe(arr + idxCheat   * 24, out->vCheat, sizeof(out->vCheat));
                    bool r2 = ReadMsvcStdStringSafe(arr + idxAICheat * 24, out->vAI,    sizeof(out->vAI));
                    bool r3 = ReadMsvcStdStringSafe(arr + idxSW      * 24, out->vSW,    sizeof(out->vSW));
                    bool r4 = ReadMsvcStdStringSafe(arr + idxPVE     * 24, out->vPVE,   sizeof(out->vPVE));
                    bool r5 = ReadMsvcStdStringSafe(arr + idxOre     * 24, out->vOre,   sizeof(out->vOre));
                    ok = (r1 && r2 && r3 && r4 && r5);
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = false;
    }
    if (locked) {
        __try { mtxUnlock(coronaMtx); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    out->liveOk = ok;
    if (ok) {
        g_cachedExtRuleSnap = *out;
    }
}

static void LogEnhancerExtRuleStatus()
{
    DWORD frame = 0, mode = 0;
    GetGameFrameAndMode(&frame, &mode);
    EnhancerExtRuleSnapshot snap;
    ReadEnhancerExtRuleSnapshot(&snap, frame);
    if (!snap.enhLoaded) {
        Log("LanExtRule STATUS: EnhancerCorona.dll not loaded");
        return;
    }
    if (!snap.abiOk) {
        Log("LanExtRule STATUS: EnhancerCorona.dll ABI mismatch");
        return;
    }
    if (!snap.liveOk) {
        Log("LanExtRule STATUS: g_ruleValues not initialized (count=%u)", snap.count);
        return;
    }

    Log("LanExtRule STATUS: live EnhancerCorona.dll sw=%s(cache=%u) pve=%s(cache=%u) ore=%s cheat=%s ai=%s (count=%u active=%d seq=%u appliedSeq=%u)",
        snap.vSW, snap.cachedSW, snap.vPVE, snap.cachedPVE, snap.vOre, snap.vCheat, snap.vAI,
        snap.count, snap.active ? 1 : 0, snap.seq, snap.appliedSeq);
}

static void PollLanExtRuleFromPresent()
{
    DWORD frame = 0, mode = 0;
    if (!TryGetGameFrameAndMode(&frame, &mode) || frame > 0) return;

    DWORD now = GetTickCount();
    bool dirty = (InterlockedExchange(&g_extRuleDirty, 0) != 0);
    if (!dirty && (DWORD)(now - g_extRuleLastPollTick) < 500) return;
    g_extRuleLastPollTick = now;

    bool active = false;
    EnterCriticalSection(&g_extRuleLock);
    active = g_extRule.active;
    LeaveCriticalSection(&g_extRuleLock);

    if (active || dirty) {
        if (!ApplyExtRulesToEnhancer(false) && dirty) {
            InterlockedExchange(&g_extRuleDirty, 1);
        }
    }
}

static bool HandleAptCliExtRule(const char* args)
{
    if (!args || !args[0] || _stricmp(args, "STATUS") == 0) {
        LogEnhancerExtRuleStatus();
        return true;
    }
    if (!g_cfgLanExtRule) {
        Log("LanExtRule: rejected EXTRULE because LanExtRule=0 in RA3Fix.ini");
        return false;
    }
    DWORD frame = 0, mode = 0;
    if (!TryGetGameFrameAndMode(&frame, &mode) || frame > 0) {
        Log("LanExtRule: rejected EXTRULE while frame=%u > 0 or GameLogic unreadable (lockstep safety)", frame);
        return false;
    }
    if (_stricmp(args, "RESET") == 0) {
        DWORD selfIp = GetPrimaryLanIpNet();
        EnterCriticalSection(&g_extRuleLock);
        g_extRule.disableSW = 0;
        g_extRule.coronaPVE = 0;
        g_extRule.scatterOre = 0;
        lstrcpynA(g_extRule.cheatMult, "1.0", sizeof(g_extRule.cheatMult));
        lstrcpynA(g_extRule.aiCheatMult, "-1.0", sizeof(g_extRule.aiCheatMult));
        g_extRule.seq++;
        g_extRule.originatorIp = selfIp;
        g_extRule.active = true; // broadcast reset to peers too (once applied locally)
        g_extRule.isOriginator = true;
        LeaveCriticalSection(&g_extRuleLock);
        InterlockedExchange(&g_extRuleDirty, 1);
        return ApplyExtRulesToEnhancer(true);
    }

    char buf[256];
    if (strlen(args) >= sizeof(buf)) {
        Log("LanExtRule: rejected overlong EXTRULE args (len >= %u)", (unsigned)sizeof(buf));
        return false;
    }
    lstrcpynA(buf, args, sizeof(buf));
    DWORD selfIp = GetPrimaryLanIpNet();
    bool any = false;
    bool invalid = false;
    EnterCriticalSection(&g_extRuleLock);
    ExtRuleState tmp = g_extRule;
    char* p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',' || *p == ';' || *p == '|') p++;
        if (!*p) break;
        char* tok = p;
        while (*p && *p != ' ' && *p != '\t' && *p != ',' && *p != ';' && *p != '|') p++;
        if (*p) *p++ = '\0';
        char* eq = strchr(tok, '=');
        if (!eq) { invalid = true; continue; }
        *eq = '\0';
        const char* k = tok;
        const char* v = eq + 1;
        int bv = 0;
        if (_stricmp(k, "DisableSuperWeapon") == 0 || _stricmp(k, "SW") == 0) {
            if (ParseStrictBoolArg(v, &bv)) { tmp.disableSW = bv; any = true; }
            else invalid = true;
        } else if (_stricmp(k, "CoronaPVE") == 0 || _stricmp(k, "PVE") == 0) {
            if (ParseStrictBoolArg(v, &bv)) { tmp.coronaPVE = bv; any = true; }
            else invalid = true;
        } else if (_stricmp(k, "ScatterOre") == 0 || _stricmp(k, "Ore") == 0) {
            if (ParseStrictBoolArg(v, &bv)) { tmp.scatterOre = bv; any = true; }
            else invalid = true;
        } else if (_stricmp(k, "CheatMultiplier") == 0 || _stricmp(k, "Cheat") == 0) {
            if (IsValidRuleNumStr(v, 11)) {
                lstrcpynA(tmp.cheatMult, v, sizeof(tmp.cheatMult));
                any = true;
            } else {
                invalid = true;
            }
        } else if (_stricmp(k, "AICheatMultiplier") == 0 || _stricmp(k, "AICheat") == 0) {
            if (IsValidRuleNumStr(v, 11)) {
                lstrcpynA(tmp.aiCheatMult, v, sizeof(tmp.aiCheatMult));
                any = true;
            } else {
                invalid = true;
            }
        } else {
            invalid = true;
        }
    }
    if (any && !invalid) {
        tmp.seq++;
        tmp.originatorIp = selfIp;
        tmp.active = true;
        tmp.isOriginator = true;
        g_extRule = tmp;
    }
    LeaveCriticalSection(&g_extRuleLock);

    if (any && !invalid) {
        InterlockedExchange(&g_extRuleDirty, 1);
        return ApplyExtRulesToEnhancer(true);
    } else {
        Log("LanExtRule: rejected/unrecognized EXTRULE args='%s'", args);
        return false;
    }
}

static void BuildExtRulePacket(const ExtRuleState& st, LanExtRulePacket* pkt)
{
    memset(pkt, 0, sizeof(*pkt));
    memcpy(pkt->magic, "RA3EXTR1", 8);
    pkt->seq = st.seq;
    pkt->flags = (st.disableSW ? 1u : 0u) | (st.coronaPVE ? 2u : 0u) | (st.scatterOre ? 4u : 0u);
    lstrcpynA(pkt->cheatMult, st.cheatMult, sizeof(pkt->cheatMult));
    lstrcpynA(pkt->aiCheatMult, st.aiCheatMult, sizeof(pkt->aiCheatMult));
    pkt->originatorIp = st.originatorIp;
    pkt->crc32 = SageCrc32((const BYTE*)pkt, 44);
}

static void MaybeBroadcastExtRule(SOCKET s, const sockaddr_in* dst)
{
    if (!g_cfgLanExtRule || !g_origSendto || !dst) return;
    DWORD frame = 0, mode = 0;
    if (!TryGetGameFrameAndMode(&frame, &mode) || frame > 0) return;

    DWORD now = GetTickCount();
    DWORD fallbackSelfIp = GetPrimaryLanIpNet();
    if (fallbackSelfIp == 0 && g_pfnGetsockname) {
        sockaddr_in localAddr;
        int localLen = sizeof(localAddr);
        memset(&localAddr, 0, sizeof(localAddr));
        if (g_pfnGetsockname(s, (sockaddr*)&localAddr, &localLen) == 0 &&
            localAddr.sin_family == AF_INET) {
            fallbackSelfIp = localAddr.sin_addr.s_addr;
        }
    }

    ExtRuleState st;
    bool shouldSend = false;
    EnterCriticalSection(&g_extRuleLock);
    if (g_extRule.isOriginator && g_extRule.originatorIp == 0 && fallbackSelfIp != 0) {
        g_extRule.originatorIp = fallbackSelfIp;
    }
    st = g_extRule;
    // Never advertise rules until this peer has verified local application of st.seq
    if (st.active && st.isOriginator && st.appliedSeq == st.seq && st.seq > 0) {
        if (st.seq != g_extRuleLastTxSeq || (DWORD)(now - g_extRuleLastTxTick) >= 1500) {
            g_extRuleLastTxTick = now;
            g_extRuleLastTxSeq = st.seq;
            shouldSend = true;
        }
    }
    LeaveCriticalSection(&g_extRuleLock);
    if (!shouldSend) return;

    LanExtRulePacket pkt;
    BuildExtRulePacket(st, &pkt);

    g_origSendto(s, (const char*)&pkt, (int)sizeof(pkt), 0, (const sockaddr*)dst, (int)sizeof(*dst));
}

static bool IsLocalLanIp(DWORD ipNet)
{
    if (ipNet == 0 || (Swap32(ipNet) >> 24) == 127u) return true;
    bool isSelf = false;
    EnterCriticalSection(&g_lanLock);
    RefreshLanAdaptersLocked();
    for (int i = 0; i < g_lanAdapterCount; i++) {
        if (g_lanAdapters[i].ipNet == ipNet) {
            isSelf = true;
            break;
        }
    }
    LeaveCriticalSection(&g_lanLock);
    return isSelf;
}

static void HandleIncomingExtRulePacket(const LanExtRulePacket* pkt, DWORD srcIpNet)
{
    if (!pkt || pkt->seq == 0) return;
    DWORD calcCrc = SageCrc32((const BYTE*)pkt, 44);
    if (calcCrc != pkt->crc32) return;
    if (IsLocalLanIp(srcIpNet)) return;

    DWORD frame = 0, mode = 0;
    if (!TryGetGameFrameAndMode(&frame, &mode) || frame > 0) return;

    char cheatBuf[12], aiBuf[12];
    memcpy(cheatBuf, pkt->cheatMult, 12);
    cheatBuf[11] = '\0';
    memcpy(aiBuf, pkt->aiCheatMult, 12);
    aiBuf[11] = '\0';
    if (!IsValidRuleNumStr(cheatBuf, 11) || !IsValidRuleNumStr(aiBuf, 11)) return;

    int sw  = (pkt->flags & 1u) ? 1 : 0;
    int pve = (pkt->flags & 2u) ? 1 : 0;
    int ore = (pkt->flags & 4u) ? 1 : 0;

    DWORD localIpNet = GetPrimaryLanIpNet();
    bool adopted = false;
    bool shouldLog = false;

    EnterCriticalSection(&g_extRuleLock);
    if (!TryGetGameFrameAndMode(&frame, &mode) || frame > 0) {
        LeaveCriticalSection(&g_extRuleLock);
        return;
    }
    bool sameContent = g_extRule.active &&
                       g_extRule.disableSW == sw &&
                       g_extRule.coronaPVE == pve &&
                       g_extRule.scatterOre == ore &&
                       lstrcmpA(g_extRule.cheatMult, cheatBuf) == 0 &&
                       lstrcmpA(g_extRule.aiCheatMult, aiBuf) == 0;
    DWORD pktOwnerIp = (pkt->originatorIp != 0) ? pkt->originatorIp : srcIpNet;
    DWORD curOwnerIp = (g_extRule.originatorIp != 0) ? g_extRule.originatorIp : localIpNet;

    // Deterministic convergence: higher seq wins; on equal seq, higher canonical
    // host-order originatorIp wins (identical key on both sender & receiver,
    // eliminating 2-originator swap deadlock even across multi-NIC / fallback paths).
    bool accept = false;
    if (!g_extRule.active) {
        accept = true;
    } else if (pkt->seq > g_extRule.seq) {
        accept = true;
    } else if (pkt->seq == g_extRule.seq) {
        if (!sameContent && Swap32(pktOwnerIp) > Swap32(curOwnerIp)) {
            accept = true;
        } else if (sameContent && g_extRule.isOriginator && Swap32(pktOwnerIp) > Swap32(curOwnerIp)) {
            // Reconcile canonical originator without re-applying identical rules.
            g_extRule.originatorIp = pktOwnerIp;
            g_extRule.isOriginator = false;
        }
    }

    if (accept) {
        g_extRule.disableSW = sw;
        g_extRule.coronaPVE = pve;
        g_extRule.scatterOre = ore;
        lstrcpynA(g_extRule.cheatMult, cheatBuf, sizeof(g_extRule.cheatMult));
        lstrcpynA(g_extRule.aiCheatMult, aiBuf, sizeof(g_extRule.aiCheatMult));
        g_extRule.seq = pkt->seq;
        g_extRule.originatorIp = pktOwnerIp;
        g_extRule.active = true;
        g_extRule.isOriginator = false;
        adopted = true;
    }
    if (adopted || (pkt->seq != g_extRuleLastRxSeq)) {
        g_extRuleLastRxIp = srcIpNet;
        g_extRuleLastRxSeq = pkt->seq;
        shouldLog = true;
    }
    LeaveCriticalSection(&g_extRuleLock);

    if (shouldLog) {
        char ipStr[32];
        FmtIPv4(srcIpNet, ipStr, sizeof(ipStr));
        Log("LanExtRule: RX from %s seq=%u sw=%d pve=%d ore=%d cheat=%s ai=%s (adopted=%d)",
            ipStr, pkt->seq, sw, pve, ore, cheatBuf, aiBuf, adopted ? 1 : 0);
    }
    // Stage-only from worker/recvfrom threads: main thread PollLanExtRuleFromPresent
    // performs all EnhancerCorona.dll memory writes & syncSW/syncPVE while frame == 0.
    if (adopted) {
        InterlockedExchange(&g_extRuleDirty, 1);
    }
}

static DWORD WINAPI ExtRuleSidebandThread(LPVOID)
{
    if (!g_pfnWSAStartup || !g_pfnWSACleanup || !g_pfnSocket || !g_pfnClosesocket ||
        !g_pfnSetsockopt || !g_pfnBind || !g_pfnSelect || !g_pfnRecvfrom || !g_pfnSendto) {
        Log("LanExtRule: sideband thread skipped (missing ws2_32 exports)");
        return 0;
    }

    WSADATA wsa;
    if (g_pfnWSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        Log("LanExtRule: sideband WSAStartup failed");
        return 0;
    }

    SOCKET sock = g_pfnSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) {
        int err = g_pfnWSAGetLastError ? g_pfnWSAGetLastError() : 0;
        Log("LanExtRule: sideband socket() failed (wsaErr=%d)", err);
        g_pfnWSACleanup();
        return 0;
    }

    int optYes = 1;
    if (g_pfnSetsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&optYes, sizeof(optYes)) == SOCKET_ERROR) {
        int err = g_pfnWSAGetLastError ? g_pfnWSAGetLastError() : 0;
        Log("LanExtRule: sideband SO_REUSEADDR failed (wsaErr=%d)", err);
    }
    if (g_pfnSetsockopt(sock, SOL_SOCKET, SO_BROADCAST, (const char*)&optYes, sizeof(optYes)) == SOCKET_ERROR) {
        int err = g_pfnWSAGetLastError ? g_pfnWSAGetLastError() : 0;
        Log("LanExtRule: sideband SO_BROADCAST failed (wsaErr=%d), aborting", err);
        g_pfnClosesocket(sock);
        g_pfnWSACleanup();
        return 0;
    }

    sockaddr_in bindAddr;
    memset(&bindAddr, 0, sizeof(bindAddr));
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_addr.s_addr = INADDR_ANY;
    bindAddr.sin_port = Swap16(RA3_EXT_RULE_SIDEBAND_PORT);
    bool bound = false;
    for (int attempt = 0; attempt < 5 && InterlockedCompareExchange(&g_extRuleStop, 0, 0) == 0; attempt++) {
        if (g_pfnBind(sock, (const sockaddr*)&bindAddr, sizeof(bindAddr)) != SOCKET_ERROR) {
            bound = true;
            break;
        }
        int err = g_pfnWSAGetLastError ? g_pfnWSAGetLastError() : 0;
        Log("LanExtRule: sideband bind(0.0.0.0:%u) attempt %d failed (wsaErr=%d)",
            (unsigned)RA3_EXT_RULE_SIDEBAND_PORT, attempt + 1, err);
        for (int s = 0; s < 10 && InterlockedCompareExchange(&g_extRuleStop, 0, 0) == 0; s++) {
            Sleep(200);
        }
    }
    if (!bound) {
        g_pfnClosesocket(sock);
        g_pfnWSACleanup();
        return 0;
    }

    Log("LanExtRule: sideband UDP listener active on 0.0.0.0:%u",
        (unsigned)RA3_EXT_RULE_SIDEBAND_PORT);

    DWORD lastTxSeq = 0;
    DWORD lastTxTick = 0;
    DWORD lastErrLogTick = 0;
    int   burstRemain = 0;
    int   consecSelectErr = 0;

    while (InterlockedCompareExchange(&g_extRuleStop, 0, 0) == 0) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 200000;

        int sel = g_pfnSelect(0, &rfds, NULL, NULL, &tv);
        if (sel == SOCKET_ERROR) {
            consecSelectErr++;
            DWORD errNow = GetTickCount();
            if (consecSelectErr == 1 || (DWORD)(errNow - lastErrLogTick) >= 5000) {
                int err = g_pfnWSAGetLastError ? g_pfnWSAGetLastError() : 0;
                Log("LanExtRule: sideband select() error (wsaErr=%d consec=%d)", err, consecSelectErr);
                lastErrLogTick = errNow;
            }
            if (consecSelectErr >= 30) {
                Log("LanExtRule: sideband aborting after 30 consecutive select() errors");
                break;
            }
            Sleep(100);
            continue;
        }
        consecSelectErr = 0;
        if (sel > 0 && rfds.fd_count > 0 && rfds.fd_array[0] == sock) {
            for (int iter = 0; iter < 32; iter++) {
                if (iter > 0) {
                    fd_set pollFds;
                    FD_ZERO(&pollFds);
                    FD_SET(sock, &pollFds);
                    timeval zeroTv;
                    zeroTv.tv_sec = 0;
                    zeroTv.tv_usec = 0;
                    int more = g_pfnSelect(0, &pollFds, NULL, NULL, &zeroTv);
                    if (more <= 0 || pollFds.fd_count == 0 || pollFds.fd_array[0] != sock) break;
                }
                char rxBuf[128];
                sockaddr_in fromAddr;
                int fromLen = sizeof(fromAddr);
                memset(&fromAddr, 0, sizeof(fromAddr));
                int r = g_pfnRecvfrom(sock, rxBuf, (int)sizeof(rxBuf), 0, (sockaddr*)&fromAddr, &fromLen);
                if (r <= 0) break;
                if (r == (int)sizeof(LanExtRulePacket) &&
                    memcmp(rxBuf, "RA3EXTR1", 8) == 0 &&
                    fromLen >= (int)sizeof(sockaddr_in) &&
                    fromAddr.sin_family == AF_INET) {
                    LanExtRulePacket pktCopy;
                    memcpy(&pktCopy, rxBuf, sizeof(pktCopy));
                    HandleIncomingExtRulePacket(&pktCopy, fromAddr.sin_addr.s_addr);
                }
            }
        }

        if (InterlockedCompareExchange(&g_extRuleStop, 0, 0) != 0) break;

        DWORD frame = 0, mode = 0;
        if (!TryGetGameFrameAndMode(&frame, &mode) || frame > 0) continue;

        DWORD now = GetTickCount();
        DWORD selfIp = GetPrimaryLanIpNet();
        ExtRuleState st;
        bool canSend = false;
        EnterCriticalSection(&g_extRuleLock);
        if (g_extRule.isOriginator && g_extRule.originatorIp == 0 && selfIp != 0) {
            g_extRule.originatorIp = selfIp;
        }
        st = g_extRule;
        if (st.active && st.isOriginator && st.appliedSeq == st.seq && st.seq > 0) {
            canSend = true;
        }
        LeaveCriticalSection(&g_extRuleLock);

        if (!canSend) continue;

        bool isNewSeq = (st.seq != lastTxSeq);
        if (isNewSeq) {
            lastTxSeq = st.seq;
            burstRemain = 3;
        }

        bool due = isNewSeq ||
                   (burstRemain > 0 && (DWORD)(now - lastTxTick) >= 250) ||
                   ((DWORD)(now - lastTxTick) >= 1500);
        if (!due) continue;

        DWORD targets[8];
        int targetCount = GetLanBroadcastTargets(targets, 8);
        LanExtRulePacket pkt;
        BuildExtRulePacket(st, &pkt);
        bool anySent = false;
        for (int ti = 0; ti < targetCount; ti++) {
            sockaddr_in dst;
            memset(&dst, 0, sizeof(dst));
            dst.sin_family = AF_INET;
            dst.sin_port = Swap16(RA3_EXT_RULE_SIDEBAND_PORT);
            dst.sin_addr.s_addr = targets[ti];
            int sent = g_pfnSendto(sock, (const char*)&pkt, (int)sizeof(pkt), 0,
                                   (const sockaddr*)&dst, (int)sizeof(dst));
            if (sent != SOCKET_ERROR) {
                anySent = true;
            } else if (isNewSeq || (DWORD)(now - lastErrLogTick) >= 5000) {
                int err = g_pfnWSAGetLastError ? g_pfnWSAGetLastError() : 0;
                char dstStr[32];
                FmtIPv4(dst.sin_addr.s_addr, dstStr, sizeof(dstStr));
                Log("LanExtRule: sideband TX seq=%u -> %s:%u FAILED (wsaErr=%d)",
                    st.seq, dstStr, (unsigned)RA3_EXT_RULE_SIDEBAND_PORT, err);
                lastErrLogTick = now;
            }
            if (isNewSeq && sent != SOCKET_ERROR) {
                char dstStr[32];
                FmtIPv4(dst.sin_addr.s_addr, dstStr, sizeof(dstStr));
                Log("LanExtRule: sideband TX seq=%u -> %s:%u (ret=%d)",
                    st.seq, dstStr, (unsigned)RA3_EXT_RULE_SIDEBAND_PORT, sent);
            }
        }
        lastTxTick = now;
        if (anySent && burstRemain > 0) burstRemain--;
    }

    g_pfnClosesocket(sock);
    g_pfnWSACleanup();
    return 0;
}

static bool IsLanUdpSocket(SOCKET s)
{
    if (!g_pfnGetsockname || !g_pfnGetsockopt) return false;
    int sockType = 0;
    int optLen = sizeof(sockType);
    if (g_pfnGetsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&sockType, &optLen) != 0 ||
        sockType != SOCK_DGRAM) {
        return false;
    }
    sockaddr_in localAddr;
    int localLen = sizeof(localAddr);
    memset(&localAddr, 0, sizeof(localAddr));
    if (g_pfnGetsockname(s, (sockaddr*)&localAddr, &localLen) != 0) return false;
    if (localAddr.sin_family != AF_INET) return false;
    WORD port = Swap16(localAddr.sin_port);
    return (port >= 8086 && port <= 8093);
}

static bool SafeReadInt(const int* ptr, int* outVal)
{
    __try {
        *outVal = *ptr;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool SafeWriteInt(int* ptr, int val)
{
    __try {
        *ptr = val;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static DWORD SafeReadSrcIpNet(const struct sockaddr* from, const int* fromlen)
{
    __try {
        if (from && fromlen && *fromlen >= (int)sizeof(sockaddr_in) && from->sa_family == AF_INET) {
            return ((const sockaddr_in*)from)->sin_addr.s_addr;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return 0;
}

static int WSAAPI HookedRecvfrom(SOCKET s, char* buf, int len, int flags,
                                 struct sockaddr* from, int* fromlen)
{
    if (!g_origRecvfrom) return SOCKET_ERROR;
    // Only intercept non-peek reads with valid from/fromlen on RA3 LAN UDP ports 8086..8093
    if (!g_cfgLanExtRule || !buf || len < (int)sizeof(LanExtRulePacket) ||
        (flags & MSG_PEEK) != 0 || !from || !fromlen || !IsLanUdpSocket(s)) {
        return g_origRecvfrom(s, buf, len, flags, from, fromlen);
    }

    int origFromLen = 0;
    if (!SafeReadInt(fromlen, &origFromLen)) {
        if (g_pfnWSASetLastError) g_pfnWSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    }

    for (int iter = 0; iter < 16; iter++) {
        if (iter > 0 && !SafeWriteInt(fromlen, origFromLen)) {
            if (g_pfnWSASetLastError) g_pfnWSASetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        int r = g_origRecvfrom(s, buf, len, flags, from, fromlen);
        if (r == (int)sizeof(LanExtRulePacket) && memcmp(buf, "RA3EXTR1", 8) == 0) {
            DWORD srcIpNet = SafeReadSrcIpNet(from, fromlen);
            LanExtRulePacket pktCopy;
            memcpy(&pktCopy, buf, sizeof(pktCopy));
            HandleIncomingExtRulePacket(&pktCopy, srcIpNet);
            continue;
        }
        return r;
    }

    // After 16 consecutive sideband packets, probe once more for a real game packet
    // and always restore *fromlen if still only sideband.
    if (!SafeWriteInt(fromlen, origFromLen)) {
        if (g_pfnWSASetLastError) g_pfnWSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    }
    int r = g_origRecvfrom(s, buf, len, flags, from, fromlen);
    if (r == (int)sizeof(LanExtRulePacket) && memcmp(buf, "RA3EXTR1", 8) == 0) {
        DWORD srcIpNet = SafeReadSrcIpNet(from, fromlen);
        LanExtRulePacket pktCopy;
        memcpy(&pktCopy, buf, sizeof(pktCopy));
        HandleIncomingExtRulePacket(&pktCopy, srcIpNet);
        SafeWriteInt(fromlen, origFromLen);
        if (g_pfnWSASetLastError) g_pfnWSASetLastError(WSAEWOULDBLOCK);
        return SOCKET_ERROR;
    }
    return r;
}

static int WSAAPI HookedSendto(SOCKET s, const char* buf, int len, int flags,
                               const struct sockaddr* to, int tolen)
{
    if (!g_origSendto) return SOCKET_ERROR;
    if (!to || tolen < (int)sizeof(sockaddr_in) || to->sa_family != AF_INET) {
        return g_origSendto(s, buf, len, flags, to, tolen);
    }
    const sockaddr_in* sin = (const sockaddr_in*)to;
    WORD port = Swap16(sin->sin_port);
    bool isLanPort = (port >= 8086 && port <= 8093);

    if (sin->sin_addr.s_addr != INADDR_BROADCAST) {
        return g_origSendto(s, buf, len, flags, to, tolen);
    }

    if (g_cfgLanNicFix) {
        DWORD boundIpNet = 0;
        if (g_pfnGetsockname) {
            sockaddr_in localAddr;
            int localLen = sizeof(localAddr);
            memset(&localAddr, 0, sizeof(localAddr));
            if (g_pfnGetsockname(s, (sockaddr*)&localAddr, &localLen) == 0 &&
                localAddr.sin_family == AF_INET) {
                DWORD ip = localAddr.sin_addr.s_addr;
                if (ip != 0 && (Swap32(ip) >> 24) != 127u) {
                    boundIpNet = ip;
                }
            }
        }

        DWORD bcastNet = 0;
        EnterCriticalSection(&g_lanLock);
        RefreshLanAdaptersLocked();
        if (boundIpNet != 0) {
            for (int i = 0; i < g_lanAdapterCount; i++) {
                if (g_lanAdapters[i].ipNet == boundIpNet) {
                    bcastNet = g_lanAdapters[i].bcastNet;
                    break;
                }
            }
        }
        if (bcastNet == 0 && g_lanBindIpNet != 0) {
            for (int i = 0; i < g_lanAdapterCount; i++) {
                if (g_lanAdapters[i].ipNet == g_lanBindIpNet) {
                    bcastNet = g_lanAdapters[i].bcastNet;
                    break;
                }
            }
        }
        if (bcastNet == 0 && g_lanAdapterCount > 0) {
            bcastNet = g_lanAdapters[0].bcastNet;
        }
        LeaveCriticalSection(&g_lanLock);

        if (bcastNet != 0 && bcastNet != INADDR_BROADCAST) {
            sockaddr_in dst = *sin;
            dst.sin_addr.s_addr = bcastNet;
            int r = g_origSendto(s, buf, len, flags, (const sockaddr*)&dst, (int)sizeof(dst));
            if (r != SOCKET_ERROR) {
                if (bcastNet != g_lanLastBcastLoggedIp) {
                    g_lanLastBcastLoggedIp = bcastNet;
                    g_lanLastBcastLoggedPort = port;
                    char bcStr[32];
                    FmtIPv4(bcastNet, bcStr, sizeof(bcStr));
                    Log("LanNicFix: redirected UDP broadcast 255.255.255.255:%u -> %s:%u (further ports deduped)",
                        (unsigned)port, bcStr, (unsigned)port);
                }
                if (isLanPort && g_cfgLanExtRule) {
                    MaybeBroadcastExtRule(s, &dst);
                }
                return r;
            }
        }
    }

    int r = g_origSendto(s, buf, len, flags, to, tolen);
    if (r != SOCKET_ERROR && isLanPort && g_cfgLanExtRule) {
        MaybeBroadcastExtRule(s, sin);
    }
    return r;
}

static void InstallLanNicFix(BYTE* base)
{
    if (!base) return;
    if (g_cfgLanExtRule) {
        InitExtRuleFromConfig();
    }
    if (g_cfgLanBindIP[0]) {
        if (ParseIPv4Net(g_cfgLanBindIP, &g_lanBindIpNet)) {
            Log("LanNicFix: LanBindIP configured = %s", g_cfgLanBindIP);
        } else {
            Log("LanNicFix: invalid LanBindIP='%s', ignoring", g_cfgLanBindIP);
            g_lanBindIpNet = 0;
        }
    }

    HMODULE hWs2 = GetModuleHandleA("ws2_32.dll");
    if (!hWs2) hWs2 = LoadLibraryA("ws2_32.dll");
    if (!hWs2) {
        Log("Feature15/17 SKIP: ws2_32.dll not loaded");
        return;
    }
    g_pfnGethostname = (PFN_gethostname)GetProcAddress(hWs2, "gethostname");
    g_pfnGetsockname = (PFN_getsockname)GetProcAddress(hWs2, "getsockname");
    g_pfnGetsockopt  = (PFN_getsockopt)GetProcAddress(hWs2, "getsockopt");
    g_pfnWSAGetLastError = (PFN_WSAGetLastError)GetProcAddress(hWs2, "WSAGetLastError");
    g_pfnWSASetLastError = (PFN_WSASetLastError)GetProcAddress(hWs2, "WSASetLastError");
    g_pfnWSAStartup  = (PFN_WSAStartup)GetProcAddress(hWs2, "WSAStartup");
    g_pfnWSACleanup  = (PFN_WSACleanup)GetProcAddress(hWs2, "WSACleanup");
    g_pfnSocket      = (PFN_socket)GetProcAddress(hWs2, "socket");
    g_pfnClosesocket = (PFN_closesocket)GetProcAddress(hWs2, "closesocket");
    g_pfnSetsockopt  = (PFN_setsockopt)GetProcAddress(hWs2, "setsockopt");
    g_pfnSelect      = (PFN_select)GetProcAddress(hWs2, "select");
    g_pfnBind        = (PFN_bind)GetProcAddress(hWs2, "bind");
    g_pfnSendto      = (PFN_sendto)GetProcAddress(hWs2, "sendto");
    g_pfnRecvfrom    = (PFN_recvfrom)GetProcAddress(hWs2, "recvfrom");

    IMAGE_IMPORT_DESCRIPTOR* imp = NULL;
    DWORD impMaxCount = 0;
    DWORD sizeOfImage = 0;
    if (!ValidatePeImportDir(base, &imp, &impMaxCount, &sizeOfImage)) return;

    bool hookedGethost = false;
    bool hookedSendto = false;
    bool hookedRecvfrom = false;
    bool hookedBind = false;
    __try {
        for (DWORD d = 0; d < impMaxCount; d++) {
            IMAGE_IMPORT_DESCRIPTOR* cur = &imp[d];
            if (!RangeReadable((DWORD)cur, sizeof(IMAGE_IMPORT_DESCRIPTOR))) break;
            if (!cur->Name) break;
            if (cur->Name >= sizeOfImage || !cur->FirstThunk || cur->FirstThunk >= sizeOfImage) continue;
            if (cur->OriginalFirstThunk >= sizeOfImage) continue;
            if (!PeStrEqA(base, sizeOfImage, cur->Name, "ws2_32.dll", true)) continue;

            IMAGE_THUNK_DATA* oft = cur->OriginalFirstThunk
                ? (IMAGE_THUNK_DATA*)(base + cur->OriginalFirstThunk) : NULL;
            IMAGE_THUNK_DATA* ft = (IMAGE_THUNK_DATA*)(base + cur->FirstThunk);
            for (DWORD i = 0; ; i++) {
                if ((DWORD)((BYTE*)&ft[i] - base) + sizeof(IMAGE_THUNK_DATA) > sizeOfImage) break;
                if (!RangeReadable((DWORD)&ft[i], sizeof(IMAGE_THUNK_DATA)) || !ft[i].u1.Function) break;
                bool matchGethost = false;
                bool matchSendto = false;
                bool matchRecvfrom = false;
                bool matchBind = false;
                if (oft) {
                    if ((DWORD)((BYTE*)&oft[i] - base) + sizeof(IMAGE_THUNK_DATA) > sizeOfImage) break;
                    if (!RangeReadable((DWORD)&oft[i], sizeof(IMAGE_THUNK_DATA))) break;
                    if (oft[i].u1.Ordinal & IMAGE_ORDINAL_FLAG) {
                        WORD ord = (WORD)IMAGE_ORDINAL(oft[i].u1.Ordinal);
                        if (ord == 52) matchGethost = true;
                        else if (ord == 20) matchSendto = true;
                        else if (ord == 17) matchRecvfrom = true;
                        else if (ord == 2) matchBind = true;
                    } else {
                        DWORD nameRva = oft[i].u1.AddressOfData;
                        if (nameRva < sizeOfImage && sizeOfImage - nameRva > 2) {
                            DWORD strRva = nameRva + 2;
                            if (PeStrEqA(base, sizeOfImage, strRva, "gethostbyname", false)) matchGethost = true;
                            else if (PeStrEqA(base, sizeOfImage, strRva, "sendto", false)) matchSendto = true;
                            else if (PeStrEqA(base, sizeOfImage, strRva, "recvfrom", false)) matchRecvfrom = true;
                            else if (PeStrEqA(base, sizeOfImage, strRva, "bind", false)) matchBind = true;
                        }
                    }
                }
                if (matchGethost && g_cfgLanNicFix && !hookedGethost) {
                    DWORD oldProt;
                    if (VirtualProtect(&ft[i].u1.Function, sizeof(DWORD), PAGE_READWRITE, &oldProt)) {
                        g_origGetHostByName = (PFN_gethostbyname)ft[i].u1.Function;
                        InterlockedExchange((volatile LONG*)&ft[i].u1.Function, (LONG)(DWORD)&HookedGetHostByName);
                        VirtualProtect(&ft[i].u1.Function, sizeof(DWORD), oldProt, &oldProt);
                        hookedGethost = true;
                    }
                } else if (matchSendto && (g_cfgLanNicFix || g_cfgLanExtRule) && !hookedSendto) {
                    DWORD oldProt;
                    if (VirtualProtect(&ft[i].u1.Function, sizeof(DWORD), PAGE_READWRITE, &oldProt)) {
                        g_origSendto = (PFN_sendto)ft[i].u1.Function;
                        InterlockedExchange((volatile LONG*)&ft[i].u1.Function, (LONG)(DWORD)&HookedSendto);
                        VirtualProtect(&ft[i].u1.Function, sizeof(DWORD), oldProt, &oldProt);
                        hookedSendto = true;
                    }
                } else if (matchRecvfrom && g_cfgLanExtRule && !hookedRecvfrom) {
                    DWORD oldProt;
                    if (VirtualProtect(&ft[i].u1.Function, sizeof(DWORD), PAGE_READWRITE, &oldProt)) {
                        g_origRecvfrom = (PFN_recvfrom)ft[i].u1.Function;
                        InterlockedExchange((volatile LONG*)&ft[i].u1.Function, (LONG)(DWORD)&HookedRecvfrom);
                        VirtualProtect(&ft[i].u1.Function, sizeof(DWORD), oldProt, &oldProt);
                        hookedRecvfrom = true;
                    }
                } else if (matchBind && g_cfgLanNicFix && !hookedBind) {
                    DWORD oldProt;
                    if (VirtualProtect(&ft[i].u1.Function, sizeof(DWORD), PAGE_READWRITE, &oldProt)) {
                        g_origBind = (PFN_bind)ft[i].u1.Function;
                        InterlockedExchange((volatile LONG*)&ft[i].u1.Function, (LONG)(DWORD)&HookedBind);
                        VirtualProtect(&ft[i].u1.Function, sizeof(DWORD), oldProt, &oldProt);
                        hookedBind = true;
                    }
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Log("InstallLanNicFix: IAT walk exception 0x%08X", GetExceptionCode());
    }

    EnterCriticalSection(&g_lanLock);
    RefreshLanAdaptersLocked();
    LeaveCriticalSection(&g_lanLock);

    Log("Feature15/17 installed: LanNicFix=%d LanExtRule=%d (gethostbyname=%d sendto=%d recvfrom=%d bind=%d filterVirt=%d bindIP='%s')",
        g_cfgLanNicFix, g_cfgLanExtRule, hookedGethost ? 1 : 0, hookedSendto ? 1 : 0,
        hookedRecvfrom ? 1 : 0, hookedBind ? 1 : 0, g_cfgLanFilterVirtual, g_cfgLanBindIP);

    if (g_cfgLanExtRule && InterlockedCompareExchange(&g_extRuleThreadStarted, 1, 0) == 0) {
        HANDLE hSideband = CreateThread(NULL, 0, ExtRuleSidebandThread, NULL, 0, NULL);
        if (hSideband) {
            CloseHandle(hSideband);
        } else {
            InterlockedExchange(&g_extRuleThreadStarted, 0);
            Log("LanExtRule: CreateThread(ExtRuleSidebandThread) failed (err=%u)", GetLastError());
        }
    }
}

// ---------------------------------------------------------------------------
// Feature 16: ActivePairOpt v2 (Deterministic BroadPhase Table #2 @ BP+0xAE10)
//   Preserves 100% bit-exact vanilla 0x493 (1,171) bucket iteration order
//   (head-insert, bucket 0..1170 head-to-tail ProcessCollisions) while:
//     - 65,536-bucket (2^16) avalanche hash index for O(1) Remove/Insert
//     - Cache-line-packed (64B) dense node array (MEM_RESERVE 524,288 slots
//       committed on demand so base pointer NEVER moves during re-entrancy)
//     - Sequential prefetched UpdateDirty scan over dense nodes[] (order-independent)
//     - Per-bucket nonIgnoreCount + 37-DWORD activeBucketMask for O(active)
//       ProcessCollisions skipping all ignore-only buckets via _BitScanForward
//     - Exact re-entrant cursor (curIterNext) + tombstone/compact after iterDepth==0
//   Verified all 6 functions touching BP+0xAE10:
//     - UpdateDirty       @ RVA 0x598010 (6B)
//     - ProcessCollisions @ RVA 0x5980E0 (5B)
//     - Remove            @ RVA 0x5982B0 (5B)
//     - Insert            @ RVA 0x5985E0 (10B)
//     - Clear             @ RVA 0x597D60 (7B)
//     - Destroy           @ RVA 0x598330 (5B)
// ---------------------------------------------------------------------------
static const DWORD ACT_EXT_MAGIC0    = 0x52413352u; // odd sentinel (never aligned heap ptr)
static const DWORD ACT_EXT_MAGIC2    = 0xA55A3352u; // second odd sentinel
static const DWORD ACT_ORIG_BUCKETS  = 0x493u;      // 1,171 original inline buckets
static const DWORD ACT_MASK_WORDS    = (0x493u + 31u) / 32u; // 37 DWORDs (1,184 bits)
static const DWORD ACT_BUCKET_COUNT  = 1u << 16;    // 65,536 buckets
static const DWORD ACT_BUCKET_MASK   = (1u << 16) - 1u;
static const DWORD ACT_NONE          = 0xFFFFFFFFu;
static const DWORD ACT_MAX_NODES     = 524288u;     // 32 MB reserved (64B * 524288, lazily committed)
static const DWORD ACT_COMMIT_CHUNK  = 4096u;       // 256 KB per commit chunk
static volatile LONG g_actAllocFailed = 0;
static volatile LONG g_actFullWarned  = 0;

struct ActivePairNode {
    void* bodyA;        // +0x00
    void* bodyB;        // +0x04
    DWORD idA;          // +0x08
    DWORD idB;          // +0x0C
    DWORD state;        // +0x10 (0=dirty, 1=collide, 2=ignore)
    float pos[3];       // +0x14
    float normal[3];    // +0x20
    // --- end of 0x2C (44B) game pair payload ---
    DWORD prevInHash;   // +0x2C (ACT_NONE if 65536-hash bucket head)
    DWORD nextInHash;   // +0x30 (ACT_NONE if 65536-hash bucket tail)
    WORD  hashBucket;   // +0x34 (0..65535)
    WORD  origBucket;   // +0x36 (0..1170, exact vanilla ((idA<<16)+idB)%0x493)
    DWORD prevInOrig;   // +0x38 (ACT_NONE if vanilla bucket head)
    DWORD _pad3C;       // +0x3C (padding to preserve 64B cacheline alignment; nextInOrig moved to origLinks)
};
typedef char ActPairNodeSizeCheck[(sizeof(ActivePairNode) == 64) ? 1 : -1];

struct ActOrigLink {
    DWORD nextInOrig;   // +0x00 (ACT_NONE if vanilla bucket tail)
    BYTE  state;        // +0x04 (0=dirty, 1=collide, 2=ignore, 3=tombstone)
    BYTE  _pad[3];      // +0x05..0x07
};
typedef char ActOrigLinkSizeCheck[(sizeof(ActOrigLink) == 8) ? 1 : -1];

static const DWORD ACT_MAX_ITER_STACK = 8u;

struct ActivePairState {
    ActivePairNode* nodes;
    ActOrigLink*    origLinks;
    DWORD           count;
    DWORD           capacity;
    DWORD           tombstones;
    DWORD           iterDepth;
    DWORD           clearGen;
    DWORD           iterNextStack[ACT_MAX_ITER_STACK];
    DWORD           origHeads[ACT_ORIG_BUCKETS];
    DWORD           nonIgnoreCount[ACT_ORIG_BUCKETS];
    DWORD           activeBucketMask[ACT_MASK_WORDS];
    DWORD           buckets[ACT_BUCKET_COUNT];
};

static __forceinline void ActAdvanceIterCursors(ActivePairState* st, DWORD removedIdx, DWORD nextIdx)
{
    DWORD depth = st->iterDepth;
    if (depth == 0u) return;
    if (depth > ACT_MAX_ITER_STACK) depth = ACT_MAX_ITER_STACK;
    for (DWORD d = 0; d < depth; d++) {
        if (st->iterNextStack[d] == removedIdx) {
            st->iterNextStack[d] = nextIdx;
        }
    }
}

typedef void* (__fastcall *PFN_VGetObj)(void* obj, void* edx);
typedef BYTE  (__fastcall *PFN_VCheckCollide)(void* obj, void* edx, void* other, float* pos, float* normal);
typedef void  (__fastcall *PFN_VOnCollide)(void* obj, void* edx, void* other, float* pos, float* normal);

static __forceinline DWORD ActPairHash(DWORD id1, DWORD id2)
{
    DWORD h = (id1 * 0x9E3779B1u) ^ (id2 * 0x85EBCA77u);
    h ^= h >> 16;
    h *= 0x21F0AAADu;
    h ^= h >> 15;
    return h & ACT_BUCKET_MASK;
}

static __forceinline void ActIncNonIgnore(ActivePairState* st, DWORD origB)
{
    if (st->nonIgnoreCount[origB]++ == 0u) {
        st->activeBucketMask[origB >> 5] |= (1u << (origB & 31u));
    }
}

static __forceinline void ActDecNonIgnore(ActivePairState* st, DWORD origB)
{
    if (st->nonIgnoreCount[origB] > 0u && --st->nonIgnoreCount[origB] == 0u) {
        st->activeBucketMask[origB >> 5] &= ~(1u << (origB & 31u));
    }
}

static __forceinline bool ActEnsureCapacity(ActivePairState* st, DWORD need)
{
    if (need <= st->capacity) return true;
    if (need > ACT_MAX_NODES) {
        if (InterlockedCompareExchange(&g_actFullWarned, 1, 0) == 0)
            Log("Feature16 WARN: ActivePairOpt reached ACT_MAX_NODES (%u)", ACT_MAX_NODES);
        return false;
    }
    DWORD oldCap = st->capacity;
    DWORD newCap = oldCap + ACT_COMMIT_CHUNK;
    while (newCap < need) newCap += ACT_COMMIT_CHUNK;
    if (newCap > ACT_MAX_NODES) newCap = ACT_MAX_NODES;
    SIZE_T delta = (SIZE_T)(newCap - oldCap);
    if (!VirtualAlloc(st->nodes + oldCap, delta * sizeof(ActivePairNode), MEM_COMMIT, PAGE_READWRITE))
        return false;
    if (!VirtualAlloc(st->origLinks + oldCap, delta * sizeof(ActOrigLink), MEM_COMMIT, PAGE_READWRITE))
        return false;
    st->capacity = newCap;
    return true;
}

static __forceinline void ActUnlinkHash(ActivePairState* st, DWORD idx)
{
    ActivePairNode* n = &st->nodes[idx];
    DWORD prev = n->prevInHash;
    DWORD next = n->nextInHash;
    if (prev == ACT_NONE) {
        st->buckets[n->hashBucket] = next;
    } else {
        st->nodes[prev].nextInHash = next;
    }
    if (next != ACT_NONE) {
        st->nodes[next].prevInHash = prev;
    }
    n->prevInHash = ACT_NONE;
    n->nextInHash = ACT_NONE;
}

static __forceinline void ActUnlinkOrig(ActivePairState* st, DWORD idx)
{
    ActivePairNode* n = &st->nodes[idx];
    DWORD prev = n->prevInOrig;
    DWORD next = st->origLinks[idx].nextInOrig;
    if (prev == ACT_NONE) {
        st->origHeads[n->origBucket] = next;
    } else {
        st->origLinks[prev].nextInOrig = next;
    }
    if (next != ACT_NONE) {
        st->nodes[next].prevInOrig = prev;
    }
    n->prevInOrig = ACT_NONE;
    st->origLinks[idx].nextInOrig = ACT_NONE;
}

static __forceinline void ActSwapRemoveAt(ActivePairState* st, DWORD idx)
{
    DWORD last = st->count - 1u;
    if (idx != last) {
        st->nodes[idx] = st->nodes[last];
        st->origLinks[idx] = st->origLinks[last];
        if (st->origLinks[idx].state != 3u) {
            ActivePairNode* moved = &st->nodes[idx];
            DWORD prev = moved->prevInHash;
            DWORD next = moved->nextInHash;
            if (prev == ACT_NONE) {
                st->buckets[moved->hashBucket] = idx;
            } else {
                st->nodes[prev].nextInHash = idx;
            }
            if (next != ACT_NONE) {
                st->nodes[next].prevInHash = idx;
            }
            DWORD op = moved->prevInOrig;
            DWORD on = st->origLinks[idx].nextInOrig;
            if (op == ACT_NONE) {
                st->origHeads[moved->origBucket] = idx;
            } else {
                st->origLinks[op].nextInOrig = idx;
            }
            if (on != ACT_NONE) {
                st->nodes[on].prevInOrig = idx;
            }
        }
    }
    st->count = last;
}

static void ActCompactTombstones(ActivePairState* st)
{
    DWORD i = 0;
    while (i < st->count) {
        if (st->origLinks[i].state == 3u) {
            while (st->count > i && st->origLinks[st->count - 1u].state == 3u) {
                st->count--;
            }
            if (i < st->count) {
                ActSwapRemoveAt(st, i);
                i++;
            }
        } else {
            i++;
        }
    }
    st->tombstones = 0;
}

static ActivePairState* ActCreateStateAndMigrate(void* tbl)
{
    ActivePairState* st = (ActivePairState*)VirtualAlloc(
        NULL, sizeof(ActivePairState), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!st) return NULL;
    ActivePairNode* nodes = (ActivePairNode*)VirtualAlloc(
        NULL, (SIZE_T)ACT_MAX_NODES * sizeof(ActivePairNode), MEM_RESERVE, PAGE_READWRITE);
    ActOrigLink* origLinks = (ActOrigLink*)VirtualAlloc(
        NULL, (SIZE_T)ACT_MAX_NODES * sizeof(ActOrigLink), MEM_RESERVE, PAGE_READWRITE);
    if (!nodes || !origLinks) {
        if (nodes) VirtualFree(nodes, 0, MEM_RELEASE);
        if (origLinks) VirtualFree(origLinks, 0, MEM_RELEASE);
        VirtualFree(st, 0, MEM_RELEASE);
        return NULL;
    }
    st->nodes = nodes;
    st->origLinks = origLinks;
    st->count = 0;
    st->capacity = 0;
    st->tombstones = 0;
    st->iterDepth = 0;
    st->clearGen = 0;
    memset(st->iterNextStack, 0xFF, sizeof(st->iterNextStack));
    memset(st->origHeads, 0xFF, sizeof(st->origHeads));
    memset(st->nonIgnoreCount, 0, sizeof(st->nonIgnoreCount));
    memset(st->activeBucketMask, 0, sizeof(st->activeBucketMask));
    memset(st->buckets, 0xFF, sizeof(st->buckets));

    if (!ActEnsureCapacity(st, ACT_COMMIT_CHUNK)) {
        VirtualFree(nodes, 0, MEM_RELEASE);
        VirtualFree(origLinks, 0, MEM_RELEASE);
        VirtualFree(st, 0, MEM_RELEASE);
        return NULL;
    }

    PFN_EngineFree fnFree = (PFN_EngineFree)(g_addr->engineFreeVA);
    void** orig = (void**)tbl;

    // Pre-count existing pairs and commit full capacity BEFORE mutating or freeing the original table
    DWORD existingCount = 0;
    for (DWORD b = 0; b < ACT_ORIG_BUCKETS; b++) {
        BYTE* cur = (BYTE*)orig[b];
        while (cur) {
            existingCount++;
            if (existingCount > ACT_MAX_NODES) {
                VirtualFree(nodes, 0, MEM_RELEASE);
                VirtualFree(origLinks, 0, MEM_RELEASE);
                VirtualFree(st, 0, MEM_RELEASE);
                return NULL;
            }
            cur = *(BYTE**)(cur + 0x30);
        }
    }
    if (existingCount > 0 && !ActEnsureCapacity(st, existingCount)) {
        VirtualFree(nodes, 0, MEM_RELEASE);
        VirtualFree(origLinks, 0, MEM_RELEASE);
        VirtualFree(st, 0, MEM_RELEASE);
        return NULL;
    }

    for (DWORD b = 0; b < ACT_ORIG_BUCKETS; b++) {
        BYTE* cur = (BYTE*)orig[b];
        if (!cur) continue;
        orig[b] = NULL;
        DWORD tailIdx = ACT_NONE;
        while (cur) {
            BYTE* nxt = *(BYTE**)(cur + 0x30);
            DWORD idx = st->count++;
            ActivePairNode* dst = &st->nodes[idx];
            memcpy(dst, cur, 0x2C);
            DWORD h = ActPairHash(dst->idA, dst->idB);
            DWORD oldHead = st->buckets[h];
            dst->prevInHash = ACT_NONE;
            dst->nextInHash = oldHead;
            dst->hashBucket = (WORD)h;
            dst->origBucket = (WORD)b;
            if (oldHead != ACT_NONE) st->nodes[oldHead].prevInHash = idx;
            st->buckets[h] = idx;

            // Append to tail of origHeads[b] to preserve exact vanilla head-to-tail order
            dst->prevInOrig = tailIdx;
            st->origLinks[idx].nextInOrig = ACT_NONE;
            if (tailIdx == ACT_NONE) {
                st->origHeads[b] = idx;
            } else {
                st->origLinks[tailIdx].nextInOrig = idx;
            }
            tailIdx = idx;

            BYTE s = (dst->state <= 2u) ? (BYTE)dst->state : 0u;
            st->origLinks[idx].state = s;
            if (s < 2u) ActIncNonIgnore(st, b);
            fnFree(cur);
            cur = nxt;
        }
    }
    void** freelistPtr = (void**)((BYTE*)tbl + 0x124C);
    BYTE* fl = (BYTE*)(*freelistPtr);
    while (fl) {
        BYTE* nxt = *(BYTE**)(fl + 0x30);
        fnFree(fl);
        fl = nxt;
    }
    *freelistPtr = NULL;
    *(DWORD*)((BYTE*)tbl + 0x1250) = 0;
    *(DWORD*)((BYTE*)tbl + 0x1254) = 0;

    DWORD* hdr = (DWORD*)tbl;
    hdr[0] = ACT_EXT_MAGIC0;
    hdr[1] = (DWORD)st;
    hdr[2] = ACT_EXT_MAGIC2;
    return st;
}

static void ActCompactTombstones(ActivePairState* st);

static void* __fastcall ActPairInsert(void* tbl, void* /*edx*/, const void* pairData)
{
    DWORD* hdr = (DWORD*)tbl;
    ActivePairState* st = NULL;
    if (hdr[0] == ACT_EXT_MAGIC0 && hdr[2] == ACT_EXT_MAGIC2) {
        st = (ActivePairState*)hdr[1];
    } else if (hdr[0] != ACT_EXT_MAGIC0) {
        st = ActCreateStateAndMigrate(tbl);
        if (!st && InterlockedCompareExchange(&g_actAllocFailed, 1, 0) == 0) {
            Log("Feature16 WARN: VirtualAlloc failed for ActivePairOpt; using legacy 0x493 table");
        }
    }

    if (st) {
        if (st->count >= st->capacity && st->tombstones > 0u && st->iterDepth == 0u) {
            ActCompactTombstones(st);
        }
        if (!ActEnsureCapacity(st, st->count + 1u)) {
            Log("Feature16 FATAL: ActivePairOpt capacity/commit failed (count=%u, cap=%u, max=%u); failing fast to match vanilla OOM",
                st->count, st->capacity, ACT_MAX_NODES);
            RaiseException(STATUS_NO_MEMORY, EXCEPTION_NONCONTINUABLE, 0, NULL);
            return NULL;
        }
        DWORD idx = st->count++;
        ActivePairNode* dst = &st->nodes[idx];
        memcpy(dst, pairData, 0x2C);
        DWORD h = ActPairHash(dst->idA, dst->idB);
        DWORD origB = ((dst->idA << 16) + dst->idB) % ACT_ORIG_BUCKETS;
        DWORD oldHead = st->buckets[h];
        dst->prevInHash = ACT_NONE;
        dst->nextInHash = oldHead;
        dst->hashBucket = (WORD)h;
        dst->origBucket = (WORD)origB;
        if (oldHead != ACT_NONE) st->nodes[oldHead].prevInHash = idx;
        st->buckets[h] = idx;

        // Push to head of origHeads[origB] (exact vanilla head-insert order)
        DWORD oldOrigHead = st->origHeads[origB];
        dst->prevInOrig = ACT_NONE;
        st->origLinks[idx].nextInOrig = oldOrigHead;
        if (oldOrigHead != ACT_NONE) st->nodes[oldOrigHead].prevInOrig = idx;
        st->origHeads[origB] = idx;

        BYTE s = (dst->state <= 2u) ? (BYTE)dst->state : 0u;
        st->origLinks[idx].state = s;
        if (s < 2u) ActIncNonIgnore(st, origB);
        return dst;
    }

    // Legacy 0x493 fallback
    void** freelistPtr = (void**)((BYTE*)tbl + 0x124C);
    BYTE* node = (BYTE*)(*freelistPtr);
    if (node) {
        *freelistPtr = *(void**)(node + 0x30);
    } else {
        node = (BYTE*)((PFN_EngineAlloc)(g_addr->engineAllocVA))(0x34);
        if (!node) return NULL;
    }
    memcpy(node, pairData, 0x2C);
    DWORD id1 = *(DWORD*)(node + 8);
    DWORD id2 = *(DWORD*)(node + 12);
    DWORD h = ((id1 << 16) + id2) % ACT_ORIG_BUCKETS;
    void** bucketSlot = &((void**)tbl)[h];
    BYTE* oldH = (BYTE*)(*bucketSlot);
    *(void***)(node + 0x2C) = bucketSlot;
    *(BYTE**)(node + 0x30) = oldH;
    if (oldH) *(void***)(oldH + 0x2C) = (void**)(node + 0x30);
    *bucketSlot = node;
    return node;
}

static void __fastcall ActPairRemove(void* tbl, void* /*edx*/, const void* pairKey)
{
    DWORD id1 = *((const DWORD*)pairKey + 2);
    DWORD id2 = *((const DWORD*)pairKey + 3);
    DWORD* hdr = (DWORD*)tbl;
    if (hdr[0] == ACT_EXT_MAGIC0 && hdr[2] == ACT_EXT_MAGIC2) {
        ActivePairState* st = (ActivePairState*)hdr[1];
        DWORD h = ActPairHash(id1, id2);
        DWORD idx = st->buckets[h];
        while (idx != ACT_NONE) {
            ActivePairNode* n = &st->nodes[idx];
            if (n->idA == id1 && n->idB == id2) {
                DWORD origB = n->origBucket;
                BYTE oldSt = st->origLinks[idx].state;
                DWORD nxtOrig = st->origLinks[idx].nextInOrig;
                ActAdvanceIterCursors(st, idx, nxtOrig);
                ActUnlinkHash(st, idx);
                ActUnlinkOrig(st, idx);
                if (oldSt < 2u) {
                    ActDecNonIgnore(st, origB);
                }
                if (st->iterDepth > 0u) {
                    st->origLinks[idx].state = 3u;
                    st->tombstones++;
                } else {
                    ActSwapRemoveAt(st, idx);
                }
                return;
            }
            idx = n->nextInHash;
        }
        return;
    }

    // Legacy 0x493 fallback
    DWORD h = ((id1 << 16) + id2) % ACT_ORIG_BUCKETS;
    BYTE* node = (BYTE*)((void**)tbl)[h];
    while (node) {
        if (*(DWORD*)(node + 8) == id1 && *(DWORD*)(node + 12) == id2) {
            BYTE** curNodePtr = (BYTE**)((BYTE*)tbl + 0x1254);
            if (*curNodePtr == node) *curNodePtr = *(BYTE**)(node + 0x30);
            BYTE* nxt = *(BYTE**)(node + 0x30);
            void** prevLink = *(void***)(node + 0x2C);
            if (nxt) *(void***)(nxt + 0x2C) = prevLink;
            *prevLink = nxt;
            *(void**)(node + 0x2C) = NULL;
            void** freelistPtr = (void**)((BYTE*)tbl + 0x124C);
            *(void**)(node + 0x30) = *freelistPtr;
            *freelistPtr = node;
            return;
        }
        node = *(BYTE**)(node + 0x30);
    }
}

static void __stdcall ActPairUpdateDirtyImpl(void* bp)
{
    BYTE* tbl = (BYTE*)bp + 0xAE10;
    DWORD* hdr = (DWORD*)tbl;
    if (hdr[0] == ACT_EXT_MAGIC0 && hdr[2] == ACT_EXT_MAGIC2) {
        ActivePairState* st = (ActivePairState*)hdr[1];
        if (st->tombstones > 0u && st->iterDepth == 0u) {
            ActCompactTombstones(st);
        }
        ActivePairNode* nodes = st->nodes;
        ActOrigLink* links = st->origLinks;
        DWORD i = 0;
        while (i < st->count) {
            if (i + 4u < st->count) {
                _mm_prefetch((const char*)nodes[i + 4u].bodyA, _MM_HINT_T0);
                _mm_prefetch((const char*)nodes[i + 4u].bodyB, _MM_HINT_T0);
            }
            BYTE s = links[i].state;
            if (s == 3u) { i++; continue; }
            DWORD* bA = (DWORD*)nodes[i].bodyA;
            DWORD* bB = (DWORD*)nodes[i].bodyB;
            if (bA[5] == 0 && bB[5] == 0) {
                i++;
                continue;
            }
            if (bA[1] == 0 || bB[1] == 0) {
                DWORD origB = nodes[i].origBucket;
                DWORD nxtOrig = links[i].nextInOrig;
                ActAdvanceIterCursors(st, i, nxtOrig);
                ActUnlinkHash(st, i);
                ActUnlinkOrig(st, i);
                if (s < 2u) {
                    ActDecNonIgnore(st, origB);
                }
                if (st->iterDepth > 0u) {
                    links[i].state = 3u;
                    st->tombstones++;
                    i++;
                } else {
                    ActSwapRemoveAt(st, i);
                }
                continue;
            }
            if (s == 2u) {
                ActIncNonIgnore(st, nodes[i].origBucket);
            }
            nodes[i].state = 0;
            links[i].state = 0;
            i++;
        }
        return;
    }

    // Legacy 0x493 fallback
    DWORD* curBucket = (DWORD*)((BYTE*)bp + 0xC060);
    BYTE** curNode   = (BYTE**)((BYTE*)bp + 0xC064);
    void** freelist  = (void**)((BYTE*)bp + 0xC05C);
    void** buckets   = (void**)tbl;
    *curBucket = 0;
    *curNode = (BYTE*)buckets[0];
    for (;;) {
        while (!*curNode) {
            DWORD b = *curBucket + 1u;
            if (b == ACT_ORIG_BUCKETS) return;
            *curBucket = b;
            *curNode = (BYTE*)buckets[b];
        }
        BYTE* n = *curNode;
        if (!n) return;
        *curNode = *(BYTE**)(n + 0x30);
        DWORD* bA = *(DWORD**)(n + 0);
        DWORD* bB = *(DWORD**)(n + 4);
        if (bA[5] == 0 && bB[5] == 0) continue;
        if (bA[1] == 0 || bB[1] == 0) {
            if (*curNode == n) *curNode = *(BYTE**)(n + 0x30);
            BYTE* nxt = *(BYTE**)(n + 0x30);
            void** prevLink = *(void***)(n + 0x2C);
            if (nxt) *(void***)(nxt + 0x2C) = prevLink;
            *prevLink = nxt;
            *(void**)(n + 0x2C) = NULL;
            *(void**)(n + 0x30) = *freelist;
            *freelist = n;
        } else {
            *(DWORD*)(n + 0x10) = 0;
        }
    }
}

// Original 0x00998010 preserves ECX, and LTCG caller 0x00999012 -> 0x00999017
// immediately calls 0x00998880 without reloading ECX!
static __declspec(naked) void ActPairUpdateDirty()
{
    __asm {
        push ecx
        push ecx
        call ActPairUpdateDirtyImpl
        pop  ecx
        ret
    }
}

static void __fastcall ActPairProcessCollisions(void* bp, void* /*edx*/)
{
    BYTE* tbl = (BYTE*)bp + 0xAE10;
    DWORD* hdr = (DWORD*)tbl;
    if (hdr[0] == ACT_EXT_MAGIC0 && hdr[2] == ACT_EXT_MAGIC2) {
        ActivePairState* st = (ActivePairState*)hdr[1];
        DWORD snapClearGen = st->clearGen;
        DWORD myDepth = st->iterDepth++;
        DWORD localIterNext = ACT_NONE;
        DWORD* curNextSlot = (myDepth < ACT_MAX_ITER_STACK) ? &st->iterNextStack[myDepth] : &localIterNext;
        *curNextSlot = ACT_NONE;

        ActivePairNode* nodes = st->nodes;
        ActOrigLink* links = st->origLinks;

        for (DWORD w = 0; w < ACT_MASK_WORDS && st->clearGen == snapClearGen; w++) {
            DWORD bitStart = 0;
            while (bitStart < 32u && st->clearGen == snapClearGen) {
                DWORD mask = st->activeBucketMask[w] & (~0u << bitStart);
                if (!mask) break;
                unsigned long bit = 0;
                _BitScanForward(&bit, mask);
                DWORD b = (w << 5) + (DWORD)bit;
                bitStart = (DWORD)bit + 1u;
                if (b >= ACT_ORIG_BUCKETS) break;

                DWORD idx = st->origHeads[b];
                while (idx != ACT_NONE && st->clearGen == snapClearGen) {
                    ActOrigLink lnk = links[idx];
                    DWORD nxt = lnk.nextInOrig;
                    *curNextSlot = nxt;
                    if (nxt != ACT_NONE) {
                        _mm_prefetch((const char*)&links[nxt], _MM_HINT_T0);
                    }
                    BYTE s = lnk.state;
                    if (s >= 2u) {
                        idx = *curNextSlot;
                        continue;
                    }
                    if (nxt != ACT_NONE && links[nxt].state < 2u) {
                        _mm_prefetch((const char*)&nodes[nxt], _MM_HINT_T0);
                    }
                    ActivePairNode* n = &nodes[idx];
                    DWORD* bA = (DWORD*)n->bodyA;
                    DWORD* bB = (DWORD*)n->bodyB;
                    void* objA = (void*)bA[1];
                    if (!objA) { idx = *curNextSlot; continue; }
                    void* objB = (void*)bB[1];
                    if (!objB) { idx = *curNextSlot; continue; }

                    if (s == 0u) {
                        DWORD* vtB = *(DWORD**)objB;
                        void* otherB = ((PFN_VGetObj)vtB[3])(objB, NULL);
                        DWORD* vtA = *(DWORD**)objA;
                        BYTE hit = ((PFN_VCheckCollide)vtA[8])(objA, NULL, otherB, n->pos, n->normal);
                        if (st->clearGen != snapClearGen) break;
                        DWORD newSt = hit ? 1u : 2u;
                        n->state = newSt;
                        if (links[idx].state != 3u) {
                            links[idx].state = (BYTE)newSt;
                            if (newSt == 2u) {
                                ActDecNonIgnore(st, b);
                            }
                        }
                        if (newSt == 2u) {
                            idx = *curNextSlot;
                            continue;
                        }
                        bA = (DWORD*)n->bodyA;
                        bB = (DWORD*)n->bodyB;
                        objA = (void*)bA[1];
                        objB = (void*)bB[1];
                        if (!objA || !objB) { idx = *curNextSlot; continue; }
                    }

                    {
                        DWORD* vtB = *(DWORD**)objB;
                        void* otherB = ((PFN_VGetObj)vtB[3])(objB, NULL);
                        DWORD* vtA = *(DWORD**)objA;
                        ((PFN_VOnCollide)vtA[9])(objA, NULL, otherB, n->pos, n->normal);
                    }
                    if (st->clearGen != snapClearGen) break;
                    bA = (DWORD*)n->bodyA;
                    bB = (DWORD*)n->bodyB;
                    objA = (void*)bA[1];
                    objB = (void*)bB[1];
                    if (!objA || !objB) { idx = *curNextSlot; continue; }
                    {
                        const float negZero = -0.0f;
                        float negNormal[3];
                        negNormal[0] = negZero - n->normal[0];
                        negNormal[1] = negZero - n->normal[1];
                        negNormal[2] = negZero - n->normal[2];
                        DWORD* vtA = *(DWORD**)objA;
                        void* otherA = ((PFN_VGetObj)vtA[3])(objA, NULL);
                        DWORD* vtB = *(DWORD**)objB;
                        ((PFN_VOnCollide)vtB[9])(objB, NULL, otherA, n->pos, negNormal);
                    }
                    idx = *curNextSlot;
                }
                *curNextSlot = ACT_NONE;
            }
        }

        *curNextSlot = ACT_NONE;
        if (--st->iterDepth == 0u && st->tombstones > 0u) {
            ActCompactTombstones(st);
        }
        return;
    }

    // Legacy 0x493 fallback
    DWORD* curBucket = (DWORD*)((BYTE*)bp + 0xC060);
    BYTE** curNode   = (BYTE**)((BYTE*)bp + 0xC064);
    void** buckets   = (void**)tbl;
    *curBucket = 0;
    *curNode = (BYTE*)buckets[0];
    for (;;) {
        while (!*curNode) {
            DWORD b = *curBucket + 1u;
            if (b == ACT_ORIG_BUCKETS) return;
            *curBucket = b;
            *curNode = (BYTE*)buckets[b];
        }
        BYTE* n = *curNode;
        if (!n) return;
        *curNode = *(BYTE**)(n + 0x30);
        if (*(DWORD*)(n + 0x10) == 2u) continue;
        DWORD* bA = *(DWORD**)(n + 0);
        void* objA = (void*)bA[1];
        if (!objA) continue;
        DWORD* bB = *(DWORD**)(n + 4);
        void* objB = (void*)bB[1];
        if (!objB) continue;
        float* pos = (float*)(n + 0x14);
        float* nrm = (float*)(n + 0x20);
        if (*(DWORD*)(n + 0x10) == 0u) {
            void* otherB = ((PFN_VGetObj)(*(DWORD**)objB)[3])(objB, NULL);
            BYTE hit = ((PFN_VCheckCollide)(*(DWORD**)objA)[8])(objA, NULL, otherB, pos, nrm);
            DWORD newSt = hit ? 1u : 2u;
            *(DWORD*)(n + 0x10) = newSt;
            if (newSt == 2u) continue;
            bA = *(DWORD**)(n + 0); bB = *(DWORD**)(n + 4);
            objA = (void*)bA[1]; objB = (void*)bB[1];
            if (!objA || !objB) continue;
        }
        {
            void* otherB = ((PFN_VGetObj)(*(DWORD**)objB)[3])(objB, NULL);
            ((PFN_VOnCollide)(*(DWORD**)objA)[9])(objA, NULL, otherB, pos, nrm);
        }
        bA = *(DWORD**)(n + 0); bB = *(DWORD**)(n + 4);
        objA = (void*)bA[1]; objB = (void*)bB[1];
        if (!objA || !objB) continue;
        {
            const float negZero = -0.0f;
            float negNormal[3] = { negZero - nrm[0], negZero - nrm[1], negZero - nrm[2] };
            void* otherA = ((PFN_VGetObj)(*(DWORD**)objA)[3])(objA, NULL);
            ((PFN_VOnCollide)(*(DWORD**)objB)[9])(objB, NULL, otherA, pos, negNormal);
        }
    }
}

static void __fastcall ActPairClear(void* tbl, void* /*edx*/)
{
    DWORD* hdr = (DWORD*)tbl;
    if (hdr[0] == ACT_EXT_MAGIC0 && hdr[2] == ACT_EXT_MAGIC2) {
        ActivePairState* st = (ActivePairState*)hdr[1];
        st->clearGen++;
        memset(st->iterNextStack, 0xFF, sizeof(st->iterNextStack));
        memset(st->origHeads, 0xFF, sizeof(st->origHeads));
        memset(st->nonIgnoreCount, 0, sizeof(st->nonIgnoreCount));
        memset(st->activeBucketMask, 0, sizeof(st->activeBucketMask));
        memset(st->buckets, 0xFF, sizeof(st->buckets));
        st->count = 0;
        st->tombstones = 0;
        return;
    }
    void** buckets = (void**)tbl;
    void** freelistPtr = (void**)((BYTE*)tbl + 0x124C);
    for (DWORD i = 0; i < ACT_ORIG_BUCKETS; i++) {
        BYTE* node = (BYTE*)buckets[i];
        while (node) {
            BYTE* nxt = *(BYTE**)(node + 0x30);
            *(void**)(node + 0x2C) = NULL;
            *(void**)(node + 0x30) = *freelistPtr;
            *freelistPtr = node;
            node = nxt;
        }
        buckets[i] = NULL;
    }
}

static void __fastcall ActPairDestroy(void* tbl, void* /*edx*/)
{
    PFN_EngineFree fnFree = (PFN_EngineFree)(g_addr->engineFreeVA);
    DWORD* hdr = (DWORD*)tbl;
    if (hdr[0] == ACT_EXT_MAGIC0 && hdr[2] == ACT_EXT_MAGIC2) {
        ActivePairState* st = (ActivePairState*)hdr[1];
        if (st) {
            if (st->nodes) VirtualFree(st->nodes, 0, MEM_RELEASE);
            if (st->origLinks) VirtualFree(st->origLinks, 0, MEM_RELEASE);
            VirtualFree(st, 0, MEM_RELEASE);
        }
        hdr[0] = 0;
        hdr[1] = 0;
        hdr[2] = 0;
    } else {
        void** buckets = (void**)tbl;
        for (DWORD i = 0; i < ACT_ORIG_BUCKETS; i++) {
            BYTE* node = (BYTE*)buckets[i];
            while (node) {
                BYTE* nxt = *(BYTE**)(node + 0x30);
                fnFree(node);
                node = nxt;
            }
            buckets[i] = NULL;
        }
    }
    void** freelistPtr = (void**)((BYTE*)tbl + 0x124C);
    BYTE* fl = (BYTE*)(*freelistPtr);
    while (fl) {
        BYTE* nxt = *(BYTE**)(fl + 0x30);
        fnFree(fl);
        fl = nxt;
    }
    *freelistPtr = NULL;
}

// ---------------------------------------------------------------------------
// Feature 29: AIGroupOpt v2 (Retail-1.12 bit-exact O(1) AIGroup::remove +
//             O(1) size==1 check in 0x008150E0)
//   - Compact dynamic open-addressing map (4096 initial slots = 48KB L2-resident
//     static buffer, auto-growing x2 via VirtualAlloc up to 131072 slots;
//     process-lifetime retention, never freed in DLL_PROCESS_DETACH)
//   - Tombstone-free Knuth Algorithm R backward-shift deletion with unbounded
//     linear-probe lookup & shift; unified OOM / MAX_CAP clear guarantees <50%
//     load factor at all times (provable termination, zero stale probe-cap hits)
//   - Zero-LOCK owner-thread fast path via __readfsdword(0x24) + permanent
//     one-way g_aiGrpDisabled latch (if ever re-enabled in future, MUST clear
//     map first); non-owner threads never touch g_aiGrpMap
//   - Inline Object::leaveGroup (0x006DDED0, 29B verified) fast check:
//     skip when [obj+0x238]==NULL, direct clear when ==grp, TLS-guarded call
//     when !=grp; thin pass-through HookedAIGroupDtor eliminates O(N^2) dtor
//     pre-purge fallbacks
// ---------------------------------------------------------------------------
static const DWORD AIGRP_INIT_CAP = 4096u;
static const DWORD AIGRP_MAX_CAP  = 131072u;

struct AIGrpSlot {
    void* grp;
    void* obj;
    void* node;
};

static AIGrpSlot  g_aiGrpInitBuf[AIGRP_INIT_CAP];
static AIGrpSlot* g_aiGrpMap  = g_aiGrpInitBuf;
static DWORD      g_aiGrpCap  = AIGRP_INIT_CAP;
static DWORD      g_aiGrpMask = AIGRP_INIT_CAP - 1u;
static DWORD      g_aiGrpLive = 0;
// Permanent one-way disable latch (never reset to 0 without clearing g_aiGrpMap).
static volatile LONG g_aiGrpDisabled = 0;
// Step 2H (v3): enabled only after full-body signature verification of pAdd/pEnter/pRemove + all 3 hooks installed.
static bool g_aiGrpReuseEnabled = false;

__declspec(thread) static void* tls_aiGrpReenterGrp = NULL;
__declspec(thread) static void* tls_aiGrpReenterObj = NULL;

typedef void (__thiscall *PFN_AIGroupAdd)(void* grp, void* obj);
typedef BYTE (__thiscall *PFN_AIGroupRemove)(void* grp, void* obj);
typedef void (__thiscall *PFN_AIGroupDtor)(void* grp);
typedef void (__thiscall *PFN_ObjLeaveGroup)(void* obj);
typedef void (__thiscall *PFN_AIGroupOnEmpty)(void* mgr, void* grp);

static PFN_AIGroupAdd    g_origAIGroupAdd    = NULL;
static PFN_AIGroupRemove g_origAIGroupRemove = NULL;
static PFN_AIGroupDtor   g_origAIGroupDtor   = NULL;
static PFN_ObjLeaveGroup g_pfnObjLeaveGroup  = NULL;

static __declspec(noinline) bool AIGrpEnterSlow(DWORD tid)
{
    for (;;) {
        if (g_aiGrpDisabled) return false;
        DWORD owner = g_aiGrpOwnerTid;
        if (owner == tid) return true;
        if (owner == 0) {
            InterlockedCompareExchange((volatile LONG*)&g_aiGrpOwnerTid, (LONG)tid, 0);
            continue;
        }
        InterlockedIncrement(&g_aiGrpNonOwnerCalls);
        InterlockedExchange(&g_aiGrpDisabled, 1);
        return false;
    }
}

static __forceinline bool AIGrpOwnerFast()
{
    if (g_aiGrpDisabled) return false;
    DWORD tid = __readfsdword(0x24);
    if (tid == g_aiGrpOwnerTid) return true;
    return AIGrpEnterSlow(tid);
}

// Returns full unmasked 32-bit hash; callers apply & g_aiGrpMask (or & newMask).
static __forceinline DWORD AIGrpHash(void* grp, void* obj)
{
    DWORD a = (DWORD)(uintptr_t)grp;
    DWORD b = (DWORD)(uintptr_t)obj;
    DWORD h = (a * 0x9E3779B1u) ^ (b * 0x85EBCA77u);
    h ^= h >> 16;
    h *= 0x21F0AAADu;
    h ^= h >> 15;
    return h;
}

static __declspec(noinline) void AIGrpMapGrowOrClear()
{
    if (g_aiGrpCap < AIGRP_MAX_CAP) {
        DWORD newCap = g_aiGrpCap * 2u;
        SIZE_T bytes = (SIZE_T)newCap * sizeof(AIGrpSlot);
        AIGrpSlot* newMap = (AIGrpSlot*)VirtualAlloc(NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (newMap) {
            DWORD newMask = newCap - 1u;
            AIGrpSlot* oldMap = g_aiGrpMap;
            DWORD oldCap = g_aiGrpCap;
            for (DWORD i = 0; i < oldCap; i++) {
                void* g = oldMap[i].grp;
                if (g != NULL) {
                    DWORD idx = AIGrpHash(g, oldMap[i].obj) & newMask;
                    while (newMap[idx].grp != NULL) {
                        idx = (idx + 1u) & newMask;
                    }
                    newMap[idx] = oldMap[i];
                }
            }
            g_aiGrpMap  = newMap;
            g_aiGrpCap  = newCap;
            g_aiGrpMask = newMask;
            if (oldMap != g_aiGrpInitBuf) {
                VirtualFree(oldMap, 0, MEM_RELEASE);
            }
            return;
        }
    }
    // OOM or reached AIGRP_MAX_CAP: clear table so load factor stays < 50% (bit-exact fallback).
    memset(g_aiGrpMap, 0, (SIZE_T)g_aiGrpCap * sizeof(AIGrpSlot));
    g_aiGrpLive = 0;
    ++g_aiGrpClears;
}

static void AIGrpMapPut(void* grp, void* obj, void* node)
{
    if (!grp || !obj || !node) return;
    DWORD mask = g_aiGrpMask;
    AIGrpSlot* map = g_aiGrpMap;
    DWORD idx = AIGrpHash(grp, obj) & mask;
    for (;;) {
        void* g = map[idx].grp;
        if (g == NULL) break;
        if (g == grp && map[idx].obj == obj) {
            map[idx].node = node;
            return;
        }
        idx = (idx + 1u) & mask;
    }
    if ((g_aiGrpLive + 1u) * 2u > g_aiGrpCap) {
        AIGrpMapGrowOrClear();
        mask = g_aiGrpMask;
        map  = g_aiGrpMap;
        idx  = AIGrpHash(grp, obj) & mask;
        while (map[idx].grp != NULL) {
            idx = (idx + 1u) & mask;
        }
    }
    map[idx].grp  = grp;
    map[idx].obj  = obj;
    map[idx].node = node;
    g_aiGrpLive++;
}

static void* AIGrpMapTake(void* grp, void* obj)
{
    if (!grp || !obj) return NULL;
    DWORD mask = g_aiGrpMask;
    AIGrpSlot* map = g_aiGrpMap;
    DWORD idx = AIGrpHash(grp, obj) & mask;
    for (;;) {
        void* g = map[idx].grp;
        if (g == NULL) return NULL;
        if (g == grp && map[idx].obj == obj) {
            void* node = map[idx].node;
            g_aiGrpLive--;
            // Knuth Algorithm R backward-shift deletion (no tombstones).
            DWORD hole = idx;
            DWORD cur  = (hole + 1u) & mask;
            while (map[cur].grp != NULL) {
                DWORD home = AIGrpHash(map[cur].grp, map[cur].obj) & mask;
                if (((hole - home) & mask) < ((cur - home) & mask)) {
                    map[hole] = map[cur];
                    hole = cur;
                }
                cur = (cur + 1u) & mask;
            }
            map[hole].grp  = NULL;
            map[hole].obj  = NULL;
            map[hole].node = NULL;
            return node;
        }
        idx = (idx + 1u) & mask;
    }
}

static void* AIGrpMapFind(void* grp, void* obj)
{
    if (!grp || !obj) return NULL;
    DWORD mask = g_aiGrpMask;
    AIGrpSlot* map = g_aiGrpMap;
    DWORD idx = AIGrpHash(grp, obj) & mask;
    for (;;) {
        void* g = map[idx].grp;
        if (g == NULL) return NULL;
        if (g == grp && map[idx].obj == obj) {
            return map[idx].node;
        }
        idx = (idx + 1u) & mask;
    }
}

static void __fastcall HookedAIGroupAdd(void* grp, void* /*edx*/, void* obj)
{
    if (!grp || !AIGrpOwnerFast()) {
        g_origAIGroupAdd(grp, obj);
        return;
    }
    BYTE* sentinel = (BYTE*)grp + 4;
    if (g_aiGrpReuseEnabled && obj && !g_aiGrpDisabled && *(void**)((BYTE*)obj + 0x374) != NULL) {
        void* oldGrp = *(void**)((BYTE*)obj + 0x238);
        if (oldGrp == grp) {
            // Case A: Same-group re-add -> in-place move-to-tail (zero alloc/free/map-write).
            void* node = AIGrpMapFind(grp, obj);
            if (node && node != (void*)sentinel) {
                void* nxt  = *(void**)((BYTE*)node + 0);
                void* prv  = *(void**)((BYTE*)node + 4);
                void* nObj = *(void**)((BYTE*)node + 8);
                if (nObj == obj && nxt && prv &&
                    *(void**)((BYTE*)nxt + 4) == node &&
                    *(void**)((BYTE*)prv + 0) == node) {
                    if (nxt != (void*)sentinel) {
                        *(void**)((BYTE*)prv + 0) = nxt;
                        *(void**)((BYTE*)nxt + 4) = prv;
                        void* tail = *(void**)(sentinel + 4);
                        *(void**)((BYTE*)node + 0) = (void*)sentinel;
                        *(void**)((BYTE*)node + 4) = tail;
                        *(void**)((BYTE*)tail + 0) = node;
                        *(void**)(sentinel + 4)    = node;
                    }
                    *((BYTE*)grp + 0x14) = 1;
                    ++g_aiGrpSameHits;
                    return;
                }
            }
        } else if (oldGrp != NULL) {
            // Case B: Cross-group move -> reuse oldGrp's 12B node directly at tail of grp.
            void* node = AIGrpMapTake(oldGrp, obj);
            if (node) {
                BYTE* oldSentinel = (BYTE*)oldGrp + 4;
                if (node != (void*)oldSentinel) {
                    void* nxt  = *(void**)((BYTE*)node + 0);
                    void* prv  = *(void**)((BYTE*)node + 4);
                    void* nObj = *(void**)((BYTE*)node + 8);
                    if (nObj == obj && nxt && prv &&
                        *(void**)((BYTE*)nxt + 4) == node &&
                        *(void**)((BYTE*)prv + 0) == node) {
                        // Unlink from oldGrp
                        *(void**)((BYTE*)prv + 0) = nxt;
                        *(void**)((BYTE*)nxt + 4) = prv;

                        // Append reused node to tail of grp (node+8 remains obj)
                        void* tail = *(void**)(sentinel + 4);
                        *(void**)((BYTE*)node + 0) = (void*)sentinel;
                        *(void**)((BYTE*)node + 4) = tail;
                        *(void**)((BYTE*)tail + 0) = node;
                        *(void**)(sentinel + 4)    = node;

                        AIGrpMapPut(grp, obj, node);

                        // Exact 0x006FCD20 + 0x00815020 side-effect order
                        *(void**)((BYTE*)obj + 0x238) = NULL;
                        *((BYTE*)oldGrp + 0x14) = 1;
                        if (*(void**)oldSentinel == (void*)oldSentinel) {
                            const Phase5Addrs* p5 = g_addr->p5;
                            void* mgr = *(void**)(uintptr_t)p5->theAIVA;
                            ((PFN_AIGroupOnEmpty)(uintptr_t)p5->aiGroupOnEmptyVA)(mgr, oldGrp);
                            // oldGrp may be freed by onEmpty; zero deref after this.
                        }
                        *(void**)((BYTE*)obj + 0x238) = grp;
                        *((BYTE*)grp + 0x14) = 1;
                        ++g_aiGrpMoveHits;
                        return;
                    }
                }
            }
        }
    }
    void* prevTail = *(void**)((BYTE*)grp + 8);
    g_origAIGroupAdd(grp, obj);
    if (obj && !g_aiGrpDisabled) {
        void* newTail = *(void**)((BYTE*)grp + 8);
        if (newTail != prevTail && newTail != (void*)sentinel && *(void**)((BYTE*)newTail + 8) == obj) {
            AIGrpMapPut(grp, obj, newTail);
        }
    }
}

static BYTE __fastcall HookedAIGroupRemove(void* grp, void* /*edx*/, void* obj)
{
    if (!grp || !obj || !AIGrpOwnerFast()) {
        return g_origAIGroupRemove(grp, obj);
    }
    if (grp == tls_aiGrpReenterGrp && obj == tls_aiGrpReenterObj) {
        ++g_aiGrpReenterHits;
        return 0;
    }

    void* node = AIGrpMapTake(grp, obj);
    if (node) {
        BYTE* sentinel = (BYTE*)grp + 4;
        if (node != (void*)sentinel) {
            void* nxt  = *(void**)((BYTE*)node + 0);
            void* prv  = *(void**)((BYTE*)node + 4);
            void* nObj = *(void**)((BYTE*)node + 8);
            if (nObj == obj && nxt && prv &&
                *(void**)((BYTE*)nxt + 4) == node &&
                *(void**)((BYTE*)prv + 0) == node) {
                *(void**)((BYTE*)prv + 0) = nxt;
                *(void**)((BYTE*)nxt + 4) = prv;

                ((PFN_EngineFree)(g_addr->engineFreeVA))(node);

                void* objGrp = *(void**)((BYTE*)obj + 0x238);
                if (objGrp == grp) {
                    *(void**)((BYTE*)obj + 0x238) = NULL;
                } else if (objGrp != NULL) {
                    void* prevGrp = tls_aiGrpReenterGrp;
                    void* prevObj = tls_aiGrpReenterObj;
                    tls_aiGrpReenterGrp = grp;
                    tls_aiGrpReenterObj = obj;
                    g_pfnObjLeaveGroup(obj);
                    tls_aiGrpReenterGrp = prevGrp;
                    tls_aiGrpReenterObj = prevObj;
                }

                *((BYTE*)grp + 0x14) = 1;
                ++g_aiGrpFastHits;

                if (*(void**)sentinel == (void*)sentinel) {
                    const Phase5Addrs* p5 = g_addr->p5;
                    void* mgr = *(void**)(uintptr_t)p5->theAIVA;
                    ((PFN_AIGroupOnEmpty)(uintptr_t)p5->aiGroupOnEmptyVA)(mgr, grp);
                    return 1; // grp may be freed by onEmpty; zero deref after this.
                }
                return 0;
            }
        }
    }

    ++g_aiGrpFallbacks;
    return g_origAIGroupRemove(grp, obj);
}

static void __fastcall HookedAIGroupDtor(void* grp, void* /*edx*/)
{
    // Thin pass-through: ~AIGroup calls leaveGroup -> HookedAIGroupRemove,
    // which naturally pops every non-NULL key from g_aiGrpMap in O(1).
    g_origAIGroupDtor(grp);
}

static void InstallAIGroupOpt(BYTE* exe)
{
    if (!g_addr->p5 || g_peStamp != g_addr->timeDateStamp || !g_addr->p5->aiGroupAddRva) return;
    const Phase5Addrs* p5 = g_addr->p5;

    BYTE* pAdd    = exe + p5->aiGroupAddRva;
    BYTE* pRemove = exe + p5->aiGroupRemoveRva;
    BYTE* pDtor   = exe + p5->aiGroupDtorRva;
    BYTE* pLeave  = exe + p5->objLeaveGroupRva;
    BYTE* pEnter  = exe + p5->objEnterGroupRva;
    BYTE* pSize1  = exe + p5->aiGroupSize1Rva;
    BYTE* pKindOf = exe + p5->objKindOfMaskRva;

    static const BYTE expAdd[5]    = { 0x83, 0xEC, 0x24, 0x53, 0x57 };
    static const BYTE expRemove[5] = { 0x53, 0x8B, 0x5C, 0x24, 0x08 };
    static const BYTE expDtor[7]   = { 0x53, 0x56, 0x8B, 0xD9, 0x8B, 0x43, 0x04 };
    static const BYTE expLeave[29] = {
        0x8B, 0xC1, 0x8B, 0x88, 0x38, 0x02, 0x00, 0x00, 0x85, 0xC9,
        0x74, 0x10, 0x50, 0xC7, 0x80, 0x38, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0xE8, 0x34, 0x71, 0x13, 0x00, 0xC3
    };
    static const BYTE expAddFull[182] = {
        0x83, 0xEC, 0x24, 0x53, 0x57, 0x8B, 0x7C, 0x24, 0x30, 0x85, 0xFF, 0x8B,
        0xD9, 0x0F, 0x84, 0x9B, 0x00, 0x00, 0x00, 0x33, 0xC0, 0x8B, 0xC8, 0x8B,
        0xD0, 0x89, 0x44, 0x24, 0x10, 0x89, 0x44, 0x24, 0x18, 0x89, 0x44, 0x24,
        0x1C, 0x89, 0x44, 0x24, 0x20, 0x89, 0x44, 0x24, 0x24, 0x89, 0x44, 0x24,
        0x28, 0x0D, 0x00, 0x02, 0x00, 0x00, 0x81, 0xCA, 0x00, 0x00, 0x00, 0x02,
        0x81, 0xC9, 0x00, 0x00, 0x00, 0x08, 0x83, 0xBF, 0x74, 0x03, 0x00, 0x00,
        0x00, 0x89, 0x44, 0x24, 0x08, 0x89, 0x54, 0x24, 0x14, 0x89, 0x4C, 0x24,
        0x0C, 0x75, 0x10, 0x8D, 0x44, 0x24, 0x08, 0x50, 0x8B, 0xCF, 0xE8, 0x9D,
        0xDE, 0xFB, 0xFF, 0x84, 0xC0, 0x74, 0x47, 0x56, 0x68, 0xD1, 0x00, 0x00,
        0x00, 0x68, 0xD8, 0x5F, 0xBD, 0x00, 0x6A, 0x00, 0x6A, 0x00, 0x68, 0xCC,
        0x5F, 0xBD, 0x00, 0x6A, 0x0C, 0x8D, 0x73, 0x04, 0xE8, 0x9B, 0x51, 0xBF,
        0xFF, 0x8D, 0x48, 0x08, 0x83, 0xC4, 0x18, 0x85, 0xC9, 0x74, 0x02, 0x89,
        0x39, 0x89, 0x30, 0x8B, 0x4E, 0x04, 0x89, 0x48, 0x04, 0x8B, 0x56, 0x04,
        0x89, 0x02, 0x53, 0x8B, 0xCF, 0x89, 0x46, 0x04, 0xE8, 0xB7, 0xB4, 0xED,
        0xFF, 0xC6, 0x43, 0x14, 0x01, 0x5E, 0x5F, 0x5B, 0x83, 0xC4, 0x24, 0xC2,
        0x04, 0x00
    };
    static const BYTE expEnterFull[57] = {
        0x56, 0x8B, 0xF1, 0x8B, 0x8E, 0x38, 0x02, 0x00, 0x00, 0x85, 0xC9, 0x74,
        0x1E, 0x56, 0xC7, 0x86, 0x38, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xE8, 0xE3, 0x82, 0x11, 0x00, 0x8B, 0x44, 0x24, 0x08, 0x89, 0x86, 0x38,
        0x02, 0x00, 0x00, 0x5E, 0xC2, 0x04, 0x00, 0x8B, 0x4C, 0x24, 0x08, 0x89,
        0x8E, 0x38, 0x02, 0x00, 0x00, 0x5E, 0xC2, 0x04, 0x00
    };
    static const BYTE expRemoveFull[106] = {
        0x53, 0x8B, 0x5C, 0x24, 0x08, 0x56, 0x57, 0x8B, 0xF9, 0x8B, 0x47, 0x04,
        0x8D, 0x77, 0x04, 0x3B, 0xC6, 0x74, 0x4F, 0x39, 0x58, 0x08, 0x74, 0x06,
        0x8B, 0x00, 0x3B, 0xC6, 0x75, 0xF5, 0x3B, 0xC6, 0x74, 0x40, 0x8B, 0x00,
        0x8B, 0x40, 0x04, 0x8B, 0x48, 0x04, 0x8B, 0x10, 0x89, 0x11, 0x8B, 0x08,
        0x8B, 0x50, 0x04, 0x50, 0x89, 0x51, 0x04, 0xE8, 0xD4, 0x17, 0xC0, 0xFF,
        0x83, 0xC4, 0x04, 0x8B, 0xCB, 0xE8, 0x6A, 0x8E, 0xEC, 0xFF, 0xC6, 0x47,
        0x14, 0x01, 0x39, 0x36, 0x75, 0x14, 0x8B, 0x0D, 0x08, 0x89, 0xCE, 0x00,
        0x57, 0xE8, 0x76, 0xE9, 0xFF, 0xFF, 0xB0, 0x01, 0x5F, 0x5E, 0x5B, 0xC2,
        0x04, 0x00, 0x5F, 0x5E, 0x32, 0xC0, 0x5B, 0xC2, 0x04, 0x00
    };
    static const BYTE expSize1[29] = {
        0x8B, 0x06, 0x33, 0xD2, 0x3B, 0xC6, 0x74, 0x15,
        0x8D, 0xA4, 0x24, 0x00, 0x00, 0x00, 0x00, 0x8B,
        0x00, 0x83, 0xC2, 0x01, 0x3B, 0xC6, 0x75, 0xF7,
        0x83, 0xFA, 0x01, 0x74, 0x13
    };
    static const BYTE patchSize1[29] = {
        0x8B, 0x06,       // mov eax, [esi]
        0x3B, 0xC6,       // cmp eax, esi
        0x74, 0x17,       // je  0x81514E
        0x39, 0x30,       // cmp [eax], esi
        0x74, 0x26,       // je  0x815161
        0xEB, 0x11,       // jmp 0x81514E
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90
    };

    bool okLeave =
        RangeReadable((DWORD)(uintptr_t)pLeave, sizeof(expLeave)) &&
        memcmp(pLeave, expLeave, 23) == 0 &&
        CheckRel32Target(pLeave + 23, pRemove) &&
        pLeave[28] == expLeave[28];

    if (!RangeReadable((DWORD)(uintptr_t)pAdd, sizeof(expAdd)) || memcmp(pAdd, expAdd, sizeof(expAdd)) != 0 ||
        !RangeReadable((DWORD)(uintptr_t)pRemove, sizeof(expRemove)) || memcmp(pRemove, expRemove, sizeof(expRemove)) != 0 ||
        !RangeReadable((DWORD)(uintptr_t)pDtor, sizeof(expDtor)) || memcmp(pDtor, expDtor, sizeof(expDtor)) != 0 ||
        !okLeave) {
        Log("Feature29 SKIP: AIGroupOpt prologue/leaveGroup mismatch");
        return;
    }

    // Verify full bodies before InstallInlineHook overwrites prologues; mismatch degrades safely to v2.
    bool okAddFull =
        RangeReadable((DWORD)(uintptr_t)pAdd, sizeof(expAddFull)) &&
        memcmp(pAdd, expAddFull, 94) == 0 &&
        CheckRel32Target(pAdd + 94, pKindOf) &&
        memcmp(pAdd + 99, expAddFull + 99, 29) == 0 &&
        CheckRel32TargetOrExec(pAdd + 128, p5->aiGroupAllocVA) &&
        memcmp(pAdd + 133, expAddFull + 133, 31) == 0 &&
        CheckRel32Target(pAdd + 164, pEnter) &&
        memcmp(pAdd + 169, expAddFull + 169, sizeof(expAddFull) - 169) == 0;
    bool okEnterFull =
        RangeReadable((DWORD)(uintptr_t)pEnter, sizeof(expEnterFull)) &&
        memcmp(pEnter, expEnterFull, 24) == 0 &&
        CheckRel32Target(pEnter + 24, pRemove) &&
        memcmp(pEnter + 29, expEnterFull + 29, sizeof(expEnterFull) - 29) == 0;
    bool okRemoveFull =
        RangeReadable((DWORD)(uintptr_t)pRemove, sizeof(expRemoveFull)) &&
        memcmp(pRemove, expRemoveFull, 55) == 0 &&
        CheckRel32Target(pRemove + 55, (const BYTE*)(uintptr_t)g_addr->engineFreeVA) &&
        memcmp(pRemove + 60, expRemoveFull + 60, 5) == 0 &&
        CheckRel32Target(pRemove + 65, pLeave) &&
        memcmp(pRemove + 70, expRemoveFull + 70, 10) == 0 &&
        *(const DWORD*)(pRemove + 80) == p5->theAIVA &&
        pRemove[84] == expRemoveFull[84] &&
        CheckRel32Target(pRemove + 85, (const BYTE*)(uintptr_t)p5->aiGroupOnEmptyVA) &&
        memcmp(pRemove + 90, expRemoveFull + 90, sizeof(expRemoveFull) - 90) == 0;
    bool sigReuseOk = okAddFull && okEnterFull && okRemoveFull;

    g_pfnObjLeaveGroup = (PFN_ObjLeaveGroup)pLeave;
    memset(g_aiGrpInitBuf, 0, sizeof(g_aiGrpInitBuf));
    g_aiGrpMap  = g_aiGrpInitBuf;
    g_aiGrpCap  = AIGRP_INIT_CAP;
    g_aiGrpMask = AIGRP_INIT_CAP - 1u;
    g_aiGrpLive = 0;

    // Install dtor & remove first, then add (which populates shadow map)
    bool okDtor = InstallInlineHook(pDtor, (void*)&HookedAIGroupDtor, 7, (void**)&g_origAIGroupDtor);
    bool okRem  = okDtor && InstallInlineHook(pRemove, (void*)&HookedAIGroupRemove, 5, (void**)&g_origAIGroupRemove);
    bool okAdd  = okRem  && InstallInlineHook(pAdd, (void*)&HookedAIGroupAdd, 5, (void**)&g_origAIGroupAdd);
    g_aiGrpReuseEnabled = (sigReuseOk && okDtor && okRem && okAdd);

    bool okSize1 = false;
    if (RangeReadable((DWORD)(uintptr_t)pSize1, sizeof(expSize1)) && memcmp(pSize1, expSize1, sizeof(expSize1)) == 0) {
        DWORD oldProt = 0;
        if (VirtualProtect(pSize1, sizeof(patchSize1), PAGE_EXECUTE_READWRITE, &oldProt)) {
            memcpy(pSize1, patchSize1, sizeof(patchSize1));
            VirtualProtect(pSize1, sizeof(patchSize1), oldProt, &oldProt);
            FlushInstructionCache(GetCurrentProcess(), pSize1, sizeof(patchSize1));
            okSize1 = true;
        }
    }

    Log("Feature29 installed: AIGroupOpt v3 (shadowRemove=%d reuse=%d size1=%d initCap=%u) @ %p/%p/%p",
        (okDtor && okRem && okAdd) ? 1 : 0, g_aiGrpReuseEnabled ? 1 : 0, okSize1 ? 1 : 0, (unsigned)AIGRP_INIT_CAP, pAdd, pRemove, pDtor);
}

static void InstallActivePairOpt(BYTE* exe)
{
    const DWORD updateRva  = g_addr->actUpdateRva;
    const DWORD procRva    = g_addr->actProcRva;
    const DWORD removeRva  = g_addr->actRemoveRva;
    const DWORD insertRva  = g_addr->actInsertRva;
    const DWORD clearRva   = g_addr->actClearRva;
    const DWORD destroyRva = g_addr->actDestroyRva;

    static const BYTE expUpdate[12]  = { 0x8B, 0x81, 0x10, 0xAE, 0x00, 0x00, 0x56, 0x33, 0xF6, 0x57, 0x89, 0xB1 };
    static const BYTE expProc[12]    = { 0x83, 0xEC, 0x0C, 0x53, 0x55, 0x8B, 0xE9, 0x8B, 0x85, 0x10, 0xAE, 0x00 };
    static const BYTE expRemove[12]  = { 0x8B, 0x44, 0x24, 0x04, 0x53, 0x56, 0x8B, 0x70, 0x08, 0x57, 0x8B, 0x78 };
    static const BYTE expInsert[12]  = { 0x53, 0x55, 0x8B, 0xE9, 0x8B, 0x9D, 0x4C, 0x12, 0x00, 0x00, 0x85, 0xDB };
    static const BYTE expClear[12]   = { 0x56, 0x57, 0x33, 0xF6, 0x8B, 0x04, 0xB1, 0x85, 0xC0, 0x74, 0x1D, 0xEB };
    static const BYTE expDestroy[12] = { 0x53, 0x56, 0x57, 0x8B, 0xD9, 0x33, 0xFF, 0x8B, 0x04, 0xBB, 0x85, 0xC0 };

    if (!RangeReadable((DWORD)(exe + updateRva), 12)  || memcmp(exe + updateRva, expUpdate, 12) != 0 ||
        !RangeReadable((DWORD)(exe + procRva), 12)    || memcmp(exe + procRva, expProc, 12) != 0 ||
        !RangeReadable((DWORD)(exe + removeRva), 12)  || memcmp(exe + removeRva, expRemove, 12) != 0 ||
        !RangeReadable((DWORD)(exe + insertRva), 12)  || memcmp(exe + insertRva, expInsert, 12) != 0 ||
        !RangeReadable((DWORD)(exe + clearRva), 12)   || memcmp(exe + clearRva, expClear, 12) != 0 ||
        !RangeReadable((DWORD)(exe + destroyRva), 12) || memcmp(exe + destroyRva, expDestroy, 12) != 0) {
        Log("Feature16 SKIP: ActivePairOpt bytes mismatch");
        return;
    }

    // Install consumers/destructors first, then Insert (which stamps ext magic)
    if (InstallRawJmp(exe + destroyRva, (void*)&ActPairDestroy,           5) &&
        InstallRawJmp(exe + clearRva,   (void*)&ActPairClear,             7) &&
        InstallRawJmp(exe + removeRva,  (void*)&ActPairRemove,            5) &&
        InstallRawJmp(exe + updateRva,  (void*)&ActPairUpdateDirty,       6) &&
        InstallRawJmp(exe + procRva,    (void*)&ActPairProcessCollisions, 5) &&
        InstallRawJmp(exe + insertRva,  (void*)&ActPairInsert,           10)) {
        Log("Feature16 installed: ActivePairOpt (65536-bucket + 64B dense + 8B SoA origLinks) @ %p/%p/%p/%p",
            exe + updateRva, exe + procRva, exe + removeRva, exe + insertRva);
    } else {
        Log("Feature16 install FAILED");
    }
}

// ---------------------------------------------------------------------------
// Feature 18: ObjFilterOpt (SSE2 Lockstep-Safe ObjectFilter Acceleration)
//   Replaces RA3's heavily-called read-only ObjectFilter hot chain:
//     - 0x004DC740 (ObjectFilter::testKindOf, 288-bit / 9-DWORD mask)
//     - 0x004D9280 (ObjectFilter::testStatus, 224-bit / 7-DWORD mask)
//     - 0x004E39C0 (ObjectFilter::testObject, 81 callers across 74 funcs)
//   Collapses up to 8 nested function calls & 5 scalar bitmask loops into a
//   single branch-minimized SSE2 pass. 100% pure, read-only, bit-exact.
// ---------------------------------------------------------------------------
typedef void* (__fastcall *PFN_ObjGetTeam)(const BYTE* obj, void* edx);
typedef int   (__fastcall *PFN_PlayerGetRel)(const BYTE* player, void* edx, void* team);
typedef BYTE  (__fastcall *PFN_ObjFilterTestTpl)(const BYTE* self, void* edx,
                                                 const BYTE* tpl, const BYTE* objPlayer,
                                                 const BYTE* queryPlayer, DWORD skipRel);

static __forceinline BYTE TestKindOfSSE2(const BYTE* filter, const DWORD* objKind)
{
    const DWORD* excl = (const DWORD*)(filter + 0x34);
    __m128i zero = _mm_setzero_si128();
    __m128i o0 = _mm_loadu_si128((const __m128i*)(objKind + 0));
    __m128i o1 = _mm_loadu_si128((const __m128i*)(objKind + 4));
    DWORD   o8 = objKind[8];

    __m128i e0 = _mm_loadu_si128((const __m128i*)(excl + 0));
    __m128i e1 = _mm_loadu_si128((const __m128i*)(excl + 4));
    __m128i eHit = _mm_or_si128(_mm_and_si128(o0, e0), _mm_and_si128(o1, e1));
    if ((o8 & excl[8]) != 0 || _mm_movemask_epi8(_mm_cmpeq_epi32(eHit, zero)) != 0xFFFF) {
        return 0;
    }

    DWORD rule = *(const DWORD*)(filter + 4);
    if (rule == 1u) return 1;

    const DWORD* inc = (const DWORD*)(filter + 0x10);
    if (rule == 2u) {
        __m128i i0 = _mm_loadu_si128((const __m128i*)(inc + 0));
        __m128i i1 = _mm_loadu_si128((const __m128i*)(inc + 4));
        __m128i any = _mm_or_si128(_mm_and_si128(o0, i0), _mm_and_si128(o1, i1));
        return ((o8 & inc[8]) != 0 || _mm_movemask_epi8(_mm_cmpeq_epi32(any, zero)) != 0xFFFF) ? 1 : 0;
    }

    if (rule == 3u) {
        __m128i i0 = _mm_loadu_si128((const __m128i*)(inc + 0));
        __m128i i1 = _mm_loadu_si128((const __m128i*)(inc + 4));
        DWORD   i8 = inc[8];
        __m128i iOr = _mm_or_si128(i0, i1);
        if (i8 == 0u && _mm_movemask_epi8(_mm_cmpeq_epi32(iOr, zero)) == 0xFFFF) {
            return 0;
        }
        const DWORD* gforb = (const DWORD*)(g_addr->objFilterGforbVA);
        __m128i f0 = _mm_loadu_si128((const __m128i*)(gforb + 0));
        __m128i f1 = _mm_loadu_si128((const __m128i*)(gforb + 4));
        __m128i bad = _mm_or_si128(
            _mm_or_si128(_mm_and_si128(o0, f0), _mm_and_si128(o1, f1)),
            _mm_or_si128(_mm_andnot_si128(o0, i0), _mm_andnot_si128(o1, i1))
        );
        if (((o8 & gforb[8]) | (i8 & ~o8)) != 0u ||
            _mm_movemask_epi8(_mm_cmpeq_epi32(bad, zero)) != 0xFFFF) {
            return 0;
        }
        return 1;
    }
    return 0;
}

static __forceinline BYTE TestStatusSSE2(const BYTE* filter, const DWORD* objStatus)
{
    __m128i zero = _mm_setzero_si128();
    const DWORD* req  = *(const DWORD* const*)(filter + 0x58);
    const DWORD* forb = *(const DWORD* const*)(filter + 0x5C);
    if (!req && !forb) return 1;

    __m128i o0 = _mm_loadu_si128((const __m128i*)(objStatus + 0));
    DWORD o4 = objStatus[4], o5 = objStatus[5], o6 = objStatus[6];

    if (req) {
        __m128i r0 = _mm_loadu_si128((const __m128i*)(req + 0));
        DWORD rTail = req[4] | req[5] | req[6];
        if (rTail != 0u || _mm_movemask_epi8(_mm_cmpeq_epi32(r0, zero)) != 0xFFFF) {
            DWORD hitTail = (o4 & req[4]) | (o5 & req[5]) | (o6 & req[6]);
            __m128i hit0 = _mm_and_si128(o0, r0);
            if (hitTail == 0u && _mm_movemask_epi8(_mm_cmpeq_epi32(hit0, zero)) == 0xFFFF) {
                return 0;
            }
        }
    }

    if (forb) {
        __m128i f0 = _mm_loadu_si128((const __m128i*)(forb + 0));
        DWORD hitTail = (o4 & forb[4]) | (o5 & forb[5]) | (o6 & forb[6]);
        __m128i hit0 = _mm_and_si128(o0, f0);
        if (hitTail != 0u || _mm_movemask_epi8(_mm_cmpeq_epi32(hit0, zero)) != 0xFFFF) {
            return 0;
        }
    }
    return 1;
}

static BYTE __fastcall HookedTestKindOf(const BYTE* self, void* /*edx*/, const DWORD* objKind)
{
    return TestKindOfSSE2(self, objKind);
}

static BYTE __fastcall HookedTestStatus(const BYTE* self, void* /*edx*/, const BYTE* obj)
{
    if (!obj) return 0;
    return TestStatusSSE2(self, (const DWORD*)(obj + 0x80));
}

static BYTE __fastcall HookedObjFilterTest(const BYTE* self, void* /*edx*/,
                                           const BYTE* obj, const BYTE* queryPlayer)
{
    if (!obj) return 0;
    const BYTE* tpl = *(const BYTE* const*)(obj + 4);
    if (!tpl) return 0;

    DWORD relMask = *(const DWORD*)(self + 8);
    const BYTE* objPlayer = NULL;
    if (relMask != 0u) {
        objPlayer = *(const BYTE* const*)(obj + 0x418);
        int rel = 1;
        if (queryPlayer) {
            void* team = ((PFN_ObjGetTeam)(g_addr->objGetTeamVA))(obj, NULL);
            rel = ((PFN_PlayerGetRel)(g_addr->playerGetRelVA))(queryPlayer, NULL, team);
        }
        if (rel == 0) {
            if ((relMask & 2u) == 0u) return 0;
        } else if (rel == 1) {
            if ((relMask & 4u) == 0u) return 0;
        } else if (rel == 2) {
            if ((relMask & 1u) == 0u) {
                if (!queryPlayer || !objPlayer ||
                    *(const DWORD*)(queryPlayer + 0x20) != *(const DWORD*)(objPlayer + 0x20) ||
                    (relMask & 8u) == 0u) {
                    return 0;
                }
            }
        } else {
            return 0;
        }
    }

    if ((*(const DWORD*)(self + 0x60) | *(const DWORD*)(self + 0x68)) == 0u) {
        if (!TestKindOfSSE2(self, (const DWORD*)(tpl + 0xC0))) return 0;
    } else {
        if (!objPlayer) objPlayer = *(const BYTE* const*)(obj + 0x418);
        if (!((PFN_ObjFilterTestTpl)(g_addr->objFilterTestTplVA))(self, NULL, tpl, objPlayer, queryPlayer, 1u)) {
            return 0;
        }
    }

    return TestStatusSSE2(self, (const DWORD*)(obj + 0x80));
}

static void InstallObjFilterOpt(BYTE* exe)
{
    const DWORD kindOfRva = g_addr->objKindOfRva;
    const DWORD statusRva = g_addr->objStatusRva;
    const DWORD filterRva = g_addr->objFilterRva;
    static const BYTE expKindOf[6] = { 0x56, 0x57, 0x8B, 0x7C, 0x24, 0x0C };
    static const BYTE expStatus[6] = { 0x8B, 0x44, 0x24, 0x04, 0x85, 0xC0 };
    static const BYTE expFilter[8] = { 0x51, 0x53, 0x55, 0x56, 0x8B, 0x74, 0x24, 0x14 };

    if (!RangeReadable((DWORD)(exe + kindOfRva), 16) || memcmp(exe + kindOfRva, expKindOf, 6) != 0 ||
        !RangeReadable((DWORD)(exe + statusRva), 16) || memcmp(exe + statusRva, expStatus, 6) != 0 ||
        !RangeReadable((DWORD)(exe + filterRva), 16) || memcmp(exe + filterRva, expFilter, 8) != 0) {
        Log("Feature18 SKIP: ObjFilterOpt bytes mismatch");
        return;
    }

    if (InstallRawJmp(exe + kindOfRva, (void*)&HookedTestKindOf, 6) &&
        InstallRawJmp(exe + statusRva, (void*)&HookedTestStatus, 6) &&
        InstallRawJmp(exe + filterRva, (void*)&HookedObjFilterTest, 8)) {
        Log("Feature18 installed: ObjFilterOpt (SSE2 KindOf/Status/TestObject) @ %p/%p/%p",
            exe + kindOfRva, exe + statusRva, exe + filterRva);
    } else {
        Log("Feature18 install FAILED");
    }
}

// ---------------------------------------------------------------------------
// Feature 19: AudioNullFix (pure AOB scan in .text, Retail + Steam universal)
//   Fixes rw::audio async stream worker-thread crash (read [eax+0x0C] when
//   eax == [esi+0x1AC] == NULL, e.g. 0x0096D821 on Steam / 0x009CF281 Retail).
//   At matched dispatch site (+4, 19 bytes):
//     8B 86 AC 01 00 00    mov eax, [esi+0x1AC]
//     52                   push edx
//     50                   push eax
//     8D 8E B8 01 00 00    lea ecx, [esi+0x1B8]
//     E8 xx xx xx xx       call callee (ret 0x24; 7 args = 0x1C already pushed)
//   Epilog (+23):
//     5F 5E 5D 5B 83 C4 08 C2 04 00
// ---------------------------------------------------------------------------
static DWORD g_audioCalleeAddr = 0;
static DWORD g_audioEpilogAddr = 0;

static void __stdcall AudioNullLogPrevented()
{
    LONG n = InterlockedIncrement(&g_audioNullPrevented);
    if (n <= 5 || (n % 100) == 0) {
        Log("Feature19 AudioNullFix: prevented NULL rw::audio stream deref (#%ld)", n);
    }
}

static void __declspec(naked) AudioNullDetour()
{
    __asm {
        mov eax, dword ptr [esi + 0x1AC]
        test eax, eax
        jz L_audio_null
        push edx
        push eax
        lea ecx, dword ptr [esi + 0x1B8]
        call dword ptr [g_audioCalleeAddr]
        jmp dword ptr [g_audioEpilogAddr]
    L_audio_null:
        add esp, 0x1C
        pushad
        pushfd
        call AudioNullLogPrevented
        popfd
        popad
        xor eax, eax
        jmp dword ptr [g_audioEpilogAddr]
    }
}

static BYTE* AobScanTextUnique(BYTE* exe, const BYTE* pat, const char* mask, int* hitCountOut)
{
    if (hitCountOut) *hitCountOut = 0;
    if (!exe || !pat || !mask) return NULL;
    size_t patLen = strlen(mask);
    if (patLen == 0) return NULL;

    BYTE* firstHit = NULL;
    int hits = 0;

    __try {
        IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)exe;
        if (!RangeReadable((DWORD)dos, sizeof(IMAGE_DOS_HEADER)) ||
            dos->e_magic != IMAGE_DOS_SIGNATURE ||
            dos->e_lfanew < 0 || dos->e_lfanew > 0x10000) {
            return NULL;
        }
        IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(exe + dos->e_lfanew);
        if (!RangeReadable((DWORD)nt, sizeof(IMAGE_NT_HEADERS)) ||
            nt->Signature != IMAGE_NT_SIGNATURE) {
            return NULL;
        }
        WORD optSz = nt->FileHeader.SizeOfOptionalHeader;
        if (optSz < sizeof(IMAGE_OPTIONAL_HEADER32) || optSz > 0x1000) {
            return NULL;
        }
        WORD nSec = nt->FileHeader.NumberOfSections;
        if (nSec == 0 || nSec > 96) {
            return NULL;
        }
        IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        if (!RangeReadable((DWORD)sec, (DWORD)nSec * sizeof(IMAGE_SECTION_HEADER))) {
            return NULL;
        }
        DWORD sizeOfImage = nt->OptionalHeader.SizeOfImage;
        if (sizeOfImage < 0x1000) {
            return NULL;
        }

        for (WORD s = 0; s < nSec; s++) {
            if ((sec[s].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) continue;
            DWORD vaddr = sec[s].VirtualAddress;
            DWORD vsize = sec[s].Misc.VirtualSize ? sec[s].Misc.VirtualSize : sec[s].SizeOfRawData;
            if (vsize < patLen || vaddr >= sizeOfImage || vsize > sizeOfImage - vaddr) continue;
            BYTE* start = exe + vaddr;
            if (!RangeReadable((DWORD)start, vsize)) continue;

            DWORD limit = vsize - (DWORD)patLen;
            for (DWORD i = 0; i <= limit; i++) {
                if (mask[0] != '?' && start[i] != pat[0]) continue;
                bool match = true;
                for (size_t j = 1; j < patLen; j++) {
                    if (mask[j] != '?' && start[i + j] != pat[j]) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    hits++;
                    if (!firstHit) firstHit = start + i;
                    if (hits > 1) {
                        if (hitCountOut) *hitCountOut = hits;
                        return NULL;
                    }
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        if (hitCountOut) *hitCountOut = 0;
        return NULL;
    }

    if (hitCountOut) *hitCountOut = hits;
    return (hits == 1) ? firstHit : NULL;
}

static void InstallAudioNullFix(BYTE* exe)
{
    static const BYTE patAudio[33] = {
        0x83, 0xE0, 0xFC, 0x50,
        0x8B, 0x86, 0xAC, 0x01, 0x00, 0x00,
        0x52, 0x50,
        0x8D, 0x8E, 0xB8, 0x01, 0x00, 0x00,
        0xE8, 0x00, 0x00, 0x00, 0x00,
        0x5F, 0x5E, 0x5D, 0x5B, 0x83, 0xC4, 0x08, 0xC2, 0x04, 0x00
    };
    static const char maskAudio[] = "xxxxxxxxxxxxxxxxxxx????xxxxxxxxxx";

    int hits = 0;
    BYTE* hit = AobScanTextUnique(exe, patAudio, maskAudio, &hits);
    if (!hit) {
        Log("Feature19 SKIP: AudioNullFix AOB scan failed (hits=%d)", hits);
        return;
    }

    BYTE* patchSite = hit + 4;
    BYTE* callSite  = hit + 18;
    INT32 rel32     = *(INT32*)(callSite + 1);
    DWORD calleeAddr = (DWORD)(callSite + 5 + rel32);
    if (!IsAddrInExeCode(exe, calleeAddr) || !RangeReadable(calleeAddr, 16)) {
        Log("Feature19 SKIP: AudioNullFix callee=%p outside executable code", (void*)calleeAddr);
        return;
    }
    g_audioCalleeAddr = calleeAddr;
    g_audioEpilogAddr = (DWORD)(hit + 23);

    if (InstallRawJmp(patchSite, (void*)&AudioNullDetour, 19)) {
        Log("Feature19 installed: AudioNullFix (AOB rw::audio NULL guard) @ %p (callee=%p, epilog=%p)",
            patchSite, (void*)g_audioCalleeAddr, (void*)g_audioEpilogAddr);
    } else {
        Log("Feature19 install FAILED @ %p", patchSite);
    }
}

// ---------------------------------------------------------------------------
// Feature 23: TeamUafFix (dangling freed Team* guard, Retail + Steam universal)
//   Fixes crash in Team::has1F8 (Steam 0x0087AC68 / Retail 0x0083CBB8) reading
//   [0xDDDDDDDD + 0x10] when a deleted Team's freed memory is poisoned with
//   0xDDDDDDDD instead of zeroed, bypassing Object::getTeam()'s `field_1F8 == 0`
//   fallback check (Steam 0x0071C72A / Retail 0x006DE1EA).
//   100% lockstep-safe: only diverges on freed-poison / invalid pointers that
//   would otherwise immediately raise 0xC0000005.
// ---------------------------------------------------------------------------
static __forceinline bool IsBadHeapPtr32(DWORD p)
{
    return (p < 0x10000u || p == 0xDDDDDDDDu || p == 0xFEEEFEEEu || p == 0xCDCDCDCDu);
}

static void TeamUafLog(const char* site, const void* team, DWORD badVal)
{
    LONG n = InterlockedIncrement(&g_teamUafPrevented);
    if (n <= 5 || (n % 100) == 0) {
        Log("Feature23 TeamUafFix [%s]: prevented dangling Team*=%p (val=0x%08X, #%ld)",
            site, team, badVal, n);
    }
}

static void* __fastcall FallbackDefaultTeam(const BYTE* obj, const BYTE* badTeam, DWORD badVal)
{
    TeamUafLog("ObjGetTeam", badTeam, badVal);
    const BYTE* player = *(const BYTE* const*)(obj + 0x418);
    if (!player || IsBadHeapPtr32((DWORD)player)) return NULL;
    return *(void**)(player + 0xAC);
}

static void* __fastcall HookedObjGetTeam(const BYTE* obj, void* /*edx*/)
{
    if (!obj) return NULL;
    const BYTE* team = *(const BYTE* const*)(obj + 0x414);
    if (!team) return NULL;
    if (IsBadHeapPtr32((DWORD)team)) {
        return FallbackDefaultTeam(obj, team, (DWORD)team);
    }
    DWORD f1f8 = *(const DWORD*)(team + 0x1F8);
    if (f1f8 == 0u) {
        // Exact original fallback: m_controllingPlayer->getDefaultTeam()
        const BYTE* player = *(const BYTE* const*)(obj + 0x418);
        if (!player || IsBadHeapPtr32((DWORD)player)) return NULL;
        return *(void**)(player + 0xAC);
    }
    if (IsBadHeapPtr32(f1f8)) {
        return FallbackDefaultTeam(obj, team, f1f8);
    }
    DWORD f1fc = *(const DWORD*)(team + 0x1FC);
    if (f1fc == 0xDDDDDDDDu || f1fc == 0xFEEEFEEEu || f1fc == 0xCDCDCDCDu) {
        return FallbackDefaultTeam(obj, team, f1fc);
    }
    return (void*)team;
}

static BYTE __fastcall HookedTeamHas1F8(const BYTE* team, void* /*edx*/)
{
    if (!team || IsBadHeapPtr32((DWORD)team)) {
        TeamUafLog("has1F8-team", team, (DWORD)team);
        return 0;
    }
    DWORD p = *(const DWORD*)(team + 0x1F8);
    if (IsBadHeapPtr32(p)) {
        TeamUafLog("has1F8-ptr", team, p);
        return 0;
    }
    return (*(const DWORD*)(p + 0x10) != 0u) ? 1 : 0;
}

static BYTE __fastcall HookedTeamHas1FC(const BYTE* team, void* /*edx*/)
{
    if (!team || IsBadHeapPtr32((DWORD)team)) {
        TeamUafLog("has1FC-team", team, (DWORD)team);
        return 0;
    }
    DWORD p = *(const DWORD*)(team + 0x1FC);
    if (IsBadHeapPtr32(p)) {
        TeamUafLog("has1FC-ptr", team, p);
        return 0;
    }
    return (*(const DWORD*)(p + 0x10) != 0u) ? 1 : 0;
}

typedef int (__thiscall *PFN_TeamGetRel)(const void* self, const void* otherTeam);
static PFN_TeamGetRel g_origTeamGetRel = NULL;
static PFN_TeamGetRel g_playerGetRel   = NULL;

static int __fastcall HookedTeamGetRelationship(const BYTE* team, void* /*edx*/, const void* otherTeam)
{
    if (!team || IsBadHeapPtr32((DWORD)team)) {
        TeamUafLog("getRel-team", team, (DWORD)team);
        return 1; // NEUTRAL
    }
    DWORD f1f8 = *(const DWORD*)(team + 0x1F8);
    DWORD f1fc = *(const DWORD*)(team + 0x1FC);
    if (IsBadHeapPtr32(f1f8) || IsBadHeapPtr32(f1fc)) {
        TeamUafLog("getRel-ptr", team, IsBadHeapPtr32(f1f8) ? f1f8 : f1fc);
        if (g_playerGetRel) {
            DWORD proto = *(const DWORD*)(team + 0x04);
            if (!IsBadHeapPtr32(proto)) {
                DWORD player = *(const DWORD*)(proto + 0x08);
                if (!IsBadHeapPtr32(player)) {
                    return g_playerGetRel((const void*)player, otherTeam);
                }
            }
        }
        return 1; // NEUTRAL
    }
    return g_origTeamGetRel(team, otherTeam);
}

static void InstallTeamUafFix(BYTE* exe)
{
    int installed = 0;

    // 23A: Object::getTeam (exact 26-byte prefix at g_addr->objGetTeamVA)
    static const BYTE expGetTeam[26] = {
        0x8B, 0x81, 0x14, 0x04, 0x00, 0x00,
        0x85, 0xC0, 0x74, 0x14,
        0x83, 0xB8, 0xF8, 0x01, 0x00, 0x00, 0x00,
        0x75, 0x0B,
        0x8B, 0x89, 0x18, 0x04, 0x00, 0x00,
        0xE9
    };
    if (g_addr && g_addr->objGetTeamVA) {
        BYTE* getTeamAddr = (BYTE*)g_addr->objGetTeamVA;
        if (IsAddrInExeCode(exe, (DWORD)getTeamAddr) &&
            RangeReadable((DWORD)getTeamAddr, sizeof(expGetTeam)) &&
            memcmp(getTeamAddr, expGetTeam, sizeof(expGetTeam)) == 0) {
            if (InstallRawJmp(getTeamAddr, (void*)&HookedObjGetTeam, 6)) {
                installed++;
                Log("Feature23A installed: TeamUafFix Object::getTeam @ %p", getTeamAddr);
            } else {
                Log("Feature23A install FAILED @ %p", getTeamAddr);
            }
        } else {
            Log("Feature23A SKIP: Object::getTeam bytes mismatch @ %p", getTeamAddr);
        }
    }

    // 23B: Team::has1F8 (unique 17-byte AOB, Retail + Steam)
    static const BYTE patHas1F8[17] = {
        0x8B, 0x81, 0xF8, 0x01, 0x00, 0x00,
        0x33, 0xC9, 0x39, 0x48, 0x10,
        0x0F, 0x95, 0xC1, 0x8A, 0xC1, 0xC3
    };
    static const char mask17[] = "xxxxxxxxxxxxxxxxx";
    int hits1 = 0;
    BYTE* hit1 = AobScanTextUnique(exe, patHas1F8, mask17, &hits1);
    if (hit1 && InstallRawJmp(hit1, (void*)&HookedTeamHas1F8, 6)) {
        installed++;
        Log("Feature23B installed: TeamUafFix Team::has1F8 (AOB) @ %p", hit1);
    } else {
        Log("Feature23B SKIP/FAIL: Team::has1F8 AOB hits=%d", hits1);
    }

    // 23C: Team::has1FC (unique 17-byte AOB, Retail + Steam)
    static const BYTE patHas1FC[17] = {
        0x8B, 0x81, 0xFC, 0x01, 0x00, 0x00,
        0x33, 0xC9, 0x39, 0x48, 0x10,
        0x0F, 0x95, 0xC1, 0x8A, 0xC1, 0xC3
    };
    int hits2 = 0;
    BYTE* hit2 = AobScanTextUnique(exe, patHas1FC, mask17, &hits2);
    if (hit2 && InstallRawJmp(hit2, (void*)&HookedTeamHas1FC, 6)) {
        installed++;
        Log("Feature23C installed: TeamUafFix Team::has1FC (AOB) @ %p", hit2);
    } else {
        Log("Feature23C SKIP/FAIL: Team::has1FC AOB hits=%d", hits2);
    }

    // 23D: Module::getObject()->getTeam() inlined copy (unique 29-byte AOB)
    static const BYTE patModGetTeam[29] = {
        0x8B, 0x49, 0x08,
        0x8B, 0x81, 0x14, 0x04, 0x00, 0x00,
        0x85, 0xC0, 0x74, 0x14,
        0x83, 0xB8, 0xF8, 0x01, 0x00, 0x00, 0x00,
        0x75, 0x0B,
        0x8B, 0x89, 0x18, 0x04, 0x00, 0x00,
        0xE9
    };
    static const char mask29[] = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    int hits3 = 0;
    BYTE* hit3 = AobScanTextUnique(exe, patModGetTeam, mask29, &hits3);
    if (hit3 && InstallRawJmp(hit3 + 3, (void*)&HookedObjGetTeam, 6)) {
        installed++;
        Log("Feature23D installed: TeamUafFix Module::getTeam (AOB) @ %p", hit3 + 3);
    } else {
        Log("Feature23D SKIP/FAIL: Module::getTeam AOB hits=%d", hits3);
    }

    // 23E: Team::~Team() poison removal (ROOT CAUSE, unique 23-byte AOB)
    //   EA left `mov eax, 0xDDDDDDDD` before storing +0x1F8/+0x1FC/+0x10/+0x30
    //   in Team::~Team(), overwriting the 0 it just wrote and tricking all 38
    //   inlined `if (team->m_1f8 != 0)` checks into dereferencing freed Team*.
    //   Patching `B8 DD DD DD DD` -> `31 C0 90 90 90` (`xor eax, eax; nop*3`)
    //   keeps +0x1F8/+0x1FC zeroed so all 38 inlined sites fall back cleanly.
    static const BYTE patTeamDtorPoison[23] = {
        0xB8, 0xDD, 0xDD, 0xDD, 0xDD,
        0x89, 0x86, 0xF8, 0x01, 0x00, 0x00,
        0x89, 0x86, 0xFC, 0x01, 0x00, 0x00,
        0x89, 0x46, 0x10,
        0x89, 0x46, 0x30
    };
    static const char mask23[] = "xxxxxxxxxxxxxxxxxxxxxxx";
    int hitsDtor = 0;
    BYTE* hitDtor = AobScanTextUnique(exe, patTeamDtorPoison, mask23, &hitsDtor);
    if (hitDtor) {
        uintptr_t protBase = (uintptr_t)hitDtor & ~(uintptr_t)7;
        SIZE_T protLen = ((uintptr_t)hitDtor - protBase) + 8;
        DWORD oldProt = 0;
        if (VirtualProtect((void*)protBase, protLen, PAGE_EXECUTE_READWRITE, &oldProt)) {
            static const BYTE zeroEax[5] = { 0x31, 0xC0, 0x90, 0x90, 0x90 };
            bool ok = SuspendOtherThreadsAndPatch(hitDtor, zeroEax, 5);
            DWORD tmpProt = 0;
            VirtualProtect((void*)protBase, protLen, oldProt, &tmpProt);
            if (ok) {
                installed++;
                Log("Feature23E installed: TeamUafFix Team::~Team poison->0 (AOB) @ %p", hitDtor);
            } else {
                Log("Feature23E install FAILED (SuspendOtherThreadsAndPatch) @ %p", hitDtor);
            }
        } else {
            Log("Feature23E install FAILED (VirtualProtect) @ %p", hitDtor);
        }
    } else {
        Log("Feature23E SKIP/FAIL: Team::~Team poison AOB hits=%d", hitsDtor);
    }

    // 23F: Team::getRelationship guard (unique 24-byte AOB, Retail + Steam)
    static const BYTE patTeamGetRel[24] = {
        0x83, 0xEC, 0x08,
        0x53,
        0x8B, 0xD9,
        0x8B, 0x83, 0xF8, 0x01, 0x00, 0x00,
        0x83, 0x78, 0x10, 0x00,
        0x56, 0x57,
        0x8B, 0x7C, 0x24, 0x18,
        0x74, 0x38
    };
    static const char mask24[] = "xxxxxxxxxxxxxxxxxxxxxxxx";
    int hitsRel = 0;
    BYTE* hitRel = AobScanTextUnique(exe, patTeamGetRel, mask24, &hitsRel);
    if (hitRel) {
        if (RangeReadable((DWORD)(hitRel + 0x92), 16) &&
            hitRel[0x92] == 0x8B && hitRel[0x93] == 0x53 && hitRel[0x94] == 0x04 &&
            hitRel[0x99] == 0xE8) {
            INT32 rel32 = *(const INT32*)(hitRel + 0x9A);
            DWORD playerRelAddr = (DWORD)(hitRel + 0x99 + 5 + rel32);
            if (IsAddrInExeCode(exe, playerRelAddr)) {
                g_playerGetRel = (PFN_TeamGetRel)playerRelAddr;
            }
        }
        if (InstallInlineHook(hitRel, (void*)&HookedTeamGetRelationship, 6, (void**)&g_origTeamGetRel)) {
            installed++;
            Log("Feature23F installed: TeamUafFix Team::getRelationship (AOB) @ %p (playerRel=%p)",
                hitRel, (void*)g_playerGetRel);
        } else {
            Log("Feature23F install FAILED @ %p", hitRel);
        }
    } else {
        Log("Feature23F SKIP/FAIL: Team::getRelationship AOB hits=%d", hitsRel);
    }
    (void)installed;
}

// ---------------------------------------------------------------------------
// Feature 24: ObjLookupNullFix (AOB-scanned NULL guard @ 0x00883FEC Steam / 0x00845F7C Retail)
//   Fixes late-game crash reading [edi+0x374] (0x00000374) when iterating a
//   player's ObjectID list ([ebp+0x12F4..0x12F8]) and findObjectByID() returns
//   NULL for an already-destroyed object (or id == 0).
//   100% lockstep-safe: only triggers on EDI == NULL / bad ptr that would
//   otherwise immediately raise 0xC0000005.
// ---------------------------------------------------------------------------
static DWORD g_objLookupResumeAddr = 0;
static DWORD g_objLookupSkipAddr   = 0;
static volatile LONG g_objLookupNullPrevented = 0;

static void __stdcall ObjLookupNullLog(DWORD badObj, DWORD badSub)
{
    LONG n = InterlockedIncrement(&g_objLookupNullPrevented);
    if (n <= 5 || (n % 100) == 0) {
        Log("Feature24 ObjLookupNullFix: prevented NULL deref (obj=%p, sub374=%p, #%ld)",
            (void*)badObj, (void*)badSub, n);
    }
}

static void __declspec(naked) ObjLookupNullDetour()
{
    __asm {
        test edi, edi
        jz   short skip_null
        cmp  edi, 0x10000
        jb   short skip_null
        mov  ecx, [edi + 0x374]
        test ecx, ecx
        jz   short skip_sub_null
        cmp  ecx, 0x10000
        jb   short skip_sub_null
        jmp  dword ptr [g_objLookupResumeAddr]
    skip_null:
        pushad
        push 0
        push edi
        call ObjLookupNullLog
        popad
        jmp  dword ptr [g_objLookupSkipAddr]
    skip_sub_null:
        pushad
        push ecx
        push edi
        call ObjLookupNullLog
        popad
        jmp  dword ptr [g_objLookupSkipAddr]
    }
}

static void InstallObjLookupNullFix(BYTE* exe)
{
    static const BYTE patObjLookup[22] = {
        0x8B, 0x8F, 0x74, 0x03, 0x00, 0x00, // mov ecx, [edi+0x374]
        0x8B, 0x01,                         // mov eax, [ecx]
        0x8B, 0x90, 0xCC, 0x01, 0x00, 0x00, // mov edx, [eax+0x1CC]
        0xFF, 0xD2,                         // call edx
        0x8B, 0xF0,                         // mov esi, eax
        0x85, 0xF6,                         // test esi, esi
        0x74, 0x1C                          // je +0x1C (-> hit + 0x32)
    };
    static const char mask22[] = "xxxxxxxxxxxxxxxxxxxxxx";
    int hits = 0;
    BYTE* hit = AobScanTextUnique(exe, patObjLookup, mask22, &hits);
    if (!hit) {
        Log("Feature24 SKIP: ObjLookupNullFix AOB scan failed (hits=%d)", hits);
        return;
    }

    g_objLookupResumeAddr = (DWORD)(hit + 6);
    g_objLookupSkipAddr   = (DWORD)(hit + 0x32);
    if (InstallRawJmp(hit, (void*)&ObjLookupNullDetour, 6)) {
        Log("Feature24 installed: ObjLookupNullFix (AOB) @ %p (resume=%p, skip=%p)",
            hit, (void*)g_objLookupResumeAddr, (void*)g_objLookupSkipAddr);
    } else {
        Log("Feature24 install FAILED @ %p", hit);
    }
}

// ---------------------------------------------------------------------------
// Feature 34: DrawModNullFix (AOB-scanned NULL guard @ 0x007BABED Steam)
//   Fixes late-game 0xC0000005 reading [eax+0x04] (0x00000004) in the
//   Drawable/DrawModule model-switch loop when the copied 20B DrawModule info
//   vector ([esp+0x28]) is empty or allocation returned NULL.
//   100% lockstep-safe: pure client-side Drawable rendering path; only triggers
//   on NULL/invalid pointer that would otherwise immediately crash.
// ---------------------------------------------------------------------------
static DWORD g_drawModNullResumeAddr = 0;
static DWORD g_drawModNullSkipAddr   = 0;
static volatile LONG g_drawModNullPrevented = 0;

static void __stdcall DrawModNullLog(DWORD badVecPtr, DWORD drawModPtr)
{
    LONG n = InterlockedIncrement(&g_drawModNullPrevented);
    if (n <= 5 || (n % 100) == 0) {
        Log("Feature34 DrawModNullFix: prevented NULL deref (vec=%p, drawMod=%p, #%ld)",
            (void*)badVecPtr, (void*)drawModPtr, n);
    }
}

static void __declspec(naked) DrawModNullDetour()
{
    __asm {
        mov  eax, dword ptr [esp + 0x28]
        cmp  eax, 0x10000
        jb   short skip_drawmod_null
        cmp  eax, dword ptr [esp + 0x2C]
        je   short skip_drawmod_null
        mov  ecx, dword ptr [esi]
        cmp  ecx, 0x10000
        jb   short skip_drawmod_null_ecx
        jmp  dword ptr [g_drawModNullResumeAddr]
    skip_drawmod_null:
        pushad
        pushfd
        push dword ptr [esi]
        push eax
        call DrawModNullLog
        popfd
        popad
        jmp  dword ptr [g_drawModNullSkipAddr]
    skip_drawmod_null_ecx:
        pushad
        pushfd
        push ecx
        push eax
        call DrawModNullLog
        popfd
        popad
        jmp  dword ptr [g_drawModNullSkipAddr]
    }
}

static void InstallDrawModNullFix(BYTE* exe)
{
    static const BYTE patDrawMod[23] = {
        0x8B, 0x44, 0x24, 0x28, // mov eax, [esp+0x28]
        0x8B, 0x0E,             // mov ecx, [esi]
        0x8B, 0x40, 0x04,       // mov eax, [eax+0x04]  <-- crash site (0x007BABF3 Steam)
        0x8B, 0x11,             // mov edx, [ecx]
        0x8B, 0x52, 0x34,       // mov edx, [edx+0x34]
        0x50,                   // push eax
        0x57,                   // push edi
        0xFF, 0xD2,             // call edx
        0x6A, 0x01,             // push 1
        0x8B, 0xCF,             // mov ecx, edi
        0xE8                    // call ...
    };
    static const char mask23[] = "xxxxxxxxxxxxxxxxxxxxxxx";
    int hits = 0;
    BYTE* hit = AobScanTextUnique(exe, patDrawMod, mask23, &hits);
    if (!hit) {
        Log("Feature34 SKIP: DrawModNullFix AOB scan failed (hits=%d)", hits);
        return;
    }

    // Verify clean stack-unwinding epilog at hit - 0x11:
    //   8D 4C 24 14        lea ecx, [esp+0x14]
    //   E8 ?? ?? ?? ??     call dtor
    //   5F 5B 5E 5D        pop edi; pop ebx; pop esi; pop ebp
    //   83 C4 28           add esp, 0x28
    //   C3                 ret
    BYTE* epilog = hit - 0x11;
    static const BYTE expEpilogHead[5] = { 0x8D, 0x4C, 0x24, 0x14, 0xE8 };
    static const BYTE expEpilogTail[8] = { 0x5F, 0x5B, 0x5E, 0x5D, 0x83, 0xC4, 0x28, 0xC3 };
    if (!RangeReadable((DWORD)(uintptr_t)epilog, 17) ||
        memcmp(epilog, expEpilogHead, sizeof(expEpilogHead)) != 0 ||
        memcmp(epilog + 9, expEpilogTail, sizeof(expEpilogTail)) != 0) {
        Log("Feature34 SKIP: DrawModNullFix epilog mismatch @ %p", epilog);
        return;
    }
    INT32 dtorRel = *(const INT32*)(epilog + 5);
    DWORD dtorAddr = (DWORD)(uintptr_t)(epilog + 9 + dtorRel);
    if (!IsAddrInExeCode(exe, dtorAddr) || !RangeReadable(dtorAddr, 8)) {
        Log("Feature34 SKIP: DrawModNullFix dtor=%p outside executable code", (void*)dtorAddr);
        return;
    }

    g_drawModNullResumeAddr = (DWORD)(hit + 6);
    g_drawModNullSkipAddr   = (DWORD)epilog;
    if (InstallRawJmp(hit, (void*)&DrawModNullDetour, 6)) {
        Log("Feature34 installed: DrawModNullFix (AOB) @ %p (resume=%p, skip=%p)",
            hit, (void*)g_drawModNullResumeAddr, (void*)g_drawModNullSkipAddr);
    } else {
        Log("Feature34 install FAILED @ %p", hit);
    }
}

static const GameBuildAddrs* SelectGameBuild(BYTE* exe, DWORD* stampOut)
{
    DWORD stamp = 0;
    bool peValid = false;
    if (stampOut) *stampOut = 0;
    if (exe != (BYTE*)0x00400000) {
        return NULL;
    }
    __try {
        IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)exe;
        if (RangeReadable((DWORD)dos, sizeof(IMAGE_DOS_HEADER)) &&
            dos->e_magic == IMAGE_DOS_SIGNATURE &&
            dos->e_lfanew >= 0 && dos->e_lfanew <= 0x10000) {
            IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(exe + dos->e_lfanew);
            if (RangeReadable((DWORD)nt, sizeof(IMAGE_NT_HEADERS)) &&
                nt->Signature == IMAGE_NT_SIGNATURE &&
                nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC &&
                nt->OptionalHeader.ImageBase == 0x00400000) {
                stamp = nt->FileHeader.TimeDateStamp;
                peValid = true;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        stamp = 0;
        peValid = false;
    }
    if (stampOut) *stampOut = stamp;
    if (!peValid) return NULL;

    if (stamp == kSteamAddrs.timeDateStamp) return &kSteamAddrs;
    if (stamp == kRetailAddrs.timeDateStamp) return &kRetailAddrs;

    // Fallback: require BOTH StateMachine::~StateMachine AND AptTarget::SetNext prologues to match
    static const BYTE expDtor[7]    = { 0x53, 0x55, 0x8B, 0xD9, 0x8B, 0x4B, 0x04 };
    static const BYTE expSetNext[7] = { 0x53, 0x8B, 0xD9, 0x57, 0x8B, 0x7B, 0x14 };
    __try {
        if (RangeReadable((DWORD)(exe + kSteamAddrs.smDtorRva), 16) &&
            memcmp(exe + kSteamAddrs.smDtorRva, expDtor, sizeof(expDtor)) == 0 &&
            RangeReadable((DWORD)(exe + kSteamAddrs.setNextRva), 16) &&
            memcmp(exe + kSteamAddrs.setNextRva, expSetNext, sizeof(expSetNext)) == 0) {
            return &kSteamAddrs;
        }
        if (RangeReadable((DWORD)(exe + kRetailAddrs.smDtorRva), 16) &&
            memcmp(exe + kRetailAddrs.smDtorRva, expDtor, sizeof(expDtor)) == 0 &&
            RangeReadable((DWORD)(exe + kRetailAddrs.setNextRva), 16) &&
            memcmp(exe + kRetailAddrs.setNextRva, expSetNext, sizeof(expSetNext)) == 0) {
            return &kRetailAddrs;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return NULL;
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// Installer thread (runs outside loader lock)
// ---------------------------------------------------------------------------
static bool IsTargetGameExe()
{
    char exePath[MAX_PATH] = {0};
    GetModuleFileNameA(NULL, exePath, MAX_PATH);
    const char* name = exePath;
    for (const char* p = exePath; *p; p++) {
        if (*p == '\\' || *p == '/') name = p + 1;
    }
    return (lstrcmpiA(name, "ra3_1.12.game") == 0);
}

static bool ParseAffinityMaskStr(const char* s, DWORD_PTR* outMask)
{
    if (!s || !outMask) return false;
    while (*s == ' ' || *s == '\t') ++s;
    if (*s == '\0' || *s == ';') {
        *outMask = 0;
        return true;
    }
    unsigned __int64 acc = 0;
    int digits = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
        while (*s) {
            unsigned int d;
            if (*s >= '0' && *s <= '9') d = (unsigned int)(*s - '0');
            else if (*s >= 'a' && *s <= 'f') d = (unsigned int)(*s - 'a' + 10);
            else if (*s >= 'A' && *s <= 'F') d = (unsigned int)(*s - 'A' + 10);
            else break;
            if (acc > 0xFFFFFFFFULL / 16ULL) return false;
            acc = (acc << 4) | d;
            ++digits;
            ++s;
        }
    } else {
        while (*s >= '0' && *s <= '9') {
            unsigned int d = (unsigned int)(*s - '0');
            if (acc > (0xFFFFFFFFULL - d) / 10ULL) return false;
            acc = acc * 10ULL + d;
            ++digits;
            ++s;
        }
    }
    if (digits == 0) return false;
    while (*s == ' ' || *s == '\t') ++s;
    if (*s != '\0' && *s != ';') return false;
    *outMask = (DWORD_PTR)(DWORD)acc;
    return true;
}

static void ApplyCpuAffinity()
{
    DWORD_PTR procMask = 0, sysMask = 0;
    if (!GetProcessAffinityMask(GetCurrentProcess(), &procMask, &sysMask) || procMask == 0) {
        Log("Affinity: GetProcessAffinityMask failed (err=%lu), skipping.", GetLastError());
        return;
    }

    if (g_cfgAffinityMaskTruncated) {
        Log("Affinity: AffinityMask in RA3Fix.ini exceeded %u chars (truncated), skipping affinity pinning.",
            (unsigned)(sizeof(g_cfgAffinityMaskStr) - 1));
        return;
    }

    DWORD_PTR manualMask = 0;
    if (!ParseAffinityMaskStr(g_cfgAffinityMaskStr, &manualMask)) {
        Log("Affinity: invalid AffinityMask='%s', skipping affinity pinning.", g_cfgAffinityMaskStr);
        return;
    }

    if (manualMask != 0) {
        DWORD_PTR target = manualMask & procMask;
        if (target == 0) {
            Log("Affinity: manual AffinityMask=0x%08lX has no overlap with procMask=0x%08lX, skipping.",
                (unsigned long)manualMask, (unsigned long)procMask);
            return;
        }
        BOOL ok = SetProcessAffinityMask(GetCurrentProcess(), target);
        Log("Manual AffinityMask=0x%08lX (applied=0x%08lX, procMask=0x%08lX) ok=%d",
            (unsigned long)manualMask, (unsigned long)target, (unsigned long)procMask, ok ? 1 : 0);
        return;
    }

    if (!g_cfgBindCCD0) {
        return;
    }

    typedef BOOL (WINAPI *PFN_GLPIEx)(LOGICAL_PROCESSOR_RELATIONSHIP, PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, PDWORD);
    typedef BOOL (WINAPI *PFN_GPGA)(HANDLE, PUSHORT, PUSHORT);
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    PFN_GLPIEx pGLPIEx = hK32 ? (PFN_GLPIEx)GetProcAddress(hK32, "GetLogicalProcessorInformationEx") : NULL;
    PFN_GPGA   pGPGA   = hK32 ? (PFN_GPGA)GetProcAddress(hK32, "GetProcessGroupAffinity") : NULL;
    if (!pGLPIEx || !pGPGA) {
        Log("Auto BindCCD0: topology APIs unavailable, leaving OS scheduling.");
        return;
    }

    // Verify process is in single Group 0 (prevent cross-group mask mismatch)
    {
        USHORT grpCount = 16;
        USHORT groups[16] = {0};
        if (!pGPGA(GetCurrentProcess(), &grpCount, groups) || grpCount != 1 || groups[0] != 0) {
            Log("Auto BindCCD0: process group affinity unsupported (count=%u, grp0=%u), leaving OS scheduling.",
                (unsigned)grpCount, (unsigned)groups[0]);
            return;
        }
    }

    const DWORD kHdrSize = (DWORD)FIELD_OFFSET(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Processor);
    const DWORD kMaxBuf  = 4u * 1024u * 1024u;

    // Step 0: Verify single processor group with <= 32 active logical processors.
    // Under 32-bit WOW64, >32 LPs in a group fold bits 32..63 into 0..31 and cannot be pinned cleanly via 32-bit masks.
    DWORD activeCpus = 0;
    {
        DWORD bufLen = 0;
        bool groupOk = false;
        if (!pGLPIEx(RelationGroup, NULL, &bufLen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && bufLen > 0 && bufLen <= kMaxBuf) {
            BYTE* buf = (BYTE*)HeapAlloc(GetProcessHeap(), 0, bufLen);
            if (buf) {
                if (pGLPIEx(RelationGroup, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)buf, &bufLen)) {
                    const DWORD minGrpSize = (DWORD)(FIELD_OFFSET(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Group.GroupInfo) + sizeof(PROCESSOR_GROUP_INFO));
                    bool valid = true;
                    bool found = false;
                    DWORD off = 0;
                    for (; off + kHdrSize <= bufLen; ) {
                        PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX info = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(buf + off);
                        if (info->Size < kHdrSize || info->Size > bufLen - off) { valid = false; break; }
                        if (info->Relationship == RelationGroup) {
                            if (info->Size < minGrpSize) { valid = false; break; }
                            found = true;
                            if (info->Group.ActiveGroupCount != 1) {
                                Log("Auto BindCCD0: multi-group CPU (%u groups), leaving OS scheduling.",
                                    (unsigned)info->Group.ActiveGroupCount);
                                HeapFree(GetProcessHeap(), 0, buf);
                                return;
                            }
                            activeCpus = (DWORD)info->Group.GroupInfo[0].ActiveProcessorCount;
                            if (activeCpus == 0 || activeCpus > 32) {
                                Log("Auto BindCCD0: %u logical CPUs in Group 0 (>32 WOW64 mask limit), leaving OS scheduling.",
                                    activeCpus);
                                HeapFree(GetProcessHeap(), 0, buf);
                                return;
                            }
                            groupOk = true;
                        }
                        off += info->Size;
                    }
                    if (!valid || !found || off != bufLen) groupOk = false;
                }
                HeapFree(GetProcessHeap(), 0, buf);
            }
        }
        if (!groupOk) {
            Log("Auto BindCCD0: RelationGroup topology check failed, leaving OS scheduling.");
            return;
        }
    }

    DWORD_PTR autoMask = 0;
    const char* reason = NULL;
    DWORD chosenL3KB = 0;
    bool topologyKnown = false;
    bool coreTopologyValid = false;

    // Step 1: Detect hybrid CPUs (e.g. Intel 12th/13th/14th Gen / Core Ultra P+E cores)
    {
        DWORD bufLen = 0;
        if (!pGLPIEx(RelationProcessorCore, NULL, &bufLen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && bufLen > 0 && bufLen <= kMaxBuf) {
            BYTE* buf = (BYTE*)HeapAlloc(GetProcessHeap(), 0, bufLen);
            if (buf) {
                if (pGLPIEx(RelationProcessorCore, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)buf, &bufLen)) {
                    const DWORD minProcSize = (DWORD)(FIELD_OFFSET(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Processor.GroupMask) + sizeof(GROUP_AFFINITY));
                    BYTE minEff = 255, maxEff = 0;
                    DWORD coreCount = 0;
                    bool valid = true;
                    DWORD off = 0;
                    for (; off + kHdrSize <= bufLen; ) {
                        PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX info = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(buf + off);
                        if (info->Size < kHdrSize || info->Size > bufLen - off) { valid = false; break; }
                        if (info->Relationship == RelationProcessorCore) {
                            if (info->Size < minProcSize || info->Processor.GroupCount != 1) { valid = false; break; }
                            if (info->Processor.GroupMask[0].Group == 0) {
                                BYTE eff = info->Processor.EfficiencyClass;
                                if (eff < minEff) minEff = eff;
                                if (eff > maxEff) maxEff = eff;
                                ++coreCount;
                            }
                        }
                        off += info->Size;
                    }
                    if (valid && off == bufLen && coreCount > 0) {
                        coreTopologyValid = true;
                        if (maxEff > minEff) {
                            DWORD_PTR pMask = 0;
                            for (DWORD off2 = 0; off2 + kHdrSize <= bufLen; ) {
                                PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX info = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(buf + off2);
                                if (info->Size < kHdrSize || info->Size > bufLen - off2) break;
                                if (info->Relationship == RelationProcessorCore &&
                                    info->Size >= minProcSize &&
                                    info->Processor.GroupCount == 1 &&
                                    info->Processor.GroupMask[0].Group == 0 &&
                                    info->Processor.EfficiencyClass == maxEff) {
                                    pMask |= (DWORD_PTR)info->Processor.GroupMask[0].Mask;
                                }
                                off2 += info->Size;
                            }
                            if (pMask != 0) {
                                autoMask = pMask;
                                reason = "Hybrid-P-Cores";
                                topologyKnown = true;
                            }
                        }
                    }
                }
                HeapFree(GetProcessHeap(), 0, buf);
            }
        }
    }

    // Step 2: If core topology is valid and uniform (e.g. AMD Ryzen), detect multi-L3 / 3D V-Cache domains
    if (!topologyKnown && coreTopologyValid) {
        DWORD bufLen = 0;
        if (!pGLPIEx(RelationCache, NULL, &bufLen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && bufLen > 0 && bufLen <= kMaxBuf) {
            BYTE* buf = (BYTE*)HeapAlloc(GetProcessHeap(), 0, bufLen);
            if (buf) {
                if (pGLPIEx(RelationCache, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)buf, &bufLen)) {
                    const DWORD minCacheSize = (DWORD)(FIELD_OFFSET(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Cache.GroupMask) + sizeof(GROUP_AFFINITY));
                    struct L3Domain { DWORD_PTR mask; DWORD cacheSize; };
                    L3Domain l3Domains[32];
                    int l3Count = 0;
                    bool valid = true;
                    DWORD off = 0;
                    for (; off + kHdrSize <= bufLen; ) {
                        PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX info = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(buf + off);
                        if (info->Size < kHdrSize || info->Size > bufLen - off) { valid = false; break; }
                        if (info->Relationship == RelationCache) {
                            if (info->Size < minCacheSize) { valid = false; break; }
                            if (info->Cache.Level == 3 &&
                                (info->Cache.Type == CacheUnified || info->Cache.Type == CacheData) &&
                                info->Cache.GroupMask.Group == 0) {
                                DWORD_PTR m = (DWORD_PTR)info->Cache.GroupMask.Mask;
                                DWORD csz = info->Cache.CacheSize;
                                if (m != 0) {
                                    bool dup = false;
                                    for (int i = 0; i < l3Count; ++i) {
                                        if (l3Domains[i].mask == m) {
                                            if (csz > l3Domains[i].cacheSize) l3Domains[i].cacheSize = csz;
                                            dup = true;
                                            break;
                                        }
                                    }
                                    if (!dup && l3Count < 32) {
                                        l3Domains[l3Count].mask = m;
                                        l3Domains[l3Count].cacheSize = csz;
                                        ++l3Count;
                                    }
                                }
                            }
                        }
                        off += info->Size;
                    }
                    if (valid && off == bufLen && l3Count >= 2) {
                        // Prefer largest L3 domain (e.g. 96 MiB 3D V-Cache CCD on 7950X3D/9950X3D),
                        // tie-breaking deterministically by lowest logical CPU bit (CCD0).
                        int bestIdx = 0;
                        DWORD minCache = l3Domains[0].cacheSize;
                        for (int i = 1; i < l3Count; ++i) {
                            if (l3Domains[i].cacheSize < minCache) minCache = l3Domains[i].cacheSize;
                            if (l3Domains[i].cacheSize > l3Domains[bestIdx].cacheSize) {
                                bestIdx = i;
                            } else if (l3Domains[i].cacheSize == l3Domains[bestIdx].cacheSize) {
                                DWORD_PTR curLow  = l3Domains[i].mask & (0u - l3Domains[i].mask);
                                DWORD_PTR bestLow = l3Domains[bestIdx].mask & (0u - l3Domains[bestIdx].mask);
                                if (curLow < bestLow) bestIdx = i;
                            }
                        }
                        autoMask = l3Domains[bestIdx].mask;
                        chosenL3KB = l3Domains[bestIdx].cacheSize / 1024u;
                        reason = (l3Domains[bestIdx].cacheSize > minCache) ? "Multi-L3-VCache" : "Multi-L3-CCD0";
                        topologyKnown = true;
                    } else if (valid && off == bufLen && l3Count == 1) {
                        topologyKnown = true;
                        Log("Auto BindCCD0: single-L3 CPU (l3Mask=0x%08lX, l3KB=%lu, cpus=%u), no pinning needed.",
                            (unsigned long)l3Domains[0].mask, (unsigned long)(l3Domains[0].cacheSize / 1024u), activeCpus);
                    }
                }
                HeapFree(GetProcessHeap(), 0, buf);
            }
        }
    }

    if (autoMask != 0) {
        DWORD_PTR target = autoMask & procMask;
        if (target != 0 && target != procMask) {
            BOOL ok = SetProcessAffinityMask(GetCurrentProcess(), target);
            if (chosenL3KB > 0) {
                Log("Auto BindCCD0 [%s] (mask=0x%08lX, procMask=0x%08lX, cpus=%u, l3KB=%lu) ok=%d",
                    reason ? reason : "Auto", (unsigned long)target, (unsigned long)procMask, activeCpus, (unsigned long)chosenL3KB, ok ? 1 : 0);
            } else {
                Log("Auto BindCCD0 [%s] (mask=0x%08lX, procMask=0x%08lX, cpus=%u) ok=%d",
                    reason ? reason : "Auto", (unsigned long)target, (unsigned long)procMask, activeCpus, ok ? 1 : 0);
            }
        }
    }
}

static DWORD WINAPI InstallerThread(LPVOID)
{
    Sleep(300);

    if (!IsTargetGameExe()) {
        Log("RA3Fix v4.4: non-target host process, skipping game patches.");
        return 0;
    }

    ApplyCpuAffinity();
    if (g_cfgHighPrio) {
        BOOL ok = SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
        Log("Auto HighPriority ok=%d", ok ? 1 : 0);
    }

    BYTE* exe = (BYTE*)GetModuleHandleA(NULL);
    DWORD exeLo = 0, exeHi = 0;
    if (InitExeCodeSections(exe, &exeLo, &exeHi)) {
        Log("PE code sections: %d exec section(s), span 0x%08X..0x%08X", g_exeCodeCount, exeLo, exeHi);
    } else {
        InterlockedCompareExchange(&g_exeCodeInited, -1, 0);
        Log("PE code sections: failed to resolve (SetNext guard will fail-closed)");
    }

    DWORD peStamp = 0;
    g_addr = SelectGameBuild(exe, &peStamp);
    g_peStamp = peStamp;
    if (g_addr) {
        Log("Detected RA3 build: %s (TimeDateStamp=0x%08X, exe=%p)", g_addr->name, peStamp, exe);
    } else {
        Log("Detected RA3 build: UNKNOWN (TimeDateStamp=0x%08X, exe=%p) -- skipping address-table hooks (fail-closed)", peStamp, exe);
    }

    // Fix 2: MSVCR80!exit / _exit / abort (build-independent IAT hook)
    PatchExitIat();

    if (g_addr) {
        // Fix 1: AptTarget::SetNext
        const DWORD setNextRva = g_addr->setNextRva;
        static const BYTE expSetNext[7] = { 0x53, 0x8B, 0xD9, 0x57, 0x8B, 0x7B, 0x14 };
        if (!RangeReadable((DWORD)(exe + setNextRva), 16) ||
            memcmp(exe + setNextRva, expSetNext, sizeof(expSetNext)) != 0) {
            Log("Fix1 SKIP: SetNext bytes mismatch at %p", exe + setNextRva);
        } else if (InstallInlineHook(exe + setNextRva, (void*)&HookedSetNext,
                                     7, (void**)&g_origSetNext)) {
            Log("Fix1 installed: SetNext guard @ %p (tramp %p)", exe + setNextRva, g_origSetNext);
        } else {
            Log("Fix1 install FAILED @ %p", exe + setNextRva);
        }

        // Fix 3: StateMachine UAF guard
        if (g_cfgEnableSMFix) {
            InstallStateMachineFix(exe);
        }

        // Feature 5: PresentWrap frame-time telemetry (also hosts LuaBench, AptCli, LanExtRule, Steam PfOverlapOpt frame bump, CrashDiag stack guarantee, HangWatchdog heartbeat & F30 mainTid latch)
        bool needSteamPfBump = g_cfgPfOverlapOpt && (!g_addr || g_addr->isSteam);
        if (g_cfgPerfLog || g_cfgLuaBench || g_cfgAptCli || g_cfgLanExtRule || needSteamPfBump || g_cfgCrashDiag || g_cfgHangWatchdogSec > 0 || g_cfgQuadtreeQueryOpt) {
            InstallPresentTelemetry(exe);
        }

        // Feature 6: Lua VM capture & stress-test runner
        if (g_cfgLuaBench) {
            InstallLuaBenchHooks(exe);
        }

        // Feature 7: APT command logger
        if (g_cfgAptLog) {
            InstallAptLogHook(exe);
        }

        // Feature 8: PathfindOpt lockstep-safe early-exit
        if (g_cfgPathfindOpt) {
            InstallPathfindOpt(exe);
        }

        // Feature 11: HashLookupOpt bit-exact fastmod (replaces div edi @ 0x00504E10)
        if (g_cfgHashOpt) {
            InstallHashLookupOpt(exe);
        }

        // Feature 12: SapPairOpt 262144-bucket SAP LargePairTable replacement
        if (g_cfgSapPairOpt) {
            InstallSapPairOpt(exe);
        }

        // Feature 13: AllocBinOpt O(1) bounded PPMalloc large-bin link & scan
        if (g_cfgAllocBinOpt) {
            InstallAllocBinOpt(exe);
        }

        // Feature 14: PathfindOverlapOpt CheckGoalOverlap memoization + skip-dup-lookup
        if (g_cfgPfOverlapOpt) {
            InstallPathfindOverlapOpt(exe);
        }

        // Feature 16: ActivePairOpt v2 (Deterministic BroadPhase Table #2 65536-bucket + vanilla 0x493 order)
        if (g_cfgActivePairOpt) {
            InstallActivePairOpt(exe);
        }

        // Feature 29: AIGroupOpt (O(1) AIGroup::remove shadow map + O(1) size==1 check)
        if (g_cfgAIGroupOpt) {
            InstallAIGroupOpt(exe);
        }

        // Feature 18: ObjFilterOpt (SSE2 KindOf/Status/TestObject acceleration)
        if (g_cfgObjFilterOpt) {
            InstallObjFilterOpt(exe);
        }

        // Feature 25: PfQueueExpand (4096-entry Path_Manager q1/q2 rings + O(1) dedup)
        // Install before Feature 20 so Feature 20C skips patching PfQueueContains when F25 owns the queue.
        if (g_cfgPfQueueExpand) {
            InstallPfQueueExpand(exe);
        }

        // Feature 20: AStarOpt (Phase 4C Tier 1 bit-exact OpenClear/ClosedClear/QueueDedup)
        if (g_cfgAStarOpt) {
            InstallAStarOpt(exe, g_pfExpInstalled != 0);
        }

        // Feature 21: PfStrategyPoolOpt (Phase 4C Tier 2A-1 bit-exact strategy & Open Heap pool)
        if (g_cfgPfStrategyPoolOpt) {
            InstallPfStrategyPoolOpt(exe);
        }

        // Feature 27: GridScanOpt (circle-grid broadphase scanline linker)
        if (g_cfgGridScanOpt) {
            InstallGridScanOpt(exe);
        }

        // Feature 28: HeapSortOpt (inlined _Push_heap + 64-bit pair copy)
        if (g_cfgHeapSortOpt) {
            InstallHeapSortOpt(exe);
        }

        // Feature 30: QuadtreeQueryOpt (iterative DFS + hoisted mode + inline 80b dist)
        if (g_cfgQuadtreeQueryOpt) {
            InstallQuadtreeQueryOpt(exe);
        }

        // Feature 31: WeaponTargetScanOpt v2 (devirt + prefetch + all-zero early-out)
        if (g_cfgWeaponTargetScanOpt) {
            InstallWeaponTargetScanOpt(exe);
        }

        // Feature 32: AllyAssistTargetOpt (Object::getCurrentVictim + hoisted ai_tt[0x9C] ally loop)
        if (g_cfgAllyAssistTargetOpt) {
            InstallAllyAssistTargetOpt(exe);
        }

        // Feature 33: TeamIdleGroupOpt (O(1) AIGroup reuse in TeamIdleCheck @ 0x0070CAC0)
        if (g_cfgTeamIdleGroupOpt) {
            InstallTeamIdleGroupOpt(exe);
        }

        // Feature 22: PathBackoff (Phase 4C Tier 2B-1 INI-gated congestion backoff, MP-bypassed)
        if (g_cfgPathBackoff) {
            if (g_pfExpInstalled) {
                Log("Feature22 SKIP: superseded by Feature25 PfQueueExpand");
            } else {
                InstallPathBackoff(exe);
            }
        }

        // Feature 9: DesyncLog multiplayer CRC mismatch forensics + CRC ring buffer
        if (g_cfgDesyncLog) {
            InstallDesyncLogHook(exe);
        }
    }

    // Feature 15/17: LanNicFix + LanExtRule (ws2_32 IAT gethostbyname/bind/sendto/recvfrom; build-independent IAT hook)
    if (g_cfgLanNicFix || g_cfgLanExtRule) {
        InstallLanNicFix(exe);
    }

    // Feature 19: AudioNullFix (AOB-scanned rw::audio async stream NULL guard; build-independent AOB)
    if (g_cfgAudioNullFix) {
        InstallAudioNullFix(exe);
    }

    // Feature 23: TeamUafFix (dangling freed Team* guard; Retail + Steam universal)
    if (g_cfgTeamUafFix) {
        InstallTeamUafFix(exe);
    }

    // Feature 24: ObjLookupNullFix (AOB-scanned findObjectByID NULL guard; Retail + Steam universal)
    if (g_cfgObjLookupNullFix) {
        InstallObjLookupNullFix(exe);
    }

    // Feature 34: DrawModNullFix (AOB-scanned DrawModule vector NULL guard; Retail + Steam universal)
    if (g_cfgDrawModNullFix) {
        InstallDrawModNullFix(exe);
    }

    // Feature 10: CrashDiag + MiniDump + 32-bit VA watermark + HangWatchdog
    if (g_cfgCrashDiag) {
        PreloadDbgHelp();
        g_prevExceptionFilter = SetUnhandledExceptionFilter(CrashExceptionFilter);
        SIZE_T freeVa = 0, maxFree = 0;
        QueryVirtualMemoryStats(&freeVa, &maxFree);
        Log("Feature10 installed: CrashDiag (freeVA=%uMB maxContig=%uMB watchdog=%ds)",
            (unsigned)(freeVa >> 20), (unsigned)(maxFree >> 20), g_cfgHangWatchdogSec);
    }
    if (g_cfgCrashDiag || g_cfgHangWatchdogSec > 0) {
        HANDLE wd = CreateThread(NULL, 0, WatchdogThread, NULL, 0, NULL);
        if (wd) CloseHandle(wd);
    }

    Log("RA3Fix v4.6.1 ready. build=%s exe=%p dxvk=%d ccd0=%d prio=%d smfix=%d pfopt=%d hashopt=%d sapopt=%d allocopt=%d pfovl=%d astaropt=%d pfpool=%d pfqexp=%d(q2=%d) gscan=%d heapopt=%d pfbackoff=%d lanfix=%d lanext=%d actpair=%d aigrp=%d objflt=%d audiofix=%d teamfix=%d objnull=%d drawnull=%d desync=%d crash=%d wd=%ds perf=%d luabench=%d aptlog=%d aptcli=%d",
        g_addr ? g_addr->name : "UNKNOWN", exe, g_cfgChainDXVK, g_cfgBindCCD0, g_cfgHighPrio,
        g_cfgEnableSMFix, g_cfgPathfindOpt, g_cfgHashOpt, g_cfgSapPairOpt, g_cfgAllocBinOpt, g_cfgPfOverlapOpt, g_cfgAStarOpt, g_cfgPfStrategyPoolOpt, g_cfgPfQueueExpand, g_cfgPfQueueQ2PerFrame, g_cfgGridScanOpt, g_cfgHeapSortOpt, g_cfgPathBackoff, g_cfgLanNicFix, g_cfgLanExtRule, g_cfgActivePairOpt, g_cfgAIGroupOpt, g_cfgObjFilterOpt, g_cfgAudioNullFix, g_cfgTeamUafFix, g_cfgObjLookupNullFix, g_cfgDrawModNullFix, g_cfgDesyncLog, g_cfgCrashDiag, g_cfgHangWatchdogSec,
        g_cfgPerfLog, g_cfgLuaBench, g_cfgAptLog, g_cfgAptCli);
    return 0;
}

extern "C" void* WINAPI Direct3DCreate9(unsigned int sdkVersion)
{
    return g_realCreate9 ? g_realCreate9(sdkVersion) : NULL;
}

extern "C" HRESULT WINAPI Direct3DCreate9Ex(unsigned int sdkVersion, void** out)
{
    return g_realCreate9Ex ? g_realCreate9Ex(sdkVersion, out) : E_NOTIMPL;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = hModule;
        DisableThreadLibraryCalls(hModule);
        InitDllDir(hModule);
        LoadConfig();

        InitializeCriticalSection(&g_smLock);
        InitializeCriticalSection(&g_lanLock);
        InitializeCriticalSection(&g_extRuleLock);
        InitializeCriticalSection(&g_extRuleApplyLock);

        bool loadedDxvk = false;
        if (g_cfgChainDXVK) {
            char dxvkPath[MAX_PATH];
            FmtBuf(dxvkPath, sizeof(dxvkPath), "%sd3d9_dxvk.dll", g_dllDir);
            if (GetFileAttributesA(dxvkPath) != INVALID_FILE_ATTRIBUTES) {
                g_realD3D9 = LoadLibraryA(dxvkPath);
                loadedDxvk = (g_realD3D9 != NULL);
            }
        }
        if (!g_realD3D9) {
            wchar_t sysDir[MAX_PATH + 32];
            UINT len = GetSystemDirectoryW(sysDir, MAX_PATH);
            if (len == 0 || len >= MAX_PATH) return FALSE;
            lstrcatW(sysDir, L"\\d3d9.dll");
            g_realD3D9 = LoadLibraryW(sysDir);
        }
        if (!g_realD3D9) return FALSE;
        g_realCreate9 = (PFN_Direct3DCreate9)GetProcAddress(g_realD3D9, "Direct3DCreate9");
        g_realCreate9Ex = (PFN_Direct3DCreate9Ex)GetProcAddress(g_realD3D9, "Direct3DCreate9Ex");
        if (!g_realCreate9) return FALSE;

        Log("RA3Fix v4.6.1 loaded, backend=%s (%p)", loadedDxvk ? "DXVK" : "System32", g_realD3D9);

        HANDLE th = CreateThread(NULL, 0, InstallerThread, NULL, 0, NULL);
        if (th) CloseHandle(th);
    } else if (reason == DLL_PROCESS_DETACH) {
        InterlockedExchange(&g_extRuleStop, 1);
        // Intentionally do NOT delete g_smLock while inline hooks remain active
        // so late shutdown calls cannot enter a deleted CRITICAL_SECTION.
    }
    return TRUE;
}
