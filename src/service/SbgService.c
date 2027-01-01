/*============================================================================
  SbgService.c  -  系统基线保护器 · 后台管理服务

  职责：
    1. 独占打开 \\.\SbgFilterCtl，把默认策略（保护路径/超时/模式）下发给驱动；
    2. 轮询驱动事件，命中白名单的直接批准，其余发布到共享内存总线；
    3. 轮询总线，把面板的人工决策回写给驱动；
    4. 自己的超时计数（驱动侧还有一层兜底），到点自动拒绝并记账；
    5. 把每次审批写进 SbgService.log。

  用法：
    SbgService.exe               前台控制台跑（调试用）
    SbgService.exe --install     注册为自启服务并立即启动
    SbgService.exe --uninstall   停止并删除服务
    SbgService.exe --service     SCM 内部入口
============================================================================*/
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <wchar.h>
#include <time.h>
#include <stdlib.h>
#include <tlhelp32.h>
#include <sddl.h>
#include <aclapi.h>          /* GetNamedSecurityInfoW：接管目录时保留原 DACL */
#include <winver.h>          /* 读版本资源里的 OriginalFilename，防改名绕过 */
#include <winsvc.h>
#pragma comment(lib, "version.lib")

#include "../common/SbgIoctl.h"
#include "../common/SbgBus.h"
#include "../common/SbgHash.h"

#define SERVICE_NAME    L"SbgBaselineGuard"
#define SERVICE_DISPLAY L"System Baseline Guard"
#define LOG_FILE        L"SbgService.log"
#define WHITELIST_FILE  L"whitelist.txt"
#define PUBLISHER_FILE  L"publishers.txt"    /* 发布者白名单：一行一个签名者显示名 */
#define BASELINE_FILE   L"baseline.dat"      /* 基线哈希：hash|相对路径 */
#define SEAL_FILE       L"seal.txt"          /* 系统封章：全部条目的哈希汇总根值 */
#define CONFIG_FILE     L"sbgconfig.ini"     /* 模式/超时/保护路径，落盘 */
#define INSTALL_FILE    L"installmode.txt"   /* 安装模式规则：镜像名|到期Unix秒 */
#define SERVICING_FILE  L"servicing.txt"     /* 系统维护宿主名单（可覆盖内置） */

static HANDLE           gDev = INVALID_HANDLE_VALUE;
static PSBG_BUS         gBus = NULL;
static HANDLE           gMap = NULL;
static volatile LONG    gStop = 0;
static SERVICE_STATUS_HANDLE gSsh = NULL;
static SERVICE_STATUS   gStatus;
static wchar_t          gDir[MAX_PATH];
static long             gPublishIdx = 0;
static ULONG            gTimeoutSeconds = 30;
static ULONG            gMode = SBG_MODE_SEALED;
static ULONG            gCacheOn = 1;                    /* 临时文件/缓存重定向开关 */
static wchar_t          gCacheRoot[SBG_MAX_PATH] = { L"C:\\SbgData" };

/*---------------------------- 白名单 -------------------------------------*/
static wchar_t  gWl[256][SBG_MAX_PROC_PATH];
static ULONG    gWlCount = 0;
static wchar_t  gWlFile[MAX_PATH];

/*---------------------------- 发布者白名单 -------------------------------*/
static wchar_t  gPub[32][160];
static ULONG    gPubCount = 0;
static wchar_t  gPubFile[MAX_PATH];
static FILETIME gPubTime;
static FILETIME gWlTime;

typedef struct _SBG_SIGN_CACHE {
    ULONG   Pid;
    BOOL    Valid;
    wchar_t Signer[160];
    /* v2.70（D03）：缓存键必须是 PID + 映像路径。原来只认 PID，
       而 Windows 的 PID 会回收复用 —— 被缓存过的微软进程退出后，同一个 pid
       分给恶意程序，它会直接读到"上一位住户"的微软签名，
       于是 PublisherAllows()/可信判定认它是微软，自动批准写系统目录。
       路径对不上就当场重算并覆盖这一格。 */
    wchar_t Path[SBG_MAX_PROC_PATH];
} SBG_SIGN_CACHE;
static SBG_SIGN_CACHE gSignCache[128];
static ULONG          gSignCacheIdx = 0;

/*---------------------------- 持久化配置 ---------------------------------*/
#define SBG_MAX_IMG 64

typedef struct _SBG_INSTALL_RULE {
    wchar_t   Image[SBG_MAX_IMG];   /* 进程镜像名，不区分大小写 */
    LONGLONG  Expire;               /* Unix 秒 */
} SBG_INSTALL_RULE;

static wchar_t           gCfgFile[MAX_PATH];
static wchar_t           gInstFile[MAX_PATH];
static wchar_t           gPaths[SBG_MAX_PATHS][SBG_MAX_PATH];
static ULONG             gPathCount = 0;
/* v2.51（E67）：配置重载在主线程（WatchFiles→LoadConfig），策略下发在 PolicyThread。
   LoadConfig 会先把 gPathCount 清零再逐条填 gPaths；中间这段时间里 PolicyThread
   如果正好推策略，就会读到"0 条路径"——而它下发时带 ClearPaths=1，
   等于把驱动里的保护前缀全清掉，然后一条都不补。防护会出现一段真空。
   这条锁只保护"路径表 + 条数"这一对必须一致的数据。 */
static SRWLOCK           gPathLock = SRWLOCK_INIT;
static SBG_INSTALL_RULE  gRules[16];
static ULONG             gRuleCount = 0;
static FILETIME          gCfgTime;
static FILETIME          gSvTime;
static FILETIME          gInstTime;
static DWORD             gLastWatch = 0;
static DWORD             gLastDenyTick = 0;   /* 最近一次发生密封拒绝的时刻，用来临时提快可信表刷新 */

/*---------------------------- 日志 ---------------------------------------*/
/* v2.82b（实测发现）：日志原先是写在 gDir —— 也就是安装目录
   C:\Program Files\SbgBaselineGuard 里面。两个问题：
     ① 安装目录理应是"只读介质"语义，唯一该往里写的是安装/卸载器；
     ② 现场实测这个文件涨到 893 KB，而它在 {app} 里，卸载时要靠卸载器删，
        日志被占用时删不掉就留残留。
   v2.82b 把日志挪到数据根 C:\SbgData\logs（和 SbgTray.log、drv_trace.txt 同一处，
   都落在不被保护、可写、卸载不碰的数据区）；只有数据根建不出来时才退回安装目录，
   保证任何环境下都还有日志可看。 */
static wchar_t gLogDir[MAX_PATH];   /* 空 = 还没决定过 */

static void PickLogDir(void)
{
    wchar_t cand[MAX_PATH];

    if (gLogDir[0]) return;
    CreateDirectoryW(L"C:\\SbgData", NULL);
    _snwprintf_s(cand, MAX_PATH, _TRUNCATE, L"C:\\SbgData\\logs");
    if (CreateDirectoryW(cand, NULL) ||
        GetFileAttributesW(cand) != INVALID_FILE_ATTRIBUTES)
        wcscpy_s(gLogDir, MAX_PATH, cand);
    else if (gDir[0])
        wcscpy_s(gLogDir, MAX_PATH, gDir);
}

static void LogW(const wchar_t* fmt, ...)
{
    wchar_t path[MAX_PATH], line[2048], stamp[64];
    SYSTEMTIME st;
    FILE* f;
    va_list ap;

    if (!gDir[0]) return;
    PickLogDir();
    if (!gLogDir[0]) return;
    _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\%s", gLogDir, LOG_FILE);

    /* 轮流：超过 4 MB 就把当前日志挪成 .1（只留一份旧的）。原来是无上限追加，
       跑几个月能吃到几百 MB，而且出问题时翻找极慢。 */
    {
        WIN32_FILE_ATTRIBUTE_DATA fa;
        if (GetFileAttributesExW(path, GetFileExInfoStandard, &fa) &&
            fa.nFileSizeHigh == 0 && fa.nFileSizeLow > (4u << 20))
        {
            wchar_t old[MAX_PATH];
            _snwprintf_s(old, MAX_PATH, _TRUNCATE, L"%s\\%s.1", gLogDir, LOG_FILE);
            MoveFileExW(path, old, MOVEFILE_REPLACE_EXISTING);
        }
    }

    GetLocalTime(&st);
    _snwprintf_s(stamp, 64, _TRUNCATE, L"%04d-%02d-%02d %02d:%02d:%02d ",
                 st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

    va_start(ap, fmt);
    _vsnwprintf_s(line, 2048, _TRUNCATE, fmt, ap);
    va_end(ap);

    f = _wfopen(path, L"a, ccs=UTF-8");
    if (!f) return;
    fwprintf(f, L"%s%s\n", stamp, line);
    fclose(f);
}

/* v2.71（C4）：把行首的 UTF-8 BOM（U+FEFF）剥掉。见 LoadHosts 处的说明。 */
static void StripBom(wchar_t* line);

static void LoadWhitelist(void)
{
    FILE* f;
    wchar_t line[SBG_MAX_PROC_PATH];

    gWlCount = 0;
    _snwprintf_s(gWlFile, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, WHITELIST_FILE);
    f = _wfopen(gWlFile, L"r, ccs=UTF-8");
    if (!f) {
        /* 首次运行生成一份，只放自己，避免误批。
           v2.51（E57）：原来写完就 return，gWlCount 还是 0 —— 内存里一条白名单都没有，
           InWhitelist() 对 SbgPanel/SbgService 全返回 FALSE。也就是"装完第一次开机，
           面板自己的写入被自己拦"，要等服务重启一次才正常。现在写完直接把两条灌进内存。 */
        f = _wfopen(gWlFile, L"w, ccs=UTF-8");
        if (f) { fwprintf(f, L"SbgPanel.exe\nSbgService.exe\n"); fclose(f); }
        gWlCount = 0;
        if (gWlCount < 256) wcscpy_s(gWl[gWlCount++], SBG_MAX_PROC_PATH, L"SbgPanel.exe");
        if (gWlCount < 256) wcscpy_s(gWl[gWlCount++], SBG_MAX_PROC_PATH, L"SbgService.exe");
        LogW(L"白名单首次生成：%lu 条", gWlCount);
        return;
    }
    while (fgetws(line, SBG_MAX_PROC_PATH, f)) {
        size_t n;
        StripBom(line);
        n = wcslen(line);
        while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r' || line[n - 1] == L' ')) line[--n] = 0;
        if (n == 0 || line[0] == L'#') continue;
        if (gWlCount < 256) wcscpy_s(gWl[gWlCount++], SBG_MAX_PROC_PATH, line);
    }
    fclose(f);
    /* v2.71（C4）：白名单文件被清空（用户在面板上"全部清空"、或编辑器存成空）后，
       内存里一条都没有 —— 用户自己的"记住"全部失效且无提示。补回本产品两条默认。 */
    if (gWlCount == 0) {
        if (gWlCount < 256) wcscpy_s(gWl[gWlCount++], SBG_MAX_PROC_PATH, L"SbgPanel.exe");
        if (gWlCount < 256) wcscpy_s(gWl[gWlCount++], SBG_MAX_PROC_PATH, L"SbgService.exe");
    }
    LogW(L"白名单载入 %lu 条", gWlCount);
}

/* v2.70（W01）：白名单原来只存"文件名"，比对也只比文件名。
   用户勾一次"记住这个进程"，whitelist.txt 里就多一行 `setup.exe`，此后**任何目录下**
   叫 setup.exe 的未签名程序都会被自动批准写系统目录——把恶意程序改个名丢到
   C:\SbgData 就能绕过整条防护。现在改成双口径：
     · 条目里带反斜杠（绝对路径）→ 按完整路径比，精确到那一个文件；
     · 条目只有文件名（旧文件、以及默认的 SbgPanel.exe/SbgService.exe）→ 仍按文件名比，
       保持向后兼容，但"记住进程"新写入的一律是完整路径。
   image 传完整路径，leaf 传末段名。 */
static BOOL InWhitelist(const wchar_t* leaf, const wchar_t* image)
{
    ULONG i;
    for (i = 0; i < gWlCount; i++) {
        if (wcschr(gWl[i], L'\\')) {
            if (image && image[0] && _wcsicmp(gWl[i], image) == 0) return TRUE;
        } else if (leaf && _wcsicmp(gWl[i], leaf) == 0) {
            return TRUE;
        }
    }
    return FALSE;
}

/*---------------------------- 发布者白名单 -------------------------------*/
static void LoadPublishers(void)
{
    FILE* f;
    wchar_t line[160];

    gPubCount = 0;
    _snwprintf_s(gPubFile, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, PUBLISHER_FILE);
    f = _wfopen(gPubFile, L"r, ccs=UTF-8");
    if (!f) return;
    while (fgetws(line, 160, f)) {
        size_t n = wcslen(line);
        while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r' || line[n - 1] == L' ')) line[--n] = 0;
        if (n == 0 || line[0] == L'#') continue;
        if (gPubCount < ARRAYSIZE(gPub)) wcsncpy_s(gPub[gPubCount++], 160, line, _TRUNCATE);
    }
    fclose(f);
    if (gPubCount) LogW(L"发布者白名单载入 %lu 条", gPubCount);
}

/* v2.51：三张签名缓存都被"策略刷新线程 + 事件处理线程 + 上报线程"同时碰。
   旧实现无锁读写，还会把内部缓冲的指针交出去：一边 SbgGetSigner 正在改
   e->Signer，另一边拿着这个指针去 SbgSignerMatch，读到的可能是半截字符串。
   现在统一用一把 SRWLOCK 保护，并且一律拷进调用者的缓冲再返回。 */
static SRWLOCK gSigLock = SRWLOCK_INIT;

/* 取该进程镜像的签名者（带 PID 缓存，避免每个请求都去验签）
   v2.74j（B6）：**验签不再持锁**。原来从头到尾都是 AcquireSRWLockExclusive，
   包括 `SbgGetSigner()` 里开文件 + WinVerifyTrust 的几十毫秒——这段时间
   可信表刷新（RefreshTrusted）、其它进程的签名查询全在排队。
   现在是"共享锁查缓存 → 放锁 → 验签 → 排他锁写回"。 */
static BOOL SignerOfImage(ULONG pid, const wchar_t* imagePath, wchar_t* out, ULONG cch)
{
    ULONG i, slot;
    wchar_t tmp[160];
    BOOL hit = FALSE;

    if (!out || cch == 0) return FALSE;
    out[0] = 0;

    AcquireSRWLockShared(&gSigLock);
    for (i = 0; i < ARRAYSIZE(gSignCache); i++) {
        if (gSignCache[i].Pid != pid) continue;
        /* v2.70（D03）：同一 PID 但映像路径不一样 ⇒ 这是复用该 PID 的新进程，
           缓存作废、出去就重算，绝不能把上一位住户的签名借给它 */
        if (gSignCache[i].Path[0] && imagePath && imagePath[0] &&
            _wcsicmp(gSignCache[i].Path, imagePath) != 0) break;
        if (gSignCache[i].Valid && gSignCache[i].Signer[0]) {
            wcsncpy_s(out, cch, gSignCache[i].Signer, _TRUNCATE);
            hit = TRUE;
        }
        break;
    }
    ReleaseSRWLockShared(&gSigLock);
    if (hit) return TRUE;

    tmp[0] = 0;
    if (!SbgGetSigner(imagePath, tmp, ARRAYSIZE(tmp))) return FALSE;

    AcquireSRWLockExclusive(&gSigLock);
    slot = 0xFFFFFFFFu;
    for (i = 0; i < ARRAYSIZE(gSignCache); i++) {
        if (gSignCache[i].Pid == pid) { slot = i; break; }
    }
    if (slot == 0xFFFFFFFFu) {
        slot = gSignCacheIdx % ARRAYSIZE(gSignCache);
        gSignCacheIdx++;
    }
    ZeroMemory(&gSignCache[slot], sizeof(gSignCache[slot]));
    gSignCache[slot].Pid = pid;
    wcsncpy_s(gSignCache[slot].Signer, ARRAYSIZE(gSignCache[slot].Signer), tmp, _TRUNCATE);
    if (imagePath && imagePath[0])
        wcsncpy_s(gSignCache[slot].Path, ARRAYSIZE(gSignCache[slot].Path), imagePath, _TRUNCATE);
    gSignCache[slot].Valid = TRUE;
    ReleaseSRWLockExclusive(&gSigLock);

    wcsncpy_s(out, cch, tmp, _TRUNCATE);
    return TRUE;
}

/* 发布者命中即放行 */
static BOOL PublisherAllows(ULONG pid, const wchar_t* imagePath)
{
    wchar_t signer[160];
    ULONG i;
    if (gPubCount == 0) return FALSE;
    if (!SignerOfImage(pid, imagePath, signer, ARRAYSIZE(signer))) return FALSE;
    for (i = 0; i < gPubCount; i++) {
        if (SbgSignerMatch(gPub[i], signer)) {
            LogW(L"[发布者] %s 命中白名单“%s”", signer, gPub[i]);
            return TRUE;
        }
    }
    return FALSE;
}

/*---------------------------- 密封模式：可信系统进程 ---------------------*/
/* 判定口径：进程令牌属主是 SYSTEM(或 TrustedInstaller/服务账户)，且镜像签名者命中
   可信发布者（默认只有微软）。用户态普通程序哪怕是管理员身份也不在白名单里，
   所以对保护目录始终是“只读介质”视图。 */
#define TRUST_FILE      L"trusted.txt"      /* 可信发布者，一行一个签名者显示名 */
#define HOST_FILE       L"hostlist.txt"     /* 借壳宿主：即使微软签名也不许写保护目录 */
#define OPENWIN_FILE    L"openwin.txt"      /* 解锁窗口：expiry=<Unix 秒> */
#define PATH_CACHE_SIZE 512
#define MAX_HOSTS       24

static wchar_t  gTrustPubs[8][160] = { L"Microsoft Windows", L"Microsoft Corporation" };
static ULONG    gTrustPubCount = 2;

/* 这些是“借壳执行”的通用宿主/脚本解释器：签名是微软的，但任何第三方都能拿它
   去做写入（cmd /c copy evil.dll C:\Windows\System32）。按用户要求，即便是官方
   签名也不放行，必须显式解锁。默认名单可在 hostlist.txt 里增删。 */
static const wchar_t* gDefaultHosts[] = {
    L"cmd.exe", L"powershell.exe", L"pwsh.exe", L"wscript.exe",
    L"cscript.exe", L"mshta.exe", L"certutil.exe", L"bitsadmin.exe", L"regsvr32.exe",
    /* 通用“解包/复制/改名”工具：签名是微软的，但能把任意内容落到任意路径，
       留着它们等于给借壳留后门。真要用就 protect off。 */
    L"tar.exe", L"expand.exe", L"extrac32.exe", L"makecab.exe",
    L"forfiles.exe", L"replace.exe", L"xcopy.exe", L"robocopy.exe",
    /* v2.14：微软签名=放行之后，这些"签名干净、但能把任意内容搬到任意路径"的官方工具
       就是唯一的借壳面。装软件时它们会被拦，走 protect off 解锁窗口即可。 */
    L"rundll32.exe", L"reg.exe", L"wmic.exe", L"esentutl.exe",
    L"diskshadow.exe", L"pcalua.exe", L"certoc.exe", L"curl.exe",
    L"tttracer.exe", L"msdt.exe", L"wsl.exe", L"bash.exe"
};
static wchar_t  gHosts[MAX_HOSTS][64];
static ULONG    gHostCount = 0;

static wchar_t  gTrustFile[MAX_PATH];
static wchar_t  gHostFile[MAX_PATH];
static wchar_t  gOpenFile[MAX_PATH];
/* v2.74k（A4）：可信表按"稳定进程身份"保存 —— PID + 进程创建时间。
   PID 只是编号、会被复用；创建时间才唯一，这与 Sysmon 的 ProcessGuid、
   微软在《Using process creation properties to catch evasion techniques》
   里"用进程创建属性识别进程"的做法一致。 */
static SBG_TRUST_ENTRY gTrustPids[SBG_MAX_TRUSTED_PIDS];
static SBG_TRUST_ENTRY gTrustSent[SBG_MAX_TRUSTED_PIDS];
static ULONG    gTrustSentCount = 0;
static DWORD    gTrustLastPush = 0;         /* 最近一次成功下发（GetTickCount） */

/* v2.9x：面板「可信进程」页的数据来源。服务已经算出每个可信进程的映像名、
   签名者与判定来源，直接落一份 TSV 给面板读，面板不再重复验签；
   也不往共享总线里加字段——总线结构一改，旧服务配新面板就会错位读 Stats。 */
#define TRUST_SNAP_FILE L"trusted-procs.tsv"
typedef struct _SBG_TRUST_INFO {
    unsigned long Pid;
    unsigned char Reason;          /* 0=缓存命中 1=厂商白名单 2=系统维护宿主 3=微软签名 */
    wchar_t Name[64];
    wchar_t Signer[96];
    wchar_t Path[180];
} SBG_TRUST_INFO;
static SBG_TRUST_INFO gTrustInfo[SBG_MAX_TRUSTED_PIDS];

static LONGLONG gOpenUntil = 0;             /* 解锁到期时刻（Unix 秒），0 表示未解锁 */
static ULONG    gEffMode = 0xFFFFFFFF;      /* 已下发给驱动的有效模式 */

typedef struct {
    ULONG Hash; wchar_t Path[MAX_PATH]; wchar_t Signer[160]; BOOL Valid;
    ULONGLONG MTime; ULONGLONG Size;      /* v2.51：路径可能会被原地换成另一个文件 */
} SBG_PATH_SIGN;
static SBG_PATH_SIGN gPathSign[PATH_CACHE_SIZE];

/* 镜像路径 -> 签名者，带缓存（密封刷新每秒都要问上百个进程）。
   v2.51：加锁 + 拷出，理由同 SignerOfImage。
   v2.74r（P4）：原来整段持排他锁，包括 `SbgGetSigner()` 里开文件 + WinVerifyTrust +
   拆 PKCS#7 的几十毫秒。密封刷新线程每个周期要问上百个进程，这把锁一被占住，
   SignerOfImage（发布者白名单那条路）和面板查询全排在后面——实测服务日志里
   可见"验签 790ms / 缓存未命中 155 次"这种量级。
   现在改成和 SignerOfImage 同一套：共享锁查缓存 → 放锁 → 验签 → 排他锁写回。
   两个线程同时问到同一个未缓存路径时各自验一遍，结果一样，只是多花一次 CPU。 */
static BOOL SignerOfPath(const wchar_t* path, wchar_t* out, ULONG cch)
{
    ULONG h = 2166136261u, i;
    SBG_PATH_SIGN* e;
    BOOL ok = FALSE;
    BOOL found = FALSE;
    ULONGLONG mt = 0, sz = 0;
    wchar_t tmp[160];
    WIN32_FILE_ATTRIBUTE_DATA fad;

    if (!out || cch == 0) return FALSE;
    out[0] = 0;
    if (!path || !path[0]) return FALSE;
    for (i = 0; path[i]; i++) {
        WCHAR c = path[i];
        if (c >= L'a' && c <= L'z') c = (WCHAR)(c - 32);
        h = (h ^ (ULONG)c) * 16777619u;
    }
    /* 路径缓存必须绑文件身份：同一路径被换成另一个 exe 时，旧签名不能继续算数，
       否则"先让微软签名的程序占住这个路径，再换成恶意同名文件"就能继承信任。 */
    if (GetFileAttributesExW(path, GetFileExInfoStandard, &fad)) {
        mt = ((ULONGLONG)fad.ftLastWriteTime.dwHighDateTime << 32) | fad.ftLastWriteTime.dwLowDateTime;
        sz = ((ULONGLONG)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
    }

    AcquireSRWLockShared(&gSigLock);
    e = &gPathSign[h % PATH_CACHE_SIZE];
    if (e->Path[0] && e->Hash == h && e->MTime == mt && e->Size == sz && _wcsicmp(e->Path, path) == 0) {
        if (e->Valid && e->Signer[0]) { wcsncpy_s(out, cch, e->Signer, _TRUNCATE); ok = TRUE; }
        found = TRUE;
    }
    ReleaseSRWLockShared(&gSigLock);
    if (found) return ok;

    tmp[0] = 0;
    if (!SbgGetSigner(path, tmp, ARRAYSIZE(tmp))) {
        tmp[0] = 0;
    }

    AcquireSRWLockExclusive(&gSigLock);
    e = &gPathSign[h % PATH_CACHE_SIZE];
    ZeroMemory(e, sizeof(*e));
    e->Hash = h;
    e->MTime = mt;
    e->Size = sz;
    wcsncpy_s(e->Path, MAX_PATH, path, _TRUNCATE);
    if (tmp[0]) {
        wcsncpy_s(e->Signer, ARRAYSIZE(e->Signer), tmp, _TRUNCATE);
        e->Valid = TRUE;
        wcsncpy_s(out, cch, tmp, _TRUNCATE);
        ok = TRUE;
    }
    ReleaseSRWLockExclusive(&gSigLock);
    return ok;
}

/* 读映像版本资源里的 OriginalFilename。
   攻击者可以把 cmd.exe / powershell.exe 复制一份改名成 svc32.exe 来绕过按名字的
   借壳名单——他没能力改签名，但复制不改版本资源，所以“身份名”还是 cmd.exe。
   这里按资源里的身份名二次匹配。 */
static BOOL ImageOriginalName(const wchar_t* path, wchar_t* out, ULONG cch)
{
    DWORD dummy = 0, size;
    BYTE* buf;
    BOOL ok = FALSE;

    out[0] = 0;
    size = GetFileVersionInfoSizeW(path, &dummy);
    if (!size) return FALSE;
    buf = (BYTE*)malloc(size);
    if (!buf) return FALSE;
    if (GetFileVersionInfoW(path, 0, size, buf)) {
        struct { WORD lang; WORD cp; }* trans = NULL;
        UINT len = 0;
        if (VerQueryValueW(buf, L"\\VarFileInfo\\Translation", (LPVOID*)&trans, &len)
            && trans && len >= sizeof(*trans)) {
            wchar_t sub[128];
            wchar_t* val = NULL;
            UINT vlen = 0;
            _snwprintf_s(sub, ARRAYSIZE(sub), _TRUNCATE,
                L"\\StringFileInfo\\%04x%04x\\OriginalFilename",
                trans[0].lang, trans[0].cp);
            if (VerQueryValueW(buf, sub, (LPVOID*)&val, &vlen) && val && vlen) {
                wcsncpy_s(out, cch, val, _TRUNCATE);
                ok = TRUE;
            }
        }
    }
    free(buf);
    return ok;
}

static BOOL MatchHostName(const wchar_t* name)
{
    ULONG i;
    if (!name || !name[0]) return FALSE;
    for (i = 0; i < gHostCount; i++)
        if (_wcsicmp(name, gHosts[i]) == 0) return TRUE;
    return FALSE;
}

/* 取映像文件名（不含路径），判断是不是借壳宿主：文件名 或 资源身份名 命中名单 */
static BOOL IsShellHost(const wchar_t* path)
{
    const wchar_t* base;
    const wchar_t* p;
    wchar_t orig[64];

    if (!path || !path[0]) return FALSE;
    if (MatchHostName(path)) return TRUE;
    base = path;
    for (p = path; *p; p++) if (*p == L'\\' || *p == L'/') base = p + 1;
    if (MatchHostName(base)) return TRUE;
    if (ImageOriginalName(path, orig, ARRAYSIZE(orig)) && MatchHostName(orig)) return TRUE;
    return FALSE;
}

/* v2.71（C4）：把行首的 UTF-8 BOM（U+FEFF）剥掉。
   这几份配置都是"能整体改写行为"的文件：hostlist.txt 就是借壳黑名单本体，
   trusted.txt 是"哪家发布者的签名算可信"。以前只有 LoadServicing 做了 BOM 处理，
   其余几个加载器没有——一旦文件被记事本/编辑器另存成"带 BOM 的 UTF-8"，首行
   会变成 L"\uFEFFcmd.exe"，与 "cmd.exe" 永不相等，等于**静默把黑名单第一条
   （cmd.exe）删掉**，而界面上看不出任何异常。 */
static void StripBom(wchar_t* line)
{
    if (line && line[0] == 0xFEFF) {
        size_t n = wcslen(line);
        memmove(line, line + 1, (n) * sizeof(wchar_t));
    }
}

static void LoadHosts(void)
{
    FILE* f;
    wchar_t line[64];
    ULONG i;

    for (i = 0; i < ARRAYSIZE(gDefaultHosts) && gHostCount < MAX_HOSTS; i++)
        wcsncpy_s(gHosts[gHostCount++], 64, gDefaultHosts[i], _TRUNCATE);

    _snwprintf_s(gHostFile, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, HOST_FILE);
    f = _wfopen(gHostFile, L"r, ccs=UTF-8");
    if (!f) return;                        /* 没有文件就用内置默认名单 */
    gHostCount = 0;
    while (fgetws(line, 64, f)) {
        size_t n;
        StripBom(line);
        n = wcslen(line);
        while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r' || line[n - 1] == L' ')) line[--n] = 0;
        if (n == 0 || line[0] == L'#') continue;
        if (gHostCount < MAX_HOSTS) wcsncpy_s(gHosts[gHostCount++], 64, line, _TRUNCATE);
    }
    fclose(f);
    /* v2.71（C4）：文件存在但一条有效条目都没有（全被注释掉 / 只剩 BOM / 被截断成 0 字节）
       时，旧代码会把 gHostCount 留在 0 —— 借壳黑名单整体消失，cmd.exe / powershell.exe
       / robocopy 这些"微软签名但什么都能干"的工具立刻全部变成可信进程，而且日志里
       只会显示"维护宿主名单 0 条"，不会报任何错。这里退回内置默认名单。 */
    if (gHostCount == 0) {
        for (i = 0; i < ARRAYSIZE(gDefaultHosts) && gHostCount < MAX_HOSTS; i++)
            wcsncpy_s(gHosts[gHostCount++], 64, gDefaultHosts[i], _TRUNCATE);
        LogW(L"[配置] hostlist.txt 里没有任何有效条目，已回退为内置 %u 条黑名单",
             (unsigned)gHostCount);
    }
}

static void LoadTrustedPublishers(void)
{
    FILE* f;
    wchar_t line[160];

    _snwprintf_s(gTrustFile, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, TRUST_FILE);
    f = _wfopen(gTrustFile, L"r, ccs=UTF-8");
    if (!f) return;                        /* 没有文件就用内置的两条微软签名 */
    gTrustPubCount = 0;
    while (fgetws(line, 160, f)) {
        size_t n;
        StripBom(line);
        n = wcslen(line);
        while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r' || line[n - 1] == L' ')) line[--n] = 0;
        if (n == 0 || line[0] == L'#') continue;
        if (gTrustPubCount < ARRAYSIZE(gTrustPubs))
            wcsncpy_s(gTrustPubs[gTrustPubCount++], 160, line, _TRUNCATE);
    }
    fclose(f);
    /* v2.71（C4）：trusted.txt 存在但空（或全是注释）时，旧代码让 gTrustPubCount 停在 0，
       于是**没有任何发布者被认为是可信的**：驱动力把每一个进程都判成"不可信"，
       整机进入"谁写系统目录都被拒"的状态，连 Windows 自己的维护宿主都可能被拦。
       表现上和"文件被清空"一模一样，但没人会想到是这个原因。退回内置两条。 */
    if (gTrustPubCount == 0) {
        static const wchar_t* kPub[] = { L"Microsoft Windows", L"Microsoft Corporation" };
        ULONG i;
        for (i = 0; i < ARRAYSIZE(kPub) && gTrustPubCount < ARRAYSIZE(gTrustPubs); i++)
            wcsncpy_s(gTrustPubs[gTrustPubCount++], 160, kPub[i], _TRUNCATE);
        LogW(L"[配置] trusted.txt 里没有任何有效条目，已回退为内置 %u 条微软签名",
             (unsigned)gTrustPubCount);
    }
}

/*---------------------------- 系统维护宿主白名单（v2.9）-------------------*/
/* v2.8 及以前：微软签名就算“可信”，再用 hostlist.txt 把 cmd/powershell/robocopy
   这类通用工具减掉。这是黑名单补漏，永远漏（实测 esentutl 就能直接往 System32 写）。
   v2.9 反过来：只有“真正负责把系统文件落盘”的维护宿主才可信，其余即使微软签名
   也一律“介质受写保护”。名单可用 servicing.txt 覆盖，配置 legacy=1 可退回旧行为。 */
static const wchar_t* gDefaultServicing[] = {
    L"msiexec.exe",          /* Windows Installer：MSI 和驱动包都经它的手落盘 */
    L"TrustedInstaller.exe", /* CBS 组件服务本体 */
    L"TiWorker.exe",
    L"drvinst.exe",          /* 驱动安装器 */
    L"pnputil.exe",
    L"dism.exe", L"dismhost.exe",
    L"wusa.exe",             /* 独立更新包 */
    L"poqexec.exe",          /* 组件安装事务执行器 */
    L"sfc.exe", L"sfc_os.exe",
    L"svchost.exe",          /* Windows Update / AppX 部署都跑在服务宿主里 */
    L"spoolsv.exe",
    L"MpCmdRun.exe", L"MsMpEng.exe"
};
static wchar_t  gServicing[32][64];
static ULONG    gServicingCount = 0;
static ULONG    gServicingOnly = 0;      /* v2.14 起默认 0：微软签名（排除 shell 借壳）即放行，
                                            对应“微软官方修改不拦截、其他一律只读”。
                                            要退回 v2.9 的严格维护宿主名单，配置 legacy=0 */
static wchar_t  gSvFile[MAX_PATH];

static BOOL InNameList(wchar_t list[][64], ULONG count, const wchar_t* name)
{
    ULONG i;
    if (!name || !name[0]) return FALSE;
    for (i = 0; i < count; i++) if (_wcsicmp(list[i], name) == 0) return TRUE;
    return FALSE;
}

static void LoadServicing(void)
{
    FILE* f;
    wchar_t line[256];
    ULONG i;

    /* 先铺内置名单：后面无论文件怎么坏，都不会出现“谁都不信 = 全盘只读” */
    gServicingCount = 0;
    for (i = 0; i < ARRAYSIZE(gDefaultServicing) && gServicingCount < ARRAYSIZE(gServicing); i++)
        wcsncpy_s(gServicing[gServicingCount++], 64, gDefaultServicing[i], _TRUNCATE);

    _snwprintf_s(gSvFile, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, SERVICING_FILE);
    f = _wfopen(gSvFile, L"r, ccs=UTF-8");
    if (!f) return;                        /* 没有文件就用内置名单 */
    {
        wchar_t tmp[32][64];
        ULONG tmpCount = 0;
        while (fgetws(line, (int)ARRAYSIZE(line), f)) {
            size_t n = wcslen(line);
            size_t k = 0;
            BOOL cut;
            cut = (n == ARRAYSIZE(line) - 1 && line[n - 1] != L'\n' && line[n - 1] != L'\r');
            while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r' || line[n - 1] == L' ' || line[n - 1] == L'\t')) line[--n] = 0;
            if (cut) { int c; while ((c = fgetc(f)) != EOF && c != '\n') { } }  /* 丢掉超长行剩余部分 */
            if (n && line[0] == (wchar_t)0xFEFF) { wmemmove(line, line + 1, n); line[--n] = 0; }
            while (k < n && (line[k] == L' ' || line[k] == L'\t')) k++;
            if (k >= n || line[k] == L'#') continue;                 /* 空行 / 注释行 */
            if (wcschr(line + k, L' ') || wcschr(line + k, L'\t')) continue; /* 一行只认一个名字 */
            if (n - k < 4 || n - k > 63) continue;
            if (tmpCount < ARRAYSIZE(tmp)) wcsncpy_s(tmp[tmpCount++], 64, line + k, _TRUNCATE);
        }
        fclose(f);
        /* 叠加而不是覆盖：内置那份始终在，文件里只是“再加几个”，
           这样 `serving add xxx` 才真的能放行，也不会一删就把名单搞空 */
        for (i = 0; i < tmpCount; i++) {
            if (!InNameList(gServicing, gServicingCount, tmp[i]) && gServicingCount < ARRAYSIZE(gServicing))
                wcsncpy_s(gServicing[gServicingCount++], 64, tmp[i], _TRUNCATE);
        }
    }
    /* 兜底：解析出来异常少（少于 3 条）就当配置坏了，回到内置名单 */
    if (gServicingCount < 3) {
        gServicingCount = 0;
        for (i = 0; i < ARRAYSIZE(gDefaultServicing) && gServicingCount < ARRAYSIZE(gServicing); i++)
            wcsncpy_s(gServicing[gServicingCount++], 64, gDefaultServicing[i], _TRUNCATE);
    }
}

/* 是否是“系统维护宿主”：按文件名 + 版本资源里的 OriginalFilename 双查，防改名 */
static BOOL IsServicingHost(const wchar_t* path)
{
    const wchar_t* base;
    const wchar_t* p;
    wchar_t orig[64];

    if (!path || !path[0]) return FALSE;
    if (InNameList(gServicing, gServicingCount, path)) return TRUE;
    base = path;
    for (p = path; *p; p++) if (*p == L'\\' || *p == L'/') base = p + 1;
    if (InNameList(gServicing, gServicingCount, base)) return TRUE;
    if (ImageOriginalName(path, orig, ARRAYSIZE(orig)) &&
        InNameList(gServicing, gServicingCount, orig)) return TRUE;
    return FALSE;
}

/* 发布者白名单（publishers.txt / trusted.txt）直接放行，厂商官方通道 */
static BOOL PublisherListed(const wchar_t* signer)
{
    ULONG i;
    if (!signer) return FALSE;
    for (i = 0; i < gPubCount; i++) {
        if (SbgSignerMatch(gPub[i], signer)) return TRUE;
    }
    return FALSE;
}


/* 每个进程的判定结果缓存：进程枚举很便宜，但要拿镜像路径必须 OpenProcess + 查询，
   140 个进程每 400ms 全量查一次会白烧 CPU。这里按 PID 缓存判定，10 秒后强制复核一次。
   安全口径：缓存键 = PID + 映像文件名，任何一项变了都必须重新验签名。 */
#define TP_CACHE_SLOTS  2048
#define TP_CACHE_TTL_MS 300000
typedef struct {
    ULONG Pid;
    /* v2.70（D08）：缓存键原先是"映像短名"（枚举来的，最多 64 字符的 leaf）。
       短名是**攻击者可控**的：把自己的程序命名成 svchost.exe，再不停起进程等一个
       已被缓存的 pid 被回收复用，就能命中"pid 相同 + 名字相同"的缓存条目，
       直接继承 trusted=TRUE。现在键改成完整映像路径（仍然只缓存验签结果，
       路径本身每轮都重新查，OpenProcess+Query 是微秒级，验签才是毫秒级）。 */
    wchar_t Exe[MAX_PATH];
    ULONG Stamp;
    BOOL Trusted;
    BOOL Valid;
    int Reason;                 /* 判定来源：0 缓存/1 厂商白名单/2 维护宿主/3 微软签名 */
    wchar_t Signer[96];         /* 签名者显示名，命中缓存时也照样有值 */
} SBG_PID_CACHE;
static SBG_PID_CACHE gPidCache[TP_CACHE_SLOTS];

/* 取缓存槽：按 pid%槽数 起步顺延探测，避免两个 PID 落同一格互相覆盖
   （实测 163 个进程里有 38 个撞格，等于每次刷新都把它们重新验签一遍）。
   *exact=TRUE：这格是该 PID 的有效记录；FALSE：返回可写槽（空槽 / 同 PID 已过期 /
   8 次探测里最旧的一条，用于回收死进程残留）。 */
static SBG_PID_CACHE* SbgPidSlot(ULONG pid, DWORD tick, BOOL* exact)
{
    ULONG h = pid % TP_CACHE_SLOTS;
    SBG_PID_CACHE* victim = NULL;
    ULONG i;

    *exact = FALSE;
    for (i = 0; i < 8; i++) {
        SBG_PID_CACHE* c = &gPidCache[(h + i) % TP_CACHE_SLOTS];
        if (!c->Valid) return c;
        if (c->Pid == pid) {
            if (tick - c->Stamp >= TP_CACHE_TTL_MS) return c;
            *exact = TRUE;
            return c;
        }
        if (!victim || (LONG)(c->Stamp - victim->Stamp) < 0) victim = c;
    }
    return victim;
}

/* 设备 IOCTL 通道（定义在后面，这里先声明，避免隐式声明把返回值当 int） */
static BOOL DevIoctl(DWORD code, void* in, DWORD inLen, void* out, DWORD outLen, DWORD* ret);

/* 进程枚举：CreateToolhelp32Snapshot 每次要给所有进程建快照（VM 上实测 ~6ms，
   一秒一次就是 0.6% 单核）。改用 NtQuerySystemInformation(SystemProcessInformation)，
   一次调用返回全部进程，实测 ~1ms 且自带映像名，省掉逐进程打开句柄取名字。
   结构体偏移按 x64 SYSTEM_PROCESS_INFORMATION：
     +0x00 NextEntryOffset / +0x38 ImageName.Length / +0x40 ImageName.Buffer
     +0x50 UniqueProcessId
   读取包在 SEH 里，任何指针异常都只丢本次结果，不会让服务崩掉。 */
#define SBG_SYS_PROC_INFO  5
#define SBG_STATUS_LEN_MISMATCH ((LONG)0xC0000004)

typedef LONG (NTAPI *PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

typedef struct {
    ULONG Pid;
    wchar_t Exe[64];
} SBG_PROC_ITEM;

#define SBG_SCAN_MAX 1024
static SBG_PROC_ITEM gScan[SBG_SCAN_MAX];
static BYTE* gScanBuf = NULL;
static ULONG gScanBufLen = 0;

static ULONG SbgEnumProcs(SBG_PROC_ITEM* out, ULONG cap)
{
    static PFN_NtQuerySystemInformation pNtQSI = NULL;
    ULONG need = 0, count = 0;

    if (!pNtQSI) {
        HMODULE h = GetModuleHandleW(L"ntdll.dll");
        if (h) pNtQSI = (PFN_NtQuerySystemInformation)GetProcAddress(h, "NtQuerySystemInformation");
        if (!pNtQSI) return 0;
    }
    if (!gScanBuf) {
        gScanBufLen = 1u << 20;
        gScanBuf = (BYTE*)malloc(gScanBufLen);
        if (!gScanBuf) { gScanBufLen = 0; return 0; }
    }
    for (;;) {
        LONG st = pNtQSI(SBG_SYS_PROC_INFO, gScanBuf, gScanBufLen, &need);
        if (st == 0) break;
        if (st == SBG_STATUS_LEN_MISMATCH && need > gScanBufLen) {
            BYTE* nb = (BYTE*)realloc(gScanBuf, need + 65536);
            if (!nb) return 0;
            gScanBuf = nb;
            gScanBufLen = need + 65536;
            continue;
        }
        return 0;
    }

    __try {
        BYTE* p = gScanBuf;
        BYTE* end = gScanBuf + gScanBufLen;
        for (;;) {
            LONG next = *(LONG*)p;
            USHORT nameLen = *(USHORT*)(p + 0x38);
            PWSTR nameBuf = *(PWSTR*)(p + 0x40);
            ULONG pid = (ULONG)(ULONG_PTR)*(PVOID*)(p + 0x50);

            if (count < cap) {
                SBG_PROC_ITEM* it = &out[count];
                it->Pid = pid;
                it->Exe[0] = 0;
                if (nameBuf && nameLen >= 2 && nameLen < (USHORT)sizeof(it->Exe)) {
                    memcpy(it->Exe, nameBuf, nameLen);
                    /* ImageName.Length 不含结尾 0，必须自己补。否则名字比较永远不相等，
                       PID 缓存全部失效，等于每秒把 160 个进程的签名重验一遍（实测 18ms/次）。 */
                    it->Exe[nameLen / 2] = 0;
                }
                count++;
            }
            if (next == 0 || p + next >= end) break;
            /* v2.51（E12）：NextEntryOffset 只可能是正数或 0。万一拿到负值/极小值，
               p 会往回退或原地打转，这个 for 循环就变成死循环（SEH 也不管用，
               因为没有异常）。加一道下限闸，结构不符就直接收工。 */
            if (next < 0x68) break;
            p += next;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        /* 结构不符预期就放弃本次刷新，沿用上一版可信表（不会因此放开保护） */
    }
    return count;
}

/* 签名结果缓存：WinVerifyTrust（Authenticode 校验）单次几毫秒，130 个进程每 10 秒重验一次
   = 每秒几十毫秒的纯浪费。这里按“文件身份”缓存：卷序列号 + 文件索引 + 最后写时间 + 大小，
   任何一项变了都必须重新验签（换文件 / 原地改内容都会变），所以不会因为缓存而把改过的
   二进制当成原版放行。 */
#define SIG_CACHE_SLOTS  256
#define SIG_CACHE_TTL_MS (3600UL * 1000UL)
typedef struct {
    wchar_t Path[MAX_PATH];
    ULONG VolSer;
    ULONGLONG FileId;
    ULONGLONG MTime;
    ULONGLONG Size;
    ULONG Stamp;
    wchar_t Signer[160];
    BOOL Valid;
} SBG_SIG_CACHE;
static SBG_SIG_CACHE gSigCache[SIG_CACHE_SLOTS];

static BOOL SbgFileIdent(const wchar_t* path, ULONG* vol, ULONGLONG* id, ULONGLONG* mtime, ULONGLONG* size)
{
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION bi;
    BOOL ok;

    h = CreateFileW(path, FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ok = GetFileInformationByHandle(h, &bi);
    CloseHandle(h);
    if (!ok) return FALSE;

    *vol = bi.dwVolumeSerialNumber;
    *id = ((ULONGLONG)bi.nFileIndexHigh << 32) | bi.nFileIndexLow;
    *mtime = ((ULONGLONG)bi.ftLastWriteTime.dwHighDateTime << 32) | bi.ftLastWriteTime.dwLowDateTime;
    *size = ((ULONGLONG)bi.nFileSizeHigh << 32) | bi.nFileSizeLow;
    return TRUE;
}

static BOOL SignerOfPathCached(const wchar_t* path, wchar_t* out, ULONG cch)
{
    ULONG vol = 0;
    ULONGLONG id = 0, mt = 0, sz = 0;
    DWORD tick = GetTickCount();
    SBG_SIG_CACHE* e;
    ULONG idx;
    BOOL hit = FALSE;

    if (!out || cch == 0) return FALSE;
    out[0] = 0;
    if (!SbgFileIdent(path, &vol, &id, &mt, &sz)) return FALSE;
    idx = (ULONG)((id ^ mt ^ sz ^ vol) % SIG_CACHE_SLOTS);

    AcquireSRWLockShared(&gSigLock);
    e = &gSigCache[idx];
    if (e->Valid && e->VolSer == vol && e->FileId == id && e->MTime == mt && e->Size == sz &&
        _wcsicmp(e->Path, path) == 0 && tick - e->Stamp < SIG_CACHE_TTL_MS) {
        if (e->Signer[0]) { wcsncpy_s(out, cch, e->Signer, _TRUNCATE); hit = TRUE; }
        ReleaseSRWLockShared(&gSigLock);
        return hit;
    }
    ReleaseSRWLockShared(&gSigLock);

    if (!SignerOfPath(path, out, cch)) return FALSE;

    AcquireSRWLockExclusive(&gSigLock);
    e = &gSigCache[idx];
    e->Valid = TRUE;
    e->VolSer = vol;
    e->FileId = id;
    e->MTime = mt;
    e->Size = sz;
    e->Stamp = tick;
    wcsncpy_s(e->Path, MAX_PATH, path, _TRUNCATE);
    wcsncpy_s(e->Signer, ARRAYSIZE(e->Signer), out, _TRUNCATE);
    ReleaseSRWLockExclusive(&gSigLock);
    return TRUE;
}

/* ---- 性能统计（诊断 CPU 用；不改变任何判定逻辑） ---- */
static LONGLONG SbgNowMs(void)
{
    static LONGLONG freq = 0;
    LARGE_INTEGER c;
    if (!freq) { LARGE_INTEGER f; QueryPerformanceFrequency(&f); freq = f.QuadPart; if (!freq) freq = 1; }
    QueryPerformanceCounter(&c);
    return (LONGLONG)(c.QuadPart * 1000 / freq);
}
static volatile LONG gProfPolicyMs, gProfPolicyIter, gProfMainMs, gProfMainIter;
static volatile LONG gProfTrustMs, gProfTrustCount, gProfDecideMs, gProfWatchMs, gProfStatsMs;
static volatile LONG gProfEnumMs, gProfCacheMiss, gProfVerifyMs;
/* v2.74s（D01）：被"重复拒绝合并"吞掉的条数，仅用于诊断，不参与判定 */
static volatile LONG gDenyDedupHit = 0;


static void ProfReport(void)
{
    LogW(L"[性能] 本轮: 策略线程 %ld次/%ldms 主循环 %ld次/%ldms 可信表 %ld次/%ldms 决策 %ldms 监看 %ldms 统计 %ldms | 枚举 %ldms 缓存未命中 %ld 次/验签 %ldms | 合并重复拒绝 %ld 次",
         (long)gProfPolicyIter, (long)gProfPolicyMs, (long)gProfMainIter, (long)gProfMainMs,
         (long)gProfTrustCount, (long)gProfTrustMs, (long)gProfDecideMs,
         (long)gProfWatchMs, (long)gProfStatsMs, (long)gProfEnumMs, (long)gProfCacheMiss, (long)gProfVerifyMs,
         (long)InterlockedExchange(&gDenyDedupHit, 0));
    gProfPolicyMs = gProfPolicyIter = gProfMainMs = gProfMainIter = 0;
    gProfTrustMs = gProfTrustCount = gProfDecideMs = gProfWatchMs = gProfStatsMs = 0;
    gProfEnumMs = gProfCacheMiss = gProfVerifyMs = 0;
}


/* 全量重算可信 PID 并下发；只有集合变化时才发 IOCTL */
static void TrustInfoSet(ULONG idx, ULONG pid, int reason, const wchar_t* img, const wchar_t* signer)
{
    const wchar_t* base;

    if (idx >= SBG_MAX_TRUSTED_PIDS) return;
    base = img ? wcsrchr(img, L'\\') : NULL;
    base = base ? base + 1 : (img ? img : L"");
    ZeroMemory(&gTrustInfo[idx], sizeof(gTrustInfo[idx]));
    gTrustInfo[idx].Pid = pid;
    gTrustInfo[idx].Reason = (unsigned char)reason;
    wcsncpy_s(gTrustInfo[idx].Name, 64, base, _TRUNCATE);
    if (signer) wcsncpy_s(gTrustInfo[idx].Signer, 96, signer, _TRUNCATE);
    if (img)    wcsncpy_s(gTrustInfo[idx].Path, 180, img, _TRUNCATE);
}

/* 只在可信表真的下发成功后写，且 5 秒内不重复落盘（进程抖动很常见）。
   落到 ProgramData 而不是安装目录：安装目录在 \Program Files 里，密封模式下
   连服务自己都不保证写得进去；ProgramData\SbgBaselineGuard 不在受保护路径内。 */
static void WriteTrustSnapshot(ULONG n)
{
    FILE* f;
    wchar_t dir[MAX_PATH];
    wchar_t path[MAX_PATH];
    ULONG i;
    static DWORD lastAt = 0;
    DWORD now = GetTickCount();

    if (!n) return;
    if (lastAt && now - lastAt < 5000u) return;
    lastAt = now;

    dir[0] = 0;
    if (!GetEnvironmentVariableW(L"ProgramData", dir, MAX_PATH) || !dir[0]) return;
    wcscat_s(dir, MAX_PATH, L"\\SbgBaselineGuard");
    CreateDirectoryW(dir, NULL);
    _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\%s", dir, TRUST_SNAP_FILE);
    f = _wfopen(path, L"w, ccs=UTF-8");
    if (!f) return;
    fwprintf(f, L"# name\treason\tsigner\tpath\n");
    for (i = 0; i < n; i++) {
        fwprintf(f, L"%s\t%u\t%s\t%s\n",
                 gTrustInfo[i].Name[0] ? gTrustInfo[i].Name : L"(unknown)",
                 (unsigned)gTrustInfo[i].Reason,
                 gTrustInfo[i].Signer[0] ? gTrustInfo[i].Signer : L"-",
                 gTrustInfo[i].Path);
    }
    fclose(f);
}

static void RefreshTrusted(BOOL Force)
{
    ULONG cnt, k;
    ULONG n = 0;
    PSBG_TRUST_SET2 set;
    DWORD bytes = 0, ret = 0;
    DWORD size;
    DWORD tick = GetTickCount();

    { LONGLONG tE = SbgNowMs(); cnt = SbgEnumProcs(gScan, SBG_SCAN_MAX); gProfEnumMs += (LONG)(SbgNowMs() - tE); }
    if (cnt == 0) return;
    /* v2.74k（A4）：心跳。进程集合没变化也要每 30 秒重发一次，
       否则驱动侧"可信表时间戳"会一直变旧，故障时看不出是服务停了还是没人用过。 */
    if (!Force && gTrustLastPush && (GetTickCount() - gTrustLastPush) > 30000u) Force = TRUE;
    /* 枚举本身每轮都做，但日志只在数量变化时写：原来按 20 秒节流刷一行，
       一天五千多行纯噪声，滚起来还会把真正的拦截记录挤走。 */

    for (k = 0; k < cnt; k++) {
        LONGLONG t0;
        ULONG pid = gScan[k].Pid;
        HANDLE hp;
        wchar_t img[MAX_PATH];
        DWORD cch = MAX_PATH;
        wchar_t signerBuf[160];
        const wchar_t* signer = NULL;
        ULONG i;
        SBG_PID_CACHE* c;
        BOOL trusted = FALSE;
        ULONGLONG created = 0;
        int reason = 3;        /* 3=微软签名（legacy 口径兜底） */

        if (n >= SBG_MAX_TRUSTED_PIDS) break;
        if (pid == 0 || pid == 4) continue;

        /* v2.70（D08）：先取完整映像路径（便宜），再用"pid + 完整路径"查缓存；
           命中才跳过验签（贵）。顺序反过来就成了短名当缓存键，可被同名伪造。 */
        hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hp) continue;
        img[0] = 0;
        if (!QueryFullProcessImageNameW(hp, 0, img, &cch) || !img[0]) { CloseHandle(hp); continue; }
        {   /* v2.74k（A4）：进程创建时间 —— 这一轮的"进程实例身份" */
            FILETIME ftC, ftE, ftK, ftU;
            created = 0;
            if (GetProcessTimes(hp, &ftC, &ftE, &ftK, &ftU)) {
                ULARGE_INTEGER u;
                u.LowPart = ftC.dwLowDateTime;
                u.HighPart = ftC.dwHighDateTime;
                created = u.QuadPart;
            }
        }
        CloseHandle(hp);

        {
            BOOL exact = FALSE;
            c = SbgPidSlot(pid, tick, &exact);
            if (exact && _wcsicmp(c->Exe, img) == 0) {
                if (c->Trusted) {
                    gTrustPids[n].Pid = pid;
                    gTrustPids[n].Reserved = 0;
                    gTrustPids[n].CreateTime = created;
                    TrustInfoSet(n, pid, c->Reason, img,
                                 c->Signer[0] ? c->Signer : NULL);
                    n++;
                }
                continue;
            }
        }

        gProfCacheMiss++;
        t0 = SbgNowMs();
        signer = SignerOfPathCached(img, signerBuf, ARRAYSIZE(signerBuf)) ? signerBuf : NULL;
        if (signer) {
            /* 厂商官方通道（publishers.txt）始终放行 */
            if (PublisherListed(signer)) {
                trusted = TRUE; reason = 1;      /* 厂商白名单 */
            } else if (gServicingOnly) {
                /* v2.9 白名单模型：微软签名还不够，必须是系统维护宿主；
                   cmd/powershell/esentutl/robocopy 这类哪怕微软签名也一律不信 */
                BOOL ms = FALSE;
                for (i = 0; i < gTrustPubCount; i++) {
                    if (SbgSignerMatch(gTrustPubs[i], signer)) { ms = TRUE; break; }
                }
                if (ms && !IsShellHost(img) && IsServicingHost(img)) { trusted = TRUE; reason = 2; }
            } else {
                /* legacy=1：退回 v2.8 的“微软签名 - 通用工具黑名单”判定 */
                for (i = 0; i < gTrustPubCount; i++) {
                    if (SbgSignerMatch(gTrustPubs[i], signer)) { trusted = TRUE; break; }
                }
                if (trusted && IsShellHost(img)) trusted = FALSE;
            }
        }
        gProfVerifyMs += (LONG)(SbgNowMs() - t0);
        if (trusted) {
            gTrustPids[n].Pid = pid;
            gTrustPids[n].Reserved = 0;
            gTrustPids[n].CreateTime = created;
            TrustInfoSet(n, pid, reason, img, signer);
            n++;
        }

        c->Valid = TRUE;
        c->Pid = pid;
        wcsncpy_s(c->Exe, ARRAYSIZE(c->Exe), img, _TRUNCATE);
        c->Trusted = trusted;
        c->Reason = reason;
        if (signer) wcsncpy_s(c->Signer, ARRAYSIZE(c->Signer), signer, _TRUNCATE);
        else        c->Signer[0] = 0;
        c->Stamp = tick;
    }

    {   /* 同样只在数量变化时写；第一次跑（缓存为空）必然变化，会自然打一行基线。
           v2.23：进程数在 168/170 之间每秒抖一下是常态（UWP/服务临时进程），
           每秒写两行日志既刷屏又要落盘——变化再频繁也最多一分钟一行。 */
        static ULONG lastDiagCnt = 0xFFFFFFFF, lastDiagTrust = 0xFFFFFFFF, lastDiagAt = 0;
        BOOL changed = (cnt != lastDiagCnt) || (n != lastDiagTrust);
        lastDiagCnt = cnt;
        lastDiagTrust = n;
        if (changed && (!lastDiagAt || (GetTickCount() - lastDiagAt) > 60000)) {
            lastDiagAt = GetTickCount();
            LogW(L"[密封] 进程枚举 %lu 个，其中可信 %lu 个（维护宿主名单 %lu 条）", cnt, n, gServicingCount);
        }
    }
    /* 排序后再比对：进程枚举顺序会变，直接比会误判成“变了”，导致每秒重复下发+刷日志。
       v2.74k：按 (Pid, CreateTime) 排序，PID 复用后同号不同代也能稳定比较。 */
    {
        ULONG a, b;
        for (a = 1; a < n; a++) {
            SBG_TRUST_ENTRY v = gTrustPids[a];
            SBG_TRUST_INFO vi = gTrustInfo[a];
            b = a;
            while (b > 0 && (gTrustPids[b - 1].Pid > v.Pid ||
                             (gTrustPids[b - 1].Pid == v.Pid &&
                              gTrustPids[b - 1].CreateTime > v.CreateTime))) {
                gTrustPids[b] = gTrustPids[b - 1];
                gTrustInfo[b] = gTrustInfo[b - 1];
                b--;
            }
            gTrustPids[b] = v;
            gTrustInfo[b] = vi;
        }
    }

    if (!Force && n == gTrustSentCount &&
        (n == 0 || memcmp(gTrustPids, gTrustSent, n * sizeof(SBG_TRUST_ENTRY)) == 0))
        return;

    /* 兜底：一个都算不出来时不要下发空表。空表 = 连 svchost 都不信 = 系统更新和商店全废，
       这种情况只可能是验签/枚举出问题，保留上一份可用名单更安全。 */
    if (n == 0) {
        static ULONG lastWarn = 0;
        DWORD nowTick = GetTickCount();
        if (lastWarn == 0 || nowTick - lastWarn > 60000) {
            lastWarn = nowTick;
            LogW(L"[密封] 可信表算出来是空的，已跳过下发（保留上一份），请检查签名/枚举是否异常");
        }
        return;
    }

    size = sizeof(ULONG) * 4 + n * sizeof(SBG_TRUST_ENTRY);
    set = (PSBG_TRUST_SET2)malloc(size);
    if (!set) return;
    set->Magic = SBG_TRUST_MAGIC;
    set->Count = n;
    set->Version = SBG_TRUST_VERSION;
    set->Reserved = 0;
    if (n) memcpy(set->Entries, gTrustPids, n * sizeof(SBG_TRUST_ENTRY));
    if (DevIoctl(IOCTL_SBG_SET_TRUSTED, set, size, NULL, 0, &bytes)) {
        static ULONG lastLog = 0;
        DWORD nowTick = GetTickCount();
        memcpy(gTrustSent, gTrustPids, n * sizeof(SBG_TRUST_ENTRY));
        gTrustSentCount = n;
        gTrustLastPush = nowTick;
        WriteTrustSnapshot(n);
        /* 只做节流日志，避免进程抖动把日志刷满 */
        if (lastLog == 0 || nowTick - lastLog > 60000) {
            lastLog = nowTick;
            LogW(L"[密封] 可信签名进程 %lu 个已下发（PID+创建时间，心跳 30 秒）", n);
        }
    } else {
        (void)ret;
    }
    free(set);
}

/*---------------------------- 解锁窗口 -----------------------------------*/
/* openwin.txt 内容 expiry=<Unix 秒>：未到期期间保护目录整体可写，到点自动回到密封 */
static int SealRebuild(BOOL Snapshot, BOOL LogEach, wchar_t* firstBad, DWORD cchFirst);
static int VerifySealTier(int tier, BOOL LogEach, BOOL BuildIfMissing, ULONG sampleOffset);
static void SealAuditWindow(void);
static void ReadOpenWindow(void)
{
    FILE* f;
    wchar_t line[128];
    LONGLONG exp = 0;

    _snwprintf_s(gOpenFile, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, OPENWIN_FILE);
    f = _wfopen(gOpenFile, L"r, ccs=UTF-8");
    if (f) {
        while (fgetws(line, 128, f)) {
            wchar_t* v = wcschr(line, L'=');
            if (v && _wcsnicmp(line, L"expiry", 6) == 0) exp = _wtoi64(v + 1);
        }
        fclose(f);
    }
    gOpenUntil = exp;
}

/* 把“当前应该生效的模式”算出来下发：解锁窗口 > 配置模式 */
static void ApplyEffectiveMode(BOOL Force)
{
    LONGLONG now = (LONGLONG)time(NULL);
    ULONG want = gMode;
    BOOL wasMaint = (gEffMode == SBG_MODE_MAINTENANCE);
    BOOL needReseal = FALSE;

    if (gOpenUntil > now) want = SBG_MODE_MAINTENANCE;

    /* 解锁窗口不管是到点自然结束，还是被 protect on / mode sealed 提前关掉，都要走一遍
       "维护结束 → 重建封章"（对标 SSV 更新完重签 seal）。
       v2.80 P0（实测缺陷）：原来"重建封章"排在"下发密封"前面。SealAuditWindow +
       SealRebuild 要把受保护目录整棵重新哈希（几万文件，秒级到分钟级），这段时间
       驱动还停在维护/审计模式，于是出现了"已经 mode sealed、界面显示密封，却仍能
       写 C:\Windows\System32"的真实放行窗口（VM 上稳定复现：sealed 后 3 秒写入成功，
       文件真的落地）。
       现在改成：先下发 want（密封立即生效），再做窗口审计与封章重建。
       重建只读不写保护区（seal_state/快照落在 gDir、C:\SbgData），所以不会被自己的
       只读规则挡住；顺序调过来对重建本身没有任何副作用。 */
    if (wasMaint && want != SBG_MODE_MAINTENANCE) {
        LogW((gOpenUntil && gOpenUntil <= now)
             ? L"[密封] 解锁窗口已到期，保护目录回到只读"
             : L"[密封] 解锁窗口被提前关闭，保护目录回到只读");
        gOpenUntil = 0;
        DeleteFileW(gOpenFile);
        needReseal = TRUE;
    }

    if (Force || want != gEffMode) {
        SBG_CFG_SET c;
        DWORD bytes = 0;
        ZeroMemory(&c, sizeof(c));
        c.Mode = want;
        if (DevIoctl(IOCTL_SBG_SET_CONFIG, &c, sizeof(c), NULL, 0, &bytes)) {
            gEffMode = want;
            LogW(L"[模式] 生效模式 = %s", want == SBG_MODE_SEALED ? L"密封只读" :
                                          want == SBG_MODE_MAINTENANCE ? L"解锁(全放行)" :
                                          want == SBG_MODE_AUDIT ? L"审计" : L"审批");
        }
    }

    /* 密封已经生效，现在才补窗口期凭据 + 重签封章。
       先拿旧封章比一遍：窗口期到底改了哪些核心文件，留一份凭据再重签。
       否则重建封章会把窗口期的一切改动（包括别人借窗口偷改的）一起盖进去，
       事后再也查不出来。 */
    if (needReseal) {
        SealAuditWindow();
        /* 先把维护前的基线留一份 .snap，再按当前实际哈希重算全量与根值 */
        SealRebuild(TRUE, TRUE, NULL, 0);
        /* E109：重建完立刻按根级重校验一次，为的是把 seal_state.txt 的 at= 刷新掉。
           原来 SealRebuild 这条路完全不写 seal_state.txt，解锁→回只读之后托盘和面板
           还在读上一次的时间戳，看起来像"半天没校验过"。 */
        VerifySealTier(0 /* SEAL_TIER_ROOT，宏定义在后面 */, FALSE, FALSE, 0);
    }
}

/*---------------------------- 基线校验 -----------------------------------*/
/* 返回异常项数；-1 表示没有基线文件 */
static int VerifyBaseline(BOOL LogEach)
{
    wchar_t path[MAX_PATH], hex[80], line[512], basePath[MAX_PATH];
    FILE* f;
    int checked = 0, bad = 0, missing = 0;
    const wchar_t* root = NULL;

    _snwprintf_s(basePath, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, BASELINE_FILE);
    f = _wfopen(basePath, L"r, ccs=UTF-8");
    if (!f) return -1;

    root = _wgetenv(L"SystemRoot");
    if (!root) root = L"C:\\Windows";

    while (fgetws(line, 512, f)) {
        wchar_t* bar;
        size_t n = wcslen(line);
        while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r' || line[n - 1] == L' ')) line[--n] = 0;
        if (n == 0 || line[0] == L'#') continue;
        bar = wcschr(line, L'|');
        if (!bar) continue;
        *bar++ = 0;
        _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\%s", root, bar);
        checked++;
        if (!SbgSha256File(path, hex, 80)) {
            missing++;
            if (LogEach) LogW(L"[基线] 缺失 %s", bar);
            continue;
        }
        if (_wcsicmp(hex, line) != 0) {
            bad++;
            if (LogEach) LogW(L"[基线] 被篡改 %s（当前 %s，期望 %s）", bar, hex, line);
        }
    }
    fclose(f);
    LogW(L"[基线] 校验 %d 项：正常 %d，异常 %d，缺失 %d", checked, checked - bad - missing, bad, missing);
    return bad + missing;
}

/*---------------------------- 持久化：模式/超时/保护路径 ----------------*/
/* 窄口径（v2.13 及以前）：只护 9 条关键目录，装软件、自更新都不受影响 */
static const wchar_t* gNarrowPaths[] = {
    L"\\Windows\\System32",
    L"\\Windows\\SysWOW64",
    L"\\Windows\\System32\\DriverStore",
    L"\\Windows\\WinSxS",
    L"\\Program Files\\Common Files\\Microsoft Shared",
    /* v2.9：系统应用也纳入只读范围（应用商店应用、系统 UWP 组件、Defender 程序目录） */
    L"\\Program Files\\WindowsApps",
    L"\\Windows\\SystemApps",
    L"\\Program Files\\Windows Defender",
    L"\\ProgramData\\Microsoft\\Windows Defender"
};

/* 全目录（v2.14）：\Windows 与 \Program Files 整树只读。
   可变数据靠两条兜底：①驱动里的"运行时可变区"豁免表（Temp/Logs/WU 暂存/注册表 hive…）
   ②签名判定——微软官方程序照常可写，第三方一律 19。
   必须先确认驱动 ABI ≥ 0x21400 才能下发，旧驱动没有豁免表，推整树等于锁死系统。 */
static const wchar_t* gFullPaths[] = {
    L"\\Windows",
    L"\\Program Files",
    L"\\Program Files (x86)",
    L"\\Program Files\\WindowsApps",
    L"\\Windows\\SystemApps",
    L"\\Program Files\\Windows Defender",
    L"\\ProgramData\\Microsoft\\Windows Defender",
    /* v2.33：卷根下的引导/还原目录。驱动另外还有一条"卷根下单个条目一律只读"的规则，
       这里补上这几棵子树，让它们的内容也纳入整树只读（而不只是目录本身）。 */
    L"\\Boot",
    L"\\Recovery",
    /* v2.80：\System Volume Information 从默认清单里移除（v2.74x 已把它移出驱动的
       引导区 kBootZone，这里把服务端默认策略也对齐）。
       理由不是"它不重要"，而是"它不属于系统本体"：
         · SVI 里放的是 VSS 快照索引、USN 日志、搜索索引 tracking.log，
           删掉最坏结果是索引/还原点重建，不会让系统起不来 —— 与 \Boot、\EFI、
           \Recovery 这三棵"改了就开不了机"的目录不是一个量级；
         · 而且它每天都在被系统自己写：实测 SearchIndexer.exe / svchost.exe
           一天被拒 35+ 条（\System Volume Information\tracking.log 等），
           属于"零豁免收益、纯噪声"。
       注意：目录本身仍受保护 —— 驱动 SbgIsProtected 里有一条"卷根下单个条目
       一律只读"的规则，覆盖 \System Volume Information 这个目录的删改/改名，
       只是它**内部**的文件不再逐个拦。 */
    L"\\EFI",
    L"\\inetpub"
};

#define SBG_DRV_ABI_FULLTREE 0x00021700u
static ULONG gDrvAbi = 0;          /* 驱动 PING 回来的 ABI，0 = 还没问到 */
static int   gScopeFull = 1;       /* 1 = 整树（默认） 0 = 窄口径 */

static void PushDefaultPolicy(void);
/* v2.82（G6）：把"已重定向前缀"下发进驱动，见函数定义处的说明 */
static void PushRedirPrefixes(void);

static BOOL FileStampChanged(const wchar_t* path, FILETIME* last)
{
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &fad)) return FALSE;
    if (fad.ftLastWriteTime.dwLowDateTime == last->dwLowDateTime &&
        fad.ftLastWriteTime.dwHighDateTime == last->dwHighDateTime) return FALSE;
    *last = fad.ftLastWriteTime;
    return TRUE;
}

static void SaveConfig(void)
{
    FILE* f;
    ULONG i;
    wchar_t tmp[MAX_PATH];

    /* v2.51（E56）：配置改成"写临时文件 + 原子替换"。
       原来就地 "w" 重写：文件先被截成 0 字节，服务自己的 WatchFiles 立刻看到
       时间戳变化并重载，正好读到"什么都没写"的那一版 —— gPathCount 归零后回落成
       内置默认表，用户自己加的 path=/cache=/legacy= 全部当轮丢失（下一轮才补回来），
       如果是开机阶段读到空文件，这份自定义配置就此永久丢失。写一半掉电同理。 */
    _snwprintf_s(tmp, MAX_PATH, _TRUNCATE, L"%s.tmp", gCfgFile);
    f = _wfopen(tmp, L"w, ccs=UTF-8");
    if (!f) return;
    fwprintf(f, L"# 系统基线保护器配置：保存后服务会自动重新加载并下发\n");
    /* v2.74ab：注释模板版本标记。LoadConfig 读不到这一行就认为注释是旧模板、
       重写一次配置（只改注释，键值原样）。 */
    fwprintf(f, L"# cfgrev=2\n");
    /* v2.74ab：原来写的是 `0=正常 1=维护(全放行) 2=审计(只记录)` —— 少了 3=密封，
       还把 0 叫"正常"（实际是"审批"：写入挂起等批准）。照着注释看配置的人会以为
       mode=0 是"什么都没开"，于是把保护器当成关了。 */
    fwprintf(f, L"# mode: 0=审批(写入挂起等批准，超时即拒) 1=维护(全放行，仅临时窗口，不持久化)\n");
    fwprintf(f, L"#       2=审计(只记录不拦) 3=密封(非可信写入立即拒绝，推荐)\n");
    fwprintf(f, L"mode=%lu\n", gMode);
    fwprintf(f, L"timeout=%lu\n", gTimeoutSeconds);
    fwprintf(f, L"# legacy: 0=服务宿主白名单判定(v2.9) 1=“微软签名即放行”（除 shell 借壳）\n");
    fwprintf(f, L"legacy=%lu\n", (unsigned long)(gServicingOnly ? 0 : 1));
    fwprintf(f, L"# scope: full=\\Windows 与 \\Program Files 整树（需驱动 ABI>=2.14） narrow=旧的 9 条\n");
    fwprintf(f, L"scope=%s\n", gScopeFull ? L"full" : L"narrow");
    fwprintf(f, L"# cache: 0=关闭 1=把临时文件与缓存重定向到 cacheroot\n");
    fwprintf(f, L"cache=%lu\n", gCacheOn);
    fwprintf(f, L"cacheroot=%s\n", gCacheRoot);
    for (i = 0; i < gPathCount; i++) fwprintf(f, L"path=%s\n", gPaths[i]);
    fflush(f);
    fclose(f);    if (!MoveFileExW(tmp, gCfgFile, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp);
        LogW(L"配置保存失败（原子替换未成功），旧配置保持不动 err=%lu", GetLastError());
    }
}

static void LoadConfig(void)
{
    FILE* f;
    wchar_t line[SBG_MAX_PATH + 64];
    BOOL any = FALSE;
    BOOL needFix = FALSE;     /* v2.74（C01 根因）：读到不该持久化的 mode=1，需要改写回密封 */
    /* v2.74ab：注释模板版本标记。配置头部那几行说明只由 SaveConfig 生成，CLI 从 v2.74ab
       起不再重写注释；但老机器上文件里留的还是旧文案（"0=正常 1=维护 2=审计"，缺 3=密封），
       而 SaveConfig 只在"文件为空/需要修 mode"时才跑，于是旧文案会一直挂着。
       这里读到一个版本标记，标记对不上就重写一次（幂等：写完就带新标记）。 */
    BOOL revOk = FALSE;

    _snwprintf_s(gCfgFile, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, CONFIG_FILE);
    /* E67：从清零到填满，全程独占；期间任何策略下发都会等这条锁，
       不会读到"半张表"（尤其是 0 条）。 */
    AcquireSRWLockExclusive(&gPathLock);
    gPathCount = 0;

    f = _wfopen(gCfgFile, L"r, ccs=UTF-8");
    if (f) {
        while (fgetws(line, SBG_MAX_PATH + 64, f)) {
            wchar_t* v;
            size_t n = wcslen(line);
            while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r' || line[n - 1] == L' ')) line[--n] = 0;
            if (n == 0) continue;
            if (line[0] == L'#') {
                if (wcsstr(line, L"cfgrev=2")) revOk = TRUE;   /* v2.74ab 注释模板版本 */
                continue;
            }
            v = wcschr(line, L'=');
            if (!v) continue;
            *v++ = 0;
            if (_wcsicmp(line, L"mode") == 0) {
                ULONG m = (ULONG)_wtoi(v);
                if (m <= SBG_MODE_SEALED) {
                    /* v2.74（C01 根因）：维护模式是"临时窗口"，只能由 openwin.txt 表达，
                       不该被写进持久配置。旧版 CLI / 面板都会把 mode=1 落盘，于是重启后
                       gMode 永远是 MAINTENANCE，`ApplyEffectiveMode` 算到期回密封时又被
                       配置顶回维护 —— 表现就是"临时解锁永不到期"，保护器等于被永久关掉。
                       读到 mode=1 一律按密封处理，并把文件改写回 mode=3（needFix）。 */
                    if (m == SBG_MODE_MAINTENANCE) { gMode = SBG_MODE_SEALED; needFix = TRUE; }
                    else gMode = m;
                    any = TRUE;
                }
            } else if (_wcsicmp(line, L"timeout") == 0) {
                ULONG t = (ULONG)_wtoi(v);
                if (t >= 5 && t <= 3600) { gTimeoutSeconds = t; any = TRUE; }
            } else if (_wcsicmp(line, L"legacy") == 0) {
                gServicingOnly = (_wtoi(v) != 0) ? 0 : 1;
                any = TRUE;
            } else if (_wcsicmp(line, L"cache") == 0) {
                gCacheOn = (_wtoi(v) != 0) ? 1 : 0;
                any = TRUE;
            } else if (_wcsicmp(line, L"cacheroot") == 0) {
                if (v[0] && wcschr(v, L':')) {
                    wcsncpy_s(gCacheRoot, SBG_MAX_PATH, v, _TRUNCATE);
                    /* 去掉结尾反斜杠，后面统一自己拼 */
                    { size_t n2 = wcslen(gCacheRoot);
                      while (n2 && gCacheRoot[n2 - 1] == L'\\') gCacheRoot[--n2] = 0; }
                    any = TRUE;
                }
            } else if (_wcsicmp(line, L"scope") == 0) {
                /* full = \Windows 与 \Program Files 整树；narrow = 旧的 9 条 */
                if (_wcsicmp(v, L"full") == 0) { gScopeFull = 1; any = TRUE; }
                else if (_wcsicmp(v, L"narrow") == 0) { gScopeFull = 0; any = TRUE; }
            } else if (_wcsicmp(line, L"path") == 0) {
                if (v[0] && gPathCount < SBG_MAX_PATHS) {
                    wcsncpy_s(gPaths[gPathCount++], SBG_MAX_PATH, v, _TRUNCATE);
                    any = TRUE;
                }
            }
        }
        fclose(f);
    }
    if (gPathCount == 0) {
        ULONG i;
        if (gScopeFull) {
            for (i = 0; i < ARRAYSIZE(gFullPaths) && i < SBG_MAX_PATHS; i++)
                wcsncpy_s(gPaths[gPathCount++], SBG_MAX_PATH, gFullPaths[i], _TRUNCATE);
        } else {
            for (i = 0; i < ARRAYSIZE(gNarrowPaths) && i < SBG_MAX_PATHS; i++)
                wcsncpy_s(gPaths[gPathCount++], SBG_MAX_PATH, gNarrowPaths[i], _TRUNCATE);
        }
    }
    /* scope=full 时以整树内置表为准：配置文件里那 9 条是窄口径遗留，不能拿来跟整树混着推 */
    if (gScopeFull) {
        ULONG i;
        gPathCount = 0;
        for (i = 0; i < ARRAYSIZE(gFullPaths) && i < SBG_MAX_PATHS; i++)
            wcsncpy_s(gPaths[gPathCount++], SBG_MAX_PATH, gFullPaths[i], _TRUNCATE);
    }
    if (gMode > SBG_MODE_SEALED) gMode = SBG_MODE_SEALED;
    if (gTimeoutSeconds < 5 || gTimeoutSeconds > 3600) gTimeoutSeconds = 30;
    ReleaseSRWLockExclusive(&gPathLock);      /* E67：路径表已是一份完整快照 */

    if (!any || needFix || !revOk) SaveConfig();
    if (needFix) {
        LogW(L"[配置] mode=1（维护模式）不能持久化，已按密封处理并改写配置；"
             L"临时解锁请用 openwin 窗口（CLI `protect off N` / `mode maintenance N`）");
    }
    if (!revOk) LogW(L"[配置] 注释模板版本落后，已按当前版本重写配置头部（键值不动）");
    LogW(L"配置载入：模式=%lu 超时=%lu 保护路径=%lu 条", gMode, gTimeoutSeconds, gPathCount);
}

/*---------------------------- 临时文件 / 缓存重定向（v2.9）----------------*/
/* 思路和 macOS 的“系统卷只读、可写状态外置”一致：C 盘只留基线，所有会持续变脏的
   东西（临时文件、浏览器缓存）全部改道到独立根目录（默认 C:\SbgData）。
   落地面：
     1) 机器级 TEMP/TMP（SYSTEM、服务、所有新进程都吃这一份）
     2) 每个已存在用户的 HKCU\Environment TEMP/TMP（登录用户自己开的程序）
     3) Chrome / Edge 企业策略 DiskCacheDir（浏览器缓存不落在用户配置目录里）
   关开关（cache=0）时把机器级 TEMP/TMP 还原成首次开启前的备份值。 */
#define SBG_ENV_KEY L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"
#define SBG_BAK_KEY L"SOFTWARE\\SbgBaselineGuard"

/* v2.74j（B12）：`gCacheOn` / `gCacheRoot` 在文件头（约 L56）已经定义并初始化过，
   这里原来又写了一遍"无初值的暂定定义"。C 的暂定定义合并规则让它可以编译，
   但同一个变量两处定义容易读错，已删（保留本段特有的 gCacheApplied 等）。 */
static wchar_t gCacheApplied[SBG_MAX_PATH + 32];
static BOOL    gCacheAppliedOn = FALSE;

static void EnsureDirAcl(const wchar_t* path)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    CreateDirectoryW(path, NULL);
    /* SYSTEM/管理员完全控制，普通用户可写（临时目录必须人人可写，但只在这棵子树里） */
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;0x1301bf;;;BU)",
            SDDL_REVISION_1, &sd, NULL)) {
        if (!SetFileSecurityW(path, DACL_SECURITY_INFORMATION, sd))
            LogW(L"[配置] %s 设 ACL 失败 %lu", path, GetLastError());
        LocalFree(sd);
    }
}

/* v2.82（G7）：**叶子目录**专用的窄 ACL —— 建在别人可写的容器里时用。
   起因（外审 GPT 第②条）：C:\SbgData 走 EnsureDirAcl，那份 SDDL 带
   (A;OICI;0x1301bf;;;BU)，是**可继承**的；于是它下面每个子目录都自动获得
   "BU 可写"，包括 C:\SbgData\Sys（验签库归档区）。任何本地用户都能往
   C:\SbgData\Sys\catroot2 里预置文件，进而被"合并+建联接"流程搬成正式内容。
   这里给"承载归档数据的叶子目录"用不带 BU 的 ACL：只有 SYSTEM / Administrators
   可写。可读仍然放开，取证和界面都能看。 */
static void EnsureDirAclTrusted(const wchar_t* path)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    CreateDirectoryW(path, NULL);
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GR;;;BU)",
            SDDL_REVISION_1, &sd, NULL)) {
        if (!SetFileSecurityW(path, DACL_SECURITY_INFORMATION, sd))
            LogW(L"[配置] %s 设窄 ACL 失败 %lu", path, GetLastError());
        LocalFree(sd);
    }
}

/* v2.82b（外审 GPT「归档区权限边界」的最后一环，实测补上）：
   上面 EnsureDirAclTrusted 管的是"子目录本身不让人写"，但它挡不住**删除**：
   Windows 删一个子目录有两条路——对子目录自己有 DELETE，或者对**父目录**有
   FILE_DELETE_CHILD。C:\SbgData 这份 ACL（EnsureDirAcl）给 BU 的是 0x1301bf，
   里面包含 FILE_DELETE_CHILD，于是任何本地用户都能把 C:\SbgData\Sys 整个删掉：
   归档区没了、System32 下那两条联接悬空，catroot2 的写入随即落回真实
   System32 并被密封拒掉——加密服务会以 0x13 失败，这和"归档区被人预置文件"
   是同一类后果，只是更粗暴。实测确认当前 ACL 就长这样（icacls C:\SbgData）。
   这里在缓存根上加一条**只作用于本级、不向下继承**的拒绝 ACE：
       (D;DC;;;BU)  —— 普通用户不许删 C:\SbgData 的直接子项
   不继承是关键：C:\SbgData\Users\<SID>\Temp 这些真正需要删除文件的地方不受影响。
   重写 DACL 用 SDDL 一次性给出（顺序必须是"拒绝在前、允许在后"，否则
   SetFileSecurity 会以 ERROR_INVALID_ACL 失败）。 */
static void EnsureCacheRootGuard(const wchar_t* root)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD err;

    /* 实测坑（2820 部署后发现）：SDDL 里 FILE_DELETE_CHILD **没有**助记别名。
       按直觉写成 (D;DC;;;BU) 会被 ConvertStringSecurityDescriptorToSecurityDescriptorW
       以 ERROR_INVALID_PARAMETER(87) 直接拒掉；旧写法又没看这个返回值，
       整条加固静默失效——部署后 icacls 看不到拒绝项，日志里也没有任何痕迹。
       正确串法是"类型;标志;权限;对象GUID;继承GUID;受托人"六个字段，
       权限位用十六进制 0x40（FILE_DELETE_CHILD）。这一版把失败写进日志。 */
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:PAI(D;;0x40;;;BU)(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;0x1301bf;;;BU)",
            SDDL_REVISION_1, &sd, NULL)) {
        LogW(L"[配置] %s 的加固 SDDL 解析失败 %lu（归档区防删未生效）", root, GetLastError());
        return;
    }
    if (!SetFileSecurityW(root, DACL_SECURITY_INFORMATION, sd)) {
        err = GetLastError();
        LogW(L"[配置] %s 设「禁止普通用户删除子项」ACL 失败 %lu", root, err);
    }
    LocalFree(sd);
}

/* v2.51（E19）：给"某个用户的私有临时目录"单独设 ACL。
   旧做法是统一调 EnsureDirAcl，而那份 SDDL 里给的是 BU（Builtin Users）——
   等于把每个用户的 TEMP 目录对**所有**本机用户开放写。A 用户往 B 用户的
   TEMP 里放一个同名 DLL，就是现成的 DLL 劫持面。这里改成只给该 SID 完全控制，
   SYSTEM / Administrators 照旧；SID 串直接进 SDDL 的 trustee 位，由系统解析。 */
static void EnsureDirAclSid(const wchar_t* path, const wchar_t* SidStr)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    wchar_t sddl[256];
    BOOL ok = FALSE;

    CreateDirectoryW(path, NULL);
    if (SidStr && SidStr[0] && wcslen(SidStr) < 128) {
        _snwprintf_s(sddl, ARRAYSIZE(sddl), _TRUNCATE,
                     L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;%s)", SidStr);
        ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL) != FALSE;
    }
    if (!ok) {
        /* SID 解析不了就退回原来那份"人人可写"的 ACL：宁可宽一点，
           也不能因为一条 ACL 写错让用户的 TEMP 完全不可用。 */
        EnsureDirAcl(path);
        return;
    }
    SetFileSecurityW(path, DACL_SECURITY_INFORMATION, sd);
    LocalFree(sd);
}

static void RegSetSz(HKEY root, const wchar_t* sub, const wchar_t* name,
                     const wchar_t* val, DWORD type)
{
    HKEY k;
    if (RegCreateKeyExW(root, sub, 0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(k, name, 0, type, (const BYTE*)val,
                       (DWORD)((wcslen(val) + 1) * sizeof(wchar_t)));
        RegCloseKey(k);
    }
}

static BOOL RegGetSz(HKEY root, const wchar_t* sub, const wchar_t* name,
                     wchar_t* out, DWORD cch)
{
    HKEY k;
    DWORD type = 0, cb = cch * sizeof(wchar_t);
    BOOL ok = FALSE;
    out[0] = 0;
    if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExW(k, name, NULL, &type, (BYTE*)out, &cb) == ERROR_SUCCESS) ok = TRUE;
        RegCloseKey(k);
    }
    return ok;
}

static void BroadcastEnvChange(void)
{
    DWORD_PTR r = 0;
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0,
                        (LPARAM)L"Environment", SMTO_ABORTIFHUNG, 2000, &r);
}

/*------------------ 目录联接（junction）：整机缓存接管 -------------------
  改环境变量只能管住“愿意读 TEMP 的程序”。Windows 自己的缓存目录（更新下载、
  交付优化、字体缓存、INetCache、缩略图）全是硬编码路径，必须把目录本身换掉：
  把原目录整体挪到 cacheroot\Sys 或 cacheroot\Users\<SID> 下，再在原位置放一个
  junction 指过去。对上层程序完全透明，路径不变、ACL 保持（rename 保留 DACL）。
  卸载时 RestoreLinks 反向还原：删联接、把内容搬回原位。                     */
typedef struct _SBG_REPARSE_MOUNT {
    ULONG  ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
    USHORT SubstituteNameOffset;
    USHORT SubstituteNameLength;
    USHORT PrintNameOffset;
    USHORT PrintNameLength;
    WCHAR  PathBuffer[1];
} SBG_REPARSE_MOUNT, *PSBG_REPARSE_MOUNT;

static BOOL PathIsReparse(const wchar_t* p)
{
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

static BOOL PathIsDir(const wchar_t* p)
{
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

static void MakeParentDir(const wchar_t* path)
{
    wchar_t p[SBG_MAX_PATH];
    wchar_t* s;
    wcsncpy_s(p, ARRAYSIZE(p), path, _TRUNCATE);
    s = wcsrchr(p, L'\\');
    if (!s) return;
    *s = 0;
    if (p[0]) CreateDirectoryW(p, NULL);
}

/* v2.81（E131）：路径后缀匹配。表里写的是卷内路径（"\\Windows\\debug"），
   传进来的是带盘符的绝对路径（"C:\\Windows\\debug"），只比后缀，
   带不带盘符、在哪个卷上都成立。 */
static BOOL PathHasSuffix(const wchar_t* p, const wchar_t* suf)
{
    size_t lp, ls;

    if (!p || !suf || !p[0] || !suf[0]) return FALSE;
    lp = wcslen(p);
    ls = wcslen(suf);
    if (lp < ls) return FALSE;
    if (_wcsnicmp(p + lp - ls, suf, ls) != 0) return FALSE;
    return (lp == ls || p[lp - ls - 1] == L':' || p[lp - ls - 1] == L'\\');
}

/* v2.81（E131）：**联接目标守卫 —— 绝不允许联接指向系统树**。

   事实来源（测试机 2026-12-27 00:42 遗留现场）：
     C:\SbgData\Sys\WindowsTemp\sbglink71 -> C:\Windows\System32
     C:\SbgData\Sys\WindowsTemp\sbglink72 -> C:\Program Files
   而 C:\Windows\Temp 本身就是指向 C:\SbgData\Sys\WindowsTemp 的联接，于是任何
   "递归扫一遍临时目录"的程序（Defender、磁盘清理、搜索索引、explorer）都会顺着
   这两个链接一头栽进 System32 的三万多个文件里。实测后果：explorer.exe 私有提交
   3740MB、峰值工作集 3357MB、页面错误 155 万次，而它整个生命周期的读取量只有
   16MB —— 不是读盘，是遍历元数据时每节点建对象不释放。

   结论：重定向的“目标”只能是 cacheroot 下的归档区。一旦目标落在 Windows、
   Program Files、ProgramData、Users 里，这条联接就从“缓存搬家”变成了“通往系统树
   的后门”。这里在**建联接的最后一刻**统一拒绝，任何调用方都绕不过去。 */
static BOOL PathInSystemTree(const wchar_t* p)
{
    static const wchar_t* kRoot[] = {
        L"%SystemRoot%",
        L"%ProgramFiles%",
        L"%ProgramFiles(x86)%",
        L"%ProgramW6432%",
        L"%ProgramData%",
        L"%SystemDrive%\\Users",
    };
    wchar_t root[SBG_MAX_PATH];
    wchar_t full[SBG_MAX_PATH * 2];
    ULONG i;
    size_t lp, lr;

    if (!p || !p[0]) return FALSE;
    /* v2.82（G13，外审 Gemini P2-16）：比较前把 8.3 短名展开成真实长名。
       不然 C:\PROGRA~1\... 这种写法会绕过整条判定（目标是"通往系统树的后门"
       这道闸，绕过的后果和 sbglink71/72 一样）。GetLongPathNameW 对中间段
       也有效；失败就退回原串，保持"宁严格勿宽松"的语义不变（下面按原文比）。 */
    if (!GetLongPathNameW(p, full, ARRAYSIZE(full))) {
        wcsncpy_s(full, ARRAYSIZE(full), p, _TRUNCATE);
    }
    p = full;
    lp = wcslen(p);
    for (i = 0; i < ARRAYSIZE(kRoot); i++) {
        if (!ExpandEnvironmentStringsW(kRoot[i], root, ARRAYSIZE(root)) || !root[0]) continue;
        lr = wcslen(root);
        if (lr == 0) continue;
        while (lr > 3 && root[lr - 1] == L'\\') root[--lr] = 0;
        if (lp > lr && _wcsnicmp(p, root, lr) == 0 && p[lr] == L'\\') return TRUE;
        if (lp == lr && _wcsnicmp(p, root, lr) == 0) return TRUE;
    }
    return FALSE;
}

/* 建 junction：先建空目录，再写 mount-point 重解析数据 */
static BOOL CreateJunction(const wchar_t* Link, const wchar_t* Target)
{
    wchar_t nt[MAX_PATH * 2];
    HANDLE h;
    DWORD cb = 0, total;
    BYTE buf[sizeof(SBG_REPARSE_MOUNT) + MAX_PATH * 4];
    PSBG_REPARSE_MOUNT rd = (PSBG_REPARSE_MOUNT)buf;
    USHORT tch, pch;
    BOOL ok;

    /* v2.81（E131）：目标守卫 —— 联接绝不指向系统树（理由见 PathInSystemTree） */
    if (PathInSystemTree(Target)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    _snwprintf_s(nt, ARRAYSIZE(nt), _TRUNCATE, L"\\??\\%s", Target);
    tch = (USHORT)wcslen(nt);
    pch = (USHORT)wcslen(Target);

    /* v2.51：以前这里直接 memcpy，没回头核容量。buf 里留给路径的空间是
       MAX_PATH*4 字节；tch+1 与 pch+1 相加一旦超了就是栈溢出（虽然我们的
       目标都在 C:\SbgData 下、够短，但边界必须自己守住）。 */
    if ((SIZE_T)(tch + 1 + pch + 1) * sizeof(WCHAR) > sizeof(buf) - 8) return FALSE;  /* 8 = REPARSE_DATA_BUFFER 头 */

    h = CreateFileW(Link, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;

    ZeroMemory(rd, sizeof(buf));
    rd->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    rd->SubstituteNameOffset = 0;
    rd->SubstituteNameLength = (USHORT)(tch * sizeof(WCHAR));
    rd->PrintNameOffset = (USHORT)((tch + 1) * sizeof(WCHAR));
    rd->PrintNameLength = (USHORT)(pch * sizeof(WCHAR));
    memcpy(rd->PathBuffer, nt, (SIZE_T)(tch + 1) * sizeof(WCHAR));
    memcpy((BYTE*)rd->PathBuffer + (SIZE_T)(tch + 1) * sizeof(WCHAR),
           Target, (SIZE_T)(pch + 1) * sizeof(WCHAR));
    rd->ReparseDataLength = (USHORT)(8 + (tch + 1 + pch + 1) * sizeof(WCHAR));

    total = 8 + rd->ReparseDataLength;
    ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, rd, total, NULL, 0, &cb, NULL);
    CloseHandle(h);
    return ok;
}

/* v2.66（E119）：读一条 junction 现在真实指向哪里。
   用来判断“这个目录上的联接是不是我们这条链建的”。 */
static BOOL GetJunctionTarget(const wchar_t* Link, wchar_t* Out, size_t Cch)
{
    BYTE buf[sizeof(SBG_REPARSE_MOUNT) + MAX_PATH * 4];
    PSBG_REPARSE_MOUNT rd = (PSBG_REPARSE_MOUNT)buf;
    DWORD cb = 0;
    HANDLE h;
    BOOL ok;
    const WCHAR* nm;
    size_t len;

    if (!Out || Cch == 0) return FALSE;
    Out[0] = 0;

    /* v2.81（E132）：这里原来只申请 FILE_READ_ATTRIBUTES，FSCTL_GET_REPARSE_POINT
       会被拒（该 FSCTL 要求句柄带 FILE_READ_EA）。实测：服务是 SYSTEM 也读不出
       Temp 里任何联接的目标，回指链接清扫因此一直空转。补上 FILE_READ_EA。 */
    h = CreateFileW(Link, FILE_READ_ATTRIBUTES | FILE_READ_EA,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ok = DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, rd, sizeof(buf), &cb, NULL);
    if (!ok) { DWORD e = GetLastError(); CloseHandle(h); SetLastError(e); return FALSE; }
    CloseHandle(h);
    /* v2.82（G12）：不是 mount point（符号链接、未知 tag）时要显式给出错误码。
       旧实现直接 return FALSE，last error 还停在 DeviceIoControl 成功时的旧值（常常是 0），
       上层日志于是打出"错误 0"，把"明确的类型不符"伪装成"莫名其妙的失败"。 */
    if (rd->ReparseTag != IO_REPARSE_TAG_MOUNT_POINT) {
        SetLastError(ERROR_REPARSE_TAG_MISMATCH);
        return FALSE;
    }

    /* v2.74m：这行原来的写法是
         rd->SubstituteNameOffset + rd->SubstituteNameLength > cb - 8
       两个毛病（/W4 的 C4018 一直指着这里）：
         1) cb 是 DWORD，cb < 8 时 cb - 8 按无符号下溢成天文数字，检查恒真；
         2) 左边是 USHORT 提升后的 int，与 DWORD 比大小，符号和宽度都不对。
       这两条一旦成立，下面的 wmemcpy 就是一次用户态越界读（reparse 数据来自文件系统，
       正常不会坏，但“正常”不是安全边界——被写坏的 offsets 必须当场拒绝）。
       改成全程 64 位，并且要求名字区间完整落在 ReparseDataLength 之内。 */
    {
        const ULONG64 base    = (ULONG64)((const BYTE*)rd->PathBuffer - (const BYTE*)rd);
        /* v2.81（E132）：ReparseDataLength 只统计 8 字节头之后的数据，
           而 PathBuffer 在 16 字节处，所以“数据末尾”的绝对偏移是 8 + ReparseDataLength，
           不是 base + ReparseDataLength。按后者算会恒比实到长度 cb 多 8 字节，
           检查永远失败——这就是回指链接清扫一直读不出目标、且错误码为 0 的原因。 */
        const ULONG64 dataEnd = 8 + (ULONG64)rd->ReparseDataLength;
        const ULONG64 subBeg  = base + (ULONG64)rd->SubstituteNameOffset;
        const ULONG64 subEnd  = subBeg + (ULONG64)rd->SubstituteNameLength;

        if (dataEnd > (ULONG64)cb) return FALSE;              /* 声称的数据比实到的还长 */
        if (rd->SubstituteNameLength == 0 || (rd->SubstituteNameLength & 1)) return FALSE;
        if (subBeg > dataEnd || subEnd > dataEnd) return FALSE; /* 名字越过 reparse 数据末尾 */
        if (subEnd > (ULONG64)cb) return FALSE;               /* 再夹一层实到长度 */
    }
    nm = (const WCHAR*)((const BYTE*)rd->PathBuffer + rd->SubstituteNameOffset);
    len = rd->SubstituteNameLength / sizeof(WCHAR);

    /* 去掉 \??\ 前缀，统一成 C:\... 的形式 */
    if (len > 4 && nm[0] == L'\\' && nm[1] == L'?' && nm[2] == L'?' && nm[3] == L'\\') {
        nm += 4;
        len -= 4;
    }
    if (len == 0 || len >= Cch) return FALSE;
    wmemcpy(Out, nm, len);
    Out[len] = 0;
    while (len > 3 && Out[len - 1] == L'\\') Out[--len] = 0;
    return TRUE;
}

static void ParentOf(const wchar_t* path, wchar_t* out, size_t cch)
{
    wcsncpy_s(out, cch, path, _TRUNCATE);
    { wchar_t* s = wcsrchr(out, L'\\'); if (s) *s = 0; }
}

/* 拆掉联接标记，把目录本身留在原地变成普通空目录。
   只需要对目录自身的写权限，不像 RemoveDirectory 那样要求父目录 DELETE_CHILD，
   所以 C:\Windows\Temp 这种父目录归 TrustedInstaller 的位置也能还原。 */
static BOOL RemoveJunction(const wchar_t* Link)
{
    HANDLE h;
    DWORD cb = 0, tag[2];
    BOOL ok;

    tag[0] = IO_REPARSE_TAG_MOUNT_POINT;
    tag[1] = 0;
    h = CreateFileW(Link, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ok = DeviceIoControl(h, FSCTL_DELETE_REPARSE_POINT, tag, sizeof(tag), NULL, 0, &cb, NULL);
    CloseHandle(h);
    return ok;
}

/* v2.81（E131）：**回指链接清扫**。
   重定向目录里不该出现任何指回系统树的联接。历史遗留（旧脚本、手工试联接、
   上一轮排查留下的 sbglinkNN）只要留一条，就会让所有“递归扫临时目录”的程序
   顺着链接钻进 System32 / Program Files（实测把 explorer 的私有提交顶到 3.7GB）。
   开机时扫一遍接管源目录的前两层，见到目标落在系统树里的联接当场拆掉。
   联接本身一律不跟进去（跟进去就是无限递归）。 */
static void SweepBackLinkDir(const wchar_t* Dir, int Depth, BOOL Log)
{
    WIN32_FIND_DATAW fd;
    HANDLE hf;
    wchar_t pat[SBG_MAX_PATH + 4];

    if (Depth <= 0 || !Dir || !Dir[0]) return;
    _snwprintf_s(pat, ARRAYSIZE(pat), _TRUNCATE, L"%s\\*", Dir);
    hf = FindFirstFileW(pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return;
    do {
        wchar_t child[SBG_MAX_PATH], tgt[SBG_MAX_PATH];

        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (wcslen(Dir) + wcslen(fd.cFileName) + 2 >= SBG_MAX_PATH) continue;
        _snwprintf_s(child, ARRAYSIZE(child), _TRUNCATE, L"%s\\%s", Dir, fd.cFileName);

        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            if (!GetJunctionTarget(child, tgt, ARRAYSIZE(tgt))) {
                if (Log) LogW(L"[缓存] 清扫跳过 %s（读不出联接目标，错误 %lu）", child, GetLastError());
            } else if (PathInSystemTree(tgt)) {
                if (RemoveJunction(child) || RemoveDirectoryW(child)) {
                    if (Log) LogW(L"[缓存] 已拆除回指链接 %s -> %s（这条链接会让遍历程序一头钻进系统树）", child, tgt);
                } else if (Log) {
                    LogW(L"[缓存] 回指链接 %s -> %s 拆不掉（错误 %lu），下次开机再试", child, tgt, GetLastError());
                }
            } else if (Log) {
                LogW(L"[缓存] 清扫保留 %s -> %s（目标不在系统树，属于正常联接）", child, tgt);
            }
            continue;                     /* 联接不跟进去，避免递归 */
        }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 && Depth > 1)
            SweepBackLinkDir(child, Depth - 1, Log);
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
}

static void SweepBackLinks(BOOL Log)
{
    static const wchar_t* kScan[] = {
        L"%SystemRoot%\\Temp",
        L"%SystemRoot%\\Prefetch",
        L"%SystemRoot%\\Logs",
        L"%SystemRoot%\\System32\\LogFiles",
        L"%SystemRoot%\\SoftwareDistribution\\Download",
        L"%ProgramData%\\Microsoft\\Windows\\WER",
        L"%SystemRoot%\\System32\\catroot2",
        L"%SystemRoot%\\System32\\CatRoot",
    };
    ULONG i;

    for (i = 0; i < ARRAYSIZE(kScan); i++) {
        wchar_t dir[SBG_MAX_PATH];

        if (!ExpandEnvironmentStringsW(kScan[i], dir, ARRAYSIZE(dir)) || !dir[0]) continue;
        if (Log) LogW(L"[缓存] 清扫巡检 %s", dir);
        SweepBackLinkDir(dir, 2, Log);    }
}

/* 把一项（文件或目录）搬到目标处，目标已存在时按“合并 / 覆盖”处理。
   坑：MoveFileExW 的 MOVEFILE_REPLACE_EXISTING 对目录无效，目标目录里已有同名子项时
   直接失败并返回 183(ERROR_ALREADY_EXISTS) —— 以前这里被当成“被程序占用”，
   于是永远搬不完、永远排进重启删除队列。 */
static DWORD gLastMoveErr = 0;

static BOOL SbgMergeMove(const wchar_t* Src, const wchar_t* Dst);

static BOOL SbgMergeDirs(const wchar_t* Src, const wchar_t* Dst)
{
    WIN32_FIND_DATAW fd;
    HANDLE hf;
    wchar_t pat[SBG_MAX_PATH + 4], c1[SBG_MAX_PATH], c2[SBG_MAX_PATH];
    BOOL ok = TRUE;
    DWORD sattr = GetFileAttributesW(Src);

    /* v2.82（G1，外审 GPT 第①条）：递归函数必须识别重解析点。
       旧实现把"带 FILE_ATTRIBUTE_REPARSE_POINT 的目录"当普通目录枚举，
       FindNextFileW 会顺着联接走进**目标端**，于是"合并/清理"变成了
       在目标树的真实文件上做删除与改名。这正是 v2.81 之前 sbglink71/72
       事故的同源问题（当时的现象是 explorer 私有提交涨到 3.7GB）。
       现在的口径：源端是联接就只拆链接本身（RemoveDirectoryW 删的是
       重解析点，不碰目标内容）；目标端是联接就一律不动（绝不穿透写）。 */
    if (sattr != INVALID_FILE_ATTRIBUTES && (sattr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        if (RemoveDirectoryW(Src)) return TRUE;
        gLastMoveErr = GetLastError();
        LogW(L"[缓存] 合并时遇到联接 %s，拆链失败 %lu（不穿透目标）", Src, gLastMoveErr);
        return FALSE;
    }

    _snwprintf_s(pat, ARRAYSIZE(pat), _TRUNCATE, L"%s\\*", Src);
    hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            _snwprintf_s(c1, ARRAYSIZE(c1), _TRUNCATE, L"%s\\%s", Src, fd.cFileName);
            _snwprintf_s(c2, ARRAYSIZE(c2), _TRUNCATE, L"%s\\%s", Dst, fd.cFileName);
            if (!SbgMergeMove(c1, c2)) ok = FALSE;
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    if (ok && !RemoveDirectoryW(Src)) { gLastMoveErr = GetLastError(); ok = FALSE; }
    return ok;
}

static BOOL SbgMergeMove(const wchar_t* Src, const wchar_t* Dst)
{
    DWORD sa = GetFileAttributesW(Src);
    DWORD da = GetFileAttributesW(Dst);
    wchar_t aside[SBG_MAX_PATH + 16];

    if (sa == INVALID_FILE_ATTRIBUTES) return TRUE;   /* 源已经没了，视为搬完 */

    /* v2.82（G1）：源端是重解析点 -> 只拆链接本身，绝不穿透到目标内容 */
    if (sa & FILE_ATTRIBUTE_REPARSE_POINT) {
        if (RemoveDirectoryW(Src)) return TRUE;
        gLastMoveErr = GetLastError();
        LogW(L"[缓存] 拆联接失败 %s（错误 %lu），不穿透目标", Src, gLastMoveErr);
        return FALSE;
    }
    /* v2.82（G1）：目标端是重解析点 -> 一旦 MoveFileEx 穿透写，就是往目标树里
       塞东西；直接拒绝，交给人处理。 */
    if (da != INVALID_FILE_ATTRIBUTES && (da & FILE_ATTRIBUTE_REPARSE_POINT)) {
        gLastMoveErr = ERROR_CANT_ACCESS_FILE;
        LogW(L"[缓存] 合并目标 %s 是联接，拒绝写入", Dst);
        return FALSE;
    }

    if (da == INVALID_FILE_ATTRIBUTES) {
        if (MoveFileExW(Src, Dst, MOVEFILE_REPLACE_EXISTING)) return TRUE;
        gLastMoveErr = GetLastError();
        return FALSE;
    }

    if ((sa & FILE_ATTRIBUTE_DIRECTORY) && (da & FILE_ATTRIBUTE_DIRECTORY))
        return SbgMergeDirs(Src, Dst);

    /* 同名文件：v2.82（G1）改成"先改名暂存、成功后删暂存、失败回滚"。
       旧实现是 `DeleteFileW(Dst)` 再 `MoveFileEx`，中间任何一步失败
       （源被占用、跨卷失败、权限错误）都会留下"归档副本已经没了、源也没搬进来"
       的死局，而调用方还以为合并失败可以重试 —— 重试也救不回来。 */
    _snwprintf_s(aside, ARRAYSIZE(aside), _TRUNCATE, L"%s.sbgold", Dst);
    DeleteFileW(aside);                      /* 清掉上一轮可能残留的暂存 */
    SetFileAttributesW(Dst, FILE_ATTRIBUTE_NORMAL);
    if (!MoveFileExW(Dst, aside, MOVEFILE_REPLACE_EXISTING)) {
        gLastMoveErr = GetLastError();
        return FALSE;
    }
    if (MoveFileExW(Src, Dst, MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(aside);
        return TRUE;
    }
    gLastMoveErr = GetLastError();
    /* 回滚：把暂存的原件放回原位，保证"归档区里永远至少有一份" */
    if (!MoveFileExW(aside, Dst, MOVEFILE_REPLACE_EXISTING)) {
        LogW(L"[缓存] 回滚失败：%s 暂存在 %s.sbgold，请人工确认", Dst, Dst);
    }
    return FALSE;
}

/* 逐项搬目录内容（目标目录已存在时用） */
static int MoveDirContents(const wchar_t* From, const wchar_t* To)
{
    WIN32_FIND_DATAW fd;
    HANDLE hf;
    wchar_t pat[SBG_MAX_PATH + 4], child[SBG_MAX_PATH], to[SBG_MAX_PATH];
    int fail = 0;
    DWORD fattr = GetFileAttributesW(From);

    /* v2.82（G1）：源端是联接时不能枚举（否则枚举的是目标树） */
    if (fattr != INVALID_FILE_ATTRIBUTES && (fattr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        LogW(L"[缓存] MoveDirContents 源 %s 是联接，拒绝枚举", From);
        return 1;
    }

    _snwprintf_s(pat, ARRAYSIZE(pat), _TRUNCATE, L"%s\\*", From);
    hf = FindFirstFileW(pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        /* v2.82（G1）：目录不存在 = 本来就空，可以当成功；
           其它任何错误（拒绝访问、介质错误）都是"我们看不到里面的东西"，
           必须报失败 —— 旧实现一律 return 0，于是"读不动 => 当成搬完了 =>
           上层继续把目录删掉/建联接"，等于把没搬走的数据直接判死刑。 */
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return 0;
        gLastMoveErr = e;
        LogW(L"[缓存] 枚举 %s 失败 %lu，按失败处理", From, e);
        return 1;
    }
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        _snwprintf_s(child, ARRAYSIZE(child), _TRUNCATE, L"%s\\%s", From, fd.cFileName);
        _snwprintf_s(to, ARRAYSIZE(to), _TRUNCATE, L"%s\\%s", To, fd.cFileName);
        if (!SbgMergeMove(child, to)) fail++;
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
    return fail;
}
/* C:\Windows 这类目录只给 SYSTEM (M)，不含 DELETE_CHILD，所以搬不动其下的子目录
   （表现为错误 5）。临时给 SYSTEM 补一个 (DE,DC) ACE，搬完立刻恢复原 DACL。 */
static BOOL GrantDeleteChild(const wchar_t* Dir, PSECURITY_DESCRIPTOR* OldSd, PACL* OldAcl)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL oldAcl = NULL, newAcl = NULL;
    EXPLICIT_ACCESSW ea;
    PSID sysSid = NULL;
    DWORD err;

    err = GetNamedSecurityInfoW((LPWSTR)Dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                               NULL, NULL, &oldAcl, NULL, &sd);
    if (err != ERROR_SUCCESS) return FALSE;
    if (!ConvertStringSidToSidW(L"S-1-5-18", &sysSid)) { LocalFree(sd); return FALSE; }

    ZeroMemory(&ea, sizeof(ea));
    ea.grfAccessPermissions = DELETE | FILE_DELETE_CHILD;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea.Trustee.ptstrName = (LPWSTR)sysSid;

    err = SetEntriesInAclW(1, &ea, oldAcl, &newAcl);
    LocalFree(sysSid);
    if (err != ERROR_SUCCESS) { LocalFree(sd); return FALSE; }

    err = SetNamedSecurityInfoW((LPWSTR)Dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                NULL, NULL, newAcl, NULL);
    LocalFree(newAcl);
    if (err != ERROR_SUCCESS) { LocalFree(sd); return FALSE; }

    *OldSd = sd;
    *OldAcl = oldAcl;
    return TRUE;
}

static void RestoreAcl(const wchar_t* Dir, PSECURITY_DESCRIPTOR Sd, PACL OldAcl)
{
    if (OldAcl)
        SetNamedSecurityInfoW((LPWSTR)Dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              NULL, NULL, OldAcl, NULL);
    if (Sd) LocalFree(Sd);
}

/* 记一条接管记录。Ok=FALSE 时值名带 '?' 前缀，只用于界面显示“未接管”，
   还原逻辑会跳过它。 */
static void RememberLink(const wchar_t* Name, const wchar_t* Src, const wchar_t* Dst, BOOL Ok)
{
    wchar_t nm[128], val[SBG_MAX_PATH * 2 + 8];
    _snwprintf_s(nm, ARRAYSIZE(nm), _TRUNCATE, Ok ? L"%s" : L"?%s", Name);
    _snwprintf_s(val, ARRAYSIZE(val), _TRUNCATE, L"%s|%s", Src, Dst);
    RegSetSz(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Links", nm, val, REG_SZ);
    if (Ok) {
        /* 之前的“未接管”提示记录要清掉，否则界面里同一条会显示两遍 */
        wchar_t old[128];
        _snwprintf_s(old, ARRAYSIZE(old), _TRUNCATE, L"?%s", Name);
        RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Links", old);
    }
}

/* 本次运行里已经排过队的目录，避免每 5 分钟重试一次就往队列里塞一遍。
   （旧队列里可能残留“非空目录”这种删不掉的条目，所以不能靠查队列判断，
     只能记住“这轮已经排过”，重启后自然重置。） */
static wchar_t gQueueDone[16][SBG_MAX_PATH];
static int gQueueDoneCount = 0;

static BOOL QueueDoneHas(const wchar_t* Path)
{
    int i;

    for (i = 0; i < gQueueDoneCount; i++)
        if (_wcsicmp(gQueueDone[i], Path) == 0) return TRUE;
    return FALSE;
}

static void QueueDoneAdd(const wchar_t* Path)
{
    if (QueueDoneHas(Path) || gQueueDoneCount >= ARRAYSIZE(gQueueDone)) return;
    wcsncpy_s(gQueueDone[gQueueDoneCount], SBG_MAX_PATH, Path, _TRUNCATE);
    gQueueDoneCount++;
}

/* 把一棵目录树排进重启删除队列，返回成功排队的条目数。
   关键：MOVEFILE_DELAY_UNTIL_REBOOT 删非空目录会静默失败（返回 TRUE 但 smss 删不掉），
   所以必须先递归把文件排进去，最后再排目录 —— 顺序就是处理顺序。 */
static BOOL PendingHasDelete(const wchar_t* Path);   /* v2.74n：见下方定义 */
static const wchar_t* SkipDeletePrefix(const wchar_t* p);   /* v2.74n：剥掉 "*1" 删除标记 */

static int QueueDeleteTree(const wchar_t* Path)
{
    DWORD attr = GetFileAttributesW(Path);
    int queued = 0;

    if (attr == INVALID_FILE_ATTRIBUTES) return 0;

    /* v2.82（G1）：重解析点只登记它自己。绝不递归进去 —— 递归进去枚举的是
       目标树，排进重启删除队列的也是目标树里的真实文件（v2.81 之前
       sbglink71/72 那次的伤害路径）。联接本身用 MOVEFILE_DELAY_UNTIL_REBOOT
       删除时，smss 删的是重解析点，不会动目标内容。 */
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
        if (PendingHasDelete(Path)) return 1;
        if (MoveFileExW(Path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)) return 1;
        return 0;
    }

    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        WIN32_FIND_DATAW fd;
        HANDLE hf;
        wchar_t pat[SBG_MAX_PATH + 4], child[SBG_MAX_PATH];

        _snwprintf_s(pat, ARRAYSIZE(pat), _TRUNCATE, L"%s\\*", Path);
        hf = FindFirstFileW(pat, &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                _snwprintf_s(child, ARRAYSIZE(child), _TRUNCATE, L"%s\\%s", Path, fd.cFileName);
                queued += QueueDeleteTree(child);
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
    }
    if (PendingHasDelete(Path)) {
        /* 已在队列里：不再重复登记，但仍按"已排队"计数（上层据此决定是否继续搬） */
        LogW(L"[缓存] %s 已在重启删除队列中，跳过重复登记", Path);
        return queued + 1;
    }
    if (MoveFileExW(Path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)) queued++;
    return queued;
}

/* 清掉一项（文件或整棵目录）。缓存/临时数据没有合并价值，能立刻删就删，
   删不掉（被程序打开）就排进重启删除队列，等下次启动目录自然空掉。
   返回：0 = 已清空；1 = 已排入重启删除；2 = 清不掉。 */
static int PurgeTree(const wchar_t* Path, BOOL AllowQueue)
{
    DWORD attr = GetFileAttributesW(Path);
    int worst = 0;

    if (attr == INVALID_FILE_ATTRIBUTES) return 0;

    /* v2.82（G1）：联接只删链接本身（RemoveDirectoryW 对重解析点删的就是
       那个点），不枚举、不递归。 */
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
        if (RemoveDirectoryW(Path)) return 0;
        if (!AllowQueue) return 1;
        return (QueueDeleteTree(Path) > 0) ? 1 : 2;
    }

    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        WIN32_FIND_DATAW fd;
        HANDLE hf;
        wchar_t pat[SBG_MAX_PATH + 4], child[SBG_MAX_PATH];

        _snwprintf_s(pat, ARRAYSIZE(pat), _TRUNCATE, L"%s\\*", Path);
        hf = FindFirstFileW(pat, &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                int r;
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                _snwprintf_s(child, ARRAYSIZE(child), _TRUNCATE, L"%s\\%s", Path, fd.cFileName);
                r = PurgeTree(child, AllowQueue);
                if (r > worst) worst = r;
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
        if (RemoveDirectoryW(Path)) return worst;
        if (!AllowQueue) return (worst > 0) ? worst : 1;
        return (QueueDeleteTree(Path) > 0) ? 1 : 2;
    }

    SetFileAttributesW(Path, FILE_ATTRIBUTE_NORMAL);
    if (DeleteFileW(Path)) return worst;
    gLastMoveErr = GetLastError();
    if (!AllowQueue) return 1;
    return (QueueDeleteTree(Path) > 0) ? 1 : 2;
}

/* 接管成功后，把重启删除队列里指向这个源目录的旧条目删掉。
   源目录此时已是联接，队列里的 `\??\C:\Windows\Temp\xxx` 在下次开机
   会被 smss 顺着联接删到 C:\SbgData 里去，把刚搬过去的文件删没。
   只剔除自己登记的条目，别人（安装程序等）的条目原样保留。 */
static void ClearPendingUnder(const wchar_t* Dir)
{
    HKEY k;
    BYTE* buf;
    BYTE* out;
    DWORD cb = 0, need = 0, type = 0, outLen = 0;
    wchar_t nt[SBG_MAX_PATH + 8];
    size_t ntl;

    _snwprintf_s(nt, ARRAYSIZE(nt), _TRUNCATE, L"\\??\\%s", Dir);
    ntl = wcslen(nt);

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0,
                      KEY_QUERY_VALUE | KEY_SET_VALUE, &k) != ERROR_SUCCESS) return;
    if (RegQueryValueExW(k, L"PendingFileRenameOperations", NULL, &type, NULL, &cb) != ERROR_SUCCESS ||
        cb == 0 || type != REG_MULTI_SZ) {
        RegCloseKey(k);
        return;
    }
    cb += 4 * sizeof(WCHAR);
    buf = (BYTE*)LocalAlloc(LPTR, cb);
    out = (BYTE*)LocalAlloc(LPTR, cb);
    if (!buf || !out) { if (buf) LocalFree(buf); if (out) LocalFree(out); RegCloseKey(k); return; }
    if (RegQueryValueExW(k, L"PendingFileRenameOperations", NULL, &type, buf, &need) != ERROR_SUCCESS) {
        LocalFree(buf); LocalFree(out); RegCloseKey(k); return;
    }

    {
        const wchar_t* p = (const wchar_t*)buf;
        wchar_t* q = (wchar_t*)out;
        BOOL changed = FALSE;

        while (*p) {
            /* v2.74n：队列里的条目带 "*1" 删除标记，比对用剥掉前缀的视图，
               但**搬运时仍按原串整条拷贝**（前缀是 smss 的语义标记，不能丢）。 */
            const wchar_t* srcChk = SkipDeletePrefix(p);
            const wchar_t* dst = p + wcslen(p) + 1;
            BOOL drop = FALSE;

            if (_wcsnicmp(srcChk, nt, ntl) == 0 && (srcChk[ntl] == L'\\' || srcChk[ntl] == L'\0')) drop = TRUE;
            if (!drop && *dst && _wcsnicmp(dst, nt, ntl) == 0 && (dst[ntl] == L'\\' || dst[ntl] == L'\0')) drop = TRUE;

            if (drop) {
                changed = TRUE;
            } else {
                size_t l1 = wcslen(p) + 1, l2 = wcslen(dst) + 1;
                RtlCopyMemory(q, p, l1 * sizeof(WCHAR));
                q += l1;
                RtlCopyMemory(q, dst, l2 * sizeof(WCHAR));
                q += l2;
            }
            p = dst + wcslen(dst) + 1;
        }
        outLen = (DWORD)((BYTE*)q - out);

        if (changed) {
            if (outLen == 0) {
                RegDeleteValueW(k, L"PendingFileRenameOperations");
            } else {
                *(q) = L'\0';                    /* MULTI_SZ 结尾再加一个空串 */
                RegSetValueExW(k, L"PendingFileRenameOperations", 0, REG_MULTI_SZ,
                               out, outLen + (DWORD)sizeof(WCHAR));
            }
        }
    }
    LocalFree(buf);
    LocalFree(out);
    RegCloseKey(k);
}

/* v2.74n：这条路径**已经**在重启删除队列里了吗？

   起因：v2.74l 把 C:\Windows\debug 放进接管名单后，那里的 PASSWD.LOG 永远被系统占用，
   PurgeTree 删不掉 → QueueDeleteTree —— 每 5 分钟一轮，每轮都往
   PendingFileRenameOperations 里追加同样两项。实测重启后队列里依旧留着这些项
   （重启时删不掉，重启后又被重新登记），队列只增不减。
   注意实测到的**格式细节**：MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT, NULL) 写进去的串
   不是裸的 "\??\C:\..."，而是带删除标记前缀的 "*1\??\C:\..."。第一版按 "\??\" 直接比，
   一条都对不上，队列照样重复堆——现在先把 "*<数字>" 前缀剥掉再比。 */
static const wchar_t* SkipDeletePrefix(const wchar_t* p)
{
    if (!p || *p != L'*') return p;
    p++;
    while (*p >= L'0' && *p <= L'9') p++;
    return p;
}

static BOOL PendingHasDelete(const wchar_t* Path)
{
    HKEY k;
    BYTE* buf;
    DWORD cb = 0, need = 0, type = 0;
    wchar_t nt[SBG_MAX_PATH + 8];
    size_t ntl;
    BOOL found = FALSE;

    _snwprintf_s(nt, ARRAYSIZE(nt), _TRUNCATE, L"\\??\\%s", Path);
    ntl = wcslen(nt);

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0,
                      KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) return FALSE;
    if (RegQueryValueExW(k, L"PendingFileRenameOperations", NULL, &type, NULL, &cb) != ERROR_SUCCESS ||
        cb == 0 || type != REG_MULTI_SZ) {
        RegCloseKey(k);
        return FALSE;
    }
    cb += 4 * sizeof(WCHAR);
    buf = (BYTE*)LocalAlloc(LPTR, cb);
    if (!buf) { RegCloseKey(k); return FALSE; }
    if (RegQueryValueExW(k, L"PendingFileRenameOperations", NULL, &type, buf, &need) == ERROR_SUCCESS) {
        const wchar_t* p = (const wchar_t*)buf;
        while (*p) {
            const wchar_t* dst = p + wcslen(p) + 1;   /* 源串后面紧跟目的串 */
            const wchar_t* src = SkipDeletePrefix(p);
            if (_wcsnicmp(src, nt, ntl) == 0 && (src[ntl] == L'\0' || src[ntl] == L'\\') && *dst == L'\0') {
                found = TRUE;                          /* 同路径 + 空目的串 = 删除项 */
                break;
            }
            p = dst + wcslen(dst) + 1;
        }
    }
    LocalFree(buf);
    RegCloseKey(k);
    return found;
}

/* 就地接管：把 Src 里的内容搬到 Dst，再把 Src 本身变成指向 Dst 的联接。
   只要求对 Src 有写权限，不需要父目录的 DELETE_CHILD，所以能处理
   C:\Windows\Temp 这类父目录锁在 TrustedInstaller 手里的位置（rename 必报错误 5）。
   搬不走（正被服务/驱动使用）的项排进内核重启删除队列，下轮启动目录空了再接管。 */
static BOOL JunctionInPlace(const wchar_t* Src, const wchar_t* Dst, const wchar_t* Name, BOOL Log)
{
    WIN32_FIND_DATAW fd;
    HANDLE hf;
    wchar_t pat[SBG_MAX_PATH + 4], child[SBG_MAX_PATH], to[SBG_MAX_PATH];
    int stuck = 0, queued = 0, moved = 0, dropped = 0;
    BOOL allowQ;

    MakeParentDir(Dst);
    CreateDirectoryW(Dst, NULL);

    /* 本轮是否还允许往重启删除队列里登记（同一目录只登记一次，避免队列越堆越长） */
    allowQ = !QueueDoneHas(Src);

    _snwprintf_s(pat, ARRAYSIZE(pat), _TRUNCATE, L"%s\\*", Src);
    hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            int r;

            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            _snwprintf_s(child, ARRAYSIZE(child), _TRUNCATE, L"%s\\%s", Src, fd.cFileName);
            _snwprintf_s(to, ARRAYSIZE(to), _TRUNCATE, L"%s\\%s", Dst, fd.cFileName);

            /* 归档区已有同名项：缓存/临时内容不值得合并，直接清源。
               以前这里用 MoveFileEx + MOVEFILE_REPLACE_EXISTING，可它对目录无效，
               撞上同名目录就永远失败，被误判成“被程序占用”。 */
            if (GetFileAttributesW(to) != INVALID_FILE_ATTRIBUTES) {
                r = PurgeTree(child, allowQ);
                if (r == 0) dropped++;
                else if (r == 1) queued++;
                else stuck++;
                continue;
            }
            if (MoveFileExW(child, to, 0)) { moved++; continue; }
            r = PurgeTree(child, allowQ);
            if (r == 0) dropped++;
            else if (r == 1) queued++;
            else stuck++;
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }

    if (queued && allowQ) QueueDoneAdd(Src);

    if (queued && Log)
        LogW(L"[缓存] %s 有 %d 项被占用，已排队重启后删除，下次启动接管", Src, queued);
    if (dropped && Log)
        LogW(L"[缓存] %s 有 %d 项与归档区重名或无需保留，已清空", Src, dropped);

    if (stuck) {
        if (Log) LogW(L"[缓存] 跳过 %s（%d 项搬不走，最后错误 %lu）", Src, stuck, gLastMoveErr);
        RememberLink(Name, Src, Dst, FALSE);
        return FALSE;
    }

    if (!CreateJunction(Src, Dst)) {
        DWORD e = GetLastError();

        if (Log) {
            if (e == ERROR_DIR_NOT_EMPTY)
                LogW(L"[缓存] %s 仍有占用项，等重启后接管", Src);
            else
                LogW(L"[缓存] 就地接管失败 %s（错误 %lu）", Src, e);
        }
        RememberLink(Name, Src, Dst, FALSE);
        return FALSE;
    }

    RememberLink(Name, Src, Dst, TRUE);
    ClearPendingUnder(Src);
    if (Log) LogW(L"[缓存] 就地接管 %s -> %s", Src, Dst);
    return TRUE;
}

/* 把一个目录搬到 Dst 并在 Src 位置放 junction。失败不改动现场。 */
static BOOL TryLinkDir(const wchar_t* Src, const wchar_t* Dst, const wchar_t* Name, BOOL Log)
{
    PSECURITY_DESCRIPTOR sd = NULL;

    /* v2.81（E131）：目标守卫（见 PathInSystemTree）。宁可这个目录不接管，
       也绝不建一条“通往系统树”的联接。 */
    if (PathInSystemTree(Dst)) {
        if (Log) LogW(L"[缓存] 拒绝接管 %s：目标 %s 在系统树内（联接会把遍历程序引进系统盘）", Src, Dst);
        RememberLink(Name, Src, Dst, FALSE);
        return FALSE;
    }

    if (PathIsReparse(Src)) {
        wchar_t tgt[SBG_MAX_PATH];

        /* v2.66（E119）：以前只要看到 Src 是联接就无条件认领，还按 Dst 记账。
           可旧版 install\redirect.ps1 把 Windows\Temp、Prefetch、WU-Download 联到了
           C:\SbgData\redirects\*，跟我们这里的 C:\SbgData\Sys\* 不是同一处。
           无条件认领的后果：卸载还原时删掉的是人家建的联接、往错的目标里搬数据。
           现在核对真实指向：不是我们就既不认领、也不留接管记录。 */
        if (GetJunctionTarget(Src, tgt, ARRAYSIZE(tgt)) && _wcsicmp(tgt, Dst) != 0) {
            RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Links", Name);
            RememberLink(Name, Src, tgt, FALSE);
            if (Log) LogW(L"[缓存] %s 已由外部受理 (%s)，本程序不接管", Src, tgt);
            ClearPendingUnder(Src);
            return TRUE;
        }

        if (Log) LogW(L"[缓存] 已接管 %s", Src);
        RememberLink(Name, Src, Dst, TRUE);
        ClearPendingUnder(Src);
        return TRUE;
    }

    if (GetFileAttributesW(Src) == INVALID_FILE_ATTRIBUTES) {
        /* 目录本来不存在（新用户、服务账户常见）：直接建 + 联接 */
        MakeParentDir(Dst);
        CreateDirectoryW(Src, NULL);
        if (CreateJunction(Src, Dst)) {
            RememberLink(Name, Src, Dst, TRUE);
            if (Log) LogW(L"[缓存] 接管 %s -> %s", Src, Dst);
            return TRUE;
        }
        RememberLink(Name, Src, Dst, FALSE);
        return FALSE;
    }

    /* 记住原 DACL：rename 会带走，删联接后重建的目录也要还原成一样的 */
    GetNamedSecurityInfoW((LPWSTR)Src, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                          NULL, NULL, NULL, NULL, &sd);
    MakeParentDir(Dst);

    if (!PathIsDir(Dst) && MoveFileExW(Src, Dst, 0)) {
        /* 干净路径：整个目录搬过去，原位重建同 DACL 的空目录，再变联接 */
        if (!CreateDirectoryW(Src, NULL)) {
            MoveFileExW(Dst, Src, 0);
            if (sd) LocalFree(sd);
            RememberLink(Name, Src, Dst, FALSE);
            return FALSE;
        }
        if (sd) {
            /* v2.82（G7）：ACL 收紧失败就不建联接（否则悬着一个宽松可写目录） */
            if (!SetFileSecurityW(Src, DACL_SECURITY_INFORMATION, sd)) {
                DWORD eAcl = GetLastError();
                LocalFree(sd);
                RemoveDirectoryW(Src);
                MoveFileExW(Dst, Src, 0);
                if (Log) LogW(L"[缓存] %s 收紧 ACL 失败（错误 %lu），已回滚", Src, eAcl);
                RememberLink(Name, Src, Dst, FALSE);
                return FALSE;
            }
            LocalFree(sd);
        }
        if (!CreateJunction(Src, Dst)) {
            DWORD e2 = GetLastError();

            RemoveDirectoryW(Src);
            MoveFileExW(Dst, Src, 0);      /* 回滚，绝不留“目录消失”的状态 */
            if (Log) LogW(L"[缓存] 建联接失败，已回滚 %s（错误 %lu）", Src, e2);
            RememberLink(Name, Src, Dst, FALSE);
            return FALSE;
        }
        RememberLink(Name, Src, Dst, TRUE);
        ClearPendingUnder(Src);
        if (Log) LogW(L"[缓存] 接管 %s -> %s", Src, Dst);
        return TRUE;
    }

    /* rename 不行（父目录没有 DELETE_CHILD，或目标目录已存在）：就地清空再变联接 */
    if (sd) LocalFree(sd);
    return JunctionInPlace(Src, Dst, Name, Log);
}

/* v2.81（E131）：**活目录**名单 —— 被系统服务长期打开、内容又只是可重建缓存的那类目录。
   catroot2 / CatRoot 是 CryptoAPI 的验签目录库（CryptSvc 随时开着 *.db、*.cat），
   走 JunctionInPlace（先清空源目录再变联接）等于把正在用的库拆了重建，不能这么干。 */
static BOOL IsLiveCache(const wchar_t* Src)
{
    static const wchar_t* kLive[] = {
        L"\\Windows\\System32\\catroot2",
        L"\\Windows\\System32\\CatRoot",
    };
    ULONG i;

    for (i = 0; i < ARRAYSIZE(kLive); i++)
        if (PathHasSuffix(Src, kLive[i])) return TRUE;
    return FALSE;
}

/* v2.81（E131）：重启改名队列里是否已经有这条源路径。
   每次服务重启都会走一遍接管流程，不做去重就会往 PendingFileRenameOperations
   里反复追加同一对（实测 23:31 与 23:44 各追加一次，队列里出现两对同样的
   catroot2）。多出来的那对在下次开机必然失败（源已经不在了），只是脏数据。 */
static BOOL QueueHasRename(const wchar_t* Src)
{
    HKEY k;
    DWORD type = 0, cb = 0;
    wchar_t* buf;
    wchar_t want[MAX_PATH * 2];
    const wchar_t* p;
    BOOL found = FALSE;

    _snwprintf_s(want, ARRAYSIZE(want), _TRUNCATE, L"\\??\\%s", Src);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager",
                      0, KEY_QUERY_VALUE, &k) != ERROR_SUCCESS)
        return FALSE;
    if (RegQueryValueExW(k, L"PendingFileRenameOperations", NULL, &type, NULL, &cb) != ERROR_SUCCESS ||
        cb < 4 || type != REG_MULTI_SZ) {
        RegCloseKey(k);
        return FALSE;
    }
    buf = (wchar_t*)LocalAlloc(LMEM_FIXED, cb + sizeof(wchar_t));
    if (buf) {
        DWORD cb2 = cb;

        if (RegQueryValueExW(k, L"PendingFileRenameOperations", NULL, &type,
                             (LPBYTE)buf, &cb2) == ERROR_SUCCESS && cb2 >= sizeof(wchar_t)) {
            buf[cb2 / sizeof(wchar_t) - 1] = 0;
            /* v2.82（G2）：条目是**成对**的（源, 目的），必须按对步进。
               旧实现 p += wcslen(p)+1 只跨过源串，下一轮就把"目的串"当成
               新的源来比，于是"目的路径里恰好含这条源"的无关条目会被误判成
               "已经在队列里"，真正该排队的那一对反而不排。
               另外 "*1" 只有两个字符，遇到单字符 "*" 时 q += 2 会越过字符串
               结尾（读到一个 wchar_t 之外的垃圾）。 */
            for (p = buf; *p; ) {
                const wchar_t* q = p;
                const wchar_t* dst = p + wcslen(p) + 1;

                if (q[0] == L'*' && q[1]) q += 2;
                if (_wcsicmp(q, want) == 0) { found = TRUE; break; }
                p = dst + wcslen(dst) + 1;
            }
        }
        LocalFree(buf);
    }
    RegCloseKey(k);
    return found;
}

/* v2.81（E131）：**活目录接管**（catroot2 / CatRoot 专用），只走两条非破坏路径：
     1) 整目录 rename 到归档区（没有打开句柄时立刻成功），原位建同 DACL 的空目录 + 联接；
     2) rename 报共享冲突就登记到“重启改名”队列，下次开机由 smss 在服务起来之前搬走，
        服务随后在空位补联接。
   任何情况下都**不删源目录里的东西** —— 这是与 JunctionInPlace 的唯一区别，
   也是敢对验签库动手的前提。                                                     */
/* v2.82（G7）：这个目录的属主是不是 SYSTEM / Administrators。
   用来判断"归档区里同名的那一份是不是我们自己搬过去的"。普通用户建的目录
   属主是他自己，因此预置目录/路径劫持会被这一条挡在门外。 */
static BOOL SbgDirTrustedOwner(const wchar_t* Path)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID owner = NULL;
    BOOL trusted = FALSE;
    static const wchar_t* kTrusted[] = { L"S-1-5-18", L"S-1-5-32-544" };
    ULONG i;

    if (GetNamedSecurityInfoW((LPWSTR)Path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                              &owner, NULL, NULL, NULL, &sd) != ERROR_SUCCESS)
        return FALSE;
    if (owner) {
        for (i = 0; i < ARRAYSIZE(kTrusted); i++) {
            PSID want = NULL;
            if (ConvertStringSidToSidW(kTrusted[i], &want)) {
                if (EqualSid(owner, want)) trusted = TRUE;
                LocalFree(want);
            }
            if (trusted) break;
        }
    }
    if (sd) LocalFree(sd);
    return trusted;
}

static BOOL TryLinkDirLive(const wchar_t* Src, const wchar_t* Dst, const wchar_t* Name, BOOL Log)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    BOOL allowQ;
    DWORD eRename = 0;

    if (PathInSystemTree(Dst)) {
        if (Log) LogW(L"[缓存] 拒绝接管 %s：目标 %s 在系统树内", Src, Dst);
        RememberLink(Name, Src, Dst, FALSE);
        return FALSE;
    }

    if (PathIsReparse(Src)) {
        wchar_t tgt[SBG_MAX_PATH];

        /* v2.82（G12）：解析不出来时**不能**当成"这是我们的联接"。
           旧实现 GetJunctionTarget 失败就直接落到下面 RememberLink(...,TRUE)，
           于是任意形态的重解析点（符号链接、mount point、未知 tag）都被登记成
           "已接管"，界面显示正常、实际什么保护都没落地。现在区分三种：
             · 解析成功且指向我们的 Dst -> 就是我们的，登记成功；
             · 解析成功但指向别处       -> 外部受理，不接管；
             · 解析失败                 -> 不明重解析点，不认领、留痕。 */
        if (!GetJunctionTarget(Src, tgt, ARRAYSIZE(tgt))) {
            RememberLink(Name, Src, Dst, FALSE);
            if (Log) LogW(L"[缓存] %s 是重解析点但解析不出目标（错误 %lu），不认领", Src, GetLastError());
            return FALSE;
        }
        if (_wcsicmp(tgt, Dst) != 0) {
            RememberLink(Name, Src, tgt, FALSE);
            if (Log) LogW(L"[缓存] %s 已由外部受理 (%s)，本程序不接管", Src, tgt);
            return TRUE;
        }
        RememberLink(Name, Src, Dst, TRUE);
        if (Log) LogW(L"[缓存] 已接管 %s", Src);
        return TRUE;
    }

    if (GetFileAttributesW(Src) == INVALID_FILE_ATTRIBUTES) {
        MakeParentDir(Dst);
        CreateDirectoryW(Src, NULL);
        if (PathIsDir(Dst) || CreateDirectoryW(Dst, NULL) || PathIsDir(Dst)) {
            if (CreateJunction(Src, Dst)) {
                RememberLink(Name, Src, Dst, TRUE);
                if (Log) LogW(L"[缓存] 接管 %s -> %s", Src, Dst);
                return TRUE;
            }
        }
        RememberLink(Name, Src, Dst, FALSE);
        return FALSE;
    }

    if (PathIsDir(Dst)) {
        /* 归档区已有同名副本。典型来源两种：
             ① 上次开机由 smss 按 PendingFileRenameOperations 把目录改名过去了，
                而 Windows 又在原位新建了一个空目录（验签库第一次用时自动重建）；
             ② 用户手工搬过。
           v2.81 第一版在这里直接"跳过"，结果 ① 会让接管永远卡死 —— 原位那个新目录
           再也没人处理，密封模式的拒绝照旧。现在改成：把原位内容并进归档区
           （同名项原地保留，不作覆盖），清空后原位删掉、重建、变联接。
           搬不动的项一律保持原状，绝不强删。

           v2.82（G7，外审 GPT 第②条）：合并前必须先确认"归档区那一份是可信的"。
           旧实现见到 Dst 存在就合并、并把 **Dst 自己的 DACL** 抄回原位路径 ——
           C:\SbgData 及其子目录在原版本里给 BU 留了可继承的写权限，任何本地用户
           都能预先造一个 C:\SbgData\Sys\catroot2 并在里面放文件；一旦被合并+建联接，
           这些文件就成了验签库的正式内容（DLL/目录库投毒面），而抄回去的 DACL
           还会把原位目录也放成可写。现在的门槛：
             · Dst 不能是重解析点（否则合并即穿透）；
             · Dst 的属主必须是 SYSTEM 或 Administrators（预置目录的属主是建它的人）；
           两条任一不满足就停止接管、记录状态，交给人处理。 */
        int left;
        PSECURITY_DESCRIPTOR sdAcl = NULL;
        DWORD dattr = GetFileAttributesW(Dst);

        if (dattr != INVALID_FILE_ATTRIBUTES && (dattr & FILE_ATTRIBUTE_REPARSE_POINT)) {
            if (Log) LogW(L"[缓存] 拒绝接管 %s：归档区 %s 是联接", Src, Dst);
            RememberLink(Name, Src, Dst, FALSE);
            return FALSE;
        }
        if (!SbgDirTrustedOwner(Dst)) {
            if (Log) LogW(L"[缓存] 拒绝接管 %s：归档区 %s 的属主不是 SYSTEM/Administrators（可能是预置目录）",
                          Src, Dst);
            RememberLink(Name, Src, Dst, FALSE);
            return FALSE;
        }

        left = MoveDirContents(Src, Dst);
        if (left) {
            if (Log) LogW(L"[缓存] %s 有 %d 项并进归档区失败，本次保持原状", Src, left);
            RememberLink(Name, Src, Dst, FALSE);
            return FALSE;
        }
        /* 归档区那份是原装的，DACL 也从它身上取（原位新建的目录只有继承来的宽松 ACL） */
        GetNamedSecurityInfoW((LPWSTR)Dst, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              NULL, NULL, NULL, NULL, &sdAcl);
        if (!RemoveDirectoryW(Src)) {
            if (Log) LogW(L"[缓存] %s 已并空但删不掉（错误 %lu），下次开机再试", Src, GetLastError());
            if (sdAcl) LocalFree(sdAcl);
            RememberLink(Name, Src, Dst, FALSE);
            return FALSE;
        }
        CreateDirectoryW(Src, NULL);
        if (sdAcl) {
            /* v2.82（G7）：SetFileSecurityW 的返回值必须看。失败就意味着原位目录
               停在继承来的宽松 ACL 上，此时建联接等于把"可被别人替换内容"的
               目录挂到验签库位置。失败就回滚（把空目录删掉，保持原状）。 */
            if (!SetFileSecurityW(Src, DACL_SECURITY_INFORMATION, sdAcl)) {
                DWORD eAcl = GetLastError();
                LocalFree(sdAcl);
                RemoveDirectoryW(Src);
                if (Log) LogW(L"[缓存] %s 收紧 ACL 失败（错误 %lu），放弃本次接管", Src, eAcl);
                RememberLink(Name, Src, Dst, FALSE);
                return FALSE;
            }
            LocalFree(sdAcl);
        }
        if (!CreateJunction(Src, Dst)) {
            DWORD e3 = GetLastError();
            if (Log) LogW(L"[缓存] %s 合并后建联接失败（错误 %lu），原位已重建为空目录", Src, e3);
            RememberLink(Name, Src, Dst, FALSE);
            return FALSE;
        }
        RememberLink(Name, Src, Dst, TRUE);
        if (Log) LogW(L"[缓存] 已合并并接管 %s -> %s", Src, Dst);
        return TRUE;
    }

    allowQ = !QueueDoneHas(Src);
    GetNamedSecurityInfoW((LPWSTR)Src, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                          NULL, NULL, NULL, NULL, &sd);
    MakeParentDir(Dst);

    if (MoveFileExW(Src, Dst, 0)) {
        if (!CreateDirectoryW(Src, NULL)) {
            MoveFileExW(Dst, Src, 0);
            if (sd) LocalFree(sd);
            RememberLink(Name, Src, Dst, FALSE);
            return FALSE;
        }
        if (sd) {
            /* v2.82（G7）：ACL 收紧失败就不建联接（否则悬着一个宽松可写目录） */
            if (!SetFileSecurityW(Src, DACL_SECURITY_INFORMATION, sd)) {
                DWORD eAcl = GetLastError();
                LocalFree(sd);
                RemoveDirectoryW(Src);
                MoveFileExW(Dst, Src, 0);
                if (Log) LogW(L"[缓存] %s 收紧 ACL 失败（错误 %lu），已回滚", Src, eAcl);
                RememberLink(Name, Src, Dst, FALSE);
                return FALSE;
            }
            LocalFree(sd);
        }
        if (!CreateJunction(Src, Dst)) {
            DWORD e2 = GetLastError();

            RemoveDirectoryW(Src);
            MoveFileExW(Dst, Src, 0);          /* 回滚，绝不留“目录消失”的现场 */
            if (Log) LogW(L"[缓存] 建联接失败，已回滚 %s（错误 %lu）", Src, e2);
            RememberLink(Name, Src, Dst, FALSE);
            return FALSE;
        }
        RememberLink(Name, Src, Dst, TRUE);
        ClearPendingUnder(Src);
        if (Log) LogW(L"[缓存] 接管 %s -> %s（当时无人占用）", Src, Dst);
        return TRUE;
    }

    if (sd) { LocalFree(sd); sd = NULL; }
    eRename = GetLastError();          /* rename 失败的真实原因（目录被占用通常是 5） */

    if (allowQ) {
        /* 被占用：交给 smss 在下次开机、服务启动之前改名。源目录里一个文件都不动。
           v2.81：先查队列里有没有同一对，避免每次服务重启都追加一份。 */
        if (QueueHasRename(Src)) {
            if (Log) LogW(L"[缓存] %s 已在下次开机的改名队列里，本次不再重复登记", Src);
        } else if (MoveFileExW(Src, Dst, MOVEFILE_DELAY_UNTIL_REBOOT)) {
            QueueDoneAdd(Src);
            RememberLink(Name, Src, Dst, FALSE);
            if (Log) LogW(L"[缓存] %s 正被系统占用（rename 错误 %lu），已排进下次开机改名队列，开机后自动补联接",
                          Src, eRename);
            return FALSE;
        } else if (Log) {
            LogW(L"[缓存] %s 既搬不动也排不进队列（rename 错误 %lu，排队错误 %lu），保持原状",
                  Src, eRename, GetLastError());
        }
    }
    RememberLink(Name, Src, Dst, FALSE);
    return FALSE;
}

static void EnsureSubDir(const wchar_t* Root, const wchar_t* Sub)
{
    wchar_t p[SBG_MAX_PATH];
    _snwprintf_s(p, ARRAYSIZE(p), _TRUNCATE, L"%s\\%s", Root, Sub);
    CreateDirectoryW(p, NULL);
}

/* 系统级缓存目录：路径写死，只能靠 junction。
   Prefetch 与 WER 报告队列也算"缓存/临时"：前者是启动预读痕迹，后者是崩溃报告暂存，
   都是越用越大、可随时清掉的东西。Windows\Installer 故意不接管——
   MSI 修复/卸载会校验缓存包的真实路径，被换成联接后常出现 1612/1613 修复失败。 */
static void LinkSystemCaches(BOOL Log)
{
    static const wchar_t* kSrc[] = {
        L"%SystemRoot%\\Temp",
        L"%SystemRoot%\\SoftwareDistribution\\Download",
        L"%SystemRoot%\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization",
        L"%SystemRoot%\\ServiceProfiles\\LocalService\\AppData\\Local\\FontCache",
        L"%SystemRoot%\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\INetCache",
        L"%SystemRoot%\\Prefetch",
        L"%ProgramData%\\Microsoft\\Windows\\WER",
        /* v2.74l：这三条原来归 install\redirect.ps1 管，实测在测试机上是普通目录
           ——历史某次 -Undo 还原后没重建，而 redirect.ps1 并不随客户端装进
           C:\Program Files\SbgBaselineGuard，现场根本补不了，于是日志继续往 C 盘堆
           （实测 Windows\Logs 7.3MB、System32\LogFiles 28.4MB）。
           现在归服务独家接管：开机自愈、有占用就排队到重启后（JunctionInPlace 原有逻辑），
           脚本侧对应条目降级为 $legacy，只负责卸载时还原旧装。 */
        L"%SystemRoot%\\Logs",
        L"%SystemRoot%\\System32\\LogFiles",
        /* v2.74n：%SystemRoot%\debug 从接管名单里撤掉，原因不是"太难"，而是**不可能**。
           这个目录里常驻一个 C:\Windows\debug\PASSWD.LOG，它是系统自己在用（实测
           Remove-Item 直接报"被另一个进程使用"），所以目录永远清不空、junction 永远建不起来。
           v2.74l 把它放进名单后，实测每次轮询都走一遍 JunctionInPlace →
           "有 1 项被占用，已排队重启后删除" → 重启后 PASSWD.LOG 又在 → 下一轮继续排队，
           结果就是：永远接不了管 + 每 5 分钟一条假承诺日志 + PendingFileRenameOperations 越堆越长。
           这里撤掉，脚本侧 $legacy 仍保留该条目，卸载时照旧能还原旧装。 */
    };
    static const wchar_t* kLeaf[] = {
        L"WindowsTemp", L"WU-Download", L"DeliveryOptimization", L"FontCache", L"INetCache-LS",
        L"Prefetch", L"WER", L"WindowsLogs", L"LogFiles",
    };
    ULONG i;

    /* v2.82（G7）：Sys 与它下面每个归档叶子都改用窄 ACL。
       C:\SbgData 本身仍按 EnsureDirAcl 给"普通用户可写"（历史语义不变，托盘/面板
       与旧脚本都依赖它），但**承载归档数据的 Sys 树**不能继承那份 BU 可写 ——
       否则本地用户可预置目录/文件，被合并流程搬成正式内容。 */
    {
        wchar_t sysdir[SBG_MAX_PATH];
        _snwprintf_s(sysdir, ARRAYSIZE(sysdir), _TRUNCATE, L"%s\\Sys", gCacheRoot);
        EnsureDirAclTrusted(sysdir);
    }
    for (i = 0; i < ARRAYSIZE(kSrc); i++) {
        wchar_t src[SBG_MAX_PATH], dst[SBG_MAX_PATH], root[SBG_MAX_PATH];

        if (!ExpandEnvironmentStringsW(kSrc[i], src, ARRAYSIZE(src))) continue;
        _snwprintf_s(root, ARRAYSIZE(root), _TRUNCATE, L"%s\\Sys", gCacheRoot);
        _snwprintf_s(dst, ARRAYSIZE(dst), _TRUNCATE, L"%s\\%s", root, kLeaf[i]);
        TryLinkDir(src, dst, kLeaf[i], Log);
        EnsureDirAclTrusted(dst);          /* v2.82（G7）：不可继承 BU 写 */
    }

    /* v2.81（E131）：**验签目录库（catroot2 / CatRoot）纳入重定向**。

       机制事实（CryptoAPI）：每次签名校验（WinVerifyTrust / 驱动安装 / Windows
       更新装包 / 应用自校验），CryptoAPI 都会把自己的目录库当缓存写：正常情况写
       *.db 与 *.cat，出错时写 dberr.txt。密封模式下这些写必然被拒（错误 19 =
       STATUS_MEDIA_WRITE_PROTECTED，dberr.txt 里就是 0x13），于是形成最热的一条闭环：
        验签 → 写库失败 → 结果没缓存下来 → 下一个进程再验一遍 → 再失败。
       实测（VM 2026-12-28 开机 100 秒窗口）：CatRoot / catroot2 相关拒绝占全部
       拒绝的绝大多数，单分钟拒 147 次，是"开机头两分钟很卡"的主要放大器之一。

       改法：把这两个目录也搬到 cacheroot\Sys 下、原位留联接，写就落在不受保护的
       归档区，缓存能正常落盘。**必须用 TryLinkDirLive**：这两个库里 CryptSvc
       正开着句柄，JunctionInPlace 的"先清空源目录"等于拆库重建，不能用在活目录上。 */
    {
        static const wchar_t* kLiveSrc[] = {
            L"%SystemRoot%\\System32\\catroot2",
            L"%SystemRoot%\\System32\\CatRoot",
        };
        static const wchar_t* kLiveLeaf[] = {
            L"catroot2", L"CatRoot",
        };
        wchar_t lroot[SBG_MAX_PATH];

        _snwprintf_s(lroot, ARRAYSIZE(lroot), _TRUNCATE, L"%s\\Sys", gCacheRoot);
        for (i = 0; i < ARRAYSIZE(kLiveSrc); i++) {
            wchar_t src[SBG_MAX_PATH], dst[SBG_MAX_PATH];

            if (!ExpandEnvironmentStringsW(kLiveSrc[i], src, ARRAYSIZE(src))) continue;
            _snwprintf_s(dst, ARRAYSIZE(dst), _TRUNCATE, L"%s\\%s", lroot, kLiveLeaf[i]);
            TryLinkDirLive(src, dst, kLiveLeaf[i], Log);
            EnsureDirAclTrusted(dst);      /* v2.82（G7）：验签库归档区同样不给 BU 写 */
        }
    }
}

/* 每个用户 profile 的 INetCache 与 Explorer（缩略图/图标缓存） */
static void LinkUserCaches(BOOL Log)
{
    HKEY hl;
    DWORD i = 0;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
                      0, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &hl) != ERROR_SUCCESS) return;

    for (;;) {
        wchar_t sid[128], sub[256], prof[SBG_MAX_PATH];
        wchar_t src[SBG_MAX_PATH], dst[SBG_MAX_PATH], name[160];
        DWORD cch = ARRAYSIZE(sid);

        if (RegEnumKeyExW(hl, i++, sid, &cch, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        if (wcschr(sid, L'_')) continue;
        if (_wcsnicmp(sid, L"S-1-5-21", 8) != 0 && _wcsnicmp(sid, L"S-1-12-", 7) != 0) continue;

        _snwprintf_s(sub, ARRAYSIZE(sub), _TRUNCATE,
                     L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\%s", sid);
        if (!RegGetSz(HKEY_LOCAL_MACHINE, sub, L"ProfileImagePath", prof, ARRAYSIZE(prof)) || !prof[0])
            continue;
        if (!PathIsDir(prof)) continue;

        /* 用户临时目录也变成联接：只改 HKU\Environment 只能管新进程，
           写死 %LOCALAPPDATA%\Temp 的老程序照样往 C 盘用户目录堆。
           RedirectUserEnvs 改环境变量管新进程，这里再做联接管写死路径的老程序，
           两条路都指向同一处。 */
        _snwprintf_s(src, ARRAYSIZE(src), _TRUNCATE,
                     L"%s\\AppData\\Local\\Temp", prof);
        _snwprintf_s(dst, ARRAYSIZE(dst), _TRUNCATE, L"%s\\Users\\%s\\Temp", gCacheRoot, sid);
        _snwprintf_s(name, ARRAYSIZE(name), _TRUNCATE, L"%s_TempDir", sid);
        TryLinkDir(src, dst, name, Log);

        _snwprintf_s(src, ARRAYSIZE(src), _TRUNCATE,
                     L"%s\\AppData\\Local\\Microsoft\\Windows\\INetCache", prof);
        _snwprintf_s(dst, ARRAYSIZE(dst), _TRUNCATE, L"%s\\Users\\%s\\INetCache", gCacheRoot, sid);
        _snwprintf_s(name, ARRAYSIZE(name), _TRUNCATE, L"%s_INetCache", sid);
        TryLinkDir(src, dst, name, Log);

        _snwprintf_s(src, ARRAYSIZE(src), _TRUNCATE,
                     L"%s\\AppData\\Local\\Microsoft\\Windows\\Explorer", prof);
        _snwprintf_s(dst, ARRAYSIZE(dst), _TRUNCATE, L"%s\\Users\\%s\\Explorer", gCacheRoot, sid);
        _snwprintf_s(name, ARRAYSIZE(name), _TRUNCATE, L"%s_Explorer", sid);
        TryLinkDir(src, dst, name, Log);
    }
    RegCloseKey(hl);
}

/* 卸载/关闭时把所有联接还原：删联接、内容搬回原位 */
static void RestoreLinks(void)
{
    HKEY k;
    wchar_t names[64][96];
    DWORD n = 0, i, idx = 0;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Links", 0,
                      KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) return;
    for (;;) {
        wchar_t name[96];
        DWORD cch = ARRAYSIZE(name);
        if (n >= ARRAYSIZE(names)) break;
        if (RegEnumValueW(k, idx++, name, &cch, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        wcsncpy_s(names[n++], ARRAYSIZE(names[0]), name, _TRUNCATE);
    }
    RegCloseKey(k);

    for (i = 0; i < n; i++) {
        wchar_t val[SBG_MAX_PATH * 2 + 8], src[SBG_MAX_PATH], dst[SBG_MAX_PATH];
        wchar_t* bar;

        /* '?' 前缀 = 上次没接管成功的展示记录，没有现场要还原 */
        if (names[i][0] == L'?') {
            RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Links", names[i]);
            continue;
        }
        if (!RegGetSz(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Links", names[i], val, ARRAYSIZE(val)))
            continue;
        bar = wcschr(val, L'|');
        if (!bar) continue;
        *bar = 0;
        wcsncpy_s(src, ARRAYSIZE(src), val, _TRUNCATE);
        wcsncpy_s(dst, ARRAYSIZE(dst), bar + 1, _TRUNCATE);

        if (PathIsReparse(src)) {
            /* 优先只拆联接标记（目录留在原位）：这样不需要父目录的 DELETE_CHILD */
            BOOL cleared = RemoveJunction(src);

            if (!cleared) cleared = RemoveDirectoryW(src);
            /* v2.82（G10，外审 GPT 第⑥条）：拆联接失败必须**立刻停手**。
               旧实现不管拆没拆成都往下走：CreateDirectoryW + MoveDirContents(dst, src)。
               如果 src 仍然是联接，MoveDirContents(dst, src) 等于把归档区的内容
               搬回它自己（dst -> src 经联接又指回 dst），随后 SbgMergeMove 在
               "同名文件"分支里把归档副本删掉重搬 —— 真实数据丢失路径。
               现在的口径：没拆掉就保留记录、下次再试，绝不进合并分支。 */
            if (!cleared || PathIsReparse(src)) {
                LogW(L"[缓存] 还原失败：%s 的联接拆不掉（错误 %lu），保留记录下次再试", src, GetLastError());
                continue;                     /* 不删记录、不合并 */
            }
            if (PathIsDir(dst)) {
                int fail;

                CreateDirectoryW(src, NULL);
                fail = MoveDirContents(dst, src);
                if (fail) {
                    /* 搬不完整：保留记录，下一轮再搬（归档区那份还在，不会丢） */
                    LogW(L"[缓存] 还原不完整，%d 项没搬回，保留记录：%s", fail, src);
                    continue;
                }
                LogW(L"[缓存] 已还原 %s", src);
            }
            RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Links", names[i]);
            continue;
        }
        /* 不是联接：说明本来就没接管成功（或已被别人还原），清掉展示记录即可 */
        RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Links", names[i]);
    }
}

/* v2.74n：**永不可能被接管的目录**，登记在这里就不再重试。

   实测结论（测试机）：C:\Windows\debug 里常驻一个 PASSWD.LOG，它被系统自己全程占用，
   连维护模式下 Remove-Item 都报"被另一个进程使用"，目录永远清不空 → junction 永远建不起来。
   只把 WindowsDebug 从 LinkSystemCaches 的名单里删掉还不够：注册表里那条
   '?WindowsDebug'（"已登记、未接管"）会被 RetryLinkPending 每 5 分钟捡起来重试一次，
   于是日志每轮刷两行"已排队重启后删除，下次启动接管"（这句承诺永远不会兑现），
   而且每轮都往 PendingFileRenameOperations 里追加同样的删除项。
   这里给它一个明确的"放弃"结论：入口直接清掉，不留假承诺、不再排删除。 */
static const wchar_t* kNeverLink[] = {
    L"\\Windows\\debug",
};

static BOOL SbgLinkNever(const wchar_t* Src)
{
    ULONG i;

    if (!Src || !Src[0]) return FALSE;
    /* v2.81（E131）：改用公共后缀比较 PathHasSuffix，与 IsLiveCache 共用一套规则。 */
    for (i = 0; i < ARRAYSIZE(kNeverLink); i++)
        if (PathHasSuffix(Src, kNeverLink[i])) return TRUE;
    return FALSE;
}

/* 定期重试上次没接管成功的目录（注册表里 '?' 前缀的记录）。
   占用它的进程/服务退出之后就能就地接管，不必等到重启。 */
static void RetryLinkPending(void)
{
    HKEY k;
    wchar_t names[16][96];
    DWORD n = 0, i, idx = 0;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Links", 0,
                      KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) return;
    for (;;) {
        wchar_t nm[96];
        DWORD cch = ARRAYSIZE(nm);

        if (n >= ARRAYSIZE(names)) break;
        if (RegEnumValueW(k, idx++, nm, &cch, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        if (nm[0] == L'?') wcsncpy_s(names[n++], ARRAYSIZE(names[0]), nm, _TRUNCATE);
    }
    RegCloseKey(k);

    for (i = 0; i < n; i++) {
        wchar_t val[SBG_MAX_PATH * 2 + 8], src[SBG_MAX_PATH], dst[SBG_MAX_PATH];
        wchar_t* bar;

        if (!RegGetSz(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Links", names[i], val, ARRAYSIZE(val)))
            continue;
        bar = wcschr(val, L'|');
        if (!bar) continue;
        *bar = 0;
        wcsncpy_s(src, ARRAYSIZE(src), val, _TRUNCATE);
        wcsncpy_s(dst, ARRAYSIZE(dst), bar + 1, _TRUNCATE);
        if (SbgLinkNever(src)) {
            /* 已证实不可能接管：把"未接管"登记清掉，只留一条结论，之后不再重试 */
            RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Links", names[i]);
            LogW(L"[缓存] %s 内有系统常驻占用文件，判定为不可接管，已停止重试（不再排删除、不再提示）", src);
            continue;
        }
        /* v2.81（E131）：活目录（catroot2 / CatRoot）每轮开机只试一次。
           它们平时被 CryptSvc 开着句柄，5 分钟一轮的重试除了每轮刷两行日志、
           什么也做不成。真正的接管点是"开机那一刻"：PendingFileRenameOperations
           由 smss 在任何服务起来之前处理，服务随后在空位补联接。
           v2.82（G11，外审 Gemini P1-1）：打标必须放在 TryLinkDirLive **之后**。
           它内部写着 allowQ = !QueueDoneHas(Src)，先 QueueDoneAdd 就等于把
           "被占用时排进下次开机改名队列"那段整块变成死代码（allowQ 恒 FALSE），
           表现就是 catroot2 永远接管不上、日志每轮一句"保持原状"。
           所以改成：先试一次，失败了再打标节流。 */
        if (IsLiveCache(src)) {
            if (QueueDoneHas(src)) continue;
            if (!TryLinkDirLive(src, dst, names[i] + 1, TRUE))
                QueueDoneAdd(src);
        } else {
            TryLinkDir(src, dst, names[i] + 1, TRUE);
        }
    }
}

/* 写每个已存在用户的 TEMP/TMP：直接操作 HKU\<SID>\Environment，不需要登录令牌 */
static void RedirectUserEnvs(void)
{
    HKEY hu;
    DWORD i = 0;
    wchar_t sid[128];

    if (RegOpenKeyExW(HKEY_USERS, NULL, 0, KEY_ENUMERATE_SUB_KEYS, &hu) != ERROR_SUCCESS) return;
    for (;;) {
        DWORD cch = ARRAYSIZE(sid);
        wchar_t sub[160], dir[SBG_MAX_PATH + 96];

        if (RegEnumKeyExW(hu, i++, sid, &cch, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        /* 跳过 xxx_Classes（Software\Classes 的挂载键）、.DEFAULT 等镜像键：
           它们不是用户，改了只会在 C:\SbgData 下留一堆空目录 */
        if (wcschr(sid, L'_')) continue;
        if (sid[0] != L'S' || sid[1] != L'-') continue;
        /* 服务账户（SYSTEM / LocalService / NetworkService）与普通用户一视同仁：
           它们的 HKU Environment 会覆盖机器级设置，不单独改就仍写旧目录 */
        if (_wcsnicmp(sid, L"S-1-5-18", 8) != 0 && _wcsnicmp(sid, L"S-1-5-19", 8) != 0 &&
            _wcsnicmp(sid, L"S-1-5-20", 8) != 0 && _wcsnicmp(sid, L"S-1-5-21", 8) != 0 &&
            _wcsnicmp(sid, L"S-1-12-", 7) != 0) continue;
        _snwprintf_s(dir, ARRAYSIZE(dir), _TRUNCATE, L"%s\\Users\\%s\\Temp", gCacheRoot, sid);
        EnsureDirAclSid(dir, sid);
        _snwprintf_s(sub, ARRAYSIZE(sub), _TRUNCATE, L"%s\\Environment", sid);

        /* 首次改之前把用户原值备份下来（已经是我们的路径就不备份，避免自我污染） */
        {
            wchar_t cur[SBG_MAX_PATH], nv[SBG_MAX_PATH], bname[192];
            size_t rootLen = wcslen(gCacheRoot);

            if (RegGetSz(HKEY_USERS, sub, L"TEMP", cur, ARRAYSIZE(cur)) && cur[0] &&
                !(rootLen && _wcsnicmp(cur, gCacheRoot, rootLen) == 0)) {
                _snwprintf_s(bname, ARRAYSIZE(bname), _TRUNCATE, L"%s_TEMP", sid);
                RegSetSz(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Users", bname, cur, REG_SZ);
                if (RegGetSz(HKEY_USERS, sub, L"TMP", nv, ARRAYSIZE(nv)) && nv[0]) {
                    _snwprintf_s(bname, ARRAYSIZE(bname), _TRUNCATE, L"%s_TMP", sid);
                    RegSetSz(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Users", bname, nv, REG_SZ);
                }
            }
        }

        RegSetSz(HKEY_USERS, sub, L"TEMP", dir, REG_EXPAND_SZ);
        RegSetSz(HKEY_USERS, sub, L"TMP",  dir, REG_EXPAND_SZ);
    }
    RegCloseKey(hu);
}

/* 还原每个用户/服务账户的 TEMP/TMP（备份在 SBG_BAK_KEY\Users） */
static void RestoreUserEnvs(void)
{
    HKEY k;
    /* v2.51（E42）：原来 wchar_t names[64][192] 摆在栈上 —— 24 KB。
       加上同函数后面 val[SBG_MAX_PATH]、以及调用链上的其它缓冲，
       /analyze 量出这个函数 26,560 字节栈，已经接近常规 1 MB 栈的安全水位。
       改堆分配；顺便把"同名最大 64 个用户"的隐含上限写死成常量。 */
    enum { SBG_MAX_USERS = 64, SBG_USER_NAME = 192 };
    wchar_t (*names)[SBG_USER_NAME];
    DWORD n = 0, idx = 0, i;

    names = (wchar_t(*)[SBG_USER_NAME])HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                 (SIZE_T)SBG_MAX_USERS * SBG_USER_NAME * sizeof(wchar_t));
    if (!names) return;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Users", 0,
                      KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) {
        HeapFree(GetProcessHeap(), 0, names);
        return;
    }
    for (;;) {
        wchar_t name[SBG_USER_NAME];
        DWORD cch = ARRAYSIZE(name);
        if (n >= SBG_MAX_USERS) break;
        if (RegEnumValueW(k, idx++, name, &cch, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        wcsncpy_s(names[n++], SBG_USER_NAME, name, _TRUNCATE);
    }
    RegCloseKey(k);

    for (i = 0; i < n; i++) {
        wchar_t val[SBG_MAX_PATH], sub[256], var[8];
        wchar_t* p = wcsrchr(names[i], L'_');

        if (!p) continue;
        wcsncpy_s(var, ARRAYSIZE(var), p + 1, _TRUNCATE);
        if (!RegGetSz(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Users", names[i], val, ARRAYSIZE(val)) ||
            !val[0]) continue;
        *p = 0;                                  /* 截成 SID */
        _snwprintf_s(sub, ARRAYSIZE(sub), _TRUNCATE, L"%s\\Environment", names[i]);
        RegSetSz(HKEY_USERS, sub, var, val, REG_EXPAND_SZ);
        *p = L'_';
        RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Users", names[i]);
    }
    HeapFree(GetProcessHeap(), 0, names);
}

static void RestoreCacheRedirect(void)
{
    wchar_t v[SBG_MAX_PATH];

    RestoreLinks();
    RestoreUserEnvs();

    if (RegGetSz(HKEY_LOCAL_MACHINE, SBG_BAK_KEY, L"OrigTemp", v, ARRAYSIZE(v)) && v[0])
        RegSetSz(HKEY_LOCAL_MACHINE, SBG_ENV_KEY, L"TEMP", v, REG_EXPAND_SZ);
    if (RegGetSz(HKEY_LOCAL_MACHINE, SBG_BAK_KEY, L"OrigTmp", v, ARRAYSIZE(v)) && v[0])
        RegSetSz(HKEY_LOCAL_MACHINE, SBG_ENV_KEY, L"TMP", v, REG_EXPAND_SZ);
    RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Google\\Chrome", L"DiskCacheDir");
    RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Edge", L"DiskCacheDir");
    BroadcastEnvChange();
}

static void ApplyCacheRedirect(BOOL Log)
{
    wchar_t key[SBG_MAX_PATH + 32];
    wchar_t path[SBG_MAX_PATH + 96];
    wchar_t orig[SBG_MAX_PATH];

    if (!gCacheOn) {
        if (gCacheAppliedOn) {
            RestoreCacheRedirect();
            gCacheAppliedOn = FALSE;
            gCacheApplied[0] = 0;
            if (Log) LogW(L"[缓存] 重定向已关闭，机器 TEMP/TMP 已还原为系统原值");
        }
        return;
    }

    _snwprintf_s(key, ARRAYSIZE(key), _TRUNCATE, L"%s|on", gCacheRoot);
    if (gCacheAppliedOn && _wcsicmp(gCacheApplied, key) == 0) return;

    /* 1) 目录骨架：根 / Temp / Users / Cache */
    EnsureDirAcl(gCacheRoot);
    EnsureCacheRootGuard(gCacheRoot);   /* v2.82b：先落"不许删子项"，再往下铺骨架 */
    _snwprintf_s(path, ARRAYSIZE(path), _TRUNCATE, L"%s\\Temp", gCacheRoot);
    EnsureDirAcl(path);
    _snwprintf_s(path, ARRAYSIZE(path), _TRUNCATE, L"%s\\Users", gCacheRoot);
    EnsureDirAcl(path);
    _snwprintf_s(path, ARRAYSIZE(path), _TRUNCATE, L"%s\\Cache", gCacheRoot);
    EnsureDirAcl(path);

    /* 2) 第一次开启前备份系统原值，之后不再覆盖（否则备份会被自己的值污染） */
    if (!RegGetSz(HKEY_LOCAL_MACHINE, SBG_BAK_KEY, L"OrigTemp", orig, ARRAYSIZE(orig)) || !orig[0]) {
        if (RegGetSz(HKEY_LOCAL_MACHINE, SBG_ENV_KEY, L"TEMP", orig, ARRAYSIZE(orig)))
            RegSetSz(HKEY_LOCAL_MACHINE, SBG_BAK_KEY, L"OrigTemp", orig, REG_SZ);
    }
    if (!RegGetSz(HKEY_LOCAL_MACHINE, SBG_BAK_KEY, L"OrigTmp", orig, ARRAYSIZE(orig)) || !orig[0]) {
        if (RegGetSz(HKEY_LOCAL_MACHINE, SBG_ENV_KEY, L"TMP", orig, ARRAYSIZE(orig)))
            RegSetSz(HKEY_LOCAL_MACHINE, SBG_BAK_KEY, L"OrigTmp", orig, REG_SZ);
    }

    /* 3) 机器级 TEMP/TMP + 本进程环境（子进程继承） */
    _snwprintf_s(path, ARRAYSIZE(path), _TRUNCATE, L"%s\\Temp", gCacheRoot);
    RegSetSz(HKEY_LOCAL_MACHINE, SBG_ENV_KEY, L"TEMP", path, REG_EXPAND_SZ);
    RegSetSz(HKEY_LOCAL_MACHINE, SBG_ENV_KEY, L"TMP",  path, REG_EXPAND_SZ);
    SetEnvironmentVariableW(L"TEMP", path);
    SetEnvironmentVariableW(L"TMP",  path);

    /* 4) 每个已存在用户的 TEMP/TMP */
    RedirectUserEnvs();

    /* 5) 浏览器缓存改道（企业策略，用户改不动） */
    _snwprintf_s(path, ARRAYSIZE(path), _TRUNCATE, L"%s\\Cache\\Chrome", gCacheRoot);
    EnsureDirAcl(path);
    RegSetSz(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Google\\Chrome", L"DiskCacheDir", path, REG_SZ);
    _snwprintf_s(path, ARRAYSIZE(path), _TRUNCATE, L"%s\\Cache\\Edge", gCacheRoot);
    EnsureDirAcl(path);
    RegSetSz(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Edge", L"DiskCacheDir", path, REG_SZ);

    /* 6) 整机缓存目录：junction 接管。这些路径是写死在程序里的，
          改环境变量对它们无效，只能把目录本身换掉 */
    SweepBackLinks(Log);          /* v2.81：先拆掉指回系统树的链接，再谈接管 */
    LinkSystemCaches(Log);
    LinkUserCaches(Log);

    BroadcastEnvChange();
    gCacheAppliedOn = TRUE;
    wcsncpy_s(gCacheApplied, ARRAYSIZE(gCacheApplied), key, _TRUNCATE);
    if (Log) LogW(L"[缓存] 临时文件与缓存已重定向到 %s（机器+用户/服务 TEMP、Chrome/Edge、系统缓存目录联接）", gCacheRoot);
}

/*---------------------------- 安装模式（按镜像名限时放行）----------------*/
static void LoadInstallRules(void)
{
    FILE* f;
    wchar_t line[256];
    LONGLONG now = (LONGLONG)time(NULL);

    _snwprintf_s(gInstFile, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, INSTALL_FILE);
    gRuleCount = 0;
    f = _wfopen(gInstFile, L"r, ccs=UTF-8");
    if (!f) return;
    while (fgetws(line, 256, f)) {
        wchar_t* bar;
        size_t n = wcslen(line);
        LONGLONG exp;
        while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r' || line[n - 1] == L' ')) line[--n] = 0;
        if (n == 0 || line[0] == L'#') continue;
        bar = wcschr(line, L'|');
        if (!bar) continue;
        *bar++ = 0;
        if (gRuleCount >= ARRAYSIZE(gRules)) break;
        exp = _wtoi64(bar);
        if (exp <= now) continue;
        wcsncpy_s(gRules[gRuleCount].Image, SBG_MAX_IMG, line, _TRUNCATE);
        gRules[gRuleCount].Expire = exp;
        LogW(L"安装模式生效：%s（剩余 %lld 分钟）", gRules[gRuleCount].Image, (exp - now) / 60);
        gRuleCount++;
    }
    fclose(f);
}

static BOOL InstallModeAllows(const wchar_t* imagePath)
{
    const wchar_t* base;
    ULONG i;
    LONGLONG now = (LONGLONG)time(NULL);
    if (gRuleCount == 0 || !imagePath || !imagePath[0]) return FALSE;
    base = wcsrchr(imagePath, L'\\');
    base = base ? base + 1 : imagePath;
    for (i = 0; i < gRuleCount; i++) {
        if (gRules[i].Expire <= now) continue;
        /* v2.74j（B9）：规则带路径时按完整映像路径比，不再只看文件名。
           只给文件名的规则（`SbgCli install drvinst.exe 30`）保留按名字匹配，
           但补一道"必须由受信发布者签名"的门槛——否则任何目录下丢一个同名
           exe 就能白拿这段临时写权限。真要放行自制/未签名安装器，
           请给完整路径：`SbgCli install C:\path\setup.exe 30`。 */
        if (wcschr(gRules[i].Image, L'\\')) {
            if (_wcsicmp(gRules[i].Image, imagePath) == 0) return TRUE;
            continue;
        }
        if (_wcsicmp(gRules[i].Image, base) != 0) continue;
        {
            wchar_t signer[160];
            signer[0] = 0;
            if (SignerOfPathCached(imagePath, signer, ARRAYSIZE(signer)) && signer[0])
                return TRUE;
        }
        /* v2.74ab：这里原来是 `return FALSE` —— 一条"只给文件名"的规则没通过签名检查，
           就把整个函数结掉了，排在它后面的**精确路径规则永远轮不到**。典型场景：
           规则表里先是 `setup.exe`（顺手加的、未签名被拦），再是 `C:\x\setup.exe`
           （正规登记），结果正规那条也失效，用户只会看到"登记了还是被拦"。
           现在改成记一条日志后继续看后面的规则。 */
        LogW(L"[安装模式] 名字命中但映像未受信签名，跳过这条规则：%s（要放行请用完整路径登记）", imagePath);
    }
    return FALSE;
}

/* v2.51：清签名缓存统一走这里，持锁清零（原来是在三个地方直接 ZeroMemory）。 */
static void SigCacheFlush(void)
{
    AcquireSRWLockExclusive(&gSigLock);
    ZeroMemory(gSignCache, sizeof(gSignCache));
    ZeroMemory(gPathSign, sizeof(gPathSign));
    gSignCacheIdx = 0;
    ReleaseSRWLockExclusive(&gSigLock);
}

/* v2.51（E85）：判断"路径表变了没有"不能只比条数。改一条路径、条数不变时，
   旧逻辑认为没变，不下发，驱动里继续用旧路径 —— 配置写着保护 A，实际保护的是 B。
   这里算一遍路径表的 FNV-1a 摘要参与比较。 */
static ULONG PathsDigest(void)
{
    ULONG h = 2166136261u;
    ULONG i;
    AcquireSRWLockShared(&gPathLock);
    for (i = 0; i < gPathCount && i < SBG_MAX_PATHS; i++) {
        const wchar_t* s = gPaths[i];
        while (*s) { h = (h ^ (ULONG)(*s & 0xFFFF)) * 16777619u; s++; }
        h = (h ^ 0x7C) * 16777619u;      /* 分隔符，避免 "ab","c" 与 "a","bc" 同摘要 */
    }
    ReleaseSRWLockShared(&gPathLock);
    return h;
}

static void WatchFiles(void)
{
    if (FileStampChanged(gCfgFile, &gCfgTime)) {
        DWORD oldMode = gMode, oldTimeout = gTimeoutSeconds;
        ULONG oldDigest = PathsDigest();
        LoadConfig();
        /* CLI 改配置时会自己下发一次，这里只补发“值确实变了”的情况，避免日志重复刷 */
        if (gMode != oldMode || gTimeoutSeconds != oldTimeout || PathsDigest() != oldDigest) {
            PushDefaultPolicy();
            LogW(L"配置文件有改动，策略已重新下发");
        }
        ApplyCacheRedirect(TRUE);   /* cache / cacheroot / legacy 改了也要生效 */
        SigCacheFlush();
    }
    if (FileStampChanged(gSvFile, &gSvTime)) {
        LoadServicing();
        SigCacheFlush();
        LogW(L"[判定] 维护宿主名单已重载 %lu 条", gServicingCount);
    }
    if (FileStampChanged(gInstFile, &gInstTime)) {
        LoadInstallRules();
    }
    if (FileStampChanged(gWlFile, &gWlTime)) {
        LoadWhitelist();
    }
    if (FileStampChanged(gPubFile, &gPubTime)) {
        LoadPublishers();
        SigCacheFlush();                             /* 规则变了，签名缓存作废 */
    }
}

/* 启动时把时间戳对齐到当前文件，避免刚载入就被 WatchFiles 当成“有改动”重复下发 */
static void ResetStamp(const wchar_t* path, FILETIME* last)
{
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (GetFileAttributesExW(path, GetFileExInfoStandard, &fad)) {
        *last = fad.ftLastWriteTime;
    } else {
        last->dwLowDateTime = 0;
        last->dwHighDateTime = 0;
    }
}

/*---------------------------- 驱动 IOCTL ---------------------------------*/
/* 自愈：驱动设成按需加载（或开机时被别的过滤驱动抢先）时，服务自己把驱动拉起来。
   服务本身以 SYSTEM 跑，具备 START 权限；失败也不致命，下一轮继续试。
   v2.44：再加一条 fltmgr 的 FilterLoad —— 管理员 `fltmc unload SbgFilter` 之后
   SCM 里的服务状态会被置成 STOPPED，但用 StartServiceW 拉不起来（minifilter 必须
   经过 FilterLoad 才会注册到过滤管理器），所以先试 FilterLoad，再退回 SCM。 */
static BOOL FilterLoadByName(PCWSTR name)
{
    typedef HRESULT (WINAPI *PFN_FILTERLOAD)(LPCWSTR);
    HMODULE mod = LoadLibraryW(L"fltlib.dll");
    PFN_FILTERLOAD fn;
    HRESULT hr;

    if (!mod) return FALSE;
    fn = (PFN_FILTERLOAD)GetProcAddress(mod, "FilterLoad");
    if (!fn) { FreeLibrary(mod); return FALSE; }
    hr = fn(name);
    FreeLibrary(mod);
    return SUCCEEDED(hr);
}

static BOOL TryStartFilterService(void)
{
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE s;
    BOOL ok = FALSE;

    if (!m) return FALSE;
    s = OpenServiceW(m, L"SbgFilter", SERVICE_START | SERVICE_QUERY_STATUS);
    if (s) {
        if (StartServiceW(s, 0, NULL)) ok = TRUE;
        else if (GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) ok = TRUE;
        CloseServiceHandle(s);
    }
    CloseServiceHandle(m);
    return ok;
}

static BOOL DevOpen(void)
{
    if (gDev != INVALID_HANDLE_VALUE) return TRUE;
    gDev = CreateFileW(SBG_CTL_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    return (gDev != INVALID_HANDLE_VALUE);
}

static BOOL DevIoctl(DWORD code, void* in, DWORD inLen, void* out, DWORD outLen, DWORD* ret)
{
    DWORD br = 0;
    if (!DevOpen()) return FALSE;
    if (!DeviceIoControl(gDev, code, in, inLen, out, outLen, &br, NULL)) {
        if (ret) *ret = 0;
        return FALSE;
    }
    if (ret) *ret = br;
    return TRUE;
}

/*============================================================================
  系统封章（v2.11，对标 macOS 的 Signed System Volume）
  ---------------------------------------------------------------------------
  v2.10 那块"向 Windows 联络"整块撤掉了：不再向安全中心查询、不再写
  HKLM\SOFTWARE\SbgBaselineGuard\Wsc、更不调 wscRegisterSecurityProduct 把自己
  登记成杀软（那会让 Defender 自我关闭，等于用假防护换掉真防护）。跟 Windows
  之间只剩事件日志——那是本机审计记录，不是注册。

  换成 macOS 真正管用的那一招：系统封章。

    macOS：系统卷上每个文件的哈希递归汇总成 Merkle 树的根（seal），启动时
            和运行时比对，对不上就拒绝把数据交给读取方。
    这里 ：baseline.dat 里的每个系统核心二进制各算 SHA-256，逐条拼成
            "相对路径=当前哈希"，再整体做一次 SHA-256，作为封章根值。
            开机算一次、之后每 6 小时算一次，与 seal.txt 里存档的根值比。

  为什么两层都要有：驱动是"事前只读"，管的是"从现在起谁都别写"；封章是
  "事后检测"，管的是"已经把系统放过的那段时间里有没有被改过"——开机早期
  驱动还没加载、安全模式、WinPE 离线改盘，这些窗口只读拦不住，但改完后封章
  一定对不上。macOS 用只读系统卷 + SSV 两层，原因就是这个。
============================================================================*/
static ULONG gSealState = 0;       /* 0=未建立 1=完好 2=异常 */
static ULONG gSealItems = 0;
static ULONG gSealBad   = 0;
static BOOL  gSealNotified = FALSE;
static ULONG gSealBootAt = 0;      /* 服务启动时刻（GetTickCount），用来算 90 秒补抽样 */
static ULONG gSealLastSample = 0;
static ULONG gSealLastFull = 0;
static ULONG gSealSampleOff = 0;   /* 抽样偏移：每次往后挪 4 项，轮流覆盖 */
static BOOL  gSealSampled = FALSE;

static void RegSetDword(HKEY root, const wchar_t* sub, const wchar_t* name, DWORD v)
{
    HKEY k;
    if (RegCreateKeyExW(root, sub, 0, NULL, 0, KEY_SET_VALUE | KEY_WOW64_64KEY,
                        NULL, &k, NULL) != ERROR_SUCCESS) return;
    RegSetValueExW(k, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    RegCloseKey(k);
}

/* 事件源要先注册，否则事件日志里只会显示"来源未知"。
   消息表放在 SbgMsg.dll（和 exe 同目录），这样事件查看器能显示中文正文。 */
static void EnsureEventSource(void)
{
    wchar_t exe[MAX_PATH], dir[MAX_PATH], dll[MAX_PATH];
    const wchar_t* msgFile = NULL;
    HKEY k;
    DWORD disp = 0;

    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) return;
    msgFile = exe;
    if (wcscpy_s(dir, MAX_PATH, exe) == 0) {
        wchar_t* slash = wcsrchr(dir, L'\\');
        if (slash) {
            *slash = 0;
            _snwprintf_s(dll, MAX_PATH, _TRUNCATE, L"%s\\SbgMsg.dll", dir);
            if (GetFileAttributesW(dll) != INVALID_FILE_ATTRIBUTES) msgFile = dll;
        }
    }

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                        L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\SbgBaselineGuard",
                        0, NULL, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &k, &disp) != ERROR_SUCCESS)
        return;
    RegSetValueExW(k, L"EventMessageFile", 0, REG_EXPAND_SZ,
                   (const BYTE*)msgFile, (DWORD)((wcslen(msgFile) + 1) * sizeof(wchar_t)));
    {
        DWORD types = 0x7;    /* 错误 | 警告 | 信息 */
        RegSetValueExW(k, L"TypesSupported", 0, REG_DWORD, (const BYTE*)&types, sizeof(types));
    }
    RegCloseKey(k);
}

/* 写一条本机审计事件（1001 模式变更 / 1002 封章异常 / 1003 封章建立） */
static void SbgReportEvent(ULONG id, const wchar_t* body)
{
    HANDLE h;
    LPCWSTR ins;

    if (!body) return;
    EnsureEventSource();
    h = RegisterEventSourceW(NULL, L"SbgBaselineGuard");
    if (!h) return;
    ins = body;
    ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, (WORD)id, NULL, 1, 0, &ins, NULL);
    DeregisterEventSource(h);
    LogW(L"[审计] 事件 %lu：%s", id, body);
}

/* 模式一变就写一条；同一模式只写一次，避免刷日志 */
static void NotifyModeChange(BOOL Force)
{
    static BOOL  logged = FALSE;
    static ULONG lastMode = 0xFFFFFFFF;
    ULONG mode = (gEffMode != 0xFFFFFFFF) ? gEffMode : gMode;
    const wchar_t* msg;
    wchar_t body[512];

    if (!Force && logged && lastMode == mode) return;

    if (mode == SBG_MODE_SEALED) {
        msg = L"本机系统受保护目录已挂载为只读：第三方程序写入会返回 ERROR_WRITE_PROTECT(19)。"
              L"仅微软/厂商签名的系统维护宿主可写入；引导分区（ESP/FAT 小卷）为整卷零豁免，"
              L"密封态下任何签名都不放行，要改引导配置请切维护或审批模式。";
    } else if (mode == SBG_MODE_MAINTENANCE) {
        msg = L"系统基线保护器进入临时解锁：保护目录此刻可写，到期自动恢复只读。";
    } else if (mode == SBG_MODE_AUDIT) {
        msg = L"系统基线保护器进入审计模式：写入只记录，不拦截。";
    } else {
        msg = L"系统基线保护器进入审批模式：写入保护目录会挂起等待批准。";
    }
    _snwprintf_s(body, 512, _TRUNCATE, L"%s（当前模式码 %lu）", msg, mode);
    SbgReportEvent(1001, body);
    logged = TRUE;
    lastMode = mode;
}

/*============================ 分层封章（v2.12） ============================

  和 v2.11 的差别一句话：封章从"一串哈希再哈希一次"升级成三层的树，
  校验分成三档，成本按 macOS SSV 的路子后置到维护环节。

     ROOT    只比根值（在内存里用存档叶子重算，一个系统文件都不读）——开机用
     SAMPLE  根值 + 抽样 4 个文件的实际哈希——6 小时一次，轮流覆盖
     FULL    根值 + 全部文件的实际哈希——每月一次；临时解锁结束时也做一次

  封章文件现在同时存根值和叶子（收据）：
     seal=<根>  items=<n>  built=<unix>  full=<上次全量 Unix 秒>
     leaf=<哈希>|<相对路径>
  注册表里再存一份根值（Seal），和文件副本互相印证：单独改哪一边都对不上。
=========================================================================*/
#define SEAL_TIER_ROOT   0
#define SEAL_TIER_SAMPLE 1
#define SEAL_TIER_FULL   2

static SBG_MERKLE_LEAF gSealLeaf[SBG_MERKLE_MAX];      /* 存档里那一份叶子 */
static SBG_MERKLE_LEAF gSealLeafAct[SBG_MERKLE_MAX];   /* 现算出来的叶子 */

/* 读 seal.txt：根、条目数、构建时间、上次全量时间，顺带把叶子读出来 */
static BOOL ReadSealFile(const wchar_t* sealPath, wchar_t* seal, ULONG* items, LONGLONG* built,
                         LONGLONG* full, SBG_MERKLE_LEAF* leaf, ULONG cap, ULONG* leafCount)
{
    FILE* f;
    wchar_t line[512];

    if (seal) seal[0] = 0;
    if (items) *items = 0;
    if (built) *built = 0;
    if (full) *full = 0;
    if (leafCount) *leafCount = 0;
    else leaf = NULL;   /* v2.51（E38）：没有计数指针就等于没要叶子，
                           否则 leaf 非空、cap 非零时会去解引用空 leafCount */
    f = _wfopen(sealPath, L"r, ccs=UTF-8");
    if (!f) return FALSE;
    while (fgetws(line, 512, f)) {
        size_t n = wcslen(line);
        while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r' || line[n - 1] == L' ')) line[--n] = 0;
        if (_wcsnicmp(line, L"seal=", 5) == 0 && seal) wcsncpy_s(seal, 65, line + 5, _TRUNCATE);
        else if (_wcsnicmp(line, L"items=", 6) == 0 && items) *items = (ULONG)_wtoi(line + 6);
        else if (_wcsnicmp(line, L"built=", 6) == 0 && built) *built = _wtoi64(line + 6);
        else if (_wcsnicmp(line, L"full=", 5) == 0 && full) *full = _wtoi64(line + 5);
        else if (_wcsnicmp(line, L"leaf=", 5) == 0 && leaf && cap) {
            wchar_t* bar = wcschr(line + 5, L'|');
            if (bar && *leafCount < cap) {
                *bar = 0;
                wcsncpy_s(leaf[*leafCount].Hash, ARRAYSIZE(leaf[0].Hash), line + 5, _TRUNCATE);
                wcsncpy_s(leaf[*leafCount].Rel, ARRAYSIZE(leaf[0].Rel), bar + 1, _TRUNCATE);
                (*leafCount)++;
            }
        }
    }
    fclose(f);
    return seal && seal[0] != 0;
}

/* 维护窗审计（对标 SSV 更新期记录"这次到底动了什么"）：
   解锁窗口关闭时，先拿旧 seal.txt 里的叶子哈希跟现在实际文件比一遍，
   把窗口期内被改/被删的核心文件记进日志与事件日志，然后再重签封章。
   不阻断也不回滚——维护窗本来就是给人写东西的，但写完得留下凭据。 */
static SBG_MERKLE_LEAF gAuditLeaf[SBG_MERKLE_MAX];     /* 审计用的旧叶子，避免与校验线程抢 gSealLeaf */
/* 审计结果落注册表，面板详情页直接读，不用去翻日志 */
static void SealAuditPublish(ULONG changed, ULONG missing, const wchar_t* list)
{
    const wchar_t* K = L"SOFTWARE\\SbgBaselineGuard\\Seal";

    RegSetDword(HKEY_LOCAL_MACHINE, K, L"LastAuditAt", (DWORD)time(NULL));
    RegSetDword(HKEY_LOCAL_MACHINE, K, L"LastAuditChanged", changed + missing);
    RegSetSz(HKEY_LOCAL_MACHINE, K, L"LastAuditList", (list && list[0]) ? list : L"", REG_SZ);
}
static void SealAuditWindow(void)
{
    wchar_t sealPath[MAX_PATH], path[MAX_PATH], actual[65], old[65], body[900];
    wchar_t sample[5][260];
    const wchar_t* sysroot = _wgetenv(L"SystemRoot");
    ULONG cnt = 0, i, changed = 0, missing = 0, shown = 0;

    if (!sysroot) sysroot = L"C:\\Windows";
    _snwprintf_s(sealPath, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, SEAL_FILE);
    old[0] = 0;
    if (!ReadSealFile(sealPath, old, NULL, NULL, NULL, gAuditLeaf, SBG_MERKLE_MAX, &cnt) || cnt == 0) {
        LogW(L"[维护审计] 没有可比对的旧封章，跳过窗口期比对");
        return;
    }
    for (i = 0; i < cnt; i++) {
        BOOL hit = FALSE;
        _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\%s", sysroot, gAuditLeaf[i].Rel);
        if (!SbgSha256File(path, actual, 65)) { missing++; hit = TRUE; }
        else if (_wcsicmp(actual, gAuditLeaf[i].Hash) != 0) { changed++; hit = TRUE; }
        if (hit && shown < 5) {
            _snwprintf_s(sample[shown], 260, _TRUNCATE, L"%s%s", gAuditLeaf[i].Rel,
                         (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) ? L"(已删除)" : L"");
            shown++;
        }
    }

    if (changed == 0 && missing == 0) {
        LogW(L"[维护审计] 窗口期内 %lu 项核心文件一个没动（干净维护）", cnt);
        SbgReportEvent(1004, L"维护窗关闭：核心文件无改动");
        SealAuditPublish(0, 0, L"");
        return;
    }
    {
        wchar_t list[700] = L"";
        for (i = 0; i < shown; i++) {
            /* v2.51（E74）：5 条样本每条最长 259 字符，拼起来最多 1295，
               而 list 只有 700。wcscat_s 超长时返回 ERANGE 并**调用无效参数处理器**
               （Release 下 __invoke_watson 直接终止服务）—— 维护窗一关就崩。
               改成拼不下就停，剩下的用省略号表示。 */
            if (wcscat_s(list, ARRAYSIZE(list), sample[i]) != 0) break;
            if (i + 1 < shown) {
                if (wcscat_s(list, ARRAYSIZE(list), L"、") != 0) break;
            }
        }
        _snwprintf_s(body, 900, _TRUNCATE,
                     L"窗口期内 %lu 项核心文件被改动、%lu 项不在位：%s%s", changed, missing,
                     list, (changed + missing > shown) ? L" …" : L"");
        LogW(L"[维护审计] %s", body);
        SbgReportEvent(1004, body);
        SealAuditPublish(changed, missing, list);
    }
    LogW(L"[维护审计] 旧根封章 %s…（改动前的基准，重签前留档）", old);
}

/* 写 seal.txt（临时文件 + 原子替换，避免半截文件被读到） */
static BOOL WriteSealFile(const wchar_t* sealPath, const wchar_t* seal, ULONG items,
                          const SBG_MERKLE_LEAF* leaf, ULONG leafCount, LONGLONG fullAt)
{
    wchar_t tmp[MAX_PATH];
    FILE* f;
    BOOL ok;
    ULONG i;

    _snwprintf_s(tmp, MAX_PATH, _TRUNCATE, L"%s.tmp", sealPath);
    f = _wfopen(tmp, L"w, ccs=UTF-8");
    if (!f) return FALSE;
    fwprintf(f, L"# 系统封章 v2：叶子=文件哈希 中间层=目录聚合 根=seal（SbgCli seal build 重建）\n");
    fwprintf(f, L"format=merkle2\n");
    fwprintf(f, L"seal=%s\n", seal);
    fwprintf(f, L"items=%lu\n", items);
    fwprintf(f, L"built=%lld\n", (LONGLONG)time(NULL));
    fwprintf(f, L"full=%lld\n", fullAt);
    for (i = 0; i < leafCount; i++) fwprintf(f, L"leaf=%s|%s\n", leaf[i].Hash, leaf[i].Rel);
    fclose(f);
    /* v2.51（E75）：E32 只在 CLI 那条路径上改成了"直接原子替换"，服务端这里还留着
       DeleteFileW(sealPath) 再 MoveFileEx。两次调用之间只要有一点点意外
       （被杀、目标被独占、盘写满），seal.txt 就没了 —— 而它没了之后，
       下一次校验会走"有基线没封章"的分支，整台机器的封章状态直接掉成未建立。
       REPLACE_EXISTING 本身就是原子替换，不需要先删。 */
    ok = MoveFileExW(tmp, sealPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) ? TRUE : FALSE;
    if (!ok) DeleteFileW(tmp);
    return ok;
}

/* 注册表里那份根值副本（双副本互相印证用） */
static BOOL SealRegRoot(wchar_t* out, DWORD cch)
{
    HKEY k;
    DWORD type = 0, size = cch * sizeof(wchar_t);
    BOOL ok = FALSE;

    if (!out || cch < 66) return FALSE;
    out[0] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0,
                      KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return FALSE;
    if (RegQueryValueExW(k, L"Seal", NULL, &type, (LPBYTE)out, &size) == ERROR_SUCCESS &&
        type == REG_SZ && out[0]) ok = TRUE;
    RegCloseKey(k);
    return ok;
}

static void SealPublishReg(ULONG state, ULONG items, ULONG bad, const wchar_t* seal,
                           const wchar_t* firstBad, ULONG level, LONGLONG fullAt)
{
    RegSetDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", L"State", state);
    RegSetDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", L"Items", items);
    RegSetDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", L"Bad", bad);
    RegSetDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", L"VerifiedAt", (DWORD)time(NULL));
    RegSetDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", L"Level", level);
    RegSetDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", L"LastFull", (DWORD)fullAt);
    if (seal && seal[0]) RegSetSz(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", L"Seal", seal, REG_SZ);
    RegSetSz(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", L"FirstBad",
             (firstBad && firstBad[0]) ? firstBad : L"", REG_SZ);
}

/* 维护前留底（对标 APFS 快照）：出问题能回到上一版基线 */
static void SealSnapshot(void)
{
    wchar_t a[MAX_PATH], b[MAX_PATH];

    _snwprintf_s(a, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, BASELINE_FILE);
    _snwprintf_s(b, MAX_PATH, _TRUNCATE, L"%s\\%s.snap", gDir, BASELINE_FILE);
    CopyFileW(a, b, FALSE);
    _snwprintf_s(a, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, SEAL_FILE);
    _snwprintf_s(b, MAX_PATH, _TRUNCATE, L"%s\\%s.snap", gDir, SEAL_FILE);
    CopyFileW(a, b, FALSE);
}

/* 全量重建：逐项算实际哈希 → 重写 baseline.dat → 重算根 → 写 seal.txt
   只在三种时候做：首次安装、系统更新（解锁窗口结束）、手动 seal build。
   日常运行绝不走这里。 */
static int SealRebuild(BOOL Snapshot, BOOL LogEach, wchar_t* firstBad, DWORD cchFirst)
{
    wchar_t basePath[MAX_PATH], sealPath[MAX_PATH], root[MAX_PATH], path[MAX_PATH];
    wchar_t calc[65], body[512];
    const wchar_t* sysroot = _wgetenv(L"SystemRoot");
    ULONG n, i, missing = 0, wrote = 0;   /* v2.74n：删掉从未参与计算的 bad（C4189），缺失项统一记在 missing */
    FILE* f;

    if (!sysroot) sysroot = L"C:\\Windows";
    wcsncpy_s(root, MAX_PATH, sysroot, _TRUNCATE);
    _snwprintf_s(basePath, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, BASELINE_FILE);
    _snwprintf_s(sealPath, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, SEAL_FILE);
    if (firstBad && cchFirst) firstBad[0] = 0;

    if (Snapshot) SealSnapshot();

    n = SbgMerkleLoad(basePath, gSealLeafAct, SBG_MERKLE_MAX);
    if (n == 0) {
        LogW(L"[封章] 重建失败：没有可用基线（%s）", BASELINE_FILE);
        return -1;
    }

    for (i = 0; i < n; i++) {
        wchar_t actual[65];
        _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\%s", root, gSealLeafAct[i].Rel);
        if (SbgSha256File(path, actual, 65)) {
            wcsncpy_s(gSealLeafAct[i].Hash, ARRAYSIZE(gSealLeafAct[i].Hash), actual, _TRUNCATE);
        } else {
            /* v2.51（S01）：算不出哈希时原来什么都不做，于是叶子里留着**上一次的旧哈希**，
               重建出来的封章等于"替一个已经不存在的文件担保"。这里改成写死哨兵值：
               基线和根值都会带着它，之后的任何一次校验都会把这个文件报成异常。 */
            missing++;
            wcsncpy_s(gSealLeafAct[i].Hash, ARRAYSIZE(gSealLeafAct[i].Hash), L"!MISSING!", _TRUNCATE);
            if (firstBad && cchFirst && !firstBad[0])
                wcsncpy_s(firstBad, cchFirst, gSealLeafAct[i].Rel, _TRUNCATE);
        }
    }
    if (!SbgMerkleRoot(gSealLeafAct, n, calc, 65)) {
        LogW(L"[封章] 重建失败：根值计算不出");
        return -1;
    }

    /* 基线跟着实际哈希走：维护期装完更新，期望值就该更新 */
    _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s.tmp", basePath);
    f = _wfopen(path, L"w, ccs=UTF-8");
    if (!f) { LogW(L"[封章] 重建失败：写不了基线"); return -1; }
    fwprintf(f, L"# 基线：安装/维护后重建的实际哈希（SbgCli baseline save 可重算）\n");
    for (i = 0; i < n; i++) {
        if (gSealLeafAct[i].Hash[0]) { fwprintf(f, L"%s|%s\n", gSealLeafAct[i].Hash, gSealLeafAct[i].Rel); wrote++; }
    }
    fclose(f);
    /* v2.51（S02）：原来是"先删旧基线、再移动新文件"，中间任何失败都会让基线彻底消失
       （封章还在、基线没了）。改成先留 .bak，移动成功才删备份，失败就把备份改回来。 */
    {
        wchar_t bak[MAX_PATH];
        BOOL moved;
        _snwprintf_s(bak, MAX_PATH, _TRUNCATE, L"%s.bak", basePath);
        DeleteFileW(bak);
        MoveFileExW(basePath, bak, MOVEFILE_REPLACE_EXISTING);
        moved = MoveFileExW(path, basePath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        if (moved) {
            DeleteFileW(bak);
        } else {
            DeleteFileW(path);
            MoveFileExW(bak, basePath, MOVEFILE_REPLACE_EXISTING);
            LogW(L"[封章] 基线替换失败，已回滚旧基线");
            return -1;
        }
    }

    if (!WriteSealFile(sealPath, calc, n, gSealLeafAct, n, (LONGLONG)time(NULL))) {
        LogW(L"[封章] 重建失败：写不了 %s（安装目录权限）", sealPath);
        return -1;
    }

    gSealState = 1;
    gSealItems = n;
    gSealBad = missing;
    SealPublishReg(1, n, missing, calc, firstBad, SEAL_TIER_FULL, (LONGLONG)time(NULL));
    _snwprintf_s(body, 512, _TRUNCATE,
                 L"%lu 项系统核心文件重算完毕，新根封章 %s…（%lu 项文件不在位）", wrote, calc, missing);
    LogW(L"[封章] %s%s", Snapshot ? L"维护结束，重建封章：" : L"建立封章：", body);
    SbgReportEvent(1003, body);
    if (LogEach) { /* 已落日志 */ }
    return 0;
}

/* 分档校验。返回 0=完好、1=异常、-1=没有基线
   sampleOffset 让 6 小时一次的抽样轮流覆盖，不至于永远只看前 4 个。 */
/* v2.53（E96）：把封章结论落一份给托盘读的小文件。
   服务跑在 Session 0，弹不出任何界面；托盘在交互会话里读这个文件弹"可能遭到篡改"。
   只写结论与计数、不写哈希细节；原子替换，避免托盘读到半截内容。 */
static void SealStateWrite(int State, ULONG Items, ULONG Bad, const wchar_t* Root,
                           const wchar_t* FirstBad, const wchar_t* Tier)
{
    wchar_t f[MAX_PATH], t[MAX_PATH];
    FILE* fp = NULL;

    _snwprintf_s(f, MAX_PATH, _TRUNCATE, L"%s\\seal_state.txt", gDir);
    _snwprintf_s(t, MAX_PATH, _TRUNCATE, L"%s\\seal_state.txt.tmp", gDir);
    if (_wfopen_s(&fp, t, L"w, ccs=UTF-8") != 0 || !fp) return;
    fwprintf(fp, L"state=%s\n", State == 1 ? L"ok" : (State == 2 ? L"tamper" : L"unknown"));
    fwprintf(fp, L"items=%lu\nbad=%lu\n", Items, Bad);
    if (Root && Root[0]) fwprintf(fp, L"root=%s\n", Root);
    if (FirstBad && FirstBad[0]) fwprintf(fp, L"first=%s\n", FirstBad);
    if (Tier) fwprintf(fp, L"tier=%s\n", Tier);
    fwprintf(fp, L"at=%llu\n", (unsigned long long)time(NULL));
    fflush(fp);
    fclose(fp);
    if (!MoveFileExW(t, f, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) DeleteFileW(t);
}

/* v2.59（E111）：枚举一个文件的所有硬链接名，判断是否存在落在系统目录之外的别名。
   实测（VM 上验证过）：FindFirstFileNameW 返回的是【卷内相对路径】，
   形如 \Windows\System32\ntdll.dll，不是 \Device\HarddiskVolumeX\...。
   所以前缀直接用 SysRoot 去掉盘符后的 \Windows，再校验分隔符边界；
   取不到名字（FAT、不支持枚举）就当作“没有别名”，不影响主流程。 */
static BOOL SbgHasOutsideLink(const wchar_t* Path, const wchar_t* SysRoot)
{
    wchar_t pre[512], nameBuf[768];
    size_t nPre;
    DWORD len;
    HANDLE hEnum;
    BOOL outside = FALSE;

    if (!Path || !Path[0] || !SysRoot || !SysRoot[0]) return FALSE;
    if (SysRoot[1] != L':') return FALSE;
    if (wcslen(SysRoot) <= 3) return FALSE;          /* 至少 C:\X */
    wcsncpy_s(pre, ARRAYSIZE(pre), SysRoot + 2, _TRUNCATE);   /* \Windows */
    nPre = wcslen(pre);

    len = ARRAYSIZE(nameBuf);
    hEnum = FindFirstFileNameW(Path, 0, &len, nameBuf);
    if (hEnum == INVALID_HANDLE_VALUE) return FALSE;
    for (;;) {
        if (_wcsnicmp(nameBuf, pre, nPre) != 0) { outside = TRUE; break; }
        if (nameBuf[nPre] != L'\\' && nameBuf[nPre] != 0) { outside = TRUE; break; }
        len = ARRAYSIZE(nameBuf);
        if (!FindNextFileNameW(hEnum, &len, nameBuf)) break;
    }
    FindClose(hEnum);
    return outside;
}

/* v2.0（自愈修复）：baseline.dat 丢失/为空时，按内置清单（SbgBaselineItems）现算一份出来。
   缺陷背景：baseline.dat 是运行时生成的，安装包本身不带。一旦它被删掉或写坏，
   VerifySealTier 在 n == 0 处**直接 return -1**——连 BuildIfMissing 那条自愈分支都走不到，
   于是封章永久"未建立"：面板点校验必报错、服务日志每次开机刷"没有可用基线"、
   SbgTreeQuick 每次开机记一条失败。而且这个状态不会自己好，只能人工进维护模式 seal build。
   返回 0=已重建，-1=写不了（多为密封态下安装目录只读，需要维护模式） */
static int SealBootstrapBaseline(void)
{
    wchar_t basePath[MAX_PATH], tmp[MAX_PATH], path[MAX_PATH], hex[80];
    const wchar_t* sysroot = _wgetenv(L"SystemRoot");
    ULONG i, wrote = 0;
    FILE* f = NULL;

    if (!sysroot) sysroot = L"C:\\Windows";
    _snwprintf_s(basePath, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, BASELINE_FILE);
    _snwprintf_s(tmp, MAX_PATH, _TRUNCATE, L"%s.tmp", basePath);

    if (_wfopen_s(&f, tmp, L"w, ccs=UTF-8") != 0 || !f) return -1;
    fwprintf(f, L"# 基线：安装/维护后重建的实际哈希（SbgCli baseline save 可重算）\n");
    for (i = 0; i < SBG_BASELINE_ITEM_COUNT; i++) {
        wchar_t rel[160];
        wcsncpy_s(rel, ARRAYSIZE(rel), SbgBaselineItems[i], _TRUNCATE);
        _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\%s", sysroot, rel);
        if (!SbgSha256File(path, hex, ARRAYSIZE(hex))) continue;
        fwprintf(f, L"%s|%s\n", hex, rel);
        wrote++;
    }
    if (fflush(f) != 0) { fclose(f); DeleteFileW(tmp); return -1; }
    fclose(f);
    if (wrote == 0) { DeleteFileW(tmp); return -1; }   /* 一项都算不出来：宁可不动，也别写空基线 */
    if (!MoveFileExW(tmp, basePath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp);
        return -1;
    }
    LogW(L"[封章] 自愈：基线缺失，已按内置清单重建 %s（%lu 项）", BASELINE_FILE, wrote);
    return 0;
}

static int VerifySealTier(int tier, BOOL LogEach, BOOL BuildIfMissing, ULONG sampleOffset)
{
    static const wchar_t* tierName[] = { L"根级", L"抽样", L"全量" };
    wchar_t basePath[MAX_PATH], sealPath[MAX_PATH], savedSeal[65], regSeal[96];
    wchar_t calc[65], firstBad[260], path[MAX_PATH], body[768];
    const wchar_t* sysroot = _wgetenv(L"SystemRoot");
    ULONG savedItems = 0, savedCount = 0, n, i, bad = 0, missing = 0, k, linked = 0;
    LONGLONG built = 0, fullAt = 0;
    ULONGLONG t0;
    BOOL have, rootOk = TRUE, regHave;
    int state;

    if (!sysroot) sysroot = L"C:\\Windows";
    _snwprintf_s(basePath, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, BASELINE_FILE);
    _snwprintf_s(sealPath, MAX_PATH, _TRUNCATE, L"%s\\%s", gDir, SEAL_FILE);
    firstBad[0] = 0;
    calc[0] = 0;
    t0 = SbgNowMs();

    have = ReadSealFile(sealPath, savedSeal, &savedItems, &built, &fullAt,
                        gSealLeaf, SBG_MERKLE_MAX, &savedCount);
    n = SbgMerkleLoad(basePath, gSealLeafAct, SBG_MERKLE_MAX);
    if (n == 0) {
        /* v2.0：先试着按内置清单重建基线，再继续走"没有封章就建一次"的分支。
           原来这里无条件 return -1，BuildIfMissing 形同虚设，封章一旦丢了就永远回不来。 */
        if (BuildIfMissing && SealBootstrapBaseline() == 0) {
            n = SbgMerkleLoad(basePath, gSealLeafAct, SBG_MERKLE_MAX);
            if (n > 0) {
                LogW(L"[封章] 基线已自愈（%lu 项），接着重建封章", n);
                return SealRebuild(FALSE, LogEach, firstBad, ARRAYSIZE(firstBad));
            }
        }
        SealPublishReg(0, 0, 0, NULL, NULL, tier, 0);
        LogW(L"[封章] 没有可用基线（%s），封章未建立%s", BASELINE_FILE,
             BuildIfMissing ? L"：安装目录当前不可写（密封态），进维护模式后执行 SbgCli.exe seal build"
                            : L"");
        return -1;
    }

    /* v2.11 的旧封章只有根值没有叶子，算不出分层根——当作"需要重建"处理 */
    if (have && savedCount == 0) {
        if (BuildIfMissing) {
            LogW(L"[封章] 存档是旧格式（无叶子），按升级处理重建一次");
            return SealRebuild(FALSE, LogEach, firstBad, ARRAYSIZE(firstBad));
        }
        have = FALSE;
    }

    if (!have) {
        if (BuildIfMissing) return SealRebuild(FALSE, LogEach, firstBad, ARRAYSIZE(firstBad));
        SealPublishReg(0, 0, 0, NULL, NULL, tier, 0);
        LogW(L"[封章] 有基线但没有封章文件（SbgCli seal build 可生成）");
        return -1;
    }

    /* 第一层：根。用存档叶子在内存里重算，和文件里的根、注册表里的根比对。
       这一步不读任何系统文件，改一条叶子的哈希就会露馅。 */
    if (!SbgMerkleRoot(gSealLeaf, savedCount, calc, 65)) rootOk = FALSE;
    if (rootOk && savedItems && savedItems != savedCount) rootOk = FALSE;
    if (rootOk && _wcsicmp(calc, savedSeal) != 0) rootOk = FALSE;
    regHave = SealRegRoot(regSeal, ARRAYSIZE(regSeal));
    if (rootOk && regHave && _wcsicmp(regSeal, calc) != 0) rootOk = FALSE;
    if (rootOk && savedCount != n) rootOk = FALSE;  /* 清单条目数和基线对不上 */

    /* 第二层：抽样或全量，比对实际文件 */
    if (tier >= SEAL_TIER_SAMPLE && rootOk) {
        k = (tier == SEAL_TIER_FULL) ? savedCount : (savedCount < 4 ? savedCount : 4);
        for (i = 0; i < k; i++) {
            ULONG idx = (tier == SEAL_TIER_FULL) ? i
                      : (savedCount ? (sampleOffset * 4 + i) % savedCount : 0);
            wchar_t actual[65];
            _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\%s", sysroot, gSealLeaf[idx].Rel);
            if (!SbgSha256File(path, actual, 65)) {
                missing++;
                if (!firstBad[0]) wcsncpy_s(firstBad, ARRAYSIZE(firstBad), gSealLeaf[idx].Rel, _TRUNCATE);
            } else if (_wcsicmp(actual, gSealLeaf[idx].Hash) != 0) {
                bad++;
                if (!firstBad[0]) wcsncpy_s(firstBad, ARRAYSIZE(firstBad), gSealLeaf[idx].Rel, _TRUNCATE);
            } else if (SbgHasOutsideLink(path, sysroot)) {
                /* v2.59（E111）：哈希没变，但这个受保护文件在保护区之外还有一个
                   硬链接名（例如 C:\SbgData\x 指向 ntdll.dll）。驱动按路径判定，
                   从那个名字写入改的是同一份数据，封章只能事后发现；这里把
                   "存在外部别名"本身当成篡改证据报出来。 */
                linked++;
                if (!firstBad[0]) wcsncpy_s(firstBad, ARRAYSIZE(firstBad), gSealLeaf[idx].Rel, _TRUNCATE);
            }
        }
    }

    state = (rootOk && bad == 0 && missing == 0 && linked == 0) ? 1 : 2;
    gSealState = state;
    gSealItems = savedCount ? savedCount : n;
    gSealBad = bad + missing + linked;
    /* 根值副本只在"根确实通过"时才更新：校验失败时保留上一份可信副本，
       否则攻击者只要让它失败一次，双副本互相印证这道就废了。 */
    SealPublishReg(state, gSealItems, bad + missing + linked, (rootOk && calc[0]) ? calc : NULL, firstBad,
                   tier, tier == SEAL_TIER_FULL ? (LONGLONG)time(NULL) : fullAt);

    if (state == 1) {
        LogW(L"[封章] %s校验通过：%lu 项，根 %s…（%.1f ms）",
             tierName[tier], gSealItems, calc, (double)(SbgNowMs() - t0));
    } else {
        if (!rootOk) {
            _snwprintf_s(body, 768, _TRUNCATE,
                         L"封章根值对不上：存档根 %s…，内存重算 %s…，注册表副本 %s。"
                         L"说明封章清单或根值本身被改过（%s校验）。",
                         savedSeal, calc, regHave ? regSeal : L"(缺)", tierName[tier]);
        } else if (linked) {
            _snwprintf_s(body, 768, _TRUNCATE,
                         L"封章根值一致但发现外部硬链接别名：%lu 项受保护文件在系统目录之外还有名字，"
                         L"首个 %s（%s校验）。这可能被用来绕过路径拦截改写系统文件。",
                         linked, firstBad[0] ? firstBad : L"(未知)", tierName[tier]);
        } else {
            _snwprintf_s(body, 768, _TRUNCATE,
                         L"封章根值一致但文件不符：%lu 项哈希变化、%lu 项缺失，首个 %s（%s校验）。",
                         bad, missing, firstBad[0] ? firstBad : L"(未知)", tierName[tier]);
        }
        LogW(L"[封章] 异常！%s", body);
        if (LogEach || !gSealNotified) {
            SbgReportEvent(1002, body);
            gSealNotified = TRUE;
        }
    }
    if (state == 1) gSealNotified = FALSE;
    SealStateWrite(state, gSealItems, bad + missing + linked, calc, firstBad, tierName[tier]);
    return (state == 1) ? 0 : 1;
}


/* 问驱动 ABI：整树保护能不能推，取决于驱动有没有那套“运行时可变区”豁免表。
   旧驱动（≤2.13）只知道 9 条窄目录，把 \Windows 整树推给它 = 一大堆该放行的写入被拒，
   直接表现为更新失败 / 打印挂死 / 起不来。所以这里必须先问。 */
static ULONG QueryDrvAbi(void)
{
    ULONG ver = 0, bytes = 0;
    if (!DevIoctl(IOCTL_SBG_PING, NULL, 0, &ver, sizeof(ver), &bytes) || bytes < sizeof(ULONG))
        return 0;
    return ver;
}

/* v2.82（G6，方案 B 的服务侧）：把"已重定向源前缀"下发给驱动。
   驱动在密封/审批快路径上见到这些前缀就放行，交给 NTFS 走 STATUS_REPARSE，
   真实落点在 cacheroot 里（本来就不受保护）。这是 catroot2 报 0x13 的正解：
   同卷联接的**第一次** IRP_MJ_CREATE 拿到的还是联接之前的原名，
   不给它一条放行规则，操作会在第一次就被判死，第二次 CREATE 根本没机会发生。

   下发前提（每一条都必须成立，否则不发）：
     · 记录的源路径现在确实是重解析点；
     · 解析出的目标，和记录里的 Dst 完全一致（别人改过的联接不算）；
     · Dst 位于 gCacheRoot 之下，并且是真实目录（不是又一层联接）。
   每次 PushDefaultPolicy 都随 ClearPaths=1 重新下发一遍，也就等于每轮自动复核：
   联接被手工拆掉后，驱动的表会被清空重建，不会一直留着一条放行。 */
static void PushRedirPrefixes(void)
{
    HKEY k;
    wchar_t names[64][96];
    DWORD n = 0, i, idx = 0;
    ULONG sent = 0;
    size_t rootLen = wcslen(gCacheRoot);

    if (!rootLen) return;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Links", 0,
                      KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) return;
    for (;;) {
        wchar_t nm[96];
        DWORD cch = ARRAYSIZE(nm);
        if (n >= ARRAYSIZE(names)) break;
        if (RegEnumValueW(k, idx++, nm, &cch, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        if (nm[0] == L'?') continue;                  /* 未接管的展示记录，没有联接 */
        wcsncpy_s(names[n++], ARRAYSIZE(names[0]), nm, _TRUNCATE);
    }
    RegCloseKey(k);

    for (i = 0; i < n; i++) {
        wchar_t val[SBG_MAX_PATH * 2 + 8], src[SBG_MAX_PATH], dst[SBG_MAX_PATH];
        wchar_t tgt[SBG_MAX_PATH];
        wchar_t* bar;
        SBG_CFG_PATH p;

        if (!RegGetSz(HKEY_LOCAL_MACHINE, SBG_BAK_KEY L"\\Links", names[i], val, ARRAYSIZE(val)))
            continue;
        bar = wcschr(val, L'|');
        if (!bar) continue;
        *bar = 0;
        wcsncpy_s(src, ARRAYSIZE(src), val, _TRUNCATE);
        wcsncpy_s(dst, ARRAYSIZE(dst), bar + 1, _TRUNCATE);

        if (!PathIsReparse(src)) continue;
        if (!GetJunctionTarget(src, tgt, ARRAYSIZE(tgt))) continue;
        if (_wcsicmp(tgt, dst) != 0) continue;
        if (_wcsnicmp(dst, gCacheRoot, rootLen) != 0) continue;
        if (!PathIsDir(dst)) continue;

        ZeroMemory(&p, sizeof(p));
        p.Kind = 4;                                   /* 4 = 已重定向前缀（放行） */
        wcscpy_s(p.Text, SBG_MAX_PATH, src);
        if (DevIoctl(IOCTL_SBG_ADD_PATH, &p, sizeof(p), NULL, 0, NULL)) sent++;
        else LogW(L"[缓存] 重定向前缀下发被拒：%s", src);
    }
    if (sent) LogW(L"[缓存] 已向驱动下发 %lu 条已重定向前缀（首次 Pre-Create 放行，交给 NTFS 走 STATUS_REPARSE）", sent);
}

static void PushDefaultPolicy(void)
{
    SBG_CFG_SET cfg;
    SBG_CFG_PATH p;
    ULONG i;
    ULONG ok = 0, bad = 0;      /* E82：数"真下发了多少"，而不是"尝试了几次" */
    BOOL wantFull = (gScopeFull != 0);
    BOOL canFull;

    if (gDrvAbi == 0) gDrvAbi = QueryDrvAbi();     /* 每次下发前复核，换驱动重启后自动升级口径 */
    canFull = (gDrvAbi >= SBG_DRV_ABI_FULLTREE);

    ZeroMemory(&cfg, sizeof(cfg));
    cfg.Mode = gMode;
    cfg.TimeoutSeconds = gTimeoutSeconds;
    cfg.ClearPaths = 1;
    /* v2.74j（B8）：原来完全不看返回值。IOCTL 失败时模式/超时/清表都没下发，
       后面照样逐条加路径、日志写"策略已下发"，实际保护口径和配置已经不一致。
       失败就把驱动里的真实模式打出来对齐。 */
    if (!DevIoctl(IOCTL_SBG_SET_CONFIG, &cfg, sizeof(cfg), NULL, 0, NULL)) {
        SBG_STATS st;
        ZeroMemory(&st, sizeof(st));
        if (DevIoctl(IOCTL_SBG_GET_STATS, NULL, 0, &st, sizeof(st), NULL))
            LogW(L"警告：模式下发失败，驱动实际模式=%lu（配置=%lu），本次按驱动现状继续", st.Mode, gMode);
        else
            LogW(L"警告：模式下发失败且读不回驱动状态，本次按配置继续");
    }

    /* v2.82（G6）：清表之后立刻重建"已重定向前缀"。放在分支之前，
       三条路径（窄口径 / 自定义 / 整树）都要它，否则 catroot2 的首次
       Pre-Create 在非整树口径下会被判死。 */
    PushRedirPrefixes();

    if (wantFull && !canFull) {
        /* 想整树但驱动还是旧版：退回窄口径，等用户重启把新驱动换上去 */
        static BOOL warned = FALSE;
        for (i = 0; i < ARRAYSIZE(gNarrowPaths) && i < SBG_MAX_PATHS; i++) {
            ZeroMemory(&p, sizeof(p));
            p.Kind = 0;
            wcscpy_s(p.Text, SBG_MAX_PATH, gNarrowPaths[i]);
            if (DevIoctl(IOCTL_SBG_ADD_PATH, &p, sizeof(p), NULL, 0, NULL)) ok++; else bad++;
        }
        if (!warned) {
            warned = TRUE;
            LogW(L"整树保护待生效：驱动 ABI=0x%08lX < 0x%08lX，本次按 9 条窄目录下发；"
                 L"重启载入新驱动后自动切到整树", gDrvAbi, (ULONG)SBG_DRV_ABI_FULLTREE);
        }
        LogW(L"策略已下发：模式=%lu 超时=%lu 保护路径=%lu（窄口径，驱动待升级）失败=%lu",
             gMode, gTimeoutSeconds, ok, bad);
        if (bad) LogW(L"警告：有 %lu 条保护路径没被驱动接受，实际保护范围小于配置", bad);
        return;
    }

    if (!wantFull) {
        /* E67：与 LoadConfig 的写入互斥，避免下发"半张表" */
        AcquireSRWLockShared(&gPathLock);
        for (i = 0; i < gPathCount && i < SBG_MAX_PATHS; i++) {
            ZeroMemory(&p, sizeof(p));
            p.Kind = 0;
            wcscpy_s(p.Text, SBG_MAX_PATH, gPaths[i]);
            if (DevIoctl(IOCTL_SBG_ADD_PATH, &p, sizeof(p), NULL, 0, NULL)) ok++; else bad++;
        }
        ReleaseSRWLockShared(&gPathLock);
        LogW(L"策略已下发：模式=%lu 超时=%lu 保护路径=%lu 失败=%lu", gMode, gTimeoutSeconds, ok, bad);
        if (bad) LogW(L"警告：有 %lu 条保护路径没被驱动接受，实际保护范围小于配置", bad);
        return;
    }

    for (i = 0; i < ARRAYSIZE(gFullPaths) && i < SBG_MAX_PATHS; i++) {
        ZeroMemory(&p, sizeof(p));
        p.Kind = 0;
        wcscpy_s(p.Text, SBG_MAX_PATH, gFullPaths[i]);
        if (DevIoctl(IOCTL_SBG_ADD_PATH, &p, sizeof(p), NULL, 0, NULL)) ok++; else bad++;
    }
    LogW(L"策略已下发：模式=%lu 超时=%lu 保护路径=%lu 失败=%lu（整树：\\Windows / \\Program Files 全目录）",
         gMode, gTimeoutSeconds, ok, bad);
    if (bad) LogW(L"警告：有 %lu 条保护路径没被驱动接受，实际保护范围小于配置", bad);
}

/*---------------------------- 总线 ---------------------------------------*/
static void BusCreate(void)
{
    SECURITY_ATTRIBUTES  sa;
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES* psa = NULL;

    if (gMap) return;

    /* 服务以 LocalSystem 运行，若用默认 DACL 建映射，管理员进程往往只拿到
       读权限：面板 OpenFileMappingW(FILE_MAP_ALL_ACCESS) 会直接 ERROR_ACCESS_DENIED
       变成"服务未连接"。所以显式给 SYSTEM / Administrators 全权。

       v2.82（G5，外审 Gemini P0-1）：**去掉 Authenticated Users 的读权限**。
       旧 SDDL 里那句 (A;;GR;;;AU) 让任何已登录用户都能只读映射这块内存，
       于是每个待审批槽位的 Id 都是公开可读的；配上托盘那条"只认固定魔数、
       不认发送方"的 WM_COPYDATA 通道，同一会话里的任意低权限进程都能
       "读到自己的 Id -> 发一条 sbgctl:allow/<id> -> 托盘替我点允许"，
       全程不弹窗、不提权、不需要用户在场。这是一条实打实的自批提权面。
       托盘与面板本身都要求管理员权限（要跟驱动打交道），去掉 AU 不影响它们。 */
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)",
            SDDL_REVISION_1, &sd, NULL)) {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;
        psa = &sa;
    }

    gMap = CreateFileMappingW(INVALID_HANDLE_VALUE, psa, PAGE_READWRITE,
                              0, SBG_BUS_SIZE, SBG_BUS_NAME);
    if (sd) LocalFree(sd);
    if (!gMap) { LogW(L"共享内存创建失败 %lu", GetLastError()); return; }
    gBus = (PSBG_BUS)MapViewOfFile(gMap, FILE_MAP_ALL_ACCESS, 0, 0, SBG_BUS_SIZE);
    if (!gBus) { LogW(L"共享内存映射失败 %lu", GetLastError()); return; }
    /* v2.51（E14）：版本号也要参与"这块内存还能不能用"的判断。只认 Magic 的话，
       从旧版本升级上来时留下的老布局会被当成新布局直接读，字段位置全错。 */
    if (gBus->Magic != SBG_BUS_MAGIC || gBus->Version != SBG_BUS_VERSION) {
        ZeroMemory(gBus, SBG_BUS_SIZE);
        gBus->Magic = SBG_BUS_MAGIC;
        gBus->Version = SBG_BUS_VERSION;
    }
    InterlockedExchange(&gBus->ServiceAlive, 1);
}

/*---------------------------- 历史环 -------------------------------------*/
/* 面板只读这里。密封模式的秒拒不走"待批槽"（那边没人审批），
   但面板要能看到"哪个程序、对哪个文件、什么时候、被拒了几次"，
   所以单独做一条单向历史。同 PID + 同操作 + 同路径在最近 12 条内合并计数，
   避免一次拷贝刷出几十张一模一样的卡片。 */
static LONG gHistIdx = 0;

static void SbgHistPush(ULONG pid, ULONG op, const wchar_t* img,
                        const wchar_t* path, long state)
{
    int i, head, cnt, idx;
    ULONGLONG now;
    FILETIME ft;
    PSBG_HIST_ITEM h;

    if (!gBus || !path || !path[0]) return;

    GetSystemTimeAsFileTime(&ft);
    now = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;

    head = (int)InterlockedCompareExchange(&gBus->HistHead, 0, 0);
    cnt = head < SBG_HIST_SLOTS ? head : SBG_HIST_SLOTS;
    if (cnt > 12) cnt = 12;
    for (i = 0; i < cnt; i++) {
        idx = (head - 1 - i) % SBG_HIST_SLOTS;
        if (idx < 0) idx += SBG_HIST_SLOTS;
        h = &gBus->Hist[idx];
        if (h->Pid == pid && h->Operation == op &&
            InterlockedCompareExchange(&h->State, 0, 0) == state &&
            _wcsicmp(h->Path, path) == 0) {
            h->TimeStamp = now;
            h->Count++;
            return;
        }
    }

    /* v2.51（E40）：同 PublishAuto —— HistHead 必须发布"我们自己那一格的序号"。
       原来写完再非原子读 gHistIdx，多线程历史推送时会替别人发布。 */
    {
        LONG pub = InterlockedIncrement(&gHistIdx);
        idx = (int)((pub - 1) % SBG_HIST_SLOTS);
        h = &gBus->Hist[idx];
        ZeroMemory(h, sizeof(*h));
        h->Pid = pid;
        h->Operation = op;
        h->Count = 1;
        h->TimeStamp = now;
        wcsncpy_s(h->ProcessPath, SBG_MAX_PROC_PATH, img ? img : L"", _TRUNCATE);
        wcsncpy_s(h->Path, SBG_MAX_PATH, path, _TRUNCATE);
        InterlockedExchange(&h->State, state);
        InterlockedExchange(&gBus->HistHead, pub);
    }
}

/* 服务重启后接着原来的下标写，不要把面板已有的历史覆盖成半截 */
static void SbgHistInit(void)
{
    if (!gBus) return;
    gHistIdx = (LONG)InterlockedCompareExchange(&gBus->HistHead, 0, 0);
}

/*---------------------------- 事件发布 -----------------------------------*/
static const wchar_t* OpName(ULONG op)
{
    switch (op) {
    case SBG_OP_CREATE_WRITE: return L"创建/写入";
    case SBG_OP_WRITE:        return L"写入";
    case SBG_OP_DELETE:       return L"删除";
    case SBG_OP_RENAME:       return L"改名";
    case SBG_OP_TRUNCATE:     return L"截断";
    case SBG_OP_SET_ATTR:     return L"改属性/权限";   /* v2.72：SET_SECURITY 事件也走这个码 */
    case SBG_OP_SEALED_BLOCK: return L"密封拒绝";
    default:                  return L"其它";
    }
}

static void Decide(unsigned long long id, ULONG pid, ULONG action, ULONG remember)
{
    SBG_DECISION d;
    ZeroMemory(&d, sizeof(d));
    d.Id = id;
    d.Pid = pid;
    d.Action = action;
    d.Remember = remember;
    DevIoctl(IOCTL_SBG_DECIDE, &d, sizeof(d), NULL, 0, NULL);
}

static HANDLE           gStopEvent = NULL;
static LONG             gStopped = 0;
static void ReportStatus(DWORD state, DWORD exitCode, DWORD waitHint);

/* 停止看门狗：控制处理函数只做“置标志 + 唤醒”，
   STOP_PENDING 上报和兜底强退都放在这个独立线程里，
   保证 SCM 派发控制请求的线程永远不会被阻塞（否则 sc query / sc stop 会一起卡死）。 */
static DWORD WINAPI StopWatchdog(LPVOID unused)
{
    int i;
    UNREFERENCED_PARAMETER(unused);
    if (!gStopEvent) return 0;
    WaitForSingleObject(gStopEvent, INFINITE);
    ReportStatus(SERVICE_STOP_PENDING, 0, 5000);
    for (i = 0; i < 40; i++) {              /* 最多再等 4 秒 */
        if (InterlockedCompareExchange(&gStopped, 1, 1) == 1) return 0;
        Sleep(100);
    }
    LogW(L"停止超时：强制退出进程");
    /* v2.70（D13）：强制退出前必须先报 SERVICE_STOPPED。
       不报的后果实测过：SCM 把这次"进程自己消失"判成服务崩溃，按失败恢复动作
       （本服务配置的是 RESTART 5s/15s/60s）在 5 秒后把它重新拉起来 ——
       于是 `sc stop` 看起来成功了，5 秒后又活了，升级脚本紧接着的 fltmc unload
       因为"还有依赖服务在跑"被拒，整轮部署卡在这里。先报 STOPPED 再退出，
       SCM 认的是"正常停止"，不会触发恢复动作。 */
    ReportStatus(SERVICE_STOPPED, 0, 0);
    Sleep(300);
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}

static void ResolveImage(ULONG pid, wchar_t* out, DWORD cch)
{
    HANDLE h;
    DWORD n = cch;
    out[0] = 0;
    if (pid == 0 || pid == 4) return;
    h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return;
    if (!QueryFullProcessImageNameW(h, 0, out, &n)) out[0] = 0;
    CloseHandle(h);
}

static void PublishAuto(PSBG_EVENT ev, const wchar_t* img)
{
    LONG pub;
    int s;
    PSBG_BUS_ITEM it;
    if (!gBus) return;
    /* v2.51（E40）：InterlockedIncrement 的返回值就是"这一格的新序号"，
       必须用它；原来写完槽位后再去非原子地读一次全局 gPublishIdx，
       中间若有别的线程也发了一条，我们就会替**别人那一格**发布，
       面板正好读到尚未写完的槽（半截路径）。 */
    pub = InterlockedIncrement(&gPublishIdx);
    s = (int)(pub % SBG_BUS_SLOTS);
    it = &gBus->Slots[s];
    ZeroMemory(it, sizeof(*it));
    it->Pid = ev->Pid;
    it->Operation = ev->Operation;
    it->Id = ev->Id;
    wcscpy_s(it->ProcessPath, SBG_MAX_PROC_PATH, img ? img : ev->ProcessPath);
    wcscpy_s(it->Path, SBG_MAX_PATH, ev->Path);
    InterlockedExchange(&it->State, SBG_SLOT_AUTO);
    InterlockedExchange(&gBus->Published, pub);
    SbgHistPush(ev->Pid, ev->Operation, img, ev->Path, SBG_SLOT_AUTO);
}

/*------------------ 拒绝热点（整树上线后的排障雷达）---------------------*/
/* 整树只读最怕"某条运行时可变区没进豁免表"：系统不会崩，但某个组件默默失效，
   日志里只有一行行 [拒绝]，一条条看根本看不出是谁在死磕。
   这里按进程名聚合，每 60 秒打一条 top 榜，一眼就能看出是哪个 exe。 */
typedef struct _SBG_DENY_TOP {
    wchar_t Name[64];
    ULONG   Count;
} SBG_DENY_TOP;

static SBG_DENY_TOP gDenyTop[16];
static ULONG         gDenyTopN = 0;
static DWORD         gDenyTopLast = 0;

static void DenyTopFlush(void)
{
    wchar_t buf[512];
    ULONG i;

    if (gDenyTopN == 0) { gDenyTopLast = GetTickCount(); return; }
    buf[0] = 0;
    for (i = 0; i < gDenyTopN; i++) {
        wchar_t one[96];
        _snwprintf_s(one, 96, _TRUNCATE, L"%s×%lu ", gDenyTop[i].Name, gDenyTop[i].Count);
        wcsncat_s(buf, ARRAYSIZE(buf), one, _TRUNCATE);
    }
    LogW(L"[拒绝热点] 近 60 秒被拒最多：%s（要么漏了豁免的运行时目录，要么它真在改系统文件）", buf);
    ZeroMemory(gDenyTop, sizeof(gDenyTop));
    gDenyTopN = 0;
    gDenyTopLast = GetTickCount();
}

static void DenyTopAdd(const wchar_t* Image)
{
    const wchar_t* leaf = Image ? wcsrchr(Image, L'\\') : NULL;
    ULONG i;

    leaf = leaf ? leaf + 1 : Image;
    if (!leaf || !leaf[0]) return;

    for (i = 0; i < gDenyTopN; i++) {
        if (_wcsicmp(gDenyTop[i].Name, leaf) == 0) { gDenyTop[i].Count++; break; }
    }
    if (i == gDenyTopN && gDenyTopN < ARRAYSIZE(gDenyTop)) {
        wcsncpy_s(gDenyTop[gDenyTopN].Name, ARRAYSIZE(gDenyTop[0].Name), leaf, _TRUNCATE);
        gDenyTop[gDenyTopN].Count = 1;
        gDenyTopN++;
    }
    if (!gDenyTopLast) gDenyTopLast = GetTickCount();
    else if (GetTickCount() - gDenyTopLast > 60000) DenyTopFlush();
}

/* v2.74s（D01）：重复拒绝的合并。
   实测 aha_doctor.exe（豆包自检）在开机后 7 秒内对 CatRoot / catroot2 各试 144 次，
   每次都写一行 [拒绝] 并往总线历史压一条：256 格历史环瞬间被同一条刷满，用户真正
   想看的那条（第三方写 drivers\etc\hosts 之类）反而被挤掉，日志也变成一片噪声。
   这里按 "pid + 操作 + 目标路径" 做 60 秒窗口合并：
     - 窗口内重复：只累加计数，不写日志、不压历史（托盘也就不会连弹同一条）；
     - 窗口外再来：把上一窗口合并掉的次数一并打出来，次数不丢。
   只影响"看得见的部分"，判定与拦截行为完全不变。 */
typedef struct {
    ULONG   Pid;
    ULONG   Op;
    wchar_t Path[200];
    DWORD   Last;
    ULONG   Suppressed;
} SBG_DENY_DEDUP;
#define SBG_DENY_DEDUP_SLOTS 16
#define SBG_DENY_DEDUP_MS    60000
static SBG_DENY_DEDUP gDenyDedup[SBG_DENY_DEDUP_SLOTS];

/* 返回 TRUE 表示本次应当"吞掉"（已计入上一行的合并次数） */
static BOOL DenyDedup(ULONG pid, ULONG op, const wchar_t* path, ULONG* prevSuppressed)
{
    DWORD now = GetTickCount();
    int i, freeSlot = -1, oldest = 0;

    if (prevSuppressed) *prevSuppressed = 0;
    if (!path) path = L"";

    for (i = 0; i < SBG_DENY_DEDUP_SLOTS; i++) {
        SBG_DENY_DEDUP* e = &gDenyDedup[i];
        if (!e->Path[0]) {
            if (freeSlot < 0) freeSlot = i;
            continue;
        }
        if (e->Pid == pid && e->Op == op && _wcsicmp(e->Path, path) == 0) {
            if ((DWORD)(now - e->Last) < SBG_DENY_DEDUP_MS) {
                e->Suppressed++;
                e->Last = now;
                InterlockedIncrement(&gDenyDedupHit);
                return TRUE;
            }
            if (prevSuppressed) *prevSuppressed = e->Suppressed;
            e->Suppressed = 0;
            e->Last = now;
            return FALSE;
        }
        if ((LONG)(e->Last - gDenyDedup[oldest].Last) < 0) oldest = i;
    }

    i = (freeSlot >= 0) ? freeSlot : oldest;
    {
        SBG_DENY_DEDUP* e = &gDenyDedup[i];
        if (e->Path[0] && e->Suppressed && prevSuppressed) *prevSuppressed = e->Suppressed;
        ZeroMemory(e, sizeof(*e));
        e->Pid = pid;
        e->Op = op;
        wcsncpy_s(e->Path, ARRAYSIZE(e->Path), path, _TRUNCATE);
        e->Last = now;
    }
    return FALSE;
}

static void PublishEvent(PSBG_EVENT ev)
{
    LONGLONG now100, expire100;
    FILETIME ft;
    ULONG action;
    int i, slot = -1;
    LONG pub = 0;                 /* v2.51（E40）：我们自己占到的序号 */
    wchar_t full[MAX_PATH];
    const wchar_t* img = ev->ProcessPath;
    const wchar_t* leaf;

    if (ev->Id == 0) {
        /* 无需决策的记录型事件：审计模式 或 密封模式的秒拒 */
        ResolveImage(ev->Pid, full, MAX_PATH);
        if (full[0]) img = full;
        if (ev->Operation == SBG_OP_SEALED_BLOCK) {
            ULONG dup = 0;
            /* v2.80a（D15，VM 实测 2026-12-27）：这条文案原来一律写"密封模式，直接拒绝"，
               但审批模式下 kNoAskDeny 名单（CatRoot/CatRoot2 这类"打不开也无害"的探测）
               也走 SBG_OP_SEALED_BLOCK 秒拒，日志就会在审批模式里写"密封模式"，
               取证时看不出当时到底处在哪个模式。按当前实际模式选措辞。 */
            /* v2.82j（实测 2829）：这里原来用 gMode（配置里"想要"的模式），
               而真正下发给驱动、真正决定这次拒绝是不是密封态的是 gEffMode。
               实测就撞上了：驱动在密封态秒拒，日志却写"审批模式：此类路径无需询问"，
               取证时直接把人带偏（同一份日志里 08:01:30 还是 [审计]）。
               措辞一律按有效模式。 */
            const wchar_t* why = ((gEffMode != 0xFFFFFFFF ? gEffMode : gMode) == SBG_MODE_SEALED)
                ? L"密封模式，直接拒绝"
                : L"审批模式：此类路径无需询问，直接拒绝";
            /* v2.74s（D01）：同一进程对同一目标的连环拒绝只在第一下留痕 */
            if (DenyDedup(ev->Pid, (ULONG)ev->FileInformationClass, ev->Path, &dup)) {
                return;
            }
            /* v2.82k：驱动带上来 bit2 时，Path 里装的是**目的地**。
               日志必须写成"目标 xxx"，否则`[拒绝] 改名 … :: 用户区\a.txt`
               会被读成误拦（实际拦的是派人往 System32 写）。 */
            if (ev->Flags & SBG_EVF_DST) {
                if (dup)
                    LogW(L"[拒绝] %-10s pid=%lu %s :: 目标 %s（%s；此前 60 秒内同类另有 %lu 次）",
                         OpName((ULONG)ev->FileInformationClass), ev->Pid, img, ev->Path, why, dup);
                else
                    LogW(L"[拒绝] %-10s pid=%lu %s :: 目标 %s（%s）",
                         OpName((ULONG)ev->FileInformationClass), ev->Pid, img, ev->Path, why);
            } else if (dup)
                LogW(L"[拒绝] %-10s pid=%lu %s :: %s（%s；此前 60 秒内同类另有 %lu 次）",
                     OpName((ULONG)ev->FileInformationClass), ev->Pid, img, ev->Path, why, dup);
            else
                LogW(L"[拒绝] %-10s pid=%lu %s :: %s（%s）",
                     OpName((ULONG)ev->FileInformationClass), ev->Pid, img, ev->Path, why);
            SbgHistPush(ev->Pid, ev->FileInformationClass ? ev->FileInformationClass : SBG_OP_WRITE,
                        img, ev->Path, SBG_SLOT_DENIED);
            DenyTopAdd(img);
        } else {
            LogW(L"[审计] %-10s pid=%lu %s :: %s", OpName(ev->Operation), ev->Pid, img, ev->Path);
            SbgHistPush(ev->Pid, ev->Operation, img, ev->Path, SBG_SLOT_GONE);
        }
        return;
    }

    /* 驱动只给 EPROCESS 里的短名（最多 14 字符），这里按 PID 取完整镜像路径，
       白名单/安装模式/日志都按真实路径走，长文件名的安装器才认得出来 */
    ResolveImage(ev->Pid, full, MAX_PATH);
    if (full[0]) img = full;
    leaf = wcsrchr(img, L'\\');
    leaf = leaf ? leaf + 1 : img;

    /* 白名单直接放行 */
    if (InWhitelist(leaf, img)) {
        Decide(ev->Id, ev->Pid, SBG_DECISION_ALLOW, 0);
        LogW(L"[自动] %-10s pid=%lu %s :: %s", OpName(ev->Operation), ev->Pid, img, ev->Path);
        PublishAuto(ev, img);
        return;
    }

    /* 发布者白名单：按数字签名发布者放行（一次配置，长期有效） */
    if (PublisherAllows(ev->Pid, full[0] ? full : NULL)) {
        Decide(ev->Id, ev->Pid, SBG_DECISION_ALLOW, 0);
        LogW(L"[自动] %-10s pid=%lu %s :: %s（发布者放行）", OpName(ev->Operation), ev->Pid, img, ev->Path);
        PublishAuto(ev, img);
        return;
    }

    /* 安装模式：某镜像在规定时间内免审批（驱动安装、大版本更新用） */
    if (InstallModeAllows(img)) {
        Decide(ev->Id, ev->Pid, SBG_DECISION_ALLOW, 0);
        LogW(L"[安装模式] %-10s pid=%lu %s :: %s", OpName(ev->Operation), ev->Pid, img, ev->Path);
        PublishAuto(ev, img);
        return;
    }

    /* v2.70（D12）：总线没建起来（初始化失败 / 已被回收）时，原来直接 return，
       于是这条请求既没人发通知也没人决策，只能等驱动侧 30 秒超时——
       调用方（常常是登录/更新这种关键路径）白白卡半分钟，日志里还什么都没有。
       没有总线就等于没有审批通道，当场按拒绝结掉，行为可预测、也不会拖死人。 */
    if (!gBus) {
        Decide(ev->Id, ev->Pid, SBG_DECISION_DENY, 0);
        LogW(L"[拒绝] %-10s pid=%lu %s :: %s（审批总线不可用，直接拒绝）",
             OpName(ev->Operation), ev->Pid, img, ev->Path);
        return;
    }

    /* 找一个空槽：优先顺序扫描，退化为覆盖最旧。
       v2.51（E81）：旧实现只认 FREE(=0)，而决策完成后槽位被写成 GONE(6)、
       超时写成 TIMEOUT(4)，两者都不会再回到 0。于是把 256 个槽走满一遍以后，
       这段扫描永远找不到空位，全部落到"随机覆盖"分支 —— 每来一个待批请求就
       踩掉一个八竿子打不着的槽（很可能还是 PENDING），面板上那条请求凭空消失，
       对应 IRP 只能干等到驱动侧超时。这里把 GONE/TIMEOUT 也算可复用，
       覆盖 PENDING 槽时先按超时结掉旧 Id，别让驱动那头白发愣。 */
    for (i = 0; i < SBG_BUS_SLOTS; i++) {
        LONG cur;
        int s = (int)((InterlockedCompareExchange(&gPublishIdx, 0, 0) + i) % SBG_BUS_SLOTS);
        cur = InterlockedCompareExchange(&gBus->Slots[s].State, 0, 0);
        if (cur != SBG_SLOT_FREE && cur != SBG_SLOT_GONE && cur != SBG_SLOT_TIMEOUT) continue;
        if (InterlockedCompareExchange(&gBus->Slots[s].State, -1, cur) == cur) { slot = s; break; }
    }
    if (slot < 0) {
        LONG old;
        pub = InterlockedIncrement(&gPublishIdx);
        slot = (int)(pub % SBG_BUS_SLOTS);
        old = InterlockedExchange(&gBus->Slots[slot].State, -1);
        if (old == SBG_SLOT_PENDING && gBus->Slots[slot].Id) {
            Decide(gBus->Slots[slot].Id, gBus->Slots[slot].Pid, SBG_DECISION_TIMEOUT, 0);
        }
    } else {
        pub = InterlockedIncrement(&gPublishIdx);
    }

    {
        PSBG_BUS_ITEM it = &gBus->Slots[slot];
        GetSystemTimeAsFileTime(&ft);
        now100 = ((LONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime);
        expire100 = now100 + (LONGLONG)ev->ExpireSeconds * 10000000LL;

        it->Pid = ev->Pid;
        it->Operation = ev->Operation;
        it->ExpireSeconds = ev->ExpireSeconds ? ev->ExpireSeconds : gTimeoutSeconds;
        it->Id = ev->Id;
        it->TimeStamp = (unsigned long long)now100;
        it->Remember = 0;
        wcscpy_s(it->ProcessPath, SBG_MAX_PROC_PATH, img);
        wcscpy_s(it->Path, SBG_MAX_PATH, ev->Path);
        if (expire100 == 0) expire100 = 1;
        InterlockedExchange(&it->State, SBG_SLOT_PENDING);
        InterlockedExchange(&gBus->Published, pub);
    }
    LogW(L"[待批] %-10s pid=%lu %s :: %s", OpName(ev->Operation), ev->Pid, img, ev->Path);
    (void)action;
}

/* 面板决策回收 + 本地超时 */
static void CollectDecisions(void)
{
    int i;
    FILETIME ft;
    LONGLONG now100;

    if (!gBus) return;
    GetSystemTimeAsFileTime(&ft);
    now100 = ((LONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime);

    for (i = 0; i < SBG_BUS_SLOTS; i++) {
        PSBG_BUS_ITEM it = &gBus->Slots[i];
        long st = InterlockedCompareExchange(&it->State, 0, 0);

        if (st == SBG_SLOT_APPROVED || st == SBG_SLOT_DENIED) {
            ULONG remember = it->Remember;
            Decide(it->Id, it->Pid, st == SBG_SLOT_APPROVED ? SBG_DECISION_ALLOW : SBG_DECISION_DENY, remember);
            LogW(L"[人工] %s pid=%lu %s :: %s", st == SBG_SLOT_APPROVED ? L"批准" : L"拒绝",
                 it->Pid, it->ProcessPath, it->Path);
            if (remember && st == SBG_SLOT_APPROVED) {
                /* v2.70（W01）：记住的必须是"这一个文件"，不是"这个名字"。
                   原来只写末段文件名，等于把同名的任意未签名程序一起放行。 */
                wchar_t full[SBG_MAX_PROC_PATH];
                wcsncpy_s(full, SBG_MAX_PROC_PATH, it->ProcessPath, _TRUNCATE);
                if (full[0] == L'\\' && full[1] == L'\\' && full[2] == L'?' && full[3] == L'\\')
                    memmove(full, full + 4, (wcslen(full + 4) + 1) * sizeof(wchar_t));
                if (full[0] && wcschr(full, L'\\') && gWlCount < 256) {
                    ULONG wi;
                    BOOL dup = FALSE;
                    for (wi = 0; wi < gWlCount; wi++)
                        if (_wcsicmp(gWl[wi], full) == 0) { dup = TRUE; break; }
                    if (!dup) {
                        FILE* f;
                        wcscpy_s(gWl[gWlCount++], SBG_MAX_PROC_PATH, full);
                        f = _wfopen(gWlFile, L"a, ccs=UTF-8");
                        if (f) { fwprintf(f, L"%s\n", full); fclose(f); }
                        LogW(L"记住进程（全路径）：%s", full);
                    }
                }
            }
            InterlockedExchange(&it->State, SBG_SLOT_GONE);
            InterlockedExchange(&gBus->Acked, it->Id ? (long)(it->Id & 0x7fffffff) : 0);
            SbgHistPush(it->Pid, it->Operation, it->ProcessPath, it->Path,
                        st == SBG_SLOT_APPROVED ? SBG_SLOT_APPROVED : SBG_SLOT_DENIED);
        } else if (st == SBG_SLOT_PENDING) {
            LONGLONG exp = (LONGLONG)it->TimeStamp + (LONGLONG)(it->ExpireSeconds ? it->ExpireSeconds : 30) * 10000000LL;
            if (now100 > exp) {
                Decide(it->Id, it->Pid, SBG_DECISION_TIMEOUT, 0);
                LogW(L"[超时] pid=%lu %s :: %s", it->Pid, it->ProcessPath, it->Path);
                InterlockedExchange(&it->State, SBG_SLOT_TIMEOUT);
                SbgHistPush(it->Pid, it->Operation, it->ProcessPath, it->Path, SBG_SLOT_TIMEOUT);
            }
        }
    }
}

static void RefreshStats(void)
{
    SBG_STATS st;
    DWORD br = 0;
    static ULONG firstTick = 0, lastSealed = 0, stormLogged = 0;

    if (!gBus) return;
    ZeroMemory(&st, sizeof(st));
    if (DevIoctl(IOCTL_SBG_GET_STATS, NULL, 0, &st, sizeof(st), &br) && br >= sizeof(st)) {
        gBus->Stats = st;

        /* 拒绝计数涨了就记时：随后 1 分钟把可信表刷新提到 400ms，
           让"刚起但还没被认出"的进程少等一会儿。 */
        {
            static ULONG lastSeenDeny = 0;
            if (st.SealedBlocked != lastSeenDeny) {
                lastSeenDeny = st.SealedBlocked;
                gLastDenyTick = GetTickCount();
            }
        }

        /* 开机拒绝风暴哨兵（只报警，不自动降级）
           整树保护上线后，最怕"漏了一条运行时可变区"：系统不会起不来（System/smss/services
           这些关键映像本来就无条件放行），但某个组件会持续被拒，表现为功能静默失效。
           这里盯住开机头 10 分钟：单次采样里密封拒绝涨了 120 次以上，就认为有组件在死磕，
           打一条醒目的日志，方便事后 grep。故意**不**自动切审计——那等于给恶意程序一个
           "猛写几百次就解除防护"的开关。 */
        if (firstTick == 0) { firstTick = GetTickCount(); lastSealed = st.SealedBlocked; }
        else if (gMode == SBG_MODE_SEALED &&
                 (GetTickCount() - firstTick) < 600000 &&
                 st.SealedBlocked >= lastSealed + 120) {
            if (!stormLogged || (GetTickCount() - stormLogged) > 60000) {
                stormLogged = GetTickCount();
                LogW(L"[自保] 开机拒绝风暴：本轮新增拒绝 %lu 次（累计 %lu）。"
                     L"常见来源按出现概率排：CatRoot/catroot2 的启动探测（豆包自检、PowerShell）、"
                     L"引导分区（ESP）上的写入尝试、以及某条运行时可变区没进豁免表。"
                     L"要定位用 drv_trace.txt 的 DENY/BOOTVD 行，或临时切审计模式跑一轮。",
                     st.SealedBlocked - lastSealed, st.SealedBlocked);
            }
            lastSealed = st.SealedBlocked;
        } else if (st.SealedBlocked > lastSealed) {
            lastSealed = st.SealedBlocked;
        }
    }
    InterlockedIncrement(&gBus->ServiceAlive);
    if (gBus->ServiceAlive > 1000000) InterlockedExchange(&gBus->ServiceAlive, 1);
}

/*---------------------------- 主循环 -------------------------------------*/
/* 开机熔断的健康标记（v2.21）：
   新驱动第一次真正跑"整树只读+硬链接拦截"，谁也不敢保证它在所有机器上都不炸。
   万一某个路径上直接把系统写崩，重启后同一个驱动又会在同一处再崩一次——用户不在机器边上，
   就变成无限重启loop。这里的约定：
     SbgBreaker（开机任务，SYSTEM，0 延迟）每次开机读这两个值：
       Healthy=0 且 Attempt>=3  → 判定"连续三次开机都没跑活"，把驱动和服务都设成 Start=0；
     服务活到 120 秒无异常 → 写 Healthy=now、Attempt=0。
   注意这条路只在"连续三次开机都活不过两分钟"时才动手，正常关机/重启不受影响。 */
static BOOL gBootHealthy = FALSE;
static void BootHealthTick(void)
{
    const wchar_t* K = L"SOFTWARE\\SbgBaselineGuard\\Boot";
    static ULONG lastTry = 0;
    ULONG up = GetTickCount() - (gSealBootAt ? gSealBootAt : GetTickCount());

    if (gBootHealthy || up < 120000) return;
    if (lastTry && (GetTickCount() - lastTry) < 60000) return;
    lastTry = GetTickCount();
    RegSetDword(HKEY_LOCAL_MACHINE, K, L"Healthy", (DWORD)time(NULL));
    RegSetDword(HKEY_LOCAL_MACHINE, K, L"Attempt", 0);
    gBootHealthy = TRUE;
    LogW(L"[自保] 本次开机已稳定运行 2 分钟，写入健康标记（熔断计数清零）");
}

static void RunLoop(void)
{
    ULONG lastStats = 0, lastReconnect = 0, lastDrvTry = 0, lastProf = 0, lastLinkRetry = 0;
    int i;

    LogW(L"服务启动");
    if (!gStopEvent) gStopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BusCreate();
    SbgHistInit();
    LoadConfig();
    LoadWhitelist();
    LoadInstallRules();
    LoadPublishers();
    LoadTrustedPublishers();
    LoadHosts();
    LoadServicing();
    LogW(L"[名单] 维护宿主共 %lu 条（白名单模式=%lu）", gServicingCount, gServicingOnly);
    ApplyCacheRedirect(TRUE);
    ResetStamp(gCfgFile, &gCfgTime);
    ResetStamp(gInstFile, &gInstTime);
    ResetStamp(gWlFile, &gWlTime);
    ResetStamp(gPubFile, &gPubTime);
    ResetStamp(gSvFile,  &gSvTime);
    if (VerifyBaseline(FALSE) < 0) LogW(L"[基线] 尚未建立基准（SbgCli baseline save 生成）");
    NotifyModeChange(TRUE);      /* 开机先记一条本机审计事件：当前处于什么模式 */
    /* 开机只做根级校验：用存档叶子在内存里重算根，不遍历系统文件，耗时恒定。
       没有封章就整建一次（等价于安装时签一次系统卷）。 */
    VerifySealTier(SEAL_TIER_ROOT, FALSE, TRUE, 0);
    {
        ULONG t = GetTickCount();
        gSealBootAt = t ? t : 1;
        gSealLastSample = gSealBootAt;
        gSealLastFull = gSealBootAt;
    }

    while (!gStop) {
        SBG_EVENT ev;
        DWORD br = 0;
        DWORD now = GetTickCount();
        ULONG got = 0;
        LONGLONG tLoop = SbgNowMs();

        if (!DevOpen()) {
            if (now - lastReconnect > 3000) {
                lastReconnect = now;
                LogW(L"等待驱动就绪…");
            }
            /* 每 10 秒尝试把驱动服务拉起来（按需加载 / 开机竞态时自愈） */
            if (now - lastDrvTry > 10000) {
                lastDrvTry = now;
                if (TryStartFilterService()) LogW(L"[自愈] 驱动未就绪，已请求启动 SbgFilter 服务");
            }
            Sleep(500);
            continue;
        }
        /* 驱动刚起来时补下发策略 */
        if (now - lastStats > 5000) { /* 每 5s 确认一次策略仍在 */ }

        for (i = 0; i < 64; i++) {
            ZeroMemory(&ev, sizeof(ev));
            if (!DeviceIoControl(gDev, IOCTL_SBG_GET_EVENT, NULL, 0, &ev, sizeof(ev), &br, NULL)) break;
            if (br < sizeof(ev)) break;
            PublishEvent(&ev);
            got++;
        }

        { LONGLONG t0 = SbgNowMs(); CollectDecisions(); gProfDecideMs += (LONG)(SbgNowMs() - t0); }

        if (now - gLastWatch > 1000) {
            LONGLONG t0 = SbgNowMs();
            gLastWatch = now;
            WatchFiles();
            gProfWatchMs += (LONG)(SbgNowMs() - t0);
        }

        /* 模式一变就写一条审计事件；封章按三档节奏跑：
           开机根级（上面已做）→ 开机 90 秒补一次抽样 → 之后每 6 小时抽样
           一次（每次往后挪 4 项，轮流覆盖全部条目）→ 每 30 天走一次全量。
           全量不做成"每次开机都扫"，性能开销全压在维护与月度巡检上。 */
        NotifyModeChange(FALSE);
        BootHealthTick();
        if (!gSealSampled && now - gSealBootAt > 90000) {
            gSealSampled = TRUE;
            gSealSampleOff++;
            VerifySealTier(SEAL_TIER_SAMPLE, FALSE, FALSE, gSealSampleOff);
        }
        if (now - gSealLastSample > 6 * 3600 * 1000UL) {
            gSealLastSample = now ? now : 1;
            gSealSampleOff++;
            VerifySealTier(SEAL_TIER_SAMPLE, FALSE, FALSE, gSealSampleOff);
        }
        if (now - gSealLastFull > 30 * 24 * 3600 * 1000UL) {
            gSealLastFull = now ? now : 1;
            LogW(L"[封章] 满 30 天，走一次全量校验");
            VerifySealTier(SEAL_TIER_FULL, FALSE, FALSE, 0);
        }

        if (now - lastStats > 2000) {
            LONGLONG t0 = SbgNowMs();
            lastStats = now;
            RefreshStats();
            gProfStatsMs += (LONG)(SbgNowMs() - t0);
        }

        /* 上轮没接管的缓存目录每 5 分钟再试一次：占住它的服务/进程退出后就能就地接管，
           不用等重启 */
        if (gCacheOn && now - lastLinkRetry > 300000) {
            lastLinkRetry = now;
            RetryLinkPending();
        }
        gProfMainMs += (LONG)(SbgNowMs() - tLoop);
        gProfMainIter++;
        if (now - lastProf > 300000) { lastProf = now; ProfReport(); }
        /* 用可等待事件代替 Sleep，停止服务时立刻醒来。
           空闲时把轮询降到 4Hz（有事件的瞬间仍按 10Hz 收尾），
           拒绝/事件本身在驱动里排队，晚 150ms 取走对用户零感知，
           但空闲 CPU 直接从"单核 0.9%"掉一半。 */
        WaitForSingleObject(gStopEvent, got ? 100 : 250);
    }
    LogW(L"服务退出");
    InterlockedExchange(&gStopped, 1);
    if (gBus) { InterlockedExchange(&gBus->ServiceAlive, -1); }
    if (gDev != INVALID_HANDLE_VALUE) { CloseHandle(gDev); gDev = INVALID_HANDLE_VALUE; }
}

/*---------------------------- 设备连接后补策略 ---------------------------*/
static DWORD WINAPI PolicyThread(LPVOID unused)
{
    UNREFERENCED_PARAMETER(unused);
    DWORD lastTrust = 0;
    DWORD tStart = 0;          /* 策略线程启动时刻：开机 10 分钟内走 250ms 快节奏 */
    DWORD lastGuard = 0;       /* 驱动在位看门狗 */
    LoadTrustedPublishers();
    LoadHosts();
    ReadOpenWindow();
    while (!gStop) {
        if (DevOpen() && gPathCount > 0) { PushDefaultPolicy(); break; }
        Sleep(300);
    }
    /* 常驻：算有效模式（解锁窗口到期自动回密封）+ 每 400ms 刷新可信签名进程表。
       判定依据从“令牌”改成了“写入者镜像签名”，新起的系统进程要靠这张表放行，
       刷新越快，新进程（TiWorker、sfc、pnputil 等）被误拦的窗口越小。 */
    while (!gStop) {
        LONGLONG tIter = SbgNowMs();
        LONGLONG t0;
        static ULONG tickN = 0;
        /* 解锁窗口是一个注册表值，改它的人（CLI / 面板）本来就慢；每 500ms 看一眼足够，
           没必要 5Hz 去开注册表。ApplyEffectiveMode 内部只在有效模式变化时才真正下发。 */
        if ((tickN++ & 1) == 0) {
            ReadOpenWindow();
            ApplyEffectiveMode(gEffMode == 0xFFFFFFFF);
        }
        t0 = SbgNowMs();
        /* 可信表刷新节奏跟着场景走：
           - 服务刚起来 10 分钟内（开机阶段系统工具密集启动）用 250ms 快节奏
           - 刚发生过密封拒绝的 1 分钟内也提快，减少"刚起还没被认出"的白等
           - 其余时间回到 1000ms，空闲 CPU 才不会白烧
           v2.34：开机阶段从 5 分钟/400ms 提到 10 分钟/250ms。实测 MpDefenderCoreService
           在开机第 2 秒就写自己的日志，当时它还没进可信表，被误判成第三方。 */
        {
            DWORD period = 1000;
            if (!tStart) tStart = GetTickCount();
            if ((GetTickCount() - tStart) < 600000) period = 250;
            else if (gLastDenyTick && (GetTickCount() - gLastDenyTick) < 60000) period = 400;
            if (GetTickCount() - lastTrust > period) {
                LONGLONG t1;
                lastTrust = GetTickCount();
                t1 = SbgNowMs();
                RefreshTrusted(FALSE);
                gProfTrustMs += (LONG)(SbgNowMs() - t1);
                gProfTrustCount++;
            }
        }
        gProfPolicyMs += (LONG)(SbgNowMs() - tIter);
        gProfPolicyIter++;
        /* v2.44：驱动在位看门狗。minifilter 不是 ELAM，管理员一条
           `fltmc unload SbgFilter` 就能把只读层摘掉（这是我们自己换装脚本也依赖的
           能力），但保护不能就这么没了：每 2 秒摸一次控制设备，摸不到就用
           FilterLoad 把驱动装回去并重推策略，同时记一条审计。
           正常换装时服务是先停的（sc stop SbgBaselineGuard → fltmc unload），
           所以看门狗不会和"故意卸载"打架。 */
        if (GetTickCount() - lastGuard > 2000) {
            HANDLE h;
            lastGuard = GetTickCount();
            h = CreateFileW(SBG_CTL_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (h == INVALID_HANDLE_VALUE) {
                if (gDev != INVALID_HANDLE_VALUE) { CloseHandle(gDev); gDev = INVALID_HANDLE_VALUE; }
                if (FilterLoadByName(L"SbgFilter")) {
                    LogW(L"[自愈] SbgFilter 被卸载，已用 FilterLoad 重新装回，正在重推策略");
                    PushDefaultPolicy();
                } else if (TryStartFilterService()) {
                    LogW(L"[自愈] SbgFilter 不在位，已通过 SCM 拉回");
                    PushDefaultPolicy();
                }
            } else if (gDev == INVALID_HANDLE_VALUE) {
                gDev = h;
            } else {
                CloseHandle(h);
            }
        }
        /* v2.42：空闲态降频。开机 10 分钟内、或刚发生过拒绝的 1 分钟里保持 250ms 高频；
           其余时间 500ms 一轮、可信表 2 秒刷一次就够了（一次枚举本身就要 1~3ms 的 CPU），
           实测空闲占用从 0.1~0.4% 降到看不出来的水平，而解锁/上锁最多晚 1 秒生效。 */
        {
            DWORD idle = tStart ? (GetTickCount() - tStart) : 0;
            if (idle > 600000 && !(gLastDenyTick && (GetTickCount() - gLastDenyTick) < 60000))
                Sleep(500);
            else
                Sleep(250);
        }
    }
    return 0;
}

/*---------------------------- SCM ---------------------------------------*/
static void ReportStatus(DWORD state, DWORD exitCode, DWORD waitHint)
{
    gStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    gStatus.dwCurrentState = state;
    gStatus.dwWin32ExitCode = exitCode;
    gStatus.dwCheckPoint = 0;
    gStatus.dwWaitHint = waitHint;
    gStatus.dwControlsAccepted = (state == SERVICE_START_PENDING) ? 0 : SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    if (gSsh) SetServiceStatus(gSsh, &gStatus);
}

static DWORD WINAPI ServiceHandler(DWORD ctrl, DWORD evType, LPVOID data, LPVOID ctx)
{
    UNREFERENCED_PARAMETER(evType); UNREFERENCED_PARAMETER(data); UNREFERENCED_PARAMETER(ctx);
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        /* 这里只做最轻的动作：置停止标志并唤醒主循环与看门狗 */
        InterlockedExchange(&gStop, 1);
        if (gStopEvent) SetEvent(gStopEvent);
    }
    return NO_ERROR;
}

static void WINAPI ServiceMain(DWORD argc, LPWSTR* argv)
{
    UNREFERENCED_PARAMETER(argc); UNREFERENCED_PARAMETER(argv);
    gSsh = RegisterServiceCtrlHandlerExW(SERVICE_NAME, ServiceHandler, NULL);
    if (!gSsh) return;
    ReportStatus(SERVICE_START_PENDING, 0, 3000);

    GetModuleFileNameW(NULL, gDir, MAX_PATH);
    { wchar_t* p = wcsrchr(gDir, L'\\'); if (p) *p = 0; }

    ReportStatus(SERVICE_RUNNING, 0, 0);
    { HANDLE h = CreateThread(NULL, 0, PolicyThread, NULL, 0, NULL); if (h) CloseHandle(h); }
    { HANDLE h = CreateThread(NULL, 0, StopWatchdog, NULL, 0, NULL); if (h) CloseHandle(h); }
    RunLoop();
    ReportStatus(SERVICE_STOPPED, 0, 0);
}

/*---------------------------- 安装/卸载 ----------------------------------*/
static BOOL InstallSelf(void)
{
    SC_HANDLE scm, svc;
    wchar_t exe[MAX_PATH];
    wchar_t path[MAX_PATH + 32];

    /* binPath 必须带引号：安装目录在 "Program Files" 下，裸路径会被 SCM 拆成 C:\Program，
       启动时报 193(ERROR_BAD_EXE_FORMAT) */
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    _snwprintf_s(path, sizeof(path)/sizeof(path[0]), _TRUNCATE, L"\"%s\" --service", exe);

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) { wprintf(L"打开 SCM 失败 %lu\n", GetLastError()); return FALSE; }

    /* 加载组 "Base"：SCM 按 ServiceGroupOrder 启动，Base 在 Event Log / PlugPlay / TDI 之前，
       vmtoolsd、MsMpEng、DoSvc 这类写入方都在它后面，缓存目录才能在它们写之前接管。 */
    svc = CreateServiceW(scm, SERVICE_NAME, SERVICE_DISPLAY,
                         SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                         SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                         path, L"Base", NULL, L"SbgFilter\0", NULL, NULL);
    if (!svc) {
        DWORD e = GetLastError();
        if (e == ERROR_SERVICE_EXISTS) {
            svc = OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS);
            if (svc) ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                          SERVICE_NO_CHANGE, path, (LPWSTR)L"Base", NULL,
                                          (LPWSTR)L"SbgFilter\0", NULL, NULL, NULL);
        }
        if (!svc) { wprintf(L"创建服务失败 %lu\n", e); CloseServiceHandle(scm); return FALSE; }
    }
    /* 服务描述 */
    {
        SERVICE_DESCRIPTIONW d;
        d.lpDescription = L"系统基线保护器：对系统核心目录的写入做拦截审批。";
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &d);
    }
    if (!StartServiceW(svc, 0, NULL)) {
        DWORD e = GetLastError();
        if (e != ERROR_SERVICE_ALREADY_RUNNING) wprintf(L"启动服务失败 %lu（可重启后再看）\n", e);
    }
    wprintf(L"服务已注册并启动：%s\n", SERVICE_NAME);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return TRUE;
}

static BOOL UninstallSelf(void)
{
    SC_HANDLE scm, svc;
    SERVICE_STATUS ss;
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) return FALSE;
    svc = OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS);
    if (!svc) { CloseServiceHandle(scm); return TRUE; }
    ControlService(svc, SERVICE_CONTROL_STOP, &ss);
    Sleep(800);
    /* 卸载必须把重定向还原干净：TEMP/TMP、浏览器策略、所有目录联接，
       否则用户临时目录会指向一个即将被删掉的 SbgData，系统会出怪问题 */
    RestoreCacheRedirect();
    DeleteService(svc);
    wprintf(L"服务已删除\n");
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return TRUE;
}

int wmain(int argc, wchar_t** argv)
{
    GetModuleFileNameW(NULL, gDir, MAX_PATH);
    { wchar_t* p = wcsrchr(gDir, L'\\'); if (p) *p = 0; }

    if (argc > 1 && _wcsicmp(argv[1], L"--install") == 0) return InstallSelf() ? 0 : 1;
    if (argc > 1 && _wcsicmp(argv[1], L"--uninstall") == 0) return UninstallSelf() ? 0 : 1;

    if (argc > 1 && _wcsicmp(argv[1], L"--service") == 0) {
        SERVICE_TABLE_ENTRYW tbl[] = { { (LPWSTR)SERVICE_NAME, ServiceMain }, { NULL, NULL } };
        StartServiceCtrlDispatcherW(tbl);
        return 0;
    }

    /* 控制台模式 */
    SetConsoleTitleW(L"SbgService - 系统基线保护器");
    wprintf(L"系统基线保护器 · 服务（控制台模式，Ctrl+C 退出）\n");
    gStop = 0;
    BusCreate();
    { HANDLE h = CreateThread(NULL, 0, PolicyThread, NULL, 0, NULL); if (h) CloseHandle(h); }
    RunLoop();
    return 0;
}