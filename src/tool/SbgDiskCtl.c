/*============================================================================
  SbgDiskCtl.c  -  磁盘层写保护 · 用户态控制台   v0.1

  用法：
    SbgDiskCtl                      显示状态
    SbgDiskCtl on                   切到 BLOCK（拦截），并写注册表持久化
    SbgDiskCtl off                  切到 OFF（完全放行）
    SbgDiskCtl audit                切到 AUDIT（只记不拦）
    SbgDiskCtl volwrite on|off      卷级裸写拦截开关（默认 off，只统计）
    SbgDiskCtl range <MB>           只保护盘前面 N MB（0 = 整盘）
    SbgDiskCtl allow <镜像名>       加允许名单（如 diskgenius.exe），同时持久化
    SbgDiskCtl allow -list          列出允许名单
    SbgDiskCtl allow -clear         清空允许名单
    SbgDiskCtl log [条数]           看最近拦截/审计记录（默认 20 条）
    SbgDiskCtl log -save <文件>     把现有记录导成文本（取证用，纯 ASCII 行）
    SbgDiskCtl log -watch <文件> [秒] 持续跟写（秒=0 或缺省=常驻，开机自启用这个）
    SbgDiskCtl log -clear           清空记录
    SbgDiskCtl ping                 对构建戳

  说明：驱动只在 BLOCK 档拦"用户态裸写盘 + 破坏性 IOCTL"，
  内核来的写、文件系统块写、分页 I/O 一律不管（那些动了会蓝屏）。
============================================================================*/
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <io.h>
#include <fcntl.h>
#include <stdint.h>

#include "..\common\SbgDiskIoctl.h"

#define REG_PARAMS L"SYSTEM\\CurrentControlSet\\Services\\SbgDiskFilter\\Parameters"

static HANDLE gDev = INVALID_HANDLE_VALUE;

static BOOL OpenDev(void)
{
    gDev = CreateFileW(SBGDISK_CTL_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (gDev == INVALID_HANDLE_VALUE) {
        wprintf(L"[!] 打不开 %s（错误 %lu）。驱动没加载？服务名 SbgDiskFilter。\n",
                SBGDISK_CTL_WIN32_NAME, GetLastError());
        return FALSE;
    }
    return TRUE;
}

static void CloseDev(void)
{
    if (gDev != INVALID_HANDLE_VALUE) { CloseHandle(gDev); gDev = INVALID_HANDLE_VALUE; }
}

static BOOL DevIoctl(DWORD Code, const void *In, int InLen, void *Out, int OutLen, DWORD *Ret)
{
    DWORD Bytes = 0;
    if (!DeviceIoControl(gDev, Code, (LPVOID)In, (DWORD)InLen, Out, (DWORD)OutLen, &Bytes, NULL)) {
        wprintf(L"[!] DeviceIoControl(0x%08lX) 失败：%lu\n", Code, GetLastError());
        return FALSE;
    }
    if (Ret) { *Ret = Bytes; }
    return TRUE;
}

/*----------------------------- 注册表部分 ---------------------------------*/
static BOOL RegSetDword(LPCWSTR Name, DWORD Value)
{
    HKEY Key = NULL;
    LONG Rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, REG_PARAMS, 0, NULL, 0,
                              KEY_SET_VALUE, NULL, &Key, NULL);
    if (Rc != ERROR_SUCCESS) {
        wprintf(L"[!] 打开注册表失败：%ld（需要管理员权限）\n", Rc);
        return FALSE;
    }
    Rc = RegSetValueExW(Key, Name, 0, REG_DWORD, (const BYTE *)&Value, sizeof(Value));
    RegCloseKey(Key);
    if (Rc != ERROR_SUCCESS) { wprintf(L"[!] 写 %s 失败：%ld\n", Name, Rc); return FALSE; }
    return TRUE;
}

static DWORD RegGetDword(LPCWSTR Name, DWORD Default)
{
    HKEY Key = NULL;
    DWORD Value = Default, Size = sizeof(Value), Type = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, REG_PARAMS, 0, KEY_QUERY_VALUE, &Key) != ERROR_SUCCESS) {
        return Default;
    }
    if (RegQueryValueExW(Key, Name, NULL, &Type, (BYTE *)&Value, &Size) != ERROR_SUCCESS ||
        Type != REG_DWORD) {
        Value = Default;
    }
    RegCloseKey(Key);
    return Value;
}

/* 在 AllowImages (REG_MULTI_SZ) 里追加一项；Ds 是逗号分隔的镜像名列表视图 */
static BOOL RegAllowAdd(LPCWSTR Image)
{
    HKEY Key = NULL;
    DWORD Type = 0, Size = 0;
    static WCHAR Old[8192];
    static WCHAR New[8192];
    DWORD OldChars = 0;
    DWORD i = 0, o = 0;

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, REG_PARAMS, 0, NULL, 0,
                        KEY_READ | KEY_SET_VALUE, NULL, &Key, NULL) != ERROR_SUCCESS) {
        wprintf(L"[!] 打开注册表失败（需要管理员权限）\n");
        return FALSE;
    }

    Size = sizeof(Old) - sizeof(WCHAR);
    if (RegQueryValueExW(Key, L"AllowImages", NULL, &Type, (BYTE *)Old, &Size) != ERROR_SUCCESS ||
        Type != REG_MULTI_SZ) {
        Old[0] = L'\0';
        Old[1] = L'\0';
        Size = 2 * sizeof(WCHAR);
    }
    OldChars = Size / sizeof(WCHAR);

    /* 已存在就不重复追加（大小写不敏感） */
    while (i < OldChars && Old[i] != L'\0') {
        if (_wcsicmp(&Old[i], Image) == 0) {
            wprintf(L"[=] 允许名单里已经有 %s\n", Image);
            RegCloseKey(Key);
            return TRUE;
        }
        while (i < OldChars && Old[i] != L'\0') { i++; }
        i++;
    }

    /* 拷贝旧内容（去掉结尾的双 0），再追加新项 + 双 0 */
    {
        DWORD Copy = 0;
        DWORD k = 0;
        while (k < OldChars && Old[k] != L'\0') { k++; }
        Copy = k;
        for (i = 0; i < Copy && o + 1 < 4096; i++) { New[o++] = Old[i]; }
        New[o++] = L'\0';
        for (i = 0; Image[i] != L'\0' && o + 1 < 4096; i++) { New[o++] = Image[i]; }
        New[o++] = L'\0';
        New[o++] = L'\0';
    }

    if (RegSetValueExW(Key, L"AllowImages", 0, REG_MULTI_SZ,
                       (const BYTE *)New, o * sizeof(WCHAR)) != ERROR_SUCCESS) {
        wprintf(L"[!] 写 AllowImages 失败\n");
        RegCloseKey(Key);
        return FALSE;
    }
    RegCloseKey(Key);
    return TRUE;
}

static BOOL RegAllowClear(void)
{
    HKEY Key = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, REG_PARAMS, 0, KEY_SET_VALUE, &Key) != ERROR_SUCCESS) {
        return FALSE;
    }
    RegDeleteValueW(Key, L"AllowImages");
    RegCloseKey(Key);
    return TRUE;
}

/*----------------------------- 输出 --------------------------------------*/
static const wchar_t *PolicyName(DWORD P)
{
    switch (P) {
    case SBGDISK_POLICY_OFF:   return L"OFF（完全放行）";
    case SBGDISK_POLICY_BLOCK: return L"BLOCK（拦截用户态裸写）";
    case SBGDISK_POLICY_AUDIT: return L"AUDIT（只记不拦）";
    default:                   return L"未知";
    }
}

static void ShowStatus(void)
{
    SBGDISK_STATS St = { 0 };
    DWORD Bytes = 0;

    if (!DevIoctl(IOCTL_SBGDISK_GET_STATS, NULL, 0, &St, sizeof(St), &Bytes)) { return; }

    wprintf(L"磁盘层写保护 SbgDiskFilter\n");
    wprintf(L"  构建戳         : %lu\n", St.Build);
    wprintf(L"  策略           : %s\n", PolicyName(St.Policy));
    wprintf(L"  保护范围       : %s", St.RangeMB ? L"" : L"整个磁盘\n");
    if (St.RangeMB) { wprintf(L"前 %lu MB\n", St.RangeMB); }
    wprintf(L"  已挂载         : 磁盘 %lu 个 / 卷 %lu 个（AddDevice 共 %lu 次）\n",
            St.AttachedDisk, St.AttachedVolume, St.AttachedTotal);
    wprintf(L"  卷级裸写拦截   : %s\n", St.VolumeWrite ? L"已开启" : L"关闭（只统计）");
    wprintf(L"  卷层写请求     : 块写(无文件对象) %lu / 裸句柄 %lu，已拒 %lu\n",
            St.WriteVolNull, St.WriteVolRaw, St.BlockedWriteVol);
    wprintf(L"  见到裸请求     : %lu\n", St.Seen);
    wprintf(L"  拒掉·打开阶段  : %lu\n", St.BlockedCreate);
    wprintf(L"  拒掉·裸写      : %lu（最后偏移 %lld）\n", St.BlockedWrite, (long long)St.LastOffset);
    wprintf(L"  拒掉·IOCTL     : %lu\n", St.BlockedIoctl);
    wprintf(L"  审计记录       : %lu\n", St.Audited);
    wprintf(L"  允许名单放行   : %lu（名单 %lu 条）\n", St.AllowedByList, St.AllowCount);
    /* 全 ASCII 诊断行：控制台代码页不是中文、或输出被重定向到管道/文件时，
       上面那些中文会整个变成空白，只有这一行能保证任何环境都读得到关键数字。 */
    wprintf(L"ASCII build=%lu policy=%lu rangeMB=%lu attachedDisk=%lu attachedVol=%lu seen=%lu "
            L"blockCreate=%lu blockWrite=%lu blockIoctl=%lu audit=%lu allowList=%lu\n",
            St.Build, St.Policy, St.RangeMB, St.AttachedDisk, St.AttachedVolume, St.Seen,
            St.BlockedCreate, St.BlockedWrite, St.BlockedIoctl, St.Audited, St.AllowedByList);
    wprintf(L"ASCII addCalled=%lu skipDisabled=%lu skipNullPdo=%lu createFail=%lu attachFail=%lu lastPdoType=%lu\n",
            St.AddCalled, St.AddSkipDisabled, St.AddSkipType, St.AddCreateFail, St.AddAttachFail, St.LastPdoType);
    wprintf(L"ASCII createSeen=%lu createUser=%lu createWriteIntent=%lu createFoSelf=%lu createFoOther=%lu desiredAccess=0x%08lX\n",
            St.CreateSeen, St.CreateUser, St.CreateWriteIntent, St.CreateFoSelf, St.CreateFoOther, St.LastDesiredAccess);
    wprintf(L"ASCII writeFoNull=%lu writeFoSelf=%lu writeFoOther=%lu\n",
            St.WriteFoNull, St.WriteFoSelf, St.WriteFoOther);
    wprintf(L"ASCII attachedTotal=%lu volwrite=%lu writeVolNull=%lu writeVolRaw=%lu blockWriteVol=%lu\n",
            St.AttachedTotal, St.VolumeWrite, St.WriteVolNull, St.WriteVolRaw, St.BlockedWriteVol);
    wprintf(L"\n");
    if (St.AttachedDisk == 0 && St.AttachedVolume == 0) {
        wprintf(L"[!] 一个设备都没挂上：检查 SbgDiskFilter 是否在 DiskDrive/Volume 类的 UpperFilters 里，\n"
                L"    改完注册表需要重启才生效。\n");
    }
    if (St.Policy == SBGDISK_POLICY_AUDIT) {
        wprintf(L"[i] 当前是 AUDIT 档：只记不拦。确认无误伤后执行 `SbgDiskCtl on` 打开拦截。\n");
    }
}

static void ShowLog(int Count)
{
    SBGDISK_QUERY Q;
    SBGDISK_EVENT *Ev;
    DWORD Bytes = 0, Got, i, Start;
    SYSTEMTIME St;

    if (Count <= 0) { Count = 20; }
    if (Count > SBGDISK_LOG_RING) { Count = SBGDISK_LOG_RING; }

    Ev = (SBGDISK_EVENT *)calloc(Count, sizeof(SBGDISK_EVENT));
    if (!Ev) { return; }

    /* 先按 Start=0 探一次总量，再从尾部取 Count 条 */
    Q.Start = 0;
    Q.Max = (unsigned long)Count;
    if (!DevIoctl(IOCTL_SBGDISK_GET_LOG, &Q, sizeof(Q), Ev, (DWORD)(Count * sizeof(SBGDISK_EVENT)), &Got)) {
        free(Ev);
        return;
    }
    Got /= (DWORD)sizeof(SBGDISK_EVENT);
    if (Got == 0) { wprintf(L"（没有记录）\n"); free(Ev); return; }

    /* 有记录就再取一次尾部的：把 Start 设成"总条数 - Count"。
       驱动侧 gLogTotal 不对外暴露，这里用 max 刚好够的 Simple 做法：多取一轮全量再切片。 */
    Start = 0;
    {
        /* 全量探长度：Max 拉满，返回条数就是环里现有条数 */
        unsigned long All = SBGDISK_LOG_RING;
        SBGDISK_EVENT *Big = (SBGDISK_EVENT *)calloc(All, sizeof(SBGDISK_EVENT));
        if (Big) {
            Q.Start = 0;
            Q.Max = All;
            if (DevIoctl(IOCTL_SBGDISK_GET_LOG, &Q, sizeof(Q), Big,
                         (DWORD)(All * sizeof(SBGDISK_EVENT)), &Bytes)) {
                DWORD Total = Bytes / (DWORD)sizeof(SBGDISK_EVENT);
                DWORD Tail = (Total > (DWORD)Count) ? (Total - (DWORD)Count) : 0;
                free(Ev);
                Ev = Big;
                Got = Total;
                Start = Tail;
            } else {
                free(Big);
            }
        }
    }
    (void)Got;

    wprintf(L"时间              动作   位置      进程           设备              偏移/长度            码\n");
    wprintf(L"--------------------------------------------------------------------------------------\n");
    for (i = Start; i < Got; i++) {
        ULONGLONG Ft = Ev[i].TimeStamp;
        FILETIME F;
        F.dwLowDateTime = (DWORD)(Ft & 0xFFFFFFFF);
        F.dwHighDateTime = (DWORD)(Ft >> 32);
        FileTimeToLocalFileTime(&F, &F);
        if (!FileTimeToSystemTime(&F, &St)) { ZeroMemory(&St, sizeof(St)); }

        wprintf(L"%04u-%02u-%02u %02u:%02u:%02u  %-5s %-9s %-14hs %-17hs ",
                St.wYear, St.wMonth, St.wDay, St.wHour, St.wMinute, St.wSecond,
                Ev[i].Action == SBGDISK_ACT_BLOCK ? L"BLOCK" :
                (Ev[i].Action == SBGDISK_ACT_AUDIT ? L"AUDIT" : L"ALLOW"),
                Ev[i].Where == SBGDISK_WHERE_CREATE ? L"打开" :
                (Ev[i].Where == SBGDISK_WHERE_WRITE ? L"裸写" : L"IOCTL"),
                Ev[i].Image[0] ? Ev[i].Image : "-",
                Ev[i].Device[0] ? Ev[i].Device : "-");

        if (Ev[i].Where == SBGDISK_WHERE_WRITE) {
            wprintf(L"0x%08llX/%lu", (unsigned long long)Ev[i].Offset, Ev[i].Length);
        } else if (Ev[i].Where == SBGDISK_WHERE_IOCTL) {
            wprintf(L"ioctl 0x%08lX", Ev[i].IoControl);
        } else {
            wprintf(L"-");
        }
        if (Ev[i].Code) { wprintf(L"  cdb=0x%02lX", Ev[i].Code); }
        wprintf(L"\n");
    }
    free(Ev);
}

/*======================== 日志落盘（v1.005） ==============================
   背景：驱动的事件环只在内存里，重启即清。彩虹猫跑完会提示重启，
   一重启证据就全没了 —— 这不是测试失误，是产品缺陷。
   做法：不碰驱动（内核里写文件会递归 I/O，容易死锁/蓝屏），
   由用户态把 IOCTL_SBGDISK_GET_LOG 的内容按行追加到文本文件，
   每行写完立刻 fflush，机器死机也只丢最后一行。
   =========================================================================*/
#define SBGDISK_LOG_LINES_MAX  4096     /* 一轮最多读多少条（环是 256） */

typedef struct _SBGDISK_SIG {
    unsigned long long  Ts;
    unsigned long long  Offset;
    unsigned long       Pid, Where, Action, IoControl, Length;
} SBGDISK_SIG;

static SBGDISK_SIG gSig[SBGDISK_LOG_RING + 8];
static int          gSigCount = 0;
static int          gSigNext  = 0;

static BOOL SigSeen(const SBGDISK_SIG *s)
{
    int i;
    for (i = 0; i < gSigCount; i++) {
        const SBGDISK_SIG *t = &gSig[i];
        if (t->Ts == s->Ts && t->Offset == s->Offset && t->Pid == s->Pid &&
            t->Where == s->Where && t->Action == s->Action &&
            t->IoControl == s->IoControl && t->Length == s->Length) {
            return TRUE;
        }
    }
    return FALSE;
}

static void SigAdd(const SBGDISK_SIG *s)
{
    gSig[gSigNext] = *s;
    gSigNext = (gSigNext + 1) % (SBGDISK_LOG_RING + 8);
    if (gSigCount < SBGDISK_LOG_RING + 8) { gSigCount++; }
}

/* 只输出 ASCII：中文在重定向/非中文代码页下会变空白，证据文件必须无条件可读 */
static void WriteEventLine(FILE *f, const SBGDISK_EVENT *e)
{
    SYSTEMTIME St;
    FILETIME   Ft;
    char Image[SBGDISK_IMAGE_LEN + 1];
    char Device[SBGDISK_DEVNAME_LEN + 1];
    int i;

    Ft.dwLowDateTime  = (DWORD)(e->TimeStamp & 0xFFFFFFFFull);
    Ft.dwHighDateTime = (DWORD)(e->TimeStamp >> 32);
    FileTimeToLocalFileTime(&Ft, &Ft);   /* 驱动戳的是 UTC，落盘要看本地时间 */
    if (!FileTimeToSystemTime(&Ft, &St)) { ZeroMemory(&St, sizeof(St)); }

    memcpy(Image, e->Image, SBGDISK_IMAGE_LEN);
    Image[SBGDISK_IMAGE_LEN] = 0;
    for (i = 0; Image[i]; i++) { if ((unsigned char)Image[i] < 0x20) { Image[i] = '.'; } }
    memcpy(Device, e->Device, SBGDISK_DEVNAME_LEN);
    Device[SBGDISK_DEVNAME_LEN] = 0;
    for (i = 0; Device[i]; i++) { if ((unsigned char)Device[i] < 0x20) { Device[i] = '.'; } }

    fprintf(f, "%04u-%02u-%02u %02u:%02u:%02u.%03u %-5s %-5s pid=%-6lu image=%-26s dev=%-20s "
               "off=0x%012llX len=%-6lu ioctl=0x%08lX cdb=0x%02lX\n",
            St.wYear, St.wMonth, St.wDay, St.wHour, St.wMinute, St.wSecond,
            (unsigned)((e->TimeStamp % 10000000ull) / 10000ull),
            e->Action == SBGDISK_ACT_BLOCK ? "BLOCK" :
            (e->Action == SBGDISK_ACT_AUDIT ? "AUDIT" : "ALLOW"),
            e->Where == SBGDISK_WHERE_CREATE ? "OPEN" :
            (e->Where == SBGDISK_WHERE_WRITE ? "WRITE" : "IOCTL"),
            e->Pid, Image, Device,
            e->Offset, e->Length, e->IoControl, e->Code);
    fflush(f);
}

/* 以共享方式打开追加文件：别的进程（记事本、tail、等着看证据的人）能同时读，
   否则跟写进程会把文件独占锁住，日志等于拿不出来。 */
static FILE *OpenAppendShared(const wchar_t *Path)
{
    HANDLE h;
    int    fd;
    FILE  *f;

    h = CreateFileW(Path, FILE_APPEND_DATA,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { return NULL; }
    fd = _open_osfhandle((intptr_t)h, _O_APPEND);
    if (fd < 0) { CloseHandle(h); return NULL; }
    f = _fdopen(fd, "ab");
    if (!f) { _close(fd); return NULL; }
    return f;
}

static void WriteStatsHeader(FILE *f, const char *Tag)
{
    SBGDISK_STATS St;
    DWORD Bytes = 0;
    SYSTEMTIME Now;
    GetLocalTime(&Now);
    if (DevIoctl(IOCTL_SBGDISK_GET_STATS, NULL, 0, &St, (int)sizeof(St), &Bytes)) {
        fprintf(f, "# %s %04u-%02u-%02u %02u:%02u:%02u build=%lu policy=%lu attachedDisk=%lu "
                   "seen=%lu blockCreate=%lu blockWrite=%lu blockIoctl=%lu audit=%lu\n",
                Tag, Now.wYear, Now.wMonth, Now.wDay, Now.wHour, Now.wMinute, Now.wSecond,
                St.Build, St.Policy, St.AttachedDisk, St.Seen,
                St.BlockedCreate, St.BlockedWrite, St.BlockedIoctl, St.Audited);
    }
    fflush(f);
}

/* 拉一遍环里的全部事件，把没写过的按行追加进去；返回新写入条数 */
static int DrainLog(FILE *f)
{
    SBGDISK_QUERY Q;
    SBGDISK_EVENT *Ev;
    DWORD Bytes = 0, Total, i;
    int  N = 0;

    Ev = (SBGDISK_EVENT *)calloc(SBGDISK_LOG_LINES_MAX, sizeof(SBGDISK_EVENT));
    if (!Ev) { return 0; }

    Q.Start = 0;
    Q.Max   = SBGDISK_LOG_RING;
    if (DevIoctl(IOCTL_SBGDISK_GET_LOG, &Q, sizeof(Q), Ev,
                 (int)(SBGDISK_LOG_RING * sizeof(SBGDISK_EVENT)), &Bytes)) {
        Total = Bytes / (DWORD)sizeof(SBGDISK_EVENT);
        if (Total > SBGDISK_LOG_RING) { Total = SBGDISK_LOG_RING; }
        for (i = 0; i < Total; i++) {
            SBGDISK_SIG s;
            s.Ts        = Ev[i].TimeStamp;
            s.Offset    = Ev[i].Offset;
            s.Pid       = Ev[i].Pid;
            s.Where     = Ev[i].Where;
            s.Action    = Ev[i].Action;
            s.IoControl = Ev[i].IoControl;
            s.Length    = Ev[i].Length;
            if (SigSeen(&s)) { continue; }
            SigAdd(&s);
            WriteEventLine(f, &Ev[i]);
            N++;
        }
    }
    free(Ev);
    return N;
}

static BOOL ParseFileArg(const wchar_t *Arg, wchar_t *Out, size_t cch)
{
    if (!Arg || !Arg[0]) { return FALSE; }
    wcsncpy_s(Out, cch, Arg, _TRUNCATE);
    return TRUE;
}

/* log -save <文件>：一次性把环里现存的事件全导成文本（适合当场取证） */
static int SaveLog(const wchar_t *Path)
{
    FILE *f;
    wchar_t Full[MAX_PATH];
    int N;

    if (!ParseFileArg(Path, Full, MAX_PATH)) { wprintf(L"用法：SbgDiskCtl log -save <文件>\n"); return 1; }
    f = OpenAppendShared(Full);
    if (!f) {
        wprintf(L"[!] 打不开输出文件：%s（错误 %lu）\n", Full, GetLastError());
        return 1;
    }
    WriteStatsHeader(f, "SNAPSHOT");
    N = DrainLog(f);
    fclose(f);
    wprintf(L"已导出 %d 条 -> %s\n", N, Full);
    return 0;
}

/* log -watch <文件> [秒]：持续跟写。秒=0 或缺省表示一直跑（开机自启用这个） */
static int WatchLog(const wchar_t *Path, int Seconds)
{
    FILE *f;
    wchar_t Full[MAX_PATH];
    ULONGLONG Deadline = 0;

    if (!ParseFileArg(Path, Full, MAX_PATH)) {
        wprintf(L"用法：SbgDiskCtl log -watch <文件> [秒，0=常驻]\n");
        return 1;
    }
    f = OpenAppendShared(Full);
    if (!f) {
        wprintf(L"[!] 打不开输出文件：%s（错误 %lu）\n", Full, GetLastError());
        return 1;
    }
    WriteStatsHeader(f, "WATCH-START");
    (void)DrainLog(f);                      /* 先把存量写进去，同时登记去重表 */
    if (Seconds > 0) { Deadline = GetTickCount64() + (ULONGLONG)Seconds * 1000ull; }

    for (;;) {
        Sleep(500);
        (void)DrainLog(f);
        if (Deadline && GetTickCount64() >= Deadline) { break; }
    }
    WriteStatsHeader(f, "WATCH-STOP");
    fclose(f);
    return 0;
}

/*----------------------------- main --------------------------------------*/
int wmain(int argc, wchar_t **argv)
{
    if (argc >= 2 && (_wcsicmp(argv[1], L"/?") == 0 || _wcsicmp(argv[1], L"-h") == 0 ||
                      _wcsicmp(argv[1], L"--help") == 0)) {
        wprintf(L"SbgDiskCtl [status|on|off|audit|volwrite on|off|range <MB>|allow <镜像>|allow -list|allow -clear|"
                L"log [n]|log -save <文件>|log -watch <文件> [秒]|log -clear|ping]\n");
        return 0;
    }

    if (!OpenDev()) { return 1; }

    if (argc == 1 || _wcsicmp(argv[1], L"status") == 0) {
        ShowStatus();
        CloseDev();
        return 0;
    }

    if (_wcsicmp(argv[1], L"ping") == 0) {
        ULONG Build = 0;
        DWORD Bytes = 0;
        if (DevIoctl(IOCTL_SBGDISK_PING, NULL, 0, &Build, sizeof(Build), &Bytes)) {
            wprintf(L"驱动构建戳 = %lu\n", Build);
        }
        CloseDev();
        return 0;
    }

    if (_wcsicmp(argv[1], L"on") == 0 || _wcsicmp(argv[1], L"off") == 0 ||
        _wcsicmp(argv[1], L"audit") == 0) {
        ULONG P = (_wcsicmp(argv[1], L"on") == 0) ? SBGDISK_POLICY_BLOCK :
                  (_wcsicmp(argv[1], L"off") == 0) ? SBGDISK_POLICY_OFF : SBGDISK_POLICY_AUDIT;
        DWORD Bytes = 0;
        if (DevIoctl(IOCTL_SBGDISK_SET_POLICY, &P, sizeof(P), NULL, 0, &Bytes)) {
            wprintf(L"已切到 %s\n", PolicyName(P));
            if (RegSetDword(L"Policy", P)) {
                wprintf(L"已持久化到注册表（重启后仍生效）\n");
            }
        }
        CloseDev();
        return 0;
    }

    if (_wcsicmp(argv[1], L"volwrite") == 0) {
        ULONG V = 0;
        DWORD Bytes = 0;
        if (argc >= 3 && _wcsicmp(argv[2], L"on") == 0) { V = 1; }
        else if (argc >= 3 && _wcsicmp(argv[2], L"off") == 0) { V = 0; }
        else { wprintf(L"用法：SbgDiskCtl volwrite on|off（卷级裸写拦截）\n"); CloseDev(); return 1; }
        if (DevIoctl(IOCTL_SBGDISK_SET_VOLWRITE, &V, sizeof(V), NULL, 0, &Bytes)) {
            wprintf(V ? L"卷级裸写拦截：已开启\n" : L"卷级裸写拦截：已关闭（只统计）\n");
            RegSetDword(L"VolumeWrite", V);
        }
        CloseDev();
        return 0;
    }

    if (_wcsicmp(argv[1], L"range") == 0) {
        ULONG MB = 0;
        DWORD Bytes = 0;
        if (argc < 3) { wprintf(L"用法：SbgDiskCtl range <MB>（0 = 整盘）\n"); CloseDev(); return 1; }
        MB = (ULONG)_wtoi(argv[2]);
        if (DevIoctl(IOCTL_SBGDISK_SET_RANGE, &MB, sizeof(MB), NULL, 0, &Bytes)) {
            wprintf(MB ? L"只保护盘前 %lu MB\n" : L"改为保护整个磁盘\n", MB);
            RegSetDword(L"RangeMB", MB);
        }
        CloseDev();
        return 0;
    }

    if (_wcsicmp(argv[1], L"allow") == 0) {
        if (argc >= 3 && _wcsicmp(argv[2], L"-list") == 0) {
            SBGDISK_ALLOW_ITEM Items[SBGDISK_MAX_ALLOW];
            DWORD Bytes = 0;
            if (DevIoctl(IOCTL_SBGDISK_LIST_ALLOW, NULL, 0, Items, sizeof(Items), &Bytes)) {
                DWORD n = Bytes / (DWORD)sizeof(SBGDISK_ALLOW_ITEM);
                if (n == 0) { wprintf(L"（允许名单为空）\n"); }
                for (DWORD i = 0; i < n; i++) { wprintf(L"  %hs\n", Items[i].Image); }
            }
        } else if (argc >= 3 && _wcsicmp(argv[2], L"-clear") == 0) {
            DWORD Bytes = 0;
            if (DevIoctl(IOCTL_SBGDISK_CLEAR_ALLOW, NULL, 0, NULL, 0, &Bytes)) {
                RegAllowClear();
                wprintf(L"允许名单已清空\n");
            }
        } else if (argc >= 3) {
            SBGDISK_ALLOW_ITEM Item;
            DWORD Bytes = 0;
            ZeroMemory(&Item, sizeof(Item));
            WideCharToMultiByte(CP_ACP, 0, argv[2], -1, Item.Image, SBGDISK_IMAGE_LEN, NULL, NULL);
            if (DevIoctl(IOCTL_SBGDISK_ADD_ALLOW, &Item, sizeof(Item), NULL, 0, &Bytes)) {
                wprintf(L"已允许：%hs\n", Item.Image);
                RegAllowAdd(argv[2]);
            }
        } else {
            wprintf(L"用法：SbgDiskCtl allow <镜像名> | allow -list | allow -clear\n");
        }
        CloseDev();
        return 0;
    }

    if (_wcsicmp(argv[1], L"log") == 0) {
        if (argc >= 4 && _wcsicmp(argv[2], L"-save") == 0) {
            int rc = SaveLog(argv[3]);
            CloseDev();
            return rc;
        }
        if (argc >= 4 && _wcsicmp(argv[2], L"-watch") == 0) {
            int sec = (argc >= 5) ? _wtoi(argv[4]) : 0;
            int rc = WatchLog(argv[3], sec);
            CloseDev();
            return rc;
        }
        if (argc >= 3 && _wcsicmp(argv[2], L"-clear") == 0) {
            DWORD Bytes = 0;
            if (DevIoctl(IOCTL_SBGDISK_CLEAR_LOG, NULL, 0, NULL, 0, &Bytes)) {
                wprintf(L"记录已清空\n");
            }
        } else {
            int n = (argc >= 3) ? _wtoi(argv[2]) : 20;
            ShowLog(n);
        }
        CloseDev();
        return 0;
    }

    wprintf(L"未知命令：%s\n（SbgDiskCtl /? 看用法）\n", argv[1]);
    CloseDev();
    return 1;
}
