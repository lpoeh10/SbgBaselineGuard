/*============================================================================
  SbgCli.c  -  系统基线保护器 · 命令行验收工具

  用途：不依赖面板即可验证整条链路。
    SbgCli ping                     驱动是否在
    SbgCli stats                    统计
    SbgCli list                     当前挂起队列
    SbgCli allow <id> [pid] [remember]
    SbgCli deny  <id>
    SbgCli mode normal|audit|maint
    SbgCli timeout <秒>
    SbgCli path <entry>             D:\Cache 形式，驱动内部转成 \Cache
    SbgCli testwrite                往 System32 写一个探针文件（默认 8 秒超时后自删）
============================================================================*/
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <wchar.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <io.h>
#include <fcntl.h>
#include <locale.h>

/* v2.37：整树封章启用"文件哈希缓存"，重建时只读变过的文件 */
#define SBG_WANT_TREE_CACHE 1
#include "../common/SbgIoctl.h"
#include "../common/SbgHash.h"
#include "../common/SbgBus.h"

/* 见 wmain：压掉 CRT 的无效参数中止行为。
   v2.51（E21）：签名必须是官方的 _invalid_parameter_handler
   (表达式, 函数名, 文件, 行号, pReserved) —— 原来少了一个参数、还把行号位置写错，
   一旦真的走进这个处理器，被调用方按 5 个参数建栈、我方按 4 个读，属于 ABI 不匹配。
   平时看不出来，因为正常路径根本不会触发；但"平时不触发"不等于写错可以留着。 */
static void __cdecl SbgNoopInvalidParam(const wchar_t* e, const wchar_t* f,
                                        const wchar_t* file, unsigned int line,
                                        uintptr_t pReserved)
{
    (void)e; (void)f; (void)file; (void)line; (void)pReserved;
}

static HANDLE DevOpen(void)
{
    HANDLE h = CreateFileW(SBG_CTL_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        wprintf(L"打开 %s 失败：%lu（驱动未加载？）\n", SBG_CTL_WIN32_NAME, GetLastError());
    }
    return h;
}

static DWORD gLastIoctlErr = 0;   /* Ioctl 内部会 printf，之后 GetLastError 已被冲掉，单独留一份 */
static BOOL Ioctl(DWORD code, void* in, DWORD inLen, void* out, DWORD outLen, DWORD* ret)
{
    HANDLE h = DevOpen();
    DWORD br = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) { gLastIoctlErr = GetLastError(); return FALSE; }
    ok = DeviceIoControl(h, code, in, inLen, out, outLen, &br, NULL);
    gLastIoctlErr = ok ? 0 : GetLastError();
    if (ret) *ret = br;
    if (!ok && !(code == IOCTL_SBG_LIST && gLastIoctlErr == ERROR_NO_MORE_ITEMS))
        wprintf(L"IOCTL 0x%X 失败：%lu\n", code, gLastIoctlErr);
    CloseHandle(h);
    return ok;
}

static const wchar_t* OpName(ULONG op)
{
    switch (op) {
    case SBG_OP_CREATE_WRITE: return L"create-write";
    case SBG_OP_WRITE:        return L"write";
    case SBG_OP_DELETE:       return L"delete";
    case SBG_OP_RENAME:       return L"rename";
    case SBG_OP_TRUNCATE:     return L"truncate";
    case SBG_OP_SET_ATTR:     return L"setattr";
    default:                  return L"?";
    }
}

/* v2.51（E50）：配置文件一律"写临时文件 → 原子替换"。
   原来是就地 "w" 重写：服务侧 WatchFiles 检测到变化会立刻重读，
   正好撞上"文件已清空、还没写完"的那一瞬间，就会读到半截规则表
   （表现是白名单/发布者时灵时不灵）。写一半被杀还会把整份配置清空。
   这两个小工具把这段收成一处，下面所有重写全用它。 */
static FILE* AtomicBegin(const wchar_t* finalPath, wchar_t* tmp, size_t cchTmp)
{
    _snwprintf_s(tmp, cchTmp, _TRUNCATE, L"%s.tmp", finalPath);
    return _wfopen(tmp, L"w, ccs=UTF-8");
}

static BOOL AtomicCommit(const wchar_t* finalPath, const wchar_t* tmp, FILE* f)
{
    if (!f) return FALSE;
    if (fflush(f) != 0) { fclose(f); DeleteFileW(tmp); return FALSE; }
    fclose(f);
    if (!MoveFileExW(tmp, finalPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp);
        return FALSE;
    }
    return TRUE;
}

/* 单线程 CLI 用的简写版本：临时文件名放静态里，省得每个函数都加一个 tmp 变量。
   先 Begin 后 Commit，中间不要嵌套另一次 Begin（本程序没有这种用法）。 */
static wchar_t gAtomicTmp[MAX_PATH];
static FILE* AtomicBegin2(const wchar_t* finalPath)
{
    _snwprintf_s(gAtomicTmp, ARRAYSIZE(gAtomicTmp), _TRUNCATE, L"%s.tmp", finalPath);
    return _wfopen(gAtomicTmp, L"w, ccs=UTF-8");
}
static BOOL AtomicCommit2(const wchar_t* finalPath, FILE* f)
{
    return AtomicCommit(finalPath, gAtomicTmp, f);
}

/*---------------------------- 配置落盘（与 SbgService 共读） --------------*/
static void CfgDir(wchar_t* out, DWORD cch)
{
    GetModuleFileNameW(NULL, out, cch);
    { wchar_t* p = wcsrchr(out, L'\\'); if (p) *p = 0; }
}

/* 覆盖同名键：把其它行（含注释）原样抄过去，只替换这个键。
   v2.74ab：老实现会把所有 `#` 开头的行全部丢掉，然后自己写回两行注释 ——
   于是每次 `SbgCli mode/cache/...` 都会把 SaveConfig 写的那段说明（含 legacy/scope/
   cache 的解释和 3=密封 的说明）整段抹掉，并且写回一份早就过时的"0=正常"文案，
   同一个文件在两处代码里各有一套注释。现在改成：注释归 SaveConfig 管，CLI 只动键值行，
   并且把保留行上限从 128 提到 512（128 行时一条有几十个 path= 的配置会被截断）。 */
static void CfgSet(const wchar_t* key, const wchar_t* value)
{
    wchar_t dir[MAX_PATH], file[MAX_PATH], tmp[MAX_PATH], line[SBG_MAX_PATH + 64];
    wchar_t* keep[512];
    int keepN = 0, i;
    FILE* f;
    size_t kl = wcslen(key);

    CfgDir(dir, MAX_PATH);
    _snwprintf_s(file, MAX_PATH, _TRUNCATE, L"%s\\sbgconfig.ini", dir);

    for (i = 0; i < 512; i++) keep[i] = NULL;
    f = _wfopen(file, L"r, ccs=UTF-8");
    if (f) {
        while (keepN < 512 && fgetws(line, SBG_MAX_PATH + 64, f)) {
            size_t n = wcslen(line);
            wchar_t* v;
            while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r')) line[--n] = 0;
            if (n == 0) continue;
            v = wcschr(line, L'=');
            if (v && _wcsnicmp(line, key, kl) == 0 && line[kl] == L'=') continue;
            keep[keepN++] = _wcsdup(line);
        }
        fclose(f);
        if (keepN >= 512) {
            /* 截断就宁可不写：写下去等于把后面那些 path= 删掉 */
            for (i = 0; i < keepN; i++) free(keep[i]);
            wprintf(L"配置行数超过 512，已放弃本次写入（避免截断丢配置）\n");
            return;
        }
    }
    f = AtomicBegin(file, tmp, ARRAYSIZE(tmp));
    if (!f) {
        for (i = 0; i < keepN; i++) free(keep[i]);
        return;
    }
    for (i = 0; i < keepN; i++) {
        fwprintf(f, L"%s\n", keep[i]);
        free(keep[i]);
    }
    fwprintf(f, L"%s=%s\n", key, value);
    AtomicCommit(file, tmp, f);            /* v2.51（E50） */
}

/* 追加一行（保护路径可能多条） */
static void CfgAppend(const wchar_t* key, const wchar_t* value)
{
    wchar_t dir[MAX_PATH], file[MAX_PATH];
    FILE* f;
    CfgDir(dir, MAX_PATH);
    _snwprintf_s(file, MAX_PATH, _TRUNCATE, L"%s\\sbgconfig.ini", dir);
    f = _wfopen(file, L"a, ccs=UTF-8");
    if (!f) return;
    fwprintf(f, L"%s=%s\n", key, value);
    fclose(f);
}

static void CfgPathFile(wchar_t* out, DWORD cch)
{
    wchar_t dir[MAX_PATH];
    CfgDir(dir, MAX_PATH);
    _snwprintf_s(out, cch, _TRUNCATE, L"%s\\installmode.txt", dir);
}

/* 读配置键（同名键取最后一条） */
static BOOL CfgGet(const wchar_t* key, wchar_t* out, DWORD cch)
{
    wchar_t dir[MAX_PATH], file[MAX_PATH], line[SBG_MAX_PATH + 64];
    FILE* f;
    BOOL ok = FALSE;
    size_t kl = wcslen(key);

    out[0] = 0;
    CfgDir(dir, MAX_PATH);
    _snwprintf_s(file, MAX_PATH, _TRUNCATE, L"%s\\sbgconfig.ini", dir);
    f = _wfopen(file, L"r, ccs=UTF-8");
    if (!f) return FALSE;
    while (fgetws(line, SBG_MAX_PATH + 64, f)) {
        size_t n = wcslen(line);
        while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r')) line[--n] = 0;
        if (_wcsnicmp(line, key, kl) == 0 && line[kl] == L'=') {
            wcsncpy_s(out, cch, line + kl + 1, _TRUNCATE);
            ok = TRUE;
        }
    }
    fclose(f);
    return ok;
}

/* 临时文件 / 缓存重定向：cache | on | off | root <绝对路径> */
static int CmdCache(int argc, wchar_t** argv)
{
    wchar_t v[SBG_MAX_PATH];

    if (argc < 3) {
        wchar_t temp[SBG_MAX_PATH];
        DWORD cb = sizeof(temp);
        BOOL has = CfgGet(L"cache", v, SBG_MAX_PATH);
        wprintf(L"临时文件/缓存重定向：%s\n", (!has || _wtoi(v) != 0) ? L"开启" : L"关闭");
        if (CfgGet(L"cacheroot", v, SBG_MAX_PATH)) wprintf(L"  重定向根目录：%s\n", v);
        temp[0] = 0; cb = sizeof(temp);
        if (RegGetValueW(HKEY_LOCAL_MACHINE,
                         L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
                         L"TEMP", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, NULL, temp, &cb) == ERROR_SUCCESS)
            wprintf(L"  机器 TEMP 现值：%s\n", temp);

        /* 目录联接接管状态：系统缓存是硬编码路径，只能看目录本身是不是联接 */
        {
            HKEY lk;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Links", 0,
                              KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &lk) == ERROR_SUCCESS) {
                DWORD li = 0;
                int shown = 0;
                for (;;) {
                    wchar_t nm[96], val[SBG_MAX_PATH * 2 + 8];
                    DWORD cch = ARRAYSIZE(nm), cbv = sizeof(val), type = 0;
                    wchar_t* bar;
                    DWORD attr;

                    if (RegEnumValueW(lk, li++, nm, &cch, NULL, &type, (BYTE*)val, &cbv) != ERROR_SUCCESS)
                        break;
                    if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
                    bar = wcschr(val, L'|');
                    if (!bar) continue;
                    if (!shown) { wprintf(L"  目录联接（整机缓存接管）：\n"); shown = 1; }
                    *bar = 0;
                    attr = GetFileAttributesW(val);
                    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT))
                        wprintf(L"    [已接管] %s -> %s\n", val, bar + 1);
                    else
                        wprintf(L"    [未接管] %s（目标 %s，多为被占用，重启后重试）\n", val, bar + 1);
                }
                RegCloseKey(lk);
            }
        }

        /* v2.80a（D1，VM 实测 2026-12-27）：上面那张表只由服务写
           （HKLM\SOFTWARE\SbgBaselineGuard\Links），管的只是服务自己建的那批联接。
           安装脚本 install\redirect.ps1 另外还建了 5 条（SystemTemp / Minidump /
           LiveKernelReports / Panther / config\systemprofile 下的 Temp），它们根本
           不在表里——于是 `SbgCli cache` 报 15 条、实际接管 20 条。用户拿这个数字
           当"到底重定向了多少"就会错。
           下面这段不看任何内部表：逐个问文件系统"你是不是联接"，并读出真实目标。
           以后无论谁建的联接都能被看见，表漏了也不影响结论。 */
        {
            static const PCWSTR kProbe[] = {
                L"C:\\Windows\\SystemTemp",
                L"C:\\Windows\\Minidump",
                L"C:\\Windows\\LiveKernelReports",
                L"C:\\Windows\\Panther",
                L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Temp",
            };
            int shown = 0, on = 0;
            ULONG pi;

            for (pi = 0; pi < ARRAYSIZE(kProbe); pi++) {
                DWORD a = GetFileAttributesW(kProbe[pi]);
                if (a == INVALID_FILE_ATTRIBUTES) continue;
                if (!shown) {
                    wprintf(L"  目录联接（安装脚本建的那批，直接探测文件系统而非查表）：\n");
                    shown = 1;
                }
                if (a & FILE_ATTRIBUTE_REPARSE_POINT) {
                    wchar_t real[MAX_PATH * 2];
                    HANDLE h = CreateFileW(kProbe[pi], 0,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                           NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
                    real[0] = 0;
                    if (h != INVALID_HANDLE_VALUE) {
                        DWORD r = GetFinalPathNameByHandleW(h, real, ARRAYSIZE(real),
                                                            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
                        if (r == 0 || r >= ARRAYSIZE(real)) real[0] = 0;
                        CloseHandle(h);
                    }
                    on++;
                    if (real[0]) wprintf(L"    [已接管] %s -> %s\n", kProbe[pi], real);
                    else         wprintf(L"    [已接管] %s\n", kProbe[pi]);
                } else {
                    wprintf(L"    [未接管] %s\n", kProbe[pi]);
                }
            }
            if (shown) {
                wprintf(L"  合计：这张补充表有 %d 条处于接管状态；两段相加才是真实总数\n"
                        L"        （上面服务表里同一路径也会出现，别重复计数）。\n", on);
            }
        }

        wprintf(L"用法： SbgCli cache | cache on | cache off | cache root <绝对路径>\n");
        return 0;
    }
    if (_wcsicmp(argv[2], L"on") == 0) {
        CfgSet(L"cache", L"1");
        wprintf(L"已开启：临时文件与浏览器缓存将重定向（服务 1 秒内生效）\n");
        return 0;
    }
    if (_wcsicmp(argv[2], L"off") == 0) {
        CfgSet(L"cache", L"0");
        wprintf(L"已关闭：机器 TEMP/TMP 与浏览器缓存策略会还原为系统原值\n");
        return 0;
    }
    if (_wcsicmp(argv[2], L"root") == 0 && argc > 3) {
        if (!wcschr(argv[3], L':')) { wprintf(L"请给绝对路径，例如 D:\\SbgData\n"); return 2; }
        CfgSet(L"cacheroot", argv[3]);
        wprintf(L"重定向根目录已改为 %s（服务 1 秒内迁移并生效）\n", argv[3]);
        return 0;
    }
    wprintf(L"用法： SbgCli cache | cache on | cache off | cache root <绝对路径>\n");
    return 2;
}

/* 保护范围开关：scope | scope full | scope narrow
   以前只能手改 sbgconfig.ini 里那一行，改错一个字母就退回 9 条，还没人告诉用户。 */
static int CmdScope(int argc, wchar_t** argv)
{
    wchar_t v[64];

    if (argc < 3) {
        const wchar_t* cur = CfgGet(L"scope", v, 64) ? v : L"narrow";
        wprintf(L"保护范围：%s\n", cur);
        wprintf(L"  narrow = 只保护配置文件里 path= 列出的目录；没写则用内置 9 条核心子目录\n");
        wprintf(L"  full   = 整树（\\Windows、Program Files、WindowsApps、Defender 全目录），\n");
        wprintf(L"           外来程序一律只读，微软签名的程序照常写\n");
        wprintf(L"用法： SbgCli scope full | scope narrow（改完用 SbgCli status 看实际条数）\n");
        return 0;
    }
    if (_wcsicmp(argv[2], L"full") == 0) {
        CfgSet(L"scope", L"full");
        wprintf(L"已切到整树。服务 1 秒内重新下发策略；\n");
        wprintf(L"若驱动还是旧版（ABI < 0x00021400），日志会写“整树保护待生效”，重启后生效。\n");
        return 0;
    }
    if (_wcsicmp(argv[2], L"narrow") == 0) {
        CfgSet(L"scope", L"narrow");
        wprintf(L"已切回窄口径：只保护 path= 列出的目录（没写则内置 9 条），改完立刻生效\n");
        return 0;
    }
    wprintf(L"用法： SbgCli scope full | scope narrow\n");
    return 2;
}

/* 系统维护宿主名单：serving | add <exe> | del <exe> | legacy on|off */
static void ServingFile(wchar_t* out, DWORD cch)
{
    wchar_t dir[MAX_PATH];
    CfgDir(dir, MAX_PATH);
    _snwprintf_s(out, cch, _TRUNCATE, L"%s\\servicing.txt", dir);
}

static int CmdServing(int argc, wchar_t** argv)
{
    wchar_t file[MAX_PATH], line[128];
    wchar_t* keep[64];
    int keepN = 0, i;
    FILE* f;

    ServingFile(file, MAX_PATH);

    if (argc > 2 && _wcsicmp(argv[2], L"legacy") == 0) {
        if (argc > 3) {
            BOOL on = (_wcsicmp(argv[3], L"on") == 0 || _wtoi(argv[3]) != 0);
            CfgSet(L"legacy", on ? L"1" : L"0");
            wprintf(on ? L"已退回旧判定：微软签名即放行（用黑名单减通用工具）\n"
                       : L"已切换到白名单判定：只有系统维护宿主可写保护区\n");
            return 0;
        }
        CfgGet(L"legacy", line, 128);
        wprintf(L"当前判定：%s\n", (!line[0] || _wtoi(line) == 0) ? L"服务宿主白名单（推荐）" : L"旧的黑名单");
        return 0;
    }

    for (i = 0; i < 64; i++) keep[i] = NULL;
    f = _wfopen(file, L"r, ccs=UTF-8");
    if (f) {
        while (keepN < 64 && fgetws(line, 128, f)) {
            size_t n = wcslen(line);
            while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r' || line[n - 1] == L' ')) line[--n] = 0;
            if (n == 0 || line[0] == L'#') continue;
            keep[keepN++] = _wcsdup(line);
        }
        fclose(f);
    }

    if (argc < 3) {
        wprintf(L"系统维护宿主名单（只有这些程序被允许写保护区）：\n");
        wprintf(L"  内置：msiexec.exe TrustedInstaller.exe TiWorker.exe drvinst.exe pnputil.exe dism.exe dismhost.exe\n");
        wprintf(L"        wusa.exe poqexec.exe sfc.exe sfc_os.exe svchost.exe spoolsv.exe MpCmdRun.exe MsMpEng.exe\n");
        wprintf(L"  文件追加（servicing.txt）：\n");
        for (i = 0; i < keepN; i++) { wprintf(L"  %s\n", keep[i]); free(keep[i]); }
        return 0;
    }

    if ((_wcsicmp(argv[2], L"add") == 0 || _wcsicmp(argv[2], L"del") == 0) && argc > 3) {
        BOOL add = (_wcsicmp(argv[2], L"add") == 0);
        BOOL found = FALSE;
        f = AtomicBegin2(file);            /* v2.51（E50） */
        if (!f) { wprintf(L"无法写入 %s（需要管理员权限）\n", file); return 1; }
        fwprintf(f, L"# 系统维护宿主名单：一行一个可执行文件名\n");
        for (i = 0; i < keepN; i++) {
            if (_wcsicmp(keep[i], argv[3]) == 0) {
                found = TRUE;
                if (!add) { free(keep[i]); continue; }
            }
            fwprintf(f, L"%s\n", keep[i]);
            free(keep[i]);
        }
        if (add && !found) fwprintf(f, L"%s\n", argv[3]);
        if (!AtomicCommit2(file, f)) { wprintf(L"写入 %s 失败，原文件未改\n", file); return 1; }
        wprintf(add ? L"已加入维护宿主名单：%s\n" : L"已从维护宿主名单移除：%s\n", argv[3]);
        return 0;
    }

    wprintf(L"用法： SbgCli serving | serving add <exe> | serving del <exe> | serving legacy on|off\n");
    return 2;
}

/*---------------------------- 命令 ---------------------------------------*/
static int CmdPing(void)
{
    ULONG v = 0, br = 0;
    if (!Ioctl(IOCTL_SBG_PING, NULL, 0, &v, sizeof(v), &br)) return 1;
    wprintf(L"驱动在线，版本 0x%08X\n", v);
    return 0;
}

static int CmdStats(void)
{
    SBG_STATS s;
    DWORD br = 0;
    ZeroMemory(&s, sizeof(s));
    if (!Ioctl(IOCTL_SBG_GET_STATS, NULL, 0, &s, sizeof(s), &br)) return 1;
    wprintf(L"模式 %lu   超时 %lu 秒   待批 %lu\n",
            s.Mode, s.TimeoutSeconds, s.PendingCount);
    wprintf(L"拦截 %lu  批准 %lu  拒绝 %lu  超时 %lu  重定向 %lu\n",
            s.TotalIntercepted, s.TotalAllowed, s.TotalDenied, s.TotalTimedOut, s.TotalRedirected);
    wprintf(L"保护路径 %lu 条   白名单 %lu 项\n", s.ProtectPathCount, s.WhitelistCount);
    wprintf(L"密封秒拒 %lu   可信系统进程 %lu   刚批准放行 %lu\n",
            s.SealedBlocked, s.TrustedPids, s.Reserved);
    /* v2.74k：可信表改成 PID+创建时间后，必须能看见"心跳多旧"和"PID 复用挡了几次"，
       否则服务挂了、表过期了、PID 被复用这三种情况从外面看都是"一切正常"。 */
    if (s.TrustAgeSeconds == 0xFFFFFFFFul)
        wprintf(L"可信表世代 未下发（驱动侧 fail-open）\n");
    else
        wprintf(L"可信表世代 %lu 秒前更新（心跳 30 秒）   名称未知 %lu   复用拦截 %lu\n",
                s.TrustAgeSeconds, s.NameUnknown, s.PidReuseMiss);
    /* v2.80：构建戳。和 bin\SbgFilter.sys 编译时的 SBG_BUILD_STAMP 对得上，
       才说明内核里跑的是刚部署的那份；对不上就是还在跑旧模块（需要重启或 fltmc 重载）。 */
    if (s.Build == 0)
        wprintf(L"驱动构建戳 未上报（旧驱动，早于 v2.80）\n");
    else
        wprintf(L"驱动构建戳 %lu（源码 SBG_BUILD_STAMP）\n", s.Build);
    return 0;
}

/* v2.47：把内核地址翻成"模块名 + 段内偏移"。
   推理依据：内核模块按 64 KB 对齐装载，所以蓝屏转储里 P3 的低 16 位就够定位
   （五个转储的低 16 位全是 0xFF35 → 同一个模块的同一个偏移）。
   模块基址用 EnumDeviceDrivers 取，按地址升序后做区间归属。 */
static void SbgResolveKernelAddr(ULONGLONG addr, wchar_t* out, size_t cch)
{
    typedef BOOL  (WINAPI* PFN_ENUM)(LPVOID*, DWORD, LPDWORD);
    typedef DWORD (WINAPI* PFN_NAME)(LPVOID, LPWSTR, DWORD);
    static ULONG_PTR bases[1024];
    HMODULE k32;
    PFN_ENUM pEnum;
    PFN_NAME pName;
    DWORD need = 0, i, j, n, best = 0;
    BOOL have = FALSE;
    wchar_t nm[MAX_PATH];

    out[0] = 0;
    k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return;
    pEnum = (PFN_ENUM)(void*)GetProcAddress(k32, "K32EnumDeviceDrivers");
    pName = (PFN_NAME)(void*)GetProcAddress(k32, "K32GetDeviceDriverBaseNameW");
    if (!pEnum || !pName) return;
    if (!pEnum((LPVOID*)bases, sizeof(bases), &need)) return;
    n = need / (DWORD)sizeof(ULONG_PTR);
    if (n > ARRAYSIZE(bases)) n = ARRAYSIZE(bases);
    for (i = 1; i < n; i++) {           /* 插入排序：不依赖驱动枚举本身的顺序 */
        ULONG_PTR v = bases[i];
        j = i;
        while (j > 0 && bases[j - 1] > v) { bases[j] = bases[j - 1]; j--; }
        bases[j] = v;
    }
    for (i = 0; i < n; i++) {
        if ((ULONGLONG)bases[i] <= addr) { best = i; have = TRUE; }
        else break;
    }
    if (!have) { _snwprintf_s(out, cch, _TRUNCATE, L"不在任何内核模块内"); return; }
    nm[0] = 0;
    pName((LPVOID)bases[best], nm, MAX_PATH);
    _snwprintf_s(out, cch, _TRUNCATE, L"%s + 0x%llX", nm, addr - (ULONGLONG)bases[best]);
}

/* v2.47：看一眼驱动兜住的内核异常现场。
   有异常时这里的 Address / FaultAddr 就等价于蓝屏转储里的 P3 / P1，
   可以直接和 build\SbgFilter.map 对表。 */
static int CmdFault(void)
{
    SBG_FAULT f;
    DWORD br = 0;
    wchar_t where[512], faultAt[512];

    ZeroMemory(&f, sizeof(f));
    if (!Ioctl(IOCTL_SBG_GET_FAULT, NULL, 0, &f, sizeof(f), &br)) return 1;
    if (f.Count == 0) {
        wprintf(L"没有兜住过内核异常（判定路径干净）。\n");
        return 0;
    }
    SbgResolveKernelAddr(f.Address, where, ARRAYSIZE(where));
    SbgResolveKernelAddr(f.FaultAddr, faultAt, ARRAYSIZE(faultAt));
    wprintf(L"累计兜住异常 %lu 次，最近一次：\n", f.Count);
    wprintf(L"  异常码    : 0x%08lX（0xC0000005 = 访问违例）\n", f.Code);
    wprintf(L"  出错指令  : 0x%016llX  →  %s\n", f.Address, where);
    wprintf(L"  访问类型  : %llu（0 读 / 1 写 / 8 取指）\n", f.AccessType);
    wprintf(L"  被访问地址: 0x%016llX  →  %s\n", f.FaultAddr, faultAt);
    wprintf(L"  位置      : %lu（1 创建 2 写 3 改信息 4 注册表）\n", f.Where);
    wprintf(L"  模式/PID  : %lu / %lu\n", f.Mode, f.Pid);
    return 0;
}

static int CmdList(void)
{
    SBG_QUERY q;
    PSBG_EVENT buf;
    DWORD br = 0, cchBuf = (DWORD)(sizeof(SBG_EVENT) * 32);
    ULONG n, i;
    int rc = 1;

    /* v2.51（E43）：32 条事件 ≈ 52 KB，原来摆在栈上（/analyze C6262 53,052 字节）。
       控制台程序 1 MB 栈虽然撑得住，但这里没有任何理由占着；改堆分配，单出口释放。 */
    buf = (PSBG_EVENT)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cchBuf);
    if (!buf) { wprintf(L"内存不足\n"); return 1; }

    ZeroMemory(&q, sizeof(q));
    q.Max = 32;
    if (!Ioctl(IOCTL_SBG_LIST, &q, sizeof(q), buf, cchBuf, &br)) {
        /* 驱动用 STATUS_NO_MORE_ENTRIES（用户态 259）表示"队列空"，
           这在密封模式下是最常见的正常结果，不该当成错误报出来。 */
        if (gLastIoctlErr == ERROR_NO_MORE_ITEMS) { wprintf(L"（队列为空）\n"); rc = 0; }
        goto done;
    }
    /* v2.51（E36）：两个边界都自己兜住——
       1) 返回字节数超过我们给的缓冲时按缓冲截断（驱动那头已经加了 IOCTL 收口，
          这里再兜一层，毕竟"对方应该做对了"不是安全边界）；
       2) 事件里的字符串按结构体字段长度限制打印，没有结束符也不能一路扫下去。 */
    if (br > cchBuf) br = cchBuf;
    n = br / (ULONG)sizeof(SBG_EVENT);
    if (n == 0) { wprintf(L"（队列为空）\n"); rc = 0; goto done; }

    wprintf(L"%-6s %-8s %-14s %-6s %s\n", L"ID", L"PID", L"操作", L"剩余", L"目标");
    for (i = 0; i < n; i++) {
        PSBG_EVENT e = &buf[i];
        wchar_t safePath[SBG_MAX_PATH + 1], safeProc[SBG_MAX_PROC_PATH + 1];

        wcsncpy_s(safePath, ARRAYSIZE(safePath), e->Path, wcsnlen_s(e->Path, SBG_MAX_PATH));
        wcsncpy_s(safeProc, ARRAYSIZE(safeProc), e->ProcessPath, wcsnlen_s(e->ProcessPath, SBG_MAX_PROC_PATH));
        wprintf(L"%-6llu %-8lu %-14s %-6lu %s\n",
                e->Id, e->Pid, OpName(e->Operation), e->ExpireSeconds, safePath);
        wprintf(L"       └ %s\n", safeProc);
    }
    rc = 0;
done:
    HeapFree(GetProcessHeap(), 0, buf);
    return rc;
}

/* 走共享内存总线下发决策：和面板完全同一条路径，服务收到后立刻执行。
   驱动里已经没有这个 id 的挂起项时（服务已接管、或请求已超时），
   再退回老 IOCTL 只会拿到 1168，所以总线优先、IOCTL 兜底。 */
static BOOL BusDecide(unsigned long long id, ULONG action, ULONG remember)
{
    HANDLE h;
    PSBG_BUS bus = NULL;
    BOOL done = FALSE;
    int i;

    h = OpenFileMappingW(FILE_MAP_WRITE, FALSE, SBG_BUS_NAME);
    if (!h) h = OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, SBG_BUS_NAME);
    if (!h) return FALSE;

    bus = (PSBG_BUS)MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0);
    if (!bus) bus = (PSBG_BUS)MapViewOfFile(h, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0);
    if (bus && bus->Magic == SBG_BUS_MAGIC && bus->Version == SBG_BUS_VERSION) {
        for (i = 0; i < SBG_BUS_SLOTS; i++) {
            PSBG_BUS_ITEM it = &bus->Slots[i];
            if (it->Id == id && InterlockedCompareExchange(&it->State, 0, 0) == SBG_SLOT_PENDING) {
                it->Remember = remember;
                InterlockedExchange(&it->State,
                    action == SBG_DECISION_ALLOW ? SBG_SLOT_APPROVED : SBG_SLOT_DENIED);
                done = TRUE;
                break;
            }
        }
    }
    if (bus) UnmapViewOfFile(bus);
    CloseHandle(h);
    return done;
}

static int CmdDecide(int argc, wchar_t** argv, ULONG action)
{
    SBG_DECISION d;
    DWORD br = 0;
    if (argc < 3) { wprintf(L"用法：SbgCli allow|deny <id> [pid] [remember]\n"); return 2; }
    ZeroMemory(&d, sizeof(d));
    d.Id = _wtoi64(argv[2]);
    d.Action = action;
    if (argc > 3) d.Pid = (ULONG)_wtoi(argv[3]);
    if (argc > 4) d.Remember = (ULONG)_wtoi(argv[4]);

    if (BusDecide(d.Id, action, d.Remember)) {
        wprintf(L"已下发：id=%llu %s（经用户态服务）\n", d.Id,
                action == SBG_DECISION_ALLOW ? L"批准" : L"拒绝");
        return 0;
    }
    if (!Ioctl(IOCTL_SBG_DECIDE, &d, sizeof(d), NULL, 0, &br)) {
        wprintf(L"下发失败：找不到 id=%llu 的挂起请求（可能已超时或已处理）\n", d.Id);
        return 1;
    }
    wprintf(L"已下发：id=%llu %s（经驱动直连）\n", d.Id,
            action == SBG_DECISION_ALLOW ? L"批准" : L"拒绝");
    return 0;
}

/* v2.74（C01）：`SbgCli mode maintenance` 原来只把模式推给驱动，**完全不写 openwin.txt**。
   于是这条命令等于"无限期关闭只读保护"：服务侧没有到期时间，也就不会自动推回密封，
   和"临时解锁、到点恢复"的语义正好相反（macOS 关 SIP 至少还要进一次恢复模式）。
   现在维护模式必须带到期时间：`mode maintenance [分钟]`，默认 30，范围 1-1440；
   切到任何非维护模式都会顺手删掉 openwin.txt，避免残留旧窗口。 */
static void CliDir(wchar_t* out, DWORD cch);   /* 定义在下方，这里先声明 */

static int CmdMode(wchar_t* arg, int minutes)
{
    SBG_CFG_SET c;
    DWORD br = 0;
    wchar_t dir[MAX_PATH], ofile[MAX_PATH];
    ZeroMemory(&c, sizeof(c));
    if (_wcsicmp(arg, L"normal") == 0) c.Mode = SBG_MODE_NORMAL;
    else if (_wcsicmp(arg, L"audit") == 0) c.Mode = SBG_MODE_AUDIT;
    else if (_wcsicmp(arg, L"sealed") == 0 || _wcsicmp(arg, L"readonly") == 0) c.Mode = SBG_MODE_SEALED;
    else if (_wcsicmp(arg, L"maint") == 0 || _wcsicmp(arg, L"maintenance") == 0) c.Mode = SBG_MODE_MAINTENANCE;
    else { wprintf(L"未知模式：%s\n", arg); return 2; }

    CliDir(dir, MAX_PATH);
    _snwprintf_s(ofile, MAX_PATH, _TRUNCATE, L"%s\\openwin.txt", dir);

    if (c.Mode == SBG_MODE_MAINTENANCE) {
        LONGLONG exp;
        FILE* f;

        if (minutes <= 0) minutes = 30;
        if (minutes > 1440) { wprintf(L"分钟范围 1-1440\n"); return 2; }
        exp = (LONGLONG)time(NULL) + (LONGLONG)minutes * 60;
        /* 先落盘再让驱动点头：顺序反了会有一段"驱动已维护、盘上没窗口"的空窗，
           服务算应生效模式时会把它推回密封（托盘侧 v2.51 T05 同款修法）。 */
        f = AtomicBegin2(ofile);
        if (!f) { wprintf(L"无法写入 %s（需要管理员权限）\n", ofile); return 1; }
        fwprintf(f, L"expiry=%lld\n", exp);
        if (!AtomicCommit2(ofile, f)) { wprintf(L"写入 %s 失败，原文件未改\n", ofile); return 1; }
        if (!Ioctl(IOCTL_SBG_SET_CONFIG, &c, sizeof(c), NULL, 0, &br)) {
            DeleteFileW(ofile);
            return 1;
        }
        /* C01 根因：维护模式**不能**写进持久配置。写进去以后 gMode 恒为 1，
           服务算"到期该回密封"时又被配置顶回维护，解锁就永远不会结束。
           窗口期之内持久策略仍然是密封（3），恢复与否只由 openwin.txt 决定。 */
        CfgSet(L"mode", L"3");
        wprintf(L"模式已切换为 %lu（临时解锁 %d 分钟，到点自动恢复只读；"
                L"持久策略仍是密封，重启即回只读）\n", c.Mode, minutes);
        return 0;
    }

    if (!Ioctl(IOCTL_SBG_SET_CONFIG, &c, sizeof(c), NULL, 0, &br)) return 1;
    DeleteFileW(ofile);
    {
        wchar_t v[8];
        _snwprintf_s(v, 8, _TRUNCATE, L"%lu", c.Mode);
        CfgSet(L"mode", v);
    }
    wprintf(L"模式已切换为 %lu（已写入配置，重启后保持）\n", c.Mode);
    return 0;
}

static int CmdTimeout(wchar_t* arg)
{
    SBG_CFG_SET c;
    DWORD br = 0;
    ZeroMemory(&c, sizeof(c));
    c.Mode = 0xFF;                    /* 不合法值 => 驱动不改模式 */
    c.TimeoutSeconds = (ULONG)_wtoi(arg);
    if (c.TimeoutSeconds == 0 || c.TimeoutSeconds > 3600) { wprintf(L"超时范围 1-3600\n"); return 2; }
    if (!Ioctl(IOCTL_SBG_SET_CONFIG, &c, sizeof(c), NULL, 0, &br)) return 1;
    CfgSet(L"timeout", arg);
    wprintf(L"超时已设为 %lu 秒\n", c.TimeoutSeconds);
    return 0;
}

static int CmdPath(wchar_t* arg)
{
    SBG_CFG_PATH p;
    DWORD br = 0;

    /* v2.80：`SbgCli path` 不带参数时，原来会一路掉到"未知命令：path"。
       保护路径是这张表最常被人工核对的东西，至少该能列出来。 */
    if (!arg) {
        wchar_t dir[MAX_PATH], file[MAX_PATH], line[512];
        FILE* f;
        int n = 0;
        CliDir(dir, MAX_PATH);
        _snwprintf_s(file, MAX_PATH, _TRUNCATE, L"%s\\sbgconfig.ini", dir);
        f = _wfopen(file, L"r, ccs=UTF-8");
        wprintf(L"保护路径（配置文件里的 path= 行）：\n");
        if (f) {
            while (fgetws(line, 512, f)) {
                wchar_t* s = line;
                size_t len;
                while (*s == L' ' || *s == L'\t') s++;
                if (_wcsnicmp(s, L"path=", 5) != 0) continue;
                len = wcslen(s);
                while (len && (s[len - 1] == L'\n' || s[len - 1] == L'\r' || s[len - 1] == L' ')) s[--len] = 0;
                wprintf(L"  %s\n", s + 5);
                n++;
            }
            fclose(f);
        }
        if (!n) wprintf(L"  （配置里没有 path= 行，驱动侧用的是内置默认目录）\n");
        wprintf(L"用法： SbgCli path <绝对路径>   （追加一条并写入配置）\n");
        return 0;
    }

    ZeroMemory(&p, sizeof(p));
    p.Kind = 0;
    wcsncpy_s(p.Text, SBG_MAX_PATH, arg, _TRUNCATE);
    if (!Ioctl(IOCTL_SBG_ADD_PATH, &p, sizeof(p), NULL, 0, &br)) return 1;
    CfgAppend(L"path", arg);
    wprintf(L"已追加保护路径：%s（已写入配置）\n", arg);
    return 0;
}

/* 查询当前策略：不带参数时打印驱动里的模式与超时 */
static int CmdShowPolicy(const wchar_t* what)
{
    SBG_STATS s;
    DWORD br = 0;
    ZeroMemory(&s, sizeof(s));
    if (!Ioctl(IOCTL_SBG_GET_STATS, NULL, 0, &s, sizeof(s), &br)) return 1;
    if (_wcsicmp(what, L"mode") == 0) {
        static const wchar_t* names[] = { L"normal(审批)", L"maint(解锁/全放行)", L"audit(只记录)", L"sealed(只读/密封)" };
        wprintf(L"当前模式：%lu %s\n", s.Mode, s.Mode <= SBG_MODE_SEALED ? names[s.Mode] : L"?");
    } else {
        wprintf(L"当前超时：%lu 秒\n", s.TimeoutSeconds);
    }
    return 0;
}

/* 安装模式：install <镜像名> <分钟> | install off | install（列表） */
static int CmdInstall(int argc, wchar_t** argv)
{
    wchar_t file[MAX_PATH], line[256];
    wchar_t* keep[64];
    int keepN = 0, i;
    FILE* f;

    CfgPathFile(file, MAX_PATH);
    for (i = 0; i < 64; i++) keep[i] = NULL;
    f = _wfopen(file, L"r, ccs=UTF-8");
    if (f) {
        while (keepN < 64 && fgetws(line, 256, f)) {
            size_t n = wcslen(line);
            while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r')) line[--n] = 0;
            if (n == 0 || line[0] == L'#') continue;
            keep[keepN++] = _wcsdup(line);
        }
        fclose(f);
    }

    if (argc < 3) {
        wprintf(L"当前安装模式规则（镜像名|到期Unix秒）：\n");
        if (keepN == 0) wprintf(L"  （空）\n");
        for (i = 0; i < keepN; i++) { wprintf(L"  %s\n", keep[i]); free(keep[i]); }
        return 0;
    }

    if (_wcsicmp(argv[2], L"off") == 0) {
        f = AtomicBegin2(file);            /* v2.51（E50） */
        if (f) {
            fwprintf(f, L"# 安装模式规则：镜像名|到期Unix秒\n");
            AtomicCommit2(file, f);
        }
        for (i = 0; i < keepN; i++) free(keep[i]);
        wprintf(L"安装模式已清空\n");
        return 0;
    }

    if (argc < 4) { wprintf(L"用法：SbgCli install <镜像名，如 drvinst.exe> <分钟> | off\n"); return 2; }

    {
        const wchar_t* image = argv[2];
        int minutes = _wtoi(argv[3]);
        LONGLONG exp;
        if (minutes < 1 || minutes > 1440) { wprintf(L"分钟范围 1-1440\n"); return 2; }
        exp = (LONGLONG)time(NULL) + (LONGLONG)minutes * 60;

        f = AtomicBegin2(file);            /* v2.51（E50） */
        if (!f) { wprintf(L"无法写入 %s\n", file); return 1; }
        fwprintf(f, L"# 安装模式规则：镜像名|到期Unix秒\n");
        for (i = 0; i < keepN; i++) {
            wchar_t* bar = wcschr(keep[i], L'|');
            const wchar_t* e = L"0";
            if (bar) { *bar = 0; e = bar + 1; }
            if (_wcsicmp(keep[i], image) != 0) fwprintf(f, L"%s|%s\n", keep[i], e);
            free(keep[i]);
        }
        fwprintf(f, L"%s|%lld\n", image, exp);
        if (!AtomicCommit2(file, f)) { wprintf(L"写入 %s 失败，原文件未改\n", file); return 1; }
        wprintf(L"已开启安装模式：%s，未来 %d 分钟内该进程对保护区的写入自动放行\n", image, minutes);
    }
    return 0;
}

/*---------------------------- 发布者与基线 ------------------------------*/
static void CliDir(wchar_t* out, DWORD cch)
{
    GetModuleFileNameW(NULL, out, cch);
    { wchar_t* p = wcsrchr(out, L'\\'); if (p) *p = 0; }
}

static int CmdSig(const wchar_t* file)
{
    wchar_t signer[160];

    /* v2.80a（D4）：以前 argc==2 时直接掉到末尾的"未知命令：sig"，和 pub / mode /
       path 无参给用法的习惯不一致。这里补上用法提示。 */
    if (!file || !file[0]) {
        wprintf(L"用法： SbgCli sig <文件路径>\n");
        wprintf(L"  读出该文件的数字签名者，并给出可直接执行的加入发布者白名单的命令。\n");
        wprintf(L"  例： SbgCli.exe sig C:\\Windows\\System32\\notepad.exe\n");
        return 2;
    }
    if (SbgGetSigner(file, signer, 160)) {
        wprintf(L"签名者：%s\n", signer);
        wprintf(L"加入发布者白名单： SbgCli.exe pub add \"%s\"\n", signer);
        return 0;
    }
    wprintf(L"未取到有效数字签名（文件未签名、已被篡改，或证书链不受信任）\n");
    return 1;
}

static int CmdPub(int argc, wchar_t** argv)
{
    wchar_t dir[MAX_PATH], file[MAX_PATH], line[256];
    FILE* f;

    CliDir(dir, MAX_PATH);
    _snwprintf_s(file, MAX_PATH, _TRUNCATE, L"%s\\publishers.txt", dir);

    if (argc == 2 || (argc > 2 && _wcsicmp(argv[2], L"list") == 0)) {
        int n = 0;
        f = _wfopen(file, L"r, ccs=UTF-8");
        wprintf(L"发布者白名单（%s）：\n", file);
        if (f) {
            while (fgetws(line, 256, f)) {
                size_t k = wcslen(line);
                while (k && (line[k - 1] == L'\n' || line[k - 1] == L'\r')) line[--k] = 0;
                if (k == 0 || line[0] == L'#') continue;
                wprintf(L"  %s\n", line);
                n++;
            }
            fclose(f);
        }
        wprintf(L"共 %d 条\n", n);
        return 0;
    }

    if (_wcsicmp(argv[2], L"add") == 0 && argc > 3) {
        wchar_t* keep[64];
        int keepN = 0, i, dup = 0;
        for (i = 0; i < 64; i++) keep[i] = NULL;
        f = _wfopen(file, L"r, ccs=UTF-8");
        if (f) {
            while (keepN < 64 && fgetws(line, 256, f)) {
                size_t k = wcslen(line);
                while (k && (line[k - 1] == L'\n' || line[k - 1] == L'\r')) line[--k] = 0;
                if (k == 0 || line[0] == L'#') continue;
                if (_wcsicmp(line, argv[3]) == 0) dup = 1;
                keep[keepN++] = _wcsdup(line);
            }
            fclose(f);
        }
        f = AtomicBegin2(file);            /* v2.51（E50） */
        if (!f) { wprintf(L"无法写入 %s\n", file); return 1; }
        fwprintf(f, L"# 发布者白名单：一行一个签名者显示名，命中即自动放行（SbgCli sig <文件> 可查）\n");
        for (i = 0; i < keepN; i++) { fwprintf(f, L"%s\n", keep[i]); free(keep[i]); }
        if (!dup) fwprintf(f, L"%s\n", argv[3]);
        if (!AtomicCommit2(file, f)) { wprintf(L"写入 %s 失败，原文件未改\n", file); return 1; }
        wprintf(dup ? L"已存在：%s\n" : L"已加入发布者白名单：%s\n", argv[3]);
        return 0;
    }

    if (_wcsicmp(argv[2], L"del") == 0 && argc > 3) {
        wchar_t* keep[64];
        int keepN = 0, i;
        for (i = 0; i < 64; i++) keep[i] = NULL;
        f = _wfopen(file, L"r, ccs=UTF-8");
        if (f) {
            while (keepN < 64 && fgetws(line, 256, f)) {
                size_t k = wcslen(line);
                while (k && (line[k - 1] == L'\n' || line[k - 1] == L'\r')) line[--k] = 0;
                if (k == 0 || line[0] == L'#') continue;
                if (_wcsicmp(line, argv[3]) == 0) continue;
                keep[keepN++] = _wcsdup(line);
            }
            fclose(f);
        }
        f = AtomicBegin2(file);            /* v2.51（E50） */
        if (!f) return 1;
        fwprintf(f, L"# 发布者白名单：一行一个签名者显示名，命中即自动放行（SbgCli sig <文件> 可查）\n");
        for (i = 0; i < keepN; i++) { fwprintf(f, L"%s\n", keep[i]); free(keep[i]); }
        if (!AtomicCommit2(file, f)) { wprintf(L"写入 %s 失败，原文件未改\n", file); return 1; }
        wprintf(L"已删除（若存在）：%s\n", argv[3]);
        return 0;
    }

    wprintf(L"用法： SbgCli.exe pub list | pub add \"<签名者>\" | pub del \"<签名者>\" | pub trust <已签名文件>\n");
    return 1;
}

static int CmdPubTrust(const wchar_t* file)
{
    wchar_t signer[160], cmd[512], *argv[4];
    if (!SbgGetSigner(file, signer, 160)) {
        wprintf(L"该文件没有可用数字签名，无法加入发布者白名单\n");
        return 1;
    }
    argv[0] = L"SbgCli.exe"; argv[1] = L"pub"; argv[2] = L"add"; argv[3] = signer;
    (void)cmd;
    return CmdPub(4, argv);
}

static int CmdBaseline(int argc, wchar_t** argv)
{
    wchar_t dir[MAX_PATH], file[MAX_PATH], path[MAX_PATH], hex[80], line[512];
    const wchar_t* root = _wgetenv(L"SystemRoot");
    ULONG i;
    FILE* f;

    if (!root) root = L"C:\\Windows";
    CliDir(dir, MAX_PATH);
    _snwprintf_s(file, MAX_PATH, _TRUNCATE, L"%s\\baseline.dat", dir);

    if (argc > 2 && _wcsicmp(argv[2], L"save") == 0) {
        int n = 0, miss = 0;
        wchar_t tmp[MAX_PATH];
        /* v2.51（E48）：原来是直接 "w" 就地重写 baseline.dat。
           两个后果：①服务/面板此刻正在读基线（启动校验、seal verify），
           会读到半截清单 —— 表现为"莫名其妙少了几项"；
           ②写到一半断电/被杀，基线就没了，封章从此"没有可用基线"。
           改成写临时文件、fsync 语义的原子替换，失败时旧文件不动。 */
        _snwprintf_s(tmp, MAX_PATH, _TRUNCATE, L"%s\\baseline.dat.tmp", dir);
        f = _wfopen(tmp, L"w, ccs=UTF-8");
        if (!f) { wprintf(L"无法写入 %s\n", tmp); return 1; }
        fwprintf(f, L"# 系统基线哈希：hash|相对 %%SystemRoot%% 的路径（SbgCli baseline save 生成）\n");
        for (i = 0; i < SBG_BASELINE_ITEM_COUNT; i++) {
            _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\%s", root, SbgBaselineItems[i]);
            if (!SbgSha256File(path, hex, 80)) { wprintf(L"  跳过（读不到）：%s\n", SbgBaselineItems[i]); miss++; continue; }
            fwprintf(f, L"%s|%s\n", hex, SbgBaselineItems[i]);
            n++;
        }
        if (fflush(f) != 0) { fclose(f); DeleteFileW(tmp); wprintf(L"写盘失败，基线未改动\n"); return 1; }
        fclose(f);
        if (n == 0) { DeleteFileW(tmp); wprintf(L"一项都没算出来，基线未改动\n"); return 1; }
        if (!MoveFileExW(tmp, file, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DWORD e = GetLastError();
            DeleteFileW(tmp);
            wprintf(L"基线替换失败（%lu），旧基线保留未动\n", e);
            return 1;
        }
        wprintf(L"基线已建立：%d 项写入 %s（跳过 %d 项）\n", n, file, miss);
        wprintf(L"服务会在下次启动时自动校验；也可随时 SbgCli.exe baseline verify\n");
        return 0;
    }

    if (argc > 2 && _wcsicmp(argv[2], L"verify") == 0) {
        int checked = 0, bad = 0, missing = 0;
        f = _wfopen(file, L"r, ccs=UTF-8");
        if (!f) { wprintf(L"还没有基线，请先执行： SbgCli.exe baseline save\n"); return 1; }
        while (fgetws(line, 512, f)) {
            wchar_t* bar;
            size_t k = wcslen(line);
            while (k && (line[k - 1] == L'\n' || line[k - 1] == L'\r')) line[--k] = 0;
            if (k == 0 || line[0] == L'#') continue;
            bar = wcschr(line, L'|');
            if (!bar) continue;
            *bar++ = 0;
            _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\%s", root, bar);
            checked++;
            if (!SbgSha256File(path, hex, 80)) { wprintf(L"  [缺失] %s\n", bar); missing++; continue; }
            if (_wcsicmp(hex, line) != 0) { wprintf(L"  [异常] %s\n         当前 %s\n         期望 %s\n", bar, hex, line); bad++; }
        }
        fclose(f);
        wprintf(L"基线校验：共 %d 项，正常 %d，异常 %d，缺失 %d\n", checked, checked - bad - missing, bad, missing);
        return (bad + missing) ? 2 : 0;
    }

    wprintf(L"用法： SbgCli.exe baseline save | baseline verify\n");
    return 1;
}

/*============================================================================
  系统封章（v2.11，对标 macOS 的签名系统卷 seal）
  ---------------------------------------------------------------------------
  baseline.dat 里每个文件算 SHA-256，逐条拼成 "相对路径=当前哈希"，
  整体再 SHA-256 得到根封章，存 seal.txt。以后每次校验都重算根值，
  任何一项被换/被删，根值都对不上。服务开机和每 6 小时会自动跑一次。
============================================================================*/
static void SealPaths(wchar_t* base, wchar_t* seal)
{
    wchar_t dir[MAX_PATH];
    CliDir(dir, MAX_PATH);
    _snwprintf_s(base, MAX_PATH, _TRUNCATE, L"%s\\baseline.dat", dir);
    _snwprintf_s(seal, MAX_PATH, _TRUNCATE, L"%s\\seal.txt", dir);
}

static BOOL SealWriteFileFmt(const wchar_t* sealPath, const wchar_t* hex, ULONG items,
                             const SBG_MERKLE_LEAF* leaf, ULONG lc, LONGLONG fullAt)
{
    wchar_t tmp[MAX_PATH];
    FILE* f;
    ULONG i;
    _snwprintf_s(tmp, MAX_PATH, _TRUNCATE, L"%s.tmp", sealPath);
    f = _wfopen(tmp, L"w, ccs=UTF-8");
    if (!f) return FALSE;
    fwprintf(f, L"# 系统封章 v2：叶子=文件哈希 中间层=目录聚合 根=seal（SbgCli seal build 重建）\n");
    fwprintf(f, L"format=merkle2\n");
    fwprintf(f, L"seal=%s\n", hex);
    fwprintf(f, L"items=%lu\n", items);
    fwprintf(f, L"built=%lld\n", (LONGLONG)time(NULL));
    fwprintf(f, L"full=%lld\n", fullAt);
    for (i = 0; i < lc; i++) fwprintf(f, L"leaf=%s|%s\n", leaf[i].Hash, leaf[i].Rel);
    fclose(f);
    /* v2.51（E75 同族）：这里也在改名前先 DeleteFileW。两次调用之间失败
       （被杀 / 目标被独占）就把 seal.txt 弄丢了。REPLACE_EXISTING 本身原子，
       不需要预删。 */
    if (MoveFileExW(tmp, sealPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return TRUE;
    DeleteFileW(tmp);
    return FALSE;
}

/* 读封章文件：根 + 叶子（v2 格式）；老格式只有 seal=/items=，叶子为空 */
static BOOL SealReadAll(const wchar_t* sealPath, wchar_t* hex, ULONG* items,
                        SBG_MERKLE_LEAF* leaf, ULONG cap, ULONG* lc, LONGLONG* fullAt)
{
    FILE* f;
    wchar_t line[512];
    BOOL have = FALSE;
    *lc = 0;
    hex[0] = 0;
    if (items) *items = 0;
    if (fullAt) *fullAt = 0;
    f = _wfopen(sealPath, L"r, ccs=UTF-8");
    if (!f) return FALSE;
    while (fgetws(line, 512, f)) {
        size_t n = wcslen(line);
        while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r' || line[n - 1] == L' ')) line[--n] = 0;
        if (_wcsnicmp(line, L"seal=", 5) == 0) { wcsncpy_s(hex, 65, line + 5, _TRUNCATE); have = hex[0] != 0; }
        else if (_wcsnicmp(line, L"items=", 6) == 0 && items) *items = (ULONG)_wtoi(line + 6);
        else if (_wcsnicmp(line, L"full=", 5) == 0 && fullAt) *fullAt = _wtoi64(line + 5);
        else if (_wcsnicmp(line, L"leaf=", 5) == 0) {
            wchar_t* bar = wcschr(line + 5, L'|');
            if (bar && *lc < cap) {
                *bar = 0;
                wcsncpy_s(leaf[*lc].Hash, ARRAYSIZE(leaf[0].Hash), line + 5, _TRUNCATE);
                wcsncpy_s(leaf[*lc].Rel, ARRAYSIZE(leaf[0].Rel), bar + 1, _TRUNCATE);
                (*lc)++;
            }
        }
    }
    fclose(f);
    return have;
}

/* 把结果同步到面板/服务读的注册表位置，面板不用等下一个 6 小时 */
static void SealPublish2(ULONG state, ULONG items, ULONG bad, const wchar_t* rootHex,
                         const wchar_t* firstBad, ULONG level, LONGLONG fullAt)
{
    HKEY k;
    DWORD v;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0, NULL, 0,
                        KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &k, NULL) != ERROR_SUCCESS) return;
    v = state;
    RegSetValueExW(k, L"State", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    v = items;
    RegSetValueExW(k, L"Items", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    v = bad;
    RegSetValueExW(k, L"Bad", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    v = (DWORD)time(NULL);
    RegSetValueExW(k, L"VerifiedAt", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    v = level;
    RegSetValueExW(k, L"Level", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    v = (DWORD)fullAt;
    RegSetValueExW(k, L"LastFull", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    if (rootHex) {
        RegSetValueExW(k, L"Seal", 0, REG_SZ, (const BYTE*)rootHex,
                       (DWORD)((wcslen(rootHex) + 1) * sizeof(wchar_t)));
    }
    RegSetValueExW(k, L"FirstBad", 0, REG_SZ, (const BYTE*)((firstBad && firstBad[0]) ? firstBad : L""),
                   (DWORD)((wcslen((firstBad && firstBad[0]) ? firstBad : L"") + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
}

/* 全量重建：算实际哈希 → 重写 baseline.dat → 算根 → 写 seal.txt。
   维护前先留 .snap（seal rollback 用）。 */
static int SealBuild(BOOL Snap, BOOL RefreshBaseline)
{
    wchar_t base[MAX_PATH], sealPath[MAX_PATH], root[MAX_PATH], tmp[MAX_PATH];
    SBG_MERKLE_LEAF* leaf;
    ULONG n, i, missing = 0;
    wchar_t calc[65];
    FILE* f;

    SealPaths(base, sealPath);
    _snwprintf_s(root, MAX_PATH, _TRUNCATE, L"%s", _wgetenv(L"SystemRoot") ? _wgetenv(L"SystemRoot") : L"C:\\Windows");

    if (Snap) {
        wchar_t s[MAX_PATH];
        _snwprintf_s(s, MAX_PATH, _TRUNCATE, L"%s.snap", base);
        CopyFileW(base, s, FALSE);
        _snwprintf_s(s, MAX_PATH, _TRUNCATE, L"%s.snap", sealPath);
        CopyFileW(sealPath, s, FALSE);
    }
    if (RefreshBaseline) {
        wchar_t* a[3] = { L"SbgCli.exe", L"baseline", L"save" };
        CmdBaseline(3, a);
    }

    leaf = (SBG_MERKLE_LEAF*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(SBG_MERKLE_LEAF) * SBG_MERKLE_MAX);
    if (!leaf) return 1;
    n = SbgMerkleLoad(base, leaf, SBG_MERKLE_MAX);
    if (n == 0) {
        wprintf(L"封章计算失败：没有基线（先 SbgCli baseline save）\n");
        HeapFree(GetProcessHeap(), 0, leaf);
        return 1;
    }

    /* 逐项复核实际文件；不在位的不进基线，只计数 */
    {
        ULONG keep = 0;
        for (i = 0; i < n; i++) {
            wchar_t p[MAX_PATH], actual[65];
            _snwprintf_s(p, MAX_PATH, _TRUNCATE, L"%s\\%s", root, leaf[i].Rel);
            if (!SbgSha256File(p, actual, 65)) { missing++; continue; }
            /* v2.51（E71）：keep == i 时源和目的是同一个缓冲区，wcsncpy_s 的
               重叠检查会走无效参数处理器（Release 下直接 __invoke_watson 终止）。
               绝大多数条目都是"在位"（keep==i），所以原来这条路径几乎每次封章都会踩到，
               只是恰好某些 CRT 版本放过了同指针。改成只在真正搬动时才拷贝。 */
            if (keep != i) {
                wcsncpy_s(leaf[keep].Rel, ARRAYSIZE(leaf[keep].Rel), leaf[i].Rel, _TRUNCATE);
            }
            wcsncpy_s(leaf[keep].Hash, ARRAYSIZE(leaf[keep].Hash), actual, _TRUNCATE);
            keep++;
        }
        n = keep;
    }
    if (n == 0 || !SbgMerkleRoot(leaf, n, calc, 65)) {
        wprintf(L"封章计算失败：根值算不出\n");
        HeapFree(GetProcessHeap(), 0, leaf);
        return 1;
    }

    /* 基线也跟着实际哈希走（维护后期望值就该更新） */
    /* v2.51（E49）：同 E32 —— 原来先 DeleteFileW(base) 再 MoveFileEx，
       两次调用之间失败（被杀、目标被独占）就把整份基线弄丢了。
       REPLACE_EXISTING 本身就是原子替换，不需要先删；失败就留着旧基线并报出来。 */
    _snwprintf_s(tmp, MAX_PATH, _TRUNCATE, L"%s.tmp", base);
    if ((f = _wfopen(tmp, L"w, ccs=UTF-8")) != NULL) {
        fwprintf(f, L"# 基线：安装/维护后重建的实际哈希（SbgCli baseline save 可重算）\n");
        for (i = 0; i < n; i++) fwprintf(f, L"%s|%s\n", leaf[i].Hash, leaf[i].Rel);
        if (fflush(f) != 0) { fclose(f); DeleteFileW(tmp); wprintf(L"基线写盘失败，旧基线保留\n"); }
        else {
            fclose(f);
            if (!MoveFileExW(tmp, base, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
                DWORD e = GetLastError();
                DeleteFileW(tmp);
                wprintf(L"基线替换失败（%lu），旧基线保留；封章仍会按新根值写入\n", e);
            }
        }
    }

    if (!SealWriteFileFmt(sealPath, calc, n, leaf, n, (LONGLONG)time(NULL))) {
        wprintf(L"写入 %s 失败（需要管理员权限）\n", sealPath);
        HeapFree(GetProcessHeap(), 0, leaf);
        return 1;
    }
    SealPublish2(1, n, missing, calc, NULL, 2, (LONGLONG)time(NULL));
    wprintf(L"封章已建立：%lu 项，根 %s（%lu 项文件不在位）\n", n, calc, missing);
    HeapFree(GetProcessHeap(), 0, leaf);
    return 0;
}

/*------------------ 整树封章：seal tree build / seal tree verify ----------
  对标 macOS SSV：一个根值代表 \Windows 全树（外加 Microsoft Shared）。
  只在维护窗或手动触发时算，日常运行不算。 */
static void TreePaths(wchar_t* out, size_t cch)
{
    wchar_t base[MAX_PATH], seal[MAX_PATH];
    wchar_t* p;
    SealPaths(base, seal);
    wcscpy_s(base, ARRAYSIZE(base), seal);
    p = wcsrchr(base, L'\\');
    if (p) *p = 0;
    swprintf_s(out, cch, L"%s\\seal_tree.txt", base);
}

/* 哈希缓存跟封章存档放同一个目录：seal_cache.txt */
static void TreeCachePath(wchar_t* out, size_t cch)
{
    wchar_t t[MAX_PATH];
    wchar_t* p;
    TreePaths(t, ARRAYSIZE(t));
    p = wcsrchr(t, L'\\');
    if (p) {
        wcscpy_s(p + 1, ARRAYSIZE(t) - (size_t)(p + 1 - t), L"seal_cache.txt");
    }
    wcsncpy_s(out, cch, t, _TRUNCATE);
}

/*------------------ NTFS 变更日志：日常"系统区有没有被写过" ----------
  微软文档的说法是：USN 变更日志持久记录卷上每一次增删改，查阅它来判断
  "对一组文件做过哪些修改"，比查时间戳或注册文件通知高效得多。所以日常判定
  不该是"把 21 GB 重算一遍"，而该是"问日志：自建章以来有没有落到 \Windows
  的写入"。没有记录就是没有改动的硬证据，毫秒级出结论；全量重算退回维护窗。

  1) 建章时把"日志编号 + 下一条记录号"存进 seal_tree.txt 的 USN 行；
  2) 判定时从那个位置往后读，把父目录解析出来，只挑落在 \Windows 底下的；
  3) 日志编号变了（卷被格式化 / journal 被清过）就老实说"没法快速证明"，
     绝不退化成"看起来没问题"。 */
typedef struct {
    DWORDLONG JournalId;
    USN       NextUsn;
} SBG_USN_MARK;

static ULONGLONG gSbgUsnNoise;   /* 可变目录里的写入，单独计数，不算篡改 */

static const wchar_t* SbgUsnReasonText(DWORD r)
{
    if (r & USN_REASON_FILE_CREATE)    return L"新建";
    if (r & USN_REASON_FILE_DELETE)    return L"删除";
    if (r & USN_REASON_RENAME_NEW_NAME) return L"改名（新名）";
    if (r & USN_REASON_RENAME_OLD_NAME) return L"改名（旧名）";
    if (r & USN_REASON_DATA_OVERWRITE)  return L"改写内容";
    if (r & USN_REASON_DATA_EXTEND)     return L"追加内容";
    if (r & USN_REASON_DATA_TRUNCATION) return L"截短内容";
    if (r & USN_REASON_BASIC_INFO_CHANGE) return L"改属性";
    if (r & USN_REASON_SECURITY_CHANGE) return L"改权限";
    /* 枚举接口对已关闭的文件常常只回一个"关闭"位，具体改动类型不带回来，
       这时不能装作看不见，直接说"写过"比编一个原因诚实。 */
    if (r & USN_REASON_CLOSE)          return L"写过（只留了关闭记录）";
    if (r == 0)                        return L"有变更记录（枚举未回传类型）";
    return L"改动（其它类型）";
}

/* \Windows 底下这些位置本来就会被系统自己写：预读、日志、临时文件、更新下载、
   驱动的安装缓存。macOS 的 SSV 同样把 /private/var 这类可变数据放在系统卷之外，
   系统卷本身保持静态。所以这些地方有写入不算"系统区被动过"，单独计数，
   既不掩盖、也别误报成篡改。 */
static BOOL SbgIsRuntimeNoise(const wchar_t* rel)
{
    /* 名单只有一份，和封章排除共用（SbgSealMutableRel）：否则"日志算噪音"
       和"日志进不进封章"迟早会走岔，出现"USN 说有写入、封章说没变化"的矛盾。 */
    return SbgSealMutableRel(rel);
}

static HANDLE SbgVolOpen(wchar_t* driveOut, size_t cchDrive)
{
    const wchar_t* sd = _wgetenv(L"SystemDrive");
    wchar_t path[32];
    if (cchDrive) {
        _snwprintf_s(path, ARRAYSIZE(path), _TRUNCATE, L"%s", sd ? sd : L"C:");
        wcsncpy_s(driveOut, cchDrive, path, _TRUNCATE);
    }
    _snwprintf_s(path, ARRAYSIZE(path), _TRUNCATE, L"\\\\.\\%s", sd ? sd : L"C:");
    return CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, 0, NULL);
}

static BOOL SbgUsnQuery(HANDLE vol, USN_JOURNAL_DATA_V0* jd)
{
    DWORD br = 0;
    return DeviceIoControl(vol, FSCTL_QUERY_USN_JOURNAL, NULL, 0, jd, sizeof(*jd), &br, NULL) != 0;
}

/* 用文件引用号反查路径：日志里只有父目录的引用号，没有路径。 */
static BOOL SbgPathByFrn(HANDLE vol, DWORDLONG frn, wchar_t* out, size_t cch)
{
    FILE_ID_DESCRIPTOR fid;
    HANDLE hf;
    wchar_t buf[1024];
    DWORD n;

    ZeroMemory(&fid, sizeof(fid));
    fid.dwSize = sizeof(fid);
    fid.Type = FileIdType;
    fid.FileId.QuadPart = frn;
    hf = OpenFileById(vol, &fid, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, 0);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    n = GetFinalPathNameByHandleW(hf, buf, ARRAYSIZE(buf), FILE_NAME_NORMALIZED);
    CloseHandle(hf);
    if (n == 0 || n >= ARRAYSIZE(buf)) return FALSE;
    wcsncpy_s(out, cch, buf, _TRUNCATE);   /* \\?\C:\Windows\... */
    return TRUE;
}

/* 从 mark 往后扫日志。返回 -1 = 日志不可用；0 = 系统区没被写；1 = 有写入。 */
static int SbgUsnScan(const SBG_USN_MARK* mark, int show, wchar_t drive[8],
                      ULONGLONG* totalOut, ULONGLONG* winOut)
{
    HANDLE vol;
    USN_JOURNAL_DATA_V0 jd;
    MFT_ENUM_DATA_V0 en;
    wchar_t sysPrefix[64];
    wchar_t drv[8] = L"C:";
    BYTE* buf;
    DWORD br = 0;
    ULONGLONG total = 0, win = 0;
    int shown = 0;
    ULONGLONG noise = 0;
    DWORDLONG start;
    size_t preLen;
    DWORD rdErr = 0;
    int pages = 0;

    if (totalOut) *totalOut = 0;
    if (winOut) *winOut = 0;

    vol = SbgVolOpen(drv, ARRAYSIZE(drv));
    if (drive) wcsncpy_s(drive, 8, drv, _TRUNCATE);
    if (vol == INVALID_HANDLE_VALUE) return -1;
    if (!SbgUsnQuery(vol, &jd)) { CloseHandle(vol); return -1; }
    if (jd.UsnJournalID != mark->JournalId) { CloseHandle(vol); return -1; }
    if (jd.NextUsn <= mark->NextUsn) { CloseHandle(vol); return 0; }

    if (_wgetenv(L"SBG_USN_TRACE")) {
        fwprintf(stderr, L"[usn] journal=%llu next=%llu anchor=%llu\n",
                 (unsigned long long)jd.UsnJournalID, (unsigned long long)jd.NextUsn,
                 (unsigned long long)mark->NextUsn);
    }

    buf = (BYTE*)HeapAlloc(GetProcessHeap(), 0, 512 * 1024);
    if (!buf) { CloseHandle(vol); return -1; }

    _snwprintf_s(sysPrefix, ARRAYSIZE(sysPrefix), _TRUNCATE, L"\\\\?\\%s\\Windows", drv);
    preLen = wcslen(sysPrefix);

    /* 用枚举接口而不是"从某个 USN 直接读"：后者要求起点正好落在一条变更记录
       的边界上，随便给个数字会被拒（实测 error 87）。枚举接口按文件表顺序走，
       只回 USN 落在 [锚点, 当前) 里的条目，起点无所谓对不对齐。 */
    ZeroMemory(&en, sizeof(en));
    en.StartFileReferenceNumber = 0;
    en.LowUsn = mark->NextUsn;
    en.HighUsn = jd.NextUsn;
    start = 0;

    for (;;) {
        USN_RECORD_V2* rec;
        DWORD off;
        BOOL ok;

        en.StartFileReferenceNumber = start;
        br = 0;
        ok = DeviceIoControl(vol, FSCTL_ENUM_USN_DATA, &en, sizeof(en),
                             buf, 512 * 1024, &br, NULL) != 0;
        if (!ok) {
            rdErr = GetLastError();
            if (rdErr == ERROR_HANDLE_EOF) rdErr = 0;   /* 走完了，不是失败 */
            if (_wgetenv(L"SBG_USN_TRACE"))
                fwprintf(stderr, L"[usn] enum start=%llu ok=%d br=%u err=%lu\n",
                         (unsigned long long)start, (int)ok, br, rdErr);
            break;
        }
        if (br < sizeof(USN)) break;

        memcpy(&start, buf, sizeof(USN));   /* 下一页的起点（下一个文件号） */
        off = sizeof(USN);
        while (off + sizeof(USN_RECORD_V2) <= br) {
            wchar_t parent[1024], full[1200];
            int nameLen;

            rec = (USN_RECORD_V2*)(buf + off);
            if (rec->RecordLength == 0 || off + rec->RecordLength > br) break;
            /* v2.51（E13）：记录内部的偏移/长度也必须自洽。否则 FileNameOffset 一旦
               越界，下面 %.*s 就会从缓冲区外面取字符（读越界，可能直接把 CLI 打死）。 */
            if (rec->FileNameOffset > rec->RecordLength ||
                rec->FileNameLength > rec->RecordLength - rec->FileNameOffset) {
                off += rec->RecordLength;
                continue;
            }
            if (rec->RecordLength < sizeof(USN_RECORD_V2)) break;
            off += rec->RecordLength;
            if (rec->MajorVersion != 2) continue;   /* 别的结构版本不猜字段位置 */

            total++;
            {
                static int traced;
                if (traced < 40 && _wgetenv(L"SBG_USN_TRACE") && wcscmp(_wgetenv(L"SBG_USN_TRACE"), L"2") == 0) {
                    int n2 = (int)(rec->FileNameLength / sizeof(wchar_t));
                    wprintf(L"[rec] usn=%llu 父=%s 名=%.*s\n", (unsigned long long)rec->Usn,
                            SbgPathByFrn(vol, rec->ParentFileReferenceNumber, parent, ARRAYSIZE(parent)) ? parent : L"<解不开>",
                            n2, (const wchar_t*)((const BYTE*)rec + rec->FileNameOffset));
                    traced++;
                }
            }
            if (!SbgPathByFrn(vol, rec->ParentFileReferenceNumber, parent, ARRAYSIZE(parent))) continue;
            if (_wcsnicmp(parent, sysPrefix, preLen) != 0) continue;
            if (parent[preLen] != L'\\' && parent[preLen] != 0) continue;
            /* 噪音判定必须看"整条路径"，不能只看父目录：
               C:\Windows\Minidump 本身被记一条时，父目录是 C:\Windows，rel 是空的。 */
            {
                wchar_t relFull[1200];
                int nlen = (int)(rec->FileNameLength / sizeof(wchar_t));
                const wchar_t* psub = parent + preLen;
                while (*psub == L'\\') psub++;
                if (nlen > 200) nlen = 200;
                if (*psub) _snwprintf_s(relFull, ARRAYSIZE(relFull), _TRUNCATE, L"%s\\%.*s", psub, nlen,
                                        (const wchar_t*)((const BYTE*)rec + rec->FileNameOffset));
                else       _snwprintf_s(relFull, ARRAYSIZE(relFull), _TRUNCATE, L"%.*s", nlen,
                                        (const wchar_t*)((const BYTE*)rec + rec->FileNameOffset));
                if (SbgIsRuntimeNoise(relFull)) { noise++; continue; }
            }

            win++;
            if (shown < show) {
                nameLen = (int)(rec->FileNameLength / sizeof(wchar_t));
                _snwprintf_s(full, ARRAYSIZE(full), _TRUNCATE, L"%s\\%.*s", parent, nameLen,
                             (const wchar_t*)((const BYTE*)rec + rec->FileNameOffset));
                wprintf(L"        %s  %s\n", full, SbgUsnReasonText(rec->Reason));
                shown++;
            }
        }
        pages++;
        if (start == 0 || pages > 400) break;   /* 一次最多读 200 MB 索引，防跑飞 */
    }

    HeapFree(GetProcessHeap(), 0, buf);
    CloseHandle(vol);
    /* 一条都没读到又碰上读失败：不能当成"没有变更"，必须老实报不可用，
       否则失败会伪装成"系统区干净"，这正是最危险的误报方向。 */
    if (total == 0 && rdErr != 0) return -1;
    gSbgUsnNoise = noise;
    if (totalOut) *totalOut = total;
    if (winOut) *winOut = win;
    return (win > 0) ? 1 : 0;
}

/* 读 seal_tree.txt 里的 USN 行 */
static BOOL TreeLoadUsnMark(const wchar_t* treePath, SBG_USN_MARK* mark)
{
    FILE* f = _wfopen(treePath, L"r, ccs=UTF-8");
    wchar_t line[512];
    BOOL hit = FALSE;
    if (!f) return FALSE;
    while (fgetws(line, ARRAYSIZE(line), f)) {
        if (wcsncmp(line, L"USN|", 4) != 0) continue;
        mark->JournalId = _wcstoui64(line + 4, NULL, 10);
        { wchar_t* bar = wcschr(line + 4, L'|'); if (bar) mark->NextUsn = (USN)_wcstoui64(bar + 1, NULL, 10); }
        hit = TRUE;
        break;
    }
    fclose(f);
    return hit;
}

/* 把日志层的结论记到注册表，面板/服务以后直接读，不用重新扫。 */
static void SbgUsnRecord(int state, ULONGLONG total, ULONGLONG win)
{
    HKEY k;
    DWORD v;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0, NULL, 0,
                        KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &k, NULL) != ERROR_SUCCESS) return;
    v = (DWORD)time(NULL);
    RegSetValueExW(k, L"UsnCheckedAt", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    v = (state == 1) ? 1u : (state == 0 ? 0u : 2u);   /* 0 干净 / 1 有写入 / 2 不可用 */
    RegSetValueExW(k, L"UsnState", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    v = (DWORD)win;
    RegSetValueExW(k, L"UsnWrites", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    v = (DWORD)total;
    RegSetValueExW(k, L"UsnTotal", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    RegCloseKey(k);
}

/* seal tree anchor —— 只补一行日志锚点，不重算封章。
   用途：旧版存档没有锚点、或维护窗里换过盘之后，想让日常判定能立刻工作。
   注意它只覆盖"从现在开始"的变更，建章到此刻之间的写入它看不到。 */
static int CmdSealTreeAnchor(void)
{
    wchar_t treePath[MAX_PATH], tmpPath[MAX_PATH], line[2048];
    HANDLE vol;
    USN_JOURNAL_DATA_V0 jd;
    FILE* in;
    FILE* out;
    BOOL wrote = FALSE;

    TreePaths(treePath, ARRAYSIZE(treePath));
    in = _wfopen(treePath, L"r, ccs=UTF-8");
    if (!in) {
        wprintf(L"还没有整树封章，先建章：SbgCli.exe seal tree build\n");
        return 1;
    }
    vol = SbgVolOpen(NULL, 0);
    /* v2.51（E39）：CreateFile 失败返回的是 INVALID_HANDLE_VALUE，但把 0(NULL) 也当无效更稳，
       否则后面 CloseHandle(0) 虽然无害，却会让"句柄没拿到"被当成"拿到了但打不开"。 */
    if (vol == INVALID_HANDLE_VALUE || vol == NULL || !SbgUsnQuery(vol, &jd)) {
        if (vol != INVALID_HANDLE_VALUE && vol != NULL) CloseHandle(vol);
        fclose(in);
        wprintf(L"查不到卷的变更日志（可能没开），这条路用不了\n");
        return 1;
    }
    CloseHandle(vol);

    _snwprintf_s(tmpPath, ARRAYSIZE(tmpPath), _TRUNCATE, L"%s.new", treePath);
    out = _wfopen(tmpPath, L"w, ccs=UTF-8");
    if (!out) { fclose(in); wprintf(L"写不了临时文件\n"); return 1; }
    while (fgetws(line, ARRAYSIZE(line), in)) {
        if (wcsncmp(line, L"USN|", 4) == 0) continue;   /* 丢掉旧锚点 */
        fwprintf(out, L"%s", line);
    }
    fwprintf(out, L"USN|%llu|%llu\n", (unsigned long long)jd.UsnJournalID,
             (unsigned long long)jd.NextUsn);
    wrote = TRUE;
    fclose(out);
    fclose(in);
    if (!wrote) return 1;
    if (!MoveFileExW(tmpPath, treePath, MOVEFILE_REPLACE_EXISTING)) {
        wprintf(L"替换存档失败（%lu）\n", GetLastError());
        return 1;
    }
    wprintf(L"日志锚点已写入：日志 %llu · 当前位置 %llu\n", (unsigned long long)jd.UsnJournalID,
            (unsigned long long)jd.NextUsn);
    wprintf(L"  覆盖范围：从现在起的写入。建章到此刻之间的改动它看不到，"
            L"要严格证明请 seal tree verify\n");
    return 0;
}

/* seal tree usn [条数] —— 把"自建章以来系统区被谁写过"直接列出来。
   不遍历文件、不读内容，只查日志；用来替代"根值不一致就重算 21 GB"。 */
static int CmdSealTreeUsn(int argc, wchar_t** argv, BOOL asTask)
{
    wchar_t treePath[MAX_PATH];
    SBG_USN_MARK mark;
    ULONGLONG total = 0, win = 0;
    int show = (argc > 4) ? _wtoi(argv[4]) : 20;
    DWORD t0 = GetTickCount();
    int r;

    TreePaths(treePath, ARRAYSIZE(treePath));
    if (!TreeLoadUsnMark(treePath, &mark)) {
        wprintf(L"这份存档没有日志锚点（旧版建的），重建一次封章就会写上：SbgCli.exe seal tree build\n");
        return 1;
    }
    if (show <= 0) show = 20;
    r = SbgUsnScan(&mark, show, NULL, &total, &win);
    SbgUsnRecord(r, total, win);
    if (r == -1) {
        wprintf(L"日志不可用：查询被拒或日志编号已变（卷被格式化 / 日志被清过），这条路证明不了什么\n");
        return 1;
    }
    if (win == 0) {
        wprintf(L"日志层 · 系统区干净\n  自建章以来这卷上共有 %llu 条变更，落在 \\Windows 下的 0 条"
                L"（另有 %llu 条落在预读/日志/临时这类运行时必写目录，属正常）\n"
                L"  含义：没有进程写过系统目录，封章的根值理应仍然成立（用时 %ums）\n",
                (unsigned long long)total, (unsigned long long)gSbgUsnNoise, GetTickCount() - t0);
        return 0;
    }
    wprintf(L"日志层 · 系统区有写入\n  卷上共 %llu 条变更，落在 \\Windows 下的 %llu 条（可变目录另有 %llu 条），前 %d 条如上\n"
            L"  下一步：seal tree dir <上级目录> 定位到子树，或 seal check <相对路径> 逐文件确认（用时 %ums）\n",
            (unsigned long long)total, (unsigned long long)win, (unsigned long long)gSbgUsnNoise,
            show, GetTickCount() - t0);
    /* 计划任务里跑的时候，"查到写入"不是任务失败，只有真出错才算失败 */
    return asTask ? 0 : 2;
}

/* seal tree quick —— 开机用的"根值比对"，不碰文件、不遍历目录。
   macOS 开机时引导程序校验的是 seal 这个根值本身，而不是重算整卷；
   这里对应的就是"读存档根值 + 读注册表副本 + 比对"，恒定为毫秒级。
   真正的全量重算交给 seal tree verify，只在维护期/月度跑。 */
static int CmdSealTreeQuick(void)
{
    wchar_t treePath[MAX_PATH], line[1024], saveRoot[65] = L"", regRoot[65] = L"";
    wchar_t* ctx = NULL, * tok;
    ULONG files = 0, dirs = 0, skipped = 0;
    ULONGLONG bytes = 0;
    DWORD cb = 0, type = 0;
    HKEY k;
    int state = 3;      /* 0 一致 / 1 不一致 / 2 没有封章 / 3 文件与注册表不匹配 */
    DWORD t0 = GetTickCount();

    TreePaths(treePath, ARRAYSIZE(treePath));
    {
        FILE* f = _wfopen(treePath, L"r, ccs=UTF-8");
        if (!f) {
            wprintf(L"整树封章 · 尚未建立（首次需在维护模式下执行：SbgCli.exe seal tree build）\n");
            /* v2.0：这里原来返回 1。SbgTreeQuick 是开机计划任务，"还没建章"是一种状态，
               不是任务执行失败——返回 1 会让任务计划每次开机都记一条 0x1，看着像坏了。
               改成返回 0，同时把状态明确写进注册表（TreeState=0 + 检查时间）。 */
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0, NULL, 0,
                                KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &k, NULL) == ERROR_SUCCESS) {
                DWORD v = (DWORD)time(NULL);
                RegSetValueExW(k, L"TreeCheckedAt", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
                v = 0;
                RegSetValueExW(k, L"TreeState", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
                RegCloseKey(k);
            }
            return 0;
        }
        if (fgetws(line, ARRAYSIZE(line), f)) {
            /* TREE|<root>|<files>|<dirs>|<skipped>|<bytes>|<unix> */
            tok = wcstok_s(line, L"|\r\n", &ctx);
            if (tok && wcscmp(tok, L"TREE") == 0) {
                tok = wcstok_s(NULL, L"|\r\n", &ctx);
                if (tok) wcsncpy_s(saveRoot, ARRAYSIZE(saveRoot), tok, _TRUNCATE);
                tok = wcstok_s(NULL, L"|\r\n", &ctx); if (tok) files = (ULONG)_wtoi(tok);
                tok = wcstok_s(NULL, L"|\r\n", &ctx); if (tok) dirs = (ULONG)_wtoi(tok);
                tok = wcstok_s(NULL, L"|\r\n", &ctx); if (tok) skipped = (ULONG)_wtoi(tok);
                tok = wcstok_s(NULL, L"|\r\n", &ctx); if (tok) bytes = _wcstoui64(tok, NULL, 10);
            }
        }
        fclose(f);
    }
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0,
                      KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        cb = sizeof(regRoot);
        RegQueryValueExW(k, L"TreeRoot", NULL, &type, (BYTE*)regRoot, &cb);
        RegCloseKey(k);
    }
    if (!saveRoot[0]) {
        wprintf(L"整树封章 · 存档损坏（读不到根值）\n");
        return 1;
    }
    if (!regRoot[0]) state = 3;
    else state = (_wcsicmp(saveRoot, regRoot) == 0) ? 0 : 1;

    /* 日志层证据：问一句"自建章以来 \Windows 底下被写过没有"。
       这是开机想知道的答案，几毫秒；和根值比对互为旁证——
       根值一致而日志说有人写过，就说明写的东西又还原了，值得看一眼。 */
    {
        SBG_USN_MARK mark;
        ULONGLONG total = 0, win = 0;
        int usn = -2;
        if (TreeLoadUsnMark(treePath, &mark)) usn = SbgUsnScan(&mark, 5, NULL, &total, &win);
        if (usn >= -1) SbgUsnRecord(usn < 0 ? 2 : usn, total, win);
        if (usn == -2) {
            wprintf(L"整树封章 · 日志层：这份存档是旧版建的，没有日志锚点（下次建章会补上）\n");
        } else if (usn == -1) {
            wprintf(L"整树封章 · 日志层：日志不可用（编号变了或查询被拒），快速判定作废\n");
        } else if (win == 0) {
            wprintf(L"整树封章 · 日志层：自建章以来系统区没有写入记录（卷上共 %llu 条变更，可变目录 %llu 条，"
                    L"都不在系统目录，%.0fms）\n",
                    (unsigned long long)total, (unsigned long long)gSbgUsnNoise,
                    (double)(GetTickCount() - t0));
        } else {
            wprintf(L"整树封章 · 日志层：系统区有 %llu 条写入记录（卷上共 %llu 条），涉及：\n",
                    (unsigned long long)win, (unsigned long long)total);
            {
                SBG_USN_MARK m2 = mark;
                SbgUsnScan(&m2, 5, NULL, NULL, NULL);   /* 复扫一遍把路径打出来（只打前 5 条） */
            }
        }
    }

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0, NULL, 0,
                        KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &k, NULL) == ERROR_SUCCESS) {
        DWORD v = (DWORD)time(NULL);
        RegSetValueExW(k, L"TreeCheckedAt", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
        v = (state == 0) ? 1 : 0;
        RegSetValueExW(k, L"TreeState", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
        RegCloseKey(k);
    }

    if (state == 0) {
        wprintf(L"整树封章 · 一致   根 %s…（%u 文件 / %u 目录 / %.2f GB，用时 %ums）\n",
                saveRoot, files, dirs, (double)bytes / 1073741824.0, GetTickCount() - t0);
        return 0;
    }
    if (state == 1) {
        wprintf(L"整树封章 · 不一致！存档根 %s… 与注册表副本 %s… 不符（用时 %ums）\n",
                saveRoot, regRoot, GetTickCount() - t0);
        return 2;
    }
    wprintf(L"整树封章 · 单副本（注册表里没有根值副本，可能被单独删改过）\n");
    return 2;
}
/* 读 seal_tree.txt 里的 SKIP 行（建章时打不开的文件），装进跳过名单。
   校验阶段必须先装好再遍历，否则"上次读不了、这次能读"会造成假不一致。 */
static void TreeLoadSkips(const wchar_t* treePath)
{
    FILE* f = _wfopen(treePath, L"r, ccs=UTF-8");
    wchar_t line[1024];
    if (!f) return;
    while (fgetws(line, ARRAYSIZE(line), f)) {
        size_t n;
        if (wcsncmp(line, L"SKIP|", 5) != 0) continue;
        n = wcslen(line);
        while (n > 0 && (line[n - 1] == L'\n' || line[n - 1] == L'\r')) line[--n] = 0;
        if (n > 5) SbgSkipAdd(line + 5);
    }
    fclose(f);
    SbgSkipSort();
    gSbgSkipOnVerify = TRUE;
}
/* 把存档里"某一层"的目录节点与本次实算的节点逐条比一遍。
   base 是这一层的父目录（顶层就是 Windows），只比 base 下紧邻一层。
   返回不一致的个数：0 表示全部对得上。 */
static int TreeCompareLevel(const wchar_t* treePath, const wchar_t* base, int showLimit)
{
    FILE* f = _wfopen(treePath, L"r, ccs=UTF-8");
    wchar_t line[1200];
    size_t baseLen = wcslen(base);
    int bad = 0, shown = 0, compared = 0;
    ULONG i;

    if (!f) return 0;
    while (fgetws(line, ARRAYSIZE(line), f)) {
        wchar_t* bar;
        const wchar_t* rel;
        size_t n, relLen;
        BOOL found = FALSE;
        if (wcsncmp(line, L"NODE|", 5) != 0) continue;
        n = wcslen(line);
        while (n > 0 && (line[n - 1] == L'\n' || line[n - 1] == L'\r')) line[--n] = 0;
        rel = line + 5;
        bar = wcschr(rel, L'|');
        if (!bar) continue;
        *bar = 0;
        /* 只认这一层：base\名字，且剩下的名字里不能再有反斜杠 */
        if (wcsncmp(rel, base, baseLen) != 0 || rel[baseLen] != L'\\') continue;
        if (wcschr(rel + baseLen + 1, L'\\') != NULL) continue;
        relLen = wcslen(rel);
        for (i = 0; i < gSbgNodes.count; i++) {
            const wchar_t* cur = gSbgNodes.line[i];
            if (wcsncmp(cur, rel, relLen) == 0 && cur[relLen] == L'|') {
                found = TRUE;
                compared++;
                if (_wcsicmp(cur + relLen + 1, bar + 1) != 0) {
                    bad++;
                    if (shown++ < showLimit) wprintf(L"        变更   %s\n", rel);
                }
                break;
            }
        }
        if (!found) {
            bad++;
            if (shown++ < showLimit) wprintf(L"        丢失   %s\n", rel);
        }
    }
    fclose(f);
    if (bad == 0 && compared == 0) wprintf(L"        这一层没有更细的节点可比（子目录太小没单独记），只能逐文件 seal check\n");
    else if (bad == 0) wprintf(L"        这一层目录节点全部一致\n");
    else if (bad > showLimit) wprintf(L"        …另有 %d 处未列出\n", bad - showLimit);
    return bad;
}

static int TreeReportNodeDiff(const wchar_t* treePath)
{
    wprintf(L"  定位   顶层目录节点比对：\n");
    return TreeCompareLevel(treePath, L"Windows", 8);
}

/* 从存档里取某个目录节点存的值 */
static BOOL TreeLookupNode(const wchar_t* treePath, const wchar_t* rel, wchar_t* out, size_t cch)
{
    FILE* f = _wfopen(treePath, L"r, ccs=UTF-8");
    wchar_t line[1200];
    size_t relLen = wcslen(rel);
    BOOL hit = FALSE;

    out[0] = 0;
    if (!f) return FALSE;
    while (fgetws(line, ARRAYSIZE(line), f)) {
        size_t n;
        if (wcsncmp(line, L"NODE|", 5) != 0) continue;
        n = wcslen(line);
        while (n > 0 && (line[n - 1] == L'\n' || line[n - 1] == L'\r')) line[--n] = 0;
        if (wcsncmp(line + 5, rel, relLen) == 0 && line[5 + relLen] == L'|') {
            _snwprintf_s(out, cch, _TRUNCATE, L"%s", line + 6 + relLen);
            hit = TRUE;
            break;
        }
    }
    fclose(f);
    return hit;
}

/* seal tree dir <相对路径>：只重算一棵子树，秒级。
   整树校验说"不一致"却不知道改在哪时，从 Windows 一路往下钻：
   seal tree dir Windows\Temp，再看它列的下一层哪些变了。 */
static int CmdSealTreeDir(int argc, wchar_t** argv)
{
    wchar_t treePath[MAX_PATH], rel[512], full[1024], hex[65] = L"", saved[80] = L"";
    SBG_TREE_STATS st;
    const wchar_t* in;
    const wchar_t* sysroot;
    DWORD attrs;
    int depth = 0, bad;
    ULONGLONG t0;

    if (argc <= 4) {
        wprintf(L"用法：SbgCli.exe seal tree dir <相对路径>\n  例：SbgCli.exe seal tree dir Windows\\Temp\n");
        return 1;
    }
    in = argv[4];
    while (*in == L'\\' || *in == L'/') in++;
    _snwprintf_s(rel, ARRAYSIZE(rel), _TRUNCATE, L"%s", in);
    /* 允许直接粘 C:\Windows\Temp：去掉盘符，统一成存档里那套"相对盘根"的写法 */
    if (rel[1] == L':') {
        in = rel + 2;
        while (*in == L'\\' || *in == L'/') in++;
        memmove(rel, in, (wcslen(in) + 1) * sizeof(wchar_t));
    }
    for (in = rel; *in; in++) if (*in == L'\\') depth++;
    sysroot = _wgetenv(L"SystemDrive");
    _snwprintf_s(full, ARRAYSIZE(full), _TRUNCATE, L"%s\\%s", sysroot ? sysroot : L"C:", rel);
    attrs = GetFileAttributesW(full);
    if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        wprintf(L"没有这个目录：%s\n", full);
        return 1;
    }

    memset(&st, 0, sizeof(st));
    TreePaths(treePath, ARRAYSIZE(treePath));
    TreeLoadSkips(treePath);
    gSbgNodeDepth = depth + 1;   /* 顺手记下下一层，方便继续往下钻 */
    t0 = GetTickCount();
    if (!SbgTreeDirHash(full, rel, &st, hex, ARRAYSIZE(hex))) {
        wprintf(L"这棵子树算不出来（原因码 %d）\n", gSbgTreeWhy);
        return 1;
    }

    wprintf(L"\n目录节点  %s\n  本次 %s\n  覆盖 %u 文件 / %u 目录 / %.2f MB（用时 %.1fs）\n",
            rel, hex, st.Files, st.Dirs, (double)st.Bytes / 1048576.0,
            (GetTickCount() - t0) / 1000.0);
    wprintf(L"  记录下 %u 个子目录节点（阈值 %d，本层 %d）\n", gSbgNodes.count, gSbgNodeDepth, depth);
    if (!TreeLookupNode(treePath, rel, saved, ARRAYSIZE(saved))) {
        wprintf(L"  存档 没有这个目录的记录（它不在上次建章的顶层节点里）\n");
        return 1;
    }
    wprintf(L"  存档 %s\n", saved);
    if (_wcsicmp(saved, hex) == 0) {
        wprintf(L"  结果 一致 —— 这棵子树没被动过\n");
        return 0;
    }
    wprintf(L"  结果 不一致 —— 往下钻：\n");
    bad = TreeCompareLevel(treePath, rel, 8);
    (void)bad;
    return 2;
}

/* v2.51（E41）：把宽串按 UTF-8 追加进定长缓冲。
   成功返回 TRUE 并前进 *used；失败（空间不够 / 无法转换）返回 FALSE，*used 不动。
   原来的写法直接 `used += WideCharToMultiByte(...) - 1`，失败时会写 cat[-1]。 */
static BOOL AppendUtf8(char* dst, size_t cap, int* used, const wchar_t* s)
{
    int cb;
    if (!dst || !used || !s || *used < 0) return FALSE;
    if ((size_t)*used + 2 >= cap) return FALSE;
    cb = WideCharToMultiByte(CP_UTF8, 0, s, -1, dst + *used, (int)(cap - (size_t)*used - 2), NULL, NULL);
    if (cb <= 1) return FALSE;
    *used += cb - 1;
    return TRUE;
}

static int CmdSealTree(int argc, wchar_t** argv)
{
    wchar_t treePath[MAX_PATH], root[2][MAX_PATH], rel[2][160], hex[2][80];
    SBG_TREE_STATS st[2];
    ULONGLONG bytes = 0;
    ULONG files = 0, dirs = 0, skipped = 0;
    wchar_t sealHex[65] = L"";
    char cat[1024];
    int used = 0, i;
    BOOL verify = (argc > 3 && _wcsicmp(argv[3], L"verify") == 0);
    BOOL quiet = (argc > 3 && _wcsicmp(argv[3], L"quiet") == 0);
    DWORD t0 = GetTickCount();

    if (argc > 3 && _wcsicmp(argv[3], L"quick") == 0) return CmdSealTreeQuick();
    if (argc > 3 && _wcsicmp(argv[3], L"usn") == 0) return CmdSealTreeUsn(argc, argv, FALSE);
    if (argc > 3 && _wcsicmp(argv[3], L"watch") == 0) return CmdSealTreeUsn(argc, argv, TRUE);
    if (argc > 3 && _wcsicmp(argv[3], L"anchor") == 0) return CmdSealTreeAnchor();
    if (argc > 3 && _wcsicmp(argv[3], L"dir") == 0) return CmdSealTreeDir(argc, argv);

    if (argc <= 3 || (!verify && _wcsicmp(argv[3], L"build") != 0 && !quiet)) {
        wprintf(L"用法：\n  SbgCli.exe seal tree build    全量重建整树封章（首次几分钟；之后只读变过的文件，秒级）\n"
                L"  SbgCli.exe seal tree build full   忽略哈希缓存，强制全量重算\n"
                L"  SbgCli.exe seal tree verify   重算全树并与存档根值比对（默认不吃缓存）\n"
                L"  SbgCli.exe seal tree verify fast  吃缓存快速自查（不用于取证）\n"
                L"  SbgCli.exe seal tree quick    只比对存档根值与注册表副本（毫秒级，开机用）\n"
                L"  SbgCli.exe seal tree dir <相对路径>  只重算一棵子树，秒级，用来定位改动\n");
        return 1;
    }

    TreePaths(treePath, ARRAYSIZE(treePath));
    /* v2.37：建章吃缓存（只读变过的文件），校验默认不吃（缓存省时间，不代替读盘）。
       要强制全量重算：seal tree build full；要快速自查：seal tree verify fast */
    {
        wchar_t cachePath[MAX_PATH];
        BOOL wantFast = (argc > 4 && _wcsicmp(argv[4], L"fast") == 0);
        BOOL wantFull = (argc > 4 && _wcsicmp(argv[4], L"full") == 0);
        TreeCachePath(cachePath, ARRAYSIZE(cachePath));
        gHcUse = verify ? wantFast : !wantFull;
        if (gHcUse) {
            if (!SbgHcLoad(cachePath) && !quiet)
                wprintf(L"      哈希缓存：没有（首次建章要全量读一遍，之后只读变过的文件）\n");
        }
    }
    gSbgNodeDepth = 1;   /* 记下 \Windows 下每个顶层目录的节点值，供比对时定位 */
    /* v2.38：建章也先装上一次的跳过名单。
       不装的话，"上次被独占读不了、这次能读了"的文件会被算成真实哈希，
       根值原地变一次 —— 换驱动/日常重建永远报"不一致"，封章就成了噪音。
       要彻底重立基准、连旧名单一起丢：seal tree build reset */
    if (verify || !(argc > 4 && _wcsicmp(argv[4], L"reset") == 0)) TreeLoadSkips(treePath);
    wcscpy_s(rel[0], ARRAYSIZE(rel[0]), L"Windows");
    swprintf_s(root[0], ARRAYSIZE(root[0]), L"%s", _wgetenv(L"SystemRoot") ? _wgetenv(L"SystemRoot") : L"C:\\Windows");
    /* 内部调试开关：只对第一棵树生效，用来在几分钟内复现/验证某个子目录，
       避免每次都拿整卷去赌 15 分钟。发布包里不对外宣传，改它不影响保护语义。 */
    if (_wgetenv(L"SBG_TREE_ROOT")) {
        wcsncpy_s(root[0], ARRAYSIZE(root[0]), _wgetenv(L"SBG_TREE_ROOT"), _TRUNCATE);
    }
    wcscpy_s(rel[1], ARRAYSIZE(rel[1]), L"Program Files\\Common Files\\Microsoft Shared");
    swprintf_s(root[1], ARRAYSIZE(root[1]), L"%s\\Common Files\\Microsoft Shared",
               _wgetenv(L"ProgramFiles") ? _wgetenv(L"ProgramFiles") : L"C:\\Program Files");

    for (i = 0; i < 2; i++) {
        ZeroMemory(&st[i], sizeof(st[i]));
        hex[i][0] = 0;
        if (GetFileAttributesW(root[i]) == INVALID_FILE_ATTRIBUTES) continue;
        if (!quiet) {
            wprintf(L"[%d/2] 遍历 %s …（%s）\n", i + 1, root[i],
                    verify ? L"校验" : L"建模");
            fflush(stdout);
        }
        {
            BOOL ok = FALSE;
            DWORD tRoot = GetTickCount();
            /* 整树遍历会踩到各种怪东西（超长路径、被独占的文件、畸形重解析点），
               任何一处 AV 都不该让整个命令无声无息地消失——兜住它，报出来继续算下一棵。 */
            __try {
                ok = SbgTreeDirHash(root[i], rel[i], &st[i], hex[i], ARRAYSIZE(hex[i]));
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                ok = FALSE;
                wprintf(L"      遍历时触发异常（0x%08lX），该树按失败处理\n", GetExceptionCode());
            }
            if (!ok) {
                static const wchar_t* why[] = { L"未失败", L"行缓冲区初始化失败", L"路径拼接过长",
                                                L"行缓冲区扩容失败", L"目录打不开（权限或被独占）",
                                                L"UTF-8 缓冲分配失败", L"目录内容为空",
                                                L"SHA-256 计算失败", L"行缓冲区扩容失败",
                                                L"目录层级过深（>48 层，防栈溢出）" };
                int w = (gSbgTreeWhy >= 0 && gSbgTreeWhy < (int)ARRAYSIZE(why)) ? gSbgTreeWhy : 0;
                wprintf(L"  这一棵树算不出来，跳过：%s（原因：%s，耗时 %.1fs）\n",
                        root[i], why[w], (GetTickCount() - tRoot) / 1000.0);
                gSbgTreeWhy = 0;
                continue;
            }
        }
        files += st[i].Files; dirs += st[i].Dirs; skipped += st[i].Skipped; bytes += st[i].Bytes;
        if (!quiet) {
            wprintf(L"      目录 %u 个 / 文件 %u 个 / 跳过 %u 个 / %.2f GB / 耗时 %.1fs / 节点 %s\n",
                    st[i].Dirs, st[i].Files, st[i].Skipped,
                    (double)st[i].Bytes / 1073741824.0,
                    (GetTickCount() - t0) / 1000.0, hex[i]);
            if (st[i].Skipped) wprintf(L"      注：跳过的是打不开的（被独占的日志、内存映射文件等），属正常\n");
            fflush(stdout);
        }
        /* v2.51（E41）：WideCharToMultiByte 失败返回 0，原来直接减 1 累加，
           于是 used 变成 -1、紧接着 cat[-1] = '=' —— 栈上向下越界写。
           现在"先转成功再前进"，任何一步失败就让整棵树封章作废
           （根值绝不能拿半截拼出来）。 */
        if (!AppendUtf8(cat, sizeof(cat), &used, rel[i]) ||
            used + 1 >= (int)sizeof(cat)) {
            wprintf(L"整树封章拼接失败（第 %d 棵树的名字，缓冲区不够或字符无法转 UTF-8）。\n", i + 1);
            return 1;
        }
        cat[used++] = '=';
        if (!AppendUtf8(cat, sizeof(cat), &used, hex[i]) ||
            used + 2 >= (int)sizeof(cat)) {
            wprintf(L"整树封章拼接失败（第 %d 棵树的节点值）。\n", i + 1);
            return 1;
        }
        cat[used++] = '\n';
        cat[used] = 0;
    }
    if (used <= 0 || !SbgSha256Buf(cat, (DWORD)used, sealHex, ARRAYSIZE(sealHex))) {
        wprintf(L"整树封章计算失败。\n");
        return 1;
    }

    if (!verify) {
        FILE* f = _wfopen(treePath, L"w, ccs=UTF-8");
        if (!f) { wprintf(L"写不了 %s\n", treePath); return 1; }
        fwprintf(f, L"TREE|%s|%u|%u|%u|%llu|%lld\n", sealHex, files, dirs, skipped, bytes, (long long)time(NULL));
        for (i = 0; i < 2; i++) if (hex[i][0]) fwprintf(f, L"DIR|%s|%s\n", rel[i], hex[i]);
        /* 建章时打不开的文件逐条留档：校验时按名单沿用占位符，不误报 */
        { ULONG k; for (k = 0; k < gSbgSkips.count; k++) fwprintf(f, L"SKIP|%s\n", gSbgSkips.line[k]); }
        /* 顶层目录节点：根不一致时用来指出到底哪几棵变了 */
        { ULONG k; for (k = 0; k < gSbgNodes.count; k++) fwprintf(f, L"NODE|%s\n", gSbgNodes.line[k]); }
        /* 日志锚点：记下"建完章这一刻"卷上日志走到哪儿，日常判定从这里往后看 */
        {
            HANDLE vol = SbgVolOpen(NULL, 0);
            USN_JOURNAL_DATA_V0 jd;
            if (vol != INVALID_HANDLE_VALUE) {
                if (SbgUsnQuery(vol, &jd))
                    fwprintf(f, L"USN|%llu|%llu\n", (unsigned long long)jd.UsnJournalID,
                             (unsigned long long)jd.NextUsn);
                CloseHandle(vol);
            }
        }
        fclose(f);

        {
            HKEY k; DWORD v;
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0, NULL, 0,
                                KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &k, NULL) == ERROR_SUCCESS) {
                RegSetValueExW(k, L"TreeRoot", 0, REG_SZ, (const BYTE*)sealHex,
                               (DWORD)((wcslen(sealHex) + 1) * sizeof(wchar_t)));
                v = files;
                RegSetValueExW(k, L"TreeFiles", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
                v = (DWORD)time(NULL);
                RegSetValueExW(k, L"TreeAt", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
                RegCloseKey(k);
            }
        }
        /* 缓存只在这里写：建章时的哈希就是"这一刻的实测值"。
           校验(verify)不写缓存，否则把读到的篡改值当成新基准，等于自己骗自己。 */
        {
            wchar_t cachePath[MAX_PATH];
            TreeCachePath(cachePath, ARRAYSIZE(cachePath));
            if (SbgHcSave(cachePath) && !quiet)
                wprintf(L"      哈希缓存：复用 %u 个 / 实算 %u 个（下次重建只读变过的文件）\n",
                        gHcHit, gHcMiss);
        }
        wprintf(L"\n整树封章已建立\n  根值   %s\n  覆盖   %u 个文件 / %u 个目录 / %.2f GB（跳过 %u）\n  存于   %s\n",
                sealHex, files, dirs, (double)bytes / 1073741824.0, skipped, treePath);
        return 0;
    }

    /* verify：读存档根值比对 */
    {
        FILE* f = _wfopen(treePath, L"r, ccs=UTF-8");
        wchar_t line[512], saved[65] = L"";
        ULONG sFiles = 0, sDirs = 0;
        if (!f) {
            wprintf(L"还没有整树封章，请先执行： SbgCli.exe seal tree build\n");
            return 1;
        }
        if (fgetws(line, 512, f)) {
            /* v2.42：这里原来把整行塞进 65 字节的 saved 再切，而根值本身就是 64 个字符，
               wcsncpy_s 一截断，后面"几个文件/几个目录"就永远解析成 0（显示瑕疵，判定不受影响）。
               直接按 TREE| 格式整体解析，根值单独一个 65 字节缓冲。 */
            wchar_t rootBuf[65] = L"";
            ULONG f2 = 0, d2 = 0, s2 = 0;
            unsigned long long b2 = 0;
            long long t2 = 0;
            int n = swscanf_s(line, L"TREE|%64[^|]|%u|%u|%u|%llu|%lld",
                              rootBuf, (unsigned)ARRAYSIZE(rootBuf), &f2, &d2, &s2, &b2, &t2);
            if (n >= 1) wcsncpy_s(saved, ARRAYSIZE(saved), rootBuf, _TRUNCATE);
            if (n >= 3) { sFiles = f2; sDirs = d2; }
        }
        fclose(f);

        {
            HKEY k; DWORD v = (DWORD)time(NULL), ok = (_wcsicmp(saved, sealHex) == 0) ? 1 : 0;
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0, NULL, 0,
                                KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &k, NULL) == ERROR_SUCCESS) {
                RegSetValueExW(k, L"TreeCheckedAt", 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
                RegSetValueExW(k, L"TreeState", 0, REG_DWORD, (const BYTE*)&ok, sizeof(ok));
                RegCloseKey(k);
            }
        }

        wprintf(L"\n整树校验\n  存档根 %s（%u 文件 / %u 目录）\n  当前根 %s（%u 文件 / %u 目录）\n",
                saved, sFiles, sDirs, sealHex, files, dirs);
        if (_wcsicmp(saved, sealHex) == 0) {
            wprintf(L"  结果   一致 —— 整棵树自上次建章以来一个字节都没变\n");
            return 0;
        }
        wprintf(L"  结果   不一致 —— 有文件被增、删或改写（增删会改变目录节点，同样会让根变）\n");
        {
            int bad = TreeReportNodeDiff(treePath);
            if (bad == 0)
                wprintf(L"  定位   顶层目录节点全对，变化在顶层目录节点没覆盖到的地方（根下的散文件）\n");
            wprintf(L"  下一步 用 seal check <相对路径> 逐文件缩小，或直接 seal tree build 重建封章\n");
        }
        return 2;
    }
}

static int CmdSeal(int argc, wchar_t** argv)
{
    wchar_t base[MAX_PATH], sealPath[MAX_PATH], root[MAX_PATH], saved[65], regSeal[96];
    SBG_MERKLE_LEAF* savedLeaf = NULL, * baseLeaf = NULL;
    ULONG savedItems = 0, savedCount = 0, baseCount = 0, i;
    LONGLONG fullAt = 0;
    int rc = 0;

    SealPaths(base, sealPath);
    _snwprintf_s(root, MAX_PATH, _TRUNCATE, L"%s", _wgetenv(L"SystemRoot") ? _wgetenv(L"SystemRoot") : L"C:\\Windows");

    if (argc > 2 && _wcsicmp(argv[2], L"tree") == 0) return CmdSealTree(argc, argv);

    if (argc > 2 && _wcsicmp(argv[2], L"build") == 0) return SealBuild(TRUE, TRUE);

    /* seal add <相对路径> / seal del <相对路径>：不动全量清单，只增删一项后整体重签。
       装了什么就想护什么的话，不该让用户去手改 baseline.dat（改错一位就是静默失效）。 */
    if (argc > 3 && (_wcsicmp(argv[2], L"add") == 0 || _wcsicmp(argv[2], L"del") == 0)) {
        BOOL adding = (_wcsicmp(argv[2], L"add") == 0);
        const wchar_t* relIn = argv[3];
        wchar_t rel[260], full[MAX_PATH], calc[65] = L"";
        SBG_MERKLE_LEAF* leaf;
        ULONG n = 0, j, found = 0, sn = 0, items = 0;
        wchar_t sroot[65] = L"";
        LONGLONG sfull = 0;
        FILE* f;
        wchar_t tmp[MAX_PATH];

        leaf = (SBG_MERKLE_LEAF*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                           sizeof(SBG_MERKLE_LEAF) * SBG_MERKLE_MAX);
        if (!leaf) return 1;

        /* 允许用户写完整路径，也允许写 \Windows\System32\xxx 或 System32\xxx */
        wcsncpy_s(rel, ARRAYSIZE(rel), relIn, _TRUNCATE);
        if (_wcsnicmp(rel, root, wcslen(root)) == 0) {
            wchar_t* p = rel + wcslen(root);
            while (*p == L'\\') p++;
            memmove(rel, p, (wcslen(p) + 1) * sizeof(wchar_t));
        }
        while (rel[0] == L'\\') memmove(rel, rel + 1, wcslen(rel) * sizeof(wchar_t));
        if (_wcsnicmp(rel, L"Windows\\", 8) == 0) memmove(rel, rel + 8, (wcslen(rel) - 7) * sizeof(wchar_t));

        if (!SealReadAll(sealPath, sroot, &items, leaf, SBG_MERKLE_MAX, &sn, &sfull)) {
            wprintf(L"还没有封章，请先执行： SbgCli.exe seal build\n");
            HeapFree(GetProcessHeap(), 0, leaf);
            return 1;
        }
        for (j = 0; j < sn; j++) if (_wcsicmp(leaf[j].Rel, rel) == 0) { found = 1; break; }

        if (adding) {
            if (found) {
                wprintf(L"已在封章清单里：%s（要更新哈希请用 seal build）\n", rel);
                HeapFree(GetProcessHeap(), 0, leaf);
                return 1;
            }
            _snwprintf_s(full, MAX_PATH, _TRUNCATE, L"%s\\%s", root, rel);
            if (!SbgSha256File(full, calc, 65)) {
                wprintf(L"文件不存在或读不了：%s\n", full);
                HeapFree(GetProcessHeap(), 0, leaf);
                return 1;
            }
            if (sn >= SBG_MERKLE_MAX) {
                wprintf(L"清单已满（上限 %d 项）\n", SBG_MERKLE_MAX);
                HeapFree(GetProcessHeap(), 0, leaf);
                return 1;
            }
            wcsncpy_s(leaf[sn].Hash, ARRAYSIZE(leaf[sn].Hash), calc, _TRUNCATE);
            wcsncpy_s(leaf[sn].Rel, ARRAYSIZE(leaf[sn].Rel), rel, _TRUNCATE);
            n = sn + 1;
        } else {
            if (!found) {
                wprintf(L"清单里没有这一项：%s\n", rel);
                HeapFree(GetProcessHeap(), 0, leaf);
                return 1;
            }
            n = 0;
            for (j = 0; j < sn; j++) {
                if (_wcsicmp(leaf[j].Rel, rel) == 0) continue;
                leaf[n++] = leaf[j];
            }
        }
        if (n == 0 || !SbgMerkleRoot(leaf, n, calc, 65)) {
            wprintf(L"根值算不出（清单为空？）\n");
            HeapFree(GetProcessHeap(), 0, leaf);
            return 1;
        }
        _snwprintf_s(tmp, MAX_PATH, _TRUNCATE, L"%s.tmp", base);
        if ((f = _wfopen(tmp, L"w, ccs=UTF-8")) == NULL) {
            wprintf(L"写基线失败（需要管理员权限）\n");
            HeapFree(GetProcessHeap(), 0, leaf);
            return 1;
        }
        fwprintf(f, L"# 基线：安装/维护后重建的实际哈希（SbgCli baseline save 可重算）\n");
        for (j = 0; j < n; j++) fwprintf(f, L"%s|%s\n", leaf[j].Hash, leaf[j].Rel);
        fclose(f);
        /* v2.51（E75 同族）：改成原子替换，失败就保留旧基线并明确报出来 */
        if (!MoveFileExW(tmp, base, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DWORD me = GetLastError();
            DeleteFileW(tmp);
            wprintf(L"基线替换失败（%lu），旧基线保留未动\n", me);
            HeapFree(GetProcessHeap(), 0, leaf);
            return 1;
        }

        if (!SealWriteFileFmt(sealPath, calc, n, leaf, n, (LONGLONG)time(NULL))) {
            wprintf(L"写封章失败（需要管理员权限）\n");
            HeapFree(GetProcessHeap(), 0, leaf);
            return 1;
        }
        SealPublish2(1, n, 0, calc, NULL, 2, (LONGLONG)time(NULL));
        wprintf(L"%s成功：%s\n新封章：%lu 项，根 %s\n",
                adding ? L"加入" : L"移出", rel, n, calc);
        HeapFree(GetProcessHeap(), 0, leaf);
        return 0;
    }

    /* seal list：把基线清单原样列出来（对照用） */
    if (argc > 2 && _wcsicmp(argv[2], L"list") == 0) {
        SBG_MERKLE_LEAF* leaf = (SBG_MERKLE_LEAF*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                            sizeof(SBG_MERKLE_LEAF) * SBG_MERKLE_MAX);
        ULONG n, j;
        if (!leaf) return 1;
        n = SbgMerkleLoad(base, leaf, SBG_MERKLE_MAX);
        wprintf(L"基线清单 %lu 项（%s）\n", n, base);
        for (j = 0; j < n; j++) wprintf(L"  %-58s %s\n", leaf[j].Rel, leaf[j].Hash);
        HeapFree(GetProcessHeap(), 0, leaf);
        return n ? 0 : 1;
    }

    /* seal check <相对路径>：运行时按需校验单个文件（只算这一个，不遍历） */
    if (argc > 3 && _wcsicmp(argv[2], L"check") == 0) {
        SBG_MERKLE_LEAF* leaf = (SBG_MERKLE_LEAF*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                            sizeof(SBG_MERKLE_LEAF) * SBG_MERKLE_MAX);
        wchar_t want[260], p[MAX_PATH], actual[65];
        ULONG n, j;
        BOOL found = FALSE;
        int rc2 = 1;

        if (!leaf) return 1;
        n = SbgMerkleLoad(base, leaf, SBG_MERKLE_MAX);
        wcsncpy_s(want, 260, argv[3], _TRUNCATE);

        /* 允许直接传绝对路径：剥掉 "<SystemRoot>\" 或开头的一个反斜杠 */
        {
            size_t rl = wcslen(root);
            if (_wcsnicmp(want, root, rl) == 0 && want[rl] == L'\\')
                wmemmove(want, want + rl + 1, wcslen(want + rl + 1) + 1);
            else if (want[0] == L'\\')
                wmemmove(want, want + 1, wcslen(want + 1) + 1);
        }

        /* 先确认它在清单里，再算哈希——否则"文件不存在"和"不在清单"会混成一句话 */
        for (j = 0; j < n; j++) {
            if (_wcsicmp(leaf[j].Rel, want) == 0) { found = TRUE; break; }
        }
        if (!found) {
            wprintf(L"不在基线清单里：%s（清单 %lu 项，SbgCli seal list 可看）\n", want, n);
            HeapFree(GetProcessHeap(), 0, leaf);
            return 1;
        }

        _snwprintf_s(p, MAX_PATH, _TRUNCATE, L"%s\\%s", root, want);
        if (!SbgSha256File(p, actual, 65)) {
            wprintf(L"清单里有这一项，但读不到文件：%s\n", p);
            HeapFree(GetProcessHeap(), 0, leaf);
            return 1;
        }
        if (_wcsicmp(leaf[j].Hash, actual) == 0) {
            wprintf(L"一致：%s\n  实际 %s\n  基线 %s\n", want, actual, leaf[j].Hash);
            rc2 = 0;
        } else {
            wprintf(L"不一致！%s\n  实际 %s\n  基线 %s\n", want, actual, leaf[j].Hash);
            rc2 = 2;
        }
        HeapFree(GetProcessHeap(), 0, leaf);
        return rc2;
    }

    /* seal diff：全量逐项比对，把"到底哪个文件变了"一次列清（只读，不改任何状态）。
       verify 只回答"封章还完好么"，diff 回答"坏在哪"，排障时少绕一圈。 */
    if (argc > 2 && _wcsicmp(argv[2], L"diff") == 0) {
        SBG_MERKLE_LEAF* leaf = (SBG_MERKLE_LEAF*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                            sizeof(SBG_MERKLE_LEAF) * SBG_MERKLE_MAX);
        ULONG n, j, bad = 0, missing = 0, same = 0;
        int rc3 = 0;

        if (!leaf) return 1;
        n = SbgMerkleLoad(base, leaf, SBG_MERKLE_MAX);
        if (n == 0) {
            wprintf(L"还没有基线清单，请先执行： SbgCli.exe seal build\n");
            HeapFree(GetProcessHeap(), 0, leaf);
            return 1;
        }
        for (j = 0; j < n; j++) {
            wchar_t p[MAX_PATH], actual[65];
            _snwprintf_s(p, MAX_PATH, _TRUNCATE, L"%s\\%s", root, leaf[j].Rel);
            if (!SbgSha256File(p, actual, 65)) {
                wprintf(L"  [缺失] %s\n", leaf[j].Rel);
                missing++;
            } else if (_wcsicmp(actual, leaf[j].Hash) != 0) {
                wprintf(L"  [变更] %s\n         基线 %s\n         实际 %s\n",
                        leaf[j].Rel, leaf[j].Hash, actual);
                bad++;
            } else {
                same++;
            }
        }
        /* 第二层：清单自检。上面那轮比的是"文件 vs baseline.dat"，
           但如果被改的是 seal.txt 里的某个 leaf，文件其实没动、diff 会说"一致"，
           而 seal verify root 会报根不一致——两条命令互相打脸最难排查。
           这里把 seal.txt 的叶子和 baseline.dat 逐项对齐，把"清单不同步"单独列出来。 */
        {
            wchar_t sroot[65] = L"";
            SBG_MERKLE_LEAF* sl = (SBG_MERKLE_LEAF*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                              sizeof(SBG_MERKLE_LEAF) * SBG_MERKLE_MAX);
            ULONG sc = 0, sitems = 0, desync = 0;
            LONGLONG sfull = 0;

            if (sl && SealReadAll(sealPath, sroot, &sitems, sl, SBG_MERKLE_MAX, &sc, &sfull) && sc) {
                for (j = 0; j < sc; j++) {
                    ULONG k;
                    for (k = 0; k < n; k++) {
                        if (_wcsicmp(leaf[k].Rel, sl[j].Rel) == 0) {
                            if (_wcsicmp(leaf[k].Hash, sl[j].Hash) != 0) {
                                wprintf(L"  [清单不同步] %s\n         基线 %s\n         封章 %s\n",
                                        sl[j].Rel, leaf[k].Hash, sl[j].Hash);
                                desync++;
                            }
                            break;
                        }
                    }
                    if (k == n) {
                        wprintf(L"  [清单不同步] 封章里有、基线里没有：%s\n", sl[j].Rel);
                        desync++;
                    }
                }
                if (desync == 0 && sitems && sitems != n) {
                    wprintf(L"  [清单不同步] 项数不符：封章 %lu 项，基线 %lu 项\n", sitems, n);
                    desync++;
                }
            }
            if (desync) {
                wprintf(L"清单自检：baseline 与 seal.txt 有 %lu 处不同步（seal verify root 会报根不一致）\n", desync);
                bad += desync;
            } else {
                wprintf(L"清单自检：baseline 与 seal.txt 逐项一致\n");
            }
            if (sl) HeapFree(GetProcessHeap(), 0, sl);
        }

        wprintf(L"逐项比对完成：共 %lu 项，一致 %lu，变更 %lu，缺失 %lu\n", n, same, bad, missing);
        if (bad || missing) {
            wprintf(L"提示：确认是正常更新就用 seal build 重建封章；被恶意改动就把文件换回原版再重建。\n");
            rc3 = 2;
        }
        HeapFree(GetProcessHeap(), 0, leaf);
        return rc3;
    }

    if (argc > 2 && _wcsicmp(argv[2], L"rollback") == 0) {
        wchar_t bsnap[MAX_PATH], ssnap[MAX_PATH];
        _snwprintf_s(bsnap, MAX_PATH, _TRUNCATE, L"%s.snap", base);
        _snwprintf_s(ssnap, MAX_PATH, _TRUNCATE, L"%s.snap", sealPath);
        if (GetFileAttributesW(ssnap) == INVALID_FILE_ATTRIBUTES) {
            wprintf(L"没有可回滚的快照（%s 不存在）\n", ssnap);
            return 1;
        }
        CopyFileW(bsnap, base, FALSE);
        CopyFileW(ssnap, sealPath, FALSE);
        wprintf(L"已回滚到上一份基线快照\n");
        /* 回滚后立刻按根级复核一遍 */
        argv[2] = L"verify";
        argc = 3;
    }

    savedLeaf = (SBG_MERKLE_LEAF*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(SBG_MERKLE_LEAF) * SBG_MERKLE_MAX);
    baseLeaf  = (SBG_MERKLE_LEAF*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(SBG_MERKLE_LEAF) * SBG_MERKLE_MAX);
    if (!savedLeaf || !baseLeaf) { HeapFree(GetProcessHeap(), 0, savedLeaf); HeapFree(GetProcessHeap(), 0, baseLeaf); return 1; }

    if (!SealReadAll(sealPath, saved, &savedItems, savedLeaf, SBG_MERKLE_MAX, &savedCount, &fullAt)) {
        wprintf(L"还没有封章，请先执行： SbgCli.exe seal build\n");
        rc = 1;
        goto out;
    }
    baseCount = SbgMerkleLoad(base, baseLeaf, SBG_MERKLE_MAX);
    if (savedCount == 0) {
        wprintf(L"存档封章是旧格式（只有根值没有叶子），请重建： SbgCli.exe seal build\n");
        rc = 1;
        goto out;
    }

    {
        /* 第一层：根。用存档叶子在内存里重算，不读系统文件 */
        wchar_t calc[65] = L"";
        BOOL rootOk = SbgMerkleRoot(savedLeaf, savedCount, calc, 65)
                   && (savedItems == 0 || savedItems == savedCount)
                   && (_wcsicmp(calc, saved) == 0);
        BOOL regHave = FALSE;
        HKEY k;
        DWORD type = 0, size = sizeof(regSeal);
        ULONG bad = 0, missing = 0, k_items;
        wchar_t firstBad[260];
        const wchar_t* tier = (argc > 3) ? argv[3] : L"full";
        BOOL doFull = (_wcsicmp(tier, L"full") == 0);
        BOOL doSample = doFull || (_wcsicmp(tier, L"sample") == 0);

        firstBad[0] = 0;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0,
                          KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
            if (RegQueryValueExW(k, L"Seal", NULL, &type, (LPBYTE)regSeal, &size) == ERROR_SUCCESS && type == REG_SZ)
                regHave = regSeal[0] != 0;
            RegCloseKey(k);
        }
        if (rootOk && regHave && _wcsicmp(regSeal, calc) != 0) rootOk = FALSE;
        if (rootOk && baseCount && baseCount != savedCount) rootOk = FALSE;

        if (doSample && rootOk) {
            k_items = doFull ? savedCount : (savedCount < 4 ? savedCount : 4);
            for (i = 0; i < k_items; i++) {
                wchar_t p[MAX_PATH], actual[65];
                _snwprintf_s(p, MAX_PATH, _TRUNCATE, L"%s\\%s", root, savedLeaf[i].Rel);
                if (!SbgSha256File(p, actual, 65)) {
                    missing++;
                    if (!firstBad[0]) wcsncpy_s(firstBad, 260, savedLeaf[i].Rel, _TRUNCATE);
                } else if (_wcsicmp(actual, savedLeaf[i].Hash) != 0) {
                    bad++;
                    if (!firstBad[0]) wcsncpy_s(firstBad, 260, savedLeaf[i].Rel, _TRUNCATE);
                }
            }
        }

        wprintf(L"存档封章：%s（%lu 项，根级%s）\n", saved, savedCount,
                rootOk ? L"一致" : L"不一致");
        wprintf(L"校验档位：%s%s\n", doFull ? L"全量" : (doSample ? L"抽样(4)" : L"仅根级"),
                regHave ? L"，注册表副本一致" : L"，注册表无副本");
        /* 根值副本只在根通过时更新，失败时保留上一份可信副本 */
        const wchar_t* pubRoot = (rootOk && calc[0]) ? calc : NULL;
        if (rootOk && bad == 0 && missing == 0) {
            SealPublish2(1, savedCount, 0, pubRoot, NULL, doFull ? 2 : (doSample ? 1 : 0), fullAt);
            wprintf(L"结果：完好。%lu 项核心文件与封章一致。\n", savedCount);
        } else {
            SealPublish2(2, savedCount, bad + missing, pubRoot, firstBad, doFull ? 2 : (doSample ? 1 : 0), fullAt);
            if (!rootOk) wprintf(L"结果：异常！封章根值对不上（清单或根值被改动）\n");
            else wprintf(L"结果：异常！根值一致但文件不符：哈希变化 %lu 项，缺失 %lu 项，首个 %s\n",
                         bad, missing, firstBad[0] ? firstBad : L"(未知)");
            rc = 2;
        }
    }

out:
    HeapFree(GetProcessHeap(), 0, savedLeaf);
    HeapFree(GetProcessHeap(), 0, baseLeaf);
    return rc;
}

static BOOL SealReadSaved(const wchar_t* sealPath, wchar_t* hex, ULONG* items)
{
    FILE* f;
    wchar_t line[256];
    BOOL have = FALSE;
    hex[0] = 0;
    if (items) *items = 0;
    f = _wfopen(sealPath, L"r, ccs=UTF-8");
    if (!f) return FALSE;
    while (fgetws(line, 256, f)) {
        size_t n = wcslen(line);
        while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r' || line[n - 1] == L' ')) line[--n] = 0;
        if (_wcsnicmp(line, L"seal=", 5) == 0) { wcsncpy_s(hex, 65, line + 5, _TRUNCATE); have = hex[0] != 0; }
        else if (_wcsnicmp(line, L"items=", 6) == 0 && items) *items = (ULONG)_wtoi(line + 6);
    }
    fclose(f);
    return have;
}

/* 档位 0=根级 1=抽样 2=全量（与服务端 SEAL_TIER_* 同一口径） */
static const wchar_t* SealTierText(DWORD lv)
{
    switch (lv) {
    case 0: return L"根级";
    case 1: return L"抽样";
    case 2: return L"全量";
    default: return L"—";
    }
}

static void SealAgoText(wchar_t* out, DWORD cch, DWORD at)
{
    long d;
    if (!at) { wcsncpy_s(out, cch, L"未校验", _TRUNCATE); return; }
    d = (long)time(NULL) - (long)at;
    if (d < 0) d = 0;
    if (d < 60)         swprintf_s(out, cch, L"刚刚");
    else if (d < 3600)  swprintf_s(out, cch, L"%ld 分钟前", d / 60);
    else if (d < 86400) swprintf_s(out, cch, L"%ld 小时前", d / 3600);
    else                swprintf_s(out, cch, L"%ld 天前", d / 86400);
}

/* csrutil status 风格的总体状态：一眼看清每一层在不在 */
static int CmdStatus(void)
{
    SBG_STATS s;
    DWORD br = 0, items = 0, bad = 0, state = 0, type = 0, size, verified = 0, level = 0, lastFull = 0;
    wchar_t seal[96] = L"";
    HKEY k;
    ULONGLONG exp = 0, nowT = (ULONGLONG)time(NULL);
    wchar_t openFile[MAX_PATH], dir[MAX_PATH], line[128];
    FILE* f;
    BOOL drvOk;

    ZeroMemory(&s, sizeof(s));
    drvOk = Ioctl(IOCTL_SBG_GET_STATS, NULL, 0, &s, sizeof(s), &br);
    if (!drvOk) { wprintf(L"驱动：未就绪（SbgCli ping 可重试）\n"); return 1; }

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0,
                      KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        size = sizeof(state); RegQueryValueExW(k, L"State", NULL, &type, (LPBYTE)&state, &size);
        size = sizeof(items); RegQueryValueExW(k, L"Items", NULL, &type, (LPBYTE)&items, &size);
        size = sizeof(bad);   RegQueryValueExW(k, L"Bad", NULL, &type, (LPBYTE)&bad, &size);
        size = sizeof(verified); RegQueryValueExW(k, L"VerifiedAt", NULL, &type, (LPBYTE)&verified, &size);
        size = sizeof(level); RegQueryValueExW(k, L"Level", NULL, &type, (LPBYTE)&level, &size);
        size = sizeof(lastFull); RegQueryValueExW(k, L"LastFull", NULL, &type, (LPBYTE)&lastFull, &size);
        size = sizeof(seal);  RegQueryValueExW(k, L"Seal", NULL, &type, (LPBYTE)seal, &size);
        RegCloseKey(k);
    }

    CliDir(dir, MAX_PATH);
    _snwprintf_s(openFile, MAX_PATH, _TRUNCATE, L"%s\\openwin.txt", dir);
    f = _wfopen(openFile, L"r, ccs=UTF-8");
    if (f) {
        while (fgetws(line, 128, f)) {
            wchar_t* v = wcschr(line, L'=');
            if (v && _wcsnicmp(line, L"expiry", 6) == 0) exp = _wtoi64(v + 1);
        }
        fclose(f);
    }

    wprintf(L"系统基线保护状态\n");
    /* v2.74ab：原来只区分"密封/维护/其他"，于是 mode=0（审批）和 mode=2（审计）都落到
       "未开启"——用户看到"只读保护：未开启"第一反应是保护器被关掉了，其实审批模式
       仍在拦（写入会挂起等批准），审计模式也仍在记。四态各给一句准确的说法。 */
    wprintf(L"  只读保护   : %s\n",
            s.Mode == SBG_MODE_SEALED     ? L"已开启（密封模式，第三方写入返回 19）" :
            s.Mode == SBG_MODE_MAINTENANCE? L"临时解锁中（到点自动恢复只读）" :
            s.Mode == SBG_MODE_AUDIT      ? L"审计模式（写入只记录，不拦截）" :
            s.Mode == SBG_MODE_NORMAL     ? L"已开启（审批模式，写入挂起等待批准，超时即拒）" :
                                            L"未知模式");
    wprintf(L"  保护路径   : %lu 条   白名单 %lu 项   可信系统进程 %lu\n",
            s.ProtectPathCount, s.WhitelistCount, s.TrustedPids);
    {
        /* 判定口径取决于配置，别再写死一句 v2.9 的话术：整树 + 微软签名放行是 v2.14 的默认，
           legacy=0 才是"只有维护宿主可写" */
        wchar_t cdir[MAX_PATH], cfile[MAX_PATH], l1[224]; l1[0] = 0;
        int legacy = 1, full = 1;
        FILE* cf;
        CfgDir(cdir, MAX_PATH);
        _snwprintf_s(cfile, MAX_PATH, _TRUNCATE, L"%s\\sbgconfig.ini", cdir);
        cf = _wfopen(cfile, L"r, ccs=UTF-8");
        if (cf) {
            wchar_t cl[256];
            while (fgetws(cl, 256, cf)) {
                wchar_t* v = wcschr(cl, L'=');
                if (!v) continue;
                *v++ = 0;
                if (_wcsicmp(cl, L"legacy") == 0) legacy = _wtoi(v) ? 1 : 0;
                else if (_wcsicmp(cl, L"scope") == 0) full = (_wcsnicmp(v, L"full", 4) == 0) ? 1 : 0;
            }
            fclose(cf);
        }
        /* 判据改成"驱动实际吃了多少条路径"：
           9 条 = 旧窄口径，12 条（v2.33 起）= 整树 + 卷根引导/还原目录。
           以前写成 <=12 永远成立，整树早就生效了还一直显示"整树待重启生效"。 */
        if (legacy && full && s.ProtectPathCount >= 12)
            wcscpy_s(l1, 224, L"已开启（微软签名放行，除借壳/脚本宿主；其他一律只读，范围=整树+卷根）");
        else if (legacy && full && s.ProtectPathCount >= 7)
            wcscpy_s(l1, 224, L"已开启（微软签名放行，除借壳/脚本宿主；其他一律只读，范围=整树）");
        else if (legacy && full && s.ProtectPathCount > 0)
            wcscpy_s(l1, 224, L"已开启（微软签名放行；整树待重启生效）");
        else if (legacy && full)
            wcscpy_s(l1, 224, L"已开启（微软签名放行，除借壳工具；其他一律只读，范围=整树）");
        else if (legacy)
            wcscpy_s(l1, 224, L"已开启（微软签名放行，除借壳工具；其他一律只读）");
        else if (full)
            wcscpy_s(l1, 224, L"已开启（仅维护宿主可写；范围=整树）");
        else
            wcscpy_s(l1, 224, L"已开启（仅微软/厂商签名的维护宿主可写，其余一律只读）");
        wprintf(L"  签名判定   : %s\n", l1);
    }
    /* v2.42：整树封章才是主力证据（对标 macOS SSV 的 seal），先报它；
       下面那行 18 项基线封章只是历史遗留的小口径，标注清楚免得两套数看晕。 */
    {
        /* v2.74m：这里的 k 原来和外层循环变量同名（/W4 的 C4456），
           读代码时极易把“键句柄”当成“循环下标”看错，改个名字而已，行为不变。 */
        HKEY hSealKey = NULL;
        DWORD ty = 0, sz, tf = 0, tck = 0, tst = 0;
        wchar_t tr[80] = L"";
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0,
                          KEY_QUERY_VALUE | KEY_WOW64_64KEY, &hSealKey) == ERROR_SUCCESS) {
            sz = sizeof(tr);
            RegQueryValueExW(hSealKey, L"TreeRoot", NULL, &ty, (LPBYTE)tr, &sz);
            sz = sizeof(tf); RegQueryValueExW(hSealKey, L"TreeFiles", NULL, &ty, (LPBYTE)&tf, &sz);
            sz = sizeof(tck); RegQueryValueExW(hSealKey, L"TreeCheckedAt", NULL, &ty, (LPBYTE)&tck, &sz);
            sz = sizeof(tst); RegQueryValueExW(hSealKey, L"TreeState", NULL, &ty, (LPBYTE)&tst, &sz);
            RegCloseKey(hSealKey);
        }
        if (tr[0]) {
            wchar_t tago[32];
            SealAgoText(tago, 32, tck);
            wprintf(L"  整树封章   : %s（%lu 文件，根 %.8s，复核 %s）%s\n",
                    tck ? (tst ? L"一致" : L"不一致") : L"尚未复核", tf, tr, tago,
                    (tck && !tst) ? L"  —— SbgCli seal tree verify" : L"");
        } else {
            wprintf(L"  整树封章   : 未建立（SbgCli.exe seal tree build）\n");
        }
    }
    if (state == 1) {
        wchar_t ago[32], fago[32];
        SealAgoText(ago, 32, verified);
        SealAgoText(fago, 32, lastFull);
        wprintf(L"  基线封章   : 完好（%lu 项，根 %.8s，%s校验 %s）\n",
                items, seal[0] ? seal : L"—", SealTierText(level), ago);
        wprintf(L"               最近全量 %s；三档同一棵默克尔树，可外部复算\n", fago);
    } else if (state == 2) {
        wchar_t ago[32];
        SealAgoText(ago, 32, verified);
        wprintf(L"  基线封章   : 异常！%lu 项不符（%s校验 %s）—— SbgCli seal verify\n",
                bad, SealTierText(level), ago);
    } else {
        wprintf(L"  基线封章   : 未建立（SbgCli seal build）\n");
    }
    wprintf(L"  拦截/批准  : %lu / %lu，拒绝 %lu，超时 %lu\n",
            s.TotalIntercepted, s.TotalAllowed, s.TotalDenied, s.TotalTimedOut);
    if (exp > nowT) wprintf(L"  临时解锁   : 剩余 %llu 分 %llu 秒\n", (exp - nowT) / 60, (exp - nowT) % 60);
    else            wprintf(L"  临时解锁   : 未开启\n");
    return (state == 2) ? 2 : 0;
}

/* 只读开关：protect（查询）| protect on（立即恢复只读）| protect off [分钟]（临时可写） */
/* v2.48：把"文件层"和"注册表层"拆开单独开关，用来二分定位崩溃。
   用法： SbgCli subsys all | files | reg | none */
static int CmdSubsys(int argc, wchar_t** argv)
{
    ULONG v = 0, cur = 0;
    DWORD br = 0;

    if (argc < 3) {
        /* v2.80（实测缺陷）：查询原来把 &cur（初值 0）当输入发出去，
           驱动侧的 SET_SUBSYS 照 0 执行，于是 `SbgCli subsys` 这一条"只看一眼"的命令
           把文件层和注册表层**一起关掉了**，退出后也不复原。
           现场表现：查完之后 reg add / 保护区写入立刻全放行，整台机器等于没有防护。
           现在查询一律发零长度输入，驱动侧 inLen==0 分支只回读、不改状态。 */
        if (Ioctl(IOCTL_SBG_SET_SUBSYS, NULL, 0, &cur, sizeof(cur), &br)) {
            wprintf(L"当前：%s\n", cur == 3 ? L"文件层 + 注册表层（全部开启）"
                            : cur == 1 ? L"只开文件层"
                            : cur == 2 ? L"只开注册表层"
                            : L"两层都关（驱动只挂着，不判定）");
        }
        /* v2.80（实测瑕疵）：纯查询成功后不该再打"用法"。原来这条 fallthrough 让
           `SbgCli subsys` 每次查询都多吐一行用法，脚本里按行解析的人会以为返回了错误。
           只有真正拿不到状态（Ioctl 失败）时才需要提示可用参数。 */
        if (!br) wprintf(L"用法： SbgCli subsys all | files | reg | none\n");
        return 0;
    }

    if (_wcsicmp(argv[2], L"all") == 0)       v = 3;
    else if (_wcsicmp(argv[2], L"files") == 0) v = 1;
    else if (_wcsicmp(argv[2], L"reg") == 0)   v = 2;
    else if (_wcsicmp(argv[2], L"none") == 0)  v = 0;
    else { wprintf(L"用法： SbgCli subsys all | files | reg | none\n"); return 2; }

    if (!Ioctl(IOCTL_SBG_SET_SUBSYS, &v, sizeof(v), &cur, sizeof(cur), &br)) return 1;
    wprintf(L"已切换：文件层 %s，注册表层 %s\n",
            (cur & 1) ? L"开" : L"关", (cur & 2) ? L"开" : L"关");
    return 0;
}

static int CmdProtect(int argc, wchar_t** argv)
{
    wchar_t dir[MAX_PATH], file[MAX_PATH];
    SBG_CFG_SET c;
    SBG_STATS s;
    DWORD br = 0;

    CliDir(dir, MAX_PATH);
    _snwprintf_s(file, MAX_PATH, _TRUNCATE, L"%s\\openwin.txt", dir);

    if (argc < 3) {
        FILE* f;
        LONGLONG exp = 0, now = (LONGLONG)time(NULL);
        wchar_t line[128];
        ZeroMemory(&s, sizeof(s));
        if (!Ioctl(IOCTL_SBG_GET_STATS, NULL, 0, &s, sizeof(s), &br)) return 1;
        f = _wfopen(file, L"r, ccs=UTF-8");
        if (f) {
            while (fgetws(line, 128, f)) {
                wchar_t* v = wcschr(line, L'=');
                if (v && _wcsnicmp(line, L"expiry", 6) == 0) exp = _wtoi64(v + 1);
            }
            fclose(f);
        }
        if (exp > now) wprintf(L"当前：已解锁（可写），剩余 %lld 分 %lld 秒\n", (exp - now) / 60, (exp - now) % 60);
        else if (s.Mode == SBG_MODE_SEALED) wprintf(L"当前：只读（密封模式，第三方程序写入直接报“介质受写保护”）\n");
        else wprintf(L"当前：模式 %lu（非密封）\n", s.Mode);
        wprintf(L"用法： SbgCli protect on | protect off [分钟，默认 10]\n");
        return 0;
    }

    if (_wcsicmp(argv[2], L"on") == 0 || _wcsicmp(argv[2], L"seal") == 0) {
        DeleteFileW(file);
        ZeroMemory(&c, sizeof(c));
        c.Mode = SBG_MODE_SEALED;
        if (!Ioctl(IOCTL_SBG_SET_CONFIG, &c, sizeof(c), NULL, 0, &br)) return 1;
        CfgSet(L"mode", L"3");
        wprintf(L"已恢复只读：受保护目录对第三方程序立即变为“介质受写保护”\n");
        return 0;
    }

    if (_wcsicmp(argv[2], L"off") == 0) {
        int minutes = (argc > 3) ? _wtoi(argv[3]) : 10;
        LONGLONG exp;
        FILE* f;
        if (minutes < 1 || minutes > 1440) { wprintf(L"分钟范围 1-1440\n"); return 2; }
        exp = (LONGLONG)time(NULL) + (LONGLONG)minutes * 60;
        f = AtomicBegin2(file);            /* v2.51（E50） */
        if (!f) { wprintf(L"无法写入 %s（需要管理员权限）\n", file); return 1; }
        fwprintf(f, L"expiry=%lld\n", exp);
        if (!AtomicCommit2(file, f)) { wprintf(L"写入 %s 失败，原文件未改\n", file); return 1; }
        ZeroMemory(&c, sizeof(c));
        c.Mode = SBG_MODE_MAINTENANCE;
        if (!Ioctl(IOCTL_SBG_SET_CONFIG, &c, sizeof(c), NULL, 0, &br)) {
            /* 驱动没接：把刚写的窗口撤掉，别让它留到下一次开机当"预授权解锁" */
            DeleteFileW(file);
            return 1;
        }
        wprintf(L"已解锁 %d 分钟：期间受保护目录可正常写入，到点自动恢复只读\n", minutes);
        return 0;
    }

    wprintf(L"用法： SbgCli protect on | protect off [分钟]\n");
    return 2;
}

/* 往 System32 写探针：会被挂起，8 秒后自动拒绝并返回错误 */
static int CmdTestWrite(void)
{
    wchar_t path[MAX_PATH];
    HANDLE h;
    DWORD written = 0;
    LARGE_INTEGER t0, t1, freq;
    DWORD err;

    QueryPerformanceFrequency(&freq);
    _snwprintf_s(path, MAX_PATH, _TRUNCATE,
                 L"%s\\System32\\sbg_probe_%lu.tmp",
                 L"C:\\Windows", GetCurrentProcessId());

    /* v2.80（实测缺陷）：SbgCli 本身属于产品自身映像，驱动对 SbgService/SbgPanel/
       SbgTray/SbgCli 有自豁免（SbgSelfImage），所以这个探针在密封态下**必然成功**，
       拿它当"拦截是否生效"的判据会得到完全相反的结论（实测：sealed 下 probe 写入成功）。
       这里把身份讲清楚，并给出真正可用的验证方式。 */
    wprintf(L"注意：本进程属于产品自身，驱动对自家映像有自豁免，\n"
            L"      所以本探针**不能**用于判定“第三方写入是否被拦”。\n"
            L"      要验证拦截请用：cmd /c echo x ^> C:\\Windows\\System32\\sbg_probe.txt\n");

    QueryPerformanceCounter(&t0);
    h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    QueryPerformanceCounter(&t1);
    err = GetLastError();

    if (h == INVALID_HANDLE_VALUE) {
        wprintf(L"探针写入被拒绝：错误 %lu，耗时 %.0f ms\n",
                err, (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart);
        wprintf(L"  （自家进程都被拒，说明此刻驱动侧连自豁免都没放行：多半是子系统被 subsys none 关掉\n"
                L"    或保护路径未下发，属异常，值得看一眼）\n");
        return 0;
    }

    WriteFile(h, "sbg", 3, &written, NULL);
    CloseHandle(h);
    wprintf(L"探针写入成功：自家进程走了自豁免通道（预期行为，不代表第三方会被放行）。清理中…\n");
    DeleteFileW(path);
    return 0;
}

int wmain(int argc, wchar_t** argv)
{
    /* 宽字符输出：控制台直接写 UTF-16，重定向时写 UTF-8，避免中文变 '?' */
    _setmode(_fileno(stdout), _O_U8TEXT);
    setlocale(LC_ALL, ".UTF8");
    SetConsoleOutputCP(CP_UTF8);
    /* 默认的无效参数处理器会直接 abort（表现为"命令无声消失、连报错都没有"）。
       压成不做事，让调用点的返回值去决定行为。 */
    _set_invalid_parameter_handler(SbgNoopInvalidParam);

    if (argc < 2) {
        wprintf(L"SbgCli protect on|off [分钟]|stats|fault|list|allow <id>|deny <id>|mode [sealed|normal|audit|maint]|timeout [秒]\n");
        wprintf(L"       sig <文件> | pub list|add|del|trust | baseline save|verify\n");
        wprintf(L"       cache [on|off|root <路径>] | serving [add|del <exe>|legacy on|off]\n");
        wprintf(L"       scope [full|narrow]\n");
        wprintf(L"       seal [build|verify [root|sample|full]|check <相对路径>|list|diff|rollback|add|del <相对路径>]\n");
        return 2;
    }
    if (_wcsicmp(argv[1], L"ping") == 0) return CmdPing();
    if (_wcsicmp(argv[1], L"status") == 0) return CmdStatus();
    if (_wcsicmp(argv[1], L"seal") == 0) return CmdSeal(argc, argv);
    if (_wcsicmp(argv[1], L"stats") == 0) return CmdStats();
    if (_wcsicmp(argv[1], L"fault") == 0) return CmdFault();
    if (_wcsicmp(argv[1], L"list") == 0) return CmdList();
    if (_wcsicmp(argv[1], L"allow") == 0) return CmdDecide(argc, argv, SBG_DECISION_ALLOW);
    if (_wcsicmp(argv[1], L"deny") == 0) return CmdDecide(argc, argv, SBG_DECISION_DENY);
    if (_wcsicmp(argv[1], L"mode") == 0) {
        /* v2.74（C01）：`mode maintenance [分钟]` 现在必须带到期时间 */
        if (argc > 2) return CmdMode(argv[2], argc > 3 ? _wtoi(argv[3]) : 0);
        return CmdShowPolicy(L"mode");
    }
    if (_wcsicmp(argv[1], L"timeout") == 0) {
        if (argc > 2) return CmdTimeout(argv[2]);
        return CmdShowPolicy(L"timeout");
    }
    if (_wcsicmp(argv[1], L"path") == 0) return CmdPath(argc > 2 ? argv[2] : NULL);
    if (_wcsicmp(argv[1], L"install") == 0) return CmdInstall(argc, argv);
    if (_wcsicmp(argv[1], L"sig") == 0) return CmdSig(argc > 2 ? argv[2] : NULL);
    if (_wcsicmp(argv[1], L"pub") == 0) {
        if (argc > 2 && _wcsicmp(argv[2], L"trust") == 0 && argc > 3) return CmdPubTrust(argv[3]);
        return CmdPub(argc, argv);
    }
    if (_wcsicmp(argv[1], L"baseline") == 0) return CmdBaseline(argc, argv);
    if (_wcsicmp(argv[1], L"protect") == 0) return CmdProtect(argc, argv);
    if (_wcsicmp(argv[1], L"subsys") == 0) return CmdSubsys(argc, argv);
    if (_wcsicmp(argv[1], L"cache") == 0) return CmdCache(argc, argv);
    if (_wcsicmp(argv[1], L"scope") == 0) return CmdScope(argc, argv);
    if (_wcsicmp(argv[1], L"serving") == 0) return CmdServing(argc, argv);
    if (_wcsicmp(argv[1], L"testwrite") == 0) return CmdTestWrite();
    wprintf(L"未知命令：%s\n", argv[1]);
    return 2;
}
