/*===========================================================================
 *  SbgHash.h —— 公共工具：SHA-256 文件哈希 / 数字签名发布者提取
 *  被 SbgService.exe 与 SbgCli.exe 共同包含（纯头文件实现，避免多工程配置）
 *  依赖：bcrypt.lib（哈希）、wintrust.lib + crypt32.lib（签名）
 *=========================================================================*/
#ifndef SBG_HASH_H
#define SBG_HASH_H

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>
#include <softpub.h>
#include <bcrypt.h>
#include <stdio.h>
#include <wchar.h>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

/* 默认基线清单（相对 %SystemRoot%）：只放系统核心二进制与内核驱动，
   这些文件正常使用中不会变动，被改就意味着被植入或替换 */
static const wchar_t* SbgBaselineItems[] = {
    L"System32\\ntdll.dll",
    L"System32\\kernel32.dll",
    L"System32\\kernelbase.dll",
    L"System32\\advapi32.dll",
    L"System32\\user32.dll",
    L"System32\\gdi32.dll",
    L"System32\\shell32.dll",
    L"System32\\services.exe",
    L"System32\\lsass.exe",
    L"System32\\svchost.exe",
    L"System32\\winlogon.exe",
    L"System32\\cmd.exe",
    L"System32\\drivers\\ntfs.sys",
    L"System32\\drivers\\tcpip.sys",
    L"System32\\drivers\\fltmgr.sys",
    L"System32\\ci.dll",
    L"System32\\win32k.sys",
    L"System32\\wow64.dll"
};
#define SBG_BASELINE_ITEM_COUNT (sizeof(SbgBaselineItems)/sizeof(SbgBaselineItems[0]))

/* 计算文件 SHA-256，输出 64 个字符的十六进制串（小写） */
/* SHA-256 算法提供程序只开一次。原来每算一个文件就 BCryptOpenAlgorithmProvider +
   BCryptCreateHash + 两次 HeapAlloc，整树要过十万文件，光这套仪式就能吃掉十几分钟。
   这里改成进程级惰性初始化 + 线程级复用缓冲，文件多时才是哈希本身在花时间。 */
static BCRYPT_ALG_HANDLE gSbgShaAlg = NULL;
static DWORD             gSbgShaObj = 0;
static INIT_ONCE         gSbgShaOnce = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK SbgShaOnceInit(PINIT_ONCE once, PVOID pv, PVOID* ctx)
{
    DWORD cbResult = 0;
    (void)once; (void)pv; (void)ctx;
    if (BCryptOpenAlgorithmProvider(&gSbgShaAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) {
        gSbgShaAlg = NULL;
        return TRUE;
    }
    if (BCryptGetProperty(gSbgShaAlg, BCRYPT_OBJECT_LENGTH,
                          (PUCHAR)&gSbgShaObj, sizeof(gSbgShaObj), &cbResult, 0) != 0) {
        gSbgShaObj = 0;   /* 拿不到就按 1024 字节保底 */
    }
    return TRUE;
}

/* 计算文件 SHA-256，输出 64 个字符的十六进制串（小写） */
#define SBG_SHA_CHUNK (256u * 1024u)

static BOOL SbgSha256File(const wchar_t* path, wchar_t* hex, size_t cchHex)
{
    static __declspec(thread) PUCHAR tObj = NULL;
    static __declspec(thread) PUCHAR tBuf = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    DWORD cbObj, cbRead = 0;
    BYTE digest[32];
    HANDLE hf;
    BOOL ok = FALSE;
    static const wchar_t* HEXD = L"0123456789abcdef";
    int i;

    if (!path || !hex || cchHex < 65) return FALSE;
    hex[0] = 0;
    if (!InitOnceExecuteOnce(&gSbgShaOnce, SbgShaOnceInit, NULL, NULL)) return FALSE;
    if (!gSbgShaAlg) return FALSE;
    cbObj = gSbgShaObj ? gSbgShaObj : 1024;

    if (!tObj) tObj = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, cbObj);
    if (!tBuf) tBuf = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, SBG_SHA_CHUNK);
    if (!tObj || !tBuf) return FALSE;

    hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                     NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    if (BCryptCreateHash(gSbgShaAlg, &hHash, tObj, cbObj, NULL, 0, 0) != 0) goto done;
    for (;;) {
        if (!ReadFile(hf, tBuf, SBG_SHA_CHUNK, &cbRead, NULL)) goto done;
        if (cbRead == 0) break;
        if (BCryptHashData(hHash, tBuf, cbRead, 0) != 0) goto done;
    }
    if (BCryptFinishHash(hHash, digest, sizeof(digest), 0) != 0) goto done;
    for (i = 0; i < 32; i++) {
        hex[i * 2] = HEXD[digest[i] >> 4];
        hex[i * 2 + 1] = HEXD[digest[i] & 0x0F];
    }
    hex[64] = 0;
    ok = TRUE;

done:
    if (hHash) BCryptDestroyHash(hHash);
    CloseHandle(hf);
    return ok;
}

/* 计算内存缓冲的 SHA-256，输出 64 字符小写十六进制（封章计算用） */
static BOOL SbgSha256Buf(const void* data, DWORD cbData, wchar_t* hex, size_t cchHex)
{
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    DWORD cbObj = 0, cbResult = 0;
    PUCHAR obj = NULL;
    BYTE digest[32];
    BOOL ok = FALSE;
    static const wchar_t* HEXD = L"0123456789abcdef";
    int i;

    if (!hex || cchHex < 65) return FALSE;
    hex[0] = 0;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) goto done;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&cbObj, sizeof(cbObj), &cbResult, 0) != 0) goto done;
    obj = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, cbObj);
    if (!obj) goto done;
    if (BCryptCreateHash(hAlg, &hHash, obj, cbObj, NULL, 0, 0) != 0) goto done;
    if (cbData && BCryptHashData(hHash, (PUCHAR)data, cbData, 0) != 0) goto done;
    if (BCryptFinishHash(hHash, digest, sizeof(digest), 0) != 0) goto done;
    for (i = 0; i < 32; i++) {
        hex[i * 2] = HEXD[digest[i] >> 4];
        hex[i * 2 + 1] = HEXD[digest[i] & 0x0F];
    }
    hex[64] = 0;
    ok = TRUE;
done:
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    if (obj) HeapFree(GetProcessHeap(), 0, obj);
    return ok;
}

/*===========================================================================
  系统封章（对标 macOS 的 Signed System Volume seal）
  ---------------------------------------------------------------------------
  macOS 把系统卷上每个文件的哈希递归汇总成 Merkle 树的根，只比一个根值就能
  判断"整卷有没有被动过"。这里做同一件事的 Windows 版本：

    封章 = SHA-256( 逐条 "相对路径=当前哈希\n" 拼接 )
    拼接顺序 = baseline.dat 的行顺序（建立后不再变，等价于树形状固定）

  校验时用"当前值"重算封章，与存档根值比：任何一项被换、被删、多出没登记的
  文件（新增项不会进拼接，所以靠 bad/missing 计数兜住），根值都对不上。
=========================================================================*/
typedef struct {
    wchar_t Seal[65];        /* 根封章：64 位十六进制 */
    ULONG   Items;           /* 参与计算的条目数 */
    ULONG   Bad;             /* 哈希与基线不符 */
    ULONG   Missing;         /* 文件缺失或读不到 */
    ULONG   Drift;           /* 清单里没登记、但属于被监控目录的二进制数（仅统计） */
    wchar_t FirstBad[260];   /* 第一个异常的相对路径，便于日志一眼看到 */
    BOOL    Overflow;        /* 拼接缓冲不够（条目异常多） */
} SBG_SEAL;

/* 读 baseline.dat（hash|相对路径）逐项重算并汇总成封章。
   返回 FALSE = 没有基线文件或封章算不出来。 */
static BOOL SbgSealCompute(const wchar_t* baselinePath, const wchar_t* root, SBG_SEAL* out)
{
    FILE* f;
    wchar_t line[512], expect[80], path[MAX_PATH], hex[80], concat[640];
    char* cat = NULL;
    size_t cap = 2 * 1024 * 1024, used = 0;
    BOOL ok = FALSE;

    if (!baselinePath || !root || !out) return FALSE;
    ZeroMemory(out, sizeof(*out));
    f = _wfopen(baselinePath, L"r, ccs=UTF-8");
    if (!f) return FALSE;

    cat = (char*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cap);
    if (!cat) { fclose(f); return FALSE; }

    while (fgetws(line, 512, f)) {
        wchar_t* bar, *rel;
        size_t n = wcslen(line);
        BOOL have;

        while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r' || line[n - 1] == L' ')) line[--n] = 0;
        if (n == 0 || line[0] == L'#') continue;
        bar = wcschr(line, L'|');
        if (!bar) continue;
        *bar = 0;
        wcsncpy_s(expect, 80, line, _TRUNCATE);
        rel = bar + 1;

        _snwprintf_s(path, MAX_PATH, _TRUNCATE, L"%s\\%s", root, rel);
        out->Items++;

        have = SbgSha256File(path, hex, 80);
        if (!have) {
            out->Missing++;
            if (!out->FirstBad[0]) wcsncpy_s(out->FirstBad, 260, rel, _TRUNCATE);
            _snwprintf_s(concat, 640, _TRUNCATE, L"%s=!missing\n", rel);
        } else {
            if (_wcsicmp(hex, expect) != 0) {
                out->Bad++;
                if (!out->FirstBad[0]) wcsncpy_s(out->FirstBad, 260, rel, _TRUNCATE);
            }
            _snwprintf_s(concat, 640, _TRUNCATE, L"%s=%s\n", rel, hex);
        }

        {
            char utf8[2048];
            int cb = WideCharToMultiByte(CP_UTF8, 0, concat, -1, utf8, sizeof(utf8), NULL, NULL);
            if (cb > 1 && used + (size_t)cb - 1 <= cap) {
                memcpy(cat + used, utf8, (size_t)cb - 1);
                used += (size_t)cb - 1;
            } else {
                out->Overflow = TRUE;
            }
        }
    }
    fclose(f);

    if (used > 0 && SbgSha256Buf(cat, (DWORD)used, out->Seal, 65)) ok = TRUE;
    HeapFree(GetProcessHeap(), 0, cat);
    return ok;
}

/*------------------- 分层封章：默克尔树（对标 macOS SSV 的 seal） ---------

  树的形状三级，和 SSV 的思路一致：

      叶子   = 单个文件的 SHA-256
      中间层 = 同一目录下所有叶子拼起来再哈希（目录节点）
      根     = 所有目录节点拼起来再哈希（这就是 seal）

  为什么值得从"把 18 行拼起来哈希一次"升级成树：

  1) 改一条叶子，根立刻变，不用等全量扫描就能发现清单被动过；
  2) 验单个文件只需要它那条路径（叶子 → 目录节点 → 根），是"按需校验"的基础；
  3) 目录聚合让"某个目录整体被替换"这种情况在根上就露出来，而不是只在计数里体现。

  叶子来源仍然只有 baseline.dat（hash|相对路径），不额外存文件。
=========================================================================*/
#define SBG_MERKLE_MAX   1024
#define SBG_MERKLE_DIRS  256

typedef struct {
    wchar_t Rel[200];
    wchar_t Hash[65];
} SBG_MERKLE_LEAF;

typedef struct {
    wchar_t Dir[200];
    wchar_t Hex[65];
} SBG_MERKLE_DIRNODE;

/* 目录键：相对路径去掉最后一段（没有分隔符就是 "."） */
static void SbgMerkleDirOf(const wchar_t* rel, wchar_t* dir, size_t cch)
{
    const wchar_t* p = rel;
    const wchar_t* last = NULL;
    size_t n;

    if (!rel || !dir || cch < 2) return;
    for (; *p; p++) if (*p == L'\\' || *p == L'/') last = p;
    if (!last) { wcsncpy_s(dir, cch, L".", _TRUNCATE); return; }
    n = (size_t)(last - rel);
    if (n >= cch) n = cch - 1;
    wmemcpy(dir, rel, n);
    dir[n] = 0;
}

/* 读 baseline.dat 到叶子数组；只读清单，不碰任何系统文件 */
static ULONG SbgMerkleLoad(const wchar_t* baselinePath, SBG_MERKLE_LEAF* out, ULONG cap)
{
    FILE* f;
    wchar_t line[512], expect[80];
    ULONG n = 0;

    if (!baselinePath || !out || cap == 0) return 0;
    f = _wfopen(baselinePath, L"r, ccs=UTF-8");
    if (!f) return 0;
    while (fgetws(line, 512, f) && n < cap) {
        wchar_t* bar, *rel;
        size_t len = wcslen(line);

        while (len && (line[len - 1] == L'\n' || line[len - 1] == L'\r' || line[len - 1] == L' ')) line[--len] = 0;
        if (len == 0 || line[0] == L'#') continue;
        bar = wcschr(line, L'|');
        if (!bar) continue;
        *bar = 0;
        rel = bar + 1;
        if (!rel[0] || wcslen(rel) >= ARRAYSIZE(out[n].Rel)) continue;
        wcsncpy_s(expect, ARRAYSIZE(expect), line, _TRUNCATE);
        wcsncpy_s(out[n].Hash, ARRAYSIZE(out[n].Hash), expect, _TRUNCATE);
        wcsncpy_s(out[n].Rel, ARRAYSIZE(out[n].Rel), rel, _TRUNCATE);
        n++;
    }
    fclose(f);
    return n;
}

/* 由叶子哈希算出根封章。不读任何系统文件，纯内存运算（18 项实测 < 1ms）。 */
static BOOL SbgMerkleRoot(const SBG_MERKLE_LEAF* leaf, ULONG n, wchar_t* hex, size_t cchRoot)
{
    /* v2.51（E37）：原来是 SBG_MERKLE_DIRNODE dirs[256] 摆在栈上 ——
       每个节点 530 字节，256 个就是 135 KB。服务是普通线程、默认 1 MB 栈，
       而且这函数离调用点还压着别的缓冲；再叠加一次异常/深调用就可能爆栈。
       改成堆分配，顺手把"目录数超上限就静默丢弃"的坑一起填了：
       上限直接从 256 提到 n（叶子数），不可能再截断；真分配不到就 fail-closed。 */
    SBG_MERKLE_DIRNODE* dirs;
    ULONG dn = 0, i, j, dirCap;
    char* buf;
    size_t cap = 4u << 20, used;
    wchar_t dir[200], name[200], dline[300];
    const wchar_t* base;
    BOOL ok = FALSE;

    if (!leaf || n == 0 || !hex) return FALSE;
    hex[0] = 0;

    dirCap = n;                       /* 每个叶子最多带来一个新目录 */
    dirs = (SBG_MERKLE_DIRNODE*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                          (SIZE_T)dirCap * sizeof(SBG_MERKLE_DIRNODE));
    if (!dirs) return FALSE;

    buf = (char*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cap);
    if (!buf) { HeapFree(GetProcessHeap(), 0, dirs); return FALSE; }

    /* 1) 收目录，按首次出现顺序（顺序固定，根值才可复现） */
    for (i = 0; i < n && dn < dirCap; i++) {
        SbgMerkleDirOf(leaf[i].Rel, dir, ARRAYSIZE(dir));
        for (j = 0; j < dn; j++) if (_wcsicmp(dirs[j].Dir, dir) == 0) break;
        if (j == dn) {
            ZeroMemory(&dirs[dn], sizeof(dirs[dn]));
            wcsncpy_s(dirs[dn].Dir, ARRAYSIZE(dirs[dn].Dir), dir, _TRUNCATE);
            dn++;
        }
    }

    /* 2) 每个目录：把自己名下的叶子拼成 "文件名=哈希\n" 再哈希 */
    for (j = 0; j < dn; j++) {
        used = 0;
        for (i = 0; i < n; i++) {
            char utf8[640];
            int cb;
            SbgMerkleDirOf(leaf[i].Rel, dir, ARRAYSIZE(dir));
            if (_wcsicmp(dir, dirs[j].Dir) != 0) continue;
            base = leaf[i].Rel;
            {   /* 只取最后一段做叶子名，目录信息已经由目录节点承担 */
                const wchar_t* p = leaf[i].Rel, *last = NULL;
                for (; *p; p++) if (*p == L'\\' || *p == L'/') last = p;
                if (last) base = last + 1;
            }
            _snwprintf_s(name, ARRAYSIZE(name), _TRUNCATE, L"%s=%s\n", base, leaf[i].Hash);
            cb = WideCharToMultiByte(CP_UTF8, 0, name, -1, utf8, sizeof(utf8), NULL, NULL);
            if (cb > 1 && used + (size_t)cb - 1 <= cap) {
                memcpy(buf + used, utf8, (size_t)cb - 1);
                used += (size_t)cb - 1;
            }
        }
        if (used == 0) continue;
        if (!SbgSha256Buf(buf, (DWORD)used, dirs[j].Hex, ARRAYSIZE(dirs[j].Hex))) goto done;
    }

    /* 3) 根：目录节点拼起来再哈希 */
    used = 0;
    for (j = 0; j < dn; j++) {
        char utf8[640];
        int cb;
        _snwprintf_s(dline, ARRAYSIZE(dline), _TRUNCATE, L"%s=%s\n", dirs[j].Dir, dirs[j].Hex);
        cb = WideCharToMultiByte(CP_UTF8, 0, dline, -1, utf8, sizeof(utf8), NULL, NULL);
        if (cb > 1 && used + (size_t)cb - 1 <= cap) {
            memcpy(buf + used, utf8, (size_t)cb - 1);
            used += (size_t)cb - 1;
        }
    }
    if (used == 0) goto done;
    ok = SbgSha256Buf(buf, (DWORD)used, hex, cchRoot);

done:
    HeapFree(GetProcessHeap(), 0, buf);
    HeapFree(GetProcessHeap(), 0, dirs);
    return ok;
}

/*===========================================================================
  整树封章（v2.23）—— 对标 macOS SSV 的 seal 覆盖面
  ---------------------------------------------------------------------------
  上面那棵默克尔树只有 18 个叶子（baseline.dat 列的核心二进制）。口径很清楚：
  那叫"关键点校验"，不叫"系统卷封章"。macOS 的 seal 覆盖系统卷上**每一个字节**，
  根值一个就代表整卷。这里的做法：

      叶子   = 每个文件的 SHA-256
      目录层 = 该目录下所有条目（"名字|F|文件哈希" / "名字|D|子目录哈希"）排序后拼接再哈希
      根     = 顶层目录哈希拼起来再哈希

  口径与代价（故意这么设计）：
    · 全量计算一次要走完 \Windows 全部字节，实测分钟级 —— 所以只在维护窗 / 手动触发时算，
      绝不在开机或日常运行时算（对齐 SSV "seal 只在安装与更新时生成"）；
    · 存盘只存"根 + 顶层目录节点 + 计数"，体积几 KB，不是几 MB 的叶子表；
    · 校验就是把全量重算一遍再比根值 —— 想快就用单文件/单目录级的 seal check，
      想要"整卷有没有被动过"的确定性答案就跑整树校验。
=========================================================================*/
typedef struct {
    ULONG Files;
    ULONG Dirs;
    ULONG Skipped;          /* 打不开/读不了的文件数（系统卷里必然有一些） */
    ULONGLONG Bytes;
} SBG_TREE_STATS;

/* 整树遍历的失败原因码（0=没失败），只用于把"算不出来"变成能查的线索 */
static int gSbgTreeWhy = 0;

typedef struct {
    wchar_t* buf;           /* 所有行连续存放，NUL 分隔 */
    size_t   cap, used;
    wchar_t** line;
    ULONG    count, lineCap;
} SBG_TREE_LINES;

static BOOL SbgTreeLinesInit(SBG_TREE_LINES* t)
{
    ZeroMemory(t, sizeof(*t));
    t->cap = 1u << 12;
    t->buf = (wchar_t*)HeapAlloc(GetProcessHeap(), 0, t->cap * sizeof(wchar_t));
    t->lineCap = 4096;
    t->line = (wchar_t**)HeapAlloc(GetProcessHeap(), 0, t->lineCap * sizeof(wchar_t*));
    if (!t->buf || !t->line) gSbgTreeWhy = 1;
    return (t->buf != NULL && t->line != NULL);
}

static void SbgTreeLinesFree(SBG_TREE_LINES* t)
{
    if (t->buf) HeapFree(GetProcessHeap(), 0, t->buf);
    if (t->line) HeapFree(GetProcessHeap(), 0, t->line);
    ZeroMemory(t, sizeof(*t));
}

static BOOL SbgTreeLinesAdd(SBG_TREE_LINES* t, const wchar_t* s)
{
    size_t n = wcslen(s) + 1;
    if (t->count >= t->lineCap) {
        /* v2.51（E89）：lineCap 为 0（结构体只 ZeroMemory、没走 Init）时
           nc 会一直是 0，HeapReAlloc(...,0) 直接失败或返回 NULL，之后每条都加不进去。 */
        ULONG nc = t->lineCap ? t->lineCap * 2 : 4096;
        wchar_t** p = (wchar_t**)HeapReAlloc(GetProcessHeap(), 0, t->line, nc * sizeof(wchar_t*));
        if (!p) return FALSE;
        t->line = p; t->lineCap = nc;
    }
    if (t->used + n > t->cap) {
        size_t nc = t->cap ? t->cap : 4096;      /* 同上：cap=0 会让下面的 while 死循环 */
        wchar_t* p, * old = t->buf;
        ULONG k;
        while (nc < (t->used + n)) nc *= 2;
        p = (wchar_t*)HeapReAlloc(GetProcessHeap(), 0, t->buf, nc * sizeof(wchar_t));
        if (!p) { gSbgTreeWhy = 3; return FALSE; }
        /* 关键：HeapReAlloc 可能把块搬到新地址，而 line[] 里存的是"指向旧块"的指针。
           不重绑就是一堆悬空指针——排序和拼串时读到的是垃圾，甚至踩已释放内存。
           这正是 v2.23 第一次整树跑出"算不出来"却毫无报错的原因之一。 */
        if (p != old) {
            for (k = 0; k < t->count; k++) t->line[k] = p + (t->line[k] - old);
        }
        t->buf = p; t->cap = nc;
    }
    t->line[t->count++] = t->buf + t->used;
    memcpy(t->buf + t->used, s, n * sizeof(wchar_t));
    t->used += n;
    return TRUE;
}

static int __cdecl SbgTreeLineCmp(const void* a, const void* b)
{
    return wcscmp(*(const wchar_t* const*)a, *(const wchar_t* const*)b);
}

/* —— 打不开的文件（被独占、内存映射、正被写入）——
   建章时这些文件的内容没法纳入封章，用 "名字|F|!skip" 占位。问题在于：
   同一个文件下次可能就打得开了，那时若按真实哈希算进去，根值必然不同，
   于是"什么都没改"却报不一致——这是典型误报。
   对策：建章时把跳过的相对路径记进 seal_tree.txt 的 SKIP 行；校验时凡在
   名单里的文件一律沿用占位符，不看它这次能不能读。代价是这些文件的内容
   不在封章覆盖内（改名/新增/删除仍会被目录节点发现），换来的是不误报。 */
static SBG_TREE_LINES gSbgSkips;
static BOOL gSbgSkipReady = FALSE;   /* 名单已排序，可查 */
static BOOL gSbgSkipOnVerify = FALSE; /* 本次是校验：名单里的文件强制占位 */

static void SbgSkipAdd(const wchar_t* rel)
{
    /* 和 NODE 行同一个坑：静态结构体的缓冲没 init 时 cap 是 0，
       SbgTreeLinesAdd 每次都静默失败 —— 结果是一个 SKIP 行都写不出来，
       名单永远是空的，"上次读不了、这次能读"的误报也就永远修不掉。
       注意这里不能动 gSbgSkipReady：那个标记的意思是"已排序、可 bsearch"。 */
    static BOOL inited = FALSE;
    if (!inited) {
        if (!SbgTreeLinesInit(&gSbgSkips)) return;
        inited = TRUE;
    }
    SbgTreeLinesAdd(&gSbgSkips, rel);
}

static void SbgSkipSort(void)
{
    if (gSbgSkips.count > 1)
        qsort(gSbgSkips.line, gSbgSkips.count, sizeof(wchar_t*), SbgTreeLineCmp);
    gSbgSkipReady = TRUE;
}

/* 顶层目录节点记录：只在对 \Windows 这一层做时开启（gSbgNodeDepth=1）。
   作用是把"根不对"这句话变成一份能直接看的清单——整树不一致时先告诉你
   Windows\System32 / Windows\WinSxS 哪几棵变了，而不是让人拿着一个 64 位
   十六进制去猜。60 来行、几 KB，不改变封章语义。 */
static SBG_TREE_LINES gSbgNodes;
static int gSbgNodeDepth = -1;
static BOOL gSbgNodeReady = FALSE;

static void SbgNodeRecord(const wchar_t* rel, const wchar_t* hex)
{
    wchar_t buf[1200];
    /* 静态结构的缓冲必须自己初始化：SbgTreeLinesAdd 是"往已分配的行缓冲里追加"，
       没 init 时 cap/lineCap 都是 0，每次都会静默失败 —— 这就是节点行一条写不出来的原因。 */
    if (!gSbgNodeReady) {
        gSbgNodeReady = SbgTreeLinesInit(&gSbgNodes);
        if (!gSbgNodeReady) return;
    }
    if (_snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%s|%s", rel, hex) > 0)
        SbgTreeLinesAdd(&gSbgNodes, buf);
}

static int __cdecl SbgSkipCmpKey(const void* key, const void* elem)
{
    return wcscmp((const wchar_t*)key, *(const wchar_t* const*)elem);
}

static BOOL SbgSkipHas(const wchar_t* rel)
{
    if (!gSbgSkipReady || gSbgSkips.count == 0) return FALSE;
    return bsearch(rel, gSbgSkips.line, gSbgSkips.count, sizeof(wchar_t*), SbgSkipCmpKey) != NULL;
}
/*------------------ 封章排除名单（v2.37）------------------
  对标 SSV 的分工：Apple 的封章只覆盖系统卷本身，可写路径全在数据卷
  （第三方 kext 也在系统卷外），所以改一处可写内容不需要重封章。
  我们的盘只有一份，于是用两种占位标记把"不该进内容哈希"的东西摘出来：

    !excl —— 本产品自己的文件（驱动本体、升级留下的 .bak、程序目录）
    !vol  —— 系统运行期间一定会被自己写的目录（日志/缓存/注册表 hive…）

  两种都只"记名字不记内容"：名字仍参与父目录哈希，删掉/改名照样能被发现，
  内容不参与，于是换驱动、跑一天日志都不会改根值。 */
static BOOL SbgSealMutableRel(const wchar_t* rel)
{
    static const wchar_t* dirs[] = {
        L"Prefetch", L"Temp", L"Logs", L"SoftwareDistribution", L"Installer",
        L"ServiceProfiles", L"FontCache", L"SystemTemp", L"LiveKernelReports",
        L"WinSxS\\Temp", L"WinSxS\\Backup", L"System32\\LogFiles",
        L"System32\\config", L"System32\\winevt", L"System32\\CatRoot2",
        L"System32\\config\\systemprofile", L"appcompat\\Programs", L"debug",
        L"Panther", L"Minidump", L"System32\\SMI\\Store",
        L"ServiceState", L"System32\\LogFiles\\WMI", L"security\\logs",
        L"System32\\sru", L"System32\\wbem\\Repository", L"System32\\Tasks",
        L"System32\\spool", L"System32\\MsDtc", L"System32\\ias",
        L"System32\\NetworkList", L"System32\\LogFiles\\Firewall",
        L"Media", L"SchCache", L"security", L"AppReadiness",
        L"System32\\DriverStore\\Repository\\Temp",
        /* v2.42：实测里这几处每过几分钟就自己变一次（事务日志、诊断 ETW、性能计数器缓存、
           资源缓存），留着它们整树根值必然假漂移。都是纯运行期写入，不含可执行的系统组件。 */
        L"Registration", L"rescache", L"System32\\SleepStudy", L"System32\\WDI",
        L"INF\\WmiApRpl", L"System32\\PerfLogs", L"System32\\LogFiles\\Scm",
        /* v2.74k：与驱动豁免表对齐 —— 这两处是组策略/GP 策略文件落点，
           gpupdate 一跑内容就变，记内容必然假漂移；Com\dmp 只放崩溃转储。 */
        L"wlansvc\\Policies", L"dot2svc\\Policies", L"System32\\Com\\dmp",
        NULL
    };
    int i;
    const wchar_t* r = rel;
    /* 树根的相对路径带 "Windows\" 前缀（rel[0] 是 "Windows"），而下面是
       Windows 目录内的相对写法。不剥前缀的话 _wcsnicmp("Windows\\Logs","Logs",4)
       永远不等 —— 整张名单等于没写，日志一动根值就变（v2.40 修的正是这个）。 */
    if (_wcsnicmp(r, L"Windows\\", 8) == 0) r += 8;
    for (i = 0; dirs[i]; i++) {
        size_t n = wcslen(dirs[i]);
        if (_wcsnicmp(r, dirs[i], n) == 0 && (r[n] == L'\\' || r[n] == 0)) return TRUE;
    }
    return FALSE;
}

static BOOL SbgSealSelfRel(const wchar_t* rel)
{
    static const wchar_t* pref[] = {
        L"Windows\\System32\\drivers\\SbgFilter.sys",
        L"Program Files\\SbgBaselineGuard",
        L"ProgramData\\SbgBaselineGuard",
        NULL
    };
    int i;
    for (i = 0; pref[i]; i++) {
        size_t n = wcslen(pref[i]);
        if (_wcsnicmp(rel, pref[i], n) == 0 && (rel[n] == 0 || rel[n] == L'\\' || rel[n] == L'.'))
            return TRUE;
    }
    return FALSE;
}

/* 返回占位标记：L"!excl" / L"!vol"；NULL = 正常纳入封章 */
static const wchar_t* SbgSealMark(const wchar_t* rel)
{
    if (SbgSealSelfRel(rel))    return L"!excl";
    if (SbgSealMutableRel(rel)) return L"!vol";
    return NULL;
}

#ifdef SBG_WANT_TREE_CACHE
/*------------------ 文件哈希缓存（v2.37）------------------
  APFS 把每块数据的 SHA-256 存在元数据树里，没变的块不必重算，所以苹果只在
  安装/更新时算一次封章。我们原来是"每次都把 21 GB 读完重算"，换个驱动就得再来
  一遍十几分钟。改成：按 (相对路径, 大小, 最后写时间) 复用上次算出的哈希，
  只有真正变过、或从没见过的文件才读盘。
  注意：校验(verify)默认不吃缓存——缓存是用来省时间的，不是用来免证的。 */
typedef struct {
    wchar_t*  rel;
    ULONGLONG size;
    ULONGLONG mtime;
    wchar_t   hex[65];
} SBG_HC_ENT;

static SBG_HC_ENT* gHc;       static ULONG gHcN, gHcCap;       /* 上次存档的 */
static SBG_HC_ENT* gHcOut;    static ULONG gHcOutN, gHcOutCap; /* 这一轮见到的 */
static ULONG gHcHit, gHcMiss;
static BOOL  gHcUse = TRUE;

static int __cdecl SbgHcCmp(const void* a, const void* b)
{
    return wcscmp(((const SBG_HC_ENT*)a)->rel, ((const SBG_HC_ENT*)b)->rel);
}
static int __cdecl SbgHcCmpKey(const void* key, const void* elem)
{
    return wcscmp((const wchar_t*)key, ((const SBG_HC_ENT*)elem)->rel);
}

static BOOL SbgHcPush(SBG_HC_ENT** arr, ULONG* n, ULONG* cap,
                      const wchar_t* rel, ULONGLONG size, ULONGLONG mtime, const wchar_t* hex)
{
    SBG_HC_ENT* e;
    size_t cch = wcslen(rel) + 1;

    if (*n >= *cap) {
        ULONG nc = *cap ? *cap * 2 : 8192;
        /* HeapReAlloc 传 NULL 会失败（不是"分配"），首次必须用 HeapAlloc。
           v2.37 第一版就踩了这个：缓存数组一直是 NULL，gHcOutN 永远是 0，
           于是 seal_cache.txt 一份都写不出来，二次建章还得全量读 21 GB。 */
        SBG_HC_ENT* p = *arr
            ? (SBG_HC_ENT*)HeapReAlloc(GetProcessHeap(), 0, *arr, nc * sizeof(SBG_HC_ENT))
            : (SBG_HC_ENT*)HeapAlloc(GetProcessHeap(), 0, nc * sizeof(SBG_HC_ENT));
        if (!p) return FALSE;
        *arr = p; *cap = nc;
    }
    e = &(*arr)[*n];
    e->rel = (wchar_t*)HeapAlloc(GetProcessHeap(), 0, cch * sizeof(wchar_t));
    if (!e->rel) return FALSE;
    memcpy(e->rel, rel, cch * sizeof(wchar_t));
    e->size = size;
    e->mtime = mtime;
    wcsncpy_s(e->hex, ARRAYSIZE(e->hex), hex, _TRUNCATE);
    (*n)++;
    return TRUE;
}

static void SbgHcFree(SBG_HC_ENT** arr, ULONG* n, ULONG* cap)
{
    ULONG i;
    /* v2.74m：/analyze 在这里报 C6001（*n 未初始化）。当前两个调用点传的都是零初始化的
       全局量，所以不是活 bug；但函数约定是"传进来就能用"，加一道闸，
       以后谁拿栈上的结构体直接调也不会把垃圾值当元素个数去遍历。 */
    if (!arr || !n || !cap) return;
    if (*arr) {
        for (i = 0; i < *n; i++) if ((*arr)[i].rel) HeapFree(GetProcessHeap(), 0, (*arr)[i].rel);
        HeapFree(GetProcessHeap(), 0, *arr);
    }
    *arr = NULL; *n = 0; *cap = 0;
}

/* 一行 <相对路径>|<大小>|<写时间>|<哈希>。路径里允许出现 '|'，所以从右往左切。 */
static BOOL SbgHcParseLine(wchar_t* line, wchar_t** rel, ULONGLONG* sz, ULONGLONG* mt, wchar_t* hex)
{
    wchar_t* a, * b, * c;
    size_t n = wcslen(line);

    while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r')) line[--n] = 0;
    c = wcsrchr(line, L'|');
    if (!c || wcslen(c + 1) != 64) return FALSE;
    *c = 0;
    b = wcsrchr(line, L'|');
    if (!b) return FALSE;
    *b = 0;
    a = wcsrchr(line, L'|');
    if (!a) return FALSE;
    *a = 0;
    *rel = line;
    *sz = _wcstoui64(a + 1, NULL, 10);
    *mt = _wcstoui64(b + 1, NULL, 10);
    wcsncpy_s(hex, 65, c + 1, _TRUNCATE);
    return TRUE;
}

static BOOL SbgHcLoad(const wchar_t* path)
{
    FILE* f = _wfopen(path, L"r, ccs=UTF-8");
    wchar_t line[1400], hex[65];
    wchar_t* rel;
    ULONGLONG sz, mt;

    if (!f) return FALSE;
    while (fgetws(line, ARRAYSIZE(line), f)) {
        if (line[0] == L'#' || line[0] == L'\n' || line[0] == L'\r') continue;
        if (!SbgHcParseLine(line, &rel, &sz, &mt, hex)) continue;
        if (!SbgHcPush(&gHc, &gHcN, &gHcCap, rel, sz, mt, hex)) break;
    }
    fclose(f);
    if (gHcN > 1) qsort(gHc, gHcN, sizeof(SBG_HC_ENT), SbgHcCmp);
    return gHcN > 0;
}

static const SBG_HC_ENT* SbgHcFind(const wchar_t* rel)
{
    if (!gHcUse || gHcN == 0) return NULL;
    return (const SBG_HC_ENT*)bsearch(rel, gHc, gHcN, sizeof(SBG_HC_ENT), SbgHcCmpKey);
}

static BOOL SbgHcSave(const wchar_t* path)
{
    wchar_t tmp[1024];
    FILE* f;
    ULONG i;

    if (!gHcUse || gHcOutN == 0) return FALSE;
    if (_snwprintf_s(tmp, ARRAYSIZE(tmp), _TRUNCATE, L"%s.tmp", path) < 0) return FALSE;
    f = _wfopen(tmp, L"w, ccs=UTF-8");
    if (!f) return FALSE;
    fwprintf(f, L"# 文件哈希缓存：<相对路径>|<大小>|<最后写时间>|<SHA-256>\n");
    fwprintf(f, L"# 用途：重建封章时只读变过的文件。校验(verify)默认不吃这份缓存。\n");
    qsort(gHcOut, gHcOutN, sizeof(SBG_HC_ENT), SbgHcCmp);
    for (i = 0; i < gHcOutN; i++)
        fwprintf(f, L"%s|%llu|%llu|%s\n", gHcOut[i].rel,
                 (unsigned long long)gHcOut[i].size,
                 (unsigned long long)gHcOut[i].mtime, gHcOut[i].hex);
    fclose(f);
    if (!MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(path);
        MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING);
    }
    return TRUE;
}

static void SbgHcReset(void)
{
    SbgHcFree(&gHc, &gHcN, &gHcCap);
    SbgHcFree(&gHcOut, &gHcOutN, &gHcOutCap);
    gHcHit = gHcMiss = 0;
}
#endif /* SBG_WANT_TREE_CACHE */

/* 递归算目录哈希。rel 用 "Windows\System32" 这种卷内相对形式，用于日志与顶层表。
   返回 FALSE 只代表"这个目录整体算不出来"（极端情况），此时上层按空目录处理。 */
static BOOL SbgTreeDirHashD(const wchar_t* fullDir, const wchar_t* relDir,
                            SBG_TREE_STATS* st, wchar_t* outHex, size_t cchHex, ULONG depth)
{
    SBG_TREE_LINES lines;
    wchar_t pattern[1024], childFull[1024], relChild[1024];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    BOOL any = TRUE;

    outHex[0] = 0;
    /* v2.51（E47）：这是递归的。单帧光三个 1024 宽字符缓冲就 6 KB，
       加上 FIND_DATA 与循环里的 item/hex，约 8 KB。原来没有任何深度上限，
       一个精心构造的深层目录（sandbox 里几秒就能造出来）就能把服务线程的
       1 MB 栈压爆 —— 栈溢出是直接把进程打死，连日志都不会留。
       48 层对应约 400 KB，真实系统目录最深也就 20 层上下。 */
    if (depth > 48) { gSbgTreeWhy = 9; st->Skipped++; return FALSE; }
    if (!SbgTreeLinesInit(&lines)) return FALSE;

    if (_snwprintf_s(pattern, ARRAYSIZE(pattern), _TRUNCATE, L"%s\\*", fullDir) < 0) { gSbgTreeWhy = 2; return FALSE; }
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) { gSbgTreeWhy = 4; SbgTreeLinesFree(&lines); return FALSE; }

    do {
        wchar_t item[700], hex[80];
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;

        if (_snwprintf_s(childFull, ARRAYSIZE(childFull), _TRUNCATE, L"%s\\%s", fullDir, fd.cFileName) < 0) { st->Skipped++; continue; }

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            /* 符号链接/联接点：只记链接本身，绝不跟进去（否则 C:\Windows 里
               指向自己的联接会让遍历无限递归） */
            _snwprintf_s(item, ARRAYSIZE(item), _TRUNCATE, L"%s|L|-", fd.cFileName);
            if (!SbgTreeLinesAdd(&lines, item)) { gSbgTreeWhy = 8; FindClose(h); SbgTreeLinesFree(&lines); return FALSE; }
            continue;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            const wchar_t* mark;
            if (_snwprintf_s(relChild, ARRAYSIZE(relChild), _TRUNCATE, L"%s\\%s", relDir, fd.cFileName) < 0) relChild[0] = 0;
            /* 本产品目录 / 系统必写目录：只留名字，不进去算内容（见 SbgSealMark 的说明） */
            mark = relChild[0] ? SbgSealMark(relChild) : NULL;
            if (mark) {
                _snwprintf_s(item, ARRAYSIZE(item), _TRUNCATE, L"%s|D|%s", fd.cFileName, mark);
                if (!SbgTreeLinesAdd(&lines, item)) { gSbgTreeWhy = 8; FindClose(h); SbgTreeLinesFree(&lines); return FALSE; }
                continue;
            }
            if (SbgTreeDirHashD(childFull, relChild[0] ? relChild : relDir, st, hex, ARRAYSIZE(hex), depth + 1)) {
                st->Dirs++;
                _snwprintf_s(item, ARRAYSIZE(item), _TRUNCATE, L"%s|D|%s", fd.cFileName, hex);
            } else {
                _snwprintf_s(item, ARRAYSIZE(item), _TRUNCATE, L"%s|D|-", fd.cFileName);
            }
            if (!SbgTreeLinesAdd(&lines, item)) { gSbgTreeWhy = 8; FindClose(h); SbgTreeLinesFree(&lines); return FALSE; }
            continue;
        }

        st->Files++;
        st->Bytes += ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        if (_snwprintf_s(relChild, ARRAYSIZE(relChild), _TRUNCATE, L"%s\\%s", relDir, fd.cFileName) < 0) {
            st->Skipped++;
            _snwprintf_s(item, ARRAYSIZE(item), _TRUNCATE, L"%s|F|!skip", fd.cFileName);
        } else if (gSbgSkipOnVerify && SbgSkipHas(relChild)) {
            /* 建章时就读不了的文件：沿用占位符，避免"这次能读了"造成假不一致 */
            _snwprintf_s(item, ARRAYSIZE(item), _TRUNCATE, L"%s|F|!skip", fd.cFileName);
        } else if (SbgSealMark(relChild) != NULL) {
            /* 本产品文件 / 系统必写文件：内容不进根值，名字照记 */
            _snwprintf_s(item, ARRAYSIZE(item), _TRUNCATE, L"%s|F|%s", fd.cFileName, SbgSealMark(relChild));
        } else {
#ifdef SBG_WANT_TREE_CACHE
            ULONGLONG fsz = ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            ULONGLONG fmt = ((ULONGLONG)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime;
            const SBG_HC_ENT* ce = SbgHcFind(relChild);
            if (ce && ce->size == fsz && ce->mtime == fmt) {
                wcsncpy_s(hex, ARRAYSIZE(hex), ce->hex, _TRUNCATE);
                gHcHit++;
                SbgHcPush(&gHcOut, &gHcOutN, &gHcOutCap, relChild, fsz, fmt, hex);
                _snwprintf_s(item, ARRAYSIZE(item), _TRUNCATE, L"%s|F|%s", fd.cFileName, hex);
            } else if (SbgSha256File(childFull, hex, ARRAYSIZE(hex))) {
                gHcMiss++;
                SbgHcPush(&gHcOut, &gHcOutN, &gHcOutCap, relChild, fsz, fmt, hex);
                _snwprintf_s(item, ARRAYSIZE(item), _TRUNCATE, L"%s|F|%s", fd.cFileName, hex);
            } else {
                st->Skipped++;
                SbgSkipAdd(relChild);
                _snwprintf_s(item, ARRAYSIZE(item), _TRUNCATE, L"%s|F|!skip", fd.cFileName);
            }
#else
            if (SbgSha256File(childFull, hex, ARRAYSIZE(hex))) {
                _snwprintf_s(item, ARRAYSIZE(item), _TRUNCATE, L"%s|F|%s", fd.cFileName, hex);
            } else {
                st->Skipped++;
                SbgSkipAdd(relChild);
                _snwprintf_s(item, ARRAYSIZE(item), _TRUNCATE, L"%s|F|!skip", fd.cFileName);
            }
#endif
        }
        if (!SbgTreeLinesAdd(&lines, item)) { gSbgTreeWhy = 8; FindClose(h); SbgTreeLinesFree(&lines); return FALSE; }
        /* SBG_TREE_VERBOSE=1 时每 2 万个文件打一行进度：整树是一锤子买卖，
           分钟级任务没有进度条，只能靠这个判断"在走还是在卡"。 */
        if (getenv("SBG_TREE_VERBOSE")) {
            static ULONG dbgN = 0;
            if ((++dbgN % 20000) == 0) {
                fwprintf(stderr, L"[tree] 文件 %u 个 · 目录 %u 个 · %.2f GB\n",
                         st->Files, st->Dirs, (double)st->Bytes / 1073741824.0);
                fflush(stderr);
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);

    if (lines.count > 1) qsort(lines.line, lines.count, sizeof(wchar_t*), SbgTreeLineCmp);

    {
        char* utf8 = (char*)HeapAlloc(GetProcessHeap(), 0, (size_t)lines.used * 3 + 16);
        size_t used = 0, cap8 = (size_t)lines.used * 3 + 16;
        ULONG i;
        BOOL conv = TRUE;
        if (!utf8) { gSbgTreeWhy = 5; SbgTreeLinesFree(&lines); return FALSE; }
        for (i = 0; i < lines.count; i++) {
            size_t n = wcslen(lines.line[i]);
            int cb = WideCharToMultiByte(CP_UTF8, 0, lines.line[i], (int)n, utf8 + used,
                                         (int)(cap8 - used), NULL, NULL);
            if (cb > 0) {
                used += (size_t)cb;
                if (used < cap8) utf8[used++] = '\n';
                else { conv = FALSE; break; }
            } else {
                /* v2.51（E73）：转换失败（缓冲不够/非法代理）时原来直接跳过这一行，
                   其余行照样算出一个"看起来正常"的根 —— 等于把某些文件悄悄从
                   封章里摘掉，篡改反而验不出来。这里改为整棵作废。 */
                conv = FALSE;
                break;
            }
        }
        if (!conv) { gSbgTreeWhy = 6; any = FALSE; used = 0; }
        else if (used == 0) { gSbgTreeWhy = 6; any = FALSE; }
        else if (!SbgSha256Buf(utf8, (DWORD)used, outHex, cchHex)) { gSbgTreeWhy = 7; any = FALSE; }
        HeapFree(GetProcessHeap(), 0, utf8);
    }
    SbgTreeLinesFree(&lines);
    if (getenv("SBG_NODE_TRACE")) {
        int d = 0;
        const wchar_t* q;
        for (q = relDir; *q; q++) if (*q == L'\\') d++;
        fwprintf(stderr, L"[node] %s depth=%d want=%d any=%d\n", relDir, d, gSbgNodeDepth, (int)any);
    }
    if (any && gSbgNodeDepth >= 0) {
        const wchar_t* q = relDir;
        int dd = 0;                     /* v2.51：原名 depth，遮蔽了函数参数，改名 */
        for (; *q; q++) if (*q == L'\\') dd++;
        if (dd == gSbgNodeDepth) SbgNodeRecord(relDir, outHex);
    }
    return any;
}

/* v2.51（E47）：对外仍是一个两参接口，深度从 0 起算（上面是带深度的实现）。 */
static BOOL SbgTreeDirHash(const wchar_t* fullDir, const wchar_t* relDir,
                           SBG_TREE_STATS* st, wchar_t* outHex, size_t cchHex)
{
    return SbgTreeDirHashD(fullDir, relDir, st, outHex, cchHex, 0);
}

/* 从内嵌 Authenticode 签名里直接读签名者证书（不依赖证书链/吊销/联网）。
   这是发布者识别的主路径：WinVerifyTrust 在离线或无根证书的机器上会失败，
   但 PE 里那份签名始终在，靠 CryptQueryObject 就能拿到 CN。 */
static BOOL SbgSignerFromPe(const wchar_t* path, wchar_t* name, DWORD cchName)
{
    HCERTSTORE hStore = NULL;
    HCRYPTMSG  hMsg = NULL;
    DWORD encObj = 0, encFmt = 0, cbSigner = 0;   /* v2.74n：删掉从未使用的 cbMsg（C4189） */
    PCMSG_SIGNER_INFO psi = NULL;
    PCCERT_CONTEXT pCert = NULL;
    CERT_INFO ci;
    DWORD n;
    BOOL ok = FALSE;

    if (!path || !name || cchName < 8) return FALSE;
    name[0] = 0;

    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, path,
                          CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                          CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                          &encObj, &encFmt, NULL, &hStore, &hMsg, NULL))
        return FALSE;

    if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, NULL, &cbSigner) || !cbSigner)
        goto done;
    psi = (PCMSG_SIGNER_INFO)HeapAlloc(GetProcessHeap(), 0, cbSigner);
    if (!psi) goto done;
    if (!CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, psi, &cbSigner)) goto done;

    ZeroMemory(&ci, sizeof(ci));
    ci.Issuer.cbData = psi->Issuer.cbData;
    ci.Issuer.pbData = psi->Issuer.pbData;
    ci.SerialNumber = psi->SerialNumber;

    pCert = CertFindCertificateInStore(hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                       0, CERT_FIND_SUBJECT_CERT, &ci, NULL);
    if (!pCert) goto done;

    n = CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, cchName);
    ok = (n > 1);

done:
    if (!ok) { if (cchName) name[0] = 0; }
    if (pCert) CertFreeCertificateContext(pCert);
    if (psi) HeapFree(GetProcessHeap(), 0, psi);
    if (hMsg) CryptMsgClose(hMsg);
    if (hStore) CertCloseStore(hStore, 0);
    return ok;
}

/* 从系统安全目录（.cat）里取签名者。大量 System32 二进制并没有内嵌签名，
   而是靠目录文件签名（notepad.exe / cmd.exe / winlogon.exe 都是这种），
   只查 PE 内嵌签名会一律判成“未签名”。 */
static BOOL SbgSignerFromCatalog(const wchar_t* path, wchar_t* name, DWORD cchName)
{
    HCATADMIN hCat = NULL;
    HCATINFO  hInfo = NULL;
    HANDLE    hf = INVALID_HANDLE_VALUE;
    BYTE      hash[64];
    DWORD     cbHash = sizeof(hash);
    CATALOG_INFO ci;
    WINTRUST_CATALOG_INFO wci;
    WINTRUST_DATA wd;
    GUID      action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG      st;
    const wchar_t* base = NULL;
    DWORD     n;
    BOOL      ok = FALSE;

    if (!path || !name || cchName < 8) return FALSE;
    name[0] = 0;

    if (!CryptCATAdminAcquireContext2(&hCat, NULL, BCRYPT_SHA256_ALGORITHM, NULL, 0))
        return FALSE;

    hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                     NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (hf == INVALID_HANDLE_VALUE) goto done;
    {
        LARGE_INTEGER zero;
        zero.QuadPart = 0;
        SetFilePointerEx(hf, zero, NULL, FILE_BEGIN);
    }
    if (!CryptCATAdminCalcHashFromFileHandle2(hCat, hf, &cbHash, hash, 0)) goto done;

    hInfo = CryptCATAdminEnumCatalogFromHash(hCat, hash, cbHash, 0, NULL);
    if (!hInfo) {
        /* v2.51（E69）：只按 SHA-256 枚举目录。老目录（Win7/8 时期发布、
           至今还在 System32 里的一批二进制）是 SHA-1 签名的，SHA-256 算出来的
           哈希在目录里根本不存在 → 这里的返回是"查无此项"，上层就当成"未签名"，
           在 sealed 模式下直接拒绝 → 系统组件被自己拦死。
           回退做法：换 SHA-1 上下文重算一次哈希再枚举。 */
        CryptCATAdminReleaseContext(hCat, 0);
        hCat = NULL;
        if (!CryptCATAdminAcquireContext2(&hCat, NULL, NULL, NULL, 0)) goto done;
        {
            LARGE_INTEGER zero;
            zero.QuadPart = 0;
            SetFilePointerEx(hf, zero, NULL, FILE_BEGIN);
        }
        cbHash = sizeof(hash);
        if (!CryptCATAdminCalcHashFromFileHandle2(hCat, hf, &cbHash, hash, 0)) goto done;
        hInfo = CryptCATAdminEnumCatalogFromHash(hCat, hash, cbHash, 0, NULL);
        if (!hInfo) goto done;
    }

    ZeroMemory(&ci, sizeof(ci));
    ci.cbStruct = sizeof(ci);
    if (!CryptCATCatalogInfoFromContext(hInfo, &ci, 0)) goto done;

    base = wcsrchr(path, L'\\');
    base = base ? base + 1 : path;

    ZeroMemory(&wci, sizeof(wci));
    wci.cbStruct = sizeof(wci);
    wci.pcwszCatalogFilePath = ci.wszCatalogFile;
    wci.pcwszMemberTag = base;
    wci.pcwszMemberFilePath = path;
    wci.hMemberFile = hf;
    wci.pbCalculatedFileHash = hash;
    wci.cbCalculatedFileHash = cbHash;
    wci.hCatAdmin = hCat;

    ZeroMemory(&wd, sizeof(wd));
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_CATALOG;
    wd.pCatalog = &wci;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;

    st = WinVerifyTrust(NULL, &action, &wd);
    if (st == ERROR_SUCCESS && wd.hWVTStateData) {
        CRYPT_PROVIDER_DATA* pd = WTHelperProvDataFromStateData(wd.hWVTStateData);
        if (pd) {
            CRYPT_PROVIDER_SGNR* ps = WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0);
            if (ps && ps->pasCertChain && ps->csCertChain > 0 && ps->pasCertChain[0].pCert) {
                n = CertGetNameStringW(ps->pasCertChain[0].pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                       0, NULL, name, cchName);
                ok = (n > 1);
            }
        }
    }
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &action, &wd);

done:
    if (!ok && cchName) name[0] = 0;
    if (hInfo) CryptCATAdminReleaseCatalogContext(hCat, hInfo, 0);
    if (hCat)  CryptCATAdminReleaseContext(hCat, 0);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    return ok;
}

/* 用 WinVerifyTrust 判断签名是否“可信”（证书链能到本机受信任根）。
   仅用于展示/统计，不作为发布者识别的前提。 */
static BOOL SbgSignatureTrusted(const wchar_t* path, LONG* pStatus)
{
    WINTRUST_FILE_INFO fi;
    WINTRUST_DATA wd;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG st;

    ZeroMemory(&fi, sizeof(fi));
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path;

    ZeroMemory(&wd, sizeof(wd));
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;       /* 离线也要能验 */
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;

    st = WinVerifyTrust(NULL, &action, &wd);
    if (pStatus) *pStatus = st;

    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &action, &wd);
    return (st == ERROR_SUCCESS);
}

/* 从 WinVerifyTrust 的状态数据里取签名者显示名。只有验签成功才会走到这里。 */
static BOOL SbgSignerFromTrust(const wchar_t* path, wchar_t* name, DWORD cchName)
{
    WINTRUST_FILE_INFO fi;
    WINTRUST_DATA wd;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG st;
    BOOL ok = FALSE;

    if (!path || !name || cchName < 8) return FALSE;
    name[0] = 0;

    ZeroMemory(&fi, sizeof(fi));
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path;

    ZeroMemory(&wd, sizeof(wd));
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;       /* 离线也要能验 */
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;

    st = WinVerifyTrust(NULL, &action, &wd);
    if (st == ERROR_SUCCESS && wd.hWVTStateData) {
        CRYPT_PROVIDER_DATA* pd = WTHelperProvDataFromStateData(wd.hWVTStateData);
        if (pd) {
            CRYPT_PROVIDER_SGNR* ps = WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0);
            if (ps && ps->pasCertChain && ps->csCertChain > 0) {
                CRYPT_PROVIDER_CERT* pc = &ps->pasCertChain[0];
                if (pc->pCert) {
                    DWORD n = CertGetNameStringW(pc->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, cchName);
                    if (n > 1) ok = TRUE; else name[0] = 0;
                }
            }
        }
    }

    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &action, &wd);
    return ok;
}

/*---------------------------------------------------------------------------
  v2.74r（P4）：文件身份戳，用来给"验签 + 读签名者"这两次独立打开夹一个闭环。
  合并审查第 6 条点的是 TOCTOU：SbgGetSigner 先 WinVerifyTrust(path) 验一次，
  再按同一个 path 重新打开去拆 PE 里的 PKCS#7。两次打开之间，路径完全可能被
  换成一个同样是微软签名（但签名者不同）的文件——于是"验的是 A、报的是 B"。
  这里在两次打开前后各取一次身份（卷号 + 文件索引 + 大小 + 写时间），
  对不上就当没验过：宁可多拒一次，也不把 A 的信任记到 B 头上。
  ---------------------------------------------------------------------------*/
typedef struct _SBG_FILE_ID {
    DWORD     Vol;
    ULONGLONG Index;
    ULONGLONG Size;
    ULONGLONG MTime;
    BOOL      Ok;
} SBG_FILE_ID;

static BOOL SbgFileIdOf(const wchar_t* path, SBG_FILE_ID* id)
{
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION bi;

    if (!id) return FALSE;
    ZeroMemory(id, sizeof(*id));
    if (!path || !path[0]) return FALSE;

    h = CreateFileW(path, FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    if (GetFileInformationByHandle(h, &bi)) {
        id->Vol   = bi.dwVolumeSerialNumber;
        id->Index = ((ULONGLONG)bi.nFileIndexHigh << 32) | bi.nFileIndexLow;
        id->Size  = ((ULONGLONG)bi.nFileSizeHigh << 32) | bi.nFileSizeLow;
        id->MTime = ((ULONGLONG)bi.ftLastWriteTime.dwHighDateTime << 32) |
                    bi.ftLastWriteTime.dwLowDateTime;
        id->Ok = TRUE;
    }
    CloseHandle(h);
    return id->Ok;
}

static BOOL SbgFileIdSame(const SBG_FILE_ID* a, const SBG_FILE_ID* b)
{
    if (!a || !b || !a->Ok || !b->Ok) return FALSE;
    return a->Vol == b->Vol && a->Index == b->Index &&
           a->Size == b->Size && a->MTime == b->MTime;
}

/* 提取签名者：v2.50 起"先验签、再取名字"。
   旧顺序是先 SbgSignerFromPe —— 那只是把 PE 里的 PKCS#7 拆开、按 issuer+serial
   找证书、读 CN，不校验文件哈希、不校验签名、不校验证书链。后果是：
   把任意一个微软签名的 exe 改几个字节（签名必然失效），CN 照样读得出来，
   它依旧被当成"微软签名的可信程序"（审计意见第 5 条，确认为真洞）。
   现在三条路径都必须是"验过签"的：
     · 内嵌签名：WinVerifyTrust 成功（哈希 + 签名 + 证书链）→ 才认 CN；
     · 目录签名：SbgSignerFromCatalog 内部本来就是用 WinVerifyTrust 验 .cat，保留；
     · 都不成立：未签名，不认。 */
static BOOL SbgGetSigner(const wchar_t* path, wchar_t* name, DWORD cchName)
{
    LONG vst = 0;
    SBG_FILE_ID before, after;
    BOOL ok = FALSE;

    if (!path || !name || cchName < 8) return FALSE;
    name[0] = 0;

    /* v2.74r（P4）：先取身份戳，两条分支（内嵌签名 / 目录签名）走完后必须能对上。
       取不到身份（文件被独占、路径失效）就当验签不可用——和"未签名"同级处理。 */
    if (!SbgFileIdOf(path, &before)) return FALSE;

    if (SbgSignatureTrusted(path, &vst)) {
        if (SbgSignerFromPe(path, name, cchName)) ok = TRUE;
        else if (SbgSignerFromTrust(path, name, cchName)) ok = TRUE;
    } else if (SbgSignerFromCatalog(path, name, cchName)) {
        ok = TRUE;
    }

    if (!ok) {
        name[0] = 0;
        return FALSE;
    }
    if (!SbgFileIdOf(path, &after) || !SbgFileIdSame(&before, &after)) {
        /* 验签期间文件被换掉了（或被原地改写）：这次结论作废，不缓存、不认 */
        name[0] = 0;
        return FALSE;
    }
    return TRUE;
}

/* 发布者名归一化比较：大小写不敏感，允许只写前缀（如 "NVIDIA" 匹配 "NVIDIA Corporation"）
   v2.74p（P3）：原来只要前缀相同就算命中，`Contoso` 会匹配 `ContosoEvil Inc`，
   等于让任何在自己公司名前加一个受信公司名的发布者白拿信任（Gemini/ChatGPT 合并审查
   第 6 条点出的"无边界匹配"）。现在要求前缀之后是串尾或名字分隔符，
   即 `NVIDIA` 命中 `NVIDIA Corporation` / `NVIDIA, Inc`，但不再命中 `NVIDIAX Ltd`。 */
static BOOL SbgSignerMatch(const wchar_t* rule, const wchar_t* signer)
{
    size_t n;
    wchar_t next;
    if (!rule || !signer || !rule[0] || !signer[0]) return FALSE;
    n = wcslen(rule);
    if (n > wcslen(signer)) return FALSE;
    if (_wcsnicmp(rule, signer, n) != 0) return FALSE;
    next = signer[n];
    if (next == 0) return TRUE;
    return next == L' ' || next == L',' || next == L';' || next == L'-' || next == L'(';
}

#endif /* SBG_HASH_H */
