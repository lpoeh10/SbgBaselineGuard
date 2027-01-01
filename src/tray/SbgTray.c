/*============================================================================
  SbgTray.c  -  系统基线保护器 · 托盘助手

  为什么单独一个进程：
    SbgService.exe 跑在 Session 0，物理上弹不出托盘图标；托盘必须在交互会话里。
    本程序由“登录时运行（最高权限）”的计划任务拉起，随用户登录出现在通知区，
    退出托盘不影响后台服务与驱动（防护照常）。

  能做什么：
    · 左键单击/双击：打开主界面（SbgPanel.exe，没有就拉起来）
    · 右键菜单：临时解锁 30 分钟 / 立即恢复只读 / 打开日志 / 打开数据目录 / 退出托盘
    · 悬停提示实时显示“只读保护中 · 已拒绝 N 次”或“临时解锁中 · 剩 mm:ss”
============================================================================*/
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winioctl.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <stdarg.h>
#include <time.h>
#include "../common/SbgIoctl.h"
#include "../common/SbgBus.h"
#include "SbgToast.h"

#define TRAY_CLASS   L"SbgTrayWnd"
#define TRAY_TITLE   L"系统基线保护器 · 托盘"
#define WM_TRAY      (WM_APP + 1)
#define IDI_TRAY     1

#define ID_OPEN      1001
#define ID_UNLOCK    1002
#define ID_LOCK      1003
#define ID_LOG       1004
#define ID_DATA      1005
#define ID_EXIT      1006

static HINSTANCE gInst;
static HWND      gHwnd;
static NOTIFYICONDATAW gNid;
static wchar_t   gDir[MAX_PATH];
static wchar_t   gDataDir[MAX_PATH] = L"C:\\SbgData";
static BOOL      gTrayAdded;        /* E84：图标是否已挂上（没挂上就由定时器补） */

/*----------------------------------------------------------------------------
  v2.53（E95）：拦截通知 + 篡改提示（按用户口径实现）

    为什么做在托盘里：SbgService.exe 跑在 Session 0，物理上弹不出任何界面；
    托盘在交互会话里，只有它能显示气泡（Win10 上 NIF_INFO 走系统通知）。

    数据从哪来：共享内存总线里的历史环 Hist[]。服务把每条"密封秒拒"以
    State=SBG_SLOT_DENIED 单向下标推入，托盘只读映射，不参与任何判定——
    所以托盘开不开、什么时候开，都不影响驱动与服务的拦截行为。

    三条纪律：
      1) 首次只对齐游标，不重放历史（否则一登录就弹一串旧事件）；
      2) 气泡最小间隔 12 秒（Windows 对连续气泡会直接丢弃，弹多了等于没弹）；
      3) 点气泡 = 打开主界面（NIN_BALLOONUSERCLICK）。
---------------------------------------------------------------------------*/
static HANDLE   gBusMap = NULL;
static PSBG_BUS gBus = NULL;
static BOOL     gBusW = FALSE;         /* E123：拿到写权限才能回写"允许/阻止" */
static LONG     gHistSeen = 0;         /* 已处理到的 HistHead */
static DWORD    gLastToast = 0;        /* 上次弹气泡的 GetTickCount */
static wchar_t  gSealSeen[32] = L"";   /* 上次看到的封章状态值 */
static wchar_t  gActExe[MAX_PATH];     /* 协议激活转发器 SbgAct.exe */
static wchar_t  gLastTip[128] = L"";   /* v2.70：上一次写进托盘的上屏文本（去重复 MODIFY） */
static UINT     gTaskbarCreated;       /* v2.70：Explorer 重启广播（图标要重挂） */

/* E123：审批模式（普通模式）下的待批请求，托盘要把它变成一条带"允许/阻止"
   按钮的系统通知。已弹过的 Id 记一圈，避免同一条请求每 3 秒重弹一次。 */
#define PEND_SHOWN_SLOTS 16
static ULONGLONG gPendShown[PEND_SHOWN_SLOTS];
static int       gPendNext = 0;

static void PendRemember(ULONGLONG id)
{
    gPendShown[gPendNext] = id;
    gPendNext = (gPendNext + 1) % PEND_SHOWN_SLOTS;
}

static BOOLEAN PendShown(ULONGLONG id)
{
    int i;
    for (i = 0; i < PEND_SHOWN_SLOTS; i++)
        if (gPendShown[i] && gPendShown[i] == id) return TRUE;
    return FALSE;
}

/* E102：同一个「进程 + 文件」在 5 分钟内只弹一次。
   实测 vmtoolsd.exe 会连续重试写同一个键（一份日志里 378 条），
   只靠 12 秒最小间隔的话用户会一直看到同一个气泡，等于报噪音。 */
#define TOAST_DEDUP_MS   300000
#define TOAST_KEYS       8
static wchar_t  gToastKey[TOAST_KEYS][96];
static DWORD    gToastKeyAt[TOAST_KEYS];
static int      gToastNext = 0;

/* E105：查重与登记拆成两步。原先"查到就登记"，一旦这条被 12 秒最小间隔挡掉，
   既没弹给用户、又被记成"已弹过"，接下来 5 分钟这个进程就彻底安静了——等于丢事件。
   现在只查不改，真正弹出去之前才登记。 */
static BOOLEAN ToastDuplicate(const wchar_t* key)
{
    DWORD now = GetTickCount();
    int i;

    for (i = 0; i < TOAST_KEYS; i++) {
        if (gToastKey[i][0] && _wcsicmp(gToastKey[i], key) == 0)
            return (now - gToastKeyAt[i]) < TOAST_DEDUP_MS ? TRUE : FALSE;
    }
    return FALSE;
}

static void ToastRemember(const wchar_t* key)
{
    DWORD now = GetTickCount();
    wcsncpy_s(gToastKey[gToastNext], ARRAYSIZE(gToastKey[gToastNext]), key, _TRUNCATE);
    gToastKeyAt[gToastNext] = now;
    gToastNext = (gToastNext + 1) % TOAST_KEYS;
}

/* E106：同一个进程换着键名重试（实测 aha_doctor.exe 连写 Services / Policies /
   Parameters 三个不同键 10 次，Doubao.exe 9 次），按「进程+目标」查重挡不住。
   再加两层闸：单进程 3 分钟只弹一次；整体 10 分钟最多 10 条，超了就只记日志不弹。
   目的是"该说的说到，不把用户按在气泡里"。 */
#define PROC_TOAST_MS    180000
#define PROC_SLOTS       8
static wchar_t gProcName[PROC_SLOTS][48];
static DWORD   gProcAt[PROC_SLOTS];
static int     gProcNext = 0;

static BOOLEAN ProcThrottled(const wchar_t* proc)
{
    DWORD now = GetTickCount();
    int i;

    for (i = 0; i < PROC_SLOTS; i++) {
        if (gProcName[i][0] && _wcsicmp(gProcName[i], proc) == 0)
            return (now - gProcAt[i]) < PROC_TOAST_MS ? TRUE : FALSE;
    }
    return FALSE;
}

static void ProcRemember(const wchar_t* proc)
{
    DWORD now = GetTickCount();
    wcsncpy_s(gProcName[gProcNext], ARRAYSIZE(gProcName[gProcNext]), proc, _TRUNCATE);
    gProcAt[gProcNext] = now;
    gProcNext = (gProcNext + 1) % PROC_SLOTS;
}

#define TOAST_WIN_MS     600000
#define TOAST_WIN_MAX    10
static DWORD gToastWinAt = 0;
static int   gToastWinCount = 0;

static BOOLEAN ToastWindowFull(void)
{
    DWORD now = GetTickCount();
    if (!gToastWinAt || (now - gToastWinAt) >= TOAST_WIN_MS) {
        gToastWinAt = now;
        gToastWinCount = 0;
    }
    return gToastWinCount >= TOAST_WIN_MAX;
}

#define TOAST_MIN_GAP_MS  12000

/* v2.70（T01）：审批通知单独计时。
   密封态的通知是"事后告知"，12 秒间隔无所谓；审批态的请求只有 30 秒寿命，
   如果跟密封通知共用 12 秒闸，两条并发待批就必然有一条等到超时（等于自动拒绝）。
   这里给审批单独一条 2.5 秒的间隔，并把"剩余寿命最短的"排在最前面弹。 */
static DWORD gLastPendToast = 0;
#define PEND_TOAST_GAP_MS 2500

/* v2.70（T02）：总线只读映射上禁止用 Interlocked*。
   E101 的教训（托盘起来 3 秒闪退、0xC0000005）只补在了 PollBlocks 里，
   PollPending 和 DecideSlotById 仍在用 InterlockedCompareExchange 读状态——
   只要托盘没拿到写权限（服务 SDDL 变更、非管理员运行等），这里就会立刻访问违例。
   统一走这个包装：可写时用原子读，只读时用普通读。 */
static LONG BusStateOf(PSBG_BUS_ITEM it)
{
    if (gBusW) return InterlockedCompareExchange(&it->State, 0, 0);
    return (LONG)it->State;
}

static void TrayLog(const wchar_t* fmt, ...);

static void BusOpen(void)
{
    if (gBus) return;
    /* E123：托盘本身是提权进程（服务给 Administrators 是全权），所以优先要写权限——
       审批模式下的"允许/阻止"就是把对应槽位状态改掉由服务收走，只读映射干不了。
       拿不到写权限就退回只读：历史通知照常，只是审批按钮点了没反应（会记日志）。 */
    if (!gBusMap) gBusMap = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, SBG_BUS_NAME);
    if (gBusMap) gBusW = TRUE;
    else {
        gBusMap = OpenFileMappingW(FILE_MAP_READ, FALSE, SBG_BUS_NAME);
        gBusW = FALSE;
    }
    if (!gBusMap) return;
    gBus = (PSBG_BUS)MapViewOfFile(gBusMap, gBusW ? FILE_MAP_ALL_ACCESS : FILE_MAP_READ, 0, 0, 0);
    if (!gBus) {
        /* 映射失败还留着句柄，下次打开会以为"已连接"，这里一并回滚 */
        CloseHandle(gBusMap);
        gBusMap = NULL;
        gBusW = FALSE;
        return;
    }
    TrayLog(L"总线已连接（通知源就绪，写权限=%d）", (int)gBusW);
}

static const wchar_t* LeafOf(const wchar_t* p)
{
    const wchar_t* s;
    if (!p || !p[0]) return L"";
    s = wcsrchr(p, L'\\');
    if (s && s[1]) return s + 1;
    s = wcsrchr(p, L'/');
    if (s && s[1]) return s + 1;
    return p;
}

static void ShowToast(const wchar_t* title, const wchar_t* text)
{
    if (!gTrayAdded) return;
    ZeroMemory(gNid.szInfo, sizeof(gNid.szInfo));
    ZeroMemory(gNid.szInfoTitle, sizeof(gNid.szInfoTitle));
    wcsncpy_s(gNid.szInfoTitle, ARRAYSIZE(gNid.szInfoTitle), title, _TRUNCATE);
    wcsncpy_s(gNid.szInfo, ARRAYSIZE(gNid.szInfo), text, _TRUNCATE);
    gNid.dwInfoFlags = NIIF_WARNING;
    gNid.uTimeout = 10000;
    gNid.uFlags = NIF_INFO;
    Shell_NotifyIconW(NIM_MODIFY, &gNid);
    /* 复位标志：不然后面每次 RefreshTip 的 MODIFY 都会再弹一次同一条气泡 */
    gNid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    TrayLog(L"气泡: %s | %s", title, text);
}

static void PollBlocks(void)
{
    LONG head;
    LONG seq, start;
    LONG lastSeq;   /* v2.74（T08）：游标只推进到"真正看过的那一条" */

    if (!gBus) { BusOpen(); if (!gBus) return; }
    /* E101（真机 0xC0000005 @0x11d6）：托盘把总线映射成 FILE_MAP_READ，页是只读的；
       InterlockedCompareExchange 是 lock cmpxchg，即便是"什么都不改"的 0,0 也会向该地址
       发起一次写访问，于是立刻触发访问违例——表现就是"托盘起来 3 秒后闪退"（第一个
       WM_TIMER 进来跑 PollBlocks 的那一刻）。只读映射上必须用普通读。 */
    head = (LONG)gBus->HistHead;
    if (head <= 0) return;
    if (gBus->Magic != SBG_BUS_MAGIC || gBus->Version != SBG_BUS_VERSION) return;
    /* v2.91（N11）：原来首次只对齐游标（gHistSeen = head; return），于是"托盘重启
       之前刚刚发生的拦截"整段被吞——部署换文件、Explorer 崩溃后重挂、开机后头几秒
       里发生的拦截，用户一条通知都收不到，看起来就是"通知坏了"。
       现在对齐时回退两条：补弹最近 2 条拦截，游标仍然单调前进，不会把陈年旧账
       全翻出来；补弹同样受下面 12 秒最小间隔 / 3 分钟同进程 / 5 分钟同文件去重约束。 */
    if (gHistSeen == 0) {
        gHistSeen = (head > 2) ? head - 2 : 0;
        if (gHistSeen == head) return;
    }
    if (head <= gHistSeen) { gHistSeen = head; return; }

    /* v2.74（T08）：改成"从旧到新"串行处理。旧实现从 head 倒着扫（新的先弹），
       一旦某一条因 12 秒最小间隔被跳过，比它更旧的事件就永远落到了游标下方、
       再也不会被处理——实测 cmd.exe / powershell.exe 的两次拦截就是这样被吞掉的
       （服务日志有、托盘一条都没弹）。按时间顺序处理，游标单调前进，
       只弹一条就 break，攒下的下一轮接着弹，既不漏也不乱序。 */
    start = gHistSeen + 1;
    if (head - start + 1 > SBG_HIST_SLOTS) start = head - SBG_HIST_SLOTS + 1;
    lastSeq = gHistSeen;

    for (seq = start; seq <= head; seq++) {
        int idx = (int)((seq - 1) % SBG_HIST_SLOTS);
        PSBG_HIST_ITEM h;
        DWORD now;

        if (idx < 0) idx += SBG_HIST_SLOTS;
        h = &gBus->Hist[idx];
        if (h->State != SBG_SLOT_DENIED) { lastSeq = seq; continue; }

        now = GetTickCount();
        {
            wchar_t proc[96] = L"", file[160] = L"", msg[340], key[220];
            wcsncpy_s(proc, ARRAYSIZE(proc), LeafOf(h->ProcessPath), _TRUNCATE);
            /* E103：注册表事件的目标不是文件，只取末段会弹成"尝试写入 Services"这种
               看不懂的句子（实测 vmtoolsd / pwsh 全是这种）。注册表统一说成"注册表键 xxx"。 */
            if (_wcsnicmp(h->Path, L"\\REGISTRY\\", 10) == 0)
                _snwprintf_s(file, ARRAYSIZE(file), _TRUNCATE,
                             L"注册表键 %s", LeafOf(h->Path));
            else
                wcsncpy_s(file, ARRAYSIZE(file), LeafOf(h->Path), _TRUNCATE);
            if (!proc[0]) wcscpy_s(proc, ARRAYSIZE(proc), L"未知程序");
            if (!file[0]) wcscpy_s(file, ARRAYSIZE(file), L"受保护文件");
            _snwprintf_s(key, ARRAYSIZE(key), _TRUNCATE, L"%s|%s", proc, file);
            /* 同一对「进程+文件」5 分钟内不重复弹；换了一对才算新事件 */
            if (ToastDuplicate(key)) { lastSeq = seq; continue; }
            /* E106：同一进程 3 分钟内只弹一次（换键名也挡） */
            if (ProcThrottled(proc)) { lastSeq = seq; continue; }
            /* Windows 连续气泡超过一定频率会直接丢弃，仍然保留一个最小间隔 */
            if (gLastToast && (now - gLastToast) < TOAST_MIN_GAP_MS) break;
            /* E106：整体配额，超出只记日志 */
            if (ToastWindowFull()) {
                TrayLog(L"气泡(配额已满，仅记录): %s 尝试写入 %s 已阻止", proc, file);
                lastSeq = seq;
                continue;
            }
            gLastToast = now;
            gToastWinCount++;
            ToastRemember(key);
            ProcRemember(proc);
            /* E123：密封态改走系统通知（toast）：文案"某某 尝试写入 某某，已阻止。"，
               点整条通知打开主界面。文案里不带 PID。拿不到 toast 能力（通知被系统关掉、
               AUMID 没生效等）时退回原来的气泡，宁可少个按钮也不能什么都不显示。 */
            _snwprintf_s(msg, ARRAYSIZE(msg), _TRUNCATE,
                         L"%s 尝试写入 %s，已阻止。", proc, file);
            if (!SbgToastShow(L"系统基线保护器", msg, L"sbgctl:open", NULL, NULL)) {
                wchar_t fb[380];
                _snwprintf_s(fb, ARRAYSIZE(fb), _TRUNCATE,
                             L"%s 尝试写入 %s，已阻止。点击查看详情。", proc, file);
                ShowToast(L"系统基线保护器", fb);
            } else {
                TrayLog(L"系统通知: %s", msg);
            }
        }
        lastSeq = seq;
        break;
    }
    if (lastSeq > 0 && lastSeq != gHistSeen) gHistSeen = lastSeq;
}

/* 服务每轮封章校验后会把结论落到 seal_state.txt（见 SbgService.c 的 SealStateWrite）：
     state=ok / tamper / unknown
   这里只认 tamper，并且只在"值发生变化"时弹一次，避免反复骚扰。 */
static void ReadSealState(wchar_t* out, DWORD cch)
{
    wchar_t f[MAX_PATH], buf[256];
    FILE* fp;

    out[0] = 0;
    _snwprintf_s(f, MAX_PATH, _TRUNCATE, L"%s\\seal_state.txt", gDir);
    if (_wfopen_s(&fp, f, L"r, ccs=UTF-8") != 0 || !fp) return;
    while (fgetws(buf, 256, fp)) {
        if (wcsncmp(buf, L"state=", 6) == 0) {
            size_t n = wcslen(buf + 6);
            while (n && (buf[6 + n - 1] == L'\n' || buf[6 + n - 1] == L'\r' || buf[6 + n - 1] == L' '))
                buf[6 + --n] = 0;
            wcsncpy_s(out, cch, buf + 6, _TRUNCATE);
            break;
        }
    }
    fclose(fp);
}

static void PollSeal(void)
{
    wchar_t st[32];

    ReadSealState(st, ARRAYSIZE(st));
    if (!st[0]) return;
    if (_wcsicmp(st, gSealSeen) == 0) return;
    wcsncpy_s(gSealSeen, ARRAYSIZE(gSealSeen), st, _TRUNCATE);
    if (_wcsicmp(st, L"tamper") == 0)
        ShowToast(L"系统基线保护器", L"系统受保护文件可能遭到篡改");
}


/*----------------------------------------------------------------------------
  E123：审批模式（普通模式）的待批请求 → 带「允许 / 阻止」按钮的系统通知

    为什么必须换通道：Shell_NotifyIcon 的 NOTIFYICONDATA 里根本没有按钮成员，
    气泡只能"点整条"。带按钮的通知在 Windows 上只有 toast（App Notification），
    未打包桌面程序要用"存根 CLSID + 协议激活"（详见 SbgToast.cpp 顶部注释）。

    整条链路：
      驱动挂起写请求 -> 服务把请求写进总线槽位（State=PENDING，Id=请求序号）
      -> 托盘 3 秒轮询发现新 Id -> 发一条带两个按钮的 toast
      -> 用户点「允许/阻止」-> Shell 按 sbgctl 协议拉起 SbgAct.exe
      -> SbgAct 用 WM_COPYDATA 把 sbgctl:allow/<id> 交给本进程
      -> 本进程把那一槽改成 APPROVED / DENIED，服务下一轮收走并完成该 IRP。

    文案里不带 PID（用户要求）：只说"谁（进程名/应用名）想写什么"。
---------------------------------------------------------------------------*/
static void OpenPanel(void);

/* v2.72（T07）：点了"已经结束"的那条通知，以前什么都不发生。
   实测：通知进了操作中心能挂很久，用户过一阵点"允许"，托盘只往日志写一行
   "决策忽略：请求已结束"，屏幕上毫无反应——看起来就是按钮坏了。
   这里补一条纯文字通知（不带按钮），说明这一下点击没有生效。
   3 秒闸：连续点同一个失效按钮不刷屏。 */
static void NotifyStale(ULONGLONG id)
{
    static DWORD last = 0;
    DWORD now = GetTickCount();
    wchar_t msg[200];

    if (last && (now - last) < 3000) return;
    last = now;

    _snwprintf_s(msg, ARRAYSIZE(msg), _TRUNCATE,
                 L"这条请求已经处理过或已超时（#%llu），本次点击没有生效。", id);
    if (!SbgToastShow(L"系统基线保护器", msg, L"sbgctl:open", NULL, NULL))
        ShowToast(L"系统基线保护器", msg);
    else
        TrayLog(L"系统通知(失效点击): %s", msg);
}

static void DecideSlotById(ULONGLONG id, long target)
{
    int i;

    if (!gBus) BusOpen();
    if (!gBus || !gBusW) {
        TrayLog(L"决策失败：总线不可写 id=%llu", id);
        return;
    }
    for (i = 0; i < SBG_BUS_SLOTS; i++) {
        PSBG_BUS_ITEM it = &gBus->Slots[i];
        if (it->Id != id) continue;
        if (BusStateOf(it) != SBG_SLOT_PENDING) {
            TrayLog(L"决策忽略：请求已结束 id=%llu", id);
            NotifyStale(id);
            return;
        }
        /* v2.72：判完再看一眼 Id。服务可能就在这一瞬把这个槽位回收给了新请求，
           那时再写 State 等于替另一条请求做了决定。 */
        if (it->Id != id) continue;
        it->Remember = 0;
        InterlockedExchange(&it->State, target);
        TrayLog(L"用户决策：%s id=%llu", target == SBG_SLOT_APPROVED ? L"允许" : L"阻止", id);
        return;
    }
    TrayLog(L"决策失败：找不到请求 id=%llu", id);
    NotifyStale(id);
}

static void HandleActivation(const wchar_t* uri)
{
    const wchar_t* p;

    if (!uri || _wcsnicmp(uri, L"sbgctl:", 7) != 0) return;
    p = uri + 7;
    if (_wcsicmp(p, L"open") == 0) { OpenPanel(); return; }
    if (_wcsnicmp(p, L"allow/", 6) == 0) {
        DecideSlotById(_wcstoui64(p + 6, NULL, 10), SBG_SLOT_APPROVED);
        return;
    }
    if (_wcsnicmp(p, L"deny/", 5) == 0) {
        DecideSlotById(_wcstoui64(p + 5, NULL, 10), SBG_SLOT_DENIED);
        return;
    }
    TrayLog(L"未知激活串: %s", uri);
}

static void PollPending(void)
{
    int i, best = -1;
    DWORD now;
    LONGLONG bestLeft = 0;
    FILETIME ft;
    LONGLONG now100;

    if (!gBus) { BusOpen(); if (!gBus) return; }
    if (gBus->Magic != SBG_BUS_MAGIC || gBus->Version != SBG_BUS_VERSION) return;

    now = GetTickCount();
    /* v2.70（T01）：审批通知用自己的 2.5 秒间隔，不被密封通知的 12 秒闸压住 */
    if (gLastPendToast && (now - gLastPendToast) < PEND_TOAST_GAP_MS) return;

    GetSystemTimeAsFileTime(&ft);
    now100 = ((LONGLONG)ft.dwHighDateTime << 32 | ft.dwLowDateTime);

    /* v2.70（T03）：先挑"剩余寿命最短"的那条。
       旧实现按槽位下标 0..255 顺序取第一条，等于按"谁先占槽"决定通知顺序，
       并发待批时可能把还有 29 秒的弹出来，把只剩 2 秒的挤到超时。 */
    for (i = 0; i < SBG_BUS_SLOTS; i++) {
        PSBG_BUS_ITEM it = &gBus->Slots[i];
        ULONGLONG id;
        LONGLONG exp, left;

        if (BusStateOf(it) != SBG_SLOT_PENDING) continue;
        id = it->Id;
        if (!id || PendShown(id)) continue;
        exp = (LONGLONG)it->TimeStamp +
              (LONGLONG)(it->ExpireSeconds ? it->ExpireSeconds : 30) * 10000000LL;
        left = exp - now100;
        /* v2.74（T09）：已经过期、但服务还没收走的槽位不再弹"是否允许"——
           这种请求点了必然命中 NotifyStale，等于拿无效按钮骚扰人。 */
        if (left <= 0) continue;
        if (best < 0 || left < bestLeft) { best = i; bestLeft = left; }
    }
    if (best < 0) return;

    {
        PSBG_BUS_ITEM it = &gBus->Slots[best];
        ULONGLONG id = it->Id;
        wchar_t proc[96], target[170], msg[360], allow[64], deny[64];

        wcsncpy_s(proc, ARRAYSIZE(proc), LeafOf(it->ProcessPath), _TRUNCATE);
        if (!proc[0]) wcscpy_s(proc, ARRAYSIZE(proc), L"未知程序");

        if (_wcsnicmp(it->Path, L"\\REGISTRY\\", 10) == 0) {
            _snwprintf_s(target, ARRAYSIZE(target), _TRUNCATE,
                         L"注册表键 %s", LeafOf(it->Path));
        } else {
            /* 只给末段文件名的话，"hosts" 到底是 System32\drivers\etc 还是别处
               同名文件分不清，所以目标显示"末级目录\文件名"。 */
            const wchar_t* last = wcsrchr(it->Path, L'\\');
            const wchar_t* cut = NULL;
            if (last && last != it->Path) {
                const wchar_t* q = last;
                do { q--; } while (q > it->Path && *(q - 1) != L'\\');
                if (q > it->Path) cut = q;
            }
            if (cut) wcsncpy_s(target, ARRAYSIZE(target), cut, _TRUNCATE);
            else wcsncpy_s(target, ARRAYSIZE(target), LeafOf(it->Path), _TRUNCATE);
            if (!target[0]) wcscpy_s(target, ARRAYSIZE(target), L"受保护文件");
        }

        _snwprintf_s(msg, ARRAYSIZE(msg), _TRUNCATE,
                     L"%s 尝试写入 %s，是否允许？", proc, target);
        _snwprintf_s(allow, ARRAYSIZE(allow), _TRUNCATE, L"sbgctl:allow/%llu", id);
        _snwprintf_s(deny, ARRAYSIZE(deny), _TRUNCATE, L"sbgctl:deny/%llu", id);

        if (SbgToastShow(L"系统基线保护器", msg, L"sbgctl:open", allow, deny)) {
            PendRemember(id);
            gLastPendToast = now;
            TrayLog(L"审批通知(带按钮) id=%llu 剩余=%llds: %s", id, bestLeft / 10000000LL, msg);
            return;
        }

        /* 没有 toast 能力（通知被系统关闭等）：退回气泡，把处理入口说清楚。
           同一 Id 记下来，避免每 3 秒重弹。 */
        PendRemember(id);
        _snwprintf_s(msg, ARRAYSIZE(msg), _TRUNCATE,
                     L"%s 尝试写入 %s，是否允许？请打开主界面处理。", proc, target);
        ShowToast(L"系统基线保护器", msg);
        gLastPendToast = now;
        gLastToast = now;
        return;
    }
}

static void TrayDir(wchar_t* out, DWORD cch)
{
    GetModuleFileNameW(NULL, out, cch);
    { wchar_t* p = wcsrchr(out, L'\\'); if (p) *p = 0; }
}

static BOOL DevIoctl(DWORD code, void* in, DWORD inLen, void* out, DWORD outLen)
{
    HANDLE h = CreateFileW(SBG_CTL_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD br = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ok = DeviceIoControl(h, code, in, inLen, out, outLen, &br, NULL);
    CloseHandle(h);
    return ok;
}

static ULONGLONG ReadExpiry(void)
{
    wchar_t f[MAX_PATH], buf[128];
    FILE* fp;
    ULONGLONG exp = 0;

    _snwprintf_s(f, MAX_PATH, _TRUNCATE, L"%s\\openwin.txt", gDir);
    if (_wfopen_s(&fp, f, L"r, ccs=UTF-8") != 0 || !fp) return 0;
    while (fgetws(buf, 128, fp)) {
        if (_wcsnicmp(buf, L"expiry=", 7) == 0) { exp = _wcstoui64(buf + 7, NULL, 10); break; }
    }
    fclose(fp);
    return exp;
}

/* v2.51（T05）：openwin.txt 改成"写临时文件 + 原子替换"。
   原来直接以 "w" 打开，内容被截成 0 字节的那一瞬间，服务侧的 ReadOpenWindow()
   正好扫过去就会读到 expiry 为空 → gOpenUntil=0 → 解锁窗被当场判"已到期"，
   于是维护模式刚开就自己关了。服务每几秒扫一次，这个窗口期并不罕见。 */
static BOOL WriteExpiryAtomic(ULONGLONG exp)
{
    wchar_t f[MAX_PATH], t[MAX_PATH];
    FILE* fp = NULL;

    _snwprintf_s(f, MAX_PATH, _TRUNCATE, L"%s\\openwin.txt", gDir);
    _snwprintf_s(t, MAX_PATH, _TRUNCATE, L"%s\\openwin.txt.tmp", gDir);

    if (_wfopen_s(&fp, t, L"w, ccs=UTF-8") != 0 || !fp) return FALSE;
    if (fwprintf(fp, L"expiry=%llu\n", exp) < 0) { fclose(fp); DeleteFileW(t); return FALSE; }
    fflush(fp);
    fclose(fp);

    if (!MoveFileExW(t, f, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(t);
        return FALSE;
    }
    return TRUE;
}

static void WriteExpiry(ULONGLONG exp)
{
    wchar_t f[MAX_PATH];

    _snwprintf_s(f, MAX_PATH, _TRUNCATE, L"%s\\openwin.txt", gDir);
    if (exp == 0) { DeleteFileW(f); return; }
    WriteExpiryAtomic(exp);
}

static void SetMode(ULONG mode, ULONGLONG expiry)
{
    SBG_CFG_SET cfg;
    ZeroMemory(&cfg, sizeof(cfg));
    cfg.Mode = mode;

    if (mode == SBG_MODE_MAINTENANCE) {
        /* 先落盘、再让驱动点头，最后确认。
           顺序反了会有一个几秒的空窗：驱动已经是维护模式，盘上还没 expiry，
           服务此刻算"应生效模式"，会认为维护窗不存在，把驱动推回密封——
           用户点了"临时解锁"，过两秒自己变回只读。
           落盘失败就干脆不解锁（宁可没动静，也不要状态对不上）。 */
        if (!WriteExpiryAtomic(expiry)) return;
        if (!DevIoctl(IOCTL_SBG_SET_CONFIG, &cfg, sizeof(cfg), NULL, 0)) {
            /* 驱动没接：把刚写的 expiry 撤掉，别让下一次开机按它再开维护窗 */
            WriteExpiry(0);
            return;
        }
        return;
    }

    /* 恢复只读：先让驱动点头，成功了再撤 expiry。
       反过来做，一旦 IOCTL 失败，就成了"盘上说没开窗、驱动还开着"。 */
    if (!DevIoctl(IOCTL_SBG_SET_CONFIG, &cfg, sizeof(cfg), NULL, 0)) return;
    WriteExpiry(0);
}

static void RefreshTip(void)
{
    SBG_STATS st;
    wchar_t tip[128];

    ZeroMemory(&st, sizeof(st));
    if (!DevIoctl(IOCTL_SBG_GET_STATS, NULL, 0, &st, sizeof(st))) {
        wcscpy_s(tip, ARRAYSIZE(tip), L"系统基线保护器 · 驱动未就绪");
    } else if (st.Mode == SBG_MODE_MAINTENANCE) {
        ULONGLONG exp = ReadExpiry();
        LONGLONG left = (LONGLONG)exp - (LONGLONG)time(NULL);
        if (left < 0) left = 0;
        _snwprintf_s(tip, ARRAYSIZE(tip), _TRUNCATE,
                     L"系统基线保护器 · 临时解锁中 剩 %lld:%02lld", left / 60, left % 60);
    } else if (st.Mode == SBG_MODE_SEALED) {
        _snwprintf_s(tip, ARRAYSIZE(tip), _TRUNCATE,
                     L"系统基线保护器 · 只读保护中（已拒绝 %lu 次）", st.SealedBlocked);
    } else if (st.Mode == SBG_MODE_AUDIT) {
        wcscpy_s(tip, ARRAYSIZE(tip), L"系统基线保护器 · 审计模式");
    } else {
        wcscpy_s(tip, ARRAYSIZE(tip), L"系统基线保护器 · 普通审批模式");
    }
    wcsncpy_s(gNid.szTip, ARRAYSIZE(gNid.szTip), tip, _TRUNCATE);
    /* v2.70（T04）：文本没变就不再 NIM_MODIFY。原来每 3 秒无条件改一次，
       既费电又让某些系统上的 tooltip 反复重绘闪烁。 */
    if (gTrayAdded && _wcsicmp(gLastTip, tip) == 0) return;
    wcsncpy_s(gLastTip, ARRAYSIZE(gLastTip), tip, _TRUNCATE);
    gNid.uFlags = NIF_TIP | NIF_ICON | NIF_MESSAGE;
    Shell_NotifyIconW(NIM_MODIFY, &gNid);
}

static void OpenPanel(void)
{
    wchar_t exe[MAX_PATH];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;

    _snwprintf_s(exe, MAX_PATH, _TRUNCATE, L"%s\\SbgPanel.exe", gDir);
    /* v2.70（T06）：面板已经在跑就直接激活它，别再拉一个进程。
       旧代码每次都 CreateProcess，全靠面板自己的单实例逻辑兜底；而那条兜底只
       SetForegroundWindow，对"最小化"的窗口不生效——用户点托盘后只看到任务栏闪一下，
       窗口不出来，还以为点了没反应。这里先恢复再前置。 */
    {
        HWND old = FindWindowW(L"SbgPanelWnd", NULL);
        if (old) {
            if (IsIconic(old)) ShowWindow(old, SW_RESTORE);
            SetForegroundWindow(old);
            return;
        }
    }
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    if (CreateProcessW(exe, NULL, NULL, NULL, FALSE, 0, NULL, gDir, &si, &pi)) {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
}

static void ShowMenu(void)
{
    HMENU m = CreatePopupMenu();
    POINT pt;
    ULONG mode = SBG_MODE_SEALED;
    SBG_STATS st;

    ZeroMemory(&st, sizeof(st));
    if (DevIoctl(IOCTL_SBG_GET_STATS, NULL, 0, &st, sizeof(st))) mode = st.Mode;

    AppendMenuW(m, MF_STRING, ID_OPEN, L"打开主界面");
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    if (mode == SBG_MODE_MAINTENANCE) {
        AppendMenuW(m, MF_STRING, ID_LOCK, L"立即恢复只读");
    } else {
        AppendMenuW(m, MF_STRING, ID_UNLOCK, L"临时解锁 30 分钟（安装/更新用）");
    }
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, ID_LOG, L"查看拦截日志");
    AppendMenuW(m, MF_STRING, ID_DATA, L"打开缓存重定向目录");
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, ID_EXIT, L"退出托盘（不影响防护）");

    GetCursorPos(&pt);
    SetForegroundWindow(gHwnd);
    TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, gHwnd, NULL);
    DestroyMenu(m);
    /* v2.51（T04）：MSDN 对 TrackPopupMenu 的明确要求——菜单关掉后给拥有窗口发一条空消息，
       否则在菜单外点一下关闭时，菜单可能"粘"在屏幕上不消失。 */
    PostMessageW(gHwnd, WM_NULL, 0, 0);
}

static void OpenLog(void)
{
    wchar_t p[MAX_PATH];
    _snwprintf_s(p, MAX_PATH, _TRUNCATE, L"%s\\SbgService.log", gDir);
    ShellExecuteW(NULL, L"open", L"notepad.exe", p, NULL, SW_SHOWNORMAL);
}

static void OpenData(void)
{
    CreateDirectoryW(gDataDir, NULL);
    ShellExecuteW(NULL, L"open", gDataDir, NULL, NULL, SW_SHOWNORMAL);
}

static void TrayLog(const wchar_t* fmt, ...);   /* E84：前置声明（WM_TIMER 里补挂时要写日志） */

/* v2.82（G5）：这条通道的发送方必须是我们安装目录里的 SbgAct.exe。
   历史问题：接收端只校验 dwData == 0x53424741（公开、可照抄的固定值），
   于是同会话里任意低权限进程都能自己发一条 sbgctl:allow/<id>，让提权托盘
   直接调 DecideSlotById -> 静默批准，不需要用户在场、不需要 UAC；
   再叠加当时总线 DACL 给 Authenticated Users 的读权限（能读到待批 Id），
   就形成一条完整的"自批提权"链。
   校验步骤（从窗口句柄反查，不相信消息里带的内容）：
     1) wParam 必须是真实窗口句柄；
     2) 从它取 PID，会话号必须与本托盘一致（禁止跨会话注入）；
     3) 该 PID 的映像完整路径必须等于 <本程序目录>\SbgAct.exe（忽略大小写）。
   本程序目录在 Program Files 下，普通用户改不了那里的文件，
   因此"路径对上"等价于"这个二进制就是我们签发的那个"，伪造不出来。
   任何一步失败都只记日志、返回 FALSE，托盘不替任何人做决定。 */
static BOOL TraySenderIsAct(WPARAM wp)
{
    HWND from = (HWND)wp;
    DWORD pid = 0, sid = 0, mysid = 0, n;
    HANDLE hp;
    wchar_t img[MAX_PATH * 2], self[MAX_PATH * 2], want[MAX_PATH * 2];
    wchar_t* slash;

    if (!from || !IsWindow(from)) return FALSE;
    GetWindowThreadProcessId(from, &pid);
    if (!pid) return FALSE;

    ProcessIdToSessionId(pid, &sid);
    ProcessIdToSessionId(GetCurrentProcessId(), &mysid);
    if (sid != mysid) return FALSE;

    hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return FALSE;
    n = (DWORD)ARRAYSIZE(img);
    if (!QueryFullProcessImageNameW(hp, 0, img, &n)) { CloseHandle(hp); return FALSE; }
    CloseHandle(hp);

    if (!GetModuleFileNameW(NULL, self, (DWORD)ARRAYSIZE(self))) return FALSE;
    slash = wcsrchr(self, L'\\');
    if (!slash) return FALSE;
    *slash = 0;
    _snwprintf_s(want, ARRAYSIZE(want), _TRUNCATE, L"%s\\SbgAct.exe", self);
    return _wcsicmp(img, want) == 0;
}

static LRESULT CALLBACK TrayProc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    /* v2.70（T05）：Explorer 重启会广播 TaskbarCreated。
       旧代码完全不认这条消息：通知区里的盾牌随之消失，而 gTrayAdded 仍是 TRUE，
       定时器里的"补挂"分支也不会再跑——用户从此找不到托盘入口，只能去任务管理器。
       这里收到广播就清标志并立刻重挂，失败留给定时器继续重试。 */
    if (gTaskbarCreated && msg == gTaskbarCreated) {
        gTrayAdded = FALSE;
        gLastTip[0] = 0;
        gNid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        if (Shell_NotifyIconW(NIM_ADD, &gNid)) {
            gTrayAdded = TRUE;
            TrayLog(L"Explorer 重启，托盘图标已重挂");
        } else {
            TrayLog(L"Explorer 重启，重挂失败 err=%lu，交给定时器重试", GetLastError());
        }
        RefreshTip();
        return 0;
    }

    switch (msg) {
    case WM_TRAY:
        if (LOWORD(lp) == WM_LBUTTONUP || LOWORD(lp) == WM_LBUTTONDBLCLK) OpenPanel();
        else if (LOWORD(lp) == WM_RBUTTONUP) ShowMenu();
        /* v2.53：点气泡 = 打开主界面（用户要求"点击查看详情"） */
        else if (LOWORD(lp) == NIN_BALLOONUSERCLICK || LOWORD(lp) == NIN_BALLOONSHOW) {
            if (LOWORD(lp) == NIN_BALLOONUSERCLICK) OpenPanel();
        }
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_OPEN:   OpenPanel(); break;
        case ID_UNLOCK: SetMode(SBG_MODE_MAINTENANCE, (ULONGLONG)time(NULL) + 1800); RefreshTip(); break;
        case ID_LOCK:   SetMode(SBG_MODE_SEALED, 0); RefreshTip(); break;
        case ID_LOG:    OpenLog(); break;
        case ID_DATA:   OpenData(); break;
        case ID_EXIT:   DestroyWindow(h); break;
        }
        return 0;
    case WM_TIMER:
        if (wp == 1) {
            /* v2.51（E84）：登录那一刻 Explorer 没起来、或者 2 分钟重试都没成功时，
               旧代码直接 return 1 退出进程 —— 这次登录就再也没有托盘了（服务与驱动
               还在跑，用户却找不到入口，只能任务管理器）。改成常驻 + 每 3 秒补挂一次。 */
            if (!gTrayAdded) {
                if (Shell_NotifyIconW(NIM_ADD, &gNid)) {
                    gTrayAdded = TRUE;
                    TrayLog(L"托盘补挂成功");
                }
            }
            RefreshTip();
            PollBlocks();     /* v2.53：拦截通知 */
        } else if (wp == 2) {
            PollSeal();       /* v2.53：验根篡改提示（5 秒一次，只认变化） */
        } else if (wp == 3) {
            PollPending();    /* E123：审批模式的待批请求 -> 带按钮的系统通知 */
        }
        return 0;
    case WM_COPYDATA: {
        /* E123：系统通知按钮的回程通道。SbgAct.exe（非提权）把 sbgctl:allow/<id>
           之类原样送进来；本窗口已用 ChangeWindowMessageFilterEx 放行 WM_COPYDATA，
           否则跨完整性级别会被 UIPI 直接丢掉。 */
        PCOPYDATASTRUCT cds = (PCOPYDATASTRUCT)lp;
        if (!cds || cds->dwData != 0x53424741u || !cds->lpData) return FALSE;
        if (!TraySenderIsAct(wp)) {
            /* v2.82（G5）：来历不明的激活一律拒绝，并留痕。这条日志是
               "有人试图让托盘替他点允许"的唯一痕迹，低频但极有价值。 */
            TrayLog(L"拒绝来历不明的激活消息（hwnd=%p，只认安装目录内的 SbgAct.exe）",
                    (void*)(ULONG_PTR)wp);
            return FALSE;
        }
        if (cds->cbData >= sizeof(wchar_t) && cds->cbData <= (260 * sizeof(wchar_t))) {
            wchar_t uri[260];
            size_t n = cds->cbData / sizeof(wchar_t);
            if (n > 259) n = 259;
            memcpy(uri, cds->lpData, n * sizeof(wchar_t));
            uri[n] = 0;
            HandleActivation(uri);
            return TRUE;
        }
        return FALSE;
    }
    case WM_DESTROY:
        Shell_NotifyIconW(NIM_DELETE, &gNid);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void TrayLog(const wchar_t* fmt, ...)
{
    wchar_t dir[MAX_PATH], path[MAX_PATH], buf[512];
    va_list ap;
    FILE* f;
    /* v2.68（E124）：日志改写到缓存根（默认 C:\SbgData\logs），不再写安装目录。
       原因：安装目录在 \Program Files 保护树里，托盘写自己的日志会被自己的驱动
       拦下来——密封模式是秒拒（日志丢失），审批模式则会挂起 30 秒等人工点头，
       主线程卡在写日志上，通知轮询整个停摆（本轮实测就是这么"弹不出通知"的）。
       缓存根不在保护范围内，写日志这条路彻底脱离防护判定。 */
    CreateDirectoryW(gDataDir, NULL);
    _snwprintf_s(dir, ARRAYSIZE(dir), _TRUNCATE, L"%s\\logs", gDataDir);
    CreateDirectoryW(dir, NULL);
    _snwprintf_s(path, ARRAYSIZE(path), _TRUNCATE, L"%s\\SbgTray.log", dir);
    /* E107：托盘日志以前只追加不轮转，实测一天就写好几百 KB，长期跑会无上限增长。
       超过 2 MB 就把旧的挪成 .1（只留一代），再重新开新文件。 */
    {
        WIN32_FILE_ATTRIBUTE_DATA fa;
        if (GetFileAttributesExW(path, GetFileExInfoStandard, &fa) &&
            fa.nFileSizeHigh == 0 && fa.nFileSizeLow > (2u * 1024u * 1024u)) {
            wchar_t bak[MAX_PATH];
            if (wcscpy_s(bak, MAX_PATH, path) == 0 &&
                wcscat_s(bak, MAX_PATH, L".1") == 0) {
                DeleteFileW(bak);
                MoveFileExW(path, bak, MOVEFILE_REPLACE_EXISTING);
            }
        }
    }
    va_start(ap, fmt);
    _vsnwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    f = _wfopen(path, L"a, ccs=UTF-8");
    if (!f) return;
    /* E108：原来打的是 GetTickCount()%10000，日志里全是 [2781] 这种没有意义的数字，
       跟事件日志对不上时间。改成真实时间戳。 */
    {
        SYSTEMTIME st;
        GetLocalTime(&st);
        fwprintf(f, L"[%02u:%02u:%02u.%03u] %s\n",
                 st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, buf);
    }
    fclose(f);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmd, int show)
{
    WNDCLASSEXW wc;
    MSG m;
    HANDLE mtx;

    UNREFERENCED_PARAMETER(prev);
    UNREFERENCED_PARAMETER(cmd);
    UNREFERENCED_PARAMETER(show);
    gInst = inst;

    /* 只允许一个托盘。已存在就静默退出，避免通知区堆一排盾牌 */
    mtx = CreateMutexW(NULL, TRUE, L"Global\\SbgTray_v29");
    if (mtx && GetLastError() == ERROR_ALREADY_EXISTS) return 0;

    TrayDir(gDir, MAX_PATH);
    /* cacheroot 改了也能跟着走：读配置里的值，失败就用默认 */
    {
        wchar_t f[MAX_PATH], line[SBG_MAX_PATH];
        FILE* fp;
        _snwprintf_s(f, MAX_PATH, _TRUNCATE, L"%s\\sbgconfig.ini", gDir);
        if (_wfopen_s(&fp, f, L"r, ccs=UTF-8") == 0 && fp) {
            while (fgetws(line, SBG_MAX_PATH, fp)) {
                if (_wcsnicmp(line, L"cacheroot=", 10) == 0) {
                    size_t n = wcslen(line + 10);
                    while (n && (line[10 + n - 1] == L'\n' || line[10 + n - 1] == L'\r')) line[10 + --n] = 0;
                    if (line[10]) wcsncpy_s(gDataDir, MAX_PATH, line + 10, _TRUNCATE);
                }
            }
            fclose(fp);
        }
    }

    ZeroMemory(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = TrayProc;
    wc.hInstance = inst;
    wc.lpszClassName = TRAY_CLASS;
    if (!RegisterClassExW(&wc)) return 1;

    gHwnd = CreateWindowExW(WS_EX_TOOLWINDOW, TRAY_CLASS, TRAY_TITLE, WS_POPUP,
                            0, 0, 0, 0, NULL, NULL, inst, NULL);
    if (!gHwnd) { TrayLog(L"创建隐藏窗口失败 err=%lu", GetLastError()); return 1; }

    /* E123：允许非提权的 SbgAct.exe 把自己的 WM_COPYDATA 送进本窗口（跨完整性级别）。 */
    ChangeWindowMessageFilterEx(gHwnd, WM_COPYDATA, MSGFLT_ALLOW, NULL);
    /* v2.70（T05）：Explorer 重启广播的注册值，必须在消息循环之前拿到 */
    gTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");

    ZeroMemory(&gNid, sizeof(gNid));
    gNid.cbSize = sizeof(gNid);
    gNid.hWnd = gHwnd;
    gNid.uID = IDI_TRAY;
    gNid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    gNid.uCallbackMessage = WM_TRAY;
    /* v2.0：托盘用主程序同一枚高清盾牌（资源 #1）；资源缺失才退回系统盾牌 */
    gNid.hIcon = (HICON)LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(1), IMAGE_ICON,
                                   0, 0, LR_DEFAULTSIZE | LR_SHARED);
    if (!gNid.hIcon) gNid.hIcon = LoadIconW(NULL, IDI_SHIELD);
    wcscpy_s(gNid.szTip, ARRAYSIZE(gNid.szTip), L"系统基线保护器");
    {
        int i;
        /* 登录那一刻 Explorer 的通知区往往还没建好，一次失败就退出会表现为“开机没有托盘”。
           v2.51（E84）：开机只试 5 次（10 秒），剩下的交给 WM_TIMER 每 3 秒补挂；
           失败也不再退出进程，否则这次登录就彻底没有托盘入口了。 */
        for (i = 0; i < 5; i++) {
            if (Shell_NotifyIconW(NIM_ADD, &gNid)) { gTrayAdded = TRUE; break; }
            if (i == 0) TrayLog(L"托盘注册重试 err=%lu", GetLastError());
            Sleep(2000);
        }
        TrayLog(L"托盘注册=%d err=%lu hwnd=%p", (int)gTrayAdded, GetLastError(), gHwnd);
    }

    RefreshTip();
    SetTimer(gHwnd, 1, 3000, NULL);
    SetTimer(gHwnd, 2, 5000, NULL);   /* v2.53：封章状态轮询 */
    SetTimer(gHwnd, 3, 3000, NULL);   /* E123：审批模式的待批请求轮询 */
    BusOpen();

    /* E123：系统通知（toast）能力 = 注册 AUMID + sbgctl 协议 + 开始菜单快捷方式。
       失败不致命：PollBlocks / PollPending 会自动退回 Shell_NotifyIcon 气泡。 */
    {
        wchar_t trayExe[MAX_PATH];
        GetModuleFileNameW(NULL, trayExe, MAX_PATH);
        _snwprintf_s(gActExe, ARRAYSIZE(gActExe), _TRUNCATE, L"%s\\SbgAct.exe", gDir);
        if (!SbgToastInit(trayExe, gActExe))
            TrayLog(L"系统通知初始化未完全成功，可能退回气泡通知");
        else
            TrayLog(L"系统通知已就绪 aumid=SbgBaselineGuard.Tray act=%s", gActExe);
    }

    PollSeal();

    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return 0;
}
