/*============================================================================
  SbgPanel.c  -  系统基线保护器 · 控制面板（v2.8）

  设计目标（用户要求）：
    * 不要黑底、不要 ListView 表格，改成卡片式
    * 不能爆闪（窗口一开、一缩放、每秒刷新都不能闪）
    * 面板关掉不影响防护：所有判定都在驱动/服务里，面板只读总线

  防闪的四道措施（Win32 自绘的标准做法）：
    1) 窗口类不设背景刷 + WM_ERASEBKGND 直接返回 1
       —— 系统不再"先擦白再画"，从源头去掉一帧白底
    2) 全部内容先画进一张 32 位 DIB（离屏缓冲），最后由一次 BitBlt 贴上去
       —— 屏幕上看不到"画到一半"的中间状态
    3) 每秒的定时器只做"算签名"，数据没变就完全不重绘
       —— 空闲时零重绘，不会有周期性闪动
    4) 窗口以隐藏状态创建，首帧画好再 ShowWindow
       —— 去掉启动那一下白框

  圆角与配色按 Windows 11 Fluent 的层级来：大容器 12px、卡片内元素 6~8px，
  浅灰底 + 纯白卡片 + 1px 浅边 + 2px 软投影。
============================================================================*/
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <windowsx.h>
#include <winioctl.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <string.h>
#include <math.h>
#include <time.h>

#include "../common/SbgIoctl.h"
#include "../common/SbgBus.h"

/* v2.51（P01）：这两个是跨进程总线取值的安全封装，定义在下面。
   先声明再使用——C 里"先调用后定义"会被当成隐式 int 声明，
   等到真正的 void 定义出现时编译器报 C2371（重定义、基类型不同）。 */
static long BusState(const volatile LONG* p);
static void BusCopyStrN(wchar_t* dst, size_t cch, const wchar_t* src, size_t srcCch);

#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0
#endif

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

/*---------------------------- 配色 ---------------------------------------*/
#define C_BG          RGB(243, 244, 246)
#define C_CARD        RGB(255, 255, 255)
#define C_BORDER      RGB(228, 231, 236)
#define C_SHADOW      RGB(234, 237, 242)
#define C_TEXT        RGB( 28,  32,  38)
#define C_SUB         RGB(105, 112, 124)
#define C_MUTED       RGB(158, 165, 176)
#define C_TRACK       RGB(232, 235, 240)
#define C_ACCENT      RGB( 37,  99, 235)
#define C_ACCENT_D    RGB( 29,  78, 216)
#define C_ACCENT_BG   RGB(238, 244, 255)
#define C_GREEN       RGB( 21, 128,  61)
#define C_GREEN_BG    RGB(236, 251, 242)
#define C_RED         RGB(197,  40,  40)
#define C_RED_BG      RGB(253, 240, 240)
#define C_AMBER       RGB(161,  84,   7)
#define C_AMBER_BG    RGB(255, 249, 232)
#define C_BLUE_SOFT   RGB( 55,  90, 160)
#define C_BLUE_SOFT_BG RGB(240, 245, 253)

/*---------------------------- 动作 ID ------------------------------------*/
#define ACT_NONE      0
#define ACT_MODE      1
#define ACT_LOG       2
#define ACT_DIR       3
#define ACT_REFRESH   4
#define ACT_APPROVE   5
#define ACT_DENY      6
#define ACT_APPROVE_ALL 7
#define ACT_DENY_ALL  8
#define ACT_RELOCK    9
#define ACT_SETMODE   10        /* param = SBG_MODE_*，点模式卡直接切 */
#define ACT_SEAL      11        /* 系统密封卡：看详情 */

#define TIMER_TICK    1

typedef struct { RECT r; int act; int param; } HIT;

typedef struct {
    int   kind;          /* 0 = 历史，1 = 待审批 */
    int   slot;          /* 待审批时的总线槽位 */
    ULONGLONG id;        /* v2.74（P01）：渲染那一刻槽位里的请求序号，用于防"签到别人头上" */
    ULONG op;
    ULONG pid;
    ULONG count;
    ULONGLONG ts;
    long  state;
    wchar_t img[SBG_MAX_PROC_PATH];
    wchar_t path[SBG_MAX_PATH];
} VIEWITEM;

/*---------------------------- 全局 ---------------------------------------*/
static HINSTANCE  gInst;
static HWND       gHwnd;
static PSBG_BUS   gBus;
static HANDLE     gMap;
static BOOL       gBusW;                 /* 总线是否拿到写权限（能回决策） */
static wchar_t    gDir[MAX_PATH];
static wchar_t    gPathLine[512];

static HFONT fH1, fHero, fBody, fBodyB, fSmall, fLabel, fVal, fPill;

static HBITMAP    gDib;
static HDC        gDibDC;
static void*      gBits;
static int        gW, gH;
static int        gDpi = 96;

static HIT        gHits[600];
static int        gHitCount;
static int        gHover = -1;
static int        gPress = -1;

static int        gScroll;
static int        gContentH;

static LONG       gAliveSeen;
static ULONGLONG  gAliveTick;
static ULONGLONG  gBusReopenAt;   /* E60：总线重连节流 */
static BOOL       gServiceUp;

static wchar_t    gHint[256];
static ULONGLONG  gHintUntil;

static void SetHint(const wchar_t* s);
static void SetModeByUser(ULONG mode);

static ULONGLONG  gSig;

static VIEWITEM   gView[SBG_HIST_SLOTS + SBG_BUS_SLOTS];
static int        gViewCount;

static int D(int v) { return MulDiv(v, gDpi, 96); }

/* 窗口被系统"还原"或显示器变化后可能跑到屏幕外（标题栏看不见就再也点不到），
   这里做一次自校正。

   v2.41 修的是"拖动窗口自己弹回去"：旧版只要窗口有任何一条边超出工作区就整块搬回，
   而且顺手把尺寸也夹了一遍。于是 125% 缩放下窗口本来就比工作区宽一点，
   用户往右拖 10 个像素就被判成"越界"、弹回原位 —— 看起来就是拖不动。

   v2.53（E97）：用户上机反馈"拖动时还是会自动弹回原位"，说明 v2.41 的 120 DIP 门限
   仍然太宽 —— 窗口宽度本来就接近工作区宽度时，"标题栏露出 120 DIP"和"在屏幕外"
   几乎只差几十像素，一拖就命中回弹分支。这里把策略改成**只救真正够不着的情况**：
     1) 标题栏只要还有 D(40) 宽、D(24) 高的一块在工作区里，就绝不移动窗口；
     2) 只有标题栏完全不在工作区（或露出面积小于上面那点）时才挪，而且只挪到
        "刚好看得见"的位置，不做居中、不动尺寸；
     3) y 方向只在标题栏整体跑到工作区上方时才纠正，往下的情况交给系统处理。 */
static void EnsureOnScreen(HWND h)
{
    HMONITOR mon;
    MONITORINFO mi;
    RECT wr, barRc, inter;
    int x, y, ww, wh;
    int minVisW, minVisH, barH;

    if (!GetWindowRect(h, &wr)) return;
    mon = MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST);
    mi.cbSize = sizeof(mi);
    if (!GetMonitorInfoW(mon, &mi)) return;

    x = wr.left;
    y = wr.top;
    ww = wr.right - wr.left;
    wh = wr.bottom - wr.top;
    if (wh <= 0) wh = 1;   /* 只为消掉未用变量告警，尺寸本身不参与搬运 */

    minVisW = D(40);
    minVisH = D(24);
    barH = D(48);
    barRc.left = x;
    barRc.top = y;
    barRc.right = x + ww;
    barRc.bottom = y + barH;
    if (IntersectRect(&inter, &barRc, &mi.rcWork) &&
        (inter.right - inter.left) >= minVisW &&
        (inter.bottom - inter.top) >= minVisH)
        return;   /* 标题栏抓得住，一律不动 */

    /* 真的抓不住了：只挪到"刚好露出来"的位置，尺寸保持用户自己拖的 */
    if (x + ww < mi.rcWork.left + minVisW) x = mi.rcWork.left;
    if (x > mi.rcWork.right - minVisW) x = mi.rcWork.right - minVisW;
    if (y + barH <= mi.rcWork.top || y < mi.rcWork.top) y = mi.rcWork.top;
    if (y > mi.rcWork.bottom - minVisH) y = mi.rcWork.bottom - minVisH;

    SetWindowPos(h, NULL, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
}

/*============================================================================
  像素级绘图工具（直接操作 DIB 位，天然抗锯齿）
============================================================================*/
static void BlendPixel(int x, int y, COLORREF c, double a)
{
    BYTE* p;
    int r, g, b;

    if (a <= 0.0) return;
    if (a > 1.0) a = 1.0;
    if (x < 0 || y < 0 || x >= gW || y >= gH) return;

    p = (BYTE*)gBits + (size_t)y * (size_t)gW * 4 + (size_t)x * 4;
    b = p[0]; g = p[1]; r = p[2];
    p[0] = (BYTE)(b + (GetBValue(c) - b) * a + 0.5);
    p[1] = (BYTE)(g + (GetGValue(c) - g) * a + 0.5);
    p[2] = (BYTE)(r + (GetRValue(c) - r) * a + 0.5);
    p[3] = 255;
}

static void FillRound(HDC dc, RECT rc, int rad, COLORREF fill)
{
    HBRUSH br;
    RECT t;
    int i, j, w, h;

    w = rc.right - rc.left;
    h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) return;
    if (rad * 2 > h) rad = h / 2;
    if (rad * 2 > w) rad = w / 2;

    br = CreateSolidBrush(fill);

    t = rc; t.left += rad; t.right -= rad;
    FillRect(dc, &t, br);
    t = rc; t.top += rad; t.bottom -= rad;
    FillRect(dc, &t, br);
    DeleteObject(br);

    if (rad <= 0) return;
    for (j = 0; j < rad; j++) {
        for (i = 0; i < rad; i++) {
            double dx = (double)(rad - i) - 0.5;
            double dy = (double)(rad - j) - 0.5;
            double d = sqrt(dx * dx + dy * dy);
            double a = (double)rad - 0.5 - d;
            if (a <= 0.0) continue;
            if (a > 1.0) a = 1.0;
            BlendPixel(rc.left + i, rc.top + j, fill, a);
            BlendPixel(rc.right - 1 - i, rc.top + j, fill, a);
            BlendPixel(rc.left + i, rc.bottom - 1 - j, fill, a);
            BlendPixel(rc.right - 1 - i, rc.bottom - 1 - j, fill, a);
        }
    }
}

static void Dot(HDC dc, int cx, int cy, int r, COLORREF c)
{
    int i, j;
    UNREFERENCED_PARAMETER(dc);   /* v2.74n：像素其实写到全局离屏缓冲，dc 只为调用点可读性保留 */
    for (j = -r - 1; j <= r + 1; j++) {
        for (i = -r - 1; i <= r + 1; i++) {
            double d = sqrt((double)i * i + (double)j * j);
            double a = (double)r + 0.5 - d;
            if (a <= 0.0) continue;
            BlendPixel(cx + i, cy + j, c, a > 1.0 ? 1.0 : a);
        }
    }
}

/* 卡片：1px 边 + 可选软投影 */
static void Card(HDC dc, RECT rc, int rad, COLORREF fill, COLORREF border, BOOL shadow)
{
    RECT in;

    if (shadow) {
        RECT s = rc;
        int k;
        for (k = 3; k >= 1; k--) {
            RECT q = s;
            OffsetRect(&q, 0, D(k));
            InflateRect(&q, 0, 0);
            FillRound(dc, q, rad, C_SHADOW);
        }
    }
    FillRound(dc, rc, rad, border);
    in = rc;
    InflateRect(&in, -1, -1);
    FillRound(dc, in, rad > 1 ? rad - 1 : 1, fill);
}

static void Txt(HDC dc, HFONT f, COLORREF c, RECT rc, const wchar_t* s, UINT flags)
{
    if (!s) return;
    SelectObject(dc, f);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, c);
    DrawTextW(dc, s, -1, &rc, flags | DT_NOPREFIX);
}

static int TxtW(HDC dc, HFONT f, const wchar_t* s)
{
    SIZE sz = { 0, 0 };
    HGDIOBJ old = SelectObject(dc, f);
    GetTextExtentPoint32W(dc, s, (int)wcslen(s), &sz);
    SelectObject(dc, old);
    return sz.cx;
}

static void AddHit(RECT rc, int act, int param)
{
    if (gHitCount >= 600) return;
    gHits[gHitCount].r = rc;
    gHits[gHitCount].act = act;
    gHits[gHitCount].param = param;
    gHitCount++;
}

static int HitAt(POINT pt)
{
    int i;
    for (i = gHitCount - 1; i >= 0; i--) {
        if (PtInRect(&gHits[i].r, pt)) return i;
    }
    return -1;
}

/*============================================================================
  字体 / 缓冲
============================================================================*/
static HFONT MkFont(const wchar_t* face, int px, int weight)
{
    return CreateFontW(-px, 0, 0, 0, weight, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY, DEFAULT_PITCH, face);
}

static void MakeFonts(void)
{
    /* v2.51（E52）：Txt()/TxtW() 会把字体 SelectObject 进 gDibDC 且不还原。
       于是 DPI 变化重建字体时，旧的某几个字体仍"被 DC 选中"，
       DeleteObject 对已选中的对象会失败（返回 FALSE）→ 每改一次缩放就漏几个 GDI 对象。
       先把一个系统字体选进去，把旧字体全部摘下来，再删。 */
    if (gDibDC) SelectObject(gDibDC, GetStockObject(DEFAULT_GUI_FONT));

    if (fH1)    DeleteObject(fH1);
    if (fHero)  DeleteObject(fHero);
    if (fBody)  DeleteObject(fBody);
    if (fBodyB) DeleteObject(fBodyB);
    if (fSmall) DeleteObject(fSmall);
    if (fLabel) DeleteObject(fLabel);
    if (fVal)   DeleteObject(fVal);
    if (fPill)  DeleteObject(fPill);

    fH1    = MkFont(L"Microsoft YaHei UI", D(21), FW_SEMIBOLD);
    fHero  = MkFont(L"Microsoft YaHei UI", D(19), FW_SEMIBOLD);
    fBody  = MkFont(L"Microsoft YaHei UI", D(13), FW_NORMAL);
    fBodyB = MkFont(L"Microsoft YaHei UI", D(13), FW_SEMIBOLD);
    fSmall = MkFont(L"Microsoft YaHei UI", D(12), FW_NORMAL);
    fLabel = MkFont(L"Microsoft YaHei UI", D(12), FW_NORMAL);
    fVal   = MkFont(L"Segoe UI",          D(26), FW_SEMIBOLD);
    fPill  = MkFont(L"Microsoft YaHei UI", D(11), FW_SEMIBOLD);
}

static void EnsureBuffer(int w, int h)
{
    BITMAPINFO bi;

    if (gDib && gDibDC && w == gW && h == gH) return;
    if (gDibDC) { DeleteDC(gDibDC); gDibDC = NULL; }
    if (gDib) { DeleteObject(gDib); gDib = NULL; }
    if (w < 1) w = 1;
    if (h < 1) h = 1;

    ZeroMemory(&bi, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;             /* 顶朝下，行序与屏幕一致 */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    gDib = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &gBits, NULL, 0);
    gDibDC = CreateCompatibleDC(NULL);
    if (gDib) SelectObject(gDibDC, gDib);
    gW = w;
    gH = h;
}

/*============================================================================
  总线 / 配置
============================================================================*/
static void OpenBus(void)
{
    if (gMap) return;

    /* 三种权限逐级降级：全权（能回写决策）→ 读写 → 只读。
       服务若用受限 DACL 建映射，管理员可能只拿到读权限，这时界面照样
       能把状态和历史显示出来，只是按钮回写无效，好过整块显示"未连接"。 */
    gMap = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, SBG_BUS_NAME);
    if (gMap) gBusW = TRUE;
    if (!gMap) {
        gMap = OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, SBG_BUS_NAME);
        if (gMap) gBusW = TRUE;
    }
    if (!gMap) {
        gMap = OpenFileMappingW(FILE_MAP_READ, FALSE, SBG_BUS_NAME);
        if (gMap) gBusW = FALSE;
    }
    if (!gMap) return;

    gBus = (PSBG_BUS)MapViewOfFile(gMap, gBusW ? FILE_MAP_ALL_ACCESS : FILE_MAP_READ,
                                  0, 0, SBG_BUS_SIZE);
    if (!gBus) {
        /* v2.51（E71）：映射失败时原来只把 gMap 留着。下一次 OpenBus 一进门就
           `if (gMap) return;` 直接返回 —— 面板从此再也连不上总线，界面一直空着，
           必须关掉重开才行。映射失败要把句柄也收掉，允许下次重试。 */
        CloseHandle(gMap);
        gMap = NULL;
        gBusW = FALSE;
        return;
    }
    if (gBus->Magic != SBG_BUS_MAGIC || gBus->Version != SBG_BUS_VERSION) {
        UnmapViewOfFile(gBus);
        CloseHandle(gMap);
        gBus = NULL;
        gMap = NULL;
        gBusW = FALSE;
    }
}

static void CloseBus(void)
{
    if (gBus) { UnmapViewOfFile(gBus); gBus = NULL; }
    if (gMap) { CloseHandle(gMap); gMap = NULL; }
    gBusW = FALSE;
    gAliveSeen = 0;
    gAliveTick = 0;
}

/* v2.51（E60）：服务重启后面板必须重新连总线。
   命名映射的"名字"只活到最后一个句柄关闭为止：服务一重启（或崩溃重拉），
   旧的 section 对象就没有名字了，但面板手里的句柄让这块内存继续存在 ——
   于是面板**永远读着上一代服务的僵尸快照**：计数不动、列表不动，
   点"批准/拒绝"写进的是没人读的废弃内存，界面却显示"已处理"。
   这里在心跳停 5 秒后主动关掉重开：服务回来了就连上新的，没回来就继续等。 */
static void BusWatchdog(void)
{
    if (!gBus) return;
    if (!gServiceUp && gAliveTick && GetTickCount64() - gAliveTick > 5000) {
        ULONGLONG now = GetTickCount64();
        if (gBusReopenAt && now - gBusReopenAt < 2000) return;   /* 2 秒最多重连一次 */
        gBusReopenAt = now;
        CloseBus();
        OpenBus();
    }
}

static BOOL DevIoctl(DWORD code, void* in, DWORD inLen, void* out, DWORD outLen)
{
    HANDLE h;
    DWORD br = 0;
    BOOL ok;

    h = CreateFileW(SBG_CTL_WIN32_NAME, GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ok = DeviceIoControl(h, code, in, inLen, out, outLen, &br, NULL);
    CloseHandle(h);
    return ok;
}

static void LoadPaths(void)
{
    wchar_t f[MAX_PATH];
    wchar_t buf[1024];
    FILE* fp;
    int n = 0;

    gPathLine[0] = 0;
    _snwprintf_s(f, MAX_PATH, _TRUNCATE, L"%s\\sbgconfig.ini", gDir);
    if (_wfopen_s(&fp, f, L"r, ccs=UTF-8") != 0 || !fp) return;

    while (fgetws(buf, 1024, fp)) {
        wchar_t* p = buf;
        wchar_t* v;
        wchar_t* e;
        wchar_t* leaf;

        while (*p == L' ' || *p == L'\t') p++;
        if (_wcsnicmp(p, L"path=", 5) != 0) continue;
        v = p + 5;
        e = v + wcslen(v);
        while (e > v && (e[-1] == L'\n' || e[-1] == L'\r' || e[-1] == L' ')) *--e = 0;
        if (!v[0]) continue;
        leaf = wcsrchr(v, L'\\');
        leaf = leaf ? leaf + 1 : v;
        if (n) wcsncat_s(gPathLine, 512, L" · ", _TRUNCATE);
        wcsncat_s(gPathLine, 512, leaf, _TRUNCATE);
        n++;
        if (n >= 8) break;
    }
    fclose(fp);
}

static ULONGLONG ReadOpenExpiry(void)
{
    wchar_t f[MAX_PATH];
    wchar_t buf[256];
    FILE* fp;
    ULONGLONG exp = 0;

    _snwprintf_s(f, MAX_PATH, _TRUNCATE, L"%s\\openwin.txt", gDir);
    if (_wfopen_s(&fp, f, L"r, ccs=UTF-8") != 0 || !fp) return 0;
    while (fgetws(buf, 256, fp)) {
        if (_wcsnicmp(buf, L"expiry=", 7) == 0) {
            exp = _wcstoui64(buf + 7, NULL, 10);
            break;
        }
    }
    fclose(fp);
    return exp;
}

/* v2.74（P02）：改成"写临时文件 + 原子替换"。
   原来直接以 "w" 打开，内容被截成 0 字节的那一瞬间，服务侧的 ReadOpenWindow()
   正好扫过去就会读到 expiry 为空 → 解锁窗被当场判"已到期" → 用户点了"临时解锁"，
   过两秒自己弹回只读。托盘侧 v2.51（T05）已经这么改过，面板这份漏了。 */
/* v2.74j（B7）：返回值改成 BOOL —— 原来这里吞掉所有失败（建临时文件失败、
   写失败、原子替换失败、删失败都只 return），调用者照样发维护模式 IOCTL，
   用户看到"已切到临时解锁"但实际窗口没落盘，服务下一拍就把驱动推回密封。
   现在调用者必须先确认窗口真的写成功，才允许发 IOCTL。 */
static BOOL WriteOpenExpiry(ULONGLONG exp)
{
    wchar_t f[MAX_PATH], t[MAX_PATH];
    FILE* fp = NULL;

    _snwprintf_s(f, MAX_PATH, _TRUNCATE, L"%s\\openwin.txt", gDir);
    if (exp == 0) {
        /* 退出解锁：文件本来就不在也算成功 */
        if (DeleteFileW(f)) return TRUE;
        return (GetLastError() == ERROR_FILE_NOT_FOUND) ? TRUE : FALSE;
    }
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

/*============================================================================
  模式切换
============================================================================*/
/* 把 sbgconfig.ini 里的 mode= 换成新值，其余行原样保留。
   服务每秒盯一次配置文件的修改时间，改完 1 秒内就会重新加载并下发策略。 */
static void PersistMode(ULONG mode)
{
    wchar_t f[MAX_PATH], tmp[MAX_PATH];
    wchar_t buf[1024];
    FILE* in = NULL;
    FILE* out = NULL;
    wchar_t tail = L'\n';

    _snwprintf_s(f, MAX_PATH, _TRUNCATE, L"%s\\sbgconfig.ini", gDir);
    _snwprintf_s(tmp, MAX_PATH, _TRUNCATE, L"%s\\sbgconfig.tmp", gDir);

    if (_wfopen_s(&in, f, L"r, ccs=UTF-8") != 0) in = NULL;
    if (_wfopen_s(&out, tmp, L"w, ccs=UTF-8") != 0 || !out) {
        if (in) fclose(in);
        return;
    }
    if (in) {
        while (fgetws(buf, 1024, in)) {
            wchar_t* p = buf;
            size_t len = wcslen(buf);

            while (*p == L' ' || *p == L'\t') p++;
            if (_wcsnicmp(p, L"mode=", 5) == 0) {
                if (len) tail = buf[len - 1];
                continue;                      /* 丢掉旧的 mode 行，稍后统一写一行 */
            }
            fputws(buf, out);
            if (len) tail = buf[len - 1];
        }
        fclose(in);
    }
    if (tail != L'\n' && tail != L'\r') fputws(L"\n", out);
    fwprintf(out, L"mode=%lu\n", mode);
    fclose(out);
    MoveFileExW(tmp, f, MOVEFILE_REPLACE_EXISTING);
}

static void SetModeByUser(ULONG mode)
{
    SBG_CFG_SET cfg;

    if (mode == SBG_MODE_MAINTENANCE) {
        /* v2.74（C01 根因）：维护模式只是"临时窗口"，只能用 openwin.txt 表达。
           原来这里 PersistMode(mode) 会把 mode=1 写进持久配置，服务重启/重载后
           gMode 恒为 1，到期算回密封又被配置顶回维护 —— 临时解锁变成永久解锁。
           所以窗口期之内持久策略统一写密封（3），到期由服务按 openwin 收回。
           v2.74j（B7）：窗口写失败就干脆不解锁（宁可没动静，也不要状态对不上）。 */
        if (!WriteOpenExpiry((ULONGLONG)time(NULL) + 1800)) {
            SetHint(L"切换失败：解锁窗口文件写不进去（权限不足或被占用）");
            return;
        }
        PersistMode(SBG_MODE_SEALED);
    } else {
        SBG_STATS st;
        BOOL wasMaint = FALSE;
        ZeroMemory(&st, sizeof(st));
        if (DevIoctl(IOCTL_SBG_GET_STATS, NULL, 0, &st, sizeof(st)))
            wasMaint = (st.Mode == SBG_MODE_MAINTENANCE);
        if (!WriteOpenExpiry(0) && wasMaint) {
            /* 退出解锁时窗口删不掉：此刻发密封 IOCTL 只会得到"驱动已密封、盘上还开着窗"，
               下一次重载又会自己开回去，所以直接报错让用户重试。 */
            SetHint(L"切换失败：旧的解锁窗口删不掉（被占用？），重试一次");
            return;
        }
        PersistMode(mode);                    /* 先落盘：服务重启后仍然保持 */
    }

    ZeroMemory(&cfg, sizeof(cfg));
    cfg.Mode = mode;

    if (DevIoctl(IOCTL_SBG_SET_CONFIG, &cfg, sizeof(cfg), NULL, 0)) {
        SetHint(mode == SBG_MODE_SEALED    ? L"已切到密封只读：第三方写入系统目录直接被拒"
              : mode == SBG_MODE_NORMAL    ? L"已切到审批模式：命中保护目录会挂起等批准"
              : mode == SBG_MODE_AUDIT     ? L"已切到审计模式：只记录，一律放行"
              :                              L"已切到临时解锁：到期自动回到只读");
    } else {
        SetHint(L"切换失败：驱动未加载或权限不足");
    }
    InvalidateRect(gHwnd, NULL, FALSE);
}

/* 服务把封章校验结果写在 HKLM\SOFTWARE\SbgBaselineGuard\Seal 下
   State: 0=未建立 1=完好 2=异常；Bad=哈希变化+缺失项数；VerifiedAt=unix 秒 */
static ULONG ReadSealStatus(DWORD* items, DWORD* bad)
{
    HKEY k;
    DWORD type = 0, size, state = 0, val = 0;

    if (items) *items = 0;
    if (bad) *bad = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0,
                      KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return 0;

    size = sizeof(val);
    if (RegQueryValueExW(k, L"State", NULL, &type, (LPBYTE)&val, &size) == ERROR_SUCCESS) state = val;
    size = sizeof(val);
    if (RegQueryValueExW(k, L"Items", NULL, &type, (LPBYTE)&val, &size) == ERROR_SUCCESS && items) *items = val;
    size = sizeof(val);
    if (RegQueryValueExW(k, L"Bad", NULL, &type, (LPBYTE)&val, &size) == ERROR_SUCCESS && bad) *bad = val;
    RegCloseKey(k);
    return state;
}

/* 封章档位与时间戳（v2.13）：Level 0=根级 1=抽样 2=全量（与服务/CLI 同一口径） */
static const wchar_t* TierName(DWORD level)
{
    switch (level) {
    case 0: return L"根级";
    case 1: return L"抽样";
    case 2: return L"全量";
    default: return L"—";
    }
}

static void FmtAgo(wchar_t* out, size_t cch, DWORD unixSec)
{
    long d;
    if (!out || !cch) return;
    if (!unixSec) { wcsncpy_s(out, cch, L"尚未校验", _TRUNCATE); return; }
    d = (long)time(NULL) - (long)unixSec;
    if (d < 0) d = 0;
    if (d < 60)          swprintf_s(out, cch, L"刚刚");
    else if (d < 3600)   swprintf_s(out, cch, L"%ld 分钟前", d / 60);
    else if (d < 86400)  swprintf_s(out, cch, L"%ld 小时前", d / 3600);
    else                 swprintf_s(out, cch, L"%ld 天前", d / 86400);
}

/* 时间戳做成"静态文本"（今天只显示时:分），避免为了刷新相对时间而周期性重绘 */
static void FmtStamp(wchar_t* out, size_t cch, DWORD unixSec)
{
    time_t t, nt;
    struct tm lt, now;
    if (!out || !cch) return;
    if (!unixSec) { wcsncpy_s(out, cch, L"尚未校验", _TRUNCATE); return; }
    t = (time_t)unixSec;
    localtime_s(&lt, &t);
    nt = time(NULL);
    localtime_s(&now, &nt);
    if (lt.tm_year == now.tm_year && lt.tm_yday == now.tm_yday)
        swprintf_s(out, cch, L"%02d:%02d", lt.tm_hour, lt.tm_min);
    else
        swprintf_s(out, cch, L"%02d-%02d %02d:%02d", lt.tm_mon + 1, lt.tm_mday, lt.tm_hour, lt.tm_min);
}

/* 一次读出 Level/VerifiedAt/LastFull/根值/首个异常项 */
/* 保护范围：整树还是窄口径。原来这个问题只能翻日志/SbgCli scope 才知道，
   而它直接决定"到底有多少目录被护着"，理应一进详情页就能看见。 */
static void ScopeInfo(wchar_t* out, int cch)
{
    wchar_t p[MAX_PATH], scope[32] = L"full";
    int paths = 0;
    FILE* f;

    _snwprintf_s(p, MAX_PATH, _TRUNCATE, L"%s\\sbgconfig.ini", gDir);
    f = _wfopen(p, L"r, ccs=UTF-8");
    if (f) {
        wchar_t line[256];
        while (fgetws(line, 256, f)) {
            wchar_t* v;
            size_t n;
            if (_wcsnicmp(line, L"scope=", 6) == 0) {
                v = line + 6;
                while (*v == L' ' || *v == L'\t') v++;
                wcsncpy_s(scope, 32, v, _TRUNCATE);
                n = wcslen(scope);
                while (n && (scope[n - 1] == L'\n' || scope[n - 1] == L'\r' || scope[n - 1] == L' ')) scope[--n] = 0;
            } else if (_wcsnicmp(line, L"path=", 5) == 0) {
                paths++;
            }
        }
        fclose(f);
    }
    if (_wcsicmp(scope, L"narrow") == 0)
        _snwprintf_s(out, cch, _TRUNCATE, L"窄口径：只护 %d 条目录（System32、SysWOW64 等）", paths ? paths : 9);
    else
        /* 整树模式下 ini 里只写 2 条根（\Windows、\Program Files），
           数条数会显示成"2 条目录"，容易让人以为保护面变小了，所以这里直接写目录名 */
        _snwprintf_s(out, cch, _TRUNCATE, L"整树：\\Windows 与 \\Program Files 全目录 + 卷根引导/还原目录");
}

/* 上次维护窗审计：服务在解锁窗口关闭时算好写进注册表，这里直接读。
   有了这一行，"上次维护到底动了什么"不必再翻 SbgService.log。 */
static void AuditInfo(wchar_t* out, int cch)
{
    HKEY k;
    DWORD type = 0, size, at = 0, changed = 0;
    wchar_t list[400] = L"", stamp[32] = L"";

    out[0] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0,
                      KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) {
        wcsncpy_s(out, cch, L"还没做过维护窗审计", _TRUNCATE);
        return;
    }
    size = sizeof(at);
    if (RegQueryValueExW(k, L"LastAuditAt", NULL, &type, (LPBYTE)&at, &size) != ERROR_SUCCESS) at = 0;
    size = sizeof(changed);
    if (RegQueryValueExW(k, L"LastAuditChanged", NULL, &type, (LPBYTE)&changed, &size) != ERROR_SUCCESS) changed = 0;
    size = sizeof(list);
    if (RegQueryValueExW(k, L"LastAuditList", NULL, &type, (LPBYTE)list, &size) != ERROR_SUCCESS) list[0] = 0;
    RegCloseKey(k);

    if (!at) { wcsncpy_s(out, cch, L"还没做过维护窗审计", _TRUNCATE); return; }
    FmtStamp(stamp, 32, at);
    if (changed == 0)
        _snwprintf_s(out, cch, _TRUNCATE, L"%s 解锁窗口关闭，核心文件无改动", stamp);
    else
        _snwprintf_s(out, cch, _TRUNCATE, L"%s 解锁窗口内 %lu 项被改动：%s%s", stamp, changed,
                     list[0] ? list : L"（明细见日志）", wcslen(list) > 60 ? L"…" : L"");
}

/* 整树封章（v2.23）：一个根值代表 \Windows 全树的哈希。只在手动 seal tree build 时算，
   面板只读结果，绝不在这儿触发重算。 */
static void TreeInfo(wchar_t* out, int cch)
{
    HKEY k;
    DWORD type = 0, size, at = 0, files = 0, ckAt = 0, ckState = 0;
    wchar_t root[80] = L"", stamp[32] = L"", tail[64] = L"";

    out[0] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0,
                      KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) {
        wcsncpy_s(out, cch, L"还没建立（SbgCli.exe seal tree build）", _TRUNCATE);
        return;
    }
    size = sizeof(root);
    if (RegQueryValueExW(k, L"TreeRoot", NULL, &type, (LPBYTE)root, &size) != ERROR_SUCCESS) root[0] = 0;
    size = sizeof(at);
    if (RegQueryValueExW(k, L"TreeAt", NULL, &type, (LPBYTE)&at, &size) != ERROR_SUCCESS) at = 0;
    size = sizeof(files);
    if (RegQueryValueExW(k, L"TreeFiles", NULL, &type, (LPBYTE)&files, &size) != ERROR_SUCCESS) files = 0;
    size = sizeof(ckAt);
    if (RegQueryValueExW(k, L"TreeCheckedAt", NULL, &type, (LPBYTE)&ckAt, &size) != ERROR_SUCCESS) ckAt = 0;
    size = sizeof(ckState);
    if (RegQueryValueExW(k, L"TreeState", NULL, &type, (LPBYTE)&ckState, &size) != ERROR_SUCCESS) ckState = 0;
    RegCloseKey(k);

    if (!root[0]) { wcsncpy_s(out, cch, L"还没建立（SbgCli.exe seal tree build）", _TRUNCATE); return; }
    if (ckAt) {
        wchar_t ago[48] = L"";
        FmtAgo(ago, 48, ckAt);
        _snwprintf_s(tail, 64, _TRUNCATE, L" · 上次校验 %s（%s）", ckState ? L"一致" : L"不一致", ago);
    }
    FmtStamp(stamp, 32, at);
    _snwprintf_s(out, cch, _TRUNCATE, L"%s · %lu 文件 · 根 %.8s…（%s 建立）%s",
                 L"\\Windows 整树", files, root, stamp, tail);
}

/* 整树封章的"卡片摘要"（v2.42）：面板首页原来只显示旧的 18 项基线封章，
   和实际的主力证据（整树默克尔根）对不上号 —— 用户看到"18 项一致"，
   却不知道 22 万文件的整树封章是什么状态。这里单独取一份轻量摘要。 */
static void ReadTreeBrief(DWORD* files, wchar_t* root, int cchRoot, DWORD* ckAt, DWORD* ckState)
{
    HKEY k;
    DWORD type = 0, size, val = 0;

    if (files) *files = 0;
    if (root && cchRoot) root[0] = 0;
    if (ckAt) *ckAt = 0;
    if (ckState) *ckState = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0,
                      KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return;

    if (root && cchRoot) {
        size = cchRoot * sizeof(wchar_t);
        RegQueryValueExW(k, L"TreeRoot", NULL, &type, (LPBYTE)root, &size);
    }
    if (files)    { size = sizeof(val); if (RegQueryValueExW(k, L"TreeFiles", NULL, &type, (LPBYTE)&val, &size) == ERROR_SUCCESS) *files = val; }
    if (ckAt)     { size = sizeof(val); if (RegQueryValueExW(k, L"TreeCheckedAt", NULL, &type, (LPBYTE)&val, &size) == ERROR_SUCCESS) *ckAt = val; }
    if (ckState)  { size = sizeof(val); if (RegQueryValueExW(k, L"TreeState", NULL, &type, (LPBYTE)&val, &size) == ERROR_SUCCESS) *ckState = val; }
    RegCloseKey(k);
}

static void ReadSealExtra(DWORD* level, DWORD* verified, DWORD* lastFull,
                          wchar_t* root, DWORD cchRoot, wchar_t* firstBad, DWORD cchFirstBad)
{
    HKEY k;
    DWORD type = 0, size, val;

    if (level) *level = 0;
    if (verified) *verified = 0;
    if (lastFull) *lastFull = 0;
    if (root && cchRoot) root[0] = 0;
    if (firstBad && cchFirstBad) firstBad[0] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0,
                      KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return;

    if (level)    { size = sizeof(val); if (RegQueryValueExW(k, L"Level", NULL, &type, (LPBYTE)&val, &size) == ERROR_SUCCESS) *level = val; }
    if (verified) { size = sizeof(val); if (RegQueryValueExW(k, L"VerifiedAt", NULL, &type, (LPBYTE)&val, &size) == ERROR_SUCCESS) *verified = val; }
    if (lastFull) { size = sizeof(val); if (RegQueryValueExW(k, L"LastFull", NULL, &type, (LPBYTE)&val, &size) == ERROR_SUCCESS) *lastFull = val; }
    if (root && cchRoot) {
        size = cchRoot * sizeof(wchar_t);
        RegQueryValueExW(k, L"Seal", NULL, &type, (LPBYTE)root, &size);
    }
    if (firstBad && cchFirstBad) {
        size = cchFirstBad * sizeof(wchar_t);
        RegQueryValueExW(k, L"FirstBad", NULL, &type, (LPBYTE)firstBad, &size);
    }
    RegCloseKey(k);
}

/*============================================================================
  视图数据
============================================================================*/
static const wchar_t* LeafOf(const wchar_t* p)
{
    const wchar_t* s;
    if (!p || !p[0]) return L"(未知)";
    s = wcsrchr(p, L'\\');
    return s ? s + 1 : p;
}

static const wchar_t* OpName(ULONG op)
{
    switch (op) {
    case SBG_OP_CREATE_WRITE: return L"创建/写入";
    case SBG_OP_WRITE:        return L"写入";
    case SBG_OP_DELETE:       return L"删除";
    case SBG_OP_RENAME:       return L"改名";
    case SBG_OP_TRUNCATE:     return L"截断";
    case SBG_OP_SET_ATTR:     return L"改属性";
    case SBG_OP_SEALED_BLOCK: return L"写入";
    default:                  return L"其它";
    }
}

static void StateLook(long st, const wchar_t** text, COLORREF* fg, COLORREF* bg)
{
    switch (st) {
    case SBG_SLOT_PENDING:
        *text = L"待审批"; *fg = C_AMBER; *bg = C_AMBER_BG; return;
    case SBG_SLOT_APPROVED:
        *text = L"已批准"; *fg = C_GREEN; *bg = C_GREEN_BG; return;
    case SBG_SLOT_DENIED:
        *text = L"已拒绝"; *fg = C_RED; *bg = C_RED_BG; return;
    case SBG_SLOT_TIMEOUT:
        *text = L"已超时"; *fg = C_SUB; *bg = C_TRACK; return;
    case SBG_SLOT_AUTO:
        *text = L"白名单放行"; *fg = C_BLUE_SOFT; *bg = C_BLUE_SOFT_BG; return;
    default:
        *text = L"仅记录"; *fg = C_SUB; *bg = C_TRACK; return;
    }
}

static void FmtClock(ULONGLONG ts, wchar_t* out, int cch)
{
    FILETIME ft, lt;
    SYSTEMTIME st;

    ft.dwLowDateTime = (DWORD)(ts & 0xFFFFFFFF);
    ft.dwHighDateTime = (DWORD)(ts >> 32);
    if (!FileTimeToLocalFileTime(&ft, &lt) || !FileTimeToSystemTime(&lt, &st)) {
        wcsncpy_s(out, (size_t)cch, L"--:--:--", _TRUNCATE);
        return;
    }
    swprintf_s(out, (size_t)cch, L"%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
}

static int CmpView(const void* a, const void* b)
{
    const VIEWITEM* x = (const VIEWITEM*)a;
    const VIEWITEM* y = (const VIEWITEM*)b;
    if (x->ts == y->ts) return 0;
    return (x->ts < y->ts) ? 1 : -1;      /* 新的在前 */
}

static void CollectItems(void)
{
    int i, n = 0, cap = SBG_HIST_SLOTS + SBG_BUS_SLOTS;

    gViewCount = 0;
    if (!gBus) return;

    /* 待审批优先收（最多 32 条，正常情况下是 0 条） */
    for (i = 0; i < SBG_BUS_SLOTS && n < 32; i++) {
        PSBG_BUS_ITEM it = &gBus->Slots[i];
        long st = BusState(&it->State);
        if (st != SBG_SLOT_PENDING) continue;
        gView[n].kind = 1;
        gView[n].slot = i;
        gView[n].id = it->Id;
        gView[n].op = it->Operation;
        gView[n].pid = it->Pid;
        gView[n].count = 1;
        gView[n].ts = it->TimeStamp;
        gView[n].state = st;
        BusCopyStrN(gView[n].img, SBG_MAX_PROC_PATH, it->ProcessPath, SBG_MAX_PROC_PATH);
        BusCopyStrN(gView[n].path, SBG_MAX_PATH, it->Path, SBG_MAX_PATH);
        n++;
    }

    {
        long head = gBus->HistHead;   /* 只读视图不能做 Interlocked（会写内存） */
        int cnt = head < SBG_HIST_SLOTS ? (int)head : SBG_HIST_SLOTS;
        for (i = 0; i < cnt && n < cap; i++) {
            int idx = (int)((head - 1 - i) % SBG_HIST_SLOTS);
            PSBG_HIST_ITEM h;
            if (idx < 0) idx += SBG_HIST_SLOTS;
            h = &gBus->Hist[idx];
            gView[n].kind = 0;
            gView[n].slot = -1;
            gView[n].op = h->Operation;
            gView[n].pid = h->Pid;
            gView[n].count = h->Count ? h->Count : 1;
            gView[n].ts = h->TimeStamp;
            gView[n].state = BusState(&h->State);
            BusCopyStrN(gView[n].img, SBG_MAX_PROC_PATH, h->ProcessPath, SBG_MAX_PROC_PATH);
            BusCopyStrN(gView[n].path, SBG_MAX_PATH, h->Path, SBG_MAX_PATH);
            n++;
        }
    }

    qsort(gView, (size_t)n, sizeof(VIEWITEM), CmpView);
    gViewCount = n;
}

/*============================================================================
  动作
============================================================================*/
static void SetHint(const wchar_t* s)
{
    wcsncpy_s(gHint, 256, s, _TRUNCATE);
    gHintUntil = GetTickCount64() + 5000;
    InvalidateRect(gHwnd, NULL, FALSE);
}

static void ToggleMode(void)
{
    ULONG cur = gBus ? gBus->Stats.Mode : SBG_MODE_SEALED;

    /* 只在大卡按钮上用：解锁 <-> 回锁 */
    SetModeByUser(cur == SBG_MODE_MAINTENANCE ? SBG_MODE_SEALED : SBG_MODE_MAINTENANCE);
}

/* v2.51（P01）：面板在取不到写权限时会退到 FILE_MAP_READ 映射（gBusW=FALSE）。
   只读映射上做 InterlockedCompareExchange 属于"写内存"，直接访问冲突把面板打死。
   这里统一成一个取值器：能写才用原子读，只读就普通读。 */
static long BusState(const volatile LONG* p)
{
    if (!p) return -1;
    if (gBusW) return InterlockedCompareExchange((volatile LONG*)p, 0, 0);
    return *p;
}

/* 总线里的字符串由服务/驱动写入，长度固定。虽然对方都用 wcsncpy_s 收过尾，
   但这是跨进程内存，不该靠"对方应该做对了"来保证安全 —— 没有结束符就当空串。 */
static void BusCopyStrN(wchar_t* dst, size_t cch, const wchar_t* src, size_t srcCch)
{
    size_t i = 0;
    if (!dst || cch == 0) return;
    dst[0] = 0;
    if (!src) return;
    while (i < srcCch && i + 1 < cch && src[i]) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}

static void DecideSlot(int slot, long target)
{
    PSBG_BUS_ITEM it;
    ULONGLONG expect = 0;
    int i;

    if (!gBus || !gBusW || slot < 0 || slot >= SBG_BUS_SLOTS) return;
    it = &gBus->Slots[slot];

    /* v2.74（P01）：界面上的槽位号是"渲染那一刻"的快照。用户可能过十几秒才点按钮，
       这期间服务可能已经把该槽位回收给了另一条请求 —— 只按槽位下手等于替别人签字。
       用 Id 做双保险：与画面上记下的 Id 不一致就什么都不做（托盘侧 v2.72 T07 同款修法）。 */
    for (i = 0; i < gViewCount; i++)
        if (gView[i].kind == 1 && gView[i].slot == slot) { expect = gView[i].id; break; }

    if (expect && it->Id != expect) { SetHint(L"这条请求已结束，本次点击未生效"); return; }
    if (InterlockedCompareExchange(&it->State, 0, 0) != SBG_SLOT_PENDING) {
        SetHint(L"这条请求已结束，本次点击未生效");
        return;
    }
    if (expect && it->Id != expect) { SetHint(L"这条请求已结束，本次点击未生效"); return; }
    it->Remember = 0;
    InterlockedExchange(&it->State, target);
    CollectItems();                    /* 立刻重收，避免按钮旁边还是旧状态 */
    InvalidateRect(gHwnd, NULL, FALSE);
}

static void DecideAll(long target)
{
    int i;

    if (!gBus || !gBusW) return;
    for (i = 0; i < SBG_BUS_SLOTS; i++) {
        PSBG_BUS_ITEM it = &gBus->Slots[i];
        if (InterlockedCompareExchange(&it->State, 0, 0) != SBG_SLOT_PENDING) continue;
        it->Remember = 0;
        InterlockedExchange(&it->State, target);
    }
    SetHint(target == SBG_SLOT_APPROVED ? L"已全部批准" : L"已全部拒绝");
}

static void RunAction(int id)
{
    if (id < 0) return;
    switch (gHits[id].act) {
    case ACT_MODE:        ToggleMode(); break;
    case ACT_RELOCK:      ToggleMode(); break;
    case ACT_SETMODE:     SetModeByUser((ULONG)gHits[id].param); break;
    case ACT_SEAL: {
        DWORD items = 0, bad = 0, level = 0, verified = 0, lastFull = 0;
        ULONG st = ReadSealStatus(&items, &bad);
        wchar_t msg[1800], seal[128] = L"(未建立)", firstBad[260] = L"", vAt[32], fAt[32], ago[32];
        wchar_t scopeText[160] = L"";
        wchar_t auditText[520] = L"";
        wchar_t treeText[220] = L"";
        ReadSealExtra(&level, &verified, &lastFull, seal, 128, firstBad, 260);
        FmtStamp(vAt, 32, verified);
        FmtStamp(fAt, 32, lastFull);
        FmtAgo(ago, 32, verified);
        ScopeInfo(scopeText, 160);
        AuditInfo(auditText, 520);
        TreeInfo(treeText, 220);
        _snwprintf_s(msg, 1800, _TRUNCATE,
            L"系统密封（对标 macOS 的签名系统卷）\n\n"
            L"状态：%s\n"
            L"核心文件：%lu 项\n"
            L"保护范围：%s\n"
            L"异常项：%lu%s%s\n"
            L"最近检查：%s（%s）· %s档\n"
            L"最近全量：%s\n"
            L"上次维护审计：%s\n"
            L"根封章：%s\n"
            L"整树封章：%s\n\n"
            L"档位说明：根级只在内存重算清单根值（约 1 毫秒，开机用）；\n"
            L"抽样每 6 小时比 4 个文件的实际哈希；全量每 30 天挨个算一遍。\n"
            L"三者用的是同一棵默克尔树，根值可以外部复算比对。\n\n"
            L"只读驱动管的是“从现在起别写”，封章管的是“关机那段时间有没有被改”。\n\n"
            L"手动复核：SbgCli.exe seal verify root|sample|full\n"
            L"重建基准：SbgCli.exe seal build\n"
            L"回到上一版：SbgCli.exe seal rollback",
            st == 2 ? L"异常（与存档根值不符）" : (st == 1 ? L"完好" : L"未建立"),
            items, scopeText, bad,
            firstBad[0] ? L"\n首个异常：" : L"", firstBad,
            vAt, ago, TierName(level), fAt, auditText, seal, treeText);
        MessageBoxW(gHwnd, msg, L"系统密封", MB_OK | MB_ICONINFORMATION);
        break;
    }
    case ACT_LOG: {
        wchar_t p[MAX_PATH];
        _snwprintf_s(p, MAX_PATH, _TRUNCATE, L"%s\\SbgService.log", gDir);
        ShellExecuteW(NULL, L"open", L"notepad.exe", p, NULL, SW_SHOWNORMAL);
        break;
    }
    case ACT_DIR:
        ShellExecuteW(NULL, L"open", gDir, NULL, NULL, SW_SHOWNORMAL);
        break;
    case ACT_REFRESH:
        CollectItems();
        SetHint(L"已刷新");
        break;
    case ACT_APPROVE:     DecideSlot(gHits[id].param, SBG_SLOT_APPROVED); break;
    case ACT_DENY:        DecideSlot(gHits[id].param, SBG_SLOT_DENIED); break;
    case ACT_APPROVE_ALL: DecideAll(SBG_SLOT_APPROVED); break;
    case ACT_DENY_ALL:    DecideAll(SBG_SLOT_DENIED); break;
    default: break;
    }
}

/*============================================================================
  绘制
============================================================================*/
static void DrawButton(HDC dc, RECT rc, const wchar_t* text, BOOL primary,
                       BOOL hot, int act, int param)
{
    int rad = D(7);
    COLORREF fill, fg, border;

    if (primary) {
        fill = hot ? C_ACCENT_D : C_ACCENT;
        border = fill;
        fg = RGB(255, 255, 255);
    } else {
        fill = hot ? RGB(246, 248, 251) : C_CARD;
        border = C_BORDER;
        fg = C_TEXT;
    }
    Card(dc, rc, rad, fill, border, FALSE);
    Txt(dc, primary ? fBodyB : fBody, fg, rc, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    AddHit(rc, act, param);
}

static void DrawPill(HDC dc, int x, int y, int h, const wchar_t* text,
                     COLORREF fg, COLORREF bg)
{
    RECT r;
    int w = TxtW(dc, fPill, text) + D(16);

    r.left = x; r.top = y; r.right = x + w; r.bottom = y + h;
    FillRound(dc, r, h / 2, bg);
    Txt(dc, fPill, fg, r, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

static void Render(void)
{
    HDC dc = gDibDC;
    RECT full;
    int pad, x0, x1, y, W, H;
    HBRUSH bgBrush;
    ULONG mode;
    BOOL up;
    const wchar_t* titleText;
    const wchar_t* descText;
    COLORREF dotColor;
    int i;

    if (!dc) return;
    W = gW; H = gH;
    gHitCount = 0;

    full.left = 0; full.top = 0; full.right = W; full.bottom = H;
    bgBrush = CreateSolidBrush(C_BG);
    FillRect(dc, &full, bgBrush);
    DeleteObject(bgBrush);

    pad = D(24);
    x0 = pad;
    x1 = W - pad;
    if (x1 - x0 < D(400)) x1 = x0 + D(400);

    up = gServiceUp;
    mode = gBus ? gBus->Stats.Mode : SBG_MODE_SEALED;

    /*------------------------- 顶栏 -------------------------*/
    y = D(16);
    {
        RECT t = { x0, y, x1 - D(220), y + D(34) };
        RECT s = { x1 - D(220), y + D(8), x1, y + D(30) };
        wchar_t right[128];

        Txt(dc, fH1, C_TEXT, t, L"系统基线保护器", DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        if (up) {
            wcsncpy_s(right, 128, L"用户态服务运行中", _TRUNCATE);
        } else {
            wcsncpy_s(right, 128, L"用户态服务未连接", _TRUNCATE);
        }
        Txt(dc, fSmall, up ? C_MUTED : C_RED, s, right, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        y += D(38);
    }

    /*------------------------- 状态大卡 -------------------------*/
    {
        RECT hero = { x0, y, x1, y + D(116) };
        RECT rt, rd, rp;
        RECT btn;
        int textRight = x1 - D(214);

        Card(dc, hero, D(12), C_CARD, C_BORDER, TRUE);

        if (!up) {
            dotColor = C_RED;
            titleText = L"服务未连接";
            descText = L"用户态服务没在跑：驱动仍按上一次下发的策略执行，但界面拿不到实时数据";
        } else if (mode == SBG_MODE_MAINTENANCE) {
            ULONGLONG exp = ReadOpenExpiry();
            time_t now = time(NULL);
            static wchar_t maint[256];
            if (exp > (ULONGLONG)now) {
                ULONGLONG left = exp - (ULONGLONG)now;
                swprintf_s(maint, 256, L"临时解锁中：还剩 %llu 分 %02llu 秒，到期自动回到只读",
                           left / 60, left % 60);
            } else {
                wcsncpy_s(maint, 256, L"临时解锁中：未设到期时间，请手动恢复只读", _TRUNCATE);
            }
            dotColor = C_AMBER;
            titleText = L"已临时解锁";
            descText = maint;
        } else if (mode == SBG_MODE_AUDIT) {
            dotColor = C_AMBER;
            titleText = L"审计模式";
            descText = L"只记录不拦截：任何写入都会放行，仅在本页留档";
        } else if (mode == SBG_MODE_NORMAL) {
            dotColor = C_ACCENT;
            titleText = L"审批模式";
            descText = L"命中保护目录会挂起并等人批准，超时自动拒绝";
        } else {
            dotColor = C_GREEN;
            titleText = L"只读保护中";
            descText = L"第三方程序写入系统受保护目录会被直接拒绝（错误 19：介质受写保护）";
        }

        Dot(dc, x0 + D(28), hero.top + D(34), D(5), dotColor);

        rt.left = x0 + D(44); rt.top = hero.top + D(16);
        rt.right = textRight; rt.bottom = hero.top + D(48);
        Txt(dc, fHero, C_TEXT, rt, titleText, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        rd.left = x0 + D(44); rd.top = hero.top + D(50);
        rd.right = textRight; rd.bottom = hero.top + D(74);
        Txt(dc, fBody, C_SUB, rd, descText, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        rp.left = x0 + D(44); rp.top = hero.top + D(76);
        rp.right = textRight; rp.bottom = hero.top + D(98);
        {
            wchar_t line[640], sc[200] = L"";
            ScopeInfo(sc, 200);
            /* v2.42：横幅原来直接把 ini 里 12 条 path 的叶子名拼出来（"System32 · SysWOW64"），
               整树模式下这行会严重低估保护面。优先用口径说明，读不到配置再退回旧拼法。 */
            if (sc[0]) {
                swprintf_s(line, 640, L"保护范围：%s", sc);
            } else if (gPathLine[0]) {
                swprintf_s(line, 640, L"保护范围：%s", gPathLine);
            } else {
                wcsncpy_s(line, 640, L"保护范围：读取配置失败（点“打开配置目录”检查 sbgconfig.ini）", _TRUNCATE);
            }
            Txt(dc, fSmall, C_MUTED, rp, line, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }

        btn.left = x1 - D(196); btn.top = hero.top + D(38);
        btn.right = x1 - D(24); btn.bottom = hero.top + D(78);
        if (mode == SBG_MODE_MAINTENANCE) {
            DrawButton(dc, btn, L"立即恢复只读", TRUE, gHover >= 0 && gHits[gHover].act == ACT_MODE, ACT_RELOCK, 0);
        } else {
            DrawButton(dc, btn, L"临时解锁 30 分钟", TRUE, gHover >= 0 && gHits[gHover].act == ACT_MODE, ACT_MODE, 0);
        }
        y = hero.bottom + D(16);
    }

    /*------------------------- 指标卡 -------------------------*/
    {
        const wchar_t* labels[5] = { L"已拒绝写入", L"待审批", L"已批准", L"超时", L"可信进程" };
        wchar_t vals[5][24];
        COLORREF vc[5];
        ULONG v[5];
        int gap = D(12);
        int cw, k;

        v[0] = gBus ? gBus->Stats.TotalDenied : 0;
        v[1] = gBus ? gBus->Stats.PendingCount : 0;
        v[2] = gBus ? gBus->Stats.TotalAllowed : 0;
        v[3] = gBus ? gBus->Stats.TotalTimedOut : 0;
        v[4] = gBus ? gBus->Stats.TrustedPids : 0;
        vc[0] = C_RED; vc[1] = C_AMBER; vc[2] = C_GREEN; vc[3] = C_SUB; vc[4] = C_ACCENT;

        cw = (x1 - x0 - gap * 4) / 5;
        for (k = 0; k < 5; k++) {
            RECT c;
            RECT rl, rv;

            c.left = x0 + k * (cw + gap);
            c.top = y;
            c.right = c.left + cw;
            c.bottom = y + D(84);
            Card(dc, c, D(10), C_CARD, C_BORDER, TRUE);

            swprintf_s(vals[k], 24, L"%lu", v[k]);

            rl.left = c.left + D(16); rl.top = c.top + D(12);
            rl.right = c.right - D(10); rl.bottom = c.top + D(32);
            Txt(dc, fLabel, C_SUB, rl, labels[k], DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            rv.left = c.left + D(16); rv.top = c.top + D(38);
            rv.right = c.right - D(10); rv.bottom = c.top + D(74);
            Txt(dc, fVal, vc[k], rv, vals[k], DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }
        y += D(84) + D(20);
    }

    /*------------------------- 模式切换卡 + Windows 联络卡 -------------------*/
    {
        struct { ULONG m; const wchar_t* t; const wchar_t* d; } mo[3] = {
            { SBG_MODE_SEALED, L"密封只读", L"第三方写入直接拒绝" },
            { SBG_MODE_NORMAL, L"审批模式", L"挂起等人批准" },
            { SBG_MODE_AUDIT,  L"审计模式", L"只记录不拦截" },
        };
        int gap = D(12);
        int cw = (x1 - x0 - gap * 3) / 4;
        int cardH = D(88);
        int k;

        for (k = 0; k < 3; k++) {
            RECT c, t1, t2;
            BOOL cur = (mode == mo[k].m);

            c.left = x0 + k * (cw + gap);
            c.top = y;
            c.right = c.left + cw;
            c.bottom = y + cardH;
            Card(dc, c, D(10), cur ? C_ACCENT_BG : C_CARD,
                 cur ? C_ACCENT : C_BORDER, TRUE);

            t1.left = c.left + D(14); t1.top = c.top + D(12);
            t1.right = c.right - D(14); t1.bottom = c.top + D(36);
            Txt(dc, fBodyB, cur ? C_ACCENT : C_TEXT, t1, mo[k].t,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            t2.left = c.left + D(14); t2.top = c.top + D(38);
            t2.right = c.right - D(14); t2.bottom = c.top + D(60);
            Txt(dc, fSmall, C_SUB, t2, mo[k].d, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            {
                RECT rb = { c.left + D(14), c.top + D(62), c.right - D(14), c.top + D(80) };
                if (cur) {
                    wchar_t tag[32];
                    wcsncpy_s(tag, 32, L"当前模式", _TRUNCATE);
                    DrawPill(dc, rb.left, rb.top, D(18), tag, RGB(255, 255, 255), C_ACCENT);
                } else {
                    Txt(dc, fSmall, C_MUTED, rb, L"点击切换", DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                }
            }
            AddHit(c, ACT_SETMODE, (int)mo[k].m);
        }

        {
            RECT c, t1, t2, rb;
            DWORD sealItems = 0, sealBad = 0, level = 0, verified = 0, lastFull = 0;
            DWORD tFiles = 0, tCkAt = 0, tCkState = 0;
            wchar_t tRoot[80] = L"";
            wchar_t root[128] = L"", firstBad[260] = L"", stamp[32] = L"";
            ULONG sealState = ReadSealStatus(&sealItems, &sealBad);
            wchar_t sealText[288], pillText[96];

            ReadSealExtra(&level, &verified, &lastFull, root, 128, firstBad, 260);
            FmtStamp(stamp, 32, verified);
            ReadTreeBrief(&tFiles, tRoot, 80, &tCkAt, &tCkState);

            /* v2.42：有整树封章就以它为主口径（那才是对标 macOS SSV 的主力证据），
               旧的 18 项基线封章退到详情弹窗里看。 */
            if (tRoot[0]) {
                wchar_t ago[48] = L"";
                if (tCkAt) {
                    FmtAgo(ago, 48, tCkAt);
                    _snwprintf_s(sealText, 288, _TRUNCATE, L"整树 %lu 文件 · 根 %.8s · 校验%s（%s）",
                                 tFiles, tRoot, tCkState ? L"一致" : L"不一致", ago);
                } else {
                    _snwprintf_s(sealText, 288, _TRUNCATE, L"整树 %lu 文件 · 根 %.8s · 尚未复核",
                                 tFiles, tRoot);
                }
                sealState = (tCkAt && !tCkState) ? 2 : 1;
            } else if (sealState == 2) {
                const wchar_t* leaf = LeafOf(firstBad[0] ? firstBad : NULL);
                _snwprintf_s(sealText, 288, _TRUNCATE, L"%lu 项与基线不符 · 首个 %s",
                             sealBad, leaf);
            } else if (sealState == 1) {
                if (root[0])
                    _snwprintf_s(sealText, 288, _TRUNCATE, L"%lu 项一致 · 根 %.8s",
                                 sealItems, root);
                else
                    _snwprintf_s(sealText, 288, _TRUNCATE, L"%lu 项一致", sealItems);
            } else {
                wcsncpy_s(sealText, 288, L"等服务首轮校验后填入", _TRUNCATE);
            }

            /* 药丸：档位 + 时间 —— 静态文本，不需要为了"分钟前"重绘 */
            if (tRoot[0]) {
                DWORD tAt = 0;
                wchar_t tStamp[32] = L"";
                {
                    HKEY kk; DWORD ty = 0, sz = sizeof(tAt);
                    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SbgBaselineGuard\\Seal", 0,
                                      KEY_QUERY_VALUE | KEY_WOW64_64KEY, &kk) == ERROR_SUCCESS) {
                        RegQueryValueExW(kk, L"TreeAt", NULL, &ty, (LPBYTE)&tAt, &sz);
                        RegCloseKey(kk);
                    }
                }
                FmtStamp(tStamp, 32, tAt);
                if (sealState == 2) wcsncpy_s(pillText, 96, L"整树封章异常", _TRUNCATE);
                else _snwprintf_s(pillText, 96, _TRUNCATE, L"整树封章 · %s", tStamp);
            } else if (sealState == 2)
                wcsncpy_s(pillText, 96, L"密封异常", _TRUNCATE);
            else if (sealState == 1)
                _snwprintf_s(pillText, 96, _TRUNCATE, L"%s校验 · %s", TierName(level), stamp);
            else
                wcsncpy_s(pillText, 96, L"未建立", _TRUNCATE);

            c.left = x0 + 3 * (cw + gap);
            c.top = y;
            c.right = x1;
            c.bottom = y + cardH;
            Card(dc, c, D(10), C_CARD, sealState == 2 ? C_RED : C_BORDER, TRUE);

            rb.left = c.left + D(14); rb.top = c.top + D(12);
            rb.right = c.right - D(14); rb.bottom = c.top + D(36);
            Txt(dc, fBodyB, C_TEXT, rb, L"系统密封", DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            t1.left = c.left + D(14); t1.top = c.top + D(38);
            t1.right = c.right - D(14); t1.bottom = c.top + D(62);
            Txt(dc, fSmall, sealState == 2 ? C_RED : C_SUB, t1, sealText,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            t2.left = c.left + D(14); t2.top = c.top + D(62);
            t2.right = c.right - D(14); t2.bottom = c.top + D(80);
            DrawPill(dc, t2.left, t2.top, D(18), pillText,
                     sealState == 2 ? C_RED : (sealState == 1 ? C_GREEN : C_MUTED),
                     sealState == 2 ? C_RED_BG : (sealState == 1 ? C_GREEN_BG : C_TRACK));
            AddHit(c, ACT_SEAL, 0);
        }

        y += cardH + D(16);
    }

    /*------------------------- 事件区标题 -------------------------*/
    {
        RECT st = { x0, y, x1, y + D(30) };
        RECT rr;
        wchar_t sub[128];
        int bw = D(84), bh = D(28), bx;

        swprintf_s(sub, 128, L"最近事件 · %d 条", gViewCount);
        Txt(dc, fBodyB, C_TEXT, st, sub, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        bx = x1 - bw;
        rr.left = bx; rr.top = y + D(1); rr.right = bx + bw; rr.bottom = y + D(1) + bh;
        DrawButton(dc, rr, L"打开目录", FALSE, gHover >= 0 && gHits[gHover].act == ACT_DIR, ACT_DIR, 0);

        bx -= bw + D(8);
        rr.left = bx; rr.top = y + D(1); rr.right = bx + bw; rr.bottom = y + D(1) + bh;
        DrawButton(dc, rr, L"日志", FALSE, gHover >= 0 && gHits[gHover].act == ACT_LOG, ACT_LOG, 0);

        bx -= D(64) + D(8);
        rr.left = bx; rr.top = y + D(1); rr.right = bx + D(64); rr.bottom = y + D(1) + bh;
        DrawButton(dc, rr, L"刷新", FALSE, gHover >= 0 && gHits[gHover].act == ACT_REFRESH, ACT_REFRESH, 0);

        y += D(30) + D(12);
    }

    /*------------------------- 事件卡片网格 -------------------------*/
    {
        int top = y;
        int bottom = H - D(40);
        int viewH = bottom - top;
        int gap = D(12);
        int minW = D(304);
        int cols, cw, cardH = D(112);
        int rows, contentH;
        int i2;

        if (viewH < D(60)) viewH = D(60);
        cols = (x1 - x0 + gap) / (minW + gap);
        if (cols < 1) cols = 1;
        if (cols > 4) cols = 4;
        cw = (x1 - x0 - gap * (cols - 1)) / cols;

        rows = (gViewCount + cols - 1) / cols;
        contentH = rows > 0 ? rows * (cardH + gap) - gap : 0;
        gContentH = contentH;

        if (gScroll > contentH - viewH) gScroll = contentH - viewH;
        if (gScroll < 0) gScroll = 0;

        if (gViewCount == 0) {
            RECT e = { x0, top, x1, top + D(96) };
            RECT t1, t2;
            Card(dc, e, D(10), C_CARD, C_BORDER, FALSE);
            t1.left = e.left + D(20); t1.top = e.top + D(18);
            t1.right = e.right - D(20); t1.bottom = e.top + D(46);
            Txt(dc, fBodyB, C_TEXT, t1, L"还没有事件", DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            t2.left = e.left + D(20); t2.top = e.top + D(46);
            t2.right = e.right - D(20); t2.bottom = e.top + D(78);
            Txt(dc, fSmall, C_SUB, t2,
                L"用任意第三方程序（记事本也算）往 C:\\Windows\\System32 里保存一个文件，这里会立刻出现一张卡片。",
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            gScroll = 0;
        } else {
            HRGN rgn = CreateRectRgn(x0, top, x1, bottom);
            SelectClipRgn(dc, rgn);

            for (i2 = 0; i2 < gViewCount; i2++) {
                int r = i2 / cols;
                int c = i2 % cols;
                RECT cd;
                RECT rc1, rc3, rc4;
                const wchar_t* stext;
                COLORREF sfg, sbg;
                VIEWITEM* it = &gView[i2];

                cd.left = x0 + c * (cw + gap);
                cd.top = top + r * (cardH + gap) - gScroll;
                cd.right = cd.left + cw;
                cd.bottom = cd.top + cardH;
                if (cd.bottom < top - D(4) || cd.top > bottom + D(4)) continue;

                Card(dc, cd, D(10), C_CARD, C_BORDER, FALSE);

                /* 第一行：进程名 + 时间 */
                rc1.left = cd.left + D(14); rc1.top = cd.top + D(12);
                rc1.right = cd.right - D(72); rc1.bottom = cd.top + D(34);
                Txt(dc, fBodyB, C_TEXT, rc1, LeafOf(it->img),
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                {
                    RECT rt = cd;
                    wchar_t clk[16];
                    FmtClock(it->ts, clk, 16);
                    rt.left = cd.right - D(70); rt.top = cd.top + D(12);
                    rt.right = cd.right - D(14); rt.bottom = cd.top + D(34);
                    Txt(dc, fSmall, C_MUTED, rt, clk, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
                }

                /* 第二行：状态胶囊 + 操作 + 次数 */
                StateLook(it->state, &stext, &sfg, &sbg);
                DrawPill(dc, cd.left + D(14), cd.top + D(40), D(22), stext, sfg, sbg);
                {
                    RECT ro = cd;
                    wchar_t op[96];
                    int pw = TxtW(dc, fPill, stext) + D(16);
                    if (it->count > 1) {
                        swprintf_s(op, 96, L"%s · %lu 次", OpName(it->op), it->count);
                    } else {
                        swprintf_s(op, 96, L"%s", OpName(it->op));
                    }
                    ro.left = cd.left + D(14) + pw + D(8);
                    ro.top = cd.top + D(40);
                    ro.right = cd.right - D(14);
                    ro.bottom = cd.top + D(62);
                    Txt(dc, fSmall, C_SUB, ro, op, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                }

                /* 第三行：路径 */
                rc3.left = cd.left + D(14); rc3.top = cd.top + D(64);
                rc3.right = cd.right - D(14); rc3.bottom = cd.top + D(84);
                Txt(dc, fSmall, C_SUB, rc3, it->path[0] ? it->path : L"(无路径)",
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS);

                /* 第四行：PID / 处置 */
                rc4.left = cd.left + D(14); rc4.top = cd.top + D(86);
                rc4.bottom = cd.top + D(106);
                if (it->kind == 1) {
                    RECT ra, rd2;
                    int bw2 = D(58), bh2 = D(24);

                    rd2.left = cd.right - D(14) - bw2;
                    rd2.top = cd.top + D(84);
                    rd2.right = rd2.left + bw2;
                    rd2.bottom = rd2.top + bh2;
                    DrawButton(dc, rd2, L"拒绝", FALSE, FALSE, ACT_DENY, it->slot);

                    ra.right = rd2.left - D(8);
                    ra.left = ra.right - bw2;
                    ra.top = rd2.top;
                    ra.bottom = rd2.bottom;
                    DrawButton(dc, ra, L"批准", TRUE, FALSE, ACT_APPROVE, it->slot);

                    rc4.right = ra.left - D(8);
                    {
                        wchar_t pidline[64];
                        swprintf_s(pidline, 64, L"PID %lu", it->pid);
                        Txt(dc, fSmall, C_MUTED, rc4, pidline, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                    }
                } else {
                    wchar_t pidline[96];
                    rc4.right = cd.right - D(14);
                    if (it->state == SBG_SLOT_DENIED) {
                        swprintf_s(pidline, 96, L"PID %lu · 返回 错误 19（介质受写保护）", it->pid);
                    } else {
                        swprintf_s(pidline, 96, L"PID %lu", it->pid);
                    }
                    Txt(dc, fSmall, C_MUTED, rc4, pidline, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                }
            }

            SelectClipRgn(dc, NULL);
            DeleteObject(rgn);

            /* 滚动条 */
            if (contentH > viewH) {
                int trackX = x1 + D(6);
                int thumbH = viewH * viewH / contentH;
                int thumbY;
                RECT tr, th;

                if (thumbH < D(30)) thumbH = D(30);
                thumbY = top + (viewH - thumbH) * gScroll / (contentH - viewH);

                tr.left = trackX; tr.top = top;
                tr.right = trackX + D(4); tr.bottom = top + viewH;
                FillRound(dc, tr, D(2), C_TRACK);

                th.left = trackX; th.top = thumbY;
                th.right = trackX + D(4); th.bottom = thumbY + thumbH;
                FillRound(dc, th, D(2), RGB(190, 196, 206));
            }
        }

        /* 待审批的批量按钮（有才画） */
        if (gViewCount > 0) {
            int pending = 0;
            int bx;
            RECT r;
            for (i = 0; i < gViewCount; i++) if (gView[i].kind == 1) pending++;
            if (pending > 1) {
                bx = x1 - D(150);
                r.left = bx; r.top = H - D(36);
                r.right = bx + D(70); r.bottom = H - D(36) + D(26);
                DrawButton(dc, r, L"全部拒绝", FALSE, FALSE, ACT_DENY_ALL, 0);
                r.left = bx - D(78); r.right = bx - D(8);
                DrawButton(dc, r, L"全部批准", FALSE, FALSE, ACT_APPROVE_ALL, 0);
            }
        }
        (void)gContentH;
    }

    /*------------------------- 底栏 -------------------------*/
    {
        RECT f = { x0, H - D(34), x1, H - D(10) };
        wchar_t line[320];

        if (gHint[0] && GetTickCount64() < gHintUntil) {
            Txt(dc, fSmall, C_ACCENT, f, gHint, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        } else {
            swprintf_s(line, 320, L"SbgFilter · altitude 389980 · 保护路径 %lu 条 · 审批超时 %lu 秒",
                       gBus ? gBus->Stats.ProtectPathCount : 0,
                       gBus ? gBus->Stats.TimeoutSeconds : 0);
            Txt(dc, fSmall, C_MUTED, f, line, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
    }
}

static void PaintNow(HDC target, const RECT* rc)
{
    RECT cr;
    GetClientRect(gHwnd, &cr);
    EnsureBuffer(cr.right, cr.bottom);
    if (!gDibDC) return;

    Render();
    BitBlt(target, rc->left, rc->top, rc->right - rc->left, rc->bottom - rc->top,
           gDibDC, rc->left, rc->top, SRCCOPY);
}

/*============================================================================
  状态刷新（签名没变就完全不重绘）
============================================================================*/
static ULONGLONG Fnv1(ULONGLONG h, ULONGLONG v)
{
    int i;
    for (i = 0; i < 8; i++) {
        h ^= (v >> (i * 8)) & 0xFF;
        h *= 1099511628211ULL;
    }
    return h;
}

static void Tick(void)
{
    ULONGLONG h = 1469598103934665603ULL;
    ULONG mode;
    int i;

    if (!gBus) OpenBus();

    /* 服务心跳：ServiceAlive 每秒 +1，5 秒不动就算掉了 */
    if (gBus) {
        LONG a = gBus->ServiceAlive;   /* 同上：只读视图只能直接读 */
        if (a != gAliveSeen) {
            gAliveSeen = a;
            gAliveTick = GetTickCount64();
            gServiceUp = TRUE;
        } else if (gAliveTick && GetTickCount64() - gAliveTick > 5000) {
            gServiceUp = FALSE;
        }
    } else {
        gServiceUp = FALSE;
    }

    CollectItems();
    BusWatchdog();
    mode = gBus ? gBus->Stats.Mode : 0xFFFFFFFF;

    h = Fnv1(h, mode);
    h = Fnv1(h, gServiceUp ? 1 : 0);
    h = Fnv1(h, (ULONGLONG)gViewCount);
    h = Fnv1(h, (ULONGLONG)(gScroll + 1000));
    h = Fnv1(h, (ULONGLONG)(gHover + 2));
    h = Fnv1(h, (ULONGLONG)(gPress + 2));
    h = Fnv1(h, (ULONGLONG)gW);
    h = Fnv1(h, (ULONGLONG)gH);
    if (gBus) {
        h = Fnv1(h, gBus->Stats.TotalDenied);
        h = Fnv1(h, gBus->Stats.TotalAllowed);
        h = Fnv1(h, gBus->Stats.TotalTimedOut);
        h = Fnv1(h, gBus->Stats.PendingCount);
        h = Fnv1(h, gBus->Stats.SealedBlocked);
        h = Fnv1(h, gBus->Stats.TrustedPids);
        if (mode == SBG_MODE_MAINTENANCE) {
            ULONGLONG exp = ReadOpenExpiry();
            time_t now = time(NULL);
            h = Fnv1(h, exp > (ULONGLONG)now ? exp - (ULONGLONG)now : 0);
        }
    }
    {
        /* 封章卡的内容也要进签名，否则服务改完档位/结果面板不重绘 */
        DWORD si = 0, sb = 0, lv = 0, va = 0;
        h = Fnv1(h, (ULONGLONG)ReadSealStatus(&si, &sb));
        ReadSealExtra(&lv, &va, NULL, NULL, 0, NULL, 0);
        h = Fnv1(h, (ULONGLONG)sb * 131 + lv);
        h = Fnv1(h, (ULONGLONG)va / 60);
        /* v2.42：卡片改成以整树封章为主，它的状态/时间也得进签名 */
        {
            DWORD tf = 0, tAt = 0, tSt = 0;
            wchar_t tr[80] = L"";
            ReadTreeBrief(&tf, tr, 80, &tAt, &tSt);
            h = Fnv1(h, (ULONGLONG)tSt * 137 + tf);
            h = Fnv1(h, (ULONGLONG)tAt / 60);
            {
                int ci;
                for (ci = 0; ci < 8 && tr[ci]; ci++) h = Fnv1(h, (ULONGLONG)tr[ci]);
            }
        }
    }
    for (i = 0; i < gViewCount && i < 16; i++) {
        h = Fnv1(h, gView[i].ts);
        h = Fnv1(h, (ULONGLONG)gView[i].state);
        h = Fnv1(h, gView[i].count);
    }
    if (gHint[0] && GetTickCount64() < gHintUntil) h = Fnv1(h, 7);

    if (h != gSig) {
        gSig = h;
        InvalidateRect(gHwnd, NULL, FALSE);
    }
}

/*============================================================================
  窗口过程
============================================================================*/
static void LayoutAndInvalidate(void)
{
    InvalidateRect(gHwnd, NULL, FALSE);
}

static LRESULT CALLBACK WndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        UINT dpi = 96;
        HDC screen = GetDC(NULL);
        if (screen) {
            dpi = (UINT)GetDeviceCaps(screen, LOGPIXELSY);
            ReleaseDC(NULL, screen);
        }
        if (dpi >= 96) gDpi = (int)dpi;
        MakeFonts();

        GetModuleFileNameW(NULL, gDir, MAX_PATH);
        {
            wchar_t* p = wcsrchr(gDir, L'\\');
            if (p) *p = 0;
        }
        LoadPaths();
        OpenBus();
        SetTimer(h, TIMER_TICK, 1000, NULL);
        return 0;
    }

    case WM_ERASEBKGND:
        return 1;                        /* 关键：不要让系统擦背景 */

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        {
            RECT rc = ps.rcPaint;
            if (rc.right <= rc.left || rc.bottom <= rc.top) {
                GetClientRect(h, &rc);
            }
            PaintNow(dc, &rc);
        }
        EndPaint(h, &ps);
        return 0;
    }

    case WM_SIZE:
        if (wp != SIZE_MINIMIZED) {
            EnsureBuffer(LOWORD(lp), HIWORD(lp));
            gScroll = 0;
            CollectItems();
            LayoutAndInvalidate();
        }
        return 0;

    case WM_TIMER:
        if (wp == TIMER_TICK) Tick();
        return 0;

    case WM_SHOWWINDOW:
        if (wp) EnsureOnScreen(h);
        return 0;

    case WM_EXITSIZEMOVE:
        EnsureOnScreen(h);
        return 0;

    case WM_DPICHANGED: {
        RECT* r = (RECT*)lp;
        gDpi = HIWORD(wp);
        MakeFonts();
        SetWindowPos(h, NULL, r->left, r->top, r->right - r->left, r->bottom - r->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        InvalidateRect(h, NULL, FALSE);
        return 0;
    }

    case WM_GETMINMAXINFO: {
        MINMAXINFO* mm = (MINMAXINFO*)lp;
        mm->ptMinTrackSize.x = D(880);
        mm->ptMinTrackSize.y = D(600);
        return 0;
    }

    case WM_MOUSEMOVE: {
        POINT pt;
        int idx;
        pt.x = GET_X_LPARAM(lp);
        pt.y = GET_Y_LPARAM(lp);
        idx = HitAt(pt);
        if (idx != gHover) {
            gHover = idx;
            SetCursor(LoadCursor(NULL, (idx >= 0) ? IDC_HAND : IDC_ARROW));
            InvalidateRect(h, NULL, FALSE);
        }
        if (gHover >= 0) {
            TRACKMOUSEEVENT tme;
            ZeroMemory(&tme, sizeof(tme));
            tme.cbSize = sizeof(tme);
            tme.dwFlags = TME_LEAVE;
            tme.hwndTrack = h;
            TrackMouseEvent(&tme);
        }
        return 0;
    }

    case WM_MOUSELEAVE:
        if (gHover != -1) {
            gHover = -1;
            InvalidateRect(h, NULL, FALSE);
        }
        return 0;

    case WM_LBUTTONDOWN: {
        POINT pt;
        pt.x = GET_X_LPARAM(lp);
        pt.y = GET_Y_LPARAM(lp);
        gPress = HitAt(pt);
        return 0;
    }

    case WM_LBUTTONUP: {
        POINT pt;
        int idx;
        pt.x = GET_X_LPARAM(lp);
        pt.y = GET_Y_LPARAM(lp);
        idx = HitAt(pt);
        if (idx >= 0 && idx == gPress) RunAction(idx);
        gPress = -1;
        return 0;
    }

    case WM_MOUSEWHEEL: {
        int delta = GET_WHEEL_DELTA_WPARAM(wp);
        RECT cr;
        GetClientRect(h, &cr);
        gScroll -= (delta / WHEEL_DELTA) * D(64);
        if (gScroll < 0) gScroll = 0;
        InvalidateRect(h, NULL, FALSE);
        return 0;
    }

    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) { DestroyWindow(h); return 0; }
        if (wp == VK_F5) { CollectItems(); SetHint(L"已刷新"); return 0; }
        return 0;

    case WM_DESTROY:
        KillTimer(h, TIMER_TICK);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmd, int show)
{
    WNDCLASSEXW wc;
    MSG m;
    HICON icon;

    UNREFERENCED_PARAMETER(prev);
    UNREFERENCED_PARAMETER(cmd);
    gInst = inst;

    /* 按系统 DPI 自己布板，别让系统把整窗拉伸变糊 */
    SetProcessDPIAware();

    /* 单实例：已经开着就把自己关掉，避免用户误开一堆窗口 */
    {
        HANDLE mtx = CreateMutexW(NULL, TRUE, L"Global\\SbgPanel_v28");
        if (mtx && GetLastError() == ERROR_ALREADY_EXISTS) {
            HWND old = FindWindowW(L"SbgPanelWnd", NULL);
            /* v2.70（P01）：最小化的旧窗口要先恢复，否则 SetForegroundWindow
               只会让任务栏闪一下，窗口仍然缩在下面，看起来像"点了没反应"。 */
            if (old) {
                if (IsIconic(old)) ShowWindow(old, SW_RESTORE);
                SetForegroundWindow(old);
            }
            return 0;
        }
    }

    ZeroMemory(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.lpszClassName = L"SbgPanelWnd";
    wc.hbrBackground = NULL;             /* 关键：不设背景刷 */
    icon = LoadIcon(NULL, IDI_SHIELD);
    wc.hIcon = icon;
    wc.hIconSm = icon;
    if (!RegisterClassExW(&wc)) return 1;

    /* 先隐藏创建，画好首帧再显示，去掉启动白框 */
    gHwnd = CreateWindowExW(WS_EX_APPWINDOW, wc.lpszClassName,
                            L"系统基线保护器 · 系统目录只读保护",
                            WS_OVERLAPPEDWINDOW,
                            CW_USEDEFAULT, CW_USEDEFAULT, 960, 640,
                            NULL, NULL, inst, NULL);
    if (!gHwnd) return 1;

    /* 尺寸/位置自己算：按窗口所在显示器的 DPI 缩放，并夹在工作区内，
       避免 CW_USEDEFAULT 把窗口压到任务栏底下（底栏会被挡住）。 */
    {
        HMONITOR mon = MonitorFromWindow(gHwnd, MONITOR_DEFAULTTOPRIMARY);
        MONITORINFO mi;
        int ww, wh;

        mi.cbSize = sizeof(mi);
        gDpi = (int)GetDpiForWindow(gHwnd);
        if (gDpi <= 0) gDpi = 96;
        MakeFonts();

        if (!GetMonitorInfoW(mon, &mi)) {
            mi.rcWork.left = 0; mi.rcWork.top = 0;
            mi.rcWork.right = GetSystemMetrics(SM_CXSCREEN);
            mi.rcWork.bottom = GetSystemMetrics(SM_CYSCREEN);
        }
        ww = D(1120);
        wh = D(780);
        /* 首窗别撑满工作区：125% 缩放下 1120 DIP = 1400 像素，1536 宽的屏上
           几乎顶满，用户想挪都没地方挪。留出 12% 的余量，窗口才有"可拖动"的空间。 */
        if (ww > (mi.rcWork.right - mi.rcWork.left) * 88 / 100)
            ww = (mi.rcWork.right - mi.rcWork.left) * 88 / 100;
        if (wh > (mi.rcWork.bottom - mi.rcWork.top) * 90 / 100)
            wh = (mi.rcWork.bottom - mi.rcWork.top) * 90 / 100;
        if (ww < D(880)) ww = D(880);
        if (wh < D(600)) wh = D(600);
        if (ww > mi.rcWork.right - mi.rcWork.left) ww = mi.rcWork.right - mi.rcWork.left;
        if (wh > mi.rcWork.bottom - mi.rcWork.top) wh = mi.rcWork.bottom - mi.rcWork.top;

        SetWindowPos(gHwnd, NULL,
                     mi.rcWork.left + (mi.rcWork.right - mi.rcWork.left - ww) / 2,
                     mi.rcWork.top + (mi.rcWork.bottom - mi.rcWork.top - wh) / 2,
                     ww, wh,
                     SWP_NOZORDER | SWP_NOACTIVATE);
    }

    ShowWindow(gHwnd, show ? show : SW_SHOWNORMAL);
    UpdateWindow(gHwnd);

    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return 0;
}
