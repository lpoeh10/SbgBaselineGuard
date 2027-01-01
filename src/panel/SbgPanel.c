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

/* v2.0：应用图标（高清盾牌）——资源编号 1，来自 build\res\sbg.rc /
   build\setup\sbg.ico（16 档尺寸，含 36/45/54/72/90/108 这些整像素档，
   面板按实际像素尺寸取图标，取得到就不缩放，边缘是原生清晰度） */
#define IDI_SBGAPP 1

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
static int gClipX0 = 0, gClipY0 = 0, gClipX1 = 1 << 30, gClipY1 = 1 << 30;   /* 软件裁剪（像素直写不受 GDI 裁剪区约束） */
static void BlendPixel(int x, int y, COLORREF c, double a)
{
    BYTE* p;
    int r, g, b;

    if (a <= 0.0) return;
    if (a > 1.0) a = 1.0;
    if (x < gClipX0 || y < gClipY0 || x >= gClipX1 || y >= gClipY1) return;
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

    fH1    = MkFont(L"Microsoft YaHei UI", D(22), FW_SEMIBOLD);
    fHero  = MkFont(L"Microsoft YaHei UI", D(20), FW_SEMIBOLD);
    fBody  = MkFont(L"Microsoft YaHei UI", D(14), FW_NORMAL);
    fBodyB = MkFont(L"Microsoft YaHei UI", D(14), FW_SEMIBOLD);
    fSmall = MkFont(L"Microsoft YaHei UI", D(13), FW_NORMAL);
    fLabel = MkFont(L"Microsoft YaHei UI", D(13), FW_NORMAL);
    fVal   = MkFont(L"Segoe UI",          D(26), FW_SEMIBOLD);
    fPill  = MkFont(L"Microsoft YaHei UI", D(12), FW_SEMIBOLD);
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
        /* 维护 = 只开 30 分钟窗口（openwin.txt），绝不改持久 mode=。
           v2.74 的坑：窗口期把持久 mode 写成维护，到期配置又把人顶回维护 → 永久解锁。
           现在什么都不写，窗口一到期服务按「窗口 > 配置」自己回落，
           自然回到用户上次选定的密封或审批。 */
        if (!WriteOpenExpiry((ULONGLONG)time(NULL) + 1800)) {
            SetHint(L"切换失败：维护窗口文件写不进去（权限不足或被占用）");
            return;
        }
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


/*============================================================================
  v2.9 界面总成：左侧导航（首页 / 防护中心 / 防护工具）

  动效参数按微软 Fluent Motion / Timing-and-easing 官方文档：
    * 标准时长：83 / 167 / 250 / 333 ms
    * 进入场景：cubic-bezier(0,0,0,1)  —— 快进慢出（本文件用 1-(1-t)^5 近似）
    * 已有元素移动：cubic-bezier(0.55,0.55,0,1) —— 本文件用 smoothstep 近似
    * 悬停反馈 167ms；点击反馈 50ms 以内（按下即变色，不等抬手）

  三条硬约束继续保持：不设背景刷 + 全量离屏 DIB + 数据没变不重绘。
  新增：动画只在"真的在动"的时候跑 30fps 定时器，静止时零重绘。
============================================================================*/
#include <dwmapi.h>
#pragma comment(lib, "dwmapi.lib")

/*---------------------------- 追加配色 -----------------------------------*/
#define C_NAV         RGB(250, 251, 253)
#define C_NAV_HOT     RGB(241, 244, 249)
#define C_SEP         RGB(233, 236, 242)
#define C_HILITE      RGB(232, 240, 254)

/*---------------------------- 动作 ID（续） -------------------------------*/
#define ACT_NAV       20    /* param = 0/1/2 导航到首页/防护中心/防护工具 */
#define ACT_SEALPAGE  21    /* 进入封章校验页 */
#define ACT_BACK      22    /* 封章页返回防护工具 */
#define ACT_MAINT_IN  23
#define ACT_MAINT_OUT 24
#define ACT_VERIFY    25    /* param 0=快速校验 1=完全校验 */
#define ACT_LOGFILE   26
#define ACT_UNLOCK    27    /* 临时解锁 30 分钟 */
#define ACT_LOCKNOW   28
#define ACT_TOOLS_TOGGLE 29 /* 展开/收起「防护工具」分组 */

#define TIMER_ANIM    2

#define PG_HOME       0
#define PG_CENTER     1
#define PG_TOOLS      2
#define PG_SEAL       3
#define PG_TRUSTED    4

/*---------------------------- 新增全局 -----------------------------------*/
static HFONT fTitle, fNav, fNum, fNumS, fTiny, fMono, fNumBig;

static int        gPage = PG_HOME;
static int        gNavSel = 0;
static ULONGLONG  gPageT0;            /* 页面切换起点（ms） */
static ULONGLONG  gNow;               /* 本帧时间基准 */
static ULONGLONG  gHoverSince;
static ULONGLONG  gPressSince;
static double     gHoverA;            /* 当前悬停元素进度 0..1 */
static double     gPressA;            /* 按下闪光 0..1 */
static double     gFade = 1.0;        /* 整页淡入进度 */
static int        gShiftY;            /* 整页上移/下移（DIP 像素） */

static int        gNumFrom[4];
static int        gNumTo[4];
static ULONGLONG  gNumT0;

static int        gSealTab;           /* 0=快速校验 1=完全校验 */
static int        gMaintOn;           /* 维护模式：openwin 窗口仍然有效 */
static int        gMaintRemain;       /* 维护剩余秒数（0 = 没在维护） */

static HANDLE     gVerProc;           /* 正在跑的校验进程 */
static int        gVerKind;
static ULONGLONG  gVerT0;
static int        gVerDone = -1;      /* -1 未跑过，0 成功，其它=失败 */

/*============================================================================
  小工具
============================================================================*/
static double Clamp01(double t) { return t < 0.0 ? 0.0 : (t > 1.0 ? 1.0 : t); }

/* cubic-bezier(0,0,0,1)：起步最快、尾部急停 —— 进入场景用 */
static double EaseIn(double t) { t = Clamp01(t); return 1.0 - pow(1.0 - t, 5.0); }

/* cubic-bezier(0.55,0.55,0,1) 的近似：已有元素位移用 */
static double EaseStd(double t) { t = Clamp01(t); return t * t * (3.0 - 2.0 * t); }

static double Prog(ULONGLONG t0, int ms)
{
    if (!t0) return 1.0;
    if (gNow <= t0) return 0.0;
    return Clamp01((double)(gNow - t0) / (double)ms);
}

static COLORREF Mix(COLORREF a, COLORREF b, double t)
{
    t = Clamp01(t);
    return RGB((int)(GetRValue(a) + (GetRValue(b) - GetRValue(a)) * t + 0.5),
               (int)(GetGValue(a) + (GetGValue(b) - GetGValue(a)) * t + 0.5),
               (int)(GetBValue(a) + (GetBValue(b) - GetBValue(a)) * t + 0.5));
}

/* 整页淡入：把颜色往背景色上拉 */
static COLORREF FC(COLORREF c)
{
    if (gFade >= 0.999) return c;
    return Mix(C_BG, c, gFade);
}

static void MakeFonts2(void)
{
    if (gDibDC) SelectObject(gDibDC, GetStockObject(DEFAULT_GUI_FONT));
    if (fTitle) DeleteObject(fTitle);
    if (fNav)   DeleteObject(fNav);
    if (fNum)   DeleteObject(fNum);
    if (fNumS)  DeleteObject(fNumS);
    if (fTiny)  DeleteObject(fTiny);
    if (fMono)  DeleteObject(fMono);
    if (fNumBig) DeleteObject(fNumBig);

    fTitle = MkFont(L"Microsoft YaHei UI", D(24), FW_SEMIBOLD);
    fNav   = MkFont(L"Microsoft YaHei UI", D(14), FW_NORMAL);
    fNum   = MkFont(L"Segoe UI Variable Display", D(42), FW_SEMIBOLD);
    fNumS  = MkFont(L"Segoe UI", D(12), FW_NORMAL);
    fTiny  = MkFont(L"Microsoft YaHei UI", D(11), FW_NORMAL);
    fMono  = MkFont(L"Consolas", D(13), FW_NORMAL);
    fNumBig = MkFont(L"Segoe UI Variable Display", D(58), FW_SEMIBOLD);
}

/*============================================================================
  线性图标（用像素级抗锯齿画，避免 GDI 直线锯齿）
============================================================================*/
static void StrokeLine(int x0, int y0, int x1, int y1, int r, COLORREF c)
{
    int dx = x1 - x0, dy = y1 - y0;
    int n = (dx < 0 ? -dx : dx) > (dy < 0 ? -dy : dy) ? (dx < 0 ? -dx : dx) : (dy < 0 ? -dy : dy);
    int i;

    if (n <= 0) { Dot(NULL, x0, y0, r, c); return; }
    for (i = 0; i <= n * 2; i++) {
        double t = (double)i / (double)(n * 2);
        Dot(NULL, x0 + (int)(dx * t + (dx >= 0 ? 0.5 : -0.5)),
                  y0 + (int)(dy * t + (dy >= 0 ? 0.5 : -0.5)), r, c);
    }
}

static void IconDraw(int id, RECT r, COLORREF c)
{
    int cx = (r.left + r.right) / 2;
    int cy = (r.top + r.bottom) / 2;
    int w = r.right - r.left;
    int h = r.bottom - r.top;
    int q = D(2);            /* 线宽半径 */

    switch (id) {
    case 0:   /* 首页：房屋（宽屋顶 + 房身） */
        StrokeLine(r.left + w / 8, cy - h / 10, cx, r.top + h / 10, D(3), c);
        StrokeLine(cx, r.top + h / 10, r.right - w / 8, cy - h / 10, D(3), c);
        StrokeLine(r.left + w / 4, cy - h / 10, r.left + w / 4, r.bottom - h / 6, D(3), c);
        StrokeLine(r.right - w / 4, cy - h / 10, r.right - w / 4, r.bottom - h / 6, D(3), c);
        StrokeLine(r.left + w / 4, r.bottom - h / 6, r.right - w / 4, r.bottom - h / 6, D(3), c);
        break;
    case 1:   /* 盾牌 */
        StrokeLine(cx, r.top + h / 10, r.left + w / 6, r.top + h / 4, q, c);
        StrokeLine(cx, r.top + h / 10, r.right - w / 6, r.top + h / 4, q, c);
        StrokeLine(r.left + w / 6, r.top + h / 4, r.left + w / 6, cy + h / 8, q, c);
        StrokeLine(r.right - w / 6, r.top + h / 4, r.right - w / 6, cy + h / 8, q, c);
        StrokeLine(r.left + w / 6, cy + h / 8, cx, r.bottom - h / 10, q, c);
        StrokeLine(r.right - w / 6, cy + h / 8, cx, r.bottom - h / 10, q, c);
        break;
    case 2:   /* 工具：三档滑杆 */
        StrokeLine(r.left + w / 6, r.top + h / 4, r.right - w / 6, r.top + h / 4, q, c);
        Dot(NULL, cx + w / 6, r.top + h / 4, D(4), c);
        StrokeLine(r.left + w / 6, cy, r.right - w / 6, cy, q, c);
        Dot(NULL, cx - w / 6, cy, D(4), c);
        StrokeLine(r.left + w / 6, r.bottom - h / 4, r.right - w / 6, r.bottom - h / 4, q, c);
        Dot(NULL, cx + w / 12, r.bottom - h / 4, D(4), c);
        break;
    case 3:   /* 日志：纸张 + 三条线 */
        StrokeLine(r.left + w / 4, r.top + h / 8, r.left + w / 4, r.bottom - h / 8, q, c);
        StrokeLine(r.right - w / 4, r.top + h / 8, r.right - w / 4, r.bottom - h / 8, q, c);
        StrokeLine(r.left + w / 4, r.top + h / 8, r.right - w / 4, r.top + h / 8, q, c);
        StrokeLine(r.left + w / 4, r.bottom - h / 8, r.right - w / 4, r.bottom - h / 8, q, c);
        StrokeLine(r.left + w / 3, cy - h / 6, r.right - w / 3, cy - h / 6, q, c);
        StrokeLine(r.left + w / 3, cy + h / 6, r.right - w / 2, cy + h / 6, q, c);
        break;
    default:  /* 封章：圆 + 钩 */
        StrokeLine(cx - w / 5, cy + h / 12, cx - w / 14, cy + h / 4, q, c);
        StrokeLine(cx - w / 14, cy + h / 4, cx + w / 4, cy - h / 4, q, c);
        break;
    }
}

/*============================================================================
  卡片 / 按钮（带悬停抬升与按下反馈）
============================================================================*/
static void CardHover(HDC dc, RECT rc, int rad, COLORREF fill, COLORREF border,
                      BOOL shadow, BOOL hot)
{
    RECT q = rc;
    double a = hot ? gHoverA : 0.0;
    COLORREF bd = border;

    if (a > 0.001) {
        int lift = (int)(a * 2.0 + 0.5);
        RECT sh;
        OffsetRect(&q, 0, -lift);
        bd = Mix(border, C_ACCENT, 0.22 * a);
        sh.left = q.left; sh.top = q.top + 1;
        sh.right = q.right; sh.bottom = q.bottom + 1 + lift;
        FillRound(dc, sh, rad, C_SHADOW);
    }
    if (shadow) {
        int k;
        for (k = 3; k >= 1; k--) {
            RECT s = q;
            OffsetRect(&s, 0, D(k));
            FillRound(dc, s, rad, Mix(C_BG, C_SHADOW, gFade));
        }
    }
    FillRound(dc, q, rad, bd);
    {
        RECT in = q;
        InflateRect(&in, -1, -1);
        FillRound(dc, in, rad > 1 ? rad - 1 : 1, fill);
    }
}

static void DrawButton(HDC dc, RECT rc, const wchar_t* text, BOOL primary,
                       BOOL hot, int act, int param)
{
    int rad = D(8);
    double a = hot ? gHoverA : 0.0;
    COLORREF fill, fg, border;

    if (primary) {
        fill = Mix(C_ACCENT, C_ACCENT_D, a);
        if (gPressA > 0.0) fill = Mix(fill, RGB(18, 52, 150), gPressA * 0.6);
        border = fill;
        fg = RGB(255, 255, 255);
    } else {
        fill = Mix(C_CARD, C_HILITE, a);
        if (gPressA > 0.0) fill = Mix(fill, RGB(214, 226, 250), gPressA * 0.8);
        border = Mix(C_BORDER, C_ACCENT, 0.35 * a);
        fg = C_TEXT;
    }
    Card(dc, rc, rad, FC(fill), FC(border), FALSE);
    Txt(dc, primary ? fBodyB : fBody, FC(fg), rc, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    if (act != ACT_NONE) AddHit(rc, act, param);
}

static void DrawPill(HDC dc, int x, int y, int h, const wchar_t* text,
                     COLORREF fg, COLORREF bg)
{
    RECT r;
    int w = TxtW(dc, fPill, text) + D(18);

    r.left = x; r.top = y; r.right = x + w; r.bottom = y + h;
    FillRound(dc, r, h / 2, FC(bg));
    Txt(dc, fPill, FC(fg), r, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

static int PillW(HDC dc, const wchar_t* text) { return TxtW(dc, fPill, text) + D(18); }

/* 呼吸点：待审批 > 0 时用来提示"有人在等你批" */
static void PulseDot(int cx, int cy, int r, COLORREF c, double phase)
{
    double k = 0.5 + 0.5 * sin(phase * 6.2832);
    Dot(NULL, cx, cy, r, c);
    Dot(NULL, cx, cy, r + (int)(k * D(4) + 0.5), Mix(C_BG, c, 0.16 + 0.10 * (1.0 - k)));
}

/*============================================================================
  维护模式（停掉用户态服务 + 文件过滤驱动）
============================================================================*/
static void SysPath(const wchar_t* leaf, wchar_t* out, size_t cch)
{
    wchar_t sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    _snwprintf_s(out, cch, _TRUNCATE, L"%s\\%s", sys, leaf);
}

/* 返回 0 = 成功；-1 = 起不来；-2 = 超时 */
static int RunTool(const wchar_t* exe, const wchar_t* args, int waitMs)
{
    wchar_t cmd[1024];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD wr, code = 0;

    _snwprintf_s(cmd, 1024, _TRUNCATE, L"\"%s\" %s", exe, args);
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return -1;
    wr = WaitForSingleObject(pi.hProcess, (DWORD)waitMs);
    if (wr == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return -2;
    }
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

/*============================================================================
  维护模式：30 分钟窗口（openwin.txt 的 expiry），到期由服务自动回到上次持久模式
============================================================================*/
/* 读 sbgconfig.ini 里持久化的 mode=（面板只在非维护状态下改它） */
static ULONG ReadCfgMode(void)
{
    wchar_t f[MAX_PATH], buf[256];
    FILE* fp = NULL;
    ULONG m = SBG_MODE_SEALED;

    _snwprintf_s(f, MAX_PATH, _TRUNCATE, L"%s\\sbgconfig.ini", gDir);
    if (_wfopen_s(&fp, f, L"r, ccs=UTF-8") == 0 && fp) {
        while (fgetws(buf, 256, fp)) {
            wchar_t* p = buf;
            while (*p == L' ' || *p == L'\t') p++;
            if (_wcsnicmp(p, L"mode=", 5) == 0) { m = (ULONG)_wtoi(p + 5); break; }
        }
        fclose(fp);
    }
    if (m != SBG_MODE_SEALED && m != SBG_MODE_NORMAL) m = SBG_MODE_SEALED;
    return m;
}

static const wchar_t* ModeName(ULONG m)
{
    return (m == SBG_MODE_NORMAL) ? L"审批模式" : L"密封模式";
}

/* 维护剩余秒数：0 = 没在维护 */
static void MaintLoad(void)
{
    ULONGLONG exp = ReadOpenExpiry();
    ULONGLONG now = (ULONGLONG)time(NULL);

    gMaintOn = (exp > now) ? 1 : 0;
    gMaintRemain = gMaintOn ? (int)(exp - now) : 0;
}

static void FmtRemain(wchar_t* out, size_t cch, int sec)
{
    if (sec < 0) sec = 0;
    _snwprintf_s(out, cch, _TRUNCATE, L"%02d:%02d", sec / 60, sec % 60);
}

static void MaintEnter(void)
{
    ULONG back = ReadCfgMode();
    wchar_t hint[220];

    SetModeByUser(SBG_MODE_MAINTENANCE);
    MaintLoad();
    if (!gMaintOn) return;                     /* SetModeByUser 已经把失败原因放进 hint */
    _snwprintf_s(hint, 220, _TRUNCATE, L"已进入维护 30 分钟，到期自动回到%s", ModeName(back));
    SetHint(hint);
    InvalidateRect(gHwnd, NULL, FALSE);
}

static void MaintExit(void)
{
    ULONG back = ReadCfgMode();
    wchar_t hint[220];

    SetModeByUser(back);
    MaintLoad();
    _snwprintf_s(hint, 220, _TRUNCATE, L"已退出维护，恢复为%s", ModeName(back));
    SetHint(hint);
    InvalidateRect(gHwnd, NULL, FALSE);
}

/*============================================================================
  封章校验（走 SbgCli.exe，面板只发起、只回读注册表）
============================================================================*/
static void StartVerify(int full)
{
    wchar_t cli[MAX_PATH];
    wchar_t cmd[1024];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;

    if (gVerProc) { SetHint(L"上一次校验还没跑完，稍等"); return; }

    _snwprintf_s(cli, MAX_PATH, _TRUNCATE, L"%s\\SbgCli.exe", gDir);
    if (GetFileAttributesW(cli) == INVALID_FILE_ATTRIBUTES) {
        SetHint(L"找不到 SbgCli.exe，没法发起校验");
        return;
    }
    _snwprintf_s(cmd, 1024, _TRUNCATE,
                 full ? L"\"%s\" seal tree verify full" : L"\"%s\" seal tree quick", cli);
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        SetHint(L"校验进程起不来（权限不足？）");
        return;
    }
    CloseHandle(pi.hThread);
    gVerProc = pi.hProcess;
    gVerKind = full ? 1 : 0;
    gVerT0 = gNow;
    gVerDone = -2;                        /* -2 = 正在跑 */
    SetHint(full ? L"完全校验已开始：会挨个算 \\Windows 全树" : L"快速校验已开始：只查最近变动");
}

static void PollVerify(void)
{
    DWORD code = 0;

    if (!gVerProc) return;
    if (WaitForSingleObject(gVerProc, 0) != WAIT_OBJECT_0) return;
    GetExitCodeProcess(gVerProc, &code);
    CloseHandle(gVerProc);
    gVerProc = NULL;
    gVerDone = (code == 0) ? 0 : (int)code;
    if (code == 0) SetHint(gVerKind ? L"完全校验完成，结果已刷新" : L"快速校验完成，结果已刷新");
    else           SetHint(L"校验返回失败，详情可看 SbgService.log");
}

/*============================================================================
  侧边导航
============================================================================*/
static const wchar_t* NavName(int i)
{
    static const wchar_t* n[3] = { L"首页", L"防护中心", L"防护工具" };
    return (i >= 0 && i < 3) ? n[i] : L"";
}

static int NavW(void) { return D(196); }

/* 粗线段（用四边形填充，避免小尺寸下的锯齿圆点串） */
static void ThickSeg(HDC hdc, int x0, int y0, int x1, int y1, int t, COLORREF c)
{
    double dx = (double)(x1 - x0), dy = (double)(y1 - y0);
    double len = sqrt(dx * dx + dy * dy);
    double nx, ny;
    POINT q[4];
    HBRUSH b, ob;
    HPEN op;

    if (len < 1.0) return;
    nx = -dy / len * (t / 2.0);
    ny = dx / len * (t / 2.0);
    q[0].x = (LONG)(x0 + nx); q[0].y = (LONG)(y0 + ny);
    q[1].x = (LONG)(x1 + nx); q[1].y = (LONG)(y1 + ny);
    q[2].x = (LONG)(x1 - nx); q[2].y = (LONG)(y1 - ny);
    q[3].x = (LONG)(x0 - nx); q[3].y = (LONG)(y0 - ny);
    b = CreateSolidBrush(c);
    ob = (HBRUSH)SelectObject(hdc, b);
    op = (HPEN)SelectObject(hdc, GetStockObject(NULL_PEN));
    Polygon(hdc, q, 4);
    SelectObject(hdc, op);
    SelectObject(hdc, ob);
    DeleteObject(b);
}

/* 盾牌六边形：cx/cy 中心，hw 半宽，ht 半高，k 缩放 */
static void ShieldPoly(HDC hdc, int cx, int cy, int hw, int ht, COLORREF c)
{
    POINT p[6];
    HBRUSH b, ob;

    p[0].x = cx;            p[0].y = cy - ht;
    p[1].x = cx + hw;       p[1].y = cy - (int)(ht * 0.60);
    p[2].x = cx + hw;       p[2].y = cy + (int)(ht * 0.10);
    p[3].x = cx;            p[3].y = cy + ht;
    p[4].x = cx - hw;       p[4].y = cy + (int)(ht * 0.10);
    p[5].x = cx - hw;       p[5].y = cy - (int)(ht * 0.60);
    b = CreateSolidBrush(c);
    ob = (HBRUSH)SelectObject(hdc, b);
    Polygon(hdc, p, 6);
    SelectObject(hdc, ob);
    DeleteObject(b);
}

/* 纯 GDI 圆角填充：用于离屏位图（FillRound 直接写主画布像素，不能用在别的 DC 上） */
static void FillRoundGdi(HDC hdc, RECT rc, int rad, COLORREF fill)
{
    HBRUSH br = CreateSolidBrush(fill);
    HBRUSH ob = (HBRUSH)SelectObject(hdc, br);
    HPEN   op = (HPEN)SelectObject(hdc, GetStockObject(NULL_PEN));

    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, rad * 2, rad * 2);
    SelectObject(hdc, ob);
    SelectObject(hdc, op);
    DeleteObject(br);
}

/* 品牌标志：优先用资源里的高清盾牌图标（按实际像素尺寸取，取得到就不缩放，
   边缘是原生清晰度）；只有资源缺失时才退回下面这套 4 倍超采样 GDI 画法。
   v2.0：gBrandIcon 按 (w,h) 缓存，DPI 变了才重新取一次。 */
static HICON gBrandIcon;
static int   gBrandW, gBrandH;

static void DrawBrandMark(HDC dc, RECT rc)
{
    const int ss = 4;
    int w = rc.right - rc.left, h = rc.bottom - rc.top;
    HDC mdc;
    HBITMAP bmp, old;
    RECT mr = { 0, 0, w * ss, h * ss };
    int cx, cy, hw, ht;
    RECT hl;

    if (w <= 0 || h <= 0) return;

    if (!gBrandIcon || gBrandW != w || gBrandH != h) {
        if (gBrandIcon) { DestroyIcon(gBrandIcon); gBrandIcon = NULL; }
        gBrandIcon = (HICON)LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_SBGAPP),
                                       IMAGE_ICON, w, h, LR_DEFAULTCOLOR);
        gBrandW = w;
        gBrandH = h;
    }
    if (gBrandIcon) {
        DrawIconEx(dc, rc.left, rc.top, gBrandIcon, w, h, 0, NULL, DI_NORMAL);
        return;
    }

    cx = mr.right / 2; cy = mr.bottom / 2;
    hw = (int)(mr.right * 0.30); ht = (int)(mr.bottom * 0.34);
    mdc = CreateCompatibleDC(dc);
    bmp = CreateCompatibleBitmap(dc, mr.right, mr.bottom);
    old = (HBITMAP)SelectObject(mdc, bmp);

    { /* 底：与侧栏同色，圆角外的部分自动融合 */
        HBRUSH b = CreateSolidBrush(C_NAV);
        FillRect(mdc, &mr, b);
        DeleteObject(b);
    }
    FillRoundGdi(mdc, mr, (int)(mr.right * 0.26), C_ACCENT);
    hl = mr; hl.bottom = (int)(mr.bottom * 0.46);
    FillRoundGdi(mdc, hl, (int)(mr.right * 0.26), Mix(C_ACCENT, RGB(255, 255, 255), 0.18));

    ShieldPoly(mdc, cx, cy, hw, ht, RGB(255, 255, 255));
    ShieldPoly(mdc, cx, cy, (int)(hw * 0.62), (int)(ht * 0.64), C_ACCENT);
    ThickSeg(mdc, cx - (int)(hw * 0.30), cy + (int)(ht * 0.02),
                   cx - (int)(hw * 0.04), cy + (int)(ht * 0.30),
                   (int)(w * ss * 0.10), RGB(255, 255, 255));
    ThickSeg(mdc, cx - (int)(hw * 0.04), cy + (int)(ht * 0.30),
                   cx + (int)(hw * 0.40), cy - (int)(ht * 0.24),
                   (int)(w * ss * 0.10), RGB(255, 255, 255));

    SetStretchBltMode(dc, HALFTONE);
    SetBrushOrgEx(dc, 0, 0, NULL);
    StretchBlt(dc, rc.left, rc.top, w, h, mdc, 0, 0, mr.right, mr.bottom, SRCCOPY);

    SelectObject(mdc, old);
    DeleteObject(bmp);
    DeleteDC(mdc);
}

/*============================================================================
  侧栏：首页 / 防护中心 / 防护工具（可展开：防护日志、封章校验）
============================================================================*/
static int gToolsOpen = 1;              /* 分组是否展开 */
static ULONGLONG gToolsT0;              /* 展开/收起动画起点 */

static double ToolsA(void)
{
    double t = EaseStd(Prog(gToolsT0, 180));
    return gToolsOpen ? t : 1.0 - t;
}

static void Chevron(HDC dc, int cx, int cy, BOOL open, COLORREF c)
{
    if (open) {
        ThickSeg(dc, cx - D(5), cy - D(2), cx, cy + D(3), D(2), c);
        ThickSeg(dc, cx, cy + D(3), cx + D(5), cy - D(2), D(2), c);
    } else {
        ThickSeg(dc, cx - D(2), cy - D(5), cx + D(3), cy, D(2), c);
        ThickSeg(dc, cx + D(3), cy, cx - D(2), cy + D(5), D(2), c);
    }
}

static void RenderSidebar(HDC dc, int W, int H)
{
    RECT r;
    HBRUSH br;
    int i, y;
    double a;

    r.left = 0; r.top = 0; r.right = NavW(); r.bottom = H;
    br = CreateSolidBrush(C_NAV);
    FillRect(dc, &r, br);
    DeleteObject(br);
    r.left = NavW() - D(1); r.right = NavW();
    br = CreateSolidBrush(C_SEP);
    FillRect(dc, &r, br);
    DeleteObject(br);

    /* 品牌区（4 倍超采样绘制，边缘平滑） */
    {
        RECT mark = { D(20), D(22), D(20) + D(36), D(22) + D(36) };
        RECT t1 = { mark.right + D(12), D(22), NavW() - D(12), D(42) };
        RECT t2 = { mark.right + D(12), D(42), NavW() - D(12), D(60) };

        DrawBrandMark(dc, mark);
        Txt(dc, fBodyB, C_TEXT, t1, L"系统基线保护器", DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        Txt(dc, fTiny, C_MUTED, t2, L"BaselineGuard", DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }

    /*---------------- 一级导航 ----------------*/
    y = D(100);
    for (i = 0; i < 3; i++) {
        RECT it = { D(12), y, NavW() - D(12), y + D(42) };
        RECT ic = { it.left + D(12), y + D(11), it.left + D(31), y + D(31) };
        RECT tx = { ic.right + D(11), y, it.right - D(30), y + D(42) };
        BOOL inGroup = (i == 2) && (gPage == PG_TOOLS || gPage == PG_SEAL);
        BOOL cur = (i == 0 && gPage == PG_HOME) || (i == 1 && gPage == PG_CENTER) || (i == 2 && inGroup && !gToolsOpen);
        BOOL grp = (i == 2);
        BOOL hot = (gHover >= 0) &&
                   ((grp && gHits[gHover].act == ACT_TOOLS_TOGGLE) ||
                    (!grp && gHits[gHover].act == ACT_NAV && gHits[gHover].param == i));
        COLORREF fg = cur ? C_ACCENT : (inGroup ? C_ACCENT : C_TEXT);

        if (cur) {
            FillRound(dc, it, D(8), Mix(C_CARD, C_HILITE, 1.0));
            {
                RECT bar = { it.left, y + D(11), it.left + D(3), y + D(31) };
                FillRound(dc, bar, D(2), C_ACCENT);
            }
        } else if (hot) {
            FillRound(dc, it, D(8), C_NAV_HOT);
        }
        IconDraw(i, ic, fg == C_ACCENT ? C_ACCENT : C_SUB);
        Txt(dc, (cur || inGroup) ? fBodyB : fNav, fg, tx, NavName(i),
            DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        if (i == 2) {
            BOOL chot = (gHover >= 0 && gHits[gHover].act == ACT_TOOLS_TOGGLE);
            Chevron(dc, it.right - D(18), y + D(21), gToolsOpen,
                    chot ? C_TEXT : C_MUTED);
            AddHit(it, ACT_TOOLS_TOGGLE, 0);
        } else {
            AddHit(it, ACT_NAV, i);
        }
        y += D(46);
    }

    /*---------------- 二级：防护日志 / 封章校验（展开高度带动画） ----------------*/
    a = ToolsA();
    if (a > 0.01) {
        int top = D(238);
        int ch = (int)(D(34) * a);
        int saved = SaveDC(dc);
        RECT clip = { 0, top, NavW(), top + (int)(D(102) * a) };

        IntersectClipRect(dc, clip.left, clip.top, clip.right, clip.bottom);
        for (i = 0; i < 3; i++) {
            static const int kPage[3] = { PG_TOOLS, PG_SEAL, PG_TRUSTED };
            static const wchar_t* kName[3] = { L"防护日志", L"封章校验", L"可信进程" };
            int page = kPage[i];
            BOOL cur = (gPage == page);
            BOOL hot = (gHover >= 0 && gHits[gHover].act == ACT_NAV && gHits[gHover].param == 2 + i);
            RECT it = { D(26), top + i * D(34), NavW() - D(12), top + i * D(34) + ch };
            RECT tx = { it.left + D(14), it.top, it.right - D(10), it.bottom };

            if (cur) {
                FillRound(dc, it, D(7), Mix(C_CARD, C_HILITE, 1.0));
                {
                    RECT bar = { it.left, it.top + D(8), it.left + D(2), it.bottom - D(8) };
                    FillRound(dc, bar, D(1), C_ACCENT);
                }
            } else if (hot) {
                FillRound(dc, it, D(7), C_NAV_HOT);
            }
            Txt(dc, cur ? fBodyB : fSmall, cur ? C_ACCENT : C_SUB, tx, kName[i],
                DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            AddHit(it, ACT_NAV, 2 + i);
        }
        RestoreDC(dc, saved);
    }

    /*---------------- 底部：服务状态 + 版本号 ----------------*/
    {
        RECT pill = { D(14), H - D(72), NavW() - D(14), H - D(40) };
        RECT tx;
        const wchar_t* s = gMaintOn ? L"维护中" : (gServiceUp ? L"服务运行中" : L"服务未连接");
        COLORREF dotc = gMaintOn ? C_AMBER : (gServiceUp ? C_GREEN : C_RED);
        COLORREF bg = gMaintOn ? C_AMBER_BG : (gServiceUp ? C_GREEN_BG : C_RED_BG);
        COLORREF fg = gMaintOn ? C_AMBER : (gServiceUp ? C_GREEN : C_RED);

        FillRound(dc, pill, D(8), bg);
        if (gServiceUp || gMaintOn)
            PulseDot(pill.left + D(16), (pill.top + pill.bottom) / 2, D(4), dotc,
                     (double)(gNow % 2000) / 2000.0);
        else
            Dot(NULL, pill.left + D(16), (pill.top + pill.bottom) / 2, D(4), dotc);

        tx.left = pill.left + D(28); tx.top = pill.top;
        tx.right = pill.right - D(8); tx.bottom = pill.bottom;
        Txt(dc, fTiny, fg, tx, s, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        {
            RECT rv2 = { D(16), H - D(36), NavW() - D(14), H - D(10) };
            Txt(dc, fTiny, C_MUTED, rv2, L"V2.0", DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }
    }
}

/*============================================================================
  页头
============================================================================*/
static void RenderHead(HDC dc, RECT c, const wchar_t* title, const wchar_t* sub)
{
    RECT r1 = { c.left, c.top, c.right - D(240), c.top + D(34) };
    RECT r2 = { c.left, c.top + D(34), c.right - D(200), c.top + D(56) };
    RECT r3 = { c.right - D(230), c.top + D(4), c.right, c.top + D(30) };
    wchar_t tail[160], rem[16];
    ULONG mode = gBus ? gBus->Stats.Mode : SBG_MODE_SEALED;

    Txt(dc, fTitle, FC(C_TEXT), r1, title, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    if (sub && sub[0])
        Txt(dc, fBody, FC(C_SUB), r2, sub, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    if (gMaintOn) {
        FmtRemain(rem, 16, gMaintRemain);
        _snwprintf_s(tail, 160, _TRUNCATE, L"维护中 %s", rem);
    } else if (!gServiceUp)          wcsncpy_s(tail, 160, L"服务未连接", _TRUNCATE);
    else if (mode == SBG_MODE_SEALED) wcsncpy_s(tail, 160, L"密封模式", _TRUNCATE);
    else if (mode == SBG_MODE_NORMAL) wcsncpy_s(tail, 160, L"审批模式", _TRUNCATE);
    else if (mode == SBG_MODE_AUDIT)  wcsncpy_s(tail, 160, L"审计模式", _TRUNCATE);
    else                              wcsncpy_s(tail, 160, L"临时解锁", _TRUNCATE);

    Txt(dc, fSmall, gMaintOn ? C_AMBER : (gServiceUp ? C_MUTED : C_RED), r3, tail,
        DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
}

/*============================================================================
  首页：四张数据卡 + 模式横幅（只有显示，没有任何开关）
============================================================================*/
static int TweenedNum(int i)
{
    double t = EaseIn(Prog(gNumT0, 250));
    int a = gNumFrom[i], b = gNumTo[i];
    return a + (int)((double)(b - a) * t + ((b >= a) ? 0.5 : -0.5));
}
static void RenderHome(HDC dc, RECT c)
{
    static const wchar_t* label[4] = { L"拦截", L"批准", L"拒绝", L"可信进程" };
    static const wchar_t* cap[4]   = { L"密封下当场拒绝", L"审批通过后放行",
                                       L"审批拒绝或超时", L"已登记可信进程" };
    COLORREF vc[4];
    ULONG v[4];
    ULONG mode = gBus ? gBus->Stats.Mode : SBG_MODE_SEALED;
    ULONG pend = gBus ? gBus->Stats.PendingCount : 0;
    int gap = D(14), i;
    int top = c.top + D(58) + gShiftY;
    int topH = D(252);
    int rest, cw, y2;

    v[0] = gBus ? gBus->Stats.SealedBlocked : 0;
    v[1] = gBus ? gBus->Stats.TotalAllowed  : 0;
    v[2] = gBus ? gBus->Stats.TotalDenied + gBus->Stats.TotalTimedOut : 0;
    v[3] = gBus ? gBus->Stats.TrustedPids    : 0;
    vc[0] = C_ACCENT; vc[1] = C_GREEN; vc[2] = C_RED; vc[3] = C_BLUE_SOFT;

    /*---------------- 第一排：防护模式（大）+ 待审批 ----------------*/
    {
        RECT cd = { c.left, top, c.left + (c.right - c.left) * 60 / 100 - gap / 2, top + topH };
        const wchar_t* mt;
        const wchar_t* md;
        COLORREF mc;
        RECT rl, rt, rd2, rc2;
        wchar_t rem[16];
        int off;

        if (gMaintOn) {
            mt = L"维护模式"; mc = C_AMBER;
            md = L"暂停一切防护，适用于安装应用或更新系统";
        } else if (mode == SBG_MODE_SEALED) {
            mt = L"密封模式"; mc = C_GREEN;
            md = L"阻止一切对系统文件和关键注册表项的修改";
        } else if (mode == SBG_MODE_NORMAL) {
            mt = L"审批模式"; mc = C_ACCENT;
            md = L"通知用户手动批准读写请求";
        } else if (mode == SBG_MODE_AUDIT) {
            mt = L"审计模式"; mc = C_AMBER;
            md = L"只记录不拦截";
        } else {
            mt = L"临时解锁"; mc = C_AMBER;
            md = L"限时放开写入";
        }

        /* 内容整体垂直居中，卡片再高也不会悬在半空 */
        {
            int blockH = D(24) + D(6) + D(50) + D(6) + D(44);
            if (gMaintOn) blockH += D(32);
            off = cd.top + (topH - blockH) / 2;
            if (off < cd.top + D(20)) off = cd.top + D(20);
        }

        CardHover(dc, cd, D(16), FC(C_CARD), FC(C_BORDER), TRUE, FALSE);

        rl.left = cd.left + D(24); rl.top = off;
        rl.right = cd.right - D(24); rl.bottom = rl.top + D(24);
        Txt(dc, fSmall, FC(C_MUTED), rl, L"防护模式", DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        PulseDot(cd.left + D(30), rl.bottom + D(34), D(7), FC(mc), (double)(gNow % 2600) / 2600.0);

        rt.left = cd.left + D(50); rt.top = rl.bottom + D(6);
        rt.right = cd.right - D(24); rt.bottom = rt.top + D(50);
        Txt(dc, fTitle, FC(C_TEXT), rt, mt, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        rd2.left = cd.left + D(24); rd2.top = rt.bottom + D(6);
        rd2.right = cd.right - D(24); rd2.bottom = rd2.top + D(44);
        Txt(dc, fBody, FC(C_SUB), rd2, md, DT_LEFT | DT_TOP | DT_WORDBREAK);

        if (gMaintOn) {
            wchar_t line[128];
            FmtRemain(rem, 16, gMaintRemain);
            swprintf_s(line, 128, L"剩余 %s · 到期自动回到%s", rem, ModeName(ReadCfgMode()));
            rc2.left = cd.left + D(24); rc2.top = rd2.bottom + D(8);
            rc2.right = cd.right - D(24); rc2.bottom = rc2.top + D(24);
            Txt(dc, fBody, FC(C_AMBER), rc2, line, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }
    }

    {
        RECT cd = { c.left + (c.right - c.left) * 60 / 100 + gap / 2, top, c.right, top + topH };
        RECT rl, rn, rd2;
        int off = cd.top + (topH - D(126)) / 2;

        CardHover(dc, cd, D(16), FC(C_CARD), FC(pend ? C_AMBER : C_BORDER), TRUE, FALSE);

        rl.left = cd.left + D(24); rl.top = off;
        rl.right = cd.right - D(24); rl.bottom = off + D(24);
        Txt(dc, fSmall, FC(C_MUTED), rl, L"待审批", DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        if (pend) PulseDot(cd.left + D(30), rl.bottom + D(36), D(7), FC(C_AMBER), (double)(gNow % 1600) / 1600.0);
        else Dot(NULL, cd.left + D(30), rl.bottom + D(36), D(6), FC(C_MUTED));

        rn.left = cd.left + D(48); rn.top = rl.bottom;
        rn.right = cd.right - D(20); rn.bottom = rn.top + D(76);
        {
            wchar_t num[24];
            swprintf_s(num, 24, L"%lu", pend);
            SelectObject(dc, fNumBig);
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, FC(pend ? C_AMBER : C_MUTED));
            DrawTextW(dc, num, -1, &rn, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX);
        }

        rd2.left = cd.left + D(24); rd2.top = rn.bottom + D(2);
        rd2.right = cd.right - D(24); rd2.bottom = rd2.top + D(24);
        Txt(dc, fSmall, FC(C_SUB), rd2,
            pend ? L"有写入等待裁决，去防护工具里批准或拒绝" : L"当前没有挂起的写入",
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    /*---------------- 第二排：四张统计卡（2×2，左标签右大数字） ----------------*/
    y2 = top + topH + gap;
    rest = c.bottom - D(4) - y2;
    {
        int gap2 = D(14);
        int rh = (rest - gap2) / 2;

        if (rh < D(112)) rh = D(112);
        cw = (c.right - c.left - gap2) / 2;

        for (i = 0; i < 4; i++) {
            RECT cd, rl, rv2, rf, rd;
            int col = i % 2, row = i / 2;
            int cyMid;

            cd.left = c.left + col * (cw + gap2);
            cd.top = y2 + row * (rh + gap2);
            cd.right = cd.left + cw;
            cd.bottom = cd.top + rh;
            CardHover(dc, cd, D(14), FC(C_CARD), FC(C_BORDER), TRUE, FALSE);

            cyMid = (cd.top + cd.bottom) / 2;

            rd.left = cd.left + D(24); rd.top = cyMid - D(31);
            rd.right = rd.left + D(10); rd.bottom = rd.top + D(10);
            Dot(NULL, (rd.left + rd.right) / 2, (rd.top + rd.bottom) / 2, D(5), FC(vc[i]));

            rl.left = cd.left + D(44); rl.top = cyMid - D(31);
            rl.right = cd.right - D(150); rl.bottom = rl.top + D(26);
            Txt(dc, fBodyB, FC(C_TEXT), rl, label[i], DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            rf.left = cd.left + D(44); rf.top = rl.bottom + D(2);
            rf.right = cd.right - D(150); rf.bottom = rf.top + D(24);
            Txt(dc, fSmall, FC(C_MUTED), rf, cap[i],
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            rv2.left = cd.right - D(148); rv2.top = cyMid - D(46);
            rv2.right = cd.right - D(24); rv2.bottom = cyMid + D(46);
            {
                wchar_t num[24];
                swprintf_s(num, 24, L"%d", TweenedNum(i));
                SelectObject(dc, fNumBig);
                SetBkMode(dc, TRANSPARENT);
                SetTextColor(dc, FC(vc[i]));
                DrawTextW(dc, num, -1, &rv2,
                          DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            }

            AddHit(cd, ACT_NAV, -1 - i);        /* 占位：只做悬停反馈 */
        }
    }
}
/*============================================================================
  防护中心：密封 / 审批 / 维护 三张卡（名称 + 状态 + 一句话解释）
============================================================================*/
static void RenderCenter(HDC dc, RECT c)
{
    int gap = D(16);
    int top = c.top + D(58) + gShiftY;
    int cw = (c.right - c.left - gap * 2) / 3;
    int avail = c.bottom - D(4) - top;
    int h = (avail > D(340)) ? avail : D(340);
    ULONG mode = gBus ? gBus->Stats.Mode : SBG_MODE_SEALED;
    int i;
    struct {
        int   id;
        const wchar_t* name;
        const wchar_t* desc;
        const wchar_t* btn;
        COLORREF accent;
        int   act;
        int   param;
    } card[3];

    card[0].id = SBG_MODE_SEALED;  card[0].name = L"密封模式";
    card[0].desc = L"阻止一切对系统文件和关键注册表项的修改";
    card[0].btn = L"切换到密封"; card[0].accent = C_GREEN;
    card[0].act = ACT_SETMODE; card[0].param = SBG_MODE_SEALED;

    card[1].id = SBG_MODE_NORMAL;  card[1].name = L"审批模式";
    card[1].desc = L"通知用户手动批准读写请求";
    card[1].btn = L"切换到审批"; card[1].accent = C_ACCENT;
    card[1].act = ACT_SETMODE; card[1].param = SBG_MODE_NORMAL;

    card[2].id = -1;               card[2].name = L"维护模式";
    card[2].desc = L"暂停一切防护，适用于安装应用或更新系统，长期使用可能面临风险";
    card[2].btn = L"进入维护（30 分钟）"; card[2].accent = C_AMBER;
    card[2].act = ACT_MAINT_IN; card[2].param = 0;

    for (i = 0; i < 3; i++) {
        RECT cd = { c.left + i * (cw + gap), top, c.left + i * (cw + gap) + cw, top + h };
        BOOL cur = (i == 2) ? (gMaintOn != 0) : (!gMaintOn && gServiceUp && mode == (ULONG)card[i].id);
        BOOL hot = (gHover >= 0 && gHits[gHover].act == card[i].act);
        RECT ric, rname, rpill, rdesc, rbtn, rnote;
        wchar_t state[96];
        int iconBox = D(56);
        int off, blockH;

        CardHover(dc, cd, D(16), FC(C_CARD), cur ? FC(card[i].accent) : FC(C_BORDER), TRUE, hot);

        blockH = iconBox + D(18) + D(34) + D(10) + D(26) + D(18) + D(48);
        off = cd.top + D(24) + ((cd.bottom - D(96)) - cd.top - D(24) - blockH) / 2;
        if (off < cd.top + D(24)) off = cd.top + D(24);

        ric.left = cd.left + D(24); ric.top = off;
        ric.right = ric.left + iconBox; ric.bottom = ric.top + iconBox;
        FillRound(dc, ric, D(14), FC(Mix(C_CARD, card[i].accent, 0.10)));
        {
            RECT g = { ric.left + D(15), ric.top + D(15), ric.right - D(15), ric.bottom - D(15) };
            IconDraw(i == 2 ? 2 : 1, g, FC(card[i].accent));
        }

        rname.left = cd.left + D(24); rname.top = ric.bottom + D(18);
        rname.right = cd.right - D(24); rname.bottom = rname.top + D(34);
        Txt(dc, fHero, FC(C_TEXT), rname, card[i].name, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        if (i == 2) {
            if (gMaintOn) {
                wchar_t rem[16];
                FmtRemain(rem, 16, gMaintRemain);
                swprintf_s(state, 96, L"维护中 %s", rem);
            } else {
                wcsncpy_s(state, 96, gServiceUp ? L"未启用" : L"状态未知", _TRUNCATE);
            }
        } else {
            if (!gServiceUp) wcsncpy_s(state, 96, L"状态未知", _TRUNCATE);
            else             wcsncpy_s(state, 96, cur ? L"当前模式" : L"未启用", _TRUNCATE);
        }

        rpill.left = cd.left + D(24); rpill.top = rname.bottom + D(10);
        rpill.right = cd.right - D(24); rpill.bottom = rpill.top + D(26);
        DrawPill(dc, rpill.left, rpill.top,
                 D(24), state,
                 cur ? RGB(255, 255, 255) : C_MUTED,
                 cur ? card[i].accent : C_TRACK);

        rdesc.left = cd.left + D(24); rdesc.top = rpill.bottom + D(18);
        rdesc.right = cd.right - D(24); rdesc.bottom = cd.bottom - D(96);
        Txt(dc, fBody, FC(C_SUB), rdesc, card[i].desc, DT_LEFT | DT_TOP | DT_WORDBREAK);

        rnote.left = cd.left + D(24); rnote.top = cd.bottom - D(96);
        rnote.right = cd.right - D(24); rnote.bottom = cd.bottom - D(68);
        if (i == 2) {
            Txt(dc, fTiny, FC(C_MUTED), rnote,
                gMaintOn ? L"到期自动回到上次的防护模式" : L"30 分钟后自动回到上次的防护模式",
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }

        rbtn.left = cd.left + D(24); rbtn.top = cd.bottom - D(60);
        rbtn.right = cd.right - D(24); rbtn.bottom = cd.bottom - D(24);
        if (i == 2 && gMaintOn) {
            DrawButton(dc, rbtn, L"立即退出维护", FALSE, hot, ACT_MAINT_OUT, 0);
        } else if (cur) {
            Txt(dc, fSmall, FC(card[i].accent), rbtn, L"已在生效", DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        } else {
            DrawButton(dc, rbtn, card[i].btn, i != 2, hot, card[i].act, card[i].param);
        }
        AddHit(cd, card[i].act, card[i].param);
    }
}

/*============================================================================
  防护日志列表（卡片网格，支持滚动、待审批就地批准/拒绝；不再显示 PID）
============================================================================*/
static int RenderLogList(HDC dc, RECT area, BOOL compact)
{
    int gap = D(12);
    int minW = compact ? D(268) : D(300);
    /* v2.91：cardH 原来 96 / 104，但卡内第四行（返回 错误 19 / 放行说明）从 D(84)
       起画、本身要 D(20)，再加 D(6) 底边距 = 至少 D(110)。原来第四行被卡片底边
       切掉一半——VM 实测就是这个"内容显示不完"。按行位重算高度。 */
    int cardH = compact ? D(112) : D(120);
    int cols, cw, rows, contentH, i;
    int w = area.right - area.left;

    cols = (w + gap) / (minW + gap);
    if (cols < 1) cols = 1;
    if (cols > 3) cols = 3;
    cw = (w - gap * (cols - 1)) / cols;

    rows = (gViewCount + cols - 1) / cols;
    contentH = rows > 0 ? rows * (cardH + gap) - gap : 0;
    gContentH = contentH;

    if (gScroll > contentH - (area.bottom - area.top)) gScroll = contentH - (area.bottom - area.top);
    if (gScroll < 0) gScroll = 0;

    if (gViewCount == 0) {
        RECT e = { area.left, area.top, area.right, area.top + D(88) };
        RECT t1, t2;

        Card(dc, e, D(10), FC(C_CARD), FC(C_BORDER), FALSE);
        t1.left = e.left + D(20); t1.top = e.top + D(16);
        t1.right = e.right - D(20); t1.bottom = e.top + D(42);
        Txt(dc, fBodyB, FC(C_TEXT), t1, L"还没有事件", DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        t2.left = e.left + D(20); t2.top = e.top + D(42);
        t2.right = e.right - D(20); t2.bottom = e.top + D(74);
        Txt(dc, fSmall, FC(C_SUB), t2,
            L"用第三方程序（记事本也算）往 C:\\Windows\\System32 存一个文件，这里立刻会出现一条记录。",
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        return contentH;
    }

    {
        HRGN rgn = CreateRectRgn(area.left, area.top, area.right, area.bottom);
        SelectClipRgn(dc, rgn);

        for (i = 0; i < gViewCount; i++) {
            int r = i / cols, col = i % cols;
            RECT cd;
            RECT r1, r3, r4;
            const wchar_t* stext;
            COLORREF sfg, sbg;
            VIEWITEM* it = &gView[i];

            cd.left = area.left + col * (cw + gap);
            cd.top = area.top + r * (cardH + gap) - gScroll;
            cd.right = cd.left + cw;
            cd.bottom = cd.top + cardH;
            if (cd.bottom < area.top - D(4) || cd.top > area.bottom + D(4)) continue;

            Card(dc, cd, D(10), FC(C_CARD), FC(C_BORDER), FALSE);

            r1.left = cd.left + D(14); r1.top = cd.top + D(12);
            r1.right = cd.right - D(70); r1.bottom = cd.top + D(34);
            Txt(dc, fBodyB, FC(C_TEXT), r1, LeafOf(it->img), DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            {
                RECT rt = { cd.right - D(68), cd.top + D(12), cd.right - D(14), cd.top + D(34) };
                wchar_t clk[16];
                FmtClock(it->ts, clk, 16);
                Txt(dc, fSmall, FC(C_MUTED), rt, clk, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
            }

            StateLook(it->state, &stext, &sfg, &sbg);
            DrawPill(dc, cd.left + D(14), cd.top + D(38), D(22), stext, sfg, sbg);
            {
                RECT ro = { cd.left + D(14) + PillW(dc, stext) + D(8), cd.top + D(38),
                            cd.right - D(14), cd.top + D(60) };
                wchar_t op[96];
                if (it->count > 1) swprintf_s(op, 96, L"%s · %lu 次", OpName(it->op), it->count);
                else               swprintf_s(op, 96, L"%s", OpName(it->op));
                Txt(dc, fSmall, FC(C_SUB), ro, op, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            }

            r3.left = cd.left + D(14); r3.top = cd.top + D(62);
            r3.right = cd.right - D(14); r3.bottom = cd.top + D(82);
            Txt(dc, fSmall, FC(C_SUB), r3, it->path[0] ? it->path : L"(无路径)",
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS);

            r4.left = cd.left + D(14); r4.top = cd.top + D(84);
            r4.right = cd.right - D(14); r4.bottom = cd.bottom - D(6);
            if (it->kind == 1) {
                RECT ra, rd2;
                int bw2 = D(58), bh2 = D(24);

                rd2.left = cd.right - D(14) - bw2;
                rd2.top = cd.top + D(80);
                rd2.right = rd2.left + bw2;
                rd2.bottom = rd2.top + bh2;
                DrawButton(dc, rd2, L"拒绝", FALSE, FALSE, ACT_DENY, it->slot);

                ra.right = rd2.left - D(8); ra.left = ra.right - bw2;
                ra.top = rd2.top; ra.bottom = rd2.bottom;
                DrawButton(dc, ra, L"批准", TRUE, FALSE, ACT_APPROVE, it->slot);

                r4.right = ra.left - D(8);
                Txt(dc, fSmall, FC(C_AMBER), r4, L"等待裁决", DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            } else {
                if (it->state == SBG_SLOT_DENIED)
                    Txt(dc, fSmall, FC(C_MUTED), r4, L"返回 错误 19（介质受写保护）",
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                else if (it->state == SBG_SLOT_AUTO)
                    Txt(dc, fSmall, FC(C_BLUE_SOFT), r4, L"可信进程 / 白名单放行",
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                else
                    Txt(dc, fSmall, FC(C_MUTED), r4, L"已记录", DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            }
        }

        SelectClipRgn(dc, NULL);
        DeleteObject(rgn);

        if (contentH > (area.bottom - area.top)) {
            int viewH = area.bottom - area.top;
            int trackX = area.right - D(4);
            int thumbH = viewH * viewH / contentH;
            int thumbY;
            RECT tr, th;

            if (thumbH < D(30)) thumbH = D(30);
            thumbY = area.top + (viewH - thumbH) * gScroll / (contentH - viewH);
            tr.left = trackX; tr.top = area.top; tr.right = trackX + D(4); tr.bottom = area.top + viewH;
            FillRound(dc, tr, D(2), C_TRACK);
            th.left = trackX; th.top = thumbY; th.right = trackX + D(4); th.bottom = thumbY + thumbH;
            FillRound(dc, th, D(2), RGB(190, 196, 206));
        }
    }
    return contentH;
}

/*============================================================================
  可信进程页：数据来自服务下发的 trusted-procs.tsv（name/reason/signer/path）
  设计口径（Microsoft Learn《集合和列表》《滚动查看器控件》）：
    文本型项、单列纵向堆叠、每项行为一致；滚动条 Auto（仅溢出时出现）。
============================================================================*/
#define TRUST_LIST_MAX 300

typedef struct _PTRUST {
    wchar_t Name[64];
    wchar_t Signer[96];
    wchar_t Path[180];
    int     Reason;
} PTRUST;

static PTRUST    gTrust[TRUST_LIST_MAX];
static int       gTrustCount;
static ULONGLONG gTrustAt;

static void LoadTrustList(void)
{
    wchar_t p[MAX_PATH], line[560];
    FILE* f;
    int n = 0;

    if (gTrustAt && gNow - gTrustAt < 3000) return;      /* 3 秒内不重复读盘 */
    gTrustAt = gNow ? gNow : 1;

    /* 优先读 ProgramData（密封模式下服务写不进安装目录），退回安装目录兼容旧版 */
    p[0] = 0;
    if (GetEnvironmentVariableW(L"ProgramData", p, MAX_PATH) && p[0]) {
        wcscat_s(p, MAX_PATH, L"\\SbgBaselineGuard\\trusted-procs.tsv");
    }
    f = p[0] ? _wfopen(p, L"r, ccs=UTF-8") : NULL;
    if (!f) {
        _snwprintf_s(p, MAX_PATH, _TRUNCATE, L"%s\\trusted-procs.tsv", gDir);
        f = _wfopen(p, L"r, ccs=UTF-8");
    }
    if (!f) { gTrustCount = 0; return; }

    while (n < TRUST_LIST_MAX && fgetws(line, 560, f)) {
        wchar_t* ctx = NULL, *s;

        if (line[0] == L'#') continue;
        s = wcstok_s(line, L"\t\r\n", &ctx);
        if (!s || !s[0]) continue;
        ZeroMemory(&gTrust[n], sizeof(gTrust[n]));
        wcsncpy_s(gTrust[n].Name, 64, s, _TRUNCATE);
        s = wcstok_s(NULL, L"\t\r\n", &ctx);
        gTrust[n].Reason = s ? _wtoi(s) : 0;
        s = wcstok_s(NULL, L"\t\r\n", &ctx);
        if (s) wcsncpy_s(gTrust[n].Signer, 96, s, _TRUNCATE);
        s = wcstok_s(NULL, L"\t\r\n", &ctx);
        if (s) wcsncpy_s(gTrust[n].Path, 180, s, _TRUNCATE);
        n++;
    }
    fclose(f);
    gTrustCount = n;
}

static const wchar_t* TrustReasonName(int r)
{
    switch (r) {
    case 1:  return L"厂商白名单";
    case 2:  return L"系统维护宿主";
    case 3:  return L"微软签名";
    default: return L"缓存放行";
    }
}

static COLORREF TrustReasonColor(int r)
{
    switch (r) {
    case 1:  return C_GREEN;
    case 2:  return C_ACCENT;
    case 3:  return C_BLUE_SOFT;
    default: return C_SUB;
    }
}

static HRGN gTrustClipRgn = NULL;

static void RenderTrusted(HDC dc, RECT c)
{
    int top = c.top + D(58) + gShiftY;
    int rowH = D(76), gap = D(10);
    RECT rcount, list;
    int areaH, total, maxScroll, y, i;

    LoadTrustList();

    rcount.left = c.left; rcount.top = c.top + D(2);
    rcount.right = c.right - D(240); rcount.bottom = c.top + D(26);
    {
        wchar_t cn[64];
        swprintf_s(cn, 64, L"共 %d 个", gTrustCount);
        Txt(dc, fSmall, FC(C_MUTED), rcount, cn, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    }

    list.left = c.left;
    list.right = c.right;
    list.top = top + D(10);
    list.bottom = c.bottom - D(4);
    areaH = list.bottom - list.top;

    total = gTrustCount * (rowH + gap) - gap;
    if (total < 0) total = 0;
    maxScroll = total - areaH;
    if (maxScroll < 0) maxScroll = 0;
    if (gScroll > maxScroll) gScroll = maxScroll;
    if (gScroll < 0) gScroll = 0;

    if (gTrustCount == 0) {
        Txt(dc, fBody, FC(C_MUTED), list,
            L"暂无可信进程（服务未运行，或可信表尚未下发）",
            DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        return;
    }

    { HRGN vr = CreateRectRgn(list.left, list.top, list.right, list.bottom); SelectClipRgn(dc, vr); gTrustClipRgn = vr; }
    {
        /* 像素直写的抗锯齿圆角不受 GDI 裁剪区约束，这里同步一份软件裁剪 */
        gClipX0 = list.left; gClipY0 = list.top;
        gClipX1 = list.right; gClipY1 = list.bottom;
    }
    {
        HBRUSH bb = CreateSolidBrush(C_BG);
        FillRect(dc, &list, bb);
        DeleteObject(bb);
    }

    y = list.top - gScroll;
    for (i = 0; i < gTrustCount; i++) {
        RECT cd = { list.left, y, list.right - (maxScroll > 0 ? D(10) : 0), y + rowH };
        RECT rn, rs, rp;
        COLORREF rc2;
        int pw;

        y += rowH + gap;
        if (cd.bottom <= list.top) continue;
        if (cd.top >= list.bottom) break;

        Card(dc, cd, D(12), FC(C_CARD), FC(C_BORDER), TRUE);

        rc2 = TrustReasonColor(gTrust[i].Reason);
        pw = PillW(dc, TrustReasonName(gTrust[i].Reason));

        rn.left = cd.left + D(22); rn.top = cd.top + D(8);
        rn.right = cd.right - pw - D(40); rn.bottom = rn.top + D(26);
        Txt(dc, fBodyB, FC(C_TEXT), rn,
            gTrust[i].Name[0] ? gTrust[i].Name : L"(未知进程)",
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        DrawPill(dc, cd.right - pw - D(22), cd.top + D(10), D(22),
                 TrustReasonName(gTrust[i].Reason), rc2, Mix(C_CARD, rc2, 0.14));

        rs.left = cd.left + D(22); rs.top = cd.top + D(32);
        rs.right = cd.right - D(22); rs.bottom = rs.top + D(20);
        {
            wchar_t sg[160];
            swprintf_s(sg, 160, L"发布者 %s",
                       (gTrust[i].Signer[0] && wcscmp(gTrust[i].Signer, L"-") != 0)
                           ? gTrust[i].Signer : L"未知");
            Txt(dc, fSmall, FC(C_SUB), rs, sg,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }

        rp.left = cd.left + D(22); rp.top = cd.top + D(50);
        rp.right = cd.right - D(22); rp.bottom = rp.top + D(20);
        Txt(dc, fSmall, FC(C_MUTED), rp,
            gTrust[i].Path[0] ? gTrust[i].Path : L"(无路径)",
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS);

    }

    SelectClipRgn(dc, NULL);
    if (gTrustClipRgn) { DeleteObject(gTrustClipRgn); gTrustClipRgn = NULL; }
    gClipX0 = 0; gClipY0 = 0; gClipX1 = 1 << 30; gClipY1 = 1 << 30;

    /* 滚动条：仅当内容溢出时出现（Auto），细条叠在右侧，不做整条轨道 */
    if (maxScroll > 0) {
        int thumbH = areaH * areaH / (total > 0 ? total : 1);
        int thumbY;
        RECT tr;

        if (thumbH < D(34)) thumbH = D(34);
        if (thumbH > areaH) thumbH = areaH;
        thumbY = list.top + (areaH - thumbH) * gScroll / maxScroll;

        tr.left = list.right - D(5); tr.top = thumbY;
        tr.right = list.right - D(1); tr.bottom = thumbY + thumbH;
        FillRound(dc, tr, D(2), FC(Mix(C_BG, C_SUB, 0.38)));
    }
}
/*============================================================================
  防护日志页：整幅日志卡（导航二级「防护日志」直达）
============================================================================*/
static void RenderTools(HDC dc, RECT c)
{
    int top = c.top + D(58) + gShiftY;
    int h = c.bottom - D(4) - top;
    int pend = 0, i;
    RECT cd, rt, rbtn, rcount, listArea;
    int bw = D(60), bh = D(28);

    if (h < D(240)) h = D(240);
    cd.left = c.left; cd.top = top; cd.right = c.right; cd.bottom = top + h;

    for (i = 0; i < gViewCount; i++) if (gView[i].kind == 1) pend++;

    Card(dc, cd, D(14), FC(C_CARD), FC(C_BORDER), TRUE);

    rt.left = cd.left + D(24); rt.top = cd.top + D(14);
    rt.right = cd.right - D(300); rt.bottom = cd.top + D(44);
    Txt(dc, fSmall, FC(C_SUB), rt, L"密封拦截、审批放行与拒绝的全部记录",
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    rbtn.top = cd.top + D(16); rbtn.bottom = rbtn.top + bh;
    rbtn.right = cd.right - D(24); rbtn.left = rbtn.right - bw;
    DrawButton(dc, rbtn, L"日志", FALSE,
               gHover >= 0 && gHits[gHover].act == ACT_LOGFILE, ACT_LOGFILE, 0);
    rbtn.left -= (D(8) + bw); rbtn.right = rbtn.left + bw;
    DrawButton(dc, rbtn, L"刷新", FALSE,
               gHover >= 0 && gHits[gHover].act == ACT_REFRESH, ACT_REFRESH, 0);

    rcount.left = rbtn.left - D(160); rcount.top = cd.top + D(16);
    rcount.right = rbtn.left - D(10); rcount.bottom = cd.top + D(44);
    {
        wchar_t cn[48];
        swprintf_s(cn, 48, L"共 %d 条", gViewCount);
        Txt(dc, fSmall, FC(C_MUTED), rcount, cn, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    }

    ThickSeg(dc, cd.left + D(24), cd.top + D(54), cd.right - D(24), cd.top + D(54), D(1),
             FC(C_SEP));

    listArea.left = cd.left + D(20);
    listArea.top = cd.top + D(62);
    listArea.right = cd.right - D(20);
    listArea.bottom = cd.bottom - (pend > 1 ? D(50) : D(18));

    if (gViewCount == 0) {
        Txt(dc, fBody, FC(C_MUTED), listArea, L"暂无事件",
            DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    } else {
        RenderLogList(dc, listArea, TRUE);
    }

    if (pend > 1) {
        RECT rq = { cd.left + D(20), cd.bottom - D(42), cd.left + D(20) + D(74), cd.bottom - D(14) };
        DrawButton(dc, rq, L"全部批准", TRUE, FALSE, ACT_APPROVE_ALL, 0);
        rq.left = rq.right + D(8); rq.right = rq.left + D(74);
        DrawButton(dc, rq, L"全部拒绝", FALSE, FALSE, ACT_DENY_ALL, 0);
    }
}

/*============================================================================
  封章校验页
============================================================================*/
static void RenderSealPage(HDC dc, RECT c)
{
    int gap = D(14);
    int top;
    DWORD items = 0, bad = 0, verified = 0;
    DWORD tFiles = 0, tCkAt = 0, tCkState = 0;
    ULONG st;
    wchar_t root[128] = L"", tRoot[80] = L"", ago[48];
    int i;

    st = ReadSealStatus(&items, &bad);
    ReadSealExtra(NULL, &verified, NULL, root, 128, NULL, 0);
    ReadTreeBrief(&tFiles, tRoot, 80, &tCkAt, &tCkState);

    top = c.top + D(58) + gShiftY;

    /*---------------- 四块信息 ----------------*/
    {
        int cw = (c.right - c.left - gap * 3) / 4;
        struct { const wchar_t* t; const wchar_t* v; COLORREF c; } tile[4];
        wchar_t v1[64], v2[64], v3[64], v4[96];
        wchar_t stamp2[32] = L"";

        if (st == 1)      wcsncpy_s(v1, 64, L"完好", _TRUNCATE);
        else if (st == 2) wcsncpy_s(v1, 64, L"异常", _TRUNCATE);
        else              wcsncpy_s(v1, 64, L"未建立", _TRUNCATE);

        if (tFiles) swprintf_s(v2, 64, L"%lu", tFiles);
        else        swprintf_s(v2, 64, L"%lu", items);

        if (tCkAt) { FmtStamp(stamp2, 32, tCkAt); wcsncpy_s(v3, 64, stamp2, _TRUNCATE); }
        else if (verified) { FmtStamp(stamp2, 32, verified); wcsncpy_s(v3, 64, stamp2, _TRUNCATE); }
        else wcsncpy_s(v3, 64, L"尚未校验", _TRUNCATE);

        if (bad) swprintf_s(v4, 96, L"%lu 项", bad);
        else     wcsncpy_s(v4, 96, L"0 项", _TRUNCATE);

        tile[0].t = L"封章状态";  tile[0].v = v1; tile[0].c = (st == 1) ? C_GREEN : (st == 2 ? C_RED : C_MUTED);
        tile[1].t = L"受保护文件"; tile[1].v = v2; tile[1].c = C_ACCENT;
        tile[2].t = L"最近检查";  tile[2].v = v3; tile[2].c = C_TEXT;
        tile[3].t = L"异常项";    tile[3].v = v4; tile[3].c = bad ? C_RED : C_GREEN;

        for (i = 0; i < 4; i++) {
            RECT cd = { c.left + i * (cw + gap), top, c.left + i * (cw + gap) + cw, top + D(96) };
            RECT rl = { cd.left + D(20), cd.top + D(14), cd.right - D(14), cd.top + D(38) };
            RECT rv = { cd.left + D(20), cd.top + D(40), cd.right - D(14), cd.top + D(86) };

            Card(dc, cd, D(12), FC(C_CARD), FC(C_BORDER), TRUE);
            Txt(dc, fSmall, FC(C_SUB), rl, tile[i].t, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            Txt(dc, fHero, FC(tile[i].c), rv, tile[i].v, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
    }

    /*---------------- 哈希值：只放值 ----------------*/
    {
        int y = top + D(96) + gap;
        RECT cd = { c.left, y, c.right, y + D(64) };
        RECT rv = { cd.left + D(22), cd.top + D(10), cd.right - D(22), cd.bottom - D(10) };
        const wchar_t* hv = tRoot[0] ? tRoot : (root[0] ? root : L"尚未建立");

        Card(dc, cd, D(12), FC(C_CARD), FC(C_BORDER), TRUE);
        Txt(dc, fMono, FC(tRoot[0] || root[0] ? C_TEXT : C_MUTED), rv, hv,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    /*---------------- 校验系统 ----------------*/
    {
        int y = top + D(96) + gap + D(64) + gap;
        int hh = c.bottom - D(4) - y;
        int cardH = D(196);
        if (hh < cardH) cardH = hh;
        if (cardH < D(196)) cardH = D(196);
        RECT rt, rseg, rdesc, rbtn, rres;
        RECT cd = { c.left, y, c.right, y + cardH };
        int segW = D(150);
        wchar_t res[200];
        BOOL running = (gVerProc != NULL);

        Card(dc, cd, D(12), FC(C_CARD), FC(C_BORDER), TRUE);
        rt.left = cd.left + D(22); rt.top = cd.top + D(14);
        rt.right = cd.right - D(22); rt.bottom = cd.top + D(42);
        Txt(dc, fBodyB, FC(C_TEXT), rt, L"校验系统", DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        {
            RECT big = { cd.left + D(22), cd.top + D(52),
                         cd.left + D(22) + segW * 2 + D(8), cd.top + D(52) + D(36) };
            FillRound(dc, big, D(8), FC(C_TRACK));
        }
        rseg.left = cd.left + D(22); rseg.top = cd.top + D(52);
        rseg.right = rseg.left + segW; rseg.bottom = rseg.top + D(36);
        {
            RECT r1 = rseg, r2 = rseg;
            r2.left = r1.right + D(8);
            r2.right = r2.left + segW;

            if (gSealTab == 0) Card(dc, r1, D(8), FC(C_CARD), FC(C_ACCENT), FALSE);
            else               Card(dc, r2, D(8), FC(C_CARD), FC(C_ACCENT), FALSE);

            Txt(dc, gSealTab == 0 ? fBodyB : fBody, gSealTab == 0 ? FC(C_ACCENT) : FC(C_SUB),
                r1, L"快速校验", DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            Txt(dc, gSealTab == 1 ? fBodyB : fBody, gSealTab == 1 ? FC(C_ACCENT) : FC(C_SUB),
                r2, L"完全校验", DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            AddHit(r1, ACT_VERIFY, -1);
            AddHit(r2, ACT_VERIFY, -1);
        }

        rdesc.left = cd.left + D(22); rdesc.top = cd.top + D(102);
        rdesc.right = cd.right - D(290); rdesc.bottom = cd.top + D(150);
        Txt(dc, fBody, FC(C_SUB), rdesc,
            gSealTab ? L"对所有系统文件进行检查，耗时可能较多"
                     : L"对系统关键位置进行检查，适合极速校验",
            DT_LEFT | DT_TOP | DT_WORDBREAK);

        rbtn.left = cd.right - D(222); rbtn.top = cd.top + D(100);
        rbtn.right = cd.right - D(22); rbtn.bottom = rbtn.top + D(42);
        if (running) {
            wchar_t prog[96];
            double t = (double)(gNow - gVerT0) / 1000.0;
            swprintf_s(prog, 96, L"校验中 %.0f 秒", t);
            DrawButton(dc, rbtn, prog, FALSE, FALSE, ACT_NONE, 0);
        } else {
            DrawButton(dc, rbtn, gSealTab ? L"开始完全校验" : L"开始快速校验", TRUE,
                       gHover >= 0 && gHits[gHover].act == ACT_VERIFY && gHits[gHover].param >= 0,
                       ACT_VERIFY, gSealTab);
        }

        rres.left = cd.left + D(22); rres.top = cd.top + D(158);
        rres.right = cd.right - D(22); rres.bottom = cd.bottom - D(14);
        if (running) {
            wcsncpy_s(res, 200, L"校验进行中…", _TRUNCATE);
        } else if (gVerDone == 0) {
            FmtAgo(ago, 48, tCkAt);
            swprintf_s(res, 200, L"上次校验成功 · %s", ago);
        } else if (gVerDone > 0) {
            swprintf_s(res, 200, L"上次校验失败（代码 %d）", gVerDone);
        } else {
            res[0] = 0;
        }
        if (res[0])
            Txt(dc, fSmall, FC(gVerDone > 0 ? C_RED : C_MUTED), rres, res,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }
}
/*============================================================================
  总渲染
============================================================================*/
static void Render(void)
{
    HDC dc = gDibDC;
    RECT full;
    HBRUSH br;
    int W, H;
    RECT content;
    double e;
    int navW;

    if (!dc) return;
    W = gW; H = gH;
    gHitCount = 0;
    gNow = GetTickCount64();

    /* 本帧动画量 */
    e = EaseIn(Prog(gPageT0, 250));
    gFade = e;
    gShiftY = (int)((1.0 - e) * D(18) + 0.5);
    gHoverA = (gHover >= 0) ? EaseStd(Prog(gHoverSince, 167)) : 0.0;
    gPressA = (gPress >= 0 && gNow - gPressSince < 120) ? 1.0 : 0.0;

    full.left = 0; full.top = 0; full.right = W; full.bottom = H;
    SelectClipRgn(dc, NULL);            /* 保险：恢复无裁剪，避免上一帧的裁剪区残留 */
    br = CreateSolidBrush(C_BG);
    FillRect(dc, &full, br);
    DeleteObject(br);

    RenderSidebar(dc, W, H);

    navW = NavW();
    content.left = navW + D(28);
    content.top = D(20);
    content.right = W - D(28);
    content.bottom = H - D(28);
    if (content.right - content.left < D(560)) content.right = content.left + D(560);

    switch (gPage) {
    case PG_CENTER:
        RenderHead(dc, content, L"防护中心", L"三种防护策略，切换立即生效");
        RenderCenter(dc, content);
        break;
    case PG_TOOLS:
        RenderHead(dc, content, L"防护日志", L"");
        RenderTools(dc, content);
        break;
    case PG_SEAL:
        RenderHead(dc, content, L"封章校验", L"");
        RenderSealPage(dc, content);
        break;
    case PG_TRUSTED:
        RenderHead(dc, content, L"可信进程", L"");
        RenderTrusted(dc, content);
        break;
    default:
        RenderHead(dc, content, L"首页", L"实时防护计数与待审批");
        RenderHome(dc, content);
        break;
    }

    /* 操作反馈：只在提示有效期内浮在右下角，不占固定位置 */
    if (gHint[0] && gNow < gHintUntil) {
        int maxW = (content.right - content.left) / 2;
        int tw = TxtW(dc, fSmall, gHint) + D(46);
        RECT f, tx;

        if (tw > maxW) tw = maxW;
        f.right = content.right;
        f.left = content.right - tw;
        f.bottom = H - D(16);
        f.top = f.bottom - D(34);
        Card(dc, f, D(10), FC(Mix(C_CARD, C_ACCENT, 0.06)),
             FC(Mix(C_BORDER, C_ACCENT, 0.35)), TRUE);

        tx = f; tx.left += D(14); tx.right -= D(14);
        Txt(dc, fSmall, FC(C_ACCENT), tx, gHint,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }
}

/*============================================================================
  动作
============================================================================*/
static void NavTo(int page)
{
    if (page == gPage) return;
    gPage = page;
    if (page == PG_HOME)        gNavSel = 0;
    else if (page == PG_CENTER) gNavSel = 1;
    else {
        gNavSel = 2;
        if (!gToolsOpen) { gToolsOpen = 1; gToolsT0 = GetTickCount64(); }
    }
    gPageT0 = GetTickCount64();
    gScroll = 0;
    if (page == PG_SEAL) gSealTab = 0;
    InvalidateRect(gHwnd, NULL, FALSE);
}

static void RunAction(int id)
{
    if (id < 0) return;
    switch (gHits[id].act) {
    case ACT_NAV: {
        int p = (int)gHits[id].param;
        if (p == 0 || p == 1)      NavTo(p);
        else if (p == 2)           NavTo(PG_TOOLS);
        else if (p == 3)           NavTo(PG_SEAL);
        else if (p == 4)           NavTo(PG_TRUSTED);
        break;
    }
    case ACT_TOOLS_TOGGLE:
        gToolsOpen = !gToolsOpen;
        gToolsT0 = GetTickCount64();
        InvalidateRect(gHwnd, NULL, FALSE);
        break;
    case ACT_SEALPAGE:  NavTo(PG_SEAL); break;
    case ACT_BACK:      NavTo(PG_TOOLS); break;
    case ACT_MAINT_IN:  MaintEnter(); break;
    case ACT_MAINT_OUT: MaintExit(); break;
    case ACT_SETMODE:   SetModeByUser((ULONG)gHits[id].param); break;
    case ACT_UNLOCK:
        if (gMaintOn) { SetHint(L"维护模式下服务已停，先退出维护再解锁"); break; }
        SetModeByUser(SBG_MODE_MAINTENANCE);
        break;
    case ACT_LOCKNOW:   SetModeByUser(SBG_MODE_SEALED); break;
    case ACT_VERIFY:
        if (gHits[id].param < 0) {                 /* 切页签 */
            gSealTab = (gSealTab == 0) ? 1 : 0;
            InvalidateRect(gHwnd, NULL, FALSE);
        } else {
            StartVerify(gHits[id].param);
        }
        break;
    case ACT_LOGFILE: {
        /* v2.91：服务日志真实落在 C:\SbgData\logs\（SbgService.c 的 PickLogDir）,
           安装目录那份 0 字节 SbgService.log 是 v2.82b 之前的残留。原来这里固定拼
           gDir\SbgService.log，点「日志」打开的是空文件——这就是"日志不会写"的真相。 */
        wchar_t p[MAX_PATH];

        _snwprintf_s(p, MAX_PATH, _TRUNCATE, L"C:\\SbgData\\logs\\SbgService.log");
        if (GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES)
            _snwprintf_s(p, MAX_PATH, _TRUNCATE, L"%s\\SbgService.log", gDir);
        ShellExecuteW(NULL, L"open", L"notepad.exe", p, NULL, SW_SHOWNORMAL);
        break;
    }
    case ACT_DIR:    ShellExecuteW(NULL, L"open", gDir, NULL, NULL, SW_SHOWNORMAL); break;
    case ACT_REFRESH:
        CollectItems();
        MaintLoad();
        SetHint(L"已刷新");
        break;
    case ACT_APPROVE:     DecideSlot(gHits[id].param, SBG_SLOT_APPROVED); break;
    case ACT_DENY:        DecideSlot(gHits[id].param, SBG_SLOT_DENIED); break;
    case ACT_APPROVE_ALL: DecideAll(SBG_SLOT_APPROVED); break;
    case ACT_DENY_ALL:    DecideAll(SBG_SLOT_DENIED); break;
    default: break;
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
  状态刷新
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

static BOOL Animating(void)
{
    if (Prog(gPageT0, 250) < 1.0) return TRUE;
    if (Prog(gToolsT0, 180) < 1.0) return TRUE;
    if (gHover >= 0 && Prog(gHoverSince, 167) < 1.0) return TRUE;
    if (gPress >= 0 && GetTickCount64() - gPressSince < 160) return TRUE;
    if (gNumT0 && Prog(gNumT0, 250) < 1.0) return TRUE;
    if (gVerProc) return TRUE;
    if (gBus && gBus->Stats.PendingCount) return TRUE;    /* 呼吸点 */
    if (gServiceUp && !gMaintOn) return TRUE;             /* 侧栏呼吸点 */
    if (gMaintOn) return TRUE;                            /* 维护倒计时每秒刷新 */
    return FALSE;
}

static void Tick(void)
{
    ULONGLONG h = 1469598103934665603ULL;
    ULONG mode;
    int i;
    ULONG v[4];

    if (!gBus && !gMaintOn) OpenBus();

    if (gBus) {
        LONG a = gBus->ServiceAlive;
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

    PollVerify();
    MaintLoad();
    CollectItems();
    BusWatchdog();
    mode = gBus ? gBus->Stats.Mode : 0xFFFFFFFF;

    /* 数字滚动：值变了才重新起一段 250ms */
    v[0] = gBus ? gBus->Stats.SealedBlocked : 0;
    v[1] = gBus ? gBus->Stats.TotalAllowed : 0;
    v[2] = gBus ? gBus->Stats.TotalDenied + gBus->Stats.TotalTimedOut : 0;
    v[3] = gBus ? gBus->Stats.TrustedPids : 0;
    for (i = 0; i < 4; i++) {
        if ((int)v[i] != gNumTo[i]) {
            gNumFrom[i] = TweenedNum(i);
            gNumTo[i] = (int)v[i];
            gNumT0 = GetTickCount64();
        }
    }

    h = Fnv1(h, mode);
    h = Fnv1(h, gServiceUp ? 1 : 0);
    h = Fnv1(h, (ULONGLONG)gViewCount);
    h = Fnv1(h, (ULONGLONG)(gScroll + 1000));
    h = Fnv1(h, (ULONGLONG)(gPage * 31 + gSealTab));
    h = Fnv1(h, (ULONGLONG)(gToolsOpen ? 1 : 0));
    h = Fnv1(h, (ULONGLONG)(gTrustCount + 1));
    h = Fnv1(h, (ULONGLONG)(gMaintOn ? 3 : 0));
    h = Fnv1(h, (ULONGLONG)gMaintRemain);
    h = Fnv1(h, (ULONGLONG)(gVerProc ? 5 : 0));
    h = Fnv1(h, (ULONGLONG)(gVerDone + 9));
    h = Fnv1(h, (ULONGLONG)gW);
    h = Fnv1(h, (ULONGLONG)gH);
    if (gBus) {
        h = Fnv1(h, gBus->Stats.TotalDenied);
        h = Fnv1(h, gBus->Stats.TotalAllowed);
        h = Fnv1(h, gBus->Stats.TotalTimedOut);
        h = Fnv1(h, gBus->Stats.PendingCount);
        h = Fnv1(h, gBus->Stats.SealedBlocked);
        h = Fnv1(h, gBus->Stats.TrustedPids);
    }
    {
        DWORD si = 0, sb = 0, lv = 0, va = 0, tf = 0, tAt = 0, tSt = 0;
        wchar_t tr[80] = L"";
        h = Fnv1(h, (ULONGLONG)ReadSealStatus(&si, &sb));
        ReadSealExtra(&lv, &va, NULL, NULL, 0, NULL, 0);
        h = Fnv1(h, (ULONGLONG)sb * 131 + lv);
        h = Fnv1(h, (ULONGLONG)va / 60);
        ReadTreeBrief(&tf, tr, 80, &tAt, &tSt);
        h = Fnv1(h, (ULONGLONG)tSt * 137 + tf);
        h = Fnv1(h, (ULONGLONG)tAt / 60);
        for (i = 0; i < 8 && tr[i]; i++) h = Fnv1(h, (ULONGLONG)tr[i]);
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
        MakeFonts2();

        GetModuleFileNameW(NULL, gDir, MAX_PATH);
        {
            wchar_t* p = wcsrchr(gDir, L'\\');
            if (p) *p = 0;
        }
        LoadPaths();
        OpenBus();
        MaintLoad();
        SetTimer(h, TIMER_TICK, 1000, NULL);
        SetTimer(h, TIMER_ANIM, 30, NULL);
        return 0;
    }

    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        {
            RECT rc = ps.rcPaint;
            if (rc.right <= rc.left || rc.bottom <= rc.top) GetClientRect(h, &rc);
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
        else if (wp == TIMER_ANIM) {
            if (Animating()) InvalidateRect(h, NULL, FALSE);
        }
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
        MakeFonts2();
        SetWindowPos(h, NULL, r->left, r->top, r->right - r->left, r->bottom - r->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        InvalidateRect(h, NULL, FALSE);
        return 0;
    }

    case WM_GETMINMAXINFO: {
        MINMAXINFO* mm = (MINMAXINFO*)lp;
        mm->ptMinTrackSize.x = D(900);
        mm->ptMinTrackSize.y = D(620);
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
            gHoverSince = GetTickCount64();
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
        gPressSince = GetTickCount64();
        InvalidateRect(h, NULL, FALSE);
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
        InvalidateRect(h, NULL, FALSE);
        return 0;
    }

    case WM_MOUSEWHEEL: {
        int delta = GET_WHEEL_DELTA_WPARAM(wp);
        gScroll -= (delta / WHEEL_DELTA) * D(72);
        if (gScroll < 0) gScroll = 0;
        InvalidateRect(h, NULL, FALSE);
        return 0;
    }

    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) { DestroyWindow(h); return 0; }
        if (wp == VK_F5) { CollectItems(); MaintLoad(); SetHint(L"已刷新"); return 0; }
        if (wp == VK_LEFT || wp == VK_RIGHT) {
            int p = gPage;
            if (wp == VK_LEFT && p > 0) p--;
            if (wp == VK_RIGHT && p < 2) p++;
            NavTo(p);
            return 0;
        }
        if (wp == VK_BACK && gPage == PG_SEAL) { NavTo(PG_TOOLS); return 0; }
        return 0;

    case WM_DESTROY:
        KillTimer(h, TIMER_TICK);
        KillTimer(h, TIMER_ANIM);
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

    /* 每显示器 DPI 感知：125%/150% 下文字不再被系统整窗拉伸变糊 */
    {
        typedef BOOL (WINAPI* PFN_SetCtx)(DPI_AWARENESS_CONTEXT);
        HMODULE u = GetModuleHandleW(L"user32.dll");
        PFN_SetCtx f = u ? (PFN_SetCtx)(void*)GetProcAddress(u, "SetProcessDpiAwarenessContext") : NULL;
        if (!f || !f(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)) SetProcessDPIAware();
    }

    {
        HANDLE mtx = CreateMutexW(NULL, TRUE, L"Global\\SbgPanel_v28");
        if (mtx && GetLastError() == ERROR_ALREADY_EXISTS) {
            HWND old = FindWindowW(L"SbgPanelWnd", NULL);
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
    wc.hbrBackground = NULL;
    icon = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(IDI_SBGAPP), IMAGE_ICON, 0, 0,
                             LR_DEFAULTSIZE | LR_SHARED);
    if (!icon) icon = LoadIcon(NULL, IDI_SHIELD);   /* 资源缺失时退回系统盾牌 */
    wc.hIcon = icon;
    wc.hIconSm = icon;
    if (!RegisterClassExW(&wc)) return 1;

    gHwnd = CreateWindowExW(WS_EX_APPWINDOW, wc.lpszClassName,
                            L"系统基线保护器 · 控制面板",
                            WS_OVERLAPPEDWINDOW,
                            CW_USEDEFAULT, CW_USEDEFAULT, 1180, 800,
                            NULL, NULL, inst, NULL);
    if (!gHwnd) return 1;

    {
        HMONITOR mon = MonitorFromWindow(gHwnd, MONITOR_DEFAULTTOPRIMARY);
        MONITORINFO mi;
        int ww, wh;

        mi.cbSize = sizeof(mi);
        gDpi = (int)GetDpiForWindow(gHwnd);
        if (gDpi <= 0) gDpi = 96;
        MakeFonts();
        MakeFonts2();

        if (!GetMonitorInfoW(mon, &mi)) {
            mi.rcWork.left = 0; mi.rcWork.top = 0;
            mi.rcWork.right = GetSystemMetrics(SM_CXSCREEN);
            mi.rcWork.bottom = GetSystemMetrics(SM_CYSCREEN);
        }
        ww = D(1180);
        wh = D(800);
        if (ww > (mi.rcWork.right - mi.rcWork.left) * 90 / 100)
            ww = (mi.rcWork.right - mi.rcWork.left) * 90 / 100;
        if (wh > (mi.rcWork.bottom - mi.rcWork.top) * 92 / 100)
            wh = (mi.rcWork.bottom - mi.rcWork.top) * 92 / 100;
        if (ww < D(900)) ww = D(900);
        if (wh < D(620)) wh = D(620);

        SetWindowPos(gHwnd, NULL,
                     mi.rcWork.left + (mi.rcWork.right - mi.rcWork.left - ww) / 2,
                     mi.rcWork.top + (mi.rcWork.bottom - mi.rcWork.top - wh) / 2,
                     ww, wh, SWP_NOZORDER | SWP_NOACTIVATE);
    }

    /* 标题栏跟随 Fluent 浅色（Win11 生效，Win10 返回失败不影响） */
    {
        BOOL dark = FALSE;
        COLORREF cap = RGB(250, 251, 253), txt = RGB(28, 32, 38);
        DwmSetWindowAttribute(gHwnd, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark));
        DwmSetWindowAttribute(gHwnd, 35 /*DWMWA_CAPTION_COLOR*/, &cap, sizeof(cap));
        DwmSetWindowAttribute(gHwnd, 36 /*DWMWA_TEXT_COLOR*/, &txt, sizeof(txt));
    }

    ShowWindow(gHwnd, show ? show : SW_SHOWNORMAL);
    UpdateWindow(gHwnd);

    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return 0;
}