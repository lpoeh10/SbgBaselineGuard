/*============================================================================
  SbgAct.c  -  系统通知按钮的协议激活转发器

  为什么需要它：
    Windows 的 toast 按钮只能用协议激活（activationType="protocol"）。点"允许"
    时 Shell 会按注册表 HKCU\Software\Classes\sbgctl 里的命令行拉起一个进程。
    如果直接指向 SbgTray.exe，托盘是 requireAdministrator 清单，点一次按钮就弹
    一次 UAC —— 那不叫通知，那叫折磨。所以这里放一个 asInvoker 的小转发器：
    它只做"把 sbgctl:xxx 原样交给已经在跑的托盘"，不读写任何受保护位置。

  唯一入口是命令行唯一参数（协议 URI），例如：
      sbgctl:allow/1844674407370955161
      sbgctl:deny/1844674407370955161
      sbgctl:open
  URI 通过 WM_COPYDATA 交给托盘窗口（托盘侧已 ChangeWindowMessageFilterEx
  放行 WM_COPYDATA，否则中等完整性进程发不进提权进程）。托盘不在就直接退出，
  不重试、不拉新托盘（托盘由登录计划任务负责）。
============================================================================*/
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <wchar.h>

#define SBG_ACT_TAG  0x53424741u   /* 'SBGA' */
#define SBG_TRAY_CLS L"SbgTrayWnd"

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmd, int show)
{
    COPYDATASTRUCT cds;
    HWND hwnd = NULL;
    HWND me = NULL;
    WNDCLASSW wc;
    int i;
    size_t len;
    DWORD_PTR res = 0;
    /* v2.82b（N10）：**必须**用 CommandLineToArgvW 取参数，不能直接用 wWinMain 的
       lpCmdLine。协议激活时 Shell 按注册表模板 `"...\SbgAct.exe" "%1"` 组命令行，
       lpCmdLine 里那两个引号是**字面字符**（GetCommandLine 的原始尾部），于是
       传进来的是 `"sbgctl:open"` 而不是 `sbgctl:open`；旧代码拿它跟 L"sbgctl:"
       比前 7 个字符，永远不等，直接 return 2 —— 结果是"通知里的按钮点了没反应"，
       而手敲 SbgAct.exe sbgctl:open 却正常。VM 实测：协议拉起时退出码 2，
       直接调用退出码 0。 */
    int argc = 0;
    LPWSTR* argv;
    wchar_t uriBuf[260];
    const wchar_t* uri = NULL;

    UNREFERENCED_PARAMETER(prev);
    UNREFERENCED_PARAMETER(cmd);
    UNREFERENCED_PARAMETER(show);

    argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv) {
        if (argc >= 2 && argv[1] && argv[1][0]) {
            wcsncpy_s(uriBuf, ARRAYSIZE(uriBuf), argv[1], _TRUNCATE);
            uri = uriBuf;
        }
        LocalFree(argv);
    }
    if (!uri || _wcsnicmp(uri, L"sbgctl:", 7) != 0) return 2;

    /* v2.82（G5）：本转发器必须**带上自己的窗口句柄**才能发这条消息。
       托盘侧原来只校验一个公开的固定魔数（0x53424741），于是任何同会话的
       低权限进程都能照抄一条 `WM_COPYDATA(sbgctl:allow/<id>)`，让托盘
       "替用户点了允许"——配上当时总线给 AU 的读权限（能读到待批 Id），
       就构成一条完整的静默自批链。
       现在托盘要拿 wParam 当发送方窗口，用它反查 PID -> 映像路径，
       要求必须是我们安装目录里的 SbgAct.exe。所以在这里先建一个
       message-only 窗口，把它的句柄当 wParam 发出去。
       不需要消息循环：窗口只是身份的载体，进程一秒内就退出了。 */
    ZeroMemory(&wc, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = inst;
    wc.lpszClassName = L"SbgActWnd";
    RegisterClassW(&wc);
    me = CreateWindowExW(0, L"SbgActWnd", L"", 0, 0, 0, 0, 0,
                         HWND_MESSAGE, NULL, inst, NULL);

    /* 托盘可能正在启动（登录后一两秒），最多等 3 秒 */
    for (i = 0; i < 30; i++) {
        hwnd = FindWindowW(SBG_TRAY_CLS, NULL);
        if (hwnd) break;
        Sleep(100);
    }
    if (!hwnd) { if (me) DestroyWindow(me); return 4; }

    len = wcslen(uri);
    if (len > 240) len = 240;               /* 协议串本来就短，截断防御 */

    cds.dwData = SBG_ACT_TAG;
    cds.cbData = (DWORD)((len + 1) * sizeof(wchar_t));
    cds.lpData = (PVOID)uri;

    if (!SendMessageTimeoutW(hwnd, WM_COPYDATA, (WPARAM)me, (LPARAM)&cds,
                             SMTO_ABORTIFHUNG | SMTO_BLOCK, 3000, &res)) {
        if (me) DestroyWindow(me);
        return 5;
    }

    if (me) DestroyWindow(me);
    return 0;
}
