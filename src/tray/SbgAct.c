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
#include <stdio.h>
#include <wchar.h>

#define SBG_ACT_TAG  0x53424741u   /* 'SBGA' */
#define SBG_TRAY_CLS L"SbgTrayWnd"

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmd, int show)
{
    COPYDATASTRUCT cds;
    HWND hwnd = NULL;
    int i;
    size_t len;
    DWORD_PTR res = 0;

    UNREFERENCED_PARAMETER(inst);
    UNREFERENCED_PARAMETER(prev);
    UNREFERENCED_PARAMETER(cmd);
    UNREFERENCED_PARAMETER(show);

    if (!cmd || _wcsnicmp(cmd, L"sbgctl:", 7) != 0) return 2;

    /* 托盘可能正在启动（登录后一两秒），最多等 3 秒 */
    for (i = 0; i < 30; i++) {
        hwnd = FindWindowW(SBG_TRAY_CLS, NULL);
        if (hwnd) break;
        Sleep(100);
    }
    if (!hwnd) return 4;

    len = wcslen(cmd);
    if (len > 240) len = 240;               /* 协议串本来就短，截断防御 */

    cds.dwData = SBG_ACT_TAG;
    cds.cbData = (DWORD)((len + 1) * sizeof(wchar_t));
    cds.lpData = (PVOID)cmd;

    if (!SendMessageTimeoutW(hwnd, WM_COPYDATA, 0, (LPARAM)&cds,
                             SMTO_ABORTIFHUNG | SMTO_BLOCK, 3000, &res))
        return 5;

    return 0;
}
