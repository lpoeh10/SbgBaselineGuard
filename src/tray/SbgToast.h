/*============================================================================
  SbgToast.h  -  系统基线保护器 · 系统通知（toast）封装

  为什么单独拆一个 C++ 文件：
    Windows 的系统通知要带按钮，只能发 toast（App Notification）。托盘气泡
    Shell_NotifyIcon/NIF_INFO 结构体里根本没有"按钮"这个成员，官方文档明确
    只能"点整条气泡"。而未打包的 Win32 桌面程序发 toast 需要两步：
      1) 注册 AppUserModelID（HKCU\Software\Classes\AppUserModelId\<id>）
         并让开始菜单快捷方式带上同一个 AUMID 与存储的 ToastActivatorCLSID；
      2) 按钮只能用 activationType="protocol" 激活，也就是点按钮后由 Shell
         拉起一个已注册的 URL 协议（本程序是 sbgctl:allow/<id>）。
    toast 的 WinRT 接口在 C 里没法直接调（Windows.UI.Notifications 是
    WinRT 组件），所以这层放在 SbgToast.cpp，用 C++/WinRT 实现，对外只暴露
    两个 extern "C" 函数，托盘主体仍然是纯 C。
============================================================================*/
#ifndef _SBG_TOAST_H_
#define _SBG_TOAST_H_

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 注册 AUMID / 协议 / 开始菜单快捷方式。trayExe = 托盘自身路径（快捷方式指向它），
   actExe = 协议激活转发器（SbgAct.exe，非提权，点按钮时由 Shell 拉起它）。
   成功返回 TRUE；失败返回 FALSE，调用方应退回气泡通知。 */
BOOL SbgToastInit(const wchar_t* trayExe, const wchar_t* actExe);

/* 发一条系统通知。
   title  : 标题（一般是"系统基线保护器"）
   body   : 正文（"X 尝试写入 Y，已阻止。" 或 "X 尝试写入 Y，是否允许？"）
   launch : 点整条通知时激活的协议串，可为 NULL（如 "sbgctl:open"）
   allow  : 非 NULL 时出现"允许"按钮，值为该按钮的协议串（"sbgctl:allow/<id>"）
   deny   : 同上，"阻止"按钮
   成功返回 TRUE；任何失败（通知被系统关闭、AUMID 未生效等）返回 FALSE。 */
BOOL SbgToastShow(const wchar_t* title, const wchar_t* body,
                  const wchar_t* launch,
                  const wchar_t* allow, const wchar_t* deny);

#ifdef __cplusplus
}
#endif

#endif /* _SBG_TOAST_H_ */
