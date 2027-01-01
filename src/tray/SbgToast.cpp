/*============================================================================
  SbgToast.cpp  -  系统通知（App Notification / toast）实现层

  见 SbgToast.h 顶部的机制说明。这里只做三件事：
    1) Initialize：注册 AUMID（HKCU）+ sbgctl 协议（HKLM）+ 开始菜单快捷方式（带
       AppUserModelID 与存根 ToastActivatorCLSID）；
    2) Show：按需拼 `<toast>` XML —— 有按钮就加 <actions>，按钮全部用
       activationType="protocol"，点下去由 Shell 拉起 SbgAct.exe；
    3) 任何一步失败都返回 FALSE，让托盘退回 Shell_NotifyIcon 气泡（宁可少
       两个按钮，也不能"什么都不显示"）。

  为什么不走 COM 激活器（官方"首选"方案）：
    COM 激活器要注册 LocalServer32、实现 INotificationActivationCallback、还要
    处理 -ToastActivated 命令行分支与 COM 生存期，对一个 Self 用的基线保护器
    来说成本远大于收益。官方文档里"无 COM / 存根 CLSID"是明确的替代方案，
    Actions 依然受支持，只是不支持输入框与进程内激活——我们正好只用按钮。
============================================================================*/
#include <windows.h>
#include <unknwn.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <propkey.h>
#include <propvarutil.h>

#include <string>

#include <winrt/base.h>
#include <winrt/Windows.Data.Xml.Dom.h>
#include <winrt/Windows.UI.Notifications.h>

#include "SbgToast.h"

using winrt::Windows::Data::Xml::Dom::XmlDocument;
using winrt::Windows::UI::Notifications::ToastNotification;
using winrt::Windows::UI::Notifications::ToastNotificationManager;

static const wchar_t* kAumid = L"SbgBaselineGuard.Tray";
/* 存根 CLSID：只写进快捷方式，不注册任何 COM 服务器。
   官方文档要求"未打包应用"必须给快捷方式指定一个 ToastActivatorCLSID，
   这样通知才会留在操作中心并且可用协议激活。 */
static const wchar_t* kClsid = L"{9C7B2E51-2F4A-4C6E-8D3B-6A1C5E0F7B42}";

static bool gInit = false;

/*--------------------------- 小工具 --------------------------------------*/
static std::wstring Esc(const wchar_t* s)
{
    std::wstring o;
    if (!s) return o;
    for (; *s; ++s) {
        switch (*s) {
        case L'&':  o += L"&amp;";  break;
        case L'<':  o += L"&lt;";   break;
        case L'>':  o += L"&gt;";   break;
        case L'"':  o += L"&quot;"; break;
        case L'\'': o += L"&apos;"; break;
        default:    o += *s;        break;
        }
    }
    return o;
}

static bool WriteReg(HKEY root, const wchar_t* sub, const wchar_t* name, const wchar_t* val)
{
    HKEY k = NULL;
    LONG r;
    DWORD bytes;

    if (RegCreateKeyExW(root, sub, 0, NULL, REG_OPTION_NON_VOLATILE,
                        KEY_SET_VALUE, NULL, &k, NULL) != ERROR_SUCCESS)
        return false;
    bytes = (DWORD)((wcslen(val) + 1) * sizeof(wchar_t));
    r = RegSetValueExW(k, name ? name : L"", 0, REG_SZ, (const BYTE*)val, bytes);
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
}

/* 开始菜单快捷方式：AUMID 与存根 CLSID 都挂在快捷方式上 */
static bool MakeShortcut(const wchar_t* lnkPath, const wchar_t* trayExe)
{
    IShellLinkW* link = NULL;
    IPropertyStore* ps = NULL;
    IPersistFile* pf = NULL;
    bool ok = false;

    if (FAILED(CoCreateInstance(CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER,
                                IID_PPV_ARGS(&link))))
        return false;

    link->SetPath(trayExe);
    link->SetArguments(L"");
    link->SetDescription(L"系统基线保护器");

    if (SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&ps)))) {
        PROPVARIANT pv;
        bool wrote = true;

        PropVariantInit(&pv);
        if (SUCCEEDED(InitPropVariantFromString(kAumid, &pv))) {
            wrote = SUCCEEDED(ps->SetValue(PKEY_AppUserModel_ID, pv)) && wrote;
            PropVariantClear(&pv);
        } else {
            wrote = false;
        }

        PropVariantInit(&pv);
        {
            CLSID clsid;
            if (SUCCEEDED(CLSIDFromString(kClsid, &clsid)) &&
                SUCCEEDED(InitPropVariantFromCLSID(clsid, &pv))) {
                wrote = SUCCEEDED(ps->SetValue(PKEY_AppUserModel_ToastActivatorCLSID, pv)) && wrote;
                PropVariantClear(&pv);
            } else {
                wrote = false;
            }
        }

        ok = wrote && SUCCEEDED(ps->Commit());
        ps->Release();
    }

    if (ok && SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&pf)))) {
        ok = SUCCEEDED(pf->Save(lnkPath, TRUE));
        pf->Release();
    } else if (ok) {
        ok = false;
    }

    link->Release();
    return ok;
}

/*--------------------------- 对外接口 ------------------------------------*/
extern "C" BOOL SbgToastInit(const wchar_t* trayExe, const wchar_t* actExe)
{
    wchar_t appdata[MAX_PATH];
    wchar_t lnk[MAX_PATH * 2];
    wchar_t cmd[MAX_PATH * 2 + 32];
    DWORD n;
    bool ok = true;

    if (!trayExe || !actExe || !actExe[0]) return FALSE;

    /* WinRT 组件激活前必须初始化套间。托盘是 GUI 线程，用 MTA 即可；
       已被别处初始化成 STA 时会抛 RPC_E_CHANGED_MODE，这种情况继续走，
       后面的 CreateToastNotifier 仍然可用。 */
    try {
        winrt::init_apartment(winrt::apartment_type::multi_threaded);
    } catch (...) {
    }

    /* 1) AUMID：没有这一项，CreateToastNotifier 会直接 NoIdentity，什么都不显示 */
    ok = WriteReg(HKEY_CURRENT_USER, L"Software\\Classes\\AppUserModelId\\SbgBaselineGuard.Tray",
                  L"DisplayName", L"系统基线保护器") && ok;

    /* 2) 协议：点按钮后 Shell 拉起 SbgAct.exe，把 sbgctl:allow/<id> 当唯一参数传进去。
          SbgAct.exe 是非提权的（托盘本身是提权进程，直接注册托盘会被 UAC 拦一下，
          弹一次同意框就毁了"顺手点一下"的体验）。

          v2.82（Gemini P2-12）：协议原来写在 HKCU\Software\Classes，等于把这个
          URL 交给该账户自己定义 —— 普通用户（或恶意脚本）可以改写
          HKCU\...\sbgctl\shell\open\command，之后任何一条 sbgctl: 链接都会拉起
          它指定的程序。托盘侧现在已按"发送方映像必须是安装目录里的 SbgAct.exe"
          拒掉伪造批准（P0-1），但"用户点按钮却被自己账户里的劫持项带去跑别的
          程序"本身就不该发生。改注册到 HKLM\Software\Classes（机器级、要管理员），
          并顺手删掉旧版留在 HKCU 里的同名项 —— Windows 查 Classes 时 HKCU 优先于
          HKLM，不删就白改。托盘是提权进程，写 HKLM 没有障碍；万一写失败（非提权
          运行）才退回 HKCU，宁可保留旧行为，也不能让通知按钮整体失效。 */
    _snwprintf_s(cmd, ARRAYSIZE(cmd), _TRUNCATE, L"\"%s\" \"%%1\"", actExe);
    {
        bool hklm = true;
        hklm = WriteReg(HKEY_LOCAL_MACHINE, L"Software\\Classes\\sbgctl", L"",
                        L"URL:SbgBaselineGuard Protocol") && hklm;
        hklm = WriteReg(HKEY_LOCAL_MACHINE, L"Software\\Classes\\sbgctl",
                        L"URL Protocol", L"") && hklm;
        hklm = WriteReg(HKEY_LOCAL_MACHINE, L"Software\\Classes\\sbgctl\\shell\\open\\command",
                        L"", cmd) && hklm;
        if (hklm) {
            /* 清掉旧版写进用户配置单元的影子项，否则它会盖住 HKLM 的新值 */
            RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\sbgctl");
        } else {
            ok = WriteReg(HKEY_CURRENT_USER, L"Software\\Classes\\sbgctl", L"",
                          L"URL:SbgBaselineGuard Protocol") && ok;
            ok = WriteReg(HKEY_CURRENT_USER, L"Software\\Classes\\sbgctl",
                          L"URL Protocol", L"") && ok;
            ok = WriteReg(HKEY_CURRENT_USER, L"Software\\Classes\\sbgctl\\shell\\open\\command",
                          L"", cmd) && ok;
        }
    }

    /* 3) 开始菜单快捷方式（带 AUMID + 存根 CLSID）。只建一次；已存在就不动，
          避免每次登录都去改用户的开始菜单。 */
    n = GetEnvironmentVariableW(L"APPDATA", appdata, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        _snwprintf_s(lnk, ARRAYSIZE(lnk), _TRUNCATE,
                     L"%s\\Microsoft\\Windows\\Start Menu\\Programs\\系统基线保护器.lnk", appdata);
        if (GetFileAttributesW(lnk) == INVALID_FILE_ATTRIBUTES)
            MakeShortcut(lnk, trayExe);   /* 失败不算致命：注册表 AUMID 通常也够用 */
    }

    gInit = true;
    return ok ? TRUE : FALSE;
}

extern "C" BOOL SbgToastShow(const wchar_t* title, const wchar_t* body,
                             const wchar_t* launch,
                             const wchar_t* allow, const wchar_t* deny)
{
    std::wstring xml;

    if (!gInit) return FALSE;
    if (!title) title = L"系统基线保护器";
    if (!body) body = L"";

    try {
        xml = L"<toast";
        if (launch && launch[0])
            xml += L" activationType=\"protocol\" launch=\"" + Esc(launch) + L"\"";
        xml += L" duration=\"long\"><visual><binding template=\"ToastGeneric\"><text>";
        xml += Esc(title);
        xml += L"</text><text>";
        xml += Esc(body);
        xml += L"</text></binding></visual>";

        if (allow && deny && allow[0] && deny[0]) {
            xml += L"<actions>";
            xml += L"<action content=\"允许\" arguments=\"" + Esc(allow) + L"\" activationType=\"protocol\"/>";
            xml += L"<action content=\"阻止\" arguments=\"" + Esc(deny) + L"\" activationType=\"protocol\"/>";
            xml += L"</actions>";
        }
        xml += L"<audio silent=\"true\"/></toast>";

        XmlDocument doc;
        doc.LoadXml(xml);
        ToastNotification toast(doc);
        ToastNotificationManager::CreateToastNotifier(kAumid).Show(toast);
        return TRUE;
    } catch (...) {
        return FALSE;
    }
}
