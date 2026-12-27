# 系统基线保护器 · SbgBaselineGuard

一个把 **macOS SSV / SIP 语义**搬到 Windows 上的系统基线完整性保护器。

它不试图当杀毒软件，只做一件事：**让 Windows 本体（系统目录、引导卷、启动配置）在正常使用中不被改动**——包括被用户自己、被第三方软件、被提权后的脚本改动。改动要走审批、维护或解锁流程，而不是悄悄发生。

> 定位：个人开发者作品，对标 macOS「系统卷密封 + 按需解锁」的思路。**不替代杀毒 / EDR**，见文末「明确不覆盖的范围」。

---

## 它解决什么问题

Windows 没有 macOS 那种「系统卷只读 + 封条校验」的机制。任何拿到管理员权限的进程都能改 `System32`、改引导配置、改启动项，事后很难判断"这是官方更新还是被植入"。

本项目用 **minifilter 内核驱动**在文件系统层模拟这套语义：

- 受保护目录按**只读介质**对待：可读、可执行，写入 / 删除 / 改名 / 改权限当场失败（`STATUS_MEDIA_WRITE_PROTECTED`，用户态看到"错误 19 介质受写入保护"）。
- 是否放行不只看"谁在写"，还要看**写入者镜像的签名**：只有微软 / 厂商官方签名（且在内置维护宿主名单里）的进程才被允许动系统文件。
- 引导卷（ESP，FAT32）单独走一条拦截通道，**密封模式下零豁免**——不管官方还是第三方，一律拒绝写入。
- 注册表侧的引导配置（BCD）同样纳入保护。
- 一整棵受保护目录树用**分层默克尔树**做基线：开机只校验根级摘要，运行时按需逐层下钻，把校验成本后置到更新 / 维护阶段，避免开机变慢。

## 四种模式

| 模式 | 值 | 行为 |
|---|---|---|
| 审批 | 0 | 非可信写入挂起，等用户裁决 |
| 维护 | 1 | 放行官方维护动作，记录其余 |
| 审计 | 2 | 只记录不拦截（观察期用） |
| **密封** | 3 | 非可信写入**立即拒绝**，返回错误 19 |

切换：`SbgCli.exe mode 0|1|2|3`（或 `mode normal|maint|audit|sealed`），重启后保持。

## 组成

| 组件 | 作用 |
|---|---|
| `SbgFilter.sys` | 内核 minifilter，altitude `389980`，挂在 NTFS / FAT / exFAT 卷上 |
| `SbgService.exe` | 用户态中枢：审批队列、超时、白名单、配置持久化、与驱动双向 IOCTL |
| `SbgPanel.exe` | 桌面控制面板（模式切换、事件流、白名单、封章状态） |
| `SbgTray.exe` | 托盘常驻与通知 |
| `SbgCli.exe` | 命令行：`mode` / `cache` / `serving` / `whitelist` 等 |
| `SbgAct.exe` / `SbgMsg.dll` | 通知激活与消息资源 |

设计上**不注册 Windows 安全中心（WSC）**，不冒充杀软；服务启动类型固定 `START_TYPE = 1`（system），随内核驱动一起在开机早期生效。

## 安装

单文件安装器，双击即可（自动提权、投放组件、注册驱动与服务、导入自签证书、配置缓存重定向）：

```
SbgBaselineGuard-Setup-2.80a.exe
```

静默安装：

```
SbgBaselineGuard-Setup-2.80a.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

**前置条件**

- Windows 10 / 11 x64（实测 Win10 19045、Win11 25H2 26200）
- 已开启**测试签名模式**：`bcdedit /set testsigning on` 后重启（安装器会检测并提示）
- **Secure Boot 必须关闭**（测试签名与 Secure Boot 互斥）

安装目录：`C:\Program Files\SbgBaselineGuard`；归档与缓存区：`C:\SbgData`。

## 卸载

从「设置 → 应用 → 系统基线保护器」卸载即可。

> 若直接用 `unins000.exe`：密封模式下卸载器写自己的进度文件会被拦（错误 19）。安装器已把卸载入口重定向到 `_payload\install\uninst.cmd`，它会先切审计模式再调真正的卸载器。

卸载会清理：驱动与服务、系统目录中的 `.sys`、自签证书（Root + TrustedPublisher）、计划任务、事件日志源、开始菜单，并把 `TEMP` / `TMP` 还原成系统默认值。`C:\SbgData` 默认保留（加 `-PurgeData` 一并删除）。

## 从源码构建

需要 Visual Studio（WDK 用于驱动）+ Inno Setup 7：

```powershell
# 编译驱动与用户态组件，自签
powershell -ExecutionPolicy Bypass -File build\build_all.ps1
powershell -ExecutionPolicy Bypass -File install\sign.ps1

# 打单文件安装包
"C:\Program Files (x86)\Inno Setup 7\ISCC.exe" install\sbgsetup.iss
```

产物在 `dist\`。

## 已验证

在 Win10 19045 虚拟机（单 ESP 双系统、VT-x 关闭、测试签名开启）上实测：

- 密封模式下第三方程序写 `System32` / 安装目录：返回错误 19，文件未被改动
- 官方签名维护进程（`TrustedInstaller`、`dism`、`sfc` 等）在维护名单内正常通过
- 密封态**升级安装**：安装器先自动切审计、装完精确恢复原模式
- 密封态**卸载**：入口脚本先解锁，卸载后目录 / 驱动 / 服务 / 证书 / 计划任务零残留，`TEMP` 已还原
- 引导卷（FAT32 ESP）在密封模式下拒绝一切写入

## 明确不覆盖的范围

这一条很重要，直接决定你能不能用它防什么：

1. **裸扇区 / MBR 写入防不住。** 本项目是**文件系统层**（minifilter）的保护。像 MEMZ（彩虹猫）那样直接用 `\\.\PhysicalDrive0` 往 LBA 0 写引导代码的样本，IRP 直接打到磁盘驱动，**不经过卷设备，fltmgr 不会把请求分派给任何 minifilter**——无论 altitude 多高。实测确认：密封模式下彩虹猫仍能改写 MBR。这类威胁要靠磁盘类过滤驱动（挂在 `partmgr` 之下）、UEFI Secure Boot + GPT、或 BitLocker 来挡。
2. **不保护用户数据。** 只保护系统本体（`System32`、引导卷、BCD、系统级目录树），不保护文档、桌面、第三方应用目录。
3. **不替代杀毒 / EDR。** 没有病毒特征库、没有行为引擎、不做网络拦截。
4. **需要测试签名。** 驱动使用开发者自签证书，因此必须关闭 Secure Boot、开启 testsigning——这本身就是安全性的折损。生产环境应由具备 EV 证书的开发者重新签名后分发。

## 许可

源码公开，供学习、审计、二次开发。自签证书仅供测试；如需正式分发，请自行申请代码签名证书重新签名。

## 反馈

欢迎提 Issue。特别希望有人接手**驱动重新签名与打包**（个人开发者无力承担 EV 证书成本），以及在真实硬件上做更广的回归。
