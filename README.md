# 系统基线保护器 · SbgBaselineGuard

**v1.0 Beta**（内部测试构建 v2.80a）

一个把 **macOS SSV / SIP 语义**搬到 Windows 上的系统基线完整性保护器。

它不试图当杀毒软件，只做一件事：**让 Windows 本体（系统目录、引导卷、启动配置）在正常使用中不被改动**——包括被用户自己、被第三方软件、被提权后的脚本改动。改动要走审批、维护或解锁流程，而不是悄悄发生。

> 关于版本号：内部开发迭代到 **v2.80a**（`SbgCli.exe`、驱动与安装包内部标识仍是 2.80），对外重新以 **1.0 Beta** 起算。两者指同一个构建，请以 Release 页的资产为准。
>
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
| `SbgService.exe` | 用户态中枢：审批队列、超时、白名单、配置持久化、缓存重定向、与驱动双向 IOCTL |
| `SbgPanel.exe` | 桌面控制面板（模式切换、事件流、白名单、封章状态） |
| `SbgTray.exe` | 托盘常驻与通知 |
| `SbgCli.exe` | 命令行：`mode` / `cache` / `serving` / `whitelist` 等 |
| `SbgAct.exe` / `SbgMsg.dll` | 通知激活与消息资源 |

设计上**不注册 Windows 安全中心（WSC）**，不冒充杀软；服务启动类型固定 `START_TYPE = 1`（system），随内核驱动一起在开机早期生效。

---

## 缓存与临时目录重定向

这一节单独讲，因为它是整套方案能不能成立的前提。

### 为什么必须做

只要系统盘上还有一处"运行时必须可写"，系统区就不可能是静态的。Windows 运行期有一批目录天生要写：

- 临时文件（进程、服务、安装器都往 `TEMP` 里扔东西）
- 预读（`Prefetch`）、事件日志（`Logs`、`LogFiles`）
- 内存转储（`Minidump`、`LiveKernelReports`）
- Windows Update 下载（`SoftwareDistribution\Download`）
- 安装诊断（`Panther`）、崩溃报告（`WER`）

如果放任这些在 `C:\Windows` 下随便写，会得到两个后果：

1. **基线永远不稳定。** 每次开机系统自己都在改这片区域，默克尔树上的摘要天天变，"这是官方更新还是被植入"就永远判断不了——校验形同虚设。
2. **攻击面留在系统目录里。** 一个可写的系统目录就是现成的投放点，哪怕文件本体被保护，临时目录里的东西照样能被拿来做 DLL 劫持、提权链路的落点。

所以策略是：**把这些"内容属于状态、不属于程序"的目录整体搬出系统盘范围，原路径保留为一个 NTFS junction（目录联接）指过去。**

程序看到的仍然是 `C:\Windows\Temp`，读写的实际位置是 `C:\SbgData\Sys\WindowsTemp`。对应用透明，对防护有效——系统区不再需要任何写入豁免。

### 两层分工

| 阶段 | 执行者 | 负责的部分 |
|---|---|---|
| 安装期 | `install\redirect.ps1` | 建目标目录、搬内容、挂 junction（`LiveKernelReports`、`Panther`、`System32\config\systemprofile\...\Temp` 等） |
| 每次开机 | `SbgService.exe` → `RedirectCaches()` / `LinkSystemCaches()` | 机器级 `TEMP`/`TMP`、每个用户的 `HKU\<SID>\Environment`、`Windows\Temp`、`Prefetch`、`SoftwareDistribution\Download`、`Logs`、`LogFiles`、浏览器缓存策略 |

分开的理由是**一个源路径只能有一个主人**：如果安装脚本和服务同时蹲同一个目录，谁后跑谁改指向，先搬过去的那份数据就变成没人引用的孤儿。现在运行期缓存归服务（有开机自愈能力），其余归安装脚本。

「开机自愈」很关键：被占用（正在写的日志、正被 TrustedInstaller 抓住的目录）时，服务会排队到重启后再接，不会因为一次失败就永久放弃。

### 实测清单

在 Win10 19045 虚拟机上装完后逐项核对的结果：

| 目标 | 实际指向 | 状态 |
|---|---|---|
| 机器级 `TEMP` / `TMP` | `C:\SbgData\Temp` | ✅ |
| 用户级 `TEMP` / `TMP` | `C:\SbgData\Users\<SID>\Temp` | ✅ |
| `C:\Windows\Temp` | `C:\SbgData\Sys\WindowsTemp` | ✅ |
| `C:\Windows\Prefetch` | `C:\SbgData\Sys\Prefetch` | ✅ |
| `...\SoftwareDistribution\Download` | `C:\SbgData\Sys\WU-Download` | ✅ |
| `C:\Windows\Logs` | `C:\SbgData\Sys\WindowsLogs` | ✅ |
| `C:\Windows\System32\LogFiles` | `C:\SbgData\Sys\LogFiles` | ✅ |
| `C:\Windows\LiveKernelReports` | `C:\SbgData\redirects\Windows_LiveKernelReports` | ✅ |
| `...\config\systemprofile\...\Temp` | `C:\SbgData\redirects\Config_SystemProfile_Temp` | ✅ |
| `C:\Windows\Panther` | 未接管（被占用，按设计放弃，源目录保留） | ⚠️ |
| `C:\Windows\debug` | 未接管（`PASSWD.LOG` 被系统独占，有意不碰） | ⚠️ |
| `C:\Windows\SystemTemp`、`Minidump` | 按需创建，不存在则跳过 | — |

### 几个刻意的设计

- **每个用户的 `TEMP` 只给该 SID 完全控制**，不是给 `Everyone`。否则 A 用户能往 B 用户的临时目录里放同名 DLL，等于白送一个 DLL 劫持面。
- **卸载还原以"数据不丢"为第一原则**：先把 junction 摘掉（`rmdir` 只删链接不动数据），再把数据拷回源路径；拷贝失败就把链接重新挂上，宁可留链接也不让原路径消失。判断成功用 `robocopy` 退出码 `< 8`，不是"没报错"。
- **搬不动就跳过，绝不硬来**。原因是这些目录一旦被删成半残，系统可能直接起不来。

### 已知缺口（下一版修）

1. `C:\Windows\Panther` 在安装期被 setuper 占用，脚本按设计放弃接管，但目标目录里留了一份没有引用的残留副本（`redirects\Windows_Panther`）。应改为「放弃时清理空目标」，并交给服务在开机后重试。
2. `redirect.ps1` 的执行输出没有并进安装日志——装完无法回溯接了几项、跳了几项，只能事后逐项 `Get-Item` 反推。应改为 `Tee-Object` 追加到安装日志。

---

## 安装

单文件安装器，双击即可（自动提权、投放组件、注册驱动与服务、导入自签证书、配置缓存重定向）：

```
SbgBaselineGuard-Setup-1.0b.exe
```

静默安装：

```
SbgBaselineGuard-Setup-1.0b.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

**前置条件**

- Windows 10 / 11 x64（实测 Win10 19045、Win11 25H2 26200）
- 已开启**测试签名模式**：`bcdedit /set testsigning on` 后重启（安装器会检测并提示）
- **Secure Boot 必须关闭**（测试签名与 Secure Boot 互斥）

安装目录：`C:\Program Files\SbgBaselineGuard`；归档与缓存区：`C:\SbgData`。

## 卸载

从「设置 → 应用 → 系统基线保护器」卸载即可。

> 若直接用 `unins000.exe`：密封模式下卸载器写自己的进度文件会被拦（错误 19）。安装器已把卸载入口重定向到 `_payload\install\uninst.cmd`，它会先切审计模式再调真正的卸载器。

卸载会清理：驱动与服务、系统目录中的 `.sys`、自签证书（Root + TrustedPublisher）、计划任务、事件日志源、开始菜单，把所有 junction 摘回并把数据拷回原路径，`TEMP` / `TMP` 还原成系统默认值。`C:\SbgData` 默认保留（加 `-PurgeData` 一并删除）。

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
- 缓存重定向：11 项目录里 9 项成功挂载，机器级与用户级 `TEMP` 均已改道

## 明确不覆盖的范围

这一条很重要，直接决定你能不能用它防什么：

1. **裸扇区 / MBR 写入防不住。** 本项目是**文件系统层**（minifilter）的保护。像 MEMZ（彩虹猫）那样直接用 `\\.\PhysicalDrive0` 往 LBA 0 写引导代码的样本，IRP 直接打到磁盘驱动，**不经过卷设备，fltmgr 不会把请求分派给任何 minifilter**——无论 altitude 多高。实测确认：密封模式下彩虹猫仍能改写 MBR。这类威胁要靠磁盘类过滤驱动（挂在 `partmgr` 之下）、UEFI Secure Boot + GPT、或 BitLocker 来挡。
2. **不保护用户数据。** 只保护系统本体（`System32`、引导卷、BCD、系统级目录树），不保护文档、桌面、第三方应用目录。
3. **不替代杀毒 / EDR。** 没有病毒特征库、没有行为引擎、不做网络拦截。
4. **需要测试签名。** 驱动使用开发者自签证书，因此必须关闭 Secure Boot、开启 testsigning——这本身就是安全性的折损。生产环境应由具备 EV 证书的开发者重新签名后分发。
5. **Beta 阶段。** 只在虚拟机与单台真机上验证过，未做广泛硬件兼容性回归。上生产前请先快照。

## 关于开发方式

本项目由一位个人开发者主导方向、设计与验收，具体实现工作由 AI 辅助完成，三方交叉审查：

- **豆包（Doubao）**：主体代码编写（内核驱动、用户态服务、面板、托盘、CLI）、构建与打包、虚拟机联调排错
- **Gemini**：独立代码审查，对照微软官方文档核查 Filter Manager / 文件系统语义的边界情况
- **ChatGPT（Codex）**：独立代码审查，缺陷清单整理与回归用例设计

AI 提出的每一条结论都要经过作者在虚拟机或真机上实测验证才会合入；本 README 里「已实测」「已知缺口」两节的结论，都是在机器上逐项核对出来的，不是推断。这也是为什么文档里会直接写出「Panther 没接管成功」这种失败项——审查与实测的结论都如实保留。

采用这种模式的原因很实际：个人开发者负担不起一个团队，但内核驱动这类东西最怕"只写不审"。多一个独立视角，比多写一千行代码有价值。

## 许可

源码公开，供学习、审计、二次开发。自签证书仅供测试；如需正式分发，请自行申请代码签名证书重新签名。

## 反馈

欢迎提 Issue。特别希望有人接手**驱动重新签名与打包**（个人开发者无力承担 EV 证书成本），以及在真实硬件上做更广的回归。
