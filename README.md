# 系统基线保护器 · Sbg Baseline Guard

**内部测试版 v2.0（Build 3001）**

> 这是作者自研、单人推进的 Windows 系统基线保护器，目前处于**内部测试阶段**：驱动与程序使用测试证书签名，安装必须开启 testsigning，仅用于自测与验证。**不要在办公机、生产机或他人机器上安装。**

---

## 一、它做什么

把 Windows 系统本体当成一份"静态基线"：受保护区域照常读取、照常执行，但任何非可信的写入当场被拒（应用侧看到"介质受写保护"或"拒绝访问"）。

目标是**保住系统还能正常启动**，不是替代杀毒软件。

## 二、防护范围

| 层 | 组件 | 拦住什么 |
|---|---|---|
| 文件层 | `SbgFilter.sys`（minifilter，altitude 389980） | `\Windows`、`\Program Files` 整树与系统应用目录的第三方写、删、改名 |
| 引导区 | 同上（密封态） | ESP、BCD 与 BCD hive，密封模式下不分签名一律拦 |
| 磁盘层 | `SbgDiskFilter.sys`（Disk + Volume 上层过滤） | 裸盘/裸扇区写、改分区表布局等破坏性 IOCTL；彩虹猫一类覆盖 MBR 走的就是这里 |

**明确不做**：不改 NT 内核二进制；不保护用户数据、第三方应用、非关键注册表项；不是 AV/EDR，不做病毒查杀。

## 三、三种模式

| 模式 | 行为 |
|---|---|
| 密封 | 受保护区域只读，第三方写入一律拒绝 |
| 审批 | 拦下写入请求，交给用户/托盘批准或拒绝，超时按默认拒绝 |
| 维护 | 暂停一切防护，安装软件、更新系统时使用；30 分钟窗口后自动回到上一次记忆的模式 |

## 四、组件

| 程序 | 作用 |
|---|---|
| `SbgService.exe` | 用户态中枢：审批队列、超时、白名单、配置持久化，SYSTEM 权限开机自启 |
| `SbgFilter.sys` | 文件层与引导区防护驱动 |
| `SbgDiskFilter.sys` | 磁盘层写保护驱动（boot 启动） |
| `SbgPanel.exe` | 控制面板（首页 / 防护中心 / 防护工具） |
| `SbgTray.exe` | 托盘与拦截通知 |
| `SbgCli.exe` | 命令行：模式切换、状态、封章建立与校验 |
| `SbgDiskCtl.exe` | 磁盘层控制：状态、策略切换、误伤放行、日志 |

## 五、目录结构

```
src/      驱动、服务、面板、托盘、命令行
install/  安装、卸载、签名、缓存重定向、磁盘层单独安装脚本
build/    编译脚本、资源（图标）、消息表
docs/     设计文档、发布说明、开发记录
dist/     发布产物（安装包 / 源码包）
```

## 六、编译

需要 Visual Studio（含 C++ 桌面工具链）、Windows SDK 与 WDK。用 PowerShell 7 执行：

```powershell
build\build_all.ps1
```

产物输出到 `bin\`，随后用 `install\sign.ps1` 加测试签名。

## 七、安装（仅内部测试机）

1. 开启测试签名并导入测试证书 `install\SbgTest.cer`；
2. 运行 `dist\SbgBaselineGuard-Setup-2.0.exe`，或直接
   `powershell -ExecutionPolicy Bypass -File install\install.ps1`；
3. **重启一次**：磁盘层是 boot 启动的设备类过滤驱动，重启后才上栈；
4. 核对：`fltmc filters` 能看到 `SbgFilter`，`SbgDiskCtl status` 能看到挂载的磁盘与卷数量。

安装参数：

| 参数 | 含义 |
|---|---|
| `-SkipDisk` | 不安装磁盘层（只要文件层与引导区保护） |
| `-DiskPolicy 2` | 磁盘层先跑审计，只记录不拦截 |
| `-DiskPolicy 1` | 磁盘层拦截（默认） |
| `-DemandStart` | 服务改为按需启动，不再开机自启 |

## 八、卸载

先用安装器的卸载入口，或：

```powershell
powershell -ExecutionPolicy Bypass -File install\install.ps1 -Uninstall
```

磁盘层另有单独入口，安全模式下也可用：`install\diskguard.ps1 -Uninstall`。卸载磁盘层后仍需**再重启一次**才彻底从设备栈摘下。

## 九、常用命令

```powershell
SbgCli mode sealed | approve | maint     # 切换模式
SbgCli status                            # 当前模式与计数
SbgCli seal build                        # 建立封章
SbgCli seal verify quick | full          # 快速 / 完全校验

SbgDiskCtl status                        # 磁盘层状态
SbgDiskCtl on | off | audit              # 拦截 / 关闭 / 审计
SbgDiskCtl allow notepad.exe             # 放行某个镜像（最多 16 条）
SbgDiskCtl volwrite on | off             # 是否一并拦裸卷写
SbgDiskCtl log 30                        # 最近 30 条磁盘层事件
```

## 十、版本与发布

- 当前：**内部测试 v2.0，Build 3001**
- Release 页提供安装包与源码包两个资产
- 每条设计与取舍的原因见 `docs/开发记录.md`（组件实现细节在 `docs/` 下的设计文档）

## 十一、已知限制

- 测试证书签名，必须开 testsigning；未做 HLK/WHQL，不可用于正式分发。
- 磁盘层是 boot 启动的设备类过滤驱动，配置写错会卡开机 logo；本版固定 `Start=0`，异常时进安全模式用 `diskguard.ps1 -Uninstall` 回滚。
- 不保护用户数据、第三方应用与全部注册表项，不能替代杀毒软件。
- 系统大版本更新、驱动安装等需要写系统目录的操作，要先切维护模式。
- 单机自测结论，未做大规模兼容性回归。
