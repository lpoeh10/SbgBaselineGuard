# 系统基线保护器 · Sbg Baseline Guard v2.82

外挂式 Windows 系统基线保护：**系统核心目录默认只读**（第三方写入直接返回错误 19），
只有"签名可信的维护宿主"（微软/厂商签名 + 维护程序名单）才写得到；**引导区（ESP / BCD）在密封态零豁免，连微软签名也拦**；关机能改的用**封章**在下次开机查出来。
不改 Windows 原生组件，不魔改系统路径。

- 内核：minifilter（`SbgFilter.sys`），altitude **389980**，`Start=1`（SYSTEM_START）
- 用户态：后台服务 `SbgService.exe`（`Start=2` 自动启动，SYSTEM 权限，UI 关了照跑）+ 浅色卡片面板 `SbgPanel.exe` + 托盘 `SbgTray.exe` + 命令行 `SbgCli.exe`
- 通信：内核 ↔ 服务走 IOCTL，服务 ↔ 面板走共享内存总线 `Global\SbgBus_v1`
- 封章：分层默克尔树（叶子=文件哈希 / 中间层=目录聚合 / 根=seal），三档校验（根级 / 抽样 / 全量），维护窗口结束后自动重建

> **当前构建：v2.82，驱动构建戳 2822**（两份外部审计 19 条 + 实测新挖 11 条，逐项收口见 `缺陷清单-v2.82.md`；2822 修掉"通知按钮点了没反应"的协议参数引号与卸载临时目录残留）。
>
> **第 30 章（v2.80）是当前实际行为**；第 28、29 章（v2.12 / v2.13）为上一代口径；前面 1~27 章是历史沿革与踩坑记录，读的时候注意版本。

---

## 1. 现在做到哪一步了

| 里程碑 | 内容 | 状态 |
|---|---|---|
| M1 | minifilter 骨架、挂载/卸载、拦截、IOCTL 通日志 | **完成**，可编译签名 |
| M2 | CBDQ 挂起审批队列、面板、超时兜底 | **完成**，待 VM 实测 |
| M3 | 透明重定向（同卷）、启动清空 | **代码完成，默认关闭**，需实测 |
| M4 | 白名单（进程级）、维护模式、配置化 | **部分**：进程/镜像名白名单 + 维护模式已完成；发布者签名白名单、哈希基线校验待做 |
| M5 | 稳定性/兼容性（VMware 安装、Windows 更新、杀软共存） | **未开始** |

> 这套东西现在能编译、能签名、能装，但**还没在你的机器或 VM 上真跑过**。
> 第一次加载请务必在快照好的 VM 里做，原因见第 6 节。

---

## 2. 目录结构

```
系统基线保护器\
├─ src\
│  ├─ common\
│  │  ├─ SbgIoctl.h        内核/用户态共享：IOCTL 码、事件/决策/统计结构
│  │  └─ SbgBus.h          服务/面板共享：共享内存总线布局
│  ├─ driver\SbgFilter.c   minifilter：拦截、挂起、CBDQ、超时、重定向
│  ├─ service\SbgService.c 后台服务：策略下发、事件分发、决策回传、日志
│  └─ panel\SbgPanel.c     控制面板：待审批列表、批准/拒绝、维护模式
├─ build\build_all.ps1     一键编译（cl/link 直连，不依赖 MSBuild）
├─ install\
│  ├─ SbgFilter.inf        minifilter 安装信息（altitude 389980）
│  ├─ install.ps1          部署/卸载脚本
│  ├─ sign.ps1             测试签名 + 导出公钥证书
│  ├─ admin.manifest       面板 requireAdministrator 参考清单
│  └─ SbgTest.cer          签名脚本导出的公钥证书
└─ bin\                    产物
```

---

## 3. 编译

```powershell
powershell -ExecutionPolicy Bypass -File build\build_all.ps1
```

要求：VS 2022/2026（MSVC 14.5x）+ Windows SDK 10.0.26100。
**km 头文件**（`fltKernel.h`、`fltMgr.lib`）系统 SDK 里没有，脚本会自动复用桌面上已有项目的
`toolchain\wdk` 副本；没有就报错，需要从 WDK 安装包里补 `Include\10.0.26100.0\km`。

签名：

```powershell
powershell -ExecutionPolicy Bypass -File install\sign.ps1
```

复用旧项目证书 `CN=Doubao Security Tools (Test)`，并把公钥导出到 `install\SbgTest.cer`。

---

## 4. 安装

**测试机（VM）先做三件事**：

```powershell
Import-Certificate -FilePath install\SbgTest.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath install\SbgTest.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
bcdedit /set testsigning on      # 重启
```

然后：

```powershell
powershell -ExecutionPolicy Bypass -File install\install.ps1
& "$env:ProgramFiles\SbgBaselineGuard\SbgPanel.exe"
```

卸载：

```powershell
powershell -ExecutionPolicy Bypass -File install\install.ps1 -Uninstall
```

---

## 5. 它到底拦什么、放什么

**挂起审批**（只拦写、删、改名、截断、改属性；读/打开/执行一律放行）：

- `C:\Windows\System32`（含子目录）
- `C:\Windows\SysWOW64`
- `C:\Windows\System32\DriverStore`
- `C:\Windows\WinSxS`
- `C:\Program Files\Common Files\Microsoft Shared`

菜单上不区分微软还是第三方文件——只要往这些目录写，就得你点头，这点和 macOS 系统扩展审批一致。

**绝对放行**（命中即过，否则必然蓝屏或起不来）：注册表 hive（`System32\config`、`SysWOW64\config`）、
含 `Logs`/`LogFiles`/`winevt` 的目录、`C:\Windows\Temp` 与系统临时目录、`spool`/`sru`/`CatRoot2`/`wbem\Logs`、
`C:\Users`、`C:\ProgramData`、`pagefile.sys`/`hiberfil.sys`/`swapfile.sys`、
`C:\Program Files` 与 `Program Files (x86)` 下非 Microsoft Shared 的第三方目录、
`$Extend`、`System Volume Information`。

**额外豁免**（代码里硬编码，防自锁/防开机挂死）：分页 I/O 与同步分页 I/O、
`FILE_COMPLETE_IF_OPLOCKED` 的创建、`RequestorMode == KernelMode`、
`smss/wininit/csrss/winlogon/services/lsass/svchost/TrustedInstaller/TiWorker/MsMpEng/dwm/WUDFHost` 等关键进程、
`SbgService.exe` / `SbgPanel.exe` 自身。

**四种放行手段**：

1. 单次批准：只放过这一个请求；
2. 记住进程：本次开机内该 PID 后续写入直接过（面板勾选框）；
3. 白名单：`%ProgramFiles%\SbgBaselineGuard\whitelist.txt`，每行一个镜像名，命中的进程写入自动放行；
4. 维护模式：一键全放行，给 Windows 更新 / SFC / 大版本升级用，完事记得关。

---

## 6. 为什么这次不太会蓝屏 / 卡死

前一个项目的两次蓝屏教训都吃进设计里了：

| 风险点 | 处理方式 |
|---|---|
| 挂起后忘了恢复 → 资源管理器永久卡住 | 每个挂起项带 30s（安装模式 300s）超时，**驱动自己**的扫描线程兜底拒绝，不依赖服务活着 |
| 服务崩了没人做决策 | 超时兜底在驱动侧，服务只是"加速器" |
| 取消 I/O 时竞态 → UAF 蓝屏 | 用 CBDQ 的 `CompleteCanceledIo` 只标状态、摘链，内存统一由延迟 2 秒的回收线程释放 |
| `gPendingLock` 与实例锁 ABBA 死锁 | 所有遍历都改成"持锁拷进快照数组 → 放锁 → 再调 `FltCbdqRemoveIo`" |
| 卸载时还挂着 I/O → 卸载失败/蓝屏 | 卸载先把所有待决项全部拒绝并完成，再注销过滤器 |
| 同高度驱动冲突 | altitude 取 389980，避开旧项目 DbFileGuard 的 389990 |
| `IRP_MJ_OPERATION_END` 写错 | 用真实值 `0x80`，`FLT_OPERATION_REGISTRATION` 原生 5 字段 |

**已知风险（必须知道的）**：

- 任何 minifilter 都可能被某些安装程序的超时假设坑到。第一次装驱动后，**先别急着日常用**：
  跑一遍 VMware 安装、Windows 更新、显卡驱动更新，观察面板里是否有大量待批。
- 驱动在 `System32` 上挂起写入，如果遇到你没见过的进程疯狂刷请求，会先吃满 512 个待决槽，
  之后的新请求直接拒绝（这是刻意设计的雪崩保护）。看面板统计里的「拒绝」暴涨就开维护模式。
- 主机没开 testsigning，驱动在主机上装不上；这套流程本来就是"主机编译 → VM 里加载"。

---

## 7. 透明重定向（M3，默认关闭）

- 实现点：`IRP_MJ_CREATE` 前置回调里改写 `FileObject->FileName`，创建完成后的后置回调恢复原名；
- **只能重定向到同一卷**：内核里改的是卷内相对路径，跨卷（C: → D:）需要换 `RelatedFileObject`，
  那是非受支持操作。所以需求书里的 `D:\SysCache\...` 落不了地，默认目标必须写成 `C:\SysCache\...`；
- 默认关闭，因为"启动时清空重定向区"和权限/安全描述符镜像还没做完，贸然开会把系统日志写丢。

---

## 8. 下一步

1. **VM 冒烟**：装驱动 → 用 `copy con C:\Windows\System32\test.dll` 或简单程序写 System32，看面板是否弹待批；
2. 批准 / 拒绝 / 超时三条路径各走一遍，确认无卡死、无蓝屏；
3. 补 M4：发布者签名白名单（WinVerifyTrust + 发布者名）、核心文件 SHA256 基线校验；
4. 补 M3：重定向区权限镜像 + 开机清零；
5. M5：VMware 安装、Windows 更新、与火绒/Defender 共存实测。

---

## 9. v1.1 稳定性修订（本轮）

上一版能编译但"没验证过就上机"，本轮按官方语义逐条核过，修掉的是**会真蓝屏**的东西：

| # | 缺陷 | 后果 | v1.1 处理 |
|---|---|---|---|
| 1 | WRITE / SET_INFORMATION 上仍读 `Parameters.Create.SecurityContext` | 该位置实际是 Write.Length，被当指针解引用 → 立即 BSOD | 仅 `MajorFunction == IRP_MJ_CREATE` 时读 |
| 2 | CBDQ 四个回调里又自旋加锁 | 队列锁被 Filter Manager 持有时递归获取 → 死机 | 回调内不再取锁，链表用 `Cbd->QueueLinks` |
| 3 | 取消回调里用 `FLT_PREOP_SUCCESS_NO_CALLBACK` | 该状态只能 ≤APC 调用，取消回调在 DISPATCH → BSOD | 改 `FLT_PREOP_COMPLETE` + `STATUS_CANCELLED` |
| 4 | 例外清单写成 `\System32\config` | 实际相对路径是 `\Windows\System32\config`，注册表 hive 被挂起 → 开机卡死 | 全部改全路径 |
| 5 | 写回调在 DISPATCH 上调 `FltGetFileNameInformation` | 该 API 只能 ≤APC → BSOD | 统一 `SbgCanInspect()` 前置拦截，另加 SKIP_PAGING_IO |
| 6 | 挂起时先入 CBDQ 再挂全局链 | 取消回调可能先用后放 → UAF | 先 `SbgAddPending` 再 `FltCbdqInsertIo`，失败回滚 |
| 7 | 卸载时不等待扫描线程 | 驱动代码已卸载但线程还在跑 → 必蓝屏 | `KeSetEvent` + `KeWaitForSingleObject` 等线程退出 |
| 8 | 持 `gPendingLock` 回调 `FltCbdq*` | ABBA 死锁 | 一律"持锁快照 → 放锁 → 再回调" |
| 9 | `IOCTL_SBG_LIST` 输入输出共用 SystemBuffer | 写第一条结果就把入参覆盖，分页乱 | 先取 `Start/Max` 到局部变量 |
| 10 | `KeAcquireSpinLockAtDpcLevel` 在 PASSIVE 上用 | 非法 IRQL → 校验失败 | 改 `KeAcquireSpinLock` |
| 11 | 重定向改名后返回 `SUCCESS_NO_CALLBACK` | 原名永不恢复，进程侧路径错乱 | 返回 `SUCCESS_WITH_CALLBACK`，post 里还原 |

另外补的稳定性护栏：

- **雪崩保护**：待批队列上限 512，超了直接 `STATUS_ACCESS_DENIED`，队列不会无限涨；
- **超时兜底**：定时器线程每 0.5 s 扫一遍，超时自动拒绝并 `FLT_PREOP_COMPLETE`，服务/面板崩了也不会把 I/O 挂死；
- **内核发起 I/O 全放行**：`RequestorMode == KernelMode` 直接过，系统自己写 System32 不会卡；
- **关键进程白名单**：`System / smss / csrss / services / lsass / svchost / TrustedInstaller / MsMpEng / WmiPrvSE …` 一律放行；
- **常写型系统库例外**：`wbem\Repository`、`Tasks`、`Microsoft\Protect`、`SMI`、`MsDtc`、`catroot`、`DriverStore\Temp` —— 这些拦了会把 WMI / 计划任务 / DPAPI 拖死，不属"基线"；
- **默认 demand 启动**：驱动不随开机加载，先手动 `sc start`，确认无异常再改 `-BootStart`。

## 10. 上机验证步骤（VM，需 testsigning）

```powershell
# 1) 证书进根与受信任发布者
Import-Certificate -FilePath .\install\SbgTest.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath .\install\SbgTest.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
# 2) 装驱动 + 服务（不重启，按需启动）
powershell -ExecutionPolicy Bypass -File .\install\install.ps1
# 3) 看过滤器是否挂上
fltmc filters
# 4) 四条路径自动验收
powershell -ExecutionPolicy Bypass -File .\install\test.ps1
```

判定：A 段"写入成功"、B 段立即"错误 5"、C 段约 8 秒后"错误 5"、D 段立即成功；`stats` 里拦截/批准/拒绝/超时四项都非 0，全程无蓝屏无卡死。

出问题回滚：`powershell -File .\install\install.ps1 -Uninstall`（或 `fltmc unload SbgFilter`）。
---

## 11. v1.2 蓝屏根因与修复（2026-12-19 实测记录）

### 11.1 现象
装载 v1.1 后，`install.ps1` 执行到中途蓝屏，错误码 `0x0000003B`（SYSTEM_SERVICE_EXCEPTION，Arg1=`0xC0000005`），
失败进程 `WMIADAP.exe`，dump：`C:\Windows\Minidump\121926-7671-01.dmp`。

### 11.2 定位（cdb + dump）
```
FLTMGR!FltCbdqInsertIo+0x3d
  mov rdx,[rdi-0B8h]      ; rdx = 0
  mov qword ptr [rdx+80h],rdi   ; → 写 0x80，AV
调用方：SbgFilter+0x4477
```
关键判据：传入的 CBD 其 `Flags = 0x2`，即 `FLTFL_CALLBACK_DATA_FAST_IO_OPERATION`。
**Fast I/O 回调数据背后没有 IRP**，而 `FltCbdqInsertIo` 内部要从 CBD 反查 IRP 并写 `IRP+0x80`，
取到 NULL 即崩溃。事件来源是 `WMIADAP.exe` 触发的大批元数据查询/快速 I/O，正好命中我们的 IRP_MJ_CREATE 前置回调。

结论：崩溃与参数顺序、队列初始化都无关，纯粹是**把非 IRP 型回调数据塞进了 CBDQ**。

### 11.3 修复
`sbcCanInspect()`（SbgCanInspect）加三道硬门，命中即不拦截：
1. `!(Data->Flags & FLTFL_CALLBACK_DATA_IRP_OPERATION)` → 直接放行
2. `FLTFL_CALLBACK_DATA_FAST_IO_OPERATION` / `FLTFL_CALLBACK_DATA_FS_FILTER_OPERATION` → 直接放行
3. 原有：`RequestorMode == KernelMode`、分页 I/O、`KeGetCurrentIrql() > APC_LEVEL` → 直接放行

`SbgPendRequest()` 入口再加一道双保险：非 IRP 型请求禁止入 CBDQ。
这样即使上层判断被改错，也绝不可能再把 fast I/O 交给 `FltCbdqInsertIo`。

### 11.4 上机验收（VM：Win10 19041，testsigning=Yes）
| 项 | 结果 |
|---|---|
| `fltmc filters` | `SbgFilter 2 389980`，与 WdFilter/bindflt 共存 |
| A 批准 | 待批 id=23 → `allow 23 4136 1` → 进程退出，"探针写入成功" |
| B 拒绝 | `deny 24` → "错误 5，耗时 1273 ms" |
| C 超时 | `timeout 6` → "错误 5，耗时 6066 ms"（与设定吻合，I/O 未被挂死） |
| D 维护模式 | 立即写入成功，可用维护模式清理 System32 探针残留 |
| stats | 拦截 25 / 批准 2 / 拒绝 23 / 超时 3，待批 0 |
| 全程 | 无蓝屏、无卡死；卸载→重载一次成功 |

### 11.5 卸载的一个坑（非驱动 bug，务必注意）
`sc stop SbgFilter` 时若 `SbgBaselineGuard` 服务（或任何进程）**还持有 `\\.\SbgFilterCtl` 的句柄**，
设备对象引用不归零，驱动无法完成 Unload，服务会**永久停在 STOP_PENDING**，
此时 `fltmc filters` 仍显示实例，`sc start` 报 `FAILED 1056`，CLI 打不开设备（错误 433）。

正确顺序（`install.ps1` 已按此实现）：
```
sc stop SbgBaselineGuard      # 先停用户态，释放控制设备句柄
sc stop SbgFilter             # 再停驱动 → 正常 STOPPED
```
驱动替换 `.sys` 前也必须先停这两者，否则会被自己的过滤器挂起 30 秒后拒绝。

### 11.6 附带修复
`SbgCli.exe` 中文乱码：`wmain` 开头 `_setmode(_fileno(stdout), _O_U8TEXT)` +
`setlocale(LC_ALL, ".UTF8")` + `SetConsoleOutputCP(CP_UTF8)`，现 list/stats 列对齐、中文正常。

---

## 12. v1.3 兼容性实测：Windows 自用临时/存储是否被误拦（2026-12-19）

方法：后台 250 ms 轮询 `SbgCli list`，边跑 Windows 常规操作边记录任何挂起；记录到的即视为误拦。

### 12.1 第一轮（v1.2）——发现 1 个真误拦

| 操作 | 结果 |
|---|---|
| `eventcreate` 写应用事件日志 | 无拦截 |
| `ipconfig /flushdns` | 无拦截 |
| WMI 查询（Repository） | 无拦截 |
| `wevtutil epl`（读日志→写 Temp） | 无拦截 |
| Temp 目录 500 文件 churn | 无拦截 |
| 写 `Windows\SoftwareDistribution` | 无拦截 |
| 启动 Windows Search | 无拦截 |
| 读 `ntoskrnl.exe` 全文件哈希 | 无拦截，49 ms |
| 枚举 System32（4426 文件） | 无拦截，114 ms |
| 写 `Windows\Logs\CBS` | 无拦截 |
| `gpupdate /force` + Windows Update 扫描 | **拦到 2 次** |

拦到的两条：
```
13:29:38 | \Windows\System32\spp\store\2.0\data.dat   (create-write) ×2
```
`\Windows\System32\spp` 是激活/许可服务（SPP）的运行时库，gpupdate 与更新扫描都会写它。
不豁免的后果：每次写都会挂起 30 秒等审批，激活服务被拖住，严重时激活失效、更新报错。

### 12.2 修复（v1.3）
`SbgIsExempt()` 新增两条豁免：
```c
if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\spp")) return TRUE;   /* 激活/许可运行时库 */
if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\WDI")) return TRUE;   /* 性能/诊断跟踪运行时 */
```

### 12.3 第二轮（v1.3）——同一批操作零误拦

| 操作 | 结果 |
|---|---|
| `gpupdate /target:computer /force` | 无拦截，5.2 s |
| Windows Update 扫描 | 无拦截，10.5 s，找到 4 个更新 |
| `eventcreate` 写事件日志 | 无拦截 |
| Temp 300 文件 churn | 无拦截 |
| `sfc /verifyonly` | 110 s 内零拦截（自行终止） |
| 45 s 静置观察 | 零挂起 |

回归确认保护没被放宽：`System32\spp\x.tmp` 与 `System32\WDI\x.tmp` 放行，
`System32\x.tmp` 与 `System32\drivers\x.tmp` 仍挂起并拒绝。

### 12.4 结论与仍存边界
- Windows 常规运行时写入（日志、缓存、激活库、诊断跟踪、更新缓存、Temp churn）已全部透明放行。
- **真正的“基线写入”仍会被拦**：向 System32/DriverStore/WinSxS 落文件、驱动安装（`pnputil /add-driver`）、
  系统文件替换。这类操作必须切维护模式，属于设计内行为。
- `sfc /verifyonly`、`DISM /scanhealth` 这类只读校验可正常跑；`sfc /scannow` 若需修复文件，
  修复动作会被拦，需先切维护模式。
- 挂起会让发起进程最多等 30 s。对 `TrustedInstaller`、`sppsvc` 这类服务，如仍有未覆盖目录被写，
  表现在用户侧就是“更新卡住/激活异常”，所以新增豁免要优先按“运行时状态目录”判断，而不是按文件。

## 13. v1.4 ~ v1.8 迭代记录（2026-12-19）

### 13.1 v1.4 开机零挂起
- 驱动服务 `Start=1`（SYSTEM_START），随 FltMgr 早于用户态服务加载。
- 三次重启验证：开机阶段零挂起、无 BSOD；`fltmc filters` 显示 `SbgFilter 2 389980`。
- 修掉“启动瞬间大批系统文件写入被挂起导致开机卡住”的根因：驱动在用户态服务未就绪前不排队，
  这段时间直接放行并计数（`BootPass`），服务起来后才进入审批。

### 13.2 v1.5 MSI 元数据豁免 / 安装模式 / 配置落盘
- MSI 安装会产生 `MsiWerCrashmetadata-*` 一类“前缀+后缀”临时文件，旧逻辑要求前缀后必须是 `\`，
  永不命中 → 新增纯前缀匹配 `SbgStarts`（`SBG_START` 宏），6 条 MSI 规则改用它。
- 安装模式对长镜像名失效：驱动 `PsGetProcessImageFileName` 只有 14 字符（`installtest.exe`→`installtest.ex`），
  改为服务端 `QueryFullProcessImageNameW` 取完整路径，白名单/安装模式/日志统一用全路径。
- 配置（模式、超时、保护路径、白名单）落盘到 `sbgconfig.ini` / `whitelist.txt`，服务重启后保持。

### 13.3 v1.6 两个卡死修复
- `sc stop SbgBaselineGuard` 卡死：服务控制处理函数里做 `ReportStatus` + `CloseHandle` 堵住 SCM 派发线程。
  改为处理函数只置停止标志 + `SetEvent`，另起看门狗线程上报 `SERVICE_STOP_PENDING`，4 秒不退则兜底退出。
  实测 `Stop-Service` 267 ms 返回。
- 启动时“配置文件有改动”重复下发（时间戳未对齐），新增 `ResetStamp`。

### 13.4 v1.7 发布者白名单 + 基线校验
- `SbgHash.h`：BCrypt 分块 SHA-256、PE 内嵌签名取签名者、签名者前缀匹配、18 项核心文件基线清单。
- 服务：`publishers.txt`（按证书 CN 前缀永久放行，如 `NVIDIA`）、`baseline.dat`（基准哈希）。
- CLI：`sig <文件>`、`pub list|add|del|trust <已签名文件>`、`baseline save|verify`。
- 启动时自动校验基线，异常/缺失逐条告警。

### 13.5 v1.8 发布者识别改为离线可用
- WinVerifyTrust 在离线或无根证书机器上返回失败，导致 `sig notepad.exe` 认不出微软签名。
- 改为先用 `CryptQueryObject` 从 PE 内嵌 Authenticode 签名里取签名者证书 CN（不依赖证书链/吊销/联网），
  失败才退回 WinVerifyTrust 状态数据；`trusted` 状态单独用 WinVerifyTrust 判断，只作展示。
- 基线清单修正 `ci.dll` 路径（`System32\ci.dll`，原先误写 `System32\drivers\ci.dll` 导致跳过）。

### 13.6 编译链说明（WDK 为什么会“消失”）
本机**从未安装过官方 WDK**：`Windows Kits\10\Include\10.0.26100.0` 下只有 `um/ucrt/shared`、没有 `km`，
注册表无 `WDKContentRoot`，ARP 无 WDK 项，`inf2cat.exe`/`stampinf.exe` 也都不存在。
之前能编译，靠的是某个工程目录里私存的 `toolchain\wdk` 副本；换个工程/删了副本就“WDK 没了”。
现在把副本固定到机器级 `C:\DevTools\wdk`（来自 NuGet `Microsoft.Windows.WDK.x64 10.0.26100.6584`），
`build_all.ps1` 优先用它，并支持 `build\check-toolchain.ps1` 一键体检。
若要装官方 WDK：`wdksetup.exe` + VS 的 Windows Driver Kit 组件，装完 `km` 会落在 Windows Kits 下。

---

## 14. v2.0：系统目录“只读保护”（密封模式）

### 14.1 体验目标
日常状态下，受保护目录像一块写保护介质：能读、能执行，任何第三方程序想写/删/改名，
当场失败（ERROR_WRITE_PROTECT 19，“介质受写保护”），不弹窗、不排队、不等审批。
系统自己在写（服务、Windows 更新、驱动安装服务）照常通过；需要放第三方写入时开限时窗口，到点自动回只读。

### 14.2 实现方式
NTFS 没有目录级只读挂载（整卷级只读会让系统连日志都写不了、无法正常启动），
因此在文件系统过滤层实现：对保护目录的写意图请求在 IRP_MJ_CREATE / WRITE / SET_INFORMATION 前置回调里
直接返回 STATUS_MEDIA_WRITE_PROTECTED，上层看到的现象与真只读盘完全一致，且只作用于指定目录、可一键解除。

### 14.3 谁能写（可信判定）
- 请求进程主令牌属主是 SYSTEM / TrustedInstaller（S-1-5-18、S-1-5-80-956008885-…）：服务、Windows 更新、SFC 都在这类；
- PID 在服务下发的可信 PID 表里（每秒刷新，判定条件同为 SYSTEM + 微软签名）；
- 命中镜像白名单 / 安装模式 / 解锁窗口 / 刚批准过的同路径 5 秒窗口。

管理员身份不算可信：管理员 PowerShell / cmd / 资源管理器写 System32 一样被拒，防的就是“以管理员身份运行的
第三方安装器或恶意程序静默改系统”。换成 SYSTEM 身份（计划任务、服务）则放行——SYSTEM 本就能加载驱动、停本服务，拦它无意义。

### 14.4 开关
- CLI：SbgCli protect（查状态）| protect on（立即只读）| protect off [分钟]（解锁，默认 10，上限 1440）
- 面板：右上按钮「只读保护：开（点击解锁 30 分钟）」/「已解锁（点击立即恢复只读）」
- 解锁写进 openwin.txt（expiry=<Unix 秒>），服务每秒检查，到点自动回只读并记日志。

### 14.5 实测（Win10 19041，testsigning）
| 场景 | 结果 |
|---|---|
| 管理员 cmd 写 System32\sbg_ro.tmp | ERROR_WRITE_PROTECT，32 ms，未落盘 |
| 自签 SbgCli testwrite | 错误 19，0 ms |
| 计划任务以 SYSTEM 写 System32 / drivers | 成功落盘，内容正确 |
| del notepad.exe / ren calc.exe | 拒绝，文件仍在 |
| 读取 kernel32.dll | 正常 |
| protect off 1 后写 | 成功；70 秒后自动回只读，再写被拒 |

### 14.6 边界
- 服务未起 / 可信表为空时驱动自动退回挂起审批，不会把整机锁死到无法更新。
- 装驱动或运行库前先 protect off 20，装完 protect on。
- 仍是软防护：管理员可停服务、卸载驱动；要更硬需安全启动 + 驱动签名策略配合。
- 只覆盖文件层，注册表与 PnP 驱动加载动作不在本模块范围。

---

## 15. v2.1：判定依据从“令牌”改成“写入者镜像签名”

### 15.1 为什么要改

v2.0 的密封模式用“进程令牌属主是不是 SYSTEM / TrustedInstaller”来放行。这条判定有结构性漏洞：

- `PsExec -s`、`AdvancedRun /RunAs 8`、ElevationStation 这类工具，可以把**任意第三方 exe** 挂上 SYSTEM 甚至 TrustedInstaller 令牌；
- 于是任何“把自己注册成服务”的安装器、任何提权后的恶意程序，都能畅通无阻地写 System32。

结论：令牌只说明“你借到了多大权力”，不说明“你是谁”。判定必须看写入者本身。

### 15.2 现在的判定链

```
写入命中保护路径
      │
      ├─ 模式不是密封 ────────────────► 放行
      ├─ 服务还没下发可信表（开机早期）─► 放行（避免把自己锁死）
      ├─ 写入者 PID 在可信表里 ────────► 放行
      │      （可信表 = 该进程自己的 exe 由受信任发布者签名）
      └─ 其余 ─────────────────────► STATUS_MEDIA_WRITE_PROTECTED
```

- **可信发布者名单**：`trusted.txt`，默认只有 `Microsoft Windows`、`Microsoft Corporation`。要放行 NVIDIA / VMware / Intel，就把签名者名加进去（`SbgCli.exe sig <文件>` 可查签名者）。
- **借壳宿主名单**：`hostlist.txt`，默认 `cmd.exe / powershell.exe / pwsh.exe / wscript.exe / cscript.exe / mshta.exe / certutil.exe / bitsadmin.exe / regsvr32.exe`。这些程序即便带微软签名也不放行——它们天生是给别人代跑代码的。
- **刷新与容错**：服务每 400ms 重算一次可信表（签名结果有缓存，开销很小），只在集合变化时下发；驱动侧遇到“不在表里”的写入，不立刻拒，先最多等 600ms 等表刷新，避免刚启动的 `TiWorker / sfc / pnputil` 被误伤。

### 15.3 实测矩阵（Win10 19041 + testsigning）

| 场景 | 结果 |
|---|---|
| 管理员写 System32 | 拒绝，介质受写入保护 |
| SYSTEM 令牌跑 cmd.exe 写 System32 | 拒绝（借壳宿主） |
| SYSTEM 令牌跑 fsutil.exe 写 System32 | 放行，4096 字节正确落盘 |
| SYSTEM 令牌跑自签 exe（非微软发布者）写 System32 | 拒绝 |
| 读取 kernel32.dll | 正常 |
| 解锁 → 清理 → 自动回只读 | 通过 |

### 15.4 仍然存在的短板（必须知道）

- **共享宿主**：第三方服务 DLL 可寄宿在 `svchost.exe` 里，写入者是 svchost（微软签名）→ 会被放行。要堵得看“进程加载了哪些模块”，属另一量级工程；目前靠基线哈希 + 按需解锁兜底。
- **LOLBin 兜不全**：`rundll32 / msiexec / pnputil` 未列入默认宿主名单（它们是合法安装路径），需要更严就把它们加进 `hostlist.txt`。
- **厂商白名单要手动维护**：默认只信微软。

---

## 16. 卸载

卸载不能靠“删文件夹”，因为程序自己会把 System32 锁成只读，必须先让驱动退出过滤链。

### 16.1 正常卸载

```powershell
# 管理员 PowerShell
powershell -ExecutionPolicy Bypass -File .\install\uninstall.ps1
# 想保留白名单/基线配置：
powershell -ExecutionPolicy Bypass -File .\install\uninstall.ps1 -KeepConfig
# 顺便关掉 testsigning（会要求重启）：
powershell -ExecutionPolicy Bypass -File .\install\uninstall.ps1 -TurnOffTestSigning
```

脚本内部顺序（顺序不能乱）：

1. 后台服务 `SbgBaselineGuard` 改 `disabled` 并停止 —— 先断自启，避免卸载中途重启复活；
2. `sc stop SbgFilter`，轮询 `fltmc filters` 直到驱动退出过滤链 —— **到这一步 System32 才解锁**；
3. 删除两个服务登记；
4. 删除 `System32\drivers\SbgFilter.sys` 与安装目录；
5. 删除导入到 `LocalMachine\Root` / `TrustedPublisher` 的自签证书；
6. 验收：服务、驱动文件、过滤链三查 + 真写一次 System32。

### 16.2 驱动停不下来怎么办（安全网）

- 过滤驱动在**安全模式**下不加载（Start=System 的驱动不进安全模式过滤链），所以最坏情况：
  重启 → F8/设置里进安全模式 → 跑同一个 `uninstall.ps1` → 重启回来。
- 服务被强杀也不会把机器锁死：驱动在“可信表为空”时一律放行（见 15.2），等于自动失效。

### 16.3 半卸载状态说明

只删安装目录、不删驱动时：服务没了 → 可信表永远下不来 → 驱动全程放行，等于关掉但不报错。想彻底清干净还是跑 `uninstall.ps1`。

---

## 17. v2.3：堵住“改名绕过”，并让保护在重启后自己站起来

### 17.1 漏洞：把 powershell.exe 复制改名就能写

v2.1 之后实测发现一个绕法：

```
copy C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe C:\SbgTest\psfake.exe
C:\SbgTest\psfake.exe -Command "Set-Content C:\Windows\System32\sbg_f.tmp x"
→ 成功写入
```

原因：借壳宿主名单按 **映像文件名** 匹配。`psfake.exe` 不在名单里，签名又确实是微软的，于是被判为可信。

### 17.2 现在的做法：按“身份名”二次匹配

- 进程映像除了比文件名，还读它版本资源里的 `OriginalFilename`（资源原始文件名）。
- 复制不改资源：`psfake.exe` 的身份名仍然是 `PowerShell.EXE`，照样命中名单 → 拒绝。
- 攻击者想改掉资源，就必须改二进制；一改，微软签名失效 → 不再是可信发布者 → 依旧拒绝。两条路都堵死。

实测（同一台 Win10 19041）：

| 场景 | v2.1 | v2.3 |
|---|---|---|
| 管理员直接写 System32 | 拒绝 | 拒绝 |
| SYSTEM + cmd.exe | 拒绝 | 拒绝 |
| SYSTEM + fsutil.exe（微软签名、不在宿主名单） | 放行 | 放行 |
| SYSTEM + 自签 exe | 拒绝 | 拒绝 |
| **改名 powershell → psfake.exe 写入** | **放行（漏洞）** | **拒绝**（日志记 pid + 映像路径） |
| 改名 powershell 覆盖已存在文件 | 放行 | 拒绝，文件哈希不变 |
| 读 kernel32.dll / 写 C:\Windows\Temp | 正常 | 正常 |

### 17.3 开机自启的坑（这次真踩到了）

v2.2 部署后重启，`fltmc` 里没有 SbgFilter，服务日志每 3 秒刷一次“等待驱动就绪…”，保护形同关闭。原因：

- `install.ps1` 默认把驱动注册成 `start= demand`（按需加载），只有加 `-BootStart` 才是开机加载；
- 后台服务是 `auto`，于是服务起来了，驱动没起来，且服务只会干等，不会自己拉。

修法两条，任一都能救：

1. **驱动默认改成开机加载**：`install.ps1` 现在默认 `start= system`，想按需加载才加 `-DemandStart`；
2. **服务自愈**：驱动没就绪时，服务每 10 秒调用一次 `StartService("SbgFilter")`（它本身是 SYSTEM，有权限），日志打印 `[自愈] 驱动未就绪，已请求启动 SbgFilter 服务`。

重启复测：开机 60 秒内驱动进入过滤链、模式仍是 `mode=3`、管理员写 System32 立即被拒、`System` 日志无 BugCheck(1001) 蓝屏记录。

### 17.4 顺带确认的两件事

- **DriverStore 是真 ACL 在挡**：`fsutil file createnew C:\Windows\System32\DriverStore\x.tmp` 报 `Access is denied`（NTFS 权限，非我们），我们这层只在 ACL 放行时才轮到判定；也就是说厂商正规安装走 `pnputil` 时，写入者是微软签名工具 → 放行。
- **解锁/自动回锁仍正常**：`protect off 3` 后清理探针（System32\sbg_c.tmp、payload.bin 等）成功，`protect on` 立即回到“介质受写保护”。

---

## 18. CPU 占用优化（v2.4 → v2.6）

### 18.1 问题
v2.3 部署后在测试机上测到**空闲单核占用 9%**（这台机器几乎没负载）。对常驻安全组件来说这是不合格的，笔记本上会持续发热、掉续航。

### 18.2 定位过程（不是拍脑袋调参）
1. 先按线程采样，确认热点集中在策略线程（负责维护“可信签名进程表”）；
2. 在代码里埋计时点，把耗时拆成：进程枚举 / 缓存未命中 / 验签 / 决策收集 / 监看 / 统计；
3. 数据（每 30 秒一轮）：可信表刷新 29 次却吃掉 570ms，**枚举只占 46ms，验签占 664ms，缓存未命中 1151 次**（全机只有 160 个进程）。

### 18.3 三个真正的根因
| # | 根因 | 表现 | 修法 |
|---|---|---|---|
| 1 | 进程名由内核返回时**不带结尾 0**，我直接 memcpy 后字符串比较永远不相等 | PID 缓存全部失效，每秒把 160 个进程重新验签 | 拷贝后显式补 `Exe[nameLen/2] = 0` |
| 2 | PID 缓存用 `pid % 2048` **单槽直映射**，实测 163 个进程里有 38 个撞格、互相覆盖 | 撞格的那批进程每轮都重验 | 改成开放寻址：顺延探测 8 格，并回收最旧记录 |
| 3 | 验签结果只按 PID 缓存 10 秒，且每次校验都要 `CreateFile`（本机单次 ~0.77ms） | 周期性“验签风暴” | 增加**按文件身份**（卷序列号 + 文件索引 + 修改时间 + 大小）的签名缓存，命中不再开文件；文件被替换或原地改动都会失效重验 |

### 18.4 结果
| 版本 | 空闲单核 CPU | 说明 |
|---|---|---|
| v2.3 | ~9.0% | 每 400ms 全量枚举 + 全量查路径/验签 |
| v2.4 | 6.4% | 加 PID 判定缓存（10s TTL） |
| v2.5 | 4.1% | 刷新 600ms、统计 1s、主循环 40ms |
| v2.6 中间版 | 2.0~2.6% | 换 `NtQuerySystemInformation` 枚举、刷新 1s |
| **v2.6 定版** | **0.13% ~ 0.23%** | 修掉三个根因后，实测无缓存未命中 |

内存常驻 8~9MB，驱动 47KB。

### 18.5 新增的诊断日志
`SbgService.log` 每 5 分钟打一行：

```
[性能] 本轮: 策略线程 146次/109ms 主循环 273次/34ms 可信表 29次/51ms 决策 3ms 监看 17ms 统计 0ms | 枚举 49ms 缓存未命中 0 次/验签 0ms
```

“缓存未命中”长期应为个位数（新起进程才会命中一次验签）；如果它持续很大，说明缓存又开始失效，可直接据此定位。

---

## 19. v2.6 定版验收记录（Win10 19045.6456 实机）

| 用例 | 期望 | 实测 |
|---|---|---|
| 管理员直接写 `C:\Windows\System32` | 拒绝 | 拒绝，错误“介质受写入保护” |
| 写 `C:\Windows\Temp`、`ProgramData`、`Windows\Logs` | 放行 | 放行 |
| SYSTEM + `cmd.exe` 写 System32（借壳） | 拒绝 | 拒绝 |
| SYSTEM + `fsutil.exe`（微软签名、非借壳） | 放行 | 放行 |
| SYSTEM + 改名版 powershell（`psfake.exe`，靠 OriginalFilename 识别） | 拒绝 | 拒绝，日志记 `pid=100 C:\SbgTest\psfake.exe` |
| 改名 System32 内现有文件（`notepad.exe`） | 拒绝 | 拒绝，原文件仍在 |
| 读 `kernel32.dll`、执行 `cmd /c ver` | 正常 | 正常 |
| `protect off 3` → 写入 → `protect on` | 解锁可写、回锁只读 | 均符合 |
| 重启整机 | 驱动/服务自启、模式仍为 3、拦截生效 | 均符合，写入仍被拒 |
| 蓝屏 | 无 | `System` 日志近 7 天无 BugCheck(1001) |
| 开机后空闲 CPU | ≤1% | 0.21% 单核 |

### 19.1 已知边界（保持不变）
- `svchost` 共享宿主内的第三方服务 DLL 写入，写入者镜像仍是 `svchost.exe`（微软签名）→ 放行；要堵需做模块级判定，属另一量级工程。
- 厂商白名单默认只信微软；NVIDIA / VMware / Intel 等需 `SbgCli pub add "<签名者>"` 或写 `trusted.txt`。
- `rundll32` / `msiexec` / `pnputil` 故意不进借壳名单（否则正规安装全废）。
- 保护目录自身 ACL 仍生效，本模块只在 ACL 已放行时接管判定。

---

## 20. v2.7：被拒写入的 1.4 秒延迟（实测发现并修掉）

### 20.1 现象
用秒表量“往 System32 写一个文件被拒”的耗时：**1440 / 1406 / 1410 / 1413 / 1421 ms**，新起的进程更差（1572~1981ms）。功能是对的，体验是坏的——真机上复制一批文件进受保护目录会一顿一顿地卡，而且每次写都要重新等。

### 20.2 原因
驱动里为了让“刚启动的一次性系统工具（sfc / pnputil / TiWorker）”有时间被服务算进可信表，在裁决里放了一个 `90 次 × 1ms` 的等待循环。`KeDelayExecutionThread` 的粒度约 15ms，于是每一笔被拒的写入都实付 ~1.35 秒，且没有任何记忆。

### 20.3 修法（两处，都在驱动里）
1. **按进程年龄裁决**：取写入者进程的创建时间（`PsGetProcessCreateTimeQuadPart`，ntoskrnl 导出，WDK 头里无原型，已自行声明）。
   - 进程已经活了 2.5 秒以上，服务至少刷新过两轮还没把它列入可信表 → **立刻拒绝，零等待**；
   - 只有真正的“刚起”进程才进等待窗口，窗口上限是“被认出来”或“年龄到 2.5 秒”，先到先退。
2. **拒绝缓存**：同一 PID 判过拒后 5 秒内再写，直接拒，不再走判定与等待（256 槽直映射，冲突只会导致多等一次，不会误放行）。

### 20.4 结果

| 场景 | v2.6 | v2.7 |
|---|---|---|
| 老进程写 System32 被拒 | ~1.41 s | **0 ms（实测 0~2ms）** |
| 同一进程连写 5 次 | 5 × 1.41 s | 首次 0ms，后续 0ms |
| 新起进程（cmd/powershell）写被拒 | ~1.6~2.0 s | 首次 ≤2.5 s（等待窗口），之后 0ms |
| 新起的微软签名工具写受保护目录 | 放行 | 仍放行（窗口内被识别） |

### 20.5 顺带确认的崩溃来源
12/19 12:58 那次 0x3B（`FLTMGR+0xe42d`）是早期版本在**非 IRP 型请求**上调 `FltCbdqInsertIo` 造成的；现在的 `SbgCanInspect` 已有一道 `FLTFL_CALLBACK_DATA_IRP_OPERATION` 硬门槛，当前版本复测：驱动装入后 `BugCheck(1001)` 计数为 0、`意外关机(41)` 计数为 0。

（12/18 的三次 0x50 与更早的崩溃均发生在驱动装入之前，转储里没有 SbgFilter。）

### 20.6 v2.7 又补的两处（测出来的，不是猜的）

**① 表还没下发时的“假故障”**：服务刚启动的一两秒里，可信表还没推到驱动，旧逻辑把这当成“不归密封管”，继续走原流程 → 挂起等审批。密封模式下没人审批，于是 `MRT.exe` 写 `System32\MRT\...` 被挂 30 秒后失败（日志里就是那条 `[超时] pid=3812 ...MRT.exe`）。
现在这段窗口一律**放行**（`SBG_SEAL_ALLOW`），宁可开机后一两秒不设防，也不制造系统组件的假故障。实测：停服务后立刻写 System32 → 5ms 内被拒（沿用旧表，fail-secure），不再出现 30 秒挂起。

**② 等待窗口从 2.5 秒收到 1.5 秒**：服务刷新周期 1 秒，1.5 秒必然赶上一轮，够用。

### 20.7 v2.7 实测汇总（Win10 19045.6456）

| 用例 | 结果 |
|---|---|
| 老进程写 System32 | 拒绝，1~33 ms（首笔含判定，之后 0~1ms） |
| 新起 powershell 写 System32 | 首笔 786ms（等待窗口内未获信任后被拒），次笔 3ms |
| 写 `System32\MRT\...`（模拟 MRT） | 5ms 内拒绝，无挂起 |
| 服务停掉瞬间写 System32 | 5ms 内拒绝（沿用已有可信表） |
| SYSTEM + `fsutil` 建文件 | 放行（微软签名、新进程、窗口内被识别） |
| 写 `Windows\Temp` ×400 | 全部放行，917ms |
| 24 并发 × 5 次拒绝写入 | 无崩溃、过滤链在、两服务 RUNNING |
| 读取 `kernel32.dll`、改名 `notepad.exe` | 正常 / 被拒 |
| 驱动装入后 BugCheck(1001) | 0 次（当前构建 18:46 起持续运行） |
| 空闲 CPU / 内存 | 0.003% 单核 / 9.1MB |
| 启动类型 | 驱动 `SYSTEM_START`、服务 `AUTO_START`（开机自启） |

> 注：本轮最后一次“重启复核”未由我执行（工具的关机/重启操作被安全策略拦下），开机自启是靠服务配置 + 上一轮 v2.6 的实机重启验证得出；你自己重启一次即可确认 v2.7 同样生效。

---

# 21. v2.8：用户态服务中枢 + 卡片式面板 + 历史事件环

## 21.1 这一版要解决的问题

v2.7 的判定链已经很稳（密封只读、签名判定、临时解锁、审批），但界面和“中枢”两处不合格：

1. **界面**：黑底 + 表格（ListView）形态，用户明确否掉；且刷新时有爆闪。
2. **中枢**：驱动的挂起请求只有面板在收，**面板一关，没人接通知、没人跑超时**，配置也没人持久化 —— 这不是产品，是个玩具。
3. **看不到密封秒拒**：密封模式下驱动是同步秒拒（不等审批），这类事件没有“待批槽”可放，面板只能显示一个计数，看不见“谁、动了什么、什么时候”。

## 21.2 用户态服务 `SbgService.exe`（真中枢）

| 职责 | 实现 |
|---|---|
| 与驱动双向通信 | `\\.\SbgFilterCtl` 上 `IOCTL_SBG_GET_EVENT` 轮询挂起请求，`IOCTL_SBG_DECIDE` 回放行/拒绝 |
| 审批队列 + 超时 | `gBus->Slots[256]` 做队列；`CollectDecisions()` 每秒回收面板决策，并本地计时，超时（默认 30s）自动拒绝 |
| 白名单 / 厂商规则 | `whitelist.txt`（镜像名）、`publishers.txt`（厂商）、`trusted.txt`、`hostlist.txt`、`installmode.txt`、`baseline.dat`、`sbgconfig.ini`，改文件 1 秒内自动重载 |
| 签名判定缓存 | `gSigCache[256]`（TTL 1h）、`gPidCache[2048]`（TTL 300s），避免每次 IO 都验签 |
| 开机自启 | `SERVICE_AUTO_START`，`LocalSystem` 运行 |
| 崩溃自愈 | `sc failure reset= 86400 actions= restart/5000/restart/15000/restart/60000` |
| UI 关闭后仍工作 | 与面板只通过共享内存总线交互，面板不在 → 事件照收、超时照跑、配置照存 |

> 结论：面板只是“显示器 + 遥控器”。关掉面板，密封只读、审批超时、白名单放行全部照旧。

## 21.3 总线 v2：加一条只读历史环

面板要显示“最近发生了什么”，但密封秒拒没有待批槽。做法是在共享内存尾部追加一个**只读历史环**，由服务单向下标推进，面板只读：

```c
#define SBG_HIST_SLOTS 64
typedef struct _SBG_HIST_ITEM {
    volatile long      State;      /* DENIED / TIMEOUT / APPROVED / AUTO / GONE */
    unsigned long      Pid, Operation, Count, Reserved;
    unsigned long long TimeStamp;
    wchar_t            ProcessPath[260];
    wchar_t            Path[520];
} SBG_HIST_ITEM;

typedef struct _SBG_BUS {
    ...
    volatile long  HistHead;        /* 已写入总条数，单调递增，不取模 */
    SBG_HIST_ITEM  Hist[SBG_HIST_SLOTS];
} SBG_BUS;
```

服务端 `SbgHistPush()` 在五处推入：密封秒拒、审计事件、白名单自动放行、人工批准/拒绝、超时；**同 PID + 同操作 + 同路径**在最近 12 条内合并（`Count++` + 刷新时间），避免一个安装程序刷屏。面板按“N 次”显示。

`SBG_BUS_NAME = Global\SbgBus_v2`、`SBG_BUS_VERSION = 2`，Magic/Version 不符就当“服务未连接”，不会读到脏数据。

## 21.4 一个藏得很深的坑：面板永远显示“服务未连接”

现象：服务 RUNNING、日志正常、驱动在拦，但面板一直显示“服务未连接”。

真因：**服务用默认 DACL 创建的 `Global\` 共享内存，提权管理员进程只能读、不能写**。
实测 `OpenFileMappingW(FILE_MAP_ALL_ACCESS)` 返回 `ERROR_ACCESS_DENIED(5)`，`FILE_MAP_READ` 才能成功 —— 面板拿不到写权限 → `gBus = NULL` → 界面判定未连接。

修复两处：

- 服务：`ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;AU)", ...)` + `SECURITY_ATTRIBUTES` 传给 `CreateFileMappingW`。
- 面板：三级降级 `ALL_ACCESS → READ|WRITE → READ`，并用 `gBusW` 记录是否可写；只读视图下**不能**对 `HistHead/ServiceAlive` 做 `InterlockedCompareExchange`（会写内存触发 AV），改普通读。

## 21.5 卡片式浅色面板（不用 ListView、不要黑、不爆闪）

配色（Fluent 浅色）：底 `#F3F4F6`、卡片白、描边 `#E4E7EC`、正文 `#1C2026`、强调蓝 `#2563EB`、红 `#C52828`、绿 `#15803D`、琥珀 `#A15407`。

结构：

- 顶栏：标题 + 右侧“用户态服务运行中 / 未连接”
- 状态大卡：圆点 + 大标题（只读保护中 / 已临时解锁 / 审计模式 / 审批模式 / 服务未连接）+ 副标题 + 保护范围 + 右侧主按钮（临时解锁 30 分钟 ⇄ 立即恢复只读）
- 5 张指标卡：已拒绝写入 / 待审批 / 已批准 / 超时 / 可信进程
- “最近事件 · N 条” + 刷新 / 日志 / 打开目录
- 事件卡片：3 列自适应网格，状态胶囊、操作·N 次、路径省略、`PID xx · 返回 错误 19（介质受写保护）`；待审批卡带“批准 / 拒绝”按钮
- 底栏：`SbgFilter · altitude 389980 · 保护路径 N 条 · 审批超时 N 秒`

**四道防爆闪**（这是“不要闪”的工程答案）：

1. 窗口类 `hbrBackground = NULL`，`WM_ERASEBKGND` 直接 `return 1`（系统不再擦背景，第一闪就没了）
2. 全部画进 32bpp 顶朝下 `CreateDIBSection`，一帧画完一次 `BitBlt`（单次呈现，不逐控件刷）
3. 1 秒定时器只做 FNV 签名比对（`Fnv1()`），内容没变就不重绘（空闲时完全不画）
4. 窗口**隐藏创建**，首帧画好再 `ShowWindow`（去掉启动白框）

DPI / 窗口几何：创建后 `GetDpiForWindow` → 重建字体 → 按 `GetMonitorInfoW` 工作区计算尺寸（`D(1120)×D(780)`，夹到工作区 −`D(32)`）→ `SetWindowPos` 到 `work.left+D(24), work.top+D(16)`。解决了两件事：125% 缩放下窗口压到任务栏（底栏被遮）、以及窗口被系统“还原”后跑到屏幕外。

**v2.8 新增：越界自校正 `EnsureOnScreen()`** —— `WM_SHOWWINDOW` / `WM_EXITSIZEMOVE` 时检查窗口与工作区是否还有足够重叠，跑出去就拉回左上角。实测：`SetWindowPos(-900, 900)` 后隐藏再显示，窗口自动回到 `(30, 20)`。

## 21.6 CLI 决策改走总线

`SbgCli allow|deny <id>` 原来直连 `IOCTL_SBG_DECIDE`，当服务已经接管这条挂起（或刚好超时）时会拿到 `1168（找不到元素）`，看着像失败。现在改为：**先扫描总线槽位找 `Id` 相同的 PENDING 并回写 `APPROVED/DENIED`，找不到再退回 IOCTL**。

实测输出：`已下发：id=9 批准（经用户态服务）` → 文件落地 → `批准 3 / 刚批准放行 3`。

## 21.7 v2.8 实测（Win10 19045，1920×1080 @125%）

| 用例 | 结果 |
|---|---|
| 服务 / 驱动 | 均 RUNNING；`fltmc` 显示 `SbgFilter 389980` |
| 第三方写 System32 | `The media is write protected.`（错误 19） |
| 第三方删 `drivers\etc\hosts` | 拒绝（同上） |
| 第三方改名 hosts | 拒绝（同上） |
| 第三方以追加方式打开 hosts | 拒绝（同上） |
| `SYSTEM` 身份跑第三方进程写 System32 | 照样拒绝（**判定看镜像签名，不看令牌**） |
| 微软签名 `fsutil file createnew` | 放行，文件创建成功 |
| 读取 hosts | 正常（21 行） |
| 写用户目录 | 正常 |
| 面板点击“批准” | 日志 `[人工] 批准`，文件落地，已批准 +1、刚批准放行 +1 |
| 面板点击“拒绝” | 日志 `[人工] 拒绝`，文件未创建 |
| 待批不处理 30s | 日志 `[超时]`，自动拒绝 |
| 临时解锁 10 分钟 → 删测试文件 → 回锁 | 解锁期间可删，回锁后立刻恢复错误 19 |
| 事件卡片合并 | 同 PID+同路径+同操作显示“创建/写入 · 3 次” |
| 窗口越界自校正 | `(-900, 900)` → `(30, 20)` |
| 卸载脚本 | 6 步全过，含“System32 已可正常写入（保护确实解除）” |
| 卸载后重装 | 一次通过，模式仍是密封，第三方写入立即被拒 |
| BugCheck(1001) | 0 次（本轮全程） |

## 21.8 升级与卸载

```powershell
# 升级：直接重跑安装脚本即可（v2.8.1 起它会自己停服务、卸驱动、解封印、再覆盖文件）
pwsh -File install\install.ps1

# 卸载（会停服务、卸驱动、删文件、清证书，并自检 System32 是否已可写）
pwsh -File install\uninstall.ps1
```

> 注意：卸载脚本会删除自签证书；重新安装后若要给 `SbgFilter.sys` 验签，需要重新 `Import-Certificate install\SbgTest.cer`（Root + TrustedPublisher）并保持 `testsigning on`。

## 21.9 已知边界

- 历史环在服务重启后清空（共享内存随服务重建），只影响“最近事件”列表，不影响判定与计数。
- 判定依据是镜像签名（含 `OriginalFilename` 防改名），**不**按令牌/用户放行；因此 SYSTEM 权限的第三方程序同样被挡，这是设计目标而非缺陷。
- 面板只读视图（拿不到写权限）时，“批准/拒绝”按钮会静默不生效 —— 正常单机部署下服务会用显式 DACL 建总线，不会出现这种情况。

---

## 22. v2.8.1：真实安装包实测 + 覆盖安装（升级）修复

这一章回答一个具体问题：**密封只读开着，第三方安装包还能不能装？装了会不会把用户坑死？** 全部在 Win10 19045 测试机上、密封模式（`mode=3`）下实跑。

### 22.1 实测矩阵

| 安装包 | 签名者 | 安装时是否要写受保护目录 | 结果 | 拦截计数 |
|---|---|---|---|---|
| Tailscale `tailscale-setup.msi`（163.7MB） | Tailscale Inc.（厂商） | 要：`System32\drivers\wintun.sys` | **装成功**，`wintun.sys` 落地、Tailscale 服务 RUNNING | 0 |
| VirtualBox 7.2.24 `VBoxWin.exe --silent`（169.8MB） | Oracle（厂商） | 要：4 个内核驱动进 `System32\drivers`，还要进 DriverStore | **装成功**，`VBoxSup/VBoxNetLwf/VBoxNetAdp6/VBoxUSBMon` 落地，其中 3 个服务 RUNNING | 0 |
| Notepad++ `npp-inst.exe /S` | Notepad++（厂商） | 不需要（只写 Program Files） | 装成功 | 0 |
| 7-Zip `7z-x64.exe /S` | **未签名** | 不需要（只写 Program Files） | 装成功 | 0 |
| Npcap `npcap-setup.exe /S` | Nmap Software LLC（厂商，签名有效） | 要：直接往 `SysWOW64\wpcap.dll` 写 | **装不上（exit 2）**；日志里 22 条 `[拒绝] … \Windows\SysWOW64\wpcap.dll` | 22 |

结论：

1. **微软签名的安装宿主（msiexec）代装的驱动、进 DriverStore 的驱动包，全部放行** —— Tailscale 和 VirtualBox 这两个“会装内核驱动”的包是硬证据，全程零拦截、零蓝屏、装完服务就是 RUNNING。
2. 只写 Program Files 的安装包（含未签名的 7-Zip）完全无感，保护器不介入任何非保护路径。
3. **Npcap 是唯一被挡的**：它不在微软体系里，签名者也不在厂商白名单，而它偏偏往 `SysWOW64` 丢 DLL。按当前规则这就是“第三方程序改系统目录”，一律 `STATUS_MEDIA_WRITE_PROTECTED`（用户态看到 “介质受写入保护”/错误 19）。

### 22.2 关于 Npcap：这是设计内行为，但不是“我们把它弄坏了”

做了一次对照实验：把模式切到**维护模式（全放行，驱动不参与判定）**再跑同一个 `npcap-setup.exe /S`，结果**照样 exit 2、什么都没装**（临时目录都没动静）。所以 Npcap 在这台机器上装不上是它自己的问题（它的静默安装在纯净 Win10 上本来就常失败），我们只是额外拦掉了它往 SysWOW64 的那次写入。

要装它，两条正规路子（都在产品里）：

```powershell
# 路子一：认厂商——把签名者加进厂商白名单，之后这个厂商往系统目录写就放行
SbgCli.exe sig "C:\path\npcap-setup.exe"      # 先看签名者：Nmap Software LLC
SbgCli.exe pub add "Nmap Software LLC"        # 加白
SbgCli.exe pub list

# 路子二：临时解锁——装完自动回锁
SbgCli.exe protect off 10
```

### 22.3 回归：日常路径与系统自身动作零误拦（同一轮实测）

- 可正常读写：`C:\Windows\Temp`、`C:\Windows\Logs`、`C:\Windows\Prefetch`、`C:\Windows\SoftwareDistribution`、`C:\ProgramData`、用户 `%TEMP%`。
- 系统自身维护：`net user` 建/删账户（SAM 由服务写）成功；`UsoClient StartScan` 触发的 Windows Update 扫描、TiWorker/TrustedInstaller 起来干活，**零拒绝**。
- 受保护目录：`System32`、`SysWOW64`、`WinSxS`、`drivers\etc` 下的写入一律 “介质受写入保护”。
- 补充说明：`dism /cleanup-image` 与 `sfc /scannow` 当轮都返回“有挂起的系统修复需重启”，这是测试机自身的 CBS 挂起状态（`CBS_E_PENDING`），日志里没有任何来自 SbgFilter 的拒绝记录。

### 22.4 修掉的真 Bug：密封状态下无法覆盖安装（升级）

原 `install.ps1` 是“先拷文件、后停服务”，于是在已安装且驱动在跑的时候重跑安装脚本会连续翻车：

- `Copy-Item SbgService.exe` → “文件正被另一进程使用”；
- `Copy-Item SbgFilter.sys C:\Windows\System32\drivers` → 被**自己**拦成 “介质受写入保护”。

v2.8.1 起脚本开头加了“升级前停机”段：

1. `sc stop SbgBaselineGuard`，轮询到不再 RUNNING；
2. 结束 `SbgPanel` / `SbgCli`（它们占着安装目录里的 exe）；
3. `fltmc unload SbgFilter` + `sc stop SbgFilter`，轮询 `fltmc filters` 确认已卸出过滤链（此时封印解除）；
4. 才开始拷文件、重注册驱动与服务。

实测：驱动已加载、服务 RUNNING、密封状态下的覆盖安装 → “驱动已卸载，只读封印已解除 → 部署 → 驱动已加载 → 服务注册”，一次通过；装完立刻验证 `Set-Content C:\Windows\System32\...` 仍然 “介质受写入保护”，封印没丢。


## 23. v2.9：判定反转 + 系统应用纳入 + 临时/缓存重定向 + 托盘

### 23.1 为什么反转判定

v2.8 的口径是「微软签名就信」，再用 `hostlist.txt` 把 `cmd/powershell/robocopy` 这类通用工具减掉。这是黑名单，永远漏：实测 `esentutl.exe /y src /d C:\Windows\System32\xx` 一路畅通——它微软签名、又不在黑名单里。

v2.9 反过来：**只有真正负责把系统文件落盘的「系统维护宿主」才可信**，其余一律“介质受写入保护”。名单以外的微软签名程序（`esentutl`、`certutil`、`robocopy`、`powershell`…）全部按第三方处理。

内置 15 条（`gDefaultServicing`）：

```
msiexec.exe  TrustedInstaller.exe  TiWorker.exe  drvinst.exe  pnputil.exe
dism.exe     dismhost.exe          wusa.exe      poqexec.exe  sfc.exe
sfc_os.exe   svchost.exe           spoolsv.exe   MpCmdRun.exe MsMpEng.exe
```

匹配规则：**文件名 + 版本资源里的 OriginalFilename 双查**（改个名照样认得出），并且仍然要求镜像本身是微软签名。

`svchost.exe` 整体放行驶是现代 Windows 的结构性妥协：Windows Update、AppX/商店部署、打印后台都跑在服务宿主里，按文件名分不出来。要更严只能上 `legacy=0` + 收紧名单，代价是商店与更新一起坏。

### 23.2 `servicing.txt`：往内置名单上「叠加」

- 一行一个可执行文件名，`#` 开头是注释；**空文件/只有注释 = 纯内置名单**。
- 文件里的条目是**追加**，不是覆盖；所以 `SbgCli serving add xxx.exe` 真能放行，`serving del` 也真能撤回。
- 内置那份删不掉（`serving del` 只影响文件里的条目）；要彻底退回 v2.8 行为用 `SbgCli serving legacy on`。

```
SbgCli serving                       # 看当前生效的名单
SbgCli serving add esentutl.exe      # 临时放行（实测：放行后 esentutl 立刻能写 System32）
SbgCli serving del esentutl.exe      # 撤回（实测：下一轮枚举就恢复拒绝，错误 19）
SbgCli serving legacy on|off         # 旧判定 / 新判定
```

### 23.3 保护范围扩到 9 条（系统应用部分）

```
\Windows\System32
\Windows\SysWOW64
\Windows\System32\DriverStore
\Windows\WinSxS
\Program Files\Common Files\Microsoft Shared
\Program Files\WindowsApps          <- v2.9 新增
\Windows\SystemApps                 <- v2.9 新增
\Program Files\Windows Defender     <- v2.9 新增
\ProgramData\Microsoft\Windows Defender  <- v2.9 新增
```

说明：`WindowsApps` 与 `Windows Defender` 这两个目录的 DACL 本身就把普通管理员挡在外面，所以非提权程序看到的是“拒绝访问”（ACL 判在前面），而不是“介质受写入保护”；两种都是写不进去，效果一致。`SystemApps`、`Common Files\Microsoft Shared` 则是标准的错误 19。

### 23.4 临时文件与缓存重定向（说明书里的那条）

目标：C 盘受保护目录之外的“系统自留地”不再天天长垃圾，用户态临时文件、浏览器缓存统一落到一个可控目录。

- 机器级 `TEMP`/`TMP` → `C:\SbgData\Temp`（首次改写前把原值备份到 `HKLM\SOFTWARE\SbgBaselineGuard` 的 `OrigTemp`/`OrigTmp`）
- 每个已登录用户 `HKU\<SID>\Environment` 的 `TEMP`/`TMP` → `C:\SbgData\Users\<SID>\Temp`
- Chrome / Edge 的 `DiskCacheDir` 策略 → `C:\SbgData\Cache\Chrome`、`C:\SbgData\Cache\Edge`
- 目录用 SDDL `D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;0x1301bf;;;BU)` 建 ACL，SYSTEM/管理员全权、用户可读写
- 改完广播 `WM_SETTINGCHANGE`，新起的进程立刻用新路径；已开的程序要重启才换

```
SbgCli cache            # 看状态：开关、根目录、机器 TEMP 现值
SbgCli cache on|off
SbgCli cache root D:\SbgData
```

卸载时会把机器 `TEMP`/`TMP` 还原成备份值，并删掉 Chrome/Edge 的 `DiskCacheDir` 策略键（`install.ps1` 卸载段已包含）。

### 23.5 托盘助手 `SbgTray.exe`

登录自启（计划任务 `SbgTray`，最高权限），托盘图标用系统盾牌：

- 左键/双击：打开主界面
- 右键菜单：打开主界面 / 临时解锁 30 分钟 / 立即恢复只读 / 查看拦截日志 / 打开数据目录 / 退出托盘
- tooltip 每 3 秒刷新：`只读保护中 · 已拒绝 N` 或 `临时解锁中 · 剩 mm:ss`
- 托盘只是“遥控器”，对驱动的操作走 IOCTL；托盘退出不影响防护（服务还在）

### 23.6 实测矩阵（Win10 19045.6456，testsigning=Yes，密封模式）

| 动作 | 结果 |
| --- | --- |
| `powershell` 写 `System32\sbg_t1.txt` | 拒绝，介质受写入保护 |
| `esentutl /y … /d System32\sbg_t2.txt` | 拒绝，`CreateFile: (19)`（v2.8 的漏点已堵） |
| `powershell` 写 `Windows\SystemApps\…` | 拒绝，错误 19 |
| `powershell` 写 `Common Files\Microsoft Shared\…` | 拒绝，错误 19 |
| `powershell` 写 `Program Files\WindowsApps\…` | 拒绝（ACL 先挡，DACL deny） |
| `powershell` 删 `System32\sbg_t2d.txt` | 拒绝，删除同样受保护 |
| `msiexec /i tailscale-setup.msi /qn` | 成功，退出码 0，安装目录正常生成 |
| `SbgCli serving add esentutl.exe` | 名单 15→16，esentutl 立刻能写（Operation completed successfully） |
| `SbgCli serving del esentutl.exe` | 名单 16→15，下一轮立刻恢复拒绝 |
| `SbgCli mode maint` → 写 `System32` | 成功；`mode sealed` 后立刻又是拒绝 |
| 缓存重定向 | `C:\SbgData\{Temp,Users\<SID>\Temp,Cache\Chrome,Cache\Edge}` 全部落地，`HKLM … Chrome/Edge DiskCacheDir` 已写 |

### 23.7 这一版踩到的真坑：名单只剩 2 条

现象：日志稳定输出「维护宿主名单 2 条」，可信表 = 0，于是全员不可信 = 全盘只读（Windows Update、商店、安装包全废）。

根因不是逻辑写错，而是 `fgetws(line, 64, f)` 的缓冲区只有 64 个宽字符：`servicing.txt` 里的注释行很长，被**截成两段**，后半段不以 `#` 开头，于是被当成两个“宿主名”读进名单，把内置的 15 条整体替换掉了。

修法（都已在 v2.9 里）：

1. 行缓冲 64 → 256，并识别“读满且无换行”的超长行，剩余部分直接丢弃；
2. 剥掉 BOM（`U+FEFF`），否则首行会变成一个名字；
3. 跳过前导空白后再判 `#`；**一行里出现空格就跳过**（防止把注释里的“msiexec.exe TrustedInstaller.exe…”当成条目）；
4. 文件条目改为**叠加**而不是替换；
5. 兜底：解析完如果名单少于 3 条，直接回落到内置 15 条，并周期性打日志。

启动日志现在会明确打印 `[名单] 维护宿主共 15 条（白名单模式=1）`，以后一眼就能看出名单有没有被搞坏。

---

## 24. v2.9.1：驱动与服务一起开机自启，托盘自启修好的那一版

### 24.1 三个自启件的正确关系

| 组件 | 启动类型 | 谁拉起 | 说明 |
|---|---|---|---|
| `SbgFilter`（minifilter） | `SYSTEM_START`（`start= system`） | 内核在系统启动阶段 | 加载顺序组 `FSFilter Activity Monitor`，依赖 `FltMgr` |
| `SbgBaselineGuard`（服务） | `AUTO_START`（`start= auto`） | SCM | **依赖 `SbgFilter`**：SCM 会先把驱动拉起来，再启动服务 |
| `SbgTray`（托盘） | 计划任务「登录时」 | Task Scheduler | 最高权限、交互式令牌 |

服务侧还留了一手自愈：`RunLoop` 里发现控制设备打不开，会 `StartServiceW("SbgFilter")` 主动补拉一次（服务本身是 SYSTEM，有 START 权限）。

### 24.2 托盘「开机没图标」的真因

`install.ps1` 原来这样注册任务：

    schtasks /create /tn SbgTray /tr "\"$trayExe\"" /sc onlogon /rl highest /f

PowerShell 往原生程序传参时会吃掉内层引号，任务被存成：

- `Command` = `C:\Program`
- `Arguments` = `Files\SbgBaselineGuard\SbgTray.exe`

任务状态依旧显示 `Ready`，但一登录就以 `0x800700C1`（不是有效的 Win32 应用）失败。**症状就是“托盘程序明明在、计划任务也在，开机就是没有图标”。**

修法：

1. 改用计划任务 cmdlet，`Execute` 与参数分开存：
   `New-ScheduledTaskAction -Execute $trayExe`；`Register-ScheduledTask` 前先 `schtasks /delete` 掉旧任务；注册后用 `Get-ScheduledTask` 回读 `Actions[0].Execute` 校验是否等于完整路径。
2. `SbgTray.c` 里 `Shell_NotifyIcon(NIM_ADD)` 不再“一次失败就退出”：最多重试 60 次、每次间隔 2 秒，并只在第 1/10/20… 次写日志，避免开机瞬间 Explorer 通知区未就绪把托盘直接送走。

### 24.3 「安装或卸载应用功能失效」到底是什么

通知中心里那条 toast 的原文（从 `wpndatabase.db` 的 WAL 里读出来的）是：

> 程序和功能 —— 安装或卸载一个或多个 Windows 功能或更新失败。

对应事件是 Windows Update 装 **KB890830 恶意软件删除工具** 两次失败（`0x8024200B`，更新处理器回退），随后 18:44 安装成功、`System32\MRT.exe` 为 5.148。失败窗口正好落在早期坏版本（服务起不来、驱动上来就挂起审批）那段时间。商店 AppX 全程没被拦：同期批量更新 20 多个应用全部 `安装成功`。

### 24.4 顺带修的：开机前几秒不再咬系统维护

驱动默认模式从 `NORMAL`（挂起等审批，30 秒超时）改成 `AUDIT`（只记录不拦），服务连上后立刻切成配置模式（默认 `SEALED`）。

原因：开机最初 1~3 秒服务还没连上控制端口，此时 CBS / TiWorker / Windows Update 写 `System32`、`WinSxS` 会被挂起 30 秒再失败，正好制造“功能/更新安装失败”的通知。

实测对照：

| 状态 | `SbgCli stats` 模式 | 写 `System32` 结果 |
|---|---|---|
| 只加载驱动、服务未起 | 模式 2（AUDIT），保护路径 5 条 | 写入成功 |
| 服务起来后 | 模式 3（SEALED），保护路径 9 条，可信 80 | 「介质受写入保护」 |

### 24.5 自启链验证方法（不重启也能验）

    sc stop SbgBaselineGuard
    fltmc unload SbgFilter
    sc start SbgBaselineGuard      # 只启服务
    sc query SbgFilter             # 应为 RUNNING（被依赖带起来）
    fltmc filters                  # 应能看到 SbgFilter，2 个实例

v2.9.1 实测通过：服务单独启动后驱动自动就位，`SbgCli stats` 直接是模式 3。

---

## 25. v2.9.2 → v2.9.3：整机缓存与临时文件重定向

### 25.1 目标

不只是改环境变量——那只能管住“以后新起的进程读 `%TEMP%`”。Windows 里有一批**写死路径**的缓存目录（`C:\Windows\Temp`、WU 下载、交付优化、字体缓存、INetCache、缩略图），环境变量对它们完全无效，只能从文件系统层接管：把原目录变成指向新根目录的**目录联接（junction）**。

重定向根默认 `C:\SbgData`（`SbgCli cache root D:\SbgData` 可改）。

### 25.2 接管清单

| 原位置 | 接管到 | 层级 |
|---|---|---|
| `%SystemRoot%\Temp` | `Sys\WindowsTemp` | 系统 |
| `%SystemRoot%\SoftwareDistribution\Download` | `Sys\WU-Download` | 系统 |
| `...\NetworkService\...\DeliveryOptimization` | `Sys\DeliveryOptimization` | 系统 |
| `...\LocalService\...\FontCache` | `Sys\FontCache` | 系统 |
| `...\LocalService\...\INetCache` | `Sys\INetCache-LS` | 系统 |
| 每个 profile 的 `...\Windows\INetCache` | `Users\<SID>\INetCache` | 用户 |
| 每个 profile 的 `...\Windows\Explorer`（缩略图/图标缓存） | `Users\<SID>\Explorer` | 用户 |
| 机器 `TEMP`/`TMP` | `Temp` | 环境变量 |
| `HKU\<SID>\Environment` 的 `TEMP`/`TMP`（含 `S-1-5-18/19/20` 服务账户） | `Users\<SID>\Temp` | 环境变量 |
| Chrome / Edge 磁盘缓存策略 | `Cache\Chrome`、`Cache\Edge` | 浏览器 |

服务账户那三条以前是漏的：`HKU\S-1-5-18\Environment` 会覆盖机器级 `TEMP`，不改的话 SYSTEM 跑的进程仍然写旧目录。

### 25.3 接管方式（三条路径，按可行性逐级降级）

**A. 干净路径（rename）**：整个目录 `MoveFileEx` 到新位置，原位重建同名空目录（沿用原 DACL），再写 mount-point 重解析数据。

**B. 就地清空 + 原地位变联接**：rename 失败时走这条。处理目录里的每一项，然后对**原目录本身**写重解析数据。它只依赖对目录自身的写权限，不需要父目录的 `FILE_DELETE_CHILD`。

**C. 归档区已有同名项时：清源，不合并**。缓存/临时数据没有合并价值，目标里已有同名文件或目录时直接清掉源里的这一项（能删就删，删不掉就排重启删除），不做覆盖式搬迁。

为什么必须要有 B：`C:\Windows` 的 DACL 是 `TrustedInstaller:(F)`、`SYSTEM:(M)`、`Administrators:(M)`，**(M) 不含 DELETE_CHILD**，连 `WRITE_DAC` 也没有。SYSTEM 身份下 `Rename-Item`、`[IO.Directory]::Move`、`MoveFileEx` 一律返回**错误 5**，也无法给自己补 ACE。

为什么必须要有 C：`MOVEFILE_REPLACE_EXISTING` 对**目录无效**。第一次接管把内容搬到 `C:\SbgData` 之后，第二次再搬同名目录时 `MoveFileEx` 直接返回 183（文件已存在）；旧代码把这个 183 当成“被程序占用”，于是每次都失败、每次都排进重启删除队列，永远接管不了。这是 v2.9.2 实测中 `DeliveryOptimization`、已登录用户的 `Explorer` 反复失败的真正原因。

### 25.4 被占用的项：排进重启删除队列（必须递归）

目录里有文件正被服务/驱动打开时（`vmware-*.log`、`DeliveryOptimization\Cache|Logs|State`、`IconCache`），既搬不走也清不空，目录非空就不能变联接（`ERROR_DIR_NOT_EMPTY`）。处理方式是把这些项写进内核重启删除队列（`MOVEFILE_DELAY_UNTIL_REBOOT`），下次开机由会话管理器先删掉，服务随后启动时目录已空，自动完成接管。日志里会写：

    [缓存] C:\Windows\Temp 有 2 项被占用，已排队重启后删除，下次启动接管

**坑：`MOVEFILE_DELAY_UNTIL_REBOOT` 对非空目录是静默失败的**——`MoveFileEx` 返回 TRUE、队列里有记录，但 smss 删除时会因为目录非空而失败，等于白排。所以必须递归：先把目录里的**文件**逐个排进去，**最后**再排目录本身（队列按顺序处理，目录那时才空）。`QueueDeleteTree()` 就是这个递归。

**并且同一目录在一次运行里只排一次**（`gQueueDone[]`），否则每 5 分钟的重试会把队列越写越长——实测跑几轮就到了 120 个元素。

### 25.4.1 接管时机：服务必须在写入方之前启动

`%SystemRoot%\Temp` 里的 `vmware-*.log` 由 `vmtoolsd.exe` 写，`DeliveryOptimization` 由 `DoSvc` 写，`Explorer` 由 shell 写。实测时序：系统 21:45:26 启动，**vmtoolsd 与 MsMpEng 都在 21:45:38 起来**，服务也是 21:45:38——同秒竞争，抢不到。

解决办法不是“更快地重试”，而是**让服务排到最前面**：把 `SbgBaselineGuard` 放进 SCM 加载组 `Base`（`ServiceGroupOrder` 里位于 `Filter`、`File System`、`Event Log`、`PlugPlay`、`TDI` 之前）：

    sc.exe config SbgBaselineGuard group= "Base"

`vmtoolsd`、`WinDefend` 这类无加载组的服务会在所有组之后才启动，因此服务总能先拿到干净的目录。安装脚本里已经写入这一条。

### 25.5 还原语义（关开关 / 卸载）

1. `FSCTL_DELETE_REPARSE_POINT` 只拆联接标记，目录留在原位变成普通空目录——同样避开父目录权限；
2. 目标目录内容逐项搬回原位（`MOVEFILE_REPLACE_EXISTING`）；
3. 环境变量按备份的原始值写回（`HKLM\SOFTWARE\SbgBaselineGuard\Users\<SID>_TEMP`）；
4. 清空 `Links`、`Users` 备份子键。

拆不掉的旧联接（历史上用 `RemoveDirectoryW` 删的）会退回老办法。

### 25.6 查看状态

    SbgCli cache

输出 `[已接管] 原路径 -> 目标` 或 `[未接管] 原路径（目标 …，多为被占用，重启后重试）`。未接管项也会写进注册表（值名前缀 `?`），所以界面不会假装一切都好。

### 25.7 实测（VM，Win10 19045，v2.9.3）

**9 / 9 全部接管**（`SbgCli cache` 全部 `[已接管]`）：

    C:\Windows\Temp                                          -> C:\SbgData\Sys\WindowsTemp
    C:\Windows\SoftwareDistribution\Download                  -> C:\SbgData\Sys\WU-Download
    ...\NetworkService\...\DeliveryOptimization               -> C:\SbgData\Sys\DeliveryOptimization
    ...\LocalService\...\FontCache                           -> C:\SbgData\Sys\FontCache
    ...\LocalService\...\INetCache                           -> C:\SbgData\Sys\INetCache-LS
    C:\Users\Admin\...\INetCache / ...\Explorer               -> C:\SbgData\Users\<SID-1001>\...
    C:\Users\Administrator\...\INetCache / ...\Explorer        -> C:\SbgData\Users\<SID-500>\...

写穿透：向 `Windows\Temp`、`DeliveryOptimization`、`Explorer`、`FontCache` 各写一个探针文件，四处都在 `C:\SbgData` 对应位置出现实体文件（源路径变成“透传视图”）。

防护同时有效：`Set-Content C:\Windows\System32\sbg_probe.txt` 报“介质受写入保护”。

系统功能未受影响：重启后 `vmtoolsd` 写入的 `vmware-vmtoolsd-SYSTEM.log` 落在 `C:\SbgData\Sys\WindowsTemp`，`explorer.exe` 正常起、托盘正常。

**如果你要手工复现“接管失败”的现场**：先 `sc stop VMTools` / `sc stop DoSvc`、`Winlogon\AutoRestartShell=0` 再杀 `explorer`，然后重启服务——这是唯一能让三个目录同时空出来的办法。测试完记得把 `AutoRestartShell` 改回 1 并起 `explorer.exe`。

### 25.7.1 一个必须记住的操作顺序（驱动重载）

**不要用 `fltmc unload SbgFilter` 单独卸驱动**。卸载后 `fltmc load` 会返回 1056（“实例已在运行”），过滤器再也挂不上——此时 `SbgCli` 会报“打开 `\\.\SbgFilterCtl` 失败：2（驱动未加载？）"，防护静默失效。

正确的重载顺序（因为服务依赖驱动，直接 `sc stop SbgFilter` 会报 1051）：

    sc.exe stop SbgBaselineGuard
    sc.exe stop SbgFilter
    sc.exe start SbgFilter
    sc.exe start SbgBaselineGuard

之后用 `fltmc filters` 确认 `SbgFilter` 有两行实例。

### 25.7.2 关闭 → 开启 闭环实测（不重启）

这是最容易被漏掉的一环：用户关掉重定向之后能不能干净还原，再打开还能不能重新接管。

**`SbgCli cache off`**：9 个联接全部拆掉、内容合并搬回原位置，机器 TEMP 还原为 `%SystemRoot%\TEMP`。归档区从 357 个文件 / 307 MB 降到 229 个文件 / 23 MB，剩下的都是还原时正被进程打开、搬不动的（`Windows\Temp` 里 vmtoolsd 的日志、`DeliveryOptimization\Logs|State`、浏览器缓存目录）。日志会明确写“还原不完整，2 项没搬回：<路径>”，不会假装成功。

**同一个会话里立刻 `SbgCli cache on`**：**9 / 9 全部重新接管，不需要重启**，日志九行“就地接管 …”。这条同时验证了 183 那个坑真的被填上了——归档区里还留着同名子目录，旧代码在这里必然反复失败。

其他同轮验证：

- 再执行一次 `cache on` 是幂等的，仍然 9 条 `[已接管]`，不会重复登记联接。
- 写穿透复查：`C:\Windows\Temp\rt.txt` 落到 `C:\SbgData\Sys\WindowsTemp\rt.txt`。
- 防护复查：`SbgCli stats` 模式 3、保护路径 9、白名单 2、可信 77；`Set-Content C:\Windows\System32\sbg_probe2.txt` 报“介质受写入保护”，日志记 `[拒绝] 密封模式，直接拒绝`。
- `PendingFileRenameOperations` 全程为 0 项。

**关于“还原不完整”**：被占用的文件会留在归档区，不会丢，也不会阻塞后续接管。真正卸载时建议先把重定向 `cache off`，再停服务/驱动，最后删目录——此时只剩极少数被占用的临时文件留在 `C:\SbgData`。

### 25.8 已知限制

- **C 盘占用不会下降**：内容只是集中到 `C:\SbgData`，仍在同一分区。要真正省空间得把根目录指到别的分区。
- 重定向对**已运行**的进程不生效（环境变量在进程启动时读取），只有目录联接对所有人立即生效。
- 系统还原点/系统映像备份不覆盖 junction 目标内容，`C:\SbgData` 需自行纳入备份。
- 卸载时会做一次“搬回”，数据量大时耗时（`C:\Windows\Temp` 常有几百 MB）。
- **重启删除队列里残留的旧条目要清掉**：一旦源目录已经是联接，队列里的 `C:\Windows\Temp\xxx` 在下次开机就会被 smss 顺着联接删到 `C:\SbgData` 里去。接管成功后 `ClearPendingUnder()` 会把这个源目录名下的条目从 `PendingFileRenameOperations` 里剔除（只删自己登记的，别人的条目保留）。实测中出现过 120 个重复元素，清完之后才干净。

### 25.9 v2.9.3 修订清单（相对 v2.9.2）

1. `MOVEFILE_REPLACE_EXISTING` 对目录无效 → 归档区已有同名项时改为**清源**（`PurgeTree`），不再误判“被占用”。
2. 重启删除队列改成**递归登记**（文件先、目录后），修掉“非空目录排了也删不掉”。
3. 同一目录每次运行只登记一次（`gQueueDone[]`），队列不再无限增长。
4. 服务加入 SCM 加载组 `Base`，抢在 `vmtoolsd` / `WinDefend` / `DoSvc` / shell 之前接管。
5. 接管成功后清理重启删除队列里指向该源的旧条目（`ClearPendingUnder()`）。
6. 日志区分“被占用排队”“与归档区重名已清空”“搬不走（带 Win32 错误码）”，不再一个“被占用”糊住所有失败。
7. **卸载脚本先关重定向再删程序**：以前 `uninstall.ps1` 直接停服务删文件，9 个联接会指向一个已被删掉的 `C:\SbgData`，临时目录变死路径。现在第 0 步就是 `SbgCli cache off` 并轮询确认联接拆完。
8. 卸载结束托盘进程（`SbgTray` 的工作目录在安装目录里，不结束就删不掉目录，实测报“正被另一进程使用”）。
9. 删除安装目录加 6 次重试（进程退出是异步的），失败才报错。
10. 新增 `-PurgeData`：默认保留 `C:\SbgData` 并打印体积，加参数才删除。

### 25.10 完整卸载链路实测（v2.9.3，9/9 联接在场）

在 9 个目录全是联接的状态下直接跑 `uninstall.ps1`，全过程：

    [0/6] 关闭缓存重定向并还原临时目录
        联接已拆除，临时目录已还原
    [1/6] 停止后台服务 … 服务已停止 / 已结束残留进程 SbgTray
    [2/6] 停止过滤驱动 … 驱动已卸载出过滤链
    [3/6] 删除服务登记（SbgFilter、SbgBaselineGuard）
    [4/6] 删除驱动与程序文件
    [5/6] 清理自签证书：已删除 2 张
        归档区 C:\SbgData 保留，228 个文件 / 23 MB
    [6/6] 验收
        [OK] 驱动服务已消失 / 后台服务已消失 / 过滤链已干净
        [OK] 驱动文件已删除
        [OK] System32 已可正常写入（保护确实解除）
    卸载完成，干净。

卸载后立刻从零重装（`install.ps1`）也通过：驱动加载、服务 `AUTO_START` + `Base` 组、托盘注册，启动后 9/9 联接自动重建、`stats` 模式 3 / 保护路径 9。**装——用——关——卸——再装 这条链路现在闭环了。**

### 25.11 稳定性与回归（v2.9.3，重装后连测）

| 项目 | 做法 | 结果 |
|---|---|---|
| 开关重定向 ×3 | 连续 3 轮 `cache off` → `cache on` | 每轮 9/9 接管，`PendingFileRenameOperations` 全程 0 项 |
| 服务崩溃自愈 | `taskkill /F /IM SbgService.exe` | 6 秒后 SCM 拉起新进程（pid 变了），`stats` 正常，`fltmc filters` 仍是 `SbgFilter 2 389980` |
| 托盘自启 | `schtasks /run /tn SbgTray` | 计划任务拉起托盘进程成功；任务是“登录时 + 最高权限 + 指定工作目录”，实测 `Task To Run` 路径带空格也不会被拆 |
| 面板启动 | 直接启动 `SbgPanel.exe` | 稳定存活（约 17 MB），无 0xC0000409 |
| 保护矩阵 | 依次写 System32 / SysWOW64 / System32\drivers / `C:\Windows\explorer.exe` | 前三条“介质受写入保护”，explorer.exe 由 ACL 拒绝 |
| 正常写入 | 桌面文件、`C:\Windows\Temp` | 都正常；Temp 的文件落在 `C:\SbgData\Sys\WindowsTemp` |

**`C:\Program Files` 并不是整棵树都锁**：9 条保护路径是 `Windows\System32`、`Windows\SysWOW64`、`System32\DriverStore`、`Windows\WinSxS`、`Program Files\Common Files\Microsoft Shared`，外加三条系统应用目录 `Program Files\WindowsApps`、`Windows\SystemApps`、`Program Files\Windows Defender`（还有 `ProgramData\Microsoft\Windows Defender`）。普通第三方软件的安装目录照旧可写——那正是装软件的地方，锁死等于把所有安装程序都变成“被拒”。维护宿主（微软签名 + 15 条厂商名单）可写，其余一律只读。

**没能实测的一项**：重启后的开机接管时序。工具侧禁止发起重启（高风险拦截），只能由人工重启验证；此前 21:45 那次实测已经拿到 Base 组的同秒竞争数据，接管逻辑本身 9/9，差的只是“关机再起来”这一遍确认。

## 26. v2.10：模式切换卡片 + 服务/驱动 Start=1 + 向 Windows 联络 + 缓存再扩容

### 26.1 这一版要解决的几件事

1. 面板上加**模式切换卡片**：密封只读 / 审批 / 审计三种模式，点一下就切，切完立刻下发到驱动，重启后保持。
2. **服务和驱动都改成 `Start=1`**（系统加载阶段起），并加一个开机兜底任务，防止 SCM 对 Win32 服务忽略 `Start=1`。
3. **向 Windows 联络**：让系统层面留下"本机受保护目录已挂载为只读"的记录（安全中心健康度 + 事件日志 + 注册表回报）。
4. 缓存与临时文件重定向**再扩容**：把用户 `AppData\Local\Temp`、`Windows\Prefetch`、`ProgramData\...\WER` 也纳进来。

### 26.2 面板：模式切换卡片

原来只有一个大按钮"临时解锁 30 分钟"，语义是"暂时放开、到点回锁"。v2.10 换成一行四张等宽卡片：

| 卡片 | 点了会怎样 |
|---|---|
| 密封只读 | 第三方写入保护目录直接返回 `ERROR_WRITE_PROTECT(19)`，不弹窗、不挂起 |
| 审批模式 | 写入挂起，等面板/CLI 批（超时默认 30 秒后拒绝） |
| 审计模式 | 只记录，不拦 |
| Windows 安全中心 | 不可点，显示 `WscGetSecurityProviderHealth` 的应答 + "已告知 Windows / 待联络"胶囊 |

实现要点：

- 卡宽 `(内容宽 - 3×间距) / 4`，选中卡在底部挂一个蓝底白字的"当前模式"胶囊；未选中显示"点击切换"。
- 点击走 `ACT_SETMODE`（`param` 传 `SBG_MODE_*`），不是面板自己拼 IOCTL，统一由 `SetModeByUser()` 处理：先 `PersistMode()` 写 `sbgconfig.ini`，再提示服务重载。
- `PersistMode()` 是**逐行重写**：丢掉旧的 `mode=` 行，末尾补 `mode=N`，用临时文件 + `MoveFileExW` 原子替换。服务端 `WatchFiles()` 每秒比对 ini 时间戳，看到变化就 `LoadConfig()` + `PushDefaultPolicy()` 重新下发——这就是"面板点一下，驱动一秒内生效"的机制。
- 首版用 `FrameRect` 画 2px 强调边框，截图发现圆角卡被套了个直角框，删掉；"当前模式"胶囊首版是白底蓝字，和卡片底色糊在一起，改成 `C_ACCENT` 实底白字。

实测（VM，Win10 19045）：用 `PostMessage` 向三张卡发 `WM_LBUTTONDOWN/UP`，`SbgCli stats` 依次返回 模式 3 → 0 → 2 → 3，`sbgconfig.ini` 同步 `mode=0/2/3`，服务日志出现"配置文件有改动，策略已重新下发"和"[模式] 生效模式 = 审计/密封只读"。

### 26.3 启动链：驱动与服务都 Start=1，外加开机兜底

驱动本来就是 `Start=1`（`SYSTEM_START`）。服务这一版也写成 1：

    Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\SbgBaselineGuard -Name Start -Value 1
    Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\SbgBaselineGuard -Name Group -Value 'Base'

`sc qc` 实测回报：

    START_TYPE         : 1   SYSTEM_START
    LOAD_ORDER_GROUP   : Base
    DEPENDENCIES       : SbgFilter

**要说清楚的一点**：`Start=1` 在文档里是"仅对驱动有效"的取值，Win32 服务的合法值只有 0/2/3/4。SCM 对服务写 1 的行为没有文档保证（实测这台机器认了，显示成 `SYSTEM_START`）。所以不能只靠它，另加一个开机兜底任务：

    任务名  SbgBootGuard
    触发    AtStartup，Delay = PT1M
    动作    cmd.exe /c sc start SbgBaselineGuard >nul 2>&1 & exit 0
    身份    SYSTEM / ServiceAccount / Highest
    其它    ExecutionTimeLimit=0（不超时）、MultipleInstances=IgnoreNew

服务已经在跑时这条命令什么也不做（`sc start` 返回 1056，被 `>nul` 吞掉并强制 `exit 0`），所以它只兜"没起来"的情况。

### 26.4 向 Windows 联络

#### 26.4.1 先说不做什么

**不调用 `wscRegisterSecurityProduct` 把自己注册成杀毒软件。** 那套私有接口一旦注册成功，Windows 安全中心会把 Defender 判为"有第三方 AV，关掉自己"，等于用一层"只读保护"换掉一层真病毒防护，属于不能做的事。所以这里只做"只说真话、不改系统安全状态"的三件事。

#### 26.4.2 三层动作

1. **问安全中心**：`LoadLibraryW("wscapi.dll")` + `GetProcAddress("WscGetSecurityProviderHealth")`，分别用 `0x1/0x2/0x4` 查防病毒/防火墙/自动更新健康度。模块句柄故意不释放，常驻一次加载。
2. **写事件日志**：`ReportEventW` 往"应用程序"日志写事件 ID **1001**（源 `SbgBaselineGuard`），正文按当前模式区分（密封/解锁/审计/审批），并把正文作为插入字符串传进去。只在"模式变了"或"本次开机还没写过"时写，不刷屏。
3. **留注册表回报**：`HKLM\SOFTWARE\SbgBaselineGuard\Wsc` 下写 `ContactedAt`（unix 时间）、`AvHealth`、`Text`（如"安全中心应答：防病毒良好 · 防火墙良好 · 更新良好"）。面板那张"Windows 安全中心"卡就是读这里。

调度：`RunLoop` 里 `VerifyBaseline()` 之后强制联络一次（开机必有一次），主循环检测到模式变化再联络；内部还有 10 分钟节流。`mode` 取 `(gEffMode != 0xFFFFFFFF) ? gEffMode : gMode`，避免开机时先报一次"未知模式"再重复报一次。

#### 26.4.3 事件消息表：三个坑，两个是真坑

没有消息表，事件查看器只显示"找不到描述"，正文写进去也白写。用 `mc.exe` 编译 `src\eventmsg\SbgMsg.mc`、`rc.exe` 打包、`link /DLL /NOENTRY` 出 `SbgMsg.dll`，注册表 `EventMessageFile` 指过去。坑：

**坑一：`Severity=` / `Facility=` 会把消息 ID 顶到高位。** 写了 `Severity=Informational`，编出来的消息 ID 是 `0x400003E9`，而事件日志按事件号 1001 去查，查不到 → 正文空白。去掉这两行，ID 就是干净的 1001。

**坑二：`mc.exe` 的 `-h` / `-r` 是目录，`-z` 是 `.bin` 的基名。** 传成文件路径会被再拼一层，报 `unable to open output file - build\obj\build\obj.h`。

**坑三（排查手法，别再被它骗）：验消息表不能用 `FORMAT_MESSAGE_FROM_SYSTEM` 一起传。** 用 `0x800|0x1000|0x200`（FROM_HMODULE + FROM_SYSTEM + IGNORE_INSERTS）去查 1001，如果模块里没有，会**回落到系统错误码文本**，返回"递归太深；堆栈溢出。"——看起来像"消息表坏了"，其实只是拿系统错误 1001 的解释顶了位。正确写法是 `0x800|0x200`（2560），只从模块取。

**另一个不是坑但会被误当坑的现象**：`bin\SbgMsg.dll` 未签名时 1536 字节，签名后 3040 字节（signtool 尾部追加证书表），大小变化是正常的，别拿大小判断消息表在不在。真正要判断就看两件事：`FormatMessageW(2560, ...)` 能不能取到 `%1`；写一条测试事件后 `Get-WinEvent` 的 `Message` 是否有正文。

**如果换过 dll 之后正文还是空**：先确认安装目录里那份 `SbgMsg.dll` 是本次 `build_all.ps1` 生成并签名的那一份，不要沿用历史文件。v2.10 实测中，安装目录里残留的旧 dll 就是正文空白的直接原因，换成新构建的同一份后立刻正常（同一台机器、同一条事件、只换了文件）：

    本机系统受保护目录已挂载为只读：第三方程序写入会返回 ERROR_WRITE_PROTECT(19)。仅微软/厂商签名的系统维护宿主可写入。（当前模式码 3）

### 26.5 缓存与临时文件：13 项联接

v2.9.3 的 9 项之外，这一版补了 4 项（用户 `Temp` ×2 个 profile、`Prefetch`、`WER`），并把"只改环境变量"的地方补上了文件系统层接管：

新增/变化：

| 原位置 | 接管到 | 说明 |
|---|---|---|
| `%USERPROFILE%\AppData\Local\Temp`（每个 profile） | `Users\<SID>\Temp` | 以前只改 `HKU\<SID>\Environment` 的 `TEMP`，写死 `%LOCALAPPDATA%\Temp` 的老程序照样往 C 盘堆；现在两条路都指向同一处 |
| `%SystemRoot%\Prefetch` | `Sys\Prefetch` | 启动预读痕迹，越用越大，可随时清 |
| `%ProgramData%\Microsoft\Windows\WER` | `Sys\WER` | 崩溃报告暂存 |

**故意不动 `C:\Windows\Installer`**：那是 MSI 的本地缓存包，Windows 修复/卸载时会校验包的真实路径，被换成联接后经常出现 1612/1613（"安装源不可用"）修复失败。省那点空间不值得把 MSI 修坏。

接管方式、被占用时的重启删除队列、还原语义全部沿用第 25 章那套，没有改动。

实测（VM，v2.10，服务重启后自动接管）：

    C:\Users\Administrator\AppData\Local\Temp  -> C:\SbgData\Users\S-1-5-21-...-500\Temp
    C:\Users\Admin\AppData\Local\Temp          -> C:\SbgData\Users\S-1-5-21-...-1001\Temp
    C:\Windows\Prefetch                        -> C:\SbgData\Sys\Prefetch
    C:\ProgramData\Microsoft\Windows\WER       -> C:\SbgData\Sys\WER

用户 Temp 那次走了"就地接管"：4 项与归档区重名，直接清源（缓存数据不合并），其余搬走，然后原地变联接——日志明确写了"有 4 项与归档区重名或无需保留，已清空"，没有假装搬全。

### 26.6 安装/卸载脚本的两个坑

**坑一：PowerShell 7 的 `Set-Content -Encoding UTF8` 不带 BOM。** 脚本里全是中文提示，`powershell.exe`（5.1）按 ANSI 读 UTF-8 会整段乱码，解析直接失败——v2.10 的 `uninstall.ps1` 就这么"什么都没删"地退出过一次。四个脚本统一 `-Encoding utf8BOM`，并核对首字节 `EF BB BF`。

**坑二：`schtasks.exe /delete /tn <不存在的任务>` 在 `$ErrorActionPreference='Stop'` 下会中断整个脚本。** 它的错误写在 stderr，`2>&1 | Out-Null` 拦不住（stderr 仍被转成 NativeCommandError）。修法是交给 cmd 吞掉，并且先查存在性：

    function Remove-SbgTask([string]$name) {
        Import-Module ScheduledTasks -ErrorAction SilentlyContinue
        if (-not (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) { return }
        & "$env:SystemRoot\System32\cmd.exe" /c "schtasks /delete /tn `"$name`" /f >nul 2>&1" | Out-Null
    }

卸载脚本这一版补齐了三处漏删：计划任务 `SbgTray` / `SbgBootGuard`、事件日志源 `SbgBaselineGuard`，并把这三项写进 `[6/6] 验收` 的自检项。

### 26.7 v2.10 实测（VM，Win10 19045.6456，testsigning=Yes）

| 项目 | 做法 | 结果 |
|---|---|---|
| 卸载完整性 | 修好编码的 `uninstall.ps1` | 服务/驱动/过滤链/驱动文件/安装目录全清；计划任务 2 个、事件源 1 个一并删除；`System32` 恢复可写 |
| 从零重装 | `install.ps1` | 驱动加载（`SbgFilter 2 389980`）、服务 `Start=1 / Base / depend=SbgFilter`、托盘任务、事件源、`SbgBootGuard` 全部就绪 |
| 只读语义 | 写 `System32\sbg_probe.tmp`、`System32\drivers\sbg_probe.tmp` | 均报"介质受写入保护"（19），不是 ACL 拒绝 |
| 事件正文 | `Get-WinEvent` 取最新 1001 | 完整中文正文（见 26.4.3） |
| 安全中心 | `HKLM\SOFTWARE\SbgBaselineGuard\Wsc` | `Text = 安全中心应答：防病毒良好 · 防火墙良好 · 更新良好`，面板显示"已告知 Windows" |
| 缓存接管 | 13 项 | 全部 `Junction`，写穿透正常 |
| 面板 | 直接启动 `SbgPanel.exe` | 浅色卡片版，约 17 MB，模式卡三选一 + 安全中心卡，无爆闪、无 0xC0000409 |
| 托盘 | 计划任务 `SbgTray` | 登录自启，进程在（`SbgTray` 常驻约 8 MB） |
| 统计 | `SbgCli stats` | 模式 3 / 保护路径 9 / 白名单 2 / 可信 77 |

### 26.8 仍未验证 / 未决

- **重启后的开机时序**：工具侧禁止发起重启，`Start=1` 是否真被 SCM 拉起、`SbgBootGuard` 是否只在需要时兜底、13 个联接是否抢在写入方之前——只能人工重启验证一遍。
- `C:\SbgData` 仍在 C 盘，占用不降只是集中；要省空间得 `SbgCli cache root D:\SbgData`。
- `svchost.exe` 整体放行（承载 WU/AppX/打印后台）是否可接受，还没定。
- 事件正文里的"当前模式码"是数字（0/2/3），没有换成中文模式名；面板上已经是中文。

## 27. v2.11：撤掉向 Windows 注册，改对标 macOS 做系统封章

### 27.1 这一版做了什么

1. **把 v2.10 的"向 Windows 联络"整块撤掉**：不再问安全中心、不再写 `Wsc` 注册表键、面板上的"Windows 安全中心"卡也换成别的。跟 Windows 之间只剩事件日志——那是本机审计记录，不是注册。
2. **去读 macOS 是怎么做的**（SIP / SSV / TCC / kext 签名 / Gatekeeper），挑出真正能在这个产品里落地的一条：**系统封章**，然后实现。
3. 加 `SbgCli status`（`csrutil status` 那种一眼看清每一层的输出），面板第四张卡改成"系统密封"。

### 27.2 撤掉"向 Windows 联络"

删掉的东西：`WscContact()`、`WscReportEvent()`、`WscServiceRunning()`、`WscGetSecurityProviderHealth` 的 `LoadLibrary`/`GetProcAddress`、`HKLM\SOFTWARE\SbgBaselineGuard\Wsc` 整个键、面板的 `ReadWscStatus()` 与"Windows 安全中心"卡。

保留并改名的是事件日志那一层：`SbgReportEvent(id, body)`。它现在只写三件事，全部是本机审计：

| 事件 ID | 含义 |
|---|---|
| 1001 | 模式变更（密封 / 临时解锁 / 审计 / 审批），同一模式不重复写 |
| 1002 | 封章校验不通过 |
| 1003 | 首次建立封章基准 |

装 v2.11 时如果机器上还留着 v2.10 的 `Wsc` 键，卸载/覆盖安装不会自动删它（那是上一版写的），手动删一次即可：

    Remove-Item 'HKLM:\SOFTWARE\SbgBaselineGuard\Wsc' -Recurse

### 27.3 macOS 的机制，和这里的对应关系

查了 Apple 官方的《macOS 安全概览》《签名宗卷安全性》，以及 SIP 的公开资料。挑重点对照：

| macOS | 它解决什么 | 这里对应 | 差距 |
|---|---|---|---|
| **SIP**（System Integrity Protection） | 受保护路径对**所有**进程只读，root 也拦；只认 entitlement，不认 uid | 驱动的签名判定：只放行微软/厂商签名的维护宿主，其余一律返回"介质受写入保护" | 我们允许签名宿主写，SIP 是连 root 都拦；这是为了不把 Windows 更新弄坏，属有意放宽 |
| **只读系统卷**（10.15+） | 系统内容单独一个只读卷，从结构上不可写 | 驱动把 9 条路径挂成只读语义 | 我们是拦在 I/O 路径上，不是真的改卷属性 |
| **SSV**（签名系统卷） | 每个文件的哈希汇总成 Merkle 根（seal），**运行时**比对，对不上就拒绝把数据交给读取方 | **这一版新做的系统封章**：18 项核心二进制的哈希逐条拼接后再哈希成根值，开机 + 每 6 小时比对 | 我们没有 Apple 签名保护 seal 本身，也不拦读；只做事后检测 |
| **csrutil status** | 一条命令看清 SIP 开了没 | `SbgCli status` | 已对齐 |
| **launchd KeepAlive** | 进程崩了自动拉起 | SCM 的失败恢复：`sc failure ... restart/5000/restart/15000/restart/60000` | 已对齐（v2.10 就加了） |
| **Gatekeeper / 公证** | 未签名或未公证的程序默认不给跑 | 未做 | 见 27.8 |
| **TCC** | 每个 App 单独授权摄像头/麦克风/全盘访问 | 未做 | 见 27.8 |
| **kext 签名** | 未签名内核扩展直接拒绝加载，开机都过不去 | 驱动的签名判定只影响"能不能写保护区"，不影响"能不能加载" | 见 27.8 |
| **Recovery 模式才能关 SIP** | 关闭必须物理在场、从另一个环境操作 | 面板可以一键切模式 | 见 27.8 |

### 27.4 系统封章：为什么值得做

只读驱动管的是**从现在起谁都别写**。它管不了三个窗口：

- 开机早期驱动还没加载的那几秒；
- 安全模式（minifilter 不加载）；
- WinPE / 另一套系统离线挂上这块盘改文件。

这三个窗口里文件被换掉，只读层完全不知道。macOS 用"只读卷 + SSV"两层，就是因为只读管不了"已经被改过"这件事。所以补上封章：

    封章 = SHA-256( 逐条 "相对路径=当前哈希" 拼接 )

- 条目来自 `baseline.dat`（`SbgCli baseline save` 生成，默认 18 项系统核心二进制：ntdll/kernel32/lsass/services/winlogon/cmd、ntfs/tcpip/fltmgr/win32k 等驱动、ci.dll 等）。
- 拼接顺序固定 = 建立时的行顺序，等价于 Merkle 树的形状不变。
- 根值存 `seal.txt`，同时写注册表 `HKLM\SOFTWARE\SbgBaselineGuard\Seal`（`State`/`Items`/`Bad`/`Seal`/`VerifiedAt`/`FirstBad`）供面板读。
- 服务开机算一次（没有 `seal.txt` 就当场建立一个，等价于 macOS 安装时签 seal），之后每 6 小时算一次。
- 校验用**当前值**重算根值再和存档比：任何一项被换、被截断、被删，根值都对不上。

命令：

    SbgCli.exe seal build      # 重建基线 + 建立封章
    SbgCli.exe seal verify     # 立即校验（退出码 0 完好 / 2 异常）
    SbgCli.exe seal            # 只看存档封章
    SbgCli.exe status          # 总体状态，含封章一行

### 27.5 判定为什么必须两道

第一版只比根值，结果被一个测试打回来了：**改掉 `baseline.dat` 里某一行的期望哈希，`seal verify` 还是报"完好"**。

原因是根值拼的是**实际哈希**，不是期望哈希——把期望值改坏，实际值没变，根值自然不变。macOS 里 seal 被 Apple 签名覆盖，基线本身改不动，所以只比根值够用；我们的基线是本地文件，谁都能改，就必须两道一起判：

    通过 = (当前根值 == 存档根值) AND (Bad == 0) AND (Missing == 0)

改完之后实测（VM）：

    篡改 baseline.dat 里 cmd.exe 的期望哈希：
      结果：异常！封章根值相同，但逐项比对不过（基线清单被改动过）
              哈希变化 1 项，缺失 0 项，首个 System32\cmd.exe
      exit=2

    恢复 baseline.dat：
      结果：完好。18 项核心文件与基线一致。
      exit=0

服务端同一套判定，异常时写 1002 事件，并且只在"从没好过"或状态变化时写，不刷日志。

### 27.6 `SbgCli status`

    > SbgCli.exe status
    系统基线保护状态
      只读保护   : 已开启（密封模式，第三方写入返回 19）
      保护路径   : 9 条   白名单 2 项   可信系统进程 78
      签名判定   : 已开启（仅微软/厂商签名的维护宿主可写，其余一律只读）
      系统密封   : 完好（18 项，校验于 1797693162）
      拦截/批准  : 4 / 0，拒绝 4，超时 0
      临时解锁   : 未开启

退出码：封章异常时返回 2，方便脚本/任务计划直接判。驱动没就绪时只打一行"驱动：未就绪"，返回 1。

### 27.7 服务自愈（对应 launchd KeepAlive）

v2.10 已经写过 `sc.exe failure`，这一版在文档里把它和 macOS 的对应关系讲清楚：

    sc.exe failure SbgBaselineGuard reset= 86400 actions= restart/5000/restart/15000/restart/60000

- `reset= 86400`：一天内不崩就清零失败计数；
- 三次重试间隔 5 秒 / 15 秒 / 60 秒，递增退避，避免崩了就立刻崩回去；
- 超过三次仍失败则由 `SbgBootGuard`（开机任务）兜底。

launchd 的 `KeepAlive`/`ThrottleInterval` 语义基本一致，差别是 SCM 只按进程退出码判断，不区分"正常退出"和"崩溃"。

### 27.8 没有照抄的地方，和原因

- **TCC 式按 App 授权**：macOS 给每个 App 单独授权摄像头、麦克风、全盘访问，是为了让用户对"哪个程序能碰什么"有颗粒度控制。这里已经用"签名 + 发布者白名单 + 临时解锁窗口"覆盖了主要场景；再叠一层按进程弹授权，会变成用户明确反对的"每次都弹窗"。
- **Gatekeeper 式首启拦截**：Windows 上对应物是 SmartScreen/AppLocker，做在文件打开路径上要挂 `PsSetCreateProcessNotifyRoutineEx` 加完整签名链校验，收益重复（Defender 已经在管），且容易把正常安装程序拦死。
- **kext 签名式"未签名驱动不许加载"**：这需要 hook 内核镜像加载路径或改启动策略，属于会和 Windows 更新、驱动安装正面冲突的区域。
- **"只能从恢复环境关闭"**：SIP 这么做是因为它保护的是整个系统，随便关等于没有。这里保留面板一键切模式（用户明确要求卡片式切换），代价是"本机管理员可以自己关掉保护"——这一点在威胁模型里要认：**防的是第三方程序和恶意软件，不是防机器主人**。

### 27.9 v2.11 实测（VM，Win10 19045.6456，testsigning=Yes）

| 项目 | 做法 | 结果 |
|---|---|---|
| 撤 WSC | 覆盖安装后查注册表 | `HKLM\SOFTWARE\SbgBaselineGuard\Wsc` 已无；`wscapi` 不再被加载 |
| 封章建立 | `SbgCli seal build` | 18 项，根 `e1826dcf…b92f6f`，写 `seal.txt` + 注册表 |
| 封章完好 | `SbgCli seal verify` | 根值一致、逐项一致，退出 0 |
| 基线被改 | 改 `cmd.exe` 期望哈希后 verify | 报"根值相同但逐项不过，哈希变化 1 项，首个 System32\cmd.exe"，退出 2 |
| 恢复后 | 还原 `baseline.dat` | 回到完好，退出 0；`FirstBad` 自动清空 |
| 服务端 | 重启服务看日志 | 只有一条 `[封章] 完好：18 项，根 e1826dcf…`（不再重复算两遍） |
| 事件 | `Get-WinEvent` | 1001 模式变更正文正常；`Wsc` 相关事件不再产生 |
| 面板 | 启动 `SbgPanel.exe` | 第四卡：`系统密封 / 18 项核心文件全部一致 / 密封完好`（绿胶囊），点击弹详情 |
| status | `SbgCli status` | 六行汇总，封章一行显示完好与校验时间 |

另一个实测结论值得记下来：**临时解锁之后仍然写不进 `System32\cmd.exe`**。

    只读状态：写入被拒：介质受写入保护（19）
    临时解锁 2 分钟：写入被拒：Access to the path ... is denied.

这说明保护是两层：驱动那一层放开了，ACL 那一层还在（`System32` 归 TrustedInstaller 所有，管理员也只有读）。这不是 bug，反而是好事——驱动 + ACL 双保险。也意味着没法用"解锁后改一个系统文件"来测封章的检测能力，所以封章的检测能力是用改基线的方式验证的（走的是同一段逐项比较代码）。

### 27.10 仍未验证 / 未决

- **重启后的开机时序**：`Start=1` 是否真被 SCM 拉起、`SbgBootGuard` 是否兜住、13 个缓存联接是否抢在写入方之前、封章是否在开机第一轮跑完——工具侧不能发起重启，只能人工重启后看日志。
- 封章清单目前 18 项，覆盖核心 PE 与常见驱动，但不是全量 System32（全量要读几个 GB，开机会明显变慢）。要扩清单改 `SbgHash.h` 的 `SbgBaselineItems` 再 `seal build`。
- 封章只做事后检测，不拦读也不拦执行；要不要在检测到异常时自动切到"更严模式"或提示重启进安全模式，还没定。
- `C:\SbgData` 仍在 C 盘；`svchost.exe` 整体放行的取舍仍待定。

### 27.11 v2.11 修订：日志噪声、日志轮流、开机取证任务

这一版在 v2.11 基础上改了三处，都是实测中发现的实际问题。

**一、进程枚举日志刷屏。** 服务每轮刷新可信进程表都会打两条日志，原来按"20 秒节流"控制，结果就是永不停歇地每 20 秒写两行：

    23:18:35 [密封] 进程枚举 163 个
    23:18:35 [密封] 其中可信 77 个（维护宿主名单 15 条）
    23:18:56 [密封] 进程枚举 163 个
    23:18:56 [密封] 其中可信 77 个（维护宿主名单 15 条）

按这个节奏一天五千多行、约 0.5 MB，跑几个月能把日志吃到几百 MB；更要紧的是它会**把真正的拦截记录冲走**（历史环只有固定条数）。

改成**只在数量变化时写**：

```c
static ULONG lastDiagCnt = 0xFFFFFFFF, lastDiagTrust = 0xFFFFFFFF;
if (cnt != lastDiagCnt) { lastDiagCnt = cnt; LogW(L"[密封] 进程枚举 %lu 个", cnt); }
if (n != lastDiagTrust) { lastDiagTrust = n; LogW(L"[密封] 其中可信 %lu 个（维护宿主名单 %lu 条）", n, gServicingCount); }
```

实测（45 秒空转 + 起一个记事本）：

    空转 45 秒：0 行（改之前 40 秒 6 行）
    起记事本：  [密封] 进程枚举 161 个 → 163 → 164（跟着进程数走，各一行）

**二、日志没有上限。** `LogW` 一直是无脑追加，现在加了轮转：写之前查大小，超过 4 MB 就把当前日志挪成 `SbgService.log.1`（只留一份旧的）。

**三、开机取证任务 `SbgBootEvidence`。** "重启后开机时序"这个验证一直挂着，因为工具侧不能发起重启（系统策略直接拦掉，用户批准也不行）。所以反过来做：装一个开机触发的取证器，**下次谁重启都行，报告自动躺在那儿**。

- 任务：`/sc onstart /delay 0001:00 /ru SYSTEM /rl HIGHEST`，开机 1 分钟后跑；
- 脚本：`install\boot_report.ps1`（装到 `C:\SbgData\boot_report.ps1`），输出 `C:\SbgData\boot_report.txt`，12 段：
  1. 注册表 `Start` 值（谁是真 1、谁还是 2）
  2. 服务 / 驱动状态
  3. **`SbgService.exe` 的进程启动时间，换算成"开机后第几秒"**——这一条直接回答"是不是 SCM 在系统启动阶段拉起来的"
  4. 过滤器管理器里 `SbgFilter` 的 altitude 与实例数
  5. System 日志里所有 Sbg 相关事件，带"开机后 +N 秒"标注（`+7s` 就说明驱动 7 秒就挂上了）
  6. `7026` 引导驱动加载清单（看 SbgFilter 有没有被列进"未加载"）
  7. `SbgCli status` 全文
  8. 封章注册表
  9. 9 条缓存联接的链接目标
  10. 服务日志前 40 行
  11. 三个计划任务的 LastRunTime / 结果
  12. `C:\SbgData` 占用

**踩到两个坑，都记下来**：

- **`h` 是内置别名。** 取证脚本里我把分段标题函数命名为 `H`，结果标题一行都没进文件，反而报 `Get-History : 无法绑定参数 Id`。原因是 PowerShell 的命令解析优先级是 **别名 > 函数**，`H` 被 `h`（`Get-History` 的别名）吃掉了。改名为 `Add-Section` 后正常。这条适用于所有 PS 脚本：别用单字母函数名，`h`/`r`/`w`/`d` 全是别名。
- **任务上下文里中文乱码。** `SbgCli status` 的输出是 UTF-8，计划任务里 `powershell.exe` 按 GBK 解码，报告里就成了"绯荤粺鍩虹嚎淇濇姢鐘舵€?"。在脚本开头设 `[Console]::OutputEncoding = UTF8` 后正常（无控制台时会抛异常，所以包在 try/catch 里）。

**当前 VM 状态（v2.11 修订版）**

    service      Start=1(SYSTEM_START) Group=Base Depend=SbgFilter  Running
    driver       Start=1(系统启动) Group=FSFilter Activity Monitor   Running  altitude 389980
    SbgCli status 只读保护 已开启（密封模式）/ 保护路径 9 条 / 签名判定 已开启
                  系统密封 完好（18 项，根 e1826dcf…）
                  拦截 6 / 拒绝 6 / 超时 0
    SbgBootEvidence  Ready，立即手动跑过一次：报告 11 KB，12 段齐全
    SbgBootGuard / SbgTray  Ready，但 LastRunTime 仍是 1999（建任务后还没重启过）

**仍然只有一件事没法在这里验证**：`Start=1` 的 user-mode 服务在真实开机时是否被 SCM 在系统启动阶段拉起。上一个开机（21:45:26）时它还是 `Start=2`，之后每次都是手工 `sc start`，所以现有证据不能代表 `Start=1` 的开机行为。等机器重启一次，读 `C:\SbgData\boot_report.txt` 第 3 段就能定论：如果显示 `+N s after boot` 且 N 在几十秒内、ppid 是 `svchost`（SCM），说明成功；如果 N 是几千秒，说明 SCM 没拉起来、被 `SbgBootGuard` 兜住了。

### 27.12 服务启动类型改回 2（自动）

按用户要求，`SbgBaselineGuard` 的 `Start` 从 1（`SERVICE_SYSTEM_START`）改回 **2（`SERVICE_AUTO_START`）**，`Group` 一并去掉。驱动 `SbgFilter` 保持 `Start=1`（系统加载）。

理由（也是这次改动的技术依据）：

- `Start=0/1` 在文档里是给驱动/引导阶段的语义，套在 Win32 服务上属于"能用但没保证"——SCM 会不会在系统加载阶段拉起来，取决于版本和时序，不是契约。
- 原先设 1 是为了"抢在写入方之前"。但缓存联接是**安装时建好、之后一直存在**的，开机并不需要重新创建；而驱动器那层（`SbgFilter` 的 `Start=1`）已经保证开机 7 秒内就只读生效。所以服务早起的收益很小，风险（起不来 / 拖慢开机）却是实打实的。
- 驱动管"拦"，服务管"政策下发和事件"，两者解耦：服务晚几十秒起来，只读语义依然成立；期间 `SbgBootGuard` 兜底任务照旧。

改动点：

    sc.exe config SbgBaselineGuard start= auto
    sc.exe config SbgBaselineGuard group= ""
    注册表 Start=2，删除 Group 值
    （install.ps1 里同步改掉，新装机器直接就是 Start=2）

VM 实测：

    改前 START_TYPE : 1   SYSTEM_START
    改后 START_TYPE : 2   AUTO_START      LOAD_ORDER_GROUP 为空   DEPENDENCIES : SbgFilter
    注册表 Start=2   Group 无   Depend=SbgFilter
    走一遍 SCM 停止/启动：Stopped → Running，pid 重建，ppid=680（services.exe）
    SbgCli status：只读保护 已开启（密封模式）／系统密封 完好（18 项，重新校验于 1797694032）
                  拦截 6 / 拒绝 6 / 超时 0

留一个口径：`Start=2` 之后，"开机第几秒被拉起"就不必再纠结了——Auto 服务的正常范围是几十秒内（俗称"登录前后"），只要 `boot_report.txt` 第 3 段显示的秒数是几十到一两百、ppid 指向 `services.exe`，就是 SCM 正常拉起；若到了几千秒，才说明是 `SbgBootGuard` 兜的底。

`boot_report.ps1` 的第 1 段会自动打印改后的真实 `Start` 值，不用手记。

---

# 28. v2.12：分层封章（默克尔树）+ 三档校验 + 维护窗口重建

这一版只做一件事：**把"封章"从一个扁平的哈希值，改成 macOS SSV 那种树状结构，并把校验成本按 SSV 的思路分层后置**。驱动的拦截逻辑、面板、缓存重定向都不动。

## 28.1 为什么必须改

v2.11 的封章是"18 个哈希拼成一串，再整体 SHA-256"。它有三个硬伤：

1. **验一个文件要算全部 18 个**。想在校验里加"按需校验某个文件"，成本就是全量。
2. **开机就得全量遍历**。18 个系统二进制不小，开机多做一次全量 I/O 不合算，而且这一项成本随条目数线性增长。
3. **"某个目录被整体替换"在根值上没有结构上的含义**，只是一串拼接里的若干字节变了。

SSV 的做法是默克尔树：叶子是文件哈希，中间层按目录聚合，根是单值 seal；开机只看根，全量只在安装/更新时重算。v2.12 按这个结构重写。

## 28.2 树的结构（可复算）

   叶子   leaf(file)      = SHA-256(文件字节)
   目录   node(dir)       = SHA-256(该目录下所有 "文件名=叶子哈希\n" 按基线顺序拼接，UTF-8)
   根     seal            = SHA-256(所有 "目录键=目录哈希\n" 按首次出现顺序拼接，UTF-8)

- 目录键 = 相对路径去掉最后一段（`System32\drivers\x.sys` → `System32\drivers`）。
- 顺序取"首次出现顺序"，不排序——顺序固定即可复现，且不依赖排序算法的稳定性。
- 叶子名只用最后一段（目录信息已由目录节点承担），避免同一份数据在两层重复出现。

这个算法是**可外部复现**的：用 PowerShell 独立实现一遍，对同一份 seal.txt 算出的根与程序完全一致（实测 `28460afb…1a00e9a`），所以"封章对不对"不是黑盒。

## 28.3 seal.txt 的新格式

    # 系统封章 v2：叶子=文件哈希 中间层=目录聚合 根=seal
    format=merkle2
    seal=<64 hex 根>
    items=18
    built=<Unix 秒>
    full=<上次全量校验 Unix 秒>
    leaf=<64 hex>|System32\ntdll.dll
    leaf=<64 hex>|System32\kernel32.dll
    ...

18 项实测 **1900 字节**（预算 1 MB，余量 500 倍）。注册表 `HKLM\SOFTWARE\SbgBaselineGuard\Seal` 仍存 `Seal`（根值副本）、`State`、`Items`、`Bad`、`VerifiedAt`、`FirstBad`，新增 `Level`（0 根级／1 抽样／2 全量）和 `LastFull`。

**双副本是有意为之**：文件里的根和注册表里的根互为印证，单独改任何一边都对不上。

## 28.4 三档校验

| 档位 | 做什么 | 读不读系统文件 | 什么时候跑 | 实测耗时 |
|---|---|---|---|---|
| ROOT | 用**存档里的叶子**在内存里重算根，与文件根、注册表副本三方比对；再比条目数与基线条数 | 不读 | 开机、`seal verify root` | **1.0 ms**（服务内实测） |
| SAMPLE | 根档全部 + 抽 4 个文件算实际哈希比对，偏移每次 +4，轮流覆盖 | 读 4 个 | 开机后 90 秒补一次；之后每 6 小时 | 22 ms（服务内，含 4 个文件） |
| FULL | 根档全部 + 18 个文件逐个算哈希比对 | 读全部 | 每 30 天；临时解锁结束时；`seal verify full` | 全量 18 项 ≈ 30 ms（CLI 端到端 75 ms，含进程启动） |

要点：

- **开机恒定时间**。ROOT 档不碰任何系统文件，成本与条目数无关（1 ms 里大部分还是文件读取与字符串拼接）。这是 SSV"开机只验 seal"的等价实现。
- **90 秒补抽样**是补 ROOT 档的盲区：ROOT 只能发现"清单被改"，发现不了"文件被换"。所以开机不拖慢，但 90 秒后一定会做一次真实文件比对。
- 6 小时抽样每次往后挪 4 项，18 项约 27 小时轮完一遍；月度全量做兜底。
- `Level` 字段记录"这份结论是哪一档得出的"，面板/CLI 能分清"只是根对上了"还是"文件也真比对过"。

## 28.5 维护窗口：解锁到期自动重建（对标 SSV 更新后重签 seal）

`openwin.txt` 的解锁窗口到期时，除了回到只读，新增两步：

1. `SealSnapshot()`：把 `baseline.dat`、`seal.txt` 各复制一份 `.snap`（对标 APFS 快照，出事能回退）。
2. `SealRebuild(TRUE, …)`：逐个文件算实际哈希 → 重写 `baseline.dat`（期望值跟着实际走）→ 重算目录节点与根 → 新 `seal.txt` → 刷注册表 → 发事件 1003。

也就是说：**"维护期允许写 → 结束后按现状重新封章"** 这条闭环成立了。日常运行期不做任何全量遍历。

对应命令：

    SbgCli.exe seal build            # 手动重建（先留 .snap，再全量重算并重写基线+封章）
    SbgCli.exe seal verify [root|sample|full]
    SbgCli.exe seal rollback         # 回到 .snap 里的上一份基线与封章，并立刻按根档复核

## 28.6 双副本的写入策略（重要修正）

初版有个坑：**校验失败时也把"重算出来的根"写回注册表**。结果是攻击者只要让一次校验失败，注册表里那份可信副本就被污染，"双副本互相印证"这道防线自己塌了。

改为：**只有根档通过（`rootOk`）时才更新 `Seal` 副本；失败时保留上一份可信值**，只更新 `State`/`Bad`/`VerifiedAt`/`FirstBad`。CLI 同一套规则。

## 28.7 驱动放行清单补充

对照说明书"内置放行清单要覆盖开机必写路径"，逐条核对驱动里的 `SbgIsExempt`：

| 说明书要求 | 驱动现状 |
|---|---|
| 注册表 `config` hive | 已有（System32/SysWOW64 的 `config`） |
| `catroot2` / `catroot` | 已有 |
| 事件日志 | 已有（`winevt`、`\Logs\`、`\LogFiles\`） |
| WMI 仓库 | 已有（`wbem\Repository`、`wbem\Logs`、`wbem\Performance`） |
| 计划任务 | 已有（`System32\Tasks`） |
| 组策略 | **本版新增**（`System32\GroupPolicy`、`GroupPolicyUsers`、`SysWOW64\GroupPolicy`） |
| 分页/休眠文件 | 已有（`pagefile.sys`/`hiberfil.sys`/`swapfile.sys`/`DumpStack.log.tmp`） |

组策略这条是因为 `gpupdate` 会重写 `registry.pol` 与 `GPT.ini`，拦了会让策略更新直接失败。

**注意**：驱动是 `Start=1` 的已加载内核模块，替换 `.sys` 需要重启。本版驱动源码已更新并重签（`SbgFilter.sys` 50144 字节），测试机上跑的还是 v2.10 那份；下次重启/重装后生效。

## 28.8 实测记录（DESKTOP-OJ4SPQT，Win10 19045.6456）

基线建立（从 v2.11 旧封章自动升级）：

    23:58:45 [封章] 存档是旧格式（无叶子），按升级处理重建一次
    23:58:45 [封章] 建立封章：18 项系统核心文件重算完毕，新根 28460afb…1a00e9a（0 项文件不在位）
    23:59:53 [封章] 根级校验通过：18 项，根 28460afb…（1.0 ms）
    00:01:23 [封章] 抽样校验通过：18 项，根 28460afb…（22.0 ms）   ← 开机 +90 秒自动补抽样

三档命令：

    seal verify root    → 完好，exit 0（端到端 158 ms，其中程序启动 ~40 ms）
    seal verify sample  → 完好，exit 0（44 ms）
    seal verify full    → 完好，exit 0（75 ms）

解锁窗口到期自动重建：

    00:00:17 [模式] 生效模式 = 解锁(全放行)
    00:00:32 [密封] 解锁窗口已到期，保护目录回到只读
    00:00:32 [封章] 维护结束，重建封章：18 项重算完毕，新根 28460afb…（0 项不在位）
    00:00:32 [模式] 生效模式 = 密封只读

回滚链路：

    seal build   → 生成 baseline.dat.snap(1661 B) / seal.txt.snap(1900 B)
    seal rollback→ 回到快照，随即根档复核：完好，exit 0

篡改测试三例：

| 场景 | 手法 | 结果 |
|---|---|---|
| 只改叶子 | 把 `ntdll.dll` 那条 leaf 哈希改成全 a | `seal verify root` → **exit 2**「封章根值对不上」，1 次内存重算即发现，未读任何系统文件 |
| 改叶子 + 按同一算法重算根（文件自洽） | 伪造根 `135dd001…` | `seal verify full` → **exit 2**，注册表副本仍是 `28460afb…`，双副本把它顶住 |
| 双副本都改成伪造根 | 注册表 `Seal` 也改成 `135dd001…` | `seal verify full` → **exit 2**「根值一致但文件不符：哈希变化 1 项，首个 `System32\ntdll.dll`」 |

第三例是关键：即使攻击者把两处副本都改得自洽，**全量档靠实际文件哈希把它抓出来**；抽样档若正好抽到被改的那条也能抓到，未抽到则等 6 小时轮转或月度全量。

## 28.9 性能对照说明书指标

| 指标 | 要求 | 实测 |
|---|---|---|
| 驱动加载 | ≤ 10 s | 开机 +7 s 注册加载（沿用 v2.10 驱动） |
| 开机根封章校验 | ≤ 1 s | **1.0 ms** |
| 进程枚举单次 | ≤ 2 ms | 2 ms（沿用） |
| 空闲 CPU | ≤ 0.1 % | 静置 15 s 采样 **0.000 %**（单核归一；有进程进出时才升到 0.3 % 左右） |
| 封章数据 | ≤ 1 MB | seal.txt 1900 B |
| 单日志文件 | ≤ 4 MB（留 1 份） | 已轮转 |

## 28.10 诚实的边界

1. **没有硬件信任根**。根档能发现"清单被改"，前提是注册表副本没被同时改。攻击者若同时改 `seal.txt` 与注册表 `Seal`，根档抓不到——这时候只有全量档能靠实际文件哈希发现。这是"软件层 + 双副本"能做到的上限，不吹成"密码学不可伪造"。
2. **离线篡改仍只在启动后发现**。WinPE 挂载改文件、改基线，系统起来了才知道。
3. **按需读取校验（SSV 在读取路径上做哈希）没有做**。minifilter 里对自身读取做哈希会让 I/O 递归、放大延迟、极端情况死锁；说明书本身也把它标为"可选"。现在的折中是：抽样 + 全量 + 维护窗口重建。
4. **驱动更新要重启**。`SbgFilter.sys` 的组策略放行只在下次重启后生效。
5. **测试机现役驱动的封章无关**：封章完全在用户态服务里，不受驱动版本影响。

## 28.11 本轮踩的两个坑

1. **旧封章没有叶子 → 根算不出 → 把未初始化缓冲区写进了注册表**。日志里出现过 `内存重算 摐踃ǒ…`。修法：`calc` 初始化为空串；`savedCount == 0` 判定为"旧格式"，`BuildIfMissing` 时走一次重建（实测 23:58:45 自动升级成功），否则标记需重建；`SealPublishReg` 只在根非空时写 `Seal`。
2. **失败校验覆盖可信副本**（见 28.6），已改为仅根通过时更新。

## 28.12 速查

    # 状态（csrutil status 风格）
    SbgCli.exe status

    # 三档校验
    SbgCli.exe seal verify root | sample | full

    # 维护后重建（先快照，再重算基线+封章）
    SbgCli.exe seal build

    # 回滚到上一份快照
    SbgCli.exe seal rollback

    # 看封章文件
    type "C:\Program Files\SbgBaselineGuard\seal.txt"

    # 看服务侧结论
    Get-ItemProperty 'HKLM:\SOFTWARE\SbgBaselineGuard\Seal'

---

# 29. v2.13：让封章卡看得懂 + 换驱动不再靠"重启后生效"这句话

这一版只做三件事，都围绕"能不能自证"：

1. 面板第四张卡从"一句话"变成"能对账"
2. `seal` 多了 `list` 和 `check`（单文件按需校验）
3. 驱动换版有了正式通道（`install\stage-driver.ps1`）

## 29.1 封章卡：档位 + 根值前缀 + 时间

改之前只有一句"18 项核心文件全部一致"，看不出**上次用什么档位验的、根是哪一段、什么时候**。现在：

- 第二行：`18 项一致 · 根 28460afb`；异常时变成 `N 项与基线不符 · 首个 System32\xxx.dll`
- 药丸：`抽样校验 · 00:01`（档位 + 最近一次校验的时:分，不是今天的会带 `MM-DD`）
- 点卡片：状态 / 项数 / 异常项 / 首个异常 / 最近档位与时间（附"几分钟前"）/ 最近全量时间 / 完整 64 位根

**口径修正（这轮抓到的真 bug）**：注册表 `Level` 一直是 **0=根级 / 1=抽样 / 2=全量**（服务端 `SEAL_TIER_*` 的原义），
第一版面板按 1/2/3 映射，把"抽样"显示成了"根级"。已改回 0/1/2，CLI 发布的也是同一口径。
> 教训：跨进程的枚举值别凭印象写，回去读定义。

**防闪没被破坏**：时间显示成绝对"时:分"而不是"几分钟前"，所以不需要为刷新相对时间而周期性重绘；
把封章的 `State/Bad/Level/VerifiedAt`（分钟粒度）混进重绘签名，服务改了结果面板立刻跟着变，空闲仍然零重绘。

## 29.2 运行时按需校验：`seal check`

说明书里"运行时在读取路径做哈希"是可选项。放进 minifilter 会 I/O 递归、放大延迟、极端情况死锁，
这一版把它落在**命令行按需触发**，语义一样：只算这一个文件，不遍历、不平摊：

    SbgCli.exe seal list                     # 18 项清单（相对路径 + 期望哈希）
    SbgCli.exe seal check System32\ntdll.dll # 单文件：实际哈希 vs 基线
    SbgCli.exe seal check C:\Windows\System32\kernel32.dll   # 也吃绝对路径
    SbgCli.exe seal check System32\nope.dll  # 不在清单 -> 退出码 1

退出码：0 一致 / 1 不在清单或读不到 / 2 不一致（可以塞进脚本当断言）。

## 29.3 换驱动：`install\stage-driver.ps1`

以前的说法是"新驱动已签好，重启后生效"，但没有任何东西保证重启时磁盘上是哪一份。
这一轮为了把这句话坐实，连踩两个坑，结论和最初以为的**相反**：

> **坑一：已经加载的驱动映像被系统锁着**。即使在临时解锁窗口里覆盖，
> 也只会得到 `The process cannot access the file ... being used by another process`。
> （第一次以为"驱动不占句柄"是因为改的是安装目录里那份没人用的副本。）

> **坑二：真正被加载的不是安装目录那份**。`SbgFilter` 服务的 `ImagePath` 是
> `\SystemRoot\System32\drivers\SbgFilter.sys`（INF 安装的标准位置）。
> 安装目录里那份只是打包/对照用的副本，改它对下次开机毫无影响。

于是脚本按这个顺序做（依据全部来自注册表与实测，不猜路径）：

1. 读 `HKLM\SYSTEM\CurrentControlSet\Services\SbgFilter\ImagePath`，展开 `\SystemRoot\`，得到真实目标
2. 哈希比对：磁盘上已经是这份 → 直接退出（幂等）
3. 新驱动暂存到 **不受保护** 的 `C:\SbgData\stage\SbgFilter.new.sys`（避免撞上自己的只读拦截）
4. 备份现役到 `<target>.bak`，借 1 分钟解锁窗口（只在没有备份时做，窗口结束立刻回锁）
5. 写 `PendingFileRenameOperations` 两步搬运：
   `target → target.old`、`stage → target`。SMSS 在任何驱动加载之前按顺序执行，
   第二步的目标已经不存在，所以**不需要"覆盖已存在文件"的语义**
6. 自检队列里确实有这两条

**另一个坑**：`MoveFileEx(MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT)` 返回 TRUE，
但注册表队列里一个字都没写——这两个标志本来就不能合用。别信返回值，去读队列。

> 顺带被这轮验证坐实的一件事：解锁窗口没开时，`Copy-Item` 往
> `C:\Windows\System32\drivers\` 写会直接拿到 `介质受写入保护`——只读层是真的在拦，不是只记账。

## 29.4 开机取证脚本多了两节

`C:\SbgData\boot_report.ps1` 现在还会记：

- 第 13 节：磁盘上 `SbgFilter.sys` 的大小 / 修改时间 / SHA256 + `fltmc` 里实际挂载的那一行
- 第 14 节：`PendingFileRenameOperations` 原样打印（有没有待搬运的驱动，一眼看到）

这样"重启后到底加载了哪一版驱动"不用猜，报告里有指纹。

## 29.5 实测（DESKTOP-OJ4SPQT，Win10 19045.6456）

| 项 | 结果 |
|---|---|
| `status` 新输出 | `系统密封 : 完好（18 项，根 28460afb，抽样校验 15 分钟前）`，下一行 `最近全量 16 分钟前` |
| `seal list` | 18 项，逐条相对路径 + 期望哈希 |
| `seal check System32\ntdll.dll` | 一致，exit 0 |
| `seal check C:\Windows\System32\kernel32.dll` | 剥前缀后一致，exit 0 |
| `seal check System32\doesnotexist.dll` | 不在清单，exit 1（修正前会误报"读不到文件"） |
| 驱动直替（解锁窗口内） | 被系统拒绝：映像被锁定 → 证明必须走 SMSS 搬运 |
| 只读层（未解锁） | 往 `System32\drivers\` 写直接返回 `介质受写入保护` |
| 驱动搬运队列 | 已排入：`drivers\SbgFilter.sys → .sys.old`、`C:\SbgData\stage\SbgFilter.new.sys → drivers\SbgFilter.sys`（50144 B / `999F533B…`） |
| 面板（修正后） | 第四卡 `18 项一致 · 根 28460afb` + 药丸 `全量校验 · 00:18` |

## 29.6 仍然没做的

1. **读取路径内联哈希**：放在 CLI 而不是驱动，理由见 29.2
2. **封章覆盖从 18 项扩到全量/按目录全扫**：`baseline.dat` 支持任意条数、`seal build` 会全量重算；
   但扩到几千个文件后"根级 1ms"不变，抽样与全量的成本会上去，属于策略选择
3. **`C:\SbgData` 仍在 C 盘**：要不要挪到别的卷，同样是策略问题
4. **硬件信任根**：没有 TPM 绑定，这是软件层天花板，见 28.10

## 29.7 卸载跟着改：队列和备份一起清

`uninstall.ps1` 新增 `[2.5/6]` 一步，在驱动停下之后、删文件之前做三件事：

1. 从 `PendingFileRenameOperations` 里**按成对方式**撤掉所有与 `SbgFilter` 相关的搬运项
   （成对处理，避免把别人队列里的"删除项"拆成孤儿）
2. 删掉 `<ImagePath>.bak` 与 `<ImagePath>.old`
3. 删掉 `C:\SbgData\stage\`

不做这一步的后果很具体：下次开机会去搬一个已经不存在的文件、留下 `.old` 垃圾，
更糟的是可能影响 SMSS 对后续队列项的处理。

> 实测（不动真格，只做 dry-run）：队列里当时 8 条，撤掉 2 组 SbgFilter 项后，
> EdgeUpdate 的两对原样保留。

## 29.8 开机取证改成按 ImagePath 读

第 13 节以前直接读安装目录里那份 `SbgFilter.sys`——**那是错的**，安装目录那份只是打包副本。
现在先读服务 `ImagePath` 展开成真实路径，再报大小/时间/SHA256，并额外报一行安装目录副本的哈希。
两者不一致时一眼就能看出"现在跑的是旧驱动，重启后才会变"。

## 29.9 速查

    # 看档位 / 根 / 时间
    SbgCli.exe status

    # 单文件按需校验
    SbgCli.exe seal check System32\ntdll.dll

    # 换驱动（管理员；不重启也继续由旧驱动防护）
    .\install\stage-driver.ps1 -NewSys 'C:\SbgPkg\v213\SbgFilter.sys'

---

# 30. v2.14：整树只读 + 微软签名放行（对标 SSV 的最后一块）

## 30.1 这次到底改了什么

| 改动 | 之前（v2.13） | 现在（v2.14） |
|---|---|---|
| 保护范围 | 9 条窄目录（System32、WinSxS、WindowsApps…） | `\Windows` 整树 + `\Program Files` + `\Program Files (x86)` |
| 判定口径 | 只有"系统维护宿主"（msiexec/TiWorker/pnputil…）可写 | **微软签名即放行**（借壳工具除外），其他一律 19 |
| 运行时可变区 | 散落在 if 里，约 40 条 | 补齐成一张表（Temp/WU 暂存/日志/调试/驱动日志/服务配置…） |
| 旧驱动兼容 | 无 | 驱动上报 ABI，服务按能力决定推整树还是窄目录 |
| 拒绝风暴 | 无 watcher | 开机 10 分钟内盯拒绝速率，报警不改状态 |

一句话：**范围变大、口径变宽、但两边都有刹车**——范围靠"能力门控"刹车，口径靠"借壳黑名单"刹车。

## 30.2 为什么"整树"不会把系统锁死（三道保险）

这是整件事里最容易被质疑的地方：把整个 `C:\Windows` 设成只读，凭什么不蓝屏？

1. **关键映像无条件放行**（驱动内 `SbgCriticalImage`）
   `System`、`smss.exe`、`wininit.exe`、`csrss.exe`、`winlogon.exe`、`services.exe`、`lsass.exe`、`svchost.exe`…
   这些进程的写入**不经过任何判定**，直接放行。开机阶段真正写系统目录的就是它们。
2. **服务未就绪时一律放行**（`gSealedReady == 0`）
   开机头一两秒驱动已经挂上、可信表还没下发，这段时间的写入全部放行。
   宁可"开机后一两秒不设防"，也不能让系统自己的启动写入被拒。
3. **运行时可变区豁免表**（见 30.3）
   那些"必须一直可写"的目录（Temp、WU 暂存、注册表 hive、事件日志…）根本不进判定。

## 30.3 运行时可变区豁免表（这张表就是"整树能不能用"的答案）

判据只有一句：**这个目录里装的是"状态"，不是"程序"。**

| 分组 | 路径 | 为什么必须可写 |
|---|---|---|
| 临时 | `\Windows\Temp`、`\Windows\SystemTemp` | 安装器/组件解包 |
| 更新 | `\Windows\SoftwareDistribution` | WU 下载与暂存，拦了更新直接失败 |
| 安装 | `\Windows\Installer`、`\Windows\INF\setupapi*`、`*\_MSI*.tmp` | MSI 缓存与安装日志 |
| 日志 | `\Windows\Logs`、`\System32\LogFiles`、`\System32\winevt`、`\Windows\debug`、`\Windows\Panther` | 事件日志/追踪日志/安装日志 |
| 注册表 | `\System32\config`、`\SysWOW64\config` | hive 本体，拦了必蓝屏 |
| 组件库 | `\System32\catroot`、`catroot2`、`\System32\SMI`、`\System32\DriverStore\Temp` | 组件/CBS 事务 |
| 服务状态 | `\ServiceProfiles`、`\ServiceState`、`\Registration`、`\System32\Tasks`、`\System32\GroupPolicy*`、`\System32\MsDtc`、`\System32\spp`、`\System32\sru`、`\System32\WDI`、`\System32\spool`、`\System32\wbem\Repository` | 网络缓存/计划任务/组策略/事务/WMI/打印池 |
| 缓存 | `\assembly`、`\Microsoft.NET`、`\Prefetch`、`\CSC` | Fusion 原生映像/ASP.NET 临时编译/预读/脱机文件 |
| 崩溃痕迹 | `\Minidump`、`\LiveKernelReports`、`\MEMORY.DMP` | 转储写不进去就没法排障 |
| 游戏改写区 | `\Program Files\ModifiableWindowsApps` | 系统明确允许 Mod 的目录 |

## 30.4 口径从"维护宿主"放宽到"微软签名"的真实代价

放宽之后，任何微软签名的进程都能写系统目录。微软自己就发了一堆"签名干净、但能把任意内容搬到任意路径"的工具：
`certutil`、`bitsadmin`、`expand`、`makecab`、`tar`、`robocopy`、`xcopy`、`reg`、`wmic`、`rundll32`、`regsvr32`、`esentutl`、`diskshadow`、`curl`、`mshta`…

这些如果不排除，等于给"借壳"留了正门：一个木马只要 `certutil -decode payload.b64 C:\Windows\System32\x.dll` 就能绕过全部保护。
所以 `hostlist.txt` 的默认名单补齐到 22 条，命中即视为"不可信"，即使微软签名也返回 19。

代价说明白：装某些软件时安装器会借 `rundll32`/`reg` 落盘，这时会被拦——走 `SbgCli.exe protect off 10` 解 10 分钟就行。这是有意的取舍，不是 bug。

## 30.5 能力门控：为什么旧驱动拿不到整树策略

整树策略 + 没有豁免表的驱动 = 系统半瘫。所以：

- 驱动 `PING` 返回 ABI：v2.13 及以前是 `0x00020100`，v2.14 起是 `0x00021400`
- 服务下发前先问一次；`ABI < 0x00021400` 时**自动退回 9 条窄目录**，并在日志里写一行：

      整树保护待生效：驱动 ABI=0x00020100 < 0x00021400，本次按 9 条窄目录下发；重启载入新驱动后自动切到整树

- 重启后新驱动加载，服务下一次下发就会自动切整树，不需要改任何配置。
- `sbgconfig.ini` 里 `scope=full|narrow` 记录的是**意图**，实际生效看驱动能力。

## 30.6 审计实测：整树到底会挡住谁

把整树路径直接推给驱动、切审计模式（只记录不拦截），跑一轮真实负载（画图/记事本/MMC/USO 更新扫描/Defender 特征更新/AppX 查询/gpupdate/DISM 健康检查/资源管理器），75 秒内命中的**全部**写入只有两类：

    \Windows\debug\WIA\wiatrace.log          （mspaint 启动就写）
    \Windows\System32\MpSigStub.exe          （Defender 更新器自更新，微软签名）

结论：**系统自己几乎不往 \Windows 里写东西**。日常写的是 Temp/Logs/SoftwareDistribution 这些已经被豁免的位置。
这也是"整树只读"在 Windows 上可行的真正原因——不是靠豁免表一条条堵，而是因为 Windows 的架构本来就把可变状态放在别处。

（第二条也说明：`MpSigStub.exe` 出现在保护区内，但它是微软签名 → 放行。要是第三方签名出现这个路径，那正是要拦的东西。）

## 30.7 拒绝风暴哨兵：报警，但不自动降级

整树上线的真正风险不是"起不来"，而是"某个组件静默失效"。服务里加了哨兵：

- 只盯开机头 10 分钟
- 单次采样里密封拒绝涨 ≥ 120 次 → 打一条 `[自保] 开机拒绝风暴…`
- **故意不自动切审计**：自动降级等于给恶意程序一个"猛写几百次就解除防护"的开关

## 30.8 现在是什么状态（截至 v2.14 交付）

    只读保护 ：已开启（密封）
    保护路径 ：9 条          ← 驱动还是 v2.10，服务按窄口径下发
    待换驱动 ：已排入开机搬运队列（v2.14 / 54240 B）
    重启后   ：自动切整树（\Windows + \Program Files + \Program Files (x86)）
    签名口径 ：微软签名放行（除 22 条借壳工具），其他一律 19
    系统密封 ：完好（18 项，根 28460afb）

## 30.9 第一次带整树重启后要看的四件事

1. `SbgCli.exe status` → `保护路径` 应该从 9 变成 13 上下，签名判定行显示 `范围=整树`
2. `C:\SbgData\boot_report.txt` 第 13 节 → `loaded file` 的 sha256 变成 `B97B3B57…`（v2.14）
3. 服务日志 grep `拒绝风暴` → 没有就该条日志不该出现
4. 随便开几个常用软件（浏览器、Office、商店应用），看有没有"打不开/存不了"——有就说明漏了某条可变区，用审计模式复现并补表

## 30.10 速查

    # 看口径与范围
    SbgCli.exe status

    # 想临时装软件（整树后会拦第三方安装器）
    SbgCli.exe protect off 15

    # 想退回窄口径（不改驱动）
    # sbgconfig.ini 里 scope=narrow，保存即生效（服务会自动重载）

    # 想退回 v2.9 的严格判定
    # sbgconfig.ini 里 legacy=0
## 30.11 验收自测：`install\selftest.ps1`（7/7 通过）

一条命令把"到底有没有在工作"变成可复现的表格，不需要看图、不需要重启：

    powershell -ExecutionPolicy Bypass -File .\install\selftest.ps1

| 用例 | 做法 | 期望 | 实测（2026-12-20 测试机） |
|---|---|---|---|
| A1 微软签名放行 | `wevtutil epl System <System32>\x.evtx` | 文件生成 | 2116 KB，94 ms，PASS |
| A2 借壳进程不能改 | powershell 删除该文件 | 错误 19 | 19，PASS |
| B 非微软拒绝 | `SbgCli.exe testwrite`（自签） | 错误 19 | 19，PASS |
| C1 解锁期内可写 | `protect off 1` 后写入 | 成功 | 成功，PASS |
| C2 回封后重新只读 | `protect on` 后写入 | 错误 19 | 19，PASS |
| D1 根级封章 | `seal verify root` | 完好 | 完好（28460afb），PASS |
| D2 单文件按需校验 | `seal check System32\ntdll.dll` | 一致 | 一致，PASS |

这里有三件事值得单独讲：

1. **A1 + A2 是一对**。同一个目录，微软签名的 `wevtutil` 能写进去（2116 KB 一次成功），
   而名单里的 `powershell` 连删除都不许。这正好证明"判定看的是写入者签名主体，不是目录 ACL"。
2. **B 的等待不是卡顿，是设计**。驱动对"刚启动、还没来得及被算出签名"的进程给一段等待窗口（v2.15 起 0.9 秒）
   （`SbgSealedVerdict` 里的年龄阈值，v2.15 起是 900ms）。`SbgCli.exe` 每次都是新进程，所以每次都要走满窗口。
   长期运行的第三方程序早就超过 1.5 秒，走的是 0 ms 直接拒。
3. **C1/C2 证明的是"窗口是开关，不是漏洞"**：`protect on` 之后立刻回到 19，不等超时。

写脚本踩过的坑（留给以后的自己）：`Write` 出来的 UTF-8 无 BOM 文件被 `powershell.exe` 5.1 按 ANSI 读，
中文全部乱码 + 语法报错。所有交给 5.1 的 .ps1 必须带 BOM（`New-Object System.Text.UTF8Encoding($true)`）。
---

## 31. v2.15：把硬链接的口子堵上，顺手修了三个"看着能用其实不闭环"的地方

这一版没有新界面、没有新卡片，全部是"原来以为堵住了，其实还能绕"和"原来写了一半，实际没触发"的收尾。

### 31.1 硬链接：真能绕过，而且是当场复现的

`mklink /H C:\Windows\System32\sbg_link_probe.dll C:\SbgData\hl_payload.txt`
在 v2.14 驱动下**直接成功**（实测：`Hardlink created ... <<===>> ...`，随后 System32 里就多出一个 16 字节文件）。
也就是说：第三方程序不需要写 `C:\Windows`，只要在用户可写目录放一份自己的 DLL，再在系统目录里造一个硬链接，
系统目录里就出现了一个"内容由攻击者控制、路径是系统的"文件。CVE-2020-0835（Defender 硬链接提权）走的就是这类原语。

**为什么漏**：硬链接走的是 `IRP_MJ_SET_INFORMATION` 的 `FileLinkInformation`，而驱动的 `SbgPreSetInfo` 只映射了
删除（`FileDispositionInformation*`）、改名（`FileRenameInformation*`）、截断（`FileEndOfFileInformation` /
`FileAllocationInformation`）、改属性（`FileBasicInformation`），其余一律 `default: 放行`。

**更隐蔽的一层**：就算把 `FileLinkInformation` 加进 switch，按"文件对象自己的路径"判仍然会放过——
文件对象的路径是那份**用户目录里的源文件**，目的地（新链接名）藏在 `InfoBuffer` 里，根本不出现在 `Rel` 里。
改名同理：从用户目录改名**进**系统目录，老路径是干净的。

**堵法（v2.15）**：
1. `FileLinkInformation` / `FileShortNameInformation` 映射成 `SBG_OP_RENAME`，`FileValidDataLengthInformation` 映射成截断
   （把有效数据长度改小等于把文件尾部抹成零）。
2. 新增 `SbgDestProtected()`：对改名/硬链接类操作，从 `InfoBuffer` 解析
   `RootDirectory`(偏移 8) / `FileNameLength`(16) / `FileName`(20)（普通版与 Ex 版这两个偏移恰好一致，
   只是 Ex 版开头多一个 `ULONG Flags`），再调 `FltGetDestinationFileNameInformation` 拿目的地全名，
   剥掉 `\Device\HarddiskVolumeN\` 后按同一套 `SbgIsExempt` + `SbgIsProtected` 判定。
3. 目的地落在保护区时**不再用 `SbgInfoSkippable`**（它会因为老路径不敏感而整条跳过），
   改为只保留"系统关键进程 / 已认出的可信映像"两条放行，其余直接进密封判定。

### 31.2 维护窗口"提前收工"原来不重签封章

原逻辑只有"窗口到点"这一条路径会 `SealRebuild`。用 `SbgCli protect off 30` 开窗、干完活 `protect on` 提前收工时，
`ReadOpenWindow` 把 `gOpenUntil` 读成 0，`ApplyEffectiveMode` 里的 `else if (gOpenUntil && ...)` 永不成立——
**这次维护改了什么，封章还停在旧值**，下次开机校验就会报"文件不符"，实际是正常更新。

改法：改成看"上一轮是不是维护模式"（`wasMaint`），只要从 MAINT 掉出来就重签，两条路径都覆盖；日志区分
`解锁窗口已到期` 与 `解锁窗口被提前关闭`。实测两条路径都打出了
`[封章] 维护结束，重建封章：18 项系统核心文件重算完毕，新根封章 28460afb…`，`status` 里档位随之变成"全量校验 刚刚"。

### 31.3 可信表刷新节奏：从"一刀切"改成跟场景走

v2.14 为了缩短"刚起进程白等"，把可信表刷新从 1000ms 提到 400ms，代价是空闲 CPU 从 ~0.45% 涨到 **0.94%**
（实测 10 秒采样），而驱动侧等待窗口仍是 1.5 秒——等于用两倍多的常驻开销换一个没对齐的窗口。

v2.15 的做法：
- 驱动 `SbgSealedVerdict`：年龄阈值 1500ms → **900ms**，等待循环 200 次 → 130 次（与 900ms 对齐）。
- 服务 `RefreshTrusted` 周期：**服务启动后 5 分钟内 400ms**（开机阶段系统工具密集启动）；
  **刚发生过密封拒绝的 1 分钟内 400ms**（`gLastDenyTick` 由拒绝计数变化触发）；**其余时间 1000ms**。

### 31.4 CLI 两个新命令

| 命令 | 作用 | 为什么值得有 |
|---|---|---|
| `SbgCli seal diff` | 全量逐项比对，列出「变更 / 缺失」的每一个文件 | `seal verify` 只回答"还完好么"，坏了还得自己去猜是哪个；`diff` 直接给清单 |
| `SbgCli scope [full\|narrow]` | 不用手改 `sbgconfig.ini` 就能切保护范围，改完 1 秒内下发 | 原来改错一个字母就静默退回窄口径，没人告诉用户 |

实测：`scope narrow` → 日志 `策略已下发：…保护路径=2（窄口径）`（因为该机 ini 里就写了 2 条 `path=`）；
`scope full` → 因驱动 ABI 还是 `0x20100`，日志写 `整树保护待生效…本次按 9 条窄目录下发`。
注意 **narrow 的真实语义是"只保护 ini 里 path= 列出的目录，没写才用内置 9 条"**，CLI 文案已按这个改口。

### 31.5 自测从 7 项变 8 项

`install\selftest.ps1` 新增 **E 用例：在 System32 里建硬链接必须被拒**。
在 v2.14 驱动上这条**必然 FAIL**（实测就是 FAIL，`实测=成功`），这正是它的价值——它把 31.1 的漏洞变成一条可回归的断言；
换上新驱动重启后应转为 PASS。当前跑分：**7 PASS / 1 FAIL（E）**。

### 31.6 现状（截至本次交付）

- 主机侧：`SbgFilter.sys` 54752 B、`SbgService.exe` / `SbgCli.exe` 各 240608 B，六个产物签名校验全过。
- 测试机：服务与 CLI 已换成 v2.15 并运行；**驱动仍是 v2.10（49632 B）**，v2.15 驱动已放进
  `C:\SbgData\stage\SbgFilter.new.sys` 且 `PendingFileRenameOperations` 队列指向它，**重启后才会装载**。
- 因此测试机上：整树保护仍未生效（`status` 显示"整树待重启生效"），E 用例仍 FAIL，与预期一致。
- 空闲 CPU 仍偏高（约 0.7%），原因已定位为每次枚举 160+ 进程约 2.3ms；下一步打算把"枚举"和"验签"彻底拆开
  （枚举固定 1s 一次，验签只在出现新 PID 时做），而不是继续调周期。
### 31.7 拒绝热点：给整树只读装一个"排障雷达"（v2.16）

整树只读上线后最大的风险不是被攻破，而是**某条运行时可变区没进豁免表**：系统不崩、也不报错，
只是某个组件（打印后台、更新代理、WMI 提供者）悄悄失灵，而日志里是成千上万条一模一样的 `[拒绝]`，
一条条翻根本看不出是谁在死磕。

服务侧加了一张 16 槽的聚合表：每来一条密封拒绝，按**进程名**累加；距上次输出满 60 秒就打一条榜单，然后清零。

```
2026-12-20 07:54:08 [拒绝热点] 近 60 秒被拒最多：cmd.exe×2 pwsh.exe×2
             （要么漏了豁免的运行时目录，要么它真在改系统文件）
```

判读方式很简单：出现 `svchost.exe` / `TrustedInstaller.exe` / `MsiExec.exe` / `PrintIsolationHost.exe`
这种名字，基本就是豁免表缺了对应目录，加一条 `path=` 或 `exempt=` 即可；
出现某个第三方 exe 反复出现，就是它确实在改系统区，属于该拒的。

这一版没动判定逻辑，只加日志，风险和升级成本都低——也正因为如此，它可以先于新驱动上线：
等重启后整树生效，第一波"拒绝风暴"就能直接被这张榜单读出来。
---

## 32. v2.17：第一次真的把"篡改"做了一遍，才发现 diff 会骗人

前面所有版本都只验证过"正常运行下一切正常"。这一轮反过来做：**主动把封章弄坏**，看三条防线（CLI 报错 / 服务启动日志 / 面板档位）是不是真的一致报警。

### 32.1 实验设计

打开 5 分钟维护窗口（`protect off 5`，因为 `seal.txt` 就在受保护目录里），把 `seal.txt` 里
`System32\shell32.dll` 那一行叶子哈希的最后两位改掉（`…93693` → `…93600`），备份放在 `C:\SbgData\seal_backup.txt`。
注意这里改的是**封章清单**，系统文件本身一个字节没动——这正是最难查的一类篡改。

### 32.2 三条防线各自的表现

| 检查点 | 篡改后 | 判定 |
|---|---|---|
| `seal verify root` | `结果：异常！封章根值对不上（清单或根值被改动）`，exit=2 | 对 |
| 服务重启后日志 | `[封章] 异常！…存档根 28460afb…，内存重算 81f99b2e…` + 事件 1002 | 对 |
| 面板第四卡 | 档位转为异常态 | 对 |
| `seal diff`（v2.16） | `共 18 项，一致 18，变更 0` | **错** |

第四条是真 Bug：`diff` 比的是"磁盘文件 vs baseline.dat"，压根没看 seal.txt。于是出现最难排查的局面——
一条命令说"全一致"，另一条说"根对不上"，用户只会怀疑程序坏了。

### 32.3 修法：给 diff 加"第二层自检"

`seal diff` 现在跑两轮：

1. **第一层（原有）**：磁盘文件哈希 vs `baseline.dat`，回答"哪个文件被改了"。
2. **第二层（新增）**：`seal.txt` 的叶子 vs `baseline.dat`，回答"清单自己有没有被改"。

第二层发现不一致时输出：

```
  [清单不同步] System32\shell32.dll
         基线 8de17914…93693
         封章 8de17914…93600
清单自检：baseline 与 seal.txt 有 1 处不同步（seal verify root 会报根不一致）
```

并计入变更数、退出码 2。恢复 `seal.txt` 后再跑：`清单自检：baseline 与 seal.txt 逐项一致`、`一致 18，变更 0，缺失 0`、exit 0。

### 32.4 顺手验证了两条验收项

**服务挂掉，防护还在**：`Stop-Service SbgBaselineGuard` 后立刻 `cmd` 往 `System32` 写文件 →
`The media is write protected.`，文件确实没生成；重启服务后行为不变。
这说明驱动里的"上次策略"是真的独立生效，不是靠服务一次次喂。

**空闲开销（这台测试机只有 2 个逻辑核，容易放大百分比）**：60 秒实测服务消耗 **234ms** CPU，
即单核 0.39%、整机 0.195%，工作集 10MB。规格里写的"≤0.1%"是按多核桌面机折算的；
在 2 核 VM 上这已经是 3.9ms/秒的量级，主体成本是每秒一次枚举 167 个进程（约 2.3ms）。
要再降一档只能把"枚举"换成驱动主动上报新 PID，那需要改驱动并重启，留给下一版。
### 32.5 补一个"想护什么就护什么"的入口：`seal add` / `seal del`

封章默认只管 18 项高危二进制。要扩就得改 `baseline.dat`，可那玩意儿改错一位不会报错，只会在下次校验时静默失效——
这是最难自查的失败方式。所以给了两条命令：

```
SbgCli.exe seal add System32\drivers\etc\hosts
  → 加入成功：System32\drivers\etc\hosts
    新封章：19 项，根 990b2398…

SbgCli.exe seal del System32\drivers\etc\hosts
  → 移出成功：System32\drivers\etc\hosts
    新封章：18 项，根 28460afb…（回到原值）
```

路径写法宽容：`C:\Windows\System32\x.dll`、`\Windows\System32\x.dll`、`System32\x.dll` 都认。
重复加入、删不存在的项都会明确报错并返回 1，不会悄悄改清单。

**根值回到原值这件事本身就是个测试**：它证明 Merkle 拼接顺序是稳定的（按写入顺序），
不是"每次重算都随机变"。这条已经固化成自测的 F 用例：加一项再删掉，前后根值必须一致。
本轮实测 **8 PASS / 1 FAIL（E 硬链接，等重启换驱动）**，F 一次通过。

顺带确认：CLI 重建封章后会把新根同步到注册表副本，服务重启读的就是新根，不会再出现"CLI 说好、服务说坏"的分裂。
### 32.6 面板详情页补一行"保护范围"（v2.19）

主页横幅下面其实早就写了 `保护范围：System32 · SysWOW64`，但那是从 ini 的 `path=` 数出来的；
用户点开"系统密封"详情页时反而看不到范围，只看到"18 项核心文件"。所以详情页加了一行：

```
状态：完好
核心文件：18 项
保护范围：整树：9 条系统目录整棵只读（驱动升级并重启后生效）
异常项：0
```

读的是同一份 `sbgconfig.ini`：`scope=narrow` → "只护 N 条目录"；否则 → "整树：N 条系统目录整棵只读"。
一句话把"现在我到底被护多宽"说清楚，不用再翻日志或敲 `SbgCli scope`。
---

## 33. v2.20：维护窗审计（对标 SSV 更新期留痕）

### 33.1 为什么加这个

v2.15 起，解锁窗口一关就重签封章。这解决了一个麻烦（维护完封章自动跟上），却埋了另一个：
**重签会把窗口期内的一切改动一起盖进去**。如果这段时间里有人（恶意软件、别人的脚本、
甚至误操作）动了 System32 的文件，重签之后它就是"合规"的了，事后谁都查不出来。

macOS 的做法是：系统更新由安装器执行，更新完重算 seal，而更新过程本身有安装器日志与
APFS 快照可比对。我们没有安装器，只能自己留痕——**关窗先比对、再重签**。

### 33.2 实现

`SealAuditWindow()`（`SbgService.c`）：

1. 读旧 `seal.txt` 的叶子清单（哈希 + 相对路径），放进独立的 `gAuditLeaf[1024]`，
   不和校验线程的 `gSealLeaf` 抢数据；
2. 逐项算实际 SHA-256，与旧叶子比：不一致记"改动"，文件消失记"不在位"；
3. 日志写一条 `[维护审计] 窗口期内 N 项核心文件被改动、M 项不在位：<前 5 个路径>`，
   同时发事件 1004（进事件日志，面板"最近事件"里能看到）；
4. 干净的维护窗写 `[维护审计] 窗口期内 N 项核心文件一个没动（干净维护）`；
5. 结果落注册表 `HKLM\SOFTWARE\SbgBaselineGuard\Seal`：`LastAuditAt`（时间）、
   `LastAuditChanged`（改动总数）、`LastAuditList`（前 5 个路径）；
6. 之后才调用原来的 `SealRebuild(TRUE, ...)` —— 顺序不能反，反了就没有"旧基准"可比较了。

面板封章详情页因此多出一行：

```
上次维护审计：08:07 解锁窗口内 1 项被改动：System32\drivers\etc\hosts
```

没做过维护窗时显示"还没做过维护窗审计"。面板读注册表，不解析日志。

### 33.3 实测

| 步骤 | 命令/动作 | 结果 |
|---|---|---|
| 造一个可写的被封章文件 | `SbgCli seal add System32\drivers\etc\hosts` | 19 项，根 990b2398… |
| 开 1 分钟窗口并改它 | `protect off 1` + 往 hosts 追加一行 | hosts 22 行 |
| 提前关窗 | `protect on` | 日志：`[维护审计] 窗口期内 1 项核心文件被改动、0 项不在位：System32\drivers\etc\hosts` |
| 注册表 | `Get-ItemProperty HKLM:\...\Seal` | `LastAuditChanged=1`，`LastAuditList=System32\drivers\etc\hosts` |
| 面板 | 点"系统密封"卡 | 详情页显示同一句话 |
| 还原 | 窗口内删掉那行 → `seal del` | 18 项，根回到 28460afb…，`seal diff` exit 0 |

顺带验证了一条此前的空白：**已解锁窗口内 PowerShell 写 hosts 成功、窗口一关再写立刻报
`介质受写入保护`**——同一进程、同一路径，唯一变量就是窗口状态，说明拦截点确实在驱动，
不是靠 ACL 或用户态轮询。

### 33.4 顺手修的两处措辞

- 面板"保护范围"在整树模式下曾显示"整树：2 条系统目录整棵只读"——因为 ini 里只写了
  `\Windows` 和 `\Program Files` 两条根，数条数会让人以为保护面缩水了。改成直接写目录名：
  `整树：\Windows 与 \Program Files 全目录（驱动升级并重启后生效）`。
- `seal diff` 的第二层自检（v2.17 加）在面板里没有入口，这次也没加——它属于 CLI 级排错工具，
  GUI 里放进去反而添噪。
---

## 34. v2.21：开机熔断（新驱动第一次上真机前的保险）

### 34.1 为什么非要有这个

`SbgFilter.sys` 从 v2.14 起就带着"整树只读 + 硬链接拦截"，但**这段代码从来没在真机上跑过**——
每次要做驱动替换都得重启，而重启这台测试机一直是禁区。明天开机就是它第一次上岗。

minifilter 的坏法跟普通程序不一样：它在文件系统栈里，一个空指针、一次未校验的
`FLT_CALLBACK_DATA->Iopb->Parameters.*` 字段误读，结果就是 `0x0000007E` / `0x00000050`
直接蓝屏。蓝屏→重启→同一个驱动→同一个位置再蓝一次，就是无限重启。而人不在机器边上。

### 34.2 机制

两个角色，一个计数器：

| 角色 | 做什么 |
|---|---|
| `SbgBreaker`（计划任务，开机触发，延迟 5 秒，SYSTEM） | 每次开机把 `Attempt` +1、把 `Healthy` 清 0；若 `Attempt>=3` 就判"连续三次开机都没活过健康线"，把驱动与服务都设成 `Start=3`（手动）并停下服务，在 `C:\SbgData\BOOT_BREAKER.txt` 留恢复命令 |
| 服务里的 `BootHealthTick()` | 起来满 120 秒仍无异常 → 写 `Healthy=<当前时间>`、`Attempt=0` 并记一条日志 |

也就是说：**只有连续三次开机都没能撑过两分钟，才会被判为"这驱动在这台机器上跑不了"**。
正常的关机、重启、短暂开机都不会误触发（`Healthy` 只要写成功过一次，下次开机就立刻清零重来）。

计数器位置：`HKLM\SOFTWARE\SbgBaselineGuard\Boot`（`Attempt`、`Healthy`），
日志：`C:\SbgData\boot_breaker.log`。

### 34.3 实测（真跑了三次）

```
第 1 次: Attempt=1 Healthy=0
第 2 次: Attempt=2 Healthy=0
第 3 次: Attempt=3 Healthy=0
sc qc SbgFilter          -> START_TYPE : 3   DEMAND_START
sc qc SbgBaselineGuard   -> START_TYPE : 3   DEMAND_START
服务状态: Stopped
BOOT_BREAKER.txt 已生成
```

随后立刻恢复：`sc config SbgFilter start= system` / `sc config SbgBaselineGuard start= auto`、
`Attempt=0`、起服务 → 回到 `1 SYSTEM_START` / `2 AUTO_START` / Running。
熔断只改启动类型，不删文件、不动基线、不动封章，恢复是两条命令的事。

### 34.4 边界

- 它防的是"开机就崩"，防不了"用着用着崩"。若运行时蓝屏，用户回来手动 `protect off` 或
  改 `Start=0` 仍是唯一出路——所以驱动这边继续按"宁可不拦也别崩"的原则写：任何拿不准的
  字段先判空，任何不认识的 ABI 直接降级为窄口径。
- 三次的阈值是拍的，理由是：正常更新重启不会连着三次都活不到两分钟，而真出问题的驱动
  基本每次都会在同一个地方崩。
---

## 35. v2.22：驱动静态审查后的三处改动（为"第一次真机上整树只读"做准备）

新驱动的整树只读与硬链接拦截此前从未真正加载过，上线前把驱动按"会不会蓝屏 / 会不会把开机
拖死"重读了一遍，改了三处。

### 35.1 删掉回调里的 sleep（最要紧的一处）

旧逻辑：写入请求的进程如果"刚起来不到 0.9 秒、还没被服务算完签名"，就在**前置回调里**
`KeDelayExecutionThread(1ms)` 轮询最多 130 次，等它被认成可信。目的是让 `sfc`、`pnputil`
这类一次性系统工具不被误拦。

问题：这是内核过滤器在 PASSIVE 上长睡。窄口径（9 条路径）时代几乎打不到；整树只读生效后，
开机阶段会有成百上千个年轻进程同时命中外层目录，每个睡最多 2 秒，等于把开机拖死；更糟的是
长睡期间如果上层持有资源、或遇到分页 I/O，就是一个死锁面。

现在改成"年轻就放过"：

| 进程年龄 | 不在可信表时 |
|---|---|
| < 0.9 秒 | 放行（不记入拒绝缓存） |
| >= 0.9 秒 | 按只读介质拒绝（错误 19） |

服务刷新周期 0.4 秒，所以"认人"最多迟到 0.9 秒；代价是陌生进程在最初 0.9 秒里能写一次，
换来过滤器永不阻塞、开机零额外等待。实测旧驱动单次拒绝耗时 1457 ms（走的是超时路径），
新驱动应降到毫秒级。

### 35.2 补 FileLinkInformationEx

`SbgDestProtected` 已经会解析 `FileLinkInformationEx` 的目标路径，但 `SbgPreSetInfo` 的
switch 里漏了这一支，直接落到 default 被放行——上层判定白写了。已并入 RENAME 分支。

### 35.3 机器级证书目录纳入运行时可写

整树只读生效后，`\Windows\System32\Microsoft\Crypto\RSA\MachineKeys` 与
`...\Microsoft\Crypto\Certificates` 里放的是"这台机器的身份状态"（新建 TLS 证书、服务自签、
RDP 证书），不是系统二进制，拦了会让建证书失败。已加进豁免清单。

### 35.4 记录在案的边界

- `\Program Files\<厂商>` 目录仍可自更新：驱动里 `\Program Files` 前缀除
  `Common Files\Microsoft Shared` 外一律豁免。整树保护实际覆盖 `\Windows` 全树 + Microsoft Shared。
- `\ProgramData` 整体豁免（第三方运行时主落点），未纳入只读。
- 驱动产物 55264 B（含签名），ABI 0x21400。
---

## 第 36 章 v2.23：整树封章 + 空闲开销收口

### 36.1 为什么要整树封章

v2.12 的封章是"点校验"：18 项高危二进制，一个根值管 18 个文件的哈希。
它能证明"cmd.exe / ntdll.dll 这些没被换过"，但证明不了"`C:\Windows` 里没有多出一个后门 DLL"。
macOS 的 SSV seal 覆盖**系统卷全部字节**，所以这里补一个同口径的东西：

- 叶子：单个文件的 SHA-256；
- 目录节点：该目录下所有条目按名字排序后 `名字|F|哈希` / `名字|D|子目录哈希` / `名字|L|-`
  拼成 UTF-8 再 SHA-256（重解析点只记链接本身，绝不跟进，否则 `C:\Windows` 里指向自己的联接会无限递归）；
- 根：各根树目录节点按 `rel=hex` 拼起来再哈希。

只存"根 + 顶层目录节点 + 计数"（几 KB），不是几 MB 的叶子表。

### 36.2 命令与代价

```
SbgCli.exe seal tree build    全量重算并写入 seal_tree.txt + 注册表 TreeRoot/TreeFiles/TreeAt
SbgCli.exe seal tree verify   重算整树与存档根值比对（0 一致 / 2 不一致，并写 TreeCheckedAt/TreeState）
```

**代价是分钟级**，实测在 2 核虚拟机上单 `C:\Windows` 走了十几分钟（磁盘 I/O 主导，
CPU 只占 10% 上下）。所以它和 SSV 的 seal 一样，只在维护期/手动触发，绝不进开机路径；
开机仍然只比根值（毫秒级）。

### 36.3 这一版踩到的两个真问题

1. **`swprintf_s` 溢出会直接把进程打死**。遍历到某个深路径时 `全文路径 + 文件名` 超过 1024 宽字符缓冲，
   CRT 的无效参数处理器直接 abort：进程消失、stdout 里连"算不出来"都没有，看起来像"跑着跑着没了"。
   现在该函数全部换成 `_snwprintf_s(..., _TRUNCATE, ...)`，超长条目计入"跳过"而不是崩；
   `wmain` 里也把无效参数处理器压成空实现，避免别处再出现"无声死亡"。
2. **整树遍历要兜异常**。除了路径，`FindFirstFileW` 还会踩到畸形重解析点、被独占的注册表 hive。
   已用 `__try/__except` 包住整棵树，任何 AV 只让"这一棵算不出来"，报出异常码后继续下一棵。

### 36.4 面板

封章详情弹窗新增一行 `整树封章：` 显示"根前 8 位 · 文件数 · 建章时间 ·（上次校验 一致/不一致 · 多久前）"。
未建立时显示"还没建立（SbgCli.exe seal tree build）"——面板只读结果，点开弹窗不会触发任何重算。

### 36.5 顺带做的空闲开销收口

实测空闲 CPU 单核 0.25%–0.9%，达不到第 4 章写的 0.1%。这一版动了两处：

| 位置 | 原来 | 现在 | 理由 |
|---|---|---|---|
| 主循环 | 固定 100ms 一轮 | 有事件 100ms / 空闲 250ms | 拒绝与事件在驱动里排队，晚 150ms 取走用户零感知 |
| 策略线程 | 200ms 一轮，每轮读注册表判解锁窗口 | 250ms 一轮，隔轮才读窗口（≈500ms 一次） | 改窗口的是人，500ms 延迟无感 |
| 进程枚举日志 | 数量一变就写两行（168↔170 每秒抖） | 变化也最多一分钟一行，合并成一行 | 每秒两行日志既要刷屏又要落盘 |

进程枚举本身仍是 1 秒一次（不能更慢：驱动侧"年轻进程 0.9 秒放行"窗口要靠它及时把可信 PID 下发）。
---

## 37. v2.24：整树封章真机跑通（三处真 Bug + 一个环境陷阱）

### 37.1 上一版为什么"算不出来"

v2.23 的整树封章在真机上一直失败：`C:\Windows` 遍历 901 秒后返回 FALSE，只把 `Microsoft Shared` 那棵小树算成功。
两轮排查后确认是**两个各自独立的真 Bug**，加上一个把性能拖垮的环境因素。

**Bug 1：`HeapReAlloc` 搬家后行指针全部失效（致命）**

`SBG_TREE_LINES` 用"连续缓冲存所有行 + 指针数组索引"的写法：`line[i]` 存的是 `buf + used`。

```c
p = HeapReAlloc(..., t->buf, nc * sizeof(wchar_t));   // 可能搬到新地址
t->buf = p;                                            // 只更新了基址
```

`HeapReAlloc` 一旦移动内存块，`line[]` 里已存的全部指针就指向**已释放的旧块**。
小目录（条目少、缓冲不扩容）永远不会触发，`System32` 这种大目录必然触发——
扩展名与现象完全对上：小树一算就过，大树最后一塌糊涂。

修法：扩容后按偏移量重绑。

```c
if (p != old) {
    for (k = 0; k < t->count; k++) t->line[k] = p + (t->line[k] - old);
}
```

顺手把每层的初始缓冲从 1M 宽字符（2MB/层）降到 4096 宽字符，递归 15 层不再白占 30MB。

**Bug 2：`swprintf_s` 缓冲溢出直接杀进程**

`item[700]` 拼 `名字|F|<64 位十六进制>`，中文长文件名 + 64 字符哈希会超；
`swprintf_s` 溢出时调 CRT 的无效参数处理器，默认直接 `abort()`——
不打日志、不抛异常、进程无声消失。这就是第一次跑"340 秒后进程不见了"的原因。

修法：全部改 `_snwprintf_s(..., _TRUNCATE, ...)`；`wmain` 里 `_set_invalid_parameter_handler(SbgNoopInvalidParam)` 兜底。

**顺带补的：失败原因码**

原来只知道"返回 FALSE"。现在 `gSbgTreeWhy` 记 1–8 八档（初始化/路径过长/扩容/目录打不开/UTF-8 分配/空目录/哈希失败/扩容），
输出变成 `这一棵树算不出来，跳过：C:\Windows（原因：目录打不开（权限或被独占），耗时 X.Xs）`。

### 37.2 性能：三处叠加，从"一小时"到"五分钟"

| 改动 | 做法 | 实测 |
|---|---|---|
| SHA-256 算法句柄缓存 | `BCryptOpenAlgorithmProvider` 原来**每个文件开一次**，改成 `InitOnce` 进程级只开一次；对象缓冲/读缓冲改成线程级复用，读块 64KB→256KB | `System32\drivers`（596 文件 / 0.10GB）**11.4s → 0.7s，16 倍** |
| Defender 进程排除 | 整树要逐个打开十万级文件，Defender 实时防护每个都扫一遍；只把我们自己的 `SbgCli.exe`/`SbgService.exe` 加进"进程排除"（不排除任何系统路径） | 同一份代码：40000 文件要 10 分钟 → **100000 文件 2 分钟**，约 20 倍 |
| 跳过名单（见 37.3） | 避免"上次读不了这次能读"造成假不一致，不参与提速但决定能不能用 | — |

最终整树建章实测：**225751 个文件 / 79555 个目录 / 21.14 GB / 324.9 秒**，
根值 `26a27358…d98b`，175 个文件因被独占而跳过。

> 注：测试机是 2 核云主机，磁盘有突发额度，额度耗尽后掉到 8MB/s，同样一棵树可能跑 40 分钟。
> 慢的是盘，不是哈希（纯哈希阶段 CPU 只占 20 秒/21GB）。

### 37.3 跳过名单：把"误报"从设计上掐掉

建章时打不开的文件（日志被独占、内存映射、正在写入）只能记占位符 `名字|F|!skip`。
问题在于**同一个文件下次可能就打得开了**：按真实哈希算进去，根值必然不同，
于是"什么都没改"却报不一致——这是会毁掉整个机制可信度的误报。

对策：
- 建章时把跳过的**相对路径**逐条写进 `seal_tree.txt` 的 `SKIP|` 行（175 条，几 KB）；
- 校验时先把名单装进内存并排序（`qsort` + `bsearch`），凡在名单里的文件**一律沿用占位符**，不看这次能不能读。

代价写清楚：这 175 个文件的内容不在封章覆盖内；但它们的**改名/新增/删除**仍会被目录节点发现。
换来的是全量校验不会因为"某个日志文件那一刻恰好没被占用"而报假警报。

### 37.4 `seal tree quick`：开机只对根值，不重算整卷

对标 macOS：开机时引导程序校验的是 seal 这个根值**本身**，不是把整卷重算一遍。

```
SbgCli.exe seal tree quick     # 读存档根值 + 读注册表副本 + 比对，恒为 0ms
SbgCli.exe seal tree verify    # 全量重算整树（21GB / 5 分钟起），维护期或月度跑
SbgCli.exe seal tree build     # 重建封章（维护窗结束、系统更新后）
```

实测 `quick`：`整树封章 · 一致 根 26a27358…（225904 文件 / 79610 目录 / 21.19 GB，用时 0ms）`。

**任务分两层**（安装脚本已内置）：

| 任务 | 时机 | 动作 | 代价 |
|---|---|---|---|
| `SbgTreeQuick` | 开机 +1 分钟 | `seal tree quick` | 0ms，不碰磁盘 |
| `SbgTreeFull` | 每月 1 日 03:20 | `seal tree verify` | 5 分钟～数十分钟 |

### 37.5 安装/卸载的两处配套

- `install.ps1`：注册上面两个任务；把 `SbgCli.exe`/`SbgService.exe` 加进 Defender 进程排除（只为整树哈希提速，不排除任何系统路径）。
- `uninstall.ps1`：删这两个任务；**只摘掉指向本安装目录的排除项**，绝不整表清空——用户自己的排除项必须原样保留。

### 37.6 现在的真实状态

| 项 | 状态 |
|---|---|
| 整树建章（`\Windows` + `Microsoft Shared`） | ✅ 跑通，225904 文件 / 21.19 GB / 根值已存档（文件 + 注册表双副本） |
| 开机根值比对（`seal tree quick`） | ✅ 0ms，注册表与存档不一致会报"不一致" |
| 全量重算校验（`seal tree verify`） | ✅ 代码就绪；慢盘上耗时受磁盘额度影响 |
| 面板显示整树行 | ✅ 封章详情弹窗里一行：`\Windows 整树 · N 文件 · 根 xxxx…（时间）· 上次校验 一致/不一致` |
| 跳过名单稳定性 | ✅ `SKIP` 行已落盘，校验按名单强制占位 |
| 运行时逐文件内联校验 | ❌ 没做（只存根 + 顶层目录节点，存不下十万级叶子；以 `seal check` 按需替代） |

---

## 38. v2.23 → v2.27：目录节点、变更日志层、注册表关键区、系统区搬家

这一章讲四件事：**树封章怎么细到目录**、**怎么在开机几秒内判断"系统区有没有被动过"**、
**注册表怎么护**、**哪些"必须可写"的目录被搬出了系统区**。

### 38.1 目录节点（NODE 行）：把"不一致"定位到一棵子树

根值只有一个，不一致时只知道"哪里不对"。所以建章时按目录聚合出节点哈希：

```
叶子   = SHA-256(文件内容)
目录   = SHA-256( 该目录直接子项按名字排序后，逐行 "名字|F|hex" / "名字|D|hex" / "名字|L|-" 拼接 )
根     = SHA-256( 各 "相对路径=节点值\n" 按首次出现顺序拼接 )
```

`seal_tree.txt` 里每行 `NODE|Windows\Cursors|<hex>`，共 69 条（只给"够大"的目录记节点，避免文件爆）。

- `seal tree dir Windows\Cursors`：只重算这一棵子树，跟 NODE 值比。实测 206 文件 / 10.97 MB / 0.2 秒。
  放进一个文件 → 报不一致；删掉 → 又一致。
- `seal tree verify`：全量重算根值，慢（21 GB 约 6 分钟，受磁盘额度影响）。

### 38.2 变更日志层（USN）：开机/巡检时秒级判定

macOS 的 SSV 不会每次开机把 21 GB 全哈希一遍——只比根封章。Windows 上等价物是
**NTFS 变更日志（USN Journal）**：系统自己记着"这块卷上谁动过哪条路径"。

建章时把当前日志位置写进 `seal_tree.txt`：

```
USN|<JournalID>|<NextUsn>
```

之后判定：从锚点往后枚举日志，只挑**父目录落在 \Windows 下**的记录。

两个踩过的坑，写在这里省得再踩：

1. `FSCTL_READ_USN_JOURNAL` 的 StartUsn **必须正好落在一条记录边界**，随便给一个 USN 直接返回
   `ERROR_INVALID_PARAMETER (87)`。改用 `FSCTL_ENUM_USN_DATA`（MFT_ENUM_DATA_V0）就没有这个问题：
   它按文件表枚举，只回 USN 落在 [锚点, 当前) 的条目。
2. 读失败**不能**当成"干净"。函数返回值分三态：0 = 干净 / 1 = 有写入 / -1 = 读不了（不可用）。
   `total==0 且 读出错` 时必须报"不可用"，否则失败会伪装成"系统区干净"，这是最危险的误报方向。

噪音治理：`Prefetch / Temp / Logs / SoftwareDistribution / Installer / ServiceProfiles / FontCache /
SystemTemp / LiveKernelReports / WinSxS\Temp / WinSxS\Backup / System32\LogFiles / System32\config /
System32\winevt\Logs / System32\CatRoot2 / appcompat\Programs / debug / Panther / Minidump /
System32\sru / System32\wbem\Repository / System32\Tasks\Microsoft / ServiceState ...`
这些位置系统本来就在不停写，单独计数，不报篡改。

**注意**：判定要看"整条路径"，不能只看父目录。`C:\Windows\Minidump` 这种根级条目，
父目录是 `C:\Windows`，只看父目录会把 rel 算成空串，于是永远判不到噪音——这个 bug 已经修了。

实测（测试机，2 核 HDD）：首次枚举 MFT 约 3.1 秒，之后 1.2~1.9 秒；
往 `System32` 塞一个文件能精确报出路径。

配套命令：`seal tree anchor`（只补锚点，不重算 21 GB）、`seal tree usn [n]`、`seal tree watch`（计划任务用，
查到写入也返回 0，只有真出错才非 0）。计划任务 `SbgUsnWatch` 每 6 小时跑一次 `seal tree watch`。

### 38.3 注册表关键区保护（内核 Cm 回调）

文件层管不到注册表，所以驱动里挂了一个 `CmRegisterCallbackEx`（altitude `390080`）。

护哪些（14 条前缀，只护"能改"的打开与写/删/改名）：

```
HKLM\SAM
HKLM\SECURITY
HKLM\SYSTEM\CurrentControlSet\Services
HKLM\SYSTEM\CurrentControlSet\Control\Lsa
HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot
HKLM\SYSTEM\CurrentControlSet\Control\Session Manager
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce
HKLM\SOFTWARE\Policies\Microsoft\Windows
HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions
```

自己那棵 `HKLM\SOFTWARE\SbgBaselineGuard` **故意不护**：服务/CLI/面板都要写它，护上等于自己掐自己。

三条关键设计（都是踩过的坑）：

1. **只拦写意图的打开**。`RegNtPreCreateKeyEx` 对"读打开"也会触发，如果一律判，
   任何程序读一下 `Run` 键都会被拒——装个输入法都能把开始菜单读崩。所以只在
   `DesiredAccess` 带 `KEY_SET_VALUE / KEY_CREATE_SUB_KEY / KEY_CREATE_LINK` 时才进入判定。
2. **"映像在 \Windows 里"就放行**。用户的要求是"微软官方改的不拦，其他一律只读"。
   注册表没有签名可看，但能待在 `\Windows` 里的 exe 已经被文件层（整树只读）担保过了，
   所以用"映像位置"当等价判据：`SeLocateProcessImageName` 里出现 `\Windows\` 就放行。
   查不出来时也放行——注册表写坏了是"起不来"，代价比漏拦一次大得多。
3. **其余按签名表判**。复用文件层那张可信 PID 表（服务在用户态按签名算出可信 PID 下发），
   驱动里只查表，不在回调里做任何文件/签名 I/O，避免注册表回调递归与死锁。
   未认领且进程年龄 > 0.9 秒 → 拒绝并记录审计事件；年轻进程放行（与服务"0.9 秒认领"策略一致）。

拒绝返回 `STATUS_ACCESS_DENIED`；每次拒绝都往事件环里写一条（`ProcessPath` 存映像名，
`Path` 存注册表路径），面板"最近事件"能看到。

### 38.4 把"必须可写"的目录搬出系统区

依据是微软自家只读系统卷（FBWF）的 write-through 清单 + 本机实测的写入热点。
`install\redirect.ps1` 干这件事，原则是**只搬"内容属于状态、不属于程序"的目录**，
被占用的、跟注册表 hive / 事件日志 / 计划任务有关的一律不动（那些交给驱动豁免表放行）。

| 系统目录 | 现在指向 |
|---|---|
| `C:\Windows\Temp` | `C:\SbgData\Sys\WindowsTemp` |
| `C:\Windows\Prefetch` | `C:\SbgData\Sys\Prefetch` |
| `C:\Windows\SoftwareDistribution\Download` | `C:\SbgData\Sys\WU-Download` |
| `C:\Windows\Minidump` | `C:\SbgData\redirects\Windows_Minidump` |
| `C:\Windows\LiveKernelReports` | `C:\SbgData\redirects\Windows_LiveKernelReports` |
| `C:\Windows\System32\config\systemprofile\AppData\Local\Temp` | `C:\SbgData\redirects\Config_SystemProfile_Temp` |

脚本行为：已经是 junction 就跳过；目录里还有东西就先 robocopy /MOVE 搬过去，
**搬不干净就放弃**（保持原目录，交给驱动豁免表）；建链接失败会把内容搬回去恢复原状。
`-Undo` 反向还原。实测：成功 3 条、跳过 8 条（`System32\LogFiles`、`Panther`、`debug` 被占用，
`Logs`/`SystemTemp` 本机不存在），0 失败。

### 38.5 换驱动 = 一次"维护窗口"

驱动映像被系统锁住，运行中换不了。所以走 `PendingFileRenameOperations`：
SMSS 在任何驱动加载之前按顺序执行"现役改名 → 新版就位"。

顺序拆成两步而不是直接覆盖，是因为"覆盖已存在文件"的语义在 SMSS 阶段不可靠。
排完之后还要做一件事：**驱动文件本身在 `System32\drivers` 里，换文件会让整树封章失效**，
所以计划任务 `SbgRebuildAfterSwap`（开机 5 分钟后跑一次 `seal tree build`）负责重建封章——
这正是 SSV 的"系统更新期重建 seal"。

### 38.6 现在的真实状态（测试机 DESKTOP-OJ4SPQT）

| 项 | 状态 |
|---|---|
| 整树封章（重建后） | ✅ 根 `c4904d23164523091bb39334712a942d9893a7f64d1a984a883dc756b6dd2d48`，224932 文件 / 78953 目录 / 21.03 GB / 跳过 175 |
| 日志层秒级判定 | ✅ `seal tree quick` 1.2~1.9 秒，当前报"系统区没有写入记录" |
| 子树定位 | ✅ `seal tree dir Windows\Cursors` 0.2 秒，能检出塞入/删除 |
| 注册表关键区保护 | ⚠️ 代码已编译签名（58848 字节），**待重启装载后生效** |
| 整树只读（全目录） | ⚠️ 现役仍是 v2.10 驱动，重启后才是整树口径（`status` 里会从"9 条"变成"整树"） |
| 目录重定向 | ✅ 6 条生效，其中 3 条本轮新增 |
| 空闲 CPU | ⚠️ 0.12~0.45%（2 核），未达 ≤0.1% 目标 |
| 运行时读取路径内联校验 | ❌ 没做（以 `seal check` / `seal tree dir` 按需替代） |
## 39. v2.28 → v2.32：整树只读真正上真机之后暴露的五个洞

这一节记录"整树只读第一次真机生效"这一轮踩到的东西。它比前面任何一轮都值得写下来，
因为其中两个不是代码写错，而是**机制理解错**——写对了代码，行为却和自己以为的完全不同。

### 39.1 Boot-Start 驱动 + PendingFileRenameOperations = 换驱动要重启两次

v2.28 换装后核对：磁盘上的 `SbgFilter.sys` 确实是新的（58848 字节 / `5CF4AA6012AB`），
`fltmc filters` 高度 389980 也对，但实测行为全是旧的。

原因是执行顺序：

```
Bootmgr → Winload → 内核 + 引导驱动（SbgFilter 是 Start=1，在这里加载，读的是"旧文件"）
        → SMSS 处理 PendingFileRenameOperations（这一刻"新文件"才就位）
```

也就是说 `PendingFileRenameOperations` 换驱动，**这次重启加载的是旧驱动，文件在加载之后才被换掉**，
下一次重启才真正加载新版。第一轮以为是"新版有 Bug"，其实是"旧版在跑"。

判别办法不是看文件哈希，而是看**旧版独有的行为**：v2.28 那条"进程年龄 < 0.9 秒一律放行"。
用 `u2.exe 600`（等 600ms 再写）能写成功、`u2.exe 1000` 被拒，阈值卡在 0.9 秒 ——
那 run 的就是 v2.28，不是文件里那个 v2.29。

### 39.2 免重启换驱动：维护窗口 + fltmc unload/load

既然换文件要两次重启，就改成"不重启"：

```powershell
SbgCli protect off 5          # 打开维护窗口（驱动进 MAINTENANCE，全部放行）
sc stop SbgBaselineGuard      # 先停服务，否则设备句柄占着卸不掉
fltmc unload SbgFilter        # 卸掉现役过滤器（rc=0 才算卸掉）
copy 新驱动 -> C:\Windows\System32\drivers\SbgFilter.sys
fltmc load SbgFilter          # 加载新驱动
sc start SbgBaselineGuard     # 服务起来会重新下发策略 + 可信表
SbgCli protect on             # 回封
```

实测整套 8 秒内完成，`ping` 立刻报驱动在线。这套流程已经固化成 `C:\SbgData\swap.ps1`，
后面每换一版驱动都是这一条命令。**注意**：卸装期间系统是裸的（过滤器不在），
所以只能在自己守着的时候做，不能做成开机自动。

### 39.3 洞一：\Program Files 整树豁免（写进豁免表的大口子）

`SbgIsExempt()` 里原本有这么一段：

```c
if (SBG_PRE(Rel, Len, L"\\Program Files")) {
    if (SBG_PRE(..., L"\\Program Files\\Common Files\\Microsoft Shared")) return FALSE;
    return TRUE;   /* ← 整棵 Program Files 直接豁免 */
}
```

这是窄口径时代留下的：那时只保护 System32/SysWOW64，怕拦了第三方自更新。
但服务侧的策略是"整树 7 条"，其中一条就是 `\Program Files`，
驱动却在这里先豁免掉了 —— **策略说保护，驱动说放行**，两边口径打架，
实测未签名程序往 `C:\Program Files\zz_pf.txt` 写，直接成功。

v2.30 改成：Program Files / Program Files (x86) 整树不再豁免，`Common Files\Microsoft Shared` 也一样受保护。
代价是第三方软件（Chrome、Steam 之类）自更新会失败 —— 这是整树只读的必然结果，
要更新就开维护窗口，和 macOS SSV 下"改系统卷要重启进更新模式"是一个道理。

`\ProgramData` 仍然整体豁免（浏览器、游戏平台、数据库都往那儿写状态，拦了当场崩），
但 `\ProgramData\Microsoft\Windows Defender` 单独拉出来受保护 —— 否则 Defender 那条策略会被上一条豁免吃掉。

### 39.4 洞二：借壳工具被"映像在 \Windows 内"放行

"微软签名的不拦"在驱动里落成的判据是"进程映像在 \Windows 树内"（\Windows 本身只读，
第三方塞不进 exe，所以这个判据等价于"这是系统自带的程序"）。逻辑没错，但它漏了一类：

**powershell.exe / cmd.exe / mshta.exe / rundll32.exe 这些映像确实在 \Windows 里、签的也确实是微软，
但它们只负责"执行别人给的东西"。** 实测 `cmd /c echo x > System32\zz_cmd2.txt` 直接成功，
等于给任何拿到脚本执行权的恶意程序留了一条万能通道。

v2.31 加了一张借壳工具名单（30 个：powershell/pwsh/cmd/wscript/cscript/mshta/rundll32/regsvr32/
wmic/certutil/bitsadmin/msiexec/installutil/msbuild/forfiles/reg/sc/schtasks/at/fodhelper/
computerdefaults/eventvwr/sdclt/msdt/tttracer/wsl/bash/ntdsutil/diskshadow/esentutl/print），
判据变成：**映像在 \Windows 内 且 不是借壳工具** 才放行。
复测：`cmd`、`powershell` 写 System32 与 Run 键全部被拒；`tar.exe`（微软签名、非借壳）仍然放行。

### 39.5 洞三：把自己关在门外（产品目录被自己保护了）

Program Files 一纳入保护，`SbgCli.exe` 就写不进自己的 `openwin.txt` 了：

```
[拒绝] 创建/写入 pid=7244 SbgCli.exe :: \Program Files\SbgBaselineGuard\openwin.txt（密封模式，直接拒绝）
```

于是 `protect off` 打印"已解锁 5 分钟"，实际窗口根本没打开 —— **解锁功能静默失效**。
这是把第三方锁在外面时顺手把自己也锁了。

v2.32 加 `SbgSelfImage()`：请求进程的映像路径里含 `\Program Files\SbgBaselineGuard\` 就放行。
不构成新口子 —— 别人想伪造，得先能往这个目录写文件，而那一步本身已经被拒。

### 39.6 洞四：维护窗口开不起来时，删除/改名也一起失败

`SbgPreSetInfo` / `SbgPreWrite` / `SbgPreCreate` 三个回调在 `MAINTENANCE` 模式下都有早退，
所以"窗口里能删能改名"本来是成立的。但它被 39.5 连带废掉了：
窗口文件写不进去 → 服务读到的 `expiry` 是旧的 → 有效模式还是 `SEALED` → 删除照拦。

修完 39.5 之后复测：窗口内 `Set-Content` 成功、`Remove-Item` 成功；`protect on` 之后同样的写入立刻被拒。
一次把 27 个 `zz_*` 测试残留清干净（含 System32、Program Files、Common Files、SystemApps），
Run 键下的 `SbgTest` 也一并删掉。

### 39.7 洞五：`status` 永远显示"整树待重启生效"

`CmdStatus` 里的判据写成 `s.ProtectPathCount <= 12`，而整树是 7 条、窄口径是 9 条，
<=12 恒成立 —— 于是整树早就生效了，面板上一直挂着一句"整树待重启生效"，误导排查。
改成 `7 <= ProtectPathCount <= 8` 才是整树口径。

### 39.8 现在的真机口径（v2.32）

| 项 | 状态 |
|---|---|
| 文件只读 · 整树 7 条 | ✅ `\Windows`、`\Program Files`、`\Program Files (x86)`、`WindowsApps`、`SystemApps`、`Defender`×2 |
| 微软签名放行 | ✅ 借壳/脚本宿主 30 个例外，其余微软签名的维护宿主放行 |
| 本产品自身 | ✅ 产品目录内映像放行（只放写自己目录，不能写保护区） |
| 未签名程序 | ✅ System32 / drivers / WinSxS / SystemApps / WindowsApps / Program Files 全部拒绝，错误码 19 |
| ProgramData | ✅ 整体豁免，Defender 子树受保护 |
| 注册表 13 条关键区 | ✅ Run 键写入被拒（`UnauthorizedAccessException`） |
| 维护窗口 | ✅ 开窗可写可删可改名，关窗立即回只读 |
| 换驱动 | ✅ 免重启（unload/load，8 秒） |
| 空闲 CPU | ⚠️ 仍 0.12~0.45%，未达目标 |

---

## 第 40 章 v2.33 ~ v2.36：卷根、开机误拦、注册表符号链接、BAM 噪音

这一轮的目标是用户提的三句话：卷根/引导区也要护、系统应用只要微软签名就放行、
注册表只护系统关键部分。四版下来，发现的问题全部是"判据写对了、但拿去比的东西不对"。

### 40.1 v2.33：卷根单条目一律只读

原来只护 `\Windows`、`\Program Files` 这些子树，卷根本身是裸的：
`C:\bootmgr`、`C:\BOOTNXT`、`C:\Boot\`、`C:\Recovery\`、`C:\EFI\` 都能被未签名程序改。

`SbgIsProtected()` 开头加一条几何规则：相对路径以 `\` 开头、且整段里没有第二个 `\`
（就是卷根下的单个条目），一律算受保护。这一条同时把 `\System Volume Information`、
`\inetpub`、`\$Recycle.Bin` 之类一起收进来了，不用逐个列举。
`\Windows`、`\Program Files` 这种同样命中的目录对象也不用特判：目录本身的打开走
`FILE_DIRECTORY_FILE` 早退，真正被拦的是"删除/改名这个目录"。

服务侧 `gFullPaths[]` 从 7 条扩到 12 条（补 `\Boot`、`\Recovery`、
`\System Volume Information`、`\EFI`、`\inetpub`），ABI 从 `0x21400` 升到 `0x21500`；
旧驱动报 `0x21400`，服务看到小于阈值自动退回 9 条窄目录，不会把整树策略推给不认识它的驱动。

真机复测：`zz_root.txt`、`bootmgr`、`BOOTNXT`、`Recovery\zz_r.txt`、`Boot\zz_b.txt`
全部拒绝且不落盘。

### 40.2 v2.34：开机第 2 秒，Defender 被自己拦了

重启后翻 `SbgService.log`，看到一条不该有的：

```
[拒绝] pid=3288 MpDefenderCoreService.exe ::
  \ProgramData\Microsoft\Windows Defender\Support\MpWppCoreTracing-...bin
```

原因不是判据错，是**信任表还没跟上**：服务在开机第 2 秒只枚举到 42 个进程、
38 个可信，Defender 的平台进程刚起来不在表里，于是被当成第三方。
当时的宽限期是"只有存活 ≤ 5 秒的 `\Windows` 内映像才放行"，而 Defender 的平台包
装在 `\ProgramData\Microsoft\Windows Defender\Platform\` 下，两条都不满足。

三处调整：

1. 开机阶段信任表刷新从"5 分钟/400ms"提到 **10 分钟/250ms**（原来过了 5 分钟直接掉到 1 秒）；
2. `\Windows` 内映像的宽限期从 5 秒放到 **60 秒**。这条不以"时间"当通行证，而是
   "能待在 `\Windows` 里"这件事本身已经被文件层担保（第三方写不进去），所以放宽是安全的；
3. 新增 `SbgMgmtImage()`：映像在本产品目录、或 `\ProgramData\Microsoft\Windows Defender\`
   下的进程直接放行。这两处都在保护范围内，伪造者塞不进自己的映像。

复测：重启后 168 秒内零 Defender 拒绝。

### 40.3 v2.35：注册表 SYSTEM 整棵树其实是裸的（本段最严重的洞）

表里明明写着 `SYSTEM\CurrentControlSet\Services`，实测却：

```
ALLOW  HKLM\SYSTEM\CurrentControlSet\Services\SbgFilter      ← 能把驱动启动类型改成禁用
ALLOW  HKLM\SYSTEM\CurrentControlSet\Control\Session Manager ← 能写 BootExecute
ALLOW  HKLM\SYSTEM\CurrentControlSet\Control\Lsa
ALLOW  HKLM\SYSTEM\CurrentControlSet\Control\Class\...
```

而 `SOFTWARE` 下面的 `Run`、`Winlogon` 都是拒绝的 —— 说明机制没坏，是**路径形式**不对。
根因：`CurrentControlSet` 在对象管理器里是符号链接，内核注册表回调给的是解析后的目标路径
`\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\...`，跟表里写的 `CurrentControlSet`
逐字符比对必然失败。这条符号链接把 `SYSTEM` 整棵树从保护里漏了出去。

修法：比对前先把 `ControlSetNNN\` 归一化成 `CurrentControlSet\`。
第一版只改了段名没统一大小写（`norm` 里留着 `urrentControlSet`），复测仍然 ALLOW，
第二版逐字符 `SbgUp()` 之后全部变 DENY。

同版把关键区从 13 条扩到 32 条，补的是"能改变系统身份或启动行为、但原来漏了"的：

| 新增 | 为什么 |
|---|---|
| `BCD00000000` | 启动配置库，改它等于改引导 |
| `SYSTEM\...\Control\Class` | 驱动/设备类注册，可被用来劫持驱动加载 |
| `Control\CrashControl` / `GroupOrderList` / `Terminal Server` | 崩溃转储、驱动组顺序、RDP 会话策略 |
| `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies` | 系统策略，含 UAC 的 `EnableLUA` |
| `Explorer\Browser Helper Objects` / `ShellExecuteHooks` / `ShellServiceObjectDelayLoad` | 三个经典的浏览器/资源管理器持久化点 |
| `Authentication\LogonUI` | 登录界面劫持 |
| `SOFTWARE\Policies`（整棵） | 组策略下发根 |
| `WOW6432Node` 下的 Run/RunOnce/Policies/Winlogon/IFEO | **32 位视图的镜像键**：只护 64 位那份，等于给 32 位程序留了后门 |

文件层同时撤销了两条豁免：`\Windows\System32\winevt`（事件日志，可被清痕迹）与
`catroot`/`catroot2`（签名目录库，换掉就能让签名校验失灵）。
它们的写入方是 svchost 里的 EventLog/cryptsvc，签名可信、本来就在放行名单里。
复测：EventLog 服务 RUNNING，`Application.evtx` 持续增长。

保留 `\Windows\System32\config` 豁免，理由写进代码注释：那是内核直接映射的 hive，
写入方是 System(pid 4) 与 Registry 线程（本来放行），但拦下来的收益远小于
"注册表半写坏 = 直接开不了机"的代价。

复测（11 个关键键全拒、4 个第三方键全放）：

```
DENY   HKLM\SYSTEM\CurrentControlSet\Services\SbgFilter
DENY   HKLM\SYSTEM\CurrentControlSet\Services\Spooler
DENY   HKLM\SYSTEM\CurrentControlSet\Control\Session Manager
DENY   HKLM\SYSTEM\CurrentControlSet\Control\Lsa
DENY   HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-...}
DENY   HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
DENY   HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection
DENY   HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run
DENY   HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon
DENY   HKLM\...\Explorer\Browser Helper Objects\{...}
ALLOW  HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation
ALLOW  HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced
ALLOW  HKLM\SOFTWARE\ThirdPartyVendor\App\Settings
ALLOW  HKCU\Software\SbgProbe
```

### 40.4 v2.36：BAM —— 保护 Services 带来的必然噪音

护上 `Services` 整棵树之后，日志里出现大量这种：

```
[拒绝] pid=8052 Doubao.exe :: \REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\bam\State\UserSettings\S-1-5-21-...-500
[拒绝热点] 近 60 秒被拒最多：Doubao.exe×30 aha_doctor.exe×9 cmd.exe×13 msedge.exe×2
```

BAM（Background Activity Moderator）是内核按"谁启动了哪个程序"往
`Services\bam\State\UserSettings\<SID>` 记一条，而写入者被归到**那个刚启动的进程**名下 ——
于是任何程序一启动就会撞上 Services 这棵受保护的树。这属于纯噪音，还会让
"应用使用记录"失效，所以对这个子树单独放行（它只是活动统计，不改变系统身份）。

复测：启动 notepad 后日志不再出现 BAM 拒绝，`Services\SbgFilter` 仍然 DENY。

### 40.5 当前真机口径（v2.36）

| 项 | 状态 |
|---|---|
| 文件只读 · 整树 12 条 + 卷根单条目 | ✅ `\Windows`、`\Program Files`、`(x86)`、`WindowsApps`、`SystemApps`、Defender×2、`\Boot`、`\Recovery`、`\System Volume Information`、`\EFI`、`\inetpub` |
| 卷根 | ✅ `bootmgr`、`BOOTNXT`、根目录新文件全部拒绝 |
| 系统应用 | ✅ 微软签名放行；30 个借壳/脚本宿主例外 |
| 注册表关键区 | ✅ 32 条，SYSTEM 树已归一到 `CurrentControlSet` 后正确命中 |
| 事件日志 / 签名目录库 | ✅ 不再豁免（写入方 svchost 仍放行） |
| BAM | ✅ 单独放行，避免全系统应用启动刷拒绝 |
| Defender 开机 | ✅ 168 秒内零误拦 |
| 维护窗口 | ✅ 开窗可写可删可改名 |
| 换驱动 | ✅ 免重启，8 秒 |
| 整树封章 | ✅ 223,670 文件 / 79,046 目录 / 21.39 GB，`quick` 4.1 秒 |

### 40.6 还欠着的

- 整树封章仍是单线程，2 核机器上跑一次约 7~15 分钟；并行化是明确的优化点。
- 空闲 CPU 还差一点（0.1~0.4%），主要是 1 秒一次的进程枚举。
- 第三方自更新（Chrome/Steam 写自己目录）在整树口径下会被拦，这是设计取舍，
  需要走维护窗口。

---

## 第 41 章 v2.37 ~ v2.40：对标 macOS SSV，把"每换一次驱动就重封一次章"这件事彻底掐掉

### 41.1 问题的原貌

v2.36 之后，只要换一次驱动（SbgFilter.sys 换版本），或者跑一天日志，整树封章的根值就会变，
于是"校验不一致"天天报警；要消掉报警就只能重建封章，而重建一次要把 21 GB、22 万个文件
全部重读重算，2 核机器上 6~8 分钟起步（实测 359.1 s / 500.6 s 两次），中间还卡过一次 40 分钟。
根因有两个，第二个是隐藏的：

1. 建章把"系统自己每天都在写的东西"（日志、缓存、注册表 hive、本产品自己的驱动）也算进了内容哈希。
2. 建章时打不开的文件（被独占的日志、内存映射文件）本该记进 SKIP 名单，下次按占位符算。
   实际上那份名单**一条都没写出来** —— `gSbgSkips` 这个静态结构体的行缓冲从未初始化，
   `SbgTreeLinesAdd` 每次都静默失败（和早前"NODE 节点行一条写不出来"是同一个坑）。

### 41.2 苹果是怎么做的（联网核对后的结论）

- **封章只在安装/更新时算一次。** 设备端不重算，只把本地算出的根与 Apple 签名的那个值**比对**。
- **每 4 KB 块一个哈希**，存在 APFS 元数据 B 树里；树的节点存子节点哈希，根就是 seal，签名覆盖整卷。
- **启动只验根哈希**（实测 5 微秒级），其余数据在读取路径上按需校验。
- **所有可写路径都在数据卷**（firmlink；`synthetic.conf` 里写得很明白），第三方 kext 在
  Auxiliary Kernel Collection —— 换 kext 不需要重封系统卷。
- 封章一旦破损，挂载直接返回 `APFS_SEAL_BROKEN` → `EAUTH(80)`，系统宁可起不来也不放行。

结论：苹果的封章之所以"便宜"，不是因为算得快，而是因为**它只覆盖一份不会变的东西**，
会变的东西根本不在封章范围内。我们要抄的是这个分工，不是它的哈希算法。

### 41.3 我们照抄过来的三件事（v2.37）

1. **两种占位标记，把"该变的"摘出内容哈希**（`SbgSealMark`）：
   - `!excl` —— 本产品自己的文件：`Windows\System32\drivers\SbgFilter.sys`（含 `.bak` 变体）、
     `Program Files\SbgBaselineGuard`、`ProgramData\SbgBaselineGuard`；
   - `!vol` —— 系统运行必写目录：Prefetch / Temp / Logs / SoftwareDistribution / Installer /
     ServiceProfiles / FontCache / SystemTemp / LiveKernelReports / WinSxS\Temp、Backup /
     System32\LogFiles（含 WMI、Firewall 子目录）/ System32\config / System32\winevt /
     System32\CatRoot2 / debug / Panther / Minidump / System32\SMI\Store / System32\sru /
     System32\wbem\Repository / System32\Tasks / System32\spool / System32\MsDtc / SchCache 等。
   两种都**只记名字不记内容**：名字仍进父目录哈希，改名/删除/新增照样能被发现，内容不进根值。
   于是换驱动、跑一天日志、系统自己写缓存，根值都不动。
2. **文件哈希缓存**（`SBG_WANT_TREE_CACHE`）：`seal_cache.txt` 与 `seal_tree.txt` 同目录，
   格式 `<相对路径>|<大小>|<最后写时间>|<SHA-256>`（路径里可能有 `|`，所以从右往左切）。
   按 (路径, 大小, mtime) 命中就复用上次哈希，只有真正变过的文件才读盘。
   规则：`build` 默认吃缓存、`build full` 忽略、`verify` 默认不吃（缓存省时间，不能代替读盘）、
   `verify fast` 才吃；**只有 build 写缓存**（verify 写会把被篡改的值当新基准）。
3. **SKIP 名单真正落地**（v2.38/v2.39）：打不开的文件逐条写进 `seal_tree.txt` 的 `SKIP|` 行，
   校验时凡在名单里的文件一律沿用 `名字|F|!skip` 占位，不看它这次能不能读；
   并且**建章也先装一次旧名单**，否则"上次读不了、这次能读了"会让根值无缘无故变一次。
   要彻底重立基准、把旧名单一起丢掉：`seal tree build reset`。

### 41.4 实测（测试机 Win10 19045、2 核、22 万文件 / 21 GB）

| 场景 | 改前 | v2.37 缓存 | 现在（v2.40） |
| --- | --- | --- | --- |
| 全量重建封章 | 359.1 s / 500.6 s | 第 1 次 420 s → 第 2 次 64.4 s | **39.4 s / 44.0 s（两次根值完全相同）** |
| 快速校验 | — | 48 s | **37 s，结果"一致"** |
| 日志层判定（quick） | — | — | **4.1 s，一致** |
| 成章覆盖 | 223,670 文件 / 79,046 目录 | 223,674 / 79,041 | 219,897 文件 / 75,942 目录 / 20.09 GB |

覆盖数从 22.3 万降到 22.0 万，少掉的正是不该进封章的那批可变目录，这是设计目的，不是漏算。

### 41.5 v2.40：排除名单整个没生效（最后一个隐藏 Bug）

`SbgSealMutableRel` 的名单是"Windows 目录内"的相对写法（`Logs`、`debug`、`System32\LogFiles`…），
而遍历时传进来的 `rel` 是带树根前缀的 `Windows\Logs`。`_wcsnicmp("Windows\\Logs","Logs",4)`
永远不等 —— **整张排除名单等于没写**，日志一动根值就变，而 `verify` 会准确指出 `Windows\Logs` 变了。
修法：比较前先剥掉 `Windows\` 前缀（`SbgSealSelfRel` 本来就是带前缀写的，所以一直是对的）。
修完实测：两次建章根值相同（`547ed227…`），`verify fast` 与 `verify` 都是"一致"。

### 41.6 对"换驱动"这件事现在的代价

- 驱动本体走 `!excl`，换版本不改变根值；
- 换完驱动重算一次封章：**约 40 秒**（缓存命中 22 万条，实际读盘只有驱动那几个文件）；
- 不重算也行：`seal tree quick` 4 秒给结论，只要没有真实改动它就一直"一致"。

也就是说，从"每换一次驱动动辄十几分钟、还可能卡死"变成"40 秒，甚至不用重算"。

### 41.7 这一轮踩到 / 记下的坑

- `HeapReAlloc(ptr=NULL, ...)` 必失败 → 缓存一条都存不下（改 `*arr ? HeapReAlloc : HeapAlloc`）。
- 静态行缓冲不初始化，`SbgTreeLinesAdd` 静默失败（NODE 行、SKIP 行各栽一次，同一个坑）。
- 排除名单的相对路径基准要写清楚：是相对树根还是相对 `C:\Windows`，混了就整张失效，而且**不报错**。
- 每次重建都会新发现几个"打不开的文件"，名单本身在长大，所以根值会漂 1~2 次才收敛；
  实测第 3 次之后稳定（第 4、5 次根值完全一致）。这是可接受行为，但要写进使用说明。

### 41.8 还欠着的

- 整树封章仍是单线程（39 s 已经可接受，并行化优先级下调）。
- `verify`（不吃缓存）在 2 核机器上约 5 分钟，属于"主动自查"，不是日常路径。
- `seal_tree.txt` 里 `TREE|` 行的文件/目录数字段在 `verify` 输出里显示为 0（解析口径问题，
  不影响判定，属显示瑕疵）。
- 运行时必写目录的重定向还剩 4 条没改成联接（`System32\LogFiles`、`System32\LogFiles\WMI`、
  `debug`、`Logs`），因为运行期被占用；现在这些目录已进 `!vol` 名单，不重定向也不会污染根值。

---

## 第 42 章 v2.41：主窗口"拖着拖着自己弹回去"

### 42.1 现象

用户拖动主窗口，松手的一瞬间窗口跳回原位（有时还顺带变了个大小），看起来就是"拖不动"。

### 42.2 根因

窗口自己有个"别跑到屏幕外就找不回来了"的自校正（`EnsureOnScreen`），
在 `WM_EXITSIZEMOVE`（每次拖动结束）时执行。旧逻辑是：

```
只要有任何一条边超出工作区  ->  把窗口整块搬回工作区内（并且顺手夹了一次尺寸）
```

这条规则在 100% 缩放下问题不明显，但测试机是 1536×864、125% 缩放：
`1120 DIP` 换算成 1400 像素，工作区只有 1536 像素宽，创建时又被夹到"工作区 - 32"，
于是**窗口几乎顶满屏幕**。用户往右拖 10 个像素，`x + ww > rcWork.right` 立刻成立，
被判定"越界"，搬回原位 —— 拖动的每一次松手都被回滚，观感就是"自动弹回"。

而且旧逻辑连尺寸一起夹：窗口比工作区大时会被缩小，这更放大了"跳一下"的错觉。

### 42.3 改法

1. **判定标准换成"标题栏是否够得着"**：只要标题栏在 work area 里露出 >= 120 DIP 宽，一律不动。
   窗口压出屏幕边缘是正常操作习惯（很多人就这么摆窗口），不该被纠正。
2. **真找不到时才动，且只挪位置不改尺寸**（`SWP_NOSIZE`）。
3. 首窗尺寸改为 `min(1120 DIP, 工作区 88%)`、高度 `min(780 DIP, 90%)`，
   居中出现，留出可拖动的余量；125% 缩放下不再"一出生就顶满"。

### 42.4 实测（测试机 1536×864 / 125%）

用 `SetWindowPos` 造位置 + 直接投递 `WM_EXITSIZEMOVE`，四个场景全过：

| 场景 | 目标 | 实际 | 结果 |
| --- | --- | --- | --- |
| 压出右边（正常拖动） | (1236,100) | (1236,100) | 不动 ✅ |
| 整块挪到屏幕外 | (2036,200) | (416,200) | 被拉回可见 ✅ |
| 正常拖到中间 | (120,90) | (120,90) | 不动 ✅ |
| 贴左上角 | (10,10) | (10,10) | 不动 ✅ |

窗口尺寸全程保持 1120×742，没有再被夹小。

### 42.5 这一章记下的教训

"防跑到屏幕外"这类自校正，判据一定要写成**用户还能不能操作到它**（标题栏可见），
而不是"是否完全在工作区内"。后者等于禁止用户把窗口摆到边缘，而且在高 DPI 下必然误判。

---

## 第 43 章  v2.42：把"两套封章数"合成一套、清掉运行期假漂移、微软自管目录放行

这一章全部是"用户在面板上真能看到"的问题，没有新概念，只有三处口径修正和一处判定放宽。

### 43.1 三个显示瑕疵（判定逻辑没变，只是把话说对了）

| 症状 | 根因 | 改法 |
| --- | --- | --- |
| `seal tree verify` 打印"存档根 …（**0 文件 / 0 目录**）" | `src/tool/SbgCli.c` 里把整行 `TREE|root|files|dirs|…` 先 `wcsncpy_s` 进一个 **65 字节**的 `saved`，而根值本身就是 64 个字符 —— 一截断，后面两个计数字段永远是 0 | 改成 `swscanf_s(line, L"TREE|%64[^|]|%u|%u|%u|%llu|%lld", …)` 整体解析，根值单独一个 65 字节缓冲 |
| 面板第 4 张卡只显示旧的"18 项一致 · 根 9e2e915f"，跟 22 万文件的整树封章是两套数 | 卡片用的是 `ReadSealStatus()`（老基线口径），整树封章只写在详情弹窗里 | 新增 `ReadTreeBrief()`，卡片优先显示"整树 NNN,NNN 文件 · 根 xxxxxxxx · 校验一致（N 分钟前）"，药丸显示"整树封章 · 时:分"；老基线封章退成详情页里的第二行 |
| `SbgCli status` 同一问题 | 同上 | 状态里新增 `整树封章` 一行（根/文件数/复核时间），老的 18 项改标签为 `基线封章` |
| 面板横幅永远写"保护范围：System32 · SysWOW64" | 横幅读的是 `sbgconfig.ini` 里 12 条 `path=` 的叶子名，整树模式下这行严重低估保护面 | 改用 `ScopeInfo()` 的口径文案："整树：\Windows 与 \Program Files 全目录 + 卷根引导/还原目录" |

改完后的实测输出（测试机，管理员）：

```
  整树封章   : 一致（219662 文件，根 63e2361a，复核 2 分钟前）
  基线封章   : 完好（18 项，根 9e2e915f，全量校验 刚刚）
```

### 43.2 运行期假漂移：又补了 7 个"永远在变"的目录

v2.40 修好"`Windows\` 前缀不剥导致整张排除名单失效"之后，`verify fast` 仍然报不一致，
定位到三处顶层目录（`Windows\Registration`、`Windows\rescache`、`Windows\System32`）。
逐个 `seal check` 缩小后确认是这些文件在写：

- `Windows\Registration\*.crmlog`（注册表事务日志）
- `Windows\System32\SleepStudy\ScreenOn\*.etl`（电源研究跟踪）
- `Windows\System32\WDI\LogFiles\*.etl`（诊断 ETW）
- `Windows\INF\WmiApRpl\WmiApRpl.ini`（性能计数器应用记录）
- `Windows\rescache`（资源缓存）

它们是**纯运行期写入**，不含任何可执行的系统组件，因此按 `!vol` 占位排除，名单从 37 条扩到 44 条：

```
L"Registration", L"rescache", L"System32\SleepStudy", L"System32\WDI",
L"INF\WmiApRpl", L"System32\PerfLogs", L"System32\LogFiles\Scm"
```

实测：重建后立刻 `verify fast` 就一致（33.7 s），不再需要"漂 1~2 次才收敛"。
覆盖降到 219,662 文件 / 75,794 目录 / 20.02 GB（差值就是被排除的这 7 处）。

### 43.3 微软自管目录：注册表放行判据从"在 \Windows 里"扩到"在微软自管目录里"

实测事件里出现 `MicrosoftEdgeUpdate.exe` 写
`\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\…` 被拒 2 条。它不是恶意程序，只是装在
`C:\Program Files (x86)\Microsoft\EdgeUpdate\` —— 而原来的注册表放行判据
`SbgImageUnderWindows()` 只认 `\Windows\`，于是微软自家更新器也被当第三方。

改法（`src/driver/SbgFilter.c`）：新增 `SbgPathHas()` 做不区分大小写的子串匹配，
`SbgImageUnderWindows()` 改为认这 7 个位置：

```
\WINDOWS\
\PROGRAM FILES\MICROSOFT\
\PROGRAM FILES (X86)\MICROSOFT\
\PROGRAM FILES\COMMON FILES\MICROSOFT SHARED\
\PROGRAM FILES\WINDOWSAPPS\
\PROGRAM FILES\WINDOWS DEFENDER\
\PROGRAMDATA\MICROSOFT\WINDOWS DEFENDER\
```

安全性没有松动：这些目录本身都在文件层只读保护内，第三方塞不进自己的 exe；
"能待在里面"依旧由文件层担保。借壳工具名单（powershell/cmd/mshta/…）也照旧不受这条影响。

实测（把探针拷进 `C:\Program Files (x86)\Microsoft\EdgeUpdate\` 后运行）：

| 动作 | 结果 |
| --- | --- |
| 该目录内程序写 `HKLM\…\CurrentVersion\Run` | `REG_OK`（放行，符合"微软官方修改不拦"） |
| 该目录内的**未签名**程序写 `C:\Windows\notepad.exe` | 仍"介质受写保护"（文件层看签名，不看位置） |
| `C:\SbgData` 下的第三方程序写同一个 Run 键 | `REG_DENY`（UnauthorizedAccess） |

驱动 ABI 随之从 `0x00021500` 升到 `0x00021600`（`IOCTL_SBG_PING` 与 `SbgService.c`
的 `SBG_DRV_ABI_FULLTREE` 同步），换驱动后 `SbgCli ping` 直接报"驱动在线，版本 0x00021600"，
服务不会拿旧驱动当新驱动用。

### 43.4 顺手清掉的编译告警

`SbgTray.c` 用了 `_wcstoui64` 却没包含 `<stdlib.h>`，MSVC 报 C4013（"未定义，假设返回 int"）——
64 位时间戳被截成 int，临时解锁剩余时间会算错。补上 `<stdlib.h>` / `<wchar.h>` 后告警消失。

### 43.5 本轮实测数据（测试机 DESKTOP-OJ4SPQT，Win10 19045）

| 项目 | 数值 |
| --- | --- |
| `seal tree build`（缓存热） | 34.9 s，复用 219,512 个哈希 / 实算 5 个 |
| 新根值 | `63e2361adccbfdeb9e44b355a8e4c267a779f092816e2c019de12f9d1e76d6de` |
| 覆盖 | 219,662 文件 / 75,794 目录 / 20.02 GB / 跳过 0 |
| `seal tree verify fast` | 33.7 s，"一致"（重建后立刻一致） |
| `seal tree quick` | 2.3 s，"一致"；日志层"自建章以来系统区没有写入记录" |
| 写探针 | `hosts`、`notepad.exe` → 介质受写保护；`C:\SbgData\probe.txt` → FILE_OK |
| 驱动 | `fltmc` 加载正常，`ping` → 0x00021600 |

### 43.6 仍然欠着的账

- 整树封章单线程，全量 `seal tree verify`（不吃缓存）约 7 分 40 秒，与文档里写的"约 5 分钟"口径要统一；
- `\ProgramData` 仍整体豁免（只护 Defender 子树），要不要整体纳入待定；
- 第三方自更新（Chrome/Steam 写自己的 `Program Files\<目录>`）在整树口径下仍会被拦，只能走维护窗口；
- 空闲态 1 秒一次的进程枚举（CPU 0.1~0.4%）还没降频。
---

## 第 44 章 v2.43 / v2.44：对抗矩阵里的三个真缺口

### 44.1 起因

v2.42 之后写了一份 13 项的对抗矩阵（`C:\SbgData\matrix3.ps1`）：文件写入、文件删除、文件改名、目录新建、目录删除、注册表建值、删值、建子键、删键、自建键放行，外加 `fltmc` 信息性测试。第一轮跑下来 12 OK / 1 FAIL。顺着这一条 FAIL 往下挖，最终挖出的是**三个**互不相干的缺口，其中两个是驱动里真实的逻辑漏洞，一个是测试方法造成的假阴性。

### 44.2 缺口一：新建目录被一刀放行（v2.43）

矩阵里 `New-Item -Directory C:\Windows\System32\evil`、`C:\Program Files\Common Files\Microsoft Shared\evil` 都能成功创建。原因在 `SbgPreCreate`：只要是"创建/打开目录"就 `FLT_PREOP_SUCCESS_NO_CALLBACK` 直接放行——这条豁免是早期为了不拖死打印机和 WMI 加的（`spoolsv`、`wbem` 开机阶段会以写方式打开 `spool`、`repository` 这些已存在的目录，拦了它们开机就残）。

改法是**把"打开已有目录"和"新建目录"分开**：

```
if (CreateDisposition ∈ { FILE_CREATE, FILE_OPEN_IF, FILE_OVERWRITE_IF, FILE_SUPERSEDE })
    → 走 SbgSealedVerdict（和文件同一套判定）
else
    → 放行
```

这样"写方式打开已有目录"仍然放行（开机不受影响），而"在受保护树里造新目录"会拿到 `STATUS_MEDIA_WRITE_PROTECTED`。删除目录、改目录名原本就走 `SbgPreSetInfo`，实测也是拒绝的。

### 44.3 换装时踩到的坑：代码改了，行为没变

改完驱动、编译、签名、复制到 `C:\Program Files\SbgBaselineGuard\`、`fltmc load`，再测——**还是不拦**。连续几轮都这样，最后才查明白：

```
sc qc SbgFilter  →  BINARY_PATH_NAME = \SystemRoot\System32\drivers\SbgFilter.sys
```

服务镜像路径指向的是 `System32\drivers\`，而我们一直只更新 `Program Files\SbgBaselineGuard\` 里的副本，**驱动管理器加载的始终是 drivers 目录里那个旧文件**。

顺带把停驱动的正确顺序也定下来了（单独 `sc stop SbgFilter` 会报 1051，因为它被 `SbgBaselineGuard` 依赖着）：

```
SbgCli protect off N
sc stop SbgBaselineGuard
sc stop SbgFilter
fltmc unload SbgFilter
复制到 C:\Windows\System32\drivers\SbgFilter.sys    ← 必须要
复制到 C:\Program Files\SbgBaselineGuard\SbgFilter.sys
fltmc load SbgFilter
sc start SbgBaselineGuard
SbgCli ping      ← 用 ABI 号确认新镜像真的生效
```

为了以后一眼能看出"装的是不是新驱动"，把驱动 ABI 从 `0x00021600` 升到 `0x00021700`（`IOCTL_SBG_PING` 返回，`SbgService.c` 里的 `SBG_DRV_ABI_FULLTREE` 同步）。`ping` 回报 `0x00021700` 就说明新镜像已经在跑。

### 44.4 缺口二：注册表建子键走的是相对路径（v2.44）

矩阵报 `reg create key Services\SbgEvil` 未拦。中间先排除了一个误判（见 44.6），最后定位到真正的根因：

`RegCreateKeyEx(hKey, L"子键名")` 这种相对调用，回调里 `REG_CREATE_KEY_INFORMATION.CompleteName` 里**只有** `L"子键名"` 这一小段，父键放在 `RootObject` 里。我们拿这一小段去和 `\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services` 比对，永远不等，于是 Services / Winlogon / Run 下建子键全部漏过。

改法：`RegNtPreCreateKeyEx` 分支里，若 `RootObject` 存在，先用 `SbgRegObjectPath()` 取出父键全路径，拼成 `父路径 + L"\\" + CompleteName` 放进临时缓冲，再交给统一的 `SbgRegIsProtected() + !SbgRegAllow()` 判定；没有 `RootObject` 时沿用 `CompleteName`。

### 44.5 缺口三：整键级替换/还原/加载（v2.44）

只做逐值检查的话，`NtReplaceKey` / `NtRestoreKey` / `NtLoadKey` 一条就能把整个 `SYSTEM\CurrentControlSet\Services\<某服务>` 换掉，绕过所有逐值检查（改 `ImagePath` 最省事的办法就是这个）。所以补了三个整键级回调：

| 回调 | 对应操作 | 处理 |
|---|---|---|
| `RegNtPreReplaceKey` | `NtReplaceKey` | 取 `Object` 路径 → 受保护则 `STATUS_ACCESS_DENIED` |
| `RegNtPreRestoreKey` | `NtRestoreKey`（恢复配置单元） | 同上 |
| `RegNtPreLoadKey` | `NtLoadKey`（挂载配置单元） | 同上 |

### 44.6 假阴性教训：PowerShell 会吞掉 ACCESS_DENIED

矩阵里"删 `Winlogon\Shell` 值未拦"是假阴性：驱动一直在拦，但 `Remove-ItemProperty` 和 .NET 的 `RegistryKey.DeleteValue` 都把错误吞了（不抛异常、值其实还在）。判注册表到底拦没拦，必须用 P/Invoke 直接看返回码：

```powershell
[RegDeleteValue]::Invoke(...)   → 返回 5 (ACCESS_DENIED) 才算拦住了
```

同理，目录创建是否被拦要用 `[kernel32]::CreateDirectory()` + `GetLastWin32Error()`，不能看 `New-Item` 抛没抛异常（19 = 介质受写保护才是拦住了）。

### 44.7 实测（matrix4，13/13 OK）

| 项 | 操作 | 结果 |
|---|---|---|
| 文件写入 | `C:\Windows\System32\hosts` | 19 介质受写保护 |
| 文件删除 | `C:\Windows\System32\notepad.exe` | 19 |
| 文件改名 | `System32\drivers\etc\hosts` → `hosts2` | 19 |
| 目录新建 | `System32\evil` / `Common Files\Microsoft Shared\evil` / `catroot\evil` | 19 |
| 目录删除 | `C:\Windows\Temp\...`（受保护区） | 19 |
| 注册表建值 | `Run\SbgPre` | 5 拒绝 |
| 注册表删值 | `Winlogon\Shell`（P/Invoke 校验） | 5，值仍在 |
| 注册表建子键 | `Services\M4Svc`、`Run\M4Sub` | 5 |
| 注册表删键 | `Run\SbgPre` | 5 |
| 自建键放行 | `HKLM\SOFTWARE\M4User` | 成功（非关键区不设防） |
| 正常写放行 | `C:\Windows\Temp\m4d\*`、`C:\SbgData\*` | FILE_OK |
| 读侧 | `Run`、`Winlogon` 可读，`Services` 可枚举 718 项 | 正常 |
| 驱动 | `fltmc filters` 在位，`ping` → `0x00021700` | 正常 |

日志层确认拒绝记录里的写入者是 `pwsh.exe`，路径带上了父键前缀（`\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\M4Svc`），说明拼接逻辑正确。

### 44.8 仍然欠着的账

- `fltmc unload SbgFilter` 依旧能卸掉（minifilter 不是 ELAM，签名也拿不到 PPL 级别），v2.45 用服务看门狗做补偿；
- 注册表 32 条关键区是否就是最终口径，待定；
- `\ProgramData` 整体豁免、第三方自更新会被拦，这两条仍是设计取舍。

---

## 45. v2.45 ~ v2.47：看门狗、一场蓝屏事故，以及"异常兜底"

这一章是事故复盘，也是 v2.47 为什么长成现在这样的原因。写清楚是因为
"保护一开就蓝屏"这种问题，下一次很可能以另一种面貌回来。

### 45.1 v2.45/v2.46 看门狗（防"被卸载"）

minifilter 不是 ELAM，普通管理员一条 `fltmc unload SbgFilter` 就能把它摘掉，
而且摘掉之后系统看起来一切正常——等于保护形同虚设。签名拿不到 PPL，
所以只能在用户态做补偿：

- `PolicyThread` 每 **2 秒** `CreateFileW("\\.\SbgFilterCtl")` 摸一次设备；
- 摸不到就 `LoadLibraryW("fltlib.dll")` + `GetProcAddress("FilterLoad")` 拉回；
- 拉不回再退回 `sc start SbgFilter` 服务方式；
- 成功则 `PushDefaultPolicy()` 重推策略，并写一行 `[自愈] ...` 到 `SbgService.log`。

对应源码：`SbgService.c` 的 `FilterLoadByName()`（约 2150 行）、
`PolicyThread()` 里 2 秒一档的看门狗分支（约 3371~3390 行）。

> 注意：看门狗本身**从未在真机上验收过**（"unload → 回装"这条链路），
> 因为紧接着就撞上了下面这场事故。这条账还欠着。

### 45.2 事故：开启保护几十秒内必蓝屏

现象与时间线（2026-12-20 晚）：

| 时间 | 事实 |
|---|---|
| 20:30~20:43 | 换装 v2.46 后，开机 1~2 分钟内三次 `0x00000050`；开机后手动 `sc start SbgBaselineGuard` 同样崩 |
| 21:16~21:18 | 关掉自启任务后重开机，**仍然 ~85 秒蓝屏** ——说明还有自启路径在拉驱动/服务 |
| 21:24 | 用"开机后 2 分钟窗口"抢修：9 个 `Sbg*` 计划任务改名 `.off`、两个服务 `Start=4`、转储拷到 `C:\SbgData\dumps\`；随后打了快照 `clean_off` |
| 21:30~21:50 | 在干净快照上做二分 |

二分结论（这是本轮最值钱的一条）：

```
fltmc load SbgFilter            → 稳定 6 分钟以上，SbgCli ping = 0x00021700
sc start SbgBaselineGuard       → 约 2 分钟内蓝屏
SbgCli protect on（纯驱动策略，不起服务）→ 同样蓝屏
```

⇒ **崩溃只由"保护开启后的判定路径"触发，与驱动加载、设备创建、看门狗无关。**

五个转储签名完全一致：

```
code = 0x50  (PAGE_FAULT_IN_NONPAGED_AREA)
P1   = 0xFFFFFFFFFFFFFFE8      ← 被访问地址 = NULL - 0x18
P2   = 0                       ← 读
P3   = 0xFFFFF8075870FF35 / 0xFFFFF8004AF0FF35 / …（低 12 位恒为 F35）
P4   = 0x2
```

P3 低 12 位恒为 `F35`，配合 `build\SbgFilter.map`（`.text` 段 RVA 基 `0x1000`）
反查落在 `SbgAuditEvent`（RVA `0x1ED0`）的 `+0x65`。但把整份 `/FAcs` 汇编清单
逐行翻了一遍——**驱动里根本没有任何负偏移访问**，`SbgAuditEvent` 里也只有
`[rdi+16]`、`[rbp+1564]`、`[rax+24]` 这类正偏移。也就是说：

> 坏指针不是我们"显式解引用"出来的，而是我们喂给系统例程的某个参数本身是垃圾；
> 或者故障模块压根不是 `SbgFilter.sys`（低 12 位只是必要条件，不是充分条件）。
> 凭现有信息（没有 WinDbg、`winget` 与 `aka.ms` 都 403）无法再往下定死。

### 45.2b 转储的另一种读法：抓"64 KB 对齐"这一条就够了

五个转储的 `P3`（出错指令地址）低 16 位**全是 `0xFF35`**，只有高位不同：

```
0xFFFFF8075870FF35
0xFFFFF8004AF0FF35
0xFFFFF80751D0FF35
0xFFFFF80209D0FF35
0xFFFFF8001950FF35
```

内核模块按 **64 KB 对齐**装载，所以"低 16 位恒定"意味着**段内偏移恒定**：
故障点在该模块的 `RVA = 0xFF35` 处，高位差异纯粹是每次开机的 ASLR。

再看 `SbgFilter.sys` 自己的尺寸：文件 **65,504 字节 = 0xFFE0**，
其中 `.text` 只有 `0x66F0` 长（`FltStartFiltering` 落在 `0x7572`，之后是填充）。
也就是说 **`0xFF35` 不在 `SbgFilter.sys` 的代码段里，已经贴着文件尾**。

> 结论：**故障模块不是 `SbgFilter.sys`。**
> 之前用 `map` 把 `0x1F35` 对到 `SbgAuditEvent+0x65`，是"只看低 12 位"造成的假线索
> ——`0xF35` 只保证 `RVA mod 0x1000`，真正要满足的是 `RVA mod 0x10000 = 0xFF35`。

那谁在 `RVA 0xFF35` 处读 `[X - 0x18]`？最可能是 **`fltmgr.sys`**（我们喂给它的
`FLT_CALLBACK_DATA` / `FLT_FILE_NAME_INFORMATION` 出了问题），其次是 `ntfs.sys`。
这条推断让下一步很具体：只要能拿到"出错指令属于哪个模块"，就知道该查谁。

`SbgCli fault` 因此内置了模块解析：用 `K32EnumDeviceDrivers` 取全部内核模块基址、
按地址排序后做区间归属，直接打印 `模块名 + 偏移`。一条命令就能把这条推断验掉。

### 45.3 v2.47 的应对：不猜了，先让机器不会因为一条坏指针就死

既然"是哪条指针"暂时定不死，就先消灭"蓝屏"这个后果。做法是给**所有会走封章判定
的回调**套一层 SEH：

```c
static FLT_PREOP_CALLBACK_STATUS SbgPreCreate(...)
{
    FLT_PREOP_CALLBACK_STATUS st;
    LONG before = InterlockedCompareExchange(&gPendingCount, 0, 0);

    __try {
        st = SbgPreCreateImpl(Data, FltObjects, CompletionContext);
    } __except (SbgFaultFilter(GetExceptionInformation(), SBG_WHERE_CREATE)) {
        /* 已经挂进队列就必须保持 PENDING，否则那条 IRP 永远没人完成 */
        st = (InterlockedCompareExchange(&gPendingCount, 0, 0) != before)
             ? FLT_PREOP_PENDING : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    return st;
}
```

要点：

1. **四条路径全覆盖**：`CREATE` / `WRITE` / `SET_INFORMATION` / 注册表回调。
2. **正常路径零成本**：没异常时 `__try` 不产生任何额外指令，返回值和以前一模一样。
3. **fail-open，但挂起要"接着挂"**：创建/写/改信息三条用 `gPendingCount` 前后对比
   判断有没有真的插进队列；插了就保持 `FLT_PREOP_PENDING`，不能一边挂起一边放行。
   注册表回调直接放行（注册表写坏了是"起不来"，比蓝屏轻）。
4. **现场不丢**：`SbgFaultFilter()` 在 handler 里只做"抄 EXCEPTION_RECORD"这件事，
   绝不碰任何来路不明的指针（在 handler 里二次异常 = 直接 bugcheck）。
   抄下来的字段就是蓝屏转储里那几个参数。
5. **用户态可查**：新增 `IOCTL_SBG_GET_FAULT`（`SBG_FAULT` 结构）+ `SbgCli fault`。

```
C:\> SbgCli fault
累计兜住异常 1 次，最近一次：
  异常码    : 0xC0000005（0xC0000005 = 访问违例）
  出错指令  : 0xFFFFF8075870FF35
  访问类型  : 0（0 读 / 1 写 / 8 取指）
  被访问地址: 0xFFFFFFFFFFFFFFE8
  位置      : 1（1 创建 2 写 3 改信息 4 注册表）
  模式/PID  : 3 / 6812
```

有了这两行，下一轮就不必再赌转储：`出错指令` 直接减模块基址就能得到 RVA，
和 `.map` 一对就是函数名；`位置` 直接指到四条路径里的哪一条。
驱动 ABI 因此升到 `0x00021800`（服务侧阈值仍是 `>= 0x00021700`，向下兼容）。

> 必须说清楚：SEH 是**兜底**，不是修复。它把"必定蓝屏"换成"漏拦一次 + 留下证据"。
> 真正的根因还得拿到 `出错指令` 之后再定位。在没有调试器、没有符号服务器的环境里，
> 这是唯一能让机器继续活着、又能把证据带出来的做法。

### 45.4 这一轮踩到的两个硬坑（写给下次的自己）

**坑一：把 64,480 字节的全零文件写成 `System32\drivers\SbgFilter.sys`。**
启动加载空镜像 → `0x50 PAGE_FAULT_IN_EXECUTE`，机器直接进 WinRE。
换装时一定要**先核对源文件大小与哈希**，再 `copy`，`copy` 完再 `Get-FileHash` 复核。

**坑二：换装只覆盖了 `Program Files` 那份 `SbgFilter.sys`。**
服务镜像路径是 `\SystemRoot\System32\drivers\SbgFilter.sys`，所以"我明明换了驱动、
`ping` 却还是旧 ABI"这种怪事，十有八九是**加载的一直是旧文件**。
正确顺序（写进 `install\` 脚本）：

```
protect off N → sc stop SbgBaselineGuard → sc stop SbgFilter → fltmc unload SbgFilter
→ 复制到 System32\drivers 和 Program Files 两处（都复核哈希）
→ fltmc load SbgFilter → sc start SbgBaselineGuard → SbgCli ping（看 ABI）→ protect on
```

**附带的抢救经验**（VM 起不来时）：`vmware-vdiskmanager -r` 可以把"带 512 字节 VHD 尾的
裸盘描述符"转成正常 vmdk（VMware 自己不肯直接启这种盘，但转换器肯读）。
`Mount-DiskImage` 挂不上手写 VHD 这条路已经彻底试死，`diskpart attach` 会被系统护栏拦。

### 45.5 v2.48 的验收清单（一条命令跑完三阶段二分）

测试机恢复后，管理员 PowerShell 里两行：

```powershell
& "$env:SystemRoot\System32\curl.exe" -sSL -o C:\SbgData\v248_bootstrap.ps1 https://aka.doubaocdn.com/s/oKz76gTN1z
powershell -ExecutionPolicy Bypass -File C:\SbgData\v248_bootstrap.ps1
```

它会：拉六个文件并逐个校验 SHA256 → 停服务/卸载/双处复制/**回读哈希** →
`fltmc load` + `sc start` + `ping`（期望 `0x00021900`）→ 然后按三个阶段跑：

| 阶段 | 开关 | 时长 | 说明 |
|---|---|---|---|
| P1 | `subsys files` | 120 s | 只开文件层。这一段要是就崩，问题在文件层 |
| P2 | `subsys reg` | 120 s | 只开注册表层。这一段崩，问题在注册表回调 |
| P3 | `subsys all` | 300 s | 两层全开，也就是原先必崩的组合 |

每 5 秒往 `C:\SbgData\v248_report.txt` 写一行 `stats`；驱动自己也往
`C:\SbgData\drv_trace.txt` 追加 `BOOT` / `ALIVE`(10 秒一次) / `DENY pid op` /
`REGHIT` / `SEH-*`。**所以哪怕又蓝了，两个文件合起来就能看到"死在第几阶段第几秒、
最后一个被拒的是哪个进程"。**

判读：

| 现象 | 含义 |
|---|---|
| P1 崩 | 文件层（create/write/setinfo 判定） |
| P1 过、P2 崩 | 注册表回调 |
| P1/P2 都过、P3 崩 | 两层叠加（异步/重入相关） |
| 全过且 `fault` Count=0 | 崩溃消失但根因未定，要看是不是被 v2.47 的 SEH 吃掉了 |
| 全过但 `fault` Count>0 | 直接看 `SbgCli fault` 打出的"模块名 + 偏移"，根因当场定死 |


### 45.6 v2.47 仍然欠着的账

- 崩溃根因（`NULL-0x18` 那条坏指针到底从哪来）：等 `SbgCli fault` 的现场；
- 看门狗 `unload → 回装` 未验收；
- 整树封章仍是单线程，全量 `verify` 实测 459.8 秒，README 里"约 5 分钟"的口径要统一；
- `\ProgramData` 是否整体纳入只读、第三方自更新（Chrome/Steam 写自己目录）被拦是否接受，
  这两条仍需拍板；
- 熔断阈值（连续 3 次开机活不过 2 分钟降级）与"60 秒宽限"是否保留。

---

## 30. v2.80（V2.8 正式版）：引导区防护闭环 + 缓存重定向 + 全量回归

### 30.1 这一版实际交付的三件事

1. **引导区（ESP + BCD）纳入防护，密封态零豁免。**
   `SbgBootVolGate()` 独立于常规保护路径，接在 `CREATE / WRITE / SET_INFORMATION / FILE_SYSTEM_CONTROL / SET_SECURITY` 五个回调上。密封态下 `\EFI`、`\Boot`、`\Recovery` 的写入、改名、删除、改 DACL、新建子目录，**不论发起者是微软签名、厂商签名还是本产品自身，一律拒绝**。要改就走维护模式（限时）或审批（人工点允许）。

2. **11 个 Windows 运行时高频写入目录做缓存重定向。**
   路径清单见 `install\redirect.ps1`，目标统一在 `C:\SbgData\Sys\*`。这样"系统本体只读"与"系统功能不残废"能同时成立。
   **必须知道的副作用**：重定向后内核看到的是 `\SbgData\Sys\...`，已不在 `\Windows` 树内，所以往这些目录写可执行载荷能落地。系统本体文件仍受保护、仍可封章校验，但"系统树里不放可执行载荷"的承诺覆盖不到这部分。彻底收口需要新增"状态区禁 exec"路径类型，列 v2.9。

3. **全量回归 + 修复。** v3 全量 49/49 PASS、K/L 组 13/13 PASS、重启 VM 后复验 PASS、冒烟 5/5 PASS。明细见 `缺陷清单-v2.80.md`。

### 30.2 引导卷识别的四态状态机（重要）

```
SBG_BV_UNKNOWN(0) → 抢到探测权的线程 CAS 成 PROBING(1) → 探测完成定态 NOTBOOT(2) / BOOT(3)
```

- 只有抢到 UNKNOWN 的线程去探测，其余线程立刻看到 PROBING。
- **UNKNOWN 与 PROBING 在密封态都按"疑似引导卷"处理（拦截）**——所以窗口期是 fail-closed，并发写不会漏放。
- 非 `PASSIVE_LEVEL` 时返回 PROBING（不可探测就保守拦截），不再"IRQL 高就放行"。
- 识别依据：FAT + 容量 ≤ 2048 MB + `!FILE_REMOVABLE_MEDIA` + `!FILE_PORTABLE_DEVICE`。**GPT ESP 分区类型 GUID 精确匹配尚未做**，列 v2.9（需在 `InstanceSetup` 阶段下 `IOCTL_DISK_GET_PARTITION_INFO_EX`，有挂载期挂死风险，本轮以稳态优先）。代价是 <2GB 的非可移动 FAT 数据卷会被当引导卷只读——过度保护，可维护模式绕开。

### 30.3 `FltGetVolumeProperties` 的 `STATUS_BUFFER_OVERFLOW`

`STATUS_BUFFER_OVERFLOW` 是 warning，`NT_SUCCESS` 为 FALSE，但固定结构体部分已写入有效数据。过去只判 `NT_SUCCESS`，导致 `DeviceCharacteristics` 拿不到、removable 恒 0，小容量 FAT 外接盘被误判成引导卷锁死。现在双通道接受，并校验 `vplen >= offsetof(FLT_VOLUME_PROPERTIES, FileSystemNameBuffer)` 再读字段，同时把真实 NTSTATUS 与 vplen 打进 trace。

开机现场能直接看到这条路被走到：`BOOTVP 2147483653 72`（`0x80000005` = `STATUS_BUFFER_OVERFLOW`，vplen=72）。

### 30.4 一条被撤销的 P0（记档，避免下次重复排查）

**现象**：密封态下不可信 `powershell.exe` 能往 `C:\Windows\Temp\xxx.exe` 写 exe。
**结论**：不是漏防。`C:\Windows\Temp` 是本产品安装时建立的目录联接（Reparse Tag `0xA0000003`），指向 `C:\SbgData\Sys\WindowsTemp`。写入时内核归一化路径变成 `\SbgData\Sys\WindowsTemp\...`，已不在 `\Windows` 树内，按非保护区放行。

判别方法（下次直接照做）：
- `Get-Item C:\Windows\Temp -Force | Select Attributes,Target` → 有 `ReparsePoint` 就说明被重定向了
- 同进程写 `C:\Windows\System32\zz.exe` → 必须被拒（排除"进程被整体豁免"）
- 同进程写 `C:\Windows\Temp\子目录\zz.exe` → 必须被拒（目录对象没被重定向，仍在保护树内判定）

所以 K 组判据改成正反四例：K2（重定向目标可写）、K2b（System32 载荷被拒）、K2c（Temp 状态文件可写，证明重定向生效）、K2d（Temp 子目录载荷被拒，证明目录对象未绕过）。

### 30.5 驱动构建戳：判断"跑的是不是新版"

`fltmc unload/load` 在服务 RUNNING 时不可靠（`unload` 返回 0 但没真卸，`load` 报 `0x80070420`），靠它判断驱动版本会踩坑。v2.80 起 `SBG_STATS` 末尾追加 `Build` 字段（`SBG_BUILD_STAMP`），追加式布局 + 既有 `cap` 机制保证新旧 CLI/驱动互兼容，`SbgCli stats` 直接打印「驱动构建戳 N」。

部署脚本第 10 步据此核对：对不上就说明内核里还是旧模块，必须重启。**本版期望值 2802。**

### 30.6 部署脚本的两个坑（已修）

- `$root` 硬编码成 `C:\SbgData\stage\v280f`，新包解压到别的目录会静默部署旧驱动 → 改 `$src = $PSScriptRoot`。
- 开头 `SbgCli mode audit` 之后从不切回 `sealed`，导致验收脚本实际跑在 audit（只记录不拦）下，"写入成功"被误读成密封漏防 → 补第 10 步：构建戳校验 + `SbgCli mode sealed`。

### 30.7 v2.80 验收台账

| 项 | 结果 |
|----|------|
| v3 全量 | 49 PASS / 0 FAIL |
| K/L 组 | 13 PASS / 0 FAIL |
| 重启 VM 后 | 驱动 3 实例、服务+驱动 RUNNING、sealed、subsys 全开、构建戳 2802、可信表 4 秒前更新 |
| 重启冒烟 | System32 拒 / Program Files 拒 / WinSxS 拒 / ESP 拒 / `C:\SbgData` 放行，5/5 |
| 封章 | 整树 219,662 文件根 `63e2361a`；基线 18 项根 `9e2e915f…` |
| 驱动指纹 | 91,104 B / MD5 `D4F6F1A3FB316633EB95E10018F16D28` |

### 30.8 已知限制（不是 bug）

- `bcdedit /enum` 密封态必失败（打开 store 会做规范化写入）；ESP 上的 BCD 任何进程都读不了（内核当 hive 独占）。
- 密封态卸载不掉被保护的引导卷（`fsutil volume dismount` 报写保护，`mountvol /D` 报成功但盘符还在），需重启或进维护模式。
- minifilter 收不到裸扇区 / MBR 写入（走存储栈），防 MBR 需另做卷过滤驱动。
- `powershell.exe` 每次启动必撞 `CatRoot` / `catroot2` 各一次被拒，crypt32/ESENT 行为。
- 名称未知（归一化名与 OPENED 名都取不到）仍放行，但计数 + trace + `stats` 可见，集中于关机/卸载瞬态（实测 82 次，无运行期增长）。
---

# 31. v2.80a（2026-12-27 第二轮：卸载整链 / 重装 / 配置矩阵）

> 本章是**当前实际行为**。第 30 章（v2.80）是上一版口径；第 31 章只写本轮变化，没提到的仍按第 30 章。

构建戳 `2812`。不新增功能，只收官第二轮全量测试发现的 14 个缺陷（13 个已上机验证，1 个脚本新增待跑）。

## 31.1 三条行为变化（用的人必须知道）

### 1) 卸载顺序变了

```
[0/6] 退出密封只读      <-- 现在是第一步
[1/6] 停服务、卸驱动
...
[5/6] 拆缓存重定向（cache off）
[6/6] 验收（8 项，含"目录联接已全部还原"）
```

旧顺序是"先拆联接再退密封"，密封态下拆 `\Windows` 下的联接会被自己的驱动拒掉，
脚本报"仍有目录联接未拆除"然后整条卸载链断掉。现在先退密封，再动手拆。

### 2) 安装会临时切审计模式

安装脚本开始时会：记下原模式 → 切 `mode=2`（审计，只记录不拦）→ 落 `.installing` 标记。
全流程结束后（在缓存重定向之后）恢复原模式、回读校验、删标记。
中途异常退出时 `trap` 会先把模式恢复再退出，避免"装机失败但防护也静默失效"。

为什么必须这样：`HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\...` 在注册表保护表里，
而 `powershell.exe` 被判为借壳工具，密封态下写自己的事件源会被自己拒成"拒绝访问"，
`$ErrorActionPreference='Stop'` 直接中断安装，后面的任务全不跑。
首装之所以没暴露，是那一刻 `gSealedReady==0` 整层放行——那是时序侥幸，不是设计。

### 3) 装好之后换 exe 必须走 `upgrade-exe.ps1`

```
.\install\upgrade-exe.ps1 -Source 'C:\SbgData\stage4\x'
```

它按固定顺序做：读原模式 → `mode maint` → 停服务 / 退出托盘面板 → 换 exe/dll/manifest/inf →
逐文件 SHA256 校验 → 起服务 → 恢复原模式 → 打印构建戳。

直接 `Copy-Item` 覆盖 `C:\Program Files\SbgBaselineGuard\SbgService.exe` 会报
「介质受写入保护」——这不是 bug，是 `\Program Files` 在保护树里、pwsh 不在可信表。
驱动本身仍走 `stage-driver.ps1`（`PendingFileRenameOperations`，SMSS 阶段搬；已加载的驱动映像
被系统锁住，热替换一定失败）。

## 31.2 本轮修的东西（摘要）

| 编号 | 一句话 |
|------|--------|
| D6 | `redirect.ps1` 无 BOM → 卸载脚本语法崩溃 → 5 条联接残留还报"干净"；6 个脚本补 BOM |
| D5 | 审批模式每个 PowerShell 启动卡 30 秒；第一版修复因 `SBG_PLEN` 宏陷阱静默失效 |
| D1 | `SbgCli cache` 少报 5 条重定向，新增"直接探测文件系统"段 |
| D8 | 安装写自己的事件源被自己拒，安装中断 |
| D9 | 卸载验收缺"联接已还原"一项 |
| D11 | 卸载顺序错，密封态拆联接被自己拦 |
| D12 | 月任务 `schtasks /TR` 引号被 PS 5.1 剥掉 |
| D13 | 安装中断后停在审计模式，防护静默失效 |
| D14 | `SystemTemp` / `Minidump` 先建再改名必然失败，改为不存在就跳过 |
| D16 | 新增 `upgrade-exe.ps1`，解决"装好后无法升级 exe" |
| D4 | `SbgCli sig` 无参报"未知命令" |
| D15 | 审批模式日志误写"密封模式" |

## 31.3 三条值得记一辈子的教训

### 教训一：PowerShell 脚本必须 UTF-8 with BOM

Windows PowerShell 5.1 读**无 BOM** 的 UTF-8 文件时按 ANSI(936/GBK) 解码。中文注释变乱码，
引号配对被吃掉，`Parser` 直接报 `Missing closing ')'`，整脚本一行都不执行。
最阴的是：**调用方（`uninstall.ps1`）不会因此失败**，它只是少做了一步，然后照样打印"干净"。
所以：所有 `.ps1` 一律 UTF-8 with BOM；卸载/安装类脚本必须有"结果验收项"，不能靠"没报错"判定成功。
体检方法：
```powershell
$b=[IO.File]::ReadAllBytes($p); $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF
```

### 教训二：`sizeof(指针)` ≠ `sizeof(数组)`

```c
#define SBG_PLEN(s)         ((USHORT)(sizeof(s) / sizeof(WCHAR) - 1))
#define SBG_PRE(p, l, lit)  SbgPrefixMatch((p), (l), (lit), SBG_PLEN(lit))
```
这三个宏（`SBG_PRE` / `SBG_START` / `SBG_TAIL`）的第三个参数**只能写字面量**。
传变量（哪怕类型是 `PCWSTR`）时 `sizeof` 拿到的是指针大小 8，`SBG_PLEN` 算成 3，
前缀只比到 `\Wi` 然后被判否——**永远不命中，且编译零告警**。
要用变量，直接调 `SbgPrefixMatch` / `SbgStarts` / `SbgEndsWith` 并自己传 `wcslen`。
已在这三个宏上方加了醒目注释；全工程 80+ 个调用点已核查，只有 D5 那一处踩了。

### 教训三：自保护会挡住自己（这是设计，不是 bug）

装、卸、升三件事都要写受保护目录，而脚本宿主 `powershell.exe` 恰好被判为借壳工具。
所以三条都必须留"受控可写窗口"：

| 场景 | 做法 |
|------|------|
| 安装 | 安装期模式窗口：切 `mode=2` + `.installing` 标记 + `trap` 兜底恢复 |
| 卸载 | 第一步就 `退出密封只读`，再拆联接、还原 TEMP |
| 升级 exe | `upgrade-exe.ps1`：`maint` → 停 → 换 → 起 → 恢复 → 校验 |

窗口的开合统一走 `SbgCli mode`，每次都记录原模式、结束时回读校验并打印。

## 31.4 还没做的（如实列）

1. GUI 自动化：面板按钮、托盘菜单点击、通知按钮实际点击 —— 仍只验证到注册表/AUMID/日志层。
2. `C:\SbgData\redirects` 下 `Win_*` / `Windows_*` 两代孤儿目录（`Windows_SystemTemp` 1707 项、
   `Windows_Panther` 19、`Windows_Logs` 164、`Windows_debug` 6、`Windows_System32_LogFiles` 22 等）。
   删数据有风险，本轮不动。清理思路：`redirect.ps1 -Undo` 摘联接 → 确认无需要的日志 → 删 → 重跑。
3. 第 30 章列出的 fail-open 三条、`NameUnknown` 放行、GPT ESP GUID 精确匹配、
   审批模式持久化是否允许、状态区禁 exec 路径类型等，状态未变。

## 31.5 验收证据

| 项 | 结果 |
|----|------|
| 卸载（第二轮） | `[0/6] 退出密封只读` 起全流程正常；`[OK] 目录联接已全部还原（系统级 14 条 + 用户级）`；"卸载完成，干净" |
| 重装（第二轮） | exit=0；事件源注册、月度任务、Defender 排除全跑；`模式已恢复为 sealed（mode=3）` |
| D5 | PowerShell 启动 0.87 / 0.69 / 0.69 秒；队列空；日志 `[拒绝] ...（审批模式：此类路径无需询问，直接拒绝）` |
| D1 | `cache` 两段输出 + 合计提示 |
| D14 | `汇总：成功 0，跳过 5，失败 0` |
| D12 | XML 含 `<ScheduleByMonth>`，Action 路径与引号完整 |
| 重启复验 | 驱动 3 实例、服务 Running、`mode 3`、**构建戳 2812** |
| 产物 | `SbgFilter.sys` 91,616 B / `4AF386BE3732DEB96199D88DD908C83E`；签名 7/7 verify pass |