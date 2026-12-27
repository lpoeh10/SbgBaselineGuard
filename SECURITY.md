# 安全策略

## 版本状态

当前为 **v1.0 Beta**（内部构建 v2.80a）。只在 Win10 19045 虚拟机与一台 Win11 25H2 真机上验证过，**未做广泛硬件回归**。请勿在无快照的生产机上直接安装。

## 报告问题

- 功能缺陷、兼容性问题：直接开 Issue，附 Windows 版本、`SbgCli.exe status` 输出、相关事件日志。
- 防护绕过、提权、驱动内存安全问题：请用 GitHub 的 **Private vulnerability reporting**（仓库 Security 页 → Report a vulnerability），不要公开发 Issue。

## 已知且不打算在本架构内解决

- **裸扇区 / MBR 写入**：minifilter 收不到直接打到磁盘设备栈的 IRP，MEMZ 一类样本可绕过。这是架构边界，不是缺陷。要挡这类威胁需要磁盘类过滤驱动（挂 `partmgr` 之下）、UEFI Secure Boot + GPT 或 BitLocker。
- **必须关闭 Secure Boot 并开启测试签名**：驱动使用开发者自签证书，这是已知安全性折损。正式分发需 EV 证书重新签名。

## 不属于安全问题的情况

- 在审计 / 维护模式下写入未被拦截（这两种模式的语义就是放行）
- 卸载后残留 `C:\SbgData`（默认保留，需 `-PurgeData`）
- `C:\Windows\Panther` 未被重定向（见 README「已知缺口」）