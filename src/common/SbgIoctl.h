/*============================================================================
  SbgIoctl.h  -  系统基线保护器 内核/用户态共享接口定义

  把这个文件同时喂给驱动 (km) 和用户态 (um)。里面只用 C 基础类型，
  不引用任何内核头，保证两边都能编译。
============================================================================*/
#ifndef _SBG_IOCTL_H_
#define _SBG_IOCTL_H_

#ifdef __cplusplus
extern "C" {
#endif

/*--------------------------- 设备与符号链接 -------------------------------*/
#define SBG_CTL_DEVICE_NAME     L"\\Device\\SbgFilterCtl"
#define SBG_CTL_DOS_NAME        L"\\DosDevices\\SbgFilterCtl"
#define SBG_CTL_WIN32_NAME      L"\\\\.\\SbgFilterCtl"

/*--------------------------- 常量 -----------------------------------------*/
#define SBG_MAX_PATH            520     /* 与 NT 最大路径长度一致 */
#define SBG_MAX_PROC_PATH       260
#define SBG_MAX_PATHS           24      /* 最多保护前缀条数 */
#define SBG_MAX_REDIRECT        48
#define SBG_MAX_WHITELIST       32
#define SBG_MAX_PENDING         512     /* 同时挂起上限，超过直接拒绝，防雪崩 */
#define SBG_MAX_PUBLISHERS      32
#define SBG_PUBLISHER_LEN       256

/*--------------------------- 操作类型 -------------------------------------*/
#define SBG_OP_CREATE_WRITE     1       /* 带写意图的创建/打开 */
#define SBG_OP_WRITE            2       /* 已打开句柄上的写 */
#define SBG_OP_DELETE           3       /* 删除 / 设置删除标记 */
#define SBG_OP_RENAME           4       /* 重命名 / 硬链接变更 */
#define SBG_OP_TRUNCATE         5       /* 截断 (EndOfFile) */
#define SBG_OP_SET_ATTR         6       /* 属性/安全描述符变更 */
#define SBG_OP_SEALED_BLOCK     7       /* 密封模式：非可信进程写入被秒拒 */

/*--------------------------- 运行时状态 -----------------------------------*/
#define SBG_MODE_NORMAL         0       /* 正常：命中即挂起审批 */
#define SBG_MODE_MAINTENANCE    1       /* 维护模式：全量放行 */
#define SBG_MODE_AUDIT          2       /* 审计模式：只记录不拦截 */
#define SBG_MODE_SEALED         3       /* 密封模式：非可信进程写保护目录立即拒绝（不挂起、无审批） */

/*--------------------------- 决策 -----------------------------------------*/
#define SBG_DECISION_ALLOW      0
#define SBG_DECISION_DENY       1
#define SBG_DECISION_TIMEOUT    2

/*============================================================================
  事件结构：驱动 -> 用户态
============================================================================*/
#pragma pack(push, 8)
typedef struct _SBG_EVENT {
    unsigned long long  Id;                    /* 请求序号，回传决策时用 */
    unsigned long       Pid;
    unsigned long       Tid;
    unsigned long       Operation;             /* SBG_OP_* */
    unsigned long       DesiredAccess;
    unsigned long       CreateDisposition;
    unsigned long       FileInformationClass;  /* SET_INFORMATION 时有效 */
    unsigned long long  TimeStamp;             /* 100ns since 1601 */
    unsigned long       ExpireSeconds;         /* 该请求的超时秒数 */
    unsigned long       Flags;                 /* bit0=文件已存在 bit1=签名校验过 bit2=Path 是"目的地"而非源 */
    wchar_t             Path[SBG_MAX_PATH];
    wchar_t             ProcessPath[SBG_MAX_PROC_PATH];
} SBG_EVENT, *PSBG_EVENT;
#pragma pack(pop)

/* v2.82k：SBG_EVENT.Flags 的第 2 位。置上表示 Path 里装的是**目的地**而不是源路径。
   为什么需要它：改名类拒绝（N12 系列）真正被拒的理由是"目的地落在保护区"，
   但事件里原来只带源路径，日志就会出现"想改名用户区某个 txt 被拒"这种
   看着像误拦的记录，取证时看不出到底是谁要往哪写。 */
#define SBG_EVF_DST 0x4ul

/*--------------------------- 决策请求 -------------------------------------*/
typedef struct _SBG_DECISION {
    unsigned long long  Id;
    unsigned long       Action;      /* SBG_DECISION_* */
    unsigned long       Remember;    /* 1 = 本次开机内放行该进程后续写入 */
    unsigned long       Pid;         /* 配合 Remember 使用 */
} SBG_DECISION, *PSBG_DECISION;

/*--------------------------- 统计 -----------------------------------------*/
typedef struct _SBG_STATS {
    unsigned long  Mode;
    unsigned long  TimeoutSeconds;
    unsigned long  PendingCount;
    unsigned long  TotalIntercepted;
    unsigned long  TotalAllowed;
    unsigned long  TotalDenied;
    unsigned long  TotalTimedOut;
    unsigned long  TotalRedirected;
    unsigned long  ProtectPathCount;
    unsigned long  WhitelistCount;
    unsigned long  FilterLoaded;      /* 驱动自报 */
    unsigned long  SealedBlocked;     /* 密封模式秒拒次数 */
    unsigned long  TrustedPids;       /* 当前可信 PID 数 */
    unsigned long  Reserved;
    /* v2.74j（A3）：两次文件名查询都失败、"我们不知道这次写的是哪里"的次数。
       这类请求原来和"已知不在卷内"一样被白给放行，至少要让它在 stats 里看得见。 */
    unsigned long  NameUnknown;
    /* v2.74k（A4）：可信表距今多少秒没更新。服务每 30 秒强制重发一次心跳，
       这个数持续变大说明服务/心跳断了，表已经陈旧（驱动仍按旧表放行 -> 只会更保守地拒绝，
       不会放行陌生人，所以这里只做可见化）。 */
    unsigned long  TrustAgeSeconds;
    /* v2.74l：可信表里“PID 对得上、创建时间对不上”被挡掉的次数 —— PID 复用的实锤计数器。
       它一直是 0 说明复用没发生过；突然涨说明有进程在同号上换了代，值得看一眼。 */
    unsigned long  PidReuseMiss;
    /* v2.80（部署链缺陷，P0）：构建戳。
       起因（实测，VM 2026-12-27）：deploy 脚本把新 .sys 复制进
       %SystemRoot%\System32\drivers 后，内核里跑的仍是开机时加载的旧模块，
       fltmc unload 又会因服务 RUNNING 静默失败 —— 于是后面所有"密封态"测试
       实际都在旧驱动上跑，结论全错，并且从外部完全看不出来。
       这里让驱动自报一个构建号（SBG_BUILD_STAMP），CLI stats 里直接打出来；
       部署脚本与验收脚本必须先核对它，对不上就说明加载的还是旧模块，必须重启。
       追加在末尾，靠 cap 机制保持与旧 CLI/旧驱动互相兼容。 */
    unsigned long  Build;
} SBG_STATS, *PSBG_STATS;

/* v2.80 构建戳。每次驱动有实质改动就递增这个数（格式：年年内两位 + 序号，如 2801）。
   只在驱动里编译进去，不参与任何判定逻辑，纯粹用来回答"现在跑的是不是最新那份 .sys"。 */
#define SBG_BUILD_STAMP 2833ul

/* v2.74l：驱动侧对 GET_STATS 的最小输出长度（Mode … Reserved 共 14 个字段）。
   以前要求 cbOut >= sizeof(SBG_STATS)，只要 CLI 与驱动差一个字段就整块统计拿不到；
   现在驱动“能写多少写多少”，旧 CLI 配新驱动、新 CLI 配旧驱动都不会瞎。 */
#define SBG_STATS_MIN_BYTES (14u * 4u)

/*--------------------------- 配置下发 -------------------------------------*/
/* 可变长：头部 + 若干以 L'\0' 结尾的宽字符串，最后双 \0 结束。
   用 SBG_CFG_ADD_PATH / SBG_CFG_ADD_REDIRECT 分条下发更简单。 */
typedef struct _SBG_CFG_SET {
    unsigned long  Mode;              /* SBG_MODE_* */
    unsigned long  TimeoutSeconds;    /* 0 表示保持原值 */
    unsigned long  ClearPaths;        /* 1 = 先清空保护路径再追加 */
} SBG_CFG_SET, *PSBG_CFG_SET;

typedef struct _SBG_CFG_PATH {
    unsigned long  Kind;              /* 0=保护前缀 1=重定向源 2=重定向目标(与源成对) 3=进程白名单镜像名 */
    wchar_t        Text[SBG_MAX_PATH];
} SBG_CFG_PATH, *PSBG_CFG_PATH;

typedef struct _SBG_WL_ENTRY {
    unsigned long  Kind;              /* 0 = 按 PID，1 = 按镜像名 */
    unsigned long  Pid;
    wchar_t        ImageName[SBG_MAX_PROC_PATH];
} SBG_WL_ENTRY, *PSBG_WL_ENTRY;

/*============================================================================
  IOCTL 定义
============================================================================*/
#define SBG_DEVICE_TYPE     0x8B47      /* 自定义，避免和系统设备冲突 */

#define IOCTL_SBG_GET_EVENT \
    CTL_CODE(SBG_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_SBG_DECIDE \
    CTL_CODE(SBG_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_SBG_GET_STATS \
    CTL_CODE(SBG_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_SBG_SET_CONFIG \
    CTL_CODE(SBG_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_SBG_ADD_PATH \
    CTL_CODE(SBG_DEVICE_TYPE, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_SBG_ADD_WHITELIST \
    CTL_CODE(SBG_DEVICE_TYPE, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_SBG_CLEAR_WHITELIST \
    CTL_CODE(SBG_DEVICE_TYPE, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_SBG_DENY_ALL \
    CTL_CODE(SBG_DEVICE_TYPE, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_SBG_PING \
    CTL_CODE(SBG_DEVICE_TYPE, 0x808, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* 枚举当前挂起队列（CLI / 面板共用），输入 SBG_QUERY，输出 SBG_EVENT 数组 */
#define IOCTL_SBG_LIST \
    CTL_CODE(SBG_DEVICE_TYPE, 0x809, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* 密封模式的可信 PID 表：服务把“微软签名进程”的 PID 整批下发，驱动据此秒放行；
   不在这张表里的进程写保护目录 = 直接拒绝（不挂起、不等人批） */
#define IOCTL_SBG_SET_TRUSTED \
    CTL_CODE(SBG_DEVICE_TYPE, 0x80A, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define SBG_MAX_TRUSTED_PIDS   1024

typedef struct _SBG_TRUST_SET {
    unsigned long  Count;
    unsigned long  Pids[1];        /* 变长，实际长度 = Count */
} SBG_TRUST_SET, *PSBG_TRUST_SET;

/*--------------------------------------------------------------------------
  v2.74k（A4）：可信表 v2 —— 带"稳定进程身份"的版本。

  为什么不能只发 PID：PID 是复用编号，进程退出后同一个数字会被下一个进程
  接着用。杀软/EDR 早就统一按"PID + 进程创建时间"（Sysmon 里是 ProcessGuid）
  作为进程实例的唯一身份，微软在《Using process creation properties to catch
  evasion techniques》里也是这个思路：进程创建属性（含创建时间）才是身份，
  PID 只是编号。驱动里对应 PsGetProcessCreateTimeQuadPart()。
  --------------------------------------------------------------------------*/
#define SBG_TRUST_MAGIC   0x32545253UL   /* 'SRT2' */
#define SBG_TRUST_VERSION 2UL

typedef struct _SBG_TRUST_ENTRY {
    unsigned long      Pid;
    unsigned long      Reserved;       /* 对齐用，恒 0 */
    unsigned long long CreateTime;     /* 100ns since 1601；0 = 未知，此时退化为只比 PID */
} SBG_TRUST_ENTRY, *PSBG_TRUST_ENTRY;

typedef struct _SBG_TRUST_SET2 {
    unsigned long      Magic;          /* SBG_TRUST_MAGIC，用于和旧格式区分 */
    unsigned long      Count;
    unsigned long      Version;        /* SBG_TRUST_VERSION */
    unsigned long      Reserved;
    SBG_TRUST_ENTRY    Entries[1];
} SBG_TRUST_SET2, *PSBG_TRUST_SET2;

typedef struct _SBG_QUERY {
    unsigned long  Start;      /* 跳过前 N 条，先给 0 */
    unsigned long  Max;        /* 本次最多要几条，建议 <= 32 */
} SBG_QUERY, *PSBG_QUERY;

/*============================================================================
  异常现场（v2.47）：驱动把"判定路径里被 SEH 兜住的内核异常"记在全局里，
  用户态随时取走。这样一旦哪条路径出 AV，机器不会蓝屏，而且能直接拿到
  与蓝屏转储同等的信息（异常码 / 取指地址 / 访问类型 / 出错的地址）。
============================================================================*/
#define IOCTL_SBG_GET_FAULT \
    CTL_CODE(SBG_DEVICE_TYPE, 0x80B, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(push, 8)
typedef struct _SBG_FAULT {
    unsigned long       Count;         /* 累计兜住的异常次数 */
    unsigned long       Code;          /* ExceptionCode (0xC0000005 = AV) */
    unsigned long long  Address;       /* ExceptionAddress：出错指令地址 */
    unsigned long long  AccessType;    /* 0=读 1=写 8=取指 */
    unsigned long long  FaultAddr;     /* 被访问的地址（0x...E8 这种） */
    unsigned long long  TimeStamp;
    unsigned long       Mode;
    unsigned long       Pid;
    unsigned long       Where;         /* 1=CREATE 2=WRITE 3=SETINFO 4=REG 5=OTHER */
    unsigned long       Oper;          /* 出异常时的操作类型 */
    wchar_t             Path[SBG_MAX_PATH];
} SBG_FAULT, *PSBG_FAULT;
#pragma pack(pop)

/*============================================================================
  子系统开关（v2.48）：把"文件层"和"注册表层"拆开单独开关，用来二分定位。
  输入一个 unsigned long 位掩码：
      SBG_SUBSYS_FILE 1  只（或也）走文件层判定
      SBG_SUBSYS_REG  2  只（或也）走注册表层判定
      3 = 两层都开（默认），0 = 两层都放行（驱动只挂着不判定）
  目的：一次开机就能"先只开文件、再只开注册表"，不用为每次二分重编驱动。
============================================================================*/
#define IOCTL_SBG_SET_SUBSYS \
    CTL_CODE(SBG_DEVICE_TYPE, 0x80C, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define SBG_SUBSYS_FILE   0x1
#define SBG_SUBSYS_REG    0x2

/* GET_EVENT 的返回：0 字节 = 无事件；否则是一整个 SBG_EVENT */
/* PING 的返回：unsigned long 版本号 */

#ifdef __cplusplus
}
#endif

#endif /* _SBG_IOCTL_H_ */
