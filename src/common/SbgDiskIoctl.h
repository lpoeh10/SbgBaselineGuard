/*============================================================================
  SbgDiskIoctl.h  -  磁盘层写保护（SbgDiskFilter）内核/用户态共享接口

  这个文件同时喂给驱动 (km) 和用户态 (um)。只用 C 基础类型，
  不引用任何内核头，保证两边都能编译。

  设计目标（对齐 Microsoft Defender CFA 的"磁盘扇区保护"语义）：
    在磁盘/卷设备栈的上层拦掉**用户态**的裸写请求，
    让 MEMZ 一类"CreateFileA(\\.\PhysicalDrive0) + WriteFile"的
    擦除型恶意程序在 open 阶段就被拒，连句柄都拿不到。
============================================================================*/
#ifndef _SBG_DISK_IOCTL_H_
#define _SBG_DISK_IOCTL_H_

#ifdef __cplusplus
extern "C" {
#endif

/*--------------------------- 设备与符号链接 -------------------------------*/
#define SBGDISK_CTL_DEVICE_NAME  L"\\Device\\SbgDiskCtl"
#define SBGDISK_CTL_DOS_NAME     L"\\DosDevices\\SbgDiskCtl"
#define SBGDISK_CTL_WIN32_NAME   L"\\\\.\\SbgDiskCtl"

/* 服务名 / 驱动文件名（安装脚本与 CLI 共用） */
#define SBGDISK_SERVICE_NAME     L"SbgDiskFilter"
#define SBGDISK_SYS_NAME         L"SbgDiskFilter.sys"

/*--------------------------- 常量 -----------------------------------------*/
#define SBGDISK_MAX_ALLOW        16     /* 允许名单最多 16 个镜像名 */
#define SBGDISK_IMAGE_LEN        64     /* ANSI 镜像名缓冲（含 0） */
#define SBGDISK_DEVNAME_LEN      64     /* 设备名缓冲（"Harddisk0" 等） */
#define SBGDISK_LOG_RING         256    /* 事件环大小 */

/*--------------------------- 策略 -----------------------------------------*/
/*  OFF   : 完全放行（驱动仍挂着，只统计不判定）
    BLOCK : 拦截用户态裸写（默认运动模式）
    AUDIT : 只记录放行 —— 首次部署必须先用这个跑一遍，确认没有正常软件被误伤。
            驱动首次加载若注册表里没有参数，就落在这个档位，保证装错也开不了机被拦死。 */
#define SBGDISK_POLICY_OFF       0
#define SBGDISK_POLICY_BLOCK     1
#define SBGDISK_POLICY_AUDIT     2

/*--------------------------- 判定位置 / 动作 ------------------------------*/
#define SBGDISK_WHERE_CREATE     1      /* 打开时（写意图句柄） */
#define SBGDISK_WHERE_WRITE      2      /* 已开句柄上的裸写 */
#define SBGDISK_WHERE_IOCTL      3      /* 破坏性 IOCTL / 透传命令 */

#define SBGDISK_ACT_BLOCK        1
#define SBGDISK_ACT_AUDIT        2
#define SBGDISK_ACT_ALLOWLIST    3

/*--------------------------- 统计 -----------------------------------------*/
#pragma pack(push, 8)
typedef struct _SBGDISK_STATS {
    unsigned long       Policy;          /* SBGDISK_POLICY_* */
    unsigned long       RangeMB;         /* 0 = 整个磁盘 */
    unsigned long       AttachedDisk;    /* 已挂上的磁盘设备数 */
    unsigned long       AttachedVolume;  /* 已挂上的卷设备数 */
    unsigned long       BlockedCreate;   /* 打开阶段拒掉 */
    unsigned long       BlockedWrite;    /* 裸写拒掉 */
    unsigned long       BlockedIoctl;    /* 破坏性 IOCTL 拒掉 */
    unsigned long       Audited;         /* 审计档记录条数 */
    unsigned long       AllowedByList;   /* 命中允许名单放行 */
    unsigned long       Seen;            /* 看到的用户态裸请求总数 */
    unsigned long       AllowCount;      /* 当前允许名单条目数 */
    unsigned long       Build;           /* 驱动自报构建戳 */
    unsigned long       Reserved;
    unsigned long long  RangeBytes;      /* RangeMB 换算后的字节数 */
    unsigned long long  LastOffset;      /* 最后一次被拒写的盘上偏移 */

    /* --- 挂载诊断（v1.002 新增，排在末尾以保持既有偏移） ---------------
       PnP 到底有没有调到我们的 AddDevice？没挂上时是哪一步退出的？
       没有这几个计数器，线上只能看到"挂了 0 个"，分不清是没人调、
       被类型判断挡了、还是 IoCreateDevice / IoAttach 失败。 */
    unsigned long       AddCalled;       /* AddDevice 被调用次数 */
    unsigned long       AddSkipDisabled; /* 因 Disabled=1 主动退让 */
    unsigned long       AddSkipType;     /* 因 Pdo->DeviceType 不是磁盘而跳过 */
    unsigned long       AddCreateFail;   /* IoCreateDevice 失败（fail-open） */
    unsigned long       AddAttachFail;   /* IoAttachDeviceToDeviceStackSafe 失败 */
    unsigned long       LastPdoType;     /* 最近一次见到的 PDO DeviceType */

    /* --- 通道诊断（v1.003）-----------------------------------------------
       要分清两件事：① 打开磁盘的 CREATE 到底有没有走到我们这里；
       ② 到了磁盘层的 WRITE 是"应用在写自己的文件"还是"有人在写裸盘"。
       ② 只能靠 FILE_OBJECT 绑在谁身上判断 —— RequestorMode 在磁盘层不可信，
       文件系统替普通文件写下来的 IRP 一样是 UserMode。 */
    unsigned long       CreateSeen;       /* 进入 CREATE 处理的总数 */
    unsigned long       CreateUser;       /* 其中 RequestorMode==UserMode */
    unsigned long       CreateWriteIntent;/* 其中带写意图（越过两道判定的） */
    unsigned long       CreateFoSelf;     /* FILE_OBJECT 就绑在本设备上（裸句柄） */
    unsigned long       CreateFoOther;    /* FILE_OBJECT 绑在别的设备上 */
    unsigned long       LastDesiredAccess;/* 最近一次 CREATE 的 DesiredAccess */
    unsigned long       WriteFoNull;      /* 写请求没有 FILE_OBJECT（内核直发） */
    unsigned long       WriteFoSelf;      /* 写请求绑在本设备上 = 裸盘写 */
    unsigned long       WriteFoOther;     /* 写请求绑在别的设备上 = 文件系统正常写 */

    /* --- 卷层（v1.005）：磁盘与卷是两条 devnode，各自都要挂才全覆盖 ---------
       AttachedDisk/AttachedVolume 改由运行期按对象名判定后计数（AddDevice 阶段
       不做任何名字查询，那是开机卡 logo 的老坑），AttachedTotal 是 AddDevice 的原始次数。 */
    unsigned long       AttachedTotal;    /* AddDevice 实际挂上的设备总数 */
    unsigned long       VolumeWrite;      /* 1 = 卷级裸写也拦（默认 0，只统计） */
    unsigned long       WriteVolNull;     /* 卷层写请求：无 FILE_OBJECT（文件系统块写） */
    unsigned long       WriteVolRaw;      /* 卷层写请求：有 FILE_OBJECT（裸卷句柄） */
    unsigned long       BlockedWriteVol;  /* 卷层拒掉的裸写 */
} SBGDISK_STATS, *PSBGDISK_STATS;
#pragma pack(pop)

/*--------------------------- 事件环条目 -----------------------------------*/
#pragma pack(push, 8)
typedef struct _SBGDISK_EVENT {
    unsigned long long  TimeStamp;       /* 100ns since 1601 */
    unsigned long long  Offset;          /* 盘上偏移，IOCTL 时为 0 */
    unsigned long       Pid;
    unsigned long       Where;           /* SBGDISK_WHERE_* */
    unsigned long       Action;          /* SBGDISK_ACT_* */
    unsigned long       IoControl;       /* IRP_MJ_DEVICE_CONTROL 时的 IOCTL 码 */
    unsigned long       Length;          /* 本次写的字节数 */
    unsigned long       Code;            /* CDB 首字节 / ATA 命令码，无则 0 */
    char                Image[SBGDISK_IMAGE_LEN];    /* 发起者镜像名（ANSI） */
    char                Device[SBGDISK_DEVNAME_LEN]; /* "Harddisk0" / "HarddiskVolume2" */
} SBGDISK_EVENT, *PSBGDISK_EVENT;
#pragma pack(pop)

/*--------------------------- 参数结构 -------------------------------------*/
typedef struct _SBGDISK_QUERY {
    unsigned long  Start;
    unsigned long  Max;
} SBGDISK_QUERY, *PSBGDISK_QUERY;

typedef struct _SBGDISK_ALLOW_ITEM {
    char           Image[SBGDISK_IMAGE_LEN];
} SBGDISK_ALLOW_ITEM, *PSBGDISK_ALLOW_ITEM;

/*============================================================================
  IOCTL 定义
============================================================================*/
#define SBGDISK_DEVICE_TYPE  0x8B48     /* 与文件层 SBG_DEVICE_TYPE(0x8B47) 相邻 */

/* CTL_CODE 在 int 域里算出值，直接当 DWORD 用会招 /W4 的 C4245（有符号/无符号）。
   统一在定义处转成 unsigned long，驱动的 switch 与用户态的 DeviceIoControl 都干净。 */
#define IOCTL_SBGDISK_PING \
    ((unsigned long)CTL_CODE(SBGDISK_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS))

#define IOCTL_SBGDISK_GET_STATS \
    ((unsigned long)CTL_CODE(SBGDISK_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS))

#define IOCTL_SBGDISK_SET_POLICY \
    ((unsigned long)CTL_CODE(SBGDISK_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS))

#define IOCTL_SBGDISK_SET_RANGE \
    ((unsigned long)CTL_CODE(SBGDISK_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS))

#define IOCTL_SBGDISK_GET_LOG \
    ((unsigned long)CTL_CODE(SBGDISK_DEVICE_TYPE, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS))

#define IOCTL_SBGDISK_CLEAR_LOG \
    ((unsigned long)CTL_CODE(SBGDISK_DEVICE_TYPE, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS))

#define IOCTL_SBGDISK_ADD_ALLOW \
    ((unsigned long)CTL_CODE(SBGDISK_DEVICE_TYPE, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS))

#define IOCTL_SBGDISK_CLEAR_ALLOW \
    ((unsigned long)CTL_CODE(SBGDISK_DEVICE_TYPE, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS))

#define IOCTL_SBGDISK_LIST_ALLOW \
    ((unsigned long)CTL_CODE(SBGDISK_DEVICE_TYPE, 0x808, METHOD_BUFFERED, FILE_ANY_ACCESS))

/* v1.005 新增：卷级裸写拦截开关（1=拦，0=只统计）。
   默认 0：先把卷层的写请求按有无 FILE_OBJECT 分成两类计数，确认文件系统块写
   都不带 FILE_OBJECT、没有误伤，再打开。 */
#define IOCTL_SBGDISK_SET_VOLWRITE \
    ((unsigned long)CTL_CODE(SBGDISK_DEVICE_TYPE, 0x809, METHOD_BUFFERED, FILE_ANY_ACCESS))

/* 构建戳：驱动有实质改动就 +1。部署/验收前先 PING 对一下，
   对不上说明内核里跑的还是旧模块（v2.80 部署链缺陷的老教训）。 */
#define SBGDISK_BUILD_STAMP  1005ul

#ifdef __cplusplus
}
#endif

#endif /* _SBG_DISK_IOCTL_H_ */
