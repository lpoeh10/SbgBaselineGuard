/*============================================================================
  SbgFilter.c  -  系统基线保护器 · 内核 minifilter   v1.1

  本版针对稳定性重写，遵循以下硬性规则（每条都对应一类真实蓝屏）：

  1. CBDQ 的四个队列回调（Insert/Remove/PeekNext/CompleteCanceled）被调用时
     队列锁【已被 Filter Manager 持有】，回调内绝不能再获取该锁，
     否则递归自旋 → 死机。数据链表直接用 FLT_CALLBACK_DATA::QueueLinks。
  2. CompleteCanceledIo 里必须完成这次 I/O（STATUS_CANCELLED），
     否则取消的 IRP 永远悬着。
  3. 每个挂起请求都有超时（默认 30s），由驱动自己的线程兜底拒绝，
     服务挂掉也不会把 I/O 挂死。
  4. 释放一律走"延迟回收"，任何路径都不在取消回调里 free。
  5. 卸载时先禁用队列 → 清空并完成所有挂起 → 等扫描线程退出 → 才注销过滤器。
  6. pre-op 里只在 IRQL <= APC_LEVEL 才去取文件名，分页 I/O 直接跳过。
============================================================================*/
#include <fltKernel.h>
#include <ntddk.h>
#include <wdmsec.h>
#include <ntstrsafe.h>

#include "..\common\SbgIoctl.h"

/* ntifs.h 才有，fltKernel.h 不带 */
NTSYSAPI PCHAR NTAPI PsGetProcessImageFileName(_In_ PEPROCESS Process);

#define SBG_POOL_TAG        'gbSF'
#define SBG_MAX_INSTANCES   16
#define SBG_EVENT_RING      128
#define SBG_REAP_DELAY      20000000ULL     /* 2 秒，100ns 单位 */

/* 前缀长度：编译期由字面量算出来，杜绝手写长度错位 */
#define SBG_PLEN(s)         ((USHORT)(sizeof(s) / sizeof(WCHAR) - 1))

/* ntoskrnl 导出，WDK 头里没有原型：返回进程创建时间（1601 起的 100ns 数） */
NTKERNELAPI LONGLONG NTAPI PsGetProcessCreateTimeQuadPart(_In_ PEPROCESS Process);

/*--------------------------------------------------------------------------*/
typedef struct _SBG_INSTANCE_CTX {
    PFLT_INSTANCE               Instance;
    FLT_CALLBACK_DATA_QUEUE     Queue;
    LIST_ENTRY                  QueueHead;      /* 挂 QueueLinks */
    KSPIN_LOCK                  Lock;
    /* v2.51（E20）：这里原来是 BOOLEAN（1 字节）。实例占位改成 InterlockedCompareExchange
       之后，编译器只给一条 C4133 警告，运行时却是按 LONG 写 4 个字节 —— 会把紧挨着的
       字段一起踩掉。状态位必须老老实实是 LONG。 */
    volatile LONG               InUse;
    /* v2.74z：引导区（ESP）覆盖。
       以前的 InstanceSetup 是 `if (fs != NTFS) DO_NOT_ATTACH`，而 ESP 是 FAT32 ——
       于是整块引导分区**一个回调都收不到**，密封态往 \EFI 里写文件照样成功
       （v2.74y 实测：mountvol 挂上 ESP 后 fsutil createnew \EFI\sbgz.txt 直接成功）。
       现在 FAT/FAT32/exFAT 卷也 attach，但只在"看起来是引导卷"时才启用零豁免，
       普通 FAT 卷（U 盘、SD 卡）维持原来的"不保护"行为，避免误伤。

       v2.74aa（外部审查 P0-2）：原来用 IsBootVol + BootProbed 两个独立字段，
       存在**首次探测的并发放行窗口** —— A 线程进了探测分支但还没写结果，B 线程
       看到 IsBootVol==0 就直接 PASS。ESP 开机早期正是多线程并发写的高发期。
       改为单字段四态原子状态机，任何线程看到的只能是"确定"或"未定"，
       "未定"在密封态按引导卷处理（只拦写、读照放），窗口不漏。
       IsExtMedia 是可移动/便携介质标记：-1=未探明，0=固定介质，1=外接。 */
    volatile LONG               IsFat;
    volatile LONG               BootState;      /* SBG_BV_* 四态 */
    volatile LONG               IsExtMedia;     /* -1 未定 / 0 固定 / 1 外接 */
} SBG_INSTANCE_CTX, *PSBG_INSTANCE_CTX;

/* v2.74aa：引导卷四态。UNKNOWN 与 PROBING 在密封态都按"疑似引导卷"处理。 */
#define SBG_BV_UNKNOWN   0
#define SBG_BV_PROBING   1
#define SBG_BV_NOTBOOT   2
#define SBG_BV_BOOT      3

typedef struct _SBG_PENDING {
    LIST_ENTRY                  Link;           /* 全局待决链表 */
    LIST_ENTRY                  ReapLink;       /* 回收链表 */
    IO_CSQ_IRP_CONTEXT          QueueCtx;       /* 传给 FltCbdqInsertIo 的 context */
    PFLT_CALLBACK_DATA          Data;
    PSBG_INSTANCE_CTX           Inst;
    ULONG64                     Id;
    ULONG                       Pid;
    ULONG                       Operation;
    volatile LONG               State;          /* 0=排队 1=已决策 2=已取消 */
    volatile LONG               ReapQueued;
    ULONG64                     EnqueueTick;
    ULONG64                     DoneTick;
    ULONG                       ExpireSeconds;
    WCHAR                       Path[SBG_MAX_PATH];       /* 挂起时抓一次，供 LIST 用 */
    WCHAR                       Image[SBG_MAX_PROC_PATH];
} SBG_PENDING, *PSBG_PENDING;

typedef struct _SBG_PREFIX {
    BOOLEAN         Used;
    USHORT          Length;
    WCHAR           Text[SBG_MAX_PATH];
} SBG_PREFIX, *PSBG_PREFIX;

/* v2.67（E120）：原来的 SBG_REDIRECT / SBG_REDIR_SAVE 两个结构已删除。
   驱动层“把写入改名到另一个路径”的整套实现属于死代码：服务从未下发过
   Kind==1/2 的重定向规则，gRedirectEnabled 自始至终为 0，等于一段永远不跑、
   但一旦被打开就会改写 FILE_OBJECT->FileName 的隐患（v2.51 的 E08/E09 两次事故
   都出在这里）。现在路径重定向只在用户态用目录联接完成（redirect.ps1 + 服务
   TryLinkDir），驱动只管判定，不再参与改名。 */

/*------------------------------ 全局状态 ----------------------------------*/
static PFLT_FILTER             gFilter = NULL;
static PDEVICE_OBJECT          gCtlDevice = NULL;
static SBG_INSTANCE_CTX        gInstances[SBG_MAX_INSTANCES];
static KSPIN_LOCK              gInstLock;

static LIST_ENTRY              gPendingHead;
static KSPIN_LOCK              gPendingLock;
static volatile LONG           gPendingCount = 0;
static volatile LONG64         gNextId = 0;

static SBG_EVENT               gEventRing[SBG_EVENT_RING];
static ULONG                   gEventHead = 0;
static ULONG                   gEventTail = 0;
static KSPIN_LOCK              gEventLock;

static SBG_PREFIX              gProtect[SBG_MAX_PATHS];

/* v2.82（G6，方案 B）：**已重定向前缀（放行）表**。
   背景（VM 实测，2026-12-29）：C:\Windows\System32\catroot2 已经搬到
   C:\SbgData\Sys\catroot2 并留了目录联接，普通写入走联接没问题，但
   CryptoAPI 的 catdbcli.cpp #119 一直报 0x00000013（= ERROR_WRITE_PROTECT，
   和我们密封态的拒绝码同值）。

   根因不是"改名"，也不是"归一化名不穿越联接"（那条旧表述已撤回）：
   同卷联接的第一次 IRP_MJ_CREATE 拿到的是**联接之前的原名**，NTFS 这时
   返回 STATUS_REPARSE，I/O 管理器随后用真实目标路径重新发第二次 CREATE。
   于是第一次 Pre-Create 递进来的名字就是 \Windows\System32\catroot2\...
   —— 在本产品眼里它就是"要写验签库"，密封态直接判死，操作整体中止，
   第二次 CREATE 根本没机会发生。

   处理办法（审计建议的方案 B）：由服务在**确认联接确实指向我们的
   cacheroot** 之后，把这些"源前缀"下发给驱动；驱动在密封/审批快路径上
   见到这些前缀就放行，交给 NTFS 去做 STATUS_REPARSE。真正落盘的路径是
   C:\SbgData\Sys\...，本来就不在保护范围，所以放行的是"这条逻辑路径"，
   不是"验签库本体"。
   残余风险（已在缺陷清单里写明）：管理员若手工拆掉联接而不通知服务，
   现实目录会重新暴露在 System32 下，而这张表在服务下一轮复核之前仍然
   会把写入放过去。所以服务每次推送配置都重发这张表，并在复核发现联接
   与目标不一致时立即清空（推 ClearPaths=1 的空表）。 */
static SBG_PREFIX              gRedirOk[SBG_MAX_REDIRECT];

static ULONG                   gSessionPids[256];
/* v2.70（D01）：PID 复用洞。原来"记住这个进程"只往 gSessionPids 里塞一个 PID，
   而 Windows 的 PID 是回收复用的：被记住的 pid 一旦退出，系统很快把同一个 pid
   分给新进程（恶意程序只要反复 fork 就有机会撞上），于是任意进程凭空获得
   "写系统目录免检查"的资格。现在每条记住项都带上当时的映像短名，
   判定时要求 pid 与短名同时对得上；短名为空（老 ABI / CLI 只给了 pid）时退回旧口径。 */
static WCHAR                   gSessionPidName[256][16];
static volatile LONG           gSessionPidCount = 0;
static WCHAR                   gImageWhitelist[SBG_MAX_WHITELIST][SBG_MAX_PROC_PATH];
static volatile LONG           gImageWhitelistCount = 0;
/* v2.51（E35）：白名单是"先写内容、后抬计数"，读者拿计数当上界。
   这个顺序本身是对的（读者不会读到没填的槽），但两个写者并发时会抢同一个下标。
   用一把自旋锁把写者串起来；读者仍然无锁。 */
static KSPIN_LOCK              gWlLock;
/* v2.82（G8）：配置表（保护前缀 / 重定向放行前缀）的写者锁。
   原来 SET_CONFIG 清表与 ADD_PATH 填槽都是裸写，两个并发下发能撞同一个空槽。 */
static KSPIN_LOCK              gCfgLock;

/* 开机早期先跑 AUDIT（只记录、不拦不挂起）：这段时间 SbgService 可能还没连上，
   若一上来就是 NORMAL（挂起等审批）或 SEALED（直接拒），开机过程中
   Windows Update / CBS / TiWorker 写 System32、WinSxS 会被拖 30 秒超时或被拒，
   表现就是反复弹 安装或卸载 Windows 功能/更新失败 的通知。
   服务连上后会立刻把模式切回配置值（默认 SEALED），保护只是晚 1~3 秒。 */
static volatile LONG           gMode = SBG_MODE_AUDIT;
static volatile LONG           gTimeoutSeconds = 30;
static volatile LONG           gInstallModeLeft = 0;    /* 剩余秒数，>0 则 300s 超时 */

static volatile LONG           gStatIntercepted = 0;
static volatile LONG           gStatAllowed = 0;
static volatile LONG           gStatDenied = 0;
static volatile LONG           gStatTimedOut = 0;
static volatile LONG           gStatRedirected = 0;
static volatile LONG           gStatRecent = 0;         /* 刚批准后同路径自动放行的次数 */
static volatile LONG           gStatSealed = 0;         /* 密封模式秒拒次数 */
static volatile LONG           gStatNameUnknown = 0;    /* v2.74j（A3）：文件名两次都取不到的次数 */
static volatile LONG           gStatPidReuseMiss = 0;   /* v2.74k（A4）：PID 命中但创建时间不符（PID 复用）的次数 */

/* 密封模式的可信进程快照（由服务周期性下发：写入者镜像由可信发布者签名的进程）。
   v2.74k（A4）：条目从裸 PID 升级为"PID + 进程创建时间"——PID 会复用，创建时间不会，
   和 Sysmon 的 ProcessGuid、微软抓 doppelganging/ghosting 那类绕过时用的
   "进程创建属性"是同一个思路。CreateTime == 0 表示服务没给（旧版服务），退化为只比 PID。 */
static SBG_TRUST_ENTRY         gTrustedEnt[SBG_MAX_TRUSTED_PIDS];
static volatile LONG           gTrustedCount = 0;
static volatile LONGLONG       gTrustedStamp = 0;    /* 最近一次下发的系统时间，100ns */
static volatile LONG           gSealedReady = 0;   /* 服务至少成功下发过一次非空可信表 */
static KSPIN_LOCK              gTrustedLock;

static PETHREAD                gScanThread = NULL;
static KEVENT                  gScanStop;
static volatile LONG           gUnloading = 0;

static LIST_ENTRY              gReapHead;
static KSPIN_LOCK              gReapLock;

/* v2.67（E120）：重定向原名恢复表已随驱动层重定向一起删除，见文件头部说明。 */

/*--------------------------------------------------------------------------
  v2.47：判定路径异常兜底
  --------------------------------------------------------------------------
  事故背景：开启保护几十秒内必现 0x50（PAGE_FAULT_IN_NONPAGED_AREA，
  P1 = 0xFFFFFFFFFFFFFFE8 即 NULL-0x18，P2 = 0 读，P3 = 出错指令）。
  凭 P3 低 12 位只能猜模块，反推源码又找不到任何负偏移访问——说明坏指针
  来自我们喂给系统例程的参数，而不是我们自己的显式解引用。

  与其继续盲猜，这里给"所有会走封章判定的回调"套一层 SEH：
    · 正常路径零成本（__try 只在异常时才进 handler）
    · 一旦真出 AV，记录现场（等价于蓝屏转储里的那几个参数）后 fail-open
    · 机器不蓝屏，用户态 `SbgCli fault` 就能拿到"出错指令地址 + 被访问地址"
      → 下一轮可以直接按地址反查，不用再赌转储
  --------------------------------------------------------------------------*/
static volatile LONG           gFaultCount = 0;
static SBG_FAULT               gFault;          /* 单写多读，容忍撕裂 */
static KSPIN_LOCK              gFaultLock;

#define SBG_WHERE_CREATE        1
#define SBG_WHERE_WRITE         2
#define SBG_WHERE_SETINFO       3
#define SBG_WHERE_REG           4
#define SBG_WHERE_FSCTL         5
#define SBG_WHERE_SETSEC        6       /* v2.72：SET_SECURITY pre-op */

/*--------------------------------------------------------------------------
  v2.48：落盘现场（drv_trace.txt）
  --------------------------------------------------------------------------
  上一轮把"兜异常"做完了，但兜不兜得住只有在真机上跑才知道，而真机一崩就
  什么也看不到。这一层解决的问题是：**机器死了也能知道死在哪一步**。

  做法与安全性：
    · 用内核句柄 + 计数器写一行文本，不经文件层判定——我们自己这条 I/O 的
      RequestorMode 是 KernelMode，SbgCanInspect 第一个判断就把它放行，
      所以写 trace 既不会递归进判定，也不会改变任何拦截结果。
    · IRQL != PASSIVE 直接不写（ZwWriteFile 的要求），所以 handler 里绝不调它。
    · 限流：前 4000 行全记，之后每 64 行记一行，避免把磁盘写满。
    · 位置：C:\SbgData\drv_trace.txt（目录不存在会先建，建不出来就自动关闭追踪）
  --------------------------------------------------------------------------*/
static HANDLE          gTraceFile = NULL;
static volatile LONG   gTraceOn = 0;
static volatile LONG   gTraceLines = 0;
static ULONGLONG       gTraceStart = 0;
/* v2.50：这里原来是 KSPIN_LOCK。自旋锁把 IRQL 抬到 DISPATCH_LEVEL，而
   ZwWriteFile 要求 PASSIVE_LEVEL —— 在持锁状态下写文件是违规调用，
   等于自己造了一个"偶发 IRQL 违例"的雷（对照表见审计意见第 1 条）。
   改成 ERESOURCE：它在 PASSIVE_LEVEL 上做串行化，不改变 IRQL，
   既保证"一行不被打断"，又不违反文件 I/O 的运行级别约束。 */
static ERESOURCE       gTraceRes;
static volatile LONG   gSubsys = SBG_SUBSYS_FILE | SBG_SUBSYS_REG;   /* v2.48 子系统开关 */

static VOID SbgTraceInit(VOID)
{
    UNICODE_STRING      p, dir;
    OBJECT_ATTRIBUTES   oa;
    IO_STATUS_BLOCK     iosb;
    HANDLE              h = NULL;

    RtlInitUnicodeString(&dir, L"\\??\\C:\\SbgData");
    InitializeObjectAttributes(&oa, &dir, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NT_SUCCESS(ZwCreateFile(&h, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &iosb, NULL,
                                FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                FILE_OPEN_IF, FILE_DIRECTORY_FILE, NULL, 0)) && h) {
        ZwClose(h);
    }
    /* 用户态可能正在读这个文件，所以用覆盖 + 共享读写；打不开就静默关闭追踪 */
    RtlInitUnicodeString(&p, L"\\??\\C:\\SbgData\\drv_trace.txt");
    InitializeObjectAttributes(&oa, &p, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NT_SUCCESS(ZwCreateFile(&gTraceFile, FILE_APPEND_DATA | SYNCHRONIZE,
                                &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OVERWRITE_IF,
                                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0))) {
        gTraceStart = KeQueryInterruptTime();
        InterlockedExchange(&gTraceOn, 1);
    } else {
        gTraceFile = NULL;
        InterlockedExchange(&gTraceOn, 0);
    }
}

/* 十进制转换：内核里连 ntstrsafe 的 printf 家族都会拉进 CRT 的
   __stdio_common_vswprintf（链接期 LNK2019），所以这里自己拼字符串。 */
static ULONG SbgAppendNum(_Out_writes_(Max) char* Dst, ULONG Max, ULONG Pos, ULONGLONG V)
{
    char  t[24];
    ULONG n = 0, i;
    do { t[n++] = (char)('0' + (int)(V % 10ULL)); V /= 10ULL; } while (V && n < ARRAYSIZE(t));
    for (i = 0; i < n && Pos < Max; i++) Dst[Pos++] = t[n - 1 - i];
    return Pos;
}

/* 一行：ms 进程 线程 标签 a b */
static VOID SbgTrace(_In_ PCSTR Tag, _In_ ULONG A, _In_ ULONG B)
{
    char            buf[160];
    ULONG           len = 0;
    IO_STATUS_BLOCK iosb;
    LONG            n;
    ULONGLONG       ms;

    if (InterlockedCompareExchange(&gTraceOn, 0, 0) == 0 || !gTraceFile) return;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    n = InterlockedIncrement(&gTraceLines);
    /* v2.82k（收尾）：N12 调试期的"全量落盘"已收回生产口径 1/64 采样。
       调试期的全开在测试机上一次开机就写出几十万行、几十 MB，把 C:\SbgData 撑起来，
       而且 trace 写入本身要走 ZwWriteFile，全开会实打实地拖慢开机。
       生产口径：前 4000 行全留（开机首次判定链最值得看），之后每 64 行留 1 行。 */
    if (n > 4000 && (n % 64) != 0) return;

    ms = (KeQueryInterruptTime() - gTraceStart) / 10000ULL;
    len = SbgAppendNum(buf, sizeof(buf) - 2, 0, ms);
    if (len < sizeof(buf) - 2) buf[len++] = ' ';
    if (len < sizeof(buf) - 2) buf[len++] = 'p';
    len = SbgAppendNum(buf, sizeof(buf) - 2, len, (ULONGLONG)(ULONG_PTR)PsGetCurrentProcessId());
    if (len < sizeof(buf) - 2) buf[len++] = ' ';
    if (len < sizeof(buf) - 2) buf[len++] = 't';
    len = SbgAppendNum(buf, sizeof(buf) - 2, len, (ULONGLONG)(ULONG_PTR)PsGetCurrentThreadId());
    if (len < sizeof(buf) - 2) buf[len++] = ' ';
    while (Tag && *Tag && len < sizeof(buf) - 2) buf[len++] = *Tag++;
    if (len < sizeof(buf) - 2) buf[len++] = ' ';
    len = SbgAppendNum(buf, sizeof(buf) - 2, len, A);
    if (len < sizeof(buf) - 2) buf[len++] = ' ';
    len = SbgAppendNum(buf, sizeof(buf) - 2, len, B);
    if (len < sizeof(buf) - 2) buf[len++] = '\r';
    if (len < sizeof(buf) - 2) buf[len++] = '\n';
    if (len == 0) return;

    /* 句柄是 FILE_APPEND_DATA（纯追加），偏移传 NULL = 无条件写到 EOF。
       串行化用 ERESOURCE（PASSIVE_LEVEL，不动 IRQL），配合上面的 IRQL 闸门，
       保证 ZwWriteFile 永远在 PASSIVE_LEVEL + 独占状态下执行。

       v2.53（E92）：Ex* 系列取 ERESOURCE 之前必须禁掉普通内核 APC
       （KeEnterCriticalRegion），否则线程在持锁期间被 APC 挂起会让其它持锁者死等；
       MSDN 对文件系统微过滤驱动给出的替代方案是 FltAcquireResourceExclusive /
       FltReleaseResource —— 这一对内部已经处理 APC，行为等价、更不容易漏。这里改用
       Flt 版本，避免"加锁忘了进临界区"这类漏项（Gemini 审计第 2 条）。 */
    FltAcquireResourceExclusive(&gTraceRes);
    if (gTraceFile && InterlockedCompareExchange(&gTraceOn, 0, 0) != 0) {
        (void)ZwWriteFile(gTraceFile, NULL, NULL, NULL, &iosb, buf, len, NULL, NULL);
    }
    FltReleaseResource(&gTraceRes);
}

/*------------------------------ 前向声明 ----------------------------------*/
/* 异常兜底：只做"记录 + 吃掉"，绝不在 handler 里碰任何来路不明的指针 */
static ULONG SbgFaultFilter(_In_ PEXCEPTION_POINTERS ep, _In_ ULONG Where)
{
    PEXCEPTION_RECORD r = ep->ExceptionRecord;
    LONG n;
    KIRQL irql;

    n = InterlockedIncrement(&gFaultCount);

    KeAcquireSpinLock(&gFaultLock, &irql);
    gFault.Count      = (ULONG)n;
    gFault.Code       = r->ExceptionCode;
    gFault.Address    = (ULONG64)(ULONG_PTR)r->ExceptionAddress;
    gFault.AccessType = (r->NumberParameters >= 2) ? (ULONG64)r->ExceptionInformation[0] : 0xFFFFFFFFull;
    gFault.FaultAddr  = (r->NumberParameters >= 2) ? (ULONG64)r->ExceptionInformation[1] : 0;
    gFault.Mode       = (ULONG)InterlockedCompareExchange(&gMode, 0, 0);
    gFault.Where      = Where;
    gFault.Pid        = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    KeQuerySystemTime((PLARGE_INTEGER)&gFault.TimeStamp);
    KeReleaseSpinLock(&gFaultLock, irql);

    return EXCEPTION_EXECUTE_HANDLER;
}

DRIVER_INITIALIZE DriverEntry;
static FLT_PREOP_CALLBACK_STATUS SbgPreCreate(PFLT_CALLBACK_DATA, PCFLT_RELATED_OBJECTS, PVOID*);
static FLT_PREOP_CALLBACK_STATUS SbgPreWrite(PFLT_CALLBACK_DATA, PCFLT_RELATED_OBJECTS, PVOID*);
static FLT_PREOP_CALLBACK_STATUS SbgPreSetInfo(PFLT_CALLBACK_DATA, PCFLT_RELATED_OBJECTS, PVOID*);
static FLT_PREOP_CALLBACK_STATUS SbgPreFsCtl(PFLT_CALLBACK_DATA, PCFLT_RELATED_OBJECTS, PVOID*);
static FLT_PREOP_CALLBACK_STATUS SbgPreSetSecurity(PFLT_CALLBACK_DATA, PCFLT_RELATED_OBJECTS, PVOID*);
static NTSTATUS SbgInstanceSetup(PCFLT_RELATED_OBJECTS, FLT_INSTANCE_SETUP_FLAGS, DEVICE_TYPE, FLT_FILESYSTEM_TYPE);
static NTSTATUS SbgUnload(FLT_FILTER_UNLOAD_FLAGS);
static NTSTATUS SbgCtlDispatch(PDEVICE_OBJECT, PIRP);
static VOID     SbgAuditEvent(_In_ PFLT_CALLBACK_DATA Data, _In_ struct _SBG_INFO* Info,
                              _In_ ULONG Operation, _In_ ULONG Extra);

static NTSTATUS FLTAPI SbgInsertIo(PFLT_CALLBACK_DATA_QUEUE, PFLT_CALLBACK_DATA, PVOID);
static VOID     FLTAPI SbgRemoveIo(PFLT_CALLBACK_DATA_QUEUE, PFLT_CALLBACK_DATA);
static PFLT_CALLBACK_DATA FLTAPI SbgPeekNextIo(PFLT_CALLBACK_DATA_QUEUE, PFLT_CALLBACK_DATA, PVOID);
static VOID     FLTAPI SbgAcquire(PFLT_CALLBACK_DATA_QUEUE, PKIRQL);
static VOID     FLTAPI SbgRelease(PFLT_CALLBACK_DATA_QUEUE, KIRQL);
static VOID     FLTAPI SbgCompleteCanceledIo(PFLT_CALLBACK_DATA_QUEUE, PFLT_CALLBACK_DATA);

/*============================== 字符串工具 ================================*/
static WCHAR SbgUp(WCHAR c) { return (c >= L'a' && c <= L'z') ? (WCHAR)(c - 32) : c; }

/* v2.50：把映像全路径归一成"卷内相对路径"，再做目录边界比较。
   旧实现是在整条路径里做子串搜索（SbgPathHas），于是
       C:\Tools\Windows\evil.exe
   会被判成"映像在 \Windows 内"，而 C:\Tools 通常不在保护范围里 —— 这意味着
   信任判定可以被"自己造一个叫 Windows 的目录"绕过（审计意见第 4 条）。
   现在先剥掉 \??\ 与卷设备名，只比较从卷根开始的路径，并且必须整段目录名相同。 */
static BOOLEAN SbgVolRel(_In_reads_(N) const WCHAR* P, ULONG N,
                         _Outptr_result_buffer_((*RelLen)) const WCHAR** Rel, _Out_ ULONG* RelLen)
{
    ULONG i = 0, j;

    *Rel = NULL; *RelLen = 0;
    if (!P || N == 0) return FALSE;

    if (N >= 4 && P[0] == L'\\' && P[1] == L'?' && P[2] == L'?' && P[3] == L'\\') i = 4;

    if (N >= i + 8 && P[i] == L'\\' && SbgUp(P[i + 1]) == L'D' && SbgUp(P[i + 2]) == L'E' &&
        SbgUp(P[i + 3]) == L'V' && SbgUp(P[i + 4]) == L'I' && SbgUp(P[i + 5]) == L'C' &&
        SbgUp(P[i + 6]) == L'E' && P[i + 7] == L'\\') {
        j = i + 8;
        while (j < N && P[j] != L'\\') j++;
        i = j;
    } else if (i + 1 < N && P[i + 1] == L':') {
        i += 2;
    } else if (i < N && P[i] != L'\\') {
        /* v2.51（E59）：`\??\Volume{GUID}\Windows\...`、`\??\HarddiskVolume3\...` 这类
           "设备名不带 \Device\ 前缀"的形态。旧逻辑这里会直接 return FALSE，于是
           SbgRelativePath 给出 RelLen=0，而 SbgInfoSkippable 对 RelLen==0 是**放行** ——
           等于换一种路径写法就能绕过只读保护。这里统一"跳过第一个非反斜杠段"，
           再要求后面是反斜杠开始的卷内路径。 */
        if (!(N >= 4 && P[0] == L'\\' && P[1] == L'?' && P[2] == L'?' && P[3] == L'\\'))
            return FALSE;   /* 只对这种 \??\ 形式放宽，别的怪形态仍然拒绝 */
        j = i;
        while (j < N && P[j] != L'\\') j++;
        if (j >= N) return FALSE;
        i = j;
    }

    if (i >= N || P[i] != L'\\') return FALSE;
    *Rel = P + i;
    *RelLen = N - i;
    return TRUE;
}

/* "\Device\HarddiskVolume3\Windows\System32\x.dll" -> "\Windows\System32\x.dll"
   v2.51：改成复用 SbgVolRel，顺带支持 \??\C:\...、\Device\Volume{GUID}\...
   这些形态；旧实现只认"数到第 3 个反斜杠"，形态一变就抽不出来（RelLen=0），
   而 RelLen==0 会让 SbgInfoSkippable 直接放行，等于绕过保护。 */
static VOID SbgRelativePath(_In_ PCUNICODE_STRING Full, _Out_ PWSTR* Rel, _Out_ PUSHORT RelLen)
{
    const WCHAR* r = NULL;
    ULONG rl = 0, n;

    *Rel = NULL; *RelLen = 0;
    if (!Full || !Full->Buffer || Full->Length < 6 * sizeof(WCHAR)) return;

    n = (ULONG)(Full->Length / sizeof(WCHAR));
    if (SbgVolRel(Full->Buffer, n, &r, &rl) && rl > 0 && rl <= 0xFFFF) {
        *Rel = (PWSTR)r;
        *RelLen = (USHORT)rl;
    }
}

static BOOLEAN SbgPrefixMatch(_In_reads_(PathLen) const WCHAR* Path, USHORT PathLen,
                              _In_reads_(PreLen) const WCHAR* Pre, USHORT PreLen)
{
    USHORT i;
    if (!Path || !Pre || PreLen == 0 || PathLen < PreLen) return FALSE;
    for (i = 0; i < PreLen; i++) {
        if (SbgUp(Path[i]) != SbgUp(Pre[i])) return FALSE;
    }
    if (PathLen == PreLen) return TRUE;
    return (Path[PreLen] == L'\\');
}

/* 纯前缀比较：不要求前缀后面是反斜杠，用于 MsiWerCrashmetadata-<n> 这类带后缀的文件名 */
static BOOLEAN SbgStarts(_In_reads_(Len) const WCHAR* Path, USHORT Len,
                         _In_ PCWSTR Pre, USHORT PreLen)
{
    USHORT i;
    if (!Path || !Pre || PreLen == 0 || Len < PreLen) return FALSE;
    for (i = 0; i < PreLen; i++) {
        if (SbgUp(Path[i]) != SbgUp(Pre[i])) return FALSE;
    }
    return TRUE;
}

static BOOLEAN SbgContains(_In_reads_(Len) const WCHAR* Path, USHORT Len, _In_ PCWSTR Needle, USHORT NeedleLen)
{
    USHORT i, j;
    if (Len < NeedleLen || NeedleLen == 0) return FALSE;
    for (i = 0; i + NeedleLen <= Len; i++) {
        for (j = 0; j < NeedleLen; j++) {
            if (SbgUp(Path[i + j]) != SbgUp(Needle[j])) break;
        }
        if (j == NeedleLen) return TRUE;
    }
    return FALSE;
}

static BOOLEAN SbgEndsWith(_In_reads_(Len) const WCHAR* Path, USHORT Len, _In_ PCWSTR Tail, USHORT TailLen)
{
    USHORT i;
    if (Len < TailLen) return FALSE;
    for (i = 0; i < TailLen; i++) {
        if (SbgUp(Path[Len - TailLen + i]) != SbgUp(Tail[i])) return FALSE;
    }
    return TRUE;
}

#define SBG_HAS(p, l, lit)  SbgContains((p), (l), (lit), SBG_PLEN(lit))
/* ⚠ 这三个宏的第三个参数 lit **只允许写字面量**：
   SBG_PLEN(s) = sizeof(s)/sizeof(WCHAR)-1，传指针变量时 sizeof 得到的是指针大小
   （x64 上 8 字节）→ 长度被算成 3，前缀比较静默失效、永远不命中。
   v2.80a（D5 返工，VM 实测 2026-12-27）就栽在这上面：用 kNoAskDeny[i] 传进去，
   编译零告警、运行时毫无反应。要用变量请直接调 SbgPrefixMatch / SbgStarts /
   SbgEndsWith 并自己传 wcslen。 */
#define SBG_PRE(p, l, lit)  SbgPrefixMatch((p), (l), (lit), SBG_PLEN(lit))
#define SBG_TAIL(p, l, lit) SbgEndsWith((p), (l), (lit), SBG_PLEN(lit))
#define SBG_START(p, l, lit) SbgStarts((p), (l), (lit), SBG_PLEN(lit))

/* 全局强制放行清单：命中即过，绝不挂起 */
static BOOLEAN SbgIsExempt(_In_reads_(Len) const WCHAR* Rel, USHORT Len)
{
    /* 注册表 hive —— 拦了必蓝屏/起不来。
       这几个文件是内核直接映射的 hive（SAM/SYSTEM/SOFTWARE/SECURITY），写入方是
       System(pid 4) 与 Registry 线程，本来就在放行名单里；但 hive 的日志文件
       （*.LOG1/2）与 RegBack 备份由内核按自己的节奏刷，拦下来的收益远小于
       "注册表半写坏 = 直接开不了机"的代价，所以整棵 config 保持豁免。 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\config")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\SysWOW64\\config")) return TRUE;

    /* 日志、SRUM、WMI 日志（写入量大、且都是运行时可再生状态） */
    if (SBG_HAS(Rel, Len, L"\\Logs\\")) return TRUE;
    if (SBG_HAS(Rel, Len, L"\\LogFiles\\")) return TRUE;
    if (SBG_HAS(Rel, Len, L"\\wbem\\Logs")) return TRUE;
    /* 常写型系统数据库：拦了会把 WMI / 计划任务 / DPAPI 拖死，属于"基线"之外的运行时状态 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\wbem\\Repository")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\Tasks")) return TRUE;
    /* 组策略：gpupdate / 域策略下发会重写 registry.pol 与 GPT.ini，拦了会让策略更新失败 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\GroupPolicy")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\GroupPolicyUsers")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\SysWOW64\\GroupPolicy")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\Microsoft\\Protect")) return TRUE;
    /* 机器级证书/密钥容器：新建 TLS 证书、IIS/服务自签、RDP 证书都会往里写。
       这里放的是"这台机器的身份状态"，不是系统二进制。 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\Microsoft\\Crypto\\RSA\\MachineKeys")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\Microsoft\\Crypto\\Certificates")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\SMI")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\MsDtc")) return TRUE;
    /* v2.35：catroot / catroot2（签名目录库）与 winevt（事件日志）不再豁免。
       它们的写入方是 cryptsvc / EventLog 服务（都跑在 \Windows 的 svchost 里，
       签名可信、本来就被放行），第三方改这两处只有坏处：换掉目录库就能让
       签名校验失灵，清掉事件日志就能抹掉痕迹。 */
    /* 激活/许可服务(SPP)运行时库：gpupdate、更新扫描、心跳都会写 store\2.0\data.dat，拦了会卡激活 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\spp")) return TRUE;
    /* 性能/诊断跟踪(WDI)运行时状态 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\WDI")) return TRUE;
    /* WMI 性能适配器(WmiApSrv)运行时产物：开机就跑，写 WmiApRpl_new.h 等 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\wbem\\Performance")) return TRUE;
    /* 打印池、SRUM、日志目录本身（容器目录不拦，内部子路径由上面的 HAS 规则覆盖） */
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\spool")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\sru")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\LogFiles")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\Logs")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\DriverStore\\Temp")) return TRUE;
    if (SBG_HAS(Rel, Len, L"\\spool\\")) return TRUE;
    if (SBG_HAS(Rel, Len, L"\\sru\\")) return TRUE;
    if (SBG_HAS(Rel, Len, L"\\NtmsData")) return TRUE;

    /* 临时目录 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\Temp")) return TRUE;
    if (SBG_HAS(Rel, Len, L"\\Temp\\")) return TRUE;

    /* Windows Installer(MSI) 运行时元数据与暂存文件：会在 System32 根目录落下
       MsiWerCrashmetadata-<n>、Msi*.tmp、_MSI*.tmp。实测安装 Tailscale / VMware 驱动时
       这类写入被挂起，30s 后超时拒绝，安装器直接回滚，属于必须放行的安装基础设施。 */
    if (SBG_START(Rel, Len, L"\\Windows\\System32\\MsiWerCrashmetadata")) return TRUE;
    if (SBG_START(Rel, Len, L"\\Windows\\SysWOW64\\MsiWerCrashmetadata")) return TRUE;
    if (SBG_START(Rel, Len, L"\\Windows\\System32\\_MSI") && SBG_TAIL(Rel, Len, L".tmp")) return TRUE;
    if (SBG_START(Rel, Len, L"\\Windows\\SysWOW64\\_MSI") && SBG_TAIL(Rel, Len, L".tmp")) return TRUE;
    if (SBG_START(Rel, Len, L"\\Windows\\System32\\Msi") && SBG_TAIL(Rel, Len, L".tmp")) return TRUE;
    if (SBG_START(Rel, Len, L"\\Windows\\SysWOW64\\Msi") && SBG_TAIL(Rel, Len, L".tmp")) return TRUE;

    /*========================================================================
      v2.14：保护范围从 9 条窄目录扩到 \Windows 与 \Program Files 整树之后，
      下面这些位置必须始终可写。它们不是"系统二进制"，而是 Windows 运行时
      自己就要反复写入的可变区；漏一条就会当场表现为更新失败、激活失败、
      打印不了、WMI 起不来，甚至开不了机。判断标准只有一条：
      **这个目录里的内容是"状态"而不是"程序"。**
    ========================================================================*/
    /* v2.74k：catroot2 里唯一的"状态"文件 dberr.txt（CryptSvc 的数据库错误日志）。
       catroot2 本体仍然受保护（换掉目录库就能让签名校验失灵），但这一个文件是纯日志：
       测试机上豆包自检 aha_doctor.exe 反复想写它、被我们连续拒绝、日志刷成一片，
       既没有安全收益，还让真实告警被噪声淹没。 */
    if (SBG_TAIL(Rel, Len, L"\\Windows\\System32\\catroot2\\dberr.txt")) return TRUE;
    /* v2.74k：无线/有线 GPO 策略落点（微软写筛选器排除项文档里点名的必备可写目录）。
       gpupdate 把策略推到这两处，拦了就是"组策略更新失败"，而组策略是运维/加固的入口。 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\wlansvc\\Policies")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\dot2svc\\Policies")) return TRUE;
    /* COM+ 崩溃转储目录：只有 .dmp，属于诊断状态 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\Com\\dmp")) return TRUE;
    if (SBG_TAIL(Rel, Len, L"\\Windows\\System32\\DtcInstall.log")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\SoftwareDistribution")) return TRUE;  /* WU 下载/暂存 */
    /* 实测发现：mspaint 一启动就写 \Windows\debug\WIA\wiatrace.log，系统里这类
       "调试/追踪日志" 全在 debug 下面，属于状态而不是程序 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\debug")) return TRUE;
    /* 驱动安装时 setupapi 会写自己的日志，拦了会让安装器误判成"安装失败" */
    if (SBG_PRE(Rel, Len, L"\\Windows\\INF\\setupapi")) return TRUE;
    /* v2.71（C3）：\Windows\INF\WmiApRpl 是 WMI 绩效库的**运行时生成区**：
       WmiApSrv.exe / WMIADAP.exe 每次开机（或计数器变化时）都会在
       \Windows\INF\WmiApRpl\ 下重建 WmiApRpl.ini / .h，并且是用"先建新文件再改名覆盖"
       的方式落盘。测试机日志实测每开一次机就被我们拒一次：
         [拒绝] 改名 C:\Windows\System32\wbem\WmiApSrv.exe :: \Windows\INF\WmiApRpl\WmiApRpl.ini
       后果是性能计数器重建失败、事件日志刷 1001/2004 报错。
       这里只豁免这个**状态目录**，.inf/.dll 之类载荷仍会被 SbgExecExt 挡回（见
       SbgExemptAllows），\Windows\INF 下真正的驱动 inf（oem*.inf）一个字没放松。 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\INF\\WmiApRpl")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\Prefetch")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\Installer")) return TRUE;             /* MSI 缓存，拦了装不了任何东西 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\Panther")) return TRUE;               /* 安装/升级日志 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\SystemTemp")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\Minidump")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\LiveKernelReports")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\CSC")) return TRUE;                   /* 脱机文件缓存 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\ServiceProfiles")) return TRUE;       /* 服务账户配置/网络缓存 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\ServiceState")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\Registration")) return TRUE;          /* COM+ 运行期登记 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\assembly")) return TRUE;              /* Fusion 原生映像缓存 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\Microsoft.NET")) return TRUE;         /* ASP.NET 临时编译 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\NetworkList")) return TRUE; /* 网络配置文件 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\restore")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\sysprep")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\WinBioDatabase")) return TRUE;
    /* v2.53（E94）：原来这里又写了一遍 \Windows\System32\MsDtc（大小写变体），
       和上面 479 行那条完全重复——同一函数里的死代码，删掉免得以后改一处漏一处。 */
    if (SBG_TAIL(Rel, Len, L"\\Windows\\MEMORY.DMP")) return TRUE;
    /* 游戏/应用被官方允许改写的目录（ModifiableWindowsApps 是给 Mod 用的） */
    if (SBG_PRE(Rel, Len, L"\\Program Files\\ModifiableWindowsApps")) return TRUE;

    /* 用户与程序数据。ProgramData 是第三方软件的主落点（浏览器、游戏平台、数据库），
       整体只读会让它们当场写失败，所以仍然豁免；但 Defender 那棵子树例外——
       否则"保护 Windows Defender 配置目录"这条策略会被上一条豁免直接吃掉。 */
    if (SBG_PRE(Rel, Len, L"\\Users")) return TRUE;
    if (SBG_PRE(Rel, Len, L"\\ProgramData")) {
        if (SBG_PRE(Rel, Len, L"\\ProgramData\\Microsoft\\Windows Defender")) return FALSE;
        return TRUE;
    }

    /* 根目录系统文件 */
    if (SBG_TAIL(Rel, Len, L"\\pagefile.sys")) return TRUE;
    if (SBG_TAIL(Rel, Len, L"\\hiberfil.sys")) return TRUE;
    if (SBG_TAIL(Rel, Len, L"\\swapfile.sys")) return TRUE;
    if (SBG_TAIL(Rel, Len, L"\\DumpStack.log.tmp")) return TRUE;

    /* v2.30：\Program Files 与 \Program Files (x86) 整树纳入只读（含 Common Files）。
       以前这里豁免了整个 Program Files，只留 Microsoft Shared 受保护，原因是怕第三方
       自更新被拦；但整树口径下这就是一个大洞——实测未签名程序往 Program Files 根写
       zz_pf.txt 直接成功。现在按用户口径"全部纳入防护"处理：
         · 微软签名的安装/维护宿主（TrustedInstaller、msiexec 服务端）照旧放行
         · 第三方软件要改自己的目录，得先开维护窗口 —— 与 macOS SSV 一致
       注意：不能再写成 return TRUE，否则这一段等于把 Program Files 全部豁免掉。 */

    /* 其他系统保留区。v2.33 起 \Recovery 与 \System Volume Information 不再豁免：
       还原点被删、启动修复分区被改，都是"系统基线"被动过的实锤，交给策略层保护。 */
    if (SBG_PRE(Rel, Len, L"\\$Extend")) return TRUE;

    return FALSE;
}

/* v2.82（G6）：命中"已重定向前缀"就算放行（见 gRedirOk 的长注释）。
   按路径分量匹配（SbgPrefixMatch 要求边界正好落在分隔符上），
   所以 \Windows\System32\catroot2 不会把 catroot2b 之类兄弟目录带进来。 */
static BOOLEAN SbgRedirectedPrefix(_In_reads_(Len) const WCHAR* Rel, USHORT Len)
{
    ULONG i;
    if (!Rel || !Len) return FALSE;
    for (i = 0; i < (ULONG)SBG_MAX_REDIRECT; i++) {
        if (!gRedirOk[i].Used) continue;
        if (SbgPrefixMatch(Rel, Len, gRedirOk[i].Text, gRedirOk[i].Length)) return TRUE;
    }
    return FALSE;
}

/*============================================================================
  v2.52（E91）：豁免区的"可执行载荷"再收紧一层
  ----------------------------------------------------------------------------
  v2.14 把 \Windows 整树纳入只读时，为了让系统跑得起来，留了一批"状态目录"
  豁免（\Windows\Temp、Prefetch、Logs、SoftwareDistribution、System32\Tasks、
  System32\config、System32\spool、Microsoft.NET、assembly …）。
  豁免的本意是"这些目录里是可再生状态"，但 2026-12-26 在 Win10 19045 上实测，
  一支完全未签名的进程往这些目录里造文件**全部成功**，其中几条可直接当
  持久化 / 劫持载荷：
      \Windows\System32\Tasks\x.xml   计划任务植入
      \Windows\System32\config\x      丢进 hive 目录
      \Windows\System32\spool\drivers .dll 打印驱动劫持
      \Windows\Temp\*.dll、\Windows\Microsoft.NET\...\*.dll  .NET/Temp DLL 劫持
  所以把豁免拆成两层：
      · 状态文件（.log/.etl/.pf/.tmp/.dat/.spl …）→ 继续豁免
      · 可执行/脚本/签名材料（.exe/.dll/.sys/.ps1/.cat/.inf …）→ 不再豁免，
        回到受保护流程由封章判定处理（微软签名的系统宿主照常放行）
      · Tasks / config 两棵子树：任何文件都不豁免（写它们的 hive / 任务宿主
        是 System、Registry、taskhostw 之前的 svchost，全在 critical/可信表里）
  只对 \Windows 与 \Program Files 生效；\Users、\ProgramData 仍按原样豁免，
  否则会拦掉用户自己下载的 exe。
============================================================================*/
static BOOLEAN SbgExecExt(_In_reads_(Len) const WCHAR* Rel, USHORT Len)
{
    static const PCWSTR kBad[] = {
        L".exe", L".dll", L".sys", L".drv", L".ocx", L".cpl", L".scr", L".com",
        L".pif", L".msi", L".msp", L".mst", L".ps1", L".psm1", L".psd1",
        L".bat", L".cmd", L".vbs", L".vbe", L".js", L".jse", L".wsf", L".wsh",
        L".hta", L".jar", L".py", L".pyw", L".pyd", L".lnk", L".inf", L".reg",
        L".cat", L".cer", L".pfx", L".efi", L".clb", L".msc", L".sct",
        L".ax", L".tsp", L".acm", L".rll"
    };
    ULONG i;
    if (!Rel || Len < 4) return FALSE;
    for (i = 0; i < ARRAYSIZE(kBad); i++) {
        if (SbgEndsWith(Rel, Len, kBad[i], (USHORT)wcslen(kBad[i]))) return TRUE;
    }
    return FALSE;
}

/* 返回 TRUE 表示"按原来的豁免语义直接放行"；FALSE 表示该请求要继续走保护判定。
   注意：老代码里所有 SbgIsExempt(...) 的调用点，凡是决定"放行"的都应该换成这个。 */
static BOOLEAN SbgExemptAllows(_In_reads_(Len) const WCHAR* Rel, USHORT Len)
{
    if (!SbgIsExempt(Rel, Len)) return FALSE;

    /* v2.80（实测漏洞，P0）：可执行载荷判定提到**所有分支之前**。
       实测（VM，2026-12-27，密封态）：未签名/借壳请求者往
       \Windows\Temp\sbg_k2b.exe、\Windows\Temp\sbg_k2c.dll 直接写文件，
       全部成功且日志无任何拒绝记录 —— 说明请求走的是"豁免放行"。
       v2.52 只把 exec 收紧写在函数末尾，任何一条前面的分支（Tasks 之外）先 return TRUE
       就会把载荷一起放行；顺序上多一个分支就等于多一个洞。
       这里改成：只要落在 \Windows / \Program Files 两棵树里，先看扩展名，
       命中可执行/脚本/签名材料就一律回到保护流程，后面的"状态区豁免"不再有机会放它。 */
    if (SBG_PRE(Rel, Len, L"\\Windows") ||
        SBG_PRE(Rel, Len, L"\\Program Files") ||
        SBG_PRE(Rel, Len, L"\\Program Files (x86)")) {
        if (SbgExecExt(Rel, Len)) return FALSE;
    }

    /* 只在两个系统树里收紧 */
    if (!(SBG_PRE(Rel, Len, L"\\Windows") ||
          SBG_PRE(Rel, Len, L"\\Program Files") ||
          SBG_PRE(Rel, Len, L"\\Program Files (x86)")))
        return TRUE;

    /* 任务计划与注册表 hive 目录：无扩展名也会被利用，整棵不再豁免 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\Tasks") ||
        SBG_PRE(Rel, Len, L"\\Windows\\SysWOW64\\Tasks"))
        return FALSE;

    /* v2.71（C2）：config\systemprofile 是 **SYSTEM 账户的用户目录**
       （Desktop / AppData / Local\Temp / Documents…），不是 hive 本身。
       旧规则把 \Windows\System32\config 整棵设成"连无扩展名文件也不许写"，
       结果把 SYSTEM 自己的用户目录也一起冻住了：实测测试机上 provtool.exe
       （Windows 预配工具，微软签名）在
       \Windows\System32\config\systemprofile\AppData\Local\{GUID}
       上改名被"密封模式直接拒绝"连打 6 次/秒，IE/Edge 缓存、.NET 临时目录、
       证书/凭据缓存同理都会失败。这里按"状态可写、载荷不可写"处理：
       仍然禁止往里放可执行载荷（下面 SbgExecExt 会把 .exe/.dll/.ps1 … 挡回去），
       但普通数据文件放行。hive 目录本身（config\SYSTEM、config\SAM …）不动。 */
    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\config\\systemprofile") ||
        SBG_PRE(Rel, Len, L"\\Windows\\SysWOW64\\config\\systemprofile"))
        return !SbgExecExt(Rel, Len);

    if (SBG_PRE(Rel, Len, L"\\Windows\\System32\\config") ||
        SBG_PRE(Rel, Len, L"\\Windows\\SysWOW64\\config"))
        return FALSE;

    if (SbgExecExt(Rel, Len)) return FALSE;

    return TRUE;
}

static BOOLEAN SbgIsProtected(_In_reads_(Len) const WCHAR* Rel, USHORT Len);

/* v2.82a（重启后实测，VM 2026-12-29 早上）：改名的"目的地"解析失败时，
   先看信息缓冲里那个名字本身能不能认出保护区，不依赖 FltGetDestinationFileNameInformation。
   起因：v2.82 的 G3 把"目的地解析失败"一律 fail-closed，结果开机后 msedge.exe
   在自己用户目录里做 LevelDB/缓存改名（CURRENT、LOG.old 这一族），
   每次都解析失败 → 6 分钟拒了 3.4 万次（实测约 94 次/秒），
   浏览器自己的存储被反复打断。防护对象是"把内容弄进 \Windows 的那一次改名"，
   不是整个系统的每一次改名。
   这里只做"文本层"判断，并且只在 RootDirectory 为空（绝对路径）时用：
     · FileName 形如 \??\C:\Windows\System32\x 或 \Device\HarddiskVolumeN\Windows\...
     · 从每一个反斜杠位置起，用同一套 SbgIsProtected 判前缀（大小写不敏感、要求边界）
   相对名字（RootDirectory != NULL）无法在文本层拼出全路径，交给源路径判定。
   误判方向是"多拒"而不是"少拒"：只有名字里真的出现受保护前缀才会命中。 */
static BOOLEAN SbgDestAbsoluteNameProtected(_In_ PFLT_CALLBACK_DATA Data, _In_ ULONG cls,
                                            _Out_opt_ PBOOLEAN Decided)
{
    PUCHAR buf;
    ULONG len, nameLen, off, hdrOff = 0, n, i;
    HANDLE root;
    PWSTR name;

    if (Decided) *Decided = FALSE;
    /* v2.82i：Ex 版不再加 sizeof(ULONG)。实测证据：加 4 之后把名字头两个字符
       "\?"（0x3F005C=4128860）读成了 FileNameLength，Ex 类改名的目的地永远解析不出。
       Win10 RS1 起内核 FILE_RENAME_INFORMATION 已并入 Flags 联合体
       （Flags@0 / RootDirectory@8 / FileNameLength@16 / FileName@20），
       与 FILE_RENAME_INFORMATION_EX 完全同构，偏移一致。 */
    if (cls != FileRenameInformation && cls != FileRenameInformationEx &&
        cls != FileLinkInformation && cls != FileLinkInformationEx) return FALSE;

    off = hdrOff + FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
    buf = (PUCHAR)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    len = Data->Iopb->Parameters.SetFileInformation.Length;
    if (!buf || len < off) return FALSE;

    root = *(HANDLE*)(buf + hdrOff + FIELD_OFFSET(FILE_RENAME_INFORMATION, RootDirectory));
    nameLen = *(ULONG*)(buf + hdrOff + FIELD_OFFSET(FILE_RENAME_INFORMATION, FileNameLength));
    name = (PWSTR)(buf + off);
    if (root != NULL) return FALSE;                       /* 相对句柄：文本层拼不出全路径 */
    if (nameLen == 0 || (nameLen & 1) || len < off + nameLen) return FALSE;

    /* v2.82h（N12 误拒收口）：绝对名的文本层结论是**可信的正反两面**——
       扫完所有 '\' 起点都没有受保护前缀，就意味着"目的地确实不在保护区"，
       这条结论可以直接回传给调用点把 DestKnown 置真。
       起因（实测 2828，测试机 07:59）：Doubao.exe 在自己 profile 里改名
       ahanet\local_prefs.json 一族被拒 —— FltGetDestinationFileNameInformation
       对这类改名失败、RootDirectory 又是 NULL（绝对名），调用点于是按
       "目的地判不出来" fail-closed 拒掉。 */
    if (Decided) *Decided = TRUE;
    n = nameLen / 2;
    if (n > 520) n = 520;                                 /* 与 SBG_MAX_PATH 同量级，够用 */
    for (i = 0; i < n; i++) {
        if (name[i] == L'\\' && (n - i) >= 2 &&
            SbgIsProtected(name + i, (USHORT)(n - i))) return TRUE;
    }
    return FALSE;
}

static BOOLEAN SbgIsProtected(_In_reads_(Len) const WCHAR* Rel, USHORT Len)
{
    ULONG i;

    /* v2.33：卷根下的单个条目（bootmgr、BOOTNXT、boot.ini、Boot、Recovery、
       System Volume Information、EFI、inetpub …）不挂在任何受保护前缀之下，
       但它们全是"开机链 / 还原 / 引导配置"，被改就是起不来。
       这里统一处理：卷根下直接一个名字的条目，一律只读。
       目录本身（如 \Windows）同样命中——对它改名/删除当然也该拦。 */
    if (Len >= 2 && Rel[0] == L'\\') {
        USHORT k = 1;
        while (k < Len && Rel[k] != L'\\') k++;
        if (k >= Len) return TRUE;
    }

    for (i = 0; i < SBG_MAX_PATHS; i++) {
        if (!gProtect[i].Used) continue;
        if (Len == gProtect[i].Length) continue;   /* 目录本身不算，只保护其下内容 */
        if (SbgPrefixMatch(Rel, Len, gProtect[i].Text, gProtect[i].Length)) return TRUE;
    }
    return FALSE;
}

/* v2.74t：引导区在密封态"零豁免"。
   起因（用户 2026-12-27 要求）：引导链原来只防第三方。写入者只要是可信表里的
   微软签名官方工具（bcdedit、bcdboot 之类），照样被放行——等于"官方工具被滥用"
   这条路没堵。现在改成：密封模式下引导区拦一切写入，不分官方与第三方；
   要改就切审批/维护模式。
   覆盖范围（卷内相对路径，大小写不敏感，要求分隔符边界）：
     \BOOT、\EFI、\RECOVERY、\SYSTEM VOLUME INFORMATION、\WINDOWS\BOOT 整棵子树；
     卷根引导文件：\BOOTMGR、\BOOTNXT、\BOOT.INI、\BOOTEX.LOG。
   明确的边界（不要假装能防）：磁盘引导扇区 / MBR / GPT 头的**裸扇区写入**走的是
   存储栈（\\.\PhysicalDriveN、卷裸写），minifilter 位于文件系统栈，收不到这类 IRP；
   微软文档说明这类访问由存储栈与卷锁机制约束（Restricted Direct Disk Access）。
   要覆盖它得另写磁盘下层过滤驱动，不在本轮范围。 */
static const PCWSTR kBootZone[] = {
    L"\\BOOT",
    L"\\EFI",
    L"\\RECOVERY",
    /* v2.74x：\System Volume Information 从引导区移出（见下方说明）。
       实测（VM，2026-12-27，重启后开机窗口）：SearchIndexer.exe 一次开机写它
       31 次（含 \System Volume Information\tracking.log 3 次由 svchost 触发），
       全被零豁免拦掉 → 31 条拒绝日志 + 31 次系统通知，用户会以为软件在乱咬。
       SVI 里放的是 VSS 快照、索引 tracking、USN 日志，不是引导配置；
       把它留在引导区零豁免，收益极低、噪声极高。
       它仍在 path= 保护列表里（普通保护区），走"微软/厂商签名放行"——
       第三方照样写不进，系统组件维护还原点/索引不受影响。 */
    L"\\WINDOWS\\BOOT",
    L"\\BOOTMGR",
    L"\\BOOTNXT",
    L"\\BOOT.INI",
    L"\\BOOTEX.LOG",
};

static BOOLEAN SbgBootZone(_In_reads_(Len) const WCHAR* Rel, USHORT Len)
{
    ULONG i;

    if (!Rel || Len < 2 || Rel[0] != L'\\') return FALSE;
    /* v2.74u：\Boot\BCD 及其日志是**注册表 hive 文件**，落盘由注册表懒写线程完成。
       在文件层拒绝它，等于让 hive flush 失败——理论上能把 BCD 写坏、机器起不来。
       所以文件层明确排除 BCD 家族，引导配置改由注册表层（BCD00000000 hive）零豁免接管。
       见 SbgRegBootZone。 */
    {
        static const WCHAR kBcdFamily[] = L"\\BOOT\\BCD";
        USHORT n = (USHORT)(ARRAYSIZE(kBcdFamily) - 1), k;
        if (Len >= n) {
            for (k = 0; k < n; k++) {
                if (SbgUp(Rel[k]) != kBcdFamily[k]) break;
            }
            if (k == n) return FALSE;   /* \Boot\BCD / BCD.LOG / BCD-Template 全交给注册表层 */
        }
    }
    for (i = 0; i < ARRAYSIZE(kBootZone); i++) {
        PCWSTR p = kBootZone[i];
        USHORT n = 0, k;
        while (p[n]) n++;
        if (Len < n) continue;
        for (k = 0; k < n; k++) {
            if (SbgUp(Rel[k]) != p[k]) break;
        }
        if (k != n) continue;
        if (Len == n || Rel[n] == L'\\') return TRUE;
    }
    return FALSE;
}

/* 卷内相对路径是否落在 \Windows 之下（大小写不敏感，要求分隔符边界）。
   用来区分"WinSxS 投影到 System32 的正常硬链接"和"从用户目录把内容种进系统目录"。 */
static BOOLEAN SbgRelUnderWinDir(_In_ PCWSTR Rel, _In_ USHORT Len)
{
    static const WCHAR pre[] = L"\\WINDOWS\\";
    ULONG i;

    if (!Rel || Len <= 8) return FALSE;      /* 至少 \WINDOWS\x */
    if (Rel[0] != L'\\') return FALSE;
    for (i = 0; i < 8; i++) {
        WCHAR c = Rel[i];
        if (c >= L'a' && c <= L'z') c = (WCHAR)(c - (L'a' - L'A'));
        if (c != pre[i]) return FALSE;
    }
    return (Rel[8] == L'\\');
}

/* v2.82k：为拒绝日志取“目的地”的绝对路径。
   起源：改名类拒绝只带源路径，日志里写着 `[拒绝] 改名 SbgCli.exe :: \Users\...\a.txt`，
   而在密封态被拒的真实理由是目的地落在 \Windows\System32 里。取证时看到源路径，
   很容易判成误拦（本轮之前已经两次被这样带偏）。
   口径：
     · 只处理改名/建链这几个类（其它类没有目的地可言）；
     · 目的地自带绝对路径（以 \ 或驱动盘符开头）才回传，避免拼出半截名字；
     · 带 RootDirectory 的相对名（原生 NtSetInformationFile + 父目录句柄，2829 实测过这条
       攻击面）走 FltGetDestinationFileNameInformation 还原；只在**拒绝路径**上做这件
       额外 I/O，正常放行的请求一律不碰，所以不会拖慢热路径。 */
static BOOLEAN SbgDestLogPath(_In_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                             _In_ ULONG cls, _Out_writes_(cch) PWSTR Out, _In_ ULONG cch)
{
    PUCHAR buf;
    ULONG  len, nameLen, off;
    HANDLE root;
    PWSTR  name;

    if (!Out || cch == 0) return FALSE;
    Out[0] = L'\0';
    if (cls != FileRenameInformation && cls != FileRenameInformationEx &&
        cls != FileLinkInformation && cls != FileLinkInformationEx) return FALSE;

    off = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
    buf = (PUCHAR)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    len = Data->Iopb->Parameters.SetFileInformation.Length;
    if (!buf || len < off) return FALSE;
    root = *(HANDLE*)(buf + FIELD_OFFSET(FILE_RENAME_INFORMATION, RootDirectory));
    nameLen = *(ULONG*)(buf + FIELD_OFFSET(FILE_RENAME_INFORMATION, FileNameLength));
    name = (PWSTR)(buf + off);
    if (nameLen < 2 || (nameLen & 1) || nameLen > 0xFFFE || len < off + nameLen) return FALSE;

    if (root != NULL) {
        /* v2.82k：根句柄 + 相对名的形态，交给 FLTMGR 自己还原成规范化名字，
           再抽成卷内相对路径（`\Windows\System32\x`）。失败就老实返回 FALSE。 */
        PFLT_FILE_NAME_INFORMATION dni = NULL;
        NTSTATUS st;
        if (!FltObjects || !FltObjects->Instance) return FALSE;
        st = FltGetDestinationFileNameInformation(FltObjects->Instance, FltObjects->FileObject,
                                                  root, name, nameLen,
                                                  FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &dni);
        if (!NT_SUCCESS(st) || !dni) {
            SbgTrace("DLPATH", (ULONG)st, nameLen);
            return FALSE;
        }
        {
            PWSTR rel = NULL;
            USHORT rl = 0;
            SbgRelativePath(&dni->Name, &rel, &rl);
            if (rel && rl > 0) RtlStringCchCopyNW(Out, cch, rel, rl);
        }
        FltReleaseFileNameInformation(dni);
        return Out[0] != L'\0';
    }
    if (nameLen < 6) return FALSE;

    /* 形态必须是绝对：`\??\C:\...` / `\\?\C:\...` / `C:\...` / `\Windows\...`
       前两种把前缀剥掉再抄；其余原样抄。 */
    {
        ULONG i = 0, start = 0;
        if (nameLen >= 8 && name[0] == L'\\' && name[1] == L'?' && name[2] == L'?' && name[3] == L'\\') start = 4;
        else if (nameLen >= 8 && name[0] == L'\\' && name[1] == L'\\' && name[2] == L'?' && name[3] == L'\\') start = 4;
        if (nameLen - start * 2 < 4) return FALSE;
        if (name[start] != L'\\' && !(name[start + 1] == L':')) return FALSE;
        for (i = start; i * 2 < nameLen && (i - start) + 1 < cch; i++) Out[i - start] = name[i];
        Out[(i - start) < cch ? (i - start) : (cch - 1)] = L'\0';
    }
    return Out[0] != L'\0';
}

/* 目的地是否落在保护区：改名和硬链接的“新名字”藏在 InfoBuffer 里，
   文件对象自己的路径还是老路径（通常就在用户可写目录）。
   不单独解析这一份，mklink /H C:\Windows\System32\x.dll <用户目录>\a.dll
   这类攻击就能在保护目录里凭空造出一个受控文件。 */
static BOOLEAN SbgDestProtected(_In_ PFLT_CALLBACK_DATA Data,
                                _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                _In_ ULONG cls,
                                _Out_opt_ PBOOLEAN DestExempt,
                                _Out_opt_ PBOOLEAN DestUnknown,
                                _Out_opt_ PBOOLEAN DestKnown)
{
    /* v2.82d（N12 第二刀）：再加一个"目的地**确实判出来了**"的正向结论。
       起因（实测，构建戳 2823）：Move-Item / cmd move 把文件搬进 System32 仍然成功。
       因为本函数有一条静默失败路径 —— 解析"成功"但 SbgRelativePath 抽不出卷内相对名
       （rel == NULL / rl == 0）时，既不置 DestUnknown、也不置 hit，
       调用点看到"不未知、不受保护"就当用户区内部改名放行。
       现在把"解析成功且拿到相对名"这件事显式回传 DestKnown；
       调用点的判据从"是否未知"改成"是否已知不受保护"，任何没被判明的目的地
       在密封态一律拒。 */
    /* v2.74n：多回一个"目的地本身在豁免区里"的结论。
       起因是实测误拦（测试机 SbgService.log，开机后 09:26:35 / 09:27:17）：
         [拒绝] 改名  C:\Windows\System32\wbem\WmiApSrv.exe :: \Windows\INF\WmiApRpl\WmiApRpl.ini
       WMI 绩效库重建时会把 WmiApRpl.ini 在自己目录里改名替换，源、目的地**都**在
       \Windows\INF\WmiApRpl（v2.71 已定为运行时状态区）里，本该一路放行。
       老代码只算了"目的地是否受保护"（FALSE），随后按 info->Rel（源路径）走
       SbgInfoSkippable；一旦那条链上任何一环把请求带进 SbgSealedVerdict，
       裁决看的就只剩"请求者是谁"，跟目标是豁免目录这件事没关系了，
       于是 WmiApSrv 一过开机 60 秒窗口就被判拒。
       这里把"目的地豁免"单独回传，让调用点能直接认下"豁免区内部改名"。 */
    if (DestExempt) *DestExempt = FALSE;
    if (DestUnknown) *DestUnknown = FALSE;
    PUCHAR buf;
    ULONG len, nameLen, off, hdrOff = 0;
    HANDLE root;
    PWSTR name;
    PFLT_FILE_NAME_INFORMATION ni = NULL;
    BOOLEAN hit = FALSE;
    BOOLEAN destKnownFlag = FALSE;   /* v2.82f：调试用，和出参 DestKnown 同步 */
    NTSTATUS st;

    /* v2.82（G3）：原来把这两个偏移写死成 8/16/20；现在一律用
       FILE_RENAME_INFORMATION 自带的字段偏移，不再做任何手工平移。
    v2.82i：Ex 版不再加 sizeof(ULONG)。实测证据：加 4 之后把名字头两个字符
       "\?"（0x3F005C=4128860）读成了 FileNameLength，Ex 类改名的目的地永远解析不出。
       Win10 RS1 起内核 FILE_RENAME_INFORMATION 已并入 Flags 联合体
       （Flags@0 / RootDirectory@8 / FileNameLength@16 / FileName@20），
       与 FILE_RENAME_INFORMATION_EX 完全同构，偏移一致。 */
    off = hdrOff + FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
    if (cls != FileRenameInformation && cls != FileRenameInformationEx &&
        cls != FileLinkInformation && cls != FileLinkInformationEx) return FALSE;

    /* v2.82e（N12）：DestKnown 只在"确实是改名/建链"这一类里复位，
       且必须放在上面的 class 闸之后 —— 否则删除/截断/改属性请求也会被
       清成"目的地未判明"，把调用点带进密封态直接拒的分支。 */
    if (DestKnown) *DestKnown = FALSE;

    buf = (PUCHAR)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    len = Data->Iopb->Parameters.SetFileInformation.Length;
    /* v2.82（G3）：解析不出来**不等于"目的地不受保护"**。
       旧代码所有失败分支都 return FALSE，调用点拿到 FALSE 就按"目的地没问题"
       继续走 Skippable → 放行。攻击者只要构造一个我们解析不了的信息缓冲，
       就把"目的地是否在保护区"这道闸整个短路。现在失败一律回传 DestUnknown，
       由调用点按"目的地未知"处理（密封态直接拒，审批态才排队）。 */
    if (!buf || len < off) { if (DestUnknown) *DestUnknown = TRUE; return FALSE; }
    root = *(HANDLE*)(buf + hdrOff + FIELD_OFFSET(FILE_RENAME_INFORMATION, RootDirectory));
    nameLen = *(ULONG*)(buf + hdrOff + FIELD_OFFSET(FILE_RENAME_INFORMATION, FileNameLength));
    name = (PWSTR)(buf + off);
    if (nameLen == 0 || (nameLen & 1) || nameLen > 0xFFFE || len < off + nameLen) {
        if (DestUnknown) *DestUnknown = TRUE;
        return FALSE;
    }

    st = FltGetDestinationFileNameInformation(FltObjects->Instance, FltObjects->FileObject,
                                              root, name, nameLen,
                                              FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &ni);
    if (!NT_SUCCESS(st) || !ni) {
        SbgTrace("DFAIL", (ULONG)st, nameLen);      /* v2.82e 调试：目的地名解析失败 */
        if (DestUnknown) *DestUnknown = TRUE;
        return FALSE;
    }

    /* v2.51（E15）：这里原来又手写了一遍"跳过 \Device\<卷名>，取第二个反斜杠"。
       和 E02 同一个毛病：名字形态一变就抽不出来，等于硬链接/改名直接放行。
       统一改用 SbgRelativePath（内部走 SbgVolRel）。 */
    {
        PWSTR rel = NULL;
        USHORT rl = 0;
        SbgRelativePath(&ni->Name, &rel, &rl);
        if (rel && rl > 0) {
            destKnownFlag = TRUE;
            if (DestKnown) *DestKnown = TRUE;         /* v2.82d：目的地判明了 */
            if (SbgExemptAllows(rel, rl)) {
                if (DestExempt) *DestExempt = TRUE;
            } else if (SbgIsProtected(rel, rl)) {
                hit = TRUE;
            }
        }
        SbgTrace("DNAME", (ULONG)rl, (ULONG)ni->Name.Length);   /* v2.82e 调试 */
    }
    FltReleaseFileNameInformation(ni);

    /* v2.51（E83）：硬链接的另一个方向。上面只管"链接名落在保护区"，
       可反过来做同样致命：mklink /H C:\Users\u\evil.dll C:\Windows\System32\x.dll
       —— 源文件在保护区、链接名在用户目录。之后攻击者写那个链接名，FLT 拿到的
       规范化路径是用户目录，内容是系统文件本身，只读保护等于没设。
       所以建链接时源文件在保护区也一并拒掉。 */
    if (!hit && (cls == FileLinkInformation || cls == FileLinkInformationEx)) {
        PFLT_FILE_NAME_INFORMATION src = NULL;
        if (NT_SUCCESS(FltGetFileNameInformationUnsafe(Data->Iopb->TargetFileObject,
                                                       Data->Iopb->TargetInstance,
                                                       FLT_FILE_NAME_NORMALIZED |
                                                       FLT_FILE_NAME_QUERY_DEFAULT, &src)) && src) {
            PWSTR rel = NULL;
            USHORT rl = 0;
            SbgRelativePath(&src->Name, &rel, &rl);
            if (rel && rl > 0 && !SbgExemptAllows(rel, rl) && SbgIsProtected(rel, rl)) hit = TRUE;
            FltReleaseFileNameInformation(src);
        }
    }
    SbgTrace("DEND", ((hit ? 1ul : 0ul) | (destKnownFlag ? 2ul : 0ul)),
             (ULONG)(ULONG_PTR)PsGetCurrentProcessId());   /* v2.82f 调试 */
    return hit;
}

/* v2.82b（N12，实测绕过的正面修复）：把"目的父目录句柄 + 相对目的名"拼成全路径再判保护区。

   实测绕过（VM 2026-12-29 07:40，构建戳 2822）：
     Move-Item C:\Users\Administrator\sbgtest\mv1.txt C:\Windows\System32\sbg_mv.txt  → 成功
     cmd move /y 同一路径 → 成功（rc=0）
     Move-Item <用户区目录> C:\Windows\System32\sbg_dir1 → 成功
   结果：未签名的 pwsh 在 System32 里凭空种出文件/目录（可继续往 DLL 预加载、服务映像劫持走）。
   drv_trace 证据：同一时刻只有一条 `DESUNK_PASS`，说明走了 v2.82a 那条
   "目的地解析失败 + 源不在保护区 → 当作都在用户区，放行"的旁路。

   原因：跨目录改名走 NtSetInformationFile(FileRenameInformation)，目的名是
   **相对目的父目录句柄的短名**（RootDirectory != NULL，FileName = "x.dll"）。
   这种形态下 FltGetDestinationFileNameInformation 实测返回失败 →
   SbgDestProtected 只能回 "目的地未知"；而 SbgDestAbsoluteNameProtected 在
   RootDirectory != NULL 时按设计直接放弃（文本层拼不出全路径）。

   这里补一条独立解析，不依赖 FltGetDestinationFileNameInformation：
     ① ObReferenceObjectByHandle(RootDirectory) 拿目的父目录的 FILE_OBJECT；
     ② FltGetFileNameInformationUnsafe 取它的规范化名（\Device\HarddiskVolumeN\Windows\System32）；
     ③ SbgRelativePath 转成卷内相对路径，拼上 FileName；
     ④ 用同一套 SbgIsProtected / SbgBootZone 判前缀（有豁免区则放行）。
   解析成功 *Resolved = TRUE；失败保持 FALSE，由调用点在密封态按只读介质拒。
   只在前述 FltGetDestinationFileNameInformation 已经失败时才调用，正常路径零开销。 */
static BOOLEAN SbgDestViaRootHandle(_In_ PFLT_CALLBACK_DATA Data,
                                    _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                    _In_ ULONG cls,
                                    _Out_ PBOOLEAN Resolved)
{
    PUCHAR buf;
    ULONG len, nameLen, off, hdrOff = 0, i, nc;
    HANDLE root;
    PWSTR name;
    PVOID obj = NULL;
    PFILE_OBJECT dirFo = NULL;
    PFLT_FILE_NAME_INFORMATION ni = NULL;
    PWSTR rel = NULL, full = NULL;
    USHORT rl = 0;
    NTSTATUS st;
    BOOLEAN hit = FALSE;

    *Resolved = FALSE;
    /* v2.82i：Ex 版不再加 sizeof(ULONG)。实测证据：加 4 之后把名字头两个字符
       "\?"（0x3F005C=4128860）读成了 FileNameLength，Ex 类改名的目的地永远解析不出。
       Win10 RS1 起内核 FILE_RENAME_INFORMATION 已并入 Flags 联合体
       （Flags@0 / RootDirectory@8 / FileNameLength@16 / FileName@20），
       与 FILE_RENAME_INFORMATION_EX 完全同构，偏移一致。 */
    if (cls != FileRenameInformation && cls != FileRenameInformationEx &&
        cls != FileLinkInformation && cls != FileLinkInformationEx) return FALSE;
    if (KeGetCurrentIrql() > APC_LEVEL) return FALSE;

    off = hdrOff + FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
    buf = (PUCHAR)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    len = Data->Iopb->Parameters.SetFileInformation.Length;
    if (!buf || len < off) { SbgTrace("RFAIL", 1, len); return FALSE; }

    root = *(HANDLE*)(buf + hdrOff + FIELD_OFFSET(FILE_RENAME_INFORMATION, RootDirectory));
    nameLen = *(ULONG*)(buf + hdrOff + FIELD_OFFSET(FILE_RENAME_INFORMATION, FileNameLength));
    name = (PWSTR)(buf + off);
    if (root == NULL) { SbgTrace("RFAIL", 2, nameLen); return FALSE; }   /* 绝对名：交给 SbgDestAbsoluteNameProtected */
    if (nameLen == 0 || (nameLen & 1) || nameLen > 0xFFFE || len < off + nameLen) { SbgTrace("RFAIL", 3, nameLen); return FALSE; }

    st = ObReferenceObjectByHandle(root, FILE_READ_ATTRIBUTES, *IoFileObjectType,
                                  UserMode, &obj, NULL);
    if (!NT_SUCCESS(st) || !obj) { SbgTrace("RFAIL", 4, (ULONG)st); return FALSE; }
    dirFo = (PFILE_OBJECT)obj;

    st = FltGetFileNameInformationUnsafe(dirFo, FltObjects->Instance,
                                         FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                                         &ni);
    if (!NT_SUCCESS(st) || !ni) {
        ObDereferenceObject(dirFo);
        SbgTrace("RFAIL", 5, (ULONG)st);
        return FALSE;
    }

    SbgRelativePath(&ni->Name, &rel, &rl);
    if (!rel || rl == 0 || rl >= (SBG_MAX_PATH - 2)) {
        SbgTrace("RFAIL", 6, (ULONG)ni->Name.Length);
        FltReleaseFileNameInformation(ni);
        ObDereferenceObject(dirFo);
        return FALSE;
    }

    nc = nameLen / sizeof(WCHAR);
    if (nc > (SBG_MAX_PATH - 2)) nc = SBG_MAX_PATH - 2;
    full = (PWSTR)ExAllocatePoolWithTag(NonPagedPool,
                                        (rl + 2 + nc + 1) * sizeof(WCHAR), SBG_POOL_TAG);
    if (!full) {
        FltReleaseFileNameInformation(ni);
        ObDereferenceObject(dirFo);
        return FALSE;
    }

    for (i = 0; i < rl; i++) full[i] = rel[i];
    if (full[rl - 1] != L'\\') full[rl++] = L'\\';
    for (i = 0; i < nc; i++) {
        WCHAR c = name[i];
        if (c == L'/' && i == 0) continue;                /* 不会出现，防御一下 */
        full[rl + i] = c;
    }
    rl = (USHORT)(rl + nc);
    full[rl] = L'\0';

    if (SbgExemptAllows(full, rl)) hit = FALSE;           /* 目的地在运行时豁免区：不算 */
    else if (SbgBootZone(full, rl)) hit = TRUE;           /* 引导区：密封态零豁免，同一口径 */
    else if (SbgIsProtected(full, rl)) hit = TRUE;

    *Resolved = TRUE;
    SbgTrace(hit ? "ROOTHIT" : "ROOTPASS", rl, (ULONG)(ULONG_PTR)PsGetCurrentProcessId());

    ExFreePoolWithTag(full, SBG_POOL_TAG);
    FltReleaseFileNameInformation(ni);
    ObDereferenceObject(dirFo);
    return hit;
}

static BOOLEAN SbgProcessAllowed(_In_ ULONG Pid, _In_opt_ const WCHAR* Image)
{
    ULONG i, n;
    if (Pid == 0 || Pid == 4) return TRUE;
    n = (ULONG)gSessionPidCount;
    if (n > ARRAYSIZE(gSessionPids)) n = ARRAYSIZE(gSessionPids);
    for (i = 0; i < n; i++) {
        if (gSessionPids[i] != Pid) continue;
        /* v2.70（D01）：记过短名的，必须短名也对上才算同一条；
           空短名是老口径（CLI 只给了 pid），保持兼容。 */
        if (!gSessionPidName[i][0]) return TRUE;
        if (Image && Image[0] && _wcsicmp(gSessionPidName[i], Image) == 0) return TRUE;
    }
    return FALSE;
}

/* v2.70（D02）：gImageWhitelist 存的是完整路径（C:\Windows\...），而调用点
   送进来的 Info->Image 只是 EPROCESS 里的 15 字符短名，前缀匹配永远为假 ——
   也就是说"按映像路径加白"这条在驱动侧是死条款，真正生效的是服务侧按完整路径
   的 InWhitelist()。这里不做"退化成按文件名匹配"的修补：那等于把 W01
   那个"同名即放行"的洞再开一遍。结论记入缺陷清单，等有完整路径来源再启用。 */

static BOOLEAN SbgImageAllowed(_In_ PUNICODE_STRING ImageName)
{
    ULONG i, n;
    if (!ImageName || !ImageName->Buffer) return FALSE;
    n = (ULONG)gImageWhitelistCount;
    if (n > SBG_MAX_WHITELIST) n = SBG_MAX_WHITELIST;
    for (i = 0; i < n; i++) {
        if (SbgPrefixMatch(ImageName->Buffer, (USHORT)(ImageName->Length / sizeof(WCHAR)),
                           gImageWhitelist[i], (USHORT)wcslen(gImageWhitelist[i]))) return TRUE;
    }
    return FALSE;
}

/* v2.71（C1）：这一条是本轮查出来最严重的洞，实测可复现。
   旧实现只拿 EPROCESS 里的**映像短名**去比对 kCrit 列表，命中就"整体跳过所有保护"
   （SbgInfoSkippable 的第一道闸）。实测：把任意未签名程序复制一份改名成 dwm.exe，
   放到 C:\\SbgData 下运行，写 C:\\Windows\\System32\\sbg68.txt 直接成功（密封态）。
   也就是说 "dwm.exe / explorer.exe / svchost.exe / ctfmon.exe …" 这些名字本身就是
   一张系统目录的万能通行证，和 v2.70 修的 W01（白名单存文件名）、D08（可信缓存键用
   短名）、D01（会话表只记 PID）是同一类错误：**把可伪造的名字当身份**。

   现在把名字和"它确实来自哪里"绑在一起：
     · System / Registry / MemCompression 是内核线程，没有用户态映像，名字来自
       内核自己的 EPROCESS 初始化，用户态程序无法冒充成它们 —— 仍按名字认；
     · 用户态系统宿主（smss/winlogon/svchost/explorer/…）必须同时满足
       "映像本体在 \\Windows 内"，而 \\Windows 已被本驱动整树设成只读，第三方
       塞不进自己的 exe（可写的 \\Windows\\Temp 等子树已在 SbgImageUnderWindows 里剔除）；
     · 安全守护进程（MsMpEng / MpDefenderCoreService）按 PPL 签名身份或
       Defender 自管目录认（PPL 进程取不到映像路径，只能这样认）；
     · 本产品自己的 SbgService/SbgPanel 必须在产品目录里（SbgSelfImage）。 */
/* 这几条判定定义在后面（注册表区），这里先声明，避免"名字即身份"的修补依赖定义顺序 */
static BOOLEAN SbgImageUnderWindows(_In_ PEPROCESS proc);
static BOOLEAN SbgKernelGuardImage(_In_ PEPROCESS proc);
static BOOLEAN SbgMgmtImage(_In_ PEPROCESS proc);
static BOOLEAN SbgSelfImage(_In_ PEPROCESS proc);

static BOOLEAN SbgKernelThreadName(_In_reads_(n) const WCHAR* Name, USHORT n)
{
    if (n == 6 && _wcsnicmp(Name, L"System", 6) == 0) return TRUE;
    if (n == 8 && _wcsnicmp(Name, L"Registry", 8) == 0) return TRUE;
    if (n == 13 && _wcsnicmp(Name, L"MemCompression", 13) == 0) return TRUE;
    return FALSE;
}

static BOOLEAN SbgCriticalImage(_In_opt_ PUNICODE_STRING Image, _In_opt_ PEPROCESS Proc)
{
    static const PCWSTR kCritUser[] = {
        L"smss.exe", L"wininit.exe", L"csrss.exe", L"winlogon.exe", L"services.exe",
        L"lsass.exe", L"svchost.exe", L"TrustedInstaller.exe", L"TiWorker.exe",
        L"WUDFHost.exe", L"dwm.exe", L"fontdrvhost.exe", L"ctfmon.exe", L"explorer.exe",
        L"Poqexec.exe", L"smartscreen.exe", L"SgrmBroker.exe", L"WmiPrvSE.exe"
    };
    static const PCWSTR kCritGuard[] = {
        L"MsMpEng.exe", L"MpDefenderCoreService.exe"
    };
    static const PCWSTR kCritSelf[] = {
        L"SbgService.exe", L"SbgPanel.exe"
    };
    WCHAR buf[SBG_MAX_PROC_PATH];
    ULONG i;
    USHORT n;
    BOOLEAN crit;                       /* v2.74j（A2）：是否 PASSIVE（能否取映像路径） */

    if (!Image || !Image->Buffer || Image->Length == 0) return TRUE;   /* 取不到名字的只会是内核线程 */
    n = (USHORT)(Image->Length / sizeof(WCHAR));
    if (n >= SBG_MAX_PROC_PATH) return TRUE;
    RtlZeroMemory(buf, sizeof(buf));
    RtlCopyMemory(buf, Image->Buffer, Image->Length);

    if (SbgKernelThreadName(buf, n)) return TRUE;

    /* v2.71（C1）：非 PASSIVE 时退回到"只认名字"的老行为。
       v2.74j（A2）：原来的 `IRQL != PASSIVE → return TRUE` 是**对任何映像都返回 TRUE**，
       等于"只要在 APC_LEVEL 进来，就一律当系统关键进程放行"。SbgCanInspect 已经把
       KernelMode 请求者和分页 IO 挡在外面，所以能走到这里的 APC_LEVEL 请求只可能是
       用户态发起——正常不存在的路径，放行没有任何理由。现在改成只按名字匹配
       （`crit` 为 FALSE 时跳过所有需要取映像路径的复核），名字对不上就返回 FALSE，
       交回后面的密封裁决。 */
    crit = (KeGetCurrentIrql() == PASSIVE_LEVEL);

    for (i = 0; i < ARRAYSIZE(kCritUser); i++) {
        if (SbgPrefixMatch(buf, n, kCritUser[i], (USHORT)wcslen(kCritUser[i]))) {
            if (!crit) return TRUE;          /* 非 PASSIVE：仅按名字认，不取路径 */
            /* 名字对上还不够：映像必须真的在 \Windows 里（第三方写不进去） */
            return (Proc && SbgImageUnderWindows(Proc)) ? TRUE : FALSE;
        }
    }
    for (i = 0; i < ARRAYSIZE(kCritGuard); i++) {
        if (SbgPrefixMatch(buf, n, kCritGuard[i], (USHORT)wcslen(kCritGuard[i]))) {
            if (!crit) return TRUE;
            return (Proc && (SbgKernelGuardImage(Proc) || SbgMgmtImage(Proc))) ? TRUE : FALSE;
        }
    }
    for (i = 0; i < ARRAYSIZE(kCritSelf); i++) {
        if (SbgPrefixMatch(buf, n, kCritSelf[i], (USHORT)wcslen(kCritSelf[i]))) {
            if (!crit) return TRUE;
            return (Proc && SbgSelfImage(Proc)) ? TRUE : FALSE;
        }
    }
    return FALSE;
}

/*============================== 事件环 ====================================*/
static VOID SbgPushEvent(_In_ PSBG_EVENT Ev)
{
    KIRQL irql;
    KeAcquireSpinLock(&gEventLock, &irql);
    if (((gEventHead + 1) % SBG_EVENT_RING) == gEventTail) {
        gEventTail = (gEventTail + 1) % SBG_EVENT_RING;   /* 丢弃最旧 */
    }
    gEventRing[gEventHead] = *Ev;
    gEventHead = (gEventHead + 1) % SBG_EVENT_RING;
    KeReleaseSpinLock(&gEventLock, irql);
}

static BOOLEAN SbgPopEvent(_Out_ PSBG_EVENT Ev)
{
    KIRQL irql;
    BOOLEAN ok = FALSE;
    KeAcquireSpinLock(&gEventLock, &irql);
    if (gEventTail != gEventHead) {
        *Ev = gEventRing[gEventTail];
        gEventTail = (gEventTail + 1) % SBG_EVENT_RING;
        ok = TRUE;
    }
    KeReleaseSpinLock(&gEventLock, irql);
    return ok;
}

/*============================== 待决链 ====================================*/
static VOID SbgAddPending(_In_ PSBG_PENDING Item)
{
    KIRQL irql;
    KeAcquireSpinLock(&gPendingLock, &irql);
    InsertTailList(&gPendingHead, &Item->Link);
    InterlockedIncrement(&gPendingCount);
    KeReleaseSpinLock(&gPendingLock, irql);
}

/* 调用者必须持有 gPendingLock */
static VOID SbgUnlinkPendingLocked(_In_ PSBG_PENDING Item)
{
    if (Item->Link.Flink == NULL) return;
    RemoveEntryList(&Item->Link);
    Item->Link.Flink = NULL;
    Item->Link.Blink = NULL;
    InterlockedDecrement(&gPendingCount);
}

static VOID SbgUnlinkPending(_In_ PSBG_PENDING Item)
{
    KIRQL irql;
    KeAcquireSpinLock(&gPendingLock, &irql);
    SbgUnlinkPendingLocked(Item);
    KeReleaseSpinLock(&gPendingLock, irql);
}

/* v2.51：把"找到 + 抢占 + 取字段"放进同一把锁。
   旧实现 SbgFindPending 返回裸指针，调用者解锁后才读 it->Pid / it->Path，
   而超时线程可能已经把它完成、进了回收链、随后被释放 —— 典型的 UAF 窗口。
   现在在这里就 CAS 抢占（State 0→1），并在锁内把判定要用的字段拷出来；
   并发方看到 State != 0 就会跳过，不会再完成第二次。 */
static PSBG_PENDING SbgClaimPending(_In_ ULONG64 Id, _Out_ PULONG Pid,
                                    _Out_writes_(Cch) PWSTR Path, _In_ ULONG Cch)
{
    KIRQL irql;
    PLIST_ENTRY e;
    PSBG_PENDING found = NULL;

    KeAcquireSpinLock(&gPendingLock, &irql);
    for (e = gPendingHead.Flink; e != &gPendingHead; e = e->Flink) {
        PSBG_PENDING it = CONTAINING_RECORD(e, SBG_PENDING, Link);
        if (it->Id == Id) {
            if (InterlockedCompareExchange(&it->State, 1, 0) == 0) {
                *Pid = it->Pid;
                RtlStringCchCopyW(Path, Cch, it->Path);
                found = it;
            }
            break;
        }
    }
    KeReleaseSpinLock(&gPendingLock, irql);
    return found;
}

/* 持锁快照：任何"遍历 + 回调"都必须先快照，避免持锁回调导致 ABBA 死锁 */
#define SBG_SNAP_MAX (SBG_MAX_PENDING + 64)
static ULONG SbgSnapshotPending(_Out_writes_(Max) PSBG_PENDING* Arr, _In_ ULONG Max)
{
    KIRQL irql;
    PLIST_ENTRY e;
    ULONG n = 0;

    KeAcquireSpinLock(&gPendingLock, &irql);
    for (e = gPendingHead.Flink; e != &gPendingHead && n < Max; e = e->Flink) {
        Arr[n++] = CONTAINING_RECORD(e, SBG_PENDING, Link);
    }
    KeReleaseSpinLock(&gPendingLock, irql);
    return n;
}

/* “刚批准过”的短时窗口：一次 echo > file 会拆成 CREATE + WRITE 两条请求，
   改名/写数据也会多条。批准一次后，同一 PID + 同一路径 5 秒内直接放行，
   否则用户要为一次操作点好几遍（体验上完全不可接受）。
   表是 NonPaged 静态数组，开机清零；不分配内存，卸载无需清理。 */
#define SBG_RECENT_MAX   48
#define SBG_RECENT_TICKS (5LL * 1000 * 1000 * 10)   /* 5 秒（100ns 单位） */

typedef struct _SBG_RECENT {
    ULONG   Pid;
    ULONG64 Expire;
    WCHAR   Path[SBG_MAX_PATH];
} SBG_RECENT;

static SBG_RECENT  gRecent[SBG_RECENT_MAX];
static LONG        gRecentNext = 0;
static KSPIN_LOCK  gRecentLock;

static VOID SbgRecentAdd(_In_ ULONG Pid, _In_ const WCHAR* Path)
{
    KIRQL irql;
    LONG i;

    if (!Path || !Path[0]) return;
    i = InterlockedIncrement(&gRecentNext) - 1;
    i %= SBG_RECENT_MAX;
    KeAcquireSpinLock(&gRecentLock, &irql);
    gRecent[i].Pid = Pid;
    gRecent[i].Expire = KeQueryInterruptTime() + SBG_RECENT_TICKS;
    RtlStringCchCopyW(gRecent[i].Path, SBG_MAX_PATH, Path);
    KeReleaseSpinLock(&gRecentLock, irql);
}

static BOOLEAN SbgRecentHit(_In_ ULONG Pid, _In_ const WCHAR* Path)
{
    KIRQL irql;
    ULONG i;
    BOOLEAN hit = FALSE;
    ULONG64 now;

    if (!Path || !Path[0]) return FALSE;
    now = KeQueryInterruptTime();

    KeAcquireSpinLock(&gRecentLock, &irql);
    for (i = 0; i < SBG_RECENT_MAX; i++) {
        if (gRecent[i].Pid != Pid) continue;
        if (gRecent[i].Expire < now) continue;
        if (_wcsicmp(gRecent[i].Path, Path) != 0) continue;
        hit = TRUE;
        break;
    }
    KeReleaseSpinLock(&gRecentLock, irql);
    return hit;
}

/* 只入回收链一次 */
static VOID SbgQueueReapOnce(_In_ PSBG_PENDING Item)
{
    KIRQL irql;
    Item->DoneTick = KeQueryInterruptTime();
    if (InterlockedExchange(&Item->ReapQueued, 1) != 0) return;
    KeAcquireSpinLock(&gReapLock, &irql);
    InsertTailList(&gReapHead, &Item->ReapLink);
    KeReleaseSpinLock(&gReapLock, irql);
}

/* 完成一个待决请求：Allow=TRUE 放行，FALSE 以 STATUS_ACCESS_DENIED 终止。
   Claimed=TRUE 表示调用者已经用 CAS 抢到 State（见 SbgClaimPending），
   这里不再重复抢占，否则会被自己的 State=1 挡回去。 */
static VOID SbgCompleteItemEx(_In_ PSBG_PENDING Item, BOOLEAN Allow, BOOLEAN Claimed)
{
    PFLT_CALLBACK_DATA cbd = NULL;

    if (!Claimed && InterlockedCompareExchange(&Item->State, 1, 0) != 0) return;  /* 已被取消/已决策 */

    cbd = FltCbdqRemoveIo(&Item->Inst->Queue, &Item->QueueCtx);
    if (cbd) {
        cbd->QueueContext[0] = NULL;
        if (Allow) {
            InterlockedIncrement(&gStatAllowed);
            FltCompletePendedPreOperation(cbd, FLT_PREOP_SUCCESS_NO_CALLBACK, NULL);
        } else {
            InterlockedIncrement(&gStatDenied);
            cbd->IoStatus.Status = STATUS_ACCESS_DENIED;
            cbd->IoStatus.Information = 0;
            FltCompletePendedPreOperation(cbd, FLT_PREOP_COMPLETE, NULL);
        }
    }
    SbgUnlinkPending(Item);
    SbgQueueReapOnce(Item);
}

static VOID SbgCompleteItem(_In_ PSBG_PENDING Item, BOOLEAN Allow)
{
    SbgCompleteItemEx(Item, Allow, FALSE);
}

/*============================== CBDQ 回调 =================================
  注意：下面四个回调全部在"队列锁已被持有"的前提下被调用，
  因此它们【不许】再获取 inst->Lock，也不许阻塞。                          */

static NTSTATUS FLTAPI SbgInsertIo(PFLT_CALLBACK_DATA_QUEUE Cbdq, PFLT_CALLBACK_DATA Cbd, PVOID InsertContext)
{
    PSBG_INSTANCE_CTX inst = CONTAINING_RECORD(Cbdq, SBG_INSTANCE_CTX, Queue);

    UNREFERENCED_PARAMETER(InsertContext);

    InsertTailList(&inst->QueueHead, &Cbd->QueueLinks);
    return STATUS_SUCCESS;
}

static VOID FLTAPI SbgRemoveIo(PFLT_CALLBACK_DATA_QUEUE Cbdq, PFLT_CALLBACK_DATA Cbd)
{
    UNREFERENCED_PARAMETER(Cbdq);
    if (Cbd) RemoveEntryList(&Cbd->QueueLinks);
}

static PFLT_CALLBACK_DATA FLTAPI SbgPeekNextIo(PFLT_CALLBACK_DATA_QUEUE Cbdq,
                                                PFLT_CALLBACK_DATA Cbd,
                                                PVOID PeekContext)
{
    PSBG_INSTANCE_CTX inst = CONTAINING_RECORD(Cbdq, SBG_INSTANCE_CTX, Queue);
    PLIST_ENTRY entry;

    UNREFERENCED_PARAMETER(PeekContext);

    entry = (Cbd == NULL) ? inst->QueueHead.Flink : Cbd->QueueLinks.Flink;
    if (entry == &inst->QueueHead) return NULL;
    return CONTAINING_RECORD(entry, FLT_CALLBACK_DATA, QueueLinks);
}

static VOID FLTAPI SbgAcquire(PFLT_CALLBACK_DATA_QUEUE Cbdq, PKIRQL Irql)
{
    PSBG_INSTANCE_CTX inst = CONTAINING_RECORD(Cbdq, SBG_INSTANCE_CTX, Queue);
    KeAcquireSpinLock(&inst->Lock, Irql);
}

static VOID FLTAPI SbgRelease(PFLT_CALLBACK_DATA_QUEUE Cbdq, KIRQL Irql)
{
    PSBG_INSTANCE_CTX inst = CONTAINING_RECORD(Cbdq, SBG_INSTANCE_CTX, Queue);
    KeReleaseSpinLock(&inst->Lock, Irql);
}

static VOID FLTAPI SbgCompleteCanceledIo(PFLT_CALLBACK_DATA_QUEUE Cbdq, PFLT_CALLBACK_DATA Cbd)
{
    PSBG_PENDING item;

    UNREFERENCED_PARAMETER(Cbdq);
    if (!Cbd) return;

    item = (PSBG_PENDING)Cbd->QueueContext[0];
    Cbd->QueueContext[0] = NULL;

    /* 无论我们的状态如何，这次 I/O 必须由我们完成，否则 IRP 悬空 */
    Cbd->IoStatus.Status = STATUS_CANCELLED;
    Cbd->IoStatus.Information = 0;
    FltCompletePendedPreOperation(Cbd, FLT_PREOP_COMPLETE, NULL);

    if (item) {
        InterlockedExchange(&item->State, 2);
        SbgUnlinkPending(item);
        InterlockedIncrement(&gStatDenied);
        SbgQueueReapOnce(item);
    }
}

/*============================== 扫描/超时/回收 =============================*/
static VOID SbgScanThreadProc(_In_ PVOID Context)
{
    LARGE_INTEGER tick;
    PSBG_PENDING snap[SBG_SNAP_MAX];

    UNREFERENCED_PARAMETER(Context);
    tick.QuadPart = -5000000LL;          /* 0.5s，相对时间 */

    while (InterlockedCompareExchange(&gUnloading, 0, 0) == 0) {
        ULONG n, k;
        ULONGLONG now;
        KIRQL irql;
        LIST_ENTRY local;
        LARGE_INTEGER wait;
        NTSTATUS st;

        /* 可被 unload 立刻唤醒 */
        wait = tick;
        st = KeWaitForSingleObject(&gScanStop, Executive, KernelMode, FALSE, &wait);
        if (st != STATUS_TIMEOUT) break;
        if (InterlockedCompareExchange(&gUnloading, 0, 0) != 0) break;

        now = KeQueryInterruptTime();

        /* v2.48 心跳：每 ~10 秒（20 × 0.5s）一行。万一还是蓝屏，
           这行就是"最后一次活着"的时刻，配合 DENY 行就能对上是谁触发的。 */
        {
            static volatile LONG hb = 0;
            if ((InterlockedIncrement(&hb) % 20) == 0) {
                SbgTrace("ALIVE",
                         (ULONG)InterlockedCompareExchange(&gStatIntercepted, 0, 0),
                         (ULONG)InterlockedCompareExchange(&gStatDenied, 0, 0));
            }
        }

        /* 1) 超时兜底：服务死了也不会挂死 I/O */
        n = SbgSnapshotPending(snap, SBG_SNAP_MAX);
        for (k = 0; k < n; k++) {
            PSBG_PENDING it = snap[k];
            if (it->State != 0) continue;
            if (now > it->EnqueueTick + (ULONG64)it->ExpireSeconds * 10000000ULL) {
                InterlockedIncrement(&gStatTimedOut);
                SbgCompleteItem(it, FALSE);
            }
        }

        /* 2) 延迟回收 */
        InitializeListHead(&local);
        KeAcquireSpinLock(&gReapLock, &irql);
        while (!IsListEmpty(&gReapHead)) {
            InsertTailList(&local, RemoveHeadList(&gReapHead));
        }
        KeReleaseSpinLock(&gReapLock, irql);

        while (!IsListEmpty(&local)) {
            PSBG_PENDING it = CONTAINING_RECORD(RemoveHeadList(&local), SBG_PENDING, ReapLink);
            if (now > it->DoneTick + SBG_REAP_DELAY) {
                ExFreePoolWithTag(it, SBG_POOL_TAG);
            } else {
                KIRQL i2;
                KeAcquireSpinLock(&gReapLock, &i2);
                InsertTailList(&gReapHead, &it->ReapLink);
                KeReleaseSpinLock(&gReapLock, i2);
            }
        }
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

/*============================== 请求信息 ==================================*/
typedef struct _SBG_INFO {
    WCHAR   Rel[SBG_MAX_PATH];
    USHORT  RelLen;
    WCHAR   Image[SBG_MAX_PROC_PATH];
    ULONG   Pid;
    ULONG   Tid;
    BOOLEAN Critical;
    /* v2.67（E120）：名字到底取到没有。
       RelLen==0 有两种完全不同的成因，旧代码不区分：
         · NameKnown=TRUE  —— 取到了名字，但它不是卷内路径（管道、设备、NPFS、
           非本驱动挂载的对象）。这类"写"跟文件保护无关，本来就该放行。
         · NameKnown=FALSE —— 两次名字查询全失败，我们对目标一无所知。
       后者是 SbgInfoSkippable 里"RelLen==0 直接放行"真正危险的那一半：
       换个能让名字查询失败的打开方式，就等于绕过只读语义。
       本轮先把它单列出来打 NAME0 痕迹做取证，判定口径留到有实测数据再收紧。 */
    BOOLEAN NameKnown;
    /* v2.82（G4）：名字从哪条通道来的。
         0 = 两条都没取到（NameKnown=FALSE）
         1 = 归一化名（FLT_FILE_NAME_NORMALIZED）—— 已解析重解析点/挂载点
         2 = 打开名（FLT_FILE_NAME_OPENED 回退）—— **保留联接之前的原始路径**
       这两种名字在"路径是否受保护"上会得出相反结论，混用就是误判源。
       旧代码只有一个 Rel 字段，来源信息在回退那一刻就丢了，事后无从判断
       某个拒绝到底是"真的写了系统目录"还是"写的是经联接重定向的同一位置"。 */
    UCHAR   NameSource;
} SBG_INFO, *PSBG_INFO;

static VOID SbgCollectInfo(_In_ PFLT_CALLBACK_DATA Data, _Out_ PSBG_INFO Info)
{
    PFLT_FILE_NAME_INFORMATION ni = NULL;
    PEPROCESS proc;
    PCHAR base;
    NTSTATUS st;
    UCHAR nameSrc = 0;              /* v2.82（G4）：名字来源三态，见 SBG_INFO.NameSource */

    RtlZeroMemory(Info, sizeof(*Info));
    Info->Pid = (ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data);
    Info->Tid = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();

    proc = FltGetRequestorProcess(Data);
    base = proc ? PsGetProcessImageFileName(proc) : NULL;
    if (base) {
        /* v2.47：EPROCESS->ImageFileName 是 CHAR[15]，**不保证有结束符**
           （15 字符的映像名就是满的）。以前走 RtlInitAnsiString + 转换，
           它会一路扫到 NUL 为止，等于读越界——读到什么全看后面的内存。
           这里按 15 字节硬边界逐个加宽，读多少由我们说了算。 */
        ULONG k = 0;
        while (k < 15 && base[k] != 0) { Info->Image[k] = (WCHAR)(UCHAR)base[k]; k++; }
        Info->Image[k] = L'\0';
    }

    st = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &ni);
    if (!NT_SUCCESS(st)) {
        /* v2.51：取不到归一化名时退一步用 OPENED 名再试一次。两者都能抽相对
           路径；多一层退路就少一次"名字抽不出来 → 直接放行"的机会。
           v2.82（G4）：但两者的**语义并不等价** —— 归一化名会把重解析点/挂载点
           解析成真实落点，打开名保留"用户用的那条路径"。回退成功时必须把这个
           事实记进 Info->NameSource，否则上层无从判断"这条路径是不是被联接
           重定向过的同一位置"，也就无法解释 catroot2 那类"目录已经搬到
           C:\SbgData、驱动却仍按 \Windows\System32\catroot2 判拒"的现场。 */
        ni = NULL;
        st = FltGetFileNameInformation(Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &ni);
        if (NT_SUCCESS(st) && ni) nameSrc = 2;
    } else {
        nameSrc = 1;
    }
    if (NT_SUCCESS(st) && ni) {
        PWSTR rel; USHORT relLen;
        Info->NameKnown = TRUE;      /* v2.67（E120）：名字拿到了，只是可能不是卷内路径 */
        Info->NameSource = nameSrc;
        SbgRelativePath(&ni->Name, &rel, &relLen);
        if (rel && relLen > 0 && relLen < SBG_MAX_PATH) {
            RtlCopyMemory(Info->Rel, rel, (SIZE_T)relLen * sizeof(WCHAR));
            Info->Rel[relLen] = L'\0';
            Info->RelLen = relLen;
            /* v2.82（G4）取证：回退到打开名时留痕；如果这条原路径正好是
               验签库（catroot2 / CatRoot），再单独打一条 CRT2O，用来确认
               CryptoAPI 的 0x13 到底发生在"名字回退"这一档上。 */
            if (nameSrc == 2) {
                SbgTrace("NSOPEN", (ULONG)relLen, Info->Pid);
                if (SBG_PRE(rel, relLen, L"\\Windows\\System32\\catroot2") ||
                    SBG_PRE(rel, relLen, L"\\Windows\\System32\\CatRoot")) {
                    SbgTrace("CRT2O", (ULONG)relLen, Info->Pid);
                }
            }
        }
        FltReleaseFileNameInformation(ni);
    }
}

/* v2.71（C1）：短名不再单独构成身份，判定要带上"这条请求是谁发的" */
static BOOLEAN SbgInfoSkippable(_In_ PFLT_CALLBACK_DATA Data, _In_ PSBG_INFO Info)
{
    UNICODE_STRING iname;

    /* v2.74j（A3）：RelLen == 0 有两种情况，不能混为一谈：
         · NameKnown = TRUE ：名字拿到了，只是不在受保护卷内 → 正常放行；
         · NameKnown = FALSE：归一化名和 OPENED 名**两次都失败**，我们根本不知道
           这次写的是哪里。原来它和上一种一样被白给放行（审计称之为"名称未知放行"）。
       这里先计数并把名字未知的请求打进 trace/share 统计，暴露面在 stats.NameUnknown
       里看得见；策略上仍放行（拒绝可能打断关机、卷卸载期的合法 IO），
       收紧与否等有实测数据再定（缺陷清单 v2.74j 的未收口项）。 */
    if (Info->RelLen == 0) {
        if (!Info->NameKnown) {
            InterlockedIncrement(&gStatNameUnknown);
            SbgTrace("NAMEUNK", (ULONG)Info->Pid, 0);
        }
        return TRUE;
    }
    /* v2.74t：引导区零豁免。密封态下连"本产品自身、可信表、豁免区、刚批准"
       都不看——四种放行口子全部在前面的 if 里，这里一次性短路掉。 */
    if (SbgBootZone(Info->Rel, Info->RelLen) &&
        InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_SEALED) {
        SbgTrace("BOOTZ", (ULONG)Info->Pid, (ULONG)Info->RelLen);
        return FALSE;
    }
    if (SbgProcessAllowed(Info->Pid, Info->Image)) {
        if (Info->RelLen && SBG_PRE(Info->Rel, Info->RelLen, L"\\Windows") &&
            SbgExecExt(Info->Rel, Info->RelLen))
            SbgTrace("S_PROC", (ULONG)Info->Pid, (ULONG)Info->RelLen);
        return TRUE;
    }

    RtlInitUnicodeString(&iname, Info->Image);
    if (SbgImageAllowed(&iname)) {
        if (Info->RelLen && SBG_PRE(Info->Rel, Info->RelLen, L"\\Windows") &&
            SbgExecExt(Info->Rel, Info->RelLen))
            SbgTrace("S_IMG", (ULONG)Info->Pid, (ULONG)Info->RelLen);
        return TRUE;
    }
    if (SbgCriticalImage(&iname, FltGetRequestorProcess(Data))) {
        if (Info->RelLen && SBG_PRE(Info->Rel, Info->RelLen, L"\\Windows") &&
            SbgExecExt(Info->Rel, Info->RelLen))
            SbgTrace("S_CRIT", (ULONG)Info->Pid, (ULONG)Info->RelLen);
        return TRUE;
    }

    if (SbgExemptAllows(Info->Rel, Info->RelLen)) {
        if (Info->RelLen && SBG_PRE(Info->Rel, Info->RelLen, L"\\Windows") &&
            SbgExecExt(Info->Rel, Info->RelLen))
            SbgTrace("S_EXEMPT", (ULONG)Info->Pid, (ULONG)Info->RelLen);
        return TRUE;
    }
    if (!SbgIsProtected(Info->Rel, Info->RelLen)) {
        if (Info->RelLen && SBG_PRE(Info->Rel, Info->RelLen, L"\\Windows") &&
            SbgExecExt(Info->Rel, Info->RelLen))
            SbgTrace("S_NOTPROT", (ULONG)Info->Pid, (ULONG)Info->RelLen);
        return TRUE;
    }
    /* 刚刚被批准过的同一 PID + 同一路径（一次操作拆出的后续请求） */
    if (SbgRecentHit(Info->Pid, Info->Rel)) {
        InterlockedIncrement(&gStatRecent);
        if (Info->RelLen && SBG_PRE(Info->Rel, Info->RelLen, L"\\Windows") &&
            SbgExecExt(Info->Rel, Info->RelLen))
            SbgTrace("S_RECENT", (ULONG)Info->Pid, (ULONG)Info->RelLen);
        return TRUE;
    }
    return FALSE;
}

/*============================== 密封模式 ==================================*/
static BOOLEAN SbgPidTrusted(_In_ ULONG Pid)
{
    LONG i, n;
    BOOLEAN hit = FALSE;
    KIRQL irql;
    LONGLONG created = 0;
    BOOLEAN haveNow = FALSE;

    n = InterlockedCompareExchange(&gTrustedCount, 0, 0);
    if (n <= 0) return FALSE;
    if (n > SBG_MAX_TRUSTED_PIDS) n = SBG_MAX_TRUSTED_PIDS;

    /* 只有"写入者就是当前进程"时我们才拿得到它的创建时间（回调上下文里它就是请求者）。
       其它情况（例如队列里的旧请求）退化为只比 PID。 */
    /* v2.74n：PsGetCurrentProcessId() 返回 HANDLE，把 ULONG 的 Pid 强转成 HANDLE 去比
       会走一次符号扩展（C4312）。PID 是 32 位量，两边都按 32 位比才对。 */
    if ((ULONG)(ULONG_PTR)PsGetCurrentProcessId() == Pid) {
        created = PsGetProcessCreateTimeQuadPart(PsGetCurrentProcess());
        haveNow = (created != 0);
    }

    KeAcquireSpinLock(&gTrustedLock, &irql);
    for (i = 0; i < n; i++) {
        if (gTrustedEnt[i].Pid != Pid) continue;
        /* v2.74k（A4）：服务给了创建时间、我们也拿得到当前进程的创建时间时，
           必须两者完全一致才算命中。PID 被复用但创建时间对不上 -> 不是同一个进程实例。 */
        if (haveNow && gTrustedEnt[i].CreateTime != 0 &&
            gTrustedEnt[i].CreateTime != (unsigned long long)created) {
            InterlockedIncrement(&gStatPidReuseMiss);
            continue;
        }
        hit = TRUE;
        break;
    }
    KeReleaseSpinLock(&gTrustedLock, irql);
    return hit;
}

/* 说明：v2.1 起不再按“令牌属主是不是 SYSTEM / TrustedInstaller”放行。
   PsExec -s、AdvancedRun /RunAs 8 这类工具能把任意第三方 exe 挂上 SYSTEM 甚至
   TrustedInstaller 令牌，按令牌放行等于给所有安装器开后门。
   现在只认“写入者镜像自身由可信发布者签名”，由服务算好后按 PID 下发（见 RefreshTrusted）。 */
/* 密封模式的裁决：0 = 不归密封管（继续原流程） 1 = 可信，直接放行 2 = 直接拒绝 */
#define SBG_SEAL_PASS     0
#define SBG_SEAL_ALLOW    1
#define SBG_SEAL_DENY     2

/* 被拒进程的短期记忆：同一 PID 在 5 秒内再想写，直接拒，不再进等待窗口。
   没有这张表时，一次数据拷贝里几十个写请求每个都要空等 1.4 秒。 */
#define SBG_DENY_SLOTS      256
#define SBG_DENY_TTL        50000000ULL     /* 5 秒，100ns 单位 */

typedef struct _SBG_DENY_ENTRY {
    ULONG   Pid;
    ULONG64 CreateTime;     /* v2.74m：进程创建时间，用来识别 PID 复用 */
    ULONG64 Tick;
} SBG_DENY_ENTRY;

static SBG_DENY_ENTRY gDenyCache[SBG_DENY_SLOTS];

/* v2.74m：这张表原来只比 PID。PID 是复用的——旧进程被判"5 秒内已知被拒"后退出，
   新进程恰好拿到同一个 PID，就会在完全没写任何东西的情况下被连拒 5 秒（fail-closed 的误伤）。
   A4 已经把 (PID, 创建时间) 作为可信表的稳定身份，这里用同一把尺子：
   同号不同代 = 缓存不命中，重走一次判定。 */
static BOOLEAN SbgDenyCached(_In_opt_ PEPROCESS proc, _In_ ULONG Pid)
{
    ULONG64 now = KeQueryInterruptTime();
    ULONG slot = Pid & (SBG_DENY_SLOTS - 1);

    if (gDenyCache[slot].Pid != Pid || gDenyCache[slot].Tick == 0) return FALSE;
    if ((now - gDenyCache[slot].Tick) >= SBG_DENY_TTL) return FALSE;
    if (proc && gDenyCache[slot].CreateTime != 0) {
        LONGLONG ct = PsGetProcessCreateTimeQuadPart(proc);
        if (ct > 0 && (ULONG64)ct != gDenyCache[slot].CreateTime) return FALSE;
    }
    return TRUE;
}

static VOID SbgDenyRemember(_In_opt_ PEPROCESS proc, _In_ ULONG Pid)
{
    ULONG slot = Pid & (SBG_DENY_SLOTS - 1);
    LONGLONG ct = proc ? PsGetProcessCreateTimeQuadPart(proc) : 0;

    /* v2.70（D06）：先写 PID、后写时间戳，中间加屏障。
       旧顺序反着来：读者可能看到"新的 Tick + 旧的 Pid"，若同一格里的旧 Pid
       恰好等于正在查询的 Pid，就会拿一条刚刷新的记录直接判"5 秒内已知被拒"，
       把一个无辜进程连拒 5 秒（日志上看就是莫名其妙的一串 DENY）。
       反过来写只会让读者看到"旧 Tick"，最坏是缓存不命中、重走一次判定，安全方向。
       v2.74m 把创建时间和 PID 一起放在屏障之前写，保证"同一条身份"整组可见。 */
    gDenyCache[slot].Pid = Pid;
    gDenyCache[slot].CreateTime = ct > 0 ? (ULONG64)ct : 0;
    KeMemoryBarrier();
    gDenyCache[slot].Tick = KeQueryInterruptTime();
}

static BOOLEAN SbgImageUnderWindows(_In_ PEPROCESS proc);   /* 前置声明：文件层判定要用 */
static BOOLEAN SbgShellProc(_In_ PEPROCESS proc);           /* 前置声明：借壳工具判定 */
static BOOLEAN SbgSelfImage(_In_ PEPROCESS proc);           /* 前置声明：本产品自身映像 */
static BOOLEAN SbgMgmtImage(_In_ PEPROCESS proc);           /* 前置声明：微软自管目录里的宿主 */
static BOOLEAN SbgKernelGuardImage(_In_ PEPROCESS proc);     /* 前置声明：PPL 安全守护进程（E115） */

static ULONG SbgSealedVerdict(_In_ PFLT_CALLBACK_DATA Data, _In_ PSBG_INFO Info)
{
    LARGE_INTEGER nowq;
    ULONG ageMs = 0xFFFFFFFFu;
    LONGLONG created = 0;
    PEPROCESS reqProc;

    if (InterlockedCompareExchange(&gMode, 0, 0) != SBG_MODE_SEALED) return SBG_SEAL_PASS;
    /* v2.74t：引导区在密封态绝对拒绝，且**排在"可信表还没下发就放行"的兜底之前**——
       否则开机最初那一两秒（表为空）正好是引导区最该防的窗口。 */
    if (SbgBootZone(Info->Rel, Info->RelLen)) {
        SbgTrace("BOOTZ", 0xB0070001u, Info->Pid);
        SbgDenyRemember(FltGetRequestorProcess(Data), Info->Pid);
        return SBG_SEAL_DENY;
    }
    /* v2.82（G6，方案 B）：已重定向前缀放行。排在引导区之后（引导区零豁免）、
       豁免之前——它们的性质不同：豁免是"这棵树本来就不保护"，这里是"这棵树
       在磁盘上已经不在原地了，真实落点是我们自己的 cacheroot"。
       trace 的 a 位记录名字来源（1=归一化 2=打开名），用来确认 catroot2 的
       首次 CREATE 究竟走的是哪条通道。 */
    if (SbgRedirectedPrefix(Info->Rel, Info->RelLen)) {
        SbgTrace("REDIROK", (ULONG)Info->NameSource, Info->Pid);
        return SBG_SEAL_ALLOW;
    }
    /* v2.80（实测缺陷，P0）：豁免区（运行时状态区）必须在这条快路径上就放行。
       旧代码把「豁免」只写在各个 SbgPre* 处理器的硬规则分支里，密封快路径
       SbgSealedVerdict 里完全没有豁免概念，于是 v2.71 为
       \Windows\System32\config\systemprofile 开的「状态可写、载荷不可写」
       在密封模式下**根本走不到**：
         实测（VM，2026-12-27，v2.80 前一版）：
           [拒绝] 改名 pid=8416 C:\Windows\System32\provtool.exe ::
                  \Windows\System32\config\systemprofile\AppData\Local\{GUID}
         一天 182 条，provtool 是微软签名的 Windows 预配工具，它改的是
         SYSTEM 账户自己的用户目录，与本产品要守的「系统本体」无关。
       把豁免语义提到快路径，与 Pre* 分支判定保持一致（同一函数 SbgExemptAllows，
       可执行/脚本载荷仍然被 SbgExecExt 挡回去，\Windows\System32\config 的
       hive 本体仍然不豁免）。引导区判定仍然排在这条之前——引导区零豁免。 */
    if (Info->Rel && Info->RelLen &&
        SbgExemptAllows(Info->Rel, Info->RelLen)) {
        /* v2.80 取证：豁免分支到底把什么放过去了。a = SbgExecExt 结果（1=是可执行载荷），
           b = 卷内相对路径长度。用来核对"豁免区里写 .exe 为什么没被 SbgExecExt 挡回"。 */
        SbgTrace("EXEMP", (SbgExecExt(Info->Rel, Info->RelLen) ? 1ul : 0ul), (ULONG)Info->RelLen);
        return SBG_SEAL_ALLOW;
    }
    /* 服务还没下发过可信表（开机早期）时一律放行：宁可这几十秒不设防，
       也不能因为表是空的把系统自己的启动写入全拒死。 */
    /* 表还没下发时必须是“放行”而不是“继续走原流程”：原流程会去挂起审批，
       密封模式下没人审批，等于把系统自己的写入（如 MRT 写 System32\MRT）挂 30 秒再失败。
       宁可这开机后的一两秒不设防，也不能制造假故障。 */
    if (InterlockedCompareExchange(&gSealedReady, 0, 0) == 0) {
        SbgTrace("E_NOTRDY", (ULONG)Info->Pid, (ULONG)Info->RelLen); return SBG_SEAL_ALLOW;
    }
    if (InterlockedCompareExchange(&gTrustedCount, 0, 0) <= 0) {
        SbgTrace("E_NOTRST", (ULONG)Info->Pid, (ULONG)Info->RelLen); return SBG_SEAL_ALLOW;
    }
    if (SbgPidTrusted(Info->Pid)) {
        SbgTrace("E_TRUST", (ULONG)Info->Pid, (ULONG)Info->RelLen); return SBG_SEAL_ALLOW;
    }
    /* 5 秒内已经被判过拒的进程，不必再等一次（带创建时间，PID 复用不算同一条） */
    reqProc = FltGetRequestorProcess(Data);
    if (SbgDenyCached(reqProc, Info->Pid)) return SBG_SEAL_DENY;

    /* v2.29：堵掉“年轻进程 0.9 秒可写”的开口。
       旧逻辑对任何“刚起来不到 0.9 秒”的进程一律放行，实测一支放在 C:\SbgData
       的未签名程序启动后立刻写 System32 与 Run 键全部成功——等于给投放器留了
       一个必然可用的时间窗。现在改成：
         · 可信表命中 → 放行（服务按签名算出来的，微软签名程序都在里面）
         · 映像本体在 \Windows 树内、且不是借壳工具、存活 ≤ 60 秒 → 放行
           （开机期系统自己的写入都发生在进程刚起来的这一分钟内；而第三方根本写不进
            \Windows，所以这条不给陌生程序开口子。v2.34：原先 5 秒太短，实测 Defender
            的 MpDefenderCoreService 开机第 2 秒写自己日志时还没进可信表，被误拦。）
         · 映像在本产品目录或 Defender 自管目录 → 放行
         · 其余一律按只读介质拒绝，与进程年龄无关。 */
    KeQuerySystemTime(&nowq);
    if (reqProc && SbgKernelGuardImage(reqProc)) {
        SbgTrace("E_KGRD", (ULONG)Info->Pid, (ULONG)Info->RelLen); return SBG_SEAL_ALLOW;
    }
    if (reqProc && SbgMgmtImage(reqProc)) {
        SbgTrace("E_MGMT", (ULONG)Info->Pid, (ULONG)Info->RelLen); return SBG_SEAL_ALLOW;
    }
    if (reqProc && SbgImageUnderWindows(reqProc) && !SbgShellProc(reqProc)) {
        created = PsGetProcessCreateTimeQuadPart(reqProc);
        if (created > 0 && nowq.QuadPart > created) {
            ageMs = (ULONG)((nowq.QuadPart - created) / 10000LL);
        }
        if (ageMs <= 60000u) return SBG_SEAL_ALLOW;
    }

    /* v2.63：落拒之前先留一条可归因的痕迹。以前只知道“被拒”，
       分不清是“映像不在系统目录”（2）、“在系统目录但是借壳工具”（3）、
       还是“在系统目录但进程已超过 60 秒”（4）、“拿不到请求者进程”（1）。
       被拒是低频事件，这几行不影响性能，却能省掉一轮盲猜。 */
    {
        ULONG code = 1;
        if (reqProc) {
            if (SbgShellProc(reqProc)) code = 3;
            else if (SbgImageUnderWindows(reqProc)) code = 4;
            else code = 2;
        }
        SbgTrace("V_DENY", code, Info->Pid);
    }
    SbgDenyRemember(reqProc, Info->Pid);
    return SBG_SEAL_DENY;
}

/* v2.68（E124）：审批模式（0=正常）也要先过一遍"可信请求者"。

   旧行为：SbgSealedVerdict 进门第一句就是 `mode != SEALED -> PASS`，于是审批模式
   下连"谁"都不看，全部挂起等人工点头。实测两个后果，都不是设计意图：
     1) SbgTray.exe 写自己的 SbgTray.log 被挂起 30 秒——托盘主线程卡在写日志上，
        通知轮询整体停摆，等于把自己的告警通道掐死（本轮就是在这一步炸出来的）；
        面板写 SbgPanel.log、CLI 写 openwin.txt 同理。
     2) 微软签名的系统进程持续写自己目录，几分钟就能把待批队列刷满，
        用户会被淹没在"某某 想写 System32\xxx"的弹窗里，审批变成噪音。
   所以审批模式沿用密封模式那张"可信表"做自动放行：可信表命中（服务按签名算出）、
   PPL 安全守护进程、映像在本产品目录或 Defender 自管目录 —— 直接放行；
   只有真正陌生的写入者才挂起问用户。密封模式则仍按原逻辑"可信即放，其余秒拒"。

   表还没下发（开机最初一两秒）时同样放行：宁可这一瞬不设防，也不要拿假审批
   把系统自己的启动写入拖死。 */
static BOOLEAN SbgRequesterTrusted(_In_ PFLT_CALLBACK_DATA Data, _In_ PSBG_INFO Info)
{
    PEPROCESS reqProc;

    if (InterlockedCompareExchange(&gTrustedCount, 0, 0) <= 0) return TRUE;
    if (SbgPidTrusted(Info->Pid)) return TRUE;
    reqProc = FltGetRequestorProcess(Data);
    if (reqProc && SbgKernelGuardImage(reqProc)) return TRUE;
    if (reqProc && SbgMgmtImage(reqProc)) return TRUE;
    return FALSE;
}

/* 审批模式下的"直接放行"闸门：密封模式不走这里（密封有自己的秒拒逻辑） */
static BOOLEAN SbgApprovalAutoAllow(_In_ PFLT_CALLBACK_DATA Data, _In_ PSBG_INFO Info)
{
    if (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_SEALED) return FALSE;
    if (!Info) return FALSE;
    /* v2.82（G6）：已重定向前缀不算"无副作用探测"——它是正常业务写入，
       目的地是我们的 cacheroot。这里先让开，后面 AutoAllow 会正式放行。 */
    if (SbgRedirectedPrefix(Info->Rel, Info->RelLen)) return FALSE;
    return SbgRequesterTrusted(Data, Info);
}

/* v2.80a（D5，VM 实测 2026-12-27）：审批模式下"必然被拒且毫无副作用"的探测路径
   直接拒不排队。

   起因：每个 powershell.exe 启动时，crypt32 / ESENT 都会去打开
   C:\Windows\System32\CatRoot 与 CatRoot2（系统把这两种目录名都用上了），
   打不开就立刻放弃，对程序没有任何影响。密封模式下它们走正常 DENY 路径
   （毫秒级），可审批模式会把请求挂进队列等人工点"允许"：
   实测每个 powershell.exe 启动多卡约 30 秒，还刷出两条无意义通知和两条队列项
   （服务日志：[超时] pid=6088 ... :: \Windows\System32\CatRoot）。

   这里只做"不排队"，返回的错误码与密封模式完全一致（STATUS_MEDIA_WRITE_PROTECTED），
   所以程序侧行为不变，只是不再打扰人。名单只放"改它没有任何正当理由"的目录；
   以后发现同类往 kNoAskDeny 里加即可。 */
static const PCWSTR kNoAskDeny[] = {
    L"\\Windows\\System32\\CatRoot",
    L"\\Windows\\System32\\CatRoot2",
};

static BOOLEAN SbgApprovalFastDeny(_In_ PSBG_INFO Info)
{
    ULONG i;

    if (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_SEALED) return FALSE;
    if (!Info || !Info->RelLen) return FALSE;
    /* v2.82（G6）：已重定向前缀属于"正常业务写入"，不是探测；不能在这里
       秒拒（否则 catroot2 的首次 CREATE 又被判死，方案 B 白做）。 */
    if (SbgRedirectedPrefix(Info->Rel, Info->RelLen)) return FALSE;
    for (i = 0; i < ARRAYSIZE(kNoAskDeny); i++) {
        /* v2.80a（D5 返工，VM 实测 2026-12-27）：这里**不能**用 SBG_PRE 宏。
           SBG_PLEN(s) 展开成 sizeof(s)/sizeof(WCHAR)-1，只对字面量成立；
           kNoAskDeny[i] 的类型是 PCWSTR（指针），sizeof 得到的是指针大小 8，
           于是 PreLen 被算成 3，前缀只比到 "\Wi"，最后又被 SbgPrefixMatch 尾部的
           "前缀后面必须是反斜杠"判否——永远不命中，请求照样进审批队列。
           （这正是第一版修复上机后日志里仍然出现 [待批] CatRoot 的原因。）
           这里直接传真实长度。 */
        if (SbgPrefixMatch(Info->Rel, Info->RelLen, kNoAskDeny[i],
                           (USHORT)wcslen(kNoAskDeny[i])))
            return TRUE;
    }
    return FALSE;
}

/* 落地“拒绝”：审计一条、计数、按只读介质报错 */
/* v2.82k：SbgAuditEventEx 的实体在下面（审计段），拒绝路径先用到它，这里补前置声明 */
static VOID SbgAuditEventEx(_In_ PFLT_CALLBACK_DATA Data, _In_ PSBG_INFO Info, _In_ ULONG Operation,
                            _In_ ULONG Extra, _In_opt_ PCWSTR AltPath, _In_ ULONG Flags);

static VOID SbgSealedDenyNowEx(_In_ PFLT_CALLBACK_DATA Data,
                              _In_ PSBG_INFO Info,
                              _In_ ULONG Operation,
                              _In_ ULONG Extra,
                              _In_opt_ PCWSTR AltPath,
                              _In_ ULONG Flags)
{
    SbgAuditEventEx(Data, Info, SBG_OP_SEALED_BLOCK, Operation, AltPath, Flags);
    InterlockedIncrement(&gStatDenied);
    InterlockedIncrement(&gStatSealed);
    SbgTrace("DENY", Operation, Info->Pid);

    Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;   /* 与真实只读介质完全一致的报错 */
    Data->IoStatus.Information = 0;
}

static VOID SbgSealedDenyNow(_In_ PFLT_CALLBACK_DATA Data,
                             _In_ PSBG_INFO Info,
                             _In_ ULONG Operation,
                             _In_ ULONG Extra)
{
    SbgSealedDenyNowEx(Data, Info, Operation, Extra, NULL, 0);
}

/*============================== 注册表关键区 ==============================*/
/* 用户的要求是"注册表只保护系统关键部分，其他部分不设防"。这条界线也和 macOS
   SIP 一致：SIP 只护 /System、/usr、/bin 这些系统路径，用户与第三方数据不管。
   所以这里列的是"能改变系统身份或启动行为"的键：账户库、安全库、服务登记、
   启动项、映像劫持、组策略、安全软件自身的排除项；其余注册表照常可写。

   判定复用文件层那张可信进程表：服务在用户态按签名算出可信 PID 下发，
   驱动里只查表，不在回调里做任何文件/签名 I/O，避免注册表回调递归与死锁。
   任何不确定都放行（fail-open）——注册表写坏了是"起不来"，代价比漏拦一次大。 */
static const PCWSTR kRegProtected[] = {
    L"\\REGISTRY\\MACHINE\\SAM",
    L"\\REGISTRY\\MACHINE\\SECURITY",
    L"\\REGISTRY\\MACHINE\\BCD00000000",
    L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services",
    L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa",
    L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SafeBoot",
    L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager",
    L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Class",
    L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\CrashControl",
    L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\GroupOrderList",
    L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server",
    L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\FontLink",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServices",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellExecuteHooks",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\ShellServiceObjectDelayLoad",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows Defender",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\Policies",
    /* 32 位视图镜像（WOW6432Node）：Run/Winlogon 这些键在 64 位系统上各有一份，
       只护 64 位那份等于留了个 32 位后门。 */
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Policies",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
    L"\\REGISTRY\\MACHINE\\SOFTWARE\\WOW6432Node\\Policies"
    /* 自己那棵 SbgBaselineGuard 键故意不护：服务/CLI/面板都要写它，护上等于自己掐自己 */
};

static LARGE_INTEGER    gRegCookie;
static volatile LONG    gRegReady = 0;
static volatile LONG    gStatRegSeen = 0;
static volatile LONG    gStatRegDenied = 0;

/* v2.53（E93 / 审计 D03）：注册表路径改用官方接口取。
   ObQueryNameString 对"注册表键对象"并不是受支持的用法——它读的是对象名，
   而键对象的 ObjectName 在 Obp 层是懒创建/可被并发回收的，v2.46 的 0x50 蓝屏
   就是这条路径上 NULL 键对象直接进内核函数导致的。Win8 之后官方口径是
   CmCallbackGetKeyObjectIDEx（取全路径）+ CmCallbackReleaseKeyObjectIDEx（释放），
   对无效非空指针也不会崩。这里用 MmGetSystemRoutineAddress 动态解析，
   解析不到就退回到"这条通知放弃判定"（fail-open 只影响注册表层，不会蓝屏）。 */
typedef NTSTATUS (NTAPI *PFN_CM_GET_KEY_OBJECT_ID_EX)(PLARGE_INTEGER Cookie, PVOID Object,
                                                       PULONG_PTR ObjectID,
                                                       PCUNICODE_STRING* ObjectName, ULONG Flags);
typedef VOID (NTAPI *PFN_CM_RELEASE_KEY_OBJECT_ID_EX)(PCUNICODE_STRING ObjectName);

static PFN_CM_GET_KEY_OBJECT_ID_EX     gCmGetKeyObjectIDEx = NULL;
static PFN_CM_RELEASE_KEY_OBJECT_ID_EX gCmReleaseKeyObjectIDEx = NULL;

static BOOLEAN SbgRegIsProtected(_In_reads_(Len) const WCHAR* Path, ULONG Len)
{
    ULONG i;
    WCHAR norm[512];
    ULONG nlen = 0;

    /* 关键：CurrentControlSet 在对象管理器里是符号链接，内核回调拿到的是目标路径
       \REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\...，跟表里写的
       CurrentControlSet 前缀逐字符比对根本对不上——实测结果就是 SYSTEM 整棵树
       全裸：Services\SbgFilter、Control\Session Manager 都能被未签名程序随便写。
       这里先把 "ControlSetNNN\" 归一化成 "CurrentControlSet\" 再比对。 */
    {
        ULONG k = 0, w = 0;
        while (k < Len && w + 24 < ARRAYSIZE(norm)) {
            if (k + 14 <= Len &&
                SbgUp(Path[k + 0]) == L'C' && SbgUp(Path[k + 1]) == L'O' &&
                SbgUp(Path[k + 2]) == L'N' && SbgUp(Path[k + 3]) == L'T' &&
                SbgUp(Path[k + 4]) == L'R' && SbgUp(Path[k + 5]) == L'O' &&
                SbgUp(Path[k + 6]) == L'L' && SbgUp(Path[k + 7]) == L'S' &&
                SbgUp(Path[k + 8]) == L'E' && SbgUp(Path[k + 9]) == L'T' &&
                Path[k + 10] >= L'0' && Path[k + 10] <= L'9' &&
                Path[k + 11] >= L'0' && Path[k + 11] <= L'9' &&
                Path[k + 12] >= L'0' && Path[k + 12] <= L'9' &&
                Path[k + 13] == L'\\') {
                static const WCHAR kCcs[] = L"CurrentControlSet\\";
                ULONG c;
                for (c = 0; c < ARRAYSIZE(kCcs) - 1; c++) norm[w++] = SbgUp(kCcs[c]);
                k += 14;
                continue;
            }
            norm[w++] = SbgUp(Path[k]);
            k++;
        }
        nlen = w;
    }

    /* BAM（后台活动记录）由内核按"谁启动了哪个程序"往
       \SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID> 写一条，写入者
       被记在方才启动的那个进程名下——于是任何程序一启动都会撞上 Services 这棵受保护
       的树。实测开一次浏览器就刷出几十条拒绝，纯噪音，还让"应用使用记录"失效。
       这个子树只是活动统计，不改变系统身份，按"注册表只护关键部分"的口径明确放行。 */
    {
        static const WCHAR kBam[] = L"\\SERVICES\\BAM";
        const ULONG kbl = ARRAYSIZE(kBam) - 1;
        ULONG k;
        for (k = 0; k + kbl <= nlen; k++) {
            ULONG j;
            BOOLEAN same = TRUE;
            for (j = 0; j < kbl; j++) {
                if (norm[k + j] != kBam[j]) { same = FALSE; break; }
            }
            if (same && (k + kbl == nlen || norm[k + kbl] == L'\\')) return FALSE;
        }
    }

    for (i = 0; i < ARRAYSIZE(kRegProtected); i++) {
        ULONG n = (ULONG)wcslen(kRegProtected[i]);
        if (nlen < n) continue;
        {
            ULONG k;
            BOOLEAN same = TRUE;
            for (k = 0; k < n; k++) {
                if (norm[k] != SbgUp(kRegProtected[i][k])) { same = FALSE; break; }
            }
            if (!same) continue;
        }
        /* 必须是它本身或它的子键，不能是"ServicesX"这种同前缀兄弟 */
        if (nlen == n || norm[n] == L'\\') return TRUE;
    }
    return FALSE;
}

/* 在映像全路径里按不区分大小写找一段字面量 */
static BOOLEAN SbgPathHas(_In_reads_(n) const WCHAR* Buf, ULONG n, _In_ PCWSTR Needle)
{
    ULONG nl = (ULONG)wcslen(Needle), i, j;
    if (!nl || n < nl) return FALSE;
    for (i = 0; i + nl <= n; i++) {
        for (j = 0; j < nl; j++) {
            if (SbgUp(Buf[i + j]) != SbgUp(Needle[j])) break;
        }
        if (j == nl) return TRUE;
    }
    return FALSE;
}

/* 映像本体在 \Windows 树里 = 微软自己的系统程序。
   这条不是放水：\Windows 整树已经被本驱动的文件层设成只读，第三方根本没法把
   自己的 exe 塞进 System32；也就是说"能待在 \Windows 里"这件事本身，
   已经由文件层担保过了。用户的要求就是"微软官方改的不拦，其他一律只读"，
   而注册表没有签名可看，就用"映像位置"当等价判据。

   v2.42 扩充：Edge / EdgeUpdate / Office C2R / Defender 这些微软自管组件都装在
   \Program Files\Microsoft、\Program Files (x86)\Microsoft\EdgeUpdate、
   \Program Files\Common Files\microsoft shared、\Program Files\WindowsApps 下，
   原来只认 \Windows，结果 EdgeUpdate 写自己的注册表键也被拒（实测事件里刷了 2 条）。
   这些目录同样在文件层只读保护内，第三方塞不进自己的 exe，判据依然成立。 */
static BOOLEAN SbgImageUnderWindows(_In_ PEPROCESS proc)
{
    static const WCHAR* kMsDirs[] = {
        L"\\WINDOWS\\",
        L"\\PROGRAM FILES\\MICROSOFT\\",
        L"\\PROGRAM FILES (X86)\\MICROSOFT\\",
        L"\\PROGRAM FILES\\COMMON FILES\\MICROSOFT SHARED\\",
        L"\\PROGRAM FILES\\WINDOWSAPPS\\",
        L"\\PROGRAM FILES\\WINDOWS DEFENDER\\",
        L"\\PROGRAMDATA\\MICROSOFT\\WINDOWS DEFENDER\\"
    };
    /* v2.51（E80）：「映像在 \Windows 里」并不等于「用户写不进去」。
       \Windows\Temp、\Windows\Logs、\Windows\SoftwareDistribution 这些目录
       普通用户/低权限进程都能创建文件，于是
           copy evil.exe C:\Windows\Temp\  &&  C:\Windows\Temp\evil.exe
       就能拿到"映像在 \Windows 内"这个身份：
         · 注册表层 SbgRegAllow 直接放行它能改 31 条关键键；
         · 文件层再叠加 60 秒年轻窗口，等于给它一段可写 System32 的时间。
       所以这些"系统目录里的可写子树"必须先摘出去。 */
    static const WCHAR* kWritableSub[] = {
        L"\\WINDOWS\\TEMP",
        L"\\WINDOWS\\SYSTEMTEMP",
        L"\\WINDOWS\\LOGS",
        L"\\WINDOWS\\PREFETCH",
        L"\\WINDOWS\\MINIDUMP",
        L"\\WINDOWS\\LIVEKERNELREPORTS",
        L"\\WINDOWS\\DOWNLOADED PROGRAM FILES",
        L"\\WINDOWS\\SOFTWAREDISTRIBUTION",
        L"\\WINDOWS\\PCHEALTH",
        L"\\WINDOWS\\SERVICEPROFILES",
        L"\\WINDOWS\\TASKS",
        L"\\PROGRAMDATA\\MICROSOFT\\WINDOWS DEFENDER\\SCANS",
        /* v2.82（G9）：下面这批是 SbgIsExempt() 早就明文豁免、而这张表漏掉的。
           后果不是"能执行"，而是**身份误判**：落在这些目录里的 .exe 会被
           SbgImageUnderWindows() 当成"在 \Windows 树里的系统程序"，从而拿到
           "年轻进程 60 秒可写"的窗口。两张名单必须同源，改一处就得改另一处。 */
        L"\\WINDOWS\\DEBUG",
        L"\\WINDOWS\\CSC",
        L"\\WINDOWS\\REGISTRATION",
        L"\\WINDOWS\\ASSEMBLY",
        L"\\WINDOWS\\MICROSOFT.NET",
        L"\\WINDOWS\\INF\\SETUPAPI",
        L"\\WINDOWS\\INF\\WMIAPRPL",
        L"\\WINDOWS\\INSTALLER",
        L"\\WINDOWS\\PANTHER",
        L"\\WINDOWS\\SYSTEM32\\SPP",
        L"\\WINDOWS\\SYSTEM32\\WDI",
        L"\\WINDOWS\\SYSTEM32\\SPOOL",
        L"\\WINDOWS\\SYSTEM32\\SRU",
        L"\\WINDOWS\\SYSTEM32\\LOGFILES",
        L"\\WINDOWS\\SYSTEM32\\DRIVERSTORE\\TEMP",
        L"\\WINDOWS\\SYSTEM32\\WER",
        L"\\WINDOWS\\SYSTEM32\\MIGWIZ",
        L"\\WINDOWS\\SYSTEM32\\SMI",
        L"\\WINDOWS\\SYSWOW64\\LOGFILES"
    };
    PUNICODE_STRING img = NULL;
    BOOLEAN hit = FALSE;

    if (!proc) return FALSE;
    /* v2.74j（A2）：SeLocateProcessImageName 是**严格 PASSIVE_LEVEL** 接口，
       原来写 `> APC_LEVEL` 允许 APC_LEVEL 进来调，属 DDI 违规（可能 0x0A/0x1E）。 */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;

    __try {
        if (NT_SUCCESS(SeLocateProcessImageName(proc, &img)) && img && img->Buffer && img->Length >= 9 * sizeof(WCHAR)) {
            const WCHAR* rel = NULL;
            ULONG relLen = 0;
            if (SbgVolRel(img->Buffer, img->Length / sizeof(WCHAR), &rel, &relLen)) {
                ULONG d;
                BOOLEAN writable = FALSE;
                for (d = 0; d < ARRAYSIZE(kWritableSub); d++) {
                    ULONG wl = (ULONG)wcslen(kWritableSub[d]);
                    if (SbgPrefixMatch(rel, (USHORT)relLen, kWritableSub[d], (USHORT)wl)) { writable = TRUE; break; }
                }
                if (!writable) {                 /* 落在可写子树里：一律不认系统身份 */
                    for (d = 0; d < ARRAYSIZE(kMsDirs); d++) {
                        ULONG dl = (ULONG)wcslen(kMsDirs[d]);
                        if (dl && kMsDirs[d][dl - 1] == L'\\') dl--;   /* 去尾斜杠，交给边界比较 */
                        if (SbgPrefixMatch(rel, (USHORT)relLen, kMsDirs[d], (USHORT)dl)) { hit = TRUE; break; }
                    }
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        hit = FALSE;   /* v2.50：查不出来就"不认系统"——安全降级而不是放行（审计第 4 条） */
    }
    if (img) ExFreePool(img);
    return hit;
}

/* 借壳工具（LOLBin）名单：这些映像虽然装在 \Windows 里、签的也是微软的证书，
   但它们“只负责执行别人给的东西”，不是系统维护程序本身。实测过：
   powershell.exe 与 cmd.exe 写 System32 都被“映像在 \Windows 内”这条放行了，
   等于给任何拿到脚本执行权的恶意程序留了一条万能通道。
   所以这层要单独挑出来：即使映像在 \Windows 内，也不给写权限。 */
static const WCHAR* gShellImgs[] = {
    L"powershell.exe", L"pwsh.exe", L"cmd.exe", L"wscript.exe", L"cscript.exe",
    L"mshta.exe", L"rundll32.exe", L"regsvr32.exe", L"wmic.exe", L"certutil.exe",
    L"bitsadmin.exe", L"msiexec.exe", L"installutil.exe", L"msbuild.exe",
    L"forfiles.exe", L"reg.exe", L"sc.exe", L"schtasks.exe", L"at.exe",
    L"fodhelper.exe", L"computerdefaults.exe", L"eventvwr.exe", L"sdclt.exe",
    L"msdt.exe", L"tttracer.exe", L"wsl.exe", L"bash.exe", L"ntdsutil.exe",
    L"diskshadow.exe", L"esentutl.exe", L"print.exe"
};

/* 取进程映像的文件名部分（不含目录），失败返回 FALSE */
static BOOLEAN SbgProcImageBase(_In_ PEPROCESS proc, _Out_writes_(cch) PWSTR Out, ULONG cch)
{
    PUNICODE_STRING img = NULL;
    BOOLEAN ok = FALSE;

    Out[0] = 0;
    if (!proc) return FALSE;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;   /* v2.74j（A2）：SeLocateProcessImageName 要 PASSIVE */
    __try {
        if (NT_SUCCESS(SeLocateProcessImageName(proc, &img)) && img && img->Buffer && img->Length > sizeof(WCHAR)) {
            ULONG n = img->Length / sizeof(WCHAR), i, start = 0;
            for (i = 0; i < n; i++) {
                if (img->Buffer[i] == L'\\' || img->Buffer[i] == L'/') start = i + 1;
            }
            if (start < n) {
                ULONG k = n - start, j;
                if (k >= cch) k = cch - 1;
                for (j = 0; j < k; j++) Out[j] = SbgUp(img->Buffer[start + j]);
                Out[k] = 0;
                ok = TRUE;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = FALSE;
    }
    if (img) ExFreePool(img);
    return ok;
}

static BOOLEAN SbgShellProc(_In_ PEPROCESS proc)
{
    WCHAR base[64];
    ULONG i;

    if (!SbgProcImageBase(proc, base, ARRAYSIZE(base))) return FALSE;
    for (i = 0; i < ARRAYSIZE(gShellImgs); i++) {
        if (_wcsicmp(base, gShellImgs[i]) == 0) return TRUE;
    }
    return FALSE;
}

/* 本产品自己的程序：SbgService / SbgPanel / SbgTray / SbgCli。
   它们装在 Program Files\SbgBaselineGuard 下，而 v2.30 把 Program Files 整树纳入只读，
   结果连自己的 openwin.txt / seal_tree.txt 都写不进去了（实测 CLI 报“介质受写保护”，
   解锁窗口开不起来）。这里按“映像就在产品目录里”放行——别人想伪造就得先能往这个目录
   写文件，而那一步本身已经被拒绝，所以不构成开口子。 */
static BOOLEAN SbgImgHasMark(_In_ PEPROCESS proc, _In_ PCWSTR mark)
{
    PUNICODE_STRING img = NULL;
    BOOLEAN hit = FALSE;
    ULONG markLen = 0;

    if (!proc) return FALSE;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;   /* v2.74j（A2）：同上，DDI 约束 */

    /* 标记字符串带尾斜杠，边界比较时去掉 */
    while (mark[markLen]) markLen++;
    if (markLen && mark[markLen - 1] == L'\\') markLen--;

    __try {
        if (NT_SUCCESS(SeLocateProcessImageName(proc, &img)) && img && img->Buffer) {
            const WCHAR* rel = NULL;
            ULONG relLen = 0;
            if (SbgVolRel(img->Buffer, img->Length / sizeof(WCHAR), &rel, &relLen))
                hit = SbgPrefixMatch(rel, (USHORT)relLen, mark, (USHORT)markLen);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        hit = FALSE;
    }
    if (img) ExFreePool(img);
    return hit;
}

/* v2.63（E115）：内核级“安全守护进程”身份。
   实测：Defender 定义更新时 MsMpEng.exe 把 \ProgramData\Microsoft\Windows Defender\
   Definition Updates\{GUID}\mpasbase.vdm 一类整包“改名生效”，被我们按陌生写入者拒掉
   （ERROR_WRITE_PROTECT），于是每次更新都失败、日志里全是对同类文件的“拒绝”，看起来
   像 Defender 在篡改系统。
   根因不在名单：MsMpEng 是 PPL（PS_PROTECTION.Signer = Antimalware）进程，
   驱动里 SeLocateProcessImageName 这类按映像路径判定的手段在受保护进程上取不到名字，
   于是 SbgMgmtImage / SbgImageUnderWindows 全判“不在系统目录”，落到拒绝分支。
   PPL 的 Signer 位是内核在进程创建时打上的，只有微软与授权杀软能以 Antimalware
   身份运行，用户态无法伪造；所以直接按这个身份放行，不依赖任何可伪造的名字/路径。 */
/* Win8.1+ 导出，但当前 WDK 头没给声明（PS_PROTECTION 用的是 ntddk 简化版） */
NTKERNELAPI UCHAR NTAPI PsGetProcessProtection(_In_ PEPROCESS Process);

static BOOLEAN SbgKernelGuardImage(_In_ PEPROCESS proc)
{
    UCHAR lvl;

    if (!proc) return FALSE;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;      /* v2.74j（A2）：DDI 约束，同其它映像判定 */
    /* PS_PROTECTION 在部分 WDK 配置下没有导出声明，这里按 ABI 自行声明：
       结构只有一个 UCHAR（Type 低 3 位 + Audit 1 位 + Signer 4 位），
       以 UCHAR 返回值调用与结构体返回完全同一套寄存器约定。 */
    lvl = PsGetProcessProtection(proc);
    /* 高 4 位是 Signer：3 = PsProtectedSignerAntimalware */
    if (((lvl >> 4) & 0x0F) == 3) return TRUE;
    return FALSE;
}

/* 本产品自己的进程（CLI/服务/面板/托盘） */
static BOOLEAN SbgSelfImage(_In_ PEPROCESS proc)
{
    return SbgImgHasMark(proc, L"\\PROGRAM FILES\\SBGBASELINEGUARD\\");
}

/* 微软自管目录里的安全产品自行写入（Defender 平台包就装在 ProgramData 下）。
   这两个目录本身都在保护范围内，第三方塞不进伪造映像，所以按路径放行不构成口子。 */
static BOOLEAN SbgMgmtImage(_In_ PEPROCESS proc)
{
    if (SbgSelfImage(proc)) return TRUE;
    return SbgImgHasMark(proc, L"\\PROGRAMDATA\\MICROSOFT\\WINDOWS DEFENDER\\");
}

/* 现在这个写注册表的进程能不能动关键键 */
static BOOLEAN SbgRegAllow(VOID)
{
    ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    PEPROCESS proc;

    if (InterlockedCompareExchange(&gMode, 0, 0) != SBG_MODE_SEALED) return TRUE;
    if (InterlockedCompareExchange(&gSealedReady, 0, 0) == 0) return TRUE;
    if (InterlockedCompareExchange(&gTrustedCount, 0, 0) <= 0) return TRUE;
    if (pid == 0 || pid == 4) return TRUE;
    if (SbgPidTrusted(pid)) return TRUE;
    proc = PsGetCurrentProcess();
    if (SbgDenyCached(proc, pid)) return FALSE;

    if (proc && SbgKernelGuardImage(proc)) return TRUE;      /* E115：PPL 安全守护进程 */
    if (proc && SbgMgmtImage(proc)) return TRUE;
    if (proc && SbgImageUnderWindows(proc) && !SbgShellProc(proc)) return TRUE;

    /* v2.29：删掉“年轻进程放行”。注册表写坏就是起不来，所以这里只认两条硬证据：
       可信表命中（服务按签名算过）、或映像装在 \Windows 里（第三方式写不进 \Windows）。
       刚起来几秒不再是通行证——实测未签名的 u.exe 一启动就能改 Run 键，正是靠这个窗子。 */
    SbgDenyRemember(proc, pid);
    return FALSE;
}

static BOOLEAN SbgRegObjectPath(_In_ PVOID Object, _Out_writes_(cch) PWSTR Out, ULONG cch)
{
    PCUNICODE_STRING name = NULL;
    ULONG_PTR id = 0;
    NTSTATUS st;
    BOOLEAN ok = FALSE;

    Out[0] = L'\0';

    /* 三道闸：非空、指针对齐、位于内核地址空间。
       微软文档明确写了"注册表回调结构里可能出现无效的非空对象指针"
       （Invalid Key Object Pointers in Registry Notifications），所以即便走官方接口，
       这几道闸也不能省——省了就是拿用户态地址去骗内核。 */
    if (!Object) return FALSE;
    if (((ULONG_PTR)Object & (sizeof(ULONG_PTR) - 1)) != 0) return FALSE;
    if ((ULONG_PTR)Object < 0xFFFF800000000000ULL) return FALSE;
    if (!gCmGetKeyObjectIDEx) return FALSE;

    __try {
        st = gCmGetKeyObjectIDEx(&gRegCookie, Object, &id, &name, 0);
        if (NT_SUCCESS(st) && name && name->Buffer && name->Length > 0) {
            ULONG chars = name->Length / sizeof(WCHAR);
            if (chars >= cch) chars = cch - 1;
            RtlCopyMemory(Out, name->Buffer, (SIZE_T)chars * sizeof(WCHAR));
            Out[chars] = L'\0';
            ok = TRUE;
        }
        if (name && gCmReleaseKeyObjectIDEx) {
            gCmReleaseKeyObjectIDEx(name);
            name = NULL;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        /* 走到这里说明拿到的确实是坏指针：这一条通知放弃判定，绝不让异常穿透回调 */
        if (name && gCmReleaseKeyObjectIDEx) {
            __try { gCmReleaseKeyObjectIDEx(name); } __except (EXCEPTION_EXECUTE_HANDLER) { }
        }
        ok = FALSE;
    }
    return ok;
}

static VOID SbgRegAudit(_In_reads_(Len) const WCHAR* Path, ULONG Len, ULONG Pid)
{
    SBG_EVENT ev;
    LARGE_INTEGER t;
    PCHAR image = PsGetProcessImageFileName(PsGetCurrentProcess());
    ULONG i;

    RtlZeroMemory(&ev, sizeof(ev));
    KeQuerySystemTime(&t);
    ev.Pid = Pid;
    ev.Tid = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
    ev.Operation = SBG_OP_SEALED_BLOCK;
    ev.TimeStamp = (ULONG64)t.QuadPart;
    if (Len >= SBG_MAX_PATH) Len = SBG_MAX_PATH - 1;
    for (i = 0; i < Len; i++) ev.Path[i] = Path[i];
    ev.Path[Len] = L'\0';
    if (image) {
        /* v2.74j（A1）：EPROCESS->ImageFileName 是 CHAR[15]，而且**不保证有结束符**。
           原来的条件写成 `while (image[k] && k < SBG_MAX_PROC_PATH - 1)` —— 先读
           image[k] 再判边界，等于按 260 字节一路扫过去：进程名满 15 字节时会把
           EPROCESS 后面那些字段当名字读进来（越界读 + 名字是垃圾）。
           这里按 15 字节硬边界（留 1 字节给 '\0'）逐个加宽。 */
        ULONG k = 0;
        while (k < 14 && image[k] != 0) { ev.ProcessPath[k] = (WCHAR)(UCHAR)image[k]; k++; }
        ev.ProcessPath[k] = L'\0';
    }
    SbgPushEvent(&ev);
}

/* v2.74u：注册表侧的"引导区"= BCD hive 整棵子树。
   bcdedit / bcdboot 改的就是它（键 \REGISTRY\MACHINE\BCD00000000\Objects\...），
   文件层的 \Boot\BCD 只是它的落盘副本，拦文件拦不住配置修改。 */
static const PCWSTR kRegBootZone[] = {
    L"\\REGISTRY\\MACHINE\\BCD00000000",
};

static BOOLEAN SbgRegBootZone(_In_reads_(Len) const WCHAR* Path, ULONG Len)
{
    ULONG i;

    if (!Path || Len < 2) return FALSE;
    for (i = 0; i < ARRAYSIZE(kRegBootZone); i++) {
        PCWSTR p = kRegBootZone[i];
        ULONG n = (ULONG)wcslen(p), k;
        if (Len < n) continue;
        for (k = 0; k < n; k++) {
            if (SbgUp(Path[k]) != p[k]) break;
        }
        if (k != n) continue;
        if (Len == n || Path[n] == L'\\') return TRUE;
    }
    return FALSE;
}

/* v2.74w：BOOTR / BOOTRS 的 trace 门限。
   实测（VM，2026-12-27，v2.74v）：密封态下只要跑一次 bcdedit，就会产生
   上百条 SetKeySecurity（BOOTRS）和几十条 DeleteKey / SetValueKey（BOOTR）——
   bcdedit 打开 BCD store 时会做一次"规范化/迁移"写入，逐键逐值都进回调。
   drv_trace.txt 几秒涨几百行，把真正有用的记录挤掉（还拖慢整个 BCD 路径）。
   这里按"进程 + 60 秒窗口"限流：同一 pid 每窗口最多写 4 条 trace。
   拦截本身一次不少——SbgRegAudit 照常推事件，服务端已有 60 秒同类合并。 */
static volatile LONG gBootTraceWin = -1;
static volatile LONG gBootTracePid = 0;
static volatile LONG gBootTraceCnt = 0;

static BOOLEAN SbgBootTraceQuota(VOID)
{
    LONGLONG sec = (LONGLONG)(KeQueryInterruptTime() / 10000000ULL);
    LONG     win = (LONG)(sec / 60);
    ULONG    pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    LONG     cur = InterlockedCompareExchange(&gBootTraceWin, 0, 0);

    if (cur != win) {
        InterlockedExchange(&gBootTraceWin, win);
        InterlockedExchange(&gBootTracePid, (LONG)pid);
        InterlockedExchange(&gBootTraceCnt, 1);
        return TRUE;
    }
    if ((ULONG)InterlockedCompareExchange(&gBootTracePid, 0, 0) != pid) {
        InterlockedExchange(&gBootTracePid, (LONG)pid);
        InterlockedExchange(&gBootTraceCnt, 1);
        return TRUE;
    }
    return InterlockedIncrement(&gBootTraceCnt) <= 4;
}

static NTSTATUS SbgRegCallbackImpl(_In_opt_ PVOID CallbackContext,
                               _In_opt_ PVOID Argument1,
                               _In_opt_ PVOID Argument2)
{
    REG_NOTIFY_CLASS cls = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    UNICODE_STRING* name = NULL;
    const WCHAR* path = NULL;
    ULONG len = 0;
    WCHAR* tmp = NULL;
    BOOLEAN createOnly = FALSE;     /* 见下方 E113：建或开的语义，不能当写拦 */
    ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();

    UNREFERENCED_PARAMETER(CallbackContext);

    if (InterlockedCompareExchange(&gRegReady, 0, 0) == 0) return STATUS_SUCCESS;
    if (!(InterlockedCompareExchange(&gSubsys, 0, 0) & SBG_SUBSYS_REG)) return STATUS_SUCCESS;
    if (InterlockedCompareExchange(&gUnloading, 0, 0) != 0) return STATUS_SUCCESS;
    if (!Argument2) return STATUS_SUCCESS;
    if (KeGetCurrentIrql() > APC_LEVEL) return STATUS_SUCCESS;   /* 不在这上面冒险 */

    switch (cls) {
    case RegNtPreCreateKeyEx: {
        PREG_CREATE_KEY_INFORMATION c = (PREG_CREATE_KEY_INFORMATION)Argument2;
        /* v2.44：两个坑一起补掉。
           坑一：DesiredAccess 掩码当门禁不成立。RegCreateKeyEx 走"建或开"语义，
           回调送来时掩码常常是 0 或只带 KEY_QUERY_VALUE，一判就整条放行。
           坑二（关键）：调用方拿着父键句柄建子键时（RegCreateKeyEx(hKey, L"子键名")），
           CompleteName 只有 L"子键名" 这一小段，RootObject 才是父键。拿它去和
           "\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services" 比当然对不上，
           于是 Services / Winlogon / Run 下建子键全部漏过——v2.43 矩阵里唯一那条
           FAIL 就是它。这里补上：有 RootObject 就先把父键全路径查出来再拼。
           读侧不受影响：读走 NtOpenKey（RegNtPreOpenKeyEx），不进这个分支。
           v2.62（E113）：但仍然不能在这里"拒绝"。RegCreateKeyEx 是"建或开"语义，
           99% 的调用方只是拿它开一个已存在的键（豆包客户端就是这么读
           HKLM\SOFTWARE\Policies、HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters
           的），一旦按"写"拒绝，对方读不到策略/网络配置，于是不停重试，
           一分钟几十条"拒绝 + 气泡"，看起来像"豆包在篡改系统"。
           现在这里只记录、不放行判定：真正改内容一律走 SetValueKey / DeleteValueKey /
           DeleteKey / RenameKey 那几条，它们照样拒绝。 */
        if (!c || !c->CompleteName || !c->CompleteName->Buffer) return STATUS_SUCCESS;
        if (c->RootObject) {
            WCHAR root[SBG_MAX_PATH + 8];
            ULONG rl, nl;
            if (!SbgRegObjectPath(c->RootObject, root, ARRAYSIZE(root))) return STATUS_SUCCESS;
            rl = (ULONG)wcslen(root);
            nl = c->CompleteName->Length / sizeof(WCHAR);
            if (nl == 0 || rl + 1 + nl >= SBG_MAX_PATH) return STATUS_SUCCESS;
            tmp = (WCHAR*)ExAllocatePoolWithTag(NonPagedPool, (SBG_MAX_PATH + 8) * sizeof(WCHAR), SBG_POOL_TAG);
            if (!tmp) return STATUS_SUCCESS;
            RtlCopyMemory(tmp, root, (SIZE_T)rl * sizeof(WCHAR));
            tmp[rl] = L'\\';
            RtlCopyMemory(tmp + rl + 1, c->CompleteName->Buffer, (SIZE_T)nl * sizeof(WCHAR));
            tmp[rl + 1 + nl] = L'\0';
            path = tmp;
        } else {
            name = c->CompleteName;
        }
        createOnly = TRUE;
        break;
    }
    /* 整键级操作：一条就能把 ImagePath、Shell、服务组换掉，且完全绕过逐值检查。
       黑客工具（含部分安装器）用 NtReplaceKey/NtRestoreKey 覆盖整棵子树。 */
    case RegNtPreReplaceKey: {
        tmp = (WCHAR*)ExAllocatePoolWithTag(NonPagedPool, (SBG_MAX_PATH + 8) * sizeof(WCHAR), SBG_POOL_TAG);
        if (!tmp) return STATUS_SUCCESS;
        if (SbgRegObjectPath(((PREG_REPLACE_KEY_INFORMATION)Argument2)->Object, tmp, SBG_MAX_PATH + 8)) path = tmp;
        break;
    }
    case RegNtPreRestoreKey: {
        tmp = (WCHAR*)ExAllocatePoolWithTag(NonPagedPool, (SBG_MAX_PATH + 8) * sizeof(WCHAR), SBG_POOL_TAG);
        if (!tmp) return STATUS_SUCCESS;
        if (SbgRegObjectPath(((PREG_RESTORE_KEY_INFORMATION)Argument2)->Object, tmp, SBG_MAX_PATH + 8)) path = tmp;
        break;
    }
    case RegNtPreLoadKey: {
        tmp = (WCHAR*)ExAllocatePoolWithTag(NonPagedPool, (SBG_MAX_PATH + 8) * sizeof(WCHAR), SBG_POOL_TAG);
        if (!tmp) return STATUS_SUCCESS;
        if (SbgRegObjectPath(((PREG_LOAD_KEY_INFORMATION)Argument2)->Object, tmp, SBG_MAX_PATH + 8)) path = tmp;
        break;
    }
    case RegNtPreSetValueKey:
        tmp = (WCHAR*)ExAllocatePoolWithTag(NonPagedPool, (SBG_MAX_PATH + 8) * sizeof(WCHAR), SBG_POOL_TAG);
        if (!tmp) return STATUS_SUCCESS;
        if (SbgRegObjectPath(((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Object, tmp, SBG_MAX_PATH + 8)) {
            path = tmp;
        }
        break;
    case RegNtPreDeleteValueKey:
        tmp = (WCHAR*)ExAllocatePoolWithTag(NonPagedPool, (SBG_MAX_PATH + 8) * sizeof(WCHAR), SBG_POOL_TAG);
        if (!tmp) return STATUS_SUCCESS;
        if (SbgRegObjectPath(((PREG_DELETE_VALUE_KEY_INFORMATION)Argument2)->Object, tmp, SBG_MAX_PATH + 8)) {
            path = tmp;
        }
        break;
    case RegNtPreDeleteKey:
        tmp = (WCHAR*)ExAllocatePoolWithTag(NonPagedPool, (SBG_MAX_PATH + 8) * sizeof(WCHAR), SBG_POOL_TAG);
        if (!tmp) return STATUS_SUCCESS;
        if (SbgRegObjectPath(((PREG_DELETE_KEY_INFORMATION)Argument2)->Object, tmp, SBG_MAX_PATH + 8)) {
            path = tmp;
        }
        break;
    case RegNtPreRenameKey:
        tmp = (WCHAR*)ExAllocatePoolWithTag(NonPagedPool, (SBG_MAX_PATH + 8) * sizeof(WCHAR), SBG_POOL_TAG);
        if (!tmp) return STATUS_SUCCESS;
        if (SbgRegObjectPath(((PREG_RENAME_KEY_INFORMATION)Argument2)->Object, tmp, SBG_MAX_PATH + 8)) {
            path = tmp;
        }
        break;
    /* v2.72（D2）：SetKeySecurity 之前完全没管。实测（v2.71，密封态，未签名探针）：
       把 HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters 和
       HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon 的 ACL
       "读出来原样写回"（等价 WRITE_DAC）两次都成功——受保护键的 DACL 谁都能改，
       改完可以把 SYSTEM/Administrators 从键上摘掉，让后续维护、备份、卸载全部失手。
       这里只取结构首个成员（KeyObject），尾部字段差异一概不碰。 */
    case RegNtPreSetKeySecurity: {
        PVOID obj = *(PVOID*)Argument2;
        tmp = (WCHAR*)ExAllocatePoolWithTag(NonPagedPool, (SBG_MAX_PATH + 8) * sizeof(WCHAR), SBG_POOL_TAG);
        if (!tmp) return STATUS_SUCCESS;
        /* v2.74（D5）：v2.72 的三行临时取证 trace 已删除。SET_KEY_SECURITY 是热路径
           （每次 regedit / 权限写入都会进来），每事件写一次 drv_trace.txt 属于
           常态 I/O 开销，D2 已经收口，不需要再取证。 */
        if (SbgRegObjectPath(obj, tmp, SBG_MAX_PATH + 8)) path = tmp;
        break;
    }
    default:
        return STATUS_SUCCESS;
    }

    if (name) { path = name->Buffer; len = name->Length / sizeof(WCHAR); }
    else if (path) { len = (ULONG)wcslen(path); }
    /* v2.73（D3）：名字抽不出来时这里直接 return，把上面刚分配的 tmp 漏掉——
       这条路径只会出现在 SbgRegObjectPath 失败时，但它是攻击者可触发的
       （不断送解析不出对象名的请求即可按 1KB/次 泄漏非分页内存）。 */
    else { if (tmp) ExFreePoolWithTag(tmp, SBG_POOL_TAG); return STATUS_SUCCESS; }

    /* v2.51（E66）：原来 len > SBG_MAX_PATH 直接放行。注册表键路径没有长度上限，
       攻击者只要在受保护子树下面挂一串超长子键名，整条写操作就被"太长 → 放过"，
       而 SbgRegIsProtected 是**前缀**比较，前 1024 个字符足够判定它是不是在
       SERVICES / WINLOGON 这些子树里。这里改成截断后照常判定，不再用长度当免死金牌。 */
    if (len == 0) { if (tmp) ExFreePoolWithTag(tmp, SBG_POOL_TAG); return STATUS_SUCCESS; }
    if (len > SBG_MAX_PATH) len = SBG_MAX_PATH;

    InterlockedIncrement(&gStatRegSeen);
    /* v2.74u：引导配置（BCD hive）在密封态零豁免。
       起因（VM 实测，2026-12-27）：密封模式下 `bcdedit /set {default} description ...`
       照样成功——BCD 的修改不走文件写入，走的是挂载在
       \REGISTRY\MACHINE\BCD00000000 的 hive；那个键本来在保护区里，但注册表侧
       只按"请求者是否可信"放行，bcdedit 是微软签名，于是官方工具被滥用这条路没堵。
       用户在 2026-12-27 明确要求：引导区在密封模式下拦一切写入，不分官方/第三方；
       要改就切审批/维护模式。
       位置说明：排在 SbgRegIsProtected/SbgRegAllow 之前，先于所有信任判定短路；
       RegCreateKeyEx（建或开）语义仍然放行，避免"只是摸一下键"被误判成篡改 ——
       真正的落笔在 SetValue/DeleteValue/DeleteKey/RenameKey 这几条上照样拦得住。 */
    if (!createOnly && InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_SEALED &&
        SbgRegBootZone(path, len)) {
        /* v2.74v / v2.74w：ACL 调整（SetKeySecurity）不算"改引导配置"，放行。
           实测（VM，2026-12-27）：密封态下 bcdedit 一启动就先对 BCD00000000、
           Objects、每个 Objects\{guid} 各做一次 RegSetKeySecurity，一个进程能刷
           上百次。**这不是改引导内容**，拦下来只会让"改 ACL"这类内部动作失败，
           而真正的配置修改是后面的 DeleteKey / SetValueKey。
           v2.74w 起连 trace 也不再写：给了配额它会吃光 BOOTR 的配额
           （实测 BOOTRS 写满 4 条后，真正表示"拦住了"的 BOOTR 一条都留不下）。
           放行后落到后面的通用判定：\Windows 下的签名宿主仍放行、第三方照样拒。

           ⚠ 已实测确认的事实（v2.74v，VM）：把 SetKeySecurity 放行**并不能让
           `bcdedit /enum` 恢复可用**。bcdedit 打开 BCD store 时会做一次
           "规范化/迁移"写入 —— 日志里看到它同时对
           \Objects\{guid}\Elements\11000001、\...\Elements\12000002、
           \BCD00000000\Description 等发起 DeleteKey / SetValueKey。这些是真写入，
           密封态必须拦。所以**密封态下 bcdedit 全系命令（含只读 /enum）都会失败**，
           这是"引导区零豁免"的必然代价：要看/改引导配置，先切维护或审批模式。
           真正的落笔（SetValue / DeleteValue / DeleteKey / Rename / Replace /
           Restore / Load / UnLoad）继续零豁免，不受此处影响。 */
        if (cls != RegNtPreSetKeySecurity) {
            SbgRegAudit(path, len, pid);
            InterlockedIncrement(&gStatRegDenied);
            if (SbgBootTraceQuota()) SbgTrace("BOOTR", (ULONG)cls, len);  /* A=class B=路径长度 */
            if (tmp) ExFreePoolWithTag(tmp, SBG_POOL_TAG);
            return STATUS_ACCESS_DENIED;
        }
    }
    if (SbgRegIsProtected(path, len) && !SbgRegAllow()) {
        /* E113：建或开（RegCreateKeyEx）只是"摸了一下"受保护键，不当篡改拦，
           否则第三方程序连读环境/策略都被打断；真正落笔由下面几条通知拦。 */
        if (createOnly) {
            SbgTrace("REGOPEN", (ULONG)cls, pid);
            if (tmp) ExFreePoolWithTag(tmp, SBG_POOL_TAG);
            return STATUS_SUCCESS;
        }
        SbgRegAudit(path, len, pid);
        InterlockedIncrement(&gStatRegDenied);
        SbgTrace("REGHIT", (ULONG)cls, pid);
        if (tmp) ExFreePoolWithTag(tmp, SBG_POOL_TAG);
        return STATUS_ACCESS_DENIED;
    }
    if (tmp) ExFreePoolWithTag(tmp, SBG_POOL_TAG);
    return STATUS_SUCCESS;
}

/*============================== 挂起 ======================================*/
static FLT_PREOP_CALLBACK_STATUS SbgPendRequest(_In_ PFLT_CALLBACK_DATA Data,
                                                _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                _In_ ULONG Operation,
                                                _In_ PSBG_INFO Info,
                                                _Out_ PBOOLEAN Pended)
{
    PSBG_PENDING item;
    PSBG_INSTANCE_CTX inst = NULL;
    SBG_EVENT ev;
    NTSTATUS st;
    ULONG i, timeout;
    ULONG64 id;
    LARGE_INTEGER t;

    /* v2.50：把"这条请求到底有没有进队列"作为**逐请求**的返回值带出去。
       旧实现是外层在 SEH 里比较全局 gPendingCount 的前后差值来猜（审计第 9 条）：
       并发下别的线程完成一条就会让差值归零，于是"已经挂起"被判成"没挂起"，
       回调返回 SUCCESS_NO_CALLBACK 而这条 IRP 永远不会被完成 → 调用方卡死。
       现在由真正插入队列的那一层直接报告事实。 */
    if (Pended) *Pended = FALSE;

    if (InterlockedCompareExchange(&gUnloading, 0, 0) != 0) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    /* 双保险：非 IRP 型请求绝对不能入 CBDQ */
    if (!(Data->Flags & FLTFL_CALLBACK_DATA_IRP_OPERATION)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (InterlockedCompareExchange(&gPendingCount, 0, 0) >= SBG_MAX_PENDING) {
        /* 雪崩保护：直接拒绝，绝不让队列无限增长 */
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        InterlockedIncrement(&gStatDenied);
        return FLT_PREOP_COMPLETE;
    }

    for (i = 0; i < SBG_MAX_INSTANCES; i++) {
        if (gInstances[i].InUse && gInstances[i].Instance == FltObjects->Instance) {
            inst = &gInstances[i];
            break;
        }
    }
    if (!inst) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    item = ExAllocatePoolWithTag(NonPagedPool, sizeof(SBG_PENDING), SBG_POOL_TAG);
    if (!item) {
        Data->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    RtlZeroMemory(item, sizeof(*item));

    id = (ULONG64)InterlockedIncrement64((LONG64*)&gNextId);
    timeout = (ULONG)InterlockedCompareExchange(&gTimeoutSeconds, 0, 0);
    if (InterlockedCompareExchange(&gInstallModeLeft, 0, 0) > 0) timeout = 300;
    if (timeout == 0) timeout = 30;

    item->Data = Data;
    item->Inst = inst;
    item->Id = id;
    item->Pid = Info->Pid;
    item->Operation = Operation;
    item->State = 0;
    item->EnqueueTick = KeQueryInterruptTime();
    item->ExpireSeconds = timeout;
    RtlStringCchCopyW(item->Path, SBG_MAX_PATH, Info->Rel);
    RtlStringCchCopyW(item->Image, SBG_MAX_PROC_PATH, Info->Image);

    /* 先入全局链，再入 CBDQ：反过来的话取消回调可能在入链前就跑，
       造成 item 被回收而这里还在使用。
       v2.51（E11）：中间这段"已入链、还没进队列"的窗口里，如果服务端恰好发来
       一条同 Id 的 DECIDE，它会抢到这条 item 并去 FltCbdqRemoveIo —— 队列里还
       没有这个 I/O，取不到，于是这条请求永远不会完成。这里用一个过渡状态 3
       把窗口关掉：只有真正插入成功后才把 State 放回 0（可决策）。 */
    item->State = 3;                       /* 3 = 正在入队，不接受决策 */
    SbgAddPending(item);

    Data->QueueContext[0] = item;
    st = FltCbdqInsertIo(&inst->Queue, Data, &item->QueueCtx, item);
    if (!NT_SUCCESS(st)) {
        Data->QueueContext[0] = NULL;
        SbgUnlinkPending(item);
        InterlockedExchange(&item->State, 1);
        SbgQueueReapOnce(item);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        InterlockedIncrement(&gStatDenied);
        return FLT_PREOP_COMPLETE;
    }
    /* 若这期间已被取消（取消回调把 State 置成 2），不要覆盖回 0 */
    InterlockedCompareExchange(&item->State, 0, 3);

    /* v2.51（E17）：从这里开始这条 IRP 已经"归我们完成"了，必须第一时间把事实
       告诉调用者。旧顺序是放到函数最后才置 Pended=TRUE，中间任何一次异常被
       外层 SEH 吃掉，外层就会返回 SUCCESS_NO_CALLBACK —— 而 IRP 其实已经挂起，
       于是永远没人完成它（调用方原地卡死）。 */
    if (Pended) *Pended = TRUE;

    InterlockedIncrement(&gStatIntercepted);

    RtlZeroMemory(&ev, sizeof(ev));
    KeQuerySystemTime(&t);
    ev.Id = id;
    ev.Pid = Info->Pid;
    ev.Tid = Info->Tid;
    ev.Operation = Operation;
    /* 只有 IRP_MJ_CREATE 才有 SecurityContext；WRITE/SET_INFO 上这个位置是
       Length/Key，当成指针解引用必定蓝屏 */
    if (Data->Iopb->MajorFunction == IRP_MJ_CREATE && Data->Iopb->Parameters.Create.SecurityContext) {
        ev.DesiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
        ev.CreateDisposition = (ULONG)Data->Iopb->Parameters.Create.Options;
    }
    ev.TimeStamp = (ULONG64)t.QuadPart;
    ev.ExpireSeconds = timeout;
    RtlStringCchCopyW(ev.Path, SBG_MAX_PATH, Info->Rel);
    RtlStringCchCopyW(ev.ProcessPath, SBG_MAX_PROC_PATH, Info->Image);
    SbgPushEvent(&ev);

    return FLT_PREOP_PENDING;
}

/* 审计模式：只记录 */
static VOID SbgAuditEventEx(_In_ PFLT_CALLBACK_DATA Data, _In_ PSBG_INFO Info, _In_ ULONG Operation,
                            _In_ ULONG Extra, _In_opt_ PCWSTR AltPath, _In_ ULONG Flags)
{
    SBG_EVENT ev;
    LARGE_INTEGER t;

    RtlZeroMemory(&ev, sizeof(ev));
    KeQuerySystemTime(&t);
    InterlockedIncrement(&gStatIntercepted);
    ev.Id = 0;
    ev.Pid = Info->Pid;
    ev.Tid = Info->Tid;
    ev.Operation = Operation;
    ev.FileInformationClass = Extra;
    ev.TimeStamp = (ULONG64)t.QuadPart;
    if (Data->Iopb->MajorFunction == IRP_MJ_CREATE && Data->Iopb->Parameters.Create.SecurityContext) {
        ev.DesiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }
    /* v2.82k：AltPath 非空时用它替代源路径（Flags 里会有 SBG_EVF_DST 说明这一点），
       服务侧据此把日志写成"目标 xxx"，不再让人误以为拦的是源文件。 */
    RtlStringCchCopyW(ev.Path, SBG_MAX_PATH, AltPath ? AltPath : Info->Rel);
    ev.Flags = Flags;
    RtlStringCchCopyW(ev.ProcessPath, SBG_MAX_PROC_PATH, Info->Image);
    SbgPushEvent(&ev);
}

static VOID SbgAuditEvent(_In_ PFLT_CALLBACK_DATA Data, _In_ PSBG_INFO Info, _In_ ULONG Operation, _In_ ULONG Extra)
{
    SbgAuditEventEx(Data, Info, Operation, Extra, NULL, 0);
}

/*============================== 前置回调 ==================================*/

/* 统一的"能不能在这里干活"判定：IRQL、I/O 类型、内核发起、分页 I/O */
static BOOLEAN SbgCanInspect(_In_ PFLT_CALLBACK_DATA Data)
{
    if (InterlockedCompareExchange(&gUnloading, 0, 0) != 0) return FALSE;
    /* 只有 IRP 型 I/O 才能挂起。fast I/O / FS_FILTER 的 CBD 背后没有 IRP，
       FltCbdqInsertIo 会去取那个不存在的 IRP（实测取到 NULL）→ 0x3B 蓝屏 */
    if (!(Data->Flags & FLTFL_CALLBACK_DATA_IRP_OPERATION)) return FALSE;
    if (Data->Flags & (FLTFL_CALLBACK_DATA_FAST_IO_OPERATION |
                       FLTFL_CALLBACK_DATA_FS_FILTER_OPERATION)) return FALSE;
    if (Data->RequestorMode == KernelMode) return FALSE;
    if (Data->Iopb->IrpFlags & (IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO)) return FALSE;
    /* FltGetFileNameInformation 只能在 <= APC_LEVEL 调，否则直接蓝屏 */
    if (KeGetCurrentIrql() > APC_LEVEL) return FALSE;
    return TRUE;
}

/*======================== 引导卷（ESP）专用通道 ==========================*/
/* v2.74z：为什么单开一条通道，而不是把 FAT 卷塞进现有判定链：
     1) 现有链的第一道是 SbgCollectInfo + SbgInfoSkippable，而它在 RelLen==0 时是
        **放行**；FAT 卷上 FltGetFileNameInformation 的行为不如 NTFS 稳定，一旦
        名字抽不出来就白放 —— 对引导分区来说等于没保护。
     2) 引导分区的内容是固定的（\EFI、\bootmgr、\Boot），不需要按路径白名单判断，
        整卷"密封态一律拒写"就是用户要的语义，也最不容易被路径形态绕过。
     3) 普通 FAT 卷（U 盘、SD 卡）必须保持"完全不干预"，否则插个 U 盘就被拦。

   所以：非 NTFS 卷在四个写类回调的最前面走这条 gate —— 不是引导卷就整体放行，
   是引导卷且在密封态就一律 STATUS_MEDIA_WRITE_PROTECTED，维护/审批/审计模式放行。

   引导卷的识别用"卷容量"：ESP 通常是 100~500MB 的 FAT32 小卷，这里阈值 2GB。
   探测只做一次（BootProbed 占位），探不到就清零等下次 PASSIVE 再试，不会反复查。 */
#define SBG_BOOTVOL_MAX_MB   2048u

#define SBG_FATGATE_CONTINUE 0u   /* 不是非 NTFS 卷：交给常规判定链 */
#define SBG_FATGATE_PASS     1u   /* 非 NTFS 卷，本请求直接放行 */
#define SBG_FATGATE_DENY     2u   /* 引导卷 + 密封 + 写：已拒绝（IoStatus 已设） */

static PSBG_INSTANCE_CTX SbgFindInst(_In_opt_ PFLT_INSTANCE Instance)
{
    ULONG i;
    if (!Instance) return NULL;
    for (i = 0; i < SBG_MAX_INSTANCES; i++) {
        if (gInstances[i].InUse && gInstances[i].Instance == Instance) return &gInstances[i];
    }
    return NULL;
}

/* v2.74aa（外部审查 P0-2）：四态原子探测。
   返回 SBG_BV_BOOT / SBG_BV_NOTBOOT 是确定结论；SBG_BV_UNKNOWN / SBG_BV_PROBING
   表示"还没探明"——调用方在密封态下必须按引导卷保守处理，否则首次探测期间的
   并发写会看到"0"直接放行（原实现的真实漏洞）。 */
static LONG SbgEnsureBootState(_In_ PSBG_INSTANCE_CTX inst, _In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    LONG st;
    ULONGLONG mb = 0;

    st = InterlockedCompareExchange(&inst->BootState, 0, 0);
    if (st == SBG_BV_BOOT || st == SBG_BV_NOTBOOT) return st;

    /* 卷查询只能在 PASSIVE_LEVEL 发 */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return SBG_BV_PROBING;

    /* 只有 UNKNOWN 能转 PROBING；已经是 PROBING 说明别的线程在探，等他 */
    if (InterlockedCompareExchange(&inst->BootState, SBG_BV_PROBING, SBG_BV_UNKNOWN) != SBG_BV_UNKNOWN)
        return SBG_BV_PROBING;

    /* setup 里没探明介质属性时补一次（同样接受 STATUS_BUFFER_OVERFLOW） */
    if (InterlockedCompareExchange(&inst->IsExtMedia, 0, 0) < 0) {
        FLT_VOLUME_PROPERTIES vp;
        ULONG vplen = 0;
        NTSTATUS pst;

        RtlZeroMemory(&vp, sizeof(vp));
        pst = FltGetVolumeProperties(FltObjects->Volume, &vp, sizeof(vp), &vplen);
        if (pst == STATUS_BUFFER_OVERFLOW || NT_SUCCESS(pst)) {
            InterlockedExchange(&inst->IsExtMedia,
                                (vp.DeviceCharacteristics &
                                 (FILE_REMOVABLE_MEDIA | FILE_PORTABLE_DEVICE)) ? 1 : 0);
            if (pst == STATUS_BUFFER_OVERFLOW && SbgBootTraceQuota())
                SbgTrace("BOOTVP", (ULONG)pst, vplen);
        }
    }

    {
        FILE_FS_SIZE_INFORMATION fsi;
        IO_STATUS_BLOCK iosb;
        NTSTATUS qst;

        RtlZeroMemory(&fsi, sizeof(fsi));
        RtlZeroMemory(&iosb, sizeof(iosb));
        /* 本 WDK 的签名是 (Instance, IoStatusBlock, Buffer, Length, Class) */
        qst = FltQueryVolumeInformation(FltObjects->Instance, &iosb,
                                        &fsi, sizeof(fsi), FileFsSizeInformation);
        /* 除零保护：畸形卷可能报 0 扇区/簇 */
        if (NT_SUCCESS(qst) && fsi.SectorsPerAllocationUnit && fsi.BytesPerSector) {
            ULONGLONG total = (ULONGLONG)fsi.TotalAllocationUnits.QuadPart *
                              (ULONGLONG)fsi.SectorsPerAllocationUnit *
                              (ULONGLONG)fsi.BytesPerSector;
            mb = total >> 20;
        }
    }

    if (mb == 0) {
        /* 这次没探成（查询失败）：退回 UNKNOWN，允许下一轮 PASSIVE 重试。
           注意退回 UNKNOWN 而不是停在 PROBING —— 否则一次失败就永久"未定"。 */
        InterlockedExchange(&inst->BootState, SBG_BV_UNKNOWN);
        return SBG_BV_PROBING;
    }

    st = (mb <= SBG_BOOTVOL_MAX_MB &&
          InterlockedCompareExchange(&inst->IsExtMedia, 0, 0) == 0) ? SBG_BV_BOOT : SBG_BV_NOTBOOT;
    InterlockedExchange(&inst->BootState, st);
    if (SbgBootTraceQuota()) {
        ULONG ext = (InterlockedCompareExchange(&inst->IsExtMedia, 0, 0) == 1) ? 1u : 0u;
        SbgTrace("BOOTV", (ULONG)mb,
                 (ULONG)(((st == SBG_BV_BOOT) ? 1u : 0u) | (ext << 8)));
    }
    return st;
}

static ULONG SbgBootVolGate(_In_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    PSBG_INSTANCE_CTX inst;
    ULONG writeIntent = 0;
    ULONG pid;
    ULONG mode;
    LONG bstate;

    inst = SbgFindInst(FltObjects->Instance);
    if (!inst) return SBG_FATGATE_CONTINUE;
    if (InterlockedCompareExchange(&inst->IsFat, 0, 0) == 0) return SBG_FATGATE_CONTINUE;

    bstate = SbgEnsureBootState(inst, FltObjects);
    if (bstate == SBG_BV_NOTBOOT)
        return SBG_FATGATE_PASS;   /* 普通 FAT 卷：保持"不保护"，绝不能误伤 U 盘 */

    mode = InterlockedCompareExchange(&gMode, 0, 0);

    /* 未探明（UNKNOWN / PROBING）：非密封态本来就要放行，直接给出 PASS；
       密封态则落到下面的写意图判定 —— 只拦写、读照放，宁可错拒一次也不漏放。 */
    if (bstate != SBG_BV_BOOT && mode != SBG_MODE_SEALED)
        return SBG_FATGATE_PASS;

    if (Data->Iopb->MajorFunction == IRP_MJ_CREATE) {
        ULONG access = Data->Iopb->Parameters.Create.SecurityContext ?
                       Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess : 0;
        UCHAR disp = (UCHAR)(Data->Iopb->Parameters.Create.Options >> 24);
        writeIntent = (access & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                                 FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER |
                                 GENERIC_WRITE | GENERIC_ALL)) != 0;
        if (disp == FILE_CREATE || disp == FILE_OVERWRITE ||
            disp == FILE_OVERWRITE_IF || disp == FILE_SUPERSEDE) writeIntent = 1;
    } else {
        /* IRP_MJ_WRITE / SET_INFORMATION / FILE_SYSTEM_CONTROL 本身就是改写通道 */
        writeIntent = 1;
    }
    if (!writeIntent) return SBG_FATGATE_PASS;   /* 只读打开、读、查询：必须放过，否则开不了机 */

    pid = (ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data);

    if (mode != SBG_MODE_SEALED) {
        if (mode == SBG_MODE_AUDIT && SbgBootTraceQuota())
            SbgTrace("BOOTVA", (ULONG)Data->Iopb->MajorFunction, pid);
        return SBG_FATGATE_PASS;   /* 要改引导分区就切维护/审批模式 —— 用户明确口径 */
    }

    if (bstate != SBG_BV_BOOT && SbgBootTraceQuota())
        SbgTrace("BOOTVU", (ULONG)Data->Iopb->MajorFunction, pid);   /* 未探明就保守拒 */

    if (SbgBootTraceQuota())
        SbgTrace("BOOTVD", (ULONG)Data->Iopb->MajorFunction, pid);
    /* v2.74z：这里只 SbgTrace 的话，用户只能在 drv_trace.txt 里翻到，服务日志一片安静。
       引导分区被拦是"用户应当知道"的事件（尤其有人手动 bcdedit 时会莫名其妙失败），
       所以补一条审计：Realse 一个最小 SBG_INFO —— 路径填 \ <引导分区> 作为标识，
       进程名按 EPROCESS 15 字节硬边界取（与 SbgCollectInfo 同一口径，不越界）。
       服务侧有 DenyDedup(60s) 去重，不会刷屏。 */
    {
        SBG_INFO ti;
        PEPROCESS proc;
        PCHAR base;

        RtlZeroMemory(&ti, sizeof(ti));
        ti.Pid = pid;
        ti.Tid = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
        /* v2.82k：原来只写 `\<引导分区>`，日志里看不出碰的是 BCD 还是别的文件，
           于是"每次开机都有几条拒在引导分区"这件事只能靠猜（本轮就被 WaaSMedic
           写 BCD 和 SysMain 扫 ESP 混在一起）。这里尽力补上卷内相对名；
           取不到名字才退回原来的标记，绝不影响拒绝本身。 */
        RtlStringCchCopyW(ti.Rel, SBG_MAX_PATH, L"\\<引导分区>");
        if (KeGetCurrentIrql() <= APC_LEVEL) {
            PFLT_FILE_NAME_INFORMATION bni = NULL;
            NTSTATUS bst = FltGetFileNameInformation(Data,
                            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &bni);
            if (NT_SUCCESS(bst) && bni) {
                PWSTR brel = NULL;
                USHORT brl = 0;
                SbgRelativePath(&bni->Name, &brel, &brl);
                /* v2.82k 实测修正（2831 首装，ESP 写测试）：SbgRelativePath 的
                   RelLen 是**字符数**（内部 SbgVolRel 的 N 已是 Length/sizeof(WCHAR)）。
                   先前按字节再除 2，`\SBGTEST.TXT` 只剩 `\SBGTE` 进日志。
                   这里不再做任何单位换算，直接按字符数拼接。 */
                if (brel && brl > 0)
                    (void)RtlStringCchCatNW(ti.Rel, SBG_MAX_PATH, brel, brl);
                FltReleaseFileNameInformation(bni);
            } else {
                if (SbgBootTraceQuota()) SbgTrace("BVNM", (ULONG)bst, 0);
            }
        }
        proc = FltGetRequestorProcess(Data);
        base = proc ? PsGetProcessImageFileName(proc) : NULL;
        if (base) {
            ULONG k = 0;
            while (k < 15 && base[k] != 0) { ti.Image[k] = (WCHAR)(UCHAR)base[k]; k++; }
            ti.Image[k] = L'\0';
        }
        SbgSealedDenyNow(Data, &ti, SBG_OP_SEALED_BLOCK, (ULONG)Data->Iopb->MajorFunction);
    }
    return SBG_FATGATE_DENY;
}

/* v2.64（E118，实测后回退）：曾试图在这里拦“以写方式打开卷设备”
   （\\.\C: / \Device\HarddiskVolumeX），因为按扇区直写能绕开一切按路径的只读保护。
   上机实测结论：minifilter 的 pre-create **收不到卷打开请求**
   （驱动 trace 里 VOLWR/VOLBLK 一条都没有，而 \\.\C: 的写打开照旧成功），
   这条路径对 minifilter 不可达。要覆盖它必须在卷/磁盘设备栈上另挂过滤驱动，
   属于架构级改动，本版不做。残余风险记在缺陷清单 R3：
   管理员权限进程可对卷/物理盘直写，封章只能事后发现。 */
static FLT_PREOP_CALLBACK_STATUS SbgPreCreateImpl(PFLT_CALLBACK_DATA Data,
                                              PCFLT_RELATED_OBJECTS FltObjects,
                                              PVOID* CompletionContext,
                                              _Out_ PBOOLEAN Pended)
{
    PSBG_INFO info;
    ULONG access;
    BOOLEAN writeIntent;
    UCHAR disposition;
    FLT_PREOP_CALLBACK_STATUS ret;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (!SbgCanInspect(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!(InterlockedCompareExchange(&gSubsys, 0, 0) & SBG_SUBSYS_FILE))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_MAINTENANCE)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    /* v2.74z：引导卷（ESP/FAT 小卷）通道必须排在最前。放在常规判定之后是不行的：
       常规链在"名字抽不出来"时是放行，而 FAT 卷恰恰最容易抽不出名字。 */
    {
        ULONG bv = SbgBootVolGate(Data, FltObjects);
        if (bv == SBG_FATGATE_DENY) return FLT_PREOP_COMPLETE;
        if (bv == SBG_FATGATE_PASS) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* 目录枚举/符号链接/ oplock 场景一律放行 */
    if (Data->Iopb->OperationFlags & (SL_OPEN_TARGET_DIRECTORY | SL_OPEN_PAGING_FILE | SL_STOP_ON_SYMLINK))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    disposition = (UCHAR)(Data->Iopb->Parameters.Create.Options >> 24);
    if (Data->Iopb->Parameters.Create.Options & FILE_COMPLETE_IF_OPLOCKED)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    /* 目录对象：只拦"新建目录"。spoolsv/wbem 在开机阶段会直接对 \Windows\System32、
       ...\spool 这类已存在的目录做写打开，这种必须放行，否则打印机/WMI 会被拖死；
       但实测原先一刀放行后，普通进程能在 System32 / Common Files 里凭空造目录，
       所以创建分支要继续往下走，交给封章判定（微软签名照放，其他一律拒）。 */
    if (Data->Iopb->Parameters.Create.Options & FILE_DIRECTORY_FILE) {
        if (!(disposition == FILE_CREATE || disposition == FILE_OPEN_IF ||
              disposition == FILE_OVERWRITE_IF || disposition == FILE_SUPERSEDE))
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (FltObjects->FileObject && (FltObjects->FileObject->Flags & FO_STREAM_FILE))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    info = (PSBG_INFO)ExAllocatePoolWithTag(NonPagedPool, sizeof(SBG_INFO), SBG_POOL_TAG);
    if (!info) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    SbgCollectInfo(Data, info);

    /* v2.67（E120）：这里原本是驱动层“改名重定向”的实现（由 IOCTL Kind==1/2 打开，
       而服务从未下发过，gRedirectEnabled 恒为 0）。整块已摘除，理由见文件头部注释：
       一段永不执行、但一旦被打开就会改写 FILE_OBJECT->FileName 的死代码，
       风险大于价值；路径重定向统一由用户态目录联接承担。
       位置换成取证探针：密封模式下若这次确实要写、却连卷内相对路径都抽不出来，
       就留一行 NAME0（第三列 1 = 名字取到了但不是卷内路径，0 = 名字完全取不到）。
       行为不变（仍放行）；等实测出这类请求的真实分布，再决定是否收紧判定。 */
    if (info->RelLen == 0 && InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_SEALED) {
        access = Data->Iopb->Parameters.Create.SecurityContext ?
                 Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess : 0;
        if ((access & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                       FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER |
                       GENERIC_WRITE | GENERIC_ALL)) ||
            disposition == FILE_CREATE || disposition == FILE_OVERWRITE ||
            disposition == FILE_OVERWRITE_IF || disposition == FILE_SUPERSEDE) {
            SbgTrace("NAME0", disposition, info->NameKnown ? 1ul : 0ul);
        }
    }

    /* v2.80 取证（P0）：\Windows 树内的可执行载荷到底走到了哪一步。
       实测（VM，2026-12-27，密封态，同一 powershell 进程内对照）：
         \Windows\Temp\zz1.exe      → 写入成功（不该）
         \Windows\Temp\zz2.txt      → 成功（豁免区，符合预期）
         \Windows\System32\zz3.exe  → 拒绝
         \Windows\System32\zz4.log  → 拒绝
         \Windows\Temp\zzsub\zz5.exe → 拒绝（要新建子目录那一步被拦）
       同进程、同扩展名、同一棵树，只有"Temp 根下一级 .exe"被放过 —— 说明它没进
       SbgSealedVerdict，是在更早的 skip 分支里被放掉的。P_BEFORE 在这里打点，
       配合 SbgInfoSkippable 里的 S_* 与 V_DENY/E_*，三处一对就能定位到具体那一行。 */
    if (info->RelLen && SBG_PRE(info->Rel, info->RelLen, L"\\Windows") &&
        SbgExecExt(info->Rel, info->RelLen))
        SbgTrace("P_BEFORE", (ULONG)info->Pid, (ULONG)info->RelLen);

    if (SbgInfoSkippable(Data, info)) {
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    access = Data->Iopb->Parameters.Create.SecurityContext ?
             Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess : 0;

    writeIntent = (access & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                             FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER |
                             GENERIC_WRITE | GENERIC_ALL)) != 0;
    if (disposition == FILE_CREATE || disposition == FILE_OVERWRITE ||
        disposition == FILE_OVERWRITE_IF || disposition == FILE_SUPERSEDE) writeIntent = TRUE;

    if (!writeIntent) {
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_AUDIT) {
        SbgAuditEvent(Data, info, SBG_OP_CREATE_WRITE, disposition);
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (info->RelLen && SBG_PRE(info->Rel, info->RelLen, L"\\Windows") &&
        SbgExecExt(info->Rel, info->RelLen))
        SbgTrace("P_TOVERDICT", (ULONG)info->Pid, (ULONG)info->RelLen);

    {
        ULONG v = SbgSealedVerdict(Data, info);
        if (v == SBG_SEAL_ALLOW) { ExFreePoolWithTag(info, SBG_POOL_TAG); return FLT_PREOP_SUCCESS_NO_CALLBACK; }
        if (v == SBG_SEAL_DENY) {
            SbgSealedDenyNow(Data, info, SBG_OP_CREATE_WRITE, disposition);
            ExFreePoolWithTag(info, SBG_POOL_TAG);
            return FLT_PREOP_COMPLETE;
        }
    }

    /* v2.80a（D5）：CatRoot / CatRoot2 这类探测在审批模式下直接拒，不进队列 */
    if (SbgApprovalFastDeny(info)) {
        SbgSealedDenyNow(Data, info, SBG_OP_CREATE_WRITE, disposition);
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_COMPLETE;
    }

    if (SbgApprovalAutoAllow(Data, info)) {
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ret = SbgPendRequest(Data, FltObjects, SBG_OP_CREATE_WRITE, info, Pended);
    ExFreePoolWithTag(info, SBG_POOL_TAG);
    return ret;
}

static FLT_PREOP_CALLBACK_STATUS SbgPreWriteImpl(PFLT_CALLBACK_DATA Data,
                                             PCFLT_RELATED_OBJECTS FltObjects,
                                             PVOID* CompletionContext,
                                             _Out_ PBOOLEAN Pended)
{
    PSBG_INFO info;
    FLT_PREOP_CALLBACK_STATUS ret;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (!SbgCanInspect(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!(InterlockedCompareExchange(&gSubsys, 0, 0) & SBG_SUBSYS_FILE))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_MAINTENANCE)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    /* v2.74z：引导卷通道（ESP 上的写入不经过路径判定，直接按卷拦） */
    {
        ULONG bv = SbgBootVolGate(Data, FltObjects);
        if (bv == SBG_FATGATE_DENY) return FLT_PREOP_COMPLETE;
        if (bv == SBG_FATGATE_PASS) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    info = (PSBG_INFO)ExAllocatePoolWithTag(NonPagedPool, sizeof(SBG_INFO), SBG_POOL_TAG);
    if (!info) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    SbgCollectInfo(Data, info);

    if (SbgInfoSkippable(Data, info)) {
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_AUDIT) {
        SbgAuditEvent(Data, info, SBG_OP_WRITE, 0);
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    {
        ULONG v = SbgSealedVerdict(Data, info);
        if (v == SBG_SEAL_ALLOW) { ExFreePoolWithTag(info, SBG_POOL_TAG); return FLT_PREOP_SUCCESS_NO_CALLBACK; }
        if (v == SBG_SEAL_DENY) {
            SbgSealedDenyNow(Data, info, SBG_OP_WRITE, 0);
            ExFreePoolWithTag(info, SBG_POOL_TAG);
            return FLT_PREOP_COMPLETE;
        }
    }

    /* v2.80a（D5）：同上，审批模式下 CatRoot / CatRoot2 不排队 */
    if (SbgApprovalFastDeny(info)) {
        SbgSealedDenyNow(Data, info, SBG_OP_WRITE, 0);
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_COMPLETE;
    }

    if (SbgApprovalAutoAllow(Data, info)) {
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ret = SbgPendRequest(Data, FltObjects, SBG_OP_WRITE, info, Pended);
    ExFreePoolWithTag(info, SBG_POOL_TAG);
    return ret;
}

/*--------------------------------------------------------------------------
  IRP_MJ_FILE_SYSTEM_CONTROL —— 绕过 IRP_MJ_WRITE 的改写通道（v2.51 E58）

  为什么必须拦：`FSCTL_SET_ZERO_DATA` 能把一个文件的全部数据清零，走的却是
  FILE_SYSTEM_CONTROL，一个字节的 IRP_MJ_WRITE 都不发。之前只挂了 CREATE /
  WRITE / SET_INFORMATION，于是"密封只读"状态下执行
      fsutil file zero  C:\Windows\System32\xxx.dll
  照样成功，封章事后才发现内容变了。同类还有：
    · FSCTL_DUPLICATE_EXTENTS_TO_FILE / FSCTL_OFFLOAD_WRITE —— 从别的文件把数据整块搬进来
    · FSCTL_SET_REPARSE_POINT / FSCTL_DELETE_REPARSE_POINT —— 把系统目录里的东西换成联接
    · FSCTL_SET_COMPRESSION / FSCTL_SET_SPARSE / FSCTL_SET_ENCRYPTION / FSCTL_SET_INTEGRITY_INFORMATION
      —— 改文件属性，会连带改变读出来的数据形态
  这些一律按"改写"处理，走与写相同的封章判定；其余 FSCTL（查询、oplock、
  卷信息）一律快速放行，避免把系统 IO 拖慢。
--------------------------------------------------------------------------*/
#define SBG_FSCTL_SET_ZERO_DATA              0x000980C8u
#define SBG_FSCTL_DUPLICATE_EXTENTS_TO_FILE  0x00098344u
#define SBG_FSCTL_OFFLOAD_WRITE              0x000942BCu
#define SBG_FSCTL_SET_REPARSE_POINT          0x000900A4u
#define SBG_FSCTL_DELETE_REPARSE_POINT       0x000900ACu
#define SBG_FSCTL_SET_COMPRESSION            0x0009C040u
#define SBG_FSCTL_SET_SPARSE                 0x000900C4u
#define SBG_FSCTL_SET_ENCRYPTION             0x000900D7u
#define SBG_FSCTL_SET_INTEGRITY_INFORMATION  0x0009C280u
#define SBG_FSCTL_MARK_HANDLE                0x000900FCu
/* v2.51（E90）：同一批功能的 _EX / 变体码漏了 —— 攻击者只要换用另一个码，
   前面那些拦截就白设。数值按 winioctl.h 的 CTL_CODE(9,F,0,A) 手算：
   9<<16 | A<<14 | F<<2 */
#define SBG_FSCTL_DUPLICATE_EXTENTS_TO_FILE_EX 0x000983E8u  /* F=250, WRITE */
#define SBG_FSCTL_SET_INTEGRITY_INFORMATION_EX 0x0009C380u  /* F=224, ANY   */
#define SBG_FSCTL_SET_OBJECT_ID                0x00090098u  /* F=38,  SPECIAL */
#define SBG_FSCTL_SET_OBJECT_ID_EXTENDED       0x000900BCu  /* F=47,  SPECIAL */
#define SBG_FSCTL_FILE_LEVEL_TRIM              0x00098208u  /* F=130, WRITE */
#define SBG_FSCTL_DELETE_EXTERNAL_BACKING      0x00090314u  /* F=197, SPECIAL */

static BOOLEAN SbgFsCtlMutating(_In_ ULONG Code)
{
    switch (Code) {
    case SBG_FSCTL_SET_ZERO_DATA:
    case SBG_FSCTL_DUPLICATE_EXTENTS_TO_FILE:
    case SBG_FSCTL_DUPLICATE_EXTENTS_TO_FILE_EX:
    case SBG_FSCTL_OFFLOAD_WRITE:
    case SBG_FSCTL_SET_REPARSE_POINT:
    case SBG_FSCTL_DELETE_REPARSE_POINT:
    case SBG_FSCTL_SET_COMPRESSION:
    case SBG_FSCTL_SET_SPARSE:
    case SBG_FSCTL_SET_ENCRYPTION:
    case SBG_FSCTL_SET_INTEGRITY_INFORMATION:
    case SBG_FSCTL_SET_INTEGRITY_INFORMATION_EX:
    case SBG_FSCTL_MARK_HANDLE:
    case SBG_FSCTL_SET_OBJECT_ID:
    case SBG_FSCTL_SET_OBJECT_ID_EXTENDED:
    case SBG_FSCTL_FILE_LEVEL_TRIM:
    case SBG_FSCTL_DELETE_EXTERNAL_BACKING:
        return TRUE;
    default:
        return FALSE;
    }
}

static FLT_PREOP_CALLBACK_STATUS SbgPreFsCtlImpl(PFLT_CALLBACK_DATA Data,
                                                 PCFLT_RELATED_OBJECTS FltObjects,
                                                 PVOID* CompletionContext,
                                                 _Out_ PBOOLEAN Pended)
{
    PSBG_INFO info;
    FLT_PREOP_CALLBACK_STATUS ret;
    ULONG code;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (Data->Iopb->MajorFunction == IRP_MJ_FILE_SYSTEM_CONTROL &&
        Data->Iopb->MinorFunction != IRP_MN_USER_FS_REQUEST) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;   /* 挂载/卸载/设备控制之类，与文件内容无关 */
    }
    code = Data->Iopb->Parameters.FileSystemControl.Common.FsControlCode;
    if (!SbgFsCtlMutating(code)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    if (!SbgCanInspect(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!(InterlockedCompareExchange(&gSubsys, 0, 0) & SBG_SUBSYS_FILE))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_MAINTENANCE)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    /* v2.74z：引导卷通道（FSCTL 是绕过 IRP_MJ_WRITE 的改写通道，必须一起管） */
    {
        ULONG bv = SbgBootVolGate(Data, FltObjects);
        if (bv == SBG_FATGATE_DENY) return FLT_PREOP_COMPLETE;
        if (bv == SBG_FATGATE_PASS) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    info = (PSBG_INFO)ExAllocatePoolWithTag(NonPagedPool, sizeof(SBG_INFO), SBG_POOL_TAG);
    if (!info) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    SbgCollectInfo(Data, info);

    if (SbgInfoSkippable(Data, info)) {
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_AUDIT) {
        SbgAuditEvent(Data, info, SBG_OP_WRITE, code);
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    {
        ULONG v = SbgSealedVerdict(Data, info);
        if (v == SBG_SEAL_ALLOW) { ExFreePoolWithTag(info, SBG_POOL_TAG); return FLT_PREOP_SUCCESS_NO_CALLBACK; }
        if (v == SBG_SEAL_DENY) {
            SbgSealedDenyNow(Data, info, SBG_OP_WRITE, code);
            ExFreePoolWithTag(info, SBG_POOL_TAG);
            return FLT_PREOP_COMPLETE;
        }
    }

    /* v2.80a（D5）：同上，审批模式下 CatRoot / CatRoot2 不排队 */
    if (SbgApprovalFastDeny(info)) {
        SbgSealedDenyNow(Data, info, SBG_OP_WRITE, code);
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_COMPLETE;
    }

    if (SbgApprovalAutoAllow(Data, info)) {
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ret = SbgPendRequest(Data, FltObjects, SBG_OP_WRITE, info, Pended);
    ExFreePoolWithTag(info, SBG_POOL_TAG);
    return ret;
}

static FLT_PREOP_CALLBACK_STATUS SbgPreSetInfoImpl(PFLT_CALLBACK_DATA Data,
                                               PCFLT_RELATED_OBJECTS FltObjects,
                                               PVOID* CompletionContext,
                                               _Out_ PBOOLEAN Pended)
{
    PSBG_INFO info;
    ULONG cls, op;
    BOOLEAN destHit = FALSE;
    BOOLEAN destExempt = FALSE;
    BOOLEAN destUnknown = FALSE;     /* v2.82（G3）：目的地解析失败的第三态 */
    /* v2.82d（N12）：目的地确实被判明（有卷内相对名）。
       v2.82e 修正：必须默认 TRUE。删除/截断/改属性这些类走不到
       SbgDestProtected 的解析段（它一开头就按 class 返回 FALSE、不碰出参），
       若默认 FALSE，判据 !destHit && !destKnown 对所有非改名请求恒成立，
       于是每一条用户区删除都被当成"目的地判不出来"在密封态拒掉 ——
       实测在测试机上演成删除/截断风暴（Doubao 的 IndexedDB、Edge 的 *-journal、
       安装程序自己的临时文件全被拒，安装直接失败）。 */
    BOOLEAN destKnown = TRUE;
    FLT_PREOP_CALLBACK_STATUS ret;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (!SbgCanInspect(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!(InterlockedCompareExchange(&gSubsys, 0, 0) & SBG_SUBSYS_FILE))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_MAINTENANCE)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    cls = (ULONG)Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    switch (cls) {
    case FileDispositionInformation:
    case FileDispositionInformationEx:
        op = SBG_OP_DELETE; break;
    case FileRenameInformation:
    case FileRenameInformationEx:
        op = SBG_OP_RENAME; break;
    /* 硬链接：mklink /H 能在保护目录里凭空造一个指向用户可写文件的名字，
       内容由用户控制却顶着系统路径，CVE-2020-0835 一类攻击就是这么干的。
       它走的是 SET_INFORMATION，不给它一个 op 就会被默认分支直接放行。 */
    case FileLinkInformation:
    case FileLinkInformationEx:
    case FileShortNameInformation:
        op = SBG_OP_RENAME; break;
    /* 改"有效数据长度"能把文件尾部数据抹成零，等同截断 */
    case FileValidDataLengthInformation:
        op = SBG_OP_TRUNCATE; break;
    case FileEndOfFileInformation:
    case FileAllocationInformation:
        op = SBG_OP_TRUNCATE; break;
    case FileBasicInformation:
        op = SBG_OP_SET_ATTR; break;
    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* v2.74z：走到这里说明是确切的改写类 SET_INFORMATION（删除/改名/硬链接/截断/
       改属性）。引导卷在密封态一律拒，别让 ESP 上的 \EFI 被改名或删除。 */
    {
        ULONG bv = SbgBootVolGate(Data, FltObjects);
        if (bv == SBG_FATGATE_DENY) return FLT_PREOP_COMPLETE;
        if (bv == SBG_FATGATE_PASS) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    info = (PSBG_INFO)ExAllocatePoolWithTag(NonPagedPool, sizeof(SBG_INFO), SBG_POOL_TAG);
    if (!info) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    SbgCollectInfo(Data, info);
    if (op == SBG_OP_RENAME) SbgTrace("SIRN", (ULONG)cls, info->Pid);   /* v2.82f 调试 */

    /* 改名/硬链接：老路径在用户目录、新名字在系统目录，只按老路径判会整条漏过 */
    destHit = SbgDestProtected(Data, FltObjects, cls, &destExempt, &destUnknown, &destKnown);

    /* v2.82（G3）：目的地"解析不出来"不等于"目的地不受保护"。
       旧口径下所有解析失败都回 FALSE，调用点随即按"目的地没问题"继续，
       一条残缺/畸形 FileRenameInformation 就能把这道闸整个短路。
       现在：密封态 + 可信表已就绪 → 直接按只读介质拒；
       其它模式保持原判定（排队或按身份判），但下面所有"跳过"分支都要求
       destUnknown == FALSE，不给它换来一次放行。

       v2.82a（重启后实测，必须收窄）：上面这条一律 fail-closed 会让整个系统的
       每一次正常改名都变成"可疑"。VM 2026-12-29 06:47 重启后，msedge.exe 在
       自己的用户目录里做 LevelDB/缓存改名（CURRENT、LOG.old 一族），
       FltGetDestinationFileNameInformation 对这类改名普遍返回失败，
       结果 6 分钟里"密封秒拒"涨到 34584（实测 30 秒 2832 次，约 94 次/秒），
       浏览器存储被反复打断。要守的是"把内容弄进 \Windows 的那一次改名"，
       不是系统里所有改名。所以：
         · 源路径受保护                       → 维持拒（改名/移走系统文件，零放松）
         · 源不受保护 + 目的地名字里认出保护区 → 拒（文本层判定，见
           SbgDestAbsoluteNameProtected，只认绝对路径名）
         · 其余（源、目的地都在用户区）        → 放行，打 DESUNK_PASS 记账，
           不再让一次解析失败把用户数据区变成禁区。
       残余风险（v2.82b 已收口，见下）：源在用户区、目的地在保护区、且
       DestinationFileNameInformation 解析失败、名字又是相对形式时，这一层看不出来。

       v2.82b（N12）：上面那条残余风险被实测打穿了 —— 跨目录改名正是"相对目的名 +
       RootDirectory 句柄"这种形态，Move-Item / cmd move 一次就把用户区文件搬进了
       System32。现在补一条独立解析 SbgDestViaRootHandle（由 RootDirectory 句柄取
       目的父目录名再拼 FileName），所以三段判据变成：
         · 源路径受保护                                     → 拒（零放松）
         · 目的父目录句柄解析成功 + 拼接后的全路径受保护/在引导区 → 拒
         · 目的父目录解析成功 + 不在保护区（含豁免区）        → 放行，打 DESUNK_PASS
         · 绝对名且文本层认出保护区                           → 拒
         · 解析彻底失败（句柄无效、非文件对象、跨卷等）       → 密封态拒（fail-closed，
           打 DESUNK_UNK 记账）。v2.82a 当初 fail-closed 引发误拒的根因是
           "用户目录内部改名也解析失败"，那类改名现在由 RootDirectory 这条路
           解析得出来，不会再掉进这里。 */
    if (!destHit && !destKnown) {
        BOOLEAN srcProt = FALSE;
        BOOLEAN destNameProt = FALSE;
        BOOLEAN destNameDecided = FALSE;
        BOOLEAN rootHit = FALSE;
        BOOLEAN rootResolved = FALSE;
        SbgTrace("DESUNK", (ULONG)info->RelLen, info->Pid);
        SbgTrace("N12IN", (ULONG)cls, info->Pid);   /* v2.82e 调试 */
        if (info->Rel && info->RelLen && SbgIsProtected(info->Rel, info->RelLen))
            srcProt = TRUE;
        if (!srcProt) {
            rootHit = SbgDestViaRootHandle(Data, FltObjects, cls, &rootResolved);
            if (!rootResolved) {
                destNameProt = SbgDestAbsoluteNameProtected(Data, cls, &destNameDecided);
                /* v2.82h：绝对名的文本层结论是双向可信的 —— 没扫到受保护前缀，
                   就说明目的地确实不在保护区，别再按"判不出来"fail-closed。 */
                if (destNameDecided) destKnown = TRUE;
            }
        }
        if ((srcProt || rootHit || destNameProt) &&
            InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_SEALED &&
            InterlockedCompareExchange(&gSealedReady, 0, 0) != 0) {
            SbgSealedDenyNow(Data, info, op, 0x44554E4Bu /* 'UNK' */);
            ExFreePoolWithTag(info, SBG_POOL_TAG);
            return FLT_PREOP_COMPLETE;
        }
        if (!srcProt && !rootHit && !destNameProt) {
            if (!rootResolved && !destNameDecided) {
                /* v2.82b（N12）：目的地真的判不出来（句柄无效/非文件对象/跨卷等）。
                   密封态按只读介质拒，绝不给"判不出来"换一次放行。 */
                SbgTrace("DESUNK_UNK", (ULONG)info->RelLen, info->Pid);
                if (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_SEALED &&
                    InterlockedCompareExchange(&gSealedReady, 0, 0) != 0) {
                    SbgSealedDenyNow(Data, info, op, 0x554E4B32u /* 'UN2' */);
                    ExFreePoolWithTag(info, SBG_POOL_TAG);
                    return FLT_PREOP_COMPLETE;
                }
            }
            /* 源和目的地都在用户区：不再按"目的地未知"拒，只留痕。
               这里必须把 destUnknown 清回去：下面"Skippable 跳过"那条快路径
               要求 destUnknown == FALSE，否则这一条会掉进 SbgSealedVerdict，
               而那个函数默认"调用方已经确认路径受保护"，会把用户目录里
               未签名进程的正常改名也一起拒掉——正是本轮要消掉的那类误拒。 */
            SbgTrace("DESUNK_PASS", (ULONG)info->RelLen, info->Pid);
            destUnknown = FALSE;
        }
    }

    /* v2.59（E110）：反向硬链接逃逸。
       实测：fsutil hardlink create C:\SbgData\hl.txt C:\Windows\System32\drivers\etc\hosts
       成功——新名字在不受保护的目录里，destHit=FALSE，老路径虽然是保护区，
       但写入者 fsutil.exe 有微软签名，进了可信表，封章裁决直接 ALLOW。
       链接一建立，任何无签名进程只要写 C:\SbgData\hl.txt 就能改掉 hosts/ntdll.dll
       的真实内容，而驱动的路径判定看到的永远是那个不受保护的名字，封章只能事后发现。
       这里把"给保护区内的文件建立外部别名"单列成一条硬规则：密封态一律拒绝，
       连签名可信的借用工具也不给（正常运行时没有任何合法理由这么做，WinSxS 装包
       在维护模式下放行）。
       反向同样要堵：把系统目录之外的内容硬链接进保护区（实测
       fsutil hardlink create C:\Windows\System32\x.txt C:\SbgData\a.txt 成功），
       等于凭空往保护区里种一个内容完全受控的文件，可以被 DLL 预加载之类的手法利用。
       判据用"源文件是否在 \Windows 之下"：WinSxS -> System32 的正常投影源都在
       \Windows 里，不会被这条挡住。 */
    if (cls == FileLinkInformation || cls == FileLinkInformationEx ||
        cls == FileShortNameInformation) {
        BOOLEAN sealOn = (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_SEALED) &&
                         (InterlockedCompareExchange(&gSealedReady, 0, 0) != 0);
        /* v2.71（C5）：这条硬规则原先连"安全软件给自己文件建链接"一起拒了。
           实测证据（测试机 SbgService.log）：MsMpEng.exe 在
           \\ProgramData\\Microsoft\\Windows Defender\\Definition Updates\\{GUID}\\ 下
           反复被"密封模式直接拒绝"，正是它在给 mpasbase.vdm / mpengine.dll 这些
           引擎文件建硬链接（Defender 用硬链接做版本去重），被拒后它的特征库/平台
           更新会一遍遍重试并失败。
           豁免范围必须极窄：只有 PPL 签名身份（PsGetProcessProtection==3）或
           自管目录（Defender / 本产品）里的宿主才跳过这两条硬规则，之后它们自己
           还要过 SbgSealedVerdict 的同款检查。普通进程（含签名可信的借用工具
           fsutil/mklink 之类）一个字都没放松。 */
        BOOLEAN guardLink = FALSE;
        if (sealOn) {
            PEPROCESS lp = FltGetRequestorProcess(Data);
            if (lp && (SbgKernelGuardImage(lp) || SbgMgmtImage(lp))) guardLink = TRUE;
        }
        /* v2.74p（P1）：这条硬规则原来漏了豁免区判定，把"运行时状态区里的短名/链接操作"
           一起判死了。实测证据（测试机 v2.74n3，重启后 10:11:34 / 10:12:20）：
             [拒绝] 改名 C:\Windows\System32\wbem\WmiApSrv.exe :: \Windows\INF\WmiApRpl\WmiApRpl.ini
           \Windows\INF\WmiApRpl 早在 v2.71(C3) 就是豁免区，同目录内自己改名实测放行
           （探针 T1/T2/T4 全部 ALLOWED），可 WmiApSrv 每次开机仍然被拒两次。
           差异就在 cls：它走的是 FileShortNameInformation（NTFS 给 9 字符的
           WmiApRpl.ini 补 8.3 短名），而这一段只查 SbgIsProtected，没有先问豁免。
           判据统一成和 SbgInfoSkippable 同一口径：豁免区里放行，保护区内拒绝。 */
        if (sealOn && !guardLink &&
            SbgIsProtected(info->Rel, info->RelLen) &&
            !SbgExemptAllows(info->Rel, info->RelLen)) {
            SbgTrace("HARDL", 0x4C4E4Bu /* 'LNK' */, info->Pid);
            SbgSealedDenyNow(Data, info, SBG_OP_RENAME, 0x4C4E4Bu /* 'LNK' */);
            ExFreePoolWithTag(info, SBG_POOL_TAG);
            return FLT_PREOP_COMPLETE;
        }
        if (sealOn && !guardLink && destHit && !SbgRelUnderWinDir(info->Rel, info->RelLen)) {
            SbgTrace("HARDL", 0x504C4E54u /* 'PLNT' */, info->Pid);
            {   /* v2.82k：同上，这类拒的是目的地，日志要看出目标 */
                WCHAR dstLog[SBG_MAX_PATH];
                if (SbgDestLogPath(Data, FltObjects, cls, dstLog, SBG_MAX_PATH))
                    SbgSealedDenyNowEx(Data, info, SBG_OP_RENAME, 0x504C4E54u /* 'PLNT' */, dstLog, SBG_EVF_DST);
                else
                    SbgSealedDenyNow(Data, info, SBG_OP_RENAME, 0x504C4E54u /* 'PLNT' */);
            }
            ExFreePoolWithTag(info, SBG_POOL_TAG);
            return FLT_PREOP_COMPLETE;
        }
    }

    /* v2.74n：豁免区内部的改名/替换，源与目的地都在豁免区里就直接放行。
       这一条专治"运行时状态区被自己的写者改写却被请求者身份判死"：
       WmiApSrv 在 \Windows\INF\WmiApRpl 里改名替换 ini，两项都在豁免区，
       却因为裁决只看请求者是谁而被拒（实测开机后两次）。
       边界仍然收得很紧：
         · 目的地豁免 + 源也豁免 → 放行（状态区内部整理）；
         · 源在保护区、目的地豁免 → **不放行**（等于把系统文件挪出保护区，仍走原判定）；
         · 目的地受保护 → destHit 为真，继续走可信/关键进程判定。 */
    if (!destHit && destExempt && SbgExemptAllows(info->Rel, info->RelLen)) {
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!destHit && !destUnknown && SbgInfoSkippable(Data, info)) {
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (destHit) {
        /* 目的地受保护，但系统关键进程和已认出的可信映像还得放行，
           否则系统升级组件时自己的改名会被自己拦下 */
        UNICODE_STRING iname;
        if (SbgProcessAllowed(info->Pid, info->Image)) {
            ExFreePoolWithTag(info, SBG_POOL_TAG);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        RtlInitUnicodeString(&iname, info->Image);
        if (SbgImageAllowed(&iname) || SbgCriticalImage(&iname, FltGetRequestorProcess(Data))) {
            ExFreePoolWithTag(info, SBG_POOL_TAG);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        /* v2.82j（实测 2829，测试机 08:01:33）：本产品自己的 SbgCli.exe / SbgAct.exe
           装在 \Program Files\SbgBaselineGuard\ 下，但 whitelist.txt 默认只有
           SbgPanel.exe / SbgService.exe 两条，于是 CLI 的
           `sbgconfig.ini.tmp → sbgconfig.ini` 被这条 destHit 快路径判 DST1 拒掉，
           `SbgCli mode maint` 当场报"写入 openwin.txt 失败，原文件未改" ——
           临时解锁窗口在密封态根本开不起来（用户唯一能自救的入口被自己封了）。
           这里按"映像真身就在产品目录"（SbgSelfImage）放行：想伪造就得先能往
           那个目录写文件，而那一步本身就被这条闸挡着，不构成开口。 */
        if (SbgSelfImage(FltGetRequestorProcess(Data))) {
            ExFreePoolWithTag(info, SBG_POOL_TAG);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }

        /* v2.82g（N12 第三刀；实测定位点）：destHit 之后的裁决链整条都是按
           **源路径**（info->Rel）判的。把用户区文件改名进 System32 时源在用户区，
           SbgSealedVerdict 只看源 → 回 ALLOW，前面算出来的"目的地受保护"被整体丢掉。
           测试机证据（构建戳 2827）：Move-Item → 成功，drv_trace 里
           `DEND 3`（hit=1 + destKnown=1）却没有任何 DENY。
           语义上"目的地受保护"等同于"往只读介质里写"：密封态直接拒；
           审计态记账放行；其余（审批/维护）排队让用户决定。
           这里不放宽任何一条：后面 SbgSealedVerdict 想给的可信放行，上面两个
           allow 判定已经覆盖。 */
        if (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_AUDIT) {
            SbgAuditEvent(Data, info, op, cls);
            ExFreePoolWithTag(info, SBG_POOL_TAG);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        if (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_SEALED &&
            InterlockedCompareExchange(&gSealedReady, 0, 0) != 0) {
            /* v2.82k：把目的地一起写进拒绝日志。密封态这里拒的是"目的地受保护"，
               不是源文件受保护；只写源路径会让人误以为拦错了对象。 */
            WCHAR dstLog[SBG_MAX_PATH];
            if (SbgDestLogPath(Data, FltObjects, cls, dstLog, SBG_MAX_PATH))
                SbgSealedDenyNowEx(Data, info, op, 0x44535431u /* 'DST1' */, dstLog, SBG_EVF_DST);
            else
                SbgSealedDenyNow(Data, info, op, 0x44535431u /* 'DST1' */);
            ExFreePoolWithTag(info, SBG_POOL_TAG);
            return FLT_PREOP_COMPLETE;
        }
        ret = SbgPendRequest(Data, FltObjects, op, info, Pended);
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return ret;
    }
    if (InterlockedCompareExchange(&gMode, 0, 0) == SBG_MODE_AUDIT) {
        SbgAuditEvent(Data, info, op, cls);
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    {
        ULONG v = SbgSealedVerdict(Data, info);
        if (v == SBG_SEAL_ALLOW) { ExFreePoolWithTag(info, SBG_POOL_TAG); return FLT_PREOP_SUCCESS_NO_CALLBACK; }
        if (v == SBG_SEAL_DENY) {
            SbgSealedDenyNow(Data, info, op, cls);
            ExFreePoolWithTag(info, SBG_POOL_TAG);
            return FLT_PREOP_COMPLETE;
        }
    }

    /* v2.80a（D5）：同上，审批模式下 CatRoot / CatRoot2 不排队 */
    if (SbgApprovalFastDeny(info)) {
        SbgSealedDenyNow(Data, info, op, cls);
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_COMPLETE;
    }

    if (SbgApprovalAutoAllow(Data, info)) {
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ret = SbgPendRequest(Data, FltObjects, op, info, Pended);
    ExFreePoolWithTag(info, SBG_POOL_TAG);
    return ret;
}

/* v2.72（D1）：SET_SECURITY 之前根本没有注册 pre-op。

   实测（v2.71，密封态，未签名探针 p71e/p71c）：
     CreateFileW(networks, WRITE_DAC)         → 拒绝（打开这一层就挡住了）
     CreateFileW(networks, MAXIMUM_ALLOWED)   → 放行（掩码里没有写位，看着像读打开）
     拿到这个句柄后 FileInfo.SetAccessControl → 成功，networks 的 DACL 被改写
   根因有两条：
     1) 带 MAXIMUM_ALLOWED 的打开不进 writeIntent 判定（这个掩码不能一并当写意图，
        大量正常软件用它做只读探测，一刀切会整片误拦）；
     2) 句柄到手之后改安全描述符走的是 IRP_MJ_SET_SECURITY，而我们一条回调都没挂。
   这里补上第二条：受保护路径 + 未受信写入者 → 改 DACL/所有者一律拒。
   审批模式下不挂起问用户：改 DACL 被拒没有任何副作用，为它弹窗只是噪音。 */
/* v2.73（D4）：改安全描述符这条路必须比常规写入收得更紧。
   上机实测（v2.73，密封态，受保护文件 networks）：
     C:\Windows\System32\icacls.exe networks /grant *S-1-1-0:(R)   → 成功
     之后 icacls 列表里确实多了一行 Everyone:(R)，DACL 被改写。
   根因：icacls.exe 既不在 kCritUser 名单里、也不在 SbgShellProc 的"借壳工具"
   名单里，于是走 SbgInfoSkippable → 整体跳过。但 icacls / takeown / cacls 这类
   "改 ACL 专用工具"和 cmd / powershell 是同一性质的：谁都能随手借来改权限。
   DACL 属于封章语义的一部分（改掉 DACL 可以让人合法地读、让维护/卸载失手），
   所以这一路按短名直接判死。
   方向安全说明：这里只收紧、不放开——第三方把自己的 exe 改名成 icacls.exe
   只会更容易被拒，不会因此获得任何新权限。 */
static BOOLEAN SbgAclToolImage(_In_opt_ const WCHAR* Image)
{
    static const PCWSTR kAclTools[] = {
        /* v2.74j（A11）：`_wcsicmp` 本来就大小写不敏感，原来同时列了
           setacl.exe 和 SetACL.exe，属重复项，删掉后者。 */
        L"icacls.exe", L"takeown.exe", L"cacls.exe", L"xcacls.exe",
        L"subinacl.exe", L"setacl.exe", L"fileacl.exe"
    };
    ULONG i;
    const WCHAR* base;

    if (!Image || !Image[0]) return FALSE;

    /* v2.74aa（外部审查 P1-6 部分）：info->Image 取的是 EPROCESS 短名，
       但万一调用点改成全路径，短名比对会整条失效。这里统一切到"最后一个
       反斜杠之后"再比，两种形态都对。
       仍然**解决不了改名绕过**（copy icacls.exe x.exe 就绕开）——那属于
       "任意微软签名程序都能改 ACL"这个大前提，要收口只能对 SET_SECURITY
       全局不看签名，代价是系统组件也全被拒。记在设计边界里，等拍板。 */
    base = Image;
    for (i = 0; Image[i]; i++) {
        if (Image[i] == L'\\' || Image[i] == L'/') base = &Image[i + 1];
    }
    if (!base[0]) return FALSE;

    for (i = 0; i < ARRAYSIZE(kAclTools); i++) {
        if (_wcsicmp(base, kAclTools[i]) == 0) return TRUE;
    }
    return FALSE;
}

static FLT_PREOP_CALLBACK_STATUS SbgPreSetSecurityImpl(PFLT_CALLBACK_DATA Data,
                                                       PCFLT_RELATED_OBJECTS FltObjects,
                                                       PVOID* CompletionContext)
{
    PSBG_INFO info;
    ULONG mode;
    BOOLEAN aclTool;

    UNREFERENCED_PARAMETER(CompletionContext);

    /* v2.74（D5）：v2.72 的 SENTRY 取证 trace 已删除（D1/D2 已收口） */

    if (!SbgCanInspect(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!(InterlockedCompareExchange(&gSubsys, 0, 0) & SBG_SUBSYS_FILE))
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    mode = InterlockedCompareExchange(&gMode, 0, 0);
    if (mode == SBG_MODE_MAINTENANCE) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    /* v2.74aa（外部审查 P0-4）：改 DACL/所有者是"借刀改保护"的经典路径，
       引导分区上同样必须走零豁免通道。原来这里只靠 kBootZone 的路径匹配，
       而 FAT 卷恰恰是"名字最容易抽不出来"的场景 —— 抽不出就整条链放行。 */
    {
        ULONG bv = SbgBootVolGate(Data, FltObjects);
        if (bv == SBG_FATGATE_DENY) return FLT_PREOP_COMPLETE;
        if (bv == SBG_FATGATE_PASS) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    info = (PSBG_INFO)ExAllocatePoolWithTag(NonPagedPool, sizeof(SBG_INFO), SBG_POOL_TAG);
    if (!info) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    SbgCollectInfo(Data, info);

    /* v2.74（D5）：v2.72 的 SETSEC 取证 trace 已删除（同上） */

    /* v2.73（D4）：ACL 专工具（icacls / takeown / cacls …）不给任何"整体跳过"的机会 */
    aclTool = SbgAclToolImage(info->Image);

    if (!aclTool && SbgInfoSkippable(Data, info)) {
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (mode == SBG_MODE_AUDIT) {
        SbgAuditEvent(Data, info, SBG_OP_SET_ATTR, 0x534543u /* 'SEC' */);
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (mode == SBG_MODE_SEALED) {
        /* v2.73（D4）：ACL 专工具不看可信表——它就是"借刀改权限"的那把刀 */
        ULONG v = aclTool ? SBG_SEAL_DENY : SbgSealedVerdict(Data, info);
        if (v == SBG_SEAL_ALLOW) {
            ExFreePoolWithTag(info, SBG_POOL_TAG);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        /* 密封模式下不会返回 PASS；真返回也当拒绝——这一层宁可误拒一次改 DACL */
        SbgSealedDenyNow(Data, info, SBG_OP_SET_ATTR, 0x534543u);
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_COMPLETE;
    }

    /* 审批模式：可信请求者放行，其余直接拒（不挂起、不弹窗） */
    if (!aclTool && SbgApprovalAutoAllow(Data, info)) {
        ExFreePoolWithTag(info, SBG_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    SbgAuditEvent(Data, info, SBG_OP_SET_ATTR, 0x534543u);
    InterlockedIncrement(&gStatDenied);
    Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
    Data->IoStatus.Information = 0;
    ExFreePoolWithTag(info, SBG_POOL_TAG);
    return FLT_PREOP_COMPLETE;
}

/* v2.67（E120）：SbgPostCreate 只干一件事——把预创建里改过名的文件对象换回原名。
   驱动层重定向摘除后它已无事可做，函数与注册项一并删除；pre-create 从此不再
   返回 WITH_CALLBACK，也就不会再有"改了名却没人还原"的窗口。 */

/*============================== 控制设备 ==================================*/
/* v2.50（审计第 6 条）：控制接口必须写清"谁能改策略"。
   第一层是设备对象的安全描述符 SDDL_DEVOBJ_SYS_ALL_ADM_ALL：只有 SYSTEM 与
   Administrators 能拿到句柄，普通用户连打开都打不开。
   第二层是这里：改策略的 IOCTL 只认"映像就在产品安装目录里"的调用者
   （服务 / CLI / 面板 / 托盘）。判据用卷内相对路径做目录边界比较，
   所以"在 C:\Temp 里放一个 Program Files\SbgBaselineGuard\x.exe"骗不过去。
   查询类 IOCTL（PING / GET_* / LIST）不受限，便于排障。 */
static BOOLEAN SbgCtlMutating(ULONG Code)
{
    switch (Code) {
    case IOCTL_SBG_SET_CONFIG:
    case IOCTL_SBG_ADD_PATH:
    case IOCTL_SBG_ADD_WHITELIST:
    case IOCTL_SBG_CLEAR_WHITELIST:
    case IOCTL_SBG_DENY_ALL:
    case IOCTL_SBG_SET_TRUSTED:
    case IOCTL_SBG_SET_SUBSYS:
    case IOCTL_SBG_DECIDE:
        return TRUE;
    default:
        return FALSE;
    }
}

static BOOLEAN SbgCtlCallerAllowed(VOID)
{
    if (KeGetCurrentIrql() > APC_LEVEL) return FALSE;
    if (PsGetCurrentProcessId() == (HANDLE)4) return TRUE;      /* System 进程 */
    return SbgImgHasMark(PsGetCurrentProcess(), L"\\PROGRAM FILES\\SBGBASELINEGUARD\\");
}

static NTSTATUS SbgCtlDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION sl;
    NTSTATUS st = STATUS_SUCCESS;
    ULONG outLen = 0;
    ULONG need = 0;                 /* OutputBufferLength，收口校验要用，提到函数域 */
    PVOID sysBuf;

    UNREFERENCED_PARAMETER(DeviceObject);

    sl = IoGetCurrentIrpStackLocation(Irp);
    sysBuf = Irp->AssociatedIrp.SystemBuffer;

    if (InterlockedCompareExchange(&gUnloading, 0, 0) != 0) {
        Irp->IoStatus.Status = STATUS_DELETE_PENDING;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_DELETE_PENDING;
    }

    if (sl->MajorFunction == IRP_MJ_CREATE || sl->MajorFunction == IRP_MJ_CLOSE) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    if (sl->MajorFunction != IRP_MJ_DEVICE_CONTROL) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    {
        ULONG inLen = sl->Parameters.DeviceIoControl.InputBufferLength;
        ULONG code = sl->Parameters.DeviceIoControl.IoControlCode;

        need = sl->Parameters.DeviceIoControl.OutputBufferLength;

        if (SbgCtlMutating(code) && !SbgCtlCallerAllowed()) {
            Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_ACCESS_DENIED;
        }

        switch (code) {

        case IOCTL_SBG_SET_SUBSYS:
            if (inLen >= sizeof(ULONG) && sysBuf) {
                ULONG v = *(ULONG*)sysBuf & (SBG_SUBSYS_FILE | SBG_SUBSYS_REG);
                InterlockedExchange(&gSubsys, (LONG)v);
                SbgTrace("SUBSYS", v, 0);
                if (need >= sizeof(ULONG)) { *(ULONG*)sysBuf = v; outLen = sizeof(ULONG); }
            } else if (inLen == 0) {
                /* v2.80：纯查询语义。原来 inLen 为 0 也走到"缓冲区太小"，
                   而 CLI 的 `SbgCli subsys`（不带参数）恰恰是把 0 当输入发过来的 ——
                   等于"查一次就把文件层+注册表层全关掉"，而且退出后不复原：
                   实测查完之后 reg add HKLM\SYSTEM 能写进去、连同其它用例一起被带偏。
                   现在 inLen==0 = 只回读当前掩码，绝不改动 gSubsys。
                   真的要关请显式 `subsys none`（带 4 字节 0 输入）。 */
                ULONG v = (ULONG)InterlockedCompareExchange(&gSubsys, 0, 0);
                if (sysBuf && need >= sizeof(ULONG)) {
                    *(ULONG*)sysBuf = v;
                    outLen = sizeof(ULONG);
                } else {
                    st = STATUS_BUFFER_TOO_SMALL;
                }
            } else {
                st = STATUS_BUFFER_TOO_SMALL;
            }
            break;

        case IOCTL_SBG_PING:
            if (sysBuf && need >= sizeof(ULONG)) {
                /* ABI 号：服务据此判断"这个驱动认不认整树保护"。
                   低 16 位放能力位：0x0100 起签名可信；0x0400 = 整树保护 + 运行时可变区豁免齐备；
                   0x0500（v2.33）= 加了"卷根单条目一律只读"、借壳工具名单、产品自身目录放行。
                   旧驱动只报 0x020100，服务看到小于阈值就自动退回 9 条窄目录，
                   绝不会把整树策略推给一个没有豁免表的旧驱动（那等于锁死系统）。 */
                /* v2.67：驱动层“改名重定向”死代码整块摘除（IOCTL Kind 1/2 现在返回
                   STATUS_NOT_SUPPORTED，pre-create 不再返回 WITH_CALLBACK），
                   并加了 NAME0 取证探针（名字抽不出来的写请求）。ABI 从 0x00021902
                   抬到 0x00026701，仍远高于服务要求的 0x00021700（整树保护门槛），
                   v2.68（E124）：审批模式补"可信请求者直接放行"——不再把微软签名进程
                   和我们自己的托盘/面板写日志也挂起等人工点头（托盘当时被自己的
                   挂起写日志卡死，通知轮询停摆）。ABI 从 0x00026701 抬到 0x00026801，
                   语义读作 2.68.01。服务用同一个数值判断"能不能推整树"，
                   所以只准往上抬，绝不能往下调。 */
                *(ULONG*)sysBuf = 0x00026801;
                outLen = sizeof(ULONG);
            } else {
                st = STATUS_BUFFER_TOO_SMALL;
            }
            break;

        case IOCTL_SBG_GET_FAULT:
            /* v2.47：把"被兜住的内核异常"现场交给用户态。
               没出过异常时返回 Count=0，CLI 直接提示"无异常"。 */
            if (!sysBuf || need < sizeof(SBG_FAULT)) { st = STATUS_BUFFER_TOO_SMALL; break; }
            RtlZeroMemory(sysBuf, sizeof(SBG_FAULT));
            {
                KIRQL fi;
                KeAcquireSpinLock(&gFaultLock, &fi);
                *(PSBG_FAULT)sysBuf = gFault;
                KeReleaseSpinLock(&gFaultLock, fi);
            }
            ((PSBG_FAULT)sysBuf)->Count = (ULONG)InterlockedCompareExchange(&gFaultCount, 0, 0);
            outLen = sizeof(SBG_FAULT);
            break;

        case IOCTL_SBG_GET_STATS: {
            SBG_STATS tmp;
            PSBG_STATS s = &tmp;
            ULONG cap;
            if (!sysBuf || need < SBG_STATS_MIN_BYTES) { st = STATUS_BUFFER_TOO_SMALL; break; }
            RtlZeroMemory(&tmp, sizeof(tmp));
            s->Mode = (ULONG)InterlockedCompareExchange(&gMode, 0, 0);
            s->TimeoutSeconds = (ULONG)InterlockedCompareExchange(&gTimeoutSeconds, 0, 0);
            s->PendingCount = (ULONG)InterlockedCompareExchange(&gPendingCount, 0, 0);
            s->TotalIntercepted = (ULONG)InterlockedCompareExchange(&gStatIntercepted, 0, 0);
            s->TotalAllowed = (ULONG)InterlockedCompareExchange(&gStatAllowed, 0, 0);
            s->TotalDenied = (ULONG)InterlockedCompareExchange(&gStatDenied, 0, 0);
            s->TotalTimedOut = (ULONG)InterlockedCompareExchange(&gStatTimedOut, 0, 0);
            s->TotalRedirected = (ULONG)InterlockedCompareExchange(&gStatRedirected, 0, 0);
            s->SealedBlocked = (ULONG)InterlockedCompareExchange(&gStatSealed, 0, 0);
            s->TrustedPids = (ULONG)InterlockedCompareExchange(&gTrustedCount, 0, 0);
            s->Reserved = (ULONG)InterlockedCompareExchange(&gStatRecent, 0, 0);
            s->NameUnknown = (ULONG)InterlockedCompareExchange(&gStatNameUnknown, 0, 0);
            /* v2.74k（A4）：可信表陈龄（秒）。服务每 30 秒强制重发一次心跳，
               这个值持续变大说明心跳断了。表陈旧只会让判定更保守，不会放行陌生人。 */
            {
                LARGE_INTEGER nowq;
                LONGLONG st0 = InterlockedCompareExchange64(&gTrustedStamp, 0, 0);
                KeQuerySystemTime(&nowq);
                if (st0 > 0 && nowq.QuadPart > st0)
                    s->TrustAgeSeconds = (ULONG)((nowq.QuadPart - st0) / 10000000LL);
                else
                    s->TrustAgeSeconds = 0xFFFFFFFFu;   /* 从没下发过 */
            }
            {
                ULONG i, n = 0;
                for (i = 0; i < SBG_MAX_PATHS; i++) if (gProtect[i].Used) n++;
                s->ProtectPathCount = n;
                s->WhitelistCount = (ULONG)gImageWhitelistCount + (ULONG)gSessionPidCount;
            }
            s->FilterLoaded = 1;
            s->PidReuseMiss = (ULONG)InterlockedCompareExchange(&gStatPidReuseMiss, 0, 0);
            /* v2.80：构建戳。外部据此判断"内核里跑的这份是不是最新 .sys"。 */
            s->Build = SBG_BUILD_STAMP;
            /* 能写多少写多少：CLI 比驱动新/旧都不至于整块统计拿不到 */
            cap = (need < sizeof(tmp)) ? need : (ULONG)sizeof(tmp);
            RtlCopyMemory(sysBuf, &tmp, cap);
            outLen = cap;
            break;
        }

        case IOCTL_SBG_GET_EVENT:
            if (!sysBuf || need < sizeof(SBG_EVENT)) { st = STATUS_BUFFER_TOO_SMALL; break; }
            if (SbgPopEvent((PSBG_EVENT)sysBuf)) outLen = sizeof(SBG_EVENT);
            else st = STATUS_NO_MORE_ENTRIES;
            break;

        case IOCTL_SBG_DECIDE: {
            PSBG_DECISION d;
            PSBG_PENDING item;
            ULONG pid = 0;
            WCHAR path[SBG_MAX_PATH];
            if (!sysBuf || inLen < sizeof(SBG_DECISION)) { st = STATUS_INVALID_PARAMETER; break; }
            d = (PSBG_DECISION)sysBuf;
            path[0] = L'\0';
            item = SbgClaimPending(d->Id, &pid, path, ARRAYSIZE(path));
            if (!item) { st = STATUS_NOT_FOUND; break; }
            if (d->Remember && d->Action == SBG_DECISION_ALLOW) {
                LONG n = InterlockedCompareExchange(&gSessionPidCount, 0, 0);
                if (n >= 0 && n < (LONG)ARRAYSIZE(gSessionPids)) {
                    /* v2.70（D01）：连映像短名一起记，防 PID 复用后凭空继承信任 */
                    gSessionPids[n] = d->Pid;
                    RtlStringCchCopyW(gSessionPidName[n], ARRAYSIZE(gSessionPidName[0]),
                                      item->Image[0] ? item->Image : L"");
                    InterlockedIncrement(&gSessionPidCount);
                }
            }
            /* 记住“这次批准”，让同一操作拆出的后续请求 5 秒内自动通过 */
            if (d->Action == SBG_DECISION_ALLOW) SbgRecentAdd(pid, path);
            SbgCompleteItemEx(item, d->Action == SBG_DECISION_ALLOW, TRUE);
            break;
        }

        case IOCTL_SBG_SET_TRUSTED: {
            PSBG_TRUST_SET t;
            PSBG_TRUST_SET2 t2;
            ULONG i, n;
            KIRQL irql;
            LARGE_INTEGER nowq;

            /* 兼容两代格式：
                 v1（旧服务）：[ULONG Count][ULONG Pid × Count]
                 v2（v2.74k）：[MAGIC][Count][Version][Reserved][ENTRY × Count]，ENTRY = Pid + 创建时间 */
            if (!sysBuf || inLen < sizeof(ULONG)) { st = STATUS_INVALID_PARAMETER; break; }
            t = (PSBG_TRUST_SET)sysBuf;
            t2 = (PSBG_TRUST_SET2)sysBuf;

            if (t->Count == SBG_TRUST_MAGIC) {
                /* v2 表 —— 第一字段是魔数 */
                if (inLen < sizeof(SBG_TRUST_SET2)) { st = STATUS_INVALID_PARAMETER; break; }
                /* v2.74aa（外部审查 P1-7）：不校验 Version 就等于把"将来版本"的
                   表结构按 v2 解释 —— 字段一旦挪位，CreateTime 会被读成 Data 之类，
                   可信表直接中毒（PID+创建时间 全错 = 该放的被拒、该拒的被放）。 */
                if (t2->Version != SBG_TRUST_VERSION) {
                    SbgTrace("TRUSTV", (ULONG)t2->Version, SBG_TRUST_VERSION);
                    st = STATUS_REVISION_MISMATCH;
                    break;
                }
                n = t2->Count;
                if (n > SBG_MAX_TRUSTED_PIDS) n = SBG_MAX_TRUSTED_PIDS;
                if (n > 0 && inLen < sizeof(ULONG) * 4 + n * sizeof(SBG_TRUST_ENTRY)) {
                    st = STATUS_INVALID_PARAMETER;
                    break;
                }
                KeAcquireSpinLock(&gTrustedLock, &irql);
                InterlockedExchange(&gTrustedCount, 0);
                for (i = 0; i < n; i++) {
                    gTrustedEnt[i].Pid = t2->Entries[i].Pid;
                    gTrustedEnt[i].Reserved = 0;
                    gTrustedEnt[i].CreateTime = t2->Entries[i].CreateTime;
                }
                KeQuerySystemTime(&nowq);
                InterlockedExchange64(&gTrustedStamp, nowq.QuadPart);
                InterlockedExchange(&gTrustedCount, (LONG)n);
                KeReleaseSpinLock(&gTrustedLock, irql);
            } else {
                n = t->Count;
                if (n > SBG_MAX_TRUSTED_PIDS) n = SBG_MAX_TRUSTED_PIDS;
                if (n > 0 && inLen < sizeof(ULONG) + n * sizeof(ULONG)) {
                    st = STATUS_INVALID_PARAMETER;
                    break;
                }
                KeAcquireSpinLock(&gTrustedLock, &irql);
                InterlockedExchange(&gTrustedCount, 0);
                for (i = 0; i < n; i++) {
                    gTrustedEnt[i].Pid = t->Pids[i];
                    gTrustedEnt[i].Reserved = 0;
                    gTrustedEnt[i].CreateTime = 0;      /* 旧格式：没有创建时间 */
                }
                KeQuerySystemTime(&nowq);
                InterlockedExchange64(&gTrustedStamp, nowq.QuadPart);
                InterlockedExchange(&gTrustedCount, (LONG)n);
                KeReleaseSpinLock(&gTrustedLock, irql);
            }
            /* 有内容才宣称“密封就绪”；空表说明服务还没算出来，继续放行 */
            InterlockedExchange(&gSealedReady, n > 0 ? 1 : 0);
            break;
        }

        case IOCTL_SBG_SET_CONFIG: {
            PSBG_CFG_SET c;
            if (!sysBuf || inLen < sizeof(SBG_CFG_SET)) { st = STATUS_INVALID_PARAMETER; break; }
            c = (PSBG_CFG_SET)sysBuf;
            if (c->Mode <= SBG_MODE_SEALED) InterlockedExchange(&gMode, (LONG)c->Mode);
            if (c->TimeoutSeconds > 0 && c->TimeoutSeconds <= 3600)
                InterlockedExchange(&gTimeoutSeconds, (LONG)c->TimeoutSeconds);
            if (c->ClearPaths) {
                ULONG i;
                KIRQL k;
                /* v2.82（G8）：配置写者串行化。原来清表与 ADD_PATH 之间没有任何
                   锁，两个并发的 SET_CONFIG / ADD_PATH 可能同时挑中同一个空槽，
                   一个把另一个刚写进去的路径覆盖掉，另一条路径凭空消失。 */
                KeAcquireSpinLock(&gCfgLock, &k);
                for (i = 0; i < SBG_MAX_PATHS; i++) gProtect[i].Used = FALSE;
                /* v2.82（G6）：重定向放行表跟着一起清，等下一次推送重建 */
                for (i = 0; i < (ULONG)SBG_MAX_REDIRECT; i++) gRedirOk[i].Used = FALSE;
                KeReleaseSpinLock(&gCfgLock, k);
            }
            break;
        }

        case IOCTL_SBG_ADD_PATH: {
            PSBG_CFG_PATH p;
            WCHAR tmp[SBG_MAX_PATH];
            ULONG i, len = 0;
            PWSTR src;

            if (!sysBuf || inLen < sizeof(SBG_CFG_PATH)) { st = STATUS_INVALID_PARAMETER; break; }
            p = (PSBG_CFG_PATH)sysBuf;
            src = p->Text;
            if (src[0] && src[1] == L':') src += 2;              /* 去掉 "C:" */
            if (src[0] == L'\\' && src[1] == L'\\') src += 1;     /* "\\\\Windows" -> "\\Windows" */
            /* v2.51（E72）：RtlStringCchCopyW 在源串超长时返回
               STATUS_BUFFER_OVERFLOW 并**留下被截断的前缀**。原来不看返回值，
               超长路径会被静默砍成 1023 字符继续装进 gProtect —— 前缀可能正好
               截在目录中间，变成"保护了一个不存在的目录"，或者按边界匹配时
               把兄弟目录也纳进来。超长一律拒收，让上层报错。 */
            if (!NT_SUCCESS(RtlStringCchCopyW(tmp, SBG_MAX_PATH, src))) {
                st = STATUS_INVALID_PARAMETER;
                break;
            }
            while (tmp[len]) len++;
            while (len > 1 && tmp[len - 1] == L'\\') tmp[--len] = L'\0';
            if (len == 0 || len >= SBG_MAX_PATH) { st = STATUS_INVALID_PARAMETER; break; }

            if (p->Kind == 0) {
                BOOLEAN placed = FALSE;
                KIRQL k;
                KeAcquireSpinLock(&gCfgLock, &k);
                for (i = 0; i < SBG_MAX_PATHS; i++) {
                    if (gProtect[i].Used) continue;
                    /* v2.50（审计第 7 条）：先填内容，最后才发布 Used。
                       旧顺序是先 Used=TRUE 再填 Length/Text，并发读者可能看到
                       "已启用但路径还是空的"这一瞬间状态，判定就会跑偏。 */
                    gProtect[i].Length = (USHORT)len;
                    RtlCopyMemory(gProtect[i].Text, tmp, (SIZE_T)len * sizeof(WCHAR));
                    gProtect[i].Text[len] = L'\0';
                    KeMemoryBarrier();
                    gProtect[i].Used = TRUE;
                    placed = TRUE;
                    break;
                }
                if (!placed) st = STATUS_BUFFER_OVERFLOW;
                KeReleaseSpinLock(&gCfgLock, k);
            } else if (p->Kind == 4) {
                /* v2.82（G6）：Kind=4 = 「已重定向前缀」。服务只在**核过联接
                   目标确实落在 cacheroot 下**之后才下发，语义见 gRedirOk 注释。
                   同样先填内容、后发布 Used。 */
                BOOLEAN placed = FALSE;
                KIRQL k;
                KeAcquireSpinLock(&gCfgLock, &k);
                for (i = 0; i < (ULONG)SBG_MAX_REDIRECT; i++) {
                    if (gRedirOk[i].Used) continue;
                    gRedirOk[i].Length = (USHORT)len;
                    RtlCopyMemory(gRedirOk[i].Text, tmp, (SIZE_T)len * sizeof(WCHAR));
                    gRedirOk[i].Text[len] = L'\0';
                    KeMemoryBarrier();
                    gRedirOk[i].Used = TRUE;
                    placed = TRUE;
                    break;
                }
                KeReleaseSpinLock(&gCfgLock, k);
                if (!placed) st = STATUS_BUFFER_OVERFLOW;
            } else if (p->Kind == 1 || p->Kind == 2) {
                /* v2.67（E120）：驱动层“改名重定向”已整块摘除（服务从未下发过这类规则，
                   gRedirectEnabled 恒为 0，属死代码且一旦被打开会改写 FileObject->FileName）。
                   这里明确回绝，让上层知道该能力不存在，而不是静默成功、以为规则生效了。
                   路径重定向请走用户态目录联接（redirect.ps1 / 服务 TryLinkDir）。 */
                st = STATUS_NOT_SUPPORTED;
            }
            break;
        }

        case IOCTL_SBG_ADD_WHITELIST: {
            PSBG_WL_ENTRY w;
            KIRQL irql;
            if (!sysBuf || inLen < sizeof(SBG_WL_ENTRY)) { st = STATUS_INVALID_PARAMETER; break; }
            w = (PSBG_WL_ENTRY)sysBuf;
            /* v2.51（E35）：原来是"读计数 → 写第 n 个 → 计数+1"。
               两个调用者并发时可能读到同一个 n，一个把另一个的 PID 覆盖掉，
               计数却加了两次 —— 表里出现重复项、另一个凭空消失。
               这里不能改成"先 CAS 占位再写"：读者是拿计数当上界去读数组的，
               计数先涨、内容后写，读者会读到还没填的槽（未初始化字符串）。
               所以保持"先写内容、后抬计数"的顺序，只把写者串行化。 */
            KeAcquireSpinLock(&gWlLock, &irql);
            if (w->Kind == 0) {
                LONG n = gSessionPidCount;
                if (n >= 0 && n < (LONG)ARRAYSIZE(gSessionPids)) {
                    gSessionPids[n] = w->Pid;
                    /* v2.70（D01）：这条通道只给了 pid，没有映像名可比对，
                       按旧口径处理（空名=不过滤）；同时清掉可能残留的旧名 */
                    RtlZeroMemory(gSessionPidName[n], sizeof(gSessionPidName[0]));
                    InterlockedIncrement(&gSessionPidCount);
                }
            } else {
                LONG n = gImageWhitelistCount;
                if (n >= 0 && n < (LONG)SBG_MAX_WHITELIST) {
                    /* v2.82（G8）：原来不看返回值。超长名会被**静默截断**成一个
                       完全不同、且可能正好是某个真实映像的前缀，等于凭一个坏输入
                       往白名单里塞了一项来路不明的放行条目。超长直接拒收。 */
                    if (!NT_SUCCESS(RtlStringCchCopyW(gImageWhitelist[n], SBG_MAX_PROC_PATH, w->ImageName))) {
                        KeReleaseSpinLock(&gWlLock, irql);
                        st = STATUS_INVALID_PARAMETER;
                        break;
                    }
                    InterlockedIncrement(&gImageWhitelistCount);
                }
            }
            KeReleaseSpinLock(&gWlLock, irql);
            break;
        }

        case IOCTL_SBG_CLEAR_WHITELIST: {
            KIRQL irql;
            /* v2.82（G8）：这条通道原来完全没拿 gWlLock，直接归零计数再
               RtlZeroMemory 短名表。与 ADD_WHITELIST 并发时会出现两种坏结果：
               ①清表把刚写进去的短名抹掉，留下"计数=1、名字为空"的条目
                 （空名在后来的口径里等于"不过滤"，直接把白名单变成全放行）；
               ②清完之后 ADD 又把计数顶回 >0，但槽位内容是上一代的残留。
               清表必须与填表互斥。 */
            KeAcquireSpinLock(&gWlLock, &irql);
            InterlockedExchange(&gImageWhitelistCount, 0);
            InterlockedExchange(&gSessionPidCount, 0);
            /* v2.70（D01）：清表时必须把短名一起清掉，否则下次从 0 号开始复用
               槽位，会把上一个进程的短名套给新进程 */
            RtlZeroMemory(gSessionPidName, sizeof(gSessionPidName));
            KeReleaseSpinLock(&gWlLock, irql);
            break;
        }

        case IOCTL_SBG_DENY_ALL: {
            PSBG_PENDING snap[SBG_SNAP_MAX];
            ULONG n, k;
            n = SbgSnapshotPending(snap, SBG_SNAP_MAX);
            for (k = 0; k < n; k++) {
                if (snap[k]->State == 0) SbgCompleteItem(snap[k], FALSE);
            }
            break;
        }

        case IOCTL_SBG_LIST: {
            PSBG_EVENT out;
            PSBG_PENDING snap[SBG_SNAP_MAX];
            ULONG n, k, cap, seen = 0, cnt = 0, startIdx;
            ULONGLONG now = KeQueryInterruptTime();

            if (!sysBuf || inLen < sizeof(SBG_QUERY) || need < sizeof(SBG_EVENT)) {
                st = STATUS_INVALID_PARAMETER;
                break;
            }
            /* 输入输出共用同一个 SystemBuffer，先把入参取走：
               一旦开始写 SBG_EVENT，SBG_QUERY 就被覆盖了 */
            startIdx = ((PSBG_QUERY)sysBuf)->Start;
            cap = need / (ULONG)sizeof(SBG_EVENT);
            {
                ULONG want = ((PSBG_QUERY)sysBuf)->Max;
                if (want && want < cap) cap = want;
            }
            out = (PSBG_EVENT)sysBuf;
            if (cap == 0) { st = STATUS_INVALID_PARAMETER; break; }

            n = SbgSnapshotPending(snap, SBG_SNAP_MAX);
            for (k = 0; k < n && cnt < cap; k++) {
                PSBG_PENDING it = snap[k];
                PSBG_EVENT e;
                LARGE_INTEGER t;
                ULONG64 spent;

                if (InterlockedCompareExchange(&it->State, 0, 0) != 0) continue;
                if (seen++ < startIdx) continue;

                e = &out[cnt++];
                RtlZeroMemory(e, sizeof(*e));
                KeQuerySystemTime(&t);
                e->Id = it->Id;
                e->Pid = it->Pid;
                e->Operation = it->Operation;
                e->TimeStamp = (ULONG64)t.QuadPart;
                spent = (now > it->EnqueueTick) ? (now - it->EnqueueTick) / 10000000ULL : 0;
                e->ExpireSeconds = (spent < it->ExpireSeconds)
                                   ? (it->ExpireSeconds - (ULONG)spent) : 0;
                RtlStringCchCopyW(e->Path, SBG_MAX_PATH, it->Path);
                RtlStringCchCopyW(e->ProcessPath, SBG_MAX_PROC_PATH, it->Image);
            }
            outLen = cnt * (ULONG)sizeof(SBG_EVENT);
            if (cnt == 0) st = STATUS_NO_MORE_ENTRIES;
            break;
        }

        default:
            st = STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
    }

    /* v2.51（E18）：METHOD_BUFFERED 下 I/O 管理器**无条件相信** Information 的值，
       并按它把 SystemBuffer 拷回用户缓冲。任何一条分支如果给出的 outLen 大于
       调用方声明的 OutputBufferLength，拷回去就越界（内核池被写坏）。
       官方文档（failure-to-check-the-size-of-buffers）明确写了这一点，所以在这里
       统一收口，而不是指望每个 case 自己别忘了。 */
    if (NT_SUCCESS(st) && outLen > need) {
        outLen = 0;
        st = STATUS_BUFFER_TOO_SMALL;
    }

    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = outLen;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}

/*============================== 实例 ======================================*/
static NTSTATUS SbgInstanceSetup(PCFLT_RELATED_OBJECTS FltObjects,
                                 FLT_INSTANCE_SETUP_FLAGS Flags,
                                 DEVICE_TYPE VolumeDeviceType,
                                 FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    PSBG_INSTANCE_CTX inst = NULL;
    ULONG i;
    NTSTATUS st;

    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);

    /* v2.74z：旧实现是 `if (VolumeFilesystemType != FLT_FSTYPE_NTFS) DO_NOT_ATTACH`。
       这条判断直接把 **ESP 排除在保护之外** —— ESP 是 FAT32，挂载后我们连一个
       回调都收不到，密封态往 \EFI 写文件完全成功（v2.74y 实测复现）。
       现在 FAT/FAT32/exFAT 也 attach，用实例上的 IsFat 标记区分；真正的拦截
       在 SbgBootVolGate 里只对"引导卷 + 密封 + 写意图"生效，其余 FAT 卷
       （U 盘、SD 卡、虚拟软盘）保持原来"不保护"的行为不变。 */
    if (VolumeFilesystemType != FLT_FSTYPE_NTFS &&
        VolumeFilesystemType != FLT_FSTYPE_FAT &&
        VolumeFilesystemType != FLT_FSTYPE_EXFAT)
        return STATUS_FLT_DO_NOT_ATTACH;

    /* v2.51（E16）：旧实现是"持锁找一个 !InUse 的槽 → 放锁 → 填充 → 最后才置 InUse"。
       卷是并行挂载的，两个实例可能同时选中同一个空槽：后一个把前一个的 Instance 和
       队列整个覆盖掉，前一个卷的挂起请求再也找不到宿主（请求悬空 = 进程卡死）。
       现在改成先用 CAS 占位（0→2 表示"正在初始化"），再做 FltCbdqInitialize，
       成功后才把状态放到 1（就绪），失败就退回 0。填充期间不整块 ZeroMemory，
       以免把占位标记自己清掉。 */
    for (i = 0; i < SBG_MAX_INSTANCES; i++) {
        if (InterlockedCompareExchange(&gInstances[i].InUse, 2, 0) == 0) {
            inst = &gInstances[i];
            break;
        }
    }
    if (!inst) return STATUS_FLT_DO_NOT_ATTACH;

    InitializeListHead(&inst->QueueHead);
    KeInitializeSpinLock(&inst->Lock);
    inst->Instance = FltObjects->Instance;
    /* v2.74z：槽位是复用的，三个新标记每次都要重写，不能指望上一任实例清零。 */
    InterlockedExchange(&inst->IsFat, (VolumeFilesystemType != FLT_FSTYPE_NTFS) ? 1 : 0);
    InterlockedExchange(&inst->BootState, SBG_BV_UNKNOWN);
    InterlockedExchange(&inst->IsExtMedia, -1);

    /* v2.74aa（外部审查 P0-1 / P0-2）：介质属性在这里定下来。
       InstanceSetupCallback 是微软文档点名的 FltGetVolumeProperties 调用点
       （"微型筛选器通常从 InstanceSetupCallback 调用此例程，以确定是否附加"），
       此时 PASSIVE_LEVEL、单线程、卷已可用，没有热路径竞态，也不会自我递归
       （我们没给 IRP_MJ_QUERY_VOLUME_INFORMATION 挂回调）。 */
    if (VolumeFilesystemType != FLT_FSTYPE_NTFS) {
        FLT_VOLUME_PROPERTIES vp;
        ULONG vplen = 0;
        NTSTATUS pst;

        RtlZeroMemory(&vp, sizeof(vp));
        pst = FltGetVolumeProperties(FltObjects->Volume, &vp, sizeof(vp), &vplen);
        /* P0-1：STATUS_BUFFER_OVERFLOW 是 warning 码（NT_SUCCESS 为 FALSE），
           但**固定部分（含 DeviceCharacteristics）已经写入有效数据**，只是后面的
           FileSystemDriverName / RealDeviceName 放不下。只认 NT_SUCCESS 会把
           DeviceCharacteristics 读成 0 → removable 判成 0 → 容量 ≤2GB 的 FAT
           外接存储被当成引导卷，密封态直接锁死到只能重启。必须显式接受它。 */
        if (pst == STATUS_BUFFER_OVERFLOW || NT_SUCCESS(pst)) {
            ULONG ch = vp.DeviceCharacteristics;
            InterlockedExchange(&inst->IsExtMedia,
                                (ch & (FILE_REMOVABLE_MEDIA | FILE_PORTABLE_DEVICE)) ? 1 : 0);
            if (pst == STATUS_BUFFER_OVERFLOW && SbgBootTraceQuota())
                SbgTrace("BOOTVP", (ULONG)pst, vplen);
        } else if (SbgBootTraceQuota()) {
            SbgTrace("BOOTVF", (ULONG)pst, vplen);
        }
        /* 探测失败就保持 -1（未定），pre-op 在 PASSIVE 下会再试一次 */
    }

    st = FltCbdqInitialize(FltObjects->Instance, &inst->Queue,
                           SbgInsertIo, SbgRemoveIo, SbgPeekNextIo,
                           SbgAcquire, SbgRelease, SbgCompleteCanceledIo);
    if (!NT_SUCCESS(st)) { inst->Instance = NULL; inst->InUse = 0; return STATUS_FLT_DO_NOT_ATTACH; }

    FltCbdqEnable(&inst->Queue);
    InterlockedExchange(&inst->InUse, 1);
    return STATUS_SUCCESS;
}

static VOID SbgDrainInstance(_In_ PSBG_INSTANCE_CTX Inst)
{
    PFLT_CALLBACK_DATA cbd;

    FltCbdqDisable(&Inst->Queue);

    /* FltCbdqRemoveNextIo 会走我们的 Peek/Remove 回调，逐个取空 */
    while ((cbd = FltCbdqRemoveNextIo(&Inst->Queue, NULL)) != NULL) {
        PSBG_PENDING item = (PSBG_PENDING)cbd->QueueContext[0];
        cbd->QueueContext[0] = NULL;
        cbd->IoStatus.Status = STATUS_CANCELLED;
        cbd->IoStatus.Information = 0;
        FltCompletePendedPreOperation(cbd, FLT_PREOP_COMPLETE, NULL);
        if (item) {
            InterlockedExchange(&item->State, 2);
            SbgUnlinkPending(item);
            SbgQueueReapOnce(item);
        }
    }
}

/* v2.50（审计第 8 条）：卷实例的生命周期必须闭合。
   原来只注册了 InstanceSetup、没注册 Teardown —— 卷卸载时 FltCbdq 里的挂起请求
   和实例槽位没人收尾，之后同下标实例一旦复用就是"旧请求 + 新实例"的错配。
   现在补上两段：
     TeardownStart   ：禁用队列，把里面所有挂起请求以 STATUS_CANCELLED 完成；
     TeardownComplete：销毁 CBDQ、把槽位标记为空闲，此后新请求查不到这个实例。
   Start 先 drain 干净，Complete 里就不会再有"完成到一半"的请求。 */
static NTSTATUS SbgInstanceTeardownStart(PCFLT_RELATED_OBJECTS FltObjects,
                                         FLT_INSTANCE_TEARDOWN_FLAGS Flags)
{
    ULONG i;

    UNREFERENCED_PARAMETER(Flags);
    for (i = 0; i < SBG_MAX_INSTANCES; i++) {
        if (gInstances[i].InUse && gInstances[i].Instance == FltObjects->Instance) {
            SbgDrainInstance(&gInstances[i]);
            break;
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS SbgInstanceTeardownComplete(PCFLT_RELATED_OBJECTS FltObjects,
                                            FLT_INSTANCE_TEARDOWN_FLAGS Flags)
{
    ULONG i;
    KIRQL irql;

    UNREFERENCED_PARAMETER(Flags);
    for (i = 0; i < SBG_MAX_INSTANCES; i++) {
        if (gInstances[i].InUse && gInstances[i].Instance == FltObjects->Instance) {
            /* FltCbdq 没有 Destroy：Start 阶段已经 Disable + 取空，
               这里只需要把槽位收回，防止同下标实例复用后指向上一个卷。 */
            KeAcquireSpinLock(&gInstLock, &irql);
            gInstances[i].InUse = FALSE;
            gInstances[i].Instance = NULL;
            KeReleaseSpinLock(&gInstLock, irql);
            break;
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS SbgUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    ULONG i;
    PSBG_PENDING snap[SBG_SNAP_MAX];
    ULONG n, k;

    UNREFERENCED_PARAMETER(Flags);

    /* 1) 先关门：不再接受新请求，也让控制设备上的新 IOCTL 直接失败 */
    SbgTrace("UNLOAD", 0, 0);
    InterlockedExchange(&gUnloading, 1);
    InterlockedExchange(&gSubsys, 0);
    KeSetEvent(&gScanStop, IO_NO_INCREMENT, FALSE);

    /* 2) 清空每个实例的挂起队列并完成它们 */
    for (i = 0; i < SBG_MAX_INSTANCES; i++) {
        if (gInstances[i].InUse) SbgDrainInstance(&gInstances[i]);
    }

    /* 3) 仍有残余（例如刚好在插入中）逐个拒绝 */
    n = SbgSnapshotPending(snap, SBG_SNAP_MAX);
    for (k = 0; k < n; k++) {
        if (snap[k]->State == 0) SbgCompleteItem(snap[k], FALSE);
    }

    /* 4) 等扫描线程真正退出，否则驱动代码被卸载后线程还在跑 */
    if (gScanThread) {
        KeWaitForSingleObject(gScanThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(gScanThread);
        gScanThread = NULL;
    }

    /* 5) v2.51（E88）：原来这里把整条回收链摘到本地列表，只释放"已过 20 秒"的，
       未到期的既没释放也没放回链表 —— 而下面 6b 清的是两条链表的当前内容，
       已摘到本地的节点谁也找不到了，等于每次卸载都漏一截内核池。
       这一步整个去掉：统一交给 6b，在 FltUnregisterFilter 返回
       （它保证所有回调都已退出）之后再释放，安全且不漏。 */

    /* 6) 注销过滤器之前先摘注册表回调，否则卸载后回调还指着已释放的代码 */
    if (InterlockedCompareExchange(&gRegReady, 0, 0) != 0) {
        CmUnRegisterCallback(gRegCookie);
        InterlockedExchange(&gRegReady, 0);
    }

    /* 6) 注销过滤器 */
    if (gFilter) {
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
    }

    /* 6b) v2.51（E10）：卸载收尾把两张链表彻底清空。
       以前只释放"已经过了回收延时"的条目，剩下的（以及还挂在待决链上的）
       就永久留在内核池里——驱动卸载后再也找不到它们，等于每次装/卸漏一截。
       此刻过滤器已注销、实例已 drain，不可能再有人碰这些节点。 */
    {
        KIRQL ri;
        LIST_ENTRY dead;
        InitializeListHead(&dead);
        KeAcquireSpinLock(&gPendingLock, &ri);
        while (!IsListEmpty(&gPendingHead)) {
            InsertTailList(&dead, RemoveHeadList(&gPendingHead));
        }
        KeReleaseSpinLock(&gPendingLock, ri);

        KeAcquireSpinLock(&gReapLock, &ri);
        while (!IsListEmpty(&gReapHead)) {
            InsertTailList(&dead, RemoveHeadList(&gReapHead));
        }
        KeReleaseSpinLock(&gReapLock, ri);

        while (!IsListEmpty(&dead)) {
            PSBG_PENDING it = CONTAINING_RECORD(RemoveHeadList(&dead), SBG_PENDING, Link);
            ExFreePoolWithTag(it, SBG_POOL_TAG);
        }
    }

    /* 6c) v2.67（E120）：重定向改名表已随驱动层重定向一起删除，这里不再需要回收。 */

    /* 7) 拆控制设备 */
    if (gCtlDevice) {
        UNICODE_STRING dos;
        RtlInitUnicodeString(&dos, SBG_CTL_DOS_NAME);
        IoDeleteSymbolicLink(&dos);
        IoDeleteDevice(gCtlDevice);
        gCtlDevice = NULL;
    }
    /* 8) 关掉现场追踪（v2.48）：句柄不关就是泄漏，还会占着文件不让读 */
    InterlockedExchange(&gTraceOn, 0);
    FltAcquireResourceExclusive(&gTraceRes);
    if (gTraceFile) {
        ZwClose(gTraceFile);
        gTraceFile = NULL;
    }
    FltReleaseResource(&gTraceRes);
    ExDeleteResourceLite(&gTraceRes);   /* v2.50：资源对象必须回收 */
    return STATUS_SUCCESS;
}

/*============================== 默认策略 ==================================*/
static VOID SbgSetDefaultPrefix(_In_ ULONG idx, _In_ PCWSTR Text)
{
    SIZE_T len = wcslen(Text);
    if (idx >= SBG_MAX_PATHS || len >= SBG_MAX_PATH) return;
    gProtect[idx].Used = TRUE;
    gProtect[idx].Length = (USHORT)len;
    RtlCopyMemory(gProtect[idx].Text, Text, len * sizeof(WCHAR));
    gProtect[idx].Text[len] = L'\0';
}

static VOID SbgInitDefaults(VOID)
{
    RtlZeroMemory(gProtect, sizeof(gProtect));
    SbgSetDefaultPrefix(0, L"\\Windows\\System32");
    SbgSetDefaultPrefix(1, L"\\Windows\\SysWOW64");
    SbgSetDefaultPrefix(2, L"\\Windows\\System32\\DriverStore");
    SbgSetDefaultPrefix(3, L"\\Windows\\WinSxS");
    SbgSetDefaultPrefix(4, L"\\Program Files\\Common Files\\Microsoft Shared");

    RtlStringCchCopyW(gImageWhitelist[0], SBG_MAX_PROC_PATH, L"SbgService.exe");
    RtlStringCchCopyW(gImageWhitelist[1], SBG_MAX_PROC_PATH, L"SbgPanel.exe");
    InterlockedExchange(&gImageWhitelistCount, 2);
}

/*============================== 异常兜底外壳 ==============================*/
/* 每个会走封章判定的回调都套一层 SEH（v2.47）。
   不出异常时行为、返回值和以前完全一样；出了异常：
     · 建/写/改信息：挂起队列计数没变（说明没插进队列）→ fail-open 放行；
       计数变了说明已经挂起，必须保持 PENDING，否则那条 IRP 永远没人完成。
     · 注册表回调：直接放行（注册表写坏了是"起不来"，比蓝屏轻）。
   记录的是"出错指令地址 + 被访问地址"，等价于蓝屏转储里的 P3 / P1。 */
static FLT_PREOP_CALLBACK_STATUS SbgPreCreate(PFLT_CALLBACK_DATA Data,
                                              PCFLT_RELATED_OBJECTS FltObjects,
                                              PVOID* CompletionContext)
{
    FLT_PREOP_CALLBACK_STATUS st;
    BOOLEAN pended = FALSE;

    __try {
        st = SbgPreCreateImpl(Data, FltObjects, CompletionContext, &pended);
    } __except (SbgFaultFilter(GetExceptionInformation(), SBG_WHERE_CREATE)) {
        SbgTrace("SEH-CREATE", (ULONG)gFaultCount, (ULONG)pended);
        st = pended ? FLT_PREOP_PENDING : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    return st;
}

static FLT_PREOP_CALLBACK_STATUS SbgPreWrite(PFLT_CALLBACK_DATA Data,
                                             PCFLT_RELATED_OBJECTS FltObjects,
                                             PVOID* CompletionContext)
{
    FLT_PREOP_CALLBACK_STATUS st;
    BOOLEAN pended = FALSE;

    __try {
        st = SbgPreWriteImpl(Data, FltObjects, CompletionContext, &pended);
    } __except (SbgFaultFilter(GetExceptionInformation(), SBG_WHERE_WRITE)) {
        SbgTrace("SEH-WRITE", (ULONG)gFaultCount, (ULONG)pended);
        st = pended ? FLT_PREOP_PENDING : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    return st;
}

static FLT_PREOP_CALLBACK_STATUS SbgPreSetInfo(PFLT_CALLBACK_DATA Data,
                                               PCFLT_RELATED_OBJECTS FltObjects,
                                               PVOID* CompletionContext)
{
    FLT_PREOP_CALLBACK_STATUS st;
    BOOLEAN pended = FALSE;

    __try {
        st = SbgPreSetInfoImpl(Data, FltObjects, CompletionContext, &pended);
    } __except (SbgFaultFilter(GetExceptionInformation(), SBG_WHERE_SETINFO)) {
        SbgTrace("SEH-SETINFO", (ULONG)gFaultCount, (ULONG)pended);
        st = pended ? FLT_PREOP_PENDING : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    return st;
}

static FLT_PREOP_CALLBACK_STATUS SbgPreFsCtl(PFLT_CALLBACK_DATA Data,
                                              PCFLT_RELATED_OBJECTS FltObjects,
                                              PVOID* CompletionContext)
{
    FLT_PREOP_CALLBACK_STATUS st;
    BOOLEAN pended = FALSE;

    __try {
        st = SbgPreFsCtlImpl(Data, FltObjects, CompletionContext, &pended);
    } __except (SbgFaultFilter(GetExceptionInformation(), SBG_WHERE_FSCTL)) {
        SbgTrace("SEH-FSCTL", (ULONG)gFaultCount, (ULONG)pended);
        st = pended ? FLT_PREOP_PENDING : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    return st;
}

/* v2.72（D1）：SET_SECURITY 的 SEH 外壳。这一层从不挂起请求，
   出异常时唯一正确的选择是放行（fail-open），绝不能把 IRP 留在半截。 */
static FLT_PREOP_CALLBACK_STATUS SbgPreSetSecurity(PFLT_CALLBACK_DATA Data,
                                                   PCFLT_RELATED_OBJECTS FltObjects,
                                                   PVOID* CompletionContext)
{
    FLT_PREOP_CALLBACK_STATUS st;

    __try {
        st = SbgPreSetSecurityImpl(Data, FltObjects, CompletionContext);
    } __except (SbgFaultFilter(GetExceptionInformation(), SBG_WHERE_SETSEC)) {
        SbgTrace("SEH-SETSEC", (ULONG)gFaultCount, 0);
        st = FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    return st;
}

static NTSTATUS SbgRegCallback(_In_opt_ PVOID CallbackContext,
                               _In_opt_ PVOID Argument1,
                               _In_opt_ PVOID Argument2)
{
    NTSTATUS st;

    __try {
        st = SbgRegCallbackImpl(CallbackContext, Argument1, Argument2);
    } __except (SbgFaultFilter(GetExceptionInformation(), SBG_WHERE_REG)) {
        SbgTrace("SEH-REG", (ULONG)gFaultCount, 0);
        st = STATUS_SUCCESS;
    }
    return st;
}

/*============================== 入口 ======================================*/
static const FLT_OPERATION_REGISTRATION gCallbacks[] = {
    { IRP_MJ_CREATE,           FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, SbgPreCreate,  NULL },
    { IRP_MJ_WRITE,            FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, SbgPreWrite,   NULL },
    { IRP_MJ_SET_INFORMATION,  FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, SbgPreSetInfo, NULL },
    { IRP_MJ_FILE_SYSTEM_CONTROL, 0,                                       SbgPreFsCtl,   NULL },
    /* v2.72（D1）：改安全描述符（DACL / 所有者）以前完全没人看。 */
    { IRP_MJ_SET_SECURITY,     0,                                          SbgPreSetSecurity, NULL },
    { (UCHAR)0x80 /* IRP_MJ_OPERATION_END */, 0, NULL, NULL }
};

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS st;
    FLT_REGISTRATION reg;
    UNICODE_STRING devName, dosName;
    PDEVICE_OBJECT dev = NULL;
    HANDLE th = NULL;
    OBJECT_ATTRIBUTES oa;

    UNREFERENCED_PARAMETER(RegistryPath);

    InitializeListHead(&gPendingHead);
    InitializeListHead(&gReapHead);
    KeInitializeSpinLock(&gPendingLock);
    KeInitializeSpinLock(&gRecentLock);
    KeInitializeSpinLock(&gTrustedLock);
    KeInitializeSpinLock(&gEventLock);
    KeInitializeSpinLock(&gReapLock);
    KeInitializeSpinLock(&gInstLock);
    KeInitializeSpinLock(&gFaultLock);
    KeInitializeSpinLock(&gWlLock);          /* v2.51（E35）：白名单写者串行化 */
    KeInitializeSpinLock(&gCfgLock);         /* v2.82（G8）：配置表写者串行化 */
    ExInitializeResourceLite(&gTraceRes);
    KeInitializeEvent(&gScanStop, NotificationEvent, FALSE);
    RtlZeroMemory(gInstances, sizeof(gInstances));
    RtlZeroMemory(gEventRing, sizeof(gEventRing));

    SbgInitDefaults();
    SbgTraceInit();                      /* v2.48：落盘现场，失败就静默关闭 */
    SbgTrace("BOOT", (ULONG)gSubsys, 0);

    RtlInitUnicodeString(&devName, SBG_CTL_DEVICE_NAME);
    st = IoCreateDeviceSecure(DriverObject, 0, &devName,
                              FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                              FALSE, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL,
                              NULL, &dev);
    if (!NT_SUCCESS(st)) { ExDeleteResourceLite(&gTraceRes); return st; }

    RtlInitUnicodeString(&dosName, SBG_CTL_DOS_NAME);
    st = IoCreateSymbolicLink(&dosName, &devName);
    if (!NT_SUCCESS(st)) { IoDeleteDevice(dev); return st; }

    gCtlDevice = dev;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = SbgCtlDispatch;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = SbgCtlDispatch;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = SbgCtlDispatch;

    RtlZeroMemory(&reg, sizeof(reg));
    reg.Size = sizeof(FLT_REGISTRATION);
    reg.Version = FLT_REGISTRATION_VERSION;
    reg.Flags = 0;
    reg.ContextRegistration = NULL;
    reg.OperationRegistration = gCallbacks;
    reg.FilterUnloadCallback = SbgUnload;
    reg.InstanceSetupCallback = SbgInstanceSetup;
    reg.InstanceTeardownStartCallback = SbgInstanceTeardownStart;
    reg.InstanceTeardownCompleteCallback = SbgInstanceTeardownComplete;

    st = FltRegisterFilter(DriverObject, &reg, &gFilter);
    if (!NT_SUCCESS(st)) goto fail;

    st = FltStartFiltering(gFilter);
    if (!NT_SUCCESS(st)) { FltUnregisterFilter(gFilter); gFilter = NULL; goto fail; }

    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    st = PsCreateSystemThread(&th, THREAD_ALL_ACCESS, &oa, NULL, NULL, SbgScanThreadProc, NULL);
    if (!NT_SUCCESS(st)) { gScanThread = NULL; goto clean_filter; }
    st = ObReferenceObjectByHandle(th, THREAD_ALL_ACCESS, NULL, KernelMode, (PVOID*)&gScanThread, NULL);
    ZwClose(th);
    if (!NT_SUCCESS(st)) { gScanThread = NULL; goto clean_filter; }

    /* 注册表关键区保护：注册失败不算致命，只放弃这一层（文件层照常） */
    {
        UNICODE_STRING alt;
        UNICODE_STRING fn;
        NTSTATUS rst;

        /* v2.53：先把官方取路径接口解析出来（Win8+ 才有；解析不到就整层放弃，
           绝不再退回 ObQueryNameString 那条会 0x50 的老路） */
        RtlInitUnicodeString(&fn, L"CmCallbackGetKeyObjectIDEx");
        gCmGetKeyObjectIDEx = (PFN_CM_GET_KEY_OBJECT_ID_EX)MmGetSystemRoutineAddress(&fn);
        RtlInitUnicodeString(&fn, L"CmCallbackReleaseKeyObjectIDEx");
        gCmReleaseKeyObjectIDEx = (PFN_CM_RELEASE_KEY_OBJECT_ID_EX)MmGetSystemRoutineAddress(&fn);
        if (!gCmGetKeyObjectIDEx || !gCmReleaseKeyObjectIDEx) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                       "SbgFilter: CmCallbackGetKeyObjectIDEx unavailable, registry layer off\n");
            gCmGetKeyObjectIDEx = NULL;
            gCmReleaseKeyObjectIDEx = NULL;
        }

        RtlInitUnicodeString(&alt, L"389920");
        rst = CmRegisterCallbackEx(SbgRegCallback, &alt, DriverObject, NULL, &gRegCookie, NULL);
        if (NT_SUCCESS(rst) && gCmGetKeyObjectIDEx) {
            InterlockedExchange(&gRegReady, 1);
        } else {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                       "SbgFilter: CmRegisterCallbackEx failed 0x%08X, registry layer off\n", rst);
        }
    }

    return STATUS_SUCCESS;

clean_filter:
    InterlockedExchange(&gUnloading, 1);
    FltUnregisterFilter(gFilter);
    gFilter = NULL;
fail:
    IoDeleteSymbolicLink(&dosName);
    IoDeleteDevice(dev);
    gCtlDevice = NULL;
    /* v2.82（G8）：失败分支原来只清设备，gTraceRes 这个 ERESOURCE 一直没释放。
       加载失败→卸载→再加载的循环里每次泄漏一个资源对象，长期会把
       分页池碎片化；SbgUnload 里本来就有对应的释放，这里补齐。 */
    ExDeleteResourceLite(&gTraceRes);
    return st;
}
