/*============================================================================
  SbgDisk.c  -  系统基线保护器 · 磁盘层写保护（disk/volume 上层过滤驱动）v0.1

  为什么需要它：SbgFilter 是 minifilter，站在文件层。MEMZ（彩虹猫）这类擦除型
  程序根本不碰文件层 —— CreateFileA("\\.\PhysicalDrive0") 拿裸盘句柄，
  WriteFile 直接覆盖 0 号扇区。文件层一个回调都收不到，这是"彩虹猫裸扇区写入
  未被现有防护拦截"的机制性原因，不是漏判。

  本驱动的做法对齐 Microsoft Defender 的"磁盘扇区保护"（受控文件夹访问里的
  Block disk modification only 模式）：在磁盘/卷设备栈上层过滤，只对
  **用户态**发起的裸写与破坏性 IOCTL 做判定；内核来的写一个字节都不碰。

  ------------------------------------------------------------------------
  稳定性硬规则（每条都对应一类真实蓝屏 / 开不了机，改代码前先读一遍）：

  1. 只判定 RequestorMode == UserMode 的请求。内核来的写（文件系统、volmgr、
     volsnap、分页 I/O）绝不动手 —— 拦它们等于当场把卷写坏。
  2. 带 IRP_PAGING_IO / IRP_SYNCHRONOUS_PAGING_IO 的一律放行（分页写失败
     立刻 0x7A / 0xC2）。
  3. 判定路径不分配内存、不等待、不碰分页内存。写在 DISPATCH_LEVEL 也会来。
  4. IRP_MJ_POWER 一律 PoStartNextPowerIrp + IoSkip + PoCallDriver 原样下发。
  5. IRP_MN_REMOVE_DEVICE 先下发、再 Detach、再 DeleteDevice，之后不再碰 Irp。
  6. 拒绝 = 自己设 IoStatus 再 IoCompleteRequest，返回同一状态；
     放行 = IoSkipCurrentIrpStackLocation + IoCallDriver，不挂完成例程。
  7. 注册表读不到参数时默认 AUDIT（只记不拦）。装错也不至于开不了机。
  8. 进程名只用 PsGetCurrentProcess()，不用 IoGetRequestorProcess() ——
     后者不引用进程对象，异步 I/O 回来时进程可能已退出（use-after-free）。
  9. 卷设备上**只拦打开（CREATE）与破坏性 IOCTL，绝不拦 WRITE**。卷的写请求
     里混着文件系统自己的块写，RequestorMode 也可能是 UserMode，拦了必蓝屏。
 10. 我们自己这边的任何失败（建设备对象、挂栈、建控制通道）一律 fail-open：
     返回成功让设备照常启动。宁可少保护一颗盘，也不能让盘判成"无法启动"。
     这条跟"安全产品应该 fail-close"是矛盾的，是刻意选的 —— 我们挂在引导链下面。
============================================================================*/
#include <ntddk.h>
#include <ntdddisk.h>
#include <ntddscsi.h>
#include <ntddstor.h>
#include <ntstrsafe.h>
#include <wdmsec.h>

#include "..\common\SbgDiskIoctl.h"

#define SBGD_POOL_TAG   'kDbS'

/* ntoskrnl 导出，ntddk.h 里没有原型 */
NTSYSAPI PCHAR NTAPI PsGetProcessImageFileName(_In_ PEPROCESS Process);
NTKERNELAPI NTSTATUS NTAPI ObQueryNameString(_In_ PVOID Object,
                                             _Out_ POBJECT_NAME_INFORMATION ObjectNameInfo,
                                             _In_ ULONG Length,
                                             _Out_ PULONG ReturnLength);
/* 同上：wdm.h 在某些 km 包含组合下不给原型，缺了会被假设成 int 返回值，
   64 位下指针被截断成 32 位 —— 运行期必挂。 */
NTSYSAPI PDEVICE_OBJECT NTAPI IoGetLowerDeviceObject(_In_ PDEVICE_OBJECT DeviceObject);

/*------------------------------ 设备扩展 ---------------------------------*/
#define SBGD_KIND_DISK     1
#define SBGD_KIND_VOLUME   2

typedef struct _SBGD_DEV {
    PDEVICE_OBJECT  Self;
    PDEVICE_OBJECT  LowerDevice;
    ULONG           Kind;                               /* SBGD_KIND_* */
    ULONG           KindResolved;                       /* 0=未判定 1=判定中 2=已判定 */
    char            DeviceName[SBGDISK_DEVNAME_LEN];    /* "Harddisk0" / "HarddiskVolume2" */
} SBGD_DEV, *PSBGD_DEV;

/*------------------------------ 全局状态 ----------------------------------*/
static PDEVICE_OBJECT   gCtlDevice = NULL;

static volatile LONG    gPolicy = SBGDISK_POLICY_AUDIT;
static volatile LONG    gKindDefault = SBGD_KIND_DISK;  /* 挂到哪一类设备：1=磁盘 2=卷 */
static volatile LONG    gDisabled = 0;                  /* 1 = 完全不挂栈（救援开关） */
static volatile LONG64  gRangeBytes = 0;        /* 0 = 整个磁盘 */
static volatile LONG    gAttachedDisk = 0;
static volatile LONG    gAttachedVolume = 0;
static volatile LONG    gBlockedCreate = 0;
static volatile LONG    gBlockedWrite = 0;
static volatile LONG    gBlockedIoctl = 0;
static volatile LONG    gAudited = 0;
static volatile LONG    gAllowedByList = 0;
static volatile LONG    gSeen = 0;
static volatile LONG64  gLastOffset = 0;

/* 挂载诊断计数器：见 SbgDiskIoctl.h 里 SBGDISK_STATS 末尾的说明 */
static volatile LONG    gAddCalled = 0;
static volatile LONG    gAddSkipDisabled = 0;
static volatile LONG    gAddSkipType = 0;
static volatile LONG    gAddCreateFail = 0;
static volatile LONG    gAddAttachFail = 0;
static volatile LONG    gLastPdoType = 0;

/* 通道诊断计数器（v1.003） */
static volatile LONG    gCreateSeen = 0;
static volatile LONG    gCreateUser = 0;
static volatile LONG    gCreateWriteIntent = 0;
static volatile LONG    gCreateFoSelf = 0;
static volatile LONG    gCreateFoOther = 0;
static volatile LONG    gLastDesiredAccess = 0;
static volatile LONG    gWriteFoNull = 0;
static volatile LONG    gWriteFoSelf = 0;
static volatile LONG    gWriteFoOther = 0;

/* 卷层（v1.005）：磁盘和卷是两条独立 devnode，只有两边都挂上才全覆盖。
   卷级的写请求里，文件系统下发的是"无 FILE_OBJECT"的块写，拿 \\.\C: 裸句柄
   直接写的才带 FILE_OBJECT —— 先把两类分开计数，确认无误伤再打开拦截。 */
static volatile LONG    gAttachTotal = 0;
static volatile LONG    gVolumeWrite = 0;
static volatile LONG    gWriteVolNull = 0;
static volatile LONG    gWriteVolRaw = 0;
static volatile LONG    gBlockedWriteVol = 0;

static KSPIN_LOCK       gLogLock;
static SBGDISK_EVENT    gLog[SBGDISK_LOG_RING];
static ULONG            gLogNext = 0;           /* 下一个写入槽位 */
static ULONG            gLogTotal = 0;          /* 累计写入条数（用于算可用条数） */

static KSPIN_LOCK       gAllowLock;
static char             gAllow[SBGDISK_MAX_ALLOW][SBGDISK_IMAGE_LEN];
static volatile LONG    gAllowCount = 0;

/*============================================================================
  小工具
============================================================================*/
static VOID SbgdCopyA(char *Dst, size_t Cch, const char *Src)
{
    size_t i = 0;
    if (Dst == NULL || Cch == 0) { return; }
    if (Src != NULL) {
        for (; i + 1 < Cch && Src[i] != '\0'; i++) { Dst[i] = Src[i]; }
    }
    Dst[i] = '\0';
}

/* 自己的不区分大小写比较。**不要用 _strnicmp**：它在 ntoskrnl 的可分页区，
   引导早期还没有分页文件时调用会踩可分页代码，表现就是开机卡死没蓝屏。 */
static BOOLEAN SbgdEqNoCase(const char *A, const char *B, size_t Max)
{
    size_t i;
    for (i = 0; i < Max; i++) {
        char a = A[i];
        char b = B[i];
        if (a >= 'A' && a <= 'Z') { a = (char)(a - 'A' + 'a'); }
        if (b >= 'A' && b <= 'Z') { b = (char)(b - 'A' + 'a'); }
        if (a != b) { return FALSE; }
        if (a == '\0') { return TRUE; }
    }
    return TRUE;
}

/* 取当前线程所属进程的镜像名（ANSI，15 字符上限由内核保证） */
static VOID SbgdCurrentImage(char *Out, size_t Cch)
{
    PEPROCESS Proc;
    PCHAR Name;

    if (Out == NULL || Cch == 0) { return; }
    Out[0] = '\0';

    Proc = PsGetCurrentProcess();
    if (Proc == NULL) { return; }
    Name = PsGetProcessImageFileName(Proc);
    if (Name == NULL) { return; }
    SbgdCopyA(Out, Cch, Name);
}

/* 允许名单查询。调用者 IRQL 可能到 DISPATCH_LEVEL，锁内不做分配。 */
static BOOLEAN SbgdAllowLookup(const char *Image)
{
    KIRQL OldIrql;
    BOOLEAN Hit = FALSE;
    LONG Count;
    LONG i;

    if (Image[0] == '\0') { return FALSE; }
    Count = gAllowCount;
    if (Count <= 0) { return FALSE; }

    KeAcquireSpinLock(&gAllowLock, &OldIrql);
    for (i = 0; i < Count && i < SBGDISK_MAX_ALLOW; i++) {
        if (gAllow[i][0] == '\0') { continue; }
        if (SbgdEqNoCase(gAllow[i], Image, SBGDISK_IMAGE_LEN - 1)) { Hit = TRUE; break; }
    }
    KeReleaseSpinLock(&gAllowLock, OldIrql);
    return Hit;
}

/* 事件入环。拒绝/审计时才调用，频率低，锁内拷贝可以接受。 */
static VOID SbgdLog(ULONG Where, ULONG Action, ULONG64 Offset, ULONG Length,
                    ULONG IoControl, ULONG Code, const char *Image, const char *Device)
{
    KIRQL OldIrql;
    ULONG Slot;
    PSBGDISK_EVENT Ev;
    LARGE_INTEGER Now;

    KeQuerySystemTimePrecise(&Now);

    KeAcquireSpinLock(&gLogLock, &OldIrql);
    Slot = gLogNext % SBGDISK_LOG_RING;
    Ev = &gLog[Slot];
    Ev->TimeStamp = (ULONG64)Now.QuadPart;
    Ev->Offset = Offset;
    Ev->Pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    Ev->Where = Where;
    Ev->Action = Action;
    Ev->IoControl = IoControl;
    Ev->Length = Length;
    Ev->Code = Code;
    SbgdCopyA(Ev->Image, SBGDISK_IMAGE_LEN, Image);
    SbgdCopyA(Ev->Device, SBGDISK_DEVNAME_LEN, Device);
    gLogNext++;
    gLogTotal++;
    KeReleaseSpinLock(&gLogLock, OldIrql);
}

/*============================================================================
  判定：破坏性 IOCTL
============================================================================*/
/* SCSI CDB 里哪些是"会改盘"的命令 */
static BOOLEAN SbgdScsiCdbWrites(UCHAR Op)
{
    switch (Op) {
    case 0x0A:      /* WRITE(6) */
    case 0x2A:      /* WRITE(10) */
    case 0x8A:      /* WRITE(16) */
    case 0xAA:      /* WRITE(12) */
    case 0x92:      /* WRITE SAME(10) */
    case 0x93:      /* WRITE SAME(16) */
    case 0x04:      /* FORMAT UNIT */
    case 0x48:      /* SANITIZE */
    case 0x15:      /* MODE SELECT(6) */
    case 0x55:      /* MODE SELECT(10) */
    case 0x42:      /* UNMAP */
    case 0x85:      /* ATA PASS-THROUGH(16) —— 可隧道 ATA 写命令 */
    case 0xA1:      /* ATA PASS-THROUGH(12) */
        return TRUE;
    default:
        return FALSE;
    }
}

/* 返回 TRUE 表示这条 IOCTL 要拒。*Code 回填用于取证（CDB 首字节 / ATA 命令码）。 */
static BOOLEAN SbgdIoctlIsDestructive(ULONG IoControl, PVOID InBuf, ULONG InLen, PULONG Code)
{
    *Code = 0;

    switch (IoControl) {
    case IOCTL_DISK_SET_DRIVE_LAYOUT_EX:
    case IOCTL_DISK_CREATE_DISK:
    case IOCTL_DISK_GROW_PARTITION:
    case IOCTL_DISK_SET_PARTITION_INFO_EX:
    case IOCTL_DISK_REASSIGN_BLOCKS:
    case IOCTL_DISK_REASSIGN_BLOCKS_EX:
    case IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES:   /* TRIM / SANITIZE */
        return TRUE;

    case IOCTL_SCSI_PASS_THROUGH:
    case IOCTL_SCSI_PASS_THROUGH_DIRECT: {
        PSCSI_PASS_THROUGH P = (PSCSI_PASS_THROUGH)InBuf;
        if (P == NULL || InLen < sizeof(SCSI_PASS_THROUGH)) { return FALSE; }
        if (P->CdbLength == 0) { return FALSE; }
        *Code = P->Cdb[0];
        return SbgdScsiCdbWrites(P->Cdb[0]);
    }

    case IOCTL_SCSI_PASS_THROUGH_EX:
    case IOCTL_SCSI_PASS_THROUGH_DIRECT_EX:
        /* EX 变体的 CDB 在变长头里，解析收益低、出错代价高：直接拒，
           需要透传时走允许名单（跟 Defender 一样，这类操作本来就少见）。 */
        *Code = 0xFFFF;
        return TRUE;

    case IOCTL_ATA_PASS_THROUGH:
    case IOCTL_ATA_PASS_THROUGH_DIRECT:
        /* ATA 任务文件里的命令码偏移随结构版本变，读错就是误判。
           这里整类拒：用户态对物理盘下发 ATA 命令的正常场景极少
           （SMART 读取用 IOCTL_ATA_PASS_THROUGH 会被一并挡下，
            需要的话把该工具加进允许名单）。 */
        *Code = 0xFFFF;
        return TRUE;

    default:
        return FALSE;
    }
}

/*============================================================================
  拒绝 / 放行的统一出口
============================================================================*/
static NTSTATUS SbgdDeny(PIRP Irp, NTSTATUS Status)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static NTSTATUS SbgdPassDown(PSBGD_DEV Dev, PIRP Irp)
{
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(Dev->LowerDevice, Irp);
}

/*============================================================================
  运行期判定设备类型（v1.005）

  为什么不在 AddDevice 里判：ObQueryNameString 在 ntoskrnl 的可分页区，引导早期
  分页文件还没就绪时调用 = 开机卡 logo 且不蓝屏（Build 1002 的老坑）。所以改成
  第一次有 I/O 过来时按对象名定性 —— 那时系统早就起来了，是安全的 PASSIVE 上下文。

  磁盘 devnode 的名字是 \Device\HarddiskN，卷 devnode 是 \Device\HarddiskVolumeN，
  这是唯一稳定可用的区分依据（两者的 PDO DeviceType 都是 FILE_DEVICE_DISK）。
============================================================================*/
static VOID SbgdResolveKind(PSBGD_DEV Dev)
{
    UCHAR Buf[600];
    POBJECT_NAME_INFORMATION Info = (POBJECT_NAME_INFORMATION)Buf;
    ULONG Ret = 0;
    NTSTATUS Status;
    PUNICODE_STRING Name;
    PDEVICE_OBJECT Target, Next;
    BOOLEAN Referenced = FALSE, Found = FALSE;
    char Ansi[SBGDISK_DEVNAME_LEN];
    ULONG i, n, Tail, Probe, Hop;
    BOOLEAN IsVolume = FALSE;
    const char *Key = "harddiskvolume";

    if (Dev == NULL || Dev->LowerDevice == NULL) { return; }
    if (InterlockedCompareExchange(&Dev->KindResolved, 1, 0) != 0) { return; }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) { InterlockedExchange(&Dev->KindResolved, 0); return; }

    /* 我们的下层往往是 partmgr / volsnap 这类**匿名**过滤设备对象，直接查名字会拿到
       空名（Build 1005 首次实测就是 5 个设备全部判定失败、attachedDisk/Vol 都是 0）。
       所以沿设备栈往下找第一个有名字的对象：磁盘是 \Device\HarddiskN，卷是
       \Device\HarddiskVolumeN。最多走 8 层，够穿过滤 + 功能驱动。 */
    Target = Dev->LowerDevice;
    Referenced = FALSE;
    for (Hop = 0; Hop < 8; Hop++) {
        if (Target == NULL) { break; }
        RtlZeroMemory(Buf, sizeof(Buf));
        Ret = 0;
        Status = ObQueryNameString(Target, Info, sizeof(Buf), &Ret);
        if (NT_SUCCESS(Status) && Info->Name.Buffer != NULL && Info->Name.Length != 0) { Found = TRUE; break; }
        Next = IoGetLowerDeviceObject(Target);
        if (Referenced) { ObDereferenceObject(Target); Referenced = FALSE; }
        if (Next == NULL) { Target = NULL; break; }
        Target = Next;
        Referenced = TRUE;
    }
    if (Referenced) { ObDereferenceObject(Target); }
    if (!Found) {
        InterlockedExchange(&Dev->KindResolved, 0);     /* 这次不行，下次再来 */
        return;
    }

    Name = &Info->Name;
    n = Name->Length / sizeof(WCHAR);
    if (n >= SBGDISK_DEVNAME_LEN) { n = SBGDISK_DEVNAME_LEN - 1; }
    Tail = 0;
    for (i = 0; i < n; i++) {
        WCHAR c = Name->Buffer[i];
        if (c == L'\\') { Tail = i + 1; }
        Ansi[i] = (c < 128) ? (char)c : '?';
    }
    Ansi[n] = '\0';

    /* 子串查找 "HarddiskVolume"（不区分大小写） */
    for (i = 0; i + 13 < n; i++) {
        BOOLEAN Eq = TRUE;
        for (Probe = 0; Probe < 14; Probe++) {
            char a = Ansi[i + Probe];
            if (a >= 'A' && a <= 'Z') { a = (char)(a - 'A' + 'a'); }
            if (a != Key[Probe]) { Eq = FALSE; break; }
        }
        if (Eq) { IsVolume = TRUE; break; }
    }

    Dev->Kind = IsVolume ? SBGD_KIND_VOLUME : SBGD_KIND_DISK;
    SbgdCopyA(Dev->DeviceName, sizeof(Dev->DeviceName), &Ansi[Tail]);

    if (IsVolume) { InterlockedIncrement(&gAttachedVolume); }
    else { InterlockedIncrement(&gAttachedDisk); }

    InterlockedExchange(&Dev->KindResolved, 2);
}

/*============================================================================
  IRP_MJ_CREATE：裸设备句柄的"开门检查"

  这是本驱动的主防线。MEMZ 的第一步就是 CreateFileA(PhysicalDrive0)，
  在这里拒掉，它连句柄都拿不到，后面的 WriteFile 无从谈起。
  比"写的时候再拒"更安全：不会出现"写了一半被拒"的中间态。
============================================================================*/
static NTSTATUS SbgdHandleCreate(PSBGD_DEV Dev, PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    LONG Policy = gPolicy;
    ACCESS_MASK Desired;
    char Image[SBGDISK_IMAGE_LEN];

    /* 入口计数：确认"打开磁盘"的 CREATE 到底有没有走到过滤设备上。
       以前 blockCreate 一直是 0 却分不清是"没人来"还是"被条件挡了"。 */
    InterlockedIncrement(&gCreateSeen);
    if (Irp->RequestorMode == UserMode) { InterlockedIncrement(&gCreateUser); }
    if (IrpSp->FileObject != NULL) {
        if (IrpSp->FileObject->DeviceObject == IrpSp->DeviceObject) {
            InterlockedIncrement(&gCreateFoSelf);
        } else {
            InterlockedIncrement(&gCreateFoOther);
        }
    }

    if (Policy == SBGDISK_POLICY_OFF) { return SbgdPassDown(Dev, Irp); }

    /* 只看用户态；内核态（文件系统挂卷、volmgr、备份服务的内核路径）直接放 */
    if (Irp->RequestorMode != UserMode) { return SbgdPassDown(Dev, Irp); }

    if (IrpSp->Parameters.Create.SecurityContext == NULL) { return SbgdPassDown(Dev, Irp); }
    Desired = IrpSp->Parameters.Create.SecurityContext->DesiredAccess;
    InterlockedExchange(&gLastDesiredAccess, (LONG)Desired);

    /* 没有写意图（GENERIC_READ / FILE_READ_DATA）就放行：读盘、SMART 查询不受影响。
       MAXIMUM_ALLOWED 不算写意图 —— 不少只读工具也这么开，算进去误伤面太大；
       真正的写还有下面 WRITE / IOCTL 两道挡着。 */
    if ((Desired & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                    GENERIC_WRITE | GENERIC_ALL)) == 0) {
        return SbgdPassDown(Dev, Irp);
    }

    InterlockedIncrement(&gCreateWriteIntent);
    InterlockedIncrement(&gSeen);
    SbgdCurrentImage(Image, sizeof(Image));

    if (SbgdAllowLookup(Image)) {
        InterlockedIncrement(&gAllowedByList);
        return SbgdPassDown(Dev, Irp);
    }

    if (Policy == SBGDISK_POLICY_AUDIT) {
        InterlockedIncrement(&gAudited);
        SbgdLog(SBGDISK_WHERE_CREATE, SBGDISK_ACT_AUDIT, 0, 0, 0, 0, Image, Dev->DeviceName);
        return SbgdPassDown(Dev, Irp);
    }

    InterlockedIncrement(&gBlockedCreate);
    SbgdLog(SBGDISK_WHERE_CREATE, SBGDISK_ACT_BLOCK, 0, 0, 0, 0, Image, Dev->DeviceName);
    return SbgdDeny(Irp, STATUS_ACCESS_DENIED);
}

/*============================================================================
  IRP_MJ_WRITE：第二道防线（句柄已经开了才装驱动、或走了别的路径）

  磁盘与卷都拦，但判据不同：
    · 磁盘层：文件系统块写由 volmgr/partmgr 自己 IoAllocateIrp 造 IRP，FILE_OBJECT
      为 NULL；只有裸句柄写才带 FILE_OBJECT。
    · 卷层：同理，文件系统块写不带 FILE_OBJECT，\\\\.\\C: 裸句柄写才带。
  卷层的计数（WriteVolNull / WriteVolRaw）就是给这两条判据做现场核对用的：
  WriteVolRaw 一直为 0 才说明判据干净，可以放心把 VolumeWrite 打开。
============================================================================*/
static NTSTATUS SbgdHandleWrite(PSBGD_DEV Dev, PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    LONG Policy = gPolicy;
    LARGE_INTEGER Offset;
    ULONG Length;
    ULONG64 Range;
    BOOLEAN Raw = FALSE;
    char Image[SBGDISK_IMAGE_LEN];

    /* 规则 1/2：分页 I/O 一律放行（崩溃转储、内存换页） */
    if (Irp->Flags & (IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO)) { return SbgdPassDown(Dev, Irp); }

    /* 关键判定：这是不是"裸盘写"。磁盘层上的 WRITE 有两个来源：
         a) 文件系统把普通文件写翻译成块写再下发 —— 这一路由 volmgr/partmgr
            自己 IoAllocateIrp 造 IRP，FILE_OBJECT 为 NULL；
         b) 程序 CreateFile("\\.\PhysicalDriveN") 拿到裸句柄后 WriteFile ——
            请求一路带下来，FILE_OBJECT 就是那个裸句柄的。

       RequestorMode 分不开这两者：(a) 在磁盘层一样是 UserMode，实测 Doubao.exe
       写自己的文件被当成裸写拦了 109 次（Build 1002 日志）。FILE_OBJECT 才是判据：
       实测 Build 1003 全部 435 次文件系统块写 FO 均为 NULL，而一次真实裸盘写立刻
       表现为"有 FO"（writeFoOther=1）。

       也不能用 FO->DeviceObject == 本设备对象来判：裸句柄的 FO 绑在栈下方那个设备
       （PDO/disk.sys）上，比较永远为假，等于全放行。 */
    if (IrpSp->FileObject == NULL) {
        InterlockedIncrement(&gWriteFoNull);
    } else {
        Raw = TRUE;
        if (IrpSp->FileObject->DeviceObject == IrpSp->DeviceObject) { InterlockedIncrement(&gWriteFoSelf); }
        else { InterlockedIncrement(&gWriteFoOther); }
    }

    /* 卷层（v1.005）：卷设备上的写有两种来源 —— 文件系统把文件写翻译成块写
       （无 FILE_OBJECT），以及有人拿 \\.\C: 裸句柄直接写卷扇区（有 FILE_OBJECT）。
       先无条件分开计数：只有确认"文件系统块写全部不带 FILE_OBJECT"之后，
       才允许把 VolumeWrite 打开去拦裸卷写，否则会把系统 I/O 一起挡死。
       VolumeWrite 默认 0（只统计），可用 SbgDiskCtl volwrite on|off 切换。 */
    if (Dev->Kind == SBGD_KIND_VOLUME) {
        if (Raw) { InterlockedIncrement(&gWriteVolRaw); }
        else { InterlockedIncrement(&gWriteVolNull); }
        if ((LONG)gVolumeWrite == 0) { return SbgdPassDown(Dev, Irp); }
    }

    if (Policy == SBGDISK_POLICY_OFF) { return SbgdPassDown(Dev, Irp); }
    if (!Raw) { return SbgdPassDown(Dev, Irp); }
    if (Irp->RequestorMode != UserMode) { return SbgdPassDown(Dev, Irp); }

    Offset = IrpSp->Parameters.Write.ByteOffset;
    Length = IrpSp->Parameters.Write.Length;
    if (Length == 0) { return SbgdPassDown(Dev, Irp); }

    Range = (ULONG64)gRangeBytes;
    if (Range != 0 && (ULONG64)Offset.QuadPart >= Range) { return SbgdPassDown(Dev, Irp); }

    InterlockedIncrement(&gSeen);
    SbgdCurrentImage(Image, sizeof(Image));

    if (SbgdAllowLookup(Image)) {
        InterlockedIncrement(&gAllowedByList);
        return SbgdPassDown(Dev, Irp);
    }

    if (Policy == SBGDISK_POLICY_AUDIT) {
        InterlockedIncrement(&gAudited);
        SbgdLog(SBGDISK_WHERE_WRITE, SBGDISK_ACT_AUDIT, (ULONG64)Offset.QuadPart, Length,
                0, 0, Image, Dev->DeviceName);
        return SbgdPassDown(Dev, Irp);
    }

    InterlockedIncrement(&gBlockedWrite);
    if (Dev->Kind == SBGD_KIND_VOLUME) { InterlockedIncrement(&gBlockedWriteVol); }
    gLastOffset = (ULONG64)Offset.QuadPart;
    SbgdLog(SBGDISK_WHERE_WRITE, SBGDISK_ACT_BLOCK, (ULONG64)Offset.QuadPart, Length,
            0, 0, Image, Dev->DeviceName);
    /* STATUS_MEDIA_WRITE_PROTECTED 是"介质写保护"，比 ACCESS_DENIED 更贴合语义，
       上层工具通常会就此放弃重试。 */
    return SbgdDeny(Irp, STATUS_MEDIA_WRITE_PROTECTED);
}

/*============================================================================
  IRP_MJ_DEVICE_CONTROL：破坏性 IOCTL

  为什么必须拦：device control 不需要 FILE_WRITE_DATA 就能下发。一个只读句柄
  照样能 IOCTL_DISK_SET_DRIVE_LAYOUT_EX 改分区表、能 SCSI 透传发 WRITE(10)。
  CaddyWiper 就是这么干的。
============================================================================*/
static NTSTATUS SbgdHandleIoctl(PSBGD_DEV Dev, PIRP Irp, PIO_STACK_LOCATION IrpSp)
{
    LONG Policy = gPolicy;
    ULONG Code = 0;
    ULONG IoControl;
    PVOID InBuf;
    ULONG InLen;
    char Image[SBGDISK_IMAGE_LEN];

    if (Policy == SBGDISK_POLICY_OFF) { return SbgdPassDown(Dev, Irp); }
    if (Irp->RequestorMode != UserMode) { return SbgdPassDown(Dev, Irp); }

    /* 同 WRITE：只认来自裸句柄的请求（FILE_OBJECT 非空）。文件系统、partmgr 这些
       内部下发的 IOCTL 没有 FILE_OBJECT，直接放行。 */
    if (IrpSp->FileObject == NULL) {
        return SbgdPassDown(Dev, Irp);
    }

    IoControl = IrpSp->Parameters.DeviceIoControl.IoControlCode;
    InLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    InBuf = Irp->AssociatedIrp.SystemBuffer;

    if (!SbgdIoctlIsDestructive(IoControl, InBuf, InLen, &Code)) {
        return SbgdPassDown(Dev, Irp);
    }

    InterlockedIncrement(&gSeen);
    SbgdCurrentImage(Image, sizeof(Image));

    if (SbgdAllowLookup(Image)) {
        InterlockedIncrement(&gAllowedByList);
        return SbgdPassDown(Dev, Irp);
    }

    if (Policy == SBGDISK_POLICY_AUDIT) {
        InterlockedIncrement(&gAudited);
        SbgdLog(SBGDISK_WHERE_IOCTL, SBGDISK_ACT_AUDIT, 0, 0, IoControl, Code, Image, Dev->DeviceName);
        return SbgdPassDown(Dev, Irp);
    }

    InterlockedIncrement(&gBlockedIoctl);
    SbgdLog(SBGDISK_WHERE_IOCTL, SBGDISK_ACT_BLOCK, 0, 0, IoControl, Code, Image, Dev->DeviceName);
    return SbgdDeny(Irp, STATUS_ACCESS_DENIED);
}

/*============================================================================
  控制设备（\\.\SbgDiskCtl）的 IOCTL
============================================================================*/
static NTSTATUS SbgdCtlIoctl(PIO_STACK_LOCATION IrpSp, PIRP Irp, PULONG Info)
{
    ULONG InLen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG OutLen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID Buf = Irp->AssociatedIrp.SystemBuffer;
    ULONG Code = IrpSp->Parameters.DeviceIoControl.IoControlCode;

    *Info = 0;

    switch (Code) {
    case IOCTL_SBGDISK_PING:
        if (Buf == NULL || OutLen < sizeof(ULONG)) { return STATUS_BUFFER_TOO_SMALL; }
        *(PULONG)Buf = SBGDISK_BUILD_STAMP;
        *Info = sizeof(ULONG);
        return STATUS_SUCCESS;

    case IOCTL_SBGDISK_GET_STATS: {
        PSBGDISK_STATS St;
        if (Buf == NULL || OutLen < sizeof(SBGDISK_STATS)) { return STATUS_BUFFER_TOO_SMALL; }
        St = (PSBGDISK_STATS)Buf;
        RtlZeroMemory(St, sizeof(SBGDISK_STATS));
        St->Policy = (ULONG)gPolicy;
        St->RangeBytes = (ULONG64)gRangeBytes;
        St->RangeMB = (ULONG)((ULONG64)gRangeBytes / (1024ULL * 1024ULL));
        St->AttachedDisk = (ULONG)gAttachedDisk;
        St->AttachedVolume = (ULONG)gAttachedVolume;
        St->BlockedCreate = (ULONG)gBlockedCreate;
        St->BlockedWrite = (ULONG)gBlockedWrite;
        St->BlockedIoctl = (ULONG)gBlockedIoctl;
        St->Audited = (ULONG)gAudited;
        St->AllowedByList = (ULONG)gAllowedByList;
        St->Seen = (ULONG)gSeen;
        St->AllowCount = (ULONG)gAllowCount;
        St->Build = SBGDISK_BUILD_STAMP;
        St->LastOffset = (ULONG64)gLastOffset;
        St->AddCalled = (ULONG)gAddCalled;
        St->AddSkipDisabled = (ULONG)gAddSkipDisabled;
        St->AddSkipType = (ULONG)gAddSkipType;
        St->AddCreateFail = (ULONG)gAddCreateFail;
        St->AddAttachFail = (ULONG)gAddAttachFail;
        St->LastPdoType = (ULONG)gLastPdoType;
        St->CreateSeen = (ULONG)gCreateSeen;
        St->CreateUser = (ULONG)gCreateUser;
        St->CreateWriteIntent = (ULONG)gCreateWriteIntent;
        St->CreateFoSelf = (ULONG)gCreateFoSelf;
        St->CreateFoOther = (ULONG)gCreateFoOther;
        St->LastDesiredAccess = (ULONG)gLastDesiredAccess;
        St->WriteFoNull = (ULONG)gWriteFoNull;
        St->WriteFoSelf = (ULONG)gWriteFoSelf;
        St->WriteFoOther = (ULONG)gWriteFoOther;
        St->AttachedTotal = (ULONG)gAttachTotal;
        St->VolumeWrite = (ULONG)gVolumeWrite;
        St->WriteVolNull = (ULONG)gWriteVolNull;
        St->WriteVolRaw = (ULONG)gWriteVolRaw;
        St->BlockedWriteVol = (ULONG)gBlockedWriteVol;
        *Info = sizeof(SBGDISK_STATS);
        return STATUS_SUCCESS;
    }

    case IOCTL_SBGDISK_SET_POLICY: {
        ULONG P;
        if (Buf == NULL || InLen < sizeof(ULONG)) { return STATUS_BUFFER_TOO_SMALL; }
        P = *(PULONG)Buf;
        if (P > SBGDISK_POLICY_AUDIT) { return STATUS_INVALID_PARAMETER; }
        InterlockedExchange(&gPolicy, (LONG)P);
        return STATUS_SUCCESS;
    }

    case IOCTL_SBGDISK_SET_RANGE: {
        ULONG MB;
        if (Buf == NULL || InLen < sizeof(ULONG)) { return STATUS_BUFFER_TOO_SMALL; }
        MB = *(PULONG)Buf;
        InterlockedExchange64(&gRangeBytes, (LONG64)((ULONG64)MB * 1024ULL * 1024ULL));
        return STATUS_SUCCESS;
    }

    case IOCTL_SBGDISK_SET_VOLWRITE: {
        ULONG V;
        if (Buf == NULL || InLen < sizeof(ULONG)) { return STATUS_BUFFER_TOO_SMALL; }
        V = *(PULONG)Buf;
        InterlockedExchange(&gVolumeWrite, (V != 0) ? 1 : 0);
        return STATUS_SUCCESS;
    }

    case IOCTL_SBGDISK_GET_LOG: {
        PSBGDISK_QUERY Q;
        PSBGDISK_EVENT Out;
        ULONG Total, Start, Max, Avail, Count, i;
        KIRQL OldIrql;

        if (Buf == NULL || InLen < sizeof(SBGDISK_QUERY) || OutLen < sizeof(SBGDISK_EVENT)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        Q = (PSBGDISK_QUERY)Buf;
        Start = Q->Start;
        Max = Q->Max;

        KeAcquireSpinLock(&gLogLock, &OldIrql);
        Total = (gLogTotal < SBGDISK_LOG_RING) ? gLogTotal : SBGDISK_LOG_RING;
        if (Start >= Total) { Avail = 0; } else { Avail = Total - Start; }
        if (Max > Avail) { Max = Avail; }
        if (Max > (OutLen / sizeof(SBGDISK_EVENT))) { Max = OutLen / sizeof(SBGDISK_EVENT); }
        Out = (PSBGDISK_EVENT)Buf;
        for (i = 0; i < Max; i++) {
            /* 环里第 Start+i 条 = gLogNext - Total + Start + i */
            ULONG Idx = (gLogNext - Total + Start + i) % SBGDISK_LOG_RING;
            Out[i] = gLog[Idx];
        }
        KeReleaseSpinLock(&gLogLock, OldIrql);

        Count = Max;
        *Info = Count * sizeof(SBGDISK_EVENT);
        return STATUS_SUCCESS;
    }

    case IOCTL_SBGDISK_CLEAR_LOG: {
        KIRQL OldIrql;
        KeAcquireSpinLock(&gLogLock, &OldIrql);
        gLogNext = 0;
        gLogTotal = 0;
        KeReleaseSpinLock(&gLogLock, OldIrql);
        return STATUS_SUCCESS;
    }

    case IOCTL_SBGDISK_ADD_ALLOW: {
        PSBGDISK_ALLOW_ITEM Item = (PSBGDISK_ALLOW_ITEM)Buf;
        KIRQL OldIrql;
        LONG i, Count;
        char Name[SBGDISK_IMAGE_LEN];

        if (Item == NULL || InLen < sizeof(SBGDISK_ALLOW_ITEM)) { return STATUS_BUFFER_TOO_SMALL; }
        SbgdCopyA(Name, sizeof(Name), Item->Image);
        if (Name[0] == '\0') { return STATUS_INVALID_PARAMETER; }

        KeAcquireSpinLock(&gAllowLock, &OldIrql);
        Count = gAllowCount;
        for (i = 0; i < Count && i < SBGDISK_MAX_ALLOW; i++) {
            if (SbgdEqNoCase(gAllow[i], Name, SBGDISK_IMAGE_LEN - 1)) { break; }
        }
        if (i == Count && Count < SBGDISK_MAX_ALLOW) {
            SbgdCopyA(gAllow[Count], SBGDISK_IMAGE_LEN, Name);
            gAllowCount = Count + 1;
        }
        KeReleaseSpinLock(&gAllowLock, OldIrql);
        return STATUS_SUCCESS;
    }

    case IOCTL_SBGDISK_CLEAR_ALLOW: {
        KIRQL OldIrql;
        KeAcquireSpinLock(&gAllowLock, &OldIrql);
        RtlZeroMemory(gAllow, sizeof(gAllow));
        gAllowCount = 0;
        KeReleaseSpinLock(&gAllowLock, OldIrql);
        return STATUS_SUCCESS;
    }

    case IOCTL_SBGDISK_LIST_ALLOW: {
        KIRQL OldIrql;
        LONG Count, i;
        PSBGDISK_ALLOW_ITEM Items = (PSBGDISK_ALLOW_ITEM)Buf;

        if (Buf == NULL || OutLen < sizeof(SBGDISK_ALLOW_ITEM)) { return STATUS_BUFFER_TOO_SMALL; }
        Count = (LONG)(OutLen / sizeof(SBGDISK_ALLOW_ITEM));
        if (Count > SBGDISK_MAX_ALLOW) { Count = SBGDISK_MAX_ALLOW; }

        KeAcquireSpinLock(&gAllowLock, &OldIrql);
        if (gAllowCount < Count) { Count = gAllowCount; }
        for (i = 0; i < Count; i++) { SbgdCopyA(Items[i].Image, SBGDISK_IMAGE_LEN, gAllow[i]); }
        KeReleaseSpinLock(&gAllowLock, OldIrql);

        *Info = (ULONG)Count * sizeof(SBGDISK_ALLOW_ITEM);
        return STATUS_SUCCESS;
    }

    default:
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}

/*============================================================================
  统一分发
============================================================================*/
static NTSTATUS SbgdDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PSBGD_DEV Dev;
    PIO_STACK_LOCATION IrpSp;

    /* 控制设备走自己的一套 */
    if (DeviceObject == gCtlDevice) {
        NTSTATUS Status = STATUS_SUCCESS;
        ULONG Info = 0;

        IrpSp = IoGetCurrentIrpStackLocation(Irp);
        switch (IrpSp->MajorFunction) {
        case IRP_MJ_CREATE:
        case IRP_MJ_CLOSE:
        case IRP_MJ_CLEANUP:
            Status = STATUS_SUCCESS;
            break;
        case IRP_MJ_DEVICE_CONTROL:
            Status = SbgdCtlIoctl(IrpSp, Irp, &Info);
            break;
        default:
            Status = STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
        Irp->IoStatus.Status = Status;
        Irp->IoStatus.Information = Info;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return Status;
    }

    Dev = (PSBGD_DEV)DeviceObject->DeviceExtension;
    IrpSp = IoGetCurrentIrpStackLocation(Irp);

    switch (IrpSp->MajorFunction) {
    case IRP_MJ_CREATE:
        SbgdResolveKind(Dev);          /* 第一次见到该设备时定性，好让日志有名有姓 */
        return SbgdHandleCreate(Dev, Irp, IrpSp);

    case IRP_MJ_WRITE:
        /* 规则 9 已废止（v1.005）：卷设备以前一律放行，导致 \\.\C: 裸写没人管。
           现在两条 devnode 一视同仁，卷层的误伤风险靠 VolumeWrite 开关和
           "FILE_OBJECT 才认裸写"的判据控制。 */
        SbgdResolveKind(Dev);
        return SbgdHandleWrite(Dev, Irp, IrpSp);

    case IRP_MJ_DEVICE_CONTROL:
        SbgdResolveKind(Dev);
        return SbgdHandleIoctl(Dev, Irp, IrpSp);

    default:
        return SbgdPassDown(Dev, Irp);
    }
}

/*============================================================================
  PnP / Power
============================================================================*/
static NTSTATUS SbgdDispatchPnp(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PSBGD_DEV Dev;
    PIO_STACK_LOCATION IrpSp;

    if (DeviceObject == gCtlDevice) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    Dev = (PSBGD_DEV)DeviceObject->DeviceExtension;
    IrpSp = IoGetCurrentIrpStackLocation(Irp);

    if (IrpSp->MinorFunction == IRP_MN_REMOVE_DEVICE) {
        NTSTATUS Status = SbgdPassDown(Dev, Irp);      /* 先下发 */
        if (Dev->KindResolved == 2) {
            if (Dev->Kind == SBGD_KIND_DISK) { InterlockedDecrement(&gAttachedDisk); }
            else { InterlockedDecrement(&gAttachedVolume); }
        }
        if (gAttachTotal > 0) { InterlockedDecrement(&gAttachTotal); }
        IoDetachDevice(Dev->LowerDevice);              /* 再摘 */
        IoDeleteDevice(DeviceObject);                  /* 再删；之后不再碰 Irp */
        return Status;
    }

    return SbgdPassDown(Dev, Irp);
}

static NTSTATUS SbgdDispatchPower(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PSBGD_DEV Dev;

    if (DeviceObject == gCtlDevice) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    Dev = (PSBGD_DEV)DeviceObject->DeviceExtension;
    PoStartNextPowerIrp(Irp);
    IoSkipCurrentIrpStackLocation(Irp);
    return PoCallDriver(Dev->LowerDevice, Irp);
}

/*============================================================================
  AddDevice
============================================================================*/
/* 原来这里用 ObQueryNameString 取 PDO 名字再判类型。已删除：
   ObQueryNameString 位于 ntoskrnl 的可分页区，引导早期（分页文件尚未就绪）
   调用会在非分页上下文里踩可分页代码，现象就是开机卡在 logo、连 bugcheck
   都没有。类型改为由注册表 Parameters\Kind 指定，挂载阶段不做任何查询。 */

static NTSTATUS SbgdAddDevice(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT Pdo)
{
    PDEVICE_OBJECT Fdo = NULL;
    PDEVICE_OBJECT Lower = NULL;
    PSBGD_DEV Dev;
    NTSTATUS Status;

    InterlockedIncrement(&gAddCalled);
    if (Pdo != NULL) { InterlockedExchange(&gLastPdoType, (LONG)Pdo->DeviceType); }

    /* 救援开关：Parameters\Disabled = 1 时完全不挂栈，设备照常启动。
       万一现场发现挂错了机器，改这一个值就能退出来。 */
    if ((LONG)gDisabled != 0) {
        InterlockedIncrement(&gAddSkipDisabled);
        return STATUS_SUCCESS;
    }

    /* 这里不再按 Pdo->DeviceType 过滤：本驱动只注册在 DiskDrive 类的
       UpperFilters 里，能被 AddDevice 到的一律就是磁盘。
       之前那道 "!= FILE_DEVICE_DISK 就跳过" 的判断在部分 NVMe/StorPort
       栈上会把真实磁盘也挡掉，导致"驱动加载了但一个设备都没挂上"。
       设备类型现在只做记录（LastPdoType），不参与判定。 */
    if (Pdo == NULL) {
        InterlockedIncrement(&gAddSkipType);
        return STATUS_SUCCESS;
    }

    Status = IoCreateDevice(DriverObject, sizeof(SBGD_DEV), NULL,
                            Pdo->DeviceType, 0, FALSE, &Fdo);
    if (!NT_SUCCESS(Status)) {
        /* 规则 10（fail-open）：过滤器建不出设备对象，就让这台设备照常启动。
           返回失败的话 PnP 会把这颗盘判成"无法启动"—— 直接把系统搞成开不了机，
           代价远大于"少保护一颗盘"。 */
        InterlockedIncrement(&gAddCreateFail);
        return STATUS_SUCCESS;
    }

    Dev = (PSBGD_DEV)Fdo->DeviceExtension;
    RtlZeroMemory(Dev, sizeof(SBGD_DEV));
    Dev->Self = Fdo;

    /* 挂载阶段绝不调用内核可分页函数（ObQueryNameString / _strnicmp 都在 PAGE 段），
       引导早期分页文件未就绪时调用 = 开机卡死且不蓝屏。
       类型与设备名不在这里判：留给第一次 I/O 时的 SbgdResolveKind（那时是安全的
       PASSIVE 上下文），这里只记总数。 */
    Dev->Kind = (ULONG)gKindDefault;
    Dev->KindResolved = 0;
    SbgdCopyA(Dev->DeviceName, sizeof(Dev->DeviceName), "pending");

    /* 必须和下层保持一致的 I/O 方式，否则缓冲区语义对不上 = 立刻蓝屏 */
    Fdo->Flags |= Pdo->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE | DO_POWER_INRUSH);
    Fdo->AlignmentRequirement = Pdo->AlignmentRequirement;
    Fdo->Characteristics = Pdo->Characteristics;
    Fdo->StackSize = Pdo->StackSize + 1;

    Status = IoAttachDeviceToDeviceStackSafe(Fdo, Pdo, &Lower);
    if (!NT_SUCCESS(Status)) {
        InterlockedIncrement(&gAddAttachFail);
        IoDeleteDevice(Fdo);
        return STATUS_SUCCESS;      /* 同上：挂不上就放行，绝不让磁盘判为启动失败 */
    }
    Dev->LowerDevice = Lower;

    /* 缓冲区语义必须与真正挂上去的那一层一致。PDO 的 flags 和 FDO 有时不一样
       （比如 disk.sys 自己会加 DO_DIRECT_IO），以 AttachedTo 的为准再补一次。 */
    Fdo->Flags |= Lower->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE | DO_POWER_INRUSH);

    /* 挂上了，但先只记总数：磁盘/卷的归属要等 SbgdResolveKind 按对象名定性后
       再计入 AttachedDisk / AttachedVolume，免得 Kind 取默认值时把卷算成盘。 */
    InterlockedIncrement(&gAttachTotal);

    Fdo->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

/*============================================================================
  注册表参数（只读，供 DriverEntry 用）
============================================================================*/
static VOID SbgdReadConfig(PUNICODE_STRING RegistryPath)
{
    WCHAR Path[512];
    UNICODE_STRING Key;
    OBJECT_ATTRIBUTES Oa;
    HANDLE Handle = NULL;
    NTSTATUS Status;
    UCHAR Buffer[2048];
    UNICODE_STRING ValueName;
    ULONG Length = 0;

    if (RegistryPath == NULL || RegistryPath->Buffer == NULL) { return; }

    if (!NT_SUCCESS(RtlStringCchCopyNW(Path, RTL_NUMBER_OF(Path),
                                       RegistryPath->Buffer,
                                       RegistryPath->Length / sizeof(WCHAR)))) {
        return;
    }
    if (!NT_SUCCESS(RtlStringCchCatNW(Path, RTL_NUMBER_OF(Path), L"\\Parameters",
                                      RTL_NUMBER_OF(L"\\Parameters") - 1))) {
        return;
    }

    RtlInitUnicodeString(&Key, Path);
    InitializeObjectAttributes(&Oa, &Key, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    Status = ZwOpenKey(&Handle, KEY_READ, &Oa);
    if (!NT_SUCCESS(Status)) { return; }

    /* Policy (REG_DWORD) */
    {
        KEY_VALUE_PARTIAL_INFORMATION *Info = (KEY_VALUE_PARTIAL_INFORMATION *)Buffer;
        RtlInitUnicodeString(&ValueName, L"Policy");
        Status = ZwQueryValueKey(Handle, &ValueName, KeyValuePartialInformation,
                                 Buffer, sizeof(Buffer), &Length);
        if (NT_SUCCESS(Status) && Info->Type == REG_DWORD && Info->DataLength >= sizeof(ULONG)) {
            ULONG P = *(PULONG)Info->Data;
            if (P <= SBGDISK_POLICY_AUDIT) { gPolicy = (LONG)P; }
        }
    }

    /* RangeMB (REG_DWORD)：0 = 整盘 */
    {
        KEY_VALUE_PARTIAL_INFORMATION *Info = (KEY_VALUE_PARTIAL_INFORMATION *)Buffer;
        RtlInitUnicodeString(&ValueName, L"RangeMB");
        Status = ZwQueryValueKey(Handle, &ValueName, KeyValuePartialInformation,
                                 Buffer, sizeof(Buffer), &Length);
        if (NT_SUCCESS(Status) && Info->Type == REG_DWORD && Info->DataLength >= sizeof(ULONG)) {
            ULONG MB = *(PULONG)Info->Data;
            InterlockedExchange64(&gRangeBytes, (LONG64)((ULONG64)MB * 1024ULL * 1024ULL));
        }
    }

    /* AllowImages (REG_MULTI_SZ)：镜像名，逐条转 ANSI 塞进允许名单 */
    {
        KEY_VALUE_PARTIAL_INFORMATION *Info = (KEY_VALUE_PARTIAL_INFORMATION *)Buffer;
        RtlInitUnicodeString(&ValueName, L"AllowImages");
        Status = ZwQueryValueKey(Handle, &ValueName, KeyValuePartialInformation,
                                 Buffer, sizeof(Buffer), &Length);
        if (NT_SUCCESS(Status) && Info->Type == REG_MULTI_SZ && Info->DataLength >= sizeof(WCHAR)) {
            PWCHAR P = (PWCHAR)Info->Data;
            ULONG Remaining = Info->DataLength / sizeof(WCHAR);
            LONG Count = 0;

            while (Remaining > 0 && P[0] != L'\0' && Count < SBGDISK_MAX_ALLOW) {
                USHORT Len = 0;
                char Ansi[SBGDISK_IMAGE_LEN];
                USHORT i;

                while (Len < Remaining && P[Len] != L'\0') { Len++; }
                if (Len == 0) { break; }
                for (i = 0; i < Len && i + 1 < SBGDISK_IMAGE_LEN; i++) {
                    Ansi[i] = (P[i] < 128) ? (char)P[i] : '?';
                }
                Ansi[i] = '\0';
                SbgdCopyA(gAllow[Count], SBGDISK_IMAGE_LEN, Ansi);
                Count++;

                P += (Len + 1);
                Remaining -= (Len + 1);
            }
            gAllowCount = Count;
        }
    }

    /* Kind (REG_DWORD)：1 = 挂在磁盘类，2 = 挂在卷类。决定 AddDevice 的角色 */
    {
        KEY_VALUE_PARTIAL_INFORMATION *Info = (KEY_VALUE_PARTIAL_INFORMATION *)Buffer;
        RtlInitUnicodeString(&ValueName, L"Kind");
        Status = ZwQueryValueKey(Handle, &ValueName, KeyValuePartialInformation,
                                 Buffer, sizeof(Buffer), &Length);
        if (NT_SUCCESS(Status) && Info->Type == REG_DWORD && Info->DataLength >= sizeof(ULONG)) {
            ULONG K = *(PULONG)Info->Data;
            if (K == SBGD_KIND_DISK || K == SBGD_KIND_VOLUME) { gKindDefault = (LONG)K; }
        }
    }

    /* Disabled (REG_DWORD)：1 = 拒绝挂栈（救援开关） */
    {
        KEY_VALUE_PARTIAL_INFORMATION *Info = (KEY_VALUE_PARTIAL_INFORMATION *)Buffer;
        RtlInitUnicodeString(&ValueName, L"Disabled");
        Status = ZwQueryValueKey(Handle, &ValueName, KeyValuePartialInformation,
                                 Buffer, sizeof(Buffer), &Length);
        if (NT_SUCCESS(Status) && Info->Type == REG_DWORD && Info->DataLength >= sizeof(ULONG)) {
            gDisabled = (*(PULONG)Info->Data != 0) ? 1 : 0;
        }
    }

    /* VolumeWrite (REG_DWORD)：1 = 卷级裸写也拦。默认 0 —— 只统计不拦。
       卷层判据（有 FILE_OBJECT 才算裸写）需要现场核对过 WriteVolRaw/WriteVolNull
       才能确认无误伤，所以首次部署一律先落在只统计档。 */
    {
        KEY_VALUE_PARTIAL_INFORMATION *Info = (KEY_VALUE_PARTIAL_INFORMATION *)Buffer;
        RtlInitUnicodeString(&ValueName, L"VolumeWrite");
        Status = ZwQueryValueKey(Handle, &ValueName, KeyValuePartialInformation,
                                 Buffer, sizeof(Buffer), &Length);
        if (NT_SUCCESS(Status) && Info->Type == REG_DWORD && Info->DataLength >= sizeof(ULONG)) {
            gVolumeWrite = (*(PULONG)Info->Data != 0) ? 1 : 0;
        }
    }

    ZwClose(Handle);
}

/*============================================================================
  DriverEntry / Unload
============================================================================*/
static VOID SbgdUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING DosName;

    UNREFERENCED_PARAMETER(DriverObject);

    RtlInitUnicodeString(&DosName, SBGDISK_CTL_DOS_NAME);

    if (gCtlDevice != NULL) {
        IoDeleteSymbolicLink(&DosName);
        IoDeleteDevice(gCtlDevice);
        gCtlDevice = NULL;
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS Status;
    PDEVICE_OBJECT Ctl = NULL;
    UNICODE_STRING DeviceName;
    UNICODE_STRING DosName;
    UNICODE_STRING Sddl;
    ULONG i;

    KeInitializeSpinLock(&gLogLock);
    KeInitializeSpinLock(&gAllowLock);

    /* 先把表全部填成"原样下发"，再覆盖需要判定的几个。
       没填的 MajorFunction 会让 I/O 管理器直接返回 INVALID_DEVICE_REQUEST，
       那等于把设备搞坏 —— 必须铺满。 */
    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++) {
        DriverObject->MajorFunction[i] = SbgdDispatch;
    }
    DriverObject->MajorFunction[IRP_MJ_PNP] = SbgdDispatchPnp;
    DriverObject->MajorFunction[IRP_MJ_POWER] = SbgdDispatchPower;

    DriverObject->DriverExtension->AddDevice = SbgdAddDevice;
    DriverObject->DriverUnload = SbgdUnload;

    SbgdReadConfig(RegistryPath);

    /* 控制设备：只有 SYSTEM 与 Administrators 能打开 */
    RtlInitUnicodeString(&DeviceName, SBGDISK_CTL_DEVICE_NAME);
    RtlInitUnicodeString(&DosName, SBGDISK_CTL_DOS_NAME);
    RtlInitUnicodeString(&Sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

    Status = IoCreateDeviceSecure(DriverObject, 0, &DeviceName,
                                  FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                                  FALSE, &Sddl, NULL, &Ctl);
    if (!NT_SUCCESS(Status)) {
        /* 控制通道建不出来不算致命：过滤照样能工作，只是没法用 CLI 看状态/切策略。
           驱动加载失败会让整条磁盘栈启动失败，所以这里一律吞掉，返回成功。 */
        return STATUS_SUCCESS;
    }

    Ctl->Flags |= DO_BUFFERED_IO;
    Ctl->Flags &= ~DO_DEVICE_INITIALIZING;
    gCtlDevice = Ctl;

    Status = IoCreateSymbolicLink(&DosName, &DeviceName);
    if (!NT_SUCCESS(Status)) {
        IoDeleteDevice(Ctl);
        gCtlDevice = NULL;
        return STATUS_SUCCESS;      /* 同上：没有符号链接只是 CLI 打不开 */
    }

    return STATUS_SUCCESS;
}
