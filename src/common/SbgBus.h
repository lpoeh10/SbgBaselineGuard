/*============================================================================
  SbgBus.h  -  系统基线保护器 · 服务 <-> 面板 共享内存总线

  为什么用共享内存而不是命名管道：
    面板随时可能被关掉、重开，服务不能因此阻塞。总线是"状态快照 + 决策
    回写"模型：服务单向写事件、面板单向写决策，双方都不等待对方，
    面板不在时服务照样按超时拒绝，符合需求书的超时兜底要求。

  v2 新增 Hist[] 历史环：
    密封模式下驱动是同步秒拒（不等任何人审批），这类事件没有"待批槽"可放。
    没有历史环时面板只能显示一行计数，看不到"谁、动了什么、什么时候"。
    历史环由服务单向下标推入，面板只读，面板关掉不影响任何判定。
============================================================================*/
#ifndef _SBG_BUS_H_
#define _SBG_BUS_H_

#include "SbgIoctl.h"

#define SBG_BUS_NAME        L"Global\\SbgBus_v2"
#define SBG_BUS_MAGIC       0x47534253      /* 'SBSG' */
#define SBG_BUS_VERSION     2
#define SBG_BUS_SLOTS       256
#define SBG_HIST_SLOTS      64

/* 槽位状态 */
#define SBG_SLOT_FREE       0
#define SBG_SLOT_PENDING    1     /* 服务已写入，等人工决策 */
#define SBG_SLOT_APPROVED   2     /* 面板批准 */
#define SBG_SLOT_DENIED     3     /* 面板拒绝 / 密封秒拒 */
#define SBG_SLOT_TIMEOUT    4     /* 超时自动拒绝 */
#define SBG_SLOT_AUTO       5     /* 白名单自动放行 */
#define SBG_SLOT_GONE       6     /* 请求已消失（进程退出/取消）/ 仅记录 */

typedef struct _SBG_BUS_ITEM {
    volatile long   State;
    unsigned long   Pid;
    unsigned long   Operation;
    unsigned long   ExpireSeconds;
    unsigned long long Id;
    unsigned long long TimeStamp;
    unsigned long   Remember;                  /* 面板勾选：本次开机记住该进程 */
    wchar_t         ProcessPath[SBG_MAX_PROC_PATH];
    wchar_t         Path[SBG_MAX_PATH];
} SBG_BUS_ITEM, *PSBG_BUS_ITEM;

/* 历史事件（只读，服务单向下标推入） */
typedef struct _SBG_HIST_ITEM {
    volatile long   State;                     /* 终态：DENIED / TIMEOUT / APPROVED / AUTO / GONE */
    unsigned long   Pid;
    unsigned long   Operation;
    unsigned long   Count;                     /* 同 PID+同一路径 + 同一操作 的合并次数 */
    unsigned long   Reserved;
    unsigned long long TimeStamp;              /* 最后一次发生时间（FILETIME 100ns） */
    wchar_t         ProcessPath[SBG_MAX_PROC_PATH];
    wchar_t         Path[SBG_MAX_PATH];
} SBG_HIST_ITEM, *PSBG_HIST_ITEM;

typedef struct _SBG_BUS {
    volatile long   Magic;
    unsigned long   Version;

    /* 服务写入：已发布到本槽的序号，单调递增 */
    volatile long   Published;
    /* 面板写入：已处理到的序号，只用于显示"新事件"提示 */
    volatile long   Acked;

    SBG_BUS_ITEM    Slots[SBG_BUS_SLOTS];

    SBG_STATS       Stats;                     /* 服务定期刷新 */
    volatile long   ServiceAlive;               /* 服务心跳秒数 */
    volatile long   Shutdown;                   /* 面板请求服务退出（保留） */

    /* v2：历史环。HistHead 是"已写入总条数"，单调递增，不取模 */
    volatile long   HistHead;
    SBG_HIST_ITEM   Hist[SBG_HIST_SLOTS];
} SBG_BUS, *PSBG_BUS;

#define SBG_BUS_SIZE ((DWORD)sizeof(SBG_BUS))

#endif /* _SBG_BUS_H_ */
