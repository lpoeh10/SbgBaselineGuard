;---------------------------------------------------------------------------
;  SbgMsg.mc  -  系统基线保护器的事件日志消息表
;  没有这张表，事件查看器里只能看到"找不到来源 SbgBaselineGuard 中事件 ID 1001
;  的描述"，等于白写。这里给 1001 一条中文说明，%1 是服务塞进去的正文。
;
;  坑（v2.10 实测）：
;  1) 不能写 Severity= / Facility=。MC 会把它们编进消息 ID 的高位
;     （Informational 会变成 0x400003E9），而事件日志按事件号 1001 去查，
;     查不到就渲染成空白/N/A。去掉后 ID 就是干净的 1001。
;  2) mc 的 -h / -r 是"目录"、-z 是 .bin 基名，写成文件路径会被再拼一层。
;---------------------------------------------------------------------------
MessageIdTypedef=DWORD

LanguageNames=(Chinese=0x804:MSG00001)

MessageId=1001
SymbolicName=SBG_READONLY_NOTICE
Language=Chinese
%1
.

; 系统封章校验发现异常（对标 macOS SSV 的 seal 不匹配）
MessageId=1002
SymbolicName=SBG_SEAL_BROKEN
Language=Chinese
系统封章校验发现异常：%1
.

; 首次建立封章基准
MessageId=1003
SymbolicName=SBG_SEAL_BUILT
Language=Chinese
已建立系统封章基准：%1
.
