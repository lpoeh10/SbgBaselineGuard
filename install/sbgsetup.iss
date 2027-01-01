;===========================================================================
;  sbgsetup.iss  -  SbgBaselineGuard 单文件安装程序（Inno Setup 7）
;---------------------------------------------------------------------------
;  设计原则：安装器只做"提权 + 投放 payload + 调 install.ps1"三件事。
;  驱动注册、服务注册、证书导入、计划任务、缓存重定向全部沿用
;  install.ps1 的既有逻辑，不在这里重复实现，避免两套代码走偏。
;
;  payload 结构必须保持 "bin\ + install\"，因为 install.ps1 里
;  $root = 脚本父目录的父目录、$bin = $root\bin。
;
;  编译：  ISCC.exe /Qp install\sbgsetup.iss
;===========================================================================

#define MyAppName       "系统基线保护器"
#define MyAppShort      "SbgBaselineGuard"
#define MyAppVersion    "2.0"
#define MyAppBuild      "3000"
#define MyAppPublisher  "Doubao Security Tools"
#define PayloadDir      "..\build\setup\payload"

[Setup]
AppId={{7C4E1B92-3A6D-4F58-9C21-8E5D2A4B6F03}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion} (build {#MyAppBuild})
AppPublisher={#MyAppPublisher}
VersionInfoVersion=2.0.0.3000
VersionInfoDescription={#MyAppName} 安装程序
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion=2.0.0.3000
DefaultDirName={autopf}\SbgBaselineGuard
DisableDirPage=yes
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir=..\dist
OutputBaseFilename=SbgBaselineGuard-Setup-{#MyAppVersion}
SetupIconFile=..\build\setup\sbg.ico
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
UninstallDisplayName={#MyAppName} {#MyAppVersion}
UninstallDisplayIcon={app}\SbgPanel.exe
CloseApplications=no
AllowNoIcons=yes

[Languages]
Name: "cn"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[Files]
; 检测脚本只在安装期用，不落到目标机
Source: "{#PayloadDir}\install\tscheck.ps1"; Flags: dontcopy
; 其余全部投放，保持 bin\ + install\ 结构
Source: "{#PayloadDir}\*"; DestDir: "{app}\_payload"; \
    Flags: recursesubdirs createallsubdirs ignoreversion
; v2.82（G14）：救砖脚本必须跟着装到目标机。之前它只躺在源码树 sbgrepair\ 里，
; 机器真被锁死时用户手上根本没有这个脚本 —— 卸载/修复的最后一道自救手段反而缺席。
Source: "..\sbgrepair\repair.cmd"; DestDir: "{app}"; Flags: ignoreversion
; v2.82 实测：卸载入口必须活在 {app} 之外（卸载器删 {app} 时 cmd 读不到脚本）。
Source: "..\install\uninst.cmd"; DestDir: "{commonappdata}\SbgBaselineGuard"; DestName: "uninst_entry.cmd"; Flags: ignoreversion uninsneveruninstall

[INI]
; 卸载入口据此找到安装目录（入口本身不在 {app} 里）
Filename: "{commonappdata}\SbgBaselineGuard\app.ini"; Section: "sbg"; Key: "AppDir"; String: "{app}"

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\SbgPanel.exe"
Name: "{group}\救砖修复（安全模式用）"; Filename: "{app}\repair.cmd"
Name: "{group}\卸载 {#MyAppName}"; Filename: "{commonappdata}\SbgBaselineGuard\uninst_entry.cmd"; WorkingDir: "{sys}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\SbgPanel.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务："; Flags: unchecked

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
    Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\_payload\install\install.ps1"""; \
    StatusMsg: "正在注册内核驱动与后台服务，约需 1 分钟（请勿关闭窗口）..."; \
    Flags: waituntilterminated runhidden
Filename: "{app}\SbgPanel.exe"; Description: "打开控制面板"; \
    Flags: postinstall nowait skipifsilent

[UninstallRun]
; -SkipAppDir：脚本自己是 {app}\_payload\install\uninstall.ps1，由它删 {app} 必然删到自己
; （powershell 还读着这个文件），重试到底也是 Fail → exit 1，后面删证书/归档/验收全被跳过。
; 目录交给卸载器，脚本只负责服务、驱动、证书、重定向、计划任务。
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
    Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\_payload\install\uninstall.ps1"" -SkipAppDir"; \
    RunOnceId: "SbgUninstall"; Flags: waituntilterminated runhidden

[UninstallDelete]
; install.ps1 落在 {app} 根的 whitelist.txt / sbgconfig.ini 不在安装清单里，
; 不显式声明就会残留（VM 实测卸载后剩一个 whitelist.txt）。
Type: filesandordirs; Name: "{app}"

[Code]
var
  TsJustEnabled: Boolean;
  HadPrevious: Boolean;
  OrigMode: string;
  UnUnlocked: Boolean;
  UnOrigMode: string;

{ 调 tscheck.ps1 读测试签名状态：'1'=开  '0'=关  '?'=读不到 }
function GetTestSigning(): string;
var
  RC: Integer;
  OutFile: string;
  Raw: AnsiString;
begin
  Result := '?';
  ExtractTemporaryFile('tscheck.ps1');
  OutFile := ExpandConstant('{tmp}\sbg_ts.txt');
  DeleteFile(OutFile);
  if Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
          '-NoProfile -ExecutionPolicy Bypass -File "' +
          ExpandConstant('{tmp}\tscheck.ps1') + '" -Out "' + OutFile + '"',
          '', SW_HIDE, ewWaitUntilTerminated, RC) then
  begin
    if LoadStringFromFile(OutFile, Raw) then
      Result := Trim(String(Raw));
  end;
end;

{ 静默安装（/SILENT、/VERYSILENT）不能弹框，否则无人值守会永久挂起。 }
function EnableTestSigningQuiet(): Boolean;
var
  RC: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\bcdedit.exe'), '/set testsigning on', '',
                 SW_HIDE, ewWaitUntilTerminated, RC) and (RC = 0);
end;

procedure InitializeWizard();
var
  Ts: string;
begin
  TsJustEnabled := False;
  Ts := GetTestSigning();

  if Ts = '1' then
    Exit;

  { 读不到状态：升级安装时旧版驱动已经处于密封态，bcdedit 被旧驱动自己拦掉
    （密封闭环：我们要读 BCD，而 BCD 只读写入被我们自己拒 —— 实测 VM 上
    bcdedit /enum 返回 exit 1）。此时既不猜"未开启"，也不去动 BCD，
    交给 install.ps1：它先停掉旧驱动，之后再判断就是准的。 }
  if Ts = '?' then
    Exit;

  { Ts = '0'：确实未开启 }
  if WizardSilent then
  begin
    TsJustEnabled := EnableTestSigningQuiet();
    Exit;
  end;

  if MsgBox('本程序的内核驱动使用开发者自签证书（测试签名）。' + #13#10 +
            'Windows 只允许在「测试签名模式」下加载这类驱动。' + #13#10 + #13#10 +
            '检测到当前系统未开启测试签名模式。是否现在开启？' + #13#10 + #13#10 +
            '开启后需要重启一次，驱动才会真正加载。' + #13#10 +
            '（若 Secure Boot 处于开启状态，Windows 会拒绝该设置，需要先在固件里关闭）',
            mbConfirmation, MB_YESNO) = IDYES then
  begin
    if EnableTestSigningQuiet() then
      TsJustEnabled := True
    else
      MsgBox('自动开启测试签名失败。' + #13#10 +
             '多半是 Secure Boot 仍处于开启状态。' + #13#10 + #13#10 +
             '关闭 Secure Boot 后，以管理员身份执行：' + #13#10 +
             'bcdedit /set testsigning on', mbError, MB_OK);
  end
  else
    MsgBox('将继续安装。但在开启测试签名并重启之前，驱动不会加载，防护不会生效。',
           mbInformation, MB_OK);
end;

function NeedRestart(): Boolean;
begin
  Result := TsJustEnabled;
end;

procedure CurPageChanged(CurPageID: Integer);
var
  S: string;
begin
  if CurPageID = wpFinished then
  begin
    if TsJustEnabled then
    begin
      S := '安装完成。已为你开启测试签名模式，' + #13#10 +
           '必须重启一次，内核驱动才会加载、防护才会生效。';
      WizardForm.FinishedLabel.Caption := S;
      WizardForm.FinishedLabel.Height := ScaleY(60);
    end
    else
    begin
      S := '安装完成。' + #13#10 + #13#10 +
           '若防护未生效，先确认：' + #13#10 +
           '  1) 已开启测试签名模式（bcdedit /set testsigning on）并重启；' + #13#10 +
           '  2) 日志位于 C:\SbgData\logs\SbgService.log';
      WizardForm.FinishedLabel.Caption := S;
      WizardForm.FinishedLabel.Height := ScaleY(80);
    end;
  end;
end;

{ 密封态升级的致命坑（VM 实测 2026-12-27）：
  旧版驱动处于"密封"时，安装器自己往安装目录写 unins000.exe 会被当成
  "非可信进程写系统目录"，直接返回错误 19（介质受写入保护），Inno 弹出
  Abort/Retry/Ignore 框，静默安装就永久卡死。
  所以升级安装必须在复制文件之前，先让旧版驱动退出密封（转审计模式），
  装完再按 sbgconfig.ini 里的原值恢复。首次安装没有旧驱动，不会碰到。 }
{ 卸载入口重定向（VM 实测 2026-12-27）：
  Inno 的 UninstallString 默认直接指向 unins000.exe，而它第二阶段必须写
  unins000.dat。密封态下这一写被拒，卸载器 0 秒退出、什么都不删。
  InitializeUninstall 回调帮不上忙 —— 实测它在第二阶段才跑，那时 .dat
  已经打不开了（Sbg 日志区为空）。
  所以把 UninstallString / QuietUninstallString 都改成指向 uninst.cmd：
  它先 SbgCli mode audit 解锁，再 start /wait 真正的卸载器。 }
procedure FixUninstallEntry();
var
  Key, Cmd: string;
begin
  Key := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\' +
         '{7C4E1B92-3A6D-4F58-9C21-8E5D2A4B6F03}_is1';
  { v2.82 实测：入口不能再放在安装目录里。卸载器删掉安装目录时，正在执行的
    cmd 就读不到脚本了 —— 实测表现为"卸载其实完全成功，但退出码 1、
    阶梯拷贝残留在原地"。入口改为随包装到 ProgramData 下的 SbgBaselineGuard，
    与安装目录同生不共死；安装路径由 INI 段写进 app.ini。 }
  Cmd := ExpandConstant('{commonappdata}\SbgBaselineGuard\uninst_entry.cmd');
  if not FileExists(Cmd) then
  begin
    Log('Sbg: WARN uninst_entry.cmd missing, trying the in-app copy');
    Cmd := ExpandConstant('{app}\_payload\install\uninst.cmd');
    if not FileExists(Cmd) then
    begin
      Log('Sbg: WARN uninst.cmd missing, keep default UninstallString');
      Exit;
    end;
  end;
  if RegWriteStringValue(HKLM, Key, 'UninstallString', '"' + Cmd + '"') then
    Log('Sbg: UninstallString redirected to uninst.cmd')
  else
    Log('Sbg: WARN could not rewrite UninstallString');
  RegWriteStringValue(HKLM, Key, 'QuietUninstallString', '"' + Cmd + '"');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Cli, Ini, CurMode: string;
  S: TArrayOfString;
  I, RC: Integer;
begin
  if CurStep = ssInstall then
  begin
    OrigMode := '3';
    Cli := AddBackslash(ExpandConstant('{app}')) + 'SbgCli.exe';
    Ini := AddBackslash(ExpandConstant('{app}')) + 'sbgconfig.ini';
    HadPrevious := FileExists(Cli);

    if HadPrevious then
    begin
      if LoadStringsFromFile(Ini, S) then
        for I := 0 to GetArrayLength(S) - 1 do
          if Pos('mode=', LowerCase(Trim(S[I]))) = 1 then
          begin
            OrigMode := Trim(Copy(Trim(S[I]), 6, MaxInt));
            Break;
          end;

      Log('Sbg: previous install found, orig mode = ' + OrigMode);
      if Exec(Cli, 'mode audit', '', SW_HIDE, ewWaitUntilTerminated, RC) and (RC = 0) then
      begin
        Log('Sbg: unlocked old driver to audit');
        { 必须把原值显式交给 install.ps1。它重新读 ini 时会读到我们刚改出来的 2，
          没有任何旁证的话它就把"2"当用户自己的选择，装完恢复成审计 ——
          防护静默失效。标记内容写 orig=N，install.ps1 认得这个格式。
          密封态下只有此刻（已解锁）才写得进安装目录。 }
        if not SaveStringToFile(AddBackslash(ExpandConstant('{app}')) + '.installing',
                                'orig=' + OrigMode, False) then
          Log('Sbg: WARN could not write orig-mode marker');
      end
      else
        Log('Sbg: unlock returned rc=' + IntToStr(RC) +
            ' (normal when the old driver/service is already stopped)');
      Sleep(900);
    end
    else
      Log('Sbg: no previous install, nothing to unlock');
  end;

  if (CurStep = ssPostInstall) and HadPrevious then
  begin
    Cli := AddBackslash(ExpandConstant('{app}')) + 'SbgCli.exe';
    Ini := AddBackslash(ExpandConstant('{app}')) + 'sbgconfig.ini';

    { install.ps1 自己会把模式恢复成原值。这里只做兜底：只有 ini 里的 mode
      仍不是原值时才补一刀，避免它已经恢复好之后又调一次 CLI 拿到 rc=2 的噪音。 }
    CurMode := '';
    if LoadStringsFromFile(Ini, S) then
      for I := 0 to GetArrayLength(S) - 1 do
        if Pos('mode=', LowerCase(Trim(S[I]))) = 1 then
        begin
          CurMode := Trim(Copy(Trim(S[I]), 6, MaxInt));
          Break;
        end;

    if (CurMode <> OrigMode) and FileExists(Cli) then
    begin
      if Exec(Cli, 'mode ' + OrigMode, '', SW_HIDE, ewWaitUntilTerminated, RC) and (RC = 0) then
        Log('Sbg: mode restored to ' + OrigMode)
      else
        Log('Sbg: restore mode failed, rc=' + IntToStr(RC));
    end
    else
      Log('Sbg: ini mode already ' + CurMode + ', no restore needed');
  end;

  { ssDone：Inno 此时已写完卸载键，改写才不会被它覆盖 }
  if CurStep = ssDone then
    FixUninstallEntry();
end;

{ 卸载侧的同一个坑（VM 实测 2026-12-27）：
  卸载器第二阶段跑在 %TEMP% 里的 _unins.tmp（未签名），它要打开
  unins000.dat 记录进度，密封态下直接被拒："错误 19 介质受写入保护，
  文件 unins000.dat 不能被打开，无法卸载" —— 卸载器 0 秒退出、什么都没删。
  所以卸载一开始（InitializeUninstall，第一阶段、还在签名进程里）就先把
  驱动切到审计；如果用户中途取消卸载，DeinitializeUninstall 再恢复原值。 }
function InitializeUninstall(): Boolean;
var
  Cli, Ini: string;
  S: TArrayOfString;
  I, RC: Integer;
begin
  Result := True;
  UnUnlocked := False;
  UnOrigMode := '3';
  Cli := AddBackslash(ExpandConstant('{app}')) + 'SbgCli.exe';
  Ini := AddBackslash(ExpandConstant('{app}')) + 'sbgconfig.ini';

  if not FileExists(Cli) then
  begin
    Log('Sbg: no SbgCli.exe, nothing to unlock before uninstall');
    Exit;
  end;

  if LoadStringsFromFile(Ini, S) then
    for I := 0 to GetArrayLength(S) - 1 do
      if Pos('mode=', LowerCase(Trim(S[I]))) = 1 then
      begin
        UnOrigMode := Trim(Copy(Trim(S[I]), 6, MaxInt));
        Break;
      end;

  if Exec(Cli, 'mode audit', '', SW_HIDE, ewWaitUntilTerminated, RC) and (RC = 0) then
  begin
    UnUnlocked := True;
    Log('Sbg: uninstall unlocked to audit (orig mode ' + UnOrigMode + ')');
    Sleep(900);
  end
  else
    Log('Sbg: uninstall unlock rc=' + IntToStr(RC) + ' (driver may already be gone)');
end;

procedure DeinitializeUninstall();
var
  Cli: string;
  RC: Integer;
begin
  { 卸载成功时安装目录已被删掉，这里自然什么也不做；
    只有用户取消 / 中途失败、目录还在的情况下才把防护恢复回去。 }
  if UnUnlocked then
  begin
    Cli := AddBackslash(ExpandConstant('{app}')) + 'SbgCli.exe';
    if FileExists(Cli) then
    begin
      if Exec(Cli, 'mode ' + UnOrigMode, '', SW_HIDE, ewWaitUntilTerminated, RC) then
        Log('Sbg: uninstall aborted, mode restored to ' + UnOrigMode)
      else
        Log('Sbg: uninstall aborted, restore failed rc=' + IntToStr(RC));
    end;
  end;
end;
