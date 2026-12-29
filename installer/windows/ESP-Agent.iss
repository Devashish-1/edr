#define AgentName "ESP Endpoint Agent"
#define AgentVersion "0.2.8"

[Setup]
AppId=ESPAgent.Windows
AppName={#AgentName}
AppVersion={#AgentVersion}
DefaultDirName={autopf}\ESP Agent
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\artifacts
OutputBaseFilename=ESP-Setup-x64
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\esp-agent.exe
VersionInfoProductName={#AgentName}
VersionInfoProductTextVersion={#AgentVersion}

[Files]
Source: "ESP-Update.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\apps\endpoint-agent\target\release\esp-agent.exe"; DestDir: "{app}"; Flags: ignoreversion; Check: not Upgrading
Source: "..\..\apps\endpoint-agent\target\release\esp-agent.exe"; DestName: "esp-agent-upgrade.exe"; Flags: dontcopy

[UninstallDelete]
Type: files; Name: "{app}\esp-agent.state"
Type: files; Name: "{app}\esp-agent.queue\*.sqlite"
Type: files; Name: "{app}\esp-agent.queue\*.sqlite-journal"
Type: dirifempty; Name: "{app}\esp-agent.queue"

[Code]
var
  ExistingAgent: Boolean;
  UpdateUrl, UpdatePublisher: String;

function Upgrading(): Boolean;
begin
  Result := ExistingAgent;
end;

function OnlyContains(Value, Allowed: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to Length(Value) do
    if Pos(Copy(Value, I, 1), Allowed) = 0 then
      exit;
  Result := True;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  InstalledVersion: String;
  Existing, Incoming: Int64;
begin
  Result := '';
  UpdateUrl := ExpandConstant('{param:ESPUpdateUrl|}');
  UpdatePublisher := ExpandConstant('{param:ESPUpdatePublisherSha256|}');
  if (UpdateUrl <> '') or (UpdatePublisher <> '') then begin
    if (Pos('https://', UpdateUrl) <> 1) or
      not OnlyContains(UpdateUrl, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:/%~+@=-') or
      (Length(UpdatePublisher) <> 64) or not OnlyContains(UpdatePublisher, '0123456789abcdefABCDEF') then begin
      Result := 'Supply a direct HTTPS update package URL and a SHA-256 publisher certificate pin.';
      exit;
    end;
  end;
  ExistingAgent := FileExists(ExpandConstant('{app}\esp-agent.exe'));
  if not Upgrading() then
    exit;
  if not RegKeyExists(HKLM64, 'SYSTEM\CurrentControlSet\Services\ESPAgent') then begin
    Result := 'Existing agent service registration is missing.';
    exit;
  end;
  if not RegQueryStringValue(HKLM64,
    'Software\Microsoft\Windows\CurrentVersion\Uninstall\ESPAgent.Windows_is1',
    'DisplayVersion', InstalledVersion) then begin
    Result := 'Setup cannot upgrade an agent that was not installed with ESP Setup.';
    exit;
  end;
  if not StrToVersion(InstalledVersion, Existing) or not StrToVersion('{#AgentVersion}', Incoming) then begin
    Result := 'Setup could not verify the installed version.';
    exit;
  end;
  if ComparePackedVersion(Existing, Incoming) > 0 then
    Result := 'Setup does not downgrade a newer agent.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep <> ssPostInstall then
    exit;
  if ExistingAgent then begin
    ExtractTemporaryFile('esp-agent-upgrade.exe');
    if not Exec(ExpandConstant('{tmp}\esp-agent-upgrade.exe'),
      '--upgrade-service ' + AddQuotes(ExpandConstant('{app}\esp-agent.exe')), '', SW_HIDE,
      ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      RaiseException('ESP upgrade failed. Review the setup log before retrying.');
  end else begin
    if not Exec(ExpandConstant('{app}\esp-agent.exe'), '--register-service', '', SW_HIDE,
      ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      RaiseException('ESP service registration failed. Review the setup log before retrying.');
  end;
  if UpdateUrl <> '' then begin
    if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
      '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File ' +
      AddQuotes(ExpandConstant('{app}\ESP-Update.ps1')) + ' -Enable -PackageUrl ' +
      AddQuotes(UpdateUrl) + ' -PublisherSha256 ' + UpdatePublisher, '', SW_HIDE,
      ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      RaiseException('ESP could not configure automatic updates.');
  end;
end;

function InitializeUninstall(): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File ' +
    AddQuotes(ExpandConstant('{app}\ESP-Update.ps1')) + ' -Disable', '', SW_HIDE,
    ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
  if not Result then begin
    MsgBox('ESP could not remove its update task. Wait for any update to finish and retry.', mbError, MB_OK);
    exit;
  end;
  Result := Exec(ExpandConstant('{app}\esp-agent.exe'), '--remove-service', '', SW_HIDE,
    ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
  if not Result then
    MsgBox('ESP could not stop and remove its service. No agent files were removed.', mbError, MB_OK);
end;
