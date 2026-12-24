#define AgentName "ESP Endpoint Agent"
#define AgentVersion "0.2.3"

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

[Files]
Source: "..\..\apps\endpoint-agent\target\release\esp-agent.exe"; DestDir: "{app}"; Flags: ignoreversion

[UninstallDelete]
Type: files; Name: "{app}\esp-agent.state"
Type: files; Name: "{app}\esp-agent.queue\*.sqlite"
Type: files; Name: "{app}\esp-agent.queue\*.sqlite-journal"
Type: dirifempty; Name: "{app}\esp-agent.queue"

[Code]
function InitializeSetup(): Boolean;
begin
  Result := not FileExists(ExpandConstant('{autopf}\ESP Agent\esp-agent.exe'));
  if not Result then
    MsgBox('Uninstall the existing ESP agent before installing this version.', mbError, MB_OK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
    if not Exec(ExpandConstant('{app}\esp-agent.exe'), '--register-service', '', SW_HIDE,
      ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      RaiseException('ESP service registration failed. Review the setup log before retrying.');
end;

function InitializeUninstall(): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{app}\esp-agent.exe'), '--remove-service', '', SW_HIDE,
    ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
  if not Result then
    MsgBox('ESP could not stop and remove its service. No agent files were removed.', mbError, MB_OK);
end;
