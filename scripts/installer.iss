#define MyAppName "RustBucket"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "The No Hands Company"
#define MyAppURL "https://rb.tnhc.dev"
#define MyAppExeName "rustbucket-gui.exe"

[Setup]
AppId={{8D6B4F9A-1B3C-4E5F-9A7D-2C8E1F0A4B6C}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
DefaultDirName={localappdata}\Programs\RustBucket
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=RustBucket-{#MyAppVersion}-Setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes

[Files]
Source: "..\target\release\rustbucket-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\rb.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE-MIT"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE-APACHE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"
Name: "addtopath"; Description: "Add rb.exe to user PATH"; GroupDescription: "Integration:"
Name: "shellmenu"; Description: "Register Explorer context menu & archive file associations"; GroupDescription: "Integration:"

[Registry]
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}'))

[Run]
Filename: "{app}\rb.exe"; Parameters: "shell-install"; Flags: runhidden; Tasks: shellmenu
Filename: "{app}\{#MyAppExeName}"; Description: "Launch RustBucket"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\rb.exe"; Parameters: "shell-uninstall"; Flags: runhidden

[Code]
function NeedsAddPath(Param: string): boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Param + ';', ';' + OrigPath + ';') = 0;
end;
