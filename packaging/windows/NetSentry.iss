; Inno Setup 7 script for NetSentry (per-user Windows --onedir distribution)
; Pass /DBundleDir=... and /DOutputDir=... when invoking ISCC.exe, or rely on %TEMP% defaults.

#ifndef BundleDir
  #if GetEnv("TEMP") != ""
    #define BundleDir GetEnv("TEMP") + "\NetSentry-Build\dist\NetSentry"
  #else
    #define BundleDir GetEnv("LOCALAPPDATA") + "\Temp\NetSentry-Build\dist\NetSentry"
  #endif
#endif
#ifndef OutputDir
  #if GetEnv("TEMP") != ""
    #define OutputDir GetEnv("TEMP") + "\NetSentry-Release"
  #else
    #define OutputDir GetEnv("LOCALAPPDATA") + "\Temp\NetSentry-Release"
  #endif
#endif
#define MyAppName "NetSentry"
#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif
#define MyAppPublisher "Aditya Kumar Jaiswal"
#define MyAppExeName "NetSentry.exe"

[Setup]
AppId={{8E9B7C41-3A2D-4F18-9B61-7D2F5E1A8C30}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\NetSentry
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename=NetSentry-{#MyAppVersion}-win64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyAppExeName}
InfoBeforeFile=PORTABLE_README.txt

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#BundleDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "PORTABLE_README.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\.agents\skills\unslop\LICENSE"; DestDir: "{app}\third_party\unslop"; Flags: ignoreversion
Source: "..\..\.agents\skills\unslop\ATTRIBUTION.md"; DestDir: "{app}\third_party\unslop"; Flags: ignoreversion

[Icons]
Name: "{group}\NetSentry"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--serve --open-browser"; WorkingDir: "{app}"
Name: "{group}\NetSentry Diagnostics"; Filename: "{cmd}"; Parameters: "/k """"{app}\{#MyAppExeName}"" --doctor"""; WorkingDir: "{app}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\NetSentry"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--serve --open-browser"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--serve --open-browser"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

; NOTE: Uninstallation removes only installed application files under {app} and shortcuts.
; User databases, metadata recordings, and logs under %LOCALAPPDATA%\NetSentry are intentionally
; retained and must be deleted manually if desired.

[Code]
function HasValidVCRuntimeX64(): Boolean;
var
  Installed, Major, Minor, Bld: Cardinal;
  SysDir: String;
begin
  Result := False;
  if not RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Installed', Installed) then
    Exit;
  if Installed <> 1 then
    Exit;
  if not RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Major', Major) then
    Exit;
  if not RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Minor', Minor) then
    Exit;
  if not RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Bld', Bld) then
    Exit;
  if (Major <> 14) or ((Minor < 36) or ((Minor = 36) and (Bld < 32532))) then
    Exit;

  if IsWin64 and DirExists(ExpandConstant('{win}\Sysnative')) then
    SysDir := ExpandConstant('{win}\Sysnative')
  else
    SysDir := ExpandConstant('{sys}');
  if FileExists(AddBackslash(SysDir) + 'vcruntime140.dll') and
     FileExists(AddBackslash(SysDir) + 'vcruntime140_1.dll') then
    Result := True;
end;

function InitializeSetup(): Boolean;
var
  Msg: String;
begin
  if HasValidVCRuntimeX64() then
  begin
    Result := True;
    Exit;
  end;

  Msg :=
    'NetSentry requires the Microsoft Visual C++ v14 x64 Redistributable (version 14.36.32532 or newer), ' +
    'which is not bundled with this installer.' + #13#10 + #13#10 +
    'Please download and install the official x64 redistributable from Microsoft (may require Administrator privileges), ' +
    'then run NetSentry Setup again:' + #13#10 + #13#10 +
    '  https://aka.ms/vc14/vc_redist.x64.exe' + #13#10 +
    '  https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/';
  SuppressibleMsgBox(Msg, mbCriticalError, MB_OK, IDOK);
  Result := False;
end;
