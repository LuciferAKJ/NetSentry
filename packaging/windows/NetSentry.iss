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
#define MyAppVersion "1.0.0"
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
