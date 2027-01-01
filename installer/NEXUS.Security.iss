; NEXUS Security installer. Requires a self-contained win-x64 publish in artifacts.
#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#define AppName "NEXUS Security"
#define AppExeName "NEXUS.Security.exe"

[Setup]
AppId={{B56FCE11-13F2-4F9B-9F1A-5A9B6C2E8D41}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=NEXUS
DefaultDirName={localappdata}\Programs\NEXUS Security
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
MinVersion=10.0
UsePreviousAppDir=yes
UsePreviousTasks=yes
UsePreviousLanguage=yes
DisableDirPage=no
Uninstallable=yes
OutputDir=..\artifacts\installer
OutputBaseFilename=NEXUS-Security-Setup-{#AppVersion}-x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#AppExeName}
UninstallDisplayName={#AppName} {#AppVersion}
UninstallDisplayVersion={#AppVersion}
SetupLogging=yes
CloseApplications=yes
CloseApplicationsFilter=*.exe
RestartApplications=no
VersionInfoVersion={#AppVersion}.0
VersionInfoProductVersion={#AppVersion}
VersionInfoCompany=NEXUS
VersionInfoDescription=NEXUS Security local Windows security center
VersionInfoProductName={#AppName}

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; GroupDescription: "Дополнительные ярлыки:"; Flags: unchecked

[Files]
Source: "..\artifacts\publish\win-x64\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "Запустить NEXUS Security"; Flags: postinstall nowait skipifsilent
