; Installatore Windows di NetRADAR SOC. Si compila con: python build.py setup
#define App "NetRADAR SOC"

[Setup]
AppId={{6E1B7C54-9A3D-4F0E-B2A1-5C7D8E9F0A12}
AppName={#App}
AppVersion={#Version}
AppPublisher=Armando Grossi
DefaultDirName={autopf}\{#App}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
OutputDir=dist
OutputBaseFilename=NetRADAR-SOC-Setup-{#Version}
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\NetRADAR-SOC.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes

[Languages]
Name: "it"; MessagesFile: "compiler:Languages\Italian.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"

[Files]
Source: "{#Source}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#App}"; Filename: "{app}\NetRADAR-SOC.exe"
Name: "{autodesktop}\{#App}"; Filename: "{app}\NetRADAR-SOC.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\NetRADAR-SOC.exe"; Description: "{cm:LaunchProgram,{#App}}"; Flags: nowait postinstall skipifsilent
