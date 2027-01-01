[Setup]
AppId=WebLogAnalyzerDesktop
AppName=Web Log Analyzer
AppVersion={#GetEnv("GITHUB_RUN_NUMBER")}
PrivilegesRequired=lowest
DefaultDirName={localappdata}\Programs\WebLogAnalyzer
OutputDir=..\out
OutputBaseFilename=WebLogAnalyzer.setup
Compression=zip
DisableProgramGroupPage=yes
UninstallDisplayName=Web Log Analyzer
[Files]
Source: "..\out\WebLogAnalyzer\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
[Icons]
Name: "{userprograms}\Web Log Analyzer"; Filename: "{app}\Start.cmd"; WorkingDir: "{app}"
Name: "{userdesktop}\Web Log Analyzer"; Filename: "{app}\Start.cmd"; WorkingDir: "{app}"; Tasks: desktopicon
[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked
[Run]
Filename: "{app}\Start.cmd"; WorkingDir: "{app}"; Description: "Open Web Log Analyzer"; Flags: postinstall shellexec skipifsilent nowait
