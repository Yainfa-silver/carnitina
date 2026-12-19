; Script de Inno Setup para rd-app (preparado, no ejecutado en este entorno).
; Requiere tener instalado Inno Setup 6 (ISCC.exe). Uso:
;   iscc packaging\rd-app.iss
; Genera target\release\rd-app-setup.exe a partir de la carpeta portable
; target\release\rd-app (creada con packaging\empaquetar_portable.ps1).

#define MyAppName "Escritorio remoto"
#define MyAppVersion "0.2.0"
#define MyAppPublisher "Escritorio remoto"
#define MyAppExeName "rd-app.exe"

[Setup]
AppId={{B7E5D6A2-3D64-4C2B-A0E1-7F0C2D914A11}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\Escritorio remoto
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\target\release
OutputBaseFilename=rd-app-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
; No instalar servicios ni reglas de firewall automáticamente: la app pide el
; firewall desde su botón «Permitir en el firewall» (UAC puntual).
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
; Si el Inno Setup instalado no incluye español, cambia esta línea por "compiler:Default.isl".
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Files]
Source: "..\target\release\rd-app\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\rd-app\README.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Crear un acceso directo en el escritorio"; GroupDescription: "Acciones adicionales:"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Abrir {#MyAppName}"; Flags: nowait postinstall skipifsilent
