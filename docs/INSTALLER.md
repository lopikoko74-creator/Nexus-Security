# NEXUS Security installer

## Packaging design
- First release target: Windows 10/11 x64.
- Self-contained .NET 10 publish; no separate .NET Desktop Runtime installation is required.
- Inno Setup 6 creates a conventional Windows setup executable.
- Default per-user install path: %LOCALAPPDATA%\Programs\NEXUS Security.
- Start Menu shortcut is created by default; Desktop shortcut is optional.
- Uninstall removes application files but intentionally preserves local user data, including quarantine and audit history.
- No fake publisher certificate or embedded private signing key. Installer remains unsigned until a genuine release certificate is configured.

## Build
On Windows with .NET SDK 10 and Inno Setup 6 installed, run from repository root:

    .\installer\publish-and-package.ps1 -Configuration Release -Version 0.1.0

The script validates the version, SDK, project and installer script; clears stale publish output; creates a self-contained win-x64 publish; invokes Inno Setup; verifies the resulting EXE and writes a SHA-256 sidecar file.

Expected outputs:
- artifacts\publish\win-x64\ — self-contained application publish.
- artifacts\installer\NEXUS-Security-Setup-0.1.0-x64.exe — setup package.
- artifacts\installer\NEXUS-Security-Setup-0.1.0-x64.exe.sha256 — checksum.

## Data handling
The application stores quarantine and audit data in the user's LocalAppData, outside the installation directory. The installer does not bundle, overwrite or delete those user files. Uninstall removes the installed application only.

## Release checklist
- [ ] Clean install on Windows 10/11 x64.
- [ ] Upgrade over previous version and preservation of user data.
- [ ] Uninstall and retained quarantine/audit files.
- [ ] Start Menu and optional Desktop shortcuts.
- [ ] Verify checksum on a second machine.
- [ ] Verify SmartScreen behavior with a genuine code-signing certificate.
- [ ] Confirm application and installer version numbers stay synchronized.
