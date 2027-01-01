# NEXUS Security installer

## Packaging design
- First release target: Windows x64.
- Self-contained .NET 10 publish; no separate .NET Desktop Runtime installation is required.
- Inno Setup 6 creates a conventional Windows setup executable.
- Default per-user install path: %LOCALAPPDATA%\Programs\NEXUS Security.
- Start Menu shortcut is created by default; Desktop shortcut is optional.
- Uninstall removes application files but intentionally preserves local user data, including quarantine and audit history.
- No fake publisher certificate or embedded private signing key. Installer remains unsigned until a genuine release certificate is configured.

## Build
On Windows with .NET SDK 10 and Inno Setup 6 installed, run from repository root:

    .\installer\publish-and-package.ps1 -Configuration Release -Version 0.1.0

Expected outputs:
- artifacts\publish\win-x64\ — self-contained application.
- artifacts\installer\NEXUS-Security-Setup-0.1.0-x64.exe — setup package.

The script validates the SDK and publish output before invoking Inno Setup. It does not run tests.

## Release checklist
- [ ] Clean install on Windows 10/11 x64.
- [ ] Upgrade over previous version and preservation of user data.
- [ ] Uninstall and retained quarantine/audit files.
- [ ] Start Menu and optional Desktop shortcuts.
- [ ] SmartScreen behavior with a genuine code-signing certificate.
- [ ] SHA-256 checksum and release notes.
- [ ] Keep application and installer version numbers synchronized.
