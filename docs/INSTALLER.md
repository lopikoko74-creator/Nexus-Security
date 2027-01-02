# NEXUS Security installer

## Packaging design
- First release target: Windows 10/11 x64.
- Self-contained .NET 10 publish; no separate .NET Desktop Runtime installation is required.
- Inno Setup 6 creates a conventional Windows setup executable.
- Default per-user install path: %LOCALAPPDATA%\Programs\NEXUS Security.
- Start Menu shortcut is created by default; Desktop shortcut is optional.
- The install directory remains editable in Setup; a previous install directory, task selection and language are reused on upgrades when available.
- Inno Setup closes matching running application processes before replacing files; it does not automatically restart the application during installation.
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


## Release integrity metadata
After a successful local packaging run, the script also writes:
- `NEXUS-Security-Setup-<version>-x64.exe.sha256` — SHA-256 checksum for the installer.
- `NEXUS-Security-Release-<version>.json` — release metadata with product version, target architecture, self-contained/single-file flags, file sizes and SHA-256 hashes for both the application executable and installer.

The packaging script reads the published executable's PE header and refuses to package it unless its machine type is x64 (0x8664). This is a structural architecture check, not a signature or malware-safety verdict. The JSON manifest is generated locally after packaging and is not digitally signed; verify the checksum through a trusted channel. Before reporting success, the script re-reads the manifest and recomputes both artifact hashes and sizes, then checks the installer sidecar against the recomputed installer hash.

## Independent artifact verification

A release can be checked again after packaging or after copying the artifacts to another folder. Run:

    .\installer\verify-release.ps1 -ManifestPath .\artifacts\installer\NEXUS-Security-Release-0.1.0.json

The verifier checks the manifest schema and target, artifact names, byte sizes, SHA-256 hashes, x64 PE machine type and the exact installer checksum sidecar line. It performs local read-only checks and does not contact a server. A passing hash check proves that files match the manifest, not who produced them; use a trusted channel for the manifest and a genuine publisher signature for identity.
