# NEXUS Security

NEXUS Security is a local-first Windows desktop application for system inventory, diagnostics, application management, cleanup review and the development of an independent local security scanner.

## Current architecture

- WPF / .NET 10, Windows x64.
- Read-only process monitoring and local JSON reports.
- Installed Win32 application inventory from Windows uninstall registry.
- Read-only startup inventory for common Run keys and Startup folders.
- System inventory: OS, architecture, processor and physical memory.
- Metadata-only file analysis. The application does not read document contents.
- Conservative temporary-file cleanup preview.
- NEXUS AV first-generation scanner: SHA-256 hashing, local exact-hash signatures and conservative heuristics.

## NEXUS AV limitations

NEXUS AV is an early independent scanner, not a certified or complete antivirus. It does not provide kernel or real-time protection, behavioral sandboxing, full archive inspection, comprehensive miner detection or guaranteed Trojan detection. A clean result means only that no matching local signature or implemented heuristic was found. The local signature database is initially empty and must be populated from verified, legally usable threat intelligence. Do not disable Windows security protections based on this development build.

NEXUS Security does not use Microsoft Defender as its scanning engine or as a required dependency.

## Safety model

- Read-only inventory by default.
- High CPU/RAM, an unknown name or missing signature are not proof of malware.
- Application removal uses a registered uninstaller and requires explicit confirmation.
- Leftover files are candidates only; they are not automatically deleted.
- Cleanup is preview-first and limited to old temporary files.
- User documents are not opened or uploaded.
- Reports remain local unless the user explicitly exports them.

## Requirements

- Windows 10/11 x64 (Windows 10 support status is reported separately).
- .NET 10 SDK and Windows Desktop workload.

## Build

Open src/NEXUS.Security.sln on Windows or use the GitHub Actions workflow after the development batch is ready.

## Status

See docs/PROJECT_STATUS.md, docs/ARCHITECTURE_DECISIONS.md, docs/ROADMAP.md, docs/SPECIFICATION.md, docs/RELEASE_COMPLIANCE_CHECKLIST.md and SECURITY.md.

NEXUS Security is experimental software. It does not guarantee detection or removal of all threats and is not a substitute for supported OS security updates.