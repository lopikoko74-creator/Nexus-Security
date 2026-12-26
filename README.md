# NEXUS Security

NEXUS Security is a Windows desktop security and diagnostics application. Its first milestone is a read-only system inventory and a 30-second process/performance monitor. Later milestones add Windows Defender integration, startup and event-log investigation, safe application uninstall workflows, and conservative cleanup.

## Safety model

- Read-only diagnostics by default.
- High CPU/RAM usage is not proof of malware.
- No automatic deletion, registry cleaning, service disabling, or Defender exclusions.
- Application removal must use the registered uninstaller and require explicit user confirmation.
- Reports remain local unless the user explicitly exports them.

## Requirements

- Windows 10/11 x64 (Windows 10 support status is reported; NEXUS does not replace OS security updates).
- .NET 10 SDK.
- Visual Studio 2026 or another .NET 10-compatible build environment with Windows Desktop workload.

## Build

Open `src/NEXUS.Security.sln` on Windows and build the `NEXUS.Security.App` project:

```powershell
dotnet restore .\src\NEXUS.Security.sln
dotnet build .\src\NEXUS.Security.sln -c Release
```

## Current status

Milestone 0: repository scaffold and safe monitoring MVP in progress.

See [docs/SPECIFICATION.md](docs/SPECIFICATION.md) for the full specification, [docs/ROADMAP.md](docs/ROADMAP.md) for milestones, [SECURITY.md](SECURITY.md) for secure development rules, and the supporting [project status](docs/PROJECT_STATUS.md), [requirements](docs/REQUIREMENTS.md), and [threat model](docs/THREAT_MODEL.md).

## Disclaimer

NEXUS Security is not a certified antivirus product and does not guarantee detection of all threats. It complements, rather than replaces, Microsoft Defender and supported Windows security updates.


## Диагностический отчёт

После обновления процессов или 30-секундного наблюдения можно сохранить локальный JSON-отчёт. Он содержит снимки процессов, временные метки, показатели CPU/RAM и ограничения сбора данных. Отчёт не отправляется автоматически. Перед передачей третьим лицам проверьте пути к исполняемым файлам: они могут содержать имя учётной записи Windows.
