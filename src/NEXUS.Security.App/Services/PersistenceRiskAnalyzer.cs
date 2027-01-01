namespace NEXUS.Security.Services;

public sealed record PersistenceFinding(
    string SourceType,
    string Name,
    string Risk,
    string Evidence,
    string CommandOrPath);

/// <summary>
/// Conservative triage of persistence metadata. Findings are review leads, never malware verdicts.
/// </summary>
public sealed class PersistenceRiskAnalyzer
{
    private static readonly string[] UserWritableMarkers =
    [
        @"\appdata\local\temp",
        @"\appdata\roaming",
        @"\downloads\",
        @"\users\public\",
        @"%temp%",
        @"%appdata%"
    ];

    private static readonly string[] DualUseTools =
    [
        "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe",
        "regsvr32.exe", "installutil.exe"
    ];

    public IReadOnlyList<PersistenceFinding> Analyze(
        IEnumerable<ScheduledTaskEntry> tasks,
        IEnumerable<WindowsServiceEntry> services,
        IEnumerable<WindowsDriverEntry> drivers)
    {
        var findings = new List<PersistenceFinding>();
        foreach (var task in tasks)
        {
            var command = task.ActionCommand ?? string.Empty;
            if (string.IsNullOrWhiteSpace(command)) continue;
            AddUserWritableFinding(findings, "Задача", task.Name, command);
            if (ContainsEncodedPowerShell(command))
                findings.Add(new("Задача", task.Name, "Высокий приоритет проверки",
                    "В действии присутствует параметр PowerShell EncodedCommand. Это может скрывать команду, но не доказывает вредоносность.",
                    command));
            foreach (var tool in DualUseTools)
            {
                if (command.Contains(tool, StringComparison.OrdinalIgnoreCase))
                    findings.Add(new("Задача", task.Name, "Требует проверки",
                        $"Используется системный dual-use инструмент {tool}; он бывает легитимным и вредоносным.",
                        command));
            }
        }

        foreach (var service in services)
        {
            var path = service.ImagePath ?? string.Empty;
            AddUserWritableFinding(findings, "Служба", service.DisplayName, path);
            if (HasUnquotedExecutablePath(path))
                findings.Add(new("Служба", service.DisplayName, "Требует проверки",
                    "Путь к EXE содержит пробелы и не заключён в кавычки. Это потенциально небезопасная конфигурация пути службы.",
                    path));
        }

        foreach (var driver in drivers)
        {
            var path = driver.ImagePath ?? string.Empty;
            AddUserWritableFinding(findings, "Драйвер", driver.DisplayName, path);
        }

        return findings
            .OrderByDescending(x => x.Risk == "Высокий приоритет проверки")
            .ThenBy(x => x.SourceType, StringComparer.CurrentCulture)
            .ThenBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToArray();
    }

    /// <summary>Analyzes Run-key and Startup-folder entries. Findings are review leads only.</summary>
    public IReadOnlyList<PersistenceFinding> AnalyzeStartup(IEnumerable<StartupEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var findings = new List<PersistenceFinding>();
        foreach (var entry in entries)
        {
            var command = entry.Command ?? string.Empty;
            if (string.IsNullOrWhiteSpace(command)) continue;
            AddUserWritableFinding(findings, "Автозагрузка", entry.Name, command);
            if (ContainsEncodedPowerShell(command))
                findings.Add(new("Автозагрузка", entry.Name, "Высокий приоритет проверки",
                    "Команда автозагрузки содержит PowerShell EncodedCommand. Это скрывает аргументы, но не доказывает вредоносность.", command));
            foreach (var tool in DualUseTools)
                if (command.Contains(tool, StringComparison.OrdinalIgnoreCase))
                    findings.Add(new("Автозагрузка", entry.Name, "Требует проверки",
                        $"Используется системный dual-use инструмент {tool}; он бывает легитимным и вредоносным.", command));
        }
        return findings.OrderByDescending(x => x.Risk == "Высокий приоритет проверки")
            .ThenBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    private static void AddUserWritableFinding(
        ICollection<PersistenceFinding> findings, string source, string name, string command)
    {
        var lower = command.ToLowerInvariant();
        if (!UserWritableMarkers.Any(marker => lower.Contains(marker, StringComparison.Ordinal))) return;
        findings.Add(new(source, name, "Требует проверки",
            "Команда или образ расположен в пользовательском/временно доступном каталоге. Проверь владельца, подпись и происхождение файла.",
            command));
    }

    private static bool ContainsEncodedPowerShell(string command)
    {
        var lower = command.ToLowerInvariant();
        return lower.Contains("-encodedcommand") || lower.Contains(" -enc ") ||
               lower.Contains(" -encoded ") || lower.Contains("/encodedcommand");
    }

    private static bool HasUnquotedExecutablePath(string command)
    {
        var value = command.Trim();
        if (value.Length == 0 || value.StartsWith('"')) return false;
        var exe = value.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exe < 0) return false;
        var executablePart = value[..(exe + 4)];
        if (!executablePart.Contains(' ') || executablePart.StartsWith("\\", StringComparison.Ordinal))
            return false;

        // A space in a service path is not by itself exploitable. Known OS-managed
        // locations are protected by Windows ACLs and should not produce noisy
        // unquoted-path findings. User-writable locations are evaluated separately.
        var normalized = executablePart.Replace('/', '\\').ToLowerInvariant();
        string[] protectedRoots =
        [
            "\\windows\\system32\\",
            "\\program files\\",
            "\\program files (x86)\\",
            "\\programdata\\microsoft\\windows defender\\"
        ];
        return !protectedRoots.Any(root => normalized.Contains(root, StringComparison.Ordinal));
    }
}
