using Microsoft.Win32;

namespace NEXUS.Security.Services;

public sealed record StartupEntry(string Name, string Command, string Source, bool IsSystemScope);
public sealed record StartupInventorySnapshot(IReadOnlyList<StartupEntry> Entries, IReadOnlyList<string> Warnings, DateTimeOffset CapturedAtUtc);

/// <summary>Read-only inventory of Windows startup locations. Access failures are reported, never silently treated as an empty result.</summary>
public sealed class StartupInventoryService
{
    public StartupInventorySnapshot CaptureSnapshot()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Инвентаризация автозагрузки доступна только в Windows.");

        var entries = new List<StartupEntry>();
        var warnings = new List<string>();
        ReadRunKey(RegistryHive.LocalMachine, RegistryView.Registry64,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", true, entries, warnings);
        ReadRunKey(RegistryHive.LocalMachine, RegistryView.Registry32,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", true, entries, warnings);
        ReadRunKey(RegistryHive.CurrentUser, RegistryView.Default,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", false, entries, warnings);
        AddFolder(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "Автозагрузка пользователя", false, entries, warnings);
        AddFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "Общая автозагрузка", true, entries, warnings);
        return new StartupInventorySnapshot(
            entries.OrderBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase).ToArray(),
            warnings,
            DateTimeOffset.UtcNow);
    }

    // Compatibility helper for callers that only need the entries. UI diagnostics should use CaptureSnapshot.
    public IReadOnlyList<StartupEntry> GetEntries() => CaptureSnapshot().Entries;

    private static void ReadRunKey(RegistryHive hive, RegistryView view, string path,
        bool system, ICollection<StartupEntry> entries, ICollection<string> warnings)
    {
        var source = $"{hive} / {view} / {path}";
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var key = baseKey.OpenSubKey(path);
            if (key is null) return;
            foreach (var name in key.GetValueNames())
            {
                var value = key.GetValue(name)?.ToString();
                if (!string.IsNullOrWhiteSpace(value))
                    entries.Add(new StartupEntry(name, value, source, system));
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException or System.Security.SecurityException)
        {
            warnings.Add($"Не удалось прочитать раздел автозагрузки {source}: {ex.Message}");
        }
    }

    private static void AddFolder(string path, string source, bool system,
        ICollection<StartupEntry> entries, ICollection<string> warnings)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            if (!Directory.Exists(path)) return;
            foreach (var file in Directory.EnumerateFiles(path))
                entries.Add(new StartupEntry(Path.GetFileName(file), file, source, system));
            foreach (var directory in Directory.EnumerateDirectories(path))
                entries.Add(new StartupEntry(Path.GetFileName(directory), directory, source, system));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
        {
            warnings.Add($"Не удалось прочитать папку автозагрузки {source}: {ex.Message}");
        }
    }
}
