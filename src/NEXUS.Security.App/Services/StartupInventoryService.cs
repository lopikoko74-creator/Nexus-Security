using Microsoft.Win32;

namespace NEXUS.Security.Services;

public sealed record StartupEntry(string Name, string Command, string Source, bool IsSystemScope);

public sealed class StartupInventoryService
{
    public IReadOnlyList<StartupEntry> GetEntries()
    {
        var entries = new List<StartupEntry>();
        ReadRunKey(RegistryHive.LocalMachine, RegistryView.Registry64,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", true, entries);
        ReadRunKey(RegistryHive.LocalMachine, RegistryView.Registry32,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", true, entries);
        ReadRunKey(RegistryHive.CurrentUser, RegistryView.Default,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", false, entries);
        AddFolder(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "Автозагрузка пользователя", false, entries);
        AddFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "Общая автозагрузка", true, entries);
        return entries.OrderBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    private static void ReadRunKey(RegistryHive hive, RegistryView view, string path,
        bool system, ICollection<StartupEntry> entries)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var key = baseKey.OpenSubKey(path);
            if (key is null) return;
            foreach (var name in key.GetValueNames())
            {
                var value = key.GetValue(name)?.ToString();
                if (!string.IsNullOrWhiteSpace(value))
                    entries.Add(new StartupEntry(name, value, $"{hive} / {view} / {path}", system));
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException) { }
    }

    private static void AddFolder(string path, string source, bool system, ICollection<StartupEntry> entries)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path)) return;
        try
        {
            foreach (var file in Directory.EnumerateFiles(path))
                entries.Add(new StartupEntry(Path.GetFileName(file), file, source, system));
            foreach (var directory in Directory.EnumerateDirectories(path))
                entries.Add(new StartupEntry(Path.GetFileName(directory), directory, source, system));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
    }
}