using Microsoft.Win32;
using NEXUS.Security.Models;

namespace NEXUS.Security.Services;

public sealed class InstalledApplicationService
{
    private static readonly string[] UninstallRoots =
    [
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    ];

    public IReadOnlyList<InstalledApplication> GetInstalledApplications()
    {
        var result = new Dictionary<string, InstalledApplication>(StringComparer.OrdinalIgnoreCase);
        ReadHive(RegistryHive.LocalMachine, RegistryView.Registry64, true, result);
        ReadHive(RegistryHive.LocalMachine, RegistryView.Registry32, false, result);
        ReadHive(RegistryHive.CurrentUser, RegistryView.Default, Environment.Is64BitOperatingSystem, result);
        return result.Values.OrderBy(x => x.DisplayName, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    private static void ReadHive(RegistryHive hive, RegistryView view, bool is64Bit,
        IDictionary<string, InstalledApplication> output)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            foreach (var rootPath in UninstallRoots)
            {
                using var root = baseKey.OpenSubKey(rootPath);
                if (root is null) continue;
                foreach (var childName in root.GetSubKeyNames())
                {
                    try
                    {
                        using var child = root.OpenSubKey(childName);
                        if (child is null) continue;
                        var name = child.GetValue("DisplayName") as string;
                        if (string.IsNullOrWhiteSpace(name)) continue;
                        if (Convert.ToInt32(child.GetValue("SystemComponent") ?? 0) == 1) continue;
                        var location = child.GetValue("InstallLocation") as string;
                        var uninstall = child.GetValue("QuietUninstallString") as string
                            ?? child.GetValue("UninstallString") as string;
                        var sizeRaw = child.GetValue("EstimatedSize");
                        double? size = sizeRaw is null ? null : Convert.ToDouble(sizeRaw) / 1024d;
                        var key = $"{hive}:{view}:{rootPath}:{childName}";
                        if (output.ContainsKey(name)) continue;
                        output[name] = new InstalledApplication(name,
                            child.GetValue("Publisher") as string,
                            child.GetValue("DisplayVersion") as string,
                            location, uninstall, key, size, false, is64Bit);
                    }
                    catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or
                                               InvalidCastException or FormatException or ArgumentException or OverflowException) { }
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException) { }
    }
}