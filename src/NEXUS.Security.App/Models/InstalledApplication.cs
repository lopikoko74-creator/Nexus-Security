namespace NEXUS.Security.Models;

public sealed record InstalledApplication(
    string DisplayName, string? Publisher, string? Version, string? InstallLocation,
    string? UninstallString, string RegistryKey, double? EstimatedSizeMb,
    bool IsSystemComponent, bool Is64BitView)
{
    public bool IsSelected { get; set; }
}