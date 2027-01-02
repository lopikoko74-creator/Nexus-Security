namespace NEXUS.Security.Models;

public sealed record FileCandidate(string Path, long SizeBytes, DateTime LastWriteTime,
    DateTime LastAccessTime, string Category, string Recommendation)
{
    public bool IsSelected { get; set; }
    public string SizeDisplay => SizeBytes >= 1024L * 1024 * 1024
        ? $"{SizeBytes / 1024d / 1024 / 1024:F2} ГБ"
        : $"{SizeBytes / 1024d / 1024:F1} МБ";
}