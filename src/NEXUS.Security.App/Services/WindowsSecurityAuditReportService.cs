using System.Text.Json;

namespace NEXUS.Security.Services;

public sealed record WindowsSecurityAuditReport(
    DateTimeOffset CreatedAtUtc,
    string Product,
    WindowsDefenderStatus? Defender,
    WindowsPersistenceSnapshot? Persistence,
    WindowsEventAuditSnapshot? EventLogs,
    IReadOnlyList<PersistenceFinding> PersistenceFindings);

/// <summary>Explicit local JSON export for Windows audit results.</summary>
public sealed class WindowsSecurityAuditReportService
{
    public const int MaxReportBytes = 20 * 1024 * 1024;
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        MaxDepth = 12
    };

    public string Save(
        string destination,
        WindowsDefenderStatus? defender,
        WindowsPersistenceSnapshot? persistence,
        WindowsEventAuditSnapshot? eventLogs,
        IReadOnlyList<PersistenceFinding>? findings = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destination);
        var fullPath = Path.GetFullPath(destination);
        var directory = Path.GetDirectoryName(fullPath)
            ?? throw new ArgumentException("Не удалось определить каталог отчёта.", nameof(destination));
        if (!Directory.Exists(directory)) throw new DirectoryNotFoundException(directory);
        if (File.Exists(fullPath) && (File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Запись отчёта в reparse point запрещена.");

        var report = new WindowsSecurityAuditReport(
            DateTimeOffset.UtcNow,
            "NEXUS Security",
            defender,
            persistence,
            eventLogs,
            findings ?? Array.Empty<PersistenceFinding>());
        var bytes = JsonSerializer.SerializeToUtf8Bytes(report, Options);
        if (bytes.Length > MaxReportBytes)
            throw new InvalidDataException($"Отчёт превышает лимит {MaxReportBytes} байт.");

        var temporary = Path.Combine(directory, ".nexus-audit-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes);
                stream.Flush(true);
            }

            if (File.Exists(fullPath))
                File.Replace(temporary, fullPath, null, true);
            else
                File.Move(temporary, fullPath);
            return fullPath;
        }
        finally
        {
            try { if (File.Exists(temporary)) File.Delete(temporary); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
