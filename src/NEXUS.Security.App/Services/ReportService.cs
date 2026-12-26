using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using NEXUS.Security.Models;

namespace NEXUS.Security.Services;

/// <summary>
/// Writes a user-requested, local JSON diagnostic report. No network upload occurs.
/// </summary>
public static class ReportService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static void Save(
        string path,
        IReadOnlyList<ProcessSample[]> snapshots,
        IReadOnlyList<ProcessSample> latestSamples,
        DateTimeOffset? startedAt,
        DateTimeOffset? finishedAt)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(snapshots);
        ArgumentNullException.ThrowIfNull(latestSamples);

        var report = new
        {
            schemaVersion = 1,
            product = "NEXUS Security",
            generatedAt = DateTimeOffset.UtcNow,
            monitoring = new
            {
                startedAt,
                finishedAt,
                snapshotCount = snapshots.Count,
                durationSeconds = startedAt.HasValue && finishedAt.HasValue
                    ? Math.Max(0, (finishedAt.Value - startedAt.Value).TotalSeconds)
                    : (double?)null
            },
            summary = new
            {
                latestProcessCount = latestSamples.Count,
                highestObservedCpuPercent = snapshots
                    .SelectMany(x => x)
                    .Concat(latestSamples)
                    .Select(x => (double?)x.CpuPercent)
                    .Max() ?? 0d,
                note = "CPU/RAM usage and process paths are diagnostic signals, not proof of malware."
            },
            snapshots = snapshots.Select((items, index) => new
            {
                index,
                capturedAt = items.Length == 0 ? (DateTimeOffset?)null : items[0].CapturedAt,
                processes = items
            }),
            latestProcesses = latestSamples,
            limitations = new[]
            {
                "This report contains observations available to the current Windows user only.",
                "Protected processes may be missing or have no readable executable path.",
                "No files, registry keys, services, or applications were modified.",
                "Process names, paths, and timestamps are not a malware verdict.",
                "Executable paths may disclose the Windows account name; review before sharing."
            }
        };

        var json = JsonSerializer.Serialize(report, JsonOptions);
        File.WriteAllText(path, json);
    }
}
