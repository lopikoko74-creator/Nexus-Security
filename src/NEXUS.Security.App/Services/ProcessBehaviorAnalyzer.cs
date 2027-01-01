using NEXUS.Security.Models;

namespace NEXUS.Security.Services;

/// <summary>
/// Conservative post-capture heuristic. It identifies sustained high CPU from
/// user-writable staging paths for review; it never labels a process as malware.
/// </summary>
public sealed class ProcessBehaviorAnalyzer
{
    private const double HighCpuThreshold = 18.0;
    private const double AverageCpuThreshold = 14.0;

    public IReadOnlyList<ProcessBehaviorFinding> Analyze(IReadOnlyList<ProcessSample[]> snapshots)
    {
        if (snapshots.Count < 10) return [];
        var groups = snapshots.SelectMany(x => x)
            .GroupBy(x => new { x.ProcessId, x.Name, x.ExecutablePath });
        var findings = new List<ProcessBehaviorFinding>();
        var requiredSamples = Math.Max(10, (int)Math.Ceiling(snapshots.Count * 0.66));

        foreach (var group in groups)
        {
            var samples = group.ToArray();
            var highCpuCount = samples.Count(x => x.CpuPercent >= HighCpuThreshold);
            var average = samples.Average(x => x.CpuPercent);
            if (highCpuCount < requiredSamples || average < AverageCpuThreshold ||
                !IsUserWritableStagingPath(group.Key.ExecutablePath))
                continue;

            findings.Add(new ProcessBehaviorFinding(group.Key.ProcessId, group.Key.Name,
                group.Key.ExecutablePath, Math.Round(average, 1), highCpuCount, snapshots.Count,
                "Длительная высокая нагрузка CPU у процесса из временного каталога или Downloads. Это повод проверить файл, но не доказательство майнера или заражения."));
        }

        return findings.OrderByDescending(x => x.AverageCpuPercent).ToArray();
    }

    private static bool IsUserWritableStagingPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var normalized = path.Replace('/', '\\');
        return normalized.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains(@"\AppData\Roaming\Temp\", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase);
    }
}
