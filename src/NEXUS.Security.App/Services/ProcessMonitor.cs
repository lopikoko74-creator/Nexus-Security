using System.Diagnostics;
using NEXUS.Security.Models;

namespace NEXUS.Security.Services;

/// <summary>
/// Read-only process monitor. CPU is estimated from per-process CPU-time deltas
/// and normalized to total machine capacity. Access-denied processes are skipped.
/// </summary>
public sealed class ProcessMonitor
{
    private sealed record Previous(long CpuTicks, long Timestamp);
    private readonly Dictionary<int, Previous> _previous = new();
    private readonly object _sync = new();

    public IReadOnlyList<ProcessSample> Capture()
    {
        lock (_sync)
        {
            var now = DateTimeOffset.UtcNow;
            var samples = new List<ProcessSample>();
            var liveIds = new HashSet<int>();

            foreach (var process in Process.GetProcesses())
            {
                using (process)
                {
                    try
                    {
                        var id = process.Id;
                        liveIds.Add(id);
                        var cpuTicks = process.TotalProcessorTime.Ticks;
                        // Timestamp each process after reading its CPU counter so slow enumeration
                        // does not bias later samples with an artificially short interval.
                        var timestamp = Stopwatch.GetTimestamp();
                        var cpuPercent = 0d;

                        if (_previous.TryGetValue(id, out var previous))
                        {
                            var elapsed = Stopwatch.GetElapsedTime(previous.Timestamp, timestamp).TotalSeconds;
                            var cpuDeltaTicks = cpuTicks - previous.CpuTicks;
                            if (elapsed > 0 && cpuDeltaTicks >= 0)
                            {
                                var cpuSeconds = cpuDeltaTicks / (double)TimeSpan.TicksPerSecond;
                                cpuPercent = Math.Clamp(cpuSeconds / elapsed * 100d / Environment.ProcessorCount, 0d, 100d);
                            }
                        }

                        string? path = null;
                        var pathAvailable = false;
                        try
                        {
                            path = process.MainModule?.FileName;
                            pathAvailable = !string.IsNullOrWhiteSpace(path);
                        }
                        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException)
                        {
                            // Access denied or process exited between enumeration and inspection.
                        }

                        samples.Add(new ProcessSample(
                            id,
                            SafeName(process),
                            path,
                            cpuPercent,
                            process.WorkingSet64 / 1024d / 1024d,
                            now,
                            pathAvailable));

                        _previous[id] = new Previous(cpuTicks, timestamp);
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
                    {
                        // Process disappeared or is protected. Continue without escalating privileges.
                    }
                }
            }

            foreach (var staleId in _previous.Keys.Where(id => !liveIds.Contains(id)).ToArray())
                _previous.Remove(staleId);

            return samples.OrderByDescending(x => x.CpuPercent).ToArray();
        }
    }

    private static string SafeName(Process process)
    {
        try { return process.ProcessName; }
        catch { return "Unknown"; }
    }
}
