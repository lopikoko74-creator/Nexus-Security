namespace NEXUS.Security.Models;

public sealed record ProcessBehaviorFinding(
    int ProcessId,
    string ProcessName,
    string? ExecutablePath,
    double AverageCpuPercent,
    int HighCpuSamples,
    int TotalSamples,
    string Reason);
