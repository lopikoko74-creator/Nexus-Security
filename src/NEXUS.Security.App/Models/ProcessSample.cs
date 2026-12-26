namespace NEXUS.Security.Models;

public sealed record ProcessSample(
    int ProcessId,
    string Name,
    string? ExecutablePath,
    double CpuPercent,
    double MemoryMb,
    DateTimeOffset CapturedAt,
    bool PathAvailable);
