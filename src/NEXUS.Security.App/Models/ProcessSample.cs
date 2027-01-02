using NEXUS.Security.Services;

namespace NEXUS.Security.Models;

public sealed record ProcessSample(
    int ProcessId,
    string Name,
    string? ExecutablePath,
    double CpuPercent,
    double MemoryMb,
    DateTimeOffset CapturedAt,
    bool PathAvailable)
{
    public string Classification => ProcessClassifier.Display(ProcessClassifier.Classify(ExecutablePath));
}