using NEXUS.Security.Models;
using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class ProcessBehaviorAnalyzerTests
{
    [Fact]
    public void SustainedHighCpuFromDownloadsIsFlaggedForReview()
    {
        var findings = new ProcessBehaviorAnalyzer().Analyze(
            CreateSnapshots(30, 25, 22, @"C:\Users\Test\Downloads\unknown.exe"));
        var finding = Assert.Single(findings);
        Assert.Equal(42, finding.ProcessId);
        Assert.Equal(25, finding.HighCpuSamples);
        Assert.Contains("не доказательство", finding.Reason);
    }

    [Fact]
    public void SustainedHighCpuFromProgramFilesIsNotFlaggedAsMining()
    {
        var findings = new ProcessBehaviorAnalyzer().Analyze(
            CreateSnapshots(30, 30, 24, @"C:\Program Files\Example\render.exe"));
        Assert.Empty(findings);
    }

    [Fact]
    public void ShortCpuSpikeIsNotFlagged()
    {
        var findings = new ProcessBehaviorAnalyzer().Analyze(
            CreateSnapshots(30, 4, 25, @"C:\Users\Test\Downloads\tool.exe"));
        Assert.Empty(findings);
    }

    [Fact]
    public void InsufficientObservationWindowDoesNotProduceFindings()
    {
        var findings = new ProcessBehaviorAnalyzer().Analyze(
            CreateSnapshots(5, 5, 25, @"C:\Users\Test\Downloads\tool.exe"));
        Assert.Empty(findings);
    }

    private static IReadOnlyList<ProcessSample[]> CreateSnapshots(
        int total, int highCount, double highCpu, string path)
    {
        var result = new List<ProcessSample[]>();
        for (var index = 0; index < total; index++)
        {
            var cpu = index < highCount ? highCpu : 0;
            result.Add([new ProcessSample(42, "unknown", path, cpu, 80,
                DateTimeOffset.UnixEpoch.AddSeconds(index), true)]);
        }
        return result;
    }
}
