using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class ProcessMonitorTests
{
    [Fact]
    public void Capture_ReturnsValidSamplesSortedByCpuUsage()
    {
        var monitor = new ProcessMonitor();

        var samples = monitor.Capture();

        Assert.NotNull(samples);
        Assert.Equal(samples.Count, samples.Select(x => x.ProcessId).Distinct().Count());
        Assert.All(samples, sample =>
        {
            Assert.True(sample.ProcessId > 0);
            Assert.False(string.IsNullOrWhiteSpace(sample.Name));
            Assert.InRange(sample.CpuPercent, 0d, 100d);
            Assert.True(sample.MemoryMb >= 0d);
            Assert.NotEqual(default, sample.CapturedAt);
        });

        Assert.Equal(
            samples.OrderByDescending(x => x.CpuPercent).Select(x => x.ProcessId),
            samples.Select(x => x.ProcessId));
    }

    [Fact]
    public void Capture_CanBeCalledRepeatedlyWithoutCorruptingSamples()
    {
        var monitor = new ProcessMonitor();

        var first = monitor.Capture();
        var second = monitor.Capture();

        Assert.NotNull(first);
        Assert.NotNull(second);
        Assert.All(second, sample => Assert.InRange(sample.CpuPercent, 0d, 100d));
    }

    [Fact]
    public async Task Capture_ConcurrentCallsAreSerializedAndReturnConsistentSnapshots()
    {
        var monitor = new ProcessMonitor();

        var captures = await Task.WhenAll(
            Task.Run(monitor.Capture),
            Task.Run(monitor.Capture),
            Task.Run(monitor.Capture),
            Task.Run(monitor.Capture));

        Assert.Equal(4, captures.Length);
        foreach (var samples in captures)
        {
            Assert.Equal(samples.Count, samples.Select(x => x.ProcessId).Distinct().Count());
            Assert.All(samples, sample =>
            {
                Assert.True(sample.ProcessId > 0);
                Assert.InRange(sample.CpuPercent, 0d, 100d);
            });
        }
    }
}
