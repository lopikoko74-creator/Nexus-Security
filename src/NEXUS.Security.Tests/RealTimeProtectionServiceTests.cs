using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class RealTimeProtectionServiceTests
{
    [Fact]
    public void RejectsMissingWatchDirectory()
    {
        var scanner = new NexusAvScanner();
        using var service = new RealTimeProtectionService(scanner);
        var missing = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        Assert.Throws<DirectoryNotFoundException>(() => service.Start(missing));
        Assert.False(service.IsRunning);
    }

    [Fact]
    public void RejectsStartingTwice()
    {
        var root = CreateRoot();
        try
        {
            using var service = new RealTimeProtectionService(new NexusAvScanner());
            service.Start(root);
            Assert.Throws<InvalidOperationException>(() => service.Start(root));
            Assert.True(service.IsRunning);
        }
        finally
        {
            DeleteRoot(root);
        }
    }

    [Fact]
    public async Task DetectsEicarTestMarkerWrittenAfterMonitoringStarts()
    {
        var root = CreateRoot();
        try
        {
            using var service = new RealTimeProtectionService(new NexusAvScanner());
            var detected = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            service.FindingDetected += finding =>
            {
                if (finding.Category.Contains("EICAR", StringComparison.OrdinalIgnoreCase))
                    detected.TrySetResult(finding.Path);
            };

            service.Start(root);
            var sample = Path.Combine(root, "eicar-test.txt");
            await File.WriteAllTextAsync(sample,
                "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");

            var foundPath = await detected.Task.WaitAsync(TimeSpan.FromSeconds(12));
            Assert.Equal(sample, foundPath);
        }
        finally
        {
            DeleteRoot(root);
        }
    }

    [Fact]
    public async Task CanStopAndRestartMonitoring()
    {
        var root = CreateRoot();
        try
        {
            using var service = new RealTimeProtectionService(new NexusAvScanner());
            service.Start(root);
            await service.StopAsync();
            Assert.False(service.IsRunning);
            service.Start(root);
            Assert.True(service.IsRunning);
            await service.StopAsync();
        }
        finally
        {
            DeleteRoot(root);
        }
    }

    [Fact]
    public async Task ReconciliationFindsRecentFileCreatedBeforeWatcherStarts()
    {
        var root = CreateRoot();
        try
        {
            var sample = Path.Combine(root, "missed-before-start-eicar.txt");
            await File.WriteAllTextAsync(sample,
                "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");

            using var service = new RealTimeProtectionService(
                new NexusAvScanner(), TimeSpan.FromMilliseconds(150));
            var detected = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            service.FindingDetected += finding =>
            {
                if (finding.Category.Contains("EICAR", StringComparison.OrdinalIgnoreCase))
                    detected.TrySetResult(finding.Path);
            };

            service.Start(root);
            var foundPath = await detected.Task.WaitAsync(TimeSpan.FromSeconds(12));
            Assert.Equal(sample, foundPath);
            Assert.True(service.ReconciledFiles >= 1);
        }
        finally
        {
            DeleteRoot(root);
        }
    }

    [Fact]
    public void RejectsUnreasonableReconciliationIntervals()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RealTimeProtectionService(new NexusAvScanner(), TimeSpan.FromMilliseconds(10)));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RealTimeProtectionService(new NexusAvScanner(), TimeSpan.FromDays(2)));
    }

    private static string CreateRoot()
    {
        var root = Path.Combine(Path.GetTempPath(), "NEXUS-Realtime-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        return root;
    }

    private static void DeleteRoot(string root)
    {
        if (Directory.Exists(root)) Directory.Delete(root, true);
    }
}
