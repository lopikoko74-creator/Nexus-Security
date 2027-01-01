using NEXUS.Security.Models;
using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class NexusAvScannerTests
{
    [Fact]
    public async Task DoubleExtensionIsReviewNotConfirmedThreat()
    {
        var root = Path.Combine(Path.GetTempPath(), "NEXUS-AV-Test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var file = Path.Combine(root, "invoice.pdf.exe");
        try
        {
            await File.WriteAllTextAsync(file, "test payload, not executable");
            var scanner = new NexusAvScanner();
            var results = await scanner.ScanAsync(file, CancellationToken.None);
            Assert.Single(results);
            Assert.Equal(FindingSeverity.Review, results[0].Severity);
            Assert.False(results[0].IsConfirmed);
            Assert.Equal(64, results[0].Sha256.Length);
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }

    [Fact]
    public async Task OrdinaryTextFileDoesNotBecomeConfirmedThreat()
    {
        var root = Path.Combine(Path.GetTempPath(), "NEXUS-AV-Test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var file = Path.Combine(root, "notes.txt");
        try
        {
            await File.WriteAllTextAsync(file, "ordinary test text");
            var results = await new NexusAvScanner().ScanAsync(file, CancellationToken.None);
            Assert.Single(results);
            Assert.NotEqual(FindingSeverity.Confirmed, results[0].Severity);
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }
}