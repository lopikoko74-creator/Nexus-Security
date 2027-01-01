using System.Text;
using NEXUS.Security.Models;
using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class NexusAvScannerTests
{
    private static readonly string Eicar =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    [Fact]
    public async Task DoubleExtensionIsReviewNotConfirmedThreat()
    {
        var root = CreateRoot();
        var file = Path.Combine(root, "invoice.pdf.exe");
        try
        {
            await File.WriteAllTextAsync(file, "test payload, not executable");
            var results = await new NexusAvScanner().ScanAsync(file, CancellationToken.None);
            Assert.Single(results);
            Assert.Equal(FindingSeverity.Review, results[0].Severity);
            Assert.False(results[0].IsConfirmed);
            Assert.Equal(64, results[0].Sha256.Length);
        }
        finally { DeleteRoot(root); }
    }

    [Fact]
    public async Task OrdinaryTextFileDoesNotBecomeConfirmedThreat()
    {
        var root = CreateRoot();
        var file = Path.Combine(root, "notes.txt");
        try
        {
            await File.WriteAllTextAsync(file, "ordinary test text");
            var results = await new NexusAvScanner().ScanAsync(file, CancellationToken.None);
            Assert.Empty(results);
        }
        finally { DeleteRoot(root); }
    }

    [Fact]
    public async Task EicarTestMarkerIsDetectedAndClearlyLabelledAsHarmlessTest()
    {
        var root = CreateRoot();
        var file = Path.Combine(root, "eicar-test.txt");
        try
        {
            await File.WriteAllTextAsync(file, Eicar, Encoding.ASCII);
            var results = await new NexusAvScanner().ScanAsync(file, CancellationToken.None);
            var finding = Assert.Single(results);
            Assert.Equal(FindingSeverity.Confirmed, finding.Severity);
            Assert.Equal("Тестовая сигнатура EICAR", finding.Category);
            Assert.Contains("НЕ настоящий вирус", finding.Reason);
        }
        finally { DeleteRoot(root); }
    }

    [Fact]
    public async Task EicarPrefixWithNonWhitespaceSuffixIsNotClassifiedAsTestFile()
    {
        var root = CreateRoot();
        var file = Path.Combine(root, "not-eicar.txt");
        try
        {
            await File.WriteAllTextAsync(file, Eicar + "X", Encoding.ASCII);
            var results = await new NexusAvScanner().ScanAsync(file, CancellationToken.None);
            Assert.Empty(results);
        }
        finally { DeleteRoot(root); }
    }

    [Fact]
    public async Task OversizedFileIsSkippedWithoutReadingIt()
    {
        var root = CreateRoot();
        var file = Path.Combine(root, "large.bin");
        try
        {
            await using (var stream = new FileStream(file, FileMode.CreateNew, FileAccess.Write))
                stream.SetLength(NexusAvScanner.MaxFileBytes + 1);
            var scanner = new NexusAvScanner();
            var results = await scanner.ScanAsync(file, CancellationToken.None);
            Assert.Empty(results);
            Assert.Equal(1, scanner.LastScanStatistics.Skipped);
            Assert.Equal(0, scanner.LastScanStatistics.Scanned);
        }
        finally { DeleteRoot(root); }
    }

    [Fact]
    public async Task DirectoryScanReportsBoundedStatistics()
    {
        var root = CreateRoot();
        try
        {
            await File.WriteAllTextAsync(Path.Combine(root, "a.txt"), "a");
            await File.WriteAllTextAsync(Path.Combine(root, "b.txt"), "b");
            var scanner = new NexusAvScanner();
            await scanner.ScanAsync(root, CancellationToken.None);
            Assert.Equal(2, scanner.LastScanStatistics.Discovered);
            Assert.Equal(2, scanner.LastScanStatistics.Scanned);
            Assert.Equal(0, scanner.LastScanStatistics.Skipped);
        }
        finally { DeleteRoot(root); }
    }

    private static string CreateRoot()
    {
        var root = Path.Combine(Path.GetTempPath(), "NEXUS-AV-Test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        return root;
    }

    private static void DeleteRoot(string root)
    {
        if (Directory.Exists(root)) Directory.Delete(root, true);
    }
}
