using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class PersistenceRiskAnalyzerTests
{
    [Fact]
    public void FlagsEncodedPowerShellTaskForReview()
    {
        var analyzer = new PersistenceRiskAnalyzer();
        var findings = analyzer.Analyze(
            [new ScheduledTaskEntry("OddTask", "\\", "Ready", null, null, "powershell.exe -EncodedCommand SQBFAFgA")],
            Array.Empty<WindowsServiceEntry>(),
            Array.Empty<WindowsDriverEntry>());

        Assert.Contains(findings, x => x.Evidence.Contains("EncodedCommand", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void FlagsUserWritableServicePathWithoutCallingItMalware()
    {
        var analyzer = new PersistenceRiskAnalyzer();
        var findings = analyzer.Analyze(
            Array.Empty<ScheduledTaskEntry>(),
            [new WindowsServiceEntry("OddSvc", "Odd Service", "Running", "Auto", "LocalSystem",
                @"C:\Users\Public\odd.exe", 10)],
            Array.Empty<WindowsDriverEntry>());

        var finding = Assert.Single(findings);
        Assert.Equal("Требует проверки", finding.Risk);
        Assert.Contains("пользовательском", finding.Evidence);
    }

    [Fact]
    public void DoesNotFlagOrdinarySystemPaths()
    {
        var analyzer = new PersistenceRiskAnalyzer();
        var findings = analyzer.Analyze(
            [new ScheduledTaskEntry("WindowsUpdate", "\\Microsoft\\Windows\\", "Ready", "Microsoft", null,
                @"C:\Windows\System32\UsoClient.exe StartScan")],
            [new WindowsServiceEntry("WinDefend", "Microsoft Defender", "Running", "Auto", "LocalSystem",
                @"C:\ProgramData\Microsoft\Windows Defender\platform\MsMpEng.exe", 100)],
            Array.Empty<WindowsDriverEntry>());

        Assert.Empty(findings);
    }
}
