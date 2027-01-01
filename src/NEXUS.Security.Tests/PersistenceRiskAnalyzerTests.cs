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
    public void FlagsEncodedCommandAndUserWritableStartupEntries()
    {
        var analyzer = new PersistenceRiskAnalyzer();
        var findings = analyzer.AnalyzeStartup(
        [
            new StartupEntry("Updater", @"powershell.exe -EncodedCommand SQBFAFgA", "HKCU Run", false),
            new StartupEntry("Helper", @"C:\Users\Public\helper.exe", "Startup folder", false)
        ]);
        Assert.Equal(2, findings.Count);
        Assert.Contains(findings, x => x.Risk == "Высокий приоритет проверки");
        Assert.Contains(findings, x => x.Evidence.Contains("пользовательском", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void FlagsDualUseToolInStartupButKeepsItAsReviewOnly()
    {
        var analyzer = new PersistenceRiskAnalyzer();
        var findings = analyzer.AnalyzeStartup(
            [new StartupEntry("Script", @"wscript.exe C:\ProgramData\vendor\start.js", "HKLM Run", true)]);
        var finding = Assert.Single(findings);
        Assert.Equal("Требует проверки", finding.Risk);
        Assert.Contains("dual-use", finding.Evidence);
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
