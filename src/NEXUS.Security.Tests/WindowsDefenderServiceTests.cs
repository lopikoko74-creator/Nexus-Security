using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class WindowsDefenderServiceTests
{
    [Fact]
    public void ParsesEnabledDefenderStatus()
    {
        var status = WindowsDefenderService.ParseStatusJson("""
            {
              "AMServiceEnabled": true,
              "AntivirusEnabled": true,
              "RealTimeProtectionEnabled": true,
              "AntivirusSignatureLastUpdated": "2026-12-31T12:30:00Z",
              "QuickScanAge": 1,
              "FullScanAge": 7
            }
            """);

        Assert.True(status.IsAvailable);
        Assert.True(status.IsAntivirusEnabled);
        Assert.True(status.IsRealTimeProtectionEnabled);
        Assert.Equal(1, status.QuickScanAgeDays);
        Assert.Equal(7, status.FullScanAgeDays);
        Assert.NotNull(status.SignaturesUpdatedUtc);
    }

    [Fact]
    public void DoesNotTreatDisabledDefenderAsActive()
    {
        var status = WindowsDefenderService.ParseStatusJson("""
            {
              "AMServiceEnabled": true,
              "AntivirusEnabled": false,
              "RealTimeProtectionEnabled": false
            }
            """);

        Assert.True(status.IsAvailable);
        Assert.False(status.IsAntivirusEnabled);
        Assert.False(status.IsRealTimeProtectionEnabled);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-json")]
    [InlineData("[]")]
    [InlineData("null")]
    public void RejectsMalformedStatus(string json)
    {
        var status = WindowsDefenderService.ParseStatusJson(json);
        Assert.False(status.IsAvailable);
        Assert.False(status.IsAntivirusEnabled);
    }
}
