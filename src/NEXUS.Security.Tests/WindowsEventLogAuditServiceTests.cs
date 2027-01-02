using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class WindowsEventLogAuditServiceTests
{
    [Fact]
    public void ParsesAndSortsEvents()
    {
        var snapshot = WindowsEventLogAuditService.ParseJson("""
            {
              "Events": [
                { "TimeCreated": "2026-12-30T10:00:00Z", "LogName": "System", "EventId": 7045, "Level": "Information", "Provider": "Service Control Manager", "UserId": null, "Message": "Service installed" },
                { "TimeCreated": "2026-12-31T10:00:00Z", "LogName": "Security", "EventId": 4625, "Level": "Information", "Provider": "Microsoft-Windows-Security-Auditing", "UserId": "S-1-5-18", "Message": "Failed logon" }
              ]
            }
            """);

        Assert.Equal(2, snapshot.Events.Count);
        Assert.Equal(4625, snapshot.Events[0].EventId);
        Assert.Equal("Security", snapshot.Events[0].LogName);
        Assert.Equal("Failed logon", snapshot.Events[0].Message);
    }

    [Fact]
    public void AcceptsEmptyEventList()
    {
        var snapshot = WindowsEventLogAuditService.ParseJson("""{"Events":[]}""");
        Assert.Empty(snapshot.Events);
        Assert.Equal(7, snapshot.LookbackDays);
    }

    [Fact]
    public void PreservesWarningsWhenSecurityLogIsUnavailable()
    {
        var snapshot = WindowsEventLogAuditService.ParseJson(
            """{"Events":[],"Warnings":["Не удалось прочитать Security: Access denied"]}""");
        Assert.Contains(snapshot.Warnings, x => x.Contains("Security", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void TruncatesOversizedEventMessages()
    {
        var message = new string('x', 2000);
        var json = System.Text.Json.JsonSerializer.Serialize(new
        {
            Events = new[] { new { Message = message, LogName = "Application", EventId = 1000 } }
        });
        var snapshot = WindowsEventLogAuditService.ParseJson(json);
        Assert.Equal(WindowsEventLogAuditService.MaxMessageLength + " [обрезано]".Length, snapshot.Events[0].Message.Length);
    }
}
