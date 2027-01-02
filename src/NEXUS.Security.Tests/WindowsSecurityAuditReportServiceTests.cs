using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class WindowsSecurityAuditReportServiceTests
{
    [Fact]
    public void WritesLocalJsonReport()
    {
        var root = Path.Combine(Path.GetTempPath(), "NEXUS-Audit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var path = Path.Combine(root, "audit.json");
            var persistence = new WindowsPersistenceSnapshot(
                [new ScheduledTaskEntry("TaskA", "\\", "Ready", null, null, "task.exe")],
                Array.Empty<WindowsServiceEntry>(),
                Array.Empty<WindowsDriverEntry>(),
                DateTimeOffset.UtcNow,
                Array.Empty<string>());
            var startup = new[] { new StartupEntry("Updater", "C:\\Program Files\\Vendor\\updater.exe", "Автозагрузка пользователя", false) };
            var saved = new WindowsSecurityAuditReportService().Save(
                path, persistence, null,
                [new PersistenceFinding("Задача", "TaskA", "Требует проверки", "Test", "task.exe")], startup,
                ["Access denied"]);

            Assert.Equal(path, saved);
            Assert.True(File.Exists(path));
            var json = File.ReadAllText(path);
            Assert.Contains("NEXUS Security", json);
            Assert.Contains("TaskA", json);
            Assert.Contains("StartupEntries", json);
            Assert.Contains("updater.exe", json);
            Assert.Contains("StartupWarnings", json);
            Assert.Contains("Access denied", json);
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }

    [Fact]
    public void ReplacesExistingReportWithoutLeavingTemporaryFiles()
    {
        var root = Path.Combine(Path.GetTempPath(), "NEXUS-Audit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var path = Path.Combine(root, "audit.json");
            File.WriteAllText(path, "old");
            new WindowsSecurityAuditReportService().Save(path, null, null, null);
            Assert.Contains("NEXUS Security", File.ReadAllText(path));
            Assert.Empty(Directory.GetFiles(root, "*.tmp"));
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }
}
