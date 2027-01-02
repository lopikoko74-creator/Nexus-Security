using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class SecurityActionAuditLogTests
{
    [Fact]
    public void AppendAndReadAll_PreservesOrderedHashChain()
    {
        var root = Path.Combine(Path.GetTempPath(), "NEXUS-Audit-" + Guid.NewGuid().ToString("N"));
        var path = Path.Combine(root, "actions.jsonl");
        try
        {
            var log = new SecurityActionAuditLog(path);
            log.Append("quarantine", "completed", "sample.exe");
            log.Append("defender-scan", "completed");
            var entries = log.ReadAll();
            Assert.Equal(2, entries.Count);
            Assert.Equal(entries[0].Hash, entries[1].PreviousHash);
        }
        finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
    }

    [Fact]
    public void ReadAll_RejectsModifiedEntry()
    {
        var root = Path.Combine(Path.GetTempPath(), "NEXUS-Audit-" + Guid.NewGuid().ToString("N"));
        var path = Path.Combine(root, "actions.jsonl");
        try
        {
            var log = new SecurityActionAuditLog(path);
            log.Append("scan", "completed");
            var content = File.ReadAllText(path).Replace("completed", "tampered");
            File.WriteAllText(path, content);
            Assert.Throws<InvalidDataException>(() => log.ReadAll());
        }
        finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
    }
}
