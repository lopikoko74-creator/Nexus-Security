using System.Security.Cryptography;
using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class QuarantineServiceTests
{
    [Fact]
    public void QuarantineAndRestore_PreservesBytesAndHash()
    {
        var root = CreateTempDirectory();
        var vault = Path.Combine(root, "vault");
        var source = Path.Combine(root, "sample.bin");
        var bytes = Enumerable.Range(0, 4096).Select(x => (byte)(x % 251)).ToArray();
        File.WriteAllBytes(source, bytes);
        try
        {
            var service = new QuarantineService(vault);
            var entry = service.Quarantine(source);
            Assert.False(File.Exists(source));
            Assert.Single(service.GetEntries());
            Assert.Equal(Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(), entry.Sha256);

            var restored = service.Restore(entry.Id);
            Assert.Equal(source, restored);
            Assert.Equal(bytes, File.ReadAllBytes(restored));
            Assert.Empty(service.GetEntries());
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void Restore_DoesNotOverwriteExistingDestination()
    {
        var root = CreateTempDirectory();
        var source = Path.Combine(root, "source.bin");
        var destination = Path.Combine(root, "destination.bin");
        File.WriteAllText(source, "original");
        File.WriteAllText(destination, "keep");
        try
        {
            var service = new QuarantineService(Path.Combine(root, "vault"));
            var entry = service.Quarantine(source);
            Assert.Throws<IOException>(() => service.Restore(entry.Id, destination));
            Assert.Equal("keep", File.ReadAllText(destination));
            Assert.Single(service.GetEntries());
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void Restore_BlocksTamperedQuarantinePayload()
    {
        var root = CreateTempDirectory();
        var source = Path.Combine(root, "source.bin");
        var vault = Path.Combine(root, "vault");
        File.WriteAllText(source, "original");
        try
        {
            var service = new QuarantineService(vault);
            var entry = service.Quarantine(source);
            File.WriteAllText(Path.Combine(vault, entry.StoredFileName), "tampered");
            Assert.Throws<IOException>(() => service.Restore(entry.Id));
            Assert.False(File.Exists(source));
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void QuarantineAndRestore_WritesDurableTransactionPhases()
    {
        var root = CreateTempDirectory();
        var source = Path.Combine(root, "source.bin");
        var vault = Path.Combine(root, "vault");
        File.WriteAllText(source, "journal-test");
        try
        {
            var service = new QuarantineService(vault);
            var entry = service.Quarantine(source);
            var restored = service.Restore(entry.Id);
            var journal = File.ReadAllLines(Path.Combine(vault, "transactions.jsonl"));
            Assert.Contains(journal, line => line.Contains("quarantine") && line.Contains("prepared"));
            Assert.Contains(journal, line => line.Contains("quarantine") && line.Contains("completed"));
            Assert.Contains(journal, line => line.Contains("restore") && line.Contains("completed"));
            Assert.Equal("journal-test", File.ReadAllText(restored));
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void QuarantineJournal_CorruptionBlocksFurtherDestructiveOperations()
    {
        var root = CreateTempDirectory();
        var vault = Path.Combine(root, "vault");
        var source = Path.Combine(root, "source.bin");
        Directory.CreateDirectory(vault);
        File.WriteAllText(Path.Combine(vault, "transactions.jsonl"), "{broken-json}" + Environment.NewLine);
        File.WriteAllText(source, "must-remain");
        try
        {
            var service = new QuarantineService(vault);
            Assert.Throws<InvalidDataException>(() => service.Quarantine(source));
            Assert.Equal("must-remain", File.ReadAllText(source));
            Assert.Empty(service.GetEntries());
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void DeletePermanently_RemovesPayloadAndManifest()
    {
        var root = CreateTempDirectory();
        var source = Path.Combine(root, "source.bin");
        File.WriteAllText(source, "sample");
        try
        {
            var service = new QuarantineService(Path.Combine(root, "vault"));
            var entry = service.Quarantine(source);
            service.DeletePermanently(entry.Id);
            Assert.Empty(service.GetEntries());
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void GetEntries_IgnoresManifestWithNullHashAndInvalidMetadata()
    {
        var root = CreateTempDirectory();
        var vault = Path.Combine(root, "vault");
        Directory.CreateDirectory(vault);
        var id = Guid.NewGuid();
        File.WriteAllText(Path.Combine(vault, id.ToString("N") + ".json"),
            System.Text.Json.JsonSerializer.Serialize(new
            {
                Id = id,
                OriginalPath = "",
                Sha256 = (string?)null,
                SizeBytes = -1,
                QuarantinedAtUtc = DateTimeOffset.MinValue,
                StoredFileName = "wrong.bin"
            }));
        try
        {
            var service = new QuarantineService(vault);
            Assert.Empty(service.GetEntries());
            Assert.Throws<InvalidDataException>(() => service.Restore(id));
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void GetEntries_IgnoresPayloadWithUnexpectedLength()
    {
        var root = CreateTempDirectory();
        var source = Path.Combine(root, "source.bin");
        var vault = Path.Combine(root, "vault");
        File.WriteAllText(source, "original");
        try
        {
            var service = new QuarantineService(vault);
            var entry = service.Quarantine(source);
            File.AppendAllText(Path.Combine(vault, entry.StoredFileName), "tampered");
            Assert.Empty(service.GetEntries());
            Assert.Throws<InvalidDataException>(() => service.Restore(entry.Id));
        }
        finally { Directory.Delete(root, true); }
    }

    private static string CreateTempDirectory()
    {
        var path = Path.Combine(Path.GetTempPath(), "NEXUS-Quarantine-Test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }
}
