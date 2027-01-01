using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class SignatureDatabaseServiceTests
{
    [Fact]
    public void LoadsValidDatabaseCaseInsensitively()
    {
        var root = CreateRoot();
        try
        {
            var source = WriteDatabase(root, new string('A', 64), "Test family");
            var service = new SignatureDatabaseService(Path.Combine(root, "store"));
            var result = service.InstallFromFile(source);
            Assert.True(result.IsValid);
            Assert.Equal(1, result.SignatureCount);
            Assert.True(service.LoadSignatures().ContainsKey(new string('a', 64)));
        }
        finally { DeleteRoot(root); }
    }

    [Fact]
    public void RejectsInvalidHashWithoutChangingInstalledDatabase()
    {
        var root = CreateRoot();
        try
        {
            var store = Path.Combine(root, "store");
            var service = new SignatureDatabaseService(store);
            var valid = WriteDatabase(root, new string('b', 64), "Known test");
            service.InstallFromFile(valid);
            var before = File.ReadAllText(service.DatabasePath);
            var invalid = Path.Combine(root, "invalid.json");
            File.WriteAllText(invalid, """{"schemaVersion":1,"sha256":{"not-a-hash":"bad"}}""");

            Assert.Throws<InvalidDataException>(() => service.InstallFromFile(invalid));
            Assert.Equal(before, File.ReadAllText(service.DatabasePath));
        }
        finally { DeleteRoot(root); }
    }

    [Fact]
    public void KeepsPreviousDatabaseAsBackupAndCanRestoreIt()
    {
        var root = CreateRoot();
        try
        {
            var service = new SignatureDatabaseService(Path.Combine(root, "store"));
            var first = WriteDatabase(root, new string('c', 64), "First");
            var second = WriteDatabase(root, new string('d', 64), "Second");
            service.InstallFromFile(first);
            service.InstallFromFile(second);

            Assert.True(File.Exists(service.BackupPath));
            Assert.Contains(new string('d', 64), service.LoadSignatures().Keys);
            var restored = service.RestoreBackup();

            Assert.True(restored.IsValid);
            Assert.Contains(new string('c', 64), service.LoadSignatures().Keys);
        }
        finally { DeleteRoot(root); }
    }

    [Fact]
    public void RejectsUnsupportedSchemaAndOversizedInput()
    {
        var root = CreateRoot();
        try
        {
            var service = new SignatureDatabaseService(Path.Combine(root, "store"));
            var unsupported = Path.Combine(root, "unsupported.json");
            File.WriteAllText(unsupported, """{"schemaVersion":2,"sha256":{}}""");
            Assert.Throws<InvalidDataException>(() => service.InstallFromFile(unsupported));

            var oversized = Path.Combine(root, "oversized.json");
            using (var stream = new FileStream(oversized, FileMode.CreateNew))
                stream.SetLength(SignatureDatabaseService.MaxDatabaseBytes + 1);
            Assert.Throws<InvalidDataException>(() => service.InstallFromFile(oversized));
        }
        finally { DeleteRoot(root); }
    }

    [Fact]
    public void RejectsEmptyOrControlCharacterDescriptions()
    {
        var root = CreateRoot();
        try
        {
            var service = new SignatureDatabaseService(Path.Combine(root, "store"));
            var invalid = Path.Combine(root, "invalid.json");
            File.WriteAllText(invalid, JsonSerializer.Serialize(new { schemaVersion = 1, sha256 = new Dictionary<string, string> { [new string('e', 64)] = "bad\nname" } }));
            Assert.Throws<InvalidDataException>(() => service.InstallFromFile(invalid));
        }
        finally { DeleteRoot(root); }
    }

    [Fact]
    public void SignedPackage_InstallsOnlyAfterValidRsaPssSignature()
    {
        var root = CreateRoot();
        using var rsa = RSA.Create(2048);
        try
        {
            var payload = JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion = 1, databaseVersion = 1, updatedUtc = "2027-01-01T00:00:00Z", sha256 = new Dictionary<string, string> { [new string('f', 64)] = "Signed test" } });
            var signature = rsa.SignData(payload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            var package = Path.Combine(root, "signed.nxsp");
            File.WriteAllText(package, JsonSerializer.Serialize(new { schemaVersion = 1, keyId = "test-key", payloadBase64 = Convert.ToBase64String(payload), signatureBase64 = Convert.ToBase64String(signature) }));
            var service = new SignatureDatabaseService(Path.Combine(root, "store"));
            var result = service.InstallSignedPackage(package, rsa.ExportSubjectPublicKeyInfoPem(), "test-key");
            Assert.True(result.IsValid);
            Assert.Contains(new string('f', 64), service.LoadSignatures().Keys);
        }
        finally { DeleteRoot(root); }
    }

    [Fact]
    public void SignedPackage_RejectsWrongKeyAndVersionRollback()
    {
        var root = CreateRoot();
        using var trusted = RSA.Create(2048);
        using var attacker = RSA.Create(2048);
        try
        {
            var service = new SignatureDatabaseService(Path.Combine(root, "store"));
            string MakePackage(int version, RSA signer, string hash)
            {
                var payload = JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion = 1, databaseVersion = version, sha256 = new Dictionary<string, string> { [hash] = "Signed" } });
                var signature = signer.SignData(payload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                var path = Path.Combine(root, Guid.NewGuid().ToString("N") + ".nxsp");
                File.WriteAllText(path, JsonSerializer.Serialize(new { schemaVersion = 1, keyId = "pinned", payloadBase64 = Convert.ToBase64String(payload), signatureBase64 = Convert.ToBase64String(signature) }));
                return path;
            }
            var forged = MakePackage(1, attacker, new string('a',64));
            Assert.Throws<CryptographicException>(() => service.InstallSignedPackage(forged, trusted.ExportSubjectPublicKeyInfoPem(), "pinned"));
            var first = MakePackage(2, trusted, new string('b',64));
            Assert.True(service.InstallSignedPackage(first, trusted.ExportSubjectPublicKeyInfoPem(), "pinned").IsValid);
            var rollback = MakePackage(2, trusted, new string('c',64));
            Assert.Throws<InvalidDataException>(() => service.InstallSignedPackage(rollback, trusted.ExportSubjectPublicKeyInfoPem(), "pinned"));
            Assert.Contains(new string('b',64), service.LoadSignatures().Keys);
        }
        finally { DeleteRoot(root); }
    }

    [Fact]
    public void ManualImportAndBackupRestore_CannotDowngradeSignedDatabase()
    {
        var root = CreateRoot();
        using var rsa = RSA.Create(2048);
        try
        {
            var service = new SignatureDatabaseService(Path.Combine(root, "store"));
            var payload = JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion = 1, databaseVersion = 5, sha256 = new Dictionary<string, string> { [new string('1', 64)] = "Signed" } });
            var signature = rsa.SignData(payload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            var package = Path.Combine(root, "v5.nxsp");
            File.WriteAllText(package, JsonSerializer.Serialize(new { schemaVersion = 1, keyId = "key", payloadBase64 = Convert.ToBase64String(payload), signatureBase64 = Convert.ToBase64String(signature) }));
            service.InstallSignedPackage(package, rsa.ExportSubjectPublicKeyInfoPem(), "key");
            var unsigned = WriteDatabase(root, new string('2',64), "Unsigned");
            Assert.Throws<InvalidDataException>(() => service.InstallFromFile(unsigned));

            var nextPayload = JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion = 1, databaseVersion = 6, sha256 = new Dictionary<string, string> { [new string('3', 64)] = "Signed newer" } });
            var nextSignature = rsa.SignData(nextPayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            var nextPackage = Path.Combine(root, "v6.nxsp");
            File.WriteAllText(nextPackage, JsonSerializer.Serialize(new { schemaVersion = 1, keyId = "key", payloadBase64 = Convert.ToBase64String(nextPayload), signatureBase64 = Convert.ToBase64String(nextSignature) }));
            service.InstallSignedPackage(nextPackage, rsa.ExportSubjectPublicKeyInfoPem(), "key");
            Assert.Throws<InvalidDataException>(() => service.RestoreBackup());
            Assert.Contains(new string('3',64), service.LoadSignatures().Keys);
        }
        finally { DeleteRoot(root); }
    }

    private static string WriteDatabase(string root, string hash, string label)
    {
        var path = Path.Combine(root, Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, JsonSerializer.Serialize(new { schemaVersion = 1, updatedUtc = "2027-01-01T00:00:00Z", sha256 = new Dictionary<string, string> { [hash] = label } }));
        return path;
    }

    private static string CreateRoot()
    {
        var root = Path.Combine(Path.GetTempPath(), "NEXUS-SignatureDb-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        return root;
    }

    private static void DeleteRoot(string root)
    {
        if (Directory.Exists(root)) Directory.Delete(root, true);
    }
}
