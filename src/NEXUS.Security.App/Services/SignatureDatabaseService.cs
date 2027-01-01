using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace NEXUS.Security.Services;

/// <summary>
/// Validates and atomically installs a local SHA-256 signature database.
/// Imported databases are NOT authenticated by this service; only their structure is validated.
/// </summary>
public sealed class SignatureDatabaseService
{
    public const int CurrentSchemaVersion = 1;
    public const int MaxSignatures = 100_000;
    public const long MaxDatabaseBytes = 5L * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true
    };

    private readonly string _directory;
    public string DatabasePath => Path.Combine(_directory, "signatures.json");
    public string BackupPath => DatabasePath + ".bak";

    public SignatureDatabaseService(string? directory = null)
    {
        _directory = directory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NEXUS Security", "ThreatDatabase");
    }

    public SignatureDatabaseStatus GetStatus()
    {
        if (!File.Exists(DatabasePath))
            return new(false, 0, "Локальная база не установлена.", null);
        try
        {
            EnsureStorageDirectory();
            var database = ReadAndValidate(DatabasePath);
            return new(true, database.Sha256.Count,
                $"База корректна. Сигнатур: {database.Sha256.Count}.", database.UpdatedUtc);
        }
        catch (Exception ex) when (IsDatabaseException(ex))
        {
            return new(false, 0, $"База недоступна или повреждена: {ex.Message}", null);
        }
    }


    /// <summary>Installs an NXSP package after RSA-PSS/SHA-256 verification against a caller-pinned public key.</summary>
    public SignatureDatabaseStatus InstallSignedPackage(string packagePath, string pinnedPublicKeyPem, string expectedKeyId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packagePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(pinnedPublicKeyPem);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedKeyId);
        var package = Path.GetFullPath(packagePath);
        if (!File.Exists(package)) throw new FileNotFoundException("Пакет обновления не найден.", package);
        if ((File.GetAttributes(package) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Пакет обновления не должен быть reparse point.");
        var info = new FileInfo(package);
        if (info.Length <= 0 || info.Length > 7L * 1024 * 1024)
            throw new InvalidDataException("Размер подписанного пакета превышает допустимый лимит.");

        using var envelope = JsonDocument.Parse(File.ReadAllBytes(package));
        var root = envelope.RootElement;
        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("schemaVersion", out var schema) || !schema.TryGetInt32(out var schemaVersion) || schemaVersion != 1 ||
            !root.TryGetProperty("keyId", out var keyIdElement) || keyIdElement.ValueKind != JsonValueKind.String ||
            !string.Equals(keyIdElement.GetString(), expectedKeyId, StringComparison.Ordinal) ||
            !root.TryGetProperty("payloadBase64", out var payloadElement) || payloadElement.ValueKind != JsonValueKind.String ||
            !root.TryGetProperty("signatureBase64", out var signatureElement) || signatureElement.ValueKind != JsonValueKind.String)
            throw new InvalidDataException("Формат подписанного пакета или идентификатор ключа не прошёл проверку.");

        byte[] payload;
        byte[] signature;
        try
        {
            payload = Convert.FromBase64String(payloadElement.GetString()!);
            signature = Convert.FromBase64String(signatureElement.GetString()!);
        }
        catch (FormatException ex) { throw new InvalidDataException("Некорректное Base64-поле подписанного пакета.", ex); }
        if (payload.Length == 0 || payload.Length > MaxDatabaseBytes)
            throw new InvalidDataException("Размер подписанной базы превышает допустимый лимит.");

        using (var rsa = RSA.Create())
        {
            try { rsa.ImportFromPem(pinnedPublicKeyPem); }
            catch (CryptographicException ex) { throw new InvalidDataException("Закреплённый публичный ключ некорректен.", ex); }
            if (rsa.KeySize < 2048) throw new InvalidDataException("Размер RSA-ключа должен быть не менее 2048 бит.");
            if (!rsa.VerifyData(payload, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
                throw new CryptographicException("Подпись пакета не прошла проверку. Установка отменена.");
        }

        var payloadText = Encoding.UTF8.GetString(payload);
        var payloadDoc = JsonSerializer.Deserialize<DatabaseDocument>(payloadText, JsonOptions)
            ?? throw new InvalidDataException("Подписанная база пуста.");
        if (payloadDoc.DatabaseVersion <= 0)
            throw new InvalidDataException("Подписанная база должна содержать положительную databaseVersion.");
        EnsureStorageDirectory();
        var installedVersion = File.Exists(DatabasePath) ? ReadAndValidate(DatabasePath).DatabaseVersion : 0;
        if (payloadDoc.DatabaseVersion <= installedVersion)
            throw new InvalidDataException($"Отклонено обновление версии {payloadDoc.DatabaseVersion}: установленная версия {installedVersion} или новее.");

        var temp = Path.Combine(_directory, $".signed-{Guid.NewGuid():N}.tmp");
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                output.Write(payload);
                output.Flush(true);
            }
            var imported = ReadAndValidate(temp);
            if (File.Exists(DatabasePath))
                File.Replace(temp, DatabasePath, BackupPath, true);
            else
                File.Move(temp, DatabasePath);
            return new(true, imported.Sha256.Count,
                $"Подписанная база версии {imported.DatabaseVersion} установлена; RSA-PSS/SHA-256 проверка пройдена.", imported.UpdatedUtc);
        }
        finally { TryDelete(temp); }
    }

    public SignatureDatabaseStatus InstallFromFile(string sourcePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePath);
        var source = Path.GetFullPath(sourcePath);
        if (!File.Exists(source)) throw new FileNotFoundException("Файл базы сигнатур не найден.", source);
        if ((File.GetAttributes(source) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Файл базы сигнатур не должен быть reparse point.");
        EnsureStorageDirectory();
        var manualDocument = ReadAndValidate(source);
        if (File.Exists(DatabasePath) && ReadAndValidate(DatabasePath).DatabaseVersion > 0)
            throw new InvalidDataException("Неподписанный ручной импорт не может заменить установленную подписанную базу.");
        if (manualDocument.DatabaseVersion != 0)
            throw new InvalidDataException("Ручной импорт не может назначать версию доверенного подписанного обновления.");

        var temp = Path.Combine(_directory, $".signatures-{Guid.NewGuid():N}.tmp");
        try
        {
            using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                input.CopyTo(output);
                output.Flush(true);
            }

            var imported = ReadAndValidate(temp);
            if (File.Exists(DatabasePath))
                File.Replace(temp, DatabasePath, BackupPath, true);
            else
                File.Move(temp, DatabasePath);

            return new(true, imported.Sha256.Count,
                $"База установлена. Сигнатур: {imported.Sha256.Count}. Источник не аутентифицирован.", imported.UpdatedUtc);
        }
        finally
        {
            if (File.Exists(temp)) File.Delete(temp);
        }
    }

    public SignatureDatabaseStatus RestoreBackup()
    {
        EnsureStorageDirectory();
        if (!File.Exists(BackupPath))
            throw new FileNotFoundException("Резервная копия базы не найдена.", BackupPath);
        var backup = ReadAndValidate(BackupPath);
        var currentVersion = File.Exists(DatabasePath) ? ReadAndValidate(DatabasePath).DatabaseVersion : 0;
        if (currentVersion > 0)
            throw new InvalidDataException("Восстановление неподписанного backup заблокировано после установки подписанной базы. Требуется новый подписанный пакет.");
        var temp = Path.Combine(_directory, $".restore-{Guid.NewGuid():N}.tmp");
        try
        {
            File.Copy(BackupPath, temp, false);
            _ = ReadAndValidate(temp);
            if (File.Exists(DatabasePath))
            {
                var rollback = DatabasePath + ".pre-rollback";
                File.Replace(temp, DatabasePath, rollback, true);
                TryDelete(rollback);
            }
            else File.Move(temp, DatabasePath);

            return new(true, backup.Sha256.Count,
                $"Резервная база восстановлена. Сигнатур: {backup.Sha256.Count}.", backup.UpdatedUtc);
        }
        finally
        {
            TryDelete(temp);
        }
    }

    public IReadOnlyDictionary<string, string> LoadSignatures(string? fallbackPath = null)
    {
        if (Directory.Exists(_directory)) EnsureStorageDirectory();
        if (File.Exists(DatabasePath))
            return new Dictionary<string, string>(ReadAndValidate(DatabasePath).Sha256, StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(fallbackPath) && File.Exists(fallbackPath))
            return new Dictionary<string, string>(ReadAndValidate(fallbackPath).Sha256, StringComparer.OrdinalIgnoreCase);
        return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    }

    private static DatabaseDocument ReadAndValidate(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new FileNotFoundException("Файл базы не найден.", path);
        if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Файл базы сигнатур не должен быть reparse point.");
        if (info.Length <= 0 || info.Length > MaxDatabaseBytes)
            throw new InvalidDataException($"Размер базы должен быть от 1 байта до {MaxDatabaseBytes} байт.");

        var json = File.ReadAllText(path);
        var document = JsonSerializer.Deserialize<DatabaseDocument>(json, JsonOptions)
            ?? throw new InvalidDataException("Пустой документ базы.");
        if (document.SchemaVersion != CurrentSchemaVersion)
            throw new InvalidDataException($"Неподдерживаемая версия схемы: {document.SchemaVersion}.");
        if (document.Sha256 is null || document.Sha256.Count > MaxSignatures)
            throw new InvalidDataException("Отсутствует список SHA-256 или превышен лимит записей.");

        var normalized = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in document.Sha256)
        {
            if (item.Key.Length != 64 || !item.Key.All(Uri.IsHexDigit))
                throw new InvalidDataException("Обнаружен некорректный SHA-256 ключ.");
            if (string.IsNullOrWhiteSpace(item.Value) || item.Value.Length > 200 ||
                item.Value.Any(char.IsControl))
                throw new InvalidDataException("Описание сигнатуры пустое, слишком длинное или содержит управляющие символы.");
            if (!normalized.TryAdd(item.Key, item.Value))
                throw new InvalidDataException("Обнаружены повторяющиеся SHA-256 ключи без учёта регистра.");
        }
        document.Sha256 = normalized;
        return document;
    }

    private void EnsureStorageDirectory()
    {
        var fullDirectory = Path.GetFullPath(_directory);
        Directory.CreateDirectory(fullDirectory);
        DirectoryInfo? current = new DirectoryInfo(fullDirectory);
        while (current is not null)
        {
            if ((current.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException($"Каталог базы сигнатур содержит reparse point: {current.FullName}");
            current = current.Parent;
        }
    }

    private static bool IsDatabaseException(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or JsonException or ArgumentException or
            InvalidDataException or NotSupportedException;

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private sealed class DatabaseDocument
    {
        public int SchemaVersion { get; set; }
        public Dictionary<string, string> Sha256 { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public DateTimeOffset? UpdatedUtc { get; set; }
        public int DatabaseVersion { get; set; }
    }
}

public sealed record SignatureDatabaseStatus(
    bool IsValid, int SignatureCount, string Message, DateTimeOffset? UpdatedUtc);
