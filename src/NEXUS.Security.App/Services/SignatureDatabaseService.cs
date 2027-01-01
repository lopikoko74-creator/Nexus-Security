using System.Security.Cryptography;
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
            var database = ReadAndValidate(DatabasePath);
            return new(true, database.Sha256.Count,
                $"База корректна. Сигнатур: {database.Sha256.Count}.", database.UpdatedUtc);
        }
        catch (Exception ex) when (IsDatabaseException(ex))
        {
            return new(false, 0, $"База недоступна или повреждена: {ex.Message}", null);
        }
    }

    public SignatureDatabaseStatus InstallFromFile(string sourcePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePath);
        var source = Path.GetFullPath(sourcePath);
        if (!File.Exists(source)) throw new FileNotFoundException("Файл базы сигнатур не найден.", source);
        _ = ReadAndValidate(source);

        Directory.CreateDirectory(_directory);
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
        if (!File.Exists(BackupPath))
            throw new FileNotFoundException("Резервная копия базы не найдена.", BackupPath);
        var backup = ReadAndValidate(BackupPath);
        Directory.CreateDirectory(_directory);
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
    }
}

public sealed record SignatureDatabaseStatus(
    bool IsValid, int SignatureCount, string Message, DateTimeOffset? UpdatedUtc);
