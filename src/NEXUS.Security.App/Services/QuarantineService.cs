using System.Security.Cryptography;
using System.Text.Json;
using NEXUS.Security.Models;

namespace NEXUS.Security.Services;

/// <summary>
/// Local quarantine with content verification. Files are never executed.
/// The original is removed only after the stored copy and manifest are verified.
/// </summary>
public sealed class QuarantineService
{
    private const long MaxQuarantineFileBytes = 512L * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _root;
    private readonly QuarantineTransactionJournal _journal;
    private readonly SecurityActionAuditLog _audit;

    public QuarantineService(string? root = null)
    {
        _root = Path.GetFullPath(root ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NEXUS Security", "Quarantine"));
        Directory.CreateDirectory(_root);
        RejectReparsePoint(_root);
        _journal = new QuarantineTransactionJournal(_root);
        _audit = new SecurityActionAuditLog(Path.Combine(_root, "actions.audit.jsonl"));
    }

    public IReadOnlyList<QuarantineEntry> GetEntries()
    {
        EnsureVaultSafe();
        var entries = new List<QuarantineEntry>();
        foreach (var manifest in Directory.EnumerateFiles(_root, "*.json", SearchOption.TopDirectoryOnly))
        {
            try
            {
                RejectReparsePoint(manifest);
                var entry = JsonSerializer.Deserialize<QuarantineEntry>(File.ReadAllText(manifest));
                if (entry is not null && IsSafeId(entry.Id) &&
                    string.Equals(Path.GetFileName(manifest), entry.Id.ToString("N") + ".json", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(entry.StoredFileName, entry.Id.ToString("N") + ".bin", StringComparison.OrdinalIgnoreCase) &&
                    IsValidHash(entry.Sha256) &&
                    !string.IsNullOrWhiteSpace(entry.OriginalPath) &&
                    entry.SizeBytes >= 0 && entry.SizeBytes <= MaxQuarantineFileBytes &&
                    File.Exists(GetPayloadPath(entry.Id)) &&
                    IsRegularFile(GetPayloadPath(entry.Id)) &&
                    new FileInfo(GetPayloadPath(entry.Id)).Length == entry.SizeBytes)
                    entries.Add(entry);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or
                                       System.Security.SecurityException or NotSupportedException) { }
        }
        return entries.OrderByDescending(x => x.QuarantinedAtUtc).ToArray();
    }

    public QuarantineEntry Quarantine(string sourcePath)
    {
        EnsureVaultSafe();
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePath);
        var source = Path.GetFullPath(sourcePath);
        if (!File.Exists(source)) throw new FileNotFoundException("Исходный файл не найден.", source);
        RejectReparsePoint(source);

        var id = Guid.NewGuid();
        var storedName = id.ToString("N") + ".bin";
        var payloadPath = GetPayloadPath(id);
        var manifestPath = GetManifestPath(id);
        var tempPath = Path.Combine(_root, id.ToString("N") + ".tmp");
        var sourceDirectory = Path.GetDirectoryName(source)
            ?? throw new IOException("Не удалось определить каталог исходного файла.");
        var stagedSource = Path.Combine(sourceDirectory,
            "." + Path.GetFileName(source) + ".nexus-quarantine-" + id.ToString("N") + ".hold");
        var sourceStaged = false;
        var sourceDeleted = false;

        try
        {
            // Persist the recovery path before the same-volume rename so an interrupted
            // operation can be diagnosed without guessing where the original file went.
            _journal.Append(id, "quarantine", "staging-intent", stagedSource);

            // Rename the selected path within its own directory first. This binds the
            // operation to the object actually moved and avoids deleting a replacement
            // file that appears at the original path between hash verification and delete.
            File.Move(source, stagedSource);
            sourceStaged = true;
            _journal.Append(id, "quarantine", "source-staged", source);
            RejectReparsePoint(stagedSource);

            var sourceInfo = new FileInfo(stagedSource);
            if (sourceInfo.Length > MaxQuarantineFileBytes)
                throw new IOException("Файл превышает лимит карантина 512 МиБ.");

            string originalHash;
            using (var input = new FileStream(stagedSource, FileMode.Open, FileAccess.Read, FileShare.Read,
                       128 * 1024, FileOptions.SequentialScan))
                originalHash = Convert.ToHexString(SHA256.HashData(input)).ToLowerInvariant();

            using (var input = new FileStream(stagedSource, FileMode.Open, FileAccess.Read, FileShare.Read,
                       128 * 1024, FileOptions.SequentialScan))
            using (var output = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                       128 * 1024, FileOptions.WriteThrough))
            {
                input.CopyTo(output);
                output.Flush(true);
            }

            if (!string.Equals(HashFile(tempPath), originalHash, StringComparison.Ordinal))
                throw new IOException("Контрольная сумма временной копии не совпала.");
            if (!string.Equals(HashFile(stagedSource), originalHash, StringComparison.Ordinal))
                throw new IOException("Исходный файл изменился во время помещения в карантин.");

            File.Move(tempPath, payloadPath);
            var entry = new QuarantineEntry(id, source, originalHash, new FileInfo(payloadPath).Length,
                DateTimeOffset.UtcNow, storedName);
            WriteManifestAtomically(entry, manifestPath);
            _journal.Append(id, "quarantine", "prepared", source);

            File.Delete(stagedSource);
            sourceStaged = false;
            sourceDeleted = true;
            _journal.Append(id, "quarantine", "source-deleted", source);
            _journal.Append(id, "quarantine", "completed", source);
            TryAudit("quarantine", "completed", source);
            return entry;
        }
        catch
        {
            if (!sourceDeleted)
            {
                TryDelete(manifestPath);
                TryDelete(payloadPath);
                if (sourceStaged && File.Exists(stagedSource) && !File.Exists(source))
                    File.Move(stagedSource, source);
                TryAppendFailure(id, "quarantine", "failed-and-rolled-back", source);
            }
            else
            {
                // The verified payload and manifest remain recoverable if journal
                // finalization fails after the original has already been removed.
                TryAppendFailure(id, "quarantine", "journal-finalization-failed", source);
            }
            throw;
        }
        finally
        {
            TryDelete(tempPath);
        }
    }

    public string Restore(Guid id, string? destinationPath = null)
    {
        EnsureVaultSafe();
        EnsureValidId(id);
        var entry = ReadEntry(id);
        var payload = GetPayloadPath(id);
        if (!File.Exists(payload)) throw new FileNotFoundException("Объект карантина не найден.", payload);
        if (!string.Equals(HashFile(payload), entry.Sha256, StringComparison.Ordinal))
            throw new IOException("Контрольная сумма объекта карантина не совпала. Восстановление заблокировано.");

        var destination = Path.GetFullPath(destinationPath ?? entry.OriginalPath);
        if (Directory.Exists(destination)) throw new IOException("Путь восстановления указывает на каталог.");
        if (File.Exists(destination)) throw new IOException("Файл назначения уже существует. Перезапись запрещена.");
        var directory = Path.GetDirectoryName(destination);
        if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
            throw new DirectoryNotFoundException("Каталог восстановления не существует.");
        RejectReparsePath(directory);

        var temp = Path.Combine(directory, "." + Path.GetFileName(destination) + "." + id.ToString("N") + ".restore");
        try
        {
            using (var input = new FileStream(payload, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                input.CopyTo(output);

            if (!string.Equals(HashFile(temp), entry.Sha256, StringComparison.Ordinal))
                throw new IOException("Контрольная сумма восстановительной копии не совпала.");

            _journal.Append(id, "restore", "prepared", destination);
            File.Move(temp, destination);
            _journal.Append(id, "restore", "destination-created", destination);
            File.Delete(payload);
            File.Delete(GetManifestPath(id));
            _journal.Append(id, "restore", "completed", destination);
            TryAudit("restore", "completed", destination);
            return destination;
        }
        finally { TryDelete(temp); }
    }

    public void DeletePermanently(Guid id)
    {
        EnsureVaultSafe();
        EnsureValidId(id);
        _ = ReadEntry(id);
        _journal.Append(id, "permanent-delete", "prepared", null);
        File.Delete(GetPayloadPath(id));
        _journal.Append(id, "permanent-delete", "payload-deleted", null);
        File.Delete(GetManifestPath(id));
        _journal.Append(id, "permanent-delete", "completed", null);
        TryAudit("permanent-delete", "completed", id.ToString("D"));
    }

    private QuarantineEntry ReadEntry(Guid id)
    {
        EnsureVaultSafe();
        var path = GetManifestPath(id);
        if (!File.Exists(path)) throw new FileNotFoundException("Запись карантина не найдена.", path);
        RejectReparsePoint(path);
        var entry = JsonSerializer.Deserialize<QuarantineEntry>(File.ReadAllText(path))
            ?? throw new InvalidDataException("Повреждён манифест карантина.");
        if (entry.Id != id || !IsValidHash(entry.Sha256) ||
            string.IsNullOrWhiteSpace(entry.OriginalPath) ||
            entry.SizeBytes < 0 || entry.SizeBytes > MaxQuarantineFileBytes ||
            entry.QuarantinedAtUtc == default ||
            !string.Equals(entry.StoredFileName, id.ToString("N") + ".bin", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Манифест карантина не прошёл проверку.");

        var payload = GetPayloadPath(id);
        if (File.Exists(payload))
        {
            RejectReparsePoint(payload);
            if (new FileInfo(payload).Length != entry.SizeBytes)
                throw new InvalidDataException("Размер объекта карантина не совпадает с манифестом.");
        }
        return entry;
    }

    private void WriteManifestAtomically(QuarantineEntry entry, string path)
    {
        EnsureVaultSafe();
        var temp = Path.Combine(_root, entry.Id.ToString("N") + ".json.tmp");
        try
        {
            File.WriteAllText(temp, JsonSerializer.Serialize(entry, JsonOptions));
            File.Move(temp, path);
        }
        finally { TryDelete(temp); }
    }

    private void TryAudit(string action, string outcome, string? target)
    {
        try { _audit.Append(action, outcome, target); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or InvalidDataException) { }
    }

    private void TryAppendFailure(Guid id, string operation, string phase, string? path)
    {
        try { _journal.Append(id, operation, phase, path); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        catch (System.Security.SecurityException) { }
    }

    private void EnsureVaultSafe() => RejectReparsePath(_root);

    private static void RejectReparsePath(string path)
    {
        DirectoryInfo? current = new(Path.GetFullPath(path));
        while (current is not null)
        {
            if ((current.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException($"Путь содержит reparse point: {current.FullName}");
            current = current.Parent;
        }
    }

    private static bool IsRegularFile(string path)
    {
        try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        { return false; }
    }

    private string GetPayloadPath(Guid id) => Path.Combine(_root, id.ToString("N") + ".bin");
    private string GetManifestPath(Guid id) => Path.Combine(_root, id.ToString("N") + ".json");

    private static string HashFile(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    private static void RejectReparsePoint(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Операции с reparse point запрещены.");
    }

    private static bool IsValidHash(string? value) =>
        value is { Length: 64 } && value.All(Uri.IsHexDigit);

    private static bool IsSafeId(Guid id) => id != Guid.Empty;
    private static void EnsureValidId(Guid id)
    {
        if (!IsSafeId(id)) throw new ArgumentException("Некорректный идентификатор карантина.", nameof(id));
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
