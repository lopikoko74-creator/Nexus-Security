using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace NEXUS.Security.Services;

/// <summary>Local append-only hash-chained log. Not a digital signature or trust anchor.</summary>
public sealed class SecurityActionAuditLog
{
    public const long MaxLogBytes = 16L * 1024 * 1024;
    public const int MaxEntries = 100_000;
    private readonly string _root;
    private readonly string _path;
    private readonly object _gate = new();

    public SecurityActionAuditLog(string? path = null)
    {
        _path = Path.GetFullPath(path ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NEXUS Security", "Audit", "actions.jsonl"));
        _root = Path.GetDirectoryName(_path) ?? throw new ArgumentException("Не удалось определить каталог журнала.", nameof(path));
        Directory.CreateDirectory(_root);
        EnsureSafe();
    }

    public void Append(string action, string outcome, string? target = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(action);
        ArgumentException.ThrowIfNullOrWhiteSpace(outcome);
        if (action.Length > 80 || outcome.Length > 80 || (target?.Length ?? 0) > 2048)
            throw new ArgumentException("Поля записи журнала превышают допустимую длину.");
        lock (_gate)
        {
            WithCrossProcessLock(() =>
            {
            var entries = ReadAndVerify();
            if (entries.Count >= MaxEntries) throw new IOException("Журнал аудита достиг лимита записей.");
            var previous = entries.Count == 0 ? new string('0', 64) : entries[^1].Hash;
            var id = Guid.NewGuid();
            var timestamp = DateTimeOffset.UtcNow;
            var hash = ComputeHash(id, timestamp, action, outcome, target, previous);
            var entry = new AuditEntry(1, id, timestamp, action, outcome, target, previous, hash);
            var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(entry) + Environment.NewLine);
            var currentSize = File.Exists(_path) ? new FileInfo(_path).Length : 0;
            if (currentSize + bytes.Length > MaxLogBytes) throw new IOException("Журнал аудита достиг лимита 16 МиБ.");
            using var stream = new FileStream(_path, FileMode.Append, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough);
            stream.Write(bytes);
            stream.Flush(true);
            return true;
            });
        }
    }

    public IReadOnlyList<AuditEntry> ReadAll()
    {
        lock (_gate) return WithCrossProcessLock(() => (IReadOnlyList<AuditEntry>)ReadAndVerify().ToArray());
    }

    private T WithCrossProcessLock<T>(Func<T> action)
    {
        var pathHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(_path))).Substring(0, 24);
        using var mutex = new Mutex(false, $"Local\\NEXUS-AUDIT-{pathHash}");
        var acquired = false;
        try
        {
            try { acquired = mutex.WaitOne(TimeSpan.FromSeconds(15)); }
            catch (AbandonedMutexException) { acquired = true; }
            if (!acquired) throw new IOException("Не удалось получить блокировку общего журнала аудита за 15 секунд.");
            return action();
        }
        finally
        {
            if (acquired) mutex.ReleaseMutex();
        }
    }

    private List<AuditEntry> ReadAndVerify()
    {
        EnsureSafe();
        var result = new List<AuditEntry>();
        if (!File.Exists(_path)) return result;
        using var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length > MaxLogBytes) throw new InvalidDataException("Журнал аудита превышает лимит размера.");
        using var reader = new StreamReader(stream, Encoding.UTF8, true);
        string? line;
        var expectedPrevious = new string('0', 64);
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Length == 0 || result.Count >= MaxEntries)
                throw new InvalidDataException("Журнал аудита содержит пустую запись или превышает лимит.");
            AuditEntry? entry;
            try { entry = JsonSerializer.Deserialize<AuditEntry>(line); }
            catch (JsonException ex) { throw new InvalidDataException("Журнал аудита повреждён.", ex); }
            if (entry is null || entry.SchemaVersion != 1 || entry.Id == Guid.Empty ||
                entry.TimestampUtc == default || string.IsNullOrWhiteSpace(entry.Action) ||
                string.IsNullOrWhiteSpace(entry.Outcome) ||
                !string.Equals(entry.PreviousHash, expectedPrevious, StringComparison.Ordinal) ||
                !string.Equals(entry.Hash, ComputeHash(entry.Id, entry.TimestampUtc, entry.Action,
                    entry.Outcome, entry.Target, entry.PreviousHash), StringComparison.Ordinal))
                throw new InvalidDataException("Цепочка целостности журнала аудита нарушена.");
            expectedPrevious = entry.Hash;
            result.Add(entry);
        }
        return result;
    }

    private void EnsureSafe()
    {
        DirectoryInfo? current = new(Path.GetFullPath(_root));
        while (current is not null)
        {
            if ((current.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException($"Путь журнала аудита содержит reparse point: {current.FullName}");
            current = current.Parent;
        }
        if (File.Exists(_path) && (File.GetAttributes(_path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Файл аудита является reparse point.");
    }

    private static string ComputeHash(Guid id, DateTimeOffset timestamp, string action,
        string outcome, string? target, string previousHash)
    {
        var canonical = string.Join("\n", "1", id.ToString("D"), timestamp.ToString("O"),
            action, outcome, target ?? string.Empty, previousHash);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();
    }

    public sealed record AuditEntry(int SchemaVersion, Guid Id, DateTimeOffset TimestampUtc,
        string Action, string Outcome, string? Target, string PreviousHash, string Hash);
}
