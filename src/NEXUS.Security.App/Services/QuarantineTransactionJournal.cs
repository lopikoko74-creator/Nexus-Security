using System.Text;
using System.Text.Json;

namespace NEXUS.Security.Services;

/// <summary>
/// Bounded append-only transaction journal. It records operation phases and
/// never performs automatic deletion or restoration during recovery.
/// </summary>
internal sealed class QuarantineTransactionJournal
{
    private const long MaxJournalBytes = 8L * 1024 * 1024;
    private const int MaxRecordBytes = 16 * 1024;
    private readonly string _path;
    private readonly string _root;

    public QuarantineTransactionJournal(string root)
    {
        _root = Path.GetFullPath(root);
        _path = Path.Combine(_root, "transactions.jsonl");
        EnsureSafe();
    }

    public void Append(Guid id, string operation, string phase, string? path)
    {
        if (id == Guid.Empty) throw new ArgumentException("Некорректный ID транзакции.", nameof(id));
        if (string.IsNullOrWhiteSpace(operation) || operation.Length > 40 ||
            string.IsNullOrWhiteSpace(phase) || phase.Length > 48)
            throw new ArgumentException("Некорректная запись журнала.");

        EnsureSafe();
        var line = JsonSerializer.Serialize(new JournalRecord(1, id, operation, phase, DateTimeOffset.UtcNow, path));
        var bytes = Encoding.UTF8.GetBytes(line + Environment.NewLine);
        if (bytes.Length > MaxRecordBytes) throw new InvalidDataException("Запись журнала слишком велика.");

        if (File.Exists(_path))
        {
            ValidateExistingJournal();
            if (new FileInfo(_path).Length + bytes.Length > MaxJournalBytes)
                throw new IOException("Журнал карантина достиг лимита 8 МиБ; деструктивная операция заблокирована.");
        }
        else if (bytes.Length > MaxJournalBytes)
            throw new IOException("Превышен лимит журнала карантина.");

        using var stream = new FileStream(_path, FileMode.Append, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough);
        stream.Write(bytes);
        stream.Flush(true);
    }

    private void ValidateExistingJournal()
    {
        EnsureSafe();
        using var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length > MaxJournalBytes) throw new InvalidDataException("Журнал карантина превышает допустимый размер.");
        using var reader = new StreamReader(stream, Encoding.UTF8, true);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Length == 0) throw new InvalidDataException("Журнал карантина содержит пустую запись.");
            JournalRecord? record;
            try { record = JsonSerializer.Deserialize<JournalRecord>(line); }
            catch (JsonException ex) { throw new InvalidDataException("Журнал карантина повреждён; операции заблокированы.", ex); }
            if (record is null || record.SchemaVersion != 1 || record.Id == Guid.Empty ||
                string.IsNullOrWhiteSpace(record.Operation) || string.IsNullOrWhiteSpace(record.Phase) ||
                record.TimestampUtc == default)
                throw new InvalidDataException("Журнал карантина содержит некорректную запись.");
        }
    }

    private void EnsureSafe()
    {
        if ((File.GetAttributes(_root) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Хранилище карантина является reparse point.");
        if (File.Exists(_path) && (File.GetAttributes(_path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Журнал карантина является reparse point.");
    }

    private sealed record JournalRecord(int SchemaVersion, Guid Id, string Operation, string Phase,
        DateTimeOffset TimestampUtc, string? Path);
}
