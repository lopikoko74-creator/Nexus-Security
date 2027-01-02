using System.IO;
using System.Text;
using System.Text.Json;

namespace NEXUS.Security.Services;

public sealed record ApplicationErrorRecord(DateTimeOffset TimestampUtc, string Stage, string Severity,
    string Category, string ExceptionType, string Message, string SuggestedAction, string Source,
    string? FilePath, string Details);

public sealed class ApplicationErrorAnalyzer
{
    private const int MaximumLogBytes = 5 * 1024 * 1024;
    private const int MaximumRecentRecords = 250;
    private const int MaximumStageLength = 256;
    private const int MaximumMessageLength = 4096;
    private const int MaximumSourceLength = 512;
    private const int MaximumPathLength = 4096;
    private const int MaximumDetailsLength = 32 * 1024;
    private readonly object _sync = new();

    public ApplicationErrorAnalyzer(string? logPath = null) => LogPath = string.IsNullOrWhiteSpace(logPath)
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NEXUS Security", "Diagnostics", "application-errors.jsonl")
        : Path.GetFullPath(logPath);

    public string LogPath { get; }
    public event EventHandler<ApplicationErrorRecord>? ErrorRecorded;

    public ApplicationErrorRecord Record(Exception exception, string stage, bool fatal = false)
    {
        ArgumentNullException.ThrowIfNull(exception);
        var root = exception;
        // A custom exception can expose an unusually deep inner-exception chain.
        // Keep classification bounded just like the persisted diagnostic details.
        for (var depth = 0; depth < 32 && root.InnerException is not null; depth++)
            root = root.InnerException;
        var (category, action) = Classify(root);
        var filePath = root switch
        {
            FileNotFoundException file => file.FileName,
            DirectoryNotFoundException directory => directory.Message,
            _ => null
        };
        var source = root.TargetSite is null ? root.Source ?? "Источник не определён"
            : $"{root.TargetSite.DeclaringType?.FullName}.{root.TargetSite.Name}";
        var record = new ApplicationErrorRecord(DateTimeOffset.UtcNow,
            Limit(string.IsNullOrWhiteSpace(stage) ? "Неизвестный этап" : stage, MaximumStageLength),
            fatal ? "Критическая" : "Ошибка", category, root.GetType().FullName ?? root.GetType().Name,
            Limit(string.IsNullOrWhiteSpace(root.Message) ? "Сообщение исключения отсутствует." : root.Message,
                MaximumMessageLength),
            action, Limit(source, MaximumSourceLength),
            filePath is null ? null : Limit(filePath, MaximumPathLength),
            Limit(BuildDetails(exception), MaximumDetailsLength));
        try
        {
            lock (_sync)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(LogPath)!);
                var info = new FileInfo(LogPath);
                if (info.Exists && info.Length >= MaximumLogBytes)
                {
                    var previous = LogPath + ".previous";
                    if (File.Exists(previous)) File.Delete(previous);
                    File.Move(LogPath, previous);
                }
                File.AppendAllText(LogPath, JsonSerializer.Serialize(record) + Environment.NewLine,
                    new UTF8Encoding(false));
            }
        }
        catch { /* Logging must never cause a second application failure. */ }
        try { ErrorRecorded?.Invoke(this, record); } catch { }
        return record;
    }

    public IReadOnlyList<ApplicationErrorRecord> ReadRecent()
    {
        lock (_sync)
        {
            if (!File.Exists(LogPath)) return Array.Empty<ApplicationErrorRecord>();
            var records = new List<ApplicationErrorRecord>();
            foreach (var line in File.ReadLines(LogPath).TakeLast(MaximumRecentRecords))
            {
                try
                {
                    var item = JsonSerializer.Deserialize<ApplicationErrorRecord>(line);
                    if (item is not null) records.Add(item);
                }
                catch (JsonException) { }
            }
            return records.OrderByDescending(x => x.TimestampUtc).ToArray();
        }
    }

    private static (string Category, string Action) Classify(Exception exception) => exception switch
    {
        FileNotFoundException => ("Не найден файл", "Проверь путь и наличие файла. Если это компонент NEXUS, восстанови установку."),
        DirectoryNotFoundException => ("Не найдена папка", "Проверь путь к каталогу и доступность диска."),
        UnauthorizedAccessException => ("Нет доступа", "Проверь права пользователя и разрешения папки."),
        System.Security.SecurityException => ("Ограничение безопасности", "Проверь права приложения и политики безопасности Windows."),
        BadImageFormatException => ("Неверный формат модуля", "Проверь разрядность и совместимость DLL/EXE."),
        DllNotFoundException => ("Не найдена библиотека", "Проверь наличие требуемой DLL и её зависимостей."),
        EntryPointNotFoundException => ("Не найдена точка входа", "Проверь совместимость версий DLL и ожидаемого API."),
        InvalidDataException => ("Повреждённые или неверные данные", "Проверь формат входного файла и целостность данных."),
        JsonException => ("Ошибка чтения JSON", "Проверь структуру JSON, кодировку и версию схемы."),
        IOException => ("Ошибка ввода-вывода", "Проверь доступность диска, свободное место и блокировки файла."),
        TimeoutException => ("Превышено время ожидания", "Проверь, отвечает ли соответствующая служба Windows."),
        OperationCanceledException => ("Операция отменена", "Операция отменена пользователем или при завершении приложения."),
        OutOfMemoryException => ("Недостаточно памяти", "Закрой лишние приложения и повтори операцию."),
        _ => ("Необработанная ошибка", "Сохрани стек вызовов и проверь указанную первопричину.")
    };

    private static string Limit(string value, int maximumLength) =>
        value.Length <= maximumLength ? value : value[..maximumLength] + " …[обрезано]";

    private static string BuildDetails(Exception exception)
    {
        const string truncated = " …[обрезано]";
        var builder = new StringBuilder(Math.Min(MaximumDetailsLength, 4096));
        var level = 0;
        var current = exception;

        // Bound construction, not merely the final serialized value. Exception text
        // can originate outside the app and may be unexpectedly large or deeply nested.
        while (current is not null && level < 32 && builder.Length < MaximumDetailsLength)
        {
            AppendBounded(builder, $"Причина #{level}: {current.GetType().FullName}{Environment.NewLine}");
            AppendBounded(builder, $"Сообщение: {current.Message}{Environment.NewLine}");
            var stack = current.StackTrace;
            if (!string.IsNullOrWhiteSpace(stack))
                AppendBounded(builder, $"Стек вызовов:{Environment.NewLine}{stack}{Environment.NewLine}");
            AppendBounded(builder, Environment.NewLine);
            current = current.InnerException;
            level++;
        }

        if (current is not null || builder.Length >= MaximumDetailsLength)
        {
            if (builder.Length > MaximumDetailsLength - truncated.Length)
                builder.Length = MaximumDetailsLength - truncated.Length;
            builder.Append(truncated);
        }
        return builder.ToString();
    }

    private static void AppendBounded(StringBuilder builder, string value)
    {
        var remaining = MaximumDetailsLength - builder.Length;
        if (remaining <= 0) return;
        builder.Append(value.AsSpan(0, Math.Min(value.Length, remaining)));
    }
}
