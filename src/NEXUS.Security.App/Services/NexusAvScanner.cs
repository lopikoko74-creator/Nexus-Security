using System.Security.Cryptography;
using System.Text.Json;
using NEXUS.Security.Models;

namespace NEXUS.Security.Services;

/// <summary>
/// Bounded, on-demand local scanner. It is not a real-time or complete antivirus.
/// It never modifies or executes scanned files.
/// </summary>
public sealed class NexusAvScanner
{
    public const long MaxFileBytes = 256L * 1024 * 1024;
    public const int MaxFilesPerScan = 100_000;

    private const string EicarMarker =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    private sealed record SignatureDatabase(int SchemaVersion, Dictionary<string, string> Sha256);
    private readonly Dictionary<string, string> _signatures = new(StringComparer.OrdinalIgnoreCase);

    public ScanStatistics LastScanStatistics { get; private set; } = new(0, 0, 0, false);

    public NexusAvScanner()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "ThreatDatabase", "signatures.json");
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length > 5 * 1024 * 1024) return;
            var db = JsonSerializer.Deserialize<SignatureDatabase>(File.ReadAllText(path), new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (db?.SchemaVersion != 1 || db.Sha256 is null || db.Sha256.Count > 100_000) return;
            foreach (var item in db.Sha256)
            {
                if (item.Key.Length == 64 && item.Key.All(Uri.IsHexDigit) &&
                    !string.IsNullOrWhiteSpace(item.Value) && item.Value.Length <= 200)
                    _signatures[item.Key] = item.Value;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                   JsonException or ArgumentException)
        {
            // An invalid or unavailable database is empty, never proof that files are clean.
        }
    }

    public async Task<IReadOnlyList<SecurityFinding>> ScanAsync(
        string root, CancellationToken cancellationToken, IProgress<int>? progress = null)
    {
        if (string.IsNullOrWhiteSpace(root)) throw new ArgumentException("Путь не указан.", nameof(root));
        var fullRoot = Path.GetFullPath(root);

        if (File.Exists(fullRoot))
        {
            var attributes = File.GetAttributes(fullRoot);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Сканирование reparse point запрещено.");
            var one = await InspectFileAsync(fullRoot, cancellationToken);
            LastScanStatistics = new ScanStatistics(1, one is null ? 0 : 1, one is null ? 1 : 0, false);
            progress?.Report(100);
            return one is null || one.Severity == FindingSeverity.Info ? [] : [one];
        }

        if (!Directory.Exists(fullRoot)) throw new DirectoryNotFoundException(fullRoot);
        if ((File.GetAttributes(fullRoot) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Нельзя начинать сканирование с reparse point.");

        return await Task.Run(async () =>
        {
            var findings = new List<SecurityFinding>();
            var files = new List<string>(Math.Min(MaxFilesPerScan, 4096));
            var pending = new Stack<string>();
            pending.Push(fullRoot);
            var truncated = false;

            while (pending.Count > 0 && !truncated)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var directory = pending.Pop();
                try
                {
                    foreach (var subdirectory in Directory.EnumerateDirectories(directory))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        try
                        {
                            if ((File.GetAttributes(subdirectory) & FileAttributes.ReparsePoint) == 0)
                                pending.Push(subdirectory);
                        }
                        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
                    }

                    foreach (var file in Directory.EnumerateFiles(directory))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if (files.Count >= MaxFilesPerScan)
                        {
                            truncated = true;
                            break;
                        }
                        files.Add(file);
                    }
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
            }

            var skipped = 0;
            for (var index = 0; index < files.Count; index++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    var finding = await InspectFileAsync(files[index], cancellationToken);
                    if (finding is null) skipped++;
                    else if (finding.Severity != FindingSeverity.Info) findings.Add(finding);
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or
                                           ArgumentException or System.Security.SecurityException)
                {
                    skipped++;
                }

                if ((index + 1) % 25 == 0 || index == files.Count - 1)
                    progress?.Report(files.Count == 0 ? 100 : (index + 1) * 100 / files.Count);
            }

            if (truncated) skipped++;
            LastScanStatistics = new ScanStatistics(files.Count, files.Count - skipped, skipped, truncated);
            progress?.Report(100);
            return (IReadOnlyList<SecurityFinding>)findings
                .OrderByDescending(x => x.Severity).ToArray();
        }, cancellationToken);
    }

    private async Task<SecurityFinding?> InspectFileAsync(string path, CancellationToken token)
    {
        var full = Path.GetFullPath(path);
        await using var stream = new FileStream(full, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, 128 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        if (stream.Length > MaxFileBytes) return null;

        var hash = Convert.ToHexString(await SHA256.HashDataAsync(stream, token)).ToLowerInvariant();
        if (_signatures.TryGetValue(hash, out var threat))
            return new SecurityFinding(full, hash, FindingSeverity.Confirmed, "Точное совпадение сигнатуры",
                $"SHA-256 совпал с локальной базой NEXUS: {threat}. Источник и качество базы требуют контроля.", true);

        stream.Position = 0;
        var testMarker = await IsEicarTestFileAsync(stream, token);
        if (testMarker)
            return new SecurityFinding(full, hash, FindingSeverity.Confirmed, "Тестовая сигнатура EICAR",
                "Обнаружен стандартный безвредный антивирусный тестовый образец. Это НЕ настоящий вирус; используйте его только для проверки работы сканера.", true);

        var name = Path.GetFileName(full);
        var extension = Path.GetExtension(full);
        var doubleExtension = new[] { ".pdf.exe", ".doc.exe", ".jpg.exe", ".png.exe", ".txt.exe" }
            .Any(x => name.EndsWith(x, StringComparison.OrdinalIgnoreCase));
        if (doubleExtension)
            return new SecurityFinding(full, hash, FindingSeverity.Review, "Маскировка расширения",
                "Исполняемый файл использует двойное расширение, похожее на документ или изображение. Это подозрительный признак, но не доказательство заражения.", false);

        if (new[] { ".exe", ".dll", ".scr", ".ps1", ".bat", ".cmd", ".js", ".vbs" }
            .Contains(extension, StringComparer.OrdinalIgnoreCase))
            return new SecurityFinding(full, hash, FindingSeverity.Info, "Исполняемый объект",
                "Файл проиндексирован. Одного расширения недостаточно для вывода о вредоносности.", false);

        return new SecurityFinding(full, hash, FindingSeverity.Info, "Файл проверен",
            "Совпадений в доступной локальной базе NEXUS и реализованных правилах не найдено. Это не гарантирует безопасность файла.", false);
    }

    private static async Task<bool> IsEicarTestFileAsync(Stream stream, CancellationToken token)
    {
        if (stream.Length < EicarMarker.Length || stream.Length > 128) return false;
        var bytes = new byte[128];
        var read = await stream.ReadAsync(bytes.AsMemory(0, (int)stream.Length), token);
        if (read < EicarMarker.Length) return false;

        var marker = System.Text.Encoding.ASCII.GetBytes(EicarMarker);
        if (!bytes.AsSpan(0, marker.Length).SequenceEqual(marker)) return false;

        for (var i = marker.Length; i < read; i++)
        {
            if (bytes[i] is not (0x20 or 0x09 or 0x0A or 0x0D or 0x1A))
                return false;
        }
        return true;
    }
}

public sealed record ScanStatistics(int Discovered, int Scanned, int Skipped, bool LimitReached);
