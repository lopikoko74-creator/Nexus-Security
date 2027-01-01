using System.Security.Cryptography;
using System.Text.Json;
using NEXUS.Security.Models;

namespace NEXUS.Security.Services;

/// <summary>First-generation local scanner. Not a complete or real-time antivirus.</summary>
public sealed class NexusAvScanner
{
    private sealed record SignatureDatabase(int SchemaVersion, Dictionary<string, string> Sha256);
    private readonly Dictionary<string, string> _signatures = new(StringComparer.OrdinalIgnoreCase);

    public NexusAvScanner()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "ThreatDatabase", "signatures.json");
        try
        {
            var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
            var db = JsonSerializer.Deserialize<SignatureDatabase>(File.ReadAllText(path), options);
            if (db?.SchemaVersion != 1 || db.Sha256 is null) return;
            foreach (var item in db.Sha256)
            {
                if (item.Key.Length == 64 && item.Key.All(Uri.IsHexDigit) &&
                    !string.IsNullOrWhiteSpace(item.Value))
                    _signatures[item.Key] = item.Value;
            }
        }
        catch { /* Invalid or unavailable local database is treated as empty, never as clean proof. */ }
    }

    public async Task<IReadOnlyList<SecurityFinding>> ScanAsync(string root, CancellationToken cancellationToken, IProgress<int>? progress = null)
    {
        if (File.Exists(root)) return [await InspectFileAsync(root, cancellationToken)];
        if (!Directory.Exists(root)) throw new DirectoryNotFoundException(root);
        return await Task.Run(async () =>
        {
            var findings = new List<SecurityFinding>();
            var files = new List<string>();
            var pending = new Stack<string>();
            pending.Push(Path.GetFullPath(root));
            while (pending.Count > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var dir = pending.Pop();
                try
                {
                    foreach (var sub in Directory.EnumerateDirectories(dir))
                    {
                        try { if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0) pending.Push(sub); }
                        catch { }
                    }
                    files.AddRange(Directory.EnumerateFiles(dir));
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
            }
            var index = 0;
            foreach (var file in files)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    var finding = await InspectFileAsync(file, cancellationToken);
                    if (finding.Severity != FindingSeverity.Info) findings.Add(finding);
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException) { }
                index++;
                if (index % 25 == 0) progress?.Report(files.Count == 0 ? 100 : index * 100 / files.Count);
            }
            progress?.Report(100);
            return (IReadOnlyList<SecurityFinding>)findings.OrderByDescending(x => x.Severity).ToArray();
        }, cancellationToken);
    }

    private async Task<SecurityFinding> InspectFileAsync(string path, CancellationToken token)
    {
        var full = Path.GetFullPath(path);
        await using var stream = new FileStream(full, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, 128 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        var hash = Convert.ToHexString(await SHA256.HashDataAsync(stream, token)).ToLowerInvariant();
        if (_signatures.TryGetValue(hash, out var threat))
            return new SecurityFinding(full, hash, FindingSeverity.Confirmed, "Точное совпадение сигнатуры",
                $"SHA-256 совпал с локальной базой NEXUS: {threat}.", true);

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
            "Совпадений в локальной базе NEXUS не найдено. Это не гарантирует безопасность файла.", false);
    }
}