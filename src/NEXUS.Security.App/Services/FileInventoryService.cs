using NEXUS.Security.Models;

namespace NEXUS.Security.Services;

public sealed class FileInventoryService
{
    private static readonly HashSet<string> ExcludedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Windows", "Program Files", "Program Files (x86)", "ProgramData", "$Recycle.Bin",
        "System Volume Information", "AppData"
    };

    public async Task<IReadOnlyList<FileCandidate>> AnalyzeAsync(string root, CancellationToken cancellationToken, IProgress<int>? progress = null)
    {
        if (!Directory.Exists(root)) throw new DirectoryNotFoundException(root);
        var fullRoot = Path.GetFullPath(root);
        if ((File.GetAttributes(fullRoot) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Корневой каталог инвентаризации не должен быть reparse point.");
        return await Task.Run(() =>
        {
            var found = new List<FileCandidate>();
            var pending = new Stack<string>();
            pending.Push(fullRoot);
            var visited = 0;
            while (pending.Count > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var current = pending.Pop();
                try
                {
                    foreach (var directory in Directory.EnumerateDirectories(current))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        var info = new DirectoryInfo(directory);
                        if ((info.Attributes & FileAttributes.ReparsePoint) != 0 || ExcludedNames.Contains(info.Name)) continue;
                        pending.Push(directory);
                    }
                    foreach (var path in Directory.EnumerateFiles(current))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        try
                        {
                            var info = new FileInfo(path);
                            if ((info.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                            var age = DateTime.Now - info.LastWriteTime;
                            var accessAge = DateTime.Now - info.LastAccessTime;
                            var reason = info.Length >= 1024L * 1024 * 1024
                                ? "Крупный файл: проверьте, нужен ли он."
                                : age.TotalDays > 365
                                    ? "Давно не изменялся; это не доказывает, что файл не нужен."
                                    : accessAge.TotalDays > 180
                                        ? "Давно не отмечался доступ; время доступа может быть неточным."
                                        : "Только инвентаризация, оснований для удаления нет.";
                            found.Add(new FileCandidate(info.FullName, info.Length, info.LastWriteTime,
                                info.LastAccessTime, GetCategory(info.Extension), reason));
                        }
                        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException) { }
                    }
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
                visited++;
                if (visited % 20 == 0) progress?.Report(visited);
            }
            progress?.Report(visited);
            return (IReadOnlyList<FileCandidate>)found.OrderByDescending(x => x.SizeBytes).ToArray();
        }, cancellationToken);
    }

    private static string GetCategory(string extension) => extension.ToLowerInvariant() switch
    {
        ".exe" or ".msi" or ".msix" or ".bat" or ".cmd" or ".ps1" => "Исполняемый / установщик",
        ".zip" or ".7z" or ".rar" or ".tar" or ".gz" => "Архив",
        ".jpg" or ".jpeg" or ".png" or ".gif" or ".webp" or ".bmp" => "Изображение",
        ".mp4" or ".mkv" or ".avi" or ".mov" => "Видео",
        ".mp3" or ".wav" or ".flac" or ".ogg" => "Аудио",
        ".doc" or ".docx" or ".pdf" or ".txt" or ".rtf" or ".xlsx" => "Документ",
        _ => "Прочее"
    };
}