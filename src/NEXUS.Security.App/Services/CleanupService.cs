using Microsoft.VisualBasic.FileIO;
using NEXUS.Security.Models;

namespace NEXUS.Security.Services;

/// <summary>Conservative temporary-file cleanup. Preview is read-only; deletion is explicit.</summary>
public sealed class CleanupService
{
    public IReadOnlyList<FileCandidate> PreviewTemporaryFiles(int minimumAgeDays = 7)
    {
        var roots = new[] { Path.GetTempPath(),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp") }
            .Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase);
        var cutoff = DateTime.Now.AddDays(-Math.Max(1, minimumAgeDays));
        var result = new List<FileCandidate>();
        foreach (var root in roots)
        {
            if (!Directory.Exists(root)) continue;
            try { if ((File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0) continue; }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { continue; }
            var pending = new Stack<string>();
            pending.Push(root);
            while (pending.Count > 0)
            {
                var current = pending.Pop();
                try
                {
                    foreach (var directory in Directory.EnumerateDirectories(current))
                    {
                        try
                        {
                            if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) == 0)
                                pending.Push(directory);
                        }
                        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
                    }
                    foreach (var path in Directory.EnumerateFiles(current))
                    {
                        try
                        {
                            var info = new FileInfo(path);
                            if (info.LastWriteTime > cutoff || (info.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                            result.Add(new FileCandidate(info.FullName, info.Length, info.LastWriteTime,
                                info.LastAccessTime, "Временный файл", "Старше установленного срока; проверьте перед удалением."));
                        }
                        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException) { }
                    }
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
            }
        }
        return result.OrderByDescending(x => x.SizeBytes).ToArray();
    }

    public (int Deleted, int Skipped) DeleteSelected(IEnumerable<FileCandidate> selected)
    {
        var roots = new[] { Path.GetFullPath(Path.GetTempPath()),
            Path.GetFullPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp")) }
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var deleted = 0; var skipped = 0;
        foreach (var item in selected)
        {
            try
            {
                var full = Path.GetFullPath(item.Path);
                var root = roots.FirstOrDefault(candidate => IsWithinRoot(full, candidate));
                if (root is null || !File.Exists(full)) { skipped++; continue; }
                if ((File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0 ||
                    HasReparsePointInPath(full, root)) { skipped++; continue; }
                FileSystem.DeleteFile(full, UIOption.OnlyErrorDialogs, RecycleOption.SendToRecycleBin);
                deleted++;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException) { skipped++; }
        }
        return (deleted, skipped);
    }

    private static bool IsWithinRoot(string path, string root)
    {
        var prefix = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            + Path.DirectorySeparatorChar;
        return path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasReparsePointInPath(string filePath, string root)
    {
        if ((File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0) return true;
        var relative = Path.GetRelativePath(root, Path.GetDirectoryName(filePath)!);
        if (relative == ".") return false;
        var current = root;
        foreach (var part in relative.Split(new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar },
                     StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) return true;
        }
        return false;
    }
}