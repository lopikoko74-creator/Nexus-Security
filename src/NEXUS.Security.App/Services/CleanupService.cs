using NEXUS.Security.Models;

namespace NEXUS.Security.Services;

public sealed class CleanupService
{
    public IReadOnlyList<FileCandidate> PreviewTemporaryFiles(int minimumAgeDays = 7)
    {
        var roots = new[] { Path.GetTempPath(),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp") }
            .Distinct(StringComparer.OrdinalIgnoreCase);
        var cutoff = DateTime.Now.AddDays(-Math.Max(1, minimumAgeDays));
        var result = new List<FileCandidate>();
        foreach (var root in roots)
        {
            if (!Directory.Exists(root)) continue;
            try
            {
                foreach (var path in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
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
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException) { }
        }
        return result.OrderByDescending(x => x.SizeBytes).ToArray();
    }

    public (int Deleted, int Skipped) DeleteSelected(IEnumerable<FileCandidate> selected)
    {
        var roots = new[] { Path.GetFullPath(Path.GetTempPath()),
            Path.GetFullPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp")) };
        var deleted = 0; var skipped = 0;
        foreach (var item in selected)
        {
            try
            {
                var full = Path.GetFullPath(item.Path);
                if (!roots.Any(root => full.StartsWith(root, StringComparison.OrdinalIgnoreCase)) ||
                    !File.Exists(full)) { skipped++; continue; }
                File.Delete(full);
                deleted++;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException) { skipped++; }
        }
        return (deleted, skipped);
    }
}