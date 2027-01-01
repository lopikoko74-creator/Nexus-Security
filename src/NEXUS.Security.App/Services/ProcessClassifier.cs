namespace NEXUS.Security.Services;

public enum ProcessKind { WindowsDirectory, ThirdParty, Unknown }

public static class ProcessClassifier
{
    // Classifies path location only; it does not authenticate publisher or prove trust.
    public static ProcessKind Classify(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath)) return ProcessKind.Unknown;
        try
        {
            var path = Path.GetFullPath(executablePath);
            var windows = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.Windows))
                .TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            return path.StartsWith(windows, StringComparison.OrdinalIgnoreCase)
                ? ProcessKind.WindowsDirectory : ProcessKind.ThirdParty;
        }
        catch { return ProcessKind.Unknown; }
    }

    public static string Display(ProcessKind kind) => kind switch
    {
        ProcessKind.WindowsDirectory => "Файл в каталоге Windows",
        ProcessKind.ThirdParty => "Файл вне каталога Windows",
        _ => "Расположение неизвестно"
    };
}