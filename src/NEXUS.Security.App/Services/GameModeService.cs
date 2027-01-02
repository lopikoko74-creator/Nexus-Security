using System.Diagnostics;
using System.Text.RegularExpressions;

namespace NEXUS.Security.Services;

/// <summary>
/// Reversible gaming power-plan switch. It never disables services, security
/// features, startup items, or changes CPU/GPU clocks.
/// </summary>
public sealed class GameModeService
{
    private static readonly Regex GuidPattern = new(@"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", RegexOptions.Compiled);
    private string? _previousScheme;
    public bool IsEnabled { get; private set; }

    public string Enable()
    {
        if (IsEnabled) return "Игровой режим уже включён.";
        var active = RunPowerCfg("/getactivescheme");
        var match = GuidPattern.Match(active);
        if (!match.Success) throw new InvalidOperationException("Не удалось определить текущую схему электропитания. Настройки не изменены.");
        _previousScheme = match.Value;
        try
        {
            RunPowerCfg("/setactive SCHEME_MIN");
            IsEnabled = true;
            return "Включена схема «Высокая производительность». Исходная схема сохранена для отката.";
        }
        catch
        {
            _previousScheme = null;
            throw;
        }
    }

    public string Disable()
    {
        if (!IsEnabled) return "Игровой режим уже выключен.";
        if (string.IsNullOrWhiteSpace(_previousScheme))
            throw new InvalidOperationException("Нет сохранённой исходной схемы. Автоматический откат невозможен.");
        RunPowerCfg($"/setactive {_previousScheme}");
        _previousScheme = null;
        IsEnabled = false;
        return "Исходная схема электропитания восстановлена.";
    }

    private static string RunPowerCfg(string arguments)
    {
        using var process = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "powercfg.exe"),
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        }) ?? throw new InvalidOperationException("Не удалось запустить powercfg.exe.");
        var output = process.StandardOutput.ReadToEnd();
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"Windows не применила схему электропитания: {error} {output}".Trim());
        return output;
    }
}
