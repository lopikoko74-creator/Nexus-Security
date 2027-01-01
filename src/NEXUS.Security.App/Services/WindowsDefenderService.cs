using System.Diagnostics;
using System.Globalization;
using System.Text.Json;

namespace NEXUS.Security.Services;

public sealed record WindowsDefenderStatus(bool IsAvailable, bool IsAntivirusEnabled, bool IsRealTimeProtectionEnabled, DateTimeOffset? SignaturesUpdatedUtc, int? QuickScanAgeDays, int? FullScanAgeDays, string Message);
public sealed record DefenderScanResult(bool Started, int? ExitCode, bool WasCancelled, string Summary, string Output);
public enum DefenderScanType { Quick, Full }

/// <summary>Read-only status and explicit on-demand scans through the inbox Microsoft Defender CLI.</summary>
public sealed class WindowsDefenderService
{
    private readonly SecurityActionAuditLog _audit = new();
    private const string StatusCommand = "$ProgressPreference='SilentlyContinue'; Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated,QuickScanAge,FullScanAge | ConvertTo-Json -Compress";

    public async Task<WindowsDefenderStatus> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) return Unavailable("Интеграция Microsoft Defender доступна только в Windows.");
        var powershell = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(powershell)) return Unavailable("Windows PowerShell не найден.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo { FileName = powershell, UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System) };
        process.StartInfo.ArgumentList.Add("-NoProfile");
        process.StartInfo.ArgumentList.Add("-NonInteractive");
        process.StartInfo.ArgumentList.Add("-Command");
        process.StartInfo.ArgumentList.Add(StatusCommand);
        try
        {
            if (!process.Start()) return Unavailable("Не удалось запустить запрос статуса Microsoft Defender.");
            var outputTask = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var errorTask = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            var output = await outputTask.ConfigureAwait(false);
            var error = await errorTask.ConfigureAwait(false);
            if (process.ExitCode != 0) return Unavailable($"Get-MpComputerStatus завершился с кодом {process.ExitCode}: {Trim(error)}");
            return ParseStatusJson(output);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            TryKill(process);
            return Unavailable("Получение статуса Microsoft Defender превысило лимит 15 секунд.");
        }
        catch (OperationCanceledException) { TryKill(process); throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception or JsonException)
        {
            return Unavailable($"Не удалось получить статус Microsoft Defender: {ex.Message}");
        }
    }

    public async Task<DefenderScanResult> RunScanAsync(DefenderScanType scanType, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) return new(false, null, false, "Проверка Defender доступна только в Windows.", string.Empty);
        var status = await GetStatusAsync(cancellationToken).ConfigureAwait(false);
        if (!status.IsAvailable) return new(false, null, false, status.Message, string.Empty);
        if (!status.IsAntivirusEnabled) return new(false, null, false, "Microsoft Defender Antivirus не подтверждён как активный. Проверка не запущена.", string.Empty);
        var executable = FindMpCmdRun();
        if (executable is null) return new(false, null, false, "MpCmdRun.exe не найден на этой установке Windows.", string.Empty);
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo { FileName = executable, UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(executable)! };
        process.StartInfo.ArgumentList.Add("-Scan");
        process.StartInfo.ArgumentList.Add("-ScanType");
        process.StartInfo.ArgumentList.Add(scanType == DefenderScanType.Quick ? "1" : "2");
        try
        {
            if (!process.Start()) return new(false, null, false, "Не удалось запустить MpCmdRun.exe.", string.Empty);
            var stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);
            try
            {
                await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
                var output = Trim((await stdoutTask.ConfigureAwait(false)) + Environment.NewLine + (await stderrTask.ConfigureAwait(false)));
                var completed = process.ExitCode == 0;
                TryAudit(scanType, completed ? "completed" : "failed");
                return completed
                    ? new(true, process.ExitCode, false, scanType == DefenderScanType.Quick ? "Быстрая проверка Defender завершена." : "Полная проверка Defender завершена.", output)
                    : new(true, process.ExitCode, false, $"MpCmdRun.exe завершился с кодом {process.ExitCode}. Проверь вывод и журнал Защитника Windows.", output);
            }
            catch (OperationCanceledException)
            {
                TryKill(process);
                TryAudit(scanType, "cancelled");
                return new(true, null, true, "Проверка Defender отменена пользователем.", string.Empty);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            TryKill(process);
            return new(false, null, false, $"Не удалось выполнить проверку Defender: {ex.Message}", string.Empty);
        }
    }

    public static WindowsDefenderStatus ParseStatusJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return Unavailable("Microsoft Defender вернул пустой ответ.");
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return Unavailable("Ответ Microsoft Defender имеет неожиданный формат.");
            var serviceEnabled = ReadBoolean(root, "AMServiceEnabled");
            var antivirusEnabled = ReadBoolean(root, "AntivirusEnabled");
            var realTime = ReadBoolean(root, "RealTimeProtectionEnabled");
            var signatures = ReadDate(root, "AntivirusSignatureLastUpdated");
            var quickAge = ReadInteger(root, "QuickScanAge");
            var fullAge = ReadInteger(root, "FullScanAge");
            var message = antivirusEnabled ? (realTime ? "Microsoft Defender Antivirus активен; защита в реальном времени включена." : "Microsoft Defender Antivirus активен, но защита в реальном времени выключена.") : (serviceEnabled ? "Служба Defender доступна, но AntivirusEnabled=false. Возможен сторонний антивирус или отключённая защита." : "Microsoft Defender Antivirus не активен.");
            return new(true, serviceEnabled && antivirusEnabled, realTime, signatures, quickAge, fullAge, message);
        }
        catch (JsonException) { return Unavailable("Не удалось разобрать ответ Get-MpComputerStatus."); }
    }

    private void TryAudit(DefenderScanType scanType, string outcome)
    {
        try { _audit.Append(scanType == DefenderScanType.Quick ? "defender-quick-scan" : "defender-full-scan", outcome); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or InvalidDataException) { }
    }

    private static string? FindMpCmdRun()
    {
        var programFilesRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender");
        var direct = Path.Combine(programFilesRoot, "MpCmdRun.exe");
        if (File.Exists(direct)) return direct;

        var platformRoots = new[]
        {
            Path.Combine(programFilesRoot, "Platform"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Microsoft", "Windows Defender", "Platform")
        };
        try
        {
            return platformRoots
                .Where(Directory.Exists)
                .SelectMany(root => Directory.EnumerateDirectories(root)
                    .OrderByDescending(x => Path.GetFileName(x), StringComparer.OrdinalIgnoreCase)
                    .Select(folder => Path.Combine(folder, "MpCmdRun.exe")))
                .FirstOrDefault(File.Exists);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static bool ReadBoolean(JsonElement root, string name) => root.TryGetProperty(name, out var value) && (value.ValueKind == JsonValueKind.True || (value.ValueKind == JsonValueKind.String && bool.TryParse(value.GetString(), out var parsed) && parsed));
    private static int? ReadInteger(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var value)) return null;
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number)) return number;
        if (value.ValueKind == JsonValueKind.String && int.TryParse(value.GetString(), out number)) return number;
        return null;
    }
    private static DateTimeOffset? ReadDate(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String) return null;
        return DateTimeOffset.TryParse(value.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed) ? parsed : null;
    }
    private static WindowsDefenderStatus Unavailable(string message) => new(false, false, false, null, null, null, message);
    private static string Trim(string value) { const int max = 12000; var clean = value.Trim(); return clean.Length <= max ? clean : clean[..max] + Environment.NewLine + "[вывод обрезан]"; }
    private static void TryKill(Process process) { try { if (!process.HasExited) process.Kill(true); } catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException) { } }
}