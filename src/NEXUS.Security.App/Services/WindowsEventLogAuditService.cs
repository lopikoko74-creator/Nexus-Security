using System.Diagnostics;
using System.Text.Json;

namespace NEXUS.Security.Services;

public sealed record WindowsEventEntry(DateTimeOffset? TimeCreated, string LogName, int EventId, string Level, string Provider, string? UserId, string Message);
public sealed record WindowsEventAuditSnapshot(IReadOnlyList<WindowsEventEntry> Events, DateTimeOffset CapturedAtUtc, int LookbackDays, IReadOnlyList<string> Warnings);

/// <summary>Read-only, bounded inspection of selected Windows event logs.</summary>
public sealed class WindowsEventLogAuditService
{
    public const int MaxEventsPerLog = 250;
    public const int MaxMessageLength = 1200;
    private const string AuditCommand =
        "$OutputEncoding=[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); " +
        "$ErrorActionPreference='SilentlyContinue'; $since=(Get-Date).AddDays(-7); " +
        "$items=@(); $warnings=@(); " +
        "foreach($log in @('System','Application')) { " +
        "try { $items += Get-WinEvent -FilterHashtable @{LogName=$log;Level=1,2,3;StartTime=$since} -MaxEvents 250 -ErrorAction Stop | ForEach-Object { [pscustomobject]@{TimeCreated=$_.TimeCreated.ToUniversalTime().ToString('o');LogName=$_.LogName;EventId=$_.Id;Level=$_.LevelDisplayName;Provider=$_.ProviderName;UserId=[string]$_.UserId;Message=([string]$_.Message).Substring(0,[Math]::Min(1200,([string]$_.Message).Length))} } } catch { $warnings += ('Не удалось прочитать '+$log+': '+$_.Exception.Message) } " +
        "} " +
        "try { $items += Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625,1102,4697;StartTime=$since} -MaxEvents 250 -ErrorAction Stop | ForEach-Object { [pscustomobject]@{TimeCreated=$_.TimeCreated.ToUniversalTime().ToString('o');LogName=$_.LogName;EventId=$_.Id;Level=$_.LevelDisplayName;Provider=$_.ProviderName;UserId=[string]$_.UserId;Message=([string]$_.Message).Substring(0,[Math]::Min(1200,([string]$_.Message).Length))} } } catch { $warnings += ('Не удалось прочитать Security: '+$_.Exception.Message) } " +
        "[pscustomobject]@{Events=@($items);Warnings=@($warnings)} | ConvertTo-Json -Depth 3 -Compress";

    public async Task<WindowsEventAuditSnapshot> CaptureAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Журналы Windows доступны только в Windows.");
        var powershell = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(powershell)) throw new FileNotFoundException("Windows PowerShell не найден.", powershell);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(35));
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo { FileName = powershell, UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = System.Text.Encoding.UTF8, StandardErrorEncoding = System.Text.Encoding.UTF8, WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System) };
        process.StartInfo.ArgumentList.Add("-NoProfile");
        process.StartInfo.ArgumentList.Add("-NonInteractive");
        process.StartInfo.ArgumentList.Add("-Command");
        process.StartInfo.ArgumentList.Add(AuditCommand);
        try
        {
            if (!process.Start()) throw new InvalidOperationException("Не удалось запустить чтение журналов Windows.");
            var stdoutTask = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderrTask = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            var output = await stdoutTask.ConfigureAwait(false);
            var error = await stderrTask.ConfigureAwait(false);
            if (output.Length > 8 * 1024 * 1024) throw new InvalidDataException("Ответ журналов превысил лимит 8 МиБ.");
            var warnings = new List<string>();
            if (!string.IsNullOrWhiteSpace(error)) warnings.Add(Trim(error, 6000));
            if (process.ExitCode != 0) warnings.Add($"PowerShell завершился с кодом {process.ExitCode}; часть журналов может быть недоступна.");
            return ParseJson(output, warnings);
        }
        catch (OperationCanceledException) { TryKill(process); throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            TryKill(process);
            throw new InvalidOperationException($"Не удалось прочитать журналы Windows: {ex.Message}", ex);
        }
    }

    public static WindowsEventAuditSnapshot ParseJson(string json, IReadOnlyList<string>? warnings = null)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Неверный формат журнала событий.");
        var events = new List<WindowsEventEntry>();
        if (root.TryGetProperty("Events", out var items))
        {
            if (items.ValueKind == JsonValueKind.Object) events.Add(ParseEvent(items));
            else if (items.ValueKind == JsonValueKind.Array)
                foreach (var item in items.EnumerateArray()) if (item.ValueKind == JsonValueKind.Object) events.Add(ParseEvent(item));
        }
        var allWarnings = new List<string>(warnings ?? Array.Empty<string>());
        if (root.TryGetProperty("Warnings", out var rawWarnings) && rawWarnings.ValueKind == JsonValueKind.Array)
            foreach (var warning in rawWarnings.EnumerateArray())
                if (warning.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(warning.GetString()))
                    allWarnings.Add(warning.GetString()!);
        return new(events.OrderByDescending(x => x.TimeCreated).ToArray(), DateTimeOffset.UtcNow, 7, allWarnings);
    }

    private static WindowsEventEntry ParseEvent(JsonElement item)
    {
        DateTimeOffset? time = null;
        if (item.TryGetProperty("TimeCreated", out var rawTime) && rawTime.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(rawTime.GetString(), out var parsed)) time = parsed;
        return new(time, Read(item, "LogName"), ReadInt(item, "EventId"), Read(item, "Level"), Read(item, "Provider"), ReadNullable(item, "UserId"), Trim(Read(item, "Message"), MaxMessageLength));
    }
    private static string Read(JsonElement item, string name) => ReadNullable(item, name) ?? string.Empty;
    private static string? ReadNullable(JsonElement item, string name) => item.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null ? value.ToString() : null;
    private static int ReadInt(JsonElement item, string name) => item.TryGetProperty(name, out var value) && value.TryGetInt32(out var number) ? number : 0;
    private static string Trim(string value, int max) { var clean = value.Trim(); return clean.Length <= max ? clean : clean[..max] + " [обрезано]"; }
    private static void TryKill(Process process) { try { if (!process.HasExited) process.Kill(true); } catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException) { } }
}