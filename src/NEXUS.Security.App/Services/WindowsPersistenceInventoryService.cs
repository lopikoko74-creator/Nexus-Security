using System.Diagnostics;
using System.Text.Json;

namespace NEXUS.Security.Services;

public sealed record ScheduledTaskEntry(string Name, string TaskPath, string State, string? Author, string? Description, string? ActionCommand);
public sealed record WindowsServiceEntry(string Name, string DisplayName, string State, string StartMode, string? StartName, string? ImagePath, int ProcessId);
public sealed record WindowsDriverEntry(string Name, string DisplayName, string State, string StartMode, string? ImagePath, string ServiceType);
public sealed record WindowsPersistenceSnapshot(IReadOnlyList<ScheduledTaskEntry> Tasks, IReadOnlyList<WindowsServiceEntry> Services, IReadOnlyList<WindowsDriverEntry> Drivers, DateTimeOffset CapturedAtUtc, IReadOnlyList<string> Warnings);

/// <summary>Read-only inventory of scheduled tasks, services and drivers. Never starts or changes them.</summary>
public sealed class WindowsPersistenceInventoryService
{
    public const int MaxTasks = 5000;
    public const int MaxServices = 3000;
    public const int MaxDrivers = 3000;
    private const string InventoryCommand =
        "$OutputEncoding=[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); " +
        "$ErrorActionPreference='Stop'; $warnings=@(); $tasks=@(); $services=@(); $drivers=@(); " +
        "try { $tasks=@(Get-ScheduledTask -ErrorAction Stop | Select-Object -First 5000 | ForEach-Object { [pscustomobject]@{Name=$_.TaskName;TaskPath=$_.TaskPath;State=[string]$_.State;Author=$_.Author;Description=$_.Description;ActionCommand=(($_.Actions | ForEach-Object { ([string]$_.Execute + ' ' + [string]$_.Arguments) }) -join ' | ')} }) } catch { $warnings += ('Не удалось прочитать задачи: '+$_.Exception.Message) }; " +
        "try { $services=@(Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object -First 3000 | ForEach-Object { [pscustomobject]@{Name=$_.Name;DisplayName=$_.DisplayName;State=$_.State;StartMode=$_.StartMode;StartName=$_.StartName;ImagePath=$_.PathName;ProcessId=$_.ProcessId} }) } catch { $warnings += ('Не удалось прочитать службы: '+$_.Exception.Message) }; " +
        "try { $drivers=@(Get-CimInstance Win32_SystemDriver -ErrorAction Stop | Select-Object -First 3000 | ForEach-Object { [pscustomobject]@{Name=$_.Name;DisplayName=$_.DisplayName;State=$_.State;StartMode=$_.StartMode;ImagePath=$_.PathName;ServiceType=$_.ServiceType} }) } catch { $warnings += ('Не удалось прочитать драйверы: '+$_.Exception.Message) }; " +
        "[pscustomobject]@{Tasks=$tasks;Services=$services;Drivers=$drivers;Warnings=@($warnings)} | ConvertTo-Json -Depth 4 -Compress";

    public async Task<WindowsPersistenceSnapshot> CaptureAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Инвентаризация служб и задач доступна только в Windows.");
        var powershell = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(powershell)) throw new FileNotFoundException("Windows PowerShell не найден.", powershell);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(45));
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo { FileName = powershell, UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = System.Text.Encoding.UTF8, StandardErrorEncoding = System.Text.Encoding.UTF8, WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System) };
        process.StartInfo.ArgumentList.Add("-NoProfile");
        process.StartInfo.ArgumentList.Add("-NonInteractive");
        process.StartInfo.ArgumentList.Add("-Command");
        process.StartInfo.ArgumentList.Add(InventoryCommand);
        try
        {
            if (!process.Start()) throw new InvalidOperationException("Не удалось запустить инвентаризацию Windows.");
            var stdoutTask = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderrTask = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            var output = await stdoutTask.ConfigureAwait(false);
            var error = await stderrTask.ConfigureAwait(false);
            if (output.Length > 8 * 1024 * 1024) throw new InvalidDataException("Ответ инвентаризации превысил лимит 8 МиБ.");
            if (process.ExitCode != 0 && string.IsNullOrWhiteSpace(output))
                throw new InvalidOperationException($"PowerShell завершился с кодом {process.ExitCode}: {Trim(error)}");
            var warnings = new List<string>();
            if (!string.IsNullOrWhiteSpace(error)) warnings.Add(Trim(error));
            if (process.ExitCode != 0) warnings.Add($"PowerShell завершился с кодом {process.ExitCode}; часть данных может отсутствовать.");
            return ParseJson(output, warnings);
        }
        catch (OperationCanceledException)
        {
            TryKill(process);
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            TryKill(process);
            throw new InvalidOperationException($"Не удалось получить инвентаризацию Windows: {ex.Message}", ex);
        }
    }

    public static WindowsPersistenceSnapshot ParseJson(string json, IReadOnlyList<string>? warnings = null)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Неверный формат инвентаризации Windows.");
        var tasks = ReadArray(root, "Tasks").Take(MaxTasks).Select(x => new ScheduledTaskEntry(Text(x, "Name"), Text(x, "TaskPath"), Text(x, "State"), NullableText(x, "Author"), NullableText(x, "Description"), NullableText(x, "ActionCommand"))).ToArray();
        var services = ReadArray(root, "Services").Take(MaxServices).Select(x => new WindowsServiceEntry(Text(x, "Name"), Text(x, "DisplayName"), Text(x, "State"), Text(x, "StartMode"), NullableText(x, "StartName"), NullableText(x, "ImagePath"), Integer(x, "ProcessId"))).ToArray();
        var drivers = ReadArray(root, "Drivers").Take(MaxDrivers).Select(x => new WindowsDriverEntry(Text(x, "Name"), Text(x, "DisplayName"), Text(x, "State"), Text(x, "StartMode"), NullableText(x, "ImagePath"), Text(x, "ServiceType"))).ToArray();
        var allWarnings = new List<string>(warnings ?? Array.Empty<string>());
        if (root.TryGetProperty("Warnings", out var rawWarnings) && rawWarnings.ValueKind == JsonValueKind.Array)
            foreach (var warning in rawWarnings.EnumerateArray())
                if (warning.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(warning.GetString()))
                    allWarnings.Add(warning.GetString()!);
        return new(tasks, services, drivers, DateTimeOffset.UtcNow, allWarnings);
    }

    private static IEnumerable<JsonElement> ReadArray(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null) return Array.Empty<JsonElement>();
        if (value.ValueKind == JsonValueKind.Array) return value.EnumerateArray().ToArray();
        if (value.ValueKind == JsonValueKind.Object) return new[] { value };
        return Array.Empty<JsonElement>();
    }
    private static string Text(JsonElement item, string name) => NullableText(item, name) ?? string.Empty;
    private static string? NullableText(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null) return null;
        return value.ValueKind == JsonValueKind.String ? value.GetString() : value.ToString();
    }
    private static int Integer(JsonElement item, string name) => item.TryGetProperty(name, out var value) && value.TryGetInt32(out var result) ? result : 0;
    private static string Trim(string value) { const int max = 8000; var clean = value.Trim(); return clean.Length <= max ? clean : clean[..max] + " [обрезано]"; }
    private static void TryKill(Process process) { try { if (!process.HasExited) process.Kill(true); } catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException) { } }
}