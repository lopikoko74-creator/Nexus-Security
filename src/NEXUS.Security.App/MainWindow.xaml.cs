using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using NEXUS.Security.Models;
using NEXUS.Security.Services;

namespace NEXUS.Security;

public partial class MainWindow : Window
{
    private readonly ProcessMonitor _monitor = new();
    private readonly ObservableCollection<ProcessSample> _rows = new();
    private CancellationTokenSource? _monitorCancellation;

    public MainWindow()
    {
        InitializeComponent();
        ProcessGrid.ItemsSource = _rows;
        RefreshProcesses();
    }

    private void DiagnosticsButton_Click(object sender, RoutedEventArgs e)
    {
        DiagnosticsButton.IsEnabled = false;
        try
        {
            using var process = Process.GetCurrentProcess();
            var executablePath = Environment.ProcessPath;

            var processLine = $"Процесс: запущен ({process.ProcessName}, PID {process.Id}).";
            if (string.IsNullOrWhiteSpace(executablePath))
            {
                DiagnosticsResult.Text = processLine + Environment.NewLine
                    + "EXE: Windows не вернула путь к исполняемому файлу."
                    + Environment.NewLine
                    + "Проверка файла: не выполнена.";
                StatusText.Text = "Диагностика завершена: путь EXE недоступен.";
                return;
            }

            var fileExists = File.Exists(executablePath);
            var fileReadable = false;
            string fileAccessResult;

            if (!fileExists)
            {
                fileAccessResult = "Файл EXE: не найден по полученному пути.";
            }
            else
            {
                try
                {
                    using var stream = new FileStream(
                        executablePath, FileMode.Open, FileAccess.Read,
                        FileShare.ReadWrite | FileShare.Delete);
                    fileReadable = stream.CanRead;
                    fileAccessResult = fileReadable
                        ? "Файл EXE: существует и доступен для чтения."
                        : "Файл EXE: существует, но чтение недоступно.";
                }
                catch (UnauthorizedAccessException)
                {
                    fileAccessResult = "Файл EXE: доступ запрещён текущему пользователю.";
                }
                catch (IOException ex)
                {
                    fileAccessResult = $"Файл EXE: ошибка чтения ({ex.Message}).";
                }
            }

            DiagnosticsResult.Text = processLine + Environment.NewLine
                + $"Путь EXE: {executablePath}" + Environment.NewLine
                + fileAccessResult + Environment.NewLine
                + "Режим: только чтение; настройки и файлы не изменялись.";
            StatusText.Text = fileExists && fileReadable
                ? "Диагностика завершена: базовые проверки пройдены."
                : "Диагностика завершена: обнаружена проблема с EXE.";
        }
        catch (Exception ex)
        {
            DiagnosticsResult.Text = $"Не удалось выполнить диагностику: {ex.GetType().Name}: {ex.Message}";
            StatusText.Text = "Диагностика завершилась с ошибкой.";
        }
        finally
        {
            DiagnosticsButton.IsEnabled = true;
        }
    }

    private void RefreshButton_Click(object sender, RoutedEventArgs e) => RefreshProcesses();

    private void RefreshProcesses()
    {
        var samples = _monitor.Capture();
        _rows.Clear();
        foreach (var sample in samples)
            _rows.Add(sample);
        ProcessCountValue.Text = samples.Count.ToString();
        CpuValue.Text = samples.Count == 0 ? "—" : $"{samples.Max(x => x.CpuPercent):F1}% max";
        StatusText.Text = $"Обновлено: {DateTime.Now:HH:mm:ss}";
    }

    private async void MonitorButton_Click(object sender, RoutedEventArgs e)
    {
        if (_monitorCancellation is not null)
            return;

        _monitorCancellation = new CancellationTokenSource();
        MonitorButton.IsEnabled = false;
        RefreshButton.IsEnabled = false;
        MonitorValue.Text = "0 / 30 сек";
        StatusText.Text = "Идёт сбор показателей…";

        try
        {
            var token = _monitorCancellation.Token;
            var start = DateTimeOffset.UtcNow;
            for (var second = 1; second <= 30; second++)
            {
                token.ThrowIfCancellationRequested();
                RefreshProcesses();
                MonitorValue.Text = $"{second} / 30 сек";
                await Task.Delay(TimeSpan.FromSeconds(1), token);
            }

            RefreshProcesses();
            MonitorValue.Text = "Завершён";
            StatusText.Text = $"Наблюдение завершено за {(DateTimeOffset.UtcNow - start).TotalSeconds:F0} сек. Данные не означают наличие вируса.";
        }
        catch (OperationCanceledException)
        {
            MonitorValue.Text = "Остановлен";
            StatusText.Text = "Мониторинг отменён пользователем.";
        }
        finally
        {
            _monitorCancellation.Dispose();
            _monitorCancellation = null;
            MonitorButton.IsEnabled = true;
            RefreshButton.IsEnabled = true;
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _monitorCancellation?.Cancel();
        base.OnClosed(e);
    }
}
