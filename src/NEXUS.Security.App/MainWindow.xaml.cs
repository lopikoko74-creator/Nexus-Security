using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using Microsoft.Win32;
using NEXUS.Security.Models;
using NEXUS.Security.Services;

namespace NEXUS.Security;

public partial class MainWindow : Window
{
    private readonly ProcessMonitor _monitor = new();
    private readonly ObservableCollection<ProcessSample> _rows = new();
    private readonly List<ProcessSample[]> _monitorSnapshots = new();
    private ProcessSample[] _lastSamples = Array.Empty<ProcessSample>();
    private DateTimeOffset? _monitorStartedAt;
    private DateTimeOffset? _monitorFinishedAt;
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
        DisplaySamples(_monitor.Capture().ToArray());
        SaveReportButton.IsEnabled = _lastSamples.Length > 0;
    }

    private void DisplaySamples(ProcessSample[] samples)
    {
        _lastSamples = samples;
        _rows.Clear();
        foreach (var sample in samples)
            _rows.Add(sample);
        ProcessCountValue.Text = samples.Length.ToString();
        CpuValue.Text = samples.Length == 0 ? "—" : $"{samples.Max(x => x.CpuPercent):F1}% max";
        StatusText.Text = $"Обновлено: {DateTime.Now:HH:mm:ss}";
    }

    private async void MonitorButton_Click(object sender, RoutedEventArgs e)
    {
        if (_monitorCancellation is not null)
            return;

        _monitorCancellation = new CancellationTokenSource();
        _monitorSnapshots.Clear();
        _monitorStartedAt = DateTimeOffset.UtcNow;
        _monitorFinishedAt = null;
        MonitorButton.IsEnabled = false;
        RefreshButton.IsEnabled = false;
        SaveReportButton.IsEnabled = false;
        MonitorValue.Text = "0 / 30 сек";
        StatusText.Text = "Идёт сбор показателей…";

        try
        {
            var token = _monitorCancellation.Token;
            for (var second = 1; second <= 30; second++)
            {
                token.ThrowIfCancellationRequested();
                var samples = _monitor.Capture().ToArray();
                _monitorSnapshots.Add(samples);
                DisplaySamples(samples);
                MonitorValue.Text = $"{second} / 30 сек";
                await Task.Delay(TimeSpan.FromSeconds(1), token);
            }

            _monitorFinishedAt = DateTimeOffset.UtcNow;
            MonitorValue.Text = "Завершён";
            StatusText.Text = $"Наблюдение завершено. Снимков: {_monitorSnapshots.Count}. Данные не доказывают заражение.";
            SaveReportButton.IsEnabled = true;
        }
        catch (OperationCanceledException)
        {
            _monitorFinishedAt = DateTimeOffset.UtcNow;
            MonitorValue.Text = "Остановлен";
            StatusText.Text = "Мониторинг отменён. Можно сохранить частичный отчёт.";
            SaveReportButton.IsEnabled = _monitorSnapshots.Count > 0;
        }
        finally
        {
            _monitorCancellation.Dispose();
            _monitorCancellation = null;
            MonitorButton.IsEnabled = true;
            RefreshButton.IsEnabled = true;
        }
    }

    private void SaveReportButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Title = "Сохранить диагностический отчёт NEXUS Security",
            Filter = "JSON отчёт (*.json)|*.json",
            DefaultExt = ".json",
            AddExtension = true,
            FileName = $"NEXUS-Security-report-{DateTime.Now:yyyyMMdd-HHmmss}.json"
        };

        if (dialog.ShowDialog(this) != true)
            return;

        try
        {
            ReportService.Save(
                dialog.FileName,
                _monitorSnapshots,
                _lastSamples,
                _monitorStartedAt,
                _monitorFinishedAt);

            StatusText.Text = $"Отчёт сохранён: {dialog.FileName}";
            MessageBox.Show(
                this,
                "Отчёт сохранён. Перед отправкой проверьте его содержимое: пути к файлам могут содержать имя вашей учётной записи Windows.",
                "NEXUS Security",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            StatusText.Text = "Не удалось сохранить отчёт.";
            MessageBox.Show(this, $"Ошибка сохранения: {ex.Message}", "NEXUS Security",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _monitorCancellation?.Cancel();
        base.OnClosed(e);
    }
}
