using System.Collections.ObjectModel;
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
