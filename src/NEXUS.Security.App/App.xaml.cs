using System.Windows;
using System.Windows.Threading;
using NEXUS.Security.Services;

namespace NEXUS.Security;

public partial class App : Application
{
    public static ApplicationErrorAnalyzer ErrorAnalyzer { get; } = new();

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        try
        {
            var window = new MainWindow();
            MainWindow = window;
            window.Show();
        }
        catch (Exception exception)
        {
            var record = ErrorAnalyzer.Record(exception, "Запуск главного окна", fatal: true);
            MessageBox.Show($"NEXUS SECURITY не смог запустить главное окно.\n\nЧто произошло: {record.Category}\nПричина: {record.Message}\n\nРекомендация: {record.SuggestedAction}\n\nПодробный журнал: {ErrorAnalyzer.LogPath}",
                "NEXUS SECURITY — ошибка запуска", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(-1);
        }
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        var record = ErrorAnalyzer.Record(e.Exception, "Работа интерфейса WPF");
        e.Handled = true;
        if (MainWindow is null)
            MessageBox.Show($"{record.Category}\n{record.Message}\n\n{record.SuggestedAction}\n\nЖурнал: {ErrorAnalyzer.LogPath}",
                "NEXUS SECURITY — ошибка приложения", MessageBoxButton.OK, MessageBoxImage.Error);
    }

    private void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        ErrorAnalyzer.Record(e.Exception, "Фоновая задача Task");
        e.SetObserved();
    }

    private void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        if (e.ExceptionObject is Exception exception)
            ErrorAnalyzer.Record(exception, "Необработанная ошибка AppDomain", fatal: e.IsTerminating);
    }
}
