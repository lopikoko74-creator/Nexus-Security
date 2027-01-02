using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using System.Diagnostics;
using System.IO;
using System.Windows;
using Microsoft.Win32;
using Microsoft.VisualBasic.FileIO;
using NEXUS.Security.Models;
using NEXUS.Security.Services;

namespace NEXUS.Security;

public partial class MainWindow : Window
{
    private readonly ProcessMonitor _monitor = new();
    private readonly GameModeService _gameMode = new();
    private readonly InstalledApplicationService _applications = new();
    private readonly StartupInventoryService _startup = new();
    private readonly SystemInventoryService _system = new();
    private readonly FileInventoryService _fileInventory = new();
    private readonly CleanupService _cleanup = new();
    private readonly NexusAvScanner _scanner = new();
    private readonly SignatureDatabaseService _signatureDatabase = new();
    private readonly RealTimeProtectionService _realTimeProtection;
    private readonly QuarantineService _quarantine = new();
    private readonly SecurityActionAuditLog _actionAudit = new();
    private readonly ObservableCollection<SecurityActionAuditLog.AuditEntry> _actionAuditRows = new();
    private readonly AuthenticodeVerificationService _authenticode = new();
    private readonly ProcessBehaviorAnalyzer _behaviorAnalyzer = new();
    private readonly PeInspectionService _peInspector = new();
    private readonly WindowsPersistenceInventoryService _persistenceInventory = new();
    private readonly WindowsEventLogAuditService _eventLogAudit = new();
    private readonly PersistenceRiskAnalyzer _persistenceRiskAnalyzer = new();
    private readonly WindowsSecurityAuditReportService _auditReport = new();
    private WindowsPersistenceSnapshot? _lastPersistenceSnapshot;
    private WindowsEventAuditSnapshot? _lastEventSnapshot;
    private StartupInventorySnapshot? _lastStartupSnapshot;
    private readonly ObservableCollection<PersistenceFinding> _persistenceFindingRows = new();
    private readonly ObservableCollection<WindowsEventEntry> _eventRows = new();
    private readonly ObservableCollection<ScheduledTaskEntry> _taskRows = new();
    private readonly ObservableCollection<WindowsServiceEntry> _serviceRows = new();
    private readonly ObservableCollection<WindowsDriverEntry> _driverRows = new();
    private readonly ObservableCollection<PeInspectionResult> _peRows = new();
    private readonly ObservableCollection<ProcessBehaviorFinding> _behaviorRows = new();
    private readonly ObservableCollection<ProcessSample> _rows = new();
    private readonly ObservableCollection<InstalledApplication> _appRows = new();
    private readonly ObservableCollection<StartupEntry> _startupRows = new();
    private readonly ObservableCollection<FileCandidate> _cleanupRows = new();
    private readonly ObservableCollection<FileCandidate> _fileRows = new();
    private readonly ObservableCollection<SecurityFinding> _findingRows = new();
    private readonly ObservableCollection<QuarantineEntry> _quarantineRows = new();
    private readonly ObservableCollection<AuthenticodeVerificationResult> _signatureRows = new();
    private readonly List<ProcessSample[]> _monitorSnapshots = new();
    private ProcessSample[] _lastSamples = Array.Empty<ProcessSample>();
    private DateTimeOffset? _monitorStartedAt;
    private DateTimeOffset? _monitorFinishedAt;
    private CancellationTokenSource? _monitorCancellation;
    private CancellationTokenSource? _scanCancellation;
    private readonly ObservableCollection<ApplicationErrorRecord> _applicationErrorRows = new();
    private System.ComponentModel.ICollectionView? _applicationErrorView;
    private string _applicationErrorSearch = string.Empty;
    private string _applicationErrorSeverity = "Все уровни";

    private void MinimizeWindow_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void MaximizeRestoreWindow_Click(object sender, RoutedEventArgs e)
    {
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        MaximizeWindowButton.Content = WindowState == WindowState.Maximized ? "❐" : "□";
        MaximizeWindowButton.ToolTip = WindowState == WindowState.Maximized ? "Восстановить" : "Развернуть";
    }

    private void CloseWindow_Click(object sender, RoutedEventArgs e) => Close();

    public MainWindow()
    {
        InitializeComponent();
        _applicationErrorView = System.Windows.Data.CollectionViewSource.GetDefaultView(_applicationErrorRows);
        _applicationErrorView.Filter = MatchesApplicationErrorFilter;
        ApplicationErrorsGrid.ItemsSource = _applicationErrorView;
        ApplicationErrorLogPath.Text = $"Журнал: {App.ErrorAnalyzer.LogPath}";
        App.ErrorAnalyzer.ErrorRecorded += OnApplicationErrorRecorded;
        RefreshApplicationErrors();
        _realTimeProtection = new RealTimeProtectionService(_scanner);
        _realTimeProtection.FindingDetected += OnRealtimeFindingDetected;
        _realTimeProtection.StatusChanged += OnRealtimeStatusChanged;
        Closed += MainWindow_Closed;
        ProcessGrid.ItemsSource = _rows;
        AppsGrid.ItemsSource = _appRows;
        StartupGrid.ItemsSource = _startupRows;
        CleanupGrid.ItemsSource = _cleanupRows;
        FilesGrid.ItemsSource = _fileRows;
        FindingsGrid.ItemsSource = _findingRows;
        QuarantineGrid.ItemsSource = _quarantineRows;
        ActionAuditGrid.ItemsSource = _actionAuditRows;
        SignatureGrid.ItemsSource = _signatureRows;
        RefreshQuarantine();
        BehaviorGrid.ItemsSource = _behaviorRows;
        PeGrid.ItemsSource = _peRows;
        ScheduledTasksGrid.ItemsSource = _taskRows;
        ServicesGrid.ItemsSource = _serviceRows;
        DriversGrid.ItemsSource = _driverRows;
        WindowsEventsGrid.ItemsSource = _eventRows;
        PersistenceFindingsGrid.ItemsSource = _persistenceFindingRows;
        ScanPathBox.Text = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        RealtimePathBox.Text = Directory.Exists(downloads) ? downloads : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        FilePathBox.Text = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        RefreshOverview();
        RefreshProcesses();
    }


    // Search and category filters operate on the existing local collection view only.
    private static void ApplyGridSearch(System.Windows.Controls.DataGrid? grid, string query, string field, string selected,
        string secondaryField = "", string secondarySelected = "")
    {
        // WPF can raise ComboBox.SelectionChanged while InitializeComponent is still
        // constructing the visual tree, before the corresponding DataGrid is assigned.
        // Ignore this early event; the default filter is "Все ...", so no state is lost.
        if (grid?.ItemsSource is null) return;
        var view = System.Windows.Data.CollectionViewSource.GetDefaultView(grid.ItemsSource);
        if (view is null) return;
        var normalized = query.Trim();
        view.Filter = item => item is not null && MatchesGridSearch(item, normalized) &&
            MatchesGridCategory(item, field, selected.Trim()) &&
            MatchesGridCategory(item, secondaryField, secondarySelected.Trim());
        view.Refresh();
    }

    private static bool MatchesGridSearch(object item, string query)
    {
        if (query.Length == 0) return true;
        foreach (var property in item.GetType().GetProperties(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public))
        {
            if (property.GetIndexParameters().Length != 0) continue;
            try
            {
                var value = property.GetValue(item);
                if (value is not null && value.ToString()?.Contains(query, StringComparison.OrdinalIgnoreCase) == true) return true;
            }
            catch (Exception) { /* Ignore an optional getter failure; other fields remain searchable. */ }
        }
        return false;
    }

    private static bool MatchesGridCategory(object item, string field, string selected)
    {
        if (string.IsNullOrWhiteSpace(selected) || selected.StartsWith("Все ", StringComparison.OrdinalIgnoreCase) ||
            selected.StartsWith("Любой ", StringComparison.OrdinalIgnoreCase)) return true;
        try
        {
            var value = item.GetType().GetProperty(field)?.GetValue(item);
            if (field == "IsTrusted" && value is bool trusted)
                return selected.StartsWith("Доверенные", StringComparison.Ordinal) ? trusted : !trusted;
            if (field == "SizeBytes" && value is long size)
                return selected switch
                {
                    "До 1 МиБ" => size < 1024L * 1024,
                    "1–100 МиБ" => size >= 1024L * 1024 && size <= 100L * 1024 * 1024,
                    "Более 100 МиБ" => size > 100L * 1024 * 1024,
                    _ => true
                };
            var text = value?.ToString() ?? string.Empty;
            if (field == "Level")
            {
                if (selected == "Критические / ошибки")
                    return text.Contains("Critical", StringComparison.OrdinalIgnoreCase) || text.Contains("Крит", StringComparison.OrdinalIgnoreCase) ||
                           text.Contains("Error", StringComparison.OrdinalIgnoreCase) || text.Contains("Ошибка", StringComparison.OrdinalIgnoreCase);
                if (selected == "Предупреждения")
                    return text.Contains("Warning", StringComparison.OrdinalIgnoreCase) || text.Contains("Предупреж", StringComparison.OrdinalIgnoreCase);
            }
            if (field == "Architecture") return text.Contains(selected, StringComparison.OrdinalIgnoreCase);
            if (field == "LogName") return string.Equals(text, selected, StringComparison.OrdinalIgnoreCase);
            if (field == "HasCertificate")
            {
                var hasCertificate = !string.IsNullOrWhiteSpace(item.GetType().GetProperty("Thumbprint")?.GetValue(item)?.ToString());
                return selected == "С сертификатом" ? hasCertificate : !hasCertificate;
            }
            if (field == "CertificateValidity")
            {
                var validity = item.GetType().GetProperty("CertificateValidity")?.GetValue(item)?.ToString() ?? "Нет сертификата";
                return string.Equals(validity, selected, StringComparison.OrdinalIgnoreCase);
            }
            if (field == "QuarantineAge" && value is DateTimeOffset quarantinedAt)
            {
                var age = DateTimeOffset.UtcNow - quarantinedAt;
                return selected switch
                {
                    "Последние 24 часа" => age >= TimeSpan.Zero && age <= TimeSpan.FromHours(24),
                    "Последние 7 дней" => age >= TimeSpan.Zero && age <= TimeSpan.FromDays(7),
                    "Последние 30 дней" => age >= TimeSpan.Zero && age <= TimeSpan.FromDays(30),
                    _ => true
                };
            }
            if (field == "ActionCategory")
            {
                return selected switch
                {
                    "Карантин" => text.Equals("quarantine", StringComparison.OrdinalIgnoreCase) ||
                                  text.Equals("restore", StringComparison.OrdinalIgnoreCase) ||
                                  text.Equals("permanent-delete", StringComparison.OrdinalIgnoreCase),
                    "AV" => text.StartsWith("av.", StringComparison.OrdinalIgnoreCase),
                    "Authenticode" => text.StartsWith("authenticode.", StringComparison.OrdinalIgnoreCase),
                    "PE-анализ" => text.StartsWith("pe.", StringComparison.OrdinalIgnoreCase),
                    "Инвентаризация Windows" => text.StartsWith("inventory.", StringComparison.OrdinalIgnoreCase) ||
                                                text.StartsWith("report.windows.", StringComparison.OrdinalIgnoreCase),
                    "База сигнатур" => text.StartsWith("database.", StringComparison.OrdinalIgnoreCase),
                    "Обслуживание" => text.StartsWith("applications.", StringComparison.OrdinalIgnoreCase) ||
                                      text.StartsWith("realtime.", StringComparison.OrdinalIgnoreCase) ||
                                      text.StartsWith("cleanup.", StringComparison.OrdinalIgnoreCase) ||
                                      text.StartsWith("files.", StringComparison.OrdinalIgnoreCase),
                    _ => true
                };
            }
            if (field == "Outcome")
            {
                var succeeded = text.Contains("completed", StringComparison.OrdinalIgnoreCase) ||
                                text.Contains("success", StringComparison.OrdinalIgnoreCase);
                return selected == "Успешные" ? succeeded : !succeeded;
            }
        }
        catch (Exception) { return false; }
        return true;
    }

    private static string SelectedFilter(System.Windows.Controls.ComboBox? combo) =>
        combo?.SelectedItem is System.Windows.Controls.ComboBoxItem item
            ? item.Content?.ToString() ?? string.Empty
            : string.Empty;

    private void ClearGridSearch_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: string name }) return;
        if (FindName(name) is System.Windows.Controls.TextBox box) box.Clear();
    }

    private void ExportFilteredGrid_Click(System.Windows.Controls.DataGrid grid, System.Windows.Controls.TextBlock status,
        string title, string prefix)
    {
        var view = System.Windows.Data.CollectionViewSource.GetDefaultView(grid.ItemsSource);
        var rows = view?.Cast<object>().ToArray() ?? Array.Empty<object>();
        ExportRowsToJson(rows, status, title, prefix);
    }

    private void ExportRowsToJson(object[] rows, System.Windows.Controls.TextBlock status,
        string title, string prefix)
    {
        if (rows.Length == 0) { status.Text = "Нет строк для экспорта с текущими фильтрами."; return; }
        var dialog = new SaveFileDialog { Title = title, Filter = "JSON (*.json)|*.json", DefaultExt = ".json",
            AddExtension = true, FileName = $"{prefix}-{DateTime.Now:yyyyMMdd-HHmmss}.json", OverwritePrompt = true };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            var json = System.Text.Json.JsonSerializer.Serialize(rows, new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(dialog.FileName, json, new System.Text.UTF8Encoding(false));
            status.Text = $"Экспортировано строк: {rows.Length} (с учётом текущих фильтров).";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                   System.Security.SecurityException or System.Text.Json.JsonException)
        {
            App.ErrorAnalyzer.Record(ex, "Экспорт отфильтрованных результатов");
            status.Text = $"Экспорт не выполнен: {ex.Message}";
        }
    }

    private void ExportFilteredGridCsv_Click(System.Windows.Controls.DataGrid grid, System.Windows.Controls.TextBlock status,
        string title, string prefix)
    {
        var view = System.Windows.Data.CollectionViewSource.GetDefaultView(grid.ItemsSource);
        var rows = view?.Cast<object>().ToArray() ?? Array.Empty<object>();
        ExportRowsToCsv(rows, status, title, prefix);
    }

    private static string CsvCell(object? value)
    {
        var text = value switch
        {
            null => string.Empty,
            DateTime date => date.ToUniversalTime().ToString("O", System.Globalization.CultureInfo.InvariantCulture),
            DateTimeOffset date => date.ToUniversalTime().ToString("O", System.Globalization.CultureInfo.InvariantCulture),
            _ => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty
        };
        return "\"" + text.Replace("\"", "\"\"") + "\"";
    }

    private void ExportRowsToCsv(object[] rows, System.Windows.Controls.TextBlock status,
        string title, string prefix)
    {
        if (rows.Length == 0) { status.Text = "Нет строк для экспорта с текущими фильтрами."; return; }
        var properties = rows[0].GetType().GetProperties(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public)
            .Where(property => property.GetIndexParameters().Length == 0 &&
                (property.PropertyType.IsPrimitive || property.PropertyType.IsEnum ||
                 property.PropertyType == typeof(string) || property.PropertyType == typeof(decimal) ||
                 property.PropertyType == typeof(DateTime) || property.PropertyType == typeof(DateTimeOffset) ||
                 Nullable.GetUnderlyingType(property.PropertyType) is Type underlying &&
                 (underlying.IsPrimitive || underlying.IsEnum || underlying == typeof(decimal) ||
                  underlying == typeof(DateTime) || underlying == typeof(DateTimeOffset))))
            .ToArray();
        if (properties.Length == 0) { status.Text = "Нет доступных простых полей для CSV."; return; }

        var dialog = new SaveFileDialog { Title = title, Filter = "CSV UTF-8 (*.csv)|*.csv", DefaultExt = ".csv",
            AddExtension = true, FileName = $"{prefix}-{DateTime.Now:yyyyMMdd-HHmmss}.csv", OverwritePrompt = true };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            var lines = new List<string>(rows.Length + 1)
            {
                string.Join(",", properties.Select(property => CsvCell(property.Name)))
            };
            foreach (var row in rows)
                lines.Add(string.Join(",", properties.Select(property =>
                {
                    try { return CsvCell(property.GetValue(row)); }
                    catch (Exception) { return CsvCell("[unavailable]"); }
                })));
            File.WriteAllText(dialog.FileName, string.Join(Environment.NewLine, lines) + Environment.NewLine,
                new System.Text.UTF8Encoding(true));
            status.Text = $"Экспортировано строк CSV: {rows.Length} (с учётом текущих фильтров).";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                   System.Security.SecurityException)
        {
            App.ErrorAnalyzer.Record(ex, "Экспорт отфильтрованных результатов CSV");
            status.Text = $"CSV-экспорт не выполнен: {ex.Message}";
        }
    }

    private void PeGrid_ExportCsv_Click(object sender, RoutedEventArgs e) => ExportFilteredGridCsv_Click(PeGrid, PeStatus, "CSV PE-анализ", "NEXUS-PE");
    private void WindowsEventsGrid_ExportCsv_Click(object sender, RoutedEventArgs e) => ExportFilteredGridCsv_Click(WindowsEventsGrid, WindowsEventsStatus, "CSV события Windows", "NEXUS-Windows-Events");
    private void SignatureGrid_ExportCsv_Click(object sender, RoutedEventArgs e) => ExportFilteredGridCsv_Click(SignatureGrid, SignatureStatus, "CSV Authenticode", "NEXUS-Authenticode");
    private void QuarantineGrid_ExportCsv_Click(object sender, RoutedEventArgs e) => ExportFilteredGridCsv_Click(QuarantineGrid, QuarantineStatus, "CSV карантин", "NEXUS-Quarantine");
    private void ActionAuditGrid_ExportCsv_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var verified = _actionAudit.ReadAll();
            var selected = SelectedFilter(ActionAuditOutcomeFilter);
            var rows = verified.Where(entry =>
                MatchesGridSearch(entry, ActionAuditSearchBox.Text.Trim()) &&
                MatchesGridCategory(entry, "Outcome", selected) &&
                MatchesGridCategory(entry, "ActionCategory", SelectedFilter(ActionAuditCategoryFilter))).Cast<object>().ToArray();
            ExportRowsToCsv(rows, ActionAuditStatus, "CSV проверенный журнал действий", "NEXUS-Actions");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                   System.Security.SecurityException)
        {
            App.ErrorAnalyzer.Record(ex, "Проверка целостности перед CSV-экспортом журнала действий");
            ActionAuditStatus.Text = $"CSV-экспорт заблокирован: {ex.Message}";
            MessageBox.Show(this, "Журнал не прошёл проверку целостности. CSV-экспорт отменён.\\n\\n" + ex.Message,
                "NEXUS Security — журнал повреждён", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void PeSearch_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyGridSearch(PeGrid, PeSearchBox.Text, "Architecture", SelectedFilter(PeArchitectureFilter));
    }
    private void PeArchitectureFilter_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyGridSearch(PeGrid, PeSearchBox.Text, "Architecture", SelectedFilter(PeArchitectureFilter));
    }

    private void WindowsEventsSearch_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyGridSearch(WindowsEventsGrid, WindowsEventsSearchBox.Text, "Level", SelectedFilter(WindowsEventsLevelFilter), "LogName", SelectedFilter(WindowsEventsLogFilter));
    }
    private void WindowsEventsLevelFilter_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyGridSearch(WindowsEventsGrid, WindowsEventsSearchBox.Text, "Level", SelectedFilter(WindowsEventsLevelFilter), "LogName", SelectedFilter(WindowsEventsLogFilter));
    }
    private void WindowsEventsLogFilter_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyGridSearch(WindowsEventsGrid, WindowsEventsSearchBox.Text, "Level", SelectedFilter(WindowsEventsLevelFilter), "LogName", SelectedFilter(WindowsEventsLogFilter));
    }

    private void ApplySignatureFilters()
    {
        if (!IsLoaded || SignatureGrid?.ItemsSource is null) return;
        var view = CollectionViewSource.GetDefaultView(SignatureGrid.ItemsSource);
        if (view is null) return;
        var query = SignatureSearchBox.Text.Trim();
        var trust = SelectedFilter(SignatureTrustFilter);
        var certificate = SelectedFilter(SignatureCertificateFilter);
        var validity = SelectedFilter(SignatureValidityFilter);
        view.Filter = item => item is not null &&
            MatchesGridSearch(item, query) &&
            MatchesGridCategory(item, "IsTrusted", trust) &&
            MatchesGridCategory(item, "HasCertificate", certificate) &&
            MatchesGridCategory(item, "CertificateValidity", validity);
        view.Refresh();
    }

    private void SignatureSearch_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplySignatureFilters();
    }
    private void SignatureTrustFilter_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplySignatureFilters();
    }
    private void SignatureCertificateFilter_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplySignatureFilters();
    }
    private void SignatureValidityFilter_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplySignatureFilters();
    }

    private void QuarantineSearch_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyGridSearch(QuarantineGrid, QuarantineSearchBox.Text, "SizeBytes", SelectedFilter(QuarantineSizeFilter), "QuarantineAge", SelectedFilter(QuarantineAgeFilter));
    }
    private void QuarantineSizeFilter_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyGridSearch(QuarantineGrid, QuarantineSearchBox.Text, "SizeBytes", SelectedFilter(QuarantineSizeFilter), "QuarantineAge", SelectedFilter(QuarantineAgeFilter));
    }
    private void QuarantineAgeFilter_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyGridSearch(QuarantineGrid, QuarantineSearchBox.Text, "SizeBytes", SelectedFilter(QuarantineSizeFilter), "QuarantineAge", SelectedFilter(QuarantineAgeFilter));
    }

    private void ActionAuditSearch_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyGridSearch(ActionAuditGrid, ActionAuditSearchBox.Text, "Outcome", SelectedFilter(ActionAuditOutcomeFilter), "ActionCategory", SelectedFilter(ActionAuditCategoryFilter));
    }
    private void ActionAuditOutcomeFilter_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyGridSearch(ActionAuditGrid, ActionAuditSearchBox.Text, "Outcome", SelectedFilter(ActionAuditOutcomeFilter), "ActionCategory", SelectedFilter(ActionAuditCategoryFilter));
    }
    private void ActionAuditCategoryFilter_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyGridSearch(ActionAuditGrid, ActionAuditSearchBox.Text, "Outcome", SelectedFilter(ActionAuditOutcomeFilter), "ActionCategory", SelectedFilter(ActionAuditCategoryFilter));
    }

    private void PeGrid_Export_Click(object sender, RoutedEventArgs e) => ExportFilteredGrid_Click(PeGrid, PeStatus, "Экспорт результатов PE-анализа", "NEXUS-PE");
    private void WindowsEventsGrid_Export_Click(object sender, RoutedEventArgs e) => ExportFilteredGrid_Click(WindowsEventsGrid, WindowsEventsStatus, "Экспорт событий Windows", "NEXUS-Windows-Events");
    private void SignatureGrid_Export_Click(object sender, RoutedEventArgs e) => ExportFilteredGrid_Click(SignatureGrid, SignatureStatus, "Экспорт Authenticode", "NEXUS-Authenticode");
    private void QuarantineGrid_Export_Click(object sender, RoutedEventArgs e) => ExportFilteredGrid_Click(QuarantineGrid, QuarantineStatus, "Экспорт карантина", "NEXUS-Quarantine");
    private void ActionAuditGrid_Export_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            // Re-verify the hash chain at export time instead of trusting cached grid rows.
            var verified = _actionAudit.ReadAll();
            var selected = SelectedFilter(ActionAuditOutcomeFilter);
            var rows = verified.Where(entry =>
                MatchesGridSearch(entry, ActionAuditSearchBox.Text.Trim()) &&
                MatchesGridCategory(entry, "Outcome", selected) &&
                MatchesGridCategory(entry, "ActionCategory", SelectedFilter(ActionAuditCategoryFilter))).Cast<object>().ToArray();
            ExportRowsToJson(rows, ActionAuditStatus, "Экспорт проверенного журнала действий", "NEXUS-Actions");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                   System.Security.SecurityException)
        {
            App.ErrorAnalyzer.Record(ex, "Проверка целостности перед экспортом журнала действий");
            ActionAuditStatus.Text = $"Экспорт заблокирован: {ex.Message}";
            MessageBox.Show(this, "Журнал не прошёл проверку целостности. Экспорт отменён.\n\n" + ex.Message,
                "NEXUS Security — журнал повреждён", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void NavigateToTab_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: string indexText } ||
            !int.TryParse(indexText, out var index) || index < 0 || index >= MainNavigation.Items.Count)
            return;
        MainNavigation.SelectedIndex = index;
    }


    private async void QuickDiagnostics_Click(object sender, RoutedEventArgs e)
    {
        if (_scanCancellation is not null || _monitorCancellation is not null)
        {
            QuickDiagnosticsStatus.Text = "Диагностика уже выполняется. Дождись завершения текущих операций.";
            return;
        }

        QuickDiagnosticsButton.IsEnabled = false;
        QuickDiagnosticsStatus.Text = "Собираю сведения о системе, программах, автозагрузке и процессах…";
        try
        {
            RefreshOverview();
            RefreshProcesses();
            LoadApplications_Click(this, new RoutedEventArgs());
            LoadStartup_Click(this, new RoutedEventArgs());
            // Inventory operations are awaited as part of the same run. Their UI event
            // handlers delegate to these Task methods, avoiding false completion reports.
            var inventoryTasks = Task.WhenAll(RefreshPersistenceInventoryAsync(), RefreshWindowsEventsAsync());

            // Await inventory, process monitoring and AV scanning before reporting completion.
            var profilePath = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            ScanPathBox.Text = profilePath;
            QuickDiagnosticsStatus.Text = "Идёт наблюдение за процессами (30 секунд) и локальное сканирование профиля…";
            TryAudit("diagnostics.full", "started", "scope=user-profile; process-monitor=30s; applications; startup; persistence; event-logs");
            await Task.WhenAll(inventoryTasks, RunProcessMonitorAsync(), RunAvScanAsync(profilePath));
            var inventoryWarnings = new[]
            {
                PersistenceStatus.Text.StartsWith("Инвентаризация не завершена", StringComparison.OrdinalIgnoreCase),
                WindowsEventsStatus.Text.StartsWith("Чтение журналов не завершено", StringComparison.OrdinalIgnoreCase),
                _lastStartupSnapshot is null || _lastStartupSnapshot.Warnings.Count > 0
            }.Count(x => x);
            QuickDiagnosticsStatus.Text = $"Диагностика завершена. Программ: {_appRows.Count}; автозагрузка: {_startupRows.Count}; задач: {_taskRows.Count}; служб: {_serviceRows.Count}; драйверов: {_driverRows.Count}; событий Windows: {_eventRows.Count}; снимков процессов: {_monitorSnapshots.Count}; находок NEXUS AV: {_findingRows.Count}; ошибок инвентаризации: {inventoryWarnings}. Это не гарантия отсутствия вредоносного ПО.";
            TryAudit("diagnostics.full", "completed", $"applications={_appRows.Count}; startup={_startupRows.Count}; events={_eventRows.Count}; process-snapshots={_monitorSnapshots.Count}; av-findings={_findingRows.Count}");
        }
        catch (Exception ex)
        {
            App.ErrorAnalyzer.Record(ex, "Полная диагностика ПК");
            QuickDiagnosticsStatus.Text = $"Диагностика запущена не полностью: {ex.Message}";
        }
        finally
        {
            QuickDiagnosticsButton.IsEnabled = true;
        }
    }

    private void GameMode_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var message = _gameMode.IsEnabled ? _gameMode.Disable() : _gameMode.Enable();
            GameModeButton.Content = _gameMode.IsEnabled
                ? "🎮  Игровой режим: выключить"
                : "🎮  Игровой режим: включить";
            GameModeButton.Background = _gameMode.IsEnabled
                ? new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(36, 107, 85))
                : new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(49, 84, 122));
            QuickDiagnosticsStatus.Text = message + " Режим не отключает защиту и системные службы.";
            TryAudit("gaming.power-plan", _gameMode.IsEnabled ? "enabled" : "restored", message);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            App.ErrorAnalyzer.Record(ex, "Переключение игрового режима");
            QuickDiagnosticsStatus.Text = $"Игровой режим не изменён: {ex.Message}";
            MessageBox.Show(this, ex.Message, "NEXUS Security — игровой режим", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void RefreshOverview_Click(object sender, RoutedEventArgs e) => RefreshOverview();
    private void RefreshOverview()
    {
        var info = _system.Capture();
        SystemSummary.Text = $"{info.OperatingSystem} · {info.Architecture} · {info.Processor} · "
            + $"{info.LogicalProcessors} логических CPU · RAM {info.TotalMemoryGb:F1} ГБ";
    }

    private void RefreshProcesses_Click(object sender, RoutedEventArgs e) => RefreshProcesses();
    private void RefreshProcesses()
    {
        DisplaySamples(_monitor.Capture().ToArray());
        SaveReportButton.IsEnabled = _lastSamples.Length > 0;
    }

    private void DisplaySamples(ProcessSample[] samples)
    {
        _lastSamples = samples;
        _rows.Clear();
        foreach (var sample in samples) _rows.Add(sample);
        ProcessCountValue.Text = samples.Length.ToString();
        CpuValue.Text = samples.Length == 0 ? "—" : $"{samples.Max(x => x.CpuPercent):F1}% max";
        StatusText.Text = $"Обновлено: {DateTime.Now:HH:mm:ss}";
    }

    private async void MonitorButton_Click(object sender, RoutedEventArgs e) => await RunProcessMonitorAsync();

    private async Task RunProcessMonitorAsync()
    {
        if (_monitorCancellation is not null) return;
        _monitorCancellation = new CancellationTokenSource();
        _monitorSnapshots.Clear();
        _monitorStartedAt = DateTimeOffset.UtcNow;
        _monitorFinishedAt = null;
        MonitorButton.IsEnabled = false;
        StopMonitorButton.IsEnabled = true;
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
            RefreshBehaviorFindings();
            MonitorValue.Text = "Завершено";
            StatusText.Text = $"Наблюдение завершено. Снимков: {_monitorSnapshots.Count}.";
            SaveReportButton.IsEnabled = true;
        }
        catch (OperationCanceledException)
        {
            _monitorFinishedAt = DateTimeOffset.UtcNow;
            RefreshBehaviorFindings();
            MonitorValue.Text = "Остановлено";
            StatusText.Text = "Мониторинг отменён.";
            SaveReportButton.IsEnabled = _monitorSnapshots.Count > 0;
        }
        finally
        {
            _monitorCancellation.Dispose();
            _monitorCancellation = null;
            MonitorButton.IsEnabled = true;
            StopMonitorButton.IsEnabled = false;
        }
    }

    private void StopMonitor_Click(object sender, RoutedEventArgs e)
    {
        if (_monitorCancellation is null) return;
        StopMonitorButton.IsEnabled = false;
        StatusText.Text = "Остановка наблюдения…";
        _monitorCancellation.Cancel();
    }

    private void RefreshBehaviorFindings()
    {
        _behaviorRows.Clear();
        foreach (var finding in _behaviorAnalyzer.Analyze(_monitorSnapshots))
            _behaviorRows.Add(finding);
        BehaviorStatus.Text = _monitorSnapshots.Count < 10
            ? "Недостаточно данных: нужно минимум 10 снимков."
            : $"Кандидатов для ручной проверки: {_behaviorRows.Count}. Высокая нагрузка сама по себе не доказывает майнинг.";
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
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            ReportService.Save(dialog.FileName, _monitorSnapshots, _lastSamples,
                _monitorStartedAt, _monitorFinishedAt);
            StatusText.Text = $"Отчёт сохранён: {dialog.FileName}";
            MessageBox.Show(this, "Отчёт сохранён локально. Перед отправкой проверь пути к файлам.",
                "NEXUS Security", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            App.ErrorAnalyzer.Record(ex, "Экспорт отчёта процессов");
            StatusText.Text = "Не удалось сохранить отчёт.";
            MessageBox.Show(this, ex.Message, "NEXUS Security", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void LoadApplications_Click(object sender, RoutedEventArgs e)
    {
        _appRows.Clear();
        foreach (var app in _applications.GetInstalledApplications()) _appRows.Add(app);
        AppsStatus.Text = $"Найдено программ: {_appRows.Count}.";
    }

    private async void UninstallSelected_Click(object sender, RoutedEventArgs e)
    {
        var selected = _appRows.Where(x => x.IsSelected).ToArray();
        if (selected.Length == 0)
        {
            MessageBox.Show(this, "Сначала отметь программы галочками.", "NEXUS Security");
            return;
        }
        var names = string.Join(Environment.NewLine, selected.Select(x => "• " + x.DisplayName));
        if (MessageBox.Show(this,
                $"Будут по очереди запущены зарегистрированные EXE-деинсталляторы выбранных приложений. Остаточные файлы автоматически не удаляются.{Environment.NewLine}{Environment.NewLine}{names}{Environment.NewLine}{Environment.NewLine}Продолжить?",
                "Подтверждение удаления", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;

        var launched = 0; var skipped = 0;
        foreach (var app in selected)
        {
            if (string.IsNullOrWhiteSpace(app.UninstallString)) { skipped++; continue; }
            try
            {
                var parsed = ParseUninstallCommand(app.UninstallString);
                if (parsed is null) { skipped++; continue; }
                var start = new ProcessStartInfo(parsed.Value.FileName, parsed.Value.Arguments)
                {
                    UseShellExecute = true,
                    WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System)
                };
                using var process = Process.Start(start);
                if (process is not null)
                {
                    launched++;
                    await process.WaitForExitAsync();
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or
                                       UnauthorizedAccessException or IOException) {
            App.ErrorAnalyzer.Record(ex, "Запуск деинсталляторов"); skipped++; }
        }
        AppsStatus.Text = $"Запущено деинсталляторов: {launched}; пропущено: {skipped}.";
        TryAudit("applications.uninstall", "completed", $"launched={launched}; skipped={skipped}; selected={selected.Length}");
        MessageBox.Show(this, "Штатные деинсталляторы завершили работу или были запущены. Обнови список и проверь результат вручную.",
            "NEXUS Security", MessageBoxButton.OK, MessageBoxImage.Information);
        LoadApplications_Click(this, new RoutedEventArgs());
    }

    private static (string FileName, string Arguments)? ParseUninstallCommand(string command)
    {
        var value = Environment.ExpandEnvironmentVariables(command.Trim());
        if (value.Length == 0) return null;
        string executable;
        string arguments;
        if (value.StartsWith('"'))
        {
            var end = value.IndexOf('"', 1);
            if (end <= 1) return null;
            executable = value[1..end];
            arguments = value[(end + 1)..].Trim();
        }
        else
        {
            var exeEnd = value.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exeEnd >= 0)
            {
                exeEnd += 4;
                executable = value[..exeEnd].Trim();
                arguments = value[exeEnd..].Trim();
            }
            else return null;
        }
        if (!Path.GetExtension(executable).Equals(".exe", StringComparison.OrdinalIgnoreCase)) return null;
        if (Path.GetFileName(executable).Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase))
            arguments = System.Text.RegularExpressions.Regex.Replace(arguments, @"(?i)(^|\s)/I(?=\s*\{)", "$1/X");
        return File.Exists(executable) || Path.GetFileName(executable).Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase)
            ? (executable, arguments) : null;
    }

    private void LoadStartup_Click(object sender, RoutedEventArgs e)
    {
        _startupRows.Clear();
        _lastStartupSnapshot = _startup.CaptureSnapshot();
        foreach (var entry in _lastStartupSnapshot.Entries) _startupRows.Add(entry);
        StatusText.Text = _lastStartupSnapshot.Warnings.Count == 0
            ? $"Элементов автозагрузки: {_startupRows.Count}. Только просмотр."
            : $"Элементов автозагрузки: {_startupRows.Count}. Не удалось прочитать источников: {_lastStartupSnapshot.Warnings.Count}.";
        if (_lastStartupSnapshot.Warnings.Count > 0)
            MessageBox.Show(this, string.Join(Environment.NewLine, _lastStartupSnapshot.Warnings),
                "NEXUS Security — неполная проверка автозагрузки", MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    private async void ScanFolder_Click(object sender, RoutedEventArgs e) => await RunAvScanAsync(ScanPathBox.Text.Trim());

    private async Task RunAvScanAsync(string path)
    {
        if (_scanCancellation is not null || string.IsNullOrWhiteSpace(path)) return;
        _scanCancellation = new CancellationTokenSource();
        ScanButton.IsEnabled = false;
        ScanCancelButton.IsEnabled = true;
        ScanStatus.Text = "Сканирование NEXUS AV…";
        StatusText.Text = "NEXUS AV: сканирование запущено.";
        try
        {
            var token = _scanCancellation.Token;
            var progress = new Progress<int>(value =>
            {
                ScanStatus.Text = $"Сканирование NEXUS AV: {value}%";
                StatusText.Text = $"NEXUS AV: {value}%";
            });
            var findings = await _scanner.ScanAsync(path, token, progress);
            _findingRows.Clear();
            foreach (var finding in findings) _findingRows.Add(finding);
            var stats = _scanner.LastScanStatistics;
            ScanStatus.Text = $"Завершено: найдено объектов {stats.Discovered}, проверено {stats.Scanned}, пропущено {stats.Skipped}; внимания требуют {_findingRows.Count}." + (stats.LimitReached ? " Достигнут лимит 100 000 файлов." : "") + " Отсутствие совпадений не гарантирует безопасность.";
            StatusText.Text = $"NEXUS AV завершил проверку: файлов {stats.Scanned}, находок {_findingRows.Count}.";
            TryAudit("av.scan", "completed", $"{path}; checked={stats.Scanned}; findings={_findingRows.Count}; skipped={stats.Skipped}");
        }
        catch (OperationCanceledException)
        {
            ScanStatus.Text = "Сканирование отменено пользователем. Частичный результат не считается полной проверкой.";
            StatusText.Text = "NEXUS AV: сканирование отменено.";
            TryAudit("av.scan", "cancelled", path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            App.ErrorAnalyzer.Record(ex, "Сканирование NEXUS AV");
            ScanStatus.Text = $"Ошибка сканирования: {ex.Message}";
            StatusText.Text = "NEXUS AV: ошибка сканирования.";
            TryAudit("av.scan", "failed", path);
        }
        finally
        {
            _scanCancellation.Dispose();
            _scanCancellation = null;
            ScanButton.IsEnabled = true;
            ScanCancelButton.IsEnabled = false;
        }
    }

    private void CancelScan_Click(object sender, RoutedEventArgs e)
    {
        if (_scanCancellation is null) return;
        ScanCancelButton.IsEnabled = false;
        ScanStatus.Text = "Отмена сканирования…";
        _scanCancellation.Cancel();
    }

    private async void ToggleRealtimeProtection_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_realTimeProtection.IsRunning)
            {
                await _realTimeProtection.StopAsync();
                RealtimeToggleButton.Content = "Включить наблюдение";
                RealtimePathBox.IsEnabled = true;
            }
            else
            {
                _realTimeProtection.Start(RealtimePathBox.Text.Trim());
                RealtimeToggleButton.Content = "Остановить наблюдение";
                RealtimePathBox.IsEnabled = false;
            }
            UpdateRealtimeStatus();
            TryAudit("realtime.toggle", _realTimeProtection.IsRunning ? "started" : "stopped", RealtimePathBox.Text.Trim());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                   InvalidOperationException or System.Security.SecurityException)
        {
            App.ErrorAnalyzer.Record(ex, "Переключение файлового наблюдения");
            RealtimeStatus.Text = $"Не удалось изменить режим наблюдения: {ex.Message}";
            TryAudit("realtime.toggle", "failed", ex.GetType().Name);
        }
    }

    private void OnRealtimeFindingDetected(SecurityFinding finding)
    {
        Dispatcher.InvokeAsync(() =>
        {
            _findingRows.Insert(0, finding);
            RealtimeStatus.Text = $"Обнаружен объект для проверки: {Path.GetFileName(finding.Path)} · {finding.Severity}.";
        });
    }

    private void OnRealtimeStatusChanged(string message)
    {
        Dispatcher.InvokeAsync(() => RealtimeStatus.Text = message);
    }

    private void UpdateRealtimeStatus()
    {
        RealtimeStatus.Text = _realTimeProtection.IsRunning
            ? $"Наблюдение активно. Очередь: до {RealTimeProtectionService.QueueCapacity}; пропущено событий: {_realTimeProtection.DroppedEvents}; ошибок наблюдателя: {_realTimeProtection.WatcherErrors}; ошибок сверки: {_realTimeProtection.ReconciliationErrors}; сверено кандидатов: {_realTimeProtection.ReconciledFiles}."
            : "Наблюдение выключено.";
    }

    private void MainWindow_Closed(object? sender, EventArgs e)
    {
        _monitorCancellation?.Cancel();
        _scanCancellation?.Cancel();
        if (_gameMode.IsEnabled)
        {
            try { _gameMode.Disable(); }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
            {
                App.ErrorAnalyzer.Record(ex, "Восстановление схемы питания при закрытии NEXUS");
            }
        }
        _realTimeProtection.FindingDetected -= OnRealtimeFindingDetected;
        _realTimeProtection.StatusChanged -= OnRealtimeStatusChanged;
        _realTimeProtection.Dispose();
    }

    private void ImportSignatureDatabase_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Выбрать локальную базу сигнатур NEXUS",
            Filter = "JSON база сигнатур (*.json)|*.json",
            Multiselect = false,
            CheckFileExists = true
        };
        if (dialog.ShowDialog(this) != true) return;

        try
        {
            var status = _signatureDatabase.InstallFromFile(dialog.FileName);
            _scanner.ReloadSignatures();
            SignatureDatabaseStatus.Text = $"{status.Message} Загружено в сканер: {_scanner.SignatureCount}.";
            TryAudit("database.import", "completed", $"{dialog.FileName}; signatures={status.SignatureCount}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                   ArgumentException or System.Security.SecurityException or
                                   System.Text.Json.JsonException or InvalidDataException)
        {
            App.ErrorAnalyzer.Record(ex, "Импорт базы сигнатур");
            SignatureDatabaseStatus.Text = $"Импорт отклонён: {ex.Message}";
            TryAudit("database.import", "failed", dialog.FileName);
        }
    }

    private void RestoreSignatureDatabase_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var status = _signatureDatabase.RestoreBackup();
            _scanner.ReloadSignatures();
            SignatureDatabaseStatus.Text = $"{status.Message} Загружено в сканер: {_scanner.SignatureCount}.";
            TryAudit("database.restore", "completed", $"signatures={status.SignatureCount}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                   ArgumentException or System.Security.SecurityException or InvalidDataException)
        {
            App.ErrorAnalyzer.Record(ex, "Восстановление базы сигнатур");
            SignatureDatabaseStatus.Text = $"Откат не выполнен: {ex.Message}";
            TryAudit("database.restore", "failed", ex.GetType().Name);
        }
    }

    private async void VerifyAuthenticode_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Выбрать файлы для проверки Authenticode",
            Filter = "Исполняемые файлы (*.exe;*.dll;*.sys;*.msi)|*.exe;*.dll;*.sys;*.msi|Все файлы (*.*)|*.*",
            Multiselect = true,
            CheckFileExists = true
        };
        if (dialog.ShowDialog(this) != true) return;

        _signatureRows.Clear();
        SignatureStatus.Text = $"Проверка: 0 / {dialog.FileNames.Length}";
        VerifySignatureButton.IsEnabled = false;
        try
        {
            var paths = dialog.FileNames;
            for (var index = 0; index < paths.Length; index++)
            {
                try
                {
                    var result = await Task.Run(() => _authenticode.Verify(paths[index]));
                    _signatureRows.Add(result);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                           ArgumentException or System.Security.SecurityException or
                                           DllNotFoundException or EntryPointNotFoundException or
                                           BadImageFormatException or System.Runtime.InteropServices.SEHException)
                {
            App.ErrorAnalyzer.Record(ex, "Проверка Authenticode");
                    _signatureRows.Add(new AuthenticodeVerificationResult(
                        paths[index], OperatingSystem.IsWindows(), false, 0, "CHECK_ERROR",
                        ex.Message, null, null, null, DateTimeOffset.UtcNow));
                }
                var audited = _signatureRows[^1];
                TryAudit("authenticode.verify", audited.IsTrusted ? "trusted-by-windows" :
                    audited.IsSupportedPlatform ? "not-trusted-or-unsigned" : "unsupported-platform",
                    $"{Path.GetFileName(paths[index])}; code={audited.StatusCode}");
                SignatureStatus.Text = $"Проверка: {index + 1} / {paths.Length}";
            }

            var trusted = _signatureRows.Count(x => x.IsTrusted);
            var unsupported = _signatureRows.Count(x => !x.IsSupportedPlatform);
            SignatureTotalValue.Text = _signatureRows.Count.ToString("N0");
            SignatureTrustedValue.Text = trusted.ToString("N0");
            SignatureOtherValue.Text = (_signatureRows.Count - trusted).ToString("N0");
            SignatureStatus.Text = $"Проверено: {_signatureRows.Count}; доверенных по политике Windows: {trusted}; неподдерживаемая платформа: {unsupported}. Отсутствие доверенной подписи не доказывает заражение.";
        }
        finally
        {
            VerifySignatureButton.IsEnabled = true;
        }
    }






    private void ExportWindowsAuditReport_Click(object sender, RoutedEventArgs e)
    {
        if (_lastPersistenceSnapshot is null && _lastEventSnapshot is null)
        {
            MessageBox.Show(this, "Сначала собери системную инвентаризацию или журналы Windows.",
                "NEXUS Security", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var dialog = new SaveFileDialog
        {
            Title = "Сохранить локальный отчёт NEXUS Security",
            Filter = "JSON отчёт (*.json)|*.json",
            FileName = $"NEXUS-Security-Audit-{DateTime.Now:yyyyMMdd-HHmmss}.json",
            AddExtension = true,
            DefaultExt = ".json",
            OverwritePrompt = true
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            var path = _auditReport.Save(dialog.FileName, _lastPersistenceSnapshot,
                _lastEventSnapshot, _persistenceFindingRows.ToArray(), _startupRows.ToArray());
            WindowsEventsStatus.Text = $"Отчёт сохранён: {path}";
            TryAudit("report.windows.export", "completed", path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                   System.Security.SecurityException)
        {
            App.ErrorAnalyzer.Record(ex, "Экспорт отчёта Windows");
            WindowsEventsStatus.Text = $"Не удалось сохранить отчёт: {ex.Message}";
            TryAudit("report.windows.export", "failed", dialog.FileName);
        }
    }

    private void AnalyzePersistence_Click(object sender, RoutedEventArgs e)
    {
        _persistenceFindingRows.Clear();
        if (_lastPersistenceSnapshot is null)
        {
            PersistenceRiskStatus.Text = "Сначала собери инвентаризацию задач, служб и драйверов.";
            return;
        }
        foreach (var finding in _persistenceRiskAnalyzer.Analyze(_taskRows, _serviceRows, _driverRows))
            _persistenceFindingRows.Add(finding);

        _startupRows.Clear();
        _lastStartupSnapshot = _startup.CaptureSnapshot();
        foreach (var entry in _lastStartupSnapshot.Entries) _startupRows.Add(entry);
        foreach (var finding in _persistenceRiskAnalyzer.AnalyzeStartup(_startupRows))
            _persistenceFindingRows.Add(finding);

        var startupWarningText = _lastStartupSnapshot.Warnings.Count == 0
            ? string.Empty
            : $" Не удалось прочитать источников автозагрузки: {_lastStartupSnapshot.Warnings.Count}.";
        PersistenceRiskStatus.Text = _persistenceFindingRows.Count == 0
            ? $"Проверено точек закрепления и автозагрузки: {_taskRows.Count + _serviceRows.Count + _driverRows.Count + _startupRows.Count}. Признаков по текущим правилам не найдено; это не доказывает безопасность.{startupWarningText}"
            : $"Требуют ручной проверки: {_persistenceFindingRows.Count} (включая автозагрузку). Это эвристические признаки, не вердикт о заражении.{startupWarningText}";
    }

    private async void RefreshWindowsEvents_Click(object sender, RoutedEventArgs e) => await RefreshWindowsEventsAsync();

    private async Task RefreshWindowsEventsAsync()
    {
        WindowsEventsRefreshButton.IsEnabled = false;
        WindowsEventsStatus.Text = "Чтение журналов System, Application и доступных событий Security за 7 дней…";
        _eventRows.Clear();
        try
        {
            var snapshot = await _eventLogAudit.CaptureAsync();
            _lastEventSnapshot = snapshot;
            foreach (var item in snapshot.Events) _eventRows.Add(item);
            WindowsEventsStatus.Text = $"Событий: {_eventRows.Count} · Период: {snapshot.LookbackDays} дней · Снимок: {snapshot.CapturedAtUtc.ToLocalTime():g}";
            var criticalEvents = _eventRows.Count(x =>
                x.Level.Contains("Critical", StringComparison.OrdinalIgnoreCase) ||
                x.Level.Contains("Крит", StringComparison.OrdinalIgnoreCase) ||
                x.Level.Contains("Error", StringComparison.OrdinalIgnoreCase) ||
                x.Level.Contains("Ошибка", StringComparison.OrdinalIgnoreCase));
            WindowsEventsTotalValue.Text = _eventRows.Count.ToString("N0");
            WindowsEventsCriticalValue.Text = criticalEvents.ToString("N0");
            WindowsEventsWarningValue.Text = snapshot.Warnings.Count.ToString("N0");
            WindowsEventsWarnings.Text = snapshot.Warnings.Count == 0
                ? "Только чтение. События не изменяются и не отправляются в сеть."
                : string.Join(Environment.NewLine, snapshot.Warnings);
            TryAudit("inventory.windows-events", "completed",
                $"events={snapshot.Events.Count}; warnings={snapshot.Warnings.Count}; lookbackDays={snapshot.LookbackDays}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or
                                   System.ComponentModel.Win32Exception or System.Text.Json.JsonException or
                                   PlatformNotSupportedException or OperationCanceledException)
        {
            _lastEventSnapshot = null;
            App.ErrorAnalyzer.Record(ex, "Чтение журналов Windows");
            WindowsEventsStatus.Text = $"Чтение журналов не завершено: {ex.Message}";
        }
        finally { WindowsEventsRefreshButton.IsEnabled = true; }
    }

    private async void RefreshPersistenceInventory_Click(object sender, RoutedEventArgs e) => await RefreshPersistenceInventoryAsync();

    private async Task RefreshPersistenceInventoryAsync()
    {
        PersistenceRefreshButton.IsEnabled = false;
        PersistenceStatus.Text = "Чтение планировщика задач, служб и драйверов Windows…";
        _taskRows.Clear();
        _serviceRows.Clear();
        _driverRows.Clear();
        _persistenceFindingRows.Clear();
        try
        {
            var snapshot = await _persistenceInventory.CaptureAsync();
            _lastPersistenceSnapshot = snapshot;
            foreach (var item in snapshot.Tasks) _taskRows.Add(item);
            foreach (var item in snapshot.Services) _serviceRows.Add(item);
            foreach (var item in snapshot.Drivers) _driverRows.Add(item);
            PersistenceStatus.Text =
                $"Задач: {_taskRows.Count} · Служб: {_serviceRows.Count} · Драйверов: {_driverRows.Count} · " +
                $"Снимок: {snapshot.CapturedAtUtc.ToLocalTime():g}" +
                (snapshot.Warnings.Count == 0 ? string.Empty : $" · Предупреждений: {snapshot.Warnings.Count}");
            PersistenceWarnings.Text = snapshot.Warnings.Count == 0
                ? "Только чтение. Ничего не запускалось и не изменялось."
                : string.Join(Environment.NewLine, snapshot.Warnings);
            TryAudit("inventory.persistence", "completed",
                $"tasks={snapshot.Tasks.Count}; services={snapshot.Services.Count}; drivers={snapshot.Drivers.Count}; warnings={snapshot.Warnings.Count}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or
                                   System.ComponentModel.Win32Exception or System.Text.Json.JsonException or
                                   PlatformNotSupportedException or OperationCanceledException)
        {
            _lastPersistenceSnapshot = null;
            App.ErrorAnalyzer.Record(ex, "Инвентаризация Windows");
            PersistenceStatus.Text = $"Инвентаризация не завершена: {ex.Message}";
        }
        finally { PersistenceRefreshButton.IsEnabled = true; }
    }

    private void QuarantineSelected_Click(object sender, RoutedEventArgs e)
    {
        if (FindingsGrid.SelectedItem is not SecurityFinding finding)
        {
            MessageBox.Show(this, "Выбери одну находку в таблице NEXUS AV.", "NEXUS Security");
            return;
        }
        if (!finding.IsConfirmed)
        {
            MessageBox.Show(this, "В карантин разрешено помещать только подтверждённые совпадения. Эвристики требуют ручной проверки.", "NEXUS Security", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (MessageBox.Show(this, $"Переместить файл в локальный карантин?{Environment.NewLine}{finding.Path}{Environment.NewLine}{Environment.NewLine}Оригинал будет удалён только после проверки копии SHA-256.", "Подтверждение карантина", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;
        try
        {
            var entry = _quarantine.Quarantine(finding.Path);
            _findingRows.Remove(finding);
            RefreshQuarantine();
            ScanStatus.Text = $"Файл помещён в карантин. SHA-256: {entry.Sha256}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or System.Security.SecurityException)
        {
            App.ErrorAnalyzer.Record(ex, "Помещение файла в карантин");
            ScanStatus.Text = $"Карантин не выполнен: {ex.Message}";
        }
    }


    private void TryAudit(string action, string outcome, string? target = null)
    {
        try
        {
            _actionAudit.Append(action, outcome, target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                   ArgumentException or System.Security.SecurityException)
        {
            App.ErrorAnalyzer.Record(ex, "Запись журнала действий");
            // Audit failure must never turn a completed security operation into a reported failure.
            ActionAuditStatus.Text = $"ВНИМАНИЕ: действие выполнено, но запись аудита не сохранена: {ex.Message}";
        }
    }

    private void RefreshActionAudit_Click(object sender, RoutedEventArgs e)
    {
        AuditRefreshButton.IsEnabled = false;
        AuditExportButton.IsEnabled = false;
        _actionAuditRows.Clear();
        try
        {
            var entries = _actionAudit.ReadAll();
            foreach (var entry in entries) _actionAuditRows.Add(entry);
            ActionAuditCountValue.Text = entries.Count.ToString("N0");
            ActionAuditActionsValue.Text = entries.Select(x => x.Action).Distinct(StringComparer.OrdinalIgnoreCase).Count().ToString("N0");
            ActionAuditFailedValue.Text = entries.Count(x =>
                x.Outcome.Contains("failed", StringComparison.OrdinalIgnoreCase) ||
                x.Outcome.Contains("error", StringComparison.OrdinalIgnoreCase)).ToString("N0");
            ActionAuditStatus.Text = $"Целостность подтверждена · записей: {entries.Count} · последнее событие: " +
                (entries.Count == 0 ? "нет" : entries[^1].TimestampUtc.ToLocalTime().ToString("g"));
            AuditExportButton.IsEnabled = entries.Count > 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                   System.Security.SecurityException)
        {
            App.ErrorAnalyzer.Record(ex, "Чтение журнала действий");
            ActionAuditStatus.Text = $"ОШИБКА ЦЕЛОСТНОСТИ / ЧТЕНИЯ: {ex.Message}";
            MessageBox.Show(this,
                "Журнал не прошёл проверку. Его содержимое скрыто, экспорт заблокирован. Не редактируй файл вручную и сохрани копию для расследования.\n\n" + ex.Message,
                "NEXUS Security — журнал повреждён", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            AuditRefreshButton.IsEnabled = true;
        }
    }

    private void ExportActionAudit_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            // Re-read and verify immediately before export; never export unverified cached rows.
            var entries = _actionAudit.ReadAll();
            if (entries.Count == 0)
            {
                ActionAuditStatus.Text = "Журнал пуст.";
                AuditExportButton.IsEnabled = false;
                return;
            }
            var dialog = new SaveFileDialog
            {
                Title = "Экспорт проверенного журнала действий NEXUS",
                Filter = "JSON (*.json)|*.json",
                DefaultExt = ".json",
                AddExtension = true,
                FileName = $"NEXUS-Security-actions-{DateTime.Now:yyyyMMdd-HHmmss}.json"
            };
            if (dialog.ShowDialog(this) != true) return;
            var json = System.Text.Json.JsonSerializer.Serialize(entries,
                new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(dialog.FileName, json, new System.Text.UTF8Encoding(false));
            ActionAuditStatus.Text = $"Экспортировано проверенных записей: {entries.Count}.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                   System.Security.SecurityException)
        {
            App.ErrorAnalyzer.Record(ex, "Экспорт журнала действий");
            ActionAuditStatus.Text = $"Экспорт заблокирован: {ex.Message}";
            MessageBox.Show(this, ex.Message, "NEXUS Security — ошибка экспорта",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void RefreshQuarantine_Click(object sender, RoutedEventArgs e) => RefreshQuarantine();

    private void RefreshQuarantine()
    {
        _quarantineRows.Clear();
        foreach (var entry in _quarantine.GetEntries()) _quarantineRows.Add(entry);
        var totalBytes = _quarantineRows.Sum(entry => entry.SizeBytes);
        QuarantineCountValue.Text = _quarantineRows.Count.ToString("N0");
        QuarantineSizeValue.Text = $"{totalBytes / 1024d / 1024:F2} МБ";
        QuarantineNewestValue.Text = _quarantineRows.Count == 0
            ? "Нет данных"
            : _quarantineRows.Max(x => x.QuarantinedAtUtc).ToLocalTime().ToString("dd.MM HH:mm");
        QuarantineStatus.Text = $"Объектов: {_quarantineRows.Count} · общий объём: {totalBytes / 1024d / 1024:F2} МБ.";
    }

    private void CopyQuarantineHash_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineGrid.SelectedItem is not QuarantineEntry entry)
        {
            QuarantineStatus.Text = "Сначала выбери объект карантина.";
            return;
        }
        try
        {
            Clipboard.SetText(entry.Sha256);
            QuarantineStatus.Text = "SHA-256 выбранного объекта скопирован.";
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.ExternalException)
        {
            App.ErrorAnalyzer.Record(ex, "Копирование SHA-256 карантина");
            QuarantineStatus.Text = $"Не удалось скопировать SHA-256: {ex.Message}";
        }
    }

    private void CopyPeHash_Click(object sender, RoutedEventArgs e)
    {
        if (PeGrid.SelectedItem is not PeInspectionResult result ||
            string.IsNullOrWhiteSpace(result.Sha256) || result.Sha256 == "—")
        {
            PeStatus.Text = "Выбери успешно проанализированный файл с рассчитанным SHA-256.";
            return;
        }
        try
        {
            Clipboard.SetText(result.Sha256);
            PeStatus.Text = $"SHA-256 скопирован: {result.FileName}";
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.ExternalException)
        {
            App.ErrorAnalyzer.Record(ex, "Копирование SHA-256 PE");
            PeStatus.Text = $"Не удалось скопировать SHA-256: {ex.Message}";
        }
    }

    private void CopyQuarantinePath_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineGrid.SelectedItem is not QuarantineEntry entry ||
            string.IsNullOrWhiteSpace(entry.OriginalPath))
        {
            QuarantineStatus.Text = "Выбери объект с доступным исходным путём.";
            return;
        }
        try
        {
            Clipboard.SetText(entry.OriginalPath);
            QuarantineStatus.Text = "Исходный путь скопирован.";
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.ExternalException)
        {
            App.ErrorAnalyzer.Record(ex, "Копирование пути карантина");
            QuarantineStatus.Text = $"Не удалось скопировать путь: {ex.Message}";
        }
    }

    private void CopyPePath_Click(object sender, RoutedEventArgs e)
    {
        if (PeGrid.SelectedItem is not PeInspectionResult result ||
            string.IsNullOrWhiteSpace(result.FilePath))
        {
            PeStatus.Text = "Выбери PE-результат с доступным путём.";
            return;
        }
        try
        {
            Clipboard.SetText(result.FilePath);
            PeStatus.Text = $"Путь скопирован: {result.FileName}";
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.ExternalException)
        {
            App.ErrorAnalyzer.Record(ex, "Копирование пути PE");
            PeStatus.Text = $"Не удалось скопировать путь: {ex.Message}";
        }
    }

    private void CopySignaturePath_Click(object sender, RoutedEventArgs e)
    {
        if (SignatureGrid.SelectedItem is not AuthenticodeVerificationResult result ||
            string.IsNullOrWhiteSpace(result.FilePath))
        {
            SignatureStatus.Text = "Выбери результат проверки подписи с доступным путём.";
            return;
        }
        try
        {
            Clipboard.SetText(result.FilePath);
            SignatureStatus.Text = "Путь к проверенному файлу скопирован.";
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.ExternalException)
        {
            App.ErrorAnalyzer.Record(ex, "Копирование пути Authenticode");
            SignatureStatus.Text = $"Не удалось скопировать путь: {ex.Message}";
        }
    }

    private void CopySignatureDetails_Click(object sender, RoutedEventArgs e)
    {
        if (SignatureGrid.SelectedItem is not AuthenticodeVerificationResult result)
        {
            SignatureStatus.Text = "Сначала выбери результат проверки подписи.";
            return;
        }

        var details = string.Join(Environment.NewLine,
            $"Файл: {result.FilePath}",
            $"Платформа поддерживается: {result.IsSupportedPlatform}",
            $"Доверие Windows: {result.IsTrusted}",
            $"Код: {result.StatusCode}",
            $"Издатель: {result.SignerSubject ?? "—"}",
            $"Центр сертификации: {result.SignerIssuer ?? "—"}",
            $"Отпечаток: {result.Thumbprint ?? "—"}",
            $"Сертификат действует с UTC: {result.CertificateNotBeforeUtc?.ToString("O") ?? "—"}",
            $"Сертификат действует до UTC: {result.CertificateNotAfterUtc?.ToString("O") ?? "—"}",
            $"Состояние срока сертификата: {result.CertificateValidity}",
            $"Результат: {result.Summary}",
            $"Проверено UTC: {result.CheckedAtUtc:O}",
            "Примечание: доверенная подпись не гарантирует безопасность; проверка отзыва по сети отключена.");

        try
        {
            Clipboard.SetText(details);
            SignatureStatus.Text = "Сведения Authenticode скопированы.";
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.ExternalException)
        {
            App.ErrorAnalyzer.Record(ex, "Копирование сведений Authenticode");
            SignatureStatus.Text = $"Не удалось скопировать сведения: {ex.Message}";
        }
    }

    private void RestoreQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineGrid.SelectedItem is not QuarantineEntry entry) return;
        if (MessageBox.Show(this, $"Восстановить файл по исходному пути?{Environment.NewLine}{entry.OriginalPath}{Environment.NewLine}{Environment.NewLine}Существующий файл не будет перезаписан.", "Подтверждение восстановления", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;
        try
        {
            var restored = _quarantine.Restore(entry.Id);
            RefreshQuarantine();
            QuarantineStatus.Text = $"Восстановлено: {restored}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or System.Security.SecurityException)
        {
            App.ErrorAnalyzer.Record(ex, "Восстановление из карантина");
            QuarantineStatus.Text = $"Восстановление не выполнено: {ex.Message}";
        }
    }

    private void DeleteQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineGrid.SelectedItem is not QuarantineEntry entry) return;
        if (MessageBox.Show(this, $"БЕЗВОЗВРАТНО удалить объект карантина?{Environment.NewLine}{entry.OriginalPath}{Environment.NewLine}{Environment.NewLine}Восстановление после этого будет невозможно.", "Окончательное удаление", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;
        try
        {
            _quarantine.DeletePermanently(entry.Id);
            RefreshQuarantine();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            App.ErrorAnalyzer.Record(ex, "Окончательное удаление из карантина");
            QuarantineStatus.Text = $"Удаление не выполнено: {ex.Message}";
        }
    }

    private void PreviewCleanup_Click(object sender, RoutedEventArgs e)
    {
        _cleanupRows.Clear();
        foreach (var file in _cleanup.PreviewTemporaryFiles()) _cleanupRows.Add(file);
        var bytes = _cleanupRows.Sum(x => x.SizeBytes);
        CleanupStatus.Text = $"Кандидатов: {_cleanupRows.Count}; объём: {bytes / 1024d / 1024:F1} МБ.";
    }

    private void DeleteCleanup_Click(object sender, RoutedEventArgs e)
    {
        var selected = _cleanupRows.Where(x => x.IsSelected).ToArray();
        if (selected.Length == 0) return;
        var bytes = selected.Sum(x => x.SizeBytes);
        if (MessageBox.Show(this, $"Переместить {selected.Length} временных файлов в Корзину Windows (до {bytes / 1024d / 1024:F1} МБ)?",
                "Подтверждение очистки", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;
        var result = _cleanup.DeleteSelected(selected);
        CleanupStatus.Text = $"Перемещено в Корзину: {result.Deleted}; пропущено: {result.Skipped}.";
        TryAudit("cleanup.temp.delete", "completed", $"deleted={result.Deleted}; skipped={result.Skipped}; selected={selected.Length}");
        PreviewCleanup_Click(this, new RoutedEventArgs());
    }

    private void DeleteSelectedFiles_Click(object sender, RoutedEventArgs e)
    {
        var selected = _fileRows.Where(x => x.IsSelected).ToArray();
        if (selected.Length == 0) return;
        var total = selected.Sum(x => x.SizeBytes);
        if (MessageBox.Show(this,
                $"Переместить {selected.Length} выбранных файлов (до {total / 1024d / 1024:F1} МБ) в Корзину Windows? Файлы будут доступны для восстановления из Корзины.",
                "Подтверждение удаления", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;
        var moved = 0; var skipped = 0;
        foreach (var item in selected)
        {
            try
            {
                if (!File.Exists(item.Path) || (File.GetAttributes(item.Path) & FileAttributes.ReparsePoint) != 0)
                { skipped++; continue; }
                FileSystem.DeleteFile(item.Path, UIOption.OnlyErrorDialogs, RecycleOption.SendToRecycleBin);
                moved++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                       System.Runtime.InteropServices.COMException)
            {
            App.ErrorAnalyzer.Record(ex, "Перемещение файлов в корзину"); skipped++; }
        }
        FileAnalysisStatus.Text = $"Перемещено в Корзину: {moved}; пропущено: {skipped}.";
        TryAudit("files.recycle", "completed", $"moved={moved}; skipped={skipped}; selected={selected.Length}");
        _fileRows.Clear();
    }

    private async void AnalyzeFiles_Click(object sender, RoutedEventArgs e)
    {
        var path = FilePathBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(path)) return;
        FileAnalysisStatus.Text = "Сбор метаданных…";
        try
        {
            var progress = new Progress<int>(value => FileAnalysisStatus.Text = $"Каталогов обработано: {value}");
            var files = await _fileInventory.AnalyzeAsync(path, CancellationToken.None, progress);
            _fileRows.Clear();
            foreach (var file in files) _fileRows.Add(file);
            var total = files.Sum(x => x.SizeBytes);
            FileAnalysisStatus.Text = $"Файлов: {files.Count}; общий объём: {total / 1024d / 1024 / 1024:F2} ГБ. Дата доступа может быть неточной.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            App.ErrorAnalyzer.Record(ex, "Анализ пользовательских файлов");
            FileAnalysisStatus.Text = $"Ошибка анализа: {ex.Message}";
        }
    }


    private async void InspectPeFiles_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Выбрать EXE, DLL или SYS для анализа PE",
            Filter = "Исполняемые файлы (*.exe;*.dll;*.sys)|*.exe;*.dll;*.sys|Все файлы (*.*)|*.*",
            Multiselect = true,
            CheckFileExists = true
        };
        if (dialog.ShowDialog(this) != true) return;

        PeStatus.Text = $"Анализ файлов: 0 / {dialog.FileNames.Length}";
        _peRows.Clear();
        var paths = dialog.FileNames;
        for (var index = 0; index < paths.Length; index++)
        {
            try
            {
                var result = await Task.Run(() => _peInspector.Inspect(paths[index]));
                _peRows.Add(result);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                       InvalidDataException or ArgumentException or
                                       System.Security.SecurityException)
            {
            App.ErrorAnalyzer.Record(ex, "PE-анализ файла");
                _peRows.Add(new PeInspectionResult(
                    Path.GetFileName(paths[index]), paths[index], 0, "—", "—", null, 0,
                    false, false, "Не удалось проверить", "—", ex.Message));
            }
            PeStatus.Text = $"Анализ файлов: {index + 1} / {paths.Length}";
        }

        TryAudit("pe.inspect", "completed", $"files={_peRows.Count}; errors={_peRows.Count(x => x.SignatureStatus == "Не удалось проверить")}");
        var signedTable = _peRows.Count(x => x.HasAuthenticodeCertificateTable);
        PeTotalValue.Text = _peRows.Count.ToString("N0");
        PeCertificateTableValue.Text = signedTable.ToString("N0");
        PeFailedValue.Text = _peRows.Count(x => x.SignatureStatus == "Не удалось проверить").ToString("N0");
        PeStatus.Text = $"Обработано: {_peRows.Count}; таблица сертификатов присутствует: {signedTable}. " +
            "Действительность и доверие подписи этим модулем не проверяются.";
    }

    private void OnApplicationErrorRecorded(object? sender, ApplicationErrorRecord record)
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.BeginInvoke(new Action(() => OnApplicationErrorRecorded(sender, record)));
            return;
        }
        _applicationErrorRows.Insert(0, record);
        while (_applicationErrorRows.Count > 250) _applicationErrorRows.RemoveAt(_applicationErrorRows.Count - 1);
        ApplicationErrorStatus.Text = $"Обнаружена ошибка: {record.Category}. {record.Message}";
        ApplyApplicationErrorFilter();
        if (_applicationErrorView?.Contains(record) == true)
        {
            ApplicationErrorsGrid.SelectedItem = record;
            ApplicationErrorsGrid.ScrollIntoView(record);
        }
    }

    private void RefreshApplicationErrors_Click(object sender, RoutedEventArgs e) => RefreshApplicationErrors();

    private void RefreshApplicationErrors()
    {
        _applicationErrorRows.Clear();
        foreach (var record in App.ErrorAnalyzer.ReadRecent()) _applicationErrorRows.Add(record);
        ApplyApplicationErrorFilter();
        ApplicationErrorStatus.Text = _applicationErrorRows.Count == 0
            ? "Ошибок приложения не зарегистрировано."
            : $"Загружено записей: {_applicationErrorRows.Count}. Последняя ошибка находится сверху.";
    }

    private bool MatchesApplicationErrorFilter(object item)
    {
        if (item is not ApplicationErrorRecord record) return false;
        if (_applicationErrorSeverity == "Критические" && record.Severity != "Критическая") return false;
        if (_applicationErrorSeverity == "Ошибки" && record.Severity == "Критическая") return false;
        if (string.IsNullOrWhiteSpace(_applicationErrorSearch)) return true;
        var query = _applicationErrorSearch;
        return record.Stage.Contains(query, StringComparison.OrdinalIgnoreCase)
            || record.Severity.Contains(query, StringComparison.OrdinalIgnoreCase)
            || record.Category.Contains(query, StringComparison.OrdinalIgnoreCase)
            || record.ExceptionType.Contains(query, StringComparison.OrdinalIgnoreCase)
            || record.Message.Contains(query, StringComparison.OrdinalIgnoreCase)
            || record.Source.Contains(query, StringComparison.OrdinalIgnoreCase)
            || (record.FilePath?.Contains(query, StringComparison.OrdinalIgnoreCase) ?? false);
    }

    private void ApplyApplicationErrorFilter()
    {
        if (_applicationErrorView is null) return;
        _applicationErrorView.Refresh();
        var visible = _applicationErrorView?.Cast<object>().Count() ?? 0;
        ApplicationErrorTotalValue.Text = _applicationErrorRows.Count.ToString("N0");
        ApplicationErrorCriticalValue.Text = _applicationErrorRows.Count(x => x.Severity == "Критическая").ToString("N0");
        ApplicationErrorVisibleValue.Text = visible.ToString("N0");
    }

    private void ApplicationErrorSearch_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        if (!IsLoaded) return;
        _applicationErrorSearch = ApplicationErrorSearchBox.Text.Trim();
        ApplyApplicationErrorFilter();
    }

    private void ApplicationErrorSeverity_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        if (ApplicationErrorSeverityFilter.SelectedItem is System.Windows.Controls.ComboBoxItem item &&
            item.Content is string value)
            _applicationErrorSeverity = value;
        ApplyApplicationErrorFilter();
    }

    private void ResetApplicationErrorFilters_Click(object sender, RoutedEventArgs e)
    {
        ApplicationErrorSearchBox.Clear();
        ApplicationErrorSeverityFilter.SelectedIndex = 0;
        _applicationErrorSearch = string.Empty;
        _applicationErrorSeverity = "Все уровни";
        ApplyApplicationErrorFilter();
    }

    private void ApplicationErrorsGrid_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (ApplicationErrorsGrid.SelectedItem is not ApplicationErrorRecord record)
        {
            ApplicationErrorRecommendation.Text = "Выбери ошибку в списке.";
            ApplicationErrorSource.Text = string.Empty;
            ApplicationErrorDetails.Clear();
            return;
        }
        ApplicationErrorRecommendation.Text = $"Что произошло: {record.Category}{Environment.NewLine}{record.Message}{Environment.NewLine}{Environment.NewLine}Что сделать: {record.SuggestedAction}";
        ApplicationErrorSource.Text = $"Этап: {record.Stage}{Environment.NewLine}Тип: {record.ExceptionType}{Environment.NewLine}Источник: {record.Source}{Environment.NewLine}Файл: {record.FilePath ?? "не определён"}";
        ApplicationErrorDetails.Text = record.Details;
    }

    private void CopyApplicationErrorDetails_Click(object sender, RoutedEventArgs e)
    {
        if (ApplicationErrorsGrid.SelectedItem is not ApplicationErrorRecord record)
        {
            ApplicationErrorStatus.Text = "Сначала выбери зарегистрированную ошибку.";
            return;
        }
        var details = string.Join(Environment.NewLine,
            $"Время UTC: {record.TimestampUtc:O}", $"Важность: {record.Severity}",
            $"Этап: {record.Stage}", $"Категория: {record.Category}", $"Тип: {record.ExceptionType}",
            $"Сообщение: {record.Message}", $"Рекомендация: {record.SuggestedAction}",
            $"Источник: {record.Source}", $"Файл: {record.FilePath ?? "не определён"}",
            $"Журнал: {App.ErrorAnalyzer.LogPath}", record.Details);
        try
        {
            Clipboard.SetText(details);
            ApplicationErrorStatus.Text = "Подробности ошибки скопированы.";
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.ExternalException)
        {
            App.ErrorAnalyzer.Record(ex, "Копирование диагностических сведений");
            ApplicationErrorStatus.Text = $"Не удалось скопировать сведения: {ex.Message}";
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _monitorCancellation?.Cancel();
        base.OnClosed(e);
    }
}
