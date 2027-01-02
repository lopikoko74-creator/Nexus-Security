using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class ApplicationErrorAnalyzerTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "NexusErrorTests", Guid.NewGuid().ToString("N"));

    [Fact]
    public void Record_PersistsClassifiedErrorAndRaisesEvent()
    {
        var analyzer = new ApplicationErrorAnalyzer(Path.Combine(_directory, "errors.jsonl"));
        ApplicationErrorRecord? observed = null;
        analyzer.ErrorRecorded += (_, record) => observed = record;

        var record = analyzer.Record(
            new FileNotFoundException("Missing test component.", @"C:\NexusTest\missing.dll"),
            "Тест запуска");

        Assert.NotNull(observed);
        Assert.Equal(record, observed);
        Assert.Equal("Не найден файл", record.Category);
        Assert.Equal(@"C:\NexusTest\missing.dll", record.FilePath);
        var persisted = Assert.Single(analyzer.ReadRecent());
        Assert.Equal(record.Message, persisted.Message);
        Assert.Equal(record.Stage, persisted.Stage);
    }

    [Fact]
    public void ReadRecent_SkipsMalformedLinesAndKeepsValidRecords()
    {
        var logPath = Path.Combine(_directory, "errors.jsonl");
        var analyzer = new ApplicationErrorAnalyzer(logPath);
        analyzer.Record(new IOException("Disk unavailable."), "Тест");
        File.AppendAllText(logPath, "{broken-json" + Environment.NewLine);

        var records = analyzer.ReadRecent();

        var record = Assert.Single(records);
        Assert.Equal("Ошибка ввода-вывода", record.Category);
    }

    [Fact]
    public void Record_UsesFallbackStageWhenStageIsBlank()
    {
        var analyzer = new ApplicationErrorAnalyzer(Path.Combine(_directory, "errors.jsonl"));

        var record = analyzer.Record(new InvalidOperationException("Invalid state."), " ");

        Assert.Equal("Неизвестный этап", record.Stage);
        Assert.Equal("Необработанная ошибка", record.Category);
    }

    [Fact]
    public void Record_BoundsUntrustedDiagnosticTextLengths()
    {
        var analyzer = new ApplicationErrorAnalyzer(Path.Combine(_directory, "errors.jsonl"));
        var record = analyzer.Record(
            new InvalidOperationException(new string('x', 100_000)),
            new string('s', 2_000));

        Assert.True(record.Stage.Length <= 270);
        Assert.True(record.Message.Length <= 4_110);
        Assert.True(record.Details.Length <= 32 * 1024 + 20);
        Assert.Contains("обрезано", record.Message);
        Assert.Contains("обрезано", record.Details);
    }

    [Fact]
    public void Record_LimitsNestedExceptionChainDepth()
    {
        var analyzer = new ApplicationErrorAnalyzer(Path.Combine(_directory, "errors.jsonl"));
        Exception exception = new InvalidOperationException("Root cause.");
        for (var i = 0; i < 40; i++)
            exception = new Exception($"Nested cause {i}.", exception);

        var record = analyzer.Record(exception, "Тест цепочки исключений");

        Assert.Contains("Причина #31:", record.Details);
        Assert.DoesNotContain("Причина #32:", record.Details);
        Assert.Contains("обрезано", record.Details);
        Assert.True(record.Details.Length <= 32 * 1024 + 20);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_directory))
                Directory.Delete(_directory, recursive: true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
