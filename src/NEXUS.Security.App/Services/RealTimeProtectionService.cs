using System.Collections.Concurrent;
using System.IO;
using System.Threading.Channels;
using NEXUS.Security.Models;

namespace NEXUS.Security.Services;

/// <summary>
/// Best-effort user-mode file monitor with periodic reconciliation.
/// It is not a kernel minifilter and cannot guarantee observation of every filesystem operation.
/// </summary>
public sealed class RealTimeProtectionService : IDisposable
{
    public const int QueueCapacity = 512;
    private static readonly TimeSpan ReconciliationOverlap = TimeSpan.FromMinutes(2);
    private readonly NexusAvScanner _scanner;
    private readonly TimeSpan _reconciliationInterval;
    private readonly ConcurrentDictionary<string, byte> _queued = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lifecycle = new();
    private FileSystemWatcher? _watcher;
    private Channel<string>? _queue;
    private CancellationTokenSource? _cancellation;
    private Task? _worker;
    private Task? _reconciliationWorker;
    private string? _root;
    private int _droppedEvents;
    private int _watcherErrors;
    private int _reconciliationErrors;
    private long _reconciledFiles;
    private bool _disposed;

    public event Action<SecurityFinding>? FindingDetected;
    public event Action<string>? StatusChanged;

    public bool IsRunning
    {
        get { lock (_lifecycle) return _watcher is not null; }
    }

    public int DroppedEvents => Volatile.Read(ref _droppedEvents);
    public int WatcherErrors => Volatile.Read(ref _watcherErrors);
    public int ReconciliationErrors => Volatile.Read(ref _reconciliationErrors);
    public long ReconciledFiles => Interlocked.Read(ref _reconciledFiles);
    public TimeSpan ReconciliationInterval => _reconciliationInterval;

    public RealTimeProtectionService(NexusAvScanner scanner, TimeSpan? reconciliationInterval = null)
    {
        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        _reconciliationInterval = reconciliationInterval ?? TimeSpan.FromMinutes(2);
        if (_reconciliationInterval < TimeSpan.FromMilliseconds(100) ||
            _reconciliationInterval > TimeSpan.FromHours(24))
            throw new ArgumentOutOfRangeException(nameof(reconciliationInterval));
    }

    public void Start(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        lock (_lifecycle)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_watcher is not null) throw new InvalidOperationException("Мониторинг уже запущен.");

            var root = Path.GetFullPath(directory);
            if (!Directory.Exists(root)) throw new DirectoryNotFoundException(root);
            if ((File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Нельзя наблюдать за корневой reparse point.");

            var watcher = new FileSystemWatcher(root)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName |
                               NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime,
                InternalBufferSize = 16 * 1024,
                Filter = "*",
                EnableRaisingEvents = false
            };
            watcher.Created += OnChanged;
            watcher.Changed += OnChanged;
            watcher.Renamed += OnRenamed;
            watcher.Error += OnWatcherError;

            _root = root;
            _droppedEvents = 0;
            _watcherErrors = 0;
            _reconciliationErrors = 0;
            _reconciledFiles = 0;
            _queued.Clear();
            var activeQueue = Channel.CreateBounded<string>(new BoundedChannelOptions(QueueCapacity)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.Wait
            });
            var activeCancellation = new CancellationTokenSource();
            _queue = activeQueue;
            _cancellation = activeCancellation;
            _worker = Task.Run(() => ConsumeAsync(activeQueue.Reader, activeCancellation.Token));
            _reconciliationWorker = Task.Run(() =>
                ReconcileLoopAsync(root, activeQueue.Writer, activeCancellation.Token));
            _watcher = watcher;
            try
            {
                watcher.EnableRaisingEvents = true;
            }
            catch
            {
                watcher.Dispose();
                _watcher = null;
                activeQueue.Writer.TryComplete();
                activeCancellation.Cancel();
                _ = Task.WhenAll(_worker, _reconciliationWorker).ContinueWith(_ => activeCancellation.Dispose(),
                    CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                _queue = null;
                _cancellation = null;
                _worker = null;
                _reconciliationWorker = null;
                _root = null;
                throw;
            }
        }

        StatusChanged?.Invoke($"Наблюдение включено: {Path.GetFullPath(directory)}. События дополняются периодической сверкой файлов.");
    }

    public async Task StopAsync()
    {
        Task? worker;
        Task? reconciliationWorker;
        lock (_lifecycle)
        {
            if (_watcher is null) return;
            _watcher.EnableRaisingEvents = false;
            _watcher.Dispose();
            _watcher = null;
            _cancellation?.Cancel();
            _queue?.Writer.TryComplete();
            worker = _worker;
            reconciliationWorker = _reconciliationWorker;
        }

        var tasks = new[] { worker, reconciliationWorker }.Where(x => x is not null).Cast<Task>().ToArray();
        try { await Task.WhenAll(tasks).ConfigureAwait(false); }
        catch (OperationCanceledException) { }

        lock (_lifecycle)
        {
            _cancellation?.Dispose();
            _cancellation = null;
            _worker = null;
            _reconciliationWorker = null;
            _queue = null;
            _root = null;
            _queued.Clear();
        }

        StatusChanged?.Invoke("Наблюдение остановлено.");
    }

    private void OnChanged(object sender, FileSystemEventArgs e) => QueuePath(e.FullPath);
    private void OnRenamed(object sender, RenamedEventArgs e) => QueuePath(e.FullPath);

    private bool TryPreparePath(string root, string path, out string full)
    {
        full = string.Empty;
        try
        {
            full = Path.GetFullPath(path);
            var relative = Path.GetRelativePath(root, full);
            if (Path.IsPathRooted(relative) || relative == ".." ||
                relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                return false;
            if (!File.Exists(full)) return false;
            return (File.GetAttributes(full) & FileAttributes.ReparsePoint) == 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                   System.Security.SecurityException or NotSupportedException)
        {
            return false;
        }
    }

    private void QueuePath(string path)
    {
        var root = _root;
        var queue = _queue;
        if (root is null || queue is null || !TryPreparePath(root, path, out var full)) return;
        if (!_queued.TryAdd(full, 0)) return;

        if (!queue.Writer.TryWrite(full))
        {
            _queued.TryRemove(full, out _);
            var dropped = Interlocked.Increment(ref _droppedEvents);
            if (dropped == 1 || dropped % 50 == 0)
                StatusChanged?.Invoke($"Очередь наблюдения переполнена: пропущено событий {dropped}. Периодическая сверка попробует восстановить пропуски.");
        }
    }

    private void OnWatcherError(object sender, ErrorEventArgs e)
    {
        Interlocked.Increment(ref _watcherErrors);
        StatusChanged?.Invoke("Предупреждение: FileSystemWatcher сообщил об ошибке. Периодическая сверка попытается найти часть пропущенных изменений.");
    }

    private async Task ReconcileLoopAsync(string root, ChannelWriter<string> writer, CancellationToken token)
    {
        // Initial overlap catches recent writes that happened just before the watcher became active.
        var checkpoint = DateTime.UtcNow - _reconciliationInterval - ReconciliationOverlap;
        using var timer = new PeriodicTimer(_reconciliationInterval);

        do
        {
            token.ThrowIfCancellationRequested();
            var cutoff = checkpoint - ReconciliationOverlap;
            var completed = await ReconcileOnceAsync(root, writer, cutoff, token).ConfigureAwait(false);
            if (completed) checkpoint = DateTime.UtcNow;
            else Interlocked.Increment(ref _reconciliationErrors);

            StatusChanged?.Invoke(completed
                ? $"Сверка файлов завершена. Проверено кандидатов: {ReconciledFiles}; ошибок сверки: {ReconciliationErrors}."
                : $"Сверка файлов завершилась с пропусками. Ошибок сверки: {ReconciliationErrors}; следующий проход повторит незавершённый диапазон.");
        }
        while (await timer.WaitForNextTickAsync(token).ConfigureAwait(false));
    }

    private async Task<bool> ReconcileOnceAsync(
        string root, ChannelWriter<string> writer, DateTime cutoffUtc, CancellationToken token)
    {
        var pending = new Stack<string>();
        pending.Push(root);
        var complete = true;

        while (pending.Count > 0)
        {
            token.ThrowIfCancellationRequested();
            var directory = pending.Pop();
            IEnumerable<string> subdirectories;
            try { subdirectories = Directory.EnumerateDirectories(directory).ToArray(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                complete = false;
                continue;
            }

            foreach (var subdirectory in subdirectories)
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    if ((File.GetAttributes(subdirectory) & FileAttributes.ReparsePoint) == 0)
                        pending.Push(subdirectory);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
                {
                    complete = false;
                }
            }

            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(directory).ToArray(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                complete = false;
                continue;
            }

            foreach (var path in files)
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    if (!TryPreparePath(root, path, out var full)) continue;
                    if (File.GetLastWriteTimeUtc(full) < cutoffUtc) continue;
                    if (!_queued.TryAdd(full, 0)) continue;
                    try
                    {
                        // Backpressure keeps reconciliation from silently dropping paths when the queue is busy.
                        await writer.WriteAsync(full, token).ConfigureAwait(false);
                        Interlocked.Increment(ref _reconciledFiles);
                    }
                    catch (ChannelClosedException) when (token.IsCancellationRequested)
                    {
                        _queued.TryRemove(full, out _);
                        throw new OperationCanceledException(token);
                    }
                    catch
                    {
                        _queued.TryRemove(full, out _);
                        throw;
                    }
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                           System.Security.SecurityException or NotSupportedException)
                {
                    complete = false;
                }
            }
        }

        return complete;
    }

    private async Task ConsumeAsync(ChannelReader<string> reader, CancellationToken token)
    {
        await foreach (var path in reader.ReadAllAsync(token).ConfigureAwait(false))
        {
            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(450), token).ConfigureAwait(false);
                if (!TryPreparePath(_root ?? string.Empty, path, out var full)) continue;
                var findings = await _scanner.ScanAsync(full, token).ConfigureAwait(false);
                foreach (var finding in findings)
                {
                    if (finding.Severity != FindingSeverity.Info)
                        FindingDetected?.Invoke(finding);
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                       System.Security.SecurityException or InvalidDataException)
            {
                StatusChanged?.Invoke($"Файл пропущен: {Path.GetFileName(path)} ({ex.Message})");
            }
            finally
            {
                _queued.TryRemove(path, out _);
            }
        }
    }

    public void Dispose()
    {
        lock (_lifecycle)
        {
            if (_disposed) return;
            _disposed = true;
        }
        StopAsync().GetAwaiter().GetResult();
    }
}
