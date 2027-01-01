using System.Collections.Concurrent;
using System.IO;
using System.Threading.Channels;
using NEXUS.Security.Models;

namespace NEXUS.Security.Services;

/// <summary>
/// User-mode, folder-scoped file change monitor. It is not a kernel minifilter
/// and cannot guarantee observation of every filesystem operation.
/// </summary>
public sealed class RealTimeProtectionService : IDisposable
{
    public const int QueueCapacity = 512;
    private readonly NexusAvScanner _scanner;
    private readonly ConcurrentDictionary<string, byte> _queued = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lifecycle = new();
    private FileSystemWatcher? _watcher;
    private Channel<string>? _queue;
    private CancellationTokenSource? _cancellation;
    private Task? _worker;
    private string? _root;
    private int _droppedEvents;
    private int _watcherErrors;
    private bool _disposed;

    public event Action<SecurityFinding>? FindingDetected;
    public event Action<string>? StatusChanged;

    public bool IsRunning
    {
        get { lock (_lifecycle) return _watcher is not null; }
    }

    public int DroppedEvents => Volatile.Read(ref _droppedEvents);
    public int WatcherErrors => Volatile.Read(ref _watcherErrors);

    public RealTimeProtectionService(NexusAvScanner scanner) =>
        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));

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
                _ = _worker.ContinueWith(_ => activeCancellation.Dispose(),
                    CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                _queue = null;
                _cancellation = null;
                _worker = null;
                _root = null;
                throw;
            }
        }

        StatusChanged?.Invoke($"Наблюдение включено: {Path.GetFullPath(directory)}. Проверяются новые и изменённые файлы.");
    }

    public async Task StopAsync()
    {
        Task? worker;
        lock (_lifecycle)
        {
            if (_watcher is null) return;
            _watcher.EnableRaisingEvents = false;
            _watcher.Dispose();
            _watcher = null;
            _queue?.Writer.TryComplete();
            _cancellation?.Cancel();
            worker = _worker;
        }

        if (worker is not null)
        {
            try { await worker.ConfigureAwait(false); }
            catch (OperationCanceledException) { }
        }

        lock (_lifecycle)
        {
            _cancellation?.Dispose();
            _cancellation = null;
            _worker = null;
            _queue = null;
            _root = null;
            _queued.Clear();
        }

        StatusChanged?.Invoke("Наблюдение остановлено.");
    }

    private void OnChanged(object sender, FileSystemEventArgs e) => QueuePath(e.FullPath);
    private void OnRenamed(object sender, RenamedEventArgs e) => QueuePath(e.FullPath);

    private void QueuePath(string path)
    {
        var root = _root;
        var queue = _queue;
        if (root is null || queue is null) return;

        try
        {
            var full = Path.GetFullPath(path);
            var relative = Path.GetRelativePath(root, full);
            if (Path.IsPathRooted(relative) || relative == ".." ||
                relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                return;
            if (!File.Exists(full)) return;
            if ((File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0) return;
            if (!_queued.TryAdd(full, 0)) return;

            if (!queue.Writer.TryWrite(full))
            {
                _queued.TryRemove(full, out _);
                var dropped = Interlocked.Increment(ref _droppedEvents);
                if (dropped == 1 || dropped % 50 == 0)
                    StatusChanged?.Invoke($"Очередь наблюдения переполнена: пропущено событий {dropped}. Выполните ручное сканирование.");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                   System.Security.SecurityException or NotSupportedException)
        {
            // File events are best-effort; inaccessible and transient paths are skipped.
        }
    }

    private void OnWatcherError(object sender, ErrorEventArgs e)
    {
        Interlocked.Increment(ref _watcherErrors);
        StatusChanged?.Invoke("Предупреждение: FileSystemWatcher сообщил об ошибке. Часть событий могла быть пропущена; выполните ручное сканирование.");
    }

    private async Task ConsumeAsync(ChannelReader<string> reader, CancellationToken token)
    {
        await foreach (var path in reader.ReadAllAsync(token).ConfigureAwait(false))
        {
            try
            {
                // Coalesce bursts from applications that save one file in several steps.
                await Task.Delay(TimeSpan.FromMilliseconds(450), token).ConfigureAwait(false);
                if (!File.Exists(path)) continue;
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) continue;

                var findings = await _scanner.ScanAsync(path, token).ConfigureAwait(false);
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
