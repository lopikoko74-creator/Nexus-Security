using System.Runtime.InteropServices;

namespace NEXUS.Security.Services;

public sealed record SystemInventory(string OperatingSystem, string Architecture, string Processor,
    int LogicalProcessors, double TotalMemoryGb, string WindowsDirectory, DateTime CapturedAt);

public sealed class SystemInventoryService
{
    public SystemInventory Capture()
    {
        var processor = Environment.GetEnvironmentVariable("PROCESSOR_IDENTIFIER") ?? "Неизвестно";
        var memory = GetTotalPhysicalMemory();
        return new SystemInventory($"{RuntimeInformation.OSDescription} ({Environment.OSVersion.Version})",
            RuntimeInformation.OSArchitecture.ToString(), processor, Environment.ProcessorCount,
            memory / 1024d / 1024 / 1024,
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), DateTime.Now);
    }

    private static ulong GetTotalPhysicalMemory()
    {
        try
        {
            var status = new MemoryStatusEx { Length = (uint)Marshal.SizeOf<MemoryStatusEx>() };
            return GlobalMemoryStatusEx(ref status) ? status.TotalPhysicalMemory : 0;
        }
        catch { return 0; }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private struct MemoryStatusEx
    {
        public uint Length, MemoryLoad;
        public ulong TotalPhysicalMemory, AvailablePhysicalMemory, TotalPageFile, AvailablePageFile,
            TotalVirtual, AvailableVirtual, AvailableExtendedVirtual;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatusEx buffer);
}