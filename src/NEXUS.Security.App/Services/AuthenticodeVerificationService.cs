using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NEXUS.Security.Models;
namespace NEXUS.Security.Services;

/// <summary>Verifies embedded Authenticode signatures through the Windows trust provider.</summary>
public sealed class AuthenticodeVerificationService
{
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const uint UiChoiceNone = 2, UnionChoiceFile = 1, StateActionVerify = 1, StateActionClose = 2;
    private const uint RevocationChecksNone = 0, ProviderFlagRevocationCheckNone = 0x00000010;

    public AuthenticodeVerificationResult Verify(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var fullPath = Path.GetFullPath(path);
        if (!File.Exists(fullPath)) throw new FileNotFoundException("Файл не найден.", fullPath);
        if (!OperatingSystem.IsWindows())
            return new(fullPath, false, false, 0, "PLATFORM_UNSUPPORTED", "Проверка Authenticode доступна только в Windows.", null, null, null, DateTimeOffset.UtcNow);

        var fileInfo = new WinTrustFileInfo(fullPath);
        var filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        var dataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustData>());
        var fileInfoMarshaled = false;
        try
        {
            Marshal.StructureToPtr(fileInfo, filePtr, false);
            fileInfoMarshaled = true;
            var data = new WinTrustData { StructSize = (uint)Marshal.SizeOf<WinTrustData>(), UiChoice = UiChoiceNone, UnionChoice = UnionChoiceFile, FileInfo = filePtr,
                RevocationChecks = RevocationChecksNone, StateAction = StateActionVerify, ProviderFlags = ProviderFlagRevocationCheckNone };
            Marshal.StructureToPtr(data, dataPtr, false);
            var status = WinVerifyTrust(IntPtr.Zero, ref GenericVerifyV2, dataPtr);
            var trusted = status == 0;
            var (subject, issuer, thumbprint, notBefore, notAfter) = ReadEmbeddedSigner(fullPath);
            return new(fullPath, true, trusted, status, $"0x{unchecked((uint)status):X8}",
                trusted ? "Windows приняла Authenticode-подпись по текущей политике доверия. Это не гарантирует безопасность файла." : DescribeStatus(status),
                subject, issuer, thumbprint, DateTimeOffset.UtcNow, notBefore, notAfter);
        }
        finally
        {
            try
            {
                var close = new WinTrustData { StructSize = (uint)Marshal.SizeOf<WinTrustData>(), UiChoice = UiChoiceNone, UnionChoice = UnionChoiceFile, FileInfo = filePtr,
                    RevocationChecks = RevocationChecksNone, StateAction = StateActionClose, ProviderFlags = ProviderFlagRevocationCheckNone };
                Marshal.StructureToPtr(close, dataPtr, false);
                _ = WinVerifyTrust(IntPtr.Zero, ref GenericVerifyV2, dataPtr);
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or SEHException) { }
            Marshal.FreeHGlobal(dataPtr);
            if (fileInfoMarshaled) Marshal.DestroyStructure<WinTrustFileInfo>(filePtr);
            Marshal.FreeHGlobal(filePtr);
        }
    }

    private static (string? Subject, string? Issuer, string? Thumbprint, DateTimeOffset? NotBeforeUtc, DateTimeOffset? NotAfterUtc) ReadEmbeddedSigner(string path)
    {
        try
        {
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
            return (cert.Subject, cert.Issuer, cert.Thumbprint, new DateTimeOffset(cert.NotBefore.ToUniversalTime()), new DateTimeOffset(cert.NotAfter.ToUniversalTime()));
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            // Metadata extraction is best-effort: a file may be unsigned, disappear, or become unreadable
            // after WinVerifyTrust has inspected it. Always return the complete five-field tuple.
            return (null, null, null, null, null);
        }
    }

    private static string DescribeStatus(int status) => status switch
    {
        unchecked((int)0x800B0100) => "Подпись не найдена.",
        unchecked((int)0x800B0109) => "Недоверенный корневой сертификат.",
        unchecked((int)0x800B0101) => "Срок действия сертификата истёк или ещё не наступил.",
        unchecked((int)0x80096010) => "Хэш файла не совпадает с подписанным значением: файл мог быть изменён.",
        unchecked((int)0x800B010C) => "Сертификат отозван.",
        unchecked((int)0x800B010A) => "Не удалось построить цепочку доверия.",
        _ => $"Windows отклонила подпись или не смогла проверить доверие (0x{unchecked((uint)status):X8})."
    };

    [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid actionId, IntPtr data);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private sealed class WinTrustFileInfo
    {
        public uint StructSize = (uint)Marshal.SizeOf<WinTrustFileInfo>();
        [MarshalAs(UnmanagedType.LPWStr)] public string FilePath;
        public IntPtr FileHandle = IntPtr.Zero, KnownSubject = IntPtr.Zero;
        public WinTrustFileInfo(string path) => FilePath = path;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint StructSize;
        public IntPtr PolicyCallbackData, SipClientData;
        public uint UiChoice, RevocationChecks, UnionChoice;
        public IntPtr FileInfo;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProviderFlags, UiContext;
    }
}
