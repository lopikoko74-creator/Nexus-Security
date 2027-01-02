using System.Buffers.Binary;
using System.Security.Cryptography;
using NEXUS.Security.Models;

namespace NEXUS.Security.Services;

/// <summary>
/// Reads PE headers without loading or executing the inspected file.
/// Certificate-table presence is metadata only; trust is not verified here.
/// </summary>
public sealed class PeInspectionService
{
    public const long MaximumFileSizeBytes = 256L * 1024 * 1024;
    private const int MaximumHeaderOffset = 1024 * 1024;

    public PeInspectionResult Inspect(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var fullPath = Path.GetFullPath(path);
        var info = new FileInfo(fullPath);
        if (!info.Exists) throw new FileNotFoundException("Файл не найден.", fullPath);
        if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Символические ссылки и reparse points не анализируются.");
        if (info.Length < 256 || info.Length > MaximumFileSizeBytes)
            throw new IOException($"Размер файла должен быть от 256 байт до {MaximumFileSizeBytes / 1024 / 1024} МиБ.");

        using var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var reader = new BinaryReader(stream);
        if (reader.ReadUInt16() != 0x5A4D) throw new InvalidDataException("Нет сигнатуры MZ.");

        stream.Position = 0x3C;
        var peOffset = reader.ReadInt32();
        if (peOffset < 64 || peOffset > MaximumHeaderOffset || peOffset > stream.Length - 24)
            throw new InvalidDataException("Некорректное смещение PE-заголовка.");

        stream.Position = peOffset;
        if (reader.ReadUInt32() != 0x00004550) throw new InvalidDataException("Нет сигнатуры PE.");

        var machine = reader.ReadUInt16();
        var sectionCount = reader.ReadUInt16();
        var timestamp = reader.ReadUInt32();
        stream.Position += 8; // symbol table pointer and count
        var optionalSize = reader.ReadUInt16();
        var characteristics = reader.ReadUInt16();
        var optionalStart = stream.Position;
        if (optionalSize < 70 || optionalStart + optionalSize > stream.Length)
            throw new InvalidDataException("Некорректный optional header.");

        var magic = reader.ReadUInt16();
        var directoryStart = magic switch
        {
            0x10B => optionalStart + 96,
            0x20B => optionalStart + 112,
            _ => throw new InvalidDataException("Неизвестный формат PE optional header.")
        };
        var countOffset = magic == 0x10B ? optionalStart + 92 : optionalStart + 108;
        stream.Position = optionalStart + 68;
        var subsystemValue = reader.ReadUInt16();
        stream.Position = countOffset;
        var directoryCount = reader.ReadUInt32();
        var hasCertificate = false;
        if (directoryCount > 4 && directoryStart + (8 * 5) <= optionalStart + optionalSize)
        {
            stream.Position = directoryStart + (8 * 4);
            var certificateOffset = reader.ReadUInt32();
            var certificateSize = reader.ReadUInt32();
            hasCertificate = certificateOffset > 0 && certificateSize > 0 &&
                certificateOffset <= stream.Length && certificateSize <= stream.Length - certificateOffset;
        }

        var architecture = machine switch
        {
            0x014C => "x86",
            0x8664 => "x64",
            0x01C0 or 0x01C4 => "ARM",
            0xAA64 => "ARM64",
            0x0200 => "IA64",
            _ => $"Неизвестно (0x{machine:X4})"
        };
        var subsystem = subsystemValue switch
        {
            1 => "Native",
            2 => "Windows GUI",
            3 => "Windows Console",
            9 => "Windows CE GUI",
            10 => "EFI Application",
            11 => "EFI Boot Service Driver",
            12 => "EFI Runtime Driver",
            14 => "Xbox",
            _ => $"Неизвестно ({subsystemValue})"
        };
        DateTimeOffset? linkedAt = null;
        try
        {
            if (timestamp > 0) linkedAt = DateTimeOffset.FromUnixTimeSeconds(timestamp);
        }
        catch (ArgumentOutOfRangeException) { }

        stream.Position = 0;
        var hash = Convert.ToHexString(SHA256.HashData(stream));
        return new PeInspectionResult(
            info.Name, fullPath, info.Length, architecture, subsystem, linkedAt,
            sectionCount, (characteristics & 0x2000) != 0, hasCertificate,
            "Не проверена: наличие таблицы сертификатов не подтверждает доверие",
            hash,
            "Метаданные PE прочитаны без запуска файла. Отсутствие подписи не доказывает заражение; наличие таблицы сертификатов не означает, что подпись действительна.");
    }
}
