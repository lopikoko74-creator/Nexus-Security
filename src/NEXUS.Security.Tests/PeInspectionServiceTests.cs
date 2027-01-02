using System.Buffers.Binary;
using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class PeInspectionServiceTests
{
    [Fact]
    public void ReadsBasicX64PeMetadataWithoutExecutingFile()
    {
        var path = CreateMinimalPe(0x8664, 3, 0x20B, 3);
        try
        {
            var result = new PeInspectionService().Inspect(path);
            Assert.Equal("x64", result.Architecture);
            Assert.Equal("Windows Console", result.Subsystem);
            Assert.Equal(3, result.SectionCount);
            Assert.False(result.IsDll);
            Assert.False(result.HasAuthenticodeCertificateTable);
            Assert.Equal(64, result.Sha256.Length);
            Assert.Contains("Не проверена", result.SignatureStatus);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void RejectsNonPeFile()
    {
        var path = Path.GetTempFileName();
        File.WriteAllBytes(path, new byte[512]);
        try { Assert.Throws<InvalidDataException>(() => new PeInspectionService().Inspect(path)); }
        finally { File.Delete(path); }
    }

    [Fact]
    public void RejectsFileWithInvalidPeOffset()
    {
        var path = Path.GetTempFileName();
        var bytes = new byte[512];
        bytes[0] = 0x4D; bytes[1] = 0x5A;
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(0x3C, 4), int.MaxValue);
        File.WriteAllBytes(path, bytes);
        try { Assert.Throws<InvalidDataException>(() => new PeInspectionService().Inspect(path)); }
        finally { File.Delete(path); }
    }

    private static string CreateMinimalPe(ushort machine, ushort sections, ushort optionalMagic, ushort subsystem)
    {
        var bytes = new byte[1024];
        bytes[0] = 0x4D; bytes[1] = 0x5A;
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(0x3C, 4), 0x80);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x80, 4), 0x00004550);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0x84, 2), machine);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0x86, 2), sections);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x88, 4), 1_700_000_000);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0x94, 2), 0xF0);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0x96, 2), 0x0002);
        var optional = 0x98;
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(optional, 2), optionalMagic);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(optional + 68, 2), subsystem);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(optional + (optionalMagic == 0x10B ? 92 : 108), 4), 16);
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".exe");
        File.WriteAllBytes(path, bytes);
        return path;
    }
}
