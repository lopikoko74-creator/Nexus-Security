using NEXUS.Security.Services;
namespace NEXUS.Security.Tests;
public sealed class AuthenticodeVerificationServiceTests
{
    [Fact]
    public void Verify_RejectsMissingFile()
    {
        Assert.Throws<FileNotFoundException>(() => new AuthenticodeVerificationService().Verify(Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".exe")));
    }
    [Fact]
    public void Verify_RejectsBlankPath()
    {
        Assert.Throws<ArgumentException>(() => new AuthenticodeVerificationService().Verify(" "));
    }
    [Fact]
    public void Verify_ExistingUnsignedFile_ReturnsStructuredResult()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".bin");
        try
        {
            File.WriteAllBytes(path, [0x4E, 0x45, 0x58, 0x55, 0x53]);
            var result = new AuthenticodeVerificationService().Verify(path);
            Assert.Equal(Path.GetFullPath(path), result.FilePath);
            Assert.NotNull(result.StatusCode);
            Assert.NotNull(result.Summary);
            Assert.NotEqual(default, result.CheckedAtUtc);
            if (!OperatingSystem.IsWindows()) Assert.Equal("PLATFORM_UNSUPPORTED", result.StatusCode);
            else Assert.False(result.IsTrusted);
        }
        finally { if (File.Exists(path)) File.Delete(path); }
    }
}
