using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class ProcessClassifierTests
{
    [Fact]
    public void NullPathIsUnknown() =>
        Assert.Equal(ProcessKind.Unknown, ProcessClassifier.Classify(null));

    [Fact]
    public void WindowsDirectoryPathIsClassifiedByLocationOnly()
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "not-a-real-file.exe");
        Assert.Equal(ProcessKind.WindowsDirectory, ProcessClassifier.Classify(path));
    }

    [Fact]
    public void UserPathIsThirdPartyLocation()
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "sample.exe");
        Assert.Equal(ProcessKind.ThirdParty, ProcessClassifier.Classify(path));
    }
}