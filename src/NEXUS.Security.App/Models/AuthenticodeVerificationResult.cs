namespace NEXUS.Security.Models;
public sealed record AuthenticodeVerificationResult(string FilePath, bool IsSupportedPlatform, bool IsTrusted, int NativeStatus, string StatusCode, string Summary, string? SignerSubject, string? SignerIssuer, string? Thumbprint, DateTimeOffset CheckedAtUtc);
