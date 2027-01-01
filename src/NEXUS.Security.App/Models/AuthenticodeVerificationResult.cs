namespace NEXUS.Security.Models;
public sealed record AuthenticodeVerificationResult(string FilePath, bool IsSupportedPlatform, bool IsTrusted, int NativeStatus, string StatusCode, string Summary, string? SignerSubject, string? SignerIssuer, string? Thumbprint, DateTimeOffset CheckedAtUtc, DateTimeOffset? CertificateNotBeforeUtc = null, DateTimeOffset? CertificateNotAfterUtc = null)
{
    public bool HasCertificate => !string.IsNullOrWhiteSpace(Thumbprint);

    public string CertificateValidity
    {
        get
        {
            if (!HasCertificate || CertificateNotBeforeUtc is null || CertificateNotAfterUtc is null)
                return "Нет сертификата";
            var now = DateTimeOffset.UtcNow;
            if (now < CertificateNotBeforeUtc.Value) return "Ещё не действует";
            if (now > CertificateNotAfterUtc.Value) return "Истёк";
            return "Действителен";
        }
    }
}
