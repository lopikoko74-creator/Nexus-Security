namespace NEXUS.Security.Models;

public sealed record QuarantineEntry(
    Guid Id,
    string OriginalPath,
    string Sha256,
    long SizeBytes,
    DateTimeOffset QuarantinedAtUtc,
    string StoredFileName);
