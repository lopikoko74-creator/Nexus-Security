namespace NEXUS.Security.Models;

public sealed record PeInspectionResult(
    string FileName,
    string FilePath,
    long FileSizeBytes,
    string Architecture,
    string Subsystem,
    DateTimeOffset? LinkerTimestampUtc,
    int SectionCount,
    bool IsDll,
    bool HasAuthenticodeCertificateTable,
    string SignatureStatus,
    string Sha256,
    string Notes);
