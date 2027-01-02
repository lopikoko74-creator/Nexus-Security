namespace NEXUS.Security.Models;

public enum FindingSeverity { Info, Review, High, Confirmed }

public sealed record SecurityFinding(string Path, string Sha256, FindingSeverity Severity,
    string Category, string Reason, bool IsConfirmed);