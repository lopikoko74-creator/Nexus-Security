# Authenticode verification

NEXUS Security verifies embedded Windows Authenticode signatures through the native Windows trust provider, using WINTRUST_ACTION_GENERIC_VERIFY_V2.

## Meaning of results
- IsTrusted=true means Windows accepted the signature under the trust policy active on the machine at check time. It does not prove the file is harmless.
- IsTrusted=false means the signature is absent, invalid, untrusted, expired, revoked, or could not be validated. The native status code is retained.
- PLATFORM_UNSUPPORTED means the request was made outside Windows.

The service does not execute, modify, quarantine, or upload the inspected file. Certificate subject, issuer, and thumbprint are informational metadata only.

## Revocation and network behavior
The current policy explicitly disables revocation network checks (WTD_REVOKE_NONE). This avoids making local verification silently dependent on network access, but means revocation status is not freshly established. A successful result must not be described as proof that a certificate has never been revoked.

## Release validation
Interop layout and status mapping still require validation on supported Windows versions with signed, unsigned, modified, expired, and untrusted fixtures. Tests are authored but intentionally not executed during the current development phase. No build or GitHub Actions workflow was started for this change.
