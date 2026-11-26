# Security Specification — Email Shield AI Security & Spam Detection

## 1. Data Invariants

1. **EmailLog Ownership & Integrity (`/email_logs/{logId}`)**:
   - Every `EmailLog` document must belong to the authenticated, email-verified user (`userId == request.auth.uid`).
   - Only the owner can read (`get`, `list`) or delete their own email analysis logs.
   - `classification` must strictly be one of `['Not Spam', 'Suspicious', 'Spam', 'Phishing']`.
   - `riskLevel` must strictly be one of `['Low', 'Medium', 'High', 'Critical']`.
   - `confidenceScore` must be a number between `0` and `100`.
   - String lengths are strictly bounded (`subject <= 300`, `body <= 8000`, `securityReport <= 2000`, `senderEmail <= 256`).
   - Arrays (`flaggedKeywords`, `extractedUrls`, `recommendations`) are strictly bounded (`<= 15`, `<= 10`, `<= 8`) and type-checked.
   - `createdAt` must equal `request.time`. Logs are immutable after creation (no updates permitted; logs represent an immutable audit trail).

2. **WhitelistEntry Ownership & Integrity (`/whitelist/{entryId}`)**:
   - Every `WhitelistEntry` document must belong to the authenticated, email-verified user (`userId == request.auth.uid`).
   - Only the owner can read (`get`, `list`), create, update, or delete their own whitelist entries.
   - `status` must strictly be `'Active'` or `'Paused'`.
   - Updates must preserve immutable fields (`userId`, `createdAt`, `senderPattern`) and only modify `['status', 'label', 'trustNote', 'updatedAt']` where `updatedAt == request.time`.

3. **UrlScanLog Ownership & Integrity (`/url_scans/{scanId}`)**:
   - Every `UrlScanLog` document must belong to the authenticated, email-verified user (`userId == request.auth.uid`).
   - `verdict` must strictly be `'Safe'`, `'Suspicious'`, or `'Malicious'`.
   - `riskScore` must be a number between `0` and `100`.
   - `createdAt` must equal `request.time`.

## 2. The "Dirty Dozen" Payloads

1. **Payload 1 (Identity Spoofing on EmailLog Create)**: `userId` set to `'victim_uid_999'` while authenticated as `'attacker_uid_111'`.
2. **Payload 2 (Unverified Email Write)**: Valid `EmailLog` payload sent by a user with `email_verified: false`.
3. **Payload 3 (Shadow Field Injection on EmailLog)**: Valid `EmailLog` payload plus an extra unauthorized key `isAdminOverride: true`.
4. **Payload 4 (Enum Violation on EmailLog Classification)**: `classification` set to `'SuperSafe'` instead of `['Not Spam', 'Suspicious', 'Spam', 'Phishing']`.
5. **Payload 5 (Confidence Score Out of Bounds)**: `confidenceScore` set to `150` or `-10`.
6. **Payload 6 (Resource Exhaustion / Oversized Body)**: `subject` with 500 characters (exceeds 300 max).
7. **Payload 7 (Array Overflow on Flagged Keywords)**: `flaggedKeywords` containing 25 items (exceeds 15 max).
8. **Payload 8 (Timestamp Spoofing on Create)**: `createdAt` set to a past client timestamp instead of `request.time`.
9. **Payload 9 (Unauthorized Cross-User Read on Whitelist)**: User B attempts to `get` or `list` User A's `/whitelist/{entryId}` document.
10. **Payload 10 (Immutable Field Tampering on Whitelist Update)**: Owner attempts to change `userId` or `createdAt` during an `update` on `/whitelist/{entryId}`.
11. **Payload 11 (Path ID Poisoning)**: Document ID `{logId}` contains invalid special characters (`bad$id!@#`) or exceeds 128 chars.
12. **Payload 12 (Value Poisoning on UrlScanLog)**: `verdict` set to `true` (boolean) or `riskScore` set to `'high'` (string) on `/url_scans/{scanId}`.
