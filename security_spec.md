# Security Specification — Daftarim Multi-Device Sync

## 1. Data Invariants
1. Default-deny catch-all at top of ruleset (`match /{document=**} { allow read, write: if false; }`).
2. Every user profile under `/users/{userId}` is readable/writable ONLY by `request.auth.uid == userId`, with `email_verified == true` for writes. No `list` allowed.
3. A `/workspaces/{workspaceId}` document MUST atomically create `/workspaces/{workspaceId}/members/{ownerId}` with `role: 'owner'` via `existsAfter` / `getAfter`.
4. All subcollections under `/workspaces/{workspaceId}` (`records`, `files`, `members`, `invites`) enforce the Master Gate: only verified current members or the workspace owner can access them. Membership revocation immediately blocks all subsequent reads/writes.
5. Every `DaftarRecord` write requires `k`, `ops`, `updatedBy == request.auth.uid`, and `updatedAt == request.time`, forbids shadow fields via `hasOnly()`, bounds every string and array (`ops.size() <= 5000`, `files.size() <= 100`, `brak.size() <= 500`), and verifies `ops[0] is map` when non-empty.
6. Every document ID (`userId`, `workspaceId`, `memberUid`, `inviteId`, `recordId`, `fileId`) is validated by `isValidId()` (`^[a-zA-Z0-9_\-]+$`, length 1–128).
7. Invites under `/workspaces/{workspaceId}/invites/{inviteId}` cannot be listed by non-owners; `get` is restricted to the workspace owner or the exact invited verified Google email (`existing().email == request.auth.token.email.lower()`).

## 2. The "Dirty Dozen" Attack Payloads (All MUST Return PERMISSION_DENIED)
1. **Unauthenticated read**: `get /workspaces/ws1/records/mahsulot` with `auth: null`.
2. **Non-member read**: `get /workspaces/ws1/records/mahsulot` as authenticated user not in `/workspaces/ws1/members`.
3. **Cross-user profile read (PII leak)**: `get /users/victimUid` as `attackerUid`.
4. **Profile list scraping**: `list /users` as any authenticated user.
5. **Shadow field on record**: `set /workspaces/ws1/records/r1` with `{ k: "m", ops: [], updatedBy: uid, updatedAt: serverTime, isAdmin: true }`.
6. **Identity spoofing on record**: `set /workspaces/ws1/records/r1` with `{ k: "m", ops: [], updatedBy: "otherUid", updatedAt: serverTime }`.
7. **Forged client timestamp**: `set /workspaces/ws1/records/r1` with `{ k: "m", ops: [], updatedBy: uid, updatedAt: Timestamp("2020-01-01") }`.
8. **ID poisoning**: `set /workspaces/ws1/records/bad~id$%` or 200-character document ID.
9. **Oversized string / Denial of Wallet**: `set /workspaces/ws1/records/r1` with `n` of length 5000 or `img` of length 500000.
10. **Self-assigned owner role on join**: `create /workspaces/ws1/members/attackerUid` with `role: "owner"` when not workspace creator.
11. **Invite email mismatch**: `create /workspaces/ws1/members/wrongUser` referencing an invite whose `email` belongs to someone else.
12. **Unverified email write**: `create /workspaces/ws1/records/r1` with `auth.token.email_verified == false`.
