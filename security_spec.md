# Security Specification (`lostItems`)

## 1. Data Invariants
1. Every document in `/lostItems/{itemId}` MUST belong to a verified authenticated user (`ownerId == request.auth.uid` and `request.auth.token.email_verified == true`).
2. `itemId` MUST be a valid ID (`^[a-zA-Z0-9_\-]+$`, length `<= 128`).
3. New documents MUST start with `status == '보관중'` and use server timestamps (`createdAt == request.time`, `updatedAt == request.time`).
4. Updates may ONLY transition `status` from `'보관중'` to `'반환 완료'` and update `updatedAt` (`affectedKeys().hasOnly(['status', 'updatedAt'])`). Once `status == '반환 완료'`, the document is terminal and locked against further updates.
5. `ownerId` and `createdAt` are immutable after creation.
6. List queries MUST evaluate `resource.data.ownerId == request.auth.uid` so unauthorized scraping is rejected at the rule layer.

## 2. The "Dirty Dozen" Payloads (Expected: `PERMISSION_DENIED`)
1. **Unauthenticated Create**: Create `/lostItems/item1` with `request.auth == null`.
2. **Unverified Email Create**: Create `/lostItems/item1` with `email_verified: false`.
3. **Identity Spoofing**: Create `/lostItems/item1` with `ownerId: "other-uid"` while signed in as `"user-a"`.
4. **Initial Status Bypass**: Create `/lostItems/item1` with `status: "반환 완료"` instead of `"보관중"`.
5. **Shadow / Ghost Field Injection**: Create `/lostItems/item1` containing an extra field `isAdmin: true`.
6. **Client Timestamp Forgery**: Create `/lostItems/item1` with a backdated `createdAt` not equal to `request.time`.
7. **Resource Exhaustion (Oversized String)**: Create `/lostItems/item1` with `itemName` of 101+ characters (`> 100`).
8. **Invalid Path ID Poisoning**: Create `/lostItems/invalid$id!` violating `^[a-zA-Z0-9_\-]+$`.
9. **Cross-User Update**: Update `/lostItems/item1` (owned by `"user-a"`) while signed in as `"user-b"`.
10. **Immutable Field Tampering**: Update `/lostItems/item1` trying to change `itemName`, `ownerId`, or `createdAt`.
11. **Terminal State Reversion**: Update `/lostItems/item1` whose existing `status` is `'반환 완료'` back to `'보관중'`.
12. **Blanket List Scraping**: Query `/lostItems` without filtering `where('ownerId', '==', auth.uid)`.
