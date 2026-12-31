# Versioned OTP encryption migration (v3)

## What is added

`src/models/encryption-v3.ts` provides an asynchronous, versioned AES-256-GCM
envelope using Web Crypto, a fresh 128-bit salt, a fresh 96-bit IV, and
PBKDF2-HMAC-SHA-256 (310,000 iterations). AES-GCM authenticates ciphertext;
tampering or a wrong password causes decryption to reject.

The serialized format is:

`authenticator:v3.<iterations>.<salt-base64url>.<iv-base64url>.<ciphertext-and-tag-base64url>`

## Important compatibility boundary

The existing `Encryption` class remains unchanged and continues to read and
write the legacy CryptoJS/OpenSSL-compatible format and the older OTP formats.
The v3 helper is intentionally not wired into the synchronous
`EncryptionInterface`: changing that interface or silently rewriting records
would risk making existing OTP entries inaccessible.

## Required migration procedure before rollout

1. Read an existing record using the current legacy decrypt path.
2. Validate the decrypted OTP payload and confirm its record hash.
3. Encrypt the plaintext payload with `VersionedAesGcm.encrypt`.
4. Persist the v3 envelope to a new/versioned field without deleting the old data.
5. Read the persisted v3 envelope back and compare the plaintext.
6. Only after successful verification, mark the record as migrated. Retain a
   backup/rollback path until a later release removes legacy ciphertext.
7. On startup, dispatch by explicit envelope version; never guess a format from
   failed decryption.

## Security notes

- The password supplied to v3 must be the actual user-held encryption password,
  not a server/client secret or an irreversible account hash whose derivation
  semantics are undocumented.
- Never log plaintext, passwords, derived keys, salts alongside user identity,
  or decrypted OTP payloads.
- Web Crypto requires a secure context (HTTPS or browser extension context).
- This is a migration primitive, not a claim that the application-wide migration
  or recovery UX is complete. Automated compatibility tests and a staged data
  migration are still required before enabling v3 for existing accounts.
