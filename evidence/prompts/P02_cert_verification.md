# P02 — Certificate Verification Edge Cases

- **Tool:** Gemini
- **Date:** 2026-12-28
- **Step / Tag:** C2 (`feat/v0-certificates`, tag `v0`)

## Prompt (verbatim)
In our messenger lab, test_messenger.py defines stringify_cert(cert) as str(cert), and test_06 asserts ValueError("Tampering detected!") on an invalid certificate signature.
What edge cases should receive_certificate() validate when using verify_with_ecdsa(self.ca_public_key, str(certificate), signature)?
For example: what if certificate is missing "username" or "public_key", or if the same username is re-imported with a valid vs invalid signature?

## AI Response (verbatim)
When `receive_certificate()` calls `verify_with_ecdsa(self.ca_public_key, str(certificate), signature)`—and `test_06` expects `ValueError("Tampering detected!")` on signature failure—the verification order and trust-store mutations matter just as much as the schema checks.

### 1. Signature Verification Order & Error Semantics
* **Verify first, trust second:** Always run `verify_with_ecdsa` before reading fields to update state or mutating your known-user/certificate store. If a tampered certificate is stored first, a failed signature check can still poison your directory.
* **Match the lab's exception:** Raise `ValueError("Tampering detected!")` when signature verification fails (or raises a crypto verification error), so `test_06` and similar tamper tests pass cleanly.
* **Check `str(certificate)` consistency:** Because `stringify_cert(cert)` in `test_messenger.py` is `str(cert)`, ensure the sender signs `str(cert)` with the exact same representation (key order, spacing, types) that the receiver passes to `verify_with_ecdsa`. If `certificate` is already a string vs. a `dict` or custom object, make sure both sides stringify identically.

### 2. Missing or Malformed Certificate Fields
If a certificate has a valid CA signature (or is inspected structurally), validate its shape so downstream message verification doesn't crash with `KeyError`, `TypeError`, or `AttributeError`:
* **Type check:** Confirm `certificate` is a mapping/object with the expected fields rather than `None`, an empty dict, or an unparsed string.
* **Required keys (`"username"`, `"public_key"`):** Check that both keys exist and are non-empty. Missing `"username"` can break peer lookup or key indexing; missing or `None` `"public_key"` will fail later when verifying signed chat messages from that user.
* **Key format / usability:** Check that `"public_key"` is in the format your message-verification helper expects (e.g., PEM/bytes/key object) and isn't an empty string or placeholder.
* **Username sanity:** Reject empty, whitespace-only, or non-string usernames if your protocol treats usernames as identifiers.

### 3. Re-Importing the Same `username`
How re-importing an existing `username` should behave depends on whether the new certificate is valid or invalid:
* **Same `username` + invalid signature:** Must **raise `ValueError("Tampering detected!")`** and **leave the existing stored certificate/public key untouched**. Never overwrite a good key with an unverified or forged certificate.
* **Same `username` + valid signature + same `public_key`:** Idempotent re-import—safe to keep or refresh without error.
* **Same `username` + valid signature + *different* `public_key`:** Decide your lab's key-rotation/pinning policy:
  * *Trust-on-first-use (TOFU) / pinned keys:* Reject or raise an error (e.g., `ValueError`) if a different key arrives for an already-registered username without an explicit rotation/revocation flow.
  * *CA-authoritative replacement:* If the CA is the sole root of trust and key rotation is allowed for valid CA-signed certs, update the stored entry for `username` to the new `public_key`—still only *after* signature and field validation succeed.

### 4. Other Subtle Edge Cases to Guard Against
* **Empty or `None` `signature` / wrong type:** Handle missing, empty, or malformed signatures cleanly as a verification failure (`ValueError("Tampering detected!")`) rather than an uncaught `TypeError` or `binascii.Error`.
* **Self-issued or wrong-CA certificates:** Ensure `self.ca_public_key` is the CA key—if a user signs their own cert with their own key, `verify_with_ecdsa` against `self.ca_public_key` will reject it as tampering.
* **Replay / duplicate cert import:** Receiving the exact same valid `(certificate, signature)` twice should be harmless (idempotent) rather than failing or duplicating state.
* **Optional metadata (if your cert schema includes it):** If your cert has fields like `issued_at` or `expires_at`, validate types/bounds if required by later tests, while keeping required-field checks focused on what your lab defines.

---

If you want to share your `receive_certificate()` snippet or how `test_messenger.py` structures a certificate dict/object, I can check your exact logic against those tests.