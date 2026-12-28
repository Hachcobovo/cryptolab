# P01 — Audit Assumptions

- **Tool:** Gemini
- **Date:** 2026-12-28
- **Step / Tag:** C1 (`docs/audit-assumptions`, before `v0`)

## Prompt (verbatim)
I am auditing a Python starter repo for an educational Double Ratchet lab before writing any code.
In lib.py:
- generate_eg() returns P-384 DER-encoded {"public": bytes, "private": bytes}.
- compute_dh(my_priv, their_pub) uses Crypto.Protocol.DH.key_agreement with HKDF(key_len=32, salt=b"nonce", hashmod=SHA256) and returns 32 bytes.
- hkdf(input_key, salt, info_str) returns two 32-byte keys (hkdf_out1, hkdf_out2).
- encrypt_with_gcm(key, plaintext, iv, authenticated_data="") returns (ciphertext, tag).

Without writing the full client, please check:
1. When calling lib.hkdf for a DH ratchet step, which argument should be the root key (rk) and which should be the DH shared secret?
2. What happens if I pass str(header) as authenticated_data to encrypt_with_gcm for c_gov when test_messenger.py's gov_decrypt calls decrypt_with_gcm(gov_key, header["c_gov"], header["iv_gov"], decode_bytes=False)?
3. What subtle bug could happen if a header dictionary is mutated after encrypting with authenticated_data=str(header)?

## AI Response (verbatim)
Here is what to watch for in your audit of `lib.py` and the header handling.

### 1. Arguments for `lib.hkdf(input_key, salt, info_str)` in a DH Ratchet Step

In the Double Ratchet specification (`KDF_RK(rk, dh_out)`), pass the arguments as:

* **`input_key`:** The **DH shared secret** (`dh_out` returned by `compute_dh`).
* **`salt`:** The **current root key** (`rk`).
* **`info_str`:** A domain-separation label (for example, `"ratchet-rk"` or `"root"`).

The two returned 32-byte outputs are your **new root key** and the **new chain key** (for sending or receiving). In RFC 5869 HKDF, `salt` is mixed into the extract step while `input_key` (IKM) supplies the fresh Diffie-Hellman entropy.

---

### 2. Passing `str(header)` as `authenticated_data` for `c_gov`

Two things happen depending on **when** `c_gov` and `iv_gov` are placed into `header` and **what** `gov_decrypt` passes as AAD:

1. **Tag verification fails if `header` changes after `str(header)` is taken:** AES-GCM authenticates `authenticated_data` along with `ciphertext`. If `c_gov` or `iv_gov` (or any other field) is added or modified in `header` *after* `str(header)` is passed to `encrypt_with_gcm`, the `header` dictionary received by `gov_decrypt` will produce a different `str(header)`, causing GCM tag verification to fail.
2. **`gov_decrypt` must pass the exact same `str(header)`:** `gov_decrypt` is shown with `(gov_key, header["c_gov"], header["iv_gov"], decode_bytes=False)`. Unless `gov_decrypt` (or a wrapper around `decrypt_with_gcm`) passes `str(header)` as the matching `authenticated_data` / `associated_data` argument, GCM authentication will fail—and if `c_gov` and `iv_gov` were already inside `header` when `str(header)` was computed, `gov_decrypt` must compute `str(header)` on the dictionary containing those exact `c_gov` and `iv_gov` values.

Also check `encrypt_with_gcm` in `lib.py` to confirm how `authenticated_data` is encoded (e.g., `.encode()` if it expects `bytes`) so `encrypt_with_gcm` and `decrypt_with_gcm` encode `str(header)` identically.

---

### 3. Subtle Bugs from Mutating `header` After `authenticated_data=str(header)`

Mutating `header` after computing `str(header)` introduces fragile, hard-to-trace failures:

* **Late insertion of `c_gov` / `iv_gov`:** A common pattern is to create `header` with `dh`, `pn`, and `n`, call `encrypt_with_gcm(..., authenticated_data=str(header))` for `c_gov`, and then set `header["c_gov"] = c_gov` and `header["iv_gov"] = iv_gov`. By the time `header` is sent or inspected in `test_messenger.py`, `str(header)` no longer matches the string that was authenticated.
* **Key order and representation drift:** Python's `dict.__str__` reflects insertion order and includes `repr()` of values (such as `b'...'` for `bytes`). Rebuilding or mutating `header` in a different key order—or mutating a nested/referenced object in place—changes `str(header)` and breaks the GCM tag even when all logical fields appear identical.
* **Header counters updated afterward:** If `n` or `pn` is incremented or normalized after `c_gov` is encrypted using `str(header)`, the authenticated header snapshot and the transmitted header diverge.