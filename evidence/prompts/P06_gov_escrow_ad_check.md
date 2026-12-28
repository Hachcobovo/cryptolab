# P06 — Government Escrow and AES-GCM AAD Check

- **Tool:** GitHub Copilot
- **Date:** 2026-12-28
- **Step / Tag:** C6 (`feat/v3-gov-escrow`, planned tag `v3`)
- **Share link:** Not available

## Prompt (verbatim)
Checking compatibility with gov_decrypt() in test_messenger.py:
gov_key = compute_dh(secret, header["v_gov"])
gov_key = hmac_to_aes_key(gov_key, gov_encryption_data_str)
master_key = decrypt_with_gcm(gov_key, header["c_gov"], header["iv_gov"], decode_bytes=False)
plaintext = decrypt_with_gcm(master_key, ciphertext, header["receiver_iv"], str(header))

Can you verify:
1. Should encrypt_with_gcm(gov_key, mk, iv_gov) use default authenticated_data="" (not str(header))?
2. Does lib.encrypt_with_gcm handle mk when mk is bytes rather than str?
3. Is generating a fresh generate_eg() and gen_random_salt() per message sufficient so two messages never share the same iv_gov or gov_key?

## AI Response (verbatim)
1. Use the default empty AAD when encrypting `c_gov`. The test's `gov_decrypt()` calls `decrypt_with_gcm(gov_key, header["c_gov"], header["iv_gov"], decode_bytes=False)` without an authenticated-data argument, so its AAD is `""`. Supplying `str(header)` when encrypting `c_gov` would make the authentication tags differ and government decryption would fail. The message ciphertext is different: both sides use `str(header)` as AAD after the complete header is assembled.

2. Yes. `lib.encrypt_with_gcm()` converts the plaintext only when its exact type is `str`; a `bytes` message key is passed directly to AES-GCM. Therefore `encrypt_with_gcm(gov_key, mk, iv_gov)` stores the raw bytes needed by `gov_decrypt()`.

3. Generate a fresh ephemeral government keypair and fresh `iv_gov` for every message. This makes repeated government keys and IVs negligibly likely with the library's cryptographic randomness, but not mathematically impossible; random generation cannot guarantee that two outputs will never collide. The implementation uses independent fresh values per message and does not reuse either deliberately.

Keep the header unchanged after using `str(header)` as the message AAD. In the C6 send path, all fields—including `c_gov`, `iv_gov`, and `receiver_iv`—are added before the message ciphertext is encrypted.
