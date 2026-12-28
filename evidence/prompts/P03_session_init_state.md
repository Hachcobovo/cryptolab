# P03 — Symmetric Session Initialization State

- **Tool:** GitHub Copilot
- **Date:** 2026-12-28
- **Step / Tag:** C3 (`feat/v1-symmetric-ratchet`, tag `v1`)

## Prompt (verbatim)
We are implementing Signal Double Ratchet Section 3.3 in stages. For our v1 milestone (before adding DH ratchet turns), we want a symmetric-only chain where Alice initiates a session using Bob's certificate public key and Bob initializes on first receive.
Using only compute_dh, hkdf, hmac_to_hmac_key, and hmac_to_aes_key from lib.py:
1. What exact state dictionary should self.conns[name] hold so it can cleanly upgrade to full DH ratcheting next?
2. Why do Alice (first sender) and Bob (first receiver) need opposite initial chain assignment (ck_s vs ck_r) if they only use a symmetric chain?

## AI Response (verbatim)
For v1, each peer connection should keep the initial root key and separate sending and receiving chain keys:

```python
{
    "rk": rk,
    "ck_s": sending_chain_key,
    "ck_r": receiving_chain_key,
    "dh_s": self.dh_keypair,
    "dh_r": peer_public_key,
}
```

The root key and peer DH state provide a clean upgrade path when the full bidirectional ratchet is added. The initial DH result is derived from the certificate key pair and peer certificate public key, and HKDF should derive independent initiator and responder chain keys so the two directions do not reuse the same message-key chain.

For a first sender, `ck_s` contains the initiator chain and `ck_r` contains the responder chain. For a first receiver, those assignments are reversed: `ck_r` contains the initiator chain and `ck_s` contains the responder chain. HMAC advances each chain by deriving a new chain key and an AES message key. The old chain key is replaced in place rather than retained.
