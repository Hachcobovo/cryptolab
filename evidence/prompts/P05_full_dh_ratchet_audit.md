# P05 — Full Bidirectional DH Ratchet Audit

- **Tool:** GitHub Copilot app
- **AI agent:** Default Copilot assistant; no named custom agent was selected
- **Model selection:** Auto (underlying model not exposed in this session)
- **Date:** 2026-12-28
- **Step / Tag:** C5 (`feat/v2-full-dh-ratchet`, planned tag `v2`)
- **Share link:** Not available

## Prompt (verbatim)
We are fixing our abandoned v1b branch by implementing Signal Double Ratchet §3.3 using lib.py (P-384 DER keys, compute_dh returning 32 bytes, hkdf(dh_out, rk, info) returning (new_rk, new_ck)).
For our state dict {"rk", "ck_s", "ck_r", "dh_s", "dh_r"}:
1. When Alice sends first, she computes rk_0 = compute_dh(cert_priv_A, cert_pub_B), generates fresh dh_s, and runs one hkdf step with cert_pub_B. When Bob receives first, he uses his certificate keypair as his initial dh_s and runs the two-step DH ratchet. Confirm that both sides derive identical (rk, ck) on message 1.
2. Verify there is no unbounded key growth: which exact variables must be overwritten (not appended) after each symmetric and DH step?

## AI Response (verbatim)
For the first message, Alice and Bob must derive the same *message chain key*, not the same final root key after Bob has completed both DH-ratchet steps.

Let `sk = compute_dh(cert_priv_A, cert_pub_B)`. Alice creates a fresh `dh_s_A` and computes:

```python
rk_A, ck_s_A = hkdf(
    compute_dh(dh_s_A["private"], cert_pub_B),
    sk,
    "dh_ratchet",
)
```

Bob starts with `rk = sk`, `dh_s = cert_keypair_B`, and no receiving chain. On receiving Alice's advertised `dh_s_A["public"]`, his first DH step computes the same shared secret as Alice (`DH(cert_priv_B, dh_s_A["public"]) == DH(dh_s_A["private"], cert_pub_B)`). Therefore Bob's first step derives a receiving chain equal to Alice's `ck_s_A`; Bob can use that chain to decrypt Alice's first message. Bob then generates a fresh local DH keypair and performs the second step to derive his next sending chain. At that point Bob's root key and `ck_s` are for the reply direction and are not expected to equal Alice's post-send root key or chain key.

For constant-size per-contact state, replace the active values in place: `rk` at each DH KDF step; `ck_s` after every sent message; `ck_r` after every received message; and `dh_r`/`dh_s` when the peer/local ratchet keys change. Keep only the current chain/root keys and DH keypairs in the connection state, not a history of prior keys. A message key (`mk`) should be a temporary local value and its reference dropped after encryption or decryption. In Python, deleting a reference does not guarantee that immutable key bytes are securely zeroed from memory.

The attached C5 implementation follows this pattern: receiving works on a candidate connection state and commits it only after AES-GCM authentication succeeds, so an invalid message does not advance the stored receive ratchet.
