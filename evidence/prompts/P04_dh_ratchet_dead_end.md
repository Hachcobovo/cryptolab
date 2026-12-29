# P04 — Incomplete DH Ratchet Dead End

- **Tool:** GitHub Copilot
- **Date:** 2026-12-28
- **Step / Tag:** C4 (`exp/v1b-static-dh-hkdf`, proposed tag `v1b`)
- **Share link:** Not available

## Prompt (verbatim)
When Alice receives a message with a new DH public key from Bob, why can't she just run ONE hkdf(compute_dh(alice_dh_priv, bob_dh_pub), rk, info) step and reuse her existing dh_s key pair for her reply?
If she does only one step on receive, what happens to Bob's next decrypt and to break-in recovery?

## AI Response (verbatim)
One HKDF step can derive the receiving chain for Bob's new DH public key, but it does not complete the Double Ratchet turn. Alice must also generate a fresh sending DH key pair and run a second root-key KDF step before sending her reply. Otherwise, Bob and Alice do not establish the next sending chain from a fresh DH result, so the reply does not provide the intended ratchet progression or break-in recovery.

For this library, `hkdf(input_key, salt, info_str)` expects the DH output as `input_key` and the current root key as `salt`; the result is `(new_rk, new_ck)`. Reversing those arguments derives a different chain. The old chain key should be replaced rather than retained.

## Experiment note
The C4 implementation explored a one-step receive path without replacing the receiver's local DH keypair or deriving the second sending-chain step. The focused conversation tests did not fail, but the state check showed that the receiver kept its old `dh_s` after processing a new peer DH public key. The prototype therefore did not provide the intended two-way ratchet or break-in recovery and was abandoned.
