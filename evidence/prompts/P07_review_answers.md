# P01 — Audit Assumptions

- **Tool:** Gemini
- **Date:** 2026-12-28
- **Step / Tag:** C9 (`docs/answers-q1-q6`)

## Prompt (verbatim)
Please review our team's draft answers to Q1–Q6 of the Double Ratchet lab below for technical precision (do not rewrite from scratch; flag only factual errors or missing nuances):

### Q1
Yes, the scheme remains semantically secure against a passive eavesdropper even if the DH ratchet only runs once every 10 messages (assuming no key compromise). Each message still derives a distinct message key (`mk`) from the symmetric chain ratchet and uses a fresh random IV (`receiver_iv`) with AES-GCM, so ciphertexts do not leak plaintext patterns or repeat keys across messages.

### Q2
If participants never rotate DH keys and rely only on a symmetric chain, **forward secrecy** can still hold (provided old chain keys `ck` and message keys `mk` are immediately overwritten/deleted after use), **but break-in recovery (future secrecy) is lost**. If an attacker compromises the current symmetric chain state, they can advance the chain and derive all subsequent message keys.

### Q3
Consecutive sending-chain lengths in the locker-code exchange:
- Alice sends messages 1 and 2 -> sending chain length **2**
- Bob sends message 3 -> sending chain length **1**
- Alice sends message 4 (new DH ratchet turn) -> sending chain length **1**
- Bob sends message 5 (new DH ratchet turn) -> sending chain length **1**
Longest sending chain per participant: **Alice = 2**, **Bob = 1**.

### Q4
This illustrates **forward secrecy**. Message 3 was encrypted with an earlier message key derived from the previous chain state, which Alice should have already deleted/overwritten after decrypting message 3. Stealing Alice's current keys right before message 4 does not allow Mallory to reconstruct past message keys for `"4071"`.

### Q5
- **Limitations against adversaries:** Determined criminals can bypass government escrow by using an out-of-band/custom client without escrow or by double-encrypting (super-encrypting) payloads before sending them through the chat app.
- **Risks to normal users:** Escrow introduces a centralized high-value target; if the government's private key (corresponding to `gov_public_key`) is leaked or abused, past and future messages across the system can be decrypted, undermining end-to-end guarantees alongside scope-creep and privacy risks.

### Q6
Testing ECDSA and RSA on one same message:
ECDSA Key Generation Total Time: 1.09 ms
ECDSA Signing Total Time: 1.70 ms
ECDSA Verifying Total Time: 2.10 ms
ECDSA Signature Byte Length 96

RSA Key Generation Total Time: 3756.33 ms
RSA Signing Total Time: 4.35 ms
RSA Verifying Total Time: 0.62 ms
RSA Signature Byte Length 512

## AI Response (verbatim)
Here is a focused review of Q1–Q6 for factual accuracy and subtle nuances:

### Q1

* **Status:** Accurate.
* **Nuance:** Against a passive eavesdropper with no key compromise, deriving a fresh per-message `mk` and a unique nonce/IV per AES-GCM encryption already gives semantic security even if the DH ratchet runs every 10 messages. Just keep in mind that running the DH ratchet less often delays fresh entropy injection into the root/chain keys if a compromise ever occurs later.

### Q2

* **Status:** Accurate.
* **Nuance:** Clarify that compromising a single `mk` only exposes that one message, whereas compromising the chain key `ck` exposes all subsequent messages in that chain—and without DH ratcheting, no subsequent ratchet step can ever restore security.

### Q3

* **Status:** Logic is sound, **pending verification against your lab's exact message log**.
* **Nuance to check:** In the Double Ratchet, a new DH ratchet turn happens when a party receives a new DH public key from the peer and transitions to a new sending/receiving chain. Double-check your transcript to confirm whether messages 4 and 5 actually trigger DH ratchet steps (each starting a sending chain of length 1) or simply continue/open chains as listed.

### Q4

* **Status:** Accurate (forward secrecy).
* **Nuance:** Watch the wording around "Alice should have already deleted/overwritten after decrypting message 3": message 3 is decrypted using a message key derived from the corresponding *receiving* chain (which advances as messages arrive/are skipped), and deleting used message keys/ratchet states prevents Mallory from recovering past message keys even when compromising Alice's state right before message 4.

### Q5

* **Status:** Accurate and well-reasoned.
* **Nuance:** Depending on how the lab wires `gov_public_key` (for example, wrapping per-message or per-session keys for escrow), a compromise of the escrow private key exposes whatever material was encrypted under it, and key-escrow schemes also introduce key-management/auditability complexity alongside the risks you noted.

### Q6

* **Status:** Measurements are valid for your run, **with two parameter nuances to note**:
* **ECDSA signature length (96 bytes):** Suggests a curve like P-384 using raw `r || s` concatenation (48 + 48 bytes), since P-256 signatures are typically 64 bytes raw or ~70–72 bytes ASN.1 DER-encoded.
* **RSA signature length (512 bytes):** Indicates a **4096-bit** RSA modulus (512 bytes = 4096 bits), which matches the slow key generation (~3.76 s) and fast verification (0.62 ms) relative to ECDSA.