### Q1

Yes, the scheme remains semantically secure against a passive eavesdropper even if the DH ratchet runs only once every 10 messages (assuming no key compromise). Each message derives a distinct message key (`mk`) from the symmetric chain ratchet and uses a fresh random IV (`receiver_iv`) with AES-GCM, preventing plaintext pattern leakage or key reuse across messages. Running the DH ratchet less frequently only delays fresh entropy injection into the root and chain keys if a compromise occurs later.

### Q2

If participants never rotate DH keys and rely only on a symmetric chain, **forward secrecy** still holds when old chain keys (`ck`) and message keys (`mk`) are immediately deleted or overwritten after use, **but break-in recovery (future secrecy) is lost**. Compromising a single `mk` exposes only that message, whereas compromising a `ck` lets an attacker advance the chain and derive all subsequent message keys in that chain—and without DH ratcheting, no later ratchet step can restore security.

### Q3

Consecutive sending-chain lengths in the locker-code exchange (verify against the lab transcript to confirm that messages 4 and 5 trigger DH ratchet steps upon receiving a new peer DH public key):

* Alice sends messages 1 and 2 -> sending chain length **2**
* Bob sends message 3 -> sending chain length **1**
* Alice sends message 4 (new DH ratchet turn) -> sending chain length **1**
* Bob sends message 5 (new DH ratchet turn) -> sending chain length **1**
Longest sending chain per participant: **Alice = 2**, **Bob = 1**.

### Q4

This illustrates **forward secrecy**. Message 3 is decrypted using a message key from the corresponding *receiving* chain as incoming messages are processed or skipped, and deleting used message keys and ratchet states prevents Mallory from reconstructing past message keys (such as `"4071"`) even if Alice's state is compromised right before message 4.

### Q5

* **Limitations against adversaries:** Determined adversaries can bypass escrow via an out-of-band or custom client without escrow, or by double-encrypting (super-encrypting) payloads before sending them through the chat app.
* **Risks to normal users:** Escrow creates a centralized high-value target; leaking or abusing the private key behind `gov_public_key` can expose whatever material was wrapped under it (such as per-message or session keys), undermining end-to-end guarantees alongside scope-creep, privacy, and key-management/auditability risks.

### Q6

Testing ECDSA and RSA on the same message:
ECDSA Key Generation Total Time: 1.09 ms
ECDSA Signing Total Time: 1.70 ms
ECDSA Verifying Total Time: 2.10 ms
ECDSA Signature Byte Length 96 (consistent with a curve like P-384 using raw `r || s` concatenation of 48 + 48 bytes, versus 64 bytes raw or roughly 70–72 bytes DER-encoded for P-256)

RSA Key Generation Total Time: 3756.33 ms
RSA Signing Total Time: 4.35 ms
RSA Verifying Total Time: 0.62 ms
RSA Signature Byte Length 512 (indicates a **4096-bit** RSA modulus—512 bytes = 4,096 bits—matching the ~3.76 s key generation and 0.62 ms verification times)