import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = ROOT / "starter code" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from lib import (  # noqa: E402
    decrypt_with_gcm,
    encrypt_with_gcm,
    gen_random_salt,
    generate_eg,
    hmac_to_aes_key,
    compute_dh,
    gov_encryption_data_str,
    sign_with_ecdsa,
)
from messenger import MessengerClient  # noqa: E402


def _flip_byte(data: bytes, index: int = 0) -> bytes:
    buf = bytearray(data)
    buf[index % len(buf)] ^= 0x01
    return bytes(buf)


def _setup_clients() -> tuple[MessengerClient, MessengerClient, dict]:
    ca_keypair = generate_eg()
    gov_keypair = generate_eg()

    alice = MessengerClient(ca_keypair["public"], gov_keypair["public"])
    bob = MessengerClient(ca_keypair["public"], gov_keypair["public"])

    alice_cert = alice.generate_certificate("alice")
    bob_cert = bob.generate_certificate("bob")

    alice_sig = sign_with_ecdsa(ca_keypair["private"], str(alice_cert))
    bob_sig = sign_with_ecdsa(ca_keypair["private"], str(bob_cert))

    alice.receive_certificate(bob_cert, bob_sig)
    bob.receive_certificate(alice_cert, alice_sig)

    return alice, bob, gov_keypair


def test_header_tampering(alice: MessengerClient, bob: MessengerClient) -> None:
    header, ciphertext = alice.send_message("bob", "hello bob")
    tampered_header = copy.deepcopy(header)

    target_key = "receiver_iv" if "receiver_iv" in tampered_header else next(iter(tampered_header))
    val = tampered_header[target_key]
    if isinstance(val, bytes) and len(val) > 0:
        tampered_header[target_key] = _flip_byte(val, 0)
    else:
        tampered_header["tampered_extra"] = 1

    raised = False
    try:
        bob.receive_message("alice", (tampered_header, ciphertext))
    except Exception as exc:
        raised = True
        print(f"[PASS] Header tampering rejected: {type(exc).__name__}: {exc}")

    if not raised:
        raise AssertionError("Header tampering was NOT rejected!")


def test_ciphertext_tampering(alice: MessengerClient, bob: MessengerClient) -> None:
    header, ciphertext = alice.send_message("bob", "secret payload")
    ct_bytes, tag = ciphertext
    tampered_ciphertext = (_flip_byte(ct_bytes, 0), tag)

    raised = False
    try:
        bob.receive_message("alice", (header, tampered_ciphertext))
    except Exception as exc:
        raised = True
        print(f"[PASS] Ciphertext tampering rejected: {type(exc).__name__}: {exc}")

    if not raised:
        raise AssertionError("Ciphertext tampering was NOT rejected!")


def test_100_messages_storage_and_uniqueness(
    alice: MessengerClient, bob: MessengerClient, gov_keypair: dict
) -> None:
    receiver_ivs = set()
    iv_govs = set()
    v_govs = set()
    checkpoints = {}

    for i in range(1, 101):
        msg = f"message #{i}"
        header, ciphertext = alice.send_message("bob", msg)
        recovered = bob.receive_message("alice", (header, ciphertext))
        assert recovered == msg, f"Mismatch at message {i}: {recovered!r} != {msg!r}"

        if "receiver_iv" in header:
            receiver_ivs.add(header["receiver_iv"])
        if "iv_gov" in header:
            iv_govs.add(header["iv_gov"])
        if "v_gov" in header:
            v_govs.add(header["v_gov"])

        if {"v_gov", "c_gov", "iv_gov", "receiver_iv"}.issubset(header.keys()):
            gov_dh = compute_dh(gov_keypair["private"], header["v_gov"])
            gov_key = hmac_to_aes_key(gov_dh, gov_encryption_data_str)
            mk = decrypt_with_gcm(gov_key, header["c_gov"], header["iv_gov"], decode_bytes=False)
            pt = decrypt_with_gcm(mk, ciphertext, header["receiver_iv"], str(header))
            assert pt == msg, f"Gov decrypt mismatch at message {i}"

        if i in (1, 50, 100):
            alice_conn = alice.conns.get("bob", {})
            bob_conn = bob.conns.get("alice", {})
            checkpoints[i] = (len(repr(alice_conn)), len(repr(bob_conn)))

    print("[INFO] Connection repr lengths (alice->bob, bob->alice):")
    for step, (a_len, b_len) in checkpoints.items():
        print(f"  msg {step:3d}: alice={a_len} bytes, bob={b_len} bytes")

    print(f"[INFO] Unique receiver_iv: {len(receiver_ivs)}/100")
    print(f"[INFO] Unique iv_gov:      {len(iv_govs)}/100")
    print(f"[INFO] Unique v_gov:       {len(v_govs)}/100")

    assert len(receiver_ivs) == 100, "receiver_iv is not unique across 100 messages"
    assert len(iv_govs) == 100, "iv_gov is not unique across 100 messages"
    assert len(v_govs) == 100, "v_gov is not unique across 100 messages"

    growth = checkpoints[100][0] - checkpoints[1][0]
    print(f"[INFO] Alice conn repr delta (1 -> 100): {growth:+d} bytes")


def main() -> None:
    alice, bob, gov_keypair = _setup_clients()
    test_header_tampering(alice, bob)

    alice, bob, gov_keypair = _setup_clients()
    test_ciphertext_tampering(alice, bob)

    alice, bob, gov_keypair = _setup_clients()
    test_100_messages_storage_and_uniqueness(alice, bob, gov_keypair)

    print("[DONE] All C7 security checks passed.")


if __name__ == "__main__":
    main()