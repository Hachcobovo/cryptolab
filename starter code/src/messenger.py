###############################################################################
# CS 255
# 1/12/25
# 
# messenger.py
# ______________
# Please implement the functions below according to the assignment spec
###############################################################################
from lib import (
    gen_random_salt,
    generate_eg,
    compute_dh,
    verify_with_ecdsa,
    hmac_to_aes_key,
    hmac_to_hmac_key,
    hkdf,
    encrypt_with_gcm,
    decrypt_with_gcm,
    gov_encryption_data_str
)

class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        self.ca_public_key = cert_authority_public_key
        self.gov_public_key = gov_public_key
        self.conns = {}
        self.certs = {}
        self.dh_keypair = None


    def generate_certificate(self, username: str) -> dict:
        self.dh_keypair = generate_eg()
        certificate = {
            "username": username,
            "public_key": self.dh_keypair["public"],
        }
        return certificate


    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        if not isinstance(certificate, dict):
            raise ValueError("Tampering detected!")
        if "username" not in certificate or "public_key" not in certificate:
            raise ValueError("Tampering detected!")
        if not verify_with_ecdsa(self.ca_public_key, str(certificate), signature):
            raise ValueError("Tampering detected!")
        self.certs[certificate["username"]] = certificate


    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        """
        Generate the message to be sent to another user.

        Inputs:
            name: str
            plaintext: str

        Returns:
            (header, ciphertext): tuple(dict, tuple(bytes, bytes))
        """
        if name not in self.certs:
            raise ValueError("Unknown recipient certificate")

        if name not in self.conns:
            peer_public_key = self.certs[name]["public_key"]
            rk_0 = compute_dh(self.dh_keypair["private"], peer_public_key)
            dh_s = generate_eg()
            rk, ck_s = hkdf(
                compute_dh(dh_s["private"], peer_public_key),
                rk_0,
                "dh_ratchet",
            )
            _, responder_ck = hkdf(rk_0, rk_0, "symmetric-responder")
            self.conns[name] = {
                "rk": rk,
                "ck_s": ck_s,
                "ck_r": responder_ck,
                "dh_s": dh_s,
                "dh_r": peer_public_key,
            }

        conn = self.conns[name]
        mk = hmac_to_aes_key(conn["ck_s"], "mk")
        conn["ck_s"] = hmac_to_hmac_key(conn["ck_s"], "ck")

        receiver_iv = gen_random_salt()
        header = {
            "dh": conn["dh_s"]["public"],
            "receiver_iv": receiver_iv,
        }
        ciphertext = encrypt_with_gcm(mk, plaintext, receiver_iv, str(header))
        return header, ciphertext


    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """
        Decrypt a message received from another user.

        Inputs:
            name: str
            message: tuple(dict, tuple(bytes, bytes))

        Returns:
            plaintext: str
        """
        header, ciphertext = message
        if name not in self.certs:
            raise ValueError("Unknown sender certificate")
        if not isinstance(header, dict) or "receiver_iv" not in header:
            raise ValueError("Invalid message header")

        if name not in self.conns:
            peer_public_key = self.certs[name]["public_key"]
            rk_0 = compute_dh(self.dh_keypair["private"], peer_public_key)
            _, responder_ck = hkdf(rk_0, rk_0, "symmetric-responder")
            self.conns[name] = {
                "rk": rk_0,
                "ck_s": responder_ck,
                "ck_r": None,
                "dh_s": self.dh_keypair,
                "dh_r": None,
            }

        conn = self.conns[name]
        peer_dh = header.get("dh")
        if peer_dh is None:
            raise ValueError("Invalid message header")
        if peer_dh != conn["dh_r"]:
            dh_out = compute_dh(conn["dh_s"]["private"], peer_dh)
            conn["rk"], conn["ck_r"] = hkdf(
                dh_out,
                conn["rk"],
                "dh_ratchet",
            )
            conn["dh_r"] = peer_dh

        mk = hmac_to_aes_key(conn["ck_r"], "mk")
        conn["ck_r"] = hmac_to_hmac_key(conn["ck_r"], "ck")
        return decrypt_with_gcm(mk, ciphertext, header["receiver_iv"], str(header))