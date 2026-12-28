###############################################################################
# CS 255
# 1/12/25
#
# messenger.py
# ______________
# C5 (v2): Full bidirectional DH ratchet and key deletion.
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
    gov_encryption_data_str,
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

    def _dh_ratchet(self, conn: dict, peer_dh_pub: bytes) -> None:
        # Receiving-chain step: mix the current local DH key with the peer's
        # newly advertised DH public key.
        conn["dh_r"] = peer_dh_pub
        dh_out = compute_dh(
            conn["dh_s"]["private"],
            conn["dh_r"],
        )
        conn["rk"], conn["ck_r"] = hkdf(
            dh_out,
            conn["rk"],
            "dh_ratchet",
        )

        # Sending-chain step: generate a fresh local DH key and mix it into
        # the root key to establish the next sending chain.
        conn["dh_s"] = generate_eg()
        dh_out = compute_dh(
            conn["dh_s"]["private"],
            conn["dh_r"],
        )
        conn["rk"], conn["ck_s"] = hkdf(
            dh_out,
            conn["rk"],
            "dh_ratchet",
        )

    def send_message(
        self, name: str, plaintext: str
    ) -> tuple[dict, tuple[bytes, bytes]]:
        """
        Generate an encrypted message for another user.

        Returns:
            (header, ciphertext): tuple(dict, tuple(bytes, bytes))
        """
        if name not in self.certs:
            raise ValueError("Unknown recipient certificate")

        if name not in self.conns:
            # Initial shared secret from the two certificate keypairs.
            sk = compute_dh(
                self.dh_keypair["private"],
                self.certs[name]["public_key"],
            )

            # The initiator creates a fresh DH keypair and derives only its
            # first sending chain. The receiving chain is not available yet.
            dh_s = generate_eg()
            dh_r = self.certs[name]["public_key"]
            rk, ck_s = hkdf(
                compute_dh(dh_s["private"], dh_r),
                sk,
                "dh_ratchet",
            )

            self.conns[name] = {
                "rk": rk,
                "ck_s": ck_s,
                "ck_r": None,
                "dh_s": dh_s,
                "dh_r": dh_r,
            }

        conn = self.conns[name]
        if conn["ck_s"] is None:
            raise ValueError("Sending chain is not initialized")

        mk = hmac_to_aes_key(conn["ck_s"], "mk")
        conn["ck_s"] = hmac_to_hmac_key(conn["ck_s"], "ck")

        gov_eg = generate_eg()
        v_gov = gov_eg["public"]
        iv_gov = gen_random_salt()
        gov_dh = compute_dh(gov_eg["private"], self.gov_public_key)
        gov_key = hmac_to_aes_key(gov_dh, gov_encryption_data_str)
        c_gov = encrypt_with_gcm(gov_key, mk, iv_gov)
        del gov_eg, gov_dh, gov_key

        receiver_iv = gen_random_salt()
        header = {
            "dh": conn["dh_s"]["public"],
            "v_gov": v_gov,
            "c_gov": c_gov,
            "iv_gov": iv_gov,
            "receiver_iv": receiver_iv,
        }
        ciphertext = encrypt_with_gcm(
            mk,
            plaintext,
            receiver_iv,
            str(header),
        )

        # Drop the local reference to the one-time message key.
        del mk
        return header, ciphertext

    def receive_message(
        self, name: str, message: tuple[dict, tuple[bytes, bytes]]
    ) -> str:
        """
        Decrypt a message received from another user.

        Inputs:
            name: sender username
            message: (header, ciphertext)

        Returns:
            Decrypted plaintext.
        """
        header, ciphertext = message

        if name not in self.certs:
            raise ValueError("Unknown sender certificate")

        if (
            not isinstance(header, dict)
            or "receiver_iv" not in header
            or "dh" not in header
        ):
            raise ValueError("Invalid message header")

        # Work on a candidate state. Do not commit any ratchet changes until
        # AES-GCM authentication and decryption have succeeded.
        if name not in self.conns:
            sk = compute_dh(
                self.dh_keypair["private"],
                self.certs[name]["public_key"],
            )
            conn = {
                "rk": sk,
                "ck_s": None,
                "ck_r": None,
                "dh_s": self.dh_keypair,
                "dh_r": None,
            }
        else:
            conn = self.conns[name].copy()

        # A new peer DH public key starts a complete two-step DH ratchet.
        if header["dh"] != conn["dh_r"]:
            self._dh_ratchet(conn, header["dh"])

        if conn["ck_r"] is None:
            raise ValueError("Receiving chain is not initialized")

        mk = hmac_to_aes_key(conn["ck_r"], "mk")
        conn["ck_r"] = hmac_to_hmac_key(conn["ck_r"], "ck")

        plaintext = decrypt_with_gcm(
            mk,
            ciphertext,
            header["receiver_iv"],
            str(header),
        )

        # Commit only after successful authentication.
        self.conns[name] = conn

        # Drop the local reference to the one-time message key.
        del mk
        return plaintext
