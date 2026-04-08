import base64
import hmac as stdlib_hmac

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode())


def _fernet_from_raw_key(raw_key: bytes) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(raw_key[:32]))


def derive_master_secret(psk: bytes, client_nonce: bytes, server_nonce: bytes) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=client_nonce + server_nonce,
        info=b"COE817-BankingProject-v2",
    )
    return hkdf.derive(psk)


def derive_enc_and_mac_keys(master_secret: bytes) -> tuple[bytes, bytes]:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=None,
        info=b"COE817-EncAndMac-v2",
    )
    key_material = hkdf.derive(master_secret)
    enc_key = key_material[:32]
    mac_key = key_material[32:]
    return enc_key, mac_key


def create_handshake_proof(psk: bytes, client_nonce: bytes, server_nonce: bytes, role: str) -> bytes:
    msg = client_nonce + server_nonce + role.encode()
    h = hmac.HMAC(psk, hashes.SHA256())
    h.update(msg)
    return h.finalize()


def verify_handshake_proof(
    psk: bytes, client_nonce: bytes, server_nonce: bytes, role: str, proof: bytes
) -> bool:
    expected = create_handshake_proof(psk, client_nonce, server_nonce, role)
    return stdlib_hmac.compare_digest(expected, proof)


def encrypt_and_mac(enc_key: bytes, mac_key: bytes, plaintext: bytes) -> dict:
    f = _fernet_from_raw_key(enc_key)
    ciphertext = f.encrypt(plaintext)

    h = hmac.HMAC(mac_key, hashes.SHA256())
    h.update(ciphertext)
    mac_val = h.finalize()

    return {
        "ciphertext": b64e(ciphertext),
        "hmac": b64e(mac_val),
    }


def decrypt_and_verify(enc_key: bytes, mac_key: bytes, data: dict) -> bytes:
    ciphertext = b64d(data["ciphertext"])
    mac_val = b64d(data["hmac"])

    h = hmac.HMAC(mac_key, hashes.SHA256())
    h.update(ciphertext)
    h.verify(mac_val)

    f = _fernet_from_raw_key(enc_key)
    return f.decrypt(ciphertext)


def encrypt_audit_line(audit_key: bytes, line: str) -> bytes:
    f = _fernet_from_raw_key(audit_key)
    return f.encrypt(line.encode())


def decrypt_audit_line(audit_key: bytes, encrypted_line: bytes) -> str:
    f = _fernet_from_raw_key(audit_key)
    return f.decrypt(encrypted_line).decode()