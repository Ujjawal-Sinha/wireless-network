import os
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption
import hashlib

KEY_DIR = "keys"
os.makedirs(KEY_DIR, exist_ok=True)

def generate_key_pair(user_id, password: str):
    # Generate RSA-2048 private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    public_key = private_key.public_key()

    # Serialize public key
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Serialize private key with encryption
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=BestAvailableEncryption(password.encode())
    )

    pub_path = f"{KEY_DIR}/{user_id}_pub.pem"
    priv_path = f"{KEY_DIR}/{user_id}_priv.pem"

    with open(pub_path, "wb") as f:
        f.write(pub_pem)

    with open(priv_path, "wb") as f:
        f.write(priv_pem)

    # Fingerprint
    fingerprint = hashlib.sha256(pub_pem).hexdigest()

    return fingerprint, pub_path, priv_path
