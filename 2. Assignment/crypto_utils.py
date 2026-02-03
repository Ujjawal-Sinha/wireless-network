import os, json, base64
from datetime import datetime
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa

# ---------- ENCRYPT MESSAGE ----------

def encrypt_message(message, sender_private_key, recipient_public_key, sender_id):
    # Generate AES-128 session key
    session_key = os.urandom(16)  # 128-bit
    iv = os.urandom(16)

    # AES Encryption
    cipher = Cipher(algorithms.AES(session_key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()

    pad_len = 16 - (len(message.encode()) % 16)
    padded_msg = message.encode() + bytes([pad_len] * pad_len)

    ciphertext = encryptor.update(padded_msg) + encryptor.finalize()

    # Encrypt session key with RSA-OAEP
    encrypted_key = recipient_public_key.encrypt(
        session_key,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Digital Signature (SHA256 + RSA)
    signature = sender_private_key.sign(
        ciphertext,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    package = {
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "encrypted_key": base64.b64encode(encrypted_key).decode(),
        "iv": base64.b64encode(iv).decode(),
        "signature": base64.b64encode(signature).decode(),
        "sender": sender_id,
        "timestamp": datetime.utcnow().isoformat() + "Z"
    }

    return json.dumps(package, indent=4)


# ---------- DECRYPT MESSAGE ----------

def decrypt_message(encrypted_package, recipient_private_key, sender_public_key):
    data = json.loads(encrypted_package)

    ciphertext = base64.b64decode(data["ciphertext"])
    encrypted_key = base64.b64decode(data["encrypted_key"])
    iv = base64.b64decode(data["iv"])
    signature = base64.b64decode(data["signature"])

    # Verify Signature
    try:
        sender_public_key.verify(
            signature,
            ciphertext,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        print("Verifying sender's signature: ✓ Valid")
    except Exception:
        raise ValueError("❌ Invalid signature")

    # Decrypt session key
    session_key = recipient_private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Decrypt message
    cipher = Cipher(algorithms.AES(session_key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    pad_len = padded_plaintext[-1]
    plaintext = padded_plaintext[:-pad_len].decode()

    return plaintext
