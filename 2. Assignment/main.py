from keygen import generate_key_pair
from crypto_utils import encrypt_message, decrypt_message
from cryptography.hazmat.primitives import serialization

# Generate keys
alice_fp, _, _ = generate_key_pair("alice", "alicepass")
bob_fp, _, _ = generate_key_pair("bob", "bobpass")

# Load keys
with open("keys/alice_priv.pem", "rb") as f:
    alice_private = serialization.load_pem_private_key(f.read(), b"alicepass")

with open("keys/alice_pub.pem", "rb") as f:
    alice_public = serialization.load_pem_public_key(f.read())

with open("keys/bob_priv.pem", "rb") as f:
    bob_private = serialization.load_pem_private_key(f.read(), b"bobpass")

with open("keys/bob_pub.pem", "rb") as f:
    bob_public = serialization.load_pem_public_key(f.read())

# Encrypt message
encrypted = encrypt_message(
    "Hello my name is Ujjawal Sinha and my roll no. is 2201CS73",
    alice_private,
    bob_public,
    "alice"
)

print("\nEncrypted Package:\n", encrypted)

# Decrypt message
plaintext = decrypt_message(encrypted, bob_private, alice_public)
print("\nPlaintext:", plaintext)
