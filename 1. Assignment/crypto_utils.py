import os
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Hash import HMAC, SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

# Generate AES-256 key
def generate_aes_key():
    return get_random_bytes(32)

# Encrypt file using AES-256-CBC + HMAC
def encrypt_file(input_file, output_file, key):
    iv = get_random_bytes(16)

    with open(input_file, "rb") as f:
        data = f.read()

    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(data, AES.block_size))

    hmac = HMAC.new(key, iv + ciphertext, SHA256).digest()

    with open(output_file, "wb") as f:
        f.write(iv + ciphertext + hmac)

    return iv.hex(), hmac.hex()

# Decrypt file with HMAC verification
def decrypt_file(input_file, output_file, key):
    with open(input_file, "rb") as f:
        data = f.read()

    iv = data[:16]
    hmac_received = data[-32:]
    ciphertext = data[16:-32]

    hmac = HMAC.new(key, iv + ciphertext, SHA256).digest()

    if hmac != hmac_received:
        raise ValueError("❌ HMAC Verification Failed")

    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)

    with open(output_file, "wb") as f:
        f.write(plaintext)

# RSA encrypt AES key
def rsa_encrypt_key(aes_key, public_key_file):
    public_key = RSA.import_key(open(public_key_file).read())
    cipher_rsa = PKCS1_OAEP.new(public_key)
    encrypted_key = cipher_rsa.encrypt(aes_key)

    with open("rsa_encrypted_key.bin", "wb") as f:
        f.write(encrypted_key)

# RSA decrypt AES key
def rsa_decrypt_key(private_key_file):
    private_key = RSA.import_key(open(private_key_file).read())
    cipher_rsa = PKCS1_OAEP.new(private_key)

    encrypted_key = open("rsa_encrypted_key.bin", "rb").read()
    aes_key = cipher_rsa.decrypt(encrypted_key)

    return aes_key
