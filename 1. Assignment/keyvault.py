from crypto_utils import *
from Crypto.Random import get_random_bytes

def save_key_to_vault(aes_key, password):
    salt = get_random_bytes(16)
    vault_key = PBKDF2(password, salt, dkLen=32, count=100000)

    cipher = AES.new(vault_key, AES.MODE_CBC)
    encrypted_key = cipher.encrypt(pad(aes_key, 16))

    with open("keyvault.bin", "wb") as f:
        f.write(salt + cipher.iv + encrypted_key)

def load_key_from_vault(password):
    data = open("keyvault.bin", "rb").read()
    salt, iv, enc_key = data[:16], data[16:32], data[32:]

    vault_key = PBKDF2(password, salt, dkLen=32, count=100000)
    cipher = AES.new(vault_key, AES.MODE_CBC, iv)
    aes_key = unpad(cipher.decrypt(enc_key), 16)

    return aes_key
