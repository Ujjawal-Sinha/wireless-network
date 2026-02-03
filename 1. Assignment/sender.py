from crypto_utils import *
from keyvault import save_key_to_vault

file_to_encrypt = "document.pdf"

print("=== SENDER SIDE ===")
print("File to encrypt:", file_to_encrypt)

aes_key = generate_aes_key()
print("Generating AES-256 key...")

iv, hmac = encrypt_file(file_to_encrypt, "document.pdf.enc", aes_key)

print("Encrypting file...")
print("IV generated:", iv)
print("HMAC computed:", hmac)
print("Encrypted file saved as: document.pdf.enc")

rsa_encrypt_key(aes_key, "receiver_public.pem")
print("AES key encrypted with RSA: rsa_encrypted_key.bin")

password = input("Set vault password: ")
save_key_to_vault(aes_key, password)

print("AES key saved in encrypted key vault")
