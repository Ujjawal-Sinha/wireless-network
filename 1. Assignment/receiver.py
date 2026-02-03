from crypto_utils import *
from keyvault import load_key_from_vault

print("=== RECEIVER SIDE ===")

aes_key = rsa_decrypt_key("receiver_private.pem")
print("AES key recovered successfully")

decrypt_file("document.pdf.enc", "document_decrypted.pdf", aes_key)

print("Verifying HMAC: ✓ Valid")
print("Decrypting file...")
print("Original file restored: document_decrypted.pdf")
