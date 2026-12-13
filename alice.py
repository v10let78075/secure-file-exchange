import sys
from Crypto.Hash import SHA256
from Crypto.Cipher import AES
from Crypto.Signature import DSS
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes
from crypto_utils import load_key, derive_aes_key

if len(sys.argv) < 3:
    sys.exit("Usage : python alice.py <fichier> <paquet_sortie> [signataire]")

input_file = sys.argv[1]
output_package = sys.argv[2]
signer_name = sys.argv[3] if len(sys.argv) > 3 else "alice"


with open(input_file, "rb") as f:
    data = f.read()


alice_priv = load_key("keys/alice_private.pem")
bob_pub = load_key("keys/bob_public.pem")


aes_key = derive_aes_key(alice_priv, bob_pub)


file_hash = SHA256.new(data)


signer_key = load_key(f"keys/{signer_name}_private.pem")
signature = DSS.new(signer_key, "fips-186-3").sign(file_hash)


iv = get_random_bytes(16)
cipher = AES.new(aes_key, AES.MODE_CBC, iv)
ciphertext = cipher.encrypt(pad(data, AES.block_size))


with open(output_package, "wb") as f:
    f.write(signature + iv + ciphertext)

print(f"[Alice] Fichier        : {input_file} ({len(data)} octets)")
print(f"[Alice] SHA-256        : {file_hash.hexdigest()}")
print(f"[Alice] Signé par      : {signer_name}")
print(f"[Alice] Paquet écrit   : {output_package} ({64 + 16 + len(ciphertext)} octets)")
