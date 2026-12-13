"""Bob (destinataire) : déchiffre le paquet d'Alice et vérifie la signature.

Usage : python bob.py <paquet> <fichier_sortie>
Exemple : python bob.py package.bin recu.txt
"""
import sys
from Crypto.Hash import SHA256
from Crypto.Cipher import AES
from Crypto.Signature import DSS
from Crypto.Util.Padding import unpad
from crypto_utils import load_key, derive_aes_key

if len(sys.argv) < 3:
    sys.exit("Usage : python bob.py <paquet> <fichier_sortie>")

package_file = sys.argv[1]
output_file = sys.argv[2]


with open(package_file, "rb") as f:
    package = f.read()
signature = package[:64]
iv = package[64:80]
ciphertext = package[80:]


bob_priv = load_key("keys/bob_private.pem")
alice_pub = load_key("keys/alice_public.pem")


aes_key = derive_aes_key(bob_priv, alice_pub)


try:
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    data = unpad(cipher.decrypt(ciphertext), AES.block_size)
except ValueError:
    sys.exit("[Bob] ❌ Déchiffrement impossible (padding invalide) : paquet corrompu ou modifié.")


file_hash = SHA256.new(data)
print(f"[Bob]   SHA-256 recalculé : {file_hash.hexdigest()}")


try:
    DSS.new(alice_pub, "fips-186-3").verify(file_hash, signature)
except ValueError:
    sys.exit("[Bob] ❌ Signature INVALIDE : le fichier a été modifié ou n'a pas été signé par Alice. Fichier rejeté.")


with open(output_file, "wb") as f:
    f.write(data)
print(f"[Bob]   ✅ Signature valide. Fichier enregistré : {output_file} ({len(data)} octets)")
