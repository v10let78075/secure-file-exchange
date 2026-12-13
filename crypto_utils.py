"""Fonctions communes à Alice et Bob."""
from Crypto.PublicKey import ECC
from Crypto.Hash import SHA256


def load_key(path):
    """Charge une clé ECC (privée ou publique) depuis un fichier PEM."""
    with open(path, "rt") as f:
        return ECC.import_key(f.read())


def derive_aes_key(my_private_key, other_public_key):
    """ECDH : calcule le secret partagé puis en dérive une clé AES-128.

    Alice : sa privée  x  publique de Bob
    Bob   : sa privée  x  publique d'Alice
    -> les deux obtiennent le MÊME point, donc la même clé.
    """
    shared_point = other_public_key.pointQ * my_private_key.d
    x_bytes = int(shared_point.x).to_bytes(32, "big")
    return SHA256.new(x_bytes).digest()[:16]
