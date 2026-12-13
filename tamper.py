"""Simule un attaquant qui modifie UN octet du fichier chiffré en transit.

Usage : python tamper.py <paquet_entree> <paquet_modifie>
"""
import sys

with open(sys.argv[1], "rb") as f:
    package = bytearray(f.read())

position = 80 + 5            # un octet dans le 1er bloc chiffré (après signature 64 + IV 16)
package[position] ^= 0x01    # on inverse un seul bit

with open(sys.argv[2], "wb") as f:
    f.write(package)

print(f"[Attaquant] 1 bit modifié à la position {position}. Paquet écrit : {sys.argv[2]}")
