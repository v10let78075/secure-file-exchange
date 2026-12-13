import os
from Crypto.PublicKey import ECC

os.makedirs("keys", exist_ok=True)

for name in ["alice", "bob", "mallory"]:
    key = ECC.generate(curve="P-256")

    with open(f"keys/{name}_private.pem", "wt") as f:
        f.write(key.export_key(format="PEM"))

    with open(f"keys/{name}_public.pem", "wt") as f:
        f.write(key.public_key().export_key(format="PEM"))

    print(f"[OK] Clés générées pour {name}")
