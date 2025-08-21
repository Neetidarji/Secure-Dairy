from Crypto.Cipher import AES, Blowfish
from Crypto.Util.Padding import pad, unpad
import hashlib

def derive_key(base_key, cipher_name):
    return hashlib.sha256((base_key + cipher_name).encode()).digest()[:32]

def select_cipher(note_id):
    ciphers = ["AES", "Blowfish"]
    return ciphers[int(hashlib.sha1(note_id.encode()).hexdigest(), 16) % len(ciphers)]

def encrypt_note(note, key, cipher_name):
    if cipher_name == "AES":
        cipher = AES.new(key, AES.MODE_ECB)
        ct = cipher.encrypt(pad(note.encode(), AES.block_size))
    elif cipher_name == "Blowfish":
        cipher = Blowfish.new(key[:16], Blowfish.MODE_ECB)
        ct = cipher.encrypt(pad(note.encode(), Blowfish.block_size))
    else:
        raise ValueError("Unsupported cipher")
    return ct.hex()

def decrypt_note(ciphertext_hex, key, cipher_name):
    ct = bytes.fromhex(ciphertext_hex)
    if cipher_name == "AES":
        cipher = AES.new(key, AES.MODE_ECB)
        pt = unpad(cipher.decrypt(ct), AES.block_size)
    elif cipher_name == "Blowfish":
        cipher = Blowfish.new(key[:16], Blowfish.MODE_ECB)
        pt = unpad(cipher.decrypt(ct), Blowfish.block_size)
    else:
        raise ValueError("Unsupported cipher")
    return pt.decode()
