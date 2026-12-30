"""Hybrid image cipher: pixel shuffle -> cellular automaton diffusion -> AES-256-CTR."""
import hashlib, hmac, io, os
import numpy as np
from PIL import Image, PngImagePlugin
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def _keys(key, salt):
    k = hashlib.pbkdf2_hmac("sha256", key.encode(), salt, 600_000, 112)
    return k[:32], k[32:48], k[48:80], k[80:]   # AES key, nonce, shuffle seed, MAC key

def _order(seed, n):
    stream = hashlib.shake_256(seed).digest(n * 8)
    return np.argsort(np.frombuffer(stream, dtype="<u8"), kind="stable")

def _aes(data, k, nonce):
    c = Cipher(algorithms.AES(k), modes.CTR(nonce)).encryptor()
    return c.update(data) + c.finalize()

def _tag(mk, salt, size, body):
    return hmac.new(mk, salt + repr(size).encode() + body, "sha256").hexdigest()

def _png(arr, meta=None):
    out = io.BytesIO()
    Image.fromarray(arr).save(out, "PNG", pnginfo=meta)
    return out.getvalue()

def encrypt(file, key):
    img = np.array(Image.open(file).convert("RGB"))
    salt = os.urandom(16)
    k, nonce, seed, mk = _keys(key, salt)
    px = img.reshape(-1, 3)[_order(seed, img.shape[0] * img.shape[1])]
    # Cellular automaton diffusion: inverse of a Rule 60 step (cell XOR left neighbour)
    diffused = np.bitwise_xor.accumulate(px.ravel())
    body = _aes(diffused.tobytes(), k, nonce)
    meta = PngImagePlugin.PngInfo()
    meta.add_text("salt", salt.hex())
    meta.add_text("tag", _tag(mk, salt, img.shape, body))
    return _png(np.frombuffer(body, np.uint8).reshape(img.shape), meta)

def decrypt(file, key):
    im = Image.open(file)
    try:
        salt, tag = bytes.fromhex(im.info["salt"]), im.info["tag"]
    except KeyError:
        raise ValueError("This is not an image locked by this app. Use the original PNG download.")
    img = np.array(im.convert("RGB"))
    k, nonce, seed, mk = _keys(key, salt)
    body = img.tobytes()
    if not hmac.compare_digest(tag, _tag(mk, salt, img.shape, body)):
        raise ValueError("Wrong key, or the file was changed after it was locked.")
    x = np.frombuffer(_aes(body, k, nonce), np.uint8).copy()
    x[1:] ^= x[:-1].copy()                      # Rule 60 step restores the pixels
    px = x.reshape(-1, 3)
    plain = np.empty_like(px)
    plain[_order(seed, len(px))] = px
    return _png(plain.reshape(img.shape))
