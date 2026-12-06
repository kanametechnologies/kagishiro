"""Synthetic attachment codec shared by the local acceptance clients."""
import hashlib
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from api import wire


BLOCK = 256 * 1024
INFO = b"kagishiro-backup-attachment-v1"


def derive(vault_key, info=INFO):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"", info=info).derive(vault_key)


def attachment_aad(source, vault, item, version, name):
    return wire(dict(kind="attachment", source=source, vault=vault, item=item,
                     version=version, name=name, revision=version))


def encrypt_file(plain, sealed, key, aad):
    nonce = os.urandom(12)
    enc = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(aad)
    fingerprint = hashlib.sha256()
    total = 0

    def put(part):
        nonlocal total
        fingerprint.update(part)
        sealed.write(part)
        total += len(part)

    put(nonce)
    for block in iter(lambda: plain.read(BLOCK), b""):
        put(enc.update(block))
    put(enc.finalize() + enc.tag)
    return total, fingerprint.hexdigest()


def digest_decrypted(stream, reference, key, aad):
    """Stream into private hashes only, returning a result after AEAD and object verification."""
    length = reference["size"]
    if length < 28:
        raise ValueError("attachment-truncated")
    nonce = stream.read(12)
    dec = Cipher(algorithms.AES(key), modes.GCM(nonce)).decryptor()
    dec.authenticate_additional_data(aad)
    ciphertext = hashlib.sha256(nonce)
    plaintext = hashlib.sha256()
    remaining = length - 28
    while remaining:
        part = stream.read(min(remaining, BLOCK))
        if not part:
            raise ValueError("attachment-truncated")
        ciphertext.update(part)
        plaintext.update(dec.update(part))
        remaining -= len(part)
    tag = stream.read(16)
    ciphertext.update(tag)
    if len(tag) != 16 or stream.read(1) or ciphertext.hexdigest() != reference["sha256"]:
        raise ValueError("attachment-digest")
    plaintext.update(dec.finalize_with_tag(tag))
    return length - 28, plaintext.hexdigest()
