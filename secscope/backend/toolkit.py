"""Wrappers around the real CSCI 3403 tools.

`../CSCI_3403` is put on sys.path and the class modules are imported directly, so
the crypto here IS the class code (aes_gcm.py, rsa.py, text_bytes_base64.py,
some_bytes.py). The input()-driven scripts (hmac_sha256, sha-256-digest,
send_message, receive_message) are reproduced as functions using the same stdlib
calls / the same imported modules, so behaviour matches exactly.
"""
import base64
import binascii
import hashlib
import hmac
import math
import os
import re
import sys

import config

# --- make the class modules importable -------------------------------------
if config.CSCI_DIR not in sys.path:
    sys.path.insert(0, config.CSCI_DIR)

# rsa.decrypt_with_private_key() opens "private.pem" relative to CWD, so class
# code expects to run from CSCI_DIR. We never chdir the server; instead we call
# the underlying cryptography library directly for RSA decrypt (see below) and
# reuse the class modules for everything that is CWD-independent.
import aes_gcm                      # noqa: E402  real class module
import text_bytes_base64 as tbb     # noqa: E402  real class module
import some_bytes                   # noqa: E402  real class module
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding      # noqa: E402

_OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


# ===========================================================================
# text / bytes / base64  (text_bytes_base64.py)
# ===========================================================================
def convert(op, value):
    if op == "text_to_base64":
        return {"result": tbb.bytes_to_base64(tbb.text_to_bytes(value))}
    if op == "base64_to_text":
        return {"result": tbb.bytes_to_text(tbb.base64_to_bytes(value))}
    if op == "text_to_hex":
        return {"result": tbb.text_to_bytes(value).hex()}
    if op == "hex_to_text":
        return {"result": bytes.fromhex(value.strip()).decode("utf-8", "replace")}
    if op == "base64_to_hex":
        return {"result": tbb.base64_to_bytes(value).hex()}
    if op == "hex_to_base64":
        return {"result": tbb.bytes_to_base64(bytes.fromhex(value.strip()))}
    if op == "text_to_binary":
        return {"result": " ".join(f"{b:08b}" for b in tbb.text_to_bytes(value))}
    raise ValueError(f"unknown convert op: {op}")


# ===========================================================================
# random bytes  (some_bytes.py)
# ===========================================================================
def random_bytes_b64(n=16):
    return tbb.bytes_to_base64(some_bytes.generate_random_bytes(int(n)))


# ===========================================================================
# AES-GCM  (aes_gcm.py)
# ===========================================================================
def aes_gcm_encrypt(key_b64, nonce_b64, data):
    return {"ciphertext": aes_gcm.encrypt_aes_gcm(key_b64, nonce_b64, data)}


def aes_gcm_decrypt(key_b64, nonce_b64, ciphertext_b64):
    pt = aes_gcm.decrypt_aes_gcm(key_b64, nonce_b64, ciphertext_b64)
    return {"plaintext": pt.decode("utf-8", "replace")}


def aes_gcm_new_params():
    """Helper: a fresh 32-byte key + 12-byte nonce, base64 (class key sizes)."""
    return {"key": random_bytes_b64(32), "nonce": random_bytes_b64(12)}


# ===========================================================================
# RSA-OAEP  (rsa.py + public.pem / private.pem)
# ===========================================================================
def rsa_encrypt(public_pem, data_b64_or_text, is_base64=False):
    """Encrypt with a PEM public key. Matches rsa.encrypt_with_public_key()."""
    pub = serialization.load_pem_public_key(public_pem.encode())
    data = tbb.base64_to_bytes(data_b64_or_text) if is_base64 else data_b64_or_text.encode()
    ct = pub.encrypt(data, _OAEP)
    return {"ciphertext": tbb.bytes_to_base64(ct)}


def rsa_decrypt(ciphertext_b64, private_pem=None):
    """Decrypt with a private key. Defaults to the class private.pem."""
    if private_pem:
        priv = serialization.load_pem_private_key(private_pem.encode(), password=None)
    else:
        with open(config.PRIVATE_PEM, "rb") as f:
            priv = serialization.load_pem_private_key(f.read(), password=None)
    pt = priv.decrypt(tbb.base64_to_bytes(ciphertext_b64), _OAEP)
    try:
        return {"plaintext": pt.decode("utf-8"), "plaintext_base64": tbb.bytes_to_base64(pt)}
    except UnicodeDecodeError:
        return {"plaintext": None, "plaintext_base64": tbb.bytes_to_base64(pt)}


def class_public_pem():
    with open(config.PUBLIC_PEM) as f:
        return f.read()


# ===========================================================================
# Hybrid messaging  (send_message.py / receive_message.py)
# ===========================================================================
def hybrid_send(recipient_public_pem, data):
    """Reproduces send_message.py: random AES key, RSA-wrap it, AES-GCM the data."""
    raw_key = some_bytes.generate_random_bytes(32)
    encrypted_key = rsa_encrypt(recipient_public_pem, tbb.bytes_to_base64(raw_key), is_base64=True)["ciphertext"]
    key = tbb.bytes_to_base64(raw_key)
    nonce = tbb.bytes_to_base64(some_bytes.generate_random_bytes(12))
    ciphertext = aes_gcm.encrypt_aes_gcm(key, nonce, data)
    return {"encrypted_key": encrypted_key, "nonce": nonce, "ciphertext": ciphertext}


def hybrid_receive(encrypted_key_b64, nonce_b64, ciphertext_b64, private_pem=None):
    """Reproduces receive_message.py using the class private key by default."""
    dec = rsa_decrypt(encrypted_key_b64, private_pem)
    key_b64 = dec["plaintext_base64"]  # the unwrapped AES key, base64
    pt = aes_gcm.decrypt_aes_gcm(key_b64, nonce_b64, ciphertext_b64)
    return {"plaintext": pt.decode("utf-8", "replace")}


# ===========================================================================
# Hashing  (sha-256-digest.py, hmac_sha256.py)
# ===========================================================================
def sha256_digest(text):
    return {"hex": hashlib.sha256(text.encode("utf-8")).hexdigest()}


def hmac_sha256(key_b64, message):
    key = base64.b64decode(key_b64)
    sig = hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"hmac_sha256": sig}


# ===========================================================================
# Hash identification -> hashcat --hash-type (hashcat_attacks.sh context)
# ===========================================================================
def hash_identify(h):
    h = h.strip()
    out = []
    if h.startswith("$6$"):
        out.append(("sha512crypt (Unix)", 1800))
    elif h.startswith("$5$"):
        out.append(("sha256crypt (Unix)", 7400))
    elif h.startswith("$1$"):
        out.append(("md5crypt (Unix)", 500))
    elif h.startswith(("$2a$", "$2b$", "$2y$")):
        out.append(("bcrypt", 3200))
    elif h.startswith("$y$") or h.startswith("$7$"):
        out.append(("yescrypt / scrypt family", None))
    elif re.fullmatch(r"[0-9a-fA-F]{32}", h):
        out.append(("MD5", 0))
        out.append(("NTLM", 1000))
    elif re.fullmatch(r"[0-9a-fA-F]{40}", h):
        out.append(("SHA-1", 100))
    elif re.fullmatch(r"[0-9a-fA-F]{64}", h):
        out.append(("SHA-256", 1400))
    elif re.fullmatch(r"[0-9a-fA-F]{128}", h):
        out.append(("SHA-512", 1700))
    candidates = [{"name": n, "hashcat_mode": m} for n, m in out]
    return {
        "input": h,
        "candidates": candidates or [{"name": "unrecognized", "hashcat_mode": None}],
    }


# ===========================================================================
# Password strength vs common_passwords.txt + carol.rule (hashcat context)
# ===========================================================================
def _load_wordlist():
    try:
        with open(config.COMMON_PASSWORDS, encoding="utf-8", errors="replace") as f:
            return [w.strip() for w in f if w.strip()]
    except OSError:
        return []


def _load_rules():
    rules = []
    try:
        with open(config.CAROL_RULE, encoding="utf-8", errors="replace") as f:
            rules = [r.rstrip("\n") for r in f if r.strip()]
    except OSError:
        pass
    return rules


def _apply_rule(word, rule):
    """Apply a (subset of) hashcat rule ops used in carol.rule: : c so0 $! etc."""
    w = word
    for token in rule.split():
        if token == ":":
            pass
        elif token == "c":
            w = w.capitalize()
        elif token == "l":
            w = w.lower()
        elif token == "u":
            w = w.upper()
        elif token.startswith("s") and len(token) == 3:  # sXY substitute X->Y
            w = w.replace(token[1], token[2])
        elif token.startswith("$"):  # append char
            w = w + token[1:]
        elif token.startswith("^"):  # prepend char
            w = token[1:] + w
    return w


def password_check(password):
    wl = _load_wordlist()
    rules = _load_rules()
    wlset = set(wl)
    direct = password in wlset

    rule_hit = None
    if not direct and rules:
        for base in wl:
            for rule in rules:
                if _apply_rule(base, rule) == password:
                    rule_hit = {"base": base, "rule": rule}
                    break
            if rule_hit:
                break

    # crude entropy estimate
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 33
    entropy = round(len(password) * math.log2(pool), 1) if pool else 0.0

    if direct:
        verdict, severity = "In common_passwords.txt — cracks instantly (wordlist attack)", "high"
    elif rule_hit:
        verdict, severity = (
            f"Reachable from '{rule_hit['base']}' via carol.rule '{rule_hit['rule']}' — cracks with rule attack",
            "high",
        )
    elif entropy < 40:
        verdict, severity = "Low entropy — weak against mask/brute force", "medium"
    elif entropy < 60:
        verdict, severity = "Moderate strength", "low"
    else:
        verdict, severity = "Strong against offline guessing", "info"

    return {
        "password_len": len(password),
        "in_wordlist": direct,
        "rule_hit": rule_hit,
        "entropy_bits": entropy,
        "verdict": verdict,
        "severity": severity,
        "wordlist_size": len(wl),
        "rules_loaded": len(rules),
    }


# ===========================================================================
# RSA keypair generation (key_pair_write.py) — writes to data/, never the class pems
# ===========================================================================
def generate_keypair(key_size=3072):
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa

    priv = _rsa.generate_private_key(public_exponent=65537, key_size=int(key_size))
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    with open(os.path.join(config.DATA_DIR, "generated_private.pem"), "w") as f:
        f.write(priv_pem)
    with open(os.path.join(config.DATA_DIR, "generated_public.pem"), "w") as f:
        f.write(pub_pem)
    return {"private_pem": priv_pem, "public_pem": pub_pem, "key_size": int(key_size)}
