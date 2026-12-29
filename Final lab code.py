"""
CSC232 Information Security - Lab Mid Project (Labs 01-05 and 09-15)
Project: Secure Message Toolkit (Classical, Symmetric, Public-Key, Hash and Blockchain Demonstrator)

Single-file GUI application (tkinter + PyCryptodome).

IMPORTANT: Educational demonstration only. Use SYNTHETIC messages only.
Never enter real passwords, personal data, or confidential information.

Install:    pip install pycryptodome        (tkinter ships with Python)
Run GUI:    python IS_Toolkit_Labs_9_15.py
Run tests:  python IS_Toolkit_Labs_9_15.py --test

Sections of this file
  1. Data organisation   - history list + dictionaries (Lab 02)
  2. Validation helpers  - Labs 01-02
  3. Classical ciphers   - Caesar, Vigenere, columnar transposition (Lab 03)
  4. Stream cipher / PRG - XOR demo (Lab 04)
  5. Block ciphers       - DES (obsolete) and AES-GCM via PyCryptodome (Lab 05)
  5b. Secure hash and BLOCKCHAIN (SHA-256, Merkle root, proof of work)
  5c. Labs 9-15          - key distribution, maths, ElGamal, RSA, ECC, signatures, certificates
  6. Test cases          - python IS_Toolkit_Labs_9_15.py --test
  7. GUI                 - sidebar menu + one panel per module
"""

import hashlib
import random
import secrets
import sys
import time

try:
    from Crypto.Cipher import AES, DES
    from Crypto.Random import get_random_bytes
    from Crypto.Util.Padding import pad, unpad
except ImportError:
    sys.exit("PyCryptodome is missing. Install it with:  pip install pycryptodome")


# ==========================================================================
# 1. DATA ORGANISATION (Lab 02)
# ==========================================================================
# Session history: a LIST of DICTIONARIES, one dictionary per operation.
history = []


def record(algorithm, operation, input_text, output_text, success):
    """Append one record (dictionary) to the session history list."""
    history.append({
        "seq": len(history) + 1,
        "algorithm": algorithm,
        "operation": operation,
        "input": input_text,
        "output": output_text,
        "status": "SUCCESS" if success else "FAILURE",
    })


# Dictionary used by the "Compare algorithms" screen
COMPARISON = {
    "Caesar cipher": {
        "type": "Classical - substitution", "badge": ("NOT SECURE", "red"),
        "idea": "Every letter is shifted by the same fixed number k (mod 26).",
        "limits": "Only 25 useful keys, so brute force takes milliseconds. Letter frequencies "
                  "are unchanged, so frequency analysis also works.",
    },
    "Vigenere cipher": {
        "type": "Classical - polyalphabetic substitution", "badge": ("NOT SECURE", "red"),
        "idea": "Each letter is shifted by the matching letter of a repeating keyword.",
        "limits": "The repeating key leaks its length (Kasiski / index of coincidence) and "
                  "then each position is just a Caesar cipher.",
    },
    "Columnar transposition": {
        "type": "Classical - transposition", "badge": ("NOT SECURE", "red"),
        "idea": "Characters are written in rows under a keyword and read out column by column "
                "in the alphabetical order of the keyword letters. Letters are moved, not changed.",
        "limits": "Letter frequencies stay identical to the plaintext; anagramming and "
                  "trying column orders breaks it.",
    },
    "XOR stream cipher (demo)": {
        "type": "Stream cipher (educational)", "badge": ("DEMO ONLY", "amber"),
        "idea": "ciphertext = plaintext XOR keystream. XOR with the same keystream again "
                "returns the plaintext.",
        "limits": "Reusing a keystream leaks C1 xor C2 = P1 xor P2. Python's random module is a "
                  "non-cryptographic PRG (predictable). No authentication, so bits can be flipped.",
    },
    "DES (CBC)": {
        "type": "Block cipher - 64-bit block, 56-bit key", "badge": ("OBSOLETE", "amber"),
        "idea": "16-round Feistel network on 8-byte blocks. Used here in CBC mode with a random "
                "IV and PKCS7 padding.",
        "limits": "The 56-bit key can be brute-forced; the small block size is a problem for "
                  "large data. CBC alone gives no authentication.",
    },
    "AES-256-GCM": {
        "type": "Block cipher - 128-bit block, authenticated mode", "badge": ("MODERN", "green"),
        "idea": "AES in counter mode plus a GHASH authentication tag. Gives confidentiality AND "
                "integrity. Needs a unique nonce for every message under the same key.",
        "limits": "Reusing a nonce with the same key is catastrophic. The key must stay secret. "
                  "A changed ciphertext or tag is rejected, with no plaintext released.",
    },
    "SHA-256 hash": {
        "type": "Cryptographic hash function - 256-bit digest", "badge": ("MODERN", "green"),
        "idea": "Maps any message to a fixed 256-bit fingerprint. Deterministic, one-way, and a "
                "1-character change flips about half of the output bits (avalanche effect).",
        "limits": "Not encryption - the message cannot be recovered. A plain fast hash is NOT suitable "
                  "for password storage (use bcrypt / scrypt / Argon2). MD5 and SHA-1 are broken.",
    },
    "Blockchain (proof of work)": {
        "type": "Blockchain - transactions, Merkle root, hash links, proof of work",
        "badge": ("DEMO ONLY", "amber"),
        "idea": "Each block holds a list of transactions summarised by a Merkle root. The block hash = "
                "SHA-256(index, time, Merkle root, previous hash, nonce) and must start with zeros "
                "(proof of work). Changing any old transaction changes the Merkle root, the block "
                "hash and breaks every link after it.",
        "limits": "This is a single-copy demo: an attacker can re-mine the whole chain. Real blockchains "
                  "are secure because many independent nodes keep copies and follow the longest valid "
                  "chain (consensus), and re-mining needs more computing power than the honest network.",
    },
    "Diffie-Hellman": {
        "type": "Public-key - key exchange", "badge": ("NEEDS AUTH", "amber"),
        "idea": "Two users build the same secret key from public values.",
        "limits": "No authentication, so a man in the middle can attack it.",
    },
    "ElGamal": {
        "type": "Public-key - encryption", "badge": ("DEMO ONLY", "amber"),
        "idea": "Based on the discrete logarithm problem; a random k is used for each encryption.",
        "limits": "Ciphertext is double size; reusing k leaks information; can be modified.",
    },
    "RSA": {
        "type": "Public-key - encryption and signatures", "badge": ("DEMO ONLY", "amber"),
        "idea": "Based on the difficulty of factoring n = p*q.",
        "limits": "Textbook RSA without padding and with small primes is not secure.",
    },
    "Elliptic curve (ECDH)": {
        "type": "Public-key - points on a curve", "badge": ("DEMO ONLY", "amber"),
        "idea": "Same idea as Diffie-Hellman using point multiplication; real curves give short keys.",
        "limits": "The tiny curve mod 17 can be broken by hand.",
    },
    "Digital signature": {
        "type": "Integrity and authentication", "badge": ("DEMO ONLY", "amber"),
        "idea": "Private key signs the SHA-256 hash, public key verifies it.",
        "limits": "Does not hide the message; real systems use RSA-PSS or ECDSA.",
    },
    "Public-key certificate": {
        "type": "Trust - CA signature", "badge": ("DEMO ONLY", "amber"),
        "idea": "A CA signs the owner name and public key together.",
        "limits": "Only as trustworthy as the CA; this demo has no revocation or chain.",
    },
}


# ==========================================================================
# 2. VALIDATION HELPERS (Labs 01-02)
# ==========================================================================
def need_message(text):
    if text is None or text.strip() == "":
        raise ValueError("The message cannot be empty.")
    return text


def need_int(raw, name="Value"):
    try:
        return int(str(raw).strip())
    except ValueError:
        raise ValueError(f"{name} must be a whole number (for example 3).")


def need_alpha_key(raw, name="Keyword", min_len=1):
    key = (raw or "").strip()
    if not key.isalpha() or not key.isascii():
        raise ValueError(f"{name} must contain English letters only (A-Z).")
    if len(key) < min_len:
        raise ValueError(f"{name} must have at least {min_len} letters.")
    return key


def parse_hex(text, name, length=None):
    cleaned = "".join((text or "").split())
    if not cleaned:
        raise ValueError(f"{name} cannot be empty.")
    try:
        data = bytes.fromhex(cleaned)
    except ValueError:
        raise ValueError(f"{name} must be hexadecimal (digits 0-9 and letters a-f).")
    if length is not None and len(data) != length:
        raise ValueError(f"{name} must be exactly {length} bytes ({length * 2} hex characters); "
                         f"you gave {len(data)} bytes.")
    return data


# ==========================================================================
# 3. CLASSICAL CIPHERS (Lab 03)
#    - Caesar / Vigenere: letters shifted, CASE PRESERVED; digits, spaces,
#      punctuation unchanged. Vigenere: non-letters do not use up a key letter.
#    - Columnar transposition: EVERY character is moved, none is changed.
# ==========================================================================
def shift_letter(ch, shift):
    """Shift one letter, keep its case. Non-letters are returned unchanged."""
    if ch.isascii() and ch.isalpha():
        base = ord("A") if ch.isupper() else ord("a")
        return chr((ord(ch) - base + shift) % 26 + base)
    return ch


def caesar_encrypt(text, shift):
    return "".join(shift_letter(ch, shift) for ch in text)


def caesar_decrypt(text, shift):
    return caesar_encrypt(text, -shift)


def vigenere(text, key, decrypt=False):
    key = need_alpha_key(key)
    shifts = [ord(k.lower()) - ord("a") for k in key]
    out, i = [], 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            s = shifts[i % len(shifts)]
            out.append(shift_letter(ch, -s if decrypt else s))
            i += 1
        else:
            out.append(ch)
    return "".join(out)


def _column_order(key):
    """Column indices sorted by key letter (ties broken left to right)."""
    return sorted(range(len(key)), key=lambda i: (key[i].lower(), i))


def columnar_encrypt(text, key):
    key = need_alpha_key(key, "Transposition key", min_len=2)
    n = len(key)
    columns = [text[c::n] for c in range(n)]          # column c = chars c, c+n, c+2n...
    return "".join(columns[c] for c in _column_order(key))


def columnar_decrypt(text, key):
    key = need_alpha_key(key, "Transposition key", min_len=2)
    n, total = len(key), len(text)
    lengths = [total // n + (1 if c < total % n else 0) for c in range(n)]
    columns, pos = [None] * n, 0
    for c in _column_order(key):
        columns[c] = text[pos:pos + lengths[c]]
        pos += lengths[c]
    out = []
    for r in range(max(lengths) if lengths else 0):
        for c in range(n):
            if r < len(columns[c]):
                out.append(columns[c][r])
    return "".join(out)


# ==========================================================================
# 4. STREAM CIPHER AND PRG DEMO (Lab 04)  --  NOT SECURE ENCRYPTION
# ==========================================================================
def prg_keystream(length, seed):
    """Mersenne Twister (random module): NON-cryptographic, predictable. Demo only."""
    prg = random.Random(seed)
    return bytes(prg.randrange(256) for _ in range(length))


def xor_bytes(data, keystream):
    if len(keystream) < len(data):
        raise ValueError(f"Keystream is too short: need {len(data)} bytes, have {len(keystream)}.")
    return bytes(d ^ k for d, k in zip(data, keystream))


# ==========================================================================
# 5. BLOCK CIPHERS (Lab 05) - PyCryptodome
# ==========================================================================
def des_encrypt_parts(message, key):
    """DES-CBC, random IV, PKCS7 padding. Returns (iv, ciphertext, info)."""
    data = message.encode("utf-8")
    padded = pad(data, DES.block_size)
    iv = get_random_bytes(DES.block_size)
    ct = DES.new(key, DES.MODE_CBC, iv).encrypt(padded)
    info = {"plain_len": len(data), "padded_len": len(padded),
            "pad_bytes": len(padded) - len(data), "blocks": len(padded) // DES.block_size}
    return iv, ct, info


def des_decrypt_parts(iv, ct, key):
    if len(ct) == 0 or len(ct) % DES.block_size:
        raise ValueError("DES ciphertext must be a whole number of 8-byte blocks.")
    plain = unpad(DES.new(key, DES.MODE_CBC, iv).decrypt(ct), DES.block_size)
    return plain.decode("utf-8")


def aes_gcm_encrypt(message, key):
    """AES-GCM with a FRESH random 12-byte nonce. Returns (nonce, ciphertext, tag)."""
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(message.encode("utf-8"))
    return nonce, ct, tag


def aes_gcm_decrypt(nonce, ct, tag, key):
    """Raises ValueError if the ciphertext, tag, nonce or key is wrong."""
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag).decode("utf-8")


def flip_first_byte(data):
    return bytes([data[0] ^ 0x01]) + data[1:]


# ==========================================================================
# 5b. SECURE HASH AND BLOCKCHAIN
# ==========================================================================
def hash_digest(text, algo="sha256"):
    """Hex digest of text using hashlib (sha256, sha3_256, blake2b, md5, sha1)."""
    return hashlib.new(algo, text.encode("utf-8")).hexdigest()


def bit_difference(hex1, hex2):
    """Number of differing bits between two equal-length hex digests."""
    return bin(int(hex1, 16) ^ int(hex2, 16)).count("1")


# --- Blockchain ----------------------------------------------------------
# A block is a dictionary:
#   index, timestamp, transactions (list of text), merkle_root,
#   prev_hash, nonce, difficulty, hash
# The block hash covers the header only (index, time, merkle_root, prev_hash, nonce).
# The Merkle root covers the transactions, so changing a transaction changes everything.
def merkle_root(transactions):
    """Pair up transaction hashes and hash them again until one hash (the root) remains."""
    layer = [hash_digest(t) for t in transactions] or [hash_digest("")]
    while len(layer) > 1:
        if len(layer) % 2:                       # odd number: duplicate the last hash
            layer.append(layer[-1])
        layer = [hash_digest(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def block_hash(block):
    return hash_digest(f"{block['index']}|{block['timestamp']}|{block['merkle_root']}|"
                       f"{block['prev_hash']}|{block['nonce']}")


def mine_block(index, transactions, prev_hash, difficulty=3):
    """Proof of work: try nonces until the block hash starts with `difficulty` zeros."""
    block = {"index": index, "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
             "transactions": list(transactions), "merkle_root": merkle_root(transactions),
             "prev_hash": prev_hash, "nonce": 0, "difficulty": difficulty, "hash": ""}
    while not block_hash(block).startswith("0" * difficulty):
        block["nonce"] += 1
    block["hash"] = block_hash(block)
    return block


def new_chain(difficulty=3):
    return [mine_block(0, ["Genesis block"], "0" * 64, difficulty)]


def add_block(chain, transactions, difficulty=3):
    """`transactions` may be one text (one transaction per line) or a list of texts."""
    if isinstance(transactions, str):
        transactions = [line.strip() for line in transactions.splitlines() if line.strip()]
    block = mine_block(len(chain), transactions, chain[-1]["hash"], difficulty)
    chain.append(block)
    return block


def validate_chain(chain):
    """Returns (ok, bad_index, reason)."""
    for i, b in enumerate(chain):
        if merkle_root(b["transactions"]) != b["merkle_root"]:
            return False, i, "Merkle root does not match the transactions (a transaction was changed)"
        if block_hash(b) != b["hash"] or not b["hash"].startswith("0" * b["difficulty"]):
            return False, i, "block hash is wrong or the proof of work is missing"
        if i > 0 and b["prev_hash"] != chain[i - 1]["hash"]:
            return False, i, "prev_hash does not match the previous block's hash (link broken)"
    return True, None, "every Merkle root, proof of work and link is correct"


# ==========================================================================
# 5c. LABS 9 - 15  (maths functions only - no GUI here, easy to explain)
#     pow(a, b, m) = a^b mod m          pow(a, -1, m) = inverse of a mod m
# ==========================================================================

# ---------------- Lab 10: Cryptographic math ------------------------------
def gcd(a, b):
    """Euclidean algorithm: repeat (a, b) -> (b, a mod b) until b is 0."""
    while b:
        a, b = b, a % b
    return a


def extended_gcd(a, b):
    """Returns (g, x, y) such that a*x + b*y = g = gcd(a, b)."""
    if b == 0:
        return a, 1, 0
    g, x, y = extended_gcd(b, a % b)
    return g, y, x - (a // b) * y


def mod_inverse(a, m):
    """Number d with (a * d) mod m = 1. It exists only if gcd(a, m) = 1."""
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(f"No inverse: gcd({a}, {m}) = {g}, it must be 1.")
    return x % m


def is_prime(n):
    """Miller-Rabin test. These fixed bases are exact for small n and
    practically certain for large n."""
    bases = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    if n < 2:
        return False
    for p in bases:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:                   # write n-1 = d * 2^r
        d, r = d // 2, r + 1
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits):
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1     # odd, full length
        if is_prime(n):
            return n


def euler_phi(n):
    """How many numbers from 1 to n have gcd 1 with n."""
    return sum(1 for k in range(1, n + 1) if gcd(k, n) == 1)


# ---------------- Lab 09: Key distribution (Diffie-Hellman) ---------------
def keys_needed(users):
    """Symmetric keys needed so that every pair of users has its own key."""
    return users * (users - 1) // 2


def dh_exchange(p, g, a, b):
    """Alice has secret a, Bob has secret b. Only A and B travel on the network."""
    A, B = pow(g, a, p), pow(g, b, p)
    return A, B, pow(B, a, p), pow(A, b, p)          # last two must be equal


def dh_mitm(p, g, a, b, m):
    """Man in the middle: Mallory (secret m) replaces A and B with her own M."""
    A, B, M = pow(g, a, p), pow(g, b, p), pow(g, m, p)
    alice_key, bob_key = pow(M, a, p), pow(M, b, p)
    mallory_alice, mallory_bob = pow(A, m, p), pow(B, m, p)
    return alice_key, mallory_alice, bob_key, mallory_bob


# ---------------- : ElGamal -----------------------------------------
def elgamal_encrypt(data, p, g, y):
    """For every byte: fresh random k, c1 = g^k, c2 = m * y^k (mod p)."""
    pairs = []
    for m in data:
        k = secrets.randbelow(p - 2) + 1
        pairs.append((pow(g, k, p), m * pow(y, k, p) % p))
    return pairs


def elgamal_decrypt(pairs, p, x):
    """m = c2 * inverse(c1^x) mod p."""
    out = [c2 * mod_inverse(pow(c1, x, p), p) % p for c1, c2 in pairs]
    if any(m > 255 for m in out):
        raise ValueError("Decryption failed: wrong private key or damaged ciphertext.")
    return bytes(out)


# ---------------- Lab 12: RSA ---------------------------------------------
def rsa_keys(p, q, e):
    """n = p*q, phi = (p-1)(q-1), d = inverse of e mod phi."""
    if not (is_prime(p) and is_prime(q)) or p == q:
        raise ValueError("p and q must be two different prime numbers.")
    n, phi = p * q, (p - 1) * (q - 1)
    if not 1 < e < phi or gcd(e, phi) != 1:
        raise ValueError(f"e must be between 1 and {phi} with gcd(e, {phi}) = 1.")
    return n, phi, mod_inverse(e, phi)


def rsa_encrypt(data, e, n):
    return [pow(m, e, n) for m in data]              # c = m^e mod n


def rsa_decrypt(numbers, d, n):
    out = [pow(c, d, n) for c in numbers]            # m = c^d mod n
    if any(m > 255 for m in out):
        raise ValueError("Decryption failed: wrong key or damaged ciphertext.")
    return bytes(out)


# ---------------- Lab 13: Elliptic curve  y^2 = x^3 + 2x + 2 (mod 17) -----
EC_A, EC_B, EC_P = 2, 2, 17
EC_G = (5, 1)          # base point
EC_N = 19              # order of G: 19*G = point at infinity (written as None)


def ec_add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % EC_P == 0:           # P + (-P) = infinity
        return None
    if P == Q:                                       # slope of the tangent
        s = (3 * x1 * x1 + EC_A) * mod_inverse(2 * y1, EC_P) % EC_P
    else:                                            # slope of the line PQ
        s = (y2 - y1) * mod_inverse(x2 - x1, EC_P) % EC_P
    x3 = (s * s - x1 - x2) % EC_P
    y3 = (s * (x1 - x3) - y1) % EC_P
    return x3, y3


def ec_multiply(k, P):
    """k*P by double-and-add."""
    result = None
    while k:
        if k & 1:
            result = ec_add(result, P)
        P = ec_add(P, P)
        k >>= 1
    return result


# ---------------- Lab 14: Digital signature (RSA + SHA-256) ----------------
def make_signing_keys():
    """Returns (public, private). public = (e, n), private = (d, n)."""
    e = 65537
    while True:
        p, q = random_prime(256), random_prime(256)
        phi = (p - 1) * (q - 1)
        if p != q and gcd(e, phi) == 1:
            return (e, p * q), (mod_inverse(e, phi), p * q)


def sign(message, private):
    d, n = private
    return pow(int(hash_digest(message), 16), d, n)      # hash, then PRIVATE key


def verify(message, signature, public):
    e, n = public
    return pow(signature, e, n) == int(hash_digest(message), 16)   # PUBLIC key


# ---------------- Lab 15: Public-key certificate ---------------------------
def cert_text(cert):
    """All certificate fields except the signature, joined into one text."""
    return (f"{cert['subject']}|{cert['public_key']}|{cert['issuer']}|"
            f"{cert['valid_from']}|{cert['valid_to']}")


def issue_certificate(subject, subject_public, ca_private, days=365):
    now = time.time()
    cert = {"subject": subject, "public_key": subject_public, "issuer": "Demo CA",
            "valid_from": time.strftime("%Y-%m-%d", time.localtime(now)),
            "valid_to": time.strftime("%Y-%m-%d", time.localtime(now + days * 86400))}
    cert["signature"] = sign(cert_text(cert), ca_private)
    return cert


def check_certificate(cert, ca_public):
    """Returns (ok, reason)."""
    if not verify(cert_text(cert), cert["signature"], ca_public):
        return False, "CA signature does not match (certificate changed or fake CA)."
    if not cert["valid_from"] <= time.strftime("%Y-%m-%d") <= cert["valid_to"]:
        return False, "certificate is expired or not yet valid."
    return True, "signed by Demo CA and inside its validity dates."


# ==========================================================================
# 6. TEST CASES  (python IS_Toolkit_Labs_9_15.py --test)
# ==========================================================================
def run_tests():
    """Run all test cases. Returns a list of (id, description, passed)."""
    results = []

    def check(tid, desc, cond):
        results.append((tid, desc, bool(cond)))

    def rejected(fn):
        try:
            fn()
            return False
        except ValueError:
            return True

    saved = list(history)
    history.clear()

    enc = caesar_encrypt("Meet at 5!", 3)
    check("T1", f"Caesar 'Meet at 5!' shift 3 -> {enc!r}, then decrypt recovers original",
          enc == "Phhw dw 5!" and caesar_decrypt(enc, 3) == "Meet at 5!")
    check("T2", "Caesar shift 25 and 27 wrap around the alphabet",
          caesar_encrypt("abc", 25) == "zab" and caesar_encrypt("xyz", 27) == "yza")
    v = vigenere("Hello, World!", "key")
    check("T3", f"Vigenere keeps case, spaces, punctuation: {v!r}; round trip OK",
          v[5] == "," and v[6] == " " and vigenere(v, "key", decrypt=True) == "Hello, World!")
    t = columnar_encrypt("Meet me at 5, ok?", "zebra")
    check("T4", f"Columnar transposition with spaces/punctuation: {t!r}; round trip OK",
          columnar_decrypt(t, "zebra") == "Meet me at 5, ok?" and sorted(t) == sorted("Meet me at 5, ok?"))
    ks = prg_keystream(9, 42)
    ct = xor_bytes(b"Hello XOR", ks)
    check("T5", "XOR stream: same keystream recovers the message",
          xor_bytes(ct, ks) == b"Hello XOR")
    check("T6", "XOR stream: a different keystream does NOT recover the message",
          xor_bytes(ct, prg_keystream(9, 43)) != b"Hello XOR")
    c1, c2 = xor_bytes(b"AAAA", ks), xor_bytes(b"BBBB", ks)
    check("T7", "XOR keystream reuse leaks C1 xor C2 == P1 xor P2",
          xor_bytes(c1, c2) == xor_bytes(b"AAAA", b"BBBB"))
    dkey = get_random_bytes(8)
    iv, dct, info = des_encrypt_parts("Needs padding!", dkey)
    check("T8", f"DES-CBC round trip with padding ({info['pad_bytes']} pad bytes, 8-byte blocks)",
          des_decrypt_parts(iv, dct, dkey) == "Needs padding!" and len(dct) % 8 == 0)
    akey = get_random_bytes(32)
    n1, c, tag = aes_gcm_encrypt("AES test message", akey)
    n2, _, _ = aes_gcm_encrypt("AES test message", akey)
    check("T9", "AES-GCM round trip; a fresh nonce is used for every encryption",
          aes_gcm_decrypt(n1, c, tag, akey) == "AES test message" and n1 != n2)
    check("T10", "AES-GCM: modified ciphertext AND modified tag are both rejected",
          rejected(lambda: aes_gcm_decrypt(n1, flip_first_byte(c), tag, akey)) and
          rejected(lambda: aes_gcm_decrypt(n1, c, flip_first_byte(tag), akey)))
    check("T11", "Empty message and non-numeric shift are rejected with a clear error",
          rejected(lambda: need_message("   ")) and rejected(lambda: need_int("abc", "Shift")))
    check("T12", "Incorrect parameters rejected (bad keyword, bad hex, wrong key length)",
          rejected(lambda: vigenere("hi", "k3y")) and rejected(lambda: parse_hex("zz", "X")) and
          rejected(lambda: parse_hex("00" * 7, "DES key", 8)))
    record("Caesar", "encrypt", "a", "b", True)
    added = len(history) == 1 and history[0]["seq"] == 1
    history.clear()
    check("T13", "History: record added (list of dictionaries) then cleared",
          added and history == [])

    abc = hash_digest("abc")
    check("T14", "SHA-256('abc') matches the known value; same input gives same hash; "
                 "1-char change alters many bits",
          abc == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
          and hash_digest("abc") == abc and bit_difference(abc, hash_digest("abd")) > 64)

    ch = new_chain(2)
    add_block(ch, "Alice pays Bob 5\nBob pays Carol 2", 2)
    add_block(ch, "Carol pays Dave 1", 2)
    check("T15", "Blockchain: 3 blocks are valid, links match and proof of work (2 zeros) is done",
          validate_chain(ch)[0] and ch[1]["prev_hash"] == ch[0]["hash"]
          and ch[2]["prev_hash"] == ch[1]["hash"] and ch[1]["hash"].startswith("00"))
    check("T16", "Merkle root: one root per block; changing or reordering a transaction changes it",
          len(ch[1]["transactions"]) == 2
          and merkle_root(["a", "b"]) != merkle_root(["a", "c"])
          and merkle_root(["a", "b"]) != merkle_root(["b", "a"]))
    ch[1]["transactions"][0] = "Alice pays Bob 5000"
    ok, bad, _ = validate_chain(ch)
    check("T17", "Blockchain: tampering with a transaction in block 1 is detected at block 1",
          (not ok) and bad == 1)

    # ---- Labs 9-15 ----
    check("T18", "Lab 09: 10 users need 45 keys; Diffie-Hellman gives both sides key 2",
          keys_needed(10) == 45 and dh_exchange(23, 5, 6, 15)[2:] == (2, 2))
    ak, ma, bk, mb = dh_mitm(23, 5, 6, 15, 13)
    check("T19", "Lab 09: man in the middle shares a key with each side", ak == ma and bk == mb)
    check("T20", "Lab 10: gcd, inverse, prime test and phi",
          gcd(48, 18) == 6 and mod_inverse(17, 3120) == 2753 and is_prime(97)
          and not is_prime(561) and euler_phi(3233) == 3120)
    check("T21", "Lab 10: inverse that does not exist is rejected", rejected(lambda: mod_inverse(6, 9)))
    pairs = elgamal_encrypt(b"Hi ElGamal", 467, 2, pow(2, 127, 467))
    check("T22", "Lab 11: ElGamal round trip", elgamal_decrypt(pairs, 467, 127) == b"Hi ElGamal")
    n, _, d = rsa_keys(61, 53, 17)
    check("T23", "Lab 12: RSA textbook keys (n=3233, d=2753) and round trip",
          (n, d) == (3233, 2753) and rsa_decrypt(rsa_encrypt(b"Hi RSA", 17, n), d, n) == b"Hi RSA")
    check("T24", "Lab 12: non-prime p is rejected", rejected(lambda: rsa_keys(60, 53, 17)))
    check("T25", "Lab 13: 2G = (6,3), 19G = infinity, ECDH keys match",
          ec_multiply(2, EC_G) == (6, 3) and ec_multiply(19, EC_G) is None
          and ec_multiply(3, ec_multiply(9, EC_G)) == ec_multiply(9, ec_multiply(3, EC_G)))
    public, private = make_signing_keys()
    s = sign("Pay Bob 50", private)
    check("T26", "Lab 14: valid signature is accepted", verify("Pay Bob 50", s, public))
    check("T27", "Lab 14: changed message is rejected", not verify("Pay Bob 500", s, public))
    cert = issue_certificate("Alice", public, private)
    check("T28", "Lab 15: genuine certificate is accepted", check_certificate(cert, public)[0])
    check("T29", "Lab 15: changed owner name is rejected",
          not check_certificate(dict(cert, subject="Mallory"), public)[0])
    check("T30", "Lab 15: expired certificate is rejected",
          not check_certificate(issue_certificate("Alice", public, private, -1), public)[0])

    history.extend(saved)
    return results


# ==========================================================================
# 7. GUI
# ==========================================================================
import tkinter as tk                        # noqa: E402
from tkinter import ttk, messagebox         # noqa: E402

UI = "Segoe UI"
MONO = "Consolas"

BG, CARD, BORDER = "#ecfdf5", "#ffffff", "#a7f3d0"
INK, MUTED = "#064e3b", "#64748b"
SIDE, SIDE_HOVER, SIDE_ACTIVE, ACCENT = "#064e3b", "#065f46", "#065f46", "#6ee7b7"
PRIMARY, PRIMARY_HOVER = "#059669", "#047857"


BADGES = {                       # kind -> (background, foreground)
    "red": ("#fee2e2", "#b91c1c"),
    "amber": ("#fef3c7", "#92400e"),
    "green": ("#dcfce7", "#166534"),
    "blue": ("#dbeafe", "#1e40af"),
    "grey": ("#e2e8f0", "#475569"),
}
BUTTONS = {                      # kind -> (bg, fg, hover)
    "primary": (PRIMARY, "white", PRIMARY_HOVER),
    "secondary": ("#e2e8f0", INK, "#cbd5e1"),
    "danger": ("#fee2e2", "#b91c1c", "#fecaca"),
    "warn": ("#fef3c7", "#92400e", "#fde68a"),
}


def make_badge(parent, text, kind):
    bg, fg = BADGES[kind]
    return tk.Label(parent, text=text, bg=bg, fg=fg, font=(UI, 9, "bold"), padx=10, pady=2)


def make_button(parent, text, command, kind="primary"):
    bg, fg, hover = BUTTONS[kind]
    b = tk.Button(parent, text=text, command=command, bg=bg, fg=fg, activebackground=hover,
                  activeforeground=fg, relief="flat", bd=0, padx=16, pady=8, cursor="hand2",
                  font=(UI, 10, "bold"), highlightthickness=0)
    b.bind("<Enter>", lambda e: b.configure(bg=hover))
    b.bind("<Leave>", lambda e: b.configure(bg=bg))
    return b


def make_entry(parent, width=20, mono=False):
    return tk.Entry(parent, width=width, relief="flat", bd=0, font=(MONO if mono else UI, 10),
                    bg="white", fg=INK, insertbackground=INK, highlightthickness=1,
                    highlightbackground="#cbd5e1", highlightcolor=PRIMARY)


def make_text(parent, height=3, readonly=False):
    t = tk.Text(parent, height=height, wrap="word", font=(MONO, 10), relief="flat", bd=0,
                padx=8, pady=6, bg="#f8fafc" if readonly else "white", fg=INK,
                insertbackground=INK, highlightthickness=1, highlightbackground="#cbd5e1",
                highlightcolor=PRIMARY)
    if readonly:
        t.configure(state="disabled")
    return t


def set_text(widget, value):
    state = str(widget.cget("state"))
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", value)
    widget.configure(state=state)


def get_text(widget):
    return widget.get("1.0", "end-1c")


def set_entry(entry, value):
    entry.delete(0, "end")
    entry.insert(0, value)


def make_card(parent, title=None):
    """White card with an optional title. Returns the inner body frame."""
    outer = tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
    outer.pack(fill="x", padx=24, pady=(0, 12))
    if title:
        tk.Label(outer, text=title, bg=CARD, fg=INK, font=(UI, 10, "bold")).pack(
            anchor="w", padx=14, pady=(10, 4))
    body = tk.Frame(outer, bg=CARD)
    body.pack(fill="x", padx=14, pady=(0 if title else 12, 12))
    return body


def caption(parent, text, wrap=0):
    return tk.Label(parent, text=text, bg=parent["bg"], fg=MUTED, font=(UI, 9), anchor="w",
                    justify="left", wraplength=wrap)


class ScrollFrame(tk.Frame):
    """Vertically scrollable area; put widgets into .inner"""

    def __init__(self, parent, bg=BG):
        super().__init__(parent, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, width=100, height=100)
        bar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = tk.Frame(self.canvas, bg=bg)
        win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=bar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        bar.pack(side="right", fill="y")
        self.inner.bind("<Configure>",
                        lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(win, width=e.width))


class ResultCard:
    """Result box: algorithm, operation, output, recovered message, success/failure."""

    def __init__(self, parent, show_output=True, on_update=None):
        self.on_update = on_update
        body = make_card(parent, "Result")
        top = tk.Frame(body, bg=CARD)
        top.pack(fill="x")
        self.title = tk.Label(top, text="Nothing run yet - choose an action above.", bg=CARD,
                              fg=MUTED, font=(UI, 10))
        self.title.pack(side="left")
        self.badge = tk.Label(top, text="", bg=CARD, font=(UI, 9, "bold"), padx=10, pady=2)
        self.badge.pack(side="right")

        self.out = None
        if show_output:
            row = tk.Frame(body, bg=CARD)
            row.pack(fill="x", pady=(10, 2))
            tk.Label(row, text="Output", bg=CARD, fg=MUTED, font=(UI, 9, "bold")).pack(side="left")
            copy = tk.Label(row, text="copy", bg=CARD, fg=PRIMARY, font=(UI, 9, "underline"),
                            cursor="hand2")
            copy.pack(side="right")
            copy.bind("<Button-1>", lambda e: self._copy())
            self.out = make_text(body, 3, readonly=True)
            self.out.pack(fill="x")
        tk.Label(body, text="Recovered message", bg=CARD, fg=MUTED, font=(UI, 9, "bold")).pack(
            anchor="w", pady=(10, 2))
        self.rec = make_text(body, 2, readonly=True)
        self.rec.pack(fill="x")
        tk.Label(body, text="Details", bg=CARD, fg=MUTED, font=(UI, 9, "bold")).pack(
            anchor="w", pady=(10, 2))
        self.det = make_text(body, 5, readonly=True)
        self.det.pack(fill="x")

    def _copy(self):
        if self.out is not None:
            self.out.clipboard_clear()
            self.out.clipboard_append(get_text(self.out))

    def show(self, algorithm, operation, output="", recovered="", success=True, details=""):
        self.title.configure(text=f"{algorithm}   |   {operation}", fg=INK)
        kind = "green" if success else "red"
        self.badge.configure(text="SUCCESS" if success else "FAILURE",
                             bg=BADGES[kind][0], fg=BADGES[kind][1])
        if self.out is not None:
            set_text(self.out, output)
        set_text(self.rec, recovered if recovered else "-")
        set_text(self.det, details)
        if self.on_update:
            self.on_update()


class BasePanel(tk.Frame):
    TITLE, SUBTITLE, BADGE = "", "", None

    def __init__(self, app):
        super().__init__(app.content, bg=BG)
        self.app = app
        self.scroll = ScrollFrame(self)
        self.scroll.pack(fill="both", expand=True)
        self.body = self.scroll.inner
        head = tk.Frame(self.body, bg=BG)
        head.pack(fill="x", padx=24, pady=(22, 2))
        tk.Label(head, text=self.TITLE, bg=BG, fg=INK, font=(UI, 18, "bold")).pack(side="left")
        if self.BADGE:
            make_badge(head, *self.BADGE).pack(side="left", padx=12)
        self._sub = tk.Label(self.body, text=self.SUBTITLE, bg=BG, fg=MUTED, font=(UI, 10),
                             anchor="w", justify="left", wraplength=780)
        self._sub.pack(fill="x", padx=24, pady=(0, 14))
        self._notice = tk.Label(self.body, text="", anchor="w", justify="left", wraplength=780,
                                font=(UI, 10, "bold"), padx=12, pady=8)
        self.autowrap(self._sub)
        self.autowrap(self._notice, 24)
        self.build()

    # --- hooks for subclasses ---
    def build(self):
        pass

    def on_show(self):
        pass

    # --- helpers ---
    def reveal(self):
        """Scroll down so the Result card is visible after an operation."""
        self.after(60, lambda: self.scroll.canvas.yview_moveto(1.0))

    @staticmethod
    def autowrap(label, margin=0):
        label.bind("<Configure>", lambda e: label.configure(wraplength=max(200, e.width - margin)))

    def notice(self, text, kind="red"):
        bg, fg = BADGES[kind]
        self._notice.configure(text=text, bg=bg, fg=fg)
        self._notice.pack(fill="x", padx=24, pady=(0, 12), after=self._sub)

    def clear_notice(self):
        self._notice.pack_forget()

    def actions(self):
        row = tk.Frame(self.body, bg=BG)
        row.pack(fill="x", padx=24, pady=(0, 12))
        return row

    def message_card(self, title, default=""):
        body = make_card(self.body, title)
        box = make_text(body, 3)
        box.pack(fill="x")
        if default:
            set_text(box, default)
        return box

    def warning_card(self, text, kind="amber"):
        bg, fg = BADGES[kind]
        outer = tk.Frame(self.body, bg=bg)
        outer.pack(fill="x", padx=24, pady=(0, 12))
        lbl = tk.Label(outer, text=text, bg=bg, fg=fg, font=(UI, 10), anchor="w", justify="left",
                       wraplength=770, padx=14, pady=10)
        lbl.pack(fill="x")
        self.autowrap(lbl, 28)


# ---------------------------- Caesar encrypt -----------------------------
class CaesarEncryptPanel(BasePanel):
    TITLE = "Caesar cipher - Encrypt"
    SUBTITLE = ("Every letter is moved forward by the shift. Case is preserved; spaces, digits and "
                "punctuation stay unchanged.")
    BADGE = ("NOT SECURE", "red")

    def build(self):
        self.inp = self.message_card("Plaintext message (synthetic text only)", "Meet at 5!")
        body = make_card(self.body, "Parameters")
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x")
        tk.Label(row, text="Shift", bg=CARD, fg=INK, font=(UI, 10, "bold")).pack(side="left")
        self.shift = make_entry(row, 8)
        self.shift.pack(side="left", padx=10, ipady=4)
        set_entry(self.shift, "3")
        caption(row, "Any whole number. 25, 27 or -3 all work - the alphabet wraps around.").pack(
            side="left")
        bar = self.actions()
        make_button(bar, "Encrypt", self.run).pack(side="left")
        make_button(bar, "Send result to Decrypt  >", self.send, "secondary").pack(side="left", padx=8)
        self.result = ResultCard(self.body, on_update=self.reveal)

    def run(self):
        try:
            msg = need_message(get_text(self.inp))
            shift = need_int(self.shift.get(), "Shift")
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        out = caesar_encrypt(msg, shift)
        rec = caesar_decrypt(out, shift)
        ok = rec == msg
        record("Caesar", "encrypt", msg, out, ok)
        self.result.show("Caesar cipher", f"encrypt (shift {shift})", out, rec, ok,
                         f"Effective shift: {shift} mod 26 = {shift % 26}\n"
                         "Rule: letters shifted, case preserved; spaces/digits/punctuation unchanged.\n"
                         "Check: decrypting the output returns the original message.\n"
                         "Security: only 25 possible keys - anyone can try them all instantly.")

    def send(self):
        if not get_text(self.result.out).strip():
            self.run()
        out = get_text(self.result.out)
        if out:
            self.app.panels["caesar_dec"].load(out, self.shift.get())
            self.app.show("caesar_dec")


# ---------------------------- Caesar decrypt -----------------------------
class CaesarDecryptPanel(BasePanel):
    TITLE = "Caesar cipher - Decrypt"
    SUBTITLE = "Shift the letters back by the same amount to recover the plaintext."
    BADGE = ("NOT SECURE", "red")

    def build(self):
        self.inp = self.message_card("Ciphertext", "Phhw dw 5!")
        body = make_card(self.body, "Parameters")
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x")
        tk.Label(row, text="Shift", bg=CARD, fg=INK, font=(UI, 10, "bold")).pack(side="left")
        self.shift = make_entry(row, 8)
        self.shift.pack(side="left", padx=10, ipady=4)
        set_entry(self.shift, "3")
        caption(row, "Use the same shift that was used to encrypt.").pack(side="left")
        bar = self.actions()
        make_button(bar, "Decrypt", self.run).pack(side="left")
        make_button(bar, "Brute-force all 25 shifts", self.brute, "warn").pack(side="left", padx=8)
        self.result = ResultCard(self.body, on_update=self.reveal)

    def load(self, ciphertext, shift):
        set_text(self.inp, ciphertext)
        set_entry(self.shift, shift)

    def run(self):
        try:
            text = need_message(get_text(self.inp))
            shift = need_int(self.shift.get(), "Shift")
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        out = caesar_decrypt(text, shift)
        record("Caesar", "decrypt", text, out, True)
        self.result.show("Caesar cipher", f"decrypt (shift {shift})", out, "", True,
                         f"Each letter moved back by {shift % 26}. Case and punctuation preserved.")

    def brute(self):
        try:
            text = need_message(get_text(self.inp))
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        lines = [f"shift {k:>2}:  {caesar_decrypt(text, k)}" for k in range(1, 26)]
        self.result.show("Caesar cipher", "brute force (all 25 shifts)", "", "", True,
                         "An attacker needs no key - just read down the list:\n" + "\n".join(lines))
        record("Caesar", "brute force", text, "25 candidates listed", True)


# --------------------- Vigenere / Columnar transposition -----------------
class ClassicalPanel(BasePanel):
    TITLE = "Vigenere cipher / Columnar transposition"
    SUBTITLE = ("Pick one of the two classical ciphers. Vigenere substitutes letters; "
                "columnar transposition only rearranges them.")
    BADGE = ("NOT SECURE", "red")

    def build(self):
        self.inp = self.message_card("Message (plaintext to encrypt, or ciphertext to decrypt)",
                                     "Meet me at 5, ok?")
        body = make_card(self.body, "Parameters")
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x")
        self.kind = tk.StringVar(value="vig")
        for text, val in (("Vigenere (substitution)", "vig"), ("Columnar transposition", "col")):
            tk.Radiobutton(row, text=text, variable=self.kind, value=val, bg=CARD, fg=INK,
                           activebackground=CARD, selectcolor="white", font=(UI, 10),
                           command=self._update_note).pack(side="left", padx=(0, 18))
        row2 = tk.Frame(body, bg=CARD)
        row2.pack(fill="x", pady=(10, 0))
        tk.Label(row2, text="Keyword", bg=CARD, fg=INK, font=(UI, 10, "bold")).pack(side="left")
        self.key = make_entry(row2, 16)
        self.key.pack(side="left", padx=10, ipady=4)
        set_entry(self.key, "zebra")
        self.note = caption(body, "", 760)
        self.note.pack(anchor="w", pady=(8, 0))
        self._update_note()
        bar = self.actions()
        make_button(bar, "Encrypt", lambda: self.run(False)).pack(side="left")
        make_button(bar, "Decrypt", lambda: self.run(True), "secondary").pack(side="left", padx=8)
        self.result = ResultCard(self.body, on_update=self.reveal)

    def _update_note(self):
        if self.kind.get() == "vig":
            self.note.configure(text="Letters only (A-Z). Case is preserved. Spaces, digits and "
                                     "punctuation are unchanged and do not use up a key letter.")
        else:
            self.note.configure(text="At least 2 letters. Every character - including spaces, "
                                     "punctuation and case - is moved, nothing is changed or padded.")

    def run(self, decrypt):
        try:
            text = need_message(get_text(self.inp))
            kind = self.kind.get()
            if kind == "vig":
                need_alpha_key(self.key.get())
            else:
                need_alpha_key(self.key.get(), "Transposition key", 2)
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        key = self.key.get().strip()
        if kind == "vig":
            name, hist = "Vigenere cipher", "Vigenere"
            fwd, back = (lambda t: vigenere(t, key)), (lambda t: vigenere(t, key, decrypt=True))
            rule = "Letters shifted by the repeating keyword; case kept; non-letters unchanged."
        else:
            name, hist = "Columnar transposition", "Columnar"
            fwd, back = (lambda t: columnar_encrypt(t, key)), (lambda t: columnar_decrypt(t, key))
            order = ", ".join(str(i + 1) for i in _column_order(key))
            rule = (f"Columns are read in the alphabetical order of the keyword letters "
                    f"(column order: {order}). Letter frequencies stay the same.")
        if decrypt:
            out = back(text)
            record(hist, "decrypt", text, out, True)
            self.result.show(name, f"decrypt (key '{key}')", out, "", True, rule)
        else:
            out = fwd(text)
            rec = back(out)
            ok = rec == text
            record(hist, "encrypt", text, out, ok)
            self.result.show(name, f"encrypt (key '{key}')", out, rec, ok,
                             rule + "\nCheck: decrypting the output returns the original message.")


# ----------------------------- XOR stream demo ---------------------------
class XorPanel(BasePanel):
    TITLE = "XOR stream cipher - demonstration"
    SUBTITLE = "ciphertext = plaintext XOR keystream.  XOR with the same keystream again = plaintext."
    BADGE = ("DEMO ONLY - NOT SECURE", "amber")

    def build(self):
        self.warning_card(
            "Why this is NOT secure encryption:\n"
            "  1. Python's random module is a NON-cryptographic PRG - from a little output the "
            "whole keystream can be predicted.\n"
            "  2. Reusing a keystream for two messages leaks C1 xor C2 = P1 xor P2 (try the reuse demo).\n"
            "  3. No authentication - an attacker can flip ciphertext bits and change the plaintext.")
        self.inp = self.message_card("Plaintext message (synthetic text only)", "Hello XOR")

        ks = make_card(self.body, "Keystream")
        row = tk.Frame(ks, bg=CARD)
        row.pack(fill="x")
        self.src = tk.StringVar(value="prg")
        for text, val in (("Python PRG + seed (predictable)", "prg"),
                          ("secrets module (random bytes)", "csprng")):
            tk.Radiobutton(row, text=text, variable=self.src, value=val, bg=CARD, fg=INK,
                           activebackground=CARD, selectcolor="white",
                           font=(UI, 10)).pack(side="left", padx=(0, 18))
        row2 = tk.Frame(ks, bg=CARD)
        row2.pack(fill="x", pady=(8, 6))
        tk.Label(row2, text="Seed", bg=CARD, fg=INK, font=(UI, 10, "bold")).pack(side="left")
        self.seed = make_entry(row2, 12)
        self.seed.pack(side="left", padx=10, ipady=4)
        set_entry(self.seed, str(secrets.randbelow(10 ** 6)))
        make_button(row2, "New seed", lambda: set_entry(self.seed, str(secrets.randbelow(10 ** 6))),
                    "secondary").pack(side="left")
        tk.Label(ks, text="Keystream (hex) - filled automatically; you may edit it", bg=CARD,
                 fg=MUTED, font=(UI, 9, "bold")).pack(anchor="w")
        self.ks = make_text(ks, 2)
        self.ks.pack(fill="x")
        tk.Label(ks, text="Ciphertext (hex)", bg=CARD, fg=MUTED, font=(UI, 9, "bold")).pack(
            anchor="w", pady=(8, 0))
        self.ct = make_text(ks, 2)
        self.ct.pack(fill="x")
        row3 = tk.Frame(ks, bg=CARD)
        row3.pack(fill="x", pady=(8, 0))
        tk.Label(row3, text="Message 2 (reuse demo)", bg=CARD, fg=INK, font=(UI, 10, "bold")).pack(
            side="left")
        self.msg2 = make_entry(row3, 28)
        self.msg2.pack(side="left", padx=10, ipady=4)
        set_entry(self.msg2, "Second secret")

        bar = self.actions()
        make_button(bar, "Encrypt", self.encrypt).pack(side="left")
        make_button(bar, "Decrypt", self.decrypt, "secondary").pack(side="left", padx=8)
        make_button(bar, "Try WRONG keystream", self.wrong, "warn").pack(side="left")
        make_button(bar, "Keystream REUSE demo", self.reuse, "danger").pack(side="left", padx=8)
        self.result = ResultCard(self.body, on_update=self.reveal)

    def _keystream(self, n, seed_offset=0):
        if self.src.get() == "prg":
            return prg_keystream(n, need_int(self.seed.get(), "Seed") + seed_offset)
        return secrets.token_bytes(n)

    def encrypt(self):
        try:
            msg = need_message(get_text(self.inp))
            data = msg.encode("utf-8")
            ks = self._keystream(len(data))
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        ct = xor_bytes(data, ks)
        rec = xor_bytes(ct, ks).decode("utf-8", errors="replace")
        ok = rec == msg
        set_text(self.ks, ks.hex())
        set_text(self.ct, ct.hex())
        record("XOR stream", "encrypt", msg, ct.hex(), ok)
        self.result.show("XOR stream (demo)", "encrypt", ct.hex(), rec, ok,
                         f"Message bytes: {len(data)}   Keystream bytes: {len(ks)}\n"
                         f"First byte:  {data[0]:08b} (plaintext)  XOR  {ks[0]:08b} (keystream)  =  "
                         f"{ct[0]:08b} (ciphertext)\n"
                         "XOR with the SAME keystream again returns the plaintext.\n"
                         "DEMONSTRATION ONLY - not secure encryption.")

    def decrypt(self):
        try:
            ct = parse_hex(get_text(self.ct), "Ciphertext")
            ks = parse_hex(get_text(self.ks), "Keystream")
            plain = xor_bytes(ct, ks).decode("utf-8", errors="replace")
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        record("XOR stream", "decrypt", ct.hex(), plain, True)
        self.result.show("XOR stream (demo)", "decrypt with the same keystream", plain, "", True,
                         "ciphertext XOR keystream = plaintext, because (P xor K) xor K = P.")

    def wrong(self):
        try:
            ct = parse_hex(get_text(self.ct), "Ciphertext (press Encrypt first)")
            wrong_ks = self._keystream(len(ct), seed_offset=1)
            if wrong_ks == parse_hex(get_text(self.ks), "Keystream")[:len(ct)]:
                wrong_ks = bytes(b ^ 0xFF for b in wrong_ks)
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        garbage = xor_bytes(ct, wrong_ks).decode("utf-8", errors="replace")
        record("XOR stream", "decrypt (wrong keystream)", ct.hex(), garbage, False)
        self.result.show("XOR stream (demo)", "decrypt with a DIFFERENT keystream", garbage, "",
                         False,
                         "A different keystream gives unreadable garbage, not the message.\n"
                         "The keystream IS the key: whoever has it can decrypt, whoever lacks it cannot.")

    def reuse(self):
        try:
            m1 = need_message(get_text(self.inp)).encode("utf-8")
            m2 = need_message(self.msg2.get()).encode("utf-8")
            ks = self._keystream(max(len(m1), len(m2)))
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        set_text(self.ks, ks.hex())
        c1, c2 = xor_bytes(m1, ks), xor_bytes(m2, ks)
        n = min(len(c1), len(c2))
        leak = bytes(a ^ b for a, b in zip(c1[:n], c2[:n]))
        p_xor = bytes(a ^ b for a, b in zip(m1[:n], m2[:n]))
        stolen = bytes(a ^ b for a, b in zip(leak, m1[:n])).decode("utf-8", errors="replace")
        set_text(self.ct, c1.hex())
        record("XOR stream", "keystream reuse demo", f"{m1.decode(errors='replace')} | "
               f"{m2.decode(errors='replace')}", leak.hex(), leak == p_xor)
        self.result.show("XOR stream (demo)", "SAME keystream used for two messages",
                         f"C1 xor C2 = {leak.hex()}", f"Attacker recovers the first {n} characters of message 2: {stolen}",
                         leak == p_xor,
                         f"C1 = {c1.hex()}\nC2 = {c2.hex()}\n"
                         f"P1 xor P2 = {p_xor.hex()}   <- identical to C1 xor C2: the keystream cancelled out.\n"
                         "If the attacker knows or guesses message 1, message 2 falls out with one XOR.\n"
                         "Rule: NEVER use a keystream twice.")


# ---------------------------------- DES ----------------------------------
class DesPanel(BasePanel):
    TITLE = "DES - Encrypt / Decrypt"
    SUBTITLE = "Historical block cipher shown for comparison only. Mode: CBC with a random IV and PKCS7 padding."
    BADGE = ("OBSOLETE", "amber")

    def build(self):
        self.warning_card(
            "DES is obsolete: the key is only 56 bits (brute-forced in hours with modern hardware) "
            "and the block is only 64 bits. Never use it for real data - use AES-GCM instead.",
            "red")
        self.inp = self.message_card("Plaintext message (synthetic text only)", "Needs padding!")
        body = make_card(self.body, "Key, IV and ciphertext")
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x")
        tk.Label(row, text="Key (8 bytes = 16 hex chars)", bg=CARD, fg=INK,
                 font=(UI, 10, "bold")).pack(side="left")
        self.key = make_entry(row, 20, mono=True)
        self.key.pack(side="left", padx=10, ipady=4)
        make_button(row, "New random key", self.new_key, "secondary").pack(side="left")
        self.new_key()
        row2 = tk.Frame(body, bg=CARD)
        row2.pack(fill="x", pady=(8, 4))
        tk.Label(row2, text="IV (8 bytes = 16 hex chars)", bg=CARD, fg=INK,
                 font=(UI, 10, "bold")).pack(side="left")
        self.iv = make_entry(row2, 20, mono=True)
        self.iv.pack(side="left", padx=10, ipady=4)
        tk.Label(body, text="Ciphertext (hex)", bg=CARD, fg=MUTED, font=(UI, 9, "bold")).pack(anchor="w")
        self.ct = make_text(body, 2)
        self.ct.pack(fill="x")
        bar = self.actions()
        make_button(bar, "Encrypt", self.encrypt).pack(side="left")
        make_button(bar, "Decrypt", self.decrypt, "secondary").pack(side="left", padx=8)
        self.result = ResultCard(self.body, show_output=False, on_update=self.reveal)

    def new_key(self):
        set_entry(self.key, get_random_bytes(8).hex())

    def encrypt(self):
        try:
            key = parse_hex(self.key.get(), "DES key", 8)
            msg = need_message(get_text(self.inp))
            iv, ct, info = des_encrypt_parts(msg, key)
            rec = des_decrypt_parts(iv, ct, key)
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        set_entry(self.iv, iv.hex())
        set_text(self.ct, ct.hex())
        ok = rec == msg
        record("DES-CBC", "encrypt", msg, (iv + ct).hex(), ok)
        self.result.show("DES-CBC (obsolete)", "encrypt", "", rec, ok,
                         f"Block size: 8 bytes.   Message: {info['plain_len']} bytes.\n"
                         f"Padding (PKCS7): {info['pad_bytes']} byte(s) added -> {info['padded_len']} bytes "
                         f"= {info['blocks']} block(s).\n"
                         f"IV: random 8 bytes, new for every encryption: {iv.hex()}\n"
                         "The IV is not secret but must be sent with the ciphertext.\n"
                         "CBC gives no authentication - tampering is NOT reliably detected.")

    def decrypt(self):
        try:
            key = parse_hex(self.key.get(), "DES key", 8)
            iv = parse_hex(self.iv.get(), "IV", 8)
            ct = parse_hex(get_text(self.ct), "Ciphertext")
            if len(ct) % 8:
                raise ValueError("DES ciphertext must be a whole number of 8-byte blocks.")
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        try:
            plain = des_decrypt_parts(iv, ct, key)
        except ValueError:
            record("DES-CBC", "decrypt", ct.hex(), "decryption failed", False)
            return self.result.show("DES-CBC (obsolete)", "decrypt", "", "", False,
                                    "Decryption failed: wrong key, wrong IV or damaged ciphertext "
                                    "(the padding check did not pass).")
        record("DES-CBC", "decrypt", ct.hex(), plain, True)
        self.result.show("DES-CBC (obsolete)", "decrypt", "", plain, True,
                         "Ciphertext decrypted with the key and IV, then the PKCS7 padding was removed.")


# --------------------------------- AES-GCM -------------------------------
class AesPanel(BasePanel):
    TITLE = "AES-256-GCM - Encrypt / Decrypt"
    SUBTITLE = "Modern authenticated encryption: confidentiality AND integrity in one operation."
    BADGE = ("MODERN", "green")

    def build(self):
        self.warning_card(
            "A fresh random 12-byte NONCE is generated for every encryption (never reuse a nonce "
            "with the same key). ECB mode is never used. GCM adds a 16-byte authentication TAG: if "
            "the ciphertext or tag is changed, decryption fails and no plaintext is released.",
            "blue")
        self.inp = self.message_card("Plaintext message (synthetic text only)", "AES test message")
        body = make_card(self.body, "Key, nonce, ciphertext and tag")
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x")
        tk.Label(row, text="Key (32 bytes = 64 hex chars)", bg=CARD, fg=INK,
                 font=(UI, 10, "bold")).pack(side="left")
        self.key = make_entry(row, 40, mono=True)
        self.key.pack(side="left", padx=10, ipady=4, fill="x", expand=True)
        make_button(row, "New key", self.new_key, "secondary").pack(side="left")
        self.new_key()
        row2 = tk.Frame(body, bg=CARD)
        row2.pack(fill="x", pady=(8, 4))
        tk.Label(row2, text="Nonce (12 bytes)", bg=CARD, fg=INK, font=(UI, 10, "bold")).pack(side="left")
        self.nonce = make_entry(row2, 26, mono=True)
        self.nonce.pack(side="left", padx=(10, 20), ipady=4)
        tk.Label(row2, text="Tag (16 bytes)", bg=CARD, fg=INK, font=(UI, 10, "bold")).pack(side="left")
        self.tag = make_entry(row2, 34, mono=True)
        self.tag.pack(side="left", padx=10, ipady=4)
        tk.Label(body, text="Ciphertext (hex)", bg=CARD, fg=MUTED, font=(UI, 9, "bold")).pack(anchor="w")
        self.ct = make_text(body, 2)
        self.ct.pack(fill="x")
        bar = self.actions()
        make_button(bar, "Encrypt", self.encrypt).pack(side="left")
        make_button(bar, "Decrypt", lambda: self.decrypt("decrypt"), "secondary").pack(side="left", padx=8)
        make_button(bar, "TAMPER with ciphertext, then Decrypt", self.tamper, "danger").pack(side="left")
        self.result = ResultCard(self.body, show_output=False, on_update=self.reveal)

    def new_key(self):
        set_entry(self.key, get_random_bytes(32).hex())

    def encrypt(self):
        try:
            key = parse_hex(self.key.get(), "AES key", 32)
            msg = need_message(get_text(self.inp))
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        nonce, ct, tag = aes_gcm_encrypt(msg, key)
        set_entry(self.nonce, nonce.hex())
        set_entry(self.tag, tag.hex())
        set_text(self.ct, ct.hex())
        rec = aes_gcm_decrypt(nonce, ct, tag, key)
        ok = rec == msg
        record("AES-GCM", "encrypt", msg, ct.hex(), ok)
        self.result.show("AES-256-GCM", "encrypt", "", rec, ok,
                         f"Nonce (fresh, random, 12 bytes): {nonce.hex()}\n"
                         f"Ciphertext: {len(ct)} bytes - same length as the message (no padding in GCM).\n"
                         f"Authentication tag (16 bytes): {tag.hex()}\n"
                         "Check: decrypting with the same key, nonce and tag returns the original message.")

    def _read(self):
        key = parse_hex(self.key.get(), "AES key", 32)
        nonce = parse_hex(self.nonce.get(), "Nonce", 12)
        tag = parse_hex(self.tag.get(), "Tag", 16)
        ct = parse_hex(get_text(self.ct), "Ciphertext")
        return key, nonce, ct, tag

    def decrypt(self, operation):
        try:
            key, nonce, ct, tag = self._read()
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        try:
            plain = aes_gcm_decrypt(nonce, ct, tag, key)
        except ValueError:
            record("AES-GCM", operation, ct.hex(), "authentication failed", False)
            return self.result.show("AES-256-GCM", operation, "", "", False,
                                    "AUTHENTICATION FAILED.\nThe ciphertext, tag, nonce or key does not "
                                    "match, so the data was modified (or the key is wrong).\n"
                                    "AES-GCM refuses to release any plaintext - tampering is detected.")
        record("AES-GCM", operation, ct.hex(), plain, True)
        self.result.show("AES-256-GCM", operation, "", plain, True,
                         "Tag verified successfully, so the message is authentic and unmodified.")

    def tamper(self):
        try:
            if not get_text(self.ct).strip():
                self.encrypt()
            _, _, ct, tag = self._read()
        except ValueError as e:
            return self.notice(str(e))
        set_text(self.ct, flip_first_byte(ct).hex())          # one bit of the ciphertext flipped
        self.decrypt("decrypt TAMPERED ciphertext")


# ------------------------------- Secure hash -----------------------------
class HashPanel(BasePanel):
    TITLE = "Secure hash function"
    SUBTITLE = ("A hash turns any message into a fixed-size fingerprint. It is one-way: you cannot "
                "get the message back from the hash.")
    BADGE = ("ONE-WAY", "blue")

    def build(self):
        self.inp = self.message_card("Message (synthetic text only)", "Hello hash")
        body = make_card(self.body, "Algorithm")
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x")
        self.algo = tk.StringVar(value="sha256")
        for text, val in (("SHA-256", "sha256"), ("SHA3-256", "sha3_256"), ("BLAKE2b", "blake2b"),
                          ("MD5 (broken)", "md5"), ("SHA-1 (broken)", "sha1")):
            tk.Radiobutton(row, text=text, variable=self.algo, value=val, bg=CARD, fg=INK,
                           activebackground=CARD, selectcolor="white",
                           font=(UI, 10)).pack(side="left", padx=(0, 14))
        bar = self.actions()
        make_button(bar, "Compute hash", self.run).pack(side="left")
        make_button(bar, "Avalanche demo (change 1 character)", self.avalanche,
                    "warn").pack(side="left", padx=8)
        self.result = ResultCard(self.body, on_update=self.reveal)

    def run(self):
        try:
            msg = need_message(get_text(self.inp))
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        algo = self.algo.get()
        h = hash_digest(msg, algo)
        same = hash_digest(msg, algo) == h
        record(f"Hash {algo}", "hash", msg, h, same)
        weak = algo in ("md5", "sha1")
        self.result.show(f"Hash ({algo})", "compute digest", h, "", same,
                         f"Digest length: {len(h) * 4} bits ({len(h)} hex characters).\n"
                         f"Deterministic check: hashing the same message again gives the same digest: {same}.\n"
                         "No 'recovered message' exists - a hash cannot be decrypted.\n"
                         + ("WARNING: this algorithm is broken - collisions can be created." if weak
                            else "Secure for integrity checks. For passwords use bcrypt / scrypt / Argon2."))

    def avalanche(self):
        try:
            msg = need_message(get_text(self.inp))
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        algo = self.algo.get()
        changed = chr(ord(msg[0]) ^ 1) + msg[1:]
        h1, h2 = hash_digest(msg, algo), hash_digest(changed, algo)
        diff, total = bit_difference(h1, h2), len(h1) * 4
        record(f"Hash {algo}", "avalanche demo", msg, h2, True)
        self.result.show(f"Hash ({algo})", "avalanche effect", h2, "", True,
                         f"Original : {msg!r}\n  hash = {h1}\n"
                         f"Changed   : {changed!r}\n  hash = {h2}\n"
                         f"{diff} of {total} bits differ ({diff * 100 // total}%) - about half is expected.")


# -------------------------------- Blockchain -----------------------------
class BlockchainPanel(BasePanel):
    TITLE = "Blockchain (proof of work)"
    SUBTITLE = ("Blocks hold transactions (summarised by a Merkle root), are linked by hashes and "
                "sealed with proof of work. Changing an old transaction breaks the chain.")
    BADGE = ("DEMO ONLY", "amber")
    DIFFICULTY = 3

    def build(self):
        self.chain = new_chain(self.DIFFICULTY)
        self.inp = self.message_card("New transactions - one per line (synthetic text only)",
                                     "Alice pays Bob 5")
        body = make_card(self.body, "Tamper test")
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x")
        tk.Label(row, text="Block number", bg=CARD, fg=INK, font=(UI, 10, "bold")).pack(side="left")
        self.idx = make_entry(row, 6)
        self.idx.pack(side="left", padx=10, ipady=4)
        set_entry(self.idx, "1")
        caption(row, "Block to modify. Press Reset chain to repair it afterwards.").pack(side="left")
        bar = self.actions()
        make_button(bar, "Add block", self.add).pack(side="left")
        make_button(bar, "Validate chain", self.validate, "secondary").pack(side="left", padx=8)
        make_button(bar, "TAMPER with block, then Validate", self.tamper, "danger").pack(side="left")
        make_button(bar, "Reset chain", self.reset, "warn").pack(side="left", padx=8)
        cbody = make_card(self.body, "Chain")
        self.view = make_text(cbody, 14, readonly=True)
        self.view.pack(fill="x")
        self.result = ResultCard(self.body, show_output=False, on_update=self.reveal)
        self.refresh()

    def refresh(self):
        lines = []
        for b in self.chain:
            lines.append(f"Block {b['index']}   {b['timestamp']}   nonce={b['nonce']}\n"
                         f"  data      : {' | '.join(b['transactions'])}\n"
                         f"  prev_hash : {b['prev_hash'][:24]}...\n"
                         f"  hash      : {b['hash'][:24]}...\n")
        set_text(self.view, "\n".join(lines))

    def add(self):
        try:
            data = need_message(get_text(self.inp))
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        b = add_block(self.chain, data, self.DIFFICULTY)
        record("Blockchain", "add block", data, b["hash"], True)
        self.refresh()
        self.result.show("Blockchain", f"add block {b['index']}", "", "", True,
                         f"Transactions in block: {len(b['transactions'])}\n"
                         f"Merkle root = {b['merkle_root']}\n"
                         f"Mined after {b['nonce'] + 1} attempts (hash must start with "
                         f"{self.DIFFICULTY} zeros).\nprev_hash = {b['prev_hash']}\nhash      = {b['hash']}")

    def _report(self, operation):
        ok, bad, reason = validate_chain(self.chain)
        record("Blockchain", operation, f"{len(self.chain)} blocks",
               "valid" if ok else f"invalid at block {bad}", ok)
        self.result.show("Blockchain", operation, "", "", ok,
                         ("Chain is VALID: " if ok else f"Chain is INVALID at block {bad}: ") + reason + ".")

    def validate(self):
        self.clear_notice()
        self._report("validate chain")

    def tamper(self):
        try:
            i = need_int(self.idx.get(), "Block number")
            if not 0 <= i < len(self.chain):
                raise ValueError(f"Block number must be between 0 and {len(self.chain) - 1}.")
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        self.chain[i]["transactions"][0] += " (HACKED)"
        self.refresh()
        self._report(f"validate after tampering block {i}")

    def reset(self):
        self.chain = new_chain(self.DIFFICULTY)
        self.clear_notice()
        self.refresh()


# ------------------------------ Labs 9 - 15 ------------------------------
class LabPanel(BasePanel):
    """Common layout for Labs 9-15: input fields, buttons, one output box.
    Each lab only lists its FIELDS and writes one function per button."""

    FIELDS = []       # (name, label, default value)
    BUTTONS_ = []     # (button text, method name, button style)

    def build(self):
        body = make_card(self.body, "Inputs (synthetic data only)")
        body.columnconfigure(1, weight=1)
        self.f = {}
        for row, (name, label, default) in enumerate(self.FIELDS):
            tk.Label(body, text=label, bg=CARD, fg=INK, font=(UI, 10, "bold")).grid(
                row=row, column=0, sticky="w", pady=3)
            self.f[name] = make_entry(body, 46)
            self.f[name].grid(row=row, column=1, sticky="we", padx=10, pady=3, ipady=4)
            set_entry(self.f[name], default)
        bar = self.actions()
        for i, (text, method, kind) in enumerate(self.BUTTONS_):
            make_button(bar, text, lambda m=method: self.run(m), kind).grid(
                row=i // 3, column=i % 3, sticky="w", padx=(0, 8), pady=(0, 6))
        out = make_card(self.body, "Result")
        self.status = tk.Label(out, text="Press a button above.", bg=CARD, fg=MUTED,
                               font=(UI, 10, "bold"))
        self.status.pack(anchor="w", pady=(0, 6))
        self.out = make_text(out, 15, readonly=True)
        self.out.pack(fill="x")

    def number(self, name):
        return need_int(self.f[name].get(), name)

    def text(self, name):
        return need_message(self.f[name].get())

    def prime(self, name, minimum=5):
        p = self.number(name)
        if p < minimum or p.bit_length() > 1024 or not is_prime(p):
            raise ValueError(f"{name} must be a prime number, at least {minimum}.")
        return p

    def run(self, method):
        """Call the button's method; it returns (success, list of lines)."""
        try:
            ok, lines = getattr(self, method)()
        except ValueError as e:
            return self.notice(str(e))
        self.clear_notice()
        set_text(self.out, "\n".join(lines))
        kind = "green" if ok else "red"
        self.status.configure(text="SUCCESS" if ok else "FAILURE / ATTACK DETECTED",
                              fg=BADGES[kind][1])
        record(self.TITLE.split(" - ")[0], method.replace("_", " "), "see panel", lines[0], ok)
        self.reveal()


# ---- Lab 09 ----
class KeyDistPanel(LabPanel):
    TITLE = " Key distribution problem"
    SUBTITLE = ("How can two people agree on a secret key over an open network? "
                "Diffie-Hellman solves it, but without authentication it allows a man in the middle.")
    FIELDS = [("users", "Number of users", "10"), ("p", "Public prime p", "23"),
              ("g", "Public generator g", "5"), ("a", "Alice secret a", "6"),
              ("b", "Bob secret b", "15"), ("m", "Mallory secret m", "13")]
    BUTTONS_ = [("Count keys", "count_keys", "secondary"),
                ("Diffie-Hellman exchange", "exchange", "primary"),
                ("Man-in-the-middle attack", "attack", "danger")]

    def count_keys(self):
        n = self.number("users")
        if n < 2:
            raise ValueError("At least 2 users are needed.")
        return True, [f"{n} users need {keys_needed(n)} symmetric keys  [n(n-1)/2].",
                      f"With public-key cryptography they need only {n} key pairs."]

    def _values(self):
        p = self.prime("p")
        g = self.number("g")
        if not 1 < g < p:
            raise ValueError("g must be between 2 and p-1.")
        secret = [self.number(x) for x in "abm"]
        if min(secret) < 1:
            raise ValueError("Secrets must be positive numbers.")
        return (p, g, *secret)

    def exchange(self):
        p, g, a, b, _ = self._values()
        A, B, k1, k2 = dh_exchange(p, g, a, b)
        return k1 == k2, [f"Shared key = {k1}",
                          f"Alice sends A = g^a mod p = {A}",
                          f"Bob sends   B = g^b mod p = {B}",
                          f"Alice computes B^a mod p = {k1}",
                          f"Bob computes   A^b mod p = {k2}",
                          "An eavesdropper sees p, g, A, B but not a or b."]

    def attack(self):
        p, g, a, b, m = self._values()
        ak, ma, bk, mb = dh_mitm(p, g, a, b, m)
        return False, ["Mallory now shares one key with Alice and another with Bob.",
                       f"Alice's key = {ak}    Mallory's key for Alice = {ma}",
                       f"Bob's key   = {bk}    Mallory's key for Bob   = {mb}",
                       "Mallory can decrypt, read, change and re-encrypt every message.",
                       "Fix: authenticate the public values (Lab 14 signatures, Lab 15 certificates)."]


# ---- Lab 10 ----
class MathPanel(LabPanel):
    TITLE = "Lab 10 - Cryptographic math"
    SUBTITLE = "The number theory used by ElGamal, RSA, elliptic curves and signatures."
    FIELDS = [("a", "a", "17"), ("b", "b (exponent)", "13"), ("m", "m (modulus)", "3120")]
    BUTTONS_ = [("GCD (a, m)", "gcd_step", "primary"), ("Inverse of a mod m", "inverse", "primary"),
                ("a^b mod m", "power", "primary"), ("Is a prime?", "prime_test", "secondary"),
                ("Euler phi(m)", "phi", "secondary")]

    def _positive(self, name, minimum=1):
        v = self.number(name)
        if not minimum <= v < 10 ** 18:
            raise ValueError(f"{name} must be between {minimum} and 10^18.")
        return v

    def gcd_step(self):
        a, m = self._positive("a"), self._positive("m")
        lines, x, y = [f"gcd({a}, {m}) = {gcd(a, m)}", "Euclidean steps:"], a, m
        while y:
            lines.append(f"  {x} = {x // y} * {y} + {x % y}")
            x, y = y, x % y
        return True, lines

    def inverse(self):
        a, m = self._positive("a"), self._positive("m", 2)
        d = mod_inverse(a, m)
        return True, [f"Inverse of {a} mod {m} = {d}",
                      f"Check: {a} * {d} mod {m} = {a * d % m}",
                      "Found with the extended Euclidean algorithm."]

    def power(self):
        a, b, m = self._positive("a", 0), self._positive("b", 0), self._positive("m", 2)
        lines, result = [f"{a}^{b} mod {m} = {pow(a, b, m)}",
                         f"Square-and-multiply, b in binary = {b:b}"], 1
        for bit in f"{b:b}":
            result = result * result % m            # always square
            if bit == "1":
                result = result * a % m             # multiply when the bit is 1
            lines.append(f"  bit {bit} -> {result}")
        return True, lines

    def prime_test(self):
        a = self._positive("a")
        return True, [f"{a} is {'PRIME' if is_prime(a) else 'NOT prime'} (Miller-Rabin test)."]

    def phi(self):
        m = self._positive("m")
        if m > 100000:
            raise ValueError("For phi, keep m at most 100000.")
        return True, [f"phi({m}) = {euler_phi(m)}",
                      "For two primes p and q: phi(p*q) = (p-1)(q-1) - used by RSA."]


# ---- Lab 11 ----
class ElGamalPanel(LabPanel):
    TITLE = "Lab 11 - ElGamal encryption"
    SUBTITLE = ("Public key y = g^x mod p. Encryption uses a random k, so the same message gives "
                "a different ciphertext every time.")
    FIELDS = [("p", "Prime p (more than 255)", "467"), ("g", "Generator g", "2"),
              ("x", "Private key x", "127"), ("message", "Message", "Hello ElGamal")]
    BUTTONS_ = [("Encrypt and decrypt", "encrypt_decrypt", "primary")]

    def encrypt_decrypt(self):
        p, g, x = self.prime("p", 257), self.number("g"), self.number("x")
        if not 1 < g < p - 1 or not 1 <= x <= p - 2:
            raise ValueError("Need 1 < g < p-1 and 1 <= x <= p-2.")
        data = self.text("message").encode("utf-8")
        y = pow(g, x, p)
        pairs = elgamal_encrypt(data, p, g, y)
        plain = elgamal_decrypt(pairs, p, x).decode("utf-8")
        return plain.encode("utf-8") == data, [
            f"Public key (p, g, y) = ({p}, {g}, {y})", f"Private key x = {x}",
            "Ciphertext, one pair (c1, c2) per byte:", "  " + " ".join(map(str, pairs)),
            f"Recovered message: {plain}"]


# ---- Lab 12 ----
class RsaPanel(LabPanel):
    TITLE = "Lab 12 - RSA"
    SUBTITLE = ("Encrypt with the public key (e, n), decrypt with the private key (d, n). "
                "Small textbook numbers: for learning only.")
    FIELDS = [("p", "Prime p", "61"), ("q", "Prime q", "53"), ("e", "Public exponent e", "17"),
              ("message", "Message", "Hello RSA")]
    BUTTONS_ = [("Encrypt and decrypt", "encrypt_decrypt", "primary")]

    def encrypt_decrypt(self):
        p, q, e = self.prime("p", 2), self.prime("q", 2), self.number("e")
        n, phi, d = rsa_keys(p, q, e)
        if n <= 255:
            raise ValueError("p*q must be more than 255 so that every byte fits.")
        data = self.text("message").encode("utf-8")
        cipher = rsa_encrypt(data, e, n)
        plain = rsa_decrypt(cipher, d, n).decode("utf-8")
        return plain.encode("utf-8") == data, [
            f"n = p*q = {n}      phi = (p-1)(q-1) = {phi}",
            f"Public key (e, n) = ({e}, {n})", f"Private key (d, n) = ({d}, {n})",
            f"Ciphertext: {' '.join(map(str, cipher))}", f"Recovered message: {plain}",
            "Real RSA uses 2048-bit n and OAEP padding, never one byte at a time."]


# ---- Lab 13 ----
class EccPanel(LabPanel):
    TITLE = "Lab 13 - Elliptic curve cryptography"
    SUBTITLE = "Curve y^2 = x^3 + 2x + 2 (mod 17), base point G = (5, 1), order 19. Key exchange is ECDH."
    FIELDS = [("a", "Alice private key (1-18)", "3"), ("b", "Bob private key (1-18)", "9")]
    BUTTONS_ = [("ECDH key exchange", "ecdh", "primary"), ("List all multiples of G", "points", "secondary")]

    def ecdh(self):
        a, b = self.number("a"), self.number("b")
        if not (1 <= a < EC_N and 1 <= b < EC_N):
            raise ValueError("Private keys must be from 1 to 18.")
        A, B = ec_multiply(a, EC_G), ec_multiply(b, EC_G)
        s1, s2 = ec_multiply(a, B), ec_multiply(b, A)
        return s1 == s2, [f"Shared point = {s1}",
                          f"Alice public A = a*G = {A}", f"Bob public   B = b*G = {B}",
                          f"Alice computes a*B = {s1}", f"Bob computes   b*A = {s2}",
                          "Security: finding a from A = a*G is the elliptic curve discrete log problem."]

    def points(self):
        return True, ["Multiples of G = (5, 1):"] + [
            f"  {k:>2}G = {ec_multiply(k, EC_G) or 'point at infinity'}" for k in range(1, EC_N + 1)]


# ---- Lab 14 ----
class SignaturePanel(LabPanel):
    TITLE = "Lab 14 - Digital signatures"
    SUBTITLE = ("Sign = hash the message, then use the PRIVATE key. Verify = use the PUBLIC key and "
                "compare hashes. Gives integrity and authentication.")
    FIELDS = [("message", "Message", "Pay Bob 50"), ("received", "Received message", "Pay Bob 50")]
    BUTTONS_ = [("Sign message", "sign_message", "primary"), ("Verify received", "verify_message", "secondary")]
    keys, signature = None, None

    def sign_message(self):
        msg = self.text("message")
        self.keys = self.keys or make_signing_keys()
        self.signature = sign(msg, self.keys[1])
        set_entry(self.f["received"], msg)
        return True, ["Message signed with the private key.", f"SHA-256 = {hash_digest(msg)}",
                      f"Signature = {self.signature:x}",
                      "Now change 'Received message' and press Verify."]

    def verify_message(self):
        if self.signature is None:
            raise ValueError("Press 'Sign message' first.")
        ok = verify(self.text("received"), self.signature, self.keys[0])
        return ok, ["Signature VALID - message is authentic and unchanged." if ok else
                    "Signature INVALID - the message was changed."]


# ---- Lab 15 ----
class CertPanel(LabPanel):
    TITLE = "Lab 15 - Public-key certificates"
    SUBTITLE = ("A Certificate Authority (CA) signs a name together with a public key, so others can "
                "trust whose key it is. Simplified demo, not real X.509.")
    FIELDS = [("subject", "Owner name", "Alice")]
    BUTTONS_ = [("Issue certificate", "issue", "primary"), ("Verify certificate", "check", "secondary"),
                ("Attacker swaps public key", "swap_key", "danger"), ("Issue expired one", "expired", "warn")]
    ca, cert = None, None

    def _make(self, days):
        self.ca = self.ca or make_signing_keys()          # CA keys, made once
        owner_public, _ = make_signing_keys()
        self.cert = issue_certificate(self.text("subject"), owner_public, self.ca[1], days)

    def _show(self):
        ok, reason = check_certificate(self.cert, self.ca[0])
        c = self.cert
        return ok, [("VALID: " if ok else "REJECTED: ") + reason,
                    f"Subject    : {c['subject']}", f"Issuer     : {c['issuer']}",
                    f"Valid      : {c['valid_from']}  to  {c['valid_to']}",
                    f"Public key : e={c['public_key'][0]}, n={str(c['public_key'][1])[:40]}...",
                    f"CA signature: {c['signature']:x}"[:90] + "..."]

    def issue(self):
        self._make(365)
        return self._show()

    def expired(self):
        self._make(-1)                                    # end date = yesterday
        return self._show()

    def check(self):
        if self.cert is None:
            raise ValueError("Press 'Issue certificate' first.")
        return self._show()

    def swap_key(self):
        if self.cert is None:
            raise ValueError("Press 'Issue certificate' first.")
        self.cert["public_key"], _ = make_signing_keys()  # attacker's own key
        return self._show()


# --------------------------------- History -------------------------------
class HistoryPanel(BasePanel):
    TITLE = "Session history"
    SUBTITLE = "Every operation of this session: a list of dictionaries (seq, algorithm, operation, input, output, status)."

    def build(self):
        body = make_card(self.body)
        cols = ("seq", "algorithm", "operation", "input", "output", "status")
        wide = {"seq": 50, "algorithm": 110, "operation": 200, "input": 170, "output": 200, "status": 90}
        self.tree = ttk.Treeview(body, columns=cols, show="headings", height=14,
                                 style="Toolkit.Treeview")
        for c in cols:
            self.tree.heading(c, text=c.upper())
            self.tree.column(c, width=wide[c], anchor="w", stretch=c in ("input", "output"))
        self.tree.pack(fill="x")
        self.tree.tag_configure("odd", background="#f8fafc")
        self.tree.tag_configure("bad", foreground="#b91c1c")
        self.empty = caption(body, "")
        self.empty.pack(anchor="w", pady=(8, 0))
        bar = self.actions()
        make_button(bar, "Refresh", self.on_show, "secondary").pack(side="left")
        make_button(bar, "Clear history", self.app.clear_history, "danger").pack(side="left", padx=8)

    @staticmethod
    def _short(text, n=46):
        text = text.replace("\n", " ")
        return text if len(text) <= n else text[:n - 1] + "..."

    def on_show(self):
        self.tree.delete(*self.tree.get_children())
        for i, r in enumerate(history):
            tags = ("odd",) if i % 2 else ()
            if r["status"] == "FAILURE":
                tags += ("bad",)
            self.tree.insert("", "end", values=(r["seq"], r["algorithm"], r["operation"],
                                                self._short(r["input"]), self._short(r["output"]),
                                                r["status"]), tags=tags)
        self.empty.configure(text="" if history else
                             "History is empty. Run an encryption or decryption first.")


# --------------------------------- Compare -------------------------------
class ComparePanel(BasePanel):
    TITLE = "Compare algorithms and security limitations"
    SUBTITLE = "Basic idea and main weakness of every method in this toolkit."

    def build(self):
        for name, info in COMPARISON.items():
            body = make_card(self.body)
            top = tk.Frame(body, bg=CARD)
            top.pack(fill="x")
            tk.Label(top, text=name, bg=CARD, fg=INK, font=(UI, 12, "bold")).pack(side="left")
            make_badge(top, *info["badge"]).pack(side="left", padx=10)
            caption(top, info["type"]).pack(side="left")
            for label, key in (("Basic idea", "idea"), ("Security limitations", "limits")):
                tk.Label(body, text=label, bg=CARD, fg=MUTED, font=(UI, 9, "bold")).pack(
                    anchor="w", pady=(8, 0))
                tk.Label(body, text=info[key], bg=CARD, fg=INK, font=(UI, 10), anchor="w",
                         justify="left", wraplength=760).pack(anchor="w")


# ---------------------------------- Tests --------------------------------
class TestsPanel(BasePanel):
    TITLE = "Test cases"
    SUBTITLE = "Runs the automatic test cases (normal, empty, punctuation, wrong parameter, round trip, tampered AES-GCM, hash, blockchain)."

    def build(self):
        bar = self.actions()
        make_button(bar, "Run all tests", self.run).pack(side="left")
        body = make_card(self.body, "Output")
        self.summary = tk.Label(body, text="", bg=CARD, fg=INK, font=(UI, 10, "bold"))
        self.summary.pack(anchor="w", pady=(0, 6))
        self.out = make_text(body, 18, readonly=True)
        self.out.pack(fill="x")

    def run(self):
        results = run_tests()
        lines = [f"{tid:<4}{'PASS' if ok else 'FAIL'}   {desc}" for tid, desc, ok in results]
        passed = sum(1 for r in results if r[2])
        set_text(self.out, "\n".join(lines))
        kind = "green" if passed == len(results) else "red"
        self.summary.configure(text=f"{passed} / {len(results)} tests passed", fg=BADGES[kind][1])


# ----------------------------------- App ---------------------------------
class App(tk.Tk):
    MENU = [
        ("1", "Caesar encrypt", "caesar_enc"),
        ("2", "Caesar decrypt", "caesar_dec"),
        ("3", "Vigenere / Transposition", "classical"),
        ("4", "XOR stream demonstration", "xor"),
        ("5", "DES encrypt / decrypt", "des"),
        ("6", "AES-GCM encrypt / decrypt", "aes"),
        ("H", "Secure hash (SHA-256)", "hash"),
        ("B", "Blockchain", "chain"),
        ("L9", "Key distribution (DH)", "keys"),
        ("L10", "Cryptographic math", "math"),
        ("L11", "ElGamal encryption", "elgamal"),
        ("L12", "RSA", "rsa"),
        ("L13", "Elliptic curve (ECDH)", "ecc"),
        ("L14", "Digital signatures", "sig"),
        ("L15", "Public-key certificates", "cert"),
        ("7", "View session history", "history"),
        ("8", "Compare algorithms", "compare"),
        ("9", "Clear history", "clear"),
        ("10", "Exit", "exit"),
        ("T", "Run test cases", "tests"),
    ]

    def __init__(self):
        super().__init__()
        self.title("Secure Message Toolkit - CSC232 Information Security")
        self.configure(bg=BG)
        w, h = 1180, 760
        x, y = (self.winfo_screenwidth() - w) // 2, max(0, (self.winfo_screenheight() - h) // 3)
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.minsize(960, 560)

        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Toolkit.Treeview", rowheight=28, font=(UI, 10), background="white",
                        fieldbackground="white", borderwidth=0)
        style.configure("Toolkit.Treeview.Heading", font=(UI, 9, "bold"), background="#e2e8f0",
                        foreground=INK, relief="flat", padding=6)
        style.map("Toolkit.Treeview", background=[("selected", "#dbeafe")],
                  foreground=[("selected", INK)])

        self.sidebar = tk.Frame(self, bg=SIDE, width=270)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)
        self.content = tk.Frame(self, bg=BG)
        self.content.pack(side="right", fill="both", expand=True)

        self.items, self.current_key, self.current = {}, None, None
        self._build_sidebar()
        self.panels = {
            "caesar_enc": CaesarEncryptPanel(self), "caesar_dec": CaesarDecryptPanel(self),
            "classical": ClassicalPanel(self), "xor": XorPanel(self), "des": DesPanel(self),
            "aes": AesPanel(self), "hash": HashPanel(self), "chain": BlockchainPanel(self),
            "history": HistoryPanel(self), "compare": ComparePanel(self),
            "tests": TestsPanel(self),
            "keys": KeyDistPanel(self), "math": MathPanel(self), "elgamal": ElGamalPanel(self),
            "rsa": RsaPanel(self), "ecc": EccPanel(self), "sig": SignaturePanel(self),
            "cert": CertPanel(self),
        }
        self.bind_all("<MouseWheel>", self._wheel)
        self.bind_all("<Button-4>", lambda e: self._scroll(-1, e))
        self.bind_all("<Button-5>", lambda e: self._scroll(1, e))
        self.show("caesar_enc")

    # ---- sidebar ----
    def _build_sidebar(self):
        tk.Label(self.sidebar, text="SECURE MESSAGE", bg=SIDE, fg="white",
                 font=(UI, 14, "bold"), anchor="w").pack(fill="x", padx=20, pady=(24, 0))
        tk.Label(self.sidebar, text="T O O L K I T", bg=SIDE, fg=ACCENT, font=(UI, 10, "bold"),
                 anchor="w").pack(fill="x", padx=20, pady=(0, 2))
        tk.Label(self.sidebar, text="CSC232 Information Security", bg=SIDE, fg="#94a3b8",
                 font=(UI, 9), anchor="w").pack(fill="x", padx=20, pady=(0, 18))
        note = tk.Label(self.sidebar, text="Demo only - no real secrets.", bg=SIDE,
                        fg="#94a3b8", font=(UI, 8), anchor="w")
        note.pack(side="bottom", fill="x", padx=20, pady=8)
        self.menu_scroll = ScrollFrame(self.sidebar, bg=SIDE)
        self.menu_scroll.pack(fill="both", expand=True)
        for num, label, key in self.MENU:
            if key == "tests":
                tk.Frame(self.menu_scroll.inner, bg="#334155", height=1).pack(fill="x", padx=20, pady=8)
            self._add_item(num, label, key)

    def _add_item(self, num, label, key):
        row = tk.Frame(self.menu_scroll.inner, bg=SIDE, cursor="hand2")
        row.pack(fill="x")
        bar = tk.Frame(row, bg=SIDE, width=4)
        bar.pack(side="left", fill="y")
        n = tk.Label(row, text=num, bg=SIDE, fg="#64748b", width=3, font=(UI, 10, "bold"))
        n.pack(side="left")
        t = tk.Label(row, text=label, bg=SIDE, fg="#cbd5e1", anchor="w", font=(UI, 10), pady=4)
        t.pack(side="left", fill="x", expand=True)
        self.items[key] = (row, bar, n, t)
        for w in (row, bar, n, t):
            w.bind("<Button-1>", lambda e, k=key: self.on_menu(k))
            w.bind("<Enter>", lambda e, k=key: self._paint(k, hover=True))
            w.bind("<Leave>", lambda e, k=key: self._paint(k))

    def _paint(self, key, hover=False):
        row, bar, n, t = self.items[key]
        active = key == self.current_key
        bg = SIDE_ACTIVE if active else (SIDE_HOVER if hover else SIDE)
        for w in (row, n, t):
            w.configure(bg=bg)
        bar.configure(bg=ACCENT if active else bg)
        t.configure(fg="white" if active else "#cbd5e1")
        n.configure(fg=ACCENT if active else "#64748b")

    # ---- navigation ----
    def on_menu(self, key):
        if key == "exit":
            self.destroy()
        elif key == "clear":
            self.clear_history()
        else:
            self.show(key)

    def show(self, key):
        if self.current is not None:
            self.current.pack_forget()
        old = self.current_key
        self.current_key = key
        self.current = self.panels[key]
        self.current.pack(fill="both", expand=True)
        self.current.on_show()
        for k in (old, key):
            if k in self.items:
                self._paint(k)

    def clear_history(self):
        if not history:
            messagebox.showinfo("Clear history", "The history is already empty.")
        elif messagebox.askyesno("Clear history", f"Delete all {len(history)} history records?"):
            history.clear()
        self.show("history")

    # ---- mouse wheel scrolling of the visible panel ----
    def _wheel(self, event):
        self._scroll(int(-event.delta / 120) or (-1 if event.delta > 0 else 1), event)

    def _scroll(self, units, event):
        if isinstance(event.widget, (tk.Text, ttk.Treeview)):
            return
        sf = getattr(self.current, "scroll", None)
        if str(event.widget).startswith(str(self.sidebar)):     # mouse is over the menu
            sf = self.menu_scroll
        if sf is not None:
            sf.canvas.yview_scroll(units, "units")


def main():
    try:                                    # sharper text on Windows high-DPI screens
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    App().mainloop()


if __name__ == "__main__":
    if "--test" in sys.argv:
        res = run_tests()
        for tid, desc, ok in res:
            print(f" {tid:<4}{'PASS' if ok else 'FAIL'}  {desc}")
        print(f"\n Passed {sum(1 for r in res if r[2])} / {len(res)} tests")
        sys.exit(0 if all(r[2] for r in res) else 1)
    main()
