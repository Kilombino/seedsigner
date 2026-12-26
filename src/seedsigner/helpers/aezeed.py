"""
Decode an LND "aezeed" cipher seed mnemonic (24 words) into the 16 bytes of
entropy LND uses as its BIP32 master seed.

Pure Python, standard library only (hashlib.scrypt, hashlib.blake2b).

Format (lnd/aezeed, CipherSeedVersion 0), 33 bytes = 24 words x 11 bits:
    version(1) || aez ciphertext(23) || salt(5) || crc32c(4)
The ciphertext is AEZ v5 over 19 bytes
    internal version(1) || birthday(2, days since genesis) || entropy(16)
with tau = 4 bytes, no nonce, AD = version || salt, and a key from
scrypt(passphrase or "aezeed", salt, N=32768, r=8, p=1, 32 bytes).

Only the short-message branch of AEZ ("AEZ-tiny", under 32 bytes) is built,
which is all aezeed needs.
"""
import hashlib

BLOCK = 16
DEFAULT_PASSPHRASE = b"aezeed"
NUM_WORDS = 24


class AezeedError(Exception):
    pass


class AezeedChecksumError(AezeedError):
    pass


class AezeedPassphraseError(AezeedError):
    pass


# ---- AES round function (tables built from the S-box) -----------------------

def _build_tables():
    sbox = [0] * 256
    p = q = 1
    while True:
        # multiply p by 3
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        # divide q by 3
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    te0 = []
    for s in sbox:
        s2 = ((s << 1) ^ (0x1B if s & 0x80 else 0)) & 0xFF
        s3 = s2 ^ s
        te0.append((s2 << 24) | (s << 16) | (s << 8) | s3)
    ror = lambda w, n: ((w >> n) | (w << (32 - n))) & 0xFFFFFFFF
    return te0, [ror(w, 8) for w in te0], [ror(w, 16) for w in te0], [ror(w, 24) for w in te0]


_TE0, _TE1, _TE2, _TE3 = _build_tables()


def _rounds(block: bytes, keys) -> bytes:
    """AES rounds with MixColumns in every round and no initial key addition."""
    s0 = int.from_bytes(block[0:4], "big")
    s1 = int.from_bytes(block[4:8], "big")
    s2 = int.from_bytes(block[8:12], "big")
    s3 = int.from_bytes(block[12:16], "big")
    for r in range(len(keys) // 4):
        k = keys[4 * r:4 * r + 4]
        t0 = _TE0[s0 >> 24] ^ _TE1[(s1 >> 16) & 255] ^ _TE2[(s2 >> 8) & 255] ^ _TE3[s3 & 255] ^ k[0]
        t1 = _TE0[s1 >> 24] ^ _TE1[(s2 >> 16) & 255] ^ _TE2[(s3 >> 8) & 255] ^ _TE3[s0 & 255] ^ k[1]
        t2 = _TE0[s2 >> 24] ^ _TE1[(s3 >> 16) & 255] ^ _TE2[(s0 >> 8) & 255] ^ _TE3[s1 & 255] ^ k[2]
        t3 = _TE0[s3 >> 24] ^ _TE1[(s0 >> 16) & 255] ^ _TE2[(s1 >> 8) & 255] ^ _TE3[s2 & 255] ^ k[3]
        s0, s1, s2, s3 = t0, t1, t2, t3
    return b"".join(x.to_bytes(4, "big") for x in (s0, s1, s2, s3))


def _xor(*blocks) -> bytes:
    out = bytearray(BLOCK)
    for b in blocks:
        for i in range(BLOCK):
            out[i] ^= b[i]
    return bytes(out)


def _double(p: bytes) -> bytes:
    n = int.from_bytes(p, "big") << 1
    if n >> 128:
        n = (n & ((1 << 128) - 1)) ^ 135
    return n.to_bytes(16, "big")


def _mult(x: int, src: bytes) -> bytes:
    t, r = src, bytes(BLOCK)
    while x:
        if x & 1:
            r = _xor(r, t)
        t = _double(t)
        x >>= 1
    return r


_ZERO = bytes(BLOCK)


class _State:
    def __init__(self, key: bytes):
        ek = key if len(key) == 48 else hashlib.blake2b(key, digest_size=48).digest()
        self.I = [ek[0:16]]
        self.I.append(_double(self.I[0]))
        self.J = [ek[16:32]]
        self.J.append(_double(self.J[0]))
        self.J.append(_double(self.J[1]))
        L = [_ZERO, ek[32:48]]
        L.append(_double(L[1]))
        L.append(_xor(L[2], L[1]))
        L.append(_double(L[2]))
        L.append(_xor(L[4], L[1]))
        L.append(_double(L[3]))
        L.append(_xor(L[6], L[1]))
        self.L = L
        w = [int.from_bytes(ek[4 * i:4 * i + 4], "big") for i in range(12)]
        iK, jK, lK = w[0:4], w[4:8], w[8:12]
        self.k4 = jK + iK + lK + [0, 0, 0, 0]
        self.k10 = w + w + w + iK

    def aes4(self, j, i, l, src):
        return _rounds(_xor(j, i, l, src), self.k4)

    def aes10(self, l, src):
        return _rounds(_xor(src, l), self.k10)

    def hash(self, nonce: bytes, ad, tau_bits: int) -> bytes:
        buf = bytes(12) + tau_bits.to_bytes(4, "big")
        total = self.aes4(_xor(self.J[0], self.J[1]), self.I[1], self.L[1], buf)
        for k, p in enumerate([nonce] + list(ad)):
            # the nonce is hashed under 4J, AD string k under (5+k)J
            J = self.J[2] if k == 0 else _mult(4 + k, self.J[0])
            I = self.I[1]
            empty = len(p) == 0
            i = 1
            while len(p) >= BLOCK:
                total = _xor(total, self.aes4(J, I, self.L[i % 8], p[:BLOCK]))
                p = p[BLOCK:]
                if i % 8 == 0:
                    I = _double(I)
                i += 1
            if p or empty:
                pad = p + b"\x80" + bytes(BLOCK - len(p) - 1)
                total = _xor(total, self.aes4(J, self.I[0], self.L[0], pad))
        return total

    def prf(self, delta: bytes, tau: int) -> bytes:
        out = b""
        ctr = 0
        while len(out) < tau:
            out += self.aes10(self.L[3], _xor(delta, ctr.to_bytes(16, "big")))
            ctr += 1
        return out[:tau]

    def tiny(self, delta: bytes, data: bytes, d: int) -> bytes:
        n = len(data)
        if n == 1:
            rounds, i = 24, 7
        elif n == 2:
            rounds, i = 16, 7
        elif n < 16:
            rounds, i = 10, 7
        else:
            rounds, i = 8, 6
        half = (n + 1) // 2
        L = bytearray(BLOCK)
        R = bytearray(BLOCK)
        L[:half] = data[:half]
        R[:half] = data[n // 2:n // 2 + half]
        mask, pad = 0x00, 0x80
        if n & 1:
            for k in range(n // 2):
                R[k] = ((R[k] << 4) | (R[k + 1] >> 4)) & 0xFF
            R[n // 2] = (R[n // 2] << 4) & 0xFF
            pad, mask = 0x08, 0xF0
        j, step = 0, 1
        if d:
            if n < 16:
                buf = bytearray(BLOCK)
                buf[:n] = data
                buf[0] |= 0x80
                tmp = self.aes4(_ZERO, self.I[1], self.L[3], _xor(delta, buf))
                L[0] ^= tmp[0] & 0x80
            j, step = rounds - 1, -1
        for _ in range(rounds // 2):
            buf = bytearray(BLOCK)
            buf[:half] = R[:half]
            buf[n // 2] = (buf[n // 2] & mask) | pad
            buf = bytearray(_xor(buf, delta))
            buf[15] ^= j & 0xFF
            L = bytearray(_xor(L, self.aes4(_ZERO, self.I[1], self.L[i], buf)))
            buf = bytearray(BLOCK)
            buf[:half] = L[:half]
            buf[n // 2] = (buf[n // 2] & mask) | pad
            buf = bytearray(_xor(buf, delta))
            buf[15] ^= (j + step) & 0xFF
            R = bytearray(_xor(R, self.aes4(_ZERO, self.I[1], self.L[i], buf)))
            j += 2 * step
        buf = bytearray(2 * BLOCK)
        buf[:n // 2] = R[:n // 2]
        buf[n // 2:n // 2 + half] = L[:half]
        if n & 1:
            for k in range(n - 1, n // 2, -1):
                buf[k] = ((buf[k] >> 4) | (buf[k - 1] << 4)) & 0xFF
            buf[n // 2] = (L[0] >> 4) | (R[n // 2] & 0xF0)
        out = bytearray(buf[:n])
        if n < 16 and not d:
            b2 = bytearray(BLOCK)
            b2[:n] = buf[:n]
            b2[0] |= 0x80
            tmp = self.aes4(_ZERO, self.I[1], self.L[3], _xor(delta, b2))
            out[0] ^= tmp[0] & 0x80
        return bytes(out)


def aez_encrypt(key: bytes, nonce: bytes, ad, tau: int, plaintext: bytes) -> bytes:
    st = _State(key)
    delta = st.hash(nonce or b"", ad, tau * 8)
    if not plaintext:
        return st.prf(delta, tau)
    x = plaintext + bytes(tau)
    if len(x) >= 32:
        raise AezeedError("AEZ-core (32 bytes or more) is not implemented")
    return st.tiny(delta, x, 0)


def aez_decrypt(key: bytes, nonce: bytes, ad, tau: int, ciphertext: bytes):
    """Returns the plaintext, or None if authentication fails."""
    if len(ciphertext) < tau:
        return None
    st = _State(key)
    delta = st.hash(nonce or b"", ad, tau * 8)
    if len(ciphertext) == tau:
        return b"" if st.prf(delta, tau) == ciphertext else None
    if len(ciphertext) >= 32:
        raise AezeedError("AEZ-core (32 bytes or more) is not implemented")
    x = st.tiny(delta, ciphertext, 1)
    if any(x[len(x) - tau:]):
        return None
    return x[:len(x) - tau]


# ---- CRC-32C (Castagnoli) ----------------------------------------------------

def _crc32c_table():
    t = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        t.append(c)
    return t


_CRC = _crc32c_table()


def crc32c(data: bytes) -> int:
    c = 0xFFFFFFFF
    for b in data:
        c = _CRC[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


# ---- aezeed ------------------------------------------------------------------

def mnemonic_to_bytes(words, wordlist) -> bytes:
    if len(words) != NUM_WORDS:
        raise AezeedError("an aezeed mnemonic has 24 words")
    index = {w: i for i, w in enumerate(wordlist)}
    n = 0
    for w in words:
        if w not in index:
            raise AezeedError("word not in the wordlist: %s" % w)
        n = (n << 11) | index[w]
    return n.to_bytes(33, "big")


def bytes_to_mnemonic(raw: bytes, wordlist):
    n = int.from_bytes(raw, "big")
    return [wordlist[(n >> (11 * (23 - i))) & 0x7FF] for i in range(24)]


SCRYPT_N = 32768  # lnd's own unit tests lower this to 16; real seeds always use 32768


def _key(passphrase: bytes, salt: bytes, n: int = SCRYPT_N) -> bytes:
    if not hasattr(hashlib, "scrypt"):
        raise AezeedError("this Python has no hashlib.scrypt (needs OpenSSL 1.1+)")
    return hashlib.scrypt(passphrase or DEFAULT_PASSPHRASE, salt=salt, n=n, r=8, p=1,
                          maxmem=64 * 1024 * 1024, dklen=32)


def decode(words, wordlist, passphrase: bytes = b"", scrypt_n: int = SCRYPT_N):
    """
    Returns (entropy: 16 bytes, birthday_days: int, internal_version: int).
    Raises AezeedChecksumError for a mistyped mnemonic and
    AezeedPassphraseError for a wrong passphrase.
    """
    raw = mnemonic_to_bytes(words, wordlist)
    if raw[0] != 0:
        raise AezeedError("unknown aezeed version %d" % raw[0])
    if crc32c(raw[:29]) != int.from_bytes(raw[29:], "big"):
        raise AezeedChecksumError("checksum mismatch: not an aezeed mnemonic, or a word is wrong")
    salt = raw[24:29]
    plain = aez_decrypt(_key(passphrase, salt, scrypt_n), b"", [raw[0:1] + salt], 4, raw[1:24])
    if plain is None:
        raise AezeedPassphraseError("wrong passphrase")
    return plain[3:19], int.from_bytes(plain[1:3], "big"), plain[0]


def encode(entropy: bytes, salt: bytes, wordlist, passphrase: bytes = b"", birthday_days: int = 0,
           internal_version: int = 0, scrypt_n: int = SCRYPT_N):
    """The inverse of decode(); used by the tests."""
    plain = bytes([internal_version]) + birthday_days.to_bytes(2, "big") + entropy
    ct = aez_encrypt(_key(passphrase, salt, scrypt_n), b"", [b"\x00" + salt], 4, plain)
    body = b"\x00" + ct + salt
    return bytes_to_mnemonic(body + crc32c(body).to_bytes(4, "big"), wordlist)
