from Crypto.Cipher import AES
from concurrent.futures import ThreadPoolExecutor
import hashlib
import itertools
import json
import math
import base64
import os
import struct
import binascii
import random
import secrets
import sys

# Python3 compatibility
if sys.version_info < (3, ):

    def makebyte(x):
        return x

    def makestring(x):
        return x
else:
    import codecs

    def makebyte(x):
        return codecs.latin_1_encode(x)[0]

    def makestring(x):
        return codecs.latin_1_decode(x)[0]


def aes_cbc_encrypt(data, key):
    aes_cipher = AES.new(key, AES.MODE_CBC, makebyte('\0' * 16))
    return aes_cipher.encrypt(data)


def aes_cbc_decrypt(data, key):
    aes_cipher = AES.new(key, AES.MODE_CBC, makebyte('\0' * 16))
    return aes_cipher.decrypt(data)


def aes_cbc_encrypt_a32(data, key):
    return str_to_a32(aes_cbc_encrypt(a32_to_str(data), a32_to_str(key)))


def aes_cbc_decrypt_a32(data, key):
    return str_to_a32(aes_cbc_decrypt(a32_to_str(data), a32_to_str(key)))


def stringhash(str, aeskey):
    s32 = str_to_a32(str)
    h32 = [0, 0, 0, 0]
    for i in range(len(s32)):
        h32[i % 4] ^= s32[i]
    for r in range(0x4000):
        h32 = aes_cbc_encrypt_a32(h32, aeskey)
    return a32_to_base64((h32[0], h32[2]))


def password_to_a32(password):
    """
    Password of a v1 account as 32 bit integers, the way Mega's web client
    does it: one byte per UTF-16 unit, larger units overlap the byte before
    """
    data = password.encode('utf-16-be')
    units = struct.unpack(f'>{len(data) // 2}H', data)
    result = [0] * math.ceil(len(units) / 4)
    for i, unit in enumerate(units):
        result[i // 4] |= unit << (24 - i % 4 * 8) & 0xFFFFFFFF
    return tuple(result)


def prepare_key(arr):
    pkey = [0x93C467E3, 0x7DB0C7A4, 0xD1BE3F81, 0x0152CB56]
    for r in range(0x10000):
        for j in range(0, len(arr), 4):
            key = [0, 0, 0, 0]
            for i in range(4):
                if i + j < len(arr):
                    key[i] = arr[i + j]
            pkey = aes_cbc_encrypt_a32(pkey, key)
    return pkey


def encrypt_key(a, key):
    return sum((aes_cbc_encrypt_a32(a[i:i + 4], key)
                for i in range(0, len(a), 4)), ())


def decrypt_key(a, key):
    return sum((aes_cbc_decrypt_a32(a[i:i + 4], key)
                for i in range(0, len(a), 4)), ())


def encrypt_attr(attr, key):
    attr = makebyte('MEGA' + json.dumps(attr))
    if len(attr) % 16:
        attr += b'\0' * (16 - len(attr) % 16)
    return aes_cbc_encrypt(attr, a32_to_str(key))


def decrypt_attr(attr, key):
    attr = aes_cbc_decrypt(attr, a32_to_str(key)).rstrip(b'\0')
    if not attr.startswith(b'MEGA{"'):
        return False
    return json.loads(attr[4:].decode(errors='replace'))


def a32_to_str(a):
    return struct.pack('>%dI' % len(a), *a)


def str_to_a32(b):
    if isinstance(b, str):
        b = makebyte(b)
    if len(b) % 4:
        # pad to multiple of 4
        b += b'\0' * (4 - len(b) % 4)
    return struct.unpack('>%dI' % (len(b) / 4), b)


def mpi_to_int(s):
    """
    A Multi-precision integer is encoded as a series of bytes in big-endian
    order. The first two bytes are a header which tell the number of bits in
    the integer. The rest of the bytes are the integer.
    """
    return int(binascii.hexlify(s[2:]), 16)


def extended_gcd(a, b):
    if a == 0:
        return (b, 0, 1)
    else:
        g, y, x = extended_gcd(b % a, a)
        return (g, x - (b // a) * y, y)


def modular_inverse(a, m):
    g, x, y = extended_gcd(a, m)
    if g != 1:
        raise Exception('modular inverse does not exist')
    else:
        return x % m


def base64_url_decode(data):
    data += '=='[(2 - len(data) * 3) % 4:]
    for search, replace in (('-', '+'), ('_', '/'), (',', '')):
        data = data.replace(search, replace)
    return base64.b64decode(data)


def base64_to_a32(s):
    return str_to_a32(base64_url_decode(s))


def base64_url_encode(data):
    data = base64.b64encode(data)
    data = makestring(data)
    for search, replace in (('+', '-'), ('/', '_'), ('=', '')):
        data = data.replace(search, replace)
    return data


def a32_to_base64(a):
    return base64_url_encode(a32_to_str(a))


def get_chunks(size):
    p = 0
    s = 0x20000
    while p + s < size:
        yield (p, s)
        p += s
        if s < 0x100000:
            s += 0x20000
    yield (p, size - p)


def chunk_mac(chunk, key, iv):
    """
    CBC-MAC of one file chunk, zero padded to the AES block size
    """
    if len(chunk) % 16:
        chunk += b'\0' * (16 - len(chunk) % 16)
    return AES.new(key, AES.MODE_CBC, iv).encrypt(chunk)[-16:]


def solve_hashcash(challenge):
    """
    Solve the proof of work Mega sends in the X-Hashcash header on login.

    Finds a 4 byte prefix for which the SHA-256 of prefix + repeated token
    starts with a number no higher than the limit set by the server.
    """
    _, easiness, _, token = challenge.split(':')
    easiness = int(easiness)
    limit = (((easiness & 63) << 1) + 1) << ((easiness >> 6) * 7 + 3)
    body = base64_url_decode(token) * 262144

    def is_solution(nonce):
        digest = hashlib.sha256(struct.pack('>I', nonce))
        digest.update(body)
        return struct.unpack('>I', digest.digest()[:4])[0] <= limit

    # hashlib releases the GIL, so threads do run in parallel here
    workers = min(os.cpu_count() or 1, 8)
    with ThreadPoolExecutor(workers) as pool:
        for start in itertools.count(0, workers):
            nonces = range(start, start + workers)
            for nonce, solved in zip(nonces, pool.map(is_solution, nonces)):
                if solved:
                    prefix = base64_url_encode(struct.pack('>I', nonce))
                    return f'1:{token}:{prefix}'


def random_a32(length):
    """
    Random 32 bit integers, safe to use as an encryption key
    """
    return str_to_a32(secrets.token_bytes(length * 4))


def unpack_file_key(file_key):
    """
    Split the key of a file in its AES key, IV and meta MAC
    """
    key = (file_key[0] ^ file_key[4], file_key[1] ^ file_key[5],
           file_key[2] ^ file_key[6], file_key[3] ^ file_key[7])
    return key, file_key[4:6] + (0, 0), file_key[6:8]


def make_id(length):
    text = ''
    possible = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    for i in range(length):
        text += random.choice(possible)
    return text
