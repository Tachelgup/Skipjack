import argparse
import os
import random
import secrets
import time
from pathlib import Path

F_HEX = """
a3 d7 09 83 f8 48 f6 f4 b3 21 15 78 99 b1 af f9
e7 2d 4d 8a ce 4c ca 2e 52 95 d9 1e 4e 38 44 28
0a df 02 a0 17 f1 60 68 12 b7 7a c3 e9 fa 3d 53
96 84 6b ba f2 63 9a 19 7c ae e5 f5 f7 16 6a a2
39 b6 7b 0f c1 93 81 1b ee b4 1a ea d0 91 2f b8
55 b9 da 85 3f 41 bf e0 5a 58 80 5f 66 0b d8 90
35 d5 c0 a7 33 06 65 69 45 00 94 56 6d 98 9b 76
97 fc b2 c2 b0 fe db 20 e1 eb d6 e4 dd 47 4a 1d
42 ed 9e 6e 49 3c cd 43 27 d2 07 d4 de c7 67 18
89 cb 30 1f 8d c6 8f aa c8 74 dc c9 5d 5c 31 a4
70 88 61 2c 9f 0d 2b 87 50 82 54 64 26 7d 03 40
34 4b 1c 73 d1 c4 fd 3b cc fb 7f ab e6 3e 5b a5
ad 04 23 9c 14 51 22 f0 29 79 71 7e ff 8c 0e e2
0c ef bc 72 75 6f 37 a1 ec d3 8e 62 8b 86 10 e8
08 77 11 be 92 4f 24 c5 32 36 9d cf f3 a6 bb ac
5e 6c a9 13 57 25 b5 e3 bd a8 3a 01 05 59 2a 46
"""
F = bytes.fromhex(F_HEX)
assert len(F) == 256
BLOCK, KEY_SIZE, TAG_SIZE = 8, 10, 8
MAGIC = b'SJK1\x00'  # 5 байт


def schedule(round_index, key):
    """Четыре байта ключа для G на шаге round_index (0..31)."""
    return [key[(4 * round_index + j) % KEY_SIZE] for j in range(4)]


def g(word, key, round_index):
    a, b = word >> 8, word & 255
    for k in schedule(round_index, key):
        a, b = b, F[b ^ k] ^ a
    return (a << 8) | b


def g_inverse(word, key, round_index):
    a, b = word >> 8, word & 255
    for k in reversed(schedule(round_index, key)):
        a, b = b ^ F[a ^ k], a
    return (a << 8) | b


def words(block):
    return [int.from_bytes(block[i:i+2], 'big') for i in range(0, BLOCK, 2)]


def join_words(values):
    return b''.join(v.to_bytes(2, 'big') for v in values)


def check(block, key):
    if len(block) != BLOCK or len(key) != KEY_SIZE:
        raise ValueError('Ожидаются 8 байт блока и 10 байт ключа Skipjack')


def encrypt_block(block, key):
    check(block, key)
    w1, w2, w3, w4 = words(block)
    for r in range(32):
        v, counter = g(w1, key, r), r + 1
        if r % 16 < 8:  # Rule A
            w1, w2, w3, w4 = v ^ w4 ^ counter, v, w2, w3
        else:  # Rule B
            w1, w2, w3, w4 = w4, v, w1 ^ w2 ^ counter, w3
    return join_words((w1, w2, w3, w4))


def decrypt_block(block, key):
    check(block, key)
    w1, w2, w3, w4 = words(block)
    for r in reversed(range(32)):
        old_w1, counter = g_inverse(w2, key, r), r + 1
        if r % 16 < 8:  # Rule A inverse
            w1, w2, w3, w4 = old_w1, w3, w4, w1 ^ w2 ^ counter
        else:  # Rule B inverse
            w1, w2, w3, w4 = old_w1, old_w1 ^ w3 ^ counter, w4, w1
    return join_words((w1, w2, w3, w4))


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def pkcs7_pad(data):
    n = BLOCK - len(data) % BLOCK
    return data + bytes([n]) * n


def pkcs7_unpad(data):
    if not data or len(data) % BLOCK:
        raise ValueError('Некорректная длина данных PKCS#7')
    n = data[-1]
    if not 1 <= n <= BLOCK or data[-n:] != bytes([n]) * n:
        raise ValueError('Неверное дополнение PKCS#7')
    return data[:-n]


def cbc_encrypt(data, key, iv):
    if len(iv) != BLOCK:
        raise ValueError('IV должен быть 8 байт')
    previous, out = iv, bytearray()
    padded = pkcs7_pad(data)
    for off in range(0, len(padded), BLOCK):
        previous = encrypt_block(xor(padded[off:off+BLOCK], previous), key)
        out.extend(previous)
    return bytes(out)


def cbc_decrypt(data, key, iv):
    if not data or len(data) % BLOCK or len(iv) != BLOCK:
        raise ValueError('Неверный размер CBC-данных')
    previous, out = iv, bytearray()
    for off in range(0, len(data), BLOCK):
        part = data[off:off+BLOCK]
        out.extend(xor(decrypt_block(part, key), previous))
        previous = part
    return pkcs7_unpad(bytes(out))


def md_pad(message):
    size_bits = len(message) * 8
    if size_bits >= 1 << 64:
        raise ValueError('Сообщение слишком длинное')
    padded = message + b'\x80'
    padded += b'\x00' * ((-len(padded) - 8) % KEY_SIZE)
    return padded + size_bits.to_bytes(8, 'big')


def dm_hash(data):
    """Учебная 64-битная хеш-функция на схеме Дэвиса–Мейера."""
    state = bytes.fromhex('0123456789abcdef')
    padded = md_pad(data)
    for off in range(0, len(padded), KEY_SIZE):
        message_key = padded[off:off+KEY_SIZE]
        state = xor(encrypt_block(state, message_key), state)
    return state


def dm_hmac(key, data):
    """Учебная keyed-конструкция HMAC над dm_hash (10-байтный блок)."""
    if len(key) != KEY_SIZE:
        raise ValueError('Ключ MAC должен быть 10 байт')
    ipad = bytes([0x36]) * KEY_SIZE
    opad = bytes([0x5C]) * KEY_SIZE
    return dm_hash(xor(key, opad) + dm_hash(xor(key, ipad) + data))


def encrypt_bytes(plaintext, combined_key, iv=None):
    if len(combined_key) != 2 * KEY_SIZE:
        raise ValueError('Нужны два независимых ключа по 10 байт (всего 20 байт)')
    enc_key, mac_key = combined_key[:KEY_SIZE], combined_key[KEY_SIZE:]
    iv = os.urandom(BLOCK) if iv is None else iv
    packet = MAGIC + iv + cbc_encrypt(plaintext, enc_key, iv)
    return packet + dm_hmac(mac_key, packet)


def decrypt_bytes(packet, combined_key):
    if len(combined_key) != 2 * KEY_SIZE:
        raise ValueError('Неверный размер ключей')
    if len(packet) < len(MAGIC) + BLOCK + BLOCK + TAG_SIZE or packet[:len(MAGIC)] != MAGIC:
        raise ValueError('Неверный заголовок или размер файла')
    enc_key, mac_key = combined_key[:KEY_SIZE], combined_key[KEY_SIZE:]
    body, tag = packet[:-TAG_SIZE], packet[-TAG_SIZE:]
    expected = dm_hmac(mac_key, body)
    if not secrets.compare_digest(tag, expected):
        raise ValueError('Нарушена целостность: MAC не совпадает')
    iv = body[len(MAGIC):len(MAGIC)+BLOCK]
    ciphertext = body[len(MAGIC)+BLOCK:]
    return cbc_decrypt(ciphertext, enc_key, iv)


def avalanche(plain, key):
    baseline = encrypt_block(plain, key)
    alt_plain = bytearray(plain)
    alt_plain[0] ^= 0x01
    alt_key = bytearray(key)
    alt_key[0] ^= 0x01
    def changed(v):
        return (int.from_bytes(baseline, 'big') ^ int.from_bytes(v, 'big')).bit_count()
    a = changed(encrypt_block(bytes(alt_plain), key))
    b = changed(encrypt_block(plain, bytes(alt_key)))
    return a, b


def selftest():
    key = bytes.fromhex('00998877665544332211')
    plain = bytes.fromhex('33221100ddccbbaa')
    expected = bytes.fromhex('2587cae27a12d300')
    got = encrypt_block(plain, key)
    assert got == expected and decrypt_block(got, key) == plain
    print('Официальный вектор: ', 'OK', 'ожидаемый =', expected.hex(), 'полученный =', got.hex())
    a, b = avalanche(plain, key)
    print(f'Лавинный эффект (1 бит текста): {a}/64 = {a/64*100:.2f}%')
    print(f'Лавинный эффект (1 бит ключа):  {b}/64 = {b/64*100:.2f}%')
    rng = random.Random(2026)
    count_text = count_key = 0
    for _ in range(100):
        pt = rng.randbytes(BLOCK)
        k = rng.randbytes(KEY_SIZE)
        x, y = avalanche(pt, k)
        count_text += x
        count_key += y
    print(f'Среднее 100 пар / текст: {count_text / 100:.2f}/64 = {count_text / 64:.2f}%')
    print(f'Среднее 100 пар / ключ:  {count_key / 100:.2f}/64 = {count_key / 64:.2f}%')
    master = bytes.fromhex('00112233445566778899aabbccddeeff00112233')
    tests = [b'', b'Hi Skipjack!', bytes(range(256)), rng.randbytes(1024), b'Z' * 8192]
    start = time.perf_counter()
    for sample in tests:
        packed = encrypt_bytes(sample, master)
        restored = decrypt_bytes(packed, master)
        assert restored == sample
    elapsed = time.perf_counter() - start
    print('CBC + PKCS#7 + DM-HMAC: OK (5 наборов, 0..8192 байт)')
    print(f'Время для 5 наборов: {elapsed:.3f} с')
    packet = bytearray(encrypt_bytes(b'tamper detection demo', master))
    packet[len(MAGIC) + BLOCK + 2] ^= 1
    try:
        decrypt_bytes(bytes(packet), master)
    except ValueError as exc:
        print('Изменение 1 байта: ОБНАРУЖЕНО —', exc)
    else:
        raise AssertionError('Ошибка: изменение не обнаружено')
    print('Все тесты успешно пройдены')


def main():
    p = argparse.ArgumentParser(description='Учебный Skipjack CBC + DM-HMAC')
    p.add_argument('action', choices=['selftest', 'encrypt', 'decrypt'])
    p.add_argument('source', nargs='?')
    p.add_argument('target', nargs='?')
    p.add_argument('--key', help='40 шестнадцатеричных символов (20 байт)')
    args = p.parse_args()
    if args.action == 'selftest':
        selftest()
        return
    if not all([args.source, args.target, args.key]):
        p.error('Для файлов укажите source, target и --key')
    try:
        combined_key = bytes.fromhex(args.key)
    except ValueError:
        p.error('--key должен быть шестнадцатеричной строкой')
    data = Path(args.source).read_bytes()
    result = (encrypt_bytes(data, combined_key) if args.action == 'encrypt'
              else decrypt_bytes(data, combined_key))
    Path(args.target).write_bytes(result)
    print(f'{args.action}: {args.source} -> {args.target}; {len(data)} -> {len(result)} байт')


if __name__ == '__main__':
    main()
