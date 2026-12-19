"""Host tests for the pure crypto, vault and migration code in k210_main.py.

Run with normal Python 3 on a laptop. The robot hardware modules are optional
when importing k210_main.py; only the pure-Python parts are exercised here.
"""
import hashlib
import hmac
import importlib
import json
import os
import random
import shutil
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
kv = importlib.import_module("k210_main")

CHECKS = 0


def check(condition, message):
    global CHECKS
    CHECKS += 1
    if not condition:
        raise AssertionError("FAILED: " + message + " (check %d)" % CHECKS)


def random_feature(rng):
    return [rng.uniform(-1.0, 1.0) for _ in range(kv.FEATURE_DIM)]


def read_text(path):
    with open(path, "r") as f:
        return f.read()


# ---------------------------------------------------------------------------
# 1. SHA-256 against hashlib, including fixed vectors
# ---------------------------------------------------------------------------
fixed_messages = [
    b"",
    b"abc",
    b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    b"ProjectRobot2",
    bytes(range(64)),
    b"\x00" * 55,
    b"\x00" * 56,
    b"\x00" * 63,
]
for i, message in enumerate(fixed_messages):
    expected = hashlib.sha256(message).hexdigest()
    actual = kv.sha256(message).hex()
    check(actual == expected, "SHA-256 fixed vector %d" % i)
    check(kv.sha256(message) == kv.sha256(bytes(bytearray(message))),
          "SHA-256 deterministic result %d" % i)

# Known SHA-256 values, independent of the host library at run time.
check(kv.sha256(b"abc").hex() ==
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
      "SHA-256 known digest for abc")
check(kv.sha256(b"").hex() ==
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "SHA-256 known digest for the empty string")

# ---------------------------------------------------------------------------
# 2. HMAC-SHA256 against hashlib and 200 random cases
# ---------------------------------------------------------------------------
fixed_keys = [
    b"",
    b"key",
    b"ProjectRobot2-key",
    bytes(range(16)),
    b"k" * 63,
    b"k" * 64,
    b"k" * 65,
    b"\xff" * 16,
]
fixed_payloads = [
    b"", b"abc", b"person|" + b"\x00" * 16, b"nonce+ciphertext",
    bytes(range(200)), b"x" * 511, b"x" * 512, b"\xaa" * 513,
]
for i in range(8):
    actual = kv.hmac_sha256(fixed_keys[i], fixed_payloads[i])
    expected = hmac.new(fixed_keys[i], fixed_payloads[i], hashlib.sha256).digest()
    check(actual == expected, "HMAC fixed vector %d" % i)

rng = random.Random(20261218)
for i in range(200):
    key = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 100)))
    payload = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 600)))
    actual = kv.hmac_sha256(key, payload)
    expected = hmac.new(key, payload, hashlib.sha256).digest()
    check(actual == expected, "random HMAC case %d" % i)

# ---------------------------------------------------------------------------
# 3. Keystream and record sealing
# ---------------------------------------------------------------------------
key = b"0123456789abcdef"
nonce = b"abcdefghijklmnop"
ks1 = kv.keystream(key, nonce, 128 * 4)
ks2 = kv.keystream(key, nonce, 128 * 4)
check(len(ks1) == 512, "keystream length")
check(ks1 == ks2, "keystream deterministic")
check(kv.keystream(key, bytes(16), 512) != ks1, "different nonce changes keystream")
check(kv.keystream(key + b"x", nonce, 512) != ks1, "different key changes keystream")

feature1 = random_feature(rng)
line1 = kv.seal_record(key, feature1, 1, nonce=nonce)
fields = line1.split(",")
check(len(fields) == 6, "sealed record has six fields")
check(fields[0] == "v1", "record version is v1")
check(fields[1] == "01", "record digit is two digits")
check(len(fields[2]) == 16, "tag is 8 bytes in hex")
check(len(fields[3]) == 32, "nonce is 16 bytes in hex")
check(len(fields[4]) == 1024, "ciphertext is 512 bytes in hex")
check(len(fields[5]) == 16, "MAC is 8 bytes in hex")
digit, opened = kv.open_record(key, line1)
check(digit == 1, "opened digit")
check(len(opened) == 128, "opened feature length")
for a, b in zip(feature1, opened):
    check(abs(a - b) < 1e-6, "float round trip")

# ---------------------------------------------------------------------------
# 4. Rejection paths
# ---------------------------------------------------------------------------
tampered_fields = list(fields)
# flip one hex character in the ciphertext
ch = tampered_fields[4][0]
tampered_fields[4] = ("0" if ch != "0" else "1") + tampered_fields[4][1:]
tampered = ",".join(tampered_fields)
try:
    kv.open_record(key, tampered)
    check(False, "tampered ciphertext must raise")
except ValueError as exc:
    check("MAC" in str(exc), "tampered ciphertext rejected by MAC")

wrong_key = b"fedcba9876543210"
try:
    kv.open_record(wrong_key, line1)
    check(False, "wrong key must raise")
except ValueError as exc:
    check("MAC" in str(exc), "wrong key rejected by MAC")

try:
    kv.open_record(key, "v1,01,00,00,00,00")
    check(False, "short record fields must raise")
except ValueError:
    check(True, "short record rejected")

# ---------------------------------------------------------------------------
# 5. Vault lifecycle in a temporary directory
# ---------------------------------------------------------------------------
tmpdir = tempfile.mkdtemp(prefix="pr2_vault_")
try:
    key_path = os.path.join(tmpdir, "vault.key")
    db_path = os.path.join(tmpdir, "face_vault.txt")
    legacy_path = os.path.join(tmpdir, "faces.json")

    vault = kv.Vault(key_path, db_path, legacy_path)
    vault.start()
    check(os.path.exists(key_path), "fresh vault creates key file")
    check(len(open(key_path, "rb").read()) == 16, "key file is 16 bytes")
    check(not os.path.exists(db_path), "fresh vault has no database")
    check(vault.ready, "fresh vault ready")

    f1 = random_feature(rng)
    f2 = random_feature(rng)
    check(vault.enroll(f1) == 1, "first enrollment ID")
    check(vault.enroll(f2) == 2, "second enrollment ID")
    check(len(vault.records) == 2, "two records in RAM")
    text = read_text(db_path)
    check(text.count("\n") == 2, "two lines in database")
    check(len(text.splitlines()[0].split(",")) == 6, "six fields per line")
    check("v1," in text, "database uses v1 records")

    # A reload decrypts both records.
    vault2 = kv.Vault(key_path, db_path, legacy_path)
    vault2.start()
    check(len(vault2.records) == 2, "vault reload count")
    check(vault2.records[0] == f1 or all(
        abs(a - b) < 1e-6 for a, b in zip(vault2.records[0], f1)),
        "first reloaded feature")
    check(all(abs(a - b) < 1e-6 for a, b in zip(vault2.records[1], f2)),
          "second reloaded feature")

    # Tamper with a stored record: the MAC must fail before loading.
    lines = read_text(db_path).splitlines()
    parts = lines[0].split(",")
    parts[4] = "00" * 512
    lines[0] = ",".join(parts)
    with open(db_path, "w") as f:
        f.write("\n".join(lines) + "\n")
    vault3 = kv.Vault(key_path, db_path, legacy_path)
    failed = False
    try:
        vault3.start()
    except kv.VaultError as exc:
        failed = True
        check("MAC" in str(exc), "vault load rejects tampered record")
    check(failed, "tampered vault must not load")

    # Wrong key must also fail.
    corrupted_key = b"x" * 16
    with open(key_path, "wb") as f:
        f.write(corrupted_key)
    vault4 = kv.Vault(key_path, db_path, legacy_path)
    failed = False
    try:
        vault4.start()
    except kv.VaultError:
        failed = True
    check(failed, "wrong key must not load")

    # Missing key with an existing database must fail; do not silently mint a
    # new key and discard the registry.
    os.remove(key_path)
    vault5 = kv.Vault(key_path, db_path, legacy_path)
    failed = False
    try:
        vault5.start()
    except kv.VaultError as exc:
        failed = True
        check("key file" in str(exc), "missing key is reported")
    check(failed, "database without key must not load")

    # Wipe removes key, vault and legacy plaintext, and leaves a usable empty
    # vault. A new enrollment then mints a fresh key.
    vault5.wipe()
    check(not os.path.exists(key_path), "wipe removes key")
    check(not os.path.exists(db_path), "wipe removes database")
    check(not os.path.exists(legacy_path), "wipe removes legacy plaintext")
    check(vault5.records == [], "wipe empties RAM")
    check(vault5.ready, "wipe leaves an empty ready vault")
    check(vault5.enroll(f1) == 1, "enrollment after wipe")
    check(os.path.exists(key_path), "new enrollment creates a new key")

    # ---------------------------------------------------------------------
    # 6. Legacy faces.json migration (196-value source to 128-D templates)
    # ---------------------------------------------------------------------
    os.remove(db_path)
    os.remove(key_path)
    old_faces = [
        [float(i) / 1000.0 for i in range(196)],
        [float(i + 196) / 1000.0 for i in range(196)],
    ]
    with open(legacy_path, "w") as f:
        json.dump({"faces": old_faces}, f)
    vault6 = kv.Vault(key_path, db_path, legacy_path)
    vault6.start()
    check(len(vault6.records) == 2, "legacy migration count")
    check(len(vault6.records[0]) == 128, "legacy migration truncates to 128")
    check(not os.path.exists(legacy_path), "legacy plaintext removed after migration")
    check(os.path.exists(db_path), "migrated vault file exists")
    check(os.path.exists(key_path), "migrated vault key exists")
    vault7 = kv.Vault(key_path, db_path, legacy_path)
    vault7.start()
    check(len(vault7.records) == 2, "migrated vault reloads")

finally:
    shutil.rmtree(tmpdir, ignore_errors=True)

print("Host tests passed: %d checks." % CHECKS)
print("Fixed SHA-256 vectors: %d" % (len(fixed_messages) + 2))
print("Fixed HMAC vectors: %d" % len(fixed_keys))
print("Random HMAC cases: 200")
