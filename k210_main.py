#!/usr/bin/env python
# -*- coding: utf-8 -*-
# =============================================================================
#  ProjectRobot2 - K210 face enrolment, recognition and sealed face vault
#  Target: Yahboom K210 AI vision module (CanMV / K210-AI Python environment)
#
#  Base program:
#    The face pipeline and UART framing are based on the supplied
#    "K210 face enrolment + recognition" program (196-value feature model).
#
#  Added by this version:
#    * 128-value template selection for the documented 128-D design
#    * pure-Python SHA-256 and HMAC-SHA256 (the firmware has no usable hashlib)
#    * six-field vault records: v1,digit,tag,nonce,ciphertext,mac
#    * separate 16-byte key file and per-record nonces
#    * MAC verification before decryption, plus tag verification
#    * hold-to-wipe of the key and registry
#    * automatic migration of the old plaintext /sd/faces.json database
#
#  Files on the SD card:
#    /sd/KPU/yolo_face_detect/face_detect_320x240.kmodel
#    /sd/KPU/face_recognization/ld5.kmodel
#    /sd/KPU/face_recognization/feature_extraction.kmodel
#    /sd/vault.key          16 random bytes, created if absent
#    /sd/face_vault.txt     one sealed record per line
#
#  Serial output to the micro:bit (115200 baud):
#    $08Y01,#   recognised, two-digit person number
#    $08N,#     face visible but not enrolled
#    #          no face / heartbeat
#
#  Note on the feature size:
#    The supplied feature_extraction.kmodel returns 196 values. This program
#    stores and compares the first 128 values, which is the 128-D template
#    described in the project materials. The 80.5 threshold should be
#    re-checked on the real robot after this change; if accuracy is not
#    acceptable, set FEATURE_DIM = 196 and re-test the threshold.
# =============================================================================

import time
import gc

try:
    import ujson as json
except ImportError:
    import json
try:
    import uos as os
except ImportError:
    import os
try:
    import ubinascii as binascii
except ImportError:
    import binascii
try:
    import ustruct as struct
except ImportError:
    import struct

try:
    import sensor
    import image
    import lcd
    from maix import KPU, GPIO
    from fpioa_manager import fm
    from board import board_info
    from modules import ybserial
    HAS_HARDWARE = True
except ImportError:
    # Allows the pure-Python vault/crypto routines to be imported on a laptop
    # for host tests. The hardware entry point is not run in that case.
    HAS_HARDWARE = False

# ------------------------------- settings ------------------------------------
FEATURE_DIM   = 128            # template dimension used by the vault
RAW_FEATURE_MAX = 196          # feature model's native output (for migration)
THRESHOLD     = 80.5           # 0-100; course-demo operating point
MAX_FACES     = 99             # two digits are sent to the micro:bit
USE_LCD       = True
KEY_PATH      = "/sd/vault.key"
DB_PATH       = "/sd/face_vault.txt"
LEGACY_PATH   = "/sd/faces.json"
KEY_LEN       = 16
NONCE_LEN     = 16
TAG_LEN       = 8
MAC_LEN       = 8
WIPE_HOLD_MS  = 1500
DEBOUNCE_MS   = 30

# ------------------------- pure SHA-256 / HMAC -------------------------------
_SHA_K = (
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
)
_SHA_H0 = (
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
)


def _rotr(x, n):
    return ((x >> n) | ((x << (32 - n)) & 0xffffffff)) & 0xffffffff


def sha256(data):
    """SHA-256 for bytes; no hashlib dependency."""
    data = bytes(data)
    bit_len = len(data) * 8
    msg = data + b"\x80"
    while len(msg) % 64 != 56:
        msg += b"\x00"
    msg += bit_len.to_bytes(8, "big")

    h = list(_SHA_H0)
    for off in range(0, len(msg), 64):
        chunk = msg[off:off + 64]
        w = [0] * 64
        for i in range(16):
            j = i * 4
            w[i] = ((chunk[j] << 24) | (chunk[j + 1] << 16) |
                    (chunk[j + 2] << 8) | chunk[j + 3]) & 0xffffffff
        for i in range(16, 64):
            s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff

        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
            ch = g ^ (e & (f ^ g))
            temp1 = (hh + S1 + ch + _SHA_K[i] + w[i]) & 0xffffffff
            S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & 0xffffffff
            hh = g
            g = f
            f = e
            e = (d + temp1) & 0xffffffff
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & 0xffffffff

        h = [(x + y) & 0xffffffff for x, y in zip(h, (a, b, c, d, e, f, g, hh))]

    return b"".join(x.to_bytes(4, "big") for x in h)


def hmac_sha256(key, msg):
    """HMAC-SHA256 for bytes; no hashlib dependency."""
    key = bytes(key)
    msg = bytes(msg)
    if len(key) > 64:
        key = sha256(key)
    key = key + b"\x00" * (64 - len(key))
    o_key = bytes(bytearray((b ^ 0x5c) for b in key))
    i_key = bytes(bytearray((b ^ 0x36) for b in key))
    return sha256(o_key + sha256(i_key + msg))


def _to_hex(data):
    return binascii.hexlify(bytes(data)).decode()


def _from_hex(text):
    if isinstance(text, str):
        text = text.encode()
    return binascii.unhexlify(text)


def _ct_equal(a, b):
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def _random_bytes(n):
    if not hasattr(os, "urandom"):
        raise RuntimeError("No random source (os.urandom) on this firmware")
    return os.urandom(n)


# ------------------------- feature encoding ----------------------------------
def reduce_feature(raw):
    """Keep the 128-value template used by this project (see header note)."""
    values = [float(v) for v in raw[:FEATURE_DIM]]
    if len(values) < FEATURE_DIM:
        raise ValueError("feature model returned fewer than %d values" % FEATURE_DIM)
    return values


def pack_feature(feature):
    if len(feature) != FEATURE_DIM:
        raise ValueError("feature length must be %d" % FEATURE_DIM)
    return b"".join(struct.pack("<f", float(v)) for v in feature)


def unpack_feature(raw):
    if len(raw) != FEATURE_DIM * 4:
        raise ValueError("ciphertext has the wrong decoded length")
    return list(struct.unpack("<%df" % FEATURE_DIM, raw))


# ------------------------- vault encryption ---------------------------------
def keystream(key, nonce, n):
    """CTR-style keystream from HMAC-SHA256 blocks."""
    out = bytearray()
    counter = 0
    while len(out) < n:
        if counter > 255:
            raise ValueError("keystream too long for 8-bit counter")
        out.extend(hmac_sha256(key, nonce + bytes((counter,))))
        counter += 1
    return bytes(out[:n])


def seal_record(key, feature, digit, nonce=None):
    """Return one v1 record string: v1,digit,tag,nonce,ct,mac."""
    raw = pack_feature(feature)
    tag = hmac_sha256(key, b"person|" + raw)[:TAG_LEN]
    if nonce is None:
        nonce = _random_bytes(NONCE_LEN)
    ks = keystream(key, nonce, len(raw))
    ct = bytes(bytearray((a ^ b) for a, b in zip(raw, ks)))
    mac = hmac_sha256(key, nonce + ct)[:MAC_LEN]
    return "v1,%02d,%s,%s,%s,%s" % (
        digit, _to_hex(tag), _to_hex(nonce), _to_hex(ct), _to_hex(mac)
    )


def open_record(key, line):
    """Check MAC before decrypting; verify tag; return (digit, feature)."""
    fields = line.strip().split(",")
    if len(fields) != 6:
        raise ValueError("record must have six comma-separated fields")
    version, digit_s, tag_s, nonce_s, ct_s, mac_s = fields
    if version != "v1":
        raise ValueError("unsupported record version")
    digit = int(digit_s)
    if digit < 1 or digit > MAX_FACES:
        raise ValueError("record digit out of range")

    tag = _from_hex(tag_s)
    nonce = _from_hex(nonce_s)
    ct = _from_hex(ct_s)
    mac = _from_hex(mac_s)
    if len(tag) != TAG_LEN or len(nonce) != NONCE_LEN or len(mac) != MAC_LEN:
        raise ValueError("record field has the wrong length")
    if len(ct) != FEATURE_DIM * 4:
        raise ValueError("ciphertext has the wrong length")

    # Verify before decrypting.
    expected_mac = hmac_sha256(key, nonce + ct)[:MAC_LEN]
    if not _ct_equal(mac, expected_mac):
        raise ValueError("record MAC rejected")

    ks = keystream(key, nonce, len(ct))
    raw = bytes(bytearray((a ^ b) for a, b in zip(ct, ks)))
    expected_tag = hmac_sha256(key, b"person|" + raw)[:TAG_LEN]
    if not _ct_equal(tag, expected_tag):
        raise ValueError("record tag rejected")

    return digit, unpack_feature(raw)


class VaultError(Exception):
    pass


class Vault(object):
    """Encrypted face registry with a separate 16-byte key file."""

    def __init__(self, key_path=KEY_PATH, db_path=DB_PATH,
                 legacy_path=LEGACY_PATH, max_faces=MAX_FACES):
        self.key_path = key_path
        self.db_path = db_path
        self.legacy_path = legacy_path
        self.max_faces = max_faces
        self.key = None
        self.records = []
        self.ready = False

    @staticmethod
    def _exists(path):
        try:
            os.stat(path)
            return True
        except OSError:
            return False

    @staticmethod
    def _remove(path):
        try:
            os.remove(path)
        except OSError:
            pass

    def _read_key(self):
        if not self._exists(self.key_path):
            raise VaultError("key file is missing")
        with open(self.key_path, "rb") as f:
            key = f.read()
        if len(key) != KEY_LEN:
            raise VaultError("key file must contain %d bytes" % KEY_LEN)
        return key

    def _new_key(self):
        key = _random_bytes(KEY_LEN)
        with open(self.key_path, "wb") as f:
            f.write(key)
        return key

    def _load_db(self):
        if not self.key:
            raise VaultError("no key")
        features = []
        with open(self.db_path, "r") as f:
            for raw in f:
                line = raw.strip()
                if not line:
                    continue
                digit, feature = open_record(self.key, line)
                if digit != len(features) + 1:
                    raise VaultError("record order does not match digit")
                features.append(feature)
        if len(features) > self.max_faces:
            raise VaultError("registry exceeds the maximum number of faces")
        return features

    def _write_records(self, path, features):
        with open(path, "w") as f:
            for i, feature in enumerate(features):
                f.write(seal_record(self.key, feature, i + 1))
                f.write("\n")

    def _migrate_legacy(self):
        # Read and validate the old plaintext database before touching it.
        with open(self.legacy_path, "r") as f:
            data = json.load(f)
        faces = data.get("faces", [])
        if len(faces) > self.max_faces:
            raise VaultError("legacy database is too large")
        features = []
        for item in faces:
            if len(item) > RAW_FEATURE_MAX:
                raise VaultError("legacy feature is unexpectedly long")
            if len(item) < FEATURE_DIM:
                raise VaultError("legacy feature is shorter than the template")
            features.append([float(v) for v in item[:FEATURE_DIM]])

        if self._exists(self.key_path):
            self.key = self._read_key()
        else:
            self.key = self._new_key()

        tmp = self.db_path + ".tmp"
        self._write_records(tmp, features)
        if self._exists(self.db_path):
            os.remove(self.db_path)
        try:
            os.rename(tmp, self.db_path)
        except Exception:
            # Some MicroPython ports do not provide os.rename; write directly
            # as a fallback, then remove the temporary file.
            self._write_records(self.db_path, features)
            self._remove(tmp)
        self._remove(self.legacy_path)
        self.records = features

    def start(self):
        """Load the vault, migrate legacy data, or create a fresh key."""
        self.ready = False
        self.records = []
        try:
            if self._exists(self.db_path):
                self.key = self._read_key()
                self.records = self._load_db()
                # The sealed copy is now authoritative; do not leave old
                # plaintext templates on the card.
                if self._exists(self.legacy_path):
                    self._remove(self.legacy_path)
            elif self._exists(self.legacy_path):
                self._migrate_legacy()
            else:
                self.key = self._existing_or_new_key()
            self.ready = True
        except Exception as exc:
            self.ready = False
            # Keep any loaded records out of memory if validation failed.
            self.records = []
            raise VaultError(str(exc))

    def _existing_or_new_key(self):
        if self._exists(self.key_path):
            return self._read_key()
        return self._new_key()

    def _ensure_key_for_enroll(self):
        if self.key is not None:
            return
        if self._exists(self.db_path):
            raise VaultError("registry exists but its key is missing")
        self.key = self._new_key()

    def enroll(self, feature):
        if not self.ready:
            raise VaultError("vault is not ready")
        if len(self.records) >= self.max_faces:
            raise VaultError("registry is full")
        if self.key is None:
            self._ensure_key_for_enroll()
        vector = reduce_feature(feature)
        digit = len(self.records) + 1
        line = seal_record(self.key, vector, digit)
        with open(self.db_path, "a") as f:
            f.write(line)
            f.write("\n")
        self.records.append(vector)
        return digit

    def wipe(self):
        """Destroy the key and every registry, including legacy plaintext."""
        for path in (self.key_path, self.db_path, self.legacy_path):
            if self._exists(path):
                # Overwrite with random bytes before unlinking. This is best
                # effort; flash storage may retain remapped physical pages.
                try:
                    size = 64
                    with open(path, "rb") as f:
                        size = max(size, len(f.read()))
                    with open(path, "wb") as f:
                        f.write(_random_bytes(size))
                except Exception:
                    pass
                self._remove(path)
        tmp = self.db_path + ".tmp"
        self._remove(tmp)
        self.key = None
        self.records = []
        self.ready = True
        return True


# ------------------------- button state (interrupt-safe) ---------------------
_key_gpio = None
_key_idle = 1
_key_down = False
_key_down_at = 0
_key_last_event = 0
_key_wipe_latched = False
enroll_request = False
wipe_request = False


def _now_ms():
    try:
        return time.ticks_ms()
    except AttributeError:
        return int(time.time() * 1000)


def _elapsed_ms(start, now):
    try:
        return time.ticks_diff(now, start)
    except AttributeError:
        return now - start


def _button_irq(*_):
    """Record press/release edges without deciding the action yet."""
    global _key_down, _key_down_at, _key_last_event, _key_wipe_latched
    global enroll_request, wipe_request
    if _key_gpio is None:
        return
    now = _now_ms()
    if _key_last_event and _elapsed_ms(_key_last_event, now) < DEBOUNCE_MS:
        return
    _key_last_event = now
    level = _key_gpio.value()
    if level != _key_idle:
        # Press edge.  Calibrate _key_idle at boot with the key released.
        if not _key_down:
            _key_down = True
            _key_down_at = now
            _key_wipe_latched = False
    elif _key_down:
        # Release edge.
        _key_down = False
        held = _elapsed_ms(_key_down_at, now)
        if _key_wipe_latched:
            # The wipe was already requested while the key was held.
            _key_wipe_latched = False
        elif held >= WIPE_HOLD_MS:
            wipe_request = True
        else:
            enroll_request = True


def _poll_long_press():
    """Trigger the wipe while the key is still held for 1.5 seconds."""
    global _key_wipe_latched, wipe_request
    if _key_gpio is None:
        return
    if _key_down and not _key_wipe_latched:
        if _elapsed_ms(_key_down_at, _now_ms()) >= WIPE_HOLD_MS:
            _key_wipe_latched = True
            wipe_request = True


# ------------------------------- hardware app --------------------------------
def main():
    global _key_gpio, _key_idle

    serial = ybserial()

    lcd_ok = False
    if USE_LCD:
        try:
            lcd.init()
            lcd_ok = True
        except Exception as exc:
            print("LCD init failed:", exc)

    # --------------------------- vault first --------------------------------
    vault = Vault()
    vault_ready = True
    vault_error = ""
    try:
        vault.start()
        print("Vault loaded: %d sealed face(s)" % len(vault.records))
    except Exception as exc:
        vault_ready = False
        vault_error = str(exc)
        print("Vault locked:", exc)

    # --------------------------- camera/models ------------------------------
    sensor.reset()
    sensor.set_pixformat(sensor.RGB565)
    sensor.set_framesize(sensor.QVGA)
    sensor.skip_frames(time=200)
    clock = time.clock()

    FACE_PIC_SIZE = 64
    dst_point = [
        (int(38.2946 * FACE_PIC_SIZE / 112), int(51.6963 * FACE_PIC_SIZE / 112)),
        (int(73.5318 * FACE_PIC_SIZE / 112), int(51.5014 * FACE_PIC_SIZE / 112)),
        (int(56.0252 * FACE_PIC_SIZE / 112), int(71.7366 * FACE_PIC_SIZE / 112)),
        (int(41.5493 * FACE_PIC_SIZE / 112), int(92.3655 * FACE_PIC_SIZE / 112)),
        (int(70.7299 * FACE_PIC_SIZE / 112), int(92.2041 * FACE_PIC_SIZE / 112)),
    ]
    anchor = (0.1075, 0.126875, 0.126875, 0.175, 0.1465625, 0.2246875,
              0.1953125, 0.25375, 0.2440625, 0.351875, 0.341875, 0.4721875,
              0.5078125, 0.6696875, 0.8984375, 1.099687, 2.129062, 2.425937)

    print("Loading face models from /sd/KPU ...")
    try:
        det_kpu = KPU()
        det_kpu.load_kmodel("/sd/KPU/yolo_face_detect/face_detect_320x240.kmodel")
        det_kpu.init_yolo2(anchor, anchor_num=9,
                           img_w=320, img_h=240, net_w=320, net_h=240,
                           layer_w=10, layer_h=8,
                           threshold=0.7, nms_value=0.2, classes=1)

        ld5_kpu = KPU()
        ld5_kpu.load_kmodel("/sd/KPU/face_recognization/ld5.kmodel")

        fea_kpu = KPU()
        fea_kpu.load_kmodel("/sd/KPU/face_recognization/feature_extraction.kmodel")
    except Exception as exc:
        print("MODEL LOAD FAILED:", exc)
        print("Check that /sd/KPU/... exists on the SD card.")
        raise

    feature_img = image.Image(size=(FACE_PIC_SIZE, FACE_PIC_SIZE), copy_to_fb=False)
    feature_img.pix_to_ai()

    # --------------------------- BOOT button --------------------------------
    fm.register(board_info.BOOT_KEY, fm.fpioa.GPIOHS0)
    _key_gpio = GPIO(GPIO.GPIOHS0, GPIO.IN)
    # The button is normally released at power-on. Reading it here lets the
    # same code work for an active-low or active-high key.
    _key_idle = _key_gpio.value()
    print("BOOT idle level:", _key_idle)
    both = getattr(GPIO, "IRQ_BOTH", None)
    if both is None:
        both = GPIO.IRQ_RISING | GPIO.IRQ_FALLING
    _key_gpio.irq(_button_irq, both, GPIO.WAKEUP_NOT_SUPPORT)

    # --------------------------- helpers -----------------------------------
    def extend_box(x, y, w, h, scale):
        x1 = int(x - scale * w)
        x2 = int(x + w + scale * w)
        y1 = int(y - scale * h)
        y2 = int(y + h + scale * h)
        x1 = x1 if x1 > 1 else 1
        x2 = x2 if x2 < 320 else 319
        y1 = y1 if y1 > 1 else 1
        y2 = y2 if y2 < 240 else 239
        return x1, y1, x2 - x1 + 1, y2 - y1 + 1

    def draw_status(img, text, color=(0, 60, 255)):
        try:
            img.draw_string(0, 222, text, color=color, scale=1)
        except Exception:
            pass

    # --------------------------- main loop ----------------------------------
    last_msg = ""
    last_send_frame = 0
    frame = 0
    serial_last = "#"

    print("Ready. Short BOOT press: enrol. Hold BOOT 1.5 s: wipe the vault.")

    while True:
        gc.collect()
        clock.tick()
        frame += 1

        # A hold wipe is acted on at the top of the loop so that camera work
        # cannot starve the button action.
        _poll_long_press()
        if wipe_request:
            wipe_request = False
            try:
                vault.wipe()
                vault_ready = True
                vault_error = ""
                last_msg = ""
                serial.send("#")
                serial_last = "#"
                print("Vault wiped: key and registry destroyed")
            except Exception as exc:
                vault_ready = False
                vault_error = str(exc)
                print("Wipe failed:", exc)

        enroll_flag = enroll_request
        enroll_request = False

        img = sensor.snapshot()

        det_kpu.run_with_output(img)
        dect = det_kpu.regionlayer_yolo2()

        face_seen = False
        state = ""

        for l in (dect if dect else []):
            x1, y1, cut_w, cut_h = extend_box(l[0], l[1], l[2], l[3], 0)
            face_cut = img.cut(x1, y1, cut_w, cut_h)
            if face_cut is None:
                continue

            face_cut_128 = face_cut.resize(128, 128)
            face_cut_128.pix_to_ai()

            out = ld5_kpu.run_with_output(face_cut_128, getlist=True)
            face_key_point = []
            for j in range(5):
                px = int(KPU.sigmoid(out[2 * j]) * cut_w + x1)
                py = int(KPU.sigmoid(out[2 * j + 1]) * cut_h + y1)
                face_key_point.append((px, py))

            T = image.get_affine_transform(face_key_point, dst_point)
            image.warp_affine_ai(img, feature_img, T)
            raw_feature = fea_kpu.run_with_output(feature_img, get_feature=True)
            feature = reduce_feature(raw_feature)

            del face_key_point
            del face_cut_128
            del face_cut

            if enroll_flag:
                enroll_flag = False
                if not vault_ready:
                    print("Enrollment blocked: vault locked (%s)" % vault_error)
                else:
                    try:
                        new_id = vault.enroll(feature)
                        print("Enrolled ID %d (sealed record)" % new_id)
                        img.draw_string(0, 200, "Enrolled ID %d" % new_id,
                                        color=(0, 255, 0), scale=2)
                    except Exception as exc:
                        print("Enrollment failed:", exc)

            best_score = 0.0
            best_id = 0
            if vault_ready:
                for i in range(len(vault.records)):
                    score = det_kpu.feature_compare(vault.records[i], feature)
                    if score > best_score:
                        best_score = score
                        best_id = i + 1

            face_seen = True
            if best_id > 0 and best_score > THRESHOLD:
                state = "Y%02d" % best_id
                img.draw_rectangle(l[0], l[1], l[2], l[3], color=(0, 255, 0))
                img.draw_string(l[0], l[1] - 24 if l[1] > 24 else 0,
                                "ID %d  %.1f" % (best_id, best_score),
                                color=(0, 255, 0), scale=2)
            else:
                state = "N"
                img.draw_rectangle(l[0], l[1], l[2], l[3], color=(255, 0, 0))
                img.draw_string(l[0], l[1] - 24 if l[1] > 24 else 0,
                                "Unknown %.1f" % best_score,
                                color=(255, 0, 0), scale=2)
            break

        # ------------------------- UART output -------------------------------
        if face_seen:
            if state != last_msg or frame - last_send_frame > 20:
                serial.send("$08%s,#" % state)
                last_msg = state
                last_send_frame = frame
                serial_last = state
        else:
            serial.send("#")
            last_msg = ""
            serial_last = "#"

        # ------------------------- LCD status --------------------------------
        if not vault_ready:
            draw_status(img, "VAULT LOCKED - HOLD BOOT", color=(255, 0, 0))
        elif len(vault.records) == 0:
            draw_status(img, "Press BOOT to enrol", color=(255, 100, 0))
        else:
            draw_status(img, "Enrolled: %d" % len(vault.records),
                        color=(255, 100, 0))
        img.draw_string(0, 0, "%2.1f fps" % clock.fps(),
                        color=(0, 60, 255), scale=1)
        if lcd_ok:
            lcd.display(img)


if HAS_HARDWARE:
    main()
