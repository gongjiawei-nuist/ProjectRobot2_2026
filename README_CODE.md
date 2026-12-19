# ProjectRobot2 - K210 vault implementation

Files:

- `k210_main.py` - final K210 program to copy to the SD card as `/sd/main.py`.
- `test_k210_vault_host.py` - host-side tests for SHA-256, HMAC, records, vault and migration.

## What the new K210 program does

- Keeps the supplied face pipeline: detector, 5 landmarks, affine alignment to 64x64, 128-D template selection, threshold 80.5.
- Selects the first 128 values of the 196-value feature extractor output as the 128-D template. This is the one part that cannot be done by the original 196-value model alone; see the note below.
- Implements SHA-256 and HMAC-SHA256 in pure Python because the firmware has no usable hashlib.
- Creates `/sd/vault.key` (16 random bytes) when no old database exists.
- Stores one six-field record per line in `/sd/face_vault.txt`:
  `v1,<digit>,<tag>,<nonce>,<ciphertext>,<mac>`.
- Derives the ciphertext from the feature vector and a per-record nonce; the MAC covers `nonce + ciphertext`; the MAC is checked before decryption.
- Verifies the keyed tag after decryption.
- Short BOOT press: enrol the next face.
- Hold BOOT for about 1.5 s: overwrite and remove key, vault and legacy plaintext database.
- Migrates an old `/sd/faces.json` database automatically to the sealed format, removing the old plaintext file after a successful migration. Old 196-value templates are reduced to the first 128 values.

## Important model constraint

The supplied `feature_extraction.kmodel` returns 196 values, as confirmed by
the original program and the Yahboom model documentation. The project materials
use the number "128-D". The program keeps the first 128 values so that the
implementation matches the 128-D description.

This is a lossy reduction, not a new 128-D model. Re-test the recognition
threshold (currently 80.5) on the robot. If accuracy is unacceptable:

- change `FEATURE_DIM` to `196` in `k210_main.py`, and
- change the 128-D wording in the report and presentation to 196-D.

## Deployment

1. Back up the SD card, especially `/sd/faces.json` if it contains people you
   want to keep.
2. Copy `k210_main.py` to the card root as `main.py`. Keep the `/sd/KPU` models
   in their existing folders.
3. Power on with the BOOT key released. The program reads the idle level at boot.
4. If `/sd/faces.json` exists, it is migrated and removed on the first boot.
5. Re-enrol three faces with short BOOT presses and test recognition again.
6. Test the wipe by holding BOOT for about 1.5 s. After a wipe the old key and
   vault are gone; the next enrolment creates a fresh key.

## Host tests

Run with normal Python 3:

```text
python test_k210_vault_host.py
```

Current result: 401 checks passed, including:

- 10 fixed SHA-256 vector checks (8 compared with hashlib plus 2 known digests);
- 8 fixed HMAC vectors checked against hashlib;
- 200 random HMAC cases checked against hashlib;
- keystream, six-field record, float round trip, tamper, wrong-key and missing-key checks;
- vault reload, migration and wipe checks.

The previous presentation says "8 fixed vectors / 200 random HMAC cases / 86
host assertions". The new test script includes those cases and more; the four
submission documents still use the original 86-host-assertions wording. If the
documents need to exactly match the new test suite, update the test count in
Technical Report sections 2.7, 2.8 and 5.1 and in the slides.

## Not changed by this file

The micro:bit program is not included here. The existing micro:bit code and the
claims about its display behaviour, receive-pin probing and the 10 robot
acceptance tests must be verified separately. The robot acceptance tests also
need to be rerun after changing the K210 program.
