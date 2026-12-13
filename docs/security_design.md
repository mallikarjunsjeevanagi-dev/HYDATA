# TrustMesh Security Design

## 1. Standard Cryptographic Primitives

TrustMesh uses standard, peer-reviewed primitives (`cryptography` AESGCM, Python `hmac`/`hashlib` SHA-256, and RFC 5869 HKDF-SHA256):

- **Key Derivation (`backend/security/key_derivation.py`)**:
  - From a device's 256-bit `device_key`, `device_id`, and 16-byte `key_epoch_id`, HKDF-SHA256 derives four domain-separated 32-byte keys in memory only:
    - `k_auth` (`TrustMesh/Auth/Challenge/v1`)
    - `k_aes_gcm` (`TrustMesh/AES-GCM/v2`)
    - `k_int` (`TrustMesh/IMV1`)
    - `k_feistel` (`TrustMesh/RF1/ENC` — reserved for isolated research use)
  - Derived subkeys are never persisted to SQLite or returned by APIs.
- **Layer 1 — Challenge-Response Authentication (`backend/security/challenge_response.py`)**:
  - Gateway issues a one-use challenge (`challenge_id`, 32-byte `server_nonce`, reserved 12-byte `encryption_nonce`, `expires_at`, `last_seq_snapshot`) stored in `auth_challenges`.
  - Device computes `HMAC-SHA256(k_auth, domain || device_id || challenge_id || server_nonce || key_epoch_id || seq_num)`.
  - Challenges are rejected if expired (`CHALLENGE_EXPIRED`), reused (`CHALLENGE_REUSED`), epoch-mismatched, or invalid (`INVALID_AUTH_PROOF`), and consumed atomically (`WHERE state = 'ISSUED'`).
- **Layer 2 — Production Encryption (`backend/security/encryption.py`)**:
  - **AES-256-GCM** encrypts sensor JSON payloads using `k_aes_gcm`, the epoch-unique 96-bit nonce reserved in `device_nonce_state`, and v2 AAD (`v2|device_id|sensor_type|seq_num|timestamp|challenge_id`).
  - **Experimental Feistel Isolation (`backend/research/feistel.py`)**: A 16-round Feistel network exists solely for research/educational comparison and is completely isolated from production telemetry ingestion.
- **Layer 3 — Canonical Bound-Message Integrity (`backend/security/bound_integrity.py`)**:
  - Encrypt-then-MAC: `HMAC-SHA256(k_int, canonical_bound_message(...))` injectively length-prefixes and binds `device_id`, `sensor_type`, `seq_num`, `timestamp`, `challenge_id`, `nonce`, and `ciphertext`.
  - Verified in constant time before AES-GCM decryption.

## 2. Key Provisioning, Storage, and Rotation

1. **Server Master Key (`TRUSTMESH_MASTER_KEY`)**: Loaded from environment configuration (`.env` / OS environment). Production mode (`FLASK_ENV=production`) fails fast if unset; development mode stores an auto-generated local key in `instance/.dev_master.key` (gitignored).
2. **Device Provisioning (`POST /api/device/register`)**: Generates a 256-bit `device_key`, 256-bit `auth_token`, and 16-byte `key_epoch_id`. Returns credentials once; stores only:
   - `devices.encrypted_device_key`: `device_key` wrapped under `TRUSTMESH_MASTER_KEY` via AES-256-GCM.
   - `devices.auth_token_hash`: `HMAC-SHA256(TRUSTMESH_MASTER_KEY, auth_token)`.
   - `device_nonce_state`: 8-byte `nonce_prefix` + monotonic 32-bit `next_counter` for durable 96-bit GCM nonce allocation across restarts.
3. **Key Rotation (`POST /api/device/rotate` or reprovisioning)**:
   - Generates a fresh `device_key`, new 16-byte `key_epoch_id`, and fresh `device_nonce_state` (`next_counter = 0`), while expiring any outstanding `ISSUED` challenges from the retired epoch.
   - Required before `next_counter` reaches $2^{32}$ (`OverflowError` guard prevents GCM nonce reuse).
4. **Database Migration Safety (`backend/database.py`)**:
   - Before applying any pending migration to an existing SQLite database, `DatabaseManager.init_db()` creates a timestamped non-overwriting backup in `instance/backups/` using SQLite's `Connection.backup()` API.

## 3. Audit Log Integrity & Scope Boundary

- Every row in `security_logs` carries a keyed `HMAC-SHA256` tag (`log_hmac`) for tamper-evidence.
- Rejected packets never enter `sensor_readings` and never advance `devices.last_seq_num`.
- Cryptography verifies transit origin, freshness, and integrity—not physical sensor truthfulness. Optional range heuristics (`ANOMALY_WARNING`) remain separate from cryptographic trust.
