# TrustMesh Architecture

## Overview

TrustMesh is a Smart City IoT security gateway and simulation platform built for Hacker Town 2026 (PS4 — Protecting the City's Data). It simulates city infrastructure sensors (`WATER_001`, `TEMP_001`, `POWER_001`) communicating over a **three-layer v2 security protocol** (with legacy v1 compatibility) into a Flask API gateway backed by versioned SQLite migrations and an interactive cybersecurity dashboard.

## Three Independent Security Layers (v2)

1. **Authentication (`backend/security/challenge_response.py`)**:
   - Fresh, one-use challenges (`POST /api/auth/challenge`) bound to `device_id`, `key_epoch_id`, `server_nonce`, and advancing `seq_num`.
   - Verified in constant time using HKDF-derived `k_auth` and consumed atomically inside SQLite transactions.
2. **Encryption (`backend/security/encryption.py`)**:
   - Production sensor telemetry uses **AES-256-GCM** with HKDF-derived `k_aes_gcm`, durable per-epoch 96-bit nonces reserved in SQLite (`device_nonce_state`), and v2 Associated Authenticated Data (AAD).
   - An isolated 16-round balanced Feistel cipher (`backend/research/feistel.py`) is provided **strictly for research demonstration** via `POST /api/research/feistel` and is never connected to telemetry ingestion.
3. **Integrity (`backend/security/bound_integrity.py`)**:
   - Canonical length-prefixed **HMAC-SHA256** (`k_int`) binding `device_id`, `sensor_type`, `seq_num`, `timestamp`, `challenge_id`, `nonce`, and `ciphertext`.

## Component Communication

```
+---------------------------+        HTTP JSON (v2)          +----------------------------------------+
| Virtual IoT Fleet         |  1. POST /api/auth/challenge   | Flask Gateway (app.py, routes.py)      |
| (simulator/device.py)     | -----------------------------> |  - Issues one-use challenge + nonce    |
|  - WATER_001              |                                |                                        |
|  - TEMP_001               |  2. POST /api/sensor/data      |  Verification Order:                   |
|  - POWER_001              | -----------------------------> |   1. Envelope & Timestamp Freshness    |
+---------------------------+                                |   2. Challenge-Response Auth (k_auth)  |
                                                             |   3. Monotonic Sequence Replay Check   |
+---------------------------+                                |   4. Bound-Message HMAC-SHA256 (k_int)|
| Attack Simulator          |  POST /api/simulate/attack     |   5. AES-256-GCM Decrypt (k_aes_gcm)   |
| (simulator/               | -----------------------------> |   6. Schema & Physical Range Check     |
|  attack_simulator.py)     |  POST /api/sensor/test-        |   7. Atomic SQLite Commit              |
+---------------------------+       transmission             +-------------------+--------------------+
                                                                                 |
+---------------------------+        REST JSON Polling                           v
| Web Dashboard             |  GET /api/statistics, /devices +----------------------------------------+
| (templates/index.html +   |  GET /api/readings, /alerts    | SQLite (backend/database.py)           |
|  static/js/*.js + Chart.js| <----------------------------- |  - Pre-migration backup -> instance/   |
+---------------------------+                                |    backups/ via Connection.backup()    |
                                                             |  - schema_migrations, devices,         |
+---------------------------+                                |    device_nonce_state, auth_challenges,|
| Research Sandbox          |  POST /api/research/feistel    |    sensor_readings, security_logs      |
| (backend/research/        | -----------------------------> +----------------------------------------+
|  feistel.py)              |  (Isolated; never writes DB)
+---------------------------+
```
