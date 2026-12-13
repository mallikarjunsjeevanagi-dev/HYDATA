# TrustMesh — Smart City IoT Data Protection

**Hacker Town 2026 · Problem Statement PS4 (Protecting the City's Data)**

TrustMesh is a simulation-based Smart City IoT security gateway and monitoring dashboard demonstrating three independent cryptographic security layers alongside additive SQLite migrations, virtual IoT simulation, and an interactive cybersecurity console.

## Security Architecture (v2)

1. **Authentication (`backend/security/challenge_response.py`)**:
   - Fresh, one-use challenges (`POST /api/auth/challenge`) bound to `device_id`, `key_epoch_id`, `server_nonce`, and advancing `seq_num`, verified with HKDF-derived `k_auth` and consumed atomically in SQLite.
2. **Encryption (`backend/security/encryption.py` + `backend/security/key_derivation.py`)**:
   - Production sensor telemetry uses **AES-256-GCM** with HKDF-derived `k_aes_gcm`, durable per-epoch 96-bit nonces reserved in `device_nonce_state`, and v2 AAD.
   - An isolated **16-round balanced Feistel network** (`backend/research/feistel.py`) is included strictly as a research demonstration (`POST /api/research/feistel`) and is never connected to telemetry ingestion.
3. **Integrity (`backend/security/bound_integrity.py`)**:
   - Canonical length-prefixed **HMAC-SHA256** (`k_int`) binding `device_id`, `sensor_type`, `seq_num`, `timestamp`, `challenge_id`, `nonce`, and `ciphertext`.
4. **Safe Database Migrations (`backend/database.py`)**:
   - Pending SQLite schema migrations automatically back up existing databases to `instance/backups/` via `sqlite3.Connection.backup()` without overwriting prior backups.

## Setup and Execution (Windows PowerShell)

1. **Activate virtual environment and install dependencies**:
   ```powershell
   cd C:\Users\siddh\.gemini\antigravity\worktrees\TRUSTMESH\trustmesh_smart_city_iot
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. **Configure environment** (optional for local development; required for production `TRUSTMESH_MASTER_KEY`):
   ```powershell
   Copy-Item .env.example .env
   ```

3. **Start the Flask Gateway & Interactive Dashboard**:
   ```powershell
   python app.py
   ```
   Open `http://127.0.0.1:5000`.

4. **Run the Virtual IoT Simulator** (`WATER_001`, `TEMP_001`, `POWER_001`, in a second terminal):
   ```powershell
   python -m simulator.simulator
   ```

5. **Run the CLI Attack Simulation Suite** (all 9 v2 scenarios):
   ```powershell
   python -m simulator.attack_simulator --scenario all
   ```

6. **Run Automated Tests**:
   ```powershell
   python -m pytest -v
   ```

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Security Design](docs/security_design.md)
- [API Documentation](docs/api_documentation.md)
