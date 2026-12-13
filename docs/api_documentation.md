# TrustMesh API Documentation

All endpoints return structured JSON responses and never expose secret keys, token hashes, or HKDF-derived subkeys.

## 1. `GET /api/health`
Checks gateway status and SQLite connectivity.

## 2. `POST /api/device/register`
Registers a new IoT device (`device_id`, `device_name`, `device_type`, `location`) and returns one-time credentials (`device_key_b64`, `auth_token`, `key_epoch_id`).

## 3. `POST /api/device/rotate`
Rotates `device_key`, `auth_token`, `key_epoch_id`, and `device_nonce_state` for an existing device (`{"device_id": "WATER_001"}`). Requires `X-Provision-Key` when `TRUSTMESH_PROVISION_KEY` is configured.

## 4. `GET /api/devices`
Returns registered devices (`device_id`, `device_name`, `device_type`, `location`, `key_epoch_id`, `last_seq_num`, `is_active`, `reading_count`, `created_at`, `last_seen_at`).

## 5. `POST /api/auth/challenge`
Issues a fresh one-use challenge and reserves a durable 96-bit AES-GCM `encryption_nonce`.

**Request**: `{"device_id": "WATER_001", "ttl_seconds": 60}`  
**Response (`201 Created`)**: `challenge_id`, `device_id`, `key_epoch_id`, `server_nonce`, `encryption_nonce`, `issued_at`, `expires_at`, `last_seq_snapshot`.

## 6. `POST /api/sensor/data`
Verifies telemetry across either the **v2 three-layer pipeline** (`protocol_version: "v2"`) or legacy **v1** compatibility mode.

**v2 Request Body**:
```json
{
  "protocol_version": "v2",
  "device_id": "WATER_001",
  "sensor_type": "water_level",
  "seq_num": 1,
  "timestamp": "2026-12-12T16:30:00.000Z",
  "challenge_id": "<32-char hex>",
  "auth_proof": "<64-char hex HMAC-SHA256>",
  "nonce": "<base64 12-byte reserved encryption_nonce>",
  "ciphertext": "<base64 AES-256-GCM ciphertext + tag>",
  "integrity_mac": "<64-char hex bound-message HMAC-SHA256>"
}
```

**Outcomes**:
- `201 Created`: `gateway_decision: "ACCEPTED"`, `stored_in_trusted_db: true`, all layer flags `PASS`.
- `400 Bad Request`: `MALFORMED_DATA`, `INTEGRITY_FAILURE`, or `DECRYPTION_FAILED` (`failure_layer` identifies exact failing layer, `stored_in_trusted_db: false`).
- `401 Unauthorized`: `INVALID_AUTHENTICATION`, `INVALID_AUTH_PROOF`, or `CHALLENGE_EXPIRED`.
- `403 Forbidden`: `UNREGISTERED_DEVICE`.
- `409 Conflict`: `REPLAY_ATTACK`, `CHALLENGE_REUSED`, or `STALE_MESSAGE`.

## 7. `POST /api/sensor/test-transmission`
Interactive endpoint used by the dashboard to generate and send valid or fault-injected packets (`protocol_version`: `"v1"` or `"v2"`) through the real gateway pipeline.

## 8. `POST /api/simulate/attack`
Executes one scenario (`normal`, `tampered`, `tampered_integrity`, `encryption_failure`, `replay`, `expired_challenge`, `unregistered`, `invalid_auth`, `malformed`) or `all` against the real gateway.

## 9. `POST /api/research/feistel`
Isolated research-only 16-round Feistel demonstration (`{"sample_text": "WATER_001:145.2cm"}`). Returns `research_only: true`, `production_safe: false`, and round-trip output without writing to `sensor_readings`.

## 10. `GET /api/readings`, `GET /api/alerts`, `GET /api/statistics`
Returns verified `sensor_readings`, `security_logs` filtered by `status`/`event_type`/`severity`, and live overview + performance telemetry.
