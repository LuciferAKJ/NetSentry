# NetSentry REST API Reference

Base URL (via Vite dev proxy or direct Flask): `/api` (Flask binds to `127.0.0.1:5000`, `debug=False`).

## Response Envelopes

**Success:**
```json
{
  "success": true,
  "data": {},
  "message": "Request completed successfully"
}
```

**Error:**
```json
{
  "success": false,
  "error": {
    "code": "INVALID_REQUEST",
    "message": "Descriptive error message"
  }
}
```

## Endpoints

| Method | Endpoint | Purpose | Query / Body Parameters | Status Codes |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Service availability check | — | `200` |
| `GET` | `/api/status` | Monitoring, queue/backpressure, suppression telemetry, thread, ML, and persistence diagnostics | — | `200` |
| `GET` | `/api/interfaces` | Discover network interfaces and safe recommendation | — | `200`, `500` |
| `POST` | `/api/monitoring/start` | Start background metadata capture | Optional JSON `{ "interface": "..." }` | `200`, `400`, `409`, `500` |
| `POST` | `/api/monitoring/stop` | Stop capture and flush completed flows | — | `200`, `409` |
| `GET` | `/api/traffic/summary` | Aggregate traffic totals and time buckets | `?window_seconds=<float>` | `200`, `400` |
| `GET` | `/api/traffic/protocols` | Protocol packet counts and percentages | — | `200` |
| `GET` | `/api/flows` | Paginated active + completed flows | `?limit=50&offset=0&include_features=true&protocol=&source_ip=&destination_ip=` | `200`, `400`, `500` |
| `GET` | `/api/flows/active` | Paginated in-memory active flows | Same as `/api/flows` | `200`, `400` |
| `GET` | `/api/flows/completed` | Paginated SQLite completed flows | Same as `/api/flows` | `200`, `400`, `500` |
| `GET` | `/api/alerts` | Paginated SQLite security alerts with filtered `summary` counts | `?severity=&status=&feedback=&source_ip=&limit=50&offset=0` | `200`, `400`, `500` |
| `GET` | `/api/alerts/<alert_id>` | Single alert detail with evidence and analyst feedback | Path `alert_id` | `200`, `400`, `404`, `500` |
| `PATCH` | `/api/alerts/<alert_id>/status` | Update alert lifecycle status (`OPEN`, `ACKNOWLEDGED`, `RESOLVED`) | JSON `{"status": "<STATUS>"}` | `200`, `400`, `404`, `500` |
| `PATCH` | `/api/alerts/<alert_id>/feedback` | Update analyst feedback (`UNREVIEWED`, `CONFIRMED_SUSPICIOUS`, `BENIGN_FALSE_POSITIVE`, `UNCERTAIN`) and optional note | JSON `{"feedback": "<FEEDBACK>", "note": "..."}` | `200`, `400`, `404`, `500` |
| `GET` | `/api/incidents` | Paginated correlated incidents with filtered `summary` counts | `?severity=&status=&confidence=&source_ip=&search=&limit=50&offset=0` | `200`, `400`, `500` |
| `GET` | `/api/incidents/<incident_id>` | Single incident detail with correlation reasons and linked alerts | Path `incident_id` | `200`, `400`, `404`, `500` |
| `PATCH` | `/api/incidents/<incident_id>/status` | Update incident status (`OPEN`, `ACKNOWLEDGED`, `RESOLVED`) independently of linked alerts | JSON `{"status": "<STATUS>"}` | `200`, `400`, `404`, `500` |

## Suppression Telemetry (`GET /api/status`)
`data.suppression` reports cumulative **application-level alert suppression counters** (distinct from OS/Npcap packet drops):
- `allowlist_entry_count`: number of configured `AllowlistEntry` rules (empty `0` by default; no implicit LAN/RFC1918 allowlisting).
- `findings_evaluated`, `alerts_created`, `total_suppressed`, `suppressed_by_allowlist`, `suppressed_by_cooldown`.
- `by_reason`: `{ "allowlist_global": <int>, "allowlist_rule": <int>, "cooldown": <int> }`.


## Correlated Incidents API (Milestone 12)

Incidents group two or more related `SecurityAlert` records using deterministic metadata-only correlation. An incident represents correlated suspicious observations requiring analyst review—not proof of a confirmed intrusion.

### `GET /api/incidents`
List paginated correlated incidents ordered newest-first (`last_seen DESC, incident_id DESC`).

- **Query parameters:**
  - `limit` (1–500, default 50), `offset` (>= 0, default 0)
  - `severity`: `LOW` | `MEDIUM` | `HIGH` | `CRITICAL`
  - `status`: `OPEN` | `ACKNOWLEDGED` | `RESOLVED`
  - `confidence`: `LOW` | `MEDIUM` | `HIGH`
  - `source_ip`: exact source IP match
  - `search`: substring match against `incident_id`, source IP, or destination IP
- **Confidence semantics:**
  - `HIGH`: same non-null source and destination IP across `>= 2` distinct rules within 300s.
  - `MEDIUM`: shared source IP within 300s, or targeted destination across sources with `HIGH`/`CRITICAL` severity or scanning/attack rules.
  - `LOW`: reserved for weaker correlation signals.
- **Response (`200 OK`):**
```json
{
  "success": true,
  "message": "Incidents retrieved successfully",
  "data": {
    "items": [
      {
        "incident_id": "INC-000001",
        "title": "Correlated Suspicious Activity (192.168.1.10 -> 10.0.0.5)",
        "severity": "HIGH",
        "status": "OPEN",
        "confidence": "HIGH",
        "primary_source_ip": "192.168.1.10",
        "primary_destination_ip": "10.0.0.5",
        "alert_count": 2,
        "first_seen": 1700000000.0,
        "last_seen": 1700000060.0
      }
    ],
    "total": 1,
    "limit": 50,
    "offset": 0,
    "count": 1,
    "summary": {
      "total": 1,
      "critical": 0,
      "high": 1,
      "medium": 0,
      "low": 0,
      "open": 1,
      "acknowledged": 0,
      "resolved": 0,
      "high_confidence": 1,
      "medium_confidence": 0,
      "low_confidence": 0
    }
  }
}
```

### `GET /api/incidents/<incident_id>`
Return full incident details including `correlation_reasons`, `evidence_summary`, and `linked_alerts` (serialized `SecurityAlert` objects). Returns `404 NOT_FOUND` if unknown.

### `PATCH /api/incidents/<incident_id>/status`
Update an incident's lifecycle status independently of its linked alerts' triage statuses or analyst feedback.

- **Request body:** `{"status": "ACKNOWLEDGED"}` (`OPEN`, `ACKNOWLEDGED`, or `RESOLVED`).
- **Errors:** `400 INVALID_REQUEST` for malformed JSON or invalid status; `404 NOT_FOUND` for unknown ID; `500 INTERNAL_ERROR` on storage failure.
