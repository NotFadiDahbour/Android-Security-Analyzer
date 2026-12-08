# API

Base `http://127.0.0.1:5000`. JSON envelope: `{"success": true, "data": {...}}` or
`{"success": false, "error": {"code": "...", "message": "..."}}`.

POST requests need header `X-Requested-With: apkscan` and a multipart field `file` (`.apk`).

| Method | Endpoint | Analysis |
|---|---|---|
| POST | `/api/casual/scan` | malware |
| GET | `/api/scans/{id}/status` | state |
| GET | `/api/scans/{id}/report` | report; `?download=1` for attachment |

```bash
curl -H "X-Requested-With: apkscan" -F "file=@app.apk" http://127.0.0.1:5000/api/casual/scan
```
`202`:
```json
{"success": true, "data": {"scan_id": "<32 hex>", "access_token": "<secret>", "mode": "malware",
 "status_url": "/api/scans/<id>/status", "report_url": "/api/scans/<id>/report"}}
```
```bash
curl -H "X-Scan-Token: <secret>" http://127.0.0.1:5000/api/scans/<id>/status
```
```json
{"success": true, "data": {"scan_id": "<id>", "mode": "malware", "status": "running",
 "progress": 40, "stage": "suspicious_api", "error": "", "created_at": "<ISO time>"}}
```
Status: `queued`, `running`, `completed`, `incomplete`, `failed`.

The report endpoint returns the report object itself (not the envelope): `schema_version`,
`report_type`, `scan_id`, `analysis_type`, `apk`, times, `status`, `severity_summary`,
`findings`, `analyzers`, `errors`, `warnings`, `limitations`, `coverage`, `risk_*`, and
`casual` (plain-language summary).

## Access control
The token (header, or the browser's signed session cookie) is required. Unknown and
unauthorised scans both give 404. Job state is in memory: after a server restart old
scans can no longer be retrieved through the API.

## Status codes
| Code | Meaning (`error.code`) |
|---|---|
| 200 / 202 | OK / accepted |
| 400 | `missing_file`, `invalid_extension`, `invalid_apk`, untrusted Host |
| 403 | `csrf` |
| 404 | `not_found`, `no_report` |
| 409 | `not_ready` |
| 413 | upload too large |
| 429 | `queue_full` |
| 500 | `internal_error` |
