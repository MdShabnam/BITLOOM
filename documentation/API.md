# REST API (all under `/api`, JSON; `Authorization: Bearer <token>`; file downloads also accept `?token=`)
Roles: `admin` > `analyst` (write) > `viewer` (read-only).

| Method & path | Purpose |
|---|---|
| POST `/auth/register`, `/auth/login`, `/auth/logout`; GET `/auth/me` | Authentication (first user = admin) |
| GET `/users`, PATCH `/users/{id}` | User management (admin) |
| GET/PUT `/settings` | Global settings |
| GET `/dashboard?case_id=` | Aggregates computed from the database |
| GET/POST `/cases`, GET/PATCH `/cases/{id}` | Case management |
| POST `/cases/{id}/evidence` (multipart: file, kind, source_description, acquired_by, source_timezone, reference_time) | Acquire evidence: hash, read-only store, verified working copy |
| POST `/cases/{id}/evidence/sample` | Generate benign synthetic scenario |
| GET `/cases/{id}/evidence`, GET `/evidence` | Inventory |
| POST `/evidence/{id}/verify` | Re-hash original + working copy |
| POST `/evidence/{id}/analyze` | Queue background pipeline run |
| GET `/cases/{id}/runs`, GET `/runs/{id}` | Run status/progress/summary |
| GET `/runs/{id}/mft`, `/carved`, `/fragments`, `/indicators`, `/ransomware`, `/timeline` | Results (filter/sort/page via query) |
| GET `/carved/{id}/download`, POST `/carved/{id}/verify` | Recovered file + hash re-check |
| PATCH `/indicators/{id}`, `/rw_artifacts/{id}` | Analyst review |
| GET `/ml/models`, `/ml/models/{v}/metrics`; POST `/ml/models/{v}/activate`, `/ml/train`; GET `/ml/train/status`; POST `/ml/classify`; GET `/ml/predictions` | ML management & prediction history |
| GET `/audit`, `/audit/verify`, `/audit/blocks`; POST `/audit/seal` | Hash chain |
| GET `/evidence/{id}/provenance` | Provenance record |
| POST `/runs/{id}/report` {fmt: pdf/html/json}; GET `/cases/{id}/reports`, `/reports/{id}/download` | Reports |
| POST `/evaluation/run`; GET `/evaluation`, `/evaluation/{id}`, `/evaluation/{id}/download?fmt=csv|json|html` | A/B/C experiments |
| POST `/cases/{id}/mobile/import`; GET `/cases/{id}/mobile`, `/mobile/{id}/artifacts`; POST `/mobile/{id}/verify` | ALEAPP/iLEAPP extension |
