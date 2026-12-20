# Exposure stage 4 — build and run

Python 3.12, standard library only. No setup beyond Docker.

```
docker build -t exposure-s1 .
docker run -d --name exposure -p 18080:8080 -e PORT=8080 -v exposure-data:/data exposure-s1
curl http://localhost:18080/health
```

Run the build from this folder (`stage-1/`). The service listens on `$PORT`
(default 8080) and is healthy as soon as the journal is replayed (well under 1 s).

## Durability

Every state-changing request (and every idempotent refusal) is appended to
`$DATA_DIR/journal.jsonl` (default `/data`) and fsynced **before** the response
is sent. On start the journal is replayed through the same domain code, so the
service survives `docker restart` and `docker kill -s KILL`. A torn last line
left by a crash is discarded (its response was never sent). `POST /_test/reset`
and `POST /_test/import` atomically replace the journal.

Restart check: `docker kill -s KILL exposure && docker start exposure`.

## Layout

- `server.py` — HTTP, auth, check order, idempotency, yanks, freezes, amendments, withdrawals and acceptances routes, late-scan rule (a scan may trail the highest day by 14), `as_of`/`known` pass-through, export v4 (imports stage-1 to stage-3 exports)
- `journal.py` — fsynced append-only journal with atomic rewrite
- `domain.py`, `validation.py`, `versions.py` — business logic, validation, per-ecosystem version order
- `dashboard.py`, `dashboard.html` — `GET /dashboard` operations page (no token, no external hosts)
- `tests/` — `python -m unittest discover -s tests` (needs the modules above)

## Known limits

- Dense random requires (300 deployments x 30 packages, 30 packages with 100 releases each, 0-3 requires per release, 600 advisories, 1,000 slots) plan in about 0.9-1.0 s through `POST /plans`.
- An adversarial chain in which every release requires 10 earlier packages, running through all 100 packages, plans in about 4 s at 1,000 slots, above the 1 s per-request limit.

