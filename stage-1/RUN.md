# Exposure stage 1 — build and run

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

- `server.py` — HTTP, auth, check order, idempotency, export/import
- `journal.py` — fsynced append-only journal with atomic rewrite
- `domain.py`, `validation.py` — pure business logic and request validation
- `tests/` — `python -m unittest discover -s tests` (needs the modules above)
