# Exposure Stage 1 Service

HTTP backend implementing Stage 1 of the Exposure specification (deployments, releases, advisories, scans, exposures, daily patch plans, risk summary, idempotent retries, crash-safe SQLite WAL persistence, and state export/import).

## Build and Run with Docker

Build the image and start the container on port `8080` with no manual setup:

```sh
docker build -t exposure-stage1 .
docker run -d --name exposure-stage1 -p 8080:8080 -e PORT=8080 exposure-stage1
```

To verify health:

```sh
curl -s http://127.0.0.1:8080/health
```

Expected response: `{"status":"ok"}`.

## Run Locally (without Docker)

Requires Python 3.12+ and the dependencies in `requirements.txt`:

```sh
python -m pip install -r requirements.txt
PORT=8080 DATA_DIR=./data python -m uvicorn app.main:app --host 0.0.0.0 --port 8080 --workers 1
```

On Windows PowerShell:

```powershell
$env:PORT = "8080"
$env:DATA_DIR = ".\data"
python -m uvicorn app.main:app --host 0.0.0.0 --port 8080 --workers 1
```

## Storage & Restart Persistence

State is persisted to `$DATA_DIR/exposure.db` using SQLite in `WAL` mode (`synchronous=NORMAL`) with atomic transactions (`BEGIN IMMEDIATE ... COMMIT`). All accepted state changes and recorded idempotency responses survive process restarts, including `SIGKILL`.
