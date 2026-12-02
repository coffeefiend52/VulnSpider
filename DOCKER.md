# Docker Setup for AI Web Crawler Security Server

## Quick Start

### Using Docker Compose (Recommended)
```bash
# Build and run the application
docker-compose up --build

# Run in background
docker-compose up -d --build

# View logs
docker-compose logs -f

# Stop the application
docker-compose down
```

On startup the API container pulls its model (`OLLAMA_MODEL`) from Ollama
before serving, so the first start can take a while, and the container exits
if it can't reach Ollama.

### Using Docker directly
The API container needs to reach an Ollama server. Without
`OLLAMA_BASE_URL` it looks for Ollama inside its own container and exits, so
point it at one, e.g. Ollama running on the host. `host.docker.internal` works
as-is on Docker Desktop; on Linux, also pass
`--add-host=host.docker.internal:host-gateway`.

```bash
# Build the image
docker build -t ai-web-crawler-server ./server

# Run the container
docker run -p 127.0.0.1:5000:5000 -v scan_data:/data \
  -e OLLAMA_BASE_URL=http://host.docker.internal:11434 \
  ai-web-crawler-server

# Run in background
docker run -d -p 127.0.0.1:5000:5000 -v scan_data:/data \
  -e OLLAMA_BASE_URL=http://host.docker.internal:11434 \
  --name web-crawler ai-web-crawler-server
```

## Development

### Local Development with Docker
Mounting `./server` over `/app` runs your working copy without rebuilding the
image. The server doesn't reload on changes, so restart the container after
editing (`docker restart <container>`).

```bash
docker build -t ai-web-crawler-dev ./server

docker run -p 127.0.0.1:5000:5000 -v ${PWD}/server:/app -v scan_data:/data \
  -e OLLAMA_BASE_URL=http://host.docker.internal:11434 \
  ai-web-crawler-dev
```

### Environment Variables
The full list, with defaults, is in the README's
[Local development](README.md#local-development) table. The ones most often
changed for Docker:

- `OLLAMA_BASE_URL`: Where to reach Ollama (compose sets
  `http://ollama:11434`)
- `OLLAMA_MODEL`: The model to pull on startup and scan with by default
- `OLLAMA_NUM_CTX`: Model context window in tokens (default `16384`). Larger
  uses more memory while scanning; if Ollama runs out, lower it.
- `ALLOWED_HOSTS`: Host header names the API answers to
  (default `localhost,127.0.0.1,[::1]`)
- `CORS_ORIGINS`: Allowed frontend origins (compose sets
  `http://localhost:4000`)
- `GUNICORN_THREADS`: Threads per gunicorn worker (default `8`); each running
  scan holds one
- `SCAN_DB_PATH`: Path to the SQLite database (`/data/scans.sqlite3` in the image)

The client image has one setting, the API address it calls from the browser.
It's fixed when the image is built (default `http://localhost:5000`); to
change it, add `args: { VITE_API_URL: ... }` under the client's `build:` in
`docker-compose.yml`, or pass `--build-arg VITE_API_URL=...` to `docker build`.
`client/.env` isn't copied into the image.

### Data
Scans and checklists are stored in SQLite at `/data`. The compose file mounts
the `scan_data` volume there, so data survives rebuilds. The `docker run`
examples above mount the same named volume. Remove it with
`docker volume rm scan_data` only if you want to delete your scan history.

A new image migrates an older database in place the first time it starts.
To keep a copy first:

```bash
docker compose cp web-crawler-api:/data/scans.sqlite3 ./scans-backup.sqlite3
```

To restore one, stop the API, copy it back, and hand it back to the
container's user before starting again. A copied-in file is owned by root,
which the API can't write to, so it would fail to start:

```bash
docker compose stop web-crawler-api
docker compose cp ./scans-backup.sqlite3 web-crawler-api:/data/scans.sqlite3
docker compose run --rm --no-deps -u root --entrypoint chown web-crawler-api \
  appuser:appuser /data/scans.sqlite3
docker compose start web-crawler-api
```

### Ports
Ports are published on `127.0.0.1` only, so the API isn't reachable from other
machines. The API requires signing in, but registration is open and it's
served over plain HTTP, so if you do expose it beyond this machine, put it
behind TLS and add the hostname to `ALLOWED_HOSTS`.

## Health Check
The container includes a health check endpoint at `/health` that returns:
```json
{
  "status": "healthy",
  "service": "ai_web_crawler_security"
}
```

## Security Features
- ✅ User accounts (scrypt-hashed passwords, HttpOnly session cookies), with per-user data
- ✅ Host header allowlist (blocks DNS rebinding)
- ✅ Client served with a strict Content-Security-Policy (scripts only from
  itself, connections only to the API) and anti-framing, nosniff and
  no-referrer headers ([client/nginx/default.conf.template](client/nginx/default.conf.template))
- ✅ Non-root user execution
- ✅ Minimal base image (python:3.11-slim)
- ✅ No cache pip installations
- ✅ Health checks included
- ✅ Proper .dockerignore for smaller builds

## Production Deployment

The image always runs the production server (gunicorn), so there's no
separate production mode to switch on.

### With Docker Compose
```bash
docker-compose up -d --build
```

### Manual Deployment
```bash
docker build -t ai-web-crawler-prod ./server

# Run with restart policy
docker run -d \
  --name web-crawler-prod \
  --restart unless-stopped \
  -p 127.0.0.1:5000:5000 \
  -v scan_data:/data \
  -e OLLAMA_BASE_URL=http://host.docker.internal:11434 \
  ai-web-crawler-prod
```

## Monitoring
```bash
# View container logs
docker logs web-crawler

# Monitor resource usage
docker stats web-crawler

# Check health
curl http://localhost:5000/health
```
