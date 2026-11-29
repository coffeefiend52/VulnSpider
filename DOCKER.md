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

### Using Docker directly
```bash
# Build the image
docker build -t ai-web-crawler-server ./server

# Run the container
docker run -p 127.0.0.1:5000:5000 -v scan_data:/data ai-web-crawler-server

# Run in background
docker run -d -p 127.0.0.1:5000:5000 -v scan_data:/data --name web-crawler ai-web-crawler-server
```

## Development

### Local Development with Docker
```bash
# Build development image
docker build -t ai-web-crawler-dev ./server

# Run with volume mounting for live reload
docker run -p 127.0.0.1:5000:5000 -v ${PWD}/server:/app -v scan_data:/data ai-web-crawler-dev
```

### Environment Variables
- `ALLOWED_HOSTS`: Host header names the API answers to
  (default `localhost,127.0.0.1,[::1]`)
- `GUNICORN_THREADS`: Threads per gunicorn worker (default `8`)
- `PYTHONUNBUFFERED`: Ensures Python output is sent straight to terminal
- `SCAN_DB_PATH`: Path to the SQLite database (`/data/scans.sqlite3` in the image)

### Data
Scans and checklists are stored in SQLite at `/data`. The compose file mounts
the `scan_data` volume there, so data survives rebuilds. The `docker run`
examples above mount the same named volume. Remove it with
`docker volume rm scan_data` only if you want to delete your scan history.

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
- ✅ Non-root user execution
- ✅ Minimal base image (python:3.11-slim)
- ✅ No cache pip installations
- ✅ Health checks included
- ✅ Proper .dockerignore for smaller builds

## Production Deployment

### With Docker Compose
```bash
# Production deployment
FLASK_ENV=production docker-compose up -d --build
```

### Manual Deployment
```bash
# Build production image
docker build -t ai-web-crawler-prod ./server

# Run with restart policy
docker run -d \
  --name web-crawler-prod \
  --restart unless-stopped \
  -p 127.0.0.1:5000:5000 \
  -v scan_data:/data \
  -e FLASK_ENV=production \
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
