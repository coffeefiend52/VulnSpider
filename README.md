# AI Web Crawler Security

Crawls a website within a given domain and evaluates each page for security
issues, storing results per target so you can work through them by hand. It
is a passive evaluation tool: it reads the responses a normal visitor would
receive and does not send attack payloads.

It is built for running locally against systems you own or are authorized to
test, such as CTF machines. The API requires signing in, but registration is
open and it's served over plain HTTP, and the provided Docker setup binds it
to localhost. Don't expose it to a network without putting it behind TLS.

## What it does

- Crawls same-domain pages up to a configurable page limit and link depth.
  Every request, redirects included, is pinned to a public IP address, so a
  scanned site can't point the crawler at your machine or network.
- Optionally respects `robots.txt` as RFC 9309 specifies: the group for this
  crawler (else `*`), longest-match `Allow`/`Disallow` with `*` and `$`
  wildcards, `Crawl-delay` (capped at 30s), and treating an unreachable
  robots.txt (5xx or no answer) as disallowing the whole site.
- Runs deterministic regex rules over each page's HTML and same-domain
  scripts to flag candidate issues (DOM sinks, dynamic code execution,
  embedded secrets, form and link hygiene). Rule hits are places to look,
  not verdicts.
- Scans each page's HTML and same-domain scripts with an LLM (via
  [Ollama](https://ollama.com)), deterministically (temperature 0), and ties
  each finding back to the real source lines it quotes. Each model call has
  a timeout, and a failed or malformed response is reported as an error
  rather than treated as clean. Content past 32 KB isn't sent to the model,
  and the results say so.
- Checks HTTP response headers and cookies against security best practices,
  including the strength of the Content-Security-Policy itself
  (`'unsafe-inline'`, `'unsafe-eval'`, any-host script sources, ...), and
  flags pages served over plain HTTP.
- Reports the site's TLS certificate (flagging self-signed, untrusted or
  expiring ones) and `robots.txt` rules. A bad certificate doesn't stop the
  scan: pages are still fetched, as they are for CTF machines with
  self-signed certificates.
- Streams results to the frontend as pages are scanned, via Server-Sent
  Events, including every page that was found but not scanned (failed to
  load, not HTML, redirected off-site, blocked by robots.txt) and how many
  links the page limit left unvisited.
- Saves every scan to a local SQLite database as it runs, grouped under its
  target. A scan's results can be reopened later at `/scans/<id>` (also from
  the checklist page's list of scans), and refreshing the page or opening
  it in another tab mid-scan picks up from what's been saved and follows
  the rest. A scan cut short by a server restart keeps what it had found
  and is marked as interrupted.
- Marks findings already decided on the checklist (confirmed, false
  positive, fixed) in the results, with their notes; false positives are
  shown faded.
- Each distinct issue becomes one checklist item for that target, listing the
  pages it was seen on: a missing header is one site-wide item, and a bug in
  a shared script or a repeated template line is one item, not one per page.
  Re-scanning a target updates existing items and keeps the status and notes
  you've recorded.
- Shows what the latest scan made of each item: **not found in latest
  scan** (it revisited the item's pages and the issue was gone, so it's
  probably fixed) or **not rechecked** (it didn't revisit them). Statuses
  are never changed automatically.
- Lets you set each checklist item to `open`, `confirmed`, `false_positive`,
  or `fixed`, add notes, and export the checklist as Markdown.

## Architecture

```
server/                 Flask API (Python)
  app.py                  routes, SSE streaming, checklist endpoints
  accounts.py, auth.py    accounts and sessions; Host allowlist
  crawler/                crawling, SSRF-safe URL fetching, robots.txt, TLS
  analysis/               LLM scanning and anchoring, pre-filter rules,
                          header + cookie checks
  db.py                   SQLite storage for targets, scans, and the checklist
                          (migrates older databases in place on startup)
  schemas.py              Marshmallow schemas: the API's response contract
  export_schema.py        writes the contract to ../schema/api.schema.json
client/                 React 19 + TypeScript + Vite + Mantine UI
  src/types.generated.ts  client types generated from the contract
  scripts/                gen-types.mjs and check-types.mjs
schema/api.schema.json  the shared contract (generated, checked in)
```

The response contract is defined once, in `server/schemas.py`. Changing it
means regenerating the JSON Schema and the client types. Two tests fail if
either step is skipped (see [Contract](#contract) below).

### How a scan flows

```mermaid
flowchart TD
    subgraph Client["Client (React)"]
        signin["Sign in or create an account"]
        form["Scan form:<br/>URL, page and depth limits, model"]
        results["Results view at /scans/&lt;id&gt;:<br/>pages appear as they arrive,<br/>progress bar until done"]
        checklist["Checklist page:<br/>set status, add notes,<br/>open past scans,<br/>export Markdown"]
    end

    subgraph API["API (Flask)"]
        access["Session and Host<br/>allowlist check"]
        validate{"Input valid and<br/>model installed?"}
        sse["Stream events as<br/>Server-Sent Events"]
        record["Save each event<br/>as it's sent"]
        finish["Finish the scan:<br/>update the checklist"]
        scanApi["GET /scans/&lt;id&gt;"]
        checklistApi["Checklist endpoints"]
    end

    subgraph Crawler["Crawler (5 pages in parallel)"]
        setup["Fetch TLS certificate<br/>and robots.txt"]
        frontier["Queue of same-host links,<br/>starting with the URL"]
        allowed{"Allowed by<br/>robots.txt?"}
        fetch["Fetch the page,<br/>pinned to a public IP"]
        analyse["Analyse the page:<br/>header and cookie checks,<br/>regex rules,<br/>LLM scan of HTML and<br/>same-host scripts"]
        finished["Queue empty or<br/>max_pages reached"]
        events["Events:<br/>page, skipped, done"]
    end

    ollama[("Ollama")]
    db[("SQLite")]

    signin --> form
    form -- "POST /crawl" --> access --> validate
    validate -- "no: 400 or 502" --> form
    validate -- yes --> setup --> frontier --> allowed
    allowed -- yes --> fetch --> analyse
    analyse <--> ollama
    analyse -- "new links" --> frontier
    analyse -- "page, with its findings" --> events
    allowed -- "no: skipped" --> events
    fetch -- "failed, not HTML<br/>or off-site: skipped" --> events
    frontier --> finished -- "done: certificate, robots.txt,<br/>pages not visited" --> events
    events --> sse --> results
    sse --> record --> db
    sse -- "when the stream ends" --> finish
    finish -- "one checklist item<br/>per distinct issue" --> db
    results -- "reopen, or follow<br/>a running scan" --> scanApi --> db
    checklist <--> checklistApi <--> db
```

Each page is sent to the client as soon as it has been analysed, so results
build up while the scan runs. The scan is created as `running` when the
stream starts (the first event, `started`, carries its id), and each event
is saved as it's sent. When the stream ends, the scan is marked `complete`,
`failed`, or `stopped` (the client went away), and each distinct issue it
found (including a bad TLS certificate) is added to or updated on the
target's checklist. A running scan records a heartbeat every 30 seconds; one
that stops (the server died) is marked `interrupted` the next time scans are
read, and its findings so far go on the checklist then.

Saved results include each page's HTML, so the Code View works when a scan
is reopened. Request headers sent with a scan (which may carry credentials)
aren't saved, but pages fetched with them are.

## Prerequisites

- Python 3.11+
- Node.js 20+
- [Ollama](https://ollama.com) running locally (or reachable), with a code
  model pulled, e.g. `ollama pull qwen2.5-coder:3b`

## Quick start (Docker)

The simplest way to run the client and API is Docker Compose, with
[Ollama](https://ollama.com) installed on the same machine. See
[DOCKER.md](DOCKER.md).

```bash
docker-compose up --build
```

The client is at `http://localhost:4000` and the API at `http://localhost:5000`.
Ports are bound to `127.0.0.1`, so they aren't reachable from other machines.
The scan database is stored in the `scan_data` volume, so it survives
rebuilds.

## Accounts

Open the client and choose **Create an account**. Anyone who can reach the
client can register; each account's targets, scans and checklists are private
to it. Passwords are hashed with scrypt, and signing in sets an HttpOnly,
`SameSite=Strict` session cookie (valid 30 days, ended server-side on sign
out), so page scripts never see it.

If you're upgrading a database from before accounts existed, its existing
targets and scans are given to the first account you create.

For scripts, sign in with `POST /auth/login` and send the returned
`scanner_session` cookie, or pass its value as `Authorization: Bearer <value>`.

The cookie only works when the client and API share a hostname (only the port
may differ). Use `localhost` for both, not `localhost` for one and `127.0.0.1`
for the other.

The server also rejects requests whose `Host` header isn't in
`ALLOWED_HOSTS`, which blocks DNS-rebinding attacks from pages you visit. If
you serve the API under another name, add it there.

## Scanning local and private targets

By default the crawler only connects to public IP addresses, so a scanned
site can't point it at your machine or network. A scan of `localhost`, a LAN
address or a VPN address fails with "URL resolves to a disallowed address".

To scan your own local app or a CTF machine, list the networks to allow in
`ALLOWED_TARGET_NETWORKS`, as comma-separated CIDRs (a bare address means just
that address). Everything outside them stays blocked, and every address a
hostname resolves to must be allowed. While it's set, any site you scan can
also make the crawler request addresses in those networks, so keep them as
narrow as you can.

| To scan                         | Running the API with | URL to scan                      | `ALLOWED_TARGET_NETWORKS`         |
| ------------------------------- | -------------------- | -------------------------------- | --------------------------------- |
| An app on this machine          | `flask run`          | `http://localhost:5173`          | `127.0.0.0/8`                     |
| An app on this machine          | Docker Compose       | `http://host.docker.internal:5173` | `host.docker.internal`'s address, e.g. `192.168.65.254` |
| A CTF machine on a VPN          | either               | the machine's address            | the VPN subnet, e.g. `10.10.0.0/16` |

With Docker Compose, put the setting in a `.env` file next to
`docker-compose.yml` (it's gitignored) and restart with
`docker-compose up -d`. Inside the container `localhost` is the container
itself, so use `host.docker.internal`. Every address it resolves to must be
allowed; to list them:

```bash
docker compose exec web-crawler-api python -c "import socket; print({a[4][0] for a in socket.getaddrinfo('host.docker.internal', None)})"
```

Docker Desktop (Windows, macOS) provides `host.docker.internal`. On Linux,
add `extra_hosts: ["host.docker.internal:host-gateway"]` to the
`web-crawler-api` service first.

The app you're scanning must accept connections from outside localhost and
the `host.docker.internal` Host header. For a Vite dev server, that means
`server.host: true` and `server.allowedHosts: ['host.docker.internal']`.

## Local development

### Backend

```bash
cd server
pip install -r requirements-dev.txt
flask --app app run --port 5000
```

Environment variables (all optional, sensible defaults apply):

| Variable               | Default                                       | Purpose                                              |
| ---------------------- | --------------------------------------------- | ---------------------------------------------------- |
| `OLLAMA_BASE_URL`      | `http://localhost:11434`                      | Where to reach Ollama                                |
| `OLLAMA_MODEL`         | `qwen2.5-coder:3b`                            | Default model for code scanning                      |
| `OLLAMA_TIMEOUT_SECONDS` | `120`                                       | Timeout for each model call                          |
| `OLLAMA_NUM_PARALLEL`  | `1`                                           | Model calls made at once; match Ollama's own setting |
| `OLLAMA_NUM_PREDICT`   | `2048`                                        | Most tokens the model may write per answer; stops a model stuck repeating itself |
| `OLLAMA_NUM_CTX`       | `16384`                                       | Model context window in tokens; must fit a 32 KB page |
| `CORS_ORIGINS`         | `http://localhost:3000,http://localhost:4000,http://localhost:5173` | Allowed frontend origins |
| `ALLOWED_HOSTS`        | `localhost,127.0.0.1,[::1]`                   | Host header names the API answers to                 |
| `ALLOWED_TARGET_NETWORKS` | (empty)                                    | Local or private networks (CIDRs) the crawler may scan; see [below](#scanning-local-and-private-targets) |
| `GUNICORN_THREADS`     | `8`                                           | Threads per gunicorn worker (Docker image only)      |
| `SCAN_DB_PATH`         | `scans.sqlite3`                               | Path to the SQLite database for scans and checklists |

### Frontend

```bash
cd client
npm install
npm run dev
```

The client calls the API at `http://localhost:5000`. To use another address,
set it in `client/.env`:

```
VITE_API_URL=http://localhost:5000
```

## API

| Endpoint                                         | Method | Description                                                    |
| ------------------------------------------------ | ------ | -------------------------------------------------------------- |
| `/auth/register`                                 | POST   | `{"username", "password"}` → creates an account, signs in      |
| `/auth/login`                                    | POST   | `{"username", "password"}` → sets the session cookie           |
| `/auth/logout`                                   | POST   | Clears the session cookie                                      |
| `/auth/session`                                  | GET    | `{"username"}` if signed in, 401 if not                        |
| `/crawl`                                         | POST   | Runs a scan and streams results as Server-Sent Events          |
| `/models`                                        | GET    | Lists available Ollama models                                  |
| `/targets`                                       | GET    | Lists targets, with a count of scans for each                  |
| `/targets/<id>/scans`                            | GET    | Lists scans for a target                                       |
| `/scans/<id>`                                    | GET    | A saved scan's results; `?after=` returns only newer ones      |
| `/targets/<id>/checklist`                        | GET    | Lists checklist items; optional `?status=` filter              |
| `/targets/<id>/checklist/<fingerprint>`          | PATCH  | Updates an item's `status` and/or `notes`                      |
| `/targets/<id>/checklist.md`                     | GET    | Exports the checklist as Markdown                              |
| `/health`                                        | GET    | Health check (no auth needed)                                  |

Every endpoint except `/health`, `/auth/register` and `/auth/login` returns
401 without a valid session. `/targets/<id>/...` returns 404 for a target that
belongs to another account.

`POST /crawl` body:

```json
{
  "url": "https://example.com",
  "max_pages": 50,
  "max_depth": 5,
  "respect_robots": false,
  "model": "qwen2.5-coder:3b"
}
```

`max_pages` is 1–200 and `max_depth` 1–20 (omit it for no limit). `model`
must be installed in Ollama; an untagged name means `:latest`. Invalid input,
including an unknown model, returns 400 with per-field messages, and an
unreachable Ollama returns 502, before any crawling starts.

The response is a stream of `data: <json>` events, each with a `type`:

| `type`    | Sent                                                                                     |
| --------- | ---------------------------------------------------------------------------------------- |
| `page`    | once per scanned page, with all of its findings                                          |
| `skipped` | once per page found but not scanned, with a `reason` and `message`                       |
| `done`    | last: the TLS certificate, robots.txt, and `pages_not_visited` (cut off by `max_pages`) |
| `error`   | instead of `done`, if the scan itself failed                                             |

## Contract

The JSON the API sends is described by Marshmallow schemas in
`server/schemas.py`. The client's types are generated from that description.

When you change a schema:

```bash
cd server && make schema          # writes ../schema/api.schema.json
cd client && npm run gen:types    # writes src/types.generated.ts
```

Two checks keep these in sync:

- `make test` (server) fails if `schema/api.schema.json` doesn't match
  `schemas.py`.
- `npm run check:types` (client) fails if `types.generated.ts` doesn't match
  the schema file. It regenerates the file, so review and commit the result
  when it fails.

The streaming and read endpoints (`/crawl`, `/models`, and the target and
checklist GETs) validate their responses against these schemas before sending
them, so a payload that drifts from the contract is reported as an error.

## Testing

```bash
cd server && make test      # pytest
cd client && npm test       # vitest
```

## Linting & formatting

```bash
cd server && make check    # ruff, sorted-keys check, black --check, then tests
cd client && npm run lint  # eslint
cd client && npm run format
cd client && npm run check:types
```

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the server's
`make check` steps on Python 3.11 and the client's lint, format, type and
test checks on every push to `master` and every pull request.
