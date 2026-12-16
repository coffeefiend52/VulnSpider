import json
import logging
import os
import re
import threading
from datetime import UTC, datetime
from urllib.parse import urlparse

import requests as http_client
from flask import Flask, Response, g, jsonify, request, stream_with_context
from flask_cors import CORS
from marshmallow import Schema, ValidationError, fields, post_load, validate

import accounts
import auth
import db
from analysis.code_analysis import OLLAMA_BASE_URL, OLLAMA_MODEL
from crawler.crawler import crawl_website_stream
from crawler.url_utils import _is_ssrf_safe
from db import CHECKLIST_STATUSES
from schemas import (
    SSE_EVENT_SCHEMAS,
    ChecklistResponse,
    ModelsResponse,
    ScanResults,
    ScansResponse,
    SessionResponse,
    TargetsResponse,
)

logging.basicConfig(
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)

app = Flask(__name__)

_cors_origins = [
    o.strip()
    for o in os.environ.get(
        # 3000 is the Vite dev server (client/vite.config.ts), 4000 the
        # docker-compose client, 5173 Vite's default port.
        "CORS_ORIGINS",
        "http://localhost:3000,http://localhost:4000,http://localhost:5173",
    ).split(",")
    if o.strip()
]
# Match all routes so /models and any future endpoints are also covered.
# supports_credentials lets the browser send the session cookie cross-port.
CORS(app, resources={r"/*": {"origins": _cors_origins}}, supports_credentials=True)

db.init_db()

app.config["ALLOWED_HOSTS"] = auth.allowed_hosts()

# Reachable without a session: the container healthcheck, and signing in/up.
_PUBLIC_ENDPOINTS = {"health_check", "login", "register"}


@app.before_request
def enforce_access_control():
    if not auth.host_is_allowed(request.host, app.config["ALLOWED_HOSTS"]):
        logger.warning("Rejected request with Host %r", request.host)
        return jsonify({"error": "host not allowed"}), 403
    # CORS preflights carry no credentials; flask-cors answers them.
    if request.method == "OPTIONS" or request.endpoint in _PUBLIC_ENDPOINTS:
        return None
    user = accounts.session_user(auth.presented_token(request))
    if user is None:
        return jsonify({"error": "authentication required"}), 401
    g.user = user
    # Every /targets/<id>/... route is scoped to the signed-in user here, in
    # one place, so a new route can't forget the check. Someone else's target
    # is reported as missing rather than forbidden, to not reveal it exists.
    view_args = request.view_args or {}
    target_id = view_args.get("target_id")
    if target_id is not None and not db.target_belongs_to(target_id, user["id"]):
        return jsonify({"error": "target not found"}), 404
    scan_id = view_args.get("scan_id")
    if scan_id is not None and not db.scan_belongs_to(scan_id, user["id"]):
        return jsonify({"error": "scan not found"}), 404
    return None


class CredentialsSchema(Schema):
    username = fields.Str(required=True)
    password = fields.Str(required=True)


class RegisterSchema(Schema):
    username = fields.Str(
        required=True,
        validate=validate.Regexp(
            accounts.USERNAME_PATTERN, error=accounts.USERNAME_RULE
        ),
    )
    password = fields.Str(
        required=True,
        validate=validate.Length(
            max=accounts.MAX_PASSWORD_LENGTH, min=accounts.MIN_PASSWORD_LENGTH
        ),
    )


credentials_schema = CredentialsSchema()
register_schema = RegisterSchema()


def _signed_in_response(user_id: int, username: str, status: int) -> Response:
    token = accounts.create_session(user_id)
    response = jsonify(_session_payload(username))
    response.status_code = status
    response.set_cookie(
        auth.COOKIE_NAME,
        token,
        httponly=True,
        max_age=int(accounts.SESSION_LIFETIME.total_seconds()),
        samesite="Strict",
        secure=request.is_secure,
    )
    return response


def _session_payload(username: str) -> dict:
    payload = SessionResponse().dump({"username": username})
    SessionResponse().load(payload)
    return payload


@app.route("/auth/register", methods=["POST"])
def register():
    try:
        body = register_schema.load(request.get_json(silent=True) or {})
    except ValidationError as err:
        return jsonify({"error": err.messages}), 400
    try:
        user_id = accounts.create_account(body["username"], body["password"])
    except accounts.UsernameTaken:
        return jsonify({"error": {"username": ["That username is taken"]}}), 409
    logger.info("Registered account %s", body["username"])
    return _signed_in_response(user_id, body["username"], 201)


@app.route("/auth/login", methods=["POST"])
def login():
    try:
        body = credentials_schema.load(request.get_json(silent=True) or {})
    except ValidationError as err:
        return jsonify({"error": err.messages}), 400
    password = body["password"][: accounts.MAX_PASSWORD_LENGTH + 1]
    user = accounts.authenticate(body["username"], password)
    if user is None:
        logger.warning(
            "Failed login for %r from %s", body["username"], request.remote_addr
        )
        return jsonify({"error": "Incorrect username or password"}), 401
    return _signed_in_response(user["id"], user["username"], 200)


@app.route("/auth/logout", methods=["POST"])
def logout():
    accounts.delete_session(auth.presented_token(request))
    response = Response(status=204)
    response.delete_cookie(auth.COOKIE_NAME, httponly=True, samesite="Strict")
    return response


@app.route("/auth/session", methods=["GET"])
def session_status():
    # Reaching this handler at all means enforce_access_control found a session.
    return jsonify(_session_payload(g.user["username"])), 200


MAX_CUSTOM_HEADERS = 20
MAX_HEADER_NAME_LENGTH = 100
MAX_HEADER_VALUE_LENGTH = 8192

# A header name is an RFC 9110 token.
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
# Visible characters, spaces and tabs, not starting or ending with either:
# a line break would let a value add headers of its own.
_HEADER_VALUE = re.compile(
    r"(?:[^\x00-\x20\x7f](?:[^\x00-\x08\x0a-\x1f\x7f]*[^\x00-\x20\x7f])?)?"
)

# Headers that decide how a request is framed or routed rather than what it
# asks the site, which the HTTP library sets itself. Host in particular is
# where the connection, pinned to the checked address, says it's going.
FORBIDDEN_HEADERS = frozenset(
    {
        "connection",
        "content-length",
        "expect",
        "host",
        "keep-alive",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)


def _validate_custom_headers(headers: dict) -> None:
    """Raise ValidationError unless *headers* can be sent as they are."""
    if len(headers) > MAX_CUSTOM_HEADERS:
        raise ValidationError(f"At most {MAX_CUSTOM_HEADERS} custom headers")
    seen = set()
    for name, value in headers.items():
        if len(name) > MAX_HEADER_NAME_LENGTH or not _HEADER_NAME.fullmatch(name):
            raise ValidationError(f"{name!r} isn't a valid header name")
        if name.lower() in FORBIDDEN_HEADERS:
            raise ValidationError(f"{name} is set by the scanner and can't be changed")
        if name.lower() in seen:
            raise ValidationError(f"{name} is given more than once")
        seen.add(name.lower())
        if len(value) > MAX_HEADER_VALUE_LENGTH:
            raise ValidationError(
                f"{name}'s value is longer than {MAX_HEADER_VALUE_LENGTH} characters"
            )
        if not _HEADER_VALUE.fullmatch(value):
            raise ValidationError(
                f"{name}'s value can't contain line breaks or control characters, "
                "or start or end with a space"
            )


class CrawlRequestSchema(Schema):
    url = fields.URL(required=True)
    # The user's own headers for the site (e.g. credentials), sent only to its
    # origin (crawler.url_utils.safe_get) and never saved.
    headers = fields.Dict(
        keys=fields.Str(),
        load_default=dict,
        validate=_validate_custom_headers,
        values=fields.Str(),
    )
    max_pages = fields.Int(load_default=50, validate=validate.Range(max=200, min=1))
    max_depth = fields.Int(
        allow_none=True, load_default=None, validate=validate.Range(max=20, min=1)
    )
    respect_robots = fields.Bool(load_default=False)
    model = fields.Str(
        load_default=OLLAMA_MODEL,
        validate=validate.Regexp(r"\S", error="must be non-empty"),
    )

    @post_load
    def process_url(self, data, **kwargs):
        """Validate URL scheme and SSRF safety, then extract base_url."""
        url = data["url"]
        parsed_url = urlparse(url)

        if parsed_url.scheme not in ("http", "https"):
            raise ValidationError({"url": "Only http and https URLs are allowed"})

        if not _is_ssrf_safe(parsed_url.hostname):
            raise ValidationError(
                {
                    "url": "URL resolves to a disallowed address. Local and "
                    "private addresses can only be scanned if the server's "
                    "ALLOWED_TARGET_NETWORKS setting includes them."
                }
            )

        data["base_url"] = f"{parsed_url.scheme}://{parsed_url.netloc}"
        return data


class ChecklistPatchSchema(Schema):
    notes = fields.Str(load_default=None)
    status = fields.Str(load_default=None, validate=validate.OneOf(CHECKLIST_STATUSES))


crawl_schema = CrawlRequestSchema()
checklist_patch_schema = ChecklistPatchSchema()


def _validate_sse_event(event: dict) -> dict:
    """Round-trip *event* through its schema (schemas.py) before it's sent.

    Dumping strips anything that isn't part of the documented contract, and
    reloading enforces that every required field is actually present, so a
    payload that drifts from the schema fails loudly here instead of quietly
    reaching the client malformed.
    """
    schema = SSE_EVENT_SCHEMAS[event["type"]]()
    dumped = schema.dump(event)
    schema.load(dumped)
    return dumped


@app.route("/crawl", methods=["POST"])
def crawl():
    try:
        params = crawl_schema.load(request.get_json(silent=True))
    except ValidationError as err:
        return jsonify({"error": err.messages}), 400

    # Check the model up front: an unknown name (or Ollama being down) would
    # otherwise fail every page of the crawl, one LLM call at a time. This
    # also bounds code_analysis's per-model client cache to real models.
    try:
        installed = _installed_models()
    except http_client.RequestException as e:
        logger.warning("Failed to reach Ollama API: %s", e)
        return jsonify({"error": "Could not reach Ollama to run the scan"}), 502
    model = _resolve_model(params["model"], installed)
    if model is None:
        message = f"Model '{params['model']}' isn't installed in Ollama. " + (
            f"Installed: {', '.join(installed)}." if installed else "None are."
        )
        return jsonify({"error": {"model": [message]}}), 400
    params["model"] = model

    # Custom header values may be credentials, so only their names are saved:
    # enough to see a scan ran signed in, and to fill the names in again.
    options = {
        "header_names": list(params["headers"]),
        "max_depth": params["max_depth"],
        "max_pages": params["max_pages"],
        "model": params["model"],
        "respect_robots": params["respect_robots"],
        "url": params["url"],
    }

    started_at = datetime.now(UTC).isoformat()
    user_id = g.user["id"]
    base_url = params["base_url"]

    def send(event):
        return f"data: {json.dumps(_validate_sse_event(event))}\n\n"

    def generate():
        # Created here rather than before the response, so a scan only exists
        # once its stream does, and is always finished below.
        try:
            scan_id, target_id = db.start_scan(
                user_id, base_url, options, started_at=started_at
            )
        except Exception as e:
            logger.exception("Failed to start scan for %s", base_url)
            yield send({"message": f"Couldn't save the scan: {e}", "type": "error"})
            return

        stop_heartbeat = _start_heartbeat(scan_id)
        status = "failed"
        try:
            yield send({"scan_id": scan_id, "target_id": target_id, "type": "started"})
            for event in crawl_website_stream(
                params["url"],
                base_url,
                headers=params["headers"],
                max_depth=params["max_depth"],
                max_pages=params["max_pages"],
                model=params["model"],
                respect_robots=params["respect_robots"],
            ):
                if event["type"] == "page":
                    event = {
                        **event,
                        "page": db.annotate_fingerprints(base_url, event["page"]),
                    }
                validated = _validate_sse_event(event)
                _save_event(scan_id, base_url, validated)
                yield f"data: {json.dumps(validated)}\n\n"
            status = "complete"
        except GeneratorExit:
            # The client went away: Stop scan, a closed tab, a lost network.
            status = "stopped"
            raise
        except Exception as e:
            yield send({"message": str(e), "type": "error"})
        finally:
            stop_heartbeat()
            try:
                db.finish_scan(scan_id, status)
            except Exception:
                logger.exception("Failed to finish scan %s", scan_id)

    return Response(
        stream_with_context(generate()),
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
        mimetype="text/event-stream",
    )


def _save_event(scan_id: int, base_url: str, event: dict) -> None:
    """Save a stream event. A failure is logged, not sent: the scan can go
    on, only reopening it later will be missing this event."""
    try:
        db.record_event(scan_id, base_url, event)
    except Exception:
        logger.exception("Failed to save a %s event of scan %s", event["type"], scan_id)


def _start_heartbeat(scan_id: int):
    """Mark the scan alive every db.HEARTBEAT_SECONDS, from a thread of its
    own: one page can take minutes to analyse, longer than the time after
    which a silent scan counts as interrupted. Returns a function that stops
    it."""
    stopped = threading.Event()

    def beat():
        while not stopped.wait(db.HEARTBEAT_SECONDS):
            try:
                db.touch_scan(scan_id)
            except Exception:
                logger.exception("Heartbeat failed for scan %s", scan_id)

    threading.Thread(daemon=True, name=f"scan-{scan_id}-heartbeat", target=beat).start()
    return stopped.set


def _installed_models() -> list[str]:
    """Names of the models Ollama has installed. Raises RequestException."""
    resp = http_client.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=5)
    resp.raise_for_status()
    return [m["name"] for m in resp.json().get("models", [])]


def _resolve_model(name: str, installed: list[str]) -> str | None:
    """The installed model *name* refers to, or None.

    A name without a tag means ":latest", as it does for Ollama itself.
    """
    name = name.strip()
    for candidate in (name, f"{name}:latest"):
        if candidate in installed:
            return candidate
    return None


@app.route("/models", methods=["GET"])
def list_models():
    try:
        models = _installed_models()
        payload = ModelsResponse().dump({"default": OLLAMA_MODEL, "models": models})
        ModelsResponse().load(payload)
        return jsonify(payload), 200
    except http_client.RequestException as e:
        logger.warning("Failed to reach Ollama API: %s", e)
        return (
            jsonify(
                {
                    "default": OLLAMA_MODEL,
                    "error": "Could not reach Ollama API",
                    "models": [],
                }
            ),
            502,
        )


def _validated_json(schema_cls, payload):
    schema = schema_cls()
    dumped = schema.dump(payload)
    schema.load(dumped)
    return jsonify(dumped), 200


@app.route("/targets", methods=["GET"])
def get_targets():
    return _validated_json(TargetsResponse, {"targets": db.list_targets(g.user["id"])})


@app.route("/targets/<int:target_id>/scans", methods=["GET"])
def get_scans(target_id):
    return _validated_json(ScansResponse, {"scans": db.list_scans(target_id)})


@app.route("/scans/<int:scan_id>", methods=["GET"])
def get_scan(scan_id):
    after = request.args.get("after", default=0, type=int)
    results = db.get_scan_results(scan_id, after=max(after, 0))
    if results is None:
        return jsonify({"error": "scan not found"}), 404
    return _validated_json(ScanResults, results)


@app.route("/targets/<int:target_id>/checklist", methods=["GET"])
def get_checklist(target_id):
    items = db.list_checklist(target_id, status=request.args.get("status"))
    return _validated_json(ChecklistResponse, {"items": items})


@app.route("/targets/<int:target_id>/checklist/<fingerprint>", methods=["PATCH"])
def patch_checklist_item(target_id, fingerprint):
    try:
        body = checklist_patch_schema.load(request.get_json(silent=True) or {})
    except ValidationError as err:
        return jsonify({"error": err.messages}), 400
    updated = db.update_checklist_item(
        target_id, fingerprint, notes=body["notes"], status=body["status"]
    )
    if not updated:
        return jsonify({"error": "item not found, or nothing to update"}), 404
    return jsonify({"ok": True}), 200


@app.route("/targets/<int:target_id>/checklist.md", methods=["GET"])
def export_checklist(target_id):
    try:
        markdown = db.export_checklist_markdown(target_id)
    except KeyError:
        return jsonify({"error": "target not found"}), 404
    return Response(markdown, mimetype="text/markdown")


@app.route("/health", methods=["GET"])
def health_check():
    return jsonify({"service": "ai_web_crawler_security", "status": "healthy"}), 200
