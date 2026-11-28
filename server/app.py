import json
import logging
import os
from urllib.parse import urlparse

import requests as http_client
from flask import Flask, Response, jsonify, request, stream_with_context
from flask_cors import CORS
from marshmallow import Schema, ValidationError, fields, post_load

import db
from analysis.code_analysis import OLLAMA_BASE_URL, OLLAMA_MODEL
from crawler.crawler import crawl_website_stream
from crawler.url_utils import _is_ssrf_safe
from schemas import (
    SSE_EVENT_SCHEMAS,
    ChecklistResponse,
    ModelsResponse,
    ScansResponse,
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
        "CORS_ORIGINS", "http://localhost:5173,http://localhost:4000"
    ).split(",")
    if o.strip()
]
# Match all routes so /models and any future endpoints are also covered
CORS(app, resources={r"/*": {"origins": _cors_origins}})

db.init_db()


class CrawlRequestSchema(Schema):
    url = fields.URL(required=True)
    headers = fields.Dict(missing={})
    max_pages = fields.Int(
        missing=50,
        validate=lambda x: 1 <= x <= 200 or ValueError("must be between 1 and 200"),
    )
    max_depth = fields.Int(
        allow_none=True,
        missing=None,
        validate=lambda x: x is None
        or (1 <= x <= 20 or ValueError("must be between 1 and 20")),
    )
    respect_robots = fields.Bool(missing=False)
    model = fields.Str(
        missing=OLLAMA_MODEL,
        validate=lambda x: x.strip() or ValueError("must be non-empty"),
    )

    @post_load
    def process_url(self, data, **kwargs):
        """Validate URL scheme and SSRF safety, then extract base_url."""
        url = data["url"]
        parsed_url = urlparse(url)

        if parsed_url.scheme not in ("http", "https"):
            raise ValidationError({"url": "Only http and https URLs are allowed"})

        if not _is_ssrf_safe(parsed_url.hostname):
            raise ValidationError({"url": "URL resolves to a disallowed address"})

        data["base_url"] = f"{parsed_url.scheme}://{parsed_url.netloc}"
        return data


crawl_schema = CrawlRequestSchema()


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
        params = crawl_schema.load(request.get_json())
    except ValidationError as err:
        return jsonify({"error": err.messages}), 400

    options = {
        "max_depth": params["max_depth"],
        "max_pages": params["max_pages"],
        "model": params["model"],
        "respect_robots": params["respect_robots"],
    }

    def generate():
        pages = []
        status = "failed"
        try:
            for event in crawl_website_stream(
                params["url"],
                params["base_url"],
                headers=params["headers"],
                max_depth=params["max_depth"],
                max_pages=params["max_pages"],
                model=params["model"],
                respect_robots=params["respect_robots"],
            ):
                if event["type"] == "page":
                    pages.append(event["page"])
                yield f"data: {json.dumps(_validate_sse_event(event))}\n\n"
            status = "complete"
        except Exception as e:
            error_event = _validate_sse_event({"message": str(e), "type": "error"})
            yield f"data: {json.dumps(error_event)}\n\n"
        finally:
            try:
                db.record_scan(params["base_url"], options, pages, status)
            except Exception:
                logger.exception("Failed to record scan for %s", params["base_url"])

    return Response(
        stream_with_context(generate()),
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
        mimetype="text/event-stream",
    )


@app.route("/models", methods=["GET"])
def list_models():
    try:
        resp = http_client.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=5)
        resp.raise_for_status()
        models = [m["name"] for m in resp.json().get("models", [])]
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
    return _validated_json(TargetsResponse, {"targets": db.list_targets()})


@app.route("/targets/<int:target_id>/scans", methods=["GET"])
def get_scans(target_id):
    return _validated_json(ScansResponse, {"scans": db.list_scans(target_id)})


@app.route("/targets/<int:target_id>/checklist", methods=["GET"])
def get_checklist(target_id):
    items = db.list_checklist(target_id, status=request.args.get("status"))
    return _validated_json(ChecklistResponse, {"items": items})


@app.route("/targets/<int:target_id>/checklist/<fingerprint>", methods=["PATCH"])
def patch_checklist_item(target_id, fingerprint):
    body = request.get_json(silent=True) or {}
    try:
        updated = db.update_checklist_item(
            target_id,
            fingerprint,
            notes=body.get("notes"),
            status=body.get("status"),
        )
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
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
