from __future__ import annotations

import hmac
import json
import logging
import threading
from html import escape
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from . import worker_api
from .availability import AvailabilityInvestigator
from .config import Config
from .dashboard import render_family_from_state, render_index_from_state
from .lifecycle import TransitionError
from .metadata import CatalogUnavailableError
from .service import IncidentPayloadError, SREService

LOGGER = logging.getLogger("homelab-sre-agent.server")
MAX_BODY_BYTES = 256 * 1024


class RequestBodyError(ValueError):
    pass


class SREServer:
    def __init__(
        self,
        *,
        config: Config,
        service: SREService,
        availability: AvailabilityInvestigator | None = None,
    ) -> None:
        self.config = config
        self.service = service
        self.availability = availability
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def serve_forever(self) -> None:
        handler = self._handler(self.availability)
        self.httpd = ThreadingHTTPServer((self.config.service_host, self.config.service_port), handler)
        LOGGER.info("SRE server listening on %s:%s", self.config.service_host, self.config.service_port)
        self.httpd.serve_forever()

    def _handler(self, availability: AvailabilityInvestigator | None = None):
        config = self.config
        service = self.service

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                parsed = urlsplit(self.path)
                if parsed.path == "/health":
                    problem = service.catalog_health()
                    if problem is not None:
                        write_json(
                            self,
                            HTTPStatus.SERVICE_UNAVAILABLE,
                            {"ok": False, "dry_run": config.dry_run, "error": "service metadata unavailable"},
                        )
                        return
                    write_json(self, HTTPStatus.OK, {"ok": True, "dry_run": config.dry_run})
                    return
                if parsed.path == "/docs":
                    write_html(self, HTTPStatus.OK, docs_page(config))
                    return
                if parsed.path == "/openapi.json":
                    write_json(self, HTTPStatus.OK, openapi_document())
                    return
                if parsed.path.startswith("/v1/worker/"):
                    handle_worker(self, "GET", parsed.path, parsed.query)
                    return
                if parsed.path == "/incidents":
                    write_html(
                        self, HTTPStatus.OK, render_index_from_state(service.state, service.lifecycle, parsed.query)
                    )
                    return
                if parsed.path == "/incidents/family":
                    try:
                        body = render_family_from_state(service.state, service.lifecycle, parsed.query)
                    except ValueError as exc:
                        write_html(self, HTTPStatus.BAD_REQUEST, error_page("Bad request", str(exc)))
                        return
                    if body is None:
                        write_html(self, HTTPStatus.NOT_FOUND, error_page("Not found", "Incident family not found."))
                        return
                    write_html(self, HTTPStatus.OK, body)
                    return
                write_json(self, HTTPStatus.NOT_FOUND, {"error": "not found"})

            def do_POST(self) -> None:
                path = urlsplit(self.path).path
                if path.startswith("/v1/worker/"):
                    handle_worker(self, "POST", path, "")
                    return
                if path == "/v1/alerts/availability":
                    handle_availability(self)
                    return
                if path != "/v1/incidents":
                    write_json(self, HTTPStatus.NOT_FOUND, {"error": "not found"})
                    return
                if config.incident_token and not authorized(self.headers.get("Authorization"), config.incident_token):
                    write_json(self, HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                    return
                try:
                    payload = read_json_body(self)
                    result = service.handle_incident(payload)
                except (RequestBodyError, IncidentPayloadError) as exc:
                    write_json(self, HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(exc)})
                    return
                except CatalogUnavailableError:
                    LOGGER.exception("Incident not routed: service metadata unavailable")
                    write_json(self, HTTPStatus.SERVICE_UNAVAILABLE, {"error": "service metadata unavailable"})
                    return
                except Exception:
                    LOGGER.exception("Incident handling failed")
                    write_json(self, HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "incident handling failed"})
                    return
                write_json(self, HTTPStatus.OK, result)

            def log_message(self, format: str, *args: Any) -> None:
                LOGGER.debug(format, *args)

        def handle_availability(handler: BaseHTTPRequestHandler) -> None:
            if availability is None:
                write_json(handler, HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            if not bearer_ok(handler.headers.get("Authorization"), config.incident_token, config.functions_token):
                write_json(handler, HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                return
            try:
                payload = read_json_body(handler)
                result = availability.handle(payload)
            except RequestBodyError as exc:
                write_json(handler, HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(exc)})
                return
            except ValueError as exc:
                write_json(handler, HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(exc)})
                return
            except Exception:
                LOGGER.exception("Availability alert handling failed")
                write_json(handler, HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "availability handling failed"})
                return
            write_json(handler, HTTPStatus.ACCEPTED, result)

        def handle_worker(handler: BaseHTTPRequestHandler, method: str, path: str, query: str) -> None:
            if not config.worker_token:
                write_json(
                    handler, HTTPStatus.SERVICE_UNAVAILABLE, {"error": "worker API disabled: SRE_WORKER_TOKEN unset"}
                )
                return
            if not authorized(handler.headers.get("Authorization"), config.worker_token):
                write_json(handler, HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                return
            parts = [unquote(item) for item in path.split("/")[3:] if item]
            params = parse_qs(query)
            try:
                if method == "GET" and parts == ["incidents"]:
                    limit = int((params.get("limit") or ["200"])[0])
                    state = (params.get("state") or ["queue"])[0]
                    write_json(handler, HTTPStatus.OK, worker_api.list_incidents(service, states=state, limit=limit))
                    return
                if method == "GET" and len(parts) == 3 and parts[0] == "incidents":
                    write_json(handler, HTTPStatus.OK, worker_api.incident_detail(service, parts[1], parts[2]))
                    return
                if method == "POST" and len(parts) == 4 and parts[0] == "incidents" and parts[3] == "transitions":
                    body = read_json_body(handler)
                    write_json(handler, HTTPStatus.OK, worker_api.record_transition(service, parts[1], parts[2], body))
                    return
            except worker_api.NotFound as exc:
                write_json(handler, HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            except (TransitionError, RequestBodyError, ValueError) as exc:
                write_json(handler, HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(exc)})
                return
            write_json(handler, HTTPStatus.NOT_FOUND, {"error": "not found"})

        return Handler


def bearer_ok(header: str | None, *tokens: str | None) -> bool:
    configured = [token for token in tokens if token]
    if not configured:
        return True
    return any(authorized(header, token) for token in configured)


def authorized(header: str | None, expected: str) -> bool:
    if not header:
        return False
    prefix = "Bearer "
    if not header.startswith(prefix):
        return False
    return hmac.compare_digest(header[len(prefix) :], expected)


def read_json_body(handler: BaseHTTPRequestHandler) -> dict[str, Any]:
    try:
        length = int(handler.headers.get("Content-Length") or "0")
    except ValueError as exc:
        raise RequestBodyError("invalid Content-Length header") from exc
    if length <= 0:
        raise RequestBodyError("empty request body")
    if length > MAX_BODY_BYTES:
        raise RequestBodyError("request body too large")
    raw = handler.rfile.read(length)
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RequestBodyError(str(exc)) from exc
    if not isinstance(payload, dict):
        raise RequestBodyError("request body must be a JSON object")
    return payload


def write_json(handler: BaseHTTPRequestHandler, status: HTTPStatus, payload: dict[str, Any]) -> None:
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def write_html(handler: BaseHTTPRequestHandler, status: HTTPStatus, body: str) -> None:
    encoded = body.encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(encoded)))
    handler.end_headers()
    handler.wfile.write(encoded)


def error_page(title: str, message: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>{title}</title></head>
<body><h1>{title}</h1><p>{message}</p><p><a href="/incidents">incidents</a></p></body>
</html>
"""


def docs_page(config: Config) -> str:
    auth_text = (
        "Requires <code>Authorization: Bearer &lt;SRE_INCIDENT_TOKEN&gt;</code> when "
        "<code>SRE_INCIDENT_TOKEN</code> is configured. Without a token, the endpoint accepts trusted internal callers."
    )
    dry_run_text = "enabled" if config.dry_run else "disabled"
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>homelab-sre-agent API docs</title>
  <style>
    :root {{
      color-scheme: light dark;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }}
    body {{
      margin: 0 auto;
      max-width: 52rem;
      padding: 2rem 1.25rem 3rem;
      line-height: 1.5;
    }}
    h1, h2 {{ line-height: 1.2; }}
    code {{ font-family: "SFMono-Regular", Menlo, Monaco, monospace; }}
    .endpoint {{
      border: 1px solid color-mix(in srgb, currentColor 18%, transparent);
      border-radius: 6px;
      padding: 1rem;
      margin: 1rem 0;
    }}
    .method {{
      display: inline-block;
      min-width: 4.5rem;
      font-weight: 700;
    }}
  </style>
</head>
<body>
  <h1>homelab-sre-agent API docs</h1>
  <p>
    This service receives structured incidents from <code>homelab-log-watcher</code>,
    records local diagnostic bundles, tracks each error family through the triage
    lifecycle, and hands new or reopened families to <code>homelab-incident-worker</code>.
  </p>
  <p>
    Machine-readable schema: <a href="/openapi.json"><code>/openapi.json</code></a>.
    Runtime mode: dry-run is <strong>{escape(dry_run_text)}</strong>.
  </p>

  <h2>HTTP endpoints</h2>

  <section class="endpoint">
    <div><span class="method">GET</span><code>/health</code></div>
    <p>Returns a small JSON health response and whether dry-run mode is active.</p>
  </section>

  <section class="endpoint">
    <div><span class="method">POST</span><code>/v1/alerts/availability</code></div>
    <p>Accepts a Grafana availability alert, reads container and probe evidence, and phones one cause. It does not restart or deploy. Container state is read only for the local host, and one unreachable remote host is one phone page.</p>
  </section>

  <section class="endpoint">
    <div><span class="method">POST</span><code>/v1/incidents</code></div>
    <p>Accepts the incident webhook payload emitted by <code>homelab-log-watcher</code>.</p>
    <p>{auth_text}</p>
    <p>
      Successful responses report the incident outcome, linked issue details,
      local diagnostic bundle reference, and lifecycle state.
    </p>
  </section>

  <section class="endpoint">
    <div><span class="method">GET</span><code>/incidents</code></div>
    <p>Read-only triage list: state, cleaned title, count, last seen, decision, links and time in state. Closed and stale families sit behind the view filter. <code>/incidents/family</code> shows one family's audit trail.</p>
  </section>

  <section class="endpoint">
    <div><span class="method">GET</span><code>/incidents/family</code></div>
    <p>HTML detail view for one incident family. Supply <code>type</code> and <code>fingerprint</code> query parameters.</p>
  </section>

  <h2>Worker API</h2>
  <p>
    <code>/v1/worker/incidents</code> lists, reads and transitions incident families for
    <code>homelab-incident-worker</code>. It needs the worker bearer token.
    Diagnostic bundles stay local.
  </p>
</body>
</html>
"""


def openapi_document() -> dict[str, Any]:
    incident_properties = {
        "container_id": {"type": ["string", "null"]},
        "container_name": {"type": "string"},
        "image": {"type": "string"},
        "severity": {"type": "string"},
        "matched_pattern": {"type": "string"},
        "line": {"type": "string"},
        "normalized_line": {"type": "string"},
        "fingerprint": {"type": "string"},
        "occurred_at": {"type": "string"},
    }
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "homelab-sre-agent",
            "version": "0.1.0",
            "description": "Incident intake, health, and local dashboard endpoints for the homelab SRE agent.",
        },
        "jsonSchemaDialect": "https://spec.openapis.org/oas/3.1/dialect/base",
        "servers": [{"url": "/"}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "opaque token",
                    "description": "Used by POST /v1/incidents when SRE_INCIDENT_TOKEN is configured.",
                }
            },
            "schemas": {
                "HealthResponse": {
                    "type": "object",
                    "required": ["ok", "dry_run"],
                    "properties": {
                        "ok": {"type": "boolean"},
                        "dry_run": {"type": "boolean"},
                    },
                    "additionalProperties": False,
                },
                "ErrorResponse": {
                    "type": "object",
                    "required": ["error"],
                    "properties": {"error": {"type": "string"}},
                    "additionalProperties": False,
                },
                "IncidentPayload": {
                    "type": "object",
                    "required": ["version", "source", "detected_at", "incident"],
                    "properties": {
                        "version": {"type": "integer"},
                        "source": {"type": "string"},
                        "detected_at": {"type": "string"},
                        "incident": {
                            "type": "object",
                            "required": ["container_name", "fingerprint"],
                            "properties": incident_properties,
                            "additionalProperties": True,
                        },
                    },
                    "additionalProperties": True,
                },
            },
        },
        "paths": {
            "/health": {
                "get": {
                    "summary": "Health check",
                    "responses": {
                        "200": {
                            "description": "Service health and dry-run mode.",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/HealthResponse"}}
                            },
                        }
                    },
                }
            },
            "/docs": {
                "get": {
                    "summary": "Human-readable API docs",
                    "responses": {
                        "200": {
                            "description": "Browser-friendly service docs.",
                            "content": {"text/html": {"schema": {"type": "string"}}},
                        }
                    },
                }
            },
            "/openapi.json": {
                "get": {
                    "summary": "OpenAPI document",
                    "responses": {
                        "200": {
                            "description": "OpenAPI 3.1 schema for public HTTP endpoints.",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        }
                    },
                }
            },
            "/incidents": {
                "get": {
                    "summary": "Incident dashboard",
                    "description": "Read-only HTML triage list over the incident lifecycle and its audit trail.",
                    "responses": {
                        "200": {
                            "description": "Dashboard HTML.",
                            "content": {"text/html": {"schema": {"type": "string"}}},
                        }
                    },
                }
            },
            "/incidents/family": {
                "get": {
                    "summary": "Incident family detail",
                    "parameters": [
                        {
                            "name": "type",
                            "in": "query",
                            "required": True,
                            "schema": {"type": "string"},
                            "description": "Family type from the dashboard, such as incident or operational.",
                        },
                        {
                            "name": "fingerprint",
                            "in": "query",
                            "required": True,
                            "schema": {"type": "string"},
                            "description": "Stored family fingerprint.",
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "Family detail HTML.",
                            "content": {"text/html": {"schema": {"type": "string"}}},
                        },
                        "400": {
                            "description": "Missing or invalid query parameters.",
                            "content": {"text/html": {"schema": {"type": "string"}}},
                        },
                        "404": {
                            "description": "No matching family exists.",
                            "content": {"text/html": {"schema": {"type": "string"}}},
                        },
                    },
                }
            },
            "/v1/alerts/availability": {
                "post": {
                    "summary": "Investigate one Grafana availability alert",
                    "description": (
                        "Accepts a Grafana webhook for a service-availability alert. "
                        "Reads container state, probe history, and recent commits, then phones one cause. "
                        "Container state is read only for the local host, and one unreachable remote host is one phone page. "
                        "Authorization uses the incident token or the homelab-functions token."
                    ),
                    "security": [{"bearerAuth": []}],
                    "responses": {
                        "202": {"description": "Alert accepted for investigation."},
                        "401": {
                            "description": "Bearer token missing or invalid.",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ErrorResponse"}}},
                        },
                        "422": {
                            "description": "The body is not a Grafana availability webhook.",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ErrorResponse"}}},
                        },
                    },
                }
            },
            "/v1/incidents": {
                "post": {
                    "summary": "Ingest one incident webhook",
                    "description": (
                        "Accepts the structured incident payload from homelab-log-watcher. "
                        "Authorization uses a bearer token when SRE_INCIDENT_TOKEN is configured; "
                        "otherwise the endpoint accepts trusted internal callers."
                    ),
                    "security": [{"bearerAuth": []}, {}],
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/IncidentPayload"}}},
                    },
                    "responses": {
                        "200": {
                            "description": (
                                "Incident processed, ignored, or reused successfully. "
                                "A GitHub rejection still returns 200 after the incident is stored, "
                                "with github_error and github_error_detail naming the repository and reason."
                            ),
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "422": {
                            "description": "Invalid JSON or an incident payload that cannot be processed.",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ErrorResponse"}}},
                        },
                        "401": {
                            "description": "Bearer token missing or invalid when token auth is enabled.",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ErrorResponse"}}},
                        },
                        "500": {
                            "description": "Unexpected incident handling failure.",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ErrorResponse"}}},
                        },
                    },
                }
            },
        },
    }
