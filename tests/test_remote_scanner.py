"""Tests for RemoteScanner (HTML discovery, JS bundle fetching, sourcemap unpacking)."""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

import httpx

from privdetect.models import ScanConfig, SourceType
from privdetect.scanners.remote import RemoteScanner, extract_script_urls


def test_extract_script_urls_resolves_relative_and_modulepreload() -> None:
    html = """
    <html>
      <head>
        <link rel="modulepreload" href="/assets/chunk-123.js">
        <script src="/static/app.js"></script>
        <script src="https://cdn.example.com/vendor.js"></script>
      </head>
      <body>
        <script>window.__BOOT__ = true;</script>
      </body>
    </html>
    """
    urls, inline = extract_script_urls(html, "https://app.example.com/dashboard")
    assert urls == [
        "https://app.example.com/static/app.js",
        "https://cdn.example.com/vendor.js",
        "https://app.example.com/assets/chunk-123.js",
    ]
    assert len(inline) == 1


def test_remote_scanner_unpacks_external_and_inline_sourcemaps() -> None:
    sourcemap_external = json.dumps(
        {
            "version": 3,
            "sources": [
                "webpack:///src/config/secrets.ts",
                "webpack:///node_modules/react/index.js",
            ],
            "sourcesContent": [
                (
                    'export const STRIPE_KEY = "'
                    + "sk_live_"
                    + '51N9x8K2LmPqRsTuVwXyZ0123456789AbCdEf";\n'
                    'export const STAGING_API = "https://staging-api.internal.acme.com/v1/admin";\n'
                ),
                'export const reactDummy = "' + "AKIA" + '9X7K2M4P6Q8R1S3T";\n',
            ],
        }
    )

    inline_map_json = json.dumps(
        {
            "version": 3,
            "sources": ["src/hooks.ts"],
            "sourcesContent": [
                'export const SLACK = "'
                + "https://hooks.slack.com/services/"
                + 'T12345678/B87654321/a1B2c3D4e5F6g7H8i9J0k1L2";\n'
            ],
        }
    )
    inline_b64 = base64.b64encode(inline_map_json.encode("utf-8")).decode("ascii")

    html_page = """
    <!doctype html>
    <html>
      <head>
        <script src="/assets/main.js"></script>
        <script src="/assets/inline-mapped.js"></script>
      </head>
      <body>App</body>
    </html>
    """

    routes = {
        "https://target.example.com": (200, html_page),
        "https://target.example.com/assets/main.js": (
            200,
            'const k="' + "sk_live_" + '51N9x8K2LmPqRsTuVwXyZ0123456789AbCdEf";'
            "console.log('app');\n//# sourceMappingURL=main.js.map\n",
        ),
        "https://target.example.com/assets/main.js.map": (200, sourcemap_external),
        "https://target.example.com/assets/inline-mapped.js": (
            200,
            "console.log('ok');\n"
            f"//# sourceMappingURL=data:application/json;charset=utf-8;base64,{inline_b64}\n",
        ),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        key = str(request.url)
        if key in routes:
            status, body = routes[key]
            return httpx.Response(status_code=status, text=body)
        return httpx.Response(status_code=404, text="Not Found")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    scanner = RemoteScanner(client=client)
    result = scanner.scan("https://target.example.com")

    assert result.bundles_discovered == 2
    assert result.sourcemaps_unpacked == 2
    assert result.errors == []

    rule_ids = {f.rule_id for f in result.findings}
    assert "STRIPE_LIVE_KEY" in rule_ids
    assert "INTERNAL_OR_STAGING_URL" in rule_ids
    assert "SLACK_WEBHOOK" in rule_ids
    # node_modules source inside sourcemap must be skipped
    assert "AWS_ACCESS_KEY_ID" not in rule_ids
    # Duplicate Stripe key from minified main.js is deduplicated in favor of sourcemap
    stripe_findings = [f for f in result.findings if f.rule_id == "STRIPE_LIVE_KEY"]
    assert len(stripe_findings) == 1
    assert all(
        f.source_type == SourceType.SOURCEMAP_SOURCE for f in result.findings
    )


def test_remote_scanner_unpacks_url_encoded_inline_sourcemap() -> None:
    plain_map = json.dumps(
        {
            "version": 3,
            "sources": ["src/env.ts"],
            "sourcesContent": [
                'export const GCP_KEY = "'
                + "AIza"
                + 'SyD-9xK2mP4qR6sT8uW0yZ2aB4cD6eF8gH0";\n'
            ],
        }
    )
    encoded_map = quote(plain_map, safe="")
    html = '<html><script src="/app.js"></script></html>'
    bundle = (
        "console.log(1);\n"
        f"//# sourceMappingURL=data:application/json;charset=utf-8,{encoded_map}\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://vite.example.com":
            return httpx.Response(200, text=html)
        if str(request.url) == "https://vite.example.com/app.js":
            return httpx.Response(200, text=bundle)
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = RemoteScanner(client=client).scan("https://vite.example.com")
    assert result.sourcemaps_unpacked == 1
    assert any(f.rule_id == "GCP_API_KEY" for f in result.findings)


def test_remote_scanner_against_live_local_http_server() -> None:
    html = '<html><body><script src="/bundle.js"></script></body></html>'
    bundle = "console.log('ready');\n//# sourceMappingURL=bundle.js.map\n"
    smap = json.dumps(
        {
            "version": 3,
            "sources": ["src/api.ts"],
            "sourcesContent": [
                'export const API_KEY = "'
                + "sk_live_"
                + '51N9x8K2LmPqRsTuVwXyZ0123456789AbCdEf";\n'
                'export const ADMIN = "/api/v1/internal/audit-logs";\n'
            ],
        }
    )

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body_map = {
                "/": ("text/html", html),
                "/bundle.js": ("application/javascript", bundle),
                "/bundle.js.map": ("application/json", smap),
            }
            if self.path not in body_map:
                self.send_response(404)
                self.end_headers()
                return
            ctype, body = body_map[self.path]
            raw = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = RemoteScanner().scan(f"http://127.0.0.1:{port}/")
    finally:
        server.shutdown()
        server.server_close()

    assert result.errors == []
    assert result.bundles_discovered == 1
    assert result.sourcemaps_unpacked == 1
    rule_ids = {f.rule_id for f in result.findings}
    assert "STRIPE_LIVE_KEY" in rule_ids
    assert "INTERNAL_API_PATH" in rule_ids


def test_remote_scanner_discovers_dynamic_chunks_and_sends_headers() -> None:
    seen_headers: list[str] = []
    html = '<html><script src="/assets/entry.js"></script></html>'
    entry_js = 'import("./chunks/secret-chunk.js");'
    chunk_js = 'export const ADMIN_URL = "https://staging-admin.internal.acme.com/api";'

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers.get("x-custom-auth", ""))
        url = str(request.url)
        if url == "https://spa.example.com":
            return httpx.Response(200, text=html)
        if url == "https://spa.example.com/assets/entry.js":
            return httpx.Response(200, text=entry_js)
        if url == "https://spa.example.com/assets/chunks/secret-chunk.js":
            return httpx.Response(200, text=chunk_js)
        return httpx.Response(404)

    config = ScanConfig(headers={"X-Custom-Auth": "scanner-secret"})
    client = httpx.Client(
        transport=httpx.MockTransport(handler),
        headers={"X-Custom-Auth": "scanner-secret"},
    )
    result = RemoteScanner(config=config, client=client).scan("https://spa.example.com")
    assert result.bundles_discovered == 2
    assert any(f.rule_id == "INTERNAL_OR_STAGING_URL" for f in result.findings)
    assert all(h == "scanner-secret" for h in seen_headers)


def test_remote_scanner_manifest_dump_sourcemaps_and_recon(tmp_path: Path) -> None:
    html = (
        '<html><body><script id="__NEXT_DATA__" type="application/json">'
        '{"buildId":"build123"}</script></body></html>'
    )
    vite_manifest = json.dumps(
        {
            "src/admin.ts": {
                "file": "assets/admin-lazy.js",
                "isEntry": True,
            }
        }
    )
    admin_smap = json.dumps(
        {
            "version": 3,
            "sources": ["webpack:///../../etc/passwd", "webpack:///src/admin/api.ts"],
            "sourcesContent": [
                "// traversal attempt should be sanitized safely",
                (
                    'export const ENDPOINT = "/api/v2/admin/users";\n'
                    'export const WS = "wss://realtime.example.com/ws";\n'
                    'export const BUCKET = "https://acme-backups.s3.amazonaws.com/dumps";\n'
                    'export const KEY = "'
                    + "sk_live_"
                    + '51N9x8K2LmPqRsTuVwXyZ0123456789AbCdEf";\n'
                ),
            ],
        }
    )
    admin_js = "console.log('admin');\n//# sourceMappingURL=admin-lazy.js.map\n"

    routes = {
        "https://app.example.com": (200, html),
        "https://app.example.com/.vite/manifest.json": (200, vite_manifest),
        "https://app.example.com/assets/admin-lazy.js": (200, admin_js),
        "https://app.example.com/assets/admin-lazy.js.map": (200, admin_smap),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        key = str(request.url)
        if key in routes:
            status, body = routes[key]
            return httpx.Response(status_code=status, text=body)
        return httpx.Response(404)

    dump_dir = tmp_path / "dumped"
    config = ScanConfig(dump_sourcemaps_dir=str(dump_dir), collect_recon=True)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = RemoteScanner(config=config, client=client).scan("https://app.example.com")

    assert result.bundles_discovered == 1
    assert result.sourcemaps_unpacked == 1
    assert result.sourcemaps_dumped == 2
    assert (dump_dir / "app.example.com" / "src" / "admin" / "api.ts").is_file()
    # Path traversal must stay confined inside dump_dir/app.example.com
    assert (dump_dir / "app.example.com" / "etc" / "passwd").is_file()
    assert any(f.rule_id == "STRIPE_LIVE_KEY" for f in result.findings)
    assert "/api/v2/admin/users" in result.recon.api_endpoints
    assert "wss://realtime.example.com/ws" in result.recon.websocket_urls
    assert "https://acme-backups.s3.amazonaws.com/dumps" in result.recon.cloud_buckets


def test_remote_scanner_skips_third_party_widgets_by_default() -> None:
    html = (
        '<html><head>'
        '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>'
        '<script src="/assets/app.js"></script>'
        "</head></html>"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://site.example.com":
            return httpx.Response(200, text=html)
        if url == "https://site.example.com/assets/app.js":
            return httpx.Response(200, text="console.log('ok');")
        if "challenges.cloudflare.com" in url:
            return httpx.Response(200, text='const s="https://challenges-staging.cloudflare.com";')
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res_default = RemoteScanner(client=client).scan("https://site.example.com")
    assert res_default.bundles_discovered == 1
    assert res_default.files_skipped == 1
    assert res_default.findings == []

    res_third = RemoteScanner(
        config=ScanConfig(include_third_party=True), client=client
    ).scan("https://site.example.com")
    assert res_third.bundles_discovered == 2
    assert len(res_third.findings) == 1
