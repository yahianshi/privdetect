"""Remote web URL, JavaScript bundle, and sourcemap scanner."""

from __future__ import annotations

import base64
import json
import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import unquote, urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from privdetect.detector import DetectionEngine
from privdetect.models import (
    Finding,
    ReconInventory,
    ScanConfig,
    ScanResult,
    SourceType,
)

# Matches //# sourceMappingURL=... or //@ sourceMappingURL=...
_SOURCEMAP_DIRECTIVE_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"*]+)")
_DATA_JSON_B64_RE = re.compile(
    r"^data:application/json(?:;[^;,]+)*;base64,([A-Za-z0-9+/=]+)$", re.IGNORECASE
)
_DATA_JSON_PLAIN_RE = re.compile(
    r"^data:application/json(?:;[^;,]+)*,(.+)$", re.IGNORECASE
)
_JS_CHUNK_REF_RE = re.compile(
    r"""["']((?:https?://[^"'\s]+|(?:/|\./|\.\./)?"""
    r"""(?:assets|chunks|_next/static/chunks|static/js|build|dist)/[A-Za-z0-9._/-]+\.(?:js|mjs)))["']"""
)
_RECON_API_RE = re.compile(
    r"""["']((?:https?://[^"'\s]+)?/(?:api|graphql|v\d+)/[A-Za-z0-9._:/{}-]{2,})["']"""
)
_RECON_WS_RE = re.compile(r"""(wss?://[^\s"'`<>)]+)""", re.IGNORECASE)
_RECON_BUCKET_RE = re.compile(
    r"""(https?://[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com[^\s"'`<>)]*|"""
    r"""s3://[a-z0-9.-]+(?:/[^\s"'`<>)]*)?|"""
    r"""https?://storage\.googleapis\.com/[a-z0-9._-]+(?:/[^\s"'`<>)]*)?|"""
    r"""https?://[a-z0-9.-]+\.blob\.core\.windows\.net[^\s"'`<>)]*)""",
    re.IGNORECASE,
)
_NEXT_BUILD_ID_RE = re.compile(r'"buildId"\s*:\s*"([A-Za-z0-9_-]{6,64})"')
_MANIFEST_JS_PATH_RE = re.compile(r"""["']([^"'\s]+\.(?:js|mjs))["']""")

_DEFAULT_HEADERS = {
    "User-Agent": "privdetect/0.1.0 (+https://github.com/privdetect)",
    "Accept": "text/html,application/javascript,application/json;q=0.9,*/*;q=0.8",
}

_THIRD_PARTY_WIDGET_HOSTS: frozenset[str] = frozenset(
    {
        "challenges.cloudflare.com",
        "static.cloudflareinsights.com",
        "www.googletagmanager.com",
        "www.google-analytics.com",
        "www.gstatic.com",
        "www.recaptcha.net",
        "js.hcaptcha.com",
        "hcaptcha.com",
        "js.stripe.com",
        "connect.facebook.net",
        "cdn.jsdelivr.net",
        "unpkg.com",
        "cdnjs.cloudflare.com",
    }
)


def normalize_url(url: str) -> str:
    """Ensure a target URL includes an HTTP(S) scheme."""
    parsed = urlparse(url.strip())
    if not parsed.scheme:
        return f"https://{url.strip()}"
    return url.strip()


def extract_script_urls(html: str, base_url: str) -> tuple[list[str], list[str]]:
    """Parse HTML to extract external script URLs and inline script blocks.

    Returns:
        Tuple of ``(external_script_urls, inline_scripts)``.
    """
    soup = BeautifulSoup(html, "html.parser")
    external_urls: list[str] = []
    seen_urls: set[str] = set()
    inline_scripts: list[str] = []

    for script_tag in soup.find_all("script"):
        src = script_tag.get("src")
        if isinstance(src, str) and src.strip():
            resolved = urljoin(base_url, src.strip())
            if resolved not in seen_urls and resolved.startswith(("http://", "https://")):
                seen_urls.add(resolved)
                external_urls.append(resolved)
        else:
            inline_body = script_tag.get_text()
            if inline_body and inline_body.strip():
                inline_scripts.append(inline_body)

    # Also check modulepreload links that point to JS chunks
    for link_tag in soup.find_all("link"):
        rel = link_tag.get("rel") or []
        rel_list = [r.lower() for r in rel] if isinstance(rel, list) else [str(rel).lower()]
        as_attr = str(link_tag.get("as") or "").lower()
        href = link_tag.get("href")
        if (
            isinstance(href, str)
            and href.strip()
            and (
                "modulepreload" in rel_list
                or (("preload" in rel_list or "prefetch" in rel_list) and as_attr == "script")
            )
        ):
            resolved = urljoin(base_url, href.strip())
            if resolved not in seen_urls and resolved.startswith(("http://", "https://")):
                seen_urls.add(resolved)
                external_urls.append(resolved)

    return external_urls, inline_scripts


def extract_sourcemap_reference(js_content: str, bundle_url: str) -> tuple[str | None, bool]:
    """Find the sourcemap reference in a JS bundle or derive a fallback `.map` URL.

    Returns:
        Tuple of ``(sourcemap_ref, is_inline_data_uri)``.
    """
    # Check the last 2KB first for performance on large bundles, falling back to full match
    tail = js_content[-4096:] if len(js_content) > 4096 else js_content
    matches = _SOURCEMAP_DIRECTIVE_RE.findall(tail)
    if not matches and len(js_content) > 4096:
        matches = _SOURCEMAP_DIRECTIVE_RE.findall(js_content)

    if matches:
        raw_ref = matches[-1].strip()
        if raw_ref.startswith("data:"):
            return raw_ref, True
        return urljoin(bundle_url, raw_ref), False

    # Fallback probe: <bundle_path>.map
    parsed = urlparse(bundle_url)
    if parsed.path.endswith(".js") or parsed.path.endswith(".mjs"):
        probe_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}.map"
        if parsed.query:
            probe_url = f"{probe_url}?{parsed.query}"
        return probe_url, False

    return None, False


def extract_chunk_urls_from_js(
    js_content: str,
    bundle_url: str,
    target_netloc: str,
    max_chunks: int = 25,
) -> list[str]:
    """Discover same-origin dynamic JS chunk references inside a JS bundle."""
    discovered: list[str] = []
    seen: set[str] = set()
    for match in _JS_CHUNK_REF_RE.finditer(js_content):
        resolved = urljoin(bundle_url, match.group(1))
        parsed = urlparse(resolved)
        if (
            parsed.scheme in ("http", "https")
            and parsed.netloc == target_netloc
            and resolved not in seen
            and resolved != bundle_url
        ):
            seen.add(resolved)
            discovered.append(resolved)
            if len(discovered) >= max_chunks:
                break
    return discovered


def _sanitize_sourcemap_path(source_name: str) -> Path:
    """Convert a sourcemap virtual path (e.g. webpack:///./src/a.ts) into a safe relative Path."""
    cleaned = re.sub(r"^[a-zA-Z0-9+.-]+://[^/]*/?", "", source_name.strip())
    cleaned = cleaned.replace("\\", "/")
    parts = [p for p in cleaned.split("/") if p and p not in (".", "..")]
    if not parts:
        return Path("unknown_source.js")
    return Path(*parts)


def dump_sourcemap_sources(
    dump_dir: str | Path,
    bundle_url: str,
    sources: list[tuple[str, str]],
) -> int:
    """Write unpacked sourcemap source files safely under ``dump_dir``."""
    base_dir = Path(dump_dir).expanduser().resolve()
    netloc = urlparse(bundle_url).netloc or "remote"
    safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", netloc)
    target_root = (base_dir / safe_host).resolve()
    dumped = 0

    for source_name, content in sources:
        rel_path = _sanitize_sourcemap_path(source_name)
        dest = (target_root / rel_path).resolve()
        if not dest.is_relative_to(target_root):
            continue
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
            dumped += 1
        except OSError:
            continue
    return dumped


def extract_recon_artifacts(
    text: str,
    api_set: set[str],
    ws_set: set[str],
    bucket_set: set[str],
) -> None:
    """Extract API routes, WebSocket endpoints, and cloud storage buckets from text."""
    for match in _RECON_API_RE.finditer(text):
        val = match.group(1).strip()
        if len(val) <= 200:
            api_set.add(val)
    for match in _RECON_WS_RE.finditer(text):
        ws_set.add(match.group(1).strip())
    for match in _RECON_BUCKET_RE.finditer(text):
        bucket_set.add(match.group(1).strip())


def unpack_sourcemap(raw_sourcemap: str) -> list[tuple[str, str]]:
    """Parse a SourceMap v3 JSON string and extract (source_path, content) pairs."""
    try:
        data = json.loads(raw_sourcemap)
    except json.JSONDecodeError:
        return []

    if not isinstance(data, dict):
        return []

    sources = data.get("sources")
    sources_content = data.get("sourcesContent")
    if not isinstance(sources, list) or not isinstance(sources_content, list):
        return []

    unpacked: list[tuple[str, str]] = []
    for idx, content in enumerate(sources_content):
        if not isinstance(content, str) or not content.strip():
            continue
        source_name = (
            str(sources[idx]) if idx < len(sources) and sources[idx] else f"source_{idx}.js"
        )
        # Skip third-party vendor modules inside unpacked sourcemaps to reduce noise
        normalized = source_name.replace("\\", "/")
        if "/node_modules/" in normalized or normalized.startswith("node_modules/"):
            continue
        unpacked.append((source_name, content))
    return unpacked


class RemoteScanner:
    """Fetches web pages, discovers JS bundles, unpacks sourcemaps, and scans sources."""

    def __init__(
        self,
        engine: DetectionEngine | None = None,
        config: ScanConfig | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self.config = config or (engine.config if engine else ScanConfig())
        self.engine = engine or DetectionEngine(self.config)
        self._injected_client = client

    def _create_client(self) -> httpx.Client:
        merged_headers = {**_DEFAULT_HEADERS, **self.config.headers}
        return httpx.Client(
            timeout=self.config.timeout_seconds,
            follow_redirects=True,
            headers=merged_headers,
            proxy=self.config.proxy,
        )

    def _fetch_text(self, client: httpx.Client, url: str) -> tuple[str | None, str | None]:
        """Fetch text content from URL, returning (text, error_message)."""
        try:
            response = client.get(url)
            response.raise_for_status()
            return response.text, None
        except httpx.HTTPError as exc:
            return None, f"HTTP error fetching {url}: {exc}"

    def _discover_manifest_chunks(
        self,
        client: httpx.Client,
        base_url: str,
        html: str,
        target_netloc: str,
        max_chunks: int = 30,
    ) -> list[str]:
        """Probe framework manifests (Vite, Webpack, Next.js) for lazy-loaded JS chunks."""
        found: list[str] = []
        seen: set[str] = set()

        def add_candidate(raw_path: str) -> None:
            if len(found) >= max_chunks or not isinstance(raw_path, str):
                return
            if not raw_path.endswith((".js", ".mjs")):
                return
            resolved = urljoin(base_url, raw_path.lstrip("/"))
            # Preserve root-relative paths cleanly
            if raw_path.startswith("/"):
                resolved = urljoin(base_url, raw_path)
            parsed = urlparse(resolved)
            if parsed.netloc == target_netloc and resolved not in seen:
                seen.add(resolved)
                found.append(resolved)

        # 1. Next.js __NEXT_DATA__ buildId -> _buildManifest.js
        build_match = _NEXT_BUILD_ID_RE.search(html)
        if build_match:
            build_id = build_match.group(1)
            manifest_url = urljoin(base_url, f"/_next/static/{build_id}/_buildManifest.js")
            try:
                resp = client.get(manifest_url)
                if resp.status_code == 200:
                    for m in _MANIFEST_JS_PATH_RE.finditer(resp.text):
                        chunk_rel = m.group(1)
                        if not chunk_rel.startswith(("/", "http")):
                            chunk_rel = f"/_next/static/{chunk_rel.lstrip('./')}"
                        add_candidate(chunk_rel)
            except httpx.HTTPError:
                pass

        # 2. Vite / Webpack JSON manifests
        for manifest_path in ("/.vite/manifest.json", "/manifest.json", "/asset-manifest.json"):
            if len(found) >= max_chunks:
                break
            try:
                resp = client.get(urljoin(base_url, manifest_path))
                if resp.status_code != 200 or not resp.text.lstrip().startswith("{"):
                    continue
                data = json.loads(resp.text)
            except (httpx.HTTPError, json.JSONDecodeError):
                continue

            if not isinstance(data, dict):
                continue
            files_map = data.get("files") if isinstance(data.get("files"), dict) else data
            for entry in files_map.values():
                if isinstance(entry, str):
                    add_candidate(entry if entry.startswith("/") else f"/{entry}")
                elif isinstance(entry, dict):
                    file_path = entry.get("file")
                    if isinstance(file_path, str):
                        add_candidate(file_path if file_path.startswith("/") else f"/{file_path}")
                    for key in ("imports", "dynamicImports"):
                        refs = entry.get(key)
                        if isinstance(refs, list):
                            for ref in refs:
                                if isinstance(ref, str) and ref.endswith((".js", ".mjs")):
                                    add_candidate(ref if ref.startswith("/") else f"/{ref}")

        return found

    def _scan_bundle(
        self,
        client: httpx.Client,
        bundle_url: str,
        target_netloc: str = "",
        discover_chunks: bool = False,
        ignore_missing: bool = False,
        recon_sets: tuple[set[str], set[str], set[str]] | None = None,
    ) -> tuple[list[Finding], int, int, int, list[str], list[str]]:
        """Download a single JS bundle, unpack its sourcemap if available, and scan both."""
        findings: list[Finding] = []
        errors: list[str] = []
        files_scanned = 0
        sourcemaps_unpacked = 0
        sourcemaps_dumped = 0

        js_text, err = self._fetch_text(client, bundle_url)
        if err or js_text is None:
            if ignore_missing:
                return [], 0, 0, 0, [], []
            return [], 0, 0, 0, [err or f"Empty response for {bundle_url}"], []

        if recon_sets is not None:
            extract_recon_artifacts(js_text, *recon_sets)

        discovered_chunks = (
            extract_chunk_urls_from_js(js_text, bundle_url, target_netloc)
            if discover_chunks and target_netloc
            else []
        )

        files_scanned += 1
        bundle_findings = self.engine.scan_text(
            content=js_text,
            file_path=bundle_url,
            source_type=SourceType.REMOTE_JS_BUNDLE,
            include_internal_paths=True,
            metadata={"bundle_url": bundle_url},
        )

        # Attempt to locate and unpack sourcemap
        map_ref, is_inline = extract_sourcemap_reference(js_text, bundle_url)
        raw_map: str | None = None

        if map_ref and is_inline:
            b64_match = _DATA_JSON_B64_RE.match(map_ref)
            if b64_match:
                try:
                    raw_map = base64.b64decode(b64_match.group(1)).decode(
                        "utf-8", errors="ignore"
                    )
                except Exception:
                    raw_map = None
            else:
                plain_match = _DATA_JSON_PLAIN_RE.match(map_ref)
                if plain_match:
                    raw_map = unquote(plain_match.group(1))
        elif map_ref:
            try:
                resp = client.get(map_ref)
                if resp.status_code == 200 and resp.text.lstrip().startswith("{"):
                    raw_map = resp.text
            except httpx.HTTPError:
                # Missing .map files are normal in production; ignore probe failures silently
                raw_map = None

        sourcemap_findings: list[Finding] = []
        if raw_map:
            sources = unpack_sourcemap(raw_map)
            if sources:
                sourcemaps_unpacked = 1
                if self.config.dump_sourcemaps_dir:
                    sourcemaps_dumped += dump_sourcemap_sources(
                        self.config.dump_sourcemaps_dir, bundle_url, sources
                    )
                for source_name, source_content in sources:
                    files_scanned += 1
                    if recon_sets is not None:
                        extract_recon_artifacts(source_content, *recon_sets)
                    sourcemap_findings.extend(
                        self.engine.scan_text(
                            content=source_content,
                            file_path=f"{bundle_url} -> {source_name}",
                            source_type=SourceType.SOURCEMAP_SOURCE,
                            include_internal_paths=True,
                            metadata={
                                "bundle_url": bundle_url,
                                "sourcemap_url": map_ref if not is_inline else "inline",
                                "sourcemap_source": source_name,
                            },
                        )
                    )

        # Prefer unpacked sourcemap findings over duplicate minified bundle matches
        sourcemap_keys = {(f.rule_id, f.secret_value) for f in sourcemap_findings}
        findings.extend(sourcemap_findings)
        for bf in bundle_findings:
            if (bf.rule_id, bf.secret_value) not in sourcemap_keys:
                findings.append(bf)

        return (
            findings,
            files_scanned,
            sourcemaps_unpacked,
            sourcemaps_dumped,
            errors,
            discovered_chunks,
        )

    def scan(
        self,
        target_url: str,
        progress_callback: Callable[[str], None] | None = None,
    ) -> ScanResult:
        """Fetch a web URL, discover JS bundles, unpack sourcemaps, and scan for secrets."""
        start_time = time.monotonic()
        normalized_url = normalize_url(target_url)
        result = ScanResult(target=normalized_url, target_type="remote")

        own_client = self._injected_client is None
        client = self._injected_client or self._create_client()

        try:
            if progress_callback:
                progress_callback(f"Fetching {normalized_url}...")

            html, err = self._fetch_text(client, normalized_url)
            if err or html is None:
                result.errors.append(err or f"Empty HTML response from {normalized_url}")
                result.duration_seconds = time.monotonic() - start_time
                return result

            result.files_scanned += 1
            all_findings: list[Finding] = []
            recon_sets: tuple[set[str], set[str], set[str]] | None = (
                (set(), set(), set()) if self.config.collect_recon else None
            )
            if recon_sets is not None:
                extract_recon_artifacts(html, *recon_sets)

            # Scan full HTML (captures inline config blobs like window.__ENV__)
            all_findings.extend(
                self.engine.scan_text(
                    content=html,
                    file_path=normalized_url,
                    source_type=SourceType.REMOTE_HTML,
                    include_internal_paths=True,
                )
            )

            bundle_urls, inline_scripts = extract_script_urls(html, normalized_url)
            target_netloc = urlparse(normalized_url).netloc
            if not self.config.include_third_party:
                filtered_bundles: list[str] = []
                for b_url in bundle_urls:
                    host = (urlparse(b_url).hostname or "").lower()
                    if host in _THIRD_PARTY_WIDGET_HOSTS and host != (
                        urlparse(normalized_url).hostname or ""
                    ).lower():
                        result.files_skipped += 1
                        continue
                    filtered_bundles.append(b_url)
                bundle_urls = filtered_bundles
            seen_bundles: set[str] = set(bundle_urls)

            # Discover additional framework chunks from Vite/Webpack/Next.js manifests
            manifest_chunks = self._discover_manifest_chunks(
                client, normalized_url, html, target_netloc
            )
            for m_url in manifest_chunks:
                if m_url not in seen_bundles:
                    seen_bundles.add(m_url)
                    bundle_urls.append(m_url)

            result.bundles_discovered = len(bundle_urls)

            for idx, inline_code in enumerate(inline_scripts, start=1):
                if "__CF$cv$params" in inline_code or "/cdn-cgi/challenge-platform/" in inline_code:
                    continue
                if recon_sets is not None:
                    extract_recon_artifacts(inline_code, *recon_sets)
                all_findings.extend(
                    self.engine.scan_text(
                        content=inline_code,
                        file_path=f"{normalized_url}#inline-script-{idx}",
                        source_type=SourceType.REMOTE_HTML,
                        include_internal_paths=True,
                    )
                )

            def run_bundle_batch(
                urls: list[str],
                discover_chunks: bool,
                ignore_missing: bool,
            ) -> list[str]:
                extra_chunks: list[str] = []
                if not urls:
                    return extra_chunks
                worker_count = min(self.config.max_workers, len(urls))
                if worker_count <= 1:
                    for b_url in urls:
                        f_list, scanned, smaps, dumped, errs, chunks = self._scan_bundle(
                            client,
                            b_url,
                            target_netloc=target_netloc,
                            discover_chunks=discover_chunks,
                            ignore_missing=ignore_missing,
                            recon_sets=recon_sets,
                        )
                        all_findings.extend(f_list)
                        result.files_scanned += scanned
                        result.sourcemaps_unpacked += smaps
                        result.sourcemaps_dumped += dumped
                        result.errors.extend(errs)
                        for ch in chunks:
                            if ch not in seen_bundles:
                                seen_bundles.add(ch)
                                extra_chunks.append(ch)
                else:
                    with ThreadPoolExecutor(max_workers=worker_count) as executor:
                        futures = {
                            executor.submit(
                                self._scan_bundle,
                                client,
                                b_url,
                                target_netloc,
                                discover_chunks,
                                ignore_missing,
                                recon_sets,
                            ): b_url
                            for b_url in urls
                        }
                        for future in as_completed(futures):
                            try:
                                (
                                    f_list,
                                    scanned,
                                    smaps,
                                    dumped,
                                    errs,
                                    chunks,
                                ) = future.result()
                                all_findings.extend(f_list)
                                result.files_scanned += scanned
                                result.sourcemaps_unpacked += smaps
                                result.sourcemaps_dumped += dumped
                                result.errors.extend(errs)
                                for ch in chunks:
                                    if ch not in seen_bundles:
                                        seen_bundles.add(ch)
                                        extra_chunks.append(ch)
                            except Exception as exc:  # pragma: no cover - defensive guard
                                result.errors.append(
                                    f"Failed scanning bundle {futures[future]}: {exc}"
                                )
                return extra_chunks

            if bundle_urls:
                if progress_callback:
                    progress_callback(
                        f"Downloading & scanning {len(bundle_urls)} JS bundle(s)..."
                    )
                discovered_chunks = run_bundle_batch(
                    bundle_urls, discover_chunks=True, ignore_missing=False
                )
                if discovered_chunks:
                    discovered_chunks = discovered_chunks[:25]
                    result.bundles_discovered += len(discovered_chunks)
                    if progress_callback:
                        progress_callback(
                            f"Scanning {len(discovered_chunks)} dynamic JS chunk(s)..."
                        )
                    run_bundle_batch(
                        discovered_chunks, discover_chunks=False, ignore_missing=True
                    )

            if recon_sets is not None:
                api_set, ws_set, bucket_set = recon_sets
                result.recon = ReconInventory(
                    api_endpoints=sorted(api_set),
                    websocket_urls=sorted(ws_set),
                    cloud_buckets=sorted(bucket_set),
                )

            # Deduplicate identical findings across inline script + full HTML pass
            deduped: list[Finding] = []
            seen: set[tuple[str, int, str, str]] = set()
            for finding in all_findings:
                key = (
                    finding.file_path,
                    finding.line_number,
                    finding.rule_id,
                    finding.secret_value,
                )
                if key not in seen:
                    seen.add(key)
                    deduped.append(finding)

            deduped.sort(key=lambda f: (f.file_path, f.line_number, f.column_start, f.rule_id))
            result.findings = deduped
        finally:
            if own_client:
                client.close()

        result.duration_seconds = time.monotonic() - start_time
        return result
