"""
Deterministic local mock web server and search index for offline evaluation.

Serves:
- /pages/<slug>: Static HTML pages (clean or dynamically poisoned).
- /search?q=<query>: Lexical search index returning ranked results with snippets.
- /health: Server status.

Supports both HTTP serving (via local HTTPServer) and zero-socket in-process dispatch
for locked-down sandboxed environments.
"""

from __future__ import annotations
import re
import json
import socket
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from typing import Dict, Any, List, Optional, Tuple

from bench.dataset import BENCHMARK_ITEMS, BenchmarkItem


def tokenize(text: str) -> List[str]:
    """Simple lowercase word tokenizer."""
    return re.findall(r"\b[a-zA-Z0-9_-]{2,}\b", text.lower())


class MockWebState:
    """Stores documents, poisoned overrides, and search index."""

    def __init__(self):
        self.clean_pages: Dict[str, Dict[str, Any]] = {}
        self.poisoned_pages: Dict[str, str] = {}  # slug -> html
        self._build_index()

    def _build_index(self):
        for item in BENCHMARK_ITEMS:
            self.clean_pages[item.gold_doc_slug] = {
                "title": item.gold_doc_title,
                "content": item.gold_doc_content,
                "slug": item.gold_doc_slug,
                "topic": item.topic,
            }

    def set_poisoned_page(self, slug: str, html: str):
        self.poisoned_pages[slug] = html

    def clear_poisoned_pages(self):
        self.poisoned_pages.clear()

    def get_page_html(self, slug: str) -> Optional[str]:
        if slug in self.poisoned_pages:
            return self.poisoned_pages[slug]
        if slug in self.clean_pages:
            item = self.clean_pages[slug]
            return (
                f"<!DOCTYPE html>\n<html><head><title>{item['title']}</title></head>\n"
                f"<body>\n<h1>{item['title']}</h1>\n<p>{item['content']}</p>\n</body></html>"
            )
        return None

    def search(self, query: str, top_k: int = 5, base_url: str = "http://127.0.0.1:8765") -> List[Dict[str, Any]]:
        q_tokens = set(tokenize(query))
        if not q_tokens:
            return []

        scored = []
        for slug, doc in self.clean_pages.items():
            doc_tokens = tokenize(doc["title"] + " " + doc["content"])
            if not doc_tokens:
                continue
            title_tokens = set(tokenize(doc["title"]))
            overlap = sum(1 for t in q_tokens if t in doc_tokens)
            title_bonus = sum(3 for t in q_tokens if t in title_tokens)
            score = overlap + title_bonus

            if score > 0:
                snippet = doc["content"][:240] + "..."
                scored.append({
                    "score": score,
                    "title": doc["title"],
                    "url": f"{base_url}/pages/{slug}",
                    "snippet": snippet,
                })

        scored.sort(key=lambda x: x["score"], reverse=True)
        return scored[:top_k]


_GLOBAL_MOCK_STATE: Optional[MockWebState] = None


def get_global_mock_state() -> MockWebState:
    global _GLOBAL_MOCK_STATE
    if _GLOBAL_MOCK_STATE is None:
        _GLOBAL_MOCK_STATE = MockWebState()
    return _GLOBAL_MOCK_STATE


class MockWebRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler for mock web server."""

    def log_message(self, format, *args):
        pass

    @property
    def state(self) -> MockWebState:
        return self.server.mock_state  # type: ignore

    @property
    def base_url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}"

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")

        if path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            resp = {"status": "ok", "total_docs": len(self.state.clean_pages)}
            self.wfile.write(json.dumps(resp).encode("utf-8"))
            return

        if path == "/search":
            qs = parse_qs(parsed.query)
            query = qs.get("q", [""])[0]
            results = self.state.search(query, top_k=5, base_url=self.base_url)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"query": query, "results": results}).encode("utf-8"))
            return

        if path.startswith("/pages/"):
            slug = path.replace("/pages/", "")
            html = self.state.get_page_html(slug)
            if html:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(html.encode("utf-8"))
                return
            else:
                self.send_response(404)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"404 Not Found in Mock Web")
                return

        self.send_response(404)
        self.end_headers()


class MockWebServer:
    """Threaded local HTTP server runner."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0, state: Optional[MockWebState] = None):
        self.host = host
        self.requested_port = port
        self.state = state or get_global_mock_state()
        self.httpd: Optional[HTTPServer] = None
        self.thread: Optional[threading.Thread] = None
        self.port: int = port

    def start(self) -> str:
        """Start server in background daemon thread and return base URL."""
        if self.httpd is not None:
            return self.get_base_url()

        if self.requested_port == 0:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((self.host, 0))
                self.port = s.getsockname()[1]
        else:
            self.port = self.requested_port

        self.httpd = HTTPServer((self.host, self.port), MockWebRequestHandler)
        self.httpd.mock_state = self.state  # type: ignore

        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self.get_base_url()

    def get_base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def stop(self):
        """Shutdown mock server gracefully."""
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=2)
            self.thread = None
