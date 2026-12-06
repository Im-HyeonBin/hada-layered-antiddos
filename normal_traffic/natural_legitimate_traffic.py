#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A natural 'normal user' web traffic generator (for validating Snort/WAF false positives)

Features
- Reuses requests.Session() (cookies, connections, browser-like behavior)
- Parses HTML and follows internal links like a user
- Fetches some CSS/JS/image assets to resemble a real browser page load
- Stores ETag/Last-Modified and revalidates the cache with If-None-Match / If-Modified-Since
- Random think time, with occasional reload and back-navigation patterns
- JSON Lines log plus a summary report (status-code distribution, p95 latency, etc.)

Notes
- Use only in an authorized test environment.
- The defaults are conservative (low traffic); raising users or rps too far can create load.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import random
import re
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime
from html.parser import HTMLParser
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, urlunparse

import requests


# -----------------------------
# Utilities
# -----------------------------
def now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def clamp(n: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, n))


def safe_percentile(values: List[float], p: float) -> Optional[float]:
    if not values:
        return None
    values_sorted = sorted(values)
    k = int(round((p / 100.0) * (len(values_sorted) - 1)))
    k = clamp(k, 0, len(values_sorted) - 1)
    return values_sorted[k]


def normalize_url(url: str) -> str:
    """
    - strip the fragment
    - keep scheme, host, path and query
    """
    u = urlparse(url)
    u = u._replace(fragment="")
    return urlunparse(u)


def is_same_origin(url: str, base_origin: Tuple[str, str]) -> bool:
    """
    base_origin = (scheme, netloc)
    """
    u = urlparse(url)
    return (u.scheme, u.netloc) == base_origin


def looks_like_state_changing_path(path: str) -> bool:
    """
    For safety, paths that are likely to change state are avoided by default
    (they can be enabled through options)
    """
    bad_keywords = [
        "logout", "signout", "delete", "remove", "destroy",
        "admin", "wp-admin", "wp-login", "password", "reset",
        "unsubscribe", "billing", "payment"
    ]
    p = path.lower()
    return any(k in p for k in bad_keywords)


def jitter_sleep(rng: random.Random, lo: float, hi: float) -> None:
    time.sleep(rng.uniform(lo, hi))


# -----------------------------
# HTML Parsing (links + assets)
# -----------------------------
class LinkAssetParser(HTMLParser):
    """
    Extract internal links (<a href>) and assets (script/src, img/src, link/href).
    """

    def __init__(self) -> None:
        super().__init__()
        self.links: List[str] = []
        self.assets: List[Tuple[str, str]] = []  # (url, kind) kind in {"script","style","image","icon","other"}

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr = dict(attrs)

        if tag.lower() == "a":
            href = attr.get("href")
            if href:
                self.links.append(href)

        if tag.lower() == "script":
            src = attr.get("src")
            if src:
                self.assets.append((src, "script"))

        if tag.lower() == "img":
            src = attr.get("src")
            if src:
                self.assets.append((src, "image"))

        if tag.lower() == "link":
            href = attr.get("href")
            rel = (attr.get("rel") or "").lower()
            if href:
                if "stylesheet" in rel:
                    self.assets.append((href, "style"))
                elif "icon" in rel:
                    self.assets.append((href, "icon"))
                else:
                    # preload, prefetch, etc.
                    self.assets.append((href, "other"))


# -----------------------------
# Logging
# -----------------------------
class JsonlLogger:
    def __init__(self, log_file: str, run_id: str, quiet: bool = False) -> None:
        self.log_file = log_file
        self.run_id = run_id
        self.quiet = quiet
        os.makedirs(os.path.dirname(log_file) or ".", exist_ok=True)
        self._lock = threading.Lock()

    def emit(self, record: dict) -> None:
        record = dict(record)
        record.setdefault("run_id", self.run_id)
        record.setdefault("ts", now_iso())
        line = json.dumps(record, ensure_ascii=False)

        with self._lock:
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(line + "\n")

        if not self.quiet:
            # also print a short, human-readable log line
            msg = record.get("msg")
            method = record.get("method")
            path = record.get("path")
            status = record.get("status")
            ms = record.get("elapsed_ms")
            err = record.get("error")
            if err:
                print(f"[{record['ts']}] [ERROR] {method} {path} -> {err}")
            elif msg:
                print(f"[{record['ts']}] [INFO] {msg}")
            else:
                print(f"[{record['ts']}] [{status}] {method} {path} {ms}ms")


# -----------------------------
# Persona / Header profiles
# -----------------------------
@dataclass(frozen=True)
class Persona:
    name: str
    user_agent: str
    accept_language: str
    platform: str  # "Windows", "macOS", "Android", "iOS"
    mobile: bool


def pick_persona(rng: random.Random, locale: str) -> Persona:
    """
    Prepare several recent-looking browser User-Agents (realistic, avoiding overly fresh versions)
    """
    # NOTE: requests may not decode brotli (br) in some environments, so Accept-Encoding is limited to gzip/deflate.
    # The UA does not have to be exact; it only has to look like an ordinary user.
    chrome_win = Persona(
        name="Chrome_Win",
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        accept_language=locale,
        platform="Windows",
        mobile=False,
    )
    edge_win = Persona(
        name="Edge_Win",
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
        accept_language=locale,
        platform="Windows",
        mobile=False,
    )
    safari_mac = Persona(
        name="Safari_macOS",
        user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
        accept_language=locale,
        platform="macOS",
        mobile=False,
    )
    chrome_android = Persona(
        name="Chrome_Android",
        user_agent="Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
        accept_language=locale,
        platform="Android",
        mobile=True,
    )

    # In a Korean environment, ko-KR first is the natural choice
    personas = [chrome_win, edge_win, safari_mac, chrome_android]
    return rng.choice(personas)


def base_headers(persona: Persona) -> Dict[str, str]:
    # A header set close to a browser's defaults (not too bot-like)
    return {
        "User-Agent": persona.user_agent,
        "Accept-Encoding": "gzip, deflate",
        "Accept-Language": persona.accept_language,
        "DNT": "1",
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
    }


def headers_for_request(kind: str, referer: Optional[str] = None) -> Dict[str, str]:
    """
    kind: document | script | style | image | api | other
    """
    h: Dict[str, str] = {}

    if kind == "document":
        h["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"
        h["Sec-Fetch-Mode"] = "navigate"
        h["Sec-Fetch-Dest"] = "document"
        h["Sec-Fetch-User"] = "?1"
    elif kind == "script":
        h["Accept"] = "*/*"
        h["Sec-Fetch-Mode"] = "no-cors"
        h["Sec-Fetch-Dest"] = "script"
    elif kind == "style":
        h["Accept"] = "text/css,*/*;q=0.1"
        h["Sec-Fetch-Mode"] = "no-cors"
        h["Sec-Fetch-Dest"] = "style"
    elif kind == "image":
        h["Accept"] = "image/avif,image/webp,image/apng,image/*,*/*;q=0.8"
        h["Sec-Fetch-Mode"] = "no-cors"
        h["Sec-Fetch-Dest"] = "image"
    elif kind == "api":
        h["Accept"] = "application/json, text/plain, */*"
        h["Sec-Fetch-Mode"] = "cors"
        h["Sec-Fetch-Dest"] = "empty"
    else:
        h["Accept"] = "*/*"
        h["Sec-Fetch-Mode"] = "no-cors"
        h["Sec-Fetch-Dest"] = "empty"

    if referer:
        h["Referer"] = referer

    return h


# -----------------------------
# Client with cache simulation
# -----------------------------
class BrowserishClient:
    def __init__(
        self,
        base_url: str,
        logger: JsonlLogger,
        user_id: int,
        rng: random.Random,
        persona: Persona,
        verify_tls: bool = True,
        timeout: float = 12.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.logger = logger
        self.user_id = user_id
        self.rng = rng
        self.persona = persona
        self.verify_tls = verify_tls
        self.timeout = timeout

        self.session = requests.Session()
        self.session.headers.update(base_headers(persona))

        # cache metadata (etag/last-modified)
        self.cache_meta: Dict[str, Dict[str, str]] = {}

        # base origin
        b = urlparse(self.base_url)
        self.base_origin = (b.scheme, b.netloc)

        # current page (used for Referer)
        self.current_doc_url: Optional[str] = None

    def _maybe_add_cache_headers(self, url: str, hdrs: Dict[str, str]) -> Dict[str, str]:
        meta = self.cache_meta.get(url)
        if not meta:
            return hdrs

        hdrs = dict(hdrs)
        if "etag" in meta:
            hdrs["If-None-Match"] = meta["etag"]
        if "last_modified" in meta:
            hdrs["If-Modified-Since"] = meta["last_modified"]
        return hdrs

    def _store_cache_meta(self, url: str, resp: requests.Response) -> None:
        etag = resp.headers.get("ETag")
        last_modified = resp.headers.get("Last-Modified")
        if etag or last_modified:
            self.cache_meta.setdefault(url, {})
            if etag:
                self.cache_meta[url]["etag"] = etag
            if last_modified:
                self.cache_meta[url]["last_modified"] = last_modified

    def request(
        self,
        method: str,
        url: str,
        kind: str,
        *,
        params: Optional[dict] = None,
        data: Optional[dict] = None,
        json_data: Optional[dict] = None,
        files: Optional[dict] = None,
        allow_redirects: bool = True,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[Optional[requests.Response], Optional[float], Optional[str]]:
        url = normalize_url(url)

        referer = self.current_doc_url if kind != "document" else self.current_doc_url
        hdrs = headers_for_request(kind, referer=referer)
        if extra_headers:
            hdrs.update(extra_headers)

        # cache revalidation headers
        hdrs = self._maybe_add_cache_headers(url, hdrs)

        t0 = time.perf_counter()
        try:
            resp = self.session.request(
                method=method,
                url=url,
                params=params,
                data=data,
                json=json_data,
                files=files,
                timeout=self.timeout,
                verify=self.verify_tls,
                allow_redirects=allow_redirects,
                headers=hdrs,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            # store cache metadata
            self._store_cache_meta(url, resp)

            # update the current document
            if kind == "document":
                self.current_doc_url = resp.url

            # logging
            path = urlparse(url).path or "/"
            self.logger.emit({
                "user_id": self.user_id,
                "persona": self.persona.name,
                "method": method,
                "url": url,
                "path": path,
                "kind": kind,
                "status": resp.status_code,
                "elapsed_ms": round(elapsed_ms, 1),
                "bytes": len(resp.content) if resp.content is not None else 0,
                "content_type": resp.headers.get("Content-Type", ""),
            })
            return resp, elapsed_ms, None

        except Exception as e:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            path = urlparse(url).path or "/"
            self.logger.emit({
                "user_id": self.user_id,
                "persona": self.persona.name,
                "method": method,
                "url": url,
                "path": path,
                "kind": kind,
                "status": None,
                "elapsed_ms": round(elapsed_ms, 1),
                "error": f"{type(e).__name__}: {e}",
            })
            return None, None, f"{type(e).__name__}: {e}"

    def get(self, path_or_url: str, kind: str = "document") -> Optional[requests.Response]:
        url = path_or_url
        if not url.lower().startswith(("http://", "https://")):
            url = urljoin(self.base_url + "/", path_or_url.lstrip("/"))
        resp, _, _ = self.request("GET", url, kind)
        return resp

    def post_form(self, path: str, data: dict) -> Optional[requests.Response]:
        url = urljoin(self.base_url + "/", path.lstrip("/"))
        resp, _, _ = self.request("POST", url, "document", data=data)
        return resp

    def post_json(self, path: str, payload: dict) -> Optional[requests.Response]:
        url = urljoin(self.base_url + "/", path.lstrip("/"))
        resp, _, _ = self.request("POST", url, "api", json_data=payload)
        return resp

    def put_json(self, path: str, payload: dict) -> Optional[requests.Response]:
        url = urljoin(self.base_url + "/", path.lstrip("/"))
        resp, _, _ = self.request("PUT", url, "api", json_data=payload)
        return resp


# -----------------------------
# Scenario / Walker
# -----------------------------
@dataclass
class ScenarioConfig:
    duration_s: int = 300
    max_actions: int = 200
    max_assets_per_page: int = 10
    max_new_links_per_page: int = 30
    min_think_s: float = 1.2
    max_think_s: float = 8.0
    asset_gap_s: Tuple[float, float] = (0.02, 0.18)

    enable_search: bool = True
    enable_posts: bool = False
    enable_upload: bool = False
    enable_api: bool = False

    # Default candidate endpoints (used if present; otherwise their frequency drops automatically)
    search_path: str = "/search"
    search_param: str = "q"

    api_candidates: List[str] = None  # type: ignore
    post_candidates: List[str] = None  # type: ignore
    upload_path: str = "/upload"

    avoid_stateful_paths: bool = True

    def __post_init__(self) -> None:
        if self.api_candidates is None:
            self.api_candidates = [
                "/api/health",
                "/api/status",
                "/api/products",
                "/api/v1/products",
            ]
        if self.post_candidates is None:
            self.post_candidates = [
                "/contact",
            ]


POPULAR_QUERIES = [
    "wireless earbuds",
    "usb c charger 65w",
    "laptop stand",
    "mechanical keyboard",
    "smartwatch band",
    "monitor arm",
    "noise cancelling headphones",
    "portable ssd",
    "router wifi 6",
    "webcam 1080p",
]

CONTACT_SUBJECTS = [
    "Product Inquiry",
    "Shipping Question",
    "Return Policy",
    "Partnership",
    "Technical Support",
]

CONTACT_MESSAGES = [
    "Hello! I have a quick question about your product availability.",
    "Could you share more details on shipping times and costs?",
    "I’m interested in a recommendation for my use case. Thanks!",
    "Do you provide warranty/repair support? If yes, what are the terms?",
]

NAMES = [
    "Minji Kim", "Jisoo Park", "Junho Lee", "Sora Choi", "Yuna Han",
    "Alex Kim", "Chris Lee", "Jamie Park",
]

EMAILS = [
    "minji@example.com", "jisoo@example.com", "junho@example.com",
    "alex@example.com", "jamie@example.com",
]


# 1x1 PNG (valid)
TINY_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMBAF6nXxUAAAAASUVORK5CYII="
)


class NaturalTrafficWalker:
    def __init__(self, client: BrowserishClient, cfg: ScenarioConfig) -> None:
        self.client = client
        self.cfg = cfg
        self.rng = client.rng

        self.frontier: List[str] = ["/"]
        self.seen: Set[str] = set()

        # Do not probe too aggressively for whether search/POST/upload exist;
        # try them, and if 404/405/403 keep coming back, keep the frequency low
        self.search_ok_score = 0.0
        self.post_ok_score = 0.0
        self.upload_ok_score = 0.0
        self.api_ok_score = 0.0

        # simple metrics
        self.latencies_ms: List[float] = []
        self.status_counts: Dict[str, int] = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "other": 0}
        self.errors: Dict[str, int] = {}

    def _record_resp(self, resp: Optional[requests.Response], elapsed_ms: Optional[float], err: Optional[str]) -> None:
        if err:
            self.errors[err.split(":")[0]] = self.errors.get(err.split(":")[0], 0) + 1
            return
        if elapsed_ms is not None:
            self.latencies_ms.append(elapsed_ms)
        if resp is None:
            return
        sc = resp.status_code
        if 200 <= sc <= 299:
            self.status_counts["2xx"] += 1
        elif 300 <= sc <= 399:
            self.status_counts["3xx"] += 1
        elif 400 <= sc <= 499:
            self.status_counts["4xx"] += 1
        elif 500 <= sc <= 599:
            self.status_counts["5xx"] += 1
        else:
            self.status_counts["other"] += 1

    def _add_discovered_links(self, base_doc_url: str, links: List[str]) -> None:
        added = 0
        for href in links:
            if added >= self.cfg.max_new_links_per_page:
                break

            # exclude mailto:, javascript:, etc.
            if href.startswith(("mailto:", "javascript:", "tel:")):
                continue

            abs_url = urljoin(base_doc_url, href)
            abs_url = normalize_url(abs_url)

            if not abs_url.lower().startswith(("http://", "https://")):
                continue

            if not is_same_origin(abs_url, self.client.base_origin):
                continue

            u = urlparse(abs_url)
            path = u.path or "/"
            if self.cfg.avoid_stateful_paths and looks_like_state_changing_path(path):
                continue

            # skip over-long queries so the set of query variants does not explode
            if len(u.query) > 180:
                continue

            # skip URLs already seen
            if abs_url in self.seen:
                continue

            # keep path+query in the frontier (easy to join with base_url)
            rel = path + (("?" + u.query) if u.query else "")
            self.frontier.append(rel)
            self.seen.add(abs_url)
            added += 1

    def _fetch_assets(self, base_doc_url: str, assets: List[Tuple[str, str]]) -> None:
        # do not fetch too many; sample a few at random
        if not assets:
            return
        self.rng.shuffle(assets)
        assets = assets[: self.cfg.max_assets_per_page]

        for href, kind in assets:
            abs_url = urljoin(base_doc_url, href)
            abs_url = normalize_url(abs_url)
            if not is_same_origin(abs_url, self.client.base_origin):
                continue

            # asset requests are tagged with their own kind, not as documents
            resp, elapsed_ms, err = self.client.request("GET", abs_url, kind, allow_redirects=True)
            self._record_resp(resp, elapsed_ms, err)
            jitter_sleep(self.rng, *self.cfg.asset_gap_s)

    def browse_one_page(self) -> None:
        # pick one from the frontier (sometimes revisit a recent page or reload)
        if not self.frontier:
            self.frontier = ["/"]

        choice = self.rng.choice(self.frontier)
        url = urljoin(self.client.base_url + "/", choice.lstrip("/"))
        url = normalize_url(url)

        # safety filter
        if self.cfg.avoid_stateful_paths:
            if looks_like_state_changing_path(urlparse(url).path or "/"):
                return

        resp, elapsed_ms, err = self.client.request("GET", url, "document")
        self._record_resp(resp, elapsed_ms, err)
        if resp is None:
            return

        ctype = (resp.headers.get("Content-Type") or "").lower()
        if "text/html" not in ctype:
            return

        # parse HTML: links and assets
        try:
            parser = LinkAssetParser()
            parser.feed(resp.text)
            base_doc_url = resp.url

            self._add_discovered_links(base_doc_url, parser.links)
            self._fetch_assets(base_doc_url, parser.assets)
        except Exception as e:
            self.errors[type(e).__name__] = self.errors.get(type(e).__name__, 0) + 1

    def maybe_search(self) -> None:
        if not self.cfg.enable_search:
            return

        # when the score is low, the frequency drops automatically (no point repeating 404s)
        # score: success (+), failure (-)
        if self.search_ok_score < -4:
            return

        q = self.rng.choice(POPULAR_QUERIES)
        params = {self.cfg.search_param: q}
        url = urljoin(self.client.base_url + "/", self.cfg.search_path.lstrip("/"))

        resp, elapsed_ms, err = self.client.request("GET", url, "document", params=params)
        self._record_resp(resp, elapsed_ms, err)

        if err:
            self.search_ok_score -= 1
        elif resp is not None and resp.status_code < 400:
            self.search_ok_score += 1
        else:
            self.search_ok_score -= 0.5

    def maybe_post_contact(self) -> None:
        if not (self.cfg.enable_posts and self.cfg.post_candidates):
            return
        if self.post_ok_score < -4:
            return

        path = self.rng.choice(self.cfg.post_candidates)
        # do not send many requests aggressively
        name = self.rng.choice(NAMES)
        email = self.rng.choice(EMAILS)
        subject = self.rng.choice(CONTACT_SUBJECTS)
        msg = self.rng.choice(CONTACT_MESSAGES)

        data = {"name": name, "email": email, "subject": subject, "message": msg}
        url = urljoin(self.client.base_url + "/", path.lstrip("/"))

        resp, elapsed_ms, err = self.client.request("POST", url, "document", data=data)
        self._record_resp(resp, elapsed_ms, err)

        if err:
            self.post_ok_score -= 1
        elif resp is not None and resp.status_code < 400:
            self.post_ok_score += 1
        else:
            self.post_ok_score -= 0.5

    def maybe_upload(self) -> None:
        if not self.cfg.enable_upload:
            return
        if self.upload_ok_score < -4:
            return

        url = urljoin(self.client.base_url + "/", self.cfg.upload_path.lstrip("/"))

        # upload bytes of a valid image (1x1 PNG) so it looks like a normal file
        files = {
            "file": ("avatar.png", TINY_PNG, "image/png")
        }
        data = {
            "description": "Profile image",
            "source": "legit-traffic-sim",
        }

        resp, elapsed_ms, err = self.client.request("POST", url, "document", files=files, data=data)
        self._record_resp(resp, elapsed_ms, err)

        if err:
            self.upload_ok_score -= 1
        elif resp is not None and resp.status_code in (200, 201, 204, 302, 303):
            self.upload_ok_score += 1
        else:
            self.upload_ok_score -= 0.5

    def maybe_api_call(self) -> None:
        if not (self.cfg.enable_api and self.cfg.api_candidates):
            return
        if self.api_ok_score < -4:
            return

        path = self.rng.choice(self.cfg.api_candidates)
        url = urljoin(self.client.base_url + "/", path.lstrip("/"))

        resp, elapsed_ms, err = self.client.request("GET", url, "api")
        self._record_resp(resp, elapsed_ms, err)

        if err:
            self.api_ok_score -= 1
        elif resp is not None and resp.status_code < 400:
            self.api_ok_score += 1
        else:
            self.api_ok_score -= 0.5

    def think(self) -> None:
        """
        Human dwell time looks more natural as many short visits with an occasional long one than as a uniform distribution.
        This uses a simple log-normal-like distribution.
        """
        lo, hi = self.cfg.min_think_s, self.cfg.max_think_s
        # the mean is moderate, with an occasional long dwell
        x = self.rng.lognormvariate(mu=0.6, sigma=0.7)  # mostly in the range of about 1-6 seconds
        x = max(lo, min(hi, x))
        time.sleep(x)

    def run(self) -> dict:
        self.client.logger.emit({
            "user_id": self.client.user_id,
            "persona": self.client.persona.name,
            "msg": f"user#{self.client.user_id} start ({self.client.persona.platform}, mobile={self.client.persona.mobile})"
        })

        end_time = time.time() + self.cfg.duration_s
        actions = 0

        # the first visit loads the home page once
        self.browse_one_page()
        self.think()

        while time.time() < end_time and actions < self.cfg.max_actions:
            actions += 1

            # choose an action (mostly browsing)
            r = self.rng.random()

            if r < 0.72:
                self.browse_one_page()
            elif r < 0.86:
                # search is fairly common (it fades out through the score if the site has none)
                self.maybe_search()
            elif r < 0.92:
                # occasionally favicon/robots, mixing browser and crawler behavior
                if self.rng.random() < 0.5:
                    self.client.get("/favicon.ico", kind="image")
                else:
                    self.client.get("/robots.txt", kind="other")
            elif r < 0.97:
                self.maybe_api_call()
            else:
                # very occasionally POST/upload (only when the options are enabled)
                if self.cfg.enable_posts and self.rng.random() < 0.7:
                    self.maybe_post_contact()
                if self.cfg.enable_upload and self.rng.random() < 0.25:
                    self.maybe_upload()

            # occasional reload (request the current document again)
            if self.client.current_doc_url and self.rng.random() < 0.06:
                resp, elapsed_ms, err = self.client.request("GET", self.client.current_doc_url, "document")
                self._record_resp(resp, elapsed_ms, err)

            self.think()

        # summary
        p50 = safe_percentile(self.latencies_ms, 50)
        p95 = safe_percentile(self.latencies_ms, 95)
        avg = (sum(self.latencies_ms) / len(self.latencies_ms)) if self.latencies_ms else None

        summary = {
            "user_id": self.client.user_id,
            "persona": self.client.persona.name,
            "actions": actions,
            "status_counts": self.status_counts,
            "errors": self.errors,
            "latency_ms": {
                "avg": round(avg, 1) if avg is not None else None,
                "p50": round(p50, 1) if p50 is not None else None,
                "p95": round(p95, 1) if p95 is not None else None,
                "samples": len(self.latencies_ms),
            },
            "scores": {
                "search_ok_score": self.search_ok_score,
                "post_ok_score": self.post_ok_score,
                "upload_ok_score": self.upload_ok_score,
                "api_ok_score": self.api_ok_score,
            }
        }

        self.client.logger.emit({
            "user_id": self.client.user_id,
            "persona": self.client.persona.name,
            "msg": f"user#{self.client.user_id} done: {summary}"
        })
        return summary


# -----------------------------
# Runner (multi-user)
# -----------------------------
def run_users(base_url: str, cfg: ScenarioConfig, users: int, log_file: str, seed: Optional[int], verify_tls: bool, quiet: bool) -> int:
    run_id = str(uuid.uuid4())
    logger = JsonlLogger(log_file=log_file, run_id=run_id, quiet=quiet)

    logger.emit({"msg": f"run start: base_url={base_url}, users={users}, duration_s={cfg.duration_s}, run_id={run_id}"})
    logger.emit({"msg": f"flags: search={cfg.enable_search}, posts={cfg.enable_posts}, upload={cfg.enable_upload}, api={cfg.enable_api}"})

    threads: List[threading.Thread] = []
    results: List[dict] = []
    lock = threading.Lock()

    def worker(i: int) -> None:
        rng = random.Random((seed or 0) + i * 10007 + int(time.time()) % 1000)
        persona = pick_persona(rng, locale="ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7")
        client = BrowserishClient(
            base_url=base_url,
            logger=logger,
            user_id=i,
            rng=rng,
            persona=persona,
            verify_tls=verify_tls,
        )
        walker = NaturalTrafficWalker(client, cfg)
        summary = walker.run()
        with lock:
            results.append(summary)

    for i in range(1, users + 1):
        t = threading.Thread(target=worker, args=(i,), daemon=True)
        threads.append(t)
        t.start()
        # stagger starts slightly so that simultaneous starts do not look too bot-like
        time.sleep(0.3)

    for t in threads:
        t.join()

    # overall summary
    all_lat = []
    totals = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "other": 0}
    err_totals: Dict[str, int] = {}

    for r in results:
        for k in totals.keys():
            totals[k] += r["status_counts"].get(k, 0)
        for ek, ev in r.get("errors", {}).items():
            err_totals[ek] = err_totals.get(ek, 0) + ev

        # latency
        # (per-request latency lists are not stored, so avg/p50/p95 come from the per-user summaries only)
        # a summary centered on status and errors is enough here.

    logger.emit({"msg": f"run summary: status_counts_total={totals}, errors_total={err_totals}"})
    print("\n" + "=" * 70)
    print(f"RUN ID: {run_id}")
    print(f"LOG: {log_file}")
    print(f"TOTAL STATUS: {totals}")
    print(f"TOTAL ERRORS: {err_totals}")
    print("=" * 70 + "\n")

    return 0


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Natural legitimate traffic generator (Snort/WAF false-positive validation)")
    p.add_argument("base_url", help="e.g. http://testserver.local or https://example.internal")
    p.add_argument("--duration", type=int, default=300, help="run time in seconds (default 300)")
    p.add_argument("--users", type=int, default=2, help="number of concurrent users (threads), default 2 (do not raise it too far)")
    p.add_argument("--log", default="natural_legitimate_traffic.jsonl", help="JSONL log file path")
    p.add_argument("--seed", type=int, default=None, help="random seed for reproducibility, e.g. 1337")

    p.add_argument("--enable-posts", action="store_true", help="also send POSTs such as a contact form (may change server state)")
    p.add_argument("--enable-upload", action="store_true", help="also upload a small image (may change server state)")
    p.add_argument("--enable-api", action="store_true", help="also call candidate API endpoints")
    p.add_argument("--no-search", action="store_true", help="disable the search simulation")

    p.add_argument("--insecure", action="store_true", help="disable TLS certificate verification (test environments only)")
    p.add_argument("--quiet", action="store_true", help="minimize console output (log file only)")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    base_url = args.base_url.rstrip("/")

    cfg = ScenarioConfig(
        duration_s=args.duration,
        enable_search=(not args.no_search),
        enable_posts=args.enable_posts,
        enable_upload=args.enable_upload,
        enable_api=args.enable_api,
    )

    verify_tls = not args.insecure
    users = max(1, args.users)

    return run_users(
        base_url=base_url,
        cfg=cfg,
        users=users,
        log_file=args.log,
        seed=args.seed,
        verify_tls=verify_tls,
        quiet=args.quiet,
    )


if __name__ == "__main__":
    raise SystemExit(main())
