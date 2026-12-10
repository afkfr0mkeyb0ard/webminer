#!/usr/bin/env python3
"""
webminer - HTTP GET/POST parameter and header discovery tool
(authorized testing only).

Examples:
    webminer.py -u https://target/page
    webminer.py -r request.txt            # raw HTTP request (Burp/ZAP/curl -v)
    webminer.py -r request.txt -v         # ffuf-like line for every request
"""

import argparse
import difflib
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.cookiejar import CookiePolicy
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.exceptions import NewConnectionError


# --- Candidate wordlists -----------------------------------------------
# Default candidates live in dedicated files under wordlists/, so they can
# be edited, extended, or swapped (e.g. for Arjun's default list or
# SecLists' burp-parameter-names.txt) without touching the script. These
# small embedded lists are only a last-resort fallback if the wordlist
# files are missing.

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_PARAMS_FILE = SCRIPT_DIR / "wordlists" / "params.txt"
DEFAULT_HEADERS_FILE = SCRIPT_DIR / "wordlists" / "headers.txt"

FALLBACK_PARAMS = [
    "debug", "test", "admin", "api", "format", "lang", "callback",
    "output", "limit", "offset", "page", "sort", "filter", "search",
    "query", "id", "token", "redirect", "url", "path",
]

FALLBACK_HEADERS = [
    "X-Requested-With", "X-API-Version", "X-Debug", "X-Forwarded-For",
    "X-Real-IP", "X-Original-URL", "X-Environment", "X-API-Key",
    "Accept-Language",
]

# Values to try per candidate - increases the chance a parameter that
# only reacts to specific values (e.g. a boolean gate) gets triggered.
PROBE_VALUES = ["1", "true", "false", "test_marker_xyz123", "'"]
HEADER_PROBE_VALUE = "test_marker_xyz123"

# User-Agent used when no request file is given (override with -A).
DEFAULT_USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64; rv:160.0) "
                      "Gecko/20100101 Firefox/160.0")

# Methods whose parameters go in the body (everything else: query string).
BODY_METHODS = {"POST", "PUT", "PATCH"}

# HTTP/2 forbids these connection-specific headers.
H2_FORBIDDEN_HEADERS = {"connection", "keep-alive", "proxy-connection",
                        "transfer-encoding", "upgrade"}
# Headers httpx adds on its own; removed unless the request carries them.
HTTPX_DEFAULT_HEADERS = ("accept", "accept-encoding", "connection",
                         "user-agent")


# --- Console ---------------------------------------------------------------

class Console:
    """Thread-safe output: findings, ffuf-like verbose lines and a
    one-line progress counter that is redrawn under the findings."""

    def __init__(self, verbose=False):
        self.verbose = verbose
        self.requests = 0                 # total requests sent so far
        self._lock = threading.RLock()
        self._tty = sys.stdout.isatty()
        self._color = self._tty and "NO_COLOR" not in os.environ
        self._label = None                # active progress phase
        self._done = 0
        self._total = 0
        self._t0 = 0.0
        self._req_base = 0
        self._shown_len = 0               # length of the progress line shown
        self._last_draw = 0.0

    # -- plain output

    def log(self, *parts):
        with self._lock:
            self._erase()
            print(*parts, flush=True)
            self._draw()

    # -- verbose output

    def trace(self, label, response, elapsed):
        """Called for every request: counts it and, with -v, prints a
        ffuf-style line (status, size, words, lines, duration)."""

        with self._lock:
            self.requests += 1
        if not self.verbose:
            return

        body = response.content
        newline = b"\n"
        stats = (f"[Status: {response.status_code}, Size: {len(body)}, "
                 f"Words: {len(body.split())}, "
                 f"Lines: {body.count(newline) + 1}, "
                 f"Duration: {int(elapsed * 1000)}ms]")
        self.log(f"{label:<50} {self._paint(stats, response.status_code)}")

    def style(self, text, code):
        """Wrap text in an ANSI color code (no-op when colors are off:
        output redirected to a file, or NO_COLOR set)."""
        return f"\033[{code}m{text}\033[0m" if self._color else text

    def _paint(self, text, status):
        if not self._color:
            return text
        if 200 <= status < 300:
            code = "32"      # green
        elif 300 <= status < 400:
            code = "34"      # blue
        elif 400 <= status < 500:
            code = "33"      # yellow
        else:
            code = "31"      # red
        return f"\033[{code}m{text}\033[0m"

    # -- progress counter (not shown with -v: the request lines are the
    #    progress)

    def start_progress(self, label, total):
        with self._lock:
            self._label, self._total, self._done = label, total, 0
            self._t0 = time.monotonic()
            self._req_base = self.requests
            self._draw()

    def advance(self):
        with self._lock:
            self._done += 1
            if not self._label or self.verbose:
                return
            if self._tty:
                now = time.monotonic()
                if now - self._last_draw >= 0.1 or self._done >= self._total:
                    self._erase()
                    self._draw()
            else:
                # Output redirected to a file: one line every 10%.
                step = max(1, self._total // 10)
                if self._done % step == 0 or self._done == self._total:
                    print(self._progress_text(), flush=True)

    def end_progress(self):
        with self._lock:
            if not self._label:
                return
            self._erase()
            if self._tty or self.verbose:
                print(self._progress_text(), flush=True)
            self._label = None

    def _progress_text(self):
        elapsed = max(time.monotonic() - self._t0, 1e-6)
        sent = self.requests - self._req_base
        percent = 100 * self._done // self._total if self._total else 100
        return (f"[*] {self._label}: {self._done}/{self._total} "
                f"({percent}%) | {sent} req | {sent / elapsed:.1f} req/s")

    def _erase(self):
        if self._shown_len:
            sys.stdout.write("\r" + " " * self._shown_len + "\r")
            self._shown_len = 0

    def _draw(self):
        if not (self._label and self._tty and not self.verbose):
            return
        text = self._progress_text()
        sys.stdout.write(text)
        sys.stdout.flush()
        self._shown_len = len(text)
        self._last_draw = time.monotonic()


class _NoCookies(CookiePolicy):
    """Refuses every cookie. Cookies are handled by hand (collected once
    at the start, then sent identically with every request) so that a
    probe's response can never alter the requests that follow it."""

    netscape = True
    rfc2965 = False
    hide_cookie2 = False

    def set_ok(self, cookie, request):
        return False

    def return_ok(self, cookie, request):
        return False

    def domain_return_ok(self, domain, request):
        return False

    def path_return_ok(self, path, request):
        return False


# --- Request template (from -u or from a raw request file) -------------

@dataclass
class RequestTemplate:
    method: str
    url: str
    headers: list              # [[name, value], ...] in original order
    body: bytes = b""
    http_version: str = None   # "1.0" | "1.1" | "2" | None (unspecified)


def header_index(headers, name):
    name = name.lower()
    for i, (key, _) in enumerate(headers):
        if key.lower() == name:
            return i
    return None


def get_header(headers, name):
    i = header_index(headers, name)
    return None if i is None else headers[i][1]


def set_header(headers, name, value):
    """Replace the value of a header (case-insensitive, same position and
    spelling as in the original request) or append it if absent."""

    i = header_index(headers, name)
    if i is None:
        headers.append([name, value])
    else:
        headers[i][1] = value


def set_pair(querystring, name, value):
    """Set name=value in a urlencoded string: replaces the parameter if it
    is already there, otherwise appends it. The rest is left untouched."""

    pairs = parse_qsl(querystring, keep_blank_values=True)
    if any(key == name for key, _ in pairs):
        result, replaced = [], False
        for key, old in pairs:
            if key != name:
                result.append((key, old))
            elif not replaced:
                result.append((key, value))
                replaced = True
        return urlencode(result)
    new = urlencode([(name, value)])
    return f"{querystring}&{new}" if querystring else new


def default_template(url, method, user_agent):
    return RequestTemplate(
        method=method, url=url,
        headers=[["User-Agent", user_agent], ["Accept", "*/*"],
                 ["Accept-Encoding", "gzip, deflate"],
                 ["Connection", "keep-alive"]],
    )


def parse_request_file(path, url=None, https=False):
    """Parse a raw HTTP request (as saved by Burp/ZAP) into a template.

    The URL is rebuilt from the request line and the Host header. A raw
    request carries no scheme, so https is assumed when --https is given,
    when the Host ends with :443 or when the request is HTTP/2; otherwise
    http. -u, if given, replaces the URL entirely."""

    raw = Path(path).read_bytes().lstrip(b"\r\n")
    if not raw.strip():
        raise ValueError("request file is empty")

    # Split on the first blank line on the raw bytes, so the body is kept
    # byte for byte.
    match = re.search(rb"\r?\n\r?\n", raw)
    head, body = (raw[:match.start()], raw[match.end():]) if match \
        else (raw, b"")
    lines = head.decode("iso-8859-1").splitlines()

    # Request line: METHOD target [HTTP/x]
    parts = lines[0].split()
    if len(parts) == 3:
        method, target, version = parts
    elif len(parts) == 2:
        method, target = parts
        version = None
    else:
        raise ValueError(f"invalid request line: {lines[0]!r}")

    http_version = None
    if version:
        found = re.fullmatch(r"HTTP/(\d(?:\.\d)?)", version, re.IGNORECASE)
        http_version = {"1.0": "1.0", "1.1": "1.1",
                        "2": "2", "2.0": "2"}.get(found.group(1)
                                                  if found else None)
        if http_version is None:
            raise ValueError(f"unsupported HTTP version: {version!r}")

    # Headers. Duplicates are merged (requests can't send two lines with
    # the same name).
    headers = []
    for line in lines[1:]:
        if not line.strip():
            continue
        if line[0] in " \t" and headers:             # obsolete line folding
            headers[-1][1] += " " + line.strip()
            continue
        colon = line.find(":", 1)                    # 1: skips ":authority"
        if colon == -1:
            raise ValueError(f"invalid header line: {line!r}")
        name, value = line[:colon].strip(), line[colon + 1:].strip()
        if name.startswith(":"):                     # HTTP/2 pseudo-header
            if name.lower() == ":authority" \
                    and get_header(headers, "Host") is None:
                headers.append(["Host", value])
            continue
        i = header_index(headers, name)
        if i is None:
            headers.append([name, value])
        else:
            headers[i][1] += ("; " if name.lower() == "cookie" else ", ") \
                + value

    # Content-Length is recomputed on every request (the body changes
    # when a parameter is injected). Trim a trailing newline added by an
    # editor first.
    length = get_header(headers, "Content-Length")
    if length and length.isdigit() and len(body) > int(length):
        body = body[:int(length)]
    if "chunked" in (get_header(headers, "Transfer-Encoding") or "").lower():
        raise ValueError("chunked request bodies are not supported "
                         "(de-chunk the body in the file)")
    for name in ("Content-Length", "Transfer-Encoding"):
        i = header_index(headers, name)
        if i is not None:
            del headers[i]

    # URL
    host = get_header(headers, "Host")
    if url:
        set_header(headers, "Host", urlsplit(url).netloc.rsplit("@", 1)[-1])
        full_url = url
    elif target.lower().startswith(("http://", "https://")):
        full_url = target
        if host is None:
            headers.insert(0, ["Host", urlsplit(target).netloc])
    else:
        if not target.startswith("/"):
            raise ValueError(f"unsupported request target: {target!r}")
        if not host:
            raise ValueError("no Host header in the request (use -u)")
        secure = https or http_version == "2" or host.endswith(":443")
        full_url = f"{'https' if secure else 'http'}://{host}{target}"

    return RequestTemplate(method.upper(), full_url, headers, body,
                           http_version)


# --- Detector -----------------------------------------------------------

class HTTPDetector:

    def __init__(self, template, console, timeout=10, delay=0.3,
                 baseline_samples=3, similarity_threshold=0.98,
                 length_tolerance=5, confirm_retries=2, threads=1,
                 proxy=None, insecure=False, http_version="auto",
                 use_cookies=True):
        self.template = template
        self.console = console
        self.timeout = timeout
        self.delay = delay
        self.baseline_samples = max(1, baseline_samples)
        self.similarity_threshold = similarity_threshold
        self.length_tolerance = length_tolerance
        self.confirm_retries = confirm_retries
        self.threads = max(1, threads)
        self.http_version = http_version   # "auto" | "1.1" | "2"
        self.use_cookies = use_cookies
        self._proxy = proxy
        self._insecure = insecure

        # Protocol actually in use. "auto" starts on HTTP/1.1 (requests)
        # and only switches to HTTP/2 (httpx) if 1.1 can't be used.
        self.protocol = "1.1"
        self._h2_client = None

        self.session = requests.Session()
        self.session.trust_env = False
        # Only the headers of the request template are sent: drop the
        # defaults requests would add (Accept, Accept-Encoding, ...), and
        # never let the cookie jar add or store anything.
        self.session.headers.clear()
        self.session.cookies.set_policy(_NoCookies())

        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}

        if insecure:
            self.session.verify = False
            # requests warns loudly on every single insecure request;
            # one notice up front is enough for an interception proxy
            # (e.g. Burp/ZAP) with an unimported CA.
            requests.packages.urllib3.disable_warnings(
                requests.packages.urllib3.exceptions.InsecureRequestWarning
            )

        # Enough connections in the pool to keep every worker thread
        # from queuing on the same handful of sockets.
        adapter = HTTPAdapter(pool_connections=self.threads,
                              pool_maxsize=self.threads)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

        # Patterns stripped out before diffing, so known-dynamic content
        # (timestamps, CSRF tokens, nonces) doesn't generate noise.
        self._noise_patterns = [
            re.compile(rb"\d{10,13}"),                       # unix ts / ms
            re.compile(rb"csrf[-_]?token[\"']?\s*[:=]\s*[\"'][^\"']+[\"']",
                       re.IGNORECASE),
            re.compile(rb"nonce[\"']?\s*[:=]\s*[\"'][^\"']+[\"']",
                       re.IGNORECASE),
            re.compile(rb"[0-9a-f]{32,64}"),                 # hex tokens/hashes
        ]

        # Where tested parameters are injected: "query", "form" or "json".
        self._json_body = None
        self.param_location = self._pick_param_location()

    # --- candidate loading -------------------------------------------

    @staticmethod
    def _read_wordlist(path):
        with open(path, "r", encoding="utf-8") as file:
            return [
                line.strip()
                for line in file
                if line.strip() and not line.startswith("#")
            ]

    def load_candidates(self, filename, default_file, fallback,
                        case_insensitive=False):
        """Merge candidates from every source: the user-supplied file (if
        any), the bundled default wordlist, and the embedded fallback
        list. Duplicates are removed, keeping the first occurrence so the
        user's own entries come first. HTTP header names are
        case-insensitive, so they are deduplicated ignoring case."""

        sources = []
        if filename:
            sources.append(("user file", filename))
        sources.append(("default wordlist", default_file))

        merged = []
        for label, path in sources:
            try:
                merged += self._read_wordlist(path)
            except FileNotFoundError:
                self.console.log(f"[!] {label} not found: {path}")

        merged += fallback

        seen = set()
        unique = []
        for item in merged:
            key = item.lower() if case_insensitive else item
            if key in seen:
                continue
            seen.add(key)
            unique.append(item)

        removed = len(merged) - len(unique)
        if removed:
            self.console.log(f"[*] Removed {removed} duplicate candidate(s)")
        return unique

    # --- request building ---------------------------------------------

    def _pick_param_location(self):
        """Decide once where parameters are injected, from the method and
        the Content-Type of the request."""

        template = self.template
        if template.method not in BODY_METHODS:
            return "query"

        content_type = (get_header(template.headers, "Content-Type")
                        or "").lower()
        if "json" in content_type:
            try:
                data = json.loads(template.body.decode("utf-8")) \
                    if template.body.strip() else {}
            except ValueError:
                data = None
            if isinstance(data, dict):
                self._json_body = data
                return "json"
            self.console.log("[!] JSON body is not an object: parameters "
                             "will be sent in the query string instead")
            return "query"

        if not content_type or "x-www-form-urlencoded" in content_type:
            return "form"

        self.console.log(f"[!] Can't inject into a "
                         f"'{content_type.split(';')[0]}' body: parameters "
                         f"will be sent in the query string instead")
        return "query"

    def _build(self, params, extra_headers):
        """Build one request from the template: the tested parameter or
        header replaces the one in the template if it's already there."""

        template = self.template
        headers = [list(pair) for pair in template.headers]
        url, body = template.url, template.body

        for name, value in (extra_headers or {}).items():
            set_header(headers, name, value)

        for name, value in (params or {}).items():
            if self.param_location == "query":
                parts = urlsplit(url)
                url = urlunsplit(parts._replace(
                    query=set_pair(parts.query, name, value)))
            elif self.param_location == "json":
                data = dict(self._json_body)
                data[name] = value
                body = json.dumps(data).encode("utf-8")
            else:  # form
                body = set_pair(body.decode("iso-8859-1"), name,
                                value).encode("iso-8859-1")
                if get_header(headers, "Content-Type") is None:
                    headers.append(["Content-Type",
                                    "application/x-www-form-urlencoded"])

        return template.method, url, headers, body

    def _send(self, params=None, headers=None, label=""):
        method, url, req_headers, body = self._build(params, headers)

        start = time.perf_counter()
        if self.protocol == "2":
            response = self._send_h2(method, url, req_headers, body)
        else:
            response = self.session.request(
                method, url, headers=dict(req_headers), data=body or None,
                timeout=self.timeout, allow_redirects=False)
        self.console.trace(label, response, time.perf_counter() - start)
        return response

    # --- HTTP/2 support (httpx, only used when asked or as a fallback) --

    def _switch_to_h2(self):
        """Build an HTTP/2-only httpx client and make it the active one."""

        try:
            import httpx
            import h2  # noqa: F401 - httpx needs it for http2=True
        except ImportError:
            raise ValueError(
                "HTTP/2 needs the 'httpx' and 'h2' packages: "
                "pip install 'httpx[http2]'"
            ) from None

        kwargs = dict(
            http1=False, http2=True,
            verify=not self._insecure,
            trust_env=False,
            timeout=self.timeout,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=self.threads,
                                max_keepalive_connections=self.threads),
        )
        if self._proxy:
            try:
                self._h2_client = httpx.Client(proxy=self._proxy, **kwargs)
            except TypeError:  # httpx < 0.26
                self._h2_client = httpx.Client(proxies=self._proxy, **kwargs)
        else:
            self._h2_client = httpx.Client(**kwargs)

        self._h2_client.cookies.jar.set_policy(_NoCookies())
        self.protocol = "2"

    def _send_h2(self, method, url, headers, body):
        import httpx

        h2_headers = [(name, value) for name, value in headers
                      if name.lower() not in H2_FORBIDDEN_HEADERS]
        present = {name.lower() for name, _ in h2_headers}

        try:
            request = self._h2_client.build_request(
                method, url, headers=h2_headers, content=body or None)
            # httpx adds its own Accept/User-Agent/...: keep only what
            # the request template carries.
            for name in HTTPX_DEFAULT_HEADERS:
                if name not in present and name in request.headers:
                    del request.headers[name]
            return self._h2_client.send(request)
        except httpx.HTTPError as error:
            # Keep the rest of the script on a single exception type.
            raise requests.RequestException(
                f"{error.__class__.__name__}: {error}") from error

    @staticmethod
    def _protocol_label(response):
        version = getattr(response, "http_version", None)  # httpx
        if version:
            return version
        raw = getattr(getattr(response, "raw", None), "version", None)
        return {10: "HTTP/1.0", 11: "HTTP/1.1"}.get(raw, "HTTP/1.1")

    def _initial_request(self):
        """Send the very first request and settle on a protocol.

        auto: HTTP/1.1 first; fall back to HTTP/2 if the connection is
        refused/reset at protocol level or the server answers 505.
        1.1 / 2: no negotiation, use exactly what was asked."""

        if self.http_version == "2":
            self._switch_to_h2()
            return self._send(label="initial request")

        if self.http_version == "1.1":
            return self._send(label="initial request")

        original_error = None
        original_response = None
        try:
            response = self._send(label="initial request")
        except (requests.exceptions.SSLError,
                requests.exceptions.ProxyError,
                requests.exceptions.Timeout):
            raise  # not a protocol problem; HTTP/2 wouldn't help
        except requests.ConnectionError as error:
            # Refused connection / DNS failure: the host is simply not
            # reachable, HTTP/2 won't change that.
            cause = getattr(error.args[0], "reason", None) if error.args \
                else None
            if isinstance(cause, NewConnectionError):
                raise
            original_error = error
            reason = (f"HTTP/1.1 connection dropped by server "
                      f"({error.__class__.__name__})")
        else:
            if response.status_code != 505:
                return response
            original_response = response
            reason = "server answered 505 (HTTP Version Not Supported)"

        self.console.log(f"[!] {reason}; falling back to HTTP/2...")
        try:
            self._switch_to_h2()
        except ValueError as missing:
            # No HTTP/2 stack installed: keep what HTTP/1.1 gave us.
            self.console.log(f"[!] {missing}")
            if original_error is not None:
                raise original_error
            self.protocol = "1.1"
            return original_response
        return self._send(label="initial request")

    # --- cookies -----------------------------------------------------

    @staticmethod
    def _parse_set_cookie(header):
        """Return (name, value) from a Set-Cookie header, or None for
        cookies the server is deleting/expiring."""

        first, *attributes = [part.strip() for part in header.split(";")]
        name, equals, value = first.partition("=")
        name = name.strip()
        if not equals or not name:
            return None

        attrs = {}
        for attribute in attributes:
            key, _, val = attribute.partition("=")
            attrs[key.strip().lower()] = val.strip()

        try:
            if "max-age" in attrs:
                if int(attrs["max-age"]) <= 0:
                    return None
            elif "expires" in attrs:
                when = parsedate_to_datetime(attrs["expires"])
                if when.tzinfo is None:
                    when = when.replace(tzinfo=timezone.utc)
                if when < datetime.now(timezone.utc):
                    return None
        except (TypeError, ValueError):
            pass  # unreadable expiry: keep the cookie
        return name, value.strip()

    def _collect_cookies(self, response):
        """Add the cookies set by the server to the Cookie header of the
        request template, so every later request carries them. Cookies
        already present in the user's request keep the user's value.
        Returns (added names, kept-from-request names)."""

        if isinstance(response, requests.Response):
            set_cookies = response.raw.headers.getlist("Set-Cookie")
        else:  # httpx
            set_cookies = response.headers.get_list("set-cookie")

        received = {}
        for header in set_cookies:
            parsed = self._parse_set_cookie(header)
            if parsed:
                received[parsed[0]] = parsed[1]

        headers = self.template.headers
        tokens = [t.strip() for t in
                  (get_header(headers, "Cookie") or "").split(";")
                  if t.strip()]
        known = {t.split("=", 1)[0].strip() for t in tokens}

        added, kept = [], []
        for name, value in received.items():
            if name in known:
                kept.append(name)
            else:
                tokens.append(f"{name}={value}")
                added.append(name)

        if added:
            set_header(headers, "Cookie", "; ".join(tokens))
        return added, kept

    # --- comparison helpers -------------------------------------------

    def _normalize(self, body: bytes) -> bytes:
        cleaned = body
        for pattern in self._noise_patterns:
            cleaned = pattern.sub(b"", cleaned)
        return cleaned

    def _similarity(self, a: bytes, b: bytes) -> float:
        if not a and not b:
            return 1.0
        matcher = difflib.SequenceMatcher(None, a, b)
        return matcher.ratio()

    # --- baseline -------------------------------------------------------

    def get_baseline(self):
        """Retrieve multiple baseline responses to characterize normal
        variance before any candidate is tested."""

        log = self.console.log
        log(f"[*] Retrieving {self.baseline_samples} baseline "
            f"response(s) to calibrate noise tolerance...")

        samples = []
        for i in range(self.baseline_samples):
            samples.append(self._send(
                label=f"baseline {i + 1}/{self.baseline_samples}"))
            if i < self.baseline_samples - 1:
                time.sleep(self.delay)

        lengths = [len(r.content) for r in samples]
        statuses = {r.status_code for r in samples}
        normalized_bodies = [self._normalize(r.content) for r in samples]

        # Natural variance observed across the baseline samples.
        length_min, length_max = min(lengths), max(lengths)
        observed_spread = length_max - length_min

        # Minimum pairwise similarity among baseline samples - tells us
        # how "different" two legitimate responses can look even with
        # nothing changed.
        min_self_similarity = 1.0
        for i in range(len(normalized_bodies)):
            for j in range(i + 1, len(normalized_bodies)):
                sim = self._similarity(normalized_bodies[i],
                                       normalized_bodies[j])
                min_self_similarity = min(min_self_similarity, sim)

        if len(statuses) > 1:
            log(f"[!] Warning: baseline status code is unstable "
                f"({statuses}). Results may be unreliable.")

        baseline = {
            "status": samples[-1].status_code,
            "statuses_seen": statuses,
            "length": lengths[-1],
            "length_min": length_min,
            "length_max": length_max,
            "observed_spread": observed_spread,
            "reference_body": normalized_bodies[-1],
            "min_self_similarity": min_self_similarity,
            "headers": dict(samples[-1].headers),
        }

        log(f"    Status: {baseline['status']}"
            + (" (unstable!)" if len(statuses) > 1 else ""))
        log(f"    Body length: {baseline['length']} bytes "
            f"(observed range: {length_min}-{length_max})")
        log(f"    Minimum self-similarity across baseline samples: "
            f"{min_self_similarity:.4f}")
        log()

        return baseline

    # --- comparison -----------------------------------------------------

    def compare(self, baseline, response):
        """Compare response characteristics against calibrated baseline,
        tolerating the variance already observed between baseline
        samples themselves."""

        differences = []

        status = response.status_code
        length = len(response.content)
        normalized = self._normalize(response.content)

        # Status: only flag if it's outside the set seen in baseline.
        if status not in baseline["statuses_seen"]:
            differences.append(
                f"Status: {baseline['status']} -> {status}"
            )

        # Length: tolerate the spread already observed in baseline,
        # plus a small fixed tolerance.
        allowed_spread = baseline["observed_spread"] + self.length_tolerance
        if abs(length - baseline["length"]) > allowed_spread:
            differences.append(
                f"Body length: {baseline['length']} -> {length} "
                f"(outside tolerance of +/-{allowed_spread})"
            )

        # Content similarity: compare against baseline's reference body,
        # using a threshold adjusted for the baseline's own noise floor.
        similarity = self._similarity(baseline["reference_body"], normalized)
        effective_threshold = min(self.similarity_threshold,
                                  baseline["min_self_similarity"])
        if similarity < effective_threshold:
            differences.append(
                f"Content similarity: {similarity:.4f} "
                f"(threshold: {effective_threshold:.4f})"
            )

        return differences

    def confirm(self, probe_fn, baseline):
        """Re-run a candidate probe multiple times; only treat it as a
        hit if the difference reproduces consistently (filters out
        one-off noise: transient errors, race conditions, A/B content)."""

        hits = 0
        all_differences = []

        for attempt in range(1, self.confirm_retries + 1):
            response = probe_fn(f"confirm {attempt}/{self.confirm_retries}")
            differences = self.compare(baseline, response)
            if differences:
                hits += 1
                all_differences.append(differences)
            time.sleep(self.delay)

        # Require the difference to show up on every retry attempt.
        return hits == self.confirm_retries, all_differences

    # --- probing ----------------------------------------------------

    def test_parameter(self, baseline, parameter):
        """Test a single parameter, trying several probe values and
        confirming any apparent hit before reporting it."""

        for value in PROBE_VALUES:
            try:
                def probe(tag=""):
                    suffix = f" [{tag}]" if tag else ""
                    return self._send(
                        params={parameter: value},
                        label=f"param  {parameter}={value}{suffix}")

                response = probe()
                differences = self.compare(baseline, response)

                if not differences:
                    time.sleep(self.delay)
                    continue

                confirmed, all_diffs = self.confirm(probe, baseline)

                if confirmed:
                    shown = all_diffs[-1] if all_diffs else differences
                    lines = [self.console.style(
                        f"[+] Likely recognized parameter: "
                        f"{parameter}={value}", "1;32")]
                    lines += [self.console.style(f"    {d}", "36")
                              for d in shown]
                    self.console.log("\n".join(lines))
                    break  # no need to try other values for this param
                else:
                    self.console.log(self.console.style(
                        f"[~] Unconfirmed (noise?): "
                        f"{parameter}={value} -- skipped", "33"))

                time.sleep(self.delay)

            except requests.RequestException as error:
                self.console.log(self.console.style(
                    f"[!] Error testing parameter {parameter}: {error}",
                    "31"))

    def test_header(self, baseline, header):
        """Test a single HTTP header, confirming any apparent hit."""

        try:
            def probe(tag=""):
                suffix = f" [{tag}]" if tag else ""
                return self._send(
                    headers={header: HEADER_PROBE_VALUE},
                    label=f"header {header}: {HEADER_PROBE_VALUE}{suffix}")

            response = probe()
            differences = self.compare(baseline, response)

            if not differences:
                time.sleep(self.delay)
                return

            confirmed, all_diffs = self.confirm(probe, baseline)

            if confirmed:
                shown = all_diffs[-1] if all_diffs else differences
                lines = [self.console.style(
                    f"[+] Likely recognized header: {header}", "1;32")]
                lines += [self.console.style(f"    {d}", "36")
                          for d in shown]
                self.console.log("\n".join(lines))
            else:
                self.console.log(self.console.style(
                    f"[~] Unconfirmed (noise?): "
                    f"header {header} -- skipped", "33"))

            time.sleep(self.delay)

        except requests.RequestException as error:
            self.console.log(self.console.style(
                f"[!] Error testing header {header}: {error}", "31"))

    # --- orchestration ------------------------------------------------

    def _run_item(self, worker_fn, baseline, item):
        try:
            worker_fn(baseline, item)
        finally:
            self.console.advance()

    def _run_pool(self, items, worker_fn, baseline):
        """Run worker_fn(baseline, item) for each item, in parallel if
        self.threads > 1. A failure in one worker doesn't stop the rest."""

        if self.threads == 1:
            for item in items:
                self._run_item(worker_fn, baseline, item)
            return

        executor = ThreadPoolExecutor(max_workers=self.threads)
        try:
            futures = {
                executor.submit(self._run_item, worker_fn, baseline,
                                item): item
                for item in items
            }
            for future in as_completed(futures):
                item = futures[future]
                try:
                    future.result()
                except Exception as error:  # noqa: BLE001 - surface and continue
                    self.console.log(
                        f"[!] Unexpected error on {item!r}: {error}")
        except KeyboardInterrupt:
            # Don't wait for the thousands of queued candidates.
            executor.shutdown(wait=False, cancel_futures=True)
            raise
        else:
            executor.shutdown()

    def run(self, params, headers):
        log = self.console.log

        # Initial request: settles the HTTP version and shows which
        # cookies the server sends.
        first = self._initial_request()
        log(f"[*] Initial request: {self._protocol_label(first)} "
            f"{first.status_code} ({len(first.content)} bytes)")

        if self.use_cookies:
            added, kept = self._collect_cookies(first)
            if added:
                log(f"[*] Cookies set by the server: {', '.join(added)} "
                    f"-> sent with every request")
            else:
                log("[*] The server sets no new cookie")
            if kept:
                log(f"    (kept the value from your request for: "
                    f"{', '.join(kept)})")
        else:
            log("[*] Cookies from the server ignored (--no-cookie)")
        log()

        baseline = self.get_baseline()

        # params / headers set to None: that phase is skipped (--only).
        if params is not None:
            log("=" * 60)
            log(f"[*] Testing {len(params)} parameter(s) via "
                f"{self.template.method} ({self.threads} thread(s))")
            log("=" * 60)

            self.console.start_progress("Parameters", len(params))
            self._run_pool(params, self.test_parameter, baseline)
            self.console.end_progress()
            log()

        if headers is not None:
            log("=" * 60)
            log(f"[*] Testing {len(headers)} HTTP header(s) "
                f"({self.threads} thread(s))")
            log("=" * 60)

            self.console.start_progress("Headers", len(headers))
            self._run_pool(headers, self.test_header, baseline)
            self.console.end_progress()
            log()

        log("[*] Scan completed.")


# --- Command line -------------------------------------------------------

EXAMPLES = """\
examples:
  webminer.py -u https://target/page
  webminer.py -r request.txt -v
  webminer.py -r request.txt -o headers
  webminer.py -r request.txt -p params.txt -H headers.txt -w 10
  webminer.py -u https://target/login -m POST --no-cookie
  webminer.py -r request.txt -x http://127.0.0.1:8080 -k
"""


def build_parser():
    parser = argparse.ArgumentParser(
        prog="webminer.py",
        description="HTTP parameter and header discovery tool "
                    "(authorized testing only)",
        epilog=EXAMPLES,
        formatter_class=lambda prog: argparse.RawDescriptionHelpFormatter(
            prog, max_help_position=32),
    )

    target = parser.add_argument_group("target")
    target.add_argument("-u", "--url", metavar="URL",
                        help="target URL (with -r: replaces the URL of the "
                             "request file)")
    target.add_argument("-r", "--request", metavar="FILE",
                        help="raw HTTP request file (Burp/ZAP style): "
                             "method, URL, headers, body and HTTP version "
                             "are reused for every request")
    target.add_argument("--https", action="store_true",
                        help="with -r: use https (otherwise guessed from "
                             "Host:443 / HTTP/2, else http)")

    request = parser.add_argument_group("request")
    request.add_argument("-m", "--method", type=str.upper, metavar="VERB",
                         choices=["GET", "POST", "PUT", "PATCH", "DELETE"],
                         help="HTTP method (default: GET, or the one of the "
                              "request file). Params go in the query string, "
                              "or in the body for POST/PUT/PATCH")
    request.add_argument("-A", "--user-agent", metavar="UA",
                         help="User-Agent (default: Firefox, or the one of "
                              "the request file)")
    request.add_argument("--http", choices=["auto", "1.1", "2"],
                         default="auto", metavar="VER",
                         help="HTTP version: 1.1, 2, or auto = the version "
                              "of the request file, else 1.1 with fallback "
                              "to 2 (HTTP/2 needs httpx[http2]). "
                              "Default: auto")
    request.add_argument("--no-cookie", action="store_true",
                         help="don't collect the cookies set by the server "
                              "on the first request")

    request.add_argument("-o", "--only", choices=["params", "headers"],
                         metavar="WHAT",
                         help="test only 'params' or only 'headers' "
                              "(default: both)")

    wordlists = parser.add_argument_group("wordlists")
    wordlists.add_argument("-p", "--params", metavar="FILE",
                           help="parameter names to test (added to the "
                                "default list)")
    wordlists.add_argument("-H", "--headers", metavar="FILE",
                           help="header names to test (added to the "
                                "default list)")

    detection = parser.add_argument_group("detection")
    detection.add_argument("-b", "--baseline", type=int, default=3,
                           metavar="N",
                           help="baseline requests used to measure the "
                                "normal variance (default: 3)")
    detection.add_argument("-s", "--similarity", type=float, default=0.98,
                           metavar="RATIO",
                           help="body similarity (0-1) below which a "
                                "response is considered different "
                                "(default: 0.98)")
    detection.add_argument("-c", "--confirm", type=int, default=2,
                           metavar="N",
                           help="times a hit must reproduce before being "
                                "reported (default: 2)")

    network = parser.add_argument_group("performance / network")
    network.add_argument("-w", "--threads", type=int, default=1,
                         metavar="N",
                         help="candidates tested in parallel (default: 1)")
    network.add_argument("-t", "--timeout", type=int, default=10,
                         metavar="SEC",
                         help="request timeout (default: 10)")
    network.add_argument("-d", "--delay", type=float, default=0.3,
                         metavar="SEC",
                         help="delay between requests (default: 0.3)")
    network.add_argument("-x", "--proxy", metavar="URL",
                         help="proxy, e.g. http://127.0.0.1:8080 "
                              "(Burp/ZAP)")
    network.add_argument("-k", "--insecure", action="store_true",
                         help="don't verify TLS certificates")

    output = parser.add_argument_group("output")
    output.add_argument("-v", "--verbose", action="store_true",
                        help="print every request with its status code and "
                             "response size (like ffuf)")
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.url and not args.request:
        parser.error("either -u/--url or -r/--request is required")
    if args.threads < 1:
        parser.error("-w/--threads must be >= 1")
    if args.baseline < 1:
        parser.error("-b/--baseline must be >= 1")
    if args.confirm < 0:
        parser.error("-c/--confirm must be >= 0")
    if not 0 < args.similarity <= 1:
        parser.error("-s/--similarity must be between 0 and 1")

    console = Console(verbose=args.verbose)

    # Request template: from the request file, or built from -u.
    if args.request:
        try:
            template = parse_request_file(args.request, args.url, args.https)
        except (OSError, ValueError) as error:
            parser.error(f"-r: {error}")
        if args.method:
            template.method = args.method
        if args.user_agent:
            set_header(template.headers, "User-Agent", args.user_agent)
    else:
        template = default_template(args.url, args.method or "GET",
                                    args.user_agent or DEFAULT_USER_AGENT)

    parts = urlsplit(template.url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        parser.error(f"invalid URL (http:// or https:// expected): "
                     f"{template.url}")

    # HTTP version: the command line wins, then the request file.
    http_version = args.http
    if http_version == "auto" and template.http_version:
        if template.http_version == "1.0":
            console.log("[!] HTTP/1.0 can't be sent by the HTTP library: "
                        "using HTTP/1.1")
            http_version = "1.1"
        else:
            http_version = template.http_version

    detector = HTTPDetector(
        template, console,
        timeout=args.timeout,
        delay=args.delay,
        baseline_samples=args.baseline,
        similarity_threshold=args.similarity,
        confirm_retries=args.confirm,
        threads=args.threads,
        proxy=args.proxy,
        insecure=args.insecure,
        http_version=http_version,
        use_cookies=not args.no_cookie,
    )

    # None = that phase is skipped (--only).
    params = headers = None
    if args.only != "headers":
        params = detector.load_candidates(
            args.params, DEFAULT_PARAMS_FILE, FALLBACK_PARAMS
        )
    if args.only != "params":
        headers = detector.load_candidates(
            args.headers, DEFAULT_HEADERS_FILE, FALLBACK_HEADERS,
            case_insensitive=True,
        )

    location = {"query": "query string", "form": "form body",
                "json": "JSON body"}[detector.param_location]
    log = console.log
    log("[*] HTTP Surface Detector")
    log(f"[*] Target: {template.url}")
    log(f"[*] Method: {template.method}")
    if args.request:
        log(f"[*] Request file: {args.request} "
            f"({len(template.headers)} header(s), "
            f"{len(template.body)}-byte body)")
    if params is not None:
        log(f"[*] Parameters sent in: {location}")
    log(f"[*] Threads: {args.threads}")
    log(f"[*] User-Agent: {get_header(template.headers, 'User-Agent')}")
    log(f"[*] HTTP version: {http_version}")
    if args.proxy:
        log(f"[*] Proxy: {args.proxy}"
            + (" (TLS verification disabled)" if args.insecure else ""))
    if params is not None:
        log(f"[*] Parameters to test: {len(params)}")
    if headers is not None:
        log(f"[*] Headers to test: {len(headers)}")
    log()

    try:
        detector.run(params, headers)

    except KeyboardInterrupt:
        log("[!] Interrupted")
        sys.exit(130)
    except (ValueError, requests.RequestException) as error:
        log(console.style(f"[!] Fatal error: {error}", "1;31"))
        if isinstance(error, requests.exceptions.SSLError) \
                and not args.insecure:
            log("[!] TLS verification failed (self-signed certificate or "
                "interception proxy such as Burp/ZAP): use -k/--insecure "
                "to skip certificate verification")
        sys.exit(1)


if __name__ == "__main__":
    main()
