#!/usr/bin/env python3
"""
nanocortex - Minimal Snowflake Cortex Agent coding assistant

A single-file coding agent that uses the Snowflake Cortex Agent API.
Inspired by nanocode (https://github.com/1rgs/nanocode).

Features:
- Zero external dependencies (stdlib only!)
- PAT (Programmatic Access Token) authentication  
- Opt-in agent identity so agent-aware masking policies apply (--agent-identity)
- Client-side tools: read, write, edit, glob, grep, bash
- Image support: attach images inline with @path or /image command
- SSE streaming with full tool call support
- Multi-turn conversation with tool execution loop

Tool Execution:
    Most tools (bash, read, write, edit, glob, grep) execute client-side.
    web_search and snowflake_sql_execute must execute server-side via Cortex Agent API.
    If server-side execution is unavailable, nanocortex errors (no fallbacks).

Environment Variables:
    SNOWFLAKE_ACCOUNT   - Account identifier (e.g., "myorg-myaccount")
    SNOWFLAKE_USER      - Username  
    SNOWFLAKE_PAT       - Programmatic Access Token
    SNOWFLAKE_WAREHOUSE - (optional) Default warehouse for SQL execution
    SNOWFLAKE_AGENT_IDENTITY - (optional) off | marker | service_agent | oauth
    SNOWFLAKE_QUERY_TAG      - (optional) QUERY_TAG for every statement
    NANOCORTEX_TOKEN_CACHE   - (optional) Override the OAuth token cache path

Usage:
    export SNOWFLAKE_ACCOUNT="myorg-myaccount"
    export SNOWFLAKE_USER="myuser"
    export SNOWFLAKE_PAT="your_pat_token"
    python nanocortex.py

Commands:
    /c  - Clear conversation
    /q  - Quit (or 'exit')

Author: Kevin Keller
License: MIT
"""

import argparse
import base64
import glob as globlib
import hashlib
import json
import os
import re
import readline
import secrets
import ssl
import subprocess
import sys
import threading
import time
import urllib.request
import urllib.error
import urllib.parse
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

HISTORY_FILE = Path("~/.nanocortex_history").expanduser()
MAX_HISTORY = 1000

# ---------------------------------------------------------------------------
# Agent identity
#
# Snowflake can mark a session as agent-driven, which masking policies branch on
# via SYS_CONTEXT('SNOWFLAKE$CURRENT', 'IS_AGENT_ACTIVATED'). Three modes beyond
# "off", each yielding a different AGENT_TYPE:
#
#   marker        CLIENT_ENVIRONMENT.APPLICATION = cortex_code_cli on an ordinary
#                 login -> CORTEX_LITE_AGENT. APPLICATION is the sole determinant;
#                 CLIENT_APP_ID, CLIENT_APP_VERSION and QUERY_TAG make no
#                 difference. Relies on undocumented server-side behavior.
#   service_agent A user created with TYPE = SERVICE_AGENT authenticating by
#                 key-pair JWT -> EXTERNAL_AGENT. No client-side change needed
#                 beyond pointing at that user, so this mode only affects how we
#                 report status.
#   oauth         A security integration with IS_AGENTIC = TRUE, authorization
#                 code flow -> EXTERNAL_AGENT. Keeps the human's identity while
#                 marking their queries agentic.
AGENT_IDENTITY_MODES = ("off", "marker", "service_agent", "oauth")

# The APPLICATION value that activates CORTEX_LITE_AGENT.
AGENT_MARKER_APPLICATION = "cortex_code_cli"
DEFAULT_APPLICATION = "nanocortex"

AGENT_STATUS_SQL = (
    "SELECT SYS_CONTEXT('SNOWFLAKE$CURRENT', 'IS_AGENT_ACTIVATED') AS is_agent_activated, "
    "SYS_CONTEXT('SNOWFLAKE$CURRENT', 'AGENT_TYPE') AS agent_type, "
    "CURRENT_USER() AS current_user, CURRENT_ROLE() AS current_role"
)

# ---------------------------------------------------------------------------
# Restricted Session Scope (RSS), client-initiated via OAuth token exchange
#
# The client trades its own credential (the "subject token") for a short-lived
# delegated token bound to an RSS. Every session created from that token runs as
# the user, inside the RSS ceiling, attributed to the agent named in `act`, and
# can't change, unset or escalate the scope from within. The token lasts about
# an hour, has no refresh token, and can't itself be exchanged again.
#
# The ceiling only holds while the agent can't reach the subject token: anyone
# holding it can exchange it again for a token with no RSS. See the README.
TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
SUBJECT_TOKEN_TYPE_PAT = "programmatic_access_token"
SUBJECT_TOKEN_TYPE_OAUTH = "urn:ietf:params:oauth:token-type:access_token"
RSS_PREDEFINED = (
    "SNOWFLAKE$DATA_READ",
    "SNOWFLAKE$DATA_READ_WITH_AI",
    "SNOWFLAKE$DATA_READ_PROGRAM_USAGE",
)
RSS_INLINE_MAX_CHARS = 8192
DELEGATED_TOKEN_DEFAULT_TTL = 3600  # docs: one hour; response carries no expires_in
DEFAULT_ACT_SUB = "nanocortex"

RSS_STATUS_SQL = "SELECT SYS_CONTEXT('SNOWFLAKE$SESSION', 'ACTIVE_RESTRICTED_SESSION_SCOPES')"

# Snowflake's limit for the QUERY_TAG session parameter.
QUERY_TAG_MAX_CHARS = 2000

# Environment variables withheld from the bash tool while an RSS is active, so the
# model can't trivially read the subject token out of its own environment.
TOOL_ENV_SCRUB_PATTERN = re.compile(r"^SNOWFLAKE_.*(TOKEN|PAT|PASSWORD|SECRET|PRIVATE_KEY)", re.I)
TOOL_ENV_SCRUB_ACTIVE = False

# Try to import snowflake.connector for SQL execution (preferred method)
try:
    import snowflake.connector
    HAS_SF_CONNECTOR = True
except ImportError:
    HAS_SF_CONNECTOR = False

# Try to import cryptography for JWT/private key auth (optional)
try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.backends import default_backend
    import hashlib
    import base64
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

# Try to import tomllib (Python 3.11+) or tomli
try:
    import tomllib
except ImportError:
    try:
        import tomli as tomllib
    except ImportError:
        tomllib = None

RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"
BLUE, CYAN, GREEN, YELLOW, RED, MAGENTA = "\033[34m", "\033[36m", "\033[32m", "\033[33m", "\033[31m", "\033[35m"

SUPPORTED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
IMAGE_MIME_TYPES = {
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
    ".gif": "image/gif", ".webp": "image/webp",
}
MAX_IMAGE_SIZE = 20 * 1024 * 1024  # 20MB


def encode_image_for_cortex(path: str) -> Optional[Dict]:
    p = Path(path).expanduser().resolve()
    if not p.exists():
        print(f"{RED}Image not found: {p}{RESET}")
        return None
    ext = p.suffix.lower()
    if ext not in SUPPORTED_IMAGE_EXTENSIONS:
        print(f"{RED}Unsupported image format: {ext} (supported: {', '.join(sorted(SUPPORTED_IMAGE_EXTENSIONS))}){RESET}")
        return None
    if p.stat().st_size > MAX_IMAGE_SIZE:
        print(f"{RED}Image too large: {p.stat().st_size / 1024 / 1024:.1f}MB (max: {MAX_IMAGE_SIZE / 1024 / 1024:.0f}MB){RESET}")
        return None
    mime = IMAGE_MIME_TYPES.get(ext, "image/png")
    data = base64.b64encode(p.read_bytes()).decode()
    return {"type": "image", "image": {"type": "base64", "media_type": mime, "data": data}}


def parse_images_from_input(text: str) -> Tuple[str, List[Dict]]:
    images = []
    cleaned_parts = []
    for token in text.split():
        if token.startswith("@") and len(token) > 1:
            candidate = token[1:]
            p = Path(candidate).expanduser()
            if p.suffix.lower() in SUPPORTED_IMAGE_EXTENSIONS and p.exists():
                img = encode_image_for_cortex(candidate)
                if img:
                    images.append(img)
                    print(f"  {DIM}📎 {p.name} ({p.stat().st_size / 1024:.0f}KB){RESET}")
                    continue
        cleaned_parts.append(token)
    return " ".join(cleaned_parts), images


# ---------------------------------------------------------------------------
# Connection Management (reads ~/.snowflake/connections.toml)
# ---------------------------------------------------------------------------

def find_config_files() -> Tuple[Optional[Path], Optional[Path]]:
    """Find Snowflake config.toml and connections.toml in standard locations."""
    snowflake_home = Path(os.environ.get("SNOWFLAKE_HOME", "~/.snowflake")).expanduser()
    locations = [
        snowflake_home,
        Path("~/.snowflake").expanduser(),
        Path("~/.config/snowflake").expanduser(),
    ]
    if sys.platform == "darwin":
        locations.append(Path("~/Library/Application Support/snowflake").expanduser())
    
    config_file, connections_file = None, None
    for loc in locations:
        if not config_file and (loc / "config.toml").exists():
            config_file = loc / "config.toml"
        if not connections_file and (loc / "connections.toml").exists():
            connections_file = loc / "connections.toml"
    return config_file, connections_file


def load_connections() -> Tuple[Dict[str, Dict], str]:
    """Load connections from config.toml and connections.toml."""
    if not tomllib:
        return {}, "default"
    
    config_file, connections_file = find_config_files()
    connections = {}
    default_conn = "default"
    
    # Load from config.toml (has connections.X format)
    if config_file:
        try:
            with open(config_file, "rb") as f:
                config = tomllib.load(f)
            default_conn = config.get("default_connection_name", default_conn)
            for name, params in config.get("connections", {}).items():
                connections[name] = params
        except Exception:
            pass
    
    # Load from connections.toml (has [name] format directly)
    if connections_file:
        try:
            with open(connections_file, "rb") as f:
                conn_config = tomllib.load(f)
            if "default_connection_name" in conn_config:
                default_conn = conn_config["default_connection_name"]
            for name, params in conn_config.items():
                if name != "default_connection_name" and isinstance(params, dict):
                    connections[name] = params
        except Exception:
            pass
    
    return connections, default_conn


def get_connection_params(name: Optional[str] = None) -> Tuple[Optional[Dict], str]:
    """Get connection parameters by name."""
    connections, default_name = load_connections()
    conn_name = name or default_name
    return connections.get(conn_name), conn_name


def list_connections() -> List[str]:
    """List available connection names."""
    connections, default = load_connections()
    result = []
    for name in sorted(connections.keys()):
        marker = " (default)" if name == default else ""
        result.append(f"{name}{marker}")
    return result


# ---------------------------------------------------------------------------
# JWT Generation for Private Key Authentication
# ---------------------------------------------------------------------------

def generate_jwt_token(account: str, user: str, private_key_path: str, private_key_pwd: str = None) -> Optional[str]:
    """Generate a JWT token for Snowflake authentication using a private key."""
    if not HAS_CRYPTO:
        print(f"{YELLOW}cryptography package not installed, cannot use private key auth{RESET}")
        return None
    
    try:
        key_path = Path(private_key_path).expanduser()
        with open(key_path, "rb") as f:
            private_key = serialization.load_pem_private_key(
                f.read(),
                password=private_key_pwd.encode() if private_key_pwd else None,
                backend=default_backend()
            )
        
        # Get public key fingerprint
        public_key = private_key.public_key()
        public_key_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        sha256_hash = hashlib.sha256(public_key_bytes).digest()
        public_key_fp = "SHA256:" + base64.b64encode(sha256_hash).decode()
        
        # Build JWT manually (avoid PyJWT dependency)
        account_upper = account.upper().replace("-", "_").split(".")[0]
        qualified_user = f"{account_upper}.{user.upper()}"
        
        now = int(time.time())
        payload = {
            "iss": f"{qualified_user}.{public_key_fp}",
            "sub": qualified_user,
            "iat": now,
            "exp": now + 3600,  # 1 hour
        }
        
        # Simple JWT encoding (header.payload.signature)
        header = {"alg": "RS256", "typ": "JWT"}
        
        def b64url(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
        
        header_b64 = b64url(json.dumps(header, separators=(",", ":")).encode())
        payload_b64 = b64url(json.dumps(payload, separators=(",", ":")).encode())
        message = f"{header_b64}.{payload_b64}".encode()
        
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        
        signature = private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
        signature_b64 = b64url(signature)
        
        return f"{header_b64}.{payload_b64}.{signature_b64}"
    except Exception as e:
        print(f"{RED}Failed to generate JWT: {e}{RESET}")
        return None


# ---------------------------------------------------------------------------
# OAuth2 token cache (for IS_AGENTIC OAuth agent identity)
# ---------------------------------------------------------------------------

EXPIRY_SKEW_SECONDS = 60  # refresh this far ahead of actual expiry


class ConfigError(ValueError):
    """A connection was found but its settings are invalid.

    Subclasses ValueError for existing callers, but lets main() tell a bad
    setting apart from a missing connection.
    """


class AuthRequired(Exception):
    """An interactive login is needed but the caller cannot prompt."""

    def __init__(self, conn_name: str):
        self.conn_name = conn_name
        super().__init__(
            f"no usable cached token for '{conn_name}' - run "
            f"`nanocortex.py auth login -c {conn_name}` in a terminal, then retry"
        )


def token_cache_path() -> Path:
    """Where cached OAuth tokens live."""
    override = os.environ.get("NANOCORTEX_TOKEN_CACHE")
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".local" / "state"
    return base / "nanocortex" / "tokens.json"


def _cache_key(account: str, client_id: str, scope: str) -> str:
    """Fingerprint of the token's identity config.

    A changed account, client or scope invalidates the cached entry, so we never
    hand back a token minted for a different role than the one now requested.
    """
    raw = f"{account}|{client_id}|{scope or ''}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _cache_read() -> Dict:
    try:
        data = json.loads(token_cache_path().read_text())
        if isinstance(data, dict) and isinstance(data.get("connections"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {"version": 1, "connections": {}}


def _cache_write(data: Dict) -> None:
    """Write the cache atomically, owner-readable only."""
    path = token_cache_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def cache_load_token(conn_name: str, key: str) -> Optional[Dict]:
    """Return the cached token for this connection, if it matches `key`."""
    entry = _cache_read()["connections"].get(conn_name)
    if not entry or entry.get("key") != key:
        return None
    token = entry.get("token")
    return token if isinstance(token, dict) and token.get("access_token") else None


def cache_store_token(conn_name: str, key: str, token: Dict) -> None:
    data = _cache_read()
    data["connections"][conn_name] = {
        "key": key,
        "token": token,
        "obtained_at": time.time(),
    }
    _cache_write(data)


def cache_clear_token(conn_name: Optional[str] = None) -> None:
    data = _cache_read()
    if conn_name is None:
        data["connections"] = {}
    else:
        data["connections"].pop(conn_name, None)
    _cache_write(data)


def cache_status() -> Dict[str, Dict]:
    return dict(_cache_read()["connections"])


def token_is_expired(token: Dict, skew: int = EXPIRY_SKEW_SECONDS) -> bool:
    expires_at = token.get("expires_at")
    if expires_at is None:
        return False  # no expiry info - assume usable, the server is the judge
    return time.time() >= float(expires_at) - skew


# ---------------------------------------------------------------------------
# IS_AGENTIC OAuth flow (authorization code + PKCE, refresh grant)
# ---------------------------------------------------------------------------

def _oauth_post_token(account_url: str, client_id: str, client_secret: str,
                      form: Dict[str, str]) -> Dict:
    """POST to Snowflake's /oauth/token-request with HTTP Basic client auth."""
    creds = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
    req = urllib.request.Request(
        f"{account_url.rstrip('/')}/oauth/token-request",
        data=urllib.parse.urlencode(form).encode(),
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": f"Basic {creds}",
        },
        method="POST",
    )
    try:
        resp = json.loads(urllib.request.urlopen(req, timeout=30).read())
    except urllib.error.HTTPError as e:
        # OAuth errors arrive as JSON bodies on 4xx - surface them verbatim.
        try:
            body = json.loads(e.read())
        except Exception:
            raise RuntimeError(f"token request failed: HTTP {e.code}") from e
        err = body.get("error", f"HTTP {e.code}")
        desc = body.get("message") or body.get("error_description") or ""
        raise RuntimeError(f"{err}: {desc}" if desc else str(err)) from e
    if not resp.get("access_token"):
        raise RuntimeError(f"token response missing access_token: {resp}")
    return resp


def _normalize_token(resp: Dict, previous_refresh: Optional[str] = None) -> Dict:
    """Shape a token-endpoint response into our cache record."""
    expires_at = None
    if resp.get("expires_in") is not None:
        try:
            expires_at = time.time() + float(resp["expires_in"])
        except (TypeError, ValueError):
            expires_at = None
    # Snowflake may omit the refresh token on a refresh - keep the one we had.
    refresh = resp.get("refresh_token") or previous_refresh
    return {
        "access_token": resp["access_token"],
        "refresh_token": refresh,
        "expires_at": expires_at,
        "token_type": resp.get("token_type", "Bearer"),
        "scope": resp.get("scope"),
    }


def oauth_refresh(account_url: str, client_id: str, client_secret: str,
                  refresh_token: str) -> Dict:
    """Exchange a refresh token for a fresh access token."""
    resp = _oauth_post_token(account_url, client_id, client_secret, {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
    })
    return _normalize_token(resp, previous_refresh=refresh_token)


def oauth_authorize(account_url: str, client_id: str, client_secret: str,
                    scope: str, redirect_port: int = 9000) -> Dict:
    """Authorization-code flow with PKCE against Snowflake's OAuth endpoints.

    Opens the system browser, captures the code on a localhost loopback
    redirect, then exchanges it for an access token. `state` and PKCE are both
    checked so a stray or forged redirect cannot inject a code.
    """
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()
    ).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)

    captured: Dict[str, str] = {}
    done = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/favicon.ico":
                self.send_response(204)
                self.end_headers()
                return
            params = {k: (v[0] if v else "") for k, v in
                      urllib.parse.parse_qs(parsed.query).items()}
            captured.update(params)
            ok = params.get("state") == state and "code" in params
            self.send_response(200)
            self.send_header("Content-type", "text/html")
            self.end_headers()
            self.wfile.write(
                b"<html><body style='font-family:sans-serif'><h2>nanocortex</h2><p>"
                + (b"Signed in - you can close this tab."
                   if ok else b"Login failed - check the terminal.")
                + b"</p></body></html>"
            )
            done.set()

        def log_message(self, fmt, *args):
            return

    # Snowflake validates the redirect URI against the integration, so the port
    # must match OAUTH_REDIRECT_URI rather than being chosen freely.
    server = HTTPServer(("127.0.0.1", redirect_port), Handler)
    port = server.server_address[1]
    redirect_uri = f"http://localhost:{port}/callback"
    thread = threading.Thread(target=server.serve_forever,
                             kwargs={"poll_interval": 0.2}, daemon=True)
    thread.start()

    try:
        params = {
            "client_id": client_id,
            "response_type": "code",
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if scope:
            params["scope"] = scope
        auth_url = f"{account_url.rstrip('/')}/oauth/authorize?{urllib.parse.urlencode(params)}"
        print(f"{DIM}Opening browser for OAuth login. If nothing opens, visit:{RESET}")
        print(f"{DIM}  {auth_url}{RESET}")
        webbrowser.open(auth_url)
        if not done.wait(timeout=300):
            raise RuntimeError("timed out waiting for the browser login")
    finally:
        try:
            server.shutdown()
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass

    if "error" in captured:
        desc = captured.get("error_description", "")
        raise RuntimeError(f"{captured['error']}: {desc}" if desc else captured["error"])
    if captured.get("state") != state:
        raise RuntimeError("state mismatch on OAuth redirect - aborting")
    if "code" not in captured:
        raise RuntimeError(f"OAuth redirect carried no code: {sorted(captured)}")

    resp = _oauth_post_token(account_url, client_id, client_secret, {
        "grant_type": "authorization_code",
        "code": captured["code"],
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    })
    return _normalize_token(resp)


# ---------------------------------------------------------------------------
# Restricted Session Scope via OAuth token exchange
# ---------------------------------------------------------------------------

_RSS_FQN = re.compile(r'^("[^"]+"|[A-Za-z_][A-Za-z0-9_$]*)(\.("[^"]+"|[A-Za-z_][A-Za-z0-9_$]*)){2}$')


def resolve_rss(value: str) -> str:
    """Validate an RSS reference and return what goes in the `rss` field.

    Accepts a predefined scope name, a three-part FQN of an RSS object, an
    inline YAML definition, or `@path` to a YAML file. Snowflake validates the
    scope itself at exchange time; this only catches what we can tell locally,
    so a malformed value fails with a clear message instead of a bare 400.
    """
    value = (value or "").strip()
    if not value:
        raise ValueError("restricted session scope is empty")
    if value.startswith("@"):
        path = Path(value[1:]).expanduser()
        try:
            value = path.read_text()
        except OSError as e:
            raise ValueError(f"cannot read restricted session scope file {path}: {e}") from e
    if "\n" in value.strip():
        # Inline YAML. Snowflake requires it to span more than one line.
        if len(value) > RSS_INLINE_MAX_CHARS:
            raise ValueError(
                f"inline restricted session scope is {len(value)} characters "
                f"(max {RSS_INLINE_MAX_CHARS})")
        return value if value.endswith("\n") else value + "\n"
    if value.upper() in RSS_PREDEFINED:
        return value.upper()
    if _RSS_FQN.match(value):
        return value
    raise ValueError(
        f"'{value}' is not a predefined scope ({', '.join(RSS_PREDEFINED)}), "
        "a three-part name like DB.SCHEMA.SCOPE, or multi-line inline YAML "
        "(use @file.yaml to load one)")


def jwt_expiry(token: str) -> Optional[float]:
    """Read `exp` from a JWT payload without verifying it.

    Only used to schedule re-exchange; Snowflake remains the judge of validity.
    Returns None when the token isn't a JWT we can parse.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        exp = json.loads(base64.urlsafe_b64decode(payload)).get("exp")
        return float(exp) if exp is not None else None
    except (ValueError, TypeError):
        return None


def exchange_token_for_rss(account_url: str, subject_token: str, subject_token_type: str,
                           rss: str, act_sub: str, role: Optional[str] = None) -> Dict:
    """Exchange a subject token for a delegated token bound to an RSS.

    Always sends `act` with type `agent`: that marks the sessions agentic and
    attributes them in QUERY_HISTORY / ACCESS_HISTORY. Without it the token is
    still bounded by the RSS but isn't recorded as agent activity.
    """
    form = {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "subject_token": subject_token,
        "subject_token_type": subject_token_type,
        "authorization_details": json.dumps([{"type": "snowflake-rss.v1", "rss": rss}]),
        "act": json.dumps({"sub": act_sub, "type": "agent"}),
    }
    if role:
        # Without scope, sessions use the user's default role plus default
        # secondary roles, which can include every role granted to the user.
        form["scope"] = f"session:role:{role}"
    req = urllib.request.Request(
        f"{account_url.rstrip('/')}/oauth/token",
        data=urllib.parse.urlencode(form).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        body = urllib.request.urlopen(req, timeout=30).read().decode().strip()
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = e.read().decode(errors="replace").strip()[:300]
        except Exception:
            pass
        reason = {
            400: "request rejected - check the scope definition and role",
            401: "subject token or requested role isn't valid for this user",
        }.get(e.code, "token exchange failed")
        raise RuntimeError(f"HTTP {e.code}: {reason}" + (f" ({detail})" if detail else "")) from e

    # The success body is the bare token, served as application/json but not JSON.
    if not body or body.startswith("{"):
        raise RuntimeError(f"unexpected token exchange response: {body[:200]}")
    expires_at = jwt_expiry(body) or (time.time() + DELEGATED_TOKEN_DEFAULT_TTL)
    return {"access_token": body, "expires_at": expires_at}


def tool_environment() -> Optional[Dict[str, str]]:
    """Environment for tool subprocesses; None means inherit unchanged."""
    if not TOOL_ENV_SCRUB_ACTIVE:
        return None
    return {k: v for k, v in os.environ.items() if not TOOL_ENV_SCRUB_PATTERN.match(k)}


# ---------------------------------------------------------------------------
# Workload Identity Federation (WIF) - Cloud Provider Token Fetching
# ---------------------------------------------------------------------------

def fetch_wif_token(provider: str = "auto") -> Optional[str]:
    """Fetch a token from cloud provider metadata service for WIF authentication.
    
    Supports: aws, azure, gcp, or 'auto' to detect automatically.
    """
    endpoints = {
        "gcp": {
            "url": "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
            "headers": {"Metadata-Flavor": "Google"},
            "token_field": "access_token",
        },
        "azure": {
            "url": "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/",
            "headers": {"Metadata": "true"},
            "token_field": "access_token",
        },
        "aws": {
            # AWS IMDSv2 requires a session token first
            "token_url": "http://169.254.169.254/latest/api/token",
            "token_headers": {"X-aws-ec2-metadata-token-ttl-seconds": "21600"},
            "url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "token_field": "Token",
        },
    }
    
    def try_provider(name: str) -> Optional[str]:
        cfg = endpoints.get(name)
        if not cfg:
            return None
        
        try:
            if name == "aws":
                # IMDSv2: get session token first
                token_req = urllib.request.Request(cfg["token_url"], method="PUT", headers=cfg["token_headers"])
                session_token = urllib.request.urlopen(token_req, timeout=2).read().decode()
                
                # Get role name
                role_req = urllib.request.Request(cfg["url"], headers={"X-aws-ec2-metadata-token": session_token})
                role_name = urllib.request.urlopen(role_req, timeout=2).read().decode().strip()
                
                # Get credentials
                cred_url = cfg["url"] + role_name
                cred_req = urllib.request.Request(cred_url, headers={"X-aws-ec2-metadata-token": session_token})
                creds = json.loads(urllib.request.urlopen(cred_req, timeout=2).read())
                return creds.get(cfg["token_field"])
            else:
                req = urllib.request.Request(cfg["url"], headers=cfg.get("headers", {}))
                resp = json.loads(urllib.request.urlopen(req, timeout=2).read())
                return resp.get(cfg["token_field"])
        except Exception:
            return None
    
    if provider == "auto":
        for p in ["gcp", "azure", "aws"]:
            token = try_provider(p)
            if token:
                print(f"{DIM}WIF: detected {p.upper()} environment{RESET}")
                return token
        return None
    else:
        return try_provider(provider)


SYSTEM_PROMPT = """You are a coding assistant with access to these tools:
- bash: Execute shell commands
- read: Read file contents  
- write: Write to files
- edit: Edit files
- glob: Find files by pattern
- grep: Search file contents
- web_search: Search the web (server-side)
- snowflake_sql_execute: Run SQL queries against Snowflake (server-side, ONE statement per call - split multi-statement queries)

You can also receive images inline from the user. When an image is attached, analyze it and respond based on its content.

When the user asks you to run a command, read a file, or perform any action you have a tool for, USE THE TOOL. Do not just explain what would happen - actually call the tool.

Current working directory: {cwd}

{snowflake_context}"""

SNOWFLAKE_CONTEXT_PROMPT = """Snowflake Connection:
- Account: {account}
- User: {user}
- Default Warehouse: {warehouse}
- Default Database: {database}
- Default Schema: {schema}
- Current Role: {role}
- Snowflake Version: {version}

Available Databases: {databases}

IMPORTANT: When a database and schema are set (not "(not set)"), you MUST query ONLY that database/schema unless explicitly asked otherwise. Use fully qualified names like DATABASE.SCHEMA.TABLE. Do NOT list tables from all databases when a specific context is set."""

REFLECT_PROMPT = """Review your previous response. Did you fully complete the user's request? Check for:
- Errors in tool outputs (SQL errors, file not found, etc.)
- Incomplete results or missing information
- Incorrect assumptions about the data or context

If everything looks correct, respond with just: LGTM
If there are issues to fix, explain briefly and take corrective action."""


def read_file(args: Dict) -> str:
    path = args.get("path") or args.get("file_path")
    if not path:
        return "error: path required"
    lines = open(path).readlines()
    offset, limit = args.get("offset", 0), args.get("limit", len(lines))
    return "".join(f"{offset + i + 1:4}| {l}" for i, l in enumerate(lines[offset:offset + limit]))


def write_file(args: Dict) -> str:
    path = args.get("path") or args.get("file_path")
    if not path:
        return "error: path required"
    open(path, "w").write(args["content"])
    return "ok"


def edit_file(args: Dict) -> str:
    path = args.get("path") or args.get("file_path")
    if not path:
        return "error: path required"
    text = open(path).read()
    old, new = args.get("old") or args.get("old_string", ""), args.get("new") or args.get("new_string", "")
    if old not in text:
        return "error: old_string not found"
    if not args.get("all") and not args.get("replace_all") and text.count(old) > 1:
        return f"error: old_string appears {text.count(old)} times, use all=true"
    open(path, "w").write(text.replace(old, new) if args.get("all") or args.get("replace_all") else text.replace(old, new, 1))
    return "ok"


def glob_files(args: Dict) -> str:
    pat = (args.get("path", ".") + "/" + args["pattern"]).replace("//", "/")
    files = sorted(globlib.glob(pat, recursive=True), 
                   key=lambda f: os.path.getmtime(f) if os.path.isfile(f) else 0, reverse=True)
    return "\n".join(files[:100]) or "no matches"


def grep_files(args: Dict) -> str:
    pattern, hits = re.compile(args["pattern"]), []
    for fp in globlib.glob(args.get("path", ".") + "/**", recursive=True):
        try:
            for n, line in enumerate(open(fp), 1):
                if pattern.search(line):
                    hits.append(f"{fp}:{n}:{line.rstrip()}")
        except: pass
    return "\n".join(hits[:50]) or "no matches"


def run_bash(args: Dict) -> str:
    proc = subprocess.Popen(args["command"], shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, env=tool_environment())
    out = []
    try:
        while True:
            line = proc.stdout.readline()
            if not line and proc.poll() is not None: break
            if line:
                print(f"  {DIM}│ {line.rstrip()}{RESET}", flush=True)
                out.append(line)
        proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()
        out.append("\n(timed out)")
    return "".join(out).strip() or "(empty)"


# Tools that we only support if Snowflake executes them server-side
SERVER_SIDE_TOOLS = {"web_search", "snowflake_sql_execute"}





# Client-side tools: we execute them locally
CLIENT_TOOLS = {
    "read": ("Read file with line numbers", {"path": "string", "offset": "number?", "limit": "number?"}, read_file),
    "write": ("Write content to file", {"path": "string", "content": "string"}, write_file),
    "edit": ("Replace old with new in file", {"path": "string", "old": "string", "new": "string", "all": "boolean?"}, edit_file),
    "glob": ("Find files by pattern", {"pattern": "string", "path": "string?"}, glob_files),
    "grep": ("Search files for regex", {"pattern": "string", "path": "string?"}, grep_files),
    "bash": ("Run shell command", {"command": "string"}, run_bash),
}

# All built-in tool types recognized by Cortex Agent API (server knows schema)
BUILTIN_TOOL_TYPES = {"read", "write", "edit", "glob", "grep", "bash"} | SERVER_SIDE_TOOLS


def build_tools() -> List[Dict]:
    tools = []
    # All built-in tools: type matches name, server knows the schema
    for name in BUILTIN_TOOL_TYPES:
        tools.append({"tool_spec": {"type": name, "name": name}})
    return tools


class CortexAgent:
    """Cortex Agent client with connection management."""
    
    @classmethod
    def from_connection(cls, conn_name: Optional[str] = None, model: str = "auto",
                        agent_identity: Optional[str] = None,
                        agent_role: Optional[str] = None,
                        rss: Optional[str] = None,
                        act_sub: Optional[str] = None,
                        query_tag: Optional[str] = None) -> "CortexAgent":
        """Create agent from a named connection in connections.toml."""
        params, resolved_name = get_connection_params(conn_name)
        if not params:
            raise ValueError(f"Connection '{conn_name or 'default'}' not found in connections.toml")
        
        account = params.get("account")
        user = params.get("user")
        if not account or not user:
            raise ValueError(f"Connection '{resolved_name}' missing account or user")
        
        # Get auth info
        auth = params.get("authenticator", "").upper()
        pat = None
        if auth == "PROGRAMMATIC_ACCESS_TOKEN":
            pat = params.get("token")
            if not pat and params.get("token_file_path"):
                token_path = Path(params["token_file_path"]).expanduser()
                if token_path.exists():
                    pat = token_path.read_text().strip()
        
        warehouse = params.get("warehouse")
        
        agent = cls(
            account=account,
            user=user,
            pat=pat,
            warehouse=warehouse,
            conn_params=params,
            conn_name=resolved_name,
            model=model,
            agent_identity=agent_identity,
            agent_role=agent_role,
            rss=rss,
            act_sub=act_sub,
            query_tag=query_tag,
        )
        return agent
    
    def __init__(self, account: str, user: str, pat: Optional[str] = None, 
                 warehouse: str = None, conn_params: Dict = None, conn_name: str = None,
                 model: str = "auto", agent_identity: Optional[str] = None,
                 agent_role: Optional[str] = None, rss: Optional[str] = None,
                 act_sub: Optional[str] = None, query_tag: Optional[str] = None):
        self.account = account
        self.user = user
        self.pat = pat
        self.warehouse = warehouse
        self.conn_params = conn_params or {}
        self.conn_name = conn_name or "manual"
        self.model = model
        self.token: str = None
        self.messages: List[Dict] = []
        self.snowflake_context: Dict[str, str] = {}
        self._system_prompt_sent: bool = False
        self._pending_context_update: str = None
        self.session_id = str(uuid.uuid4())
        self._sf_conn = None  # Snowflake connector connection (lazy init)
        self._connector_failed = False  # Track if connector init permanently failed
        self.reflect = True  # Self-correction mode (default: on)
        self._max_reflect_iterations = 2  # Max reflection attempts
        # Agent identity: CLI flag > connections.toml > env var > "off"
        self.agent_identity = (
            agent_identity
            or self.conn_params.get("agent_identity")
            or os.environ.get("SNOWFLAKE_AGENT_IDENTITY")
            or "off"
        ).strip().lower()
        if self.agent_identity not in AGENT_IDENTITY_MODES:
            raise ConfigError(
                f"Invalid agent identity '{self.agent_identity}' "
                f"(expected one of: {', '.join(AGENT_IDENTITY_MODES)})"
            )
        self.agent_role = agent_role or self.conn_params.get("agent_role")
        self._oauth_token: Optional[str] = None  # IS_AGENTIC OAuth access token
        self.agent_status: Optional[Dict[str, str]] = None  # last probe result
        # Restricted Session Scope: CLI flag > connections.toml > env var > none.
        # A *_file key loads inline YAML, which a one-line TOML value can't hold.
        rss_raw = (
            rss
            or self.conn_params.get("restricted_session_scope")
            or ("@" + self.conn_params["restricted_session_scope_file"]
                if self.conn_params.get("restricted_session_scope_file") else None)
            or os.environ.get("SNOWFLAKE_RESTRICTED_SESSION_SCOPE")
        )
        try:
            self.rss: Optional[str] = resolve_rss(rss_raw) if rss_raw else None
        except ValueError as e:
            raise ConfigError(str(e)) from e
        self.act_sub = (act_sub or self.conn_params.get("agent_act_sub") or DEFAULT_ACT_SUB).strip()
        if not self.act_sub:
            raise ConfigError("agent act identifier (act_sub) can't be empty")
        self._delegated: Optional[Dict] = None  # {access_token, expires_at}
        # Query tag: CLI flag > connections.toml > env var > none. Applied when each
        # session opens, so it covers every statement on both sessions.
        self.query_tag: Optional[str] = None
        self.set_query_tag(
            query_tag if query_tag is not None
            else self.conn_params.get("query_tag") or os.environ.get("SNOWFLAKE_QUERY_TAG"))

    @property
    def base_url(self) -> str:
        return f"https://{self.account.lower().replace('_', '-')}.snowflakecomputing.com"

    @property
    def oauth_scope(self) -> str:
        """Scope for the IS_AGENTIC OAuth token.

        Binding the role at mint time (`session:role:X`) is what actually
        constrains the agent - switching role after login does not downscope the
        token it already holds.
        """
        explicit = self.conn_params.get("oauth_scope")
        if explicit:
            return explicit
        role = self.agent_role or self.conn_params.get("role")
        return f"session:role:{role}" if role else ""

    def set_query_tag(self, tag: Optional[str]) -> None:
        """Validate and store the tag; sessions opened from now on carry it.

        Doesn't touch sessions already open - apply_query_tag() does that.
        """
        tag = (tag or "").strip() or None
        if tag and len(tag) > QUERY_TAG_MAX_CHARS:
            raise ConfigError(f"query tag is {len(tag)} characters (max {QUERY_TAG_MAX_CHARS})")
        self.query_tag = tag

    def _session_parameters(self) -> Dict:
        """SESSION_PARAMETERS sent at login."""
        params: Dict = {"CLIENT_REQUEST_MFA_TOKEN": False}
        if self.query_tag:
            params["QUERY_TAG"] = self.query_tag
        return params

    def apply_query_tag(self, tag: Optional[str]) -> Dict[str, str]:
        """Change the tag on the sessions that are already open.

        Returns a per-session result. The tag lives in session state, so each of
        the two independent sessions has to be updated separately.
        """
        self.set_query_tag(tag)
        if self.query_tag:
            # Single quotes doubled: the tag is a string literal in the statement.
            sql = "ALTER SESSION SET QUERY_TAG = '" + self.query_tag.replace("'", "''") + "'"
        else:
            sql = "ALTER SESSION UNSET QUERY_TAG"
        results = {"rest": self.execute_sql_direct(sql)}
        if self._sf_conn is not None:
            try:
                self._sf_conn.cursor().execute(sql)
                results["connector"] = "ok"
            except Exception as e:
                results["connector"] = f"error: {e}"
        return results

    def _client_markers(self) -> Dict:
        """CLIENT_APP_* / CLIENT_ENVIRONMENT fields for a login body.

        Only CLIENT_ENVIRONMENT.APPLICATION decides IS_AGENT_ACTIVATED -
        CLIENT_APP_ID, CLIENT_APP_VERSION and QUERY_TAG make no difference.
        """
        app = (AGENT_MARKER_APPLICATION if self.agent_identity == "marker"
               else DEFAULT_APPLICATION)
        return {
            "CLIENT_APP_ID": "nanocortex",
            "CLIENT_APP_VERSION": "1.0",
            "CLIENT_ENVIRONMENT": {"APPLICATION": app, "OS": "Python"},
        }

    def get_oauth_token(self, interactive: bool = True, force: bool = False) -> str:
        """Resolve an IS_AGENTIC OAuth access token.

        Order: pre-minted token from config, then a valid cached token, then the
        refresh grant, then the interactive browser flow. Non-interactive callers
        get AuthRequired rather than a surprise browser popup.
        """
        params = self.conn_params
        # Escape hatch: a token minted elsewhere (e.g. an external IdP fronting
        # Snowflake, where the grant types differ from Snowflake's own).
        preminted = params.get("oauth_token")
        if not preminted and params.get("oauth_token_file"):
            token_path = Path(params["oauth_token_file"]).expanduser()
            if token_path.exists():
                preminted = token_path.read_text().strip()
        if preminted:
            return preminted

        client_id = params.get("oauth_client_id")
        client_secret = params.get("oauth_client_secret")
        if not client_id or not client_secret:
            raise ValueError(
                "agent_identity = \"oauth\" needs oauth_client_id and "
                "oauth_client_secret in the connection (from "
                "SYSTEM$SHOW_OAUTH_CLIENT_SECRETS), or a pre-minted oauth_token"
            )

        scope = self.oauth_scope
        key = _cache_key(self.account, client_id, scope)
        account_url = params.get("oauth_account_url") or self.base_url

        cached = None if force else cache_load_token(self.conn_name, key)
        if cached and not token_is_expired(cached):
            return cached["access_token"]
        if cached and cached.get("refresh_token"):
            try:
                token = oauth_refresh(account_url, client_id, client_secret,
                                      cached["refresh_token"])
                cache_store_token(self.conn_name, key, token)
                return token["access_token"]
            except Exception as e:
                print(f"{DIM}Token refresh failed ({e}); re-authenticating{RESET}")
                cache_clear_token(self.conn_name)

        if not interactive:
            raise AuthRequired(self.conn_name)

        redirect_port = int(params.get("oauth_redirect_port", 9000))
        token = oauth_authorize(account_url, client_id, client_secret, scope,
                                redirect_port=redirect_port)
        cache_store_token(self.conn_name, key, token)
        return token["access_token"]

    def _login_oauth(self, access_token: str, label: str) -> bool:
        """Open the Agent API session with an OAuth access token."""
        body = {"data": {
            "ACCOUNT_NAME": self.account.upper().replace("-", "_"),
            **self._client_markers(),
            "AUTHENTICATOR": "OAUTH",
            "LOGIN_NAME": self.user, "TOKEN": access_token,
            "SESSION_PARAMETERS": self._session_parameters()
        }}
        try:
            req = urllib.request.Request(
                f"{self.base_url}/session/v1/login-request",
                data=json.dumps(body).encode(),
                headers={"Content-Type": "application/json"},
            )
            resp = json.loads(urllib.request.urlopen(req, timeout=30).read())
            if not resp.get("success"):
                print(f"{RED}{label} auth failed: {resp.get('message')}{RESET}")
                return False
            self.token = resp["data"]["token"]
            return True
        except Exception as e:
            print(f"{RED}{label} auth error: {e}{RESET}")
            return False

    def _rss_subject_token(self) -> Tuple[str, str]:
        """The credential to exchange for an RSS-bound token, and its type.

        Token exchange accepts PATs and OAuth access tokens. Key-pair JWTs and
        browser SSO sessions aren't valid subject tokens, so those connections
        can't be scoped this way.
        """
        if self.agent_identity == "oauth":
            return self.get_oauth_token(interactive=sys.stdin.isatty()), SUBJECT_TOKEN_TYPE_OAUTH
        if self.pat:
            return self.pat, SUBJECT_TOKEN_TYPE_PAT
        raise ConfigError(
            "a restricted session scope needs a PAT or OAuth credential to exchange; "
            "key-pair (SNOWFLAKE_JWT) and EXTERNALBROWSER connections can't be used as subject tokens")

    def _exchange_for_rss(self) -> None:
        """Mint a fresh RSS-bound delegated token and open a session with it."""
        subject_token, subject_type = self._rss_subject_token()
        role = self.agent_role or self.conn_params.get("role")
        self._delegated = exchange_token_for_rss(
            self.base_url, subject_token, subject_type, self.rss, self.act_sub, role)
        # The connector's session belongs to the old token; reopen it on next use.
        self._sf_conn = None
        if not self._login_oauth(self._delegated["access_token"], "RSS"):
            self._delegated = None
            raise RuntimeError("could not open a session with the RSS-bound token")

    def _ensure_rss_fresh(self) -> None:
        """Re-exchange before the delegated token expires.

        Snowflake issues no refresh token for these, so renewal means exchanging
        the subject token again - which also re-checks the user's role grants and
        the scope's current definition.
        """
        if self.rss and self._delegated and token_is_expired(self._delegated):
            print(f"{DIM}RSS token expiring, re-exchanging...{RESET}")
            self._exchange_for_rss()

    def _authenticate_with_rss(self) -> bool:
        global TOOL_ENV_SCRUB_ACTIVE
        try:
            self._exchange_for_rss()
        except AuthRequired as e:
            print(f"{RED}{e}{RESET}")
            return False
        except Exception as e:
            print(f"{RED}Restricted session scope error: {e}{RESET}")
            return False
        if not (self.agent_role or self.conn_params.get("role")):
            print(f"{YELLOW}No role set for the RSS token: sessions get the default role and "
                  f"default secondary roles. Set --agent-role to pin one.{RESET}")
        # Withhold credential env vars from tool subprocesses from here on.
        TOOL_ENV_SCRUB_ACTIVE = True
        return True

    def authenticate(self) -> bool:
        account_name = self.account.upper().replace("-", "_")
        params = self.conn_params or {}
        auth_type = params.get("authenticator", "").upper()

        # RSS first: every session must come from the scoped token, so no other
        # path may open an unscoped one.
        if self.rss:
            return self._authenticate_with_rss()

        # 0. IS_AGENTIC OAuth - takes precedence so the session is agent-marked
        #    even when a PAT is also configured for the Agent API.
        if self.agent_identity == "oauth":
            try:
                self._oauth_token = self.get_oauth_token(interactive=sys.stdin.isatty())
            except AuthRequired as e:
                print(f"{RED}{e}{RESET}")
                return False
            except Exception as e:
                print(f"{RED}OAuth error: {e}{RESET}")
                return False
            return self._login_oauth(self._oauth_token, "OAuth")

        # 1. PAT Authentication
        if self.pat:
            body = {"data": {
                "ACCOUNT_NAME": account_name,
                **self._client_markers(),
                "AUTHENTICATOR": "PROGRAMMATIC_ACCESS_TOKEN",
                "LOGIN_NAME": self.user, "TOKEN": self.pat,
                "SESSION_PARAMETERS": self._session_parameters()
            }}
            try:
                req = urllib.request.Request(
                    f"{self.base_url}/session/v1/login-request",
                    data=json.dumps(body).encode(),
                    headers={"Content-Type": "application/json"},
                )
                resp = json.loads(urllib.request.urlopen(req, timeout=30).read())
                if not resp.get("success"):
                    print(f"{RED}Auth failed: {resp.get('message')}{RESET}")
                    return False
                self.token = resp["data"]["token"]
                return True
            except Exception as e:
                print(f"{RED}Auth error: {e}{RESET}")
                return False

        # 2. Private Key / JWT Authentication
        if auth_type == "SNOWFLAKE_JWT" or params.get("private_key_file"):
            pk_file = params.get("private_key_file")
            pk_pwd = params.get("private_key_file_pwd")
            if not pk_file:
                print(f"{RED}private_key_file required for JWT auth{RESET}")
                return False
            
            print(f"{DIM}Generating JWT from private key...{RESET}")
            jwt_token = generate_jwt_token(self.account, self.user, pk_file, pk_pwd)
            if not jwt_token:
                return False
            
            body = {"data": {
                "ACCOUNT_NAME": account_name,
                **self._client_markers(),
                "AUTHENTICATOR": "SNOWFLAKE_JWT",
                "LOGIN_NAME": self.user, "TOKEN": jwt_token,
                "SESSION_PARAMETERS": self._session_parameters()
            }}
            try:
                req = urllib.request.Request(
                    f"{self.base_url}/session/v1/login-request",
                    data=json.dumps(body).encode(),
                    headers={"Content-Type": "application/json"},
                )
                resp = json.loads(urllib.request.urlopen(req, timeout=30).read())
                if not resp.get("success"):
                    print(f"{RED}JWT auth failed: {resp.get('message')}{RESET}")
                    return False
                self.token = resp["data"]["token"]
                return True
            except Exception as e:
                print(f"{RED}JWT auth error: {e}{RESET}")
                return False

        # 3. Workload Identity Federation (WIF) - cloud provider tokens
        if auth_type in ("WIF", "WORKLOAD_IDENTITY"):
            wif_provider = params.get("wif_provider", "auto")
            print(f"{DIM}Fetching WIF token from cloud provider...{RESET}")
            wif_token = fetch_wif_token(wif_provider)
            if not wif_token:
                print(f"{RED}Failed to fetch WIF token. Are you running in a cloud environment?{RESET}")
                return False
            
            body = {"data": {
                "ACCOUNT_NAME": account_name,
                **self._client_markers(),
                "AUTHENTICATOR": "OAUTH",
                "LOGIN_NAME": self.user, "TOKEN": wif_token,
                "SESSION_PARAMETERS": self._session_parameters()
            }}
            try:
                req = urllib.request.Request(
                    f"{self.base_url}/session/v1/login-request",
                    data=json.dumps(body).encode(),
                    headers={"Content-Type": "application/json"},
                )
                resp = json.loads(urllib.request.urlopen(req, timeout=30).read())
                if not resp.get("success"):
                    print(f"{RED}WIF auth failed: {resp.get('message')}{RESET}")
                    return False
                self.token = resp["data"]["token"]
                return True
            except Exception as e:
                print(f"{RED}WIF auth error: {e}{RESET}")
                return False

        # 4. External Browser Authentication (default fallback)
        class _CBState:
            def __init__(self) -> None:
                self.params: Dict[str, str] = {}
                self.path: str = ""
                self.done = threading.Event()

        state = _CBState()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path == "/favicon.ico":
                    self.send_response(204)
                    self.end_headers()
                    return

                params = urllib.parse.parse_qs(parsed.query)
                flat = {k: (v[0] if v else "") for k, v in params.items()}
                print(f"{DIM}Callback: path={parsed.path} keys={sorted(flat.keys())}{RESET}")
                if flat:
                    state.path = parsed.path
                    state.params.update(flat)
                    state.done.set()

                self.send_response(200)
                self.send_header("Content-type", "text/html")
                self.end_headers()
                self.wfile.write(
                    b"<html><body style='font-family:sans-serif'>"
                    b"<h2 style='color:green'>Authentication received.</h2>"
                    b"You can close this tab and return to the terminal."
                    b"</body></html>"
                )

            def log_message(self, fmt, *args):
                return

        server = HTTPServer(("localhost", 0), Handler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
        t.start()

        try:
            auth_body = {"data": {
                "ACCOUNT_NAME": account_name,
                "LOGIN_NAME": self.user,
                "PORT": 443,
                "PROTOCOL": "https",
                "AUTHENTICATOR": "EXTERNALBROWSER",
                "BROWSER_MODE_REDIRECT_PORT": str(port),
            }}
            req = urllib.request.Request(
                f"{self.base_url}/session/authenticator-request",
                data=json.dumps(auth_body).encode(),
                headers={"Content-Type": "application/json"},
            )
            resp = json.loads(urllib.request.urlopen(req, timeout=30).read())
            if not resp.get("success"):
                print(f"{RED}External auth failed: {resp.get('message')}{RESET}")
                return False

            data = resp.get("data") or {}
            sso_url = data.get("ssoUrl")
            proof_key = data.get("proofKey")
            if not sso_url or not proof_key:
                print(f"{RED}External auth failed: missing ssoUrl/proofKey{RESET}")
                return False

            print(f"{YELLOW}External browser authentication required.{RESET}")
            print(f"{DIM}Opening browser for SSO...{RESET}")
            webbrowser.open(sso_url, new=1, autoraise=True)

            def _get_param_ci(d: Dict[str, str], names) -> Optional[str]:
                lower = {k.lower(): v for k, v in d.items()}
                for n in names:
                    v = lower.get(n.lower())
                    if v:
                        return v
                return None

            if not state.done.wait(timeout=180):
                print(f"{RED}Timed out waiting for browser redirect to localhost:{port}{RESET}")
                return False

            token = _get_param_ci(state.params, ["token"])
            if not token:
                keys = sorted(state.params.keys())
                print(f"{RED}Browser callback missing token{RESET}")
                print(f"{DIM}Callback path={state.path or '/'} keys={keys}{RESET}")
                return False

            request_id = str(uuid.uuid4())
            exchange_url = f"{self.base_url}/session/v1/login-request?requestId={request_id}&request_guid={uuid.uuid4()}"
            exchange_body = {"data": {
                "ACCOUNT_NAME": account_name,
                **self._client_markers(),
                "AUTHENTICATOR": "EXTERNALBROWSER",
                "LOGIN_NAME": self.user,
                "TOKEN": token,
                "PROOF_KEY": proof_key,
                "SESSION_PARAMETERS": self._session_parameters()
            }}

            req2 = urllib.request.Request(
                exchange_url,
                data=json.dumps(exchange_body).encode(),
                headers={"Content-Type": "application/json"},
            )
            resp2 = json.loads(urllib.request.urlopen(req2, timeout=30).read())
            if not resp2.get("success"):
                print(f"{RED}External auth exchange failed: {resp2.get('message')}{RESET}")
                return False
            self.token = resp2["data"]["token"]
            return True
        except Exception as e:
            print(f"{RED}Auth error: {e}{RESET}")
            return False
        finally:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass

    def _stream(self, body: Dict, timeout: int = 180) -> Iterator[Dict]:
        self._ensure_rss_fresh()
        req = urllib.request.Request(
            f"{self.base_url}/api/v2/cortex/agent:run",
            data=json.dumps(body).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "text/event-stream",
                "Authorization": f'Snowflake Token="{self.token}"',
            },
        )
        resp = urllib.request.urlopen(req, timeout=timeout)
        event_type = None
        for raw_line in resp:
            line = raw_line.decode("utf-8").strip()
            if not line:
                continue
            if line.startswith("event:"):
                event_type = line.split(":", 1)[1].strip()
                continue
            if line.startswith("data:"):
                data = line.split(":", 1)[1].strip()
                if not data or data == "[DONE]":
                    continue
                try:
                    evt = json.loads(data)
                except Exception:
                    continue
                evt["_type"] = event_type
                yield evt

    def execute_sql_direct(self, sql: str, timeout: int = 60) -> str:
        """Execute SQL directly via Snowflake REST API (client-side execution)."""
        try:
            self._ensure_rss_fresh()
        except Exception as e:
            return f"error: restricted session scope renewal failed: {e}"
        request_id = str(uuid.uuid4())
        query_url = f"{self.base_url}/queries/v1/query-request?requestId={request_id}&request_guid={uuid.uuid4()}"
        
        body = {
            "disableOfflineChunks": False,
            "sqlText": sql,
            "queryContextDTO": {"entries": []},
        }
        
        req = urllib.request.Request(
            query_url,
            data=json.dumps(body).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/snowflake",
                "Authorization": f'Snowflake Token="{self.token}"',
            },
        )
        
        try:
            resp = urllib.request.urlopen(req, timeout=timeout)
            result = json.loads(resp.read())
        except urllib.error.HTTPError as e:
            error_body = e.read().decode() if e.fp else str(e)
            try:
                error_json = json.loads(error_body)
                msg = error_json.get("message") or error_body
            except:
                msg = error_body
            return f"error: {msg}"
        except Exception as e:
            return f"error: {e}"
        
        if not result.get("success"):
            return f"error: {result.get('message', 'SQL execution failed')}"
        
        data = result.get("data", {})
        rowset = data.get("rowset", [])
        rowtype = data.get("rowtype", [])
        
        if not rowset:
            return "Query executed successfully. No rows returned."
        
        col_names = [col.get("name", f"col{i}") for i, col in enumerate(rowtype)]
        lines = [" | ".join(col_names)]
        lines.append("-" * len(lines[0]))
        for row in rowset[:100]:
            lines.append(" | ".join(str(v) if v is not None else "null" for v in row))
        
        if len(rowset) > 100:
            lines.append(f"... ({len(rowset) - 100} more rows)")
        
        return "\n".join(lines)

    def _probe_agent_status_rest(self) -> Optional[Dict[str, str]]:
        """Run the agent-status probe on the Agent API session (REST path)."""
        try:
            self._ensure_rss_fresh()
        except Exception:
            return None
        row = self._rest_first_row(AGENT_STATUS_SQL)
        if not row:
            return None
        return {
            "is_agent_activated": row[0] if len(row) > 0 else None,
            "agent_type": row[1] if len(row) > 1 else None,
            "user": row[2] if len(row) > 2 else None,
            "role": row[3] if len(row) > 3 else None,
        }

    def _rest_first_row(self, sql: str) -> Optional[List]:
        """First result row of `sql` on the Agent API session, or None on failure."""
        body = {
            "sqlText": sql,
            "asyncExec": False,
            "sequenceId": 0,
            "isInternal": False,
            "describeOnly": False,
            "parameters": {"MULTI_STATEMENT_COUNT": 1},
            "querySubmissionTime": int(time.time() * 1000),
        }
        req = urllib.request.Request(
            f"{self.base_url}/queries/v1/query-request?requestId={uuid.uuid4()}",
            data=json.dumps(body).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": f'Snowflake Token="{self.token}"',
            },
            method="POST",
        )
        try:
            resp = json.loads(urllib.request.urlopen(req, timeout=30).read())
            rows = resp.get("data", {}).get("rowset") or []
        except Exception:
            return None
        return rows[0] if rows else None

    def probe_rss(self) -> Optional[List[Dict]]:
        """Scopes actually active on the Agent API session, as Snowflake reports them.

        Returns [] when none is active and None when the probe itself failed - the
        caller must not read a failed probe as "unrestricted".
        """
        try:
            self._ensure_rss_fresh()
        except Exception:
            return None
        row = self._rest_first_row(RSS_STATUS_SQL)
        return parse_rss_scopes(row[0]) if row else None

    def probe_rss_connector(self) -> Optional[List[Dict]]:
        """Same check on the connector's own session, where a bypass would show up."""
        if not HAS_SF_CONNECTOR or self._connector_failed:
            return None
        conn = self._get_sf_connection()
        if not conn:
            return None
        try:
            cursor = conn.cursor()
            cursor.execute(RSS_STATUS_SQL)
            row = cursor.fetchone()
        except Exception:
            return None
        return parse_rss_scopes(row[0]) if row else None

    def _probe_agent_status_connector(self) -> Optional[Dict[str, str]]:
        """Run the same probe on the connector's own session, if one exists."""
        if not HAS_SF_CONNECTOR or self._connector_failed:
            return None
        conn = self._get_sf_connection()
        if not conn:
            return None
        try:
            cursor = conn.cursor()
            cursor.execute(AGENT_STATUS_SQL)
            row = cursor.fetchone()
        except Exception:
            return None
        if not row:
            return None
        return {
            "is_agent_activated": row[0],
            "agent_type": row[1],
            "user": row[2],
            "role": row[3],
        }

    def probe_agent_status(self, include_connector: bool = False) -> Dict[str, Optional[Dict]]:
        """Check whether this session is actually agent-activated.

        Checked separately per session because the Agent API session and the
        connector session are independent logins and can disagree.
        """
        status = {"rest": self._probe_agent_status_rest(), "connector": None}
        if include_connector:
            status["connector"] = self._probe_agent_status_connector()
        self.agent_status = status["rest"]
        return status

    def _build_coding_agent_config(self, use_web_search_passthrough: bool = False) -> Dict:
        """Build the CodingAgent experimental config block."""
        account_locator = self.account.upper().replace("-", "_")
        return {
            "UserID": self.user.split("@")[0],
            "SessionID": self.session_id,
            "Temperature": 1,
            "SystemPromptInternal": {
                "Prompt": "",
                "Attributes": {
                    "WorkingDirectory": os.getcwd(),
                    "IsGitRepo": os.path.isdir(os.path.join(os.getcwd(), ".git")),
                    "Platform": "darwin",
                    "ArtifactDirectory": os.getcwd(),
                    "CanCreateFiles": True,
                    "OSVersion": sys.platform,
                    "AgentVersion": "1.0.0",
                    "AgentVersionLabel": "nanocortex",
                    "SnovaVersion": "1.0.0",
                    "AgentIdentity": "nanocortex",
                    "AgentDescription": "minimal cortex agent client",
                },
                "Version": "v2",
                "FullOverride": False,
            },
            "UseWebSearchPassthrough": use_web_search_passthrough,
            "PrivateMode": False,
            "OriginApplication": "snova",
            "OriginApplicationVersion": "1.0.0",
            "SessionAccountLocators": [account_locator],
            "CurrentSqlAccountLocator": account_locator,
        }

    def _get_sf_connection(self):
        """Get or create a Snowflake connector connection using conn_params."""
        if not HAS_SF_CONNECTOR:
            return None
        if self._connector_failed:
            return None  # Don't retry if we already failed
        if self._sf_conn is not None:
            try:
                self._sf_conn.cursor().execute("SELECT 1")
                return self._sf_conn
            except:
                self._sf_conn = None
        
        try:
            kwargs = {
                "account": self.account,
                "user": self.user,
            }
            
            # Use conn_params if available for full auth flexibility
            params = self.conn_params
            auth = params.get("authenticator", "").upper() if params else ""
            
            if self.rss:
                # The connector opens its own session. It must use the RSS-bound
                # token too: falling through to the PAT branches below would give
                # connector SQL the user's full privileges, bypassing the scope.
                self._ensure_rss_fresh()
                if not self._delegated:
                    raise RuntimeError("no RSS-bound token - authenticate first")
                kwargs["authenticator"] = "oauth"
                kwargs["token"] = self._delegated["access_token"]
            elif self.agent_identity == "oauth":
                # The connector opens its own session, so it needs the same
                # IS_AGENTIC OAuth token - otherwise SQL run through the
                # connector is NOT agent-activated while the Agent API session
                # is, and masking would differ by code path.
                token = self._oauth_token or self.get_oauth_token(
                    interactive=sys.stdin.isatty())
                kwargs["authenticator"] = "oauth"
                kwargs["token"] = token
            elif auth == "EXTERNALBROWSER":
                # Let connector do its own browser auth (separate from Agent API auth)
                kwargs["authenticator"] = "externalbrowser"
            elif auth == "PROGRAMMATIC_ACCESS_TOKEN":
                # PAT is used as password (per Snowflake docs)
                token = params.get("token")
                if not token and params.get("token_file_path"):
                    token_path = Path(params["token_file_path"]).expanduser()
                    if token_path.exists():
                        token = token_path.read_text().strip()
                if token:
                    kwargs["password"] = token
            elif params and params.get("password"):
                kwargs["password"] = params["password"]
            elif params and params.get("private_key_file"):
                kwargs["private_key_file"] = str(Path(params["private_key_file"]).expanduser())
                if params.get("private_key_file_pwd"):
                    kwargs["private_key_file_pwd"] = params["private_key_file_pwd"]
            elif self.pat:
                # Fallback: use PAT as password
                kwargs["password"] = self.pat
            else:
                # Default: external browser
                kwargs["authenticator"] = "externalbrowser"
            
            # Carry the agent marker onto the connector's own session too. The
            # connector maps `application` to CLIENT_ENVIRONMENT.APPLICATION.
            if self.agent_identity == "marker":
                kwargs["application"] = AGENT_MARKER_APPLICATION
            # Same for the query tag: the connector's session is separate, so a
            # tag set only at the Agent API login wouldn't reach its statements.
            if self.query_tag:
                kwargs["session_parameters"] = {"QUERY_TAG": self.query_tag}
            
            # Optional connection params
            for key in ("warehouse", "database", "schema", "role"):
                val = params.get(key) if params else None
                if not val and key == "warehouse":
                    val = self.warehouse
                if val:
                    kwargs[key] = val
            
            self._sf_conn = snowflake.connector.connect(**kwargs)
            return self._sf_conn
        except Exception as e:
            self._connector_failed = True
            # Debug: show what auth method was attempted
            auth_method = kwargs.get("authenticator", "default")
            print(f"{DIM}  (connector failed with {auth_method} auth: {e}; using REST API){RESET}")
            return None

    def sql_execute(self, sql: str, description: str = "") -> str:
        """Execute SQL via Snowflake connector (preferred) or REST API (fallback)."""
        conn = self._get_sf_connection()
        if conn:
            return self._sql_execute_connector(conn, sql)
        return self.execute_sql_direct(sql)
    
    def _sql_execute_connector(self, conn, sql: str) -> str:
        """Execute SQL using the Snowflake Python connector."""
        try:
            cursor = conn.cursor()
            cursor.execute(sql)
            results = cursor.fetchall()
            
            # Check if this was a context-changing command
            sql_upper = sql.strip().upper()
            if sql_upper.startswith(("USE DATABASE", "USE SCHEMA", "USE ROLE", "USE WAREHOUSE")):
                self._refresh_context_after_use()
            
            if not results:
                return "Query executed successfully. No rows returned."
            
            columns = [desc[0] for desc in cursor.description]
            lines = [" | ".join(columns)]
            lines.append("-" * len(lines[0]))
            for row in results[:100]:
                lines.append(" | ".join(str(v)[:50] if v is not None else "null" for v in row))
            
            if len(results) > 100:
                lines.append(f"... ({len(results) - 100} more rows)")
            
            return "\n".join(lines)
        except Exception as e:
            return f"error: {e}"

    def _refresh_context_after_use(self):
        """Refresh snowflake_context after USE DATABASE/SCHEMA/ROLE/WAREHOUSE commands."""
        try:
            conn = self._sf_conn
            if not conn:
                return
            cursor = conn.cursor()
            cursor.execute("SELECT CURRENT_WAREHOUSE(), CURRENT_DATABASE(), CURRENT_SCHEMA(), CURRENT_ROLE()")
            row = cursor.fetchone()
            if row:
                self.snowflake_context["warehouse"] = row[0] if row[0] else "(not set)"
                self.snowflake_context["database"] = row[1] if row[1] else "(not set)"
                self.snowflake_context["schema"] = row[2] if row[2] else "(not set)"
                self.snowflake_context["role"] = row[3] if row[3] else "(not set)"
        except Exception:
            pass

    def fetch_snowflake_context(self) -> Dict[str, str]:
        """Fetch current Snowflake context (warehouse, database, schema, role, version, databases)."""
        context = {
            "account": self.account,
            "user": self.user,
            "warehouse": self.warehouse or "(not set)",
            "database": "(not set)",
            "schema": "(not set)",
            "role": "(not set)",
            "version": "(unknown)",
            "databases": "(not fetched)",
        }
        
        try:
            result = self.sql_execute(
                "SELECT CURRENT_WAREHOUSE(), CURRENT_DATABASE(), CURRENT_SCHEMA(), CURRENT_ROLE(), CURRENT_VERSION()"
            )
            lines = [l.strip() for l in result.strip().split("\n") if l.strip()]
            for line in lines:
                if "|" in line and "CURRENT" not in line.upper() and "---" not in line:
                    parts = [p.strip() for p in line.split("|") if p.strip()]
                    if len(parts) >= 5:
                        context["warehouse"] = parts[0] if parts[0] and parts[0] != "null" else "(not set)"
                        context["database"] = parts[1] if parts[1] and parts[1] != "null" else "(not set)"
                        context["schema"] = parts[2] if parts[2] and parts[2] != "null" else "(not set)"
                        context["role"] = parts[3] if parts[3] and parts[3] != "null" else "(not set)"
                        context["version"] = parts[4] if parts[4] and parts[4] != "null" else "(unknown)"
                        break
        except Exception as e:
            print(f"{DIM}  (context query failed: {e}){RESET}")
        
        try:
            db_result = self.sql_execute("SHOW DATABASES")
            db_names = []
            for line in db_result.strip().split("\n"):
                if "|" in line and "name" not in line.lower() and "---" not in line:
                    parts = [p.strip() for p in line.split("|") if p.strip()]
                    if parts:
                        db_names.append(parts[0])
            if db_names:
                context["databases"] = ", ".join(db_names[:20])
                if len(db_names) > 20:
                    context["databases"] += f" (and {len(db_names) - 20} more)"
        except Exception as e:
            print(f"{DIM}  (database list failed: {e}){RESET}")
        
        return context

    def web_search_server(self, query: str) -> str:
        account_locator = self.account.upper().replace("-", "_")
        body = {
            "messages": [{"role": "user", "content": [{"type": "text", "text": query}]}],
            "model": self.model,
            "stream": True,
            "origin_application": "coding_agent",
            "tools": [{"tool_spec": {"type": "web_search", "name": "web_search"}}],
            "tool_choice": {"type": "auto"},
            "tool_resources": {"web_search": {"api_mode": "search", "max_results": 10}},
            "experimental": {
                "UseLegacyAnswersToolNames": False,
                "ResponseSchemaVersion": "v2",
                "EnableSingleAgentOrchestration": True,
                "EnableFunctionCallAPIForPlanning": True,
                "ReasoningAgentFlowType": "simple",
                "StopCondition": {"NumSteps": 15},
                "Canary": False,
                "ThinkingEffort": "medium",
                "UseAdaptiveThinking": True,
                "Enable1MContextModel": False,
                "EnableStepTrace": True,
                "CodingAgent": self._build_coding_agent_config(use_web_search_passthrough=True),
            },
        }

        tool_use = None
        tool_result_json = None
        for evt in self._stream(body, timeout=180):
            if evt.get("_type") == "error":
                raise RuntimeError(evt.get("message") or "server-side web_search failed")
            if evt.get("_type") == "response.tool_use" and evt.get("name") == "web_search":
                tool_use = evt
            if evt.get("_type") == "response.tool_result" and evt.get("type") == "web_search":
                for item in evt.get("content", []):
                    if "json" in item:
                        tool_result_json = item["json"]
                        break

        if tool_result_json is None:
            cse = None if not tool_use else tool_use.get("client_side_execute")
            raise RuntimeError(f"web_search returned no tool_result (client_side_execute={cse})")
        return json.dumps(tool_result_json)

    def _call(self) -> Iterator[Dict]:
        account_locator = self.account.upper().replace("-", "_")
        body = {
            "messages": self.messages, "model": self.model, "stream": True,
            "origin_application": "coding_agent", "tools": build_tools(),
            "tool_choice": {"type": "auto"},
            "experimental": {
                "UseLegacyAnswersToolNames": False,
                "ResponseSchemaVersion": "v2",
                "EnableSingleAgentOrchestration": True,
                "EnableFunctionCallAPIForPlanning": True,
                "ReasoningAgentFlowType": "simple",
                "StopCondition": {"NumSteps": 15},
                "ThinkingEffort": "medium",
                "UseAdaptiveThinking": True,
                "EnableStepTrace": True,
                "CodingAgent": self._build_coding_agent_config(use_web_search_passthrough=False),
            },
            "tool_resources": {
                "web_search": {
                    "api_mode": "search",
                    "max_results": 10
                }
            }
        }
        return self._stream(body)


    def chat(self, user_input: str, _reflect_iteration: int = 0, images: List[Dict] = None):
        content = []
        if images:
            content.extend(images)
            if not any(kw in user_input.lower() for kw in ("image", "picture", "photo", "screenshot", "diagram", "chart")):
                user_input = f"[An image has been attached inline above. Analyze it visually — do NOT try to read it from disk.] {user_input}"
        content.append({"type": "text", "text": user_input})
        is_reflection = _reflect_iteration > 0
        interrupted = False
        
        if not self._system_prompt_sent:
            # Prepend system context on first message
            self._system_prompt_sent = True
            sf_ctx = getattr(self, 'snowflake_context', None) or {}
            snowflake_context_text = SNOWFLAKE_CONTEXT_PROMPT.format(
                account=sf_ctx.get('account', self.account),
                user=sf_ctx.get('user', self.user),
                warehouse=sf_ctx.get('warehouse', self.warehouse or '(not set)'),
                database=sf_ctx.get('database', '(not set)'),
                schema=sf_ctx.get('schema', '(not set)'),
                role=sf_ctx.get('role', '(not set)'),
                version=sf_ctx.get('version', '(unknown)'),
                databases=sf_ctx.get('databases', '(not fetched)'),
            )
            system_text = SYSTEM_PROMPT.format(cwd=os.getcwd(), snowflake_context=snowflake_context_text)
            content.insert(0, {"type": "text", "text": system_text})
        elif self._pending_context_update:
            content.insert(0, {"type": "text", "text": self._pending_context_update})
            self._pending_context_update = None
        
        self.messages.append({"role": "user", "id": f"msg_{uuid.uuid4()}", "content": content})
        while True:
            text_buf, tool_calls, assistant_content = "", [], []
            server_results = {}  # Capture server-provided results
            evt_count = 0
            suppress_output = is_reflection  # Don't show reflection output initially

            try:
                for evt in self._call():
                    evt_count += 1
                    etype = evt.get("_type", "")

                    # Handle thinking deltas (show dimmed when not suppressed)
                    if etype == "response.thinking.delta":
                        txt = evt.get("text", "")
                        if txt and not suppress_output:
                            print(f"{DIM}{txt}{RESET}", end="", flush=True)
                    elif etype == "response.thinking":
                        # End of thinking block — add newline before text output
                        if not suppress_output:
                            print()
                    
                    # Handle both orchestrated (response.text.delta) and non-orchestrated (message.delta) formats
                    elif etype == "response.text.delta":
                        txt = evt.get("text", "") or evt.get("delta", {}).get("text", "")
                        text_buf += txt
                        # For reflections, only show if it's not just "LGTM"
                        if not suppress_output:
                            print(txt, end="", flush=True)
                    elif etype == "message.delta":
                        # Non-orchestrated format: delta.content[].text
                        for item in evt.get("delta", {}).get("content", []):
                            if item.get("type") == "text":
                                txt = item.get("text", "")
                                text_buf += txt
                                if not suppress_output:
                                    print(txt, end="", flush=True)

                    elif etype == "response.tool_use":
                        name, inp, tid = evt.get("name"), evt.get("input", {}), evt.get("tool_use_id")
                        client = evt.get("client_side_execute", True)
                        tool_calls.append({"name": name, "input": inp, "id": tid, "client": client})
                        if text_buf: print(); text_buf = ""
                        preview = str(list(inp.values())[0])[:40] if inp else ""
                        color = GREEN if client else MAGENTA
                        tag = "" if client else f" {MAGENTA}[server]{RESET}"
                        print(f"\n{color}⏺ {name}{RESET}({DIM}{preview}{RESET}){tag}")

                    elif etype == "response.tool_result":
                        tid = evt.get("tool_use_id")
                        # Capture server-provided result for later use
                        result_text = ""
                        for item in evt.get("content", []):
                            txt = item.get("text") or json.dumps(item.get("json", {}))
                            result_text += txt
                            print(f"  {DIM}⎿  {txt[:80]}{'...' if len(txt)>80 else ''}{RESET}")
                        if tid and result_text:
                            server_results[tid] = result_text

            except KeyboardInterrupt:
                # User interrupted - allow clarification
                interrupted = True
                print(f"\n{YELLOW}[interrupted]{RESET}")
                if text_buf:
                    assistant_content.append({"type": "text", "text": text_buf + " [interrupted by user]"})
                if assistant_content:
                    self.messages.append({"role": "assistant", "content": assistant_content})
                
                try:
                    clarification = input(f"{YELLOW}Clarify or press Enter to stop: {RESET}").strip()
                    if clarification:
                        # Recursively call chat with the clarification
                        print()
                        self.chat(f"[User interrupted and clarified]: {clarification}", _reflect_iteration=_reflect_iteration)
                        return  # Exit this chat call after the recursive one completes
                    else:
                        return  # Exit cleanly
                except (KeyboardInterrupt, EOFError):
                    return

            if text_buf:
                # For reflection: if response is just LGTM, skip output entirely
                if is_reflection and text_buf.strip().upper() == "LGTM":
                    return  # Silent exit, nothing to fix
                # If we suppressed output but have substantive content, show it now
                if suppress_output and text_buf.strip():
                    print(text_buf)  # Show the actual corrective feedback
                else:
                    print()  # Just add newline after streamed output
                assistant_content.append({"type": "text", "text": text_buf})

            client_results = []
            for tc in tool_calls:
                assistant_content.append({"type": "tool_use", "tool_use": {
                    "tool_use_id": tc["id"], "name": tc["name"], "input": tc["input"]}})
                
                # Check if server already provided result
                if tc["id"] in server_results:
                    result = server_results[tc["id"]]
                    print(f"  {MAGENTA}⎿  [server result received]{RESET}")
                elif tc["client"]:
                    if tc["name"] == "web_search":
                        q = (tc["input"] or {}).get("query") or ""
                        if not q:
                            result = "error: query required"
                        else:
                            try:
                                result = self.web_search_server(q)
                            except Exception as e:
                                result = f"error: {e}"
                        print(f"  {DIM}⎿  {result[:80]}{'...' if len(result)>80 else ''}{RESET}")
                    elif tc["name"] == "snowflake_sql_execute":
                        sql = (tc["input"] or {}).get("sql") or ""
                        if not sql:
                            result = "error: sql required"
                        else:
                            try:
                                result = self.sql_execute(sql)
                            except Exception as e:
                                result = f"error: {e}"
                        print(f"  {DIM}⎿  {result[:80]}{'...' if len(result)>80 else ''}{RESET}")
                    elif tc["name"] in CLIENT_TOOLS:
                        try:
                            result = CLIENT_TOOLS[tc["name"]][2](tc["input"])
                        except Exception as e:
                            result = f"error: {e}"
                        print(f"  {DIM}⎿  {result[:80]}{'...' if len(result)>80 else ''}{RESET}")
                    else:
                        result = f"error: tool '{tc['name']}' not implemented"
                        print(f"  {RED}⎿  {result}{RESET}")
                else:
                    if tc["name"] in SERVER_SIDE_TOOLS:
                        result = f"error: server-side tool '{tc['name']}' returned no tool_result"
                        print(f"  {RED}⎿  {result}{RESET}")
                        client_results.append({"type": "tool_result", "tool_result": {
                            "tool_use_id": tc["id"], "name": tc["name"],
                            "content": [{"type": "text", "text": result}],
                            "status": "error"}})
                        continue
                    print(f"  {DIM}⎿  (server-side){RESET}")
                    continue
                    
                client_results.append({"type": "tool_result", "tool_result": {
                    "tool_use_id": tc["id"], "name": tc["name"],
                    "content": [{"type": "text", "text": result}],
                    "status": "error" if result.startswith("error:") else "success"}})

            if assistant_content:
                self.messages.append({"role": "assistant", "content": assistant_content})
            if client_results:
                self.messages.append({"role": "user", "content": client_results})
                continue
            break
        
        # Self-correction: reflect on output if enabled and not already reflecting
        if self.reflect and not is_reflection and _reflect_iteration < self._max_reflect_iterations:
            # Check if there were any errors in this turn
            last_assistant = self.messages[-1] if self.messages and self.messages[-1].get("role") == "assistant" else None
            if last_assistant:
                print(f"\n{DIM}[reflecting...]{RESET}")
                self.chat(REFLECT_PROMPT, _reflect_iteration=_reflect_iteration + 1)

    def clear(self): self.messages = []


def get_term_width() -> int:
    try:
        return min(os.get_terminal_size().columns, 80)
    except OSError:
        return 80


def is_agent_activated(status: Optional[Dict[str, str]]) -> bool:
    """Whether a probe result means the session is agent-activated.

    The two SQL paths disagree on representation: /queries/v1/query-request
    returns 1/0 while the connector returns the strings 'TRUE'/'FALSE'. Accept
    both, or an activated session reads as inactive depending on code path.
    """
    if not status:
        return False
    raw = status.get("is_agent_activated")
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().upper() in ("TRUE", "1", "T", "YES")


def parse_rss_scopes(raw) -> Optional[List[Dict]]:
    """Decode ACTIVE_RESTRICTED_SESSION_SCOPES: [] for none, None if unreadable."""
    if raw in (None, "", "null", "[]"):
        return []
    try:
        scopes = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        return None
    return scopes if isinstance(scopes, list) else None


def format_rss_status(scopes: Optional[List[Dict]], requested: Optional[str]) -> str:
    """One-line rendering of the active Restricted Session Scope probe."""
    if scopes is None:
        return f"{YELLOW}unknown (probe failed){RESET}"
    if not scopes:
        if requested:
            # Same reasoning as format_agent_status: a missing ceiling the user
            # asked for must be loud, because they believe they're bounded.
            return f"{RED}none active{RESET} {DIM}(requested {_rss_label(requested)}){RESET}"
        return f"{DIM}none{RESET}"
    names = ", ".join(str(s.get("name") or s.get("source") or "inline") for s in scopes)
    return f"{GREEN}{names}{RESET}"


def _rss_label(rss: str) -> str:
    """Short display form for a scope reference; inline YAML is summarized."""
    return "inline YAML" if "\n" in rss else rss


def format_agent_status(status: Optional[Dict[str, str]], requested: str) -> str:
    """One-line rendering of an agent-status probe."""
    if not status:
        return f"{YELLOW}unknown (probe failed){RESET}"
    agent_type = status.get("agent_type") or "NULL"
    if is_agent_activated(status):
        return f"{GREEN}{agent_type}{RESET}"
    if requested != "off":
        # Loudly wrong: the user asked for an agent session and did not get one,
        # so any masking they expect to be in force is not.
        return f"{RED}not activated{RESET} {DIM}(requested '{requested}'){RESET}"
    return f"{DIM}not activated{RESET}"


def cmd_auth(argv: List[str]) -> int:
    """`nanocortex.py auth <login|status|logout>` - manage cached OAuth tokens."""
    parser = argparse.ArgumentParser(
        prog="nanocortex.py auth",
        description="Manage cached IS_AGENTIC OAuth tokens for agent identity",
    )
    parser.add_argument("action", choices=("login", "status", "logout"))
    parser.add_argument("-c", "--connection",
                        help="Connection name from ~/.snowflake/connections.toml")
    parser.add_argument("-r", "--agent-role",
                        help="Role to bind the token to (session:role:<ROLE>)")
    parser.add_argument("--force", action="store_true",
                        help="Ignore any cached token and re-run the flow")
    parser.add_argument("--all", action="store_true",
                        help="logout: drop every cached token")
    args = parser.parse_args(argv)

    if args.action == "status":
        entries = cache_status()
        if not entries:
            print(f"{DIM}No cached tokens ({token_cache_path()}){RESET}")
            return 0
        print(f"{BOLD}Cached tokens{RESET} {DIM}({token_cache_path()}){RESET}")
        for name, entry in sorted(entries.items()):
            token = entry.get("token", {})
            expires_at = token.get("expires_at")
            if expires_at is None:
                state = f"{DIM}no expiry reported{RESET}"
            elif token_is_expired(token):
                state = (f"{YELLOW}expired{RESET}"
                         if not token.get("refresh_token")
                         else f"{YELLOW}expired (refreshable){RESET}")
            else:
                mins = int((float(expires_at) - time.time()) / 60)
                state = f"{GREEN}valid{RESET} {DIM}(~{mins}m left){RESET}"
            scope = token.get("scope") or "(no scope)"
            print(f"  {name}: {state} {DIM}scope={scope}{RESET}")
        return 0

    if args.action == "logout":
        if args.all:
            cache_clear_token(None)
            print(f"{GREEN}Dropped all cached tokens{RESET}")
            return 0
        _, resolved = get_connection_params(args.connection)
        cache_clear_token(resolved)
        print(f"{GREEN}Dropped cached token for '{resolved}'{RESET}")
        return 0

    # login
    try:
        agent = CortexAgent.from_connection(
            args.connection, agent_identity="oauth", agent_role=args.agent_role)
    except ValueError as e:
        print(f"{RED}{e}{RESET}")
        return 1

    scope = agent.oauth_scope or "(no scope - token keeps the user's default role)"
    print(f"{DIM}Connection: {agent.conn_name} | Scope: {scope}{RESET}")
    try:
        agent.get_oauth_token(interactive=True, force=args.force)
    except Exception as e:
        print(f"{RED}Login failed: {e}{RESET}")
        return 1
    print(f"{GREEN}Token cached{RESET} {DIM}({token_cache_path()}){RESET}")

    # Confirm the token actually produces an agent session - a cached token that
    # does not activate the agent is worse than no token at all.
    if not agent.authenticate():
        return 1
    status = agent.probe_agent_status()
    print(f"Agent: {format_agent_status(status['rest'], 'oauth')}")
    if status["rest"]:
        print(f"{DIM}  User: {status['rest'].get('user')} | "
              f"Role: {status['rest'].get('role')}{RESET}")
    return 0


def main():
    # `auth` is a subcommand, but a bare invocation (and every existing flag)
    # must still launch the REPL - so dispatch on argv rather than restructuring
    # the flag parser into subparsers.
    if len(sys.argv) > 1 and sys.argv[1] == "auth":
        sys.exit(cmd_auth(sys.argv[2:]))

    parser = argparse.ArgumentParser(
        description="nanocortex - Snowflake Cortex Agent Coding Assistant",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-c", "--connection",
        help="Connection name from ~/.snowflake/connections.toml (uses default if not specified)"
    )
    parser.add_argument(
        "-l", "--list-connections",
        action="store_true",
        help="List available connections and exit"
    )
    parser.add_argument(
        "-m", "--model",
        default="auto",
        help="Model to use (default: auto). Examples: auto, claude-sonnet-4-6, claude-opus-4-5"
    )
    parser.add_argument(
        "-d", "--database",
        help="Database to USE at startup"
    )
    parser.add_argument(
        "-s", "--schema",
        help="Schema to USE at startup"
    )
    parser.add_argument(
        "-r", "--role",
        help="Role to USE at startup"
    )
    parser.add_argument(
        "-w", "--warehouse",
        help="Warehouse to USE at startup"
    )
    parser.add_argument(
        "-p", "--prompt",
        help="Run a single prompt and exit (non-interactive mode)"
    )
    parser.add_argument(
        "--no-reflect",
        action="store_true",
        help="Disable self-correction/reflection mode (default: enabled)"
    )
    parser.add_argument(
        "--agent-identity",
        choices=AGENT_IDENTITY_MODES,
        default=None,
        help=("Present this session as an AI agent so agent-aware masking policies "
              "apply (default: off). 'marker' yields CORTEX_LITE_AGENT; "
              "'service_agent' and 'oauth' yield EXTERNAL_AGENT")
    )
    parser.add_argument(
        "--agent-role",
        help="Role to bind an OAuth agent token to (session:role:<ROLE>)"
    )
    parser.add_argument(
        "--rss",
        metavar="SCOPE",
        help=("Bind every Snowflake session to a Restricted Session Scope via OAuth token "
              "exchange: a predefined scope (SNOWFLAKE$DATA_READ, SNOWFLAKE$DATA_READ_WITH_AI, "
              "SNOWFLAKE$DATA_READ_PROGRAM_USAGE), DB.SCHEMA.SCOPE, or @file.yaml")
    )
    parser.add_argument(
        "--act-sub",
        metavar="ID",
        help=f"Agent identifier recorded in access history for RSS sessions (default: {DEFAULT_ACT_SUB})"
    )
    parser.add_argument(
        "--query-tag",
        metavar="TAG",
        help=("QUERY_TAG for every statement in both sessions, for attribution in "
              f"QUERY_HISTORY (max {QUERY_TAG_MAX_CHARS} chars; JSON works well)")
    )
    args = parser.parse_args()
    
    if args.list_connections:
        conns = list_connections()
        if conns:
            print(f"{BOLD}Available connections:{RESET}")
            for c in conns:
                print(f"  {c}")
        else:
            print(f"{YELLOW}No connections found in ~/.snowflake/connections.toml{RESET}")
            print(f"\nCreate connections.toml with format:")
            print(f"""
[myconnection]
account = "myorg-myaccount"
user = "myuser"
authenticator = "EXTERNALBROWSER"
warehouse = "MY_WH"
""")
        return
    
    # Try to create agent from connection
    try:
        agent = CortexAgent.from_connection(
            args.connection, model=args.model,
            agent_identity=args.agent_identity, agent_role=args.agent_role,
            rss=args.rss, act_sub=args.act_sub, query_tag=args.query_tag)
        conn_name = agent.conn_name
    except ConfigError as e:
        # A connection exists but its settings are invalid - say so, rather than
        # falling through to "no connection found".
        print(f"{RED}Configuration error: {e}{RESET}")
        return
    except ValueError as e:
        # Fallback to environment variables
        account = os.environ.get("SNOWFLAKE_ACCOUNT")
        user = os.environ.get("SNOWFLAKE_USER")
        pat = os.environ.get("SNOWFLAKE_PAT")
        warehouse = os.environ.get("SNOWFLAKE_WAREHOUSE")
        
        if not all([account, user]):
            print(f"""
{BOLD}nanocortex{RESET} - Snowflake Cortex Agent Coding Assistant

{RED}No connection found!{RESET} {e}

Options:
  1. Use ~/.snowflake/connections.toml (recommended):
     {DIM}nanocortex -c myconnection{RESET}
     
     List available: {DIM}nanocortex -l{RESET}
     
  2. Use environment variables:
     export SNOWFLAKE_ACCOUNT="myorg-myaccount"
     export SNOWFLAKE_USER="myuser"
     export SNOWFLAKE_PAT="your_pat"  {DIM}# or use EXTERNALBROWSER{RESET}
     export SNOWFLAKE_WAREHOUSE="warehouse"  {DIM}# optional{RESET}
""")
            return
        
        try:
            agent = CortexAgent(account, user, pat, warehouse, model=args.model,
                                agent_identity=args.agent_identity,
                                agent_role=args.agent_role,
                                rss=args.rss, act_sub=args.act_sub,
                                query_tag=args.query_tag)
        except ConfigError as e:
            print(f"{RED}Configuration error: {e}{RESET}")
            return
        conn_name = "env"
    
    # Apply reflection setting from CLI
    if args.no_reflect:
        agent.reflect = False

    sep = lambda: print(f"{DIM}{'─' * get_term_width()}{RESET}")
    
    print(f"{BOLD}nanocortex{RESET} | {DIM}Snowflake Cortex Agent | {os.getcwd()}{RESET}")
    print(f"{DIM}Connection: {conn_name} | Account: {agent.account} | User: {agent.user}{RESET}\n")

    print(f"{DIM}Authenticating...{RESET}", end=" ", flush=True)
    if not agent.authenticate(): return
    print(f"{GREEN}✓{RESET}")

    # Report the real agent posture when one was requested. Showing this at
    # startup matters because a silently non-activated session means any
    # agent-aware masking the user expects is not actually in force.
    # An RSS token always carries act type "agent", so it should be activated too.
    expected_identity = "rss" if agent.rss and agent.agent_identity == "off" else agent.agent_identity
    if expected_identity != "off":
        status = agent.probe_agent_status()
        print(f"{DIM}  Agent:{RESET} {format_agent_status(status['rest'], expected_identity)}")
    if agent.rss:
        print(f"{DIM}  Scope:{RESET} {format_rss_status(agent.probe_rss(), agent.rss)}"
              f"{DIM} (act: {agent.act_sub}){RESET}")
    if agent.query_tag:
        print(f"{DIM}  Query tag: {agent.query_tag}{RESET}")

    print(f"{DIM}Fetching Snowflake context...{RESET}", end=" ", flush=True)
    try:
        sf_context = agent.fetch_snowflake_context()
        agent.snowflake_context = sf_context
        print(f"{GREEN}✓{RESET}")
        print(f"{DIM}  Role: {sf_context['role']} | DB: {sf_context['database']} | Schema: {sf_context['schema']}{RESET}")
        reflect_status = f"{GREEN}ON{RESET}" if agent.reflect else f"{RED}OFF{RESET}"
        print(f"{DIM}  Warehouse: {sf_context['warehouse']} | Reflect: {reflect_status}{RESET}\n")
    except Exception as e:
        print(f"{YELLOW}⚠ {e}{RESET}")
        agent.snowflake_context = {
            "account": agent.account, "user": agent.user, "warehouse": agent.warehouse or "(not set)",
            "database": "(not set)", "schema": "(not set)", "role": "(not set)",
            "version": "(unknown)", "databases": "(not fetched)"
        }
        print()

    # Apply CLI overrides for role/warehouse/database/schema
    cli_changes = []
    if args.role:
        try:
            agent.execute_sql_direct(f"USE ROLE {args.role.upper()}")
            cli_changes.append(f"Role: {args.role.upper()}")
        except Exception as e:
            print(f"{RED}Failed to set role: {e}{RESET}")
    if args.warehouse:
        try:
            agent.execute_sql_direct(f"USE WAREHOUSE {args.warehouse.upper()}")
            cli_changes.append(f"Warehouse: {args.warehouse.upper()}")
        except Exception as e:
            print(f"{RED}Failed to set warehouse: {e}{RESET}")
    if args.database:
        try:
            agent.execute_sql_direct(f"USE DATABASE {args.database.upper()}")
            cli_changes.append(f"Database: {args.database.upper()}")
        except Exception as e:
            print(f"{RED}Failed to set database: {e}{RESET}")
    if args.schema:
        try:
            agent.execute_sql_direct(f"USE SCHEMA {args.schema.upper()}")
            cli_changes.append(f"Schema: {args.schema.upper()}")
        except Exception as e:
            print(f"{RED}Failed to set schema: {e}{RESET}")
    if cli_changes:
        print(f"{GREEN}⏺ {' | '.join(cli_changes)}{RESET}\n")
        # Refresh context after changes
        try:
            agent.snowflake_context = agent.fetch_snowflake_context()
        except:
            pass

    # Non-interactive mode: run single prompt and exit
    if args.prompt:
        text, images = parse_images_from_input(args.prompt)
        if text:
            agent.chat(text, images=images if images else None)
        elif images:
            agent.chat("What do you see in this image?", images=images)
        print()
        try:
            if agent._sf_conn:
                agent._sf_conn.close()
        except:
            pass
        os._exit(0)

    # Set up readline history for prompt navigation (up/down arrows)
    try:
        readline.set_history_length(MAX_HISTORY)
        if HISTORY_FILE.exists():
            readline.read_history_file(HISTORY_FILE)
    except Exception:
        pass  # History not critical
    
    def save_history():
        try:
            readline.write_history_file(HISTORY_FILE)
        except Exception:
            pass

    def inject_context_change(change_type: str, value: str):
        """Queue a context update to be prepended to the next user message."""
        ctx = agent.snowflake_context
        msg = f"[IMPORTANT CONTEXT UPDATE: {change_type} changed to '{value}'. You MUST now use this context for all queries: Database={ctx.get('database', '(not set)')}, Schema={ctx.get('schema', '(not set)')}, Role={ctx.get('role', '(not set)')}, Warehouse={ctx.get('warehouse', '(not set)')}. Always use fully qualified names like DATABASE.SCHEMA.TABLE when querying.]"
        agent._pending_context_update = msg

    def context_line():
        ctx = agent.snowflake_context
        tw = get_term_width()
        role = ctx.get('role', '?')
        db = ctx.get('database', '?')
        schema = ctx.get('schema', '?')
        wh = ctx.get('warehouse', '?')
        model = agent.model
        # Compact format: Role | DB.Schema | WH | Model
        if db != "(not set)" and schema != "(not set)":
            db_schema = f"{db}.{schema}"
        else:
            db_schema = f"{db}/{schema}" if db != schema else db
        line = f"{role} | {db_schema} | {wh} | {model}"
        return f"{DIM}{line:>{tw}}{RESET}"

    while True:
        try:
            sep()
            print(context_line())
            inp = input(f"{BOLD}{BLUE}❯{RESET} ").strip()
            sep()
            if not inp: continue
            if inp in ("/q", "exit"): break
            if inp == "/c":
                agent.clear()
                print(f"{GREEN}⏺ Conversation cleared{RESET}")
                continue
            
            if inp == "/clear-context" or inp == "/cc":
                agent.clear()
                agent._system_prompt_sent = False
                print(f"{GREEN}⏺ Conversation context cleared{RESET}")
                continue
            
            if inp == "/clear-history" or inp == "/ch":
                readline.clear_history()
                try:
                    HISTORY_FILE.unlink(missing_ok=True)
                except Exception:
                    pass
                print(f"{GREEN}⏺ Prompt history cleared{RESET}")
                continue
            
            if inp == "/reflect" or inp == "/r":
                agent.reflect = not agent.reflect
                status = f"{GREEN}ON{RESET}" if agent.reflect else f"{RED}OFF{RESET}"
                print(f"{GREEN}⏺ Reflection: {status}{RESET}")
                continue
            
            if inp == "/tag" or inp.startswith("/tag "):
                arg = inp[4:].strip()
                if not arg:
                    print(f"{DIM}Query tag: {RESET}{agent.query_tag or '(none)'}")
                    print(f"{DIM}Usage: /tag <value>  |  /tag off{RESET}")
                    continue
                try:
                    results = agent.apply_query_tag(None if arg.lower() in ("off", "none", "-") else arg)
                except ConfigError as e:
                    print(f"{RED}{e}{RESET}")
                    continue
                failed = {k: v for k, v in results.items() if v.startswith("error")}
                if failed:
                    for session, err in failed.items():
                        print(f"{RED}Query tag not applied to {session} session: {err[:200]}{RESET}")
                else:
                    label = agent.query_tag or "(cleared)"
                    print(f"{GREEN}⏺ Query tag: {label}{RESET} {DIM}({', '.join(results)} session){RESET}")
                continue

            if inp == "/agent":
                print(f"{DIM}Probing agent status...{RESET}")
                status = agent.probe_agent_status(include_connector=True)
                expected = "rss" if agent.rss and agent.agent_identity == "off" else agent.agent_identity
                print(f"  {BOLD}Requested:{RESET} {expected}")
                print(f"  {BOLD}Agent API session:{RESET} "
                      f"{format_agent_status(status['rest'], expected)}")
                if status["rest"]:
                    print(f"{DIM}    User: {status['rest'].get('user')} | "
                          f"Role: {status['rest'].get('role')}{RESET}")
                if status["connector"]:
                    print(f"  {BOLD}Connector session:{RESET} "
                          f"{format_agent_status(status['connector'], expected)}")
                    print(f"{DIM}    User: {status['connector'].get('user')} | "
                          f"Role: {status['connector'].get('role')}{RESET}")
                    rest_type = (status["rest"] or {}).get("agent_type")
                    conn_type = status["connector"].get("agent_type")
                    if rest_type != conn_type:
                        print(f"{YELLOW}  ⚠ Sessions disagree ({rest_type} vs "
                              f"{conn_type}) - masking differs by code path{RESET}")
                else:
                    print(f"{DIM}  Connector session: not in use (SQL goes over REST){RESET}")
                if agent.rss:
                    print(f"  {BOLD}Scope (Agent API):{RESET} {format_rss_status(agent.probe_rss(), agent.rss)}")
                    if status["connector"]:
                        print(f"  {BOLD}Scope (connector):{RESET} "
                              f"{format_rss_status(agent.probe_rss_connector(), agent.rss)}")
                    if agent._delegated:
                        mins = int((agent._delegated["expires_at"] - time.time()) / 60)
                        print(f"{DIM}    act: {agent.act_sub} | token renews in ~{max(mins, 0)}m{RESET}")
                continue
            
            available_models = [
                "auto",
                "claude-sonnet-4-6", "claude-sonnet-4-5", "claude-4-sonnet",
                "claude-opus-4-6", "claude-opus-4-5",
                "openai-gpt-5.2"
            ]
            
            if inp.startswith("/db") and not inp.startswith("/dbs"):
                parts = inp.split(maxsplit=1)
                if len(parts) == 2:
                    db = parts[1].strip().upper()
                    try:
                        agent.execute_sql_direct(f"USE DATABASE {db}")
                        agent.snowflake_context['database'] = db
                        inject_context_change("DATABASE", db)
                        print(f"{GREEN}⏺ Database: {db}{RESET}")
                    except Exception as e:
                        print(f"{RED}Error: {e}{RESET}")
                else:
                    ctx = agent.get_snowflake_context()
                    print(f"{DIM}Current database: {BOLD}{ctx.get('database', '?')}{RESET}")
                    print(f"{DIM}Usage: /db <database_name>{RESET}")
                continue
            
            if inp.startswith("/schema"):
                parts = inp.split(maxsplit=1)
                if len(parts) == 2:
                    schema = parts[1].strip().upper()
                    try:
                        agent.execute_sql_direct(f"USE SCHEMA {schema}")
                        agent.snowflake_context['schema'] = schema
                        inject_context_change("SCHEMA", schema)
                        print(f"{GREEN}⏺ Schema: {schema}{RESET}")
                    except Exception as e:
                        print(f"{RED}Error: {e}{RESET}")
                else:
                    ctx = agent.get_snowflake_context()
                    print(f"{DIM}Current schema: {BOLD}{ctx.get('schema', '?')}{RESET}")
                    print(f"{DIM}Usage: /schema <schema_name>{RESET}")
                continue
            
            if inp.startswith("/role"):
                parts = inp.split(maxsplit=1)
                if len(parts) == 2:
                    role = parts[1].strip().upper()
                    try:
                        agent.execute_sql_direct(f"USE ROLE {role}")
                        agent.snowflake_context['role'] = role
                        inject_context_change("ROLE", role)
                        print(f"{GREEN}⏺ Role: {role}{RESET}")
                    except Exception as e:
                        print(f"{RED}Error: {e}{RESET}")
                else:
                    ctx = agent.get_snowflake_context()
                    print(f"{DIM}Current role: {BOLD}{ctx.get('role', '?')}{RESET}")
                    print(f"{DIM}Usage: /role <role_name>{RESET}")
                continue
            
            if inp.startswith("/warehouse") or inp.startswith("/wh"):
                parts = inp.split(maxsplit=1)
                if len(parts) == 2:
                    wh = parts[1].strip().upper()
                    try:
                        agent.execute_sql_direct(f"USE WAREHOUSE {wh}")
                        agent.snowflake_context['warehouse'] = wh
                        inject_context_change("WAREHOUSE", wh)
                        print(f"{GREEN}⏺ Warehouse: {wh}{RESET}")
                    except Exception as e:
                        print(f"{RED}Error: {e}{RESET}")
                else:
                    ctx = agent.get_snowflake_context()
                    print(f"{DIM}Current warehouse: {BOLD}{ctx.get('warehouse', '?')}{RESET}")
                    print(f"{DIM}Usage: /warehouse <wh_name> (or /wh){RESET}")
                continue
            
            if inp.startswith("/model") or (inp.isdigit() and 1 <= int(inp) <= len(available_models)):
                if inp.isdigit():
                    idx = int(inp) - 1
                    agent.model = available_models[idx]
                    print(f"{GREEN}⏺ Model: {agent.model}{RESET}")
                    continue
                parts = inp.split(maxsplit=1)
                if len(parts) == 2:
                    model_input = parts[1].strip()
                    if model_input.isdigit():
                        idx = int(model_input) - 1
                        if 0 <= idx < len(available_models):
                            agent.model = available_models[idx]
                            print(f"{GREEN}⏺ Model: {agent.model}{RESET}")
                        else:
                            print(f"{RED}Invalid selection. Choose 1-{len(available_models)}{RESET}")
                    else:
                        agent.model = model_input
                        print(f"{GREEN}⏺ Model: {agent.model}{RESET}")
                else:
                    print(f"{DIM}Current model: {BOLD}{agent.model}{RESET}")
                    print(f"{DIM}Available models:{RESET}")
                    for i, m in enumerate(available_models, 1):
                        marker = f"{GREEN}●{RESET}" if m == agent.model else " "
                        print(f"  {marker} {i}. {m}")
                    print(f"{DIM}Type number or /model <name>{RESET}")
                continue
            if inp.startswith("/image ") or inp.startswith("/img "):
                parts = inp.split(maxsplit=1)
                path = parts[1].strip() if len(parts) == 2 else ""
                if not path:
                    print(f"{DIM}Usage: /image <path> [prompt]{RESET}")
                    print(f"{DIM}   or: @path/to/image.png what is this?{RESET}")
                    continue
                tokens = path.split(maxsplit=1)
                img_path = tokens[0]
                prompt = tokens[1] if len(tokens) > 1 else "What do you see in this image?"
                img = encode_image_for_cortex(img_path)
                if img:
                    agent.chat(prompt, images=[img])
                    print()
                continue
            text, images = parse_images_from_input(inp)
            if text:
                agent.chat(text, images=images if images else None)
            elif images:
                agent.chat("What do you see in this image?", images=images)
            print()
        except (KeyboardInterrupt, EOFError): 
            print(f"\n{DIM}Bye!{RESET}")
            break
        except Exception as e: 
            print(f"{RED}Error: {e}{RESET}")
    
    # Save history and cleanup
    save_history()
    try:
        if agent._sf_conn:
            agent._sf_conn.close()
    except:
        pass
    os._exit(0)

if __name__ == "__main__":
    main()
