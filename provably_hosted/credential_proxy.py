#!/usr/bin/env python3
"""Keep hosted Provably credentials outside projects and forward MCP over stdio."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request

MAX_MESSAGE = 2 * 1024 * 1024


def credential_path():
    return Path(os.environ.get("PROVABLY_CREDENTIALS") or (Path.home() / ".provably" / "credentials.json")).expanduser().resolve()


def proxy_home():
    return Path(os.environ.get("PROVABLY_PROXY_HOME") or (Path.home() / ".provably" / "bin" / "credential_proxy.py")).expanduser().resolve()


def install_proxy():
    source = Path(__file__).resolve()
    target = proxy_home()
    if source == target:
        return target
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(target.parent, 0o700)
    except OSError:
        pass
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("wb", dir=target.parent, prefix=".proxy-", delete=False) as handle:
            temporary = Path(handle.name)
            os.chmod(temporary, 0o600)
            handle.write(source.read_bytes())
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    finally:
        if temporary and temporary.exists():
            temporary.unlink()
    return target


def _validate(url, token):
    parsed = urllib.parse.urlparse(url)
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("credential URL must not contain user info, query parameters, or fragments")
    if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.path.rstrip("/") != "/mcp":
        raise ValueError("credential URL must be an HTTP(S) MCP endpoint ending in /mcp")
    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("remote credentials require HTTPS")
    if not isinstance(token, str) or not token or len(token) > 4096:
        raise ValueError("a bounded bearer token is required")


def validate_login(url, token):
    _validate(url, token)
    message = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "provably-login", "version": "1"}}}
    request = urllib.request.Request(url, data=json.dumps(message).encode("utf-8"), method="POST", headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            packet = json.loads(response.read(MAX_MESSAGE))
    except Exception as error:
        raise ValueError("hosted sign-in was refused or the service is unreachable") from None
    if not isinstance(packet, dict) or "result" not in packet or "error" in packet:
        raise ValueError("hosted sign-in did not return a valid MCP initialize response")
    return packet["result"]


def _account_endpoint(url, suffix):
    base = url.rstrip("/")
    return base[:-len("/mcp")] + suffix


def session_metadata(url, token):
    request = urllib.request.Request(_account_endpoint(url, "/v1/session"), headers={"Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            data = json.loads(response.read(16384))
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return {}
        raise ValueError("hosted session metadata was refused") from None
    except (urllib.error.URLError, ValueError):
        raise ValueError("hosted session metadata is unavailable") from None
    return data if isinstance(data, dict) else {}


def exchange_setup_code(url, code):
    _validate(url, code)
    if not isinstance(code, str) or not code.startswith("psc_") or len(code) > 256:
        raise ValueError("invalid single-use setup code")
    request = urllib.request.Request(
        _account_endpoint(url, "/v1/signup/exchange"), data=json.dumps({"setup_code": code}).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            data = json.loads(response.read(16384))
    except Exception:
        raise ValueError("single-use setup code was refused or expired") from None
    if not isinstance(data, dict) or not data.get("token"):
        raise ValueError("setup exchange returned no access token")
    return data


def save_credentials(url, token, metadata=None):
    _validate(url, token)
    path = credential_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    record = {"version": 1, "url": url, "token": token}
    if isinstance(metadata, dict):
        for key in ("user_id", "token_id", "expires_at"):
            if key in metadata:
                record[key] = metadata[key]
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, prefix=".credentials-", delete=False) as handle:
            temporary = Path(handle.name)
            os.chmod(temporary, 0o600)
            json.dump(record, handle, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        if temporary and temporary.exists():
            temporary.unlink()
    return path


def load_credentials():
    path = credential_path()
    if os.name == "posix" and path.stat().st_mode & 0o077:
        raise ValueError("insecure credential file permissions; require mode 0600")
    if path.stat().st_size > 16384:
        raise ValueError("credential record is too large")
    record = json.loads(path.read_text(encoding="utf-8"))
    if record.get("version") != 1:
        raise ValueError("unsupported credential record")
    _validate(record.get("url", ""), record.get("token", ""))
    return record


def _rotate(record):
    request = urllib.request.Request(
        _account_endpoint(record["url"], "/v1/tokens/rotate"), data=b"{}", method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + record["token"]},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        replacement = json.loads(response.read(16384))
    _validate(record["url"], replacement.get("token", ""))
    return replacement


def ensure_fresh(record):
    expires = record.get("expires_at")
    if not isinstance(expires, (int, float)) or expires - time.time() > 7 * 86400:
        return record
    try:
        replacement = _rotate(record)
        save_credentials(record["url"], replacement["token"], replacement)
        return load_credentials()
    except Exception:
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                latest = load_credentials()
                if latest["token"] != record["token"]:
                    return latest
            except (OSError, ValueError):
                pass
            time.sleep(0.05)
        # Rotation is an availability optimization. A still-valid existing token may
        # continue; an expired/revoked token will be refused by the hosted service.
        return record


def _forward(record, line, request_id=None):
    request_id = request_id or ("pc-" + uuid.uuid4().hex)
    request = urllib.request.Request(
        record["url"], data=line, method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + record["token"],
                 "X-Provably-Request-ID": request_id},
    )
    with urllib.request.urlopen(request, timeout=90) as response:
        payload = response.read(MAX_MESSAGE + 1)
    if len(payload) > MAX_MESSAGE:
        raise ValueError("MCP response exceeds the 2 MiB proxy limit")
    return payload


def stdio_proxy():
    record = ensure_fresh(load_credentials())
    while True:
        line = sys.stdin.buffer.readline(MAX_MESSAGE + 1)
        if not line:
            return 0
        if len(line) > MAX_MESSAGE:
            raise ValueError("MCP message exceeds the 2 MiB proxy limit")
        request_id = "pc-" + uuid.uuid4().hex
        try:
            payload = _forward(record, line, request_id)
        except urllib.error.HTTPError as error:
            if error.code not in (401, 404):
                raise
            latest = load_credentials()
            if latest["token"] == record["token"]:
                raise
            record = latest
            # Authentication refusals happen before tool execution; the same
            # idempotency key also prevents a duplicate paid charge on retry.
            payload = _forward(record, line, request_id)
        if payload:
            sys.stdout.buffer.write(payload + (b"" if payload.endswith(b"\n") else b"\n"))
            sys.stdout.buffer.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stdio", action="store_true", help="forward newline-delimited MCP JSON-RPC over stdio")
    args = parser.parse_args(argv)
    if not args.stdio:
        parser.error("--stdio is required")
    try:
        return stdio_proxy()
    except (OSError, ValueError, urllib.error.URLError) as error:
        message = str(error)
        print("provably proxy: " + message[:300], file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
