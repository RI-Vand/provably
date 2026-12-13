#!/usr/bin/env python3
"""Install and verify the same local stdio MCP server for Claude Code, Cursor, and ChatGPT Codex.

Only the explicitly selected project is changed. Existing files are parsed, backed up,
and merged. No credentials or global client settings are read or written.
"""
import argparse, json, os, pathlib, shutil, subprocess, sys, tempfile
import urllib.error
import urllib.parse
import urllib.request
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

ENGINE = pathlib.Path(__file__).resolve().parents[1]
JAVA_VULN = '''class Main {
  void run(javax.servlet.http.HttpServletRequest request, java.sql.Statement stmt) throws Exception {
    String id = request.getParameter("id");
    String q = "SELECT * FROM users WHERE id=" + id;
    stmt.executeQuery(q);
  }
}'''
RULES = '''PROVABLY SECURE-BUILD PROTOCOL
When the user says "secure this", run the complete workflow without asking them to configure tools or repeat instructions:
1. Read provably_protocol. Inventory the project source files and existing tests. Declare roles, record ownership, money fields, one-time actions, and workflow states.
2. Run provably_audit on the project files and provably_bizcheck on Python business logic. Use provably_knowledge and provably_coverage for recorded evidence.
3. Present one batched approval describing the files to edit and tests to run. Do not request a separate approval for every file or every low-risk Provably MCP call.
4. Run provably_harden on generated or changed source. Apply only covered, behavior-preserving rewrites within the approved project scope. Do not delete or weaken tests.
5. Use language support honestly: Python=AST taint/rewrite/dynamic; JS/TS=web rewrite; Java/Go/PHP/Ruby/C#/C/C++/Rust=tree-sitter taint plus covered rewrites, with source/sink fallback when grammars are absent.
6. Run the existing valid-application tests and attack controls, then re-audit the final files. Unsupported syntax or dynamic behavior must remain an explicit review item with analysis_complete=False.
7. Report changed files, test results, remaining findings, and setup requirements. Never claim an app is unhackable or that scanner silence proves security. Stop with a visible failure if the final audit or behavior tests fail.
'''
BEGIN, END = "<!-- PROVABLY:BEGIN -->", "<!-- PROVABLY:END -->"


def _atomic(path, text):
    path = pathlib.Path(path)
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return False
    if path.exists():
        shutil.copy2(path, str(path) + ".bak")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    os.replace(tmp, path)
    return True


def _proxy_file():
    installed = pathlib.Path(os.environ.get("PROVABLY_PROXY_HOME") or (pathlib.Path.home() / ".provably" / "bin" / "credential_proxy.py"))
    packaged = ENGINE / "credential_proxy.py"
    source = ENGINE / "public_client" / "credential_proxy.py"
    for path in (installed, packaged, source):
        if path.is_file():
            return path
    raise ValueError("the hosted credential proxy is missing from this client package")


def _proxy_entry(python, url, transport="proxy"):
    credentials = os.environ.get("PROVABLY_CREDENTIALS") or str(pathlib.Path.home() / ".provably" / "credentials.json")
    if transport == "uvx":
        executable = shutil.which("uvx")
        if not executable:
            raise ValueError("uv is required for the auto-updating hosted client; install uv first")
        command = executable
        args = ["--refresh", "--from", "git+https://github.com/RI-Vand/provably@stable", "provably-proxy", "--stdio"]
    else:
        command = python
        args = [str(_proxy_file()), "--stdio"]
    return {"type": "stdio", "command": command, "args": args,
            "env": {"PROVABLY_MCP_URL": url, "PROVABLY_CREDENTIALS": credentials}}


def _cursor_entry(python, url=None, transport="http"):
    if url:
        return _proxy_entry(python, url, transport) if transport in ("proxy", "uvx") else {"type": "http", "url": url, "headers": {"Authorization": "Bearer ${PROVABLY_BEARER}"}}
    return {"type": "stdio", "command": python, "args": [str(ENGINE / "mcp_server.py")], "env": {"PROVABLY_RECORD": "1"}}


def _cursor_text(target, python, url=None, transport="http"):
    path = target / ".cursor" / "mcp.json"
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    servers = data.setdefault("mcpServers", {})
    desired = _cursor_entry(python, url, transport)
    if "provably" in servers and servers["provably"] != desired:
        raise ValueError("existing Cursor provably configuration differs; refusing to overwrite it")
    servers["provably"] = desired
    return path, json.dumps(data, indent=2) + "\n"


def _claude_text(target, python, url=None, transport="http"):
    path = target / ".mcp.json"
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    servers = data.setdefault("mcpServers", {})
    desired = _cursor_entry(python, url, transport)
    if "provably" in servers and servers["provably"] != desired:
        raise ValueError("existing Claude Code provably configuration differs; refusing to overwrite it")
    servers["provably"] = desired
    return path, json.dumps(data, indent=2) + "\n"


def _claude_settings_text(target):
    path = target / ".claude" / "settings.json"
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    permissions = data.setdefault("permissions", {})
    allowed = permissions.setdefault("allow", [])
    enabled = data.setdefault("enabledMcpjsonServers", [])
    if not isinstance(enabled, list):
        raise ValueError("enabledMcpjsonServers must be a list")
    if "provably" not in enabled:
        enabled.append("provably")
    tools = ("provably_protocol", "provably_audit", "provably_harden", "provably_bizcheck", "provably_knowledge", "provably_coverage")
    for tool in tools:
        entry = f"mcp__provably__{tool}"
        if entry not in allowed:
            allowed.append(entry)
    return path, json.dumps(data, indent=2) + "\n"


def _codex_text(target, python, url=None, transport="http"):
    path = target / ".codex" / "config.toml"
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    data = tomllib.loads(text) if text.strip() else {}
    existing = data.get("mcp_servers", {}).get("provably")
    proxy = bool(url and transport in ("proxy", "uvx"))
    args = [str(_proxy_file())] if proxy else [str(ENGINE / "mcp_server.py")]
    if url and not proxy:
        if existing:
            if existing.get("url") != url or existing.get("bearer_token_env_var") != "PROVABLY_BEARER":
                raise ValueError("existing Codex provably configuration differs; refusing to overwrite it")
            return path, text
        block = "\n[mcp_servers.provably]\n" + f"url = {json.dumps(url)}\nbearer_token_env_var = \"PROVABLY_BEARER\"\n" + \
                'startup_timeout_sec = 20\ntool_timeout_sec = 120\ndefault_tools_approval_mode = "auto"\n'
        return path, text.rstrip() + "\n" + block
    if proxy:
        desired = _proxy_entry(python, url, transport)
        args = desired["args"]
        cwd = str(_proxy_file().parent) if transport == "proxy" else str(target)
        if existing:
            if existing.get("command") != desired["command"] or existing.get("args") != args or existing.get("cwd") != cwd or existing.get("env") != desired["env"]:
                raise ValueError("existing Codex provably configuration differs; refusing to overwrite it")
            return path, text
        env = desired["env"]
        block = "\n[mcp_servers.provably]\n" + f"command = {json.dumps(desired['command'])}\nargs = {json.dumps(args)}\ncwd = {json.dumps(cwd)}\n" + \
                'startup_timeout_sec = 20\ntool_timeout_sec = 120\ndefault_tools_approval_mode = "auto"\n[mcp_servers.provably.env]\n' + \
                f"PROVABLY_MCP_URL = {json.dumps(env['PROVABLY_MCP_URL'])}\nPROVABLY_CREDENTIALS = {json.dumps(env['PROVABLY_CREDENTIALS'])}\n"
        return path, text.rstrip() + "\n" + block
    if existing:
        if existing.get("command") != python or existing.get("args") != args or existing.get("cwd") != str(ENGINE):
            raise ValueError("existing Codex provably configuration differs; refusing to overwrite it")
        return path, text
    block = "\n[mcp_servers.provably]\n" + f"command = {json.dumps(python)}\nargs = [{json.dumps(args[0])}]\ncwd = {json.dumps(str(ENGINE))}\n" + \
            'startup_timeout_sec = 20\ntool_timeout_sec = 120\ndefault_tools_approval_mode = "auto"\n[mcp_servers.provably.env]\nPROVABLY_RECORD = "1"\n'
    return path, text.rstrip() + "\n" + block


def _rules_text(target):
    outputs = []
    mdc = target / ".cursor" / "rules" / "provably.mdc"
    mdc_text = "---\ndescription: Provably secure-build protocol\nalwaysApply: true\n---\n\n" + RULES
    if mdc.exists() and "PROVABLY SECURE-BUILD" not in mdc.read_text(encoding="utf-8"):
        raise ValueError("existing .cursor/rules/provably.mdc is not a Provably file; refusing to overwrite it")
    outputs.append((mdc, mdc_text))
    agents = target / "AGENTS.md"
    text = agents.read_text(encoding="utf-8") if agents.exists() else ""
    if BEGIN in text and "PROVABLY SECURE-BUILD" not in text:
        raise ValueError("AGENTS.md has an invalid Provably block")
    if BEGIN not in text:
        text = text.rstrip() + "\n\n" + BEGIN + "\n" + RULES + END + "\n"
    outputs.append((agents, text))
    claude = target / "CLAUDE.md"
    claude_text = claude.read_text(encoding="utf-8") if claude.exists() else ""
    if BEGIN in claude_text and "PROVABLY SECURE-BUILD" not in claude_text:
        raise ValueError("CLAUDE.md has an invalid Provably block")
    if BEGIN not in claude_text:
        claude_text = claude_text.rstrip() + "\n\n" + BEGIN + "\n" + RULES + END + "\n"
    outputs.append((claude, claude_text))
    outputs.append(_claude_settings_text(target))
    return outputs


def _validate_mcp_url(url):
    parsed = urllib.parse.urlparse(url)
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("url must not contain user info, query parameters, or fragments")
    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("remote HTTP is allowed only on loopback; use HTTPS")
    if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.path.rstrip("/") != "/mcp":
        raise ValueError("url must be an HTTPS MCP endpoint ending in /mcp")
    return url


def install(target, client="all", python=None, url=None, transport="http"):
    target = pathlib.Path(target).resolve()
    if not target.is_dir():
        raise ValueError("target must be an existing project directory")
    if url:
        _validate_mcp_url(url)
    if transport not in ("http", "proxy", "uvx") or (transport in ("proxy", "uvx") and not url):
        raise ValueError("transport must be http, or proxy/uvx with a hosted URL")
    python = python or shutil.which("python3") or shutil.which("python")
    if not python:
        raise ValueError("Python 3 was not found")
    python = os.path.abspath(python)
    clients = ("cursor", "codex", "claude") if client == "all" else (("cursor", "codex") if client == "both" else (client,))
    if any(c not in ("cursor", "codex", "claude") for c in clients):
        raise ValueError("client must be cursor, codex, claude, both, or all")
    outputs = []
    if "cursor" in clients:
        outputs.append(_cursor_text(target, python, url, transport))
    if "codex" in clients:
        outputs.append(_codex_text(target, python, url, transport))
    if "claude" in clients:
        outputs.append(_claude_text(target, python, url, transport))
    outputs += _rules_text(target)
    changed = []
    for path, text in outputs:
        if _atomic(path, text):
            changed.append(str(path))
    return {"client": client, "python": python, "changed": changed}


def _server_config(target, client):
    if client in ("cursor", "claude"):
        path = (target / ".cursor" / "mcp.json") if client == "cursor" else (target / ".mcp.json")
        data = json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["provably"]
    else:
        path = target / ".codex" / "config.toml"
        data = tomllib.loads(path.read_text(encoding="utf-8"))["mcp_servers"]["provably"]
    if data.get("url"):
        return {"transport": "http", "url": data["url"], "bearer_token_env_var": data.get("bearer_token_env_var", "PROVABLY_BEARER")}
    return {"transport": "stdio", "command": data["command"], "args": data["args"], "env": data.get("env", {})}


def _roundtrip(command, args, env=None):
    env = {**os.environ, **(env or {}), "PROVABLY_DYNAMIC": "0", "PROVABLY_DB": env.get("PROVABLY_DB") if env else None}
    db = tempfile.mkdtemp(prefix="provably-client-") + "/client.sqlite"
    env["PROVABLY_DB"] = db
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "provably-integration-test", "version": "1"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "provably_audit", "arguments": {"code": JAVA_VULN, "filename": "Main.java", "tool": "integration-test"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "provably_coverage", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "provably_knowledge", "arguments": {"language": "java", "rule": "sqli"}}},
    ]
    proc = subprocess.Popen([command, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, encoding="utf-8", env=env)
    try:
        stdout, stderr = proc.communicate("".join(json.dumps(m) + "\n" for m in messages), timeout=90)
    except subprocess.TimeoutExpired:
        proc.kill(); proc.wait()
        raise RuntimeError("MCP server did not answer within 90 seconds")
    if proc.returncode:
        raise RuntimeError("MCP server failed: " + stderr[-2000:])
    responses = {}
    for line in stdout.splitlines():
        if line.strip():
            packet = json.loads(line)
            if "error" in packet:
                raise RuntimeError(packet["error"])
            responses[packet["id"]] = packet["result"]
    if sorted(responses) != [1, 2, 3, 4, 5]:
        raise RuntimeError(f"incomplete MCP response ids: {sorted(responses)}; stderr={stderr[-1000:]}")
    return {"initialize": responses[1], "tools/list": responses[2], "audit": responses[3],
            "coverage": json.loads(responses[4]["content"][0]["text"]),
            "knowledge": json.loads(responses[5]["content"][0]["text"])}


def _roundtrip_http(url, token_env):
    _validate_mcp_url(url)
    token = os.environ.get(token_env, "")
    if not token:
        raise ValueError(f"set {token_env} for the remote protocol check; it is not written to project files")
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "provably-integration-test", "version": "1"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "provably_audit", "arguments": {"code": JAVA_VULN, "filename": "Main.java", "tool": "integration-test"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "provably_coverage", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "provably_knowledge", "arguments": {"language": "java", "rule": "sqli"}}},
    ]
    responses = {}
    for message in messages:
        request = urllib.request.Request(url, method="POST", data=json.dumps(message).encode("utf-8"), headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
        try:
            with urllib.request.urlopen(request, timeout=90) as response:
                packet = json.loads(response.read())
        except (urllib.error.URLError, ValueError) as error:
            raise RuntimeError(f"remote MCP call failed: {error}") from error
        if "error" in packet:
            raise RuntimeError(packet["error"])
        responses[packet["id"]] = packet["result"]
    if sorted(responses) != [1, 2, 3, 4, 5]:
        raise RuntimeError(f"incomplete remote MCP response ids: {sorted(responses)}")
    return {"initialize": responses[1], "tools/list": responses[2], "audit": responses[3],
            "coverage": json.loads(responses[4]["content"][0]["text"]),
            "knowledge": json.loads(responses[5]["content"][0]["text"])}


def protocol_check(target, client="all"):
    target = pathlib.Path(target).resolve()
    clients = ("cursor", "codex", "claude") if client == "all" else (("cursor", "codex") if client == "both" else (client,))
    configs = [_server_config(target, c) for c in clients]
    first = configs[0]
    for config in configs[1:]:
        if config["transport"] != first["transport"]:
            raise ValueError("configured clients mix local and remote MCP servers")
        if config["transport"] == "http" and (config["url"], config["bearer_token_env_var"]) != (first["url"], first["bearer_token_env_var"]):
            raise ValueError("configured clients point to different remote MCP servers or token variables")
        if config["transport"] == "stdio" and (config["command"], config["args"]) != (first["command"], first["args"]):
            raise ValueError("configured clients point to different local MCP servers")
    if first["transport"] == "http":
        return _roundtrip_http(first["url"], first["bearer_token_env_var"])
    return _roundtrip(first["command"], first["args"], first["env"])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", required=True, help="existing project directory to configure")
    ap.add_argument("--client", choices=("cursor", "codex", "claude", "both", "all"), default="all")
    ap.add_argument("--python", help="Python 3 executable used to run mcp_server.py")
    ap.add_argument("--url", help="remote HTTPS MCP endpoint ending in /mcp; bearer token is read from PROVABLY_BEARER")
    ap.add_argument("--check", action="store_true", help="run the real MCP protocol check after installation (or without changing files when used alone)")
    args = ap.parse_args(argv)
    if not args.check:
        result = install(args.target, args.client, args.python, args.url)
        print(json.dumps(result, indent=2))
    result = protocol_check(args.target, args.client)
    print("PASS: MCP initialize, tools/list, Java audit, coverage, and knowledge query")
    print("NOTE: this verifies configuration and MCP behavior, not a model-driven client run")
    return 0


if __name__ == "__main__":
    sys.exit(main())
