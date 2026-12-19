"""HTTPS reverse-proxied browser approval for a focused Mac password field."""

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from base64 import b64decode
from binascii import Error as Base64Error
from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest
from html import escape
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .state import DIRECTORY, locked, read_state, save_state

CONFIG = DIRECTORY / "browser.json"
HELPER = DIRECTORY / "AppPrompt"
REQUEST_PATH = re.compile(r"/approve/([a-f0-9]{32})")
MAX_BODY = 8192
PRIVATE_NETWORKS = tuple(IPv4Network(prefix) for prefix in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
))


@dataclass(frozen=True)
class App:
    name: str
    requirement: str


@dataclass(frozen=True)
class Settings:
    origin: str
    authorization_hash: str
    apps: dict[str, App]
    port: int = 8769


def approval_origin(origin: str) -> str:
    parsed = urlsplit(origin)
    address = IPv4Address(parsed.hostname or "")
    if not any(address in network for network in PRIVATE_NETWORKS) or origin != f"https://{address}:8443":
        raise ValueError("Use https://<Mac’s private ZeroTier IPv4 address>:8443 as the approval origin.")
    return origin


def settings() -> Settings:
    document = read_state(CONFIG)
    if document is None:
        raise ValueError("Configure the approval service first.")
    port = document.get("port", 8769)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid local service port.")
    return Settings(approval_origin(document["origin"]), document["authorization_hash"], {
        bundle: App(**app) for bundle, app in document["apps"].items()
    }, port)


def readiness(port: int) -> str:
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request("GET", "/ready")
        response = connection.getresponse()
        state = response.read(100).decode("ascii")
        if (response.status, state) in {(200, "ready"), (503, "accessibility"), (503, "helper")}:
            return state
    except (OSError, HTTPException, UnicodeError):
        pass
    finally:
        connection.close()
    return "service"


def native_readiness() -> str:
    try:
        check = subprocess.run(
            [str(HELPER), "check-access"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=3, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "helper"
    return {0: "ready", 2: "accessibility"}.get(check.returncode, "helper")


def native(action: str, bundle: str, requirement: str, payload: dict[str, Any] | None = None) -> Any:
    result = subprocess.run(
        [str(HELPER), action, bundle, requirement],
        input=json.dumps(payload) if payload is not None else "",
        encoding="utf-8",
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=8,
        check=True,
    )
    return json.loads(result.stdout) if action == "inspect" else None


@dataclass(frozen=True)
class Preview:
    request: str
    token: str
    target: dict[str, Any]


class ApprovalServer(ThreadingHTTPServer):
    def __init__(self, port: int, config: Settings):
        self.config = config
        self.preview: Preview | None = None
        super().__init__(("127.0.0.1", port), ApprovalPage)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(10)
        return connection, address


class ApprovalPage(BaseHTTPRequestHandler):
    server: ApprovalServer

    def log_message(self, *_: object) -> None:
        pass

    def page(self, code: int, message: str, *, challenge: bool = False) -> None:
        html = (
            '<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>Mac app approval</title><main><h1>Mac app approval</h1>'
            f'{message}</main></html>'
        ).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        if challenge:
            self.send_header("WWW-Authenticate", 'Basic realm="Private Mac approval", charset="UTF-8"')
        self.end_headers()
        self.wfile.write(html)

    def authorized_request(self) -> str | None:
        match = REQUEST_PATH.fullmatch(self.path)
        if not match or self.headers.get("Host") != urlsplit(self.server.config.origin).netloc:
            self.page(404, "<p>Approval page unavailable.</p>")
            return None
        scheme, _, value = self.headers.get("Authorization", "").partition(" ")
        try:
            raw = b64decode(value, validate=True) if scheme.lower() == "basic" else b""
        except Base64Error:
            raw = b""
        if not compare_digest(sha256(raw).hexdigest(), self.server.config.authorization_hash):
            self.page(401, "<p>Sign in with your Mac approval credential.</p>", challenge=True)
            return None
        return match[1]

    def approval(self, path: Path, request: str) -> tuple[dict[str, str], App] | None:
        state = read_state(path)
        if (
            not state
            or state.get("id") != request
            or state.get("outcome")
        ):
            self.page(410, "<p>This request is no longer active. Return to Claude.</p>")
            return None
        if int(state["expires"]) <= time.time():
            save_state(path, {**state, "outcome": "Expired. No credential was sent."})
            self.page(410, "<p>This request expired. Ask Claude for a fresh link.</p>")
            return None
        app = self.server.config.apps.get(state["bundle"])
        if not app:
            self.page(409, "<p>This application is no longer enrolled.</p>")
            return None
        return state, app

    def do_GET(self) -> None:
        if self.path == "/ready" and self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}":
            state = native_readiness()
            self.send_response(200 if state == "ready" else 503)
            self.send_header("Content-Type", "text/plain; charset=ascii")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(state)))
            self.end_headers()
            self.wfile.write(state.encode("ascii"))
            return
        request = self.authorized_request()
        if not request:
            return
        with locked() as path:
            approval = self.approval(path, request)
            if not approval:
                return
            state, app = approval
            try:
                target = native("inspect", state["bundle"], app.requirement)
            except (OSError, subprocess.SubprocessError, ValueError):
                access = native_readiness()
                message = {
                    "accessibility": "Approve Accessibility on the Mac, then reopen this link or ask Claude for a new one.",
                    "helper": "The Mac helper is unavailable. Return to Claude and ask it to check the service.",
                    "ready": "The Mac could not verify a writable password field in the enrolled app.",
                }[access]
                self.page(409 if access == "ready" else 503, f"<p>{message} No password was requested.</p>")
                return
            token = secrets.token_urlsafe(32)
            self.server.preview = Preview(request, token, target)
            self.page(200, (
                f'<p>Fill one secure field in <strong>{escape(app.name)}</strong>'
                f' ({escape(state["bundle"])}).</p>'
                f'<p>Window: {escape(target["window"] or "Untitled")}</p>'
                '<form method="post" autocomplete="off">'
                f'<input type="hidden" name="token" value="{token}">'
                '<label>App password or passcode <input type="password" name="password" maxlength="1024" required></label> '
                '<button type="submit" name="decision" value="fill">Fill field and return to Claude</button> '
                '<button type="submit" name="decision" value="cancel" formnovalidate>Cancel</button>'
                '</form>'
            ))

    def do_POST(self) -> None:
        request = self.authorized_request()
        if not request:
            return
        if self.headers.get("Origin") != self.server.config.origin:
            self.page(403, "<p>Open the original approval page before submitting.</p>")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_BODY or self.headers.get_content_type() != "application/x-www-form-urlencoded":
                raise ValueError
            fields = parse_qs(
                self.rfile.read(length).decode("ascii"), max_num_fields=3,
                strict_parsing=True, keep_blank_values=True, errors="strict",
            )
            token, = fields["token"]
            password, = fields["password"]
            decision, = fields["decision"]
        except (ValueError, KeyError, UnicodeError, TimeoutError):
            self.page(400, "<p>Invalid approval submission.</p>")
            return
        with locked() as path:
            approval = self.approval(path, request)
            if not approval:
                return
            state, app = approval
            preview = self.server.preview
            if not preview or preview.request != request or token != preview.token:
                self.page(409, "<p>Refresh the original approval page and try again.</p>")
                return
            if decision == "cancel":
                outcome = "Cancelled. No credential was sent."
            elif decision == "fill" and 0 < len(password) <= 1024:
                # Consume before the write so an interruption cannot replay a credential.
                self.server.preview = None
                save_state(path, {
                    **state, "outcome": "Delivery interrupted. Operator review is required before resuming.",
                    "needs_review": "yes",
                })
                try:
                    native("fill", state["bundle"], app.requirement, {"target": preview.target, "password": password})
                    outcome = (
                        "macOS reported a successful write. Check that the field appears populated "
                        "before submitting the form. Stop if it is empty or cannot be checked safely."
                    )
                except subprocess.CalledProcessError as error:
                    if error.returncode != 2:
                        self.page(409, "<p>The fill could not be confirmed. Operator review is required.</p>")
                        return
                    outcome = "No value was written. The prompt may have changed. Check the app before retrying."
                except (OSError, subprocess.SubprocessError):
                    self.page(409, "<p>The fill could not be confirmed. Operator review is required.</p>")
                    return
            else:
                self.page(400, "<p>Invalid approval submission.</p>")
                return
            self.server.preview = None
            save_state(path, {**state, "outcome": outcome})
            self.page(200, f"<p>{escape(outcome)}</p><p>Return to Claude.</p>")


def main() -> None:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("configure")
    setup.add_argument("origin")
    setup.add_argument("bundle")
    setup.add_argument("app")
    setup.add_argument("requirement", help="Operator-verified macOS designated code signing requirement.")
    probe = commands.add_parser("probe", help="Check a focused app field without reading or writing its value.")
    probe.add_argument("bundle")
    probe.add_argument("requirement", help="Operator-verified macOS designated code signing requirement.")
    commands.add_parser("serve")
    commands.add_parser("compile-helper")
    commands.add_parser("caddy-config")
    commands.add_parser("reset-interrupted")
    args = parser.parse_args()
    if args.command == "probe":
        try:
            native("inspect", args.bundle, args.requirement)
        except (OSError, subprocess.SubprocessError, ValueError):
            message = {
                "accessibility": "Approve Accessibility for AppPrompt and retry.",
                "helper": "Install the native helper with relay-mac compile-helper.",
                "ready": "No eligible focused secure field. Check the app signature, focus, and field support.",
            }[native_readiness()]
            parser.exit(1, message + "\n")
        print("Accessibility reports a writable secure field. No value was read or written. Write behavior is untested.")
    elif args.command == "compile-helper":
        with locked():
            source = Path(__file__).with_name("AppPrompt.swift")
            with tempfile.TemporaryDirectory(dir=DIRECTORY) as work:
                binary = Path(work) / HELPER.name
                subprocess.run(["/usr/bin/swiftc", str(source), "-o", str(binary)], check=True)
                binary.replace(HELPER)
        print(HELPER)
    elif args.command == "caddy-config":
        print(Path(__file__).with_name("Caddyfile.zerotier"))
    elif args.command == "reset-interrupted":
        if not sys.stdin.isatty():
            parser.error("Run recovery in the operator’s terminal.")
        with locked() as path:
            state = read_state(path)
            if not state or not state.get("needs_review"):
                parser.error("There is no interrupted approval to reset.")
            request = state["id"]
        if input("Dismiss the app prompt, then type RESET to unpause computer tools: ") == "RESET":
            with locked() as path:
                state = read_state(path)
                if state and state["id"] == request and state.get("needs_review"):
                    path.unlink()
    elif args.command == "configure":
        try:
            origin = approval_origin(args.origin)
        except ValueError:
            parser.error("Use https://<Mac’s private ZeroTier IPv4 address>:8443 as the approval origin.")
        with locked():
            document = read_state(CONFIG)
            password = None
            if document is None:
                password = secrets.token_urlsafe(24)
                document = {
                    "origin": origin,
                    "authorization_hash": sha256(f"operator:{password}".encode()).hexdigest(),
                    "apps": {},
                }
            elif document["origin"] != origin:
                parser.error("Use the origin already configured for this Mac.")
            document["apps"][args.bundle] = {"name": args.app, "requirement": args.requirement}
            save_state(CONFIG, document)
        if password:
            print(f"Save this browser credential in the operator’s password manager.\nUsername: operator\nPassword: {password}")
    else:
        config = settings()
        with ApprovalServer(config.port, config) as service:
            print(f"Private approval origin: {config.origin}. Local upstream: 127.0.0.1:{config.port}.", flush=True)
            service.serve_forever()


if __name__ == "__main__":
    main()
