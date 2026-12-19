#!/usr/bin/env python3
"""Pause computer tools for a private browser approval."""

import argparse
import json
import os
import select
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from .state import locked, read_state, save_state

STATUS = "handoff_status"
PERMISSIONS = "mac_permissions"
PERMISSION_PANES = {
    "accessibility": ("Accessibility", "Accessibility", "click and type in Mac apps"),
    "screen_recording": ("ScreenCapture", "Screen & System Audio Recording", "take screenshots"),
    "automation": ("Automation", "Automation", "send Apple Events to the target app"),
    "files_and_folders": ("FilesAndFolders", "Files & Folders", "read the specific protected folder"),
}
BACKEND_TIMEOUT = 30
MAX_BACKEND_FRAME = 16 * 1024 * 1024
RELAY_TOOLS = [
    {
        "name": PERMISSIONS,
        "description": (
            "Explain which macOS permission is needed and optionally open its "
            "Privacy & Security pane on the Mac. Only the user can approve access."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "permission": {"type": "string", "enum": list(PERMISSION_PANES)},
                "open_settings": {"type": "boolean", "default": False},
            },
            "required": ["permission"],
            "additionalProperties": False,
        },
    },
    {
        "name": "handoff_browser",
        "description": (
            "Pause local computer use and give the operator a private browser link for "
            "one focused secure field in an enrolled Mac app. Focus the password field "
            "before calling. Never ask for the password in chat. Wait for operator approval, "
            "then check handoff_status. If macOS reports a write, verify the field appears populated before submitting."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"bundle": {"type": "string", "description": "Enrolled macOS app bundle ID."}},
            "required": ["bundle"],
            "additionalProperties": False,
        },
    },
    {
        "name": STATUS,
        "description": "Check whether the operator finished the handoff and returned control.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True},
    },
]


def instructions(state: dict[str, str]) -> str:
    return state.get("outcome") or (
        f"Computer tools are paused. Open {state['origin']}/approve/{state['id']} "
        f"to review the {state['app']} prompt and fill the verified field. "
        "The link expires after two minutes. Return to Claude after submitting."
    )


def begin_browser(path: Path, bundle: object) -> dict[str, Any]:
    from .approvals import readiness, settings

    try:
        config = settings()
    except (OSError, ValueError, TypeError, KeyError):
        return text_result("The operator must configure the browser approval service first.", error=True)
    if not isinstance(bundle, str) or bundle not in config.apps:
        return text_result("The Mac app must be enrolled before requesting browser approval.", error=True)
    status = readiness(config.port)
    if status != "ready":
        return text_result({
            "accessibility": (
                "Browser handoff blocked. The approval service’s Mac helper lacks Accessibility permission. "
                "Ask the operator to approve the requesting app in System Settings → Privacy & Security "
                "→ Accessibility. Use mac_permissions to open the pane if needed. Retry handoff_browser "
                "after the operator confirms, and wait if the check still fails."
            ),
            "helper": "Browser handoff blocked. Install AppPrompt and check access in the approval service’s launch context.",
            "service": "Browser handoff blocked. The Mac approval service is not reachable on its configured local port.",
        }[status], error=True)
    state = {
        "id": uuid4().hex,
        "app": config.apps[bundle].name,
        "bundle": bundle,
        "origin": config.origin,
        "expires": str(int(time.time()) + 120),
    }
    save_state(path, state)
    return text_result(instructions(state))


def text_result(message: str, *, error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": message}], "isError": error}



def permission_help(arguments: dict[str, Any]) -> dict[str, Any]:
    permission = arguments.get("permission")
    open_settings = arguments.get("open_settings", False)
    if not isinstance(permission, str) or permission not in PERMISSION_PANES or type(open_settings) is not bool:
        return text_result("Select a supported macOS permission.", error=True)
    pane, label, purpose = PERMISSION_PANES[permission]
    guidance = (
        f"On the Mac, open System Settings → Privacy & Security → {label} "
        f"and approve the requesting app so it can {purpose}. "
        "Then retry from the same agent session or relaunch the requesting app if macOS asks. "
        "This tool cannot verify or grant consent."
    )
    if open_settings:
        url = f"x-apple.systempreferences:com.apple.preference.security?Privacy_{pane}"
        opened = subprocess.run(["/usr/bin/open", url], capture_output=True, check=False)
        if opened.returncode:
            return text_result(f"Could not open System Settings. {guidance}", error=True)
        return text_result(f"Requested the {label} pane on the Mac. {guidance}")
    return text_result(guidance)


def reply(message: dict[str, Any]) -> None:
    print(json.dumps(message), flush=True)


def proxy(child: subprocess.Popen[bytes]) -> None:
    assert child.stdin is not None and child.stdout is not None
    input_fd, output_fd = child.stdin.fileno(), child.stdout.fileno()
    os.set_blocking(input_fd, False)
    os.set_blocking(output_fd, False)
    pending = bytearray()

    def wait_for(deadline: float, *, reading: bool) -> None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Computer MCP backend timed out.")
        readable, writable, _ = select.select(
            [output_fd] if reading else [], [] if reading else [input_fd], [], remaining,
        )
        if not readable and not writable:
            raise TimeoutError("Computer MCP backend timed out.")

    def exchange(request: dict[str, Any]) -> dict[str, Any]:
        deadline = time.monotonic() + BACKEND_TIMEOUT
        try:
            content = memoryview((json.dumps(request) + "\n").encode())
            while content:
                wait_for(deadline, reading=False)
                content = content[os.write(input_fd, content):]
            if "id" not in request:
                return {}
            while True:
                end = pending.find(b"\n")
                if end < 0:
                    wait_for(deadline, reading=True)
                    chunk = os.read(output_fd, 65536)
                    if not chunk:
                        raise RuntimeError("Computer MCP backend disconnected.")
                    pending.extend(chunk)
                    if len(pending) > MAX_BACKEND_FRAME:
                        raise RuntimeError("Computer MCP backend response exceeded the size limit.")
                    continue
                message = json.loads(pending[:end])
                del pending[:end + 1]
                if not isinstance(message, dict):
                    raise TypeError("Invalid computer MCP backend response.")
                if "method" not in message and message.get("id") == request["id"]:
                    return message
                if "id" in message:
                    raise RuntimeError("Unexpected request or response from computer MCP backend.")
                if message.get("method") == "notifications/tools/list_changed":
                    reply(message)
        except (OSError, TypeError, ValueError, RuntimeError):
            # End the in-flight operation before the caller can release the handoff lock.
            child.kill()
            child.wait()
            raise RuntimeError("Computer MCP backend failed. Restart the MCP session.") from None

    for line in sys.stdin:
        try:
            request = json.loads(line)
        except ValueError:
            reply({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON."}})
            continue
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            reply({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request."}})
            continue
        method = request.get("method")
        if "id" not in request:
            if method == "notifications/initialized":
                exchange(request)
            continue
        response: dict[str, Any] = {"jsonrpc": "2.0", "id": request["id"]}
        if method in {"initialize", "ping", "tools/list"}:
            response = exchange(request)
            if method == "initialize" and "result" in response:
                result = response["result"]
                result["instructions"] = (
                    "Use the local computer tool for ordinary app interaction. If macOS permission "
                    "is missing, call mac_permissions to explain how the user can enable it. "
                    "Use handoff_browser for private password entry in an enrolled app. "
                    "If readiness is blocked, report the required permission, wait for user confirmation, "
                    "and retry the readiness check. Use the browser handoff only once it passes. "
                    "Before the handoff, capture only screen contents safe to share. Give the operator "
                    "the approval link and wait. Never request secrets in chat, clear an interrupted "
                    "handoff, or use alternative screen or input tools during the handoff. "
                    "Check handoff_status before resuming."
                )
            if method == "tools/list" and "result" in response:
                response["result"]["tools"].extend(RELAY_TOOLS)
        elif method == "tools/call":
            params = request.get("params", {})
            arguments = params.get("arguments", {}) if isinstance(params, dict) else None
            if not isinstance(arguments, dict):
                response["error"] = {"code": -32602, "message": "Expected tool arguments as an object."}
                reply(response)
                continue
            with locked() as path:
                state = read_state(path)
                if state and not state.get("outcome") and int(state["expires"]) <= time.time():
                    state["outcome"] = "Expired. The approval service no longer accepts this request."
                    save_state(path, state)
                active = state and (not state.get("outcome") or state.get("needs_review"))
                name = params.get("name")
                if name == STATUS:
                    result = text_result(instructions(state) if state else "Ready. No handoff is active.")
                elif name == "handoff_browser":
                    result = (
                        text_result(instructions(state), error=bool(state.get("needs_review")))
                        if active else begin_browser(path, arguments.get("bundle"))
                    )
                elif active:
                    result = text_result("Computer tools are paused for the operator handoff.", error=True)
                elif name == PERMISSIONS:
                    result = permission_help(arguments)
                else:
                    reply(exchange(request))
                    continue
                response["result"] = result
        else:
            response["error"] = {"code": -32601, "message": "Method not supported."}
        reply(response)


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", nargs=argparse.REMAINDER, help="Trusted Computer Use MCP executable and arguments.")
    args = parser.parse_args()
    if not args.backend:
        parser.error("Provide the trusted Computer Use MCP command.")
    child = subprocess.Popen(args.backend, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        proxy(child)
    except RuntimeError as error:
        print(str(error), file=sys.stderr)
        return 1
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
