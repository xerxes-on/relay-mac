import json
import re
import subprocess
import sys
import time
import unittest
from base64 import b64encode
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from http.client import HTTPConnection
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from urllib.parse import urlencode

from relay_mac import approvals, state
from tests.backend import BACKEND


class BrowserApprovalTest(unittest.TestCase):
    def test_browser_and_mcp_share_one_authorized_request(self):
        credential = b"operator:dummy-browser-credential"
        origin = "https://192.168.191.20:8443"
        bundle = "test.fixture"
        config = approvals.Settings(origin, sha256(credential).hexdigest(), {
            bundle: approvals.App("Test App", 'identifier "test.fixture"')
        })
        target = {"pid": 123, "window": "<prompt>", "field": "password", "position": [12, 34]}
        captured = []
        fail_after_attempt = False

        def fake_native(action, app_bundle, requirement, payload=None):
            self.assertEqual(app_bundle, bundle)
            self.assertEqual(requirement, config.apps[bundle].requirement)
            if action == "inspect":
                if readiness.return_value != "ready":
                    raise subprocess.CalledProcessError(2, "AppPrompt")
                return deepcopy(target)
            if target != payload["target"]:
                raise subprocess.CalledProcessError(2, "AppPrompt")
            if fail_after_attempt:
                raise subprocess.CalledProcessError(3, "AppPrompt")
            captured.append(payload)

        with TemporaryDirectory() as home:
            directory = Path(home) / "Library/Application Support/Relay Mac"
            directory.mkdir(mode=0o700, parents=True)
            (directory / "browser.json").write_text(json.dumps({
                "origin": config.origin, "authorization_hash": config.authorization_hash,
                "apps": {bundle: vars(config.apps[bundle])},
            }))
            with (
                patch.object(state, "DIRECTORY", directory),
                patch.object(approvals, "native", side_effect=fake_native),
                patch.object(approvals, "native_readiness", return_value="accessibility") as readiness,
                approvals.ApprovalServer(0, config) as server,
                subprocess.Popen(
                    [sys.executable, "-m", "relay_mac.relay", sys.executable, "-c", BACKEND],
                    env={"HOME": home, "PYTHONDONTWRITEBYTECODE": "1"},
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                ) as child,
            ):
                config_path = directory / "browser.json"
                document = json.loads(config_path.read_text())
                document["port"] = server.server_port
                config_path.write_text(json.dumps(document))
                thread = Thread(target=server.serve_forever, daemon=True)
                thread.start()

                def tool(name, **arguments):
                    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": name, "arguments": arguments}}
                    child.stdin.write(json.dumps(message) + "\n")
                    child.stdin.flush()
                    return json.loads(child.stdout.readline())["result"]

                def start():
                    result = tool("handoff_browser", bundle=bundle)["content"][0]["text"]
                    return re.search(r"/approve/[a-f0-9]{32}", result)[0]

                def browser(path, form=None, credentials=True, browser_origin=origin):
                    headers = {"Host": "192.168.191.20:8443"}
                    if credentials:
                        headers["Authorization"] = "Basic " + b64encode(credential).decode()
                    if form is not None:
                        headers["Origin"] = browser_origin
                        headers["Content-Type"] = "application/x-www-form-urlencoded"
                    connection = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                    try:
                        connection.request("POST" if form else "GET", path,
                                           urlencode(form) if form else None, headers)
                        response = connection.getresponse()
                        self.assertEqual(response.getheader("Cache-Control"), "no-store")
                        return response.status, response.read().decode()
                    finally:
                        connection.close()

                try:
                    blocked = tool("handoff_browser", bundle=bundle)
                    self.assertTrue(blocked["isError"])
                    self.assertIn("lacks Accessibility permission", blocked["content"][0]["text"])
                    self.assertFalse((directory / "handoff.json").exists())
                    self.assertTrue(tool("computer")["reached_backend"])
                    readiness.return_value = "ready"
                    path = start()
                    self.assertTrue(tool("computer")["isError"])
                    self.assertEqual(browser(path, credentials=False)[0], 401)
                    readiness.return_value = "accessibility"
                    code, blocked_page = browser(path)
                    self.assertEqual(code, 503)
                    self.assertIn("Approve Accessibility", blocked_page)
                    self.assertNotIn('name="password"', blocked_page)
                    readiness.return_value = "ready"
                    code, page = browser(path)
                    self.assertEqual(code, 200)
                    self.assertIn("&lt;prompt&gt;", page)
                    form = {"token": re.search(r'name="token" value="([^"]+)', page)[1],
                            "decision": "fill", "password": "dummy & app secret"}
                    self.assertEqual(browser(path, form, browser_origin="https://other.test")[0], 403)
                    self.assertEqual(browser(path, {**form, "token": "wrong-token"})[0], 409)
                    self.assertFalse(captured)
                    code, outcome = browser(path, form)
                    self.assertEqual(code, 200)
                    self.assertIn("Check that the field appears populated before submitting", outcome)
                    self.assertNotIn(form["password"], outcome)
                    self.assertEqual(captured, [{"target": target, "password": form["password"]}])
                    self.assertEqual(browser(path, form)[0], 410)
                    self.assertTrue(tool("computer")["reached_backend"])
                    state_path = directory / "handoff.json"
                    self.assertNotIn(form["password"], state_path.read_text())
                    self.assertIn("macOS reported a successful write", tool("handoff_status")["content"][0]["text"])

                    path = start()
                    _, page = browser(path)
                    token = re.search(r'name="token" value="([^"]+)', page)[1]
                    target["position"] = [99, 99]
                    code, outcome = browser(path, {**form, "token": token})
                    self.assertEqual(code, 200)
                    self.assertIn("prompt may have changed", outcome)
                    self.assertEqual(len(captured), 1)

                    path = start()
                    with state.locked() as locked_path:
                        record = state.read_state(locked_path)
                        state.save_state(locked_path, {**record, "expires": str(int(time.time()) - 1)})
                    self.assertEqual(browser(path)[0], 410)
                    self.assertIn("Expired", tool("handoff_status")["content"][0]["text"])
                    self.assertEqual(len(captured), 1)

                    path = start()
                    _, page = browser(path)
                    token = re.search(r'name="token" value="([^"]+)', page)[1]
                    fail_after_attempt = True
                    self.assertEqual(browser(path, {**form, "token": token})[0], 409)
                    self.assertTrue(tool("computer")["isError"])
                    self.assertTrue(tool("handoff_browser", bundle=bundle)["isError"])
                    self.assertIn("Operator review is required", tool("handoff_status")["content"][0]["text"])
                finally:
                    child.stdin.close()
                    child.wait(timeout=5)
                    server.shutdown()
                    thread.join(timeout=5)


class ProbeTest(unittest.TestCase):
    def test_probe_inspects_only_and_reports_no_write(self):
        arguments = ["relay-mac", "probe", "test.fixture", 'identifier "test.fixture"']
        output = StringIO()
        with (
            patch.object(sys, "argv", arguments),
            patch.object(approvals, "native", return_value={"window": "private title"}) as inspect,
            redirect_stdout(output),
        ):
            approvals.main()
        inspect.assert_called_once_with("inspect", "test.fixture", 'identifier "test.fixture"')
        self.assertIn("Write behavior is untested", output.getvalue())
        self.assertNotIn("private title", output.getvalue())


class BackendFailureTest(unittest.TestCase):
    def test_partial_backend_frame_times_out(self):
        runner = (
            "from relay_mac import relay; "
            "relay.BACKEND_TIMEOUT = 0.1; "
            "raise SystemExit(relay.main())"
        )
        backend = "import sys, time; sys.stdin.readline(); print('{', end='', flush=True); time.sleep(30)"
        request = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        completed = subprocess.run(
            [sys.executable, "-c", runner, sys.executable, "-c", backend],
            input=json.dumps(request) + "\n", capture_output=True, text=True, timeout=5, check=False,
        )
        self.assertEqual(completed.returncode, 1)
        self.assertIn("Computer MCP backend failed", completed.stderr)
