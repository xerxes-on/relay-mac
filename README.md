# Relay Mac

Relay Mac lets a person using Claude Code Remote Control fill a supported Mac app’s password field from their phone. The person opens a short-lived link in Claude, signs in to a separate approval page, verifies the app and window, and enters the password there. The Mac helper asks Accessibility to write directly to the secure field. Claude gets the write status and checks the field before submitting the app form.

**Alpha. Use it only with a trusted agent and trusted tools.** An unrestricted process running as the same Mac user can interfere with the app, helper, or configuration. Read [the security model](SECURITY.md) before installing.

## Requirements

**Recommended macOS baseline: 14 Sonoma or later**, on Apple silicon or Intel. The helper builds for both architectures on macOS 14 and 13. The full phone approval flow still needs a runtime test on those releases.

macOS 13 Ventura is a candidate if your separately installed Computer Use MCP server supports it. Claude Code itself requires macOS 13+, and its built-in CLI computer use requires macOS 14+. macOS 12 and older are outside the documented Claude Code setup. [Claude Code system requirements](https://code.claude.com/docs/en/setup#system-requirements) · [Claude CLI computer use](https://code.claude.com/docs/en/computer-use)

- A Mac with Python 3.11 or later for the pipx setup below, Apple Command Line Tools, Caddy, and a trusted stdio Computer Use MCP server.
- The Mac and the operator’s phone authorized on the same private ZeroTier network, each with a stable managed IPv4 address.
- An app with a writable macOS Accessibility secure text field. Relay Mac fills one field per request. It can fill an OTP only if the app exposes it as a secure field. Custom fields, macOS login, and administrator authorization are outside its scope.

## Install on the Mac

```sh
pipx install git+https://github.com/xerxes-on/relay-mac.git
relay-mac compile-helper
"$HOME/Library/Application Support/Relay Mac/AppPrompt" request-access
```

Approve **AppPrompt** in **System Settings → Privacy & Security → Accessibility**. If it isn’t listed, use **+** and choose the installed helper at the printed path. Run the helper with `check-access` to check the result. The relay also checks readiness from the running approval service before issuing links.

## Check app compatibility

In a terminal outside the agent session, verify the app’s vendor and signature. For example, for an installed Telegram app:

```sh
codesign --verify --strict -R='anchor apple generic' /Applications/Telegram.app
codesign -dv /Applications/Telegram.app
codesign -dr - /Applications/Telegram.app
```

Verify the identifier and signing details match your trusted installation. Copy the requirement expression after `designated =>` as a single argument. The native Telegram app and Telegram Desktop are different builds. Use the signature and bundle ID of the installed app.

Before setting up ZeroTier or HTTPS for an app, focus the secure input in the locked app and run the read-only check from Claude's local terminal tool or another context that leaves the app in front:

```sh
relay-mac probe ACTUAL_BUNDLE_ID 'REPLACE WITH VERIFIED REQUIREMENT'
```

The probe checks the app’s signature and whether Accessibility describes the field as writable. It does not examine the field’s contents or attempt a write. Some custom controls, including a reported Java Swing password-field fixture, can reject or ignore Accessibility writes. The probe checks eligibility for the current field. A dummy app tests the relay itself. Verify actual delivery to the target app with a non-sensitive test credential.

## Set up private HTTPS

Install ZeroTier on the Mac and phone, join both to a dedicated private network, and authorize only those two devices in ZeroTier Central. Run Caddy on the Mac with the two managed IPs:

```sh
export HANDOFF_ZEROTIER_MAC_IP='192.168.191.20'    # Replace with the Mac’s managed IP
export HANDOFF_ZEROTIER_PHONE_IP='192.168.191.21'  # Replace with the phone’s managed IP
caddy run --config "$(relay-mac caddy-config)" --adapter caddyfile
```

The included gateway binds HTTPS to the Mac’s ZeroTier IP on port `8443` and forwards only the configured phone IP. No domain is required. Install Caddy’s public root certificate on the phone through a trusted transfer. It is `pki/authorities/local/root.crt` under Caddy’s data directory, listed by `caddy environ` as `caddy.AppDataDir`. On iPhone, enable trust in **Settings → General → About → Certificate Trust Settings**. Keep the CA private key on the Mac.

## Enroll the app and connect Claude Code

To enroll a compatible app and run the approval service:

```sh
relay-mac configure https://192.168.191.20:8443 ru.keepcoder.Telegram Telegram 'REPLACE WITH VERIFIED REQUIREMENT'
relay-mac serve
```

Use the Mac’s actual ZeroTier IP and your installed app’s bundle identifier. Save the generated browser credential in the operator’s password manager. It uses the username `operator`. The app password goes into the separate form after browser sign-in. Restart the approval service after enrolling another app.

Configure Claude Code to use Relay Mac as the only computer-control tool for this workflow. Substitute the absolute path and arguments of your separately installed, trusted stdio computer-use server:

```sh
claude mcp add --scope user relay-mac -- "$(command -v relay-mac-mcp)" /absolute/path/to/trusted-computer-mcp
```

Start a fresh Claude Code Remote Control session. Ask Claude to open the enrolled app, focus its secure field, and call `handoff_browser`. If Accessibility is missing, the relay withholds the link until a check passes. Tap the link on the ZeroTier-connected phone. After the write, return to Claude. Have it verify the masked field appears populated before it submits. If the field is empty or cannot be checked without exposing the credential, stop.

If a write was interrupted and the relay cannot confirm whether the field received the password, it keeps desktop tools paused. Inspect and dismiss the prompt on the Mac, then run `relay-mac reset-interrupted` in your own terminal.

## Development

Run `python3 -m unittest discover -v`. The browser/MCP test uses dummy credentials and a simulated native helper. A real Mac test also requires Accessibility consent and a signed fixture or enrolled app.
