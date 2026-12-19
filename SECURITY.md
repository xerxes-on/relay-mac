# Security model

Relay Mac is an alpha tool for a person who trusts the local agent and the enrolled Mac app. A release does not certify an installation or replace an independent review.

## Boundaries

- A deployment uses a private ZeroTier network and the supplied HTTPS gateway. The gateway filters the incoming peer IP. The IP filter alone does not authenticate the phone’s owner. The approval page separately requires the operator’s generated credential. Use a dedicated network with only the Mac and phone authorized, and trust the gateway CA only on the intended devices.
- Approval links expire after two minutes. A link identifies a request. Browser authentication and a per-form token are required to act on it. The form checks its origin, and submission consumes the request before attempting a write.
- The native helper verifies the foreground app’s code signing requirement and the focused secure field. It checks the app process, focused window and field metadata again at submission and writes to the accessible secure field. Matching metadata does not uniquely identify a prompt when the same app replaces it with an indistinguishable one. It does not send keystrokes or write to the clipboard. Only enroll verified native apps whose password prompts you intend to use with the relay.
- The submitted app password travels through the HTTPS endpoint and the native helper’s stdin. It does not enter MCP arguments, results, or persisted handoff state. The service does not log approval requests. Keep request-body and Authorization logging disabled in any infrastructure that handles the connection.
- The pause applies to the wrapped MCP tools. Other automation, an unrestricted shell, debuggers, and same-user processes may interfere with the window or alter the local program or enrollment. This package does not provide operating-system isolation from them. The app and the Mac must be trustworthy. Keep the local service behind the supplied gateway and do not port-forward it to the public internet.

Please report security issues privately to the repository owner rather than including credentials or reproduction secrets in a public issue.
