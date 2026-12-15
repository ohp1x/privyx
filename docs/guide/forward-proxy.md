# Forward proxy

Use `privyx proxy --forward` with an application that supports an explicit
HTTP proxy. Keep the application's provider URL, account, and API key. Privyx
requires local proxy authentication, blocks unlisted origins and routes, and
masks supported requests before sending them to the selected provider.

## Configure an application

Install `privyx[forward]`. Copy `configs/examples/forward.yaml` to a file you
control, set `FORWARD_PROXY_PASSWORD` to a private random value, and select the
providers your application needs. Start the listener after creating the CA.

```sh
privyx -c forward.yaml cert init
privyx -c forward.yaml cert export > privyx-public-ca.pem
privyx -c forward.yaml doctor
privyx -c forward.yaml proxy --forward
```

Set the application's HTTP proxy to `http://127.0.0.1:8787` and supply the
configured Basic proxy credentials through its proxy settings. Configure the
application to trust `privyx-public-ca.pem` for this connection. The CA signs
the TLS certificates seen by the application inside CONNECT. Privyx uses an
independent public CA bundle for provider TLS, including hostname verification.
Use `proxy.forward.upstream_ca_bundle` when the origin needs a different trust
bundle. Keep the local Privyx CA out of that bundle.

Run `privyx -c forward.yaml config routes` to inspect the effective origins,
paths, dialects and bypass rules. An exact `block` entry wins over other rules.
`protect` may add explicitly selected custom origins. An origin with a path
prefix retains the prefix on the wire. `bypass` is for dedicated, trusted non-AI
HTTPS origins. It tunnels the entire TLS connection, trusts the provider as the
application normally would, and does not inspect or mask any content on it.

To preview the routing decision for one endpoint offline, run
`privyx -c forward.yaml config routes --check https://api.openai.com/v1/responses`.
The preview covers routing only. See the [CLI reference](cli.md#privyx-config-routes)
for the decisions and JSON format.

See [application and system proxy setup](forward-proxy-systems.md) for
client proxy options and how to check failover. Start with Chat Completions,
OpenAI Responses, Anthropic Messages, Gemini JSON/SSE, or a custom endpoint
speaking the corresponding format. The application may need other endpoints
for account setup, model browsing or login. Those routes require an independent
plan because the forward listener blocks unlisted routes.

## Trust and rotation

Review the fingerprint from `privyx cert status` before trusting the exported
certificate. Keep trust confined to applications that use this listener. The
CA private key stays in the owner-only state directory and the export command
outputs the public certificate only. A locally trusted root can issue TLS
certificates beyond these provider names if its key is compromised, so keep the
state directory private and remove the root from all applications if it is no
longer in use.

To schedule manual rotation, run
`privyx -c forward.yaml cert status --json --check-expiry 30`.
The command flags a certificate with 30 days or less remaining.
See the [CLI reference](cli.md#privyx-cert) for exit codes and how to
distinguish expiry from missing or damaged CA state.

For a planned rotation, stop the listener, record its old fingerprint, run
`privyx cert rotate`, export the new public certificate, and update each
client's trust. Remove the retired certificate by fingerprint and restart the
listener. For a roll-over, prepare the replacement in a separate `ca_dir`, add
its public certificate to the intended clients, stop and switch the listener,
then remove the old trust. If the key may have been disclosed, stop the listener
and remove trust immediately. Revocation here means removing trust in each
application or store where the root was added.

## Scope and limits

- The listener is HTTP/1.1 over literal loopback. It serves one request per
  accepted client connection or inspected tunnel. The proxy password travels
  over loopback. Provider credentials above the tunnel are forwarded only in
  supported HTTPS authentication fields and only to the selected origin.
- Protect accepts POST with a single Content-Length and identity-encoded JSON.
  Text tool calls are supported. Protect rejects media inputs, including
  `image_generation_call` results in Responses history, and signed thinking.
  HTTPS uses CONNECT with matching Host and SNI. Explicit `http://` Protect
  rules support credential-free absolute-form POST; the masked content and
  metadata travel in cleartext. Clients that use CONNECT for cleartext HTTP,
  including Node 24 `fetch` when configured this way, are outside this scope.
- Protect refuses HTTP upgrades, compressed request bodies, requests with
  ambiguous framing, unlisted paths and cross-origin redirects. HTTP/2,
  HTTP/3, QUIC, WebSocket, certificate pinning and mutual TLS are outside
  Protect support. A redirect response ends the exchange without a new dial.
- Requests default to 32 KiB of headers and 8 MiB of body. An upstream batch
  response may carry up to 16 MiB. A stream may carry up to 32 MiB total with
  1 MiB per SSE event, including multiline events. A closed connection ends
  its ephemeral masking session.
- Protection applies to requests delivered through this listener. Client
  failover, `NO_PROXY`, direct access, network enforcement and system-wide
  proxy settings are controlled outside Privyx. Verify each client retry or
  fallback in an isolated setup before relying on it.
- Masking follows the configured local detector and the route's content schema.
  Provider credentials, model identifiers, and required protocol fields carry
  meaning outside masking. DLP refuses requests where a detected and masked
  value remains in plaintext. Keep sensitive information out of protocol fields.
