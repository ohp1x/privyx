---
description: Set up Privyx as an explicit forward proxy for an app or a system proxy profile, and verify where requests go.
---

# Set up an app or system forward proxy

Start with one application. Keep its provider URL, model, and provider
credentials. Set its **HTTP proxy** to the Privyx loopback listener, for
example `http://127.0.0.1:8787`. An HTTPS destination still uses this HTTP
proxy address. The client sends CONNECT, then starts TLS inside the connection.
See the [forward proxy guide](forward-proxy.md) for listener configuration.

Privyx classifies each destination that reaches the listener. **Protect**
requires a configured origin and supported API route. For HTTPS, enable TLS
interception explicitly and give the app the public Privyx CA. **Bypass**
requires an explicit HTTPS origin. Privyx opens an opaque tunnel and the app
validates the origin's certificate with its usual trust. The tunnel carries
unmasked data. Bypass covers the entire origin, and plain HTTP Bypass is
blocked. Plain HTTP Protect rejects provider credentials. Unclassified
destinations and unsupported Protect routes are blocked. Classify discovery,
sign-in, telemetry, and alternate provider origins individually before adding
them to a profile.

## Configure one app

1. In the app or SDK, set the proxy on the client that actually makes the
   provider request. Use the same listener address for HTTP and HTTPS
   destinations when the settings have separate fields.
2. Configure the listener's Basic proxy credentials in the app's proxy
   settings or credential prompt. A missing or rejected credential produces
   HTTP 407. Provider authentication remains separate. Use the proxy
   credential only on this loopback listener. Basic credentials can be read
   on the HTTP hop to the proxy. Keep them out of PAC files, shell history,
   and shared logs.
3. Give the app the **public CA certificate** for HTTPS Protect. Check its
   SHA-256 fingerprint against `privyx -c privyx.yaml cert status`. Use
   `privyx -c privyx.yaml cert init` to create the CA for that configuration,
   then export the public certificate to the client's bundle. Keep the CA
   private key with Privyx. Privyx verifies upstream TLS independently. An
   origin with a CA outside the default public trust bundle needs its own CA
   in Privyx's upstream trust bundle.
4. Check the app's proxy exceptions and environment. Keep every Protect
   destination and failover out of `NO_PROXY`, `no_proxy`, and any app-specific
   bypass list. A match can select a direct connection before Privyx sees the
   request. Exact host entries are easier to verify than suffixes, wildcards,
   or CIDR ranges, whose semantics vary across clients.

For example, export the public certificate to a PEM file in a POSIX shell
with `privyx -c privyx.yaml cert export > privyx-ca.pem`. In PowerShell, use
`privyx -c privyx.yaml cert export | Set-Content -Encoding ascii privyx-ca.pem`.

For clients that read environment variables, set them on the process that
sends requests. For example, in a temporary POSIX shell on Linux or macOS:

```sh
export https_proxy=http://127.0.0.1:8787
export http_proxy=http://127.0.0.1:8787
```

In a temporary PowerShell session, use
`$env:https_proxy = 'http://127.0.0.1:8787'` and
`$env:http_proxy = 'http://127.0.0.1:8787'`. Launch the app from that shell
after setting its credential and CA options. Check for conflicting
`HTTP_PROXY`, `HTTPS_PROXY`, or `ALL_PROXY` values in its environment. curl
accepts only lowercase `http_proxy` for HTTP destinations. SDK transports,
custom agents or dispatchers, and workers started outside this shell may
require their own proxy setup. [curl proxy environment variables](https://everything.curl.dev/usingcurl/proxies/env.html)

The product checks below used Linux loopback fixtures, synthetic provider
credentials, Basic proxy authentication, and per-process CA trust. The
origin received masked content and the original provider credential. The
client received restored content, and the proxy credential stayed on the
proxy hop.

| Client | Proxy and TLS setup | What has been verified |
| --- | --- | --- |
| curl | Use `--proxy`, `--proxy-user`, and `--cacert` with a build that accepts a PEM bundle. Use `curl.exe` on Windows if `curl` is a shell alias. | Linux product tests exercised HTTPS Protect with a synthetic origin. Windows curl and its TLS backend need separate verification. |
| Python HTTPX | Pass an `httpx.Proxy` with `auth=(username, password)` as `proxy=`, and an `ssl.SSLContext` that loads the CA as `verify=`. With `trust_env=False`, pass both settings on the client or SDK transport. | Linux product tests exercised HTTPS Protect and opaque CONNECT with separate trust bundles. SDKs and other transports need their own tests. |
| Python Requests 2.34.2 | Set `HTTPS_PROXY` and `REQUESTS_CA_BUNDLE` in the client process. Requests also accepts explicit `proxies=` and `verify=` arguments. | **Verified** with proxy and CA environment variables for HTTPS Protect and JSON Chat Completions, with redirects disabled. HTTP absolute-form and `NO_PROXY` were checked against a reference proxy. |
| Node.js 24.24.0 | Set `NODE_USE_ENV_PROXY=1`, `HTTPS_PROXY`, and `NODE_EXTRA_CA_CERTS` before the process starts. Verify any SDK-specific agent, dispatcher, or CA configuration separately. | **Verified** with `fetch()` and `https.request()` for HTTPS Protect and JSON Chat Completions. For plain HTTP in a reference test, `fetch()` sent CONNECT and `http.request()` sent an absolute URL. Protect expects absolute-form for plain HTTP. |
| OpenAI Python SDK | Pass a client with proxy authentication and CA trust as `http_client=` and retain the provider's `base_url`. Match the sync or async SDK to the corresponding transport client. | **Verified** with 3.63.0 for JSON Chat Completions (sync and async) and JSON Responses (sync). See [Python SDK streaming checks](#python-sdk-streaming-checks) for 3.66.0. |
| Anthropic Python SDK | Pass a client with proxy authentication and CA trust as `http_client=` and retain the provider's `base_url`. Match the sync or async SDK to the corresponding transport client. | **Verified** with 2.17.0 and `httpx2` 2.12.0 for JSON Messages (sync and async). See [Python SDK streaming checks](#python-sdk-streaming-checks) for 2.20.0. |
| Desktop apps, SDKs, and gateways | Find the transport used for each request, including background workers, logins, and retries. Some use OS routing and a separate CA bundle. | Verify each client/version and transport with a stub. Protect uses HTTP/1.1 and cannot satisfy unchanged certificate pins or end-to-end client TLS certificates. |

When an option replaces the client's default root bundle, use a dedicated
copy of the usual bundle with the public Privyx CA appended if the app needs
other roots. A fixture with its own CA can use a minimal test bundle. Keep
certificate and hostname verification enabled. [curl options](https://curl.se/docs/manpage.html) · [HTTPX proxy and TLS](https://www.python-httpx.org/advanced/proxies/) · [HTTPX SSL contexts](https://www.python-httpx.org/advanced/ssl/) · [Requests](https://requests.readthedocs.io/en/stable/user/advanced/#proxies) · [Node networking](https://nodejs.org/learn/http/enterprise-network-configuration)

### Python SDK streaming checks

The tests used Python 3.12 on Linux x86-64 with `httpx2` 2.12.0 and
`httpcore2` 2.12.0 for the SDK transport. Each client used authenticated
CONNECT over the Privyx loopback listener, then TLS with a client-local CA
bundle. Privyx verified the synthetic origin with a separate CA bundle.
SDK retries and transport environment settings were disabled.

| Streaming API | SDK version | Sync | Async |
| --- | --- | --- | --- |
| OpenAI Chat Completions | 3.66.0 | Verified | Verified |
| OpenAI Responses | 3.66.0 | Verified | Verified |
| Anthropic Messages | 2.20.0 | Verified | Verified |

In each case, the origin received the original host, API path, and provider
bearer credential with masked input. The origin split a pseudonym across
two text events and held the final events until the SDK received the full
restored text. Closing the sync stream or cancelling the async reader
closed the upstream connection while those events were still held. A
second request on the same SDK client received its completion events.

These checks cover text SSE from controlled origins. Live providers,
other SDK transports, tool events, and retry or fallback behavior need
separate verification.

```sh
uv run --locked --extra dev --extra forward --extra providers pytest -q \
  tests/integration/test_forward_sdk_streaming.py
```

### Gateway and agent checks

These checks used Linux x86-64, the Privyx forward listener, synthetic API
credentials, and two independent TLS trust paths. For successful requests,
the stub received masked content and the matching provider credential. The
proxy credential stayed on CONNECT, and the client received restored text.

| Client and configuration | Route and result |
| --- | --- |
| Magpie gateway, revision `4cb0a214e3fc`, Go 1.27.5, headless handler | **Verified** for JSON `POST /v1/chat/completions` with an explicit Basic proxy on each provider and the Privyx PEM in `SSL_CERT_FILE`. An ordered group sent one masked request to each of two origins when the first returned 503. The backup response was restored. An unavailable listener produced zero requests at both stubs. An incorrect CA and missing proxy authentication also produced zero origin requests. The test started the gateway handler in a fresh process. Desktop startup, system proxy selection and automatic discovery need separate checks. |
| Codex CLI 0.177.4, custom API-key provider, text profile | **Verified** for `POST /v1/responses` over HTTPS with an authenticated `HTTPS_PROXY`, a per-process `CODEX_CA_CERTIFICATE`, and a restored Responses SSE reply. Configure `wire_api = "responses"` and `supports_websockets = false` for this profile. The test disabled agent tools, image viewing, web search, plugins, apps, and API-key model discovery. A wrong CA, missing proxy authentication, and a stopped listener each produced zero origin requests. |
| Codex CLI 0.177.4, default tools in the same API-key setup | **Verified** for one text turn over `POST /v1/responses` with WebSocket disabled. The origin received one masked request with three tool namespace declarations, including nested schemas with `image_url` properties. The CLI received restored Responses SSE. Tool execution, live model discovery, account login, and access to external startup services remain unverified. |
| Claude Code 2.1.346, native CLI, custom API-key base URL | **Verified** for a tools-disabled text turn over `POST /v1/messages?beta=true` with the original API key, Basic proxy authentication, `NODE_EXTRA_CA_CERTS`, and a restored Messages SSE reply. The test disabled nonessential startup traffic. Wrong CA, missing proxy authentication, and a stopped listener each produced zero origin requests. Both compression settings sent identity-encoded JSON on the tested prompt. Compressed bodies remain outside Protect support. [Claude Code network configuration](https://code.claude.com/docs/en/network-config) |

These results cover the listed request and startup paths in isolated CLI
profiles. Account sign-in, OAuth, WebSocket transport, other gateway
connectors, and OS proxy behavior need separate verification.

#### Reproduce the agent and gateway profiles

The following profiles used Privyx 0.4.4 on Ubuntu 26.04.1 LTS x86-64, with
Node.js 24.24.0 for Gemini CLI and Python 3.12.16 for Aider and LiteLLM.

From a Privyx checkout with uv, run the isolated listener fixture:

```sh
uv run --locked --extra dev --extra forward pytest -q \
  tests/integration/test_forward_proxy.py -k gateway_destination_switch
```

HTTPX explicitly switches destinations after the primary returns 503 in
that test. To exercise the actual clients and automatic LiteLLM fallback,
run the checkout lab on Linux with Node.js 24, npm, uv, and access to
`sudo unshare`, `ip`, and `runuser`. Install the pinned clients before
entering the isolated network:

```sh
lab=$(mktemp -d)
UV_PROJECT_ENVIRONMENT="$lab/privyx" uv sync --locked --extra dev --extra forward
npm install --prefix "$lab/node" @google/gemini-cli@0.73.0 opencode-ai@1.19.6
uv venv --python 3.12 "$lab/aider"
uv pip install --python "$lab/aider/bin/python" aider-chat==0.86.2
uv venv --python 3.12 "$lab/litellm"
uv pip install --python "$lab/litellm/bin/python" 'litellm[proxy]==1.113.4'
```

Run all 20 client and control cases from the same shell:

```sh
mkdir -p "$lab/home"
printf '127.0.0.1 localhost primary.test backup.test\n' > "$lab/hosts"
sudo unshare --mount --net sh -eu -c '
  ip link set lo up
  mount --bind "$1/hosts" /etc/hosts
  exec runuser -u "$2" -- env -i PATH="$3" HOME="$1/home" TMPDIR="$1" \
    "$1/privyx/bin/python" -m pytest -q -s tests/integration/forward_client_lab.py
' sh "$lab" "$(id -un)" "$lab/node/node_modules/.bin:$lab/litellm/bin:$lab/aider/bin:$PATH"
```

The lab runs the clients as the invoking user in a loopback-only network
namespace with its own hostname mapping. The production egress guard denies
loopback destinations. The CLI test subprocess injects a resolver and
address rule scoped to the fixture hosts and ports. The lab uses fresh
profiles, fake credentials, and process-scoped CA bundles. Before each
control it proves direct reachability at the same origin URLs and clears
the counters. The wrong-CA bundle trusts the origin roots and omits the
Privyx CA. [Forward client lab](https://github.com/ohp1x/privyx/blob/main/tests/integration/forward_client_lab.py)

In the process that sends provider traffic, use an authenticated HTTP proxy
URL such as `http://privyx:fixture-password@127.0.0.1:8787` for
`HTTPS_PROXY` and `HTTP_PROXY`. Keep their lowercase counterparts
consistent and omit the provider origins from `NO_PROXY`. Scope the PEM
containing the public Privyx CA to that process. The results below use
synthetic text and provider keys. Every successful profile sent masked
content and the original provider credential, kept proxy authentication on
the listener hop, and received restored text.

| Profile | Sender settings and observed route |
| --- | --- |
| Gemini CLI 0.73.0, native API key | Use `GEMINI_API_KEY`, `GOOGLE_GEMINI_BASE_URL` pointing to the fixture origin, and `NODE_EXTRA_CA_CERTS`. Select `gemini-api-key` authentication in a trusted test directory and run `gemini -m gemini-2.5-flash -p "Repeat exactly alice@example.test"`. Protect dialect `gemini` handled one `POST /v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse` with the original `x-goog-api-key` and restored the SSE reply. Google sign-in, Code Assist and Vertex AI require separate profiles. [Gemini CLI configuration](https://geminicli.com/docs/reference/configuration/) |
| OpenCode 1.19.6, standalone server | Set the proxy and `NODE_EXTRA_CA_CERTS` on `opencode serve`. Configure an `@ai-sdk/openai-compatible` provider with `options.baseURL` ending in `/v1`, an `options.apiKey`, and a model entry. Create a session with `POST /session` and send one text turn to `POST /session/{id}/message`. The server made two streaming `POST /v1/chat/completions` requests with the original bearer key through the `openai` dialect. The session reply contained restored text. Setting the proxy only on a UI or CLI attached to an existing server leaves that server's outbound settings unchanged. Other connectors and fallback need separate checks. [OpenCode network configuration](https://opencode.ai/docs/network/) |
| Aider 0.86.2 with LiteLLM 1.81.10, OpenAI | Use `OPENAI_API_KEY`, `OPENAI_API_BASE` ending in `/v1`, and `SSL_CERT_FILE`. Run a one-shot `--chat-mode ask --no-stream` turn using `--model gpt-4o`. One JSON `POST /v1/chat/completions` arrived with its bearer key through the `openai` dialect. |
| Aider 0.86.2 with LiteLLM 1.81.10, Anthropic | Use `ANTHROPIC_API_KEY`, `ANTHROPIC_API_BASE` set to the fixture origin without `/v1`, and `SSL_CERT_FILE`. Run the same one-shot profile with `--model claude-3-5-sonnet-20241022`. One JSON `POST /v1/messages` arrived with its `x-api-key` through the `anthropic` dialect. Both Aider profiles also set `REQUESTS_CA_BUNDLE` to the same PEM and disabled update checks, analytics, and Git. Streaming, edits, and separate editor or weak models need their own checks. [Aider provider configuration](https://aider.chat/docs/llms.html) |
| LiteLLM Proxy 1.113.4, OpenAI Chat Completions | Set the authenticated proxy environment on the gateway. Set `SSL_CERT_FILE` and `litellm_settings.ssl_verify` to the process PEM path. Configure two `model_list` entries using `openai/gpt-4o`, with a separate `api_base` ending in `/v1` and a separate `api_key` for each. Protect both origins with the `openai` dialect. The gateway sent one masked `POST /v1/chat/completions` to the primary, received 503, and sent one masked POST to the backup with its own bearer credential. The gateway returned HTTP 200 with restored backup text. Other connectors, custom transports, and per-provider proxy overrides require separate checks. [LiteLLM SSL and HTTP proxy settings](https://docs.litellm.ai/docs/guides/security_settings) |

For the LiteLLM check, name the model groups `primary` and `backup`, set
`router_settings.fallbacks` to `[{primary: [backup]}]`, and use
`router_settings.num_retries: 0` and `max_retries: 0` in each model's
`litellm_params`. Give the local gateway its own `LITELLM_MASTER_KEY` and
use that key to send a non-streaming `POST /v1/chat/completions` for
`model: primary` to the gateway. The isolated profile used
`LITELLM_LOCAL_MODEL_COST_MAP=True` for offline startup.

The OpenCode fixture enabled only the configured provider, set
`OPENCODE_DISABLE_MODELS_FETCH=true`, and disabled automatic updates.
The Gemini CLI profile disabled telemetry, usage statistics, and automatic
updates in its test settings.

For each profile, repeat the same request with a client bundle
that trusts only the fixture origins, with the Basic credential removed
from the proxy URL, and with the listener stopped. Each control produced
zero application requests at every origin. LiteLLM returned HTTP 500 and
reported errors for both model groups in all three controls. Gemini CLI
and Aider reported provider failures, with retries observed for up to
30 seconds. OpenCode's session API returned HTTP 200 with a provider error
in the assistant message for the CA and authentication controls. With the
listener stopped, the server logged repeated stream errors during the
25-second observation window.

Proxy exceptions that match a protected destination are outside these
profiles because the client can connect directly. HTTPS Protect also
cannot support certificate pinning or origin-facing mutual TLS.

## Select destinations with PAC

A proxy auto-configuration (PAC) file chooses a route in the client. Use exact
hostnames, since PAC evaluators can omit the HTTPS path and query. Include
every Protect failover host. Return a single `PROXY` for those hosts, without
a direct or corporate fallback. The example also sends unknown hosts to
Privyx so that the listener can block them. Only an explicitly approved
non-AI host uses a direct connection. [PAC syntax](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Proxy_servers_and_tunneling/Proxy_Auto-Configuration_PAC_file)

```javascript
function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  var privyx = "PROXY 127.0.0.1:8787";

  if (host === "ai.example.test" || host === "ai-backup.example.test") {
    return privyx;
  }
  if (host === "updates.example.test") {
    return "DIRECT";
  }
  return privyx;
}
```

Serve the file at an explicit configuration URL, for example a separate
static fixture server that returns `application/x-ns-proxy-autoconfig`.
Use the PAC URL in the app or OS and leave automatic discovery (WPAD) off.
The sample sends `status.example.test` through Privyx. For an opaque status
tunnel, add the exact `https://status.example.test` origin to the listener's
Bypass list. `DIRECT` in PAC skips Privyx entirely.

A single `PROXY` directive controls the result of a successful PAC lookup.
Clients can use a cached script, switch to a different configuration, or go
direct if the script cannot be fetched or evaluated. Test both proxy and PAC
outages in the actual client. Where the client can fall back directly, use a
verified per-app proxy or enforce the required path with an independent
egress policy before using sensitive data.

In a Linux reference test, Chromium Headless Shell 159.0.8154.6 used this PAC
with a fresh profile and HTTP loopback fixtures. Each Protect host reached
the origin once via the proxy while it was running and zero times with the
proxy stopped. A stopped PAC server, a PAC URL returning 404, and an invalid
script each produced a direct request to the origin. The 404 also produced a
direct request with the proxy stopped. This exercise covered Chromium's
explicit PAC setting and HTTP routing. OS proxy settings, HTTPS, and Privyx
masking need separate verification.

For managed Chrome, `ProxySettings.ProxyPacMandatory` can prevent direct
fallback when the PAC is invalid or unavailable. Chromium also documents
fallback to a manually configured proxy on systems such as Windows when
using OS settings. Both configurations need separate verification in the
managed client and test profile. [Chromium PAC fallback](https://github.com/chromium/chromium/blob/main/net/docs/proxy.md#fallback-for-failed-pac-fetches) · [Chrome ProxySettings policy](https://chromium.googlesource.com/chromium/src/%2B/refs/heads/main/components/policy/resources/templates/policy_definitions/Miscellaneous/ProxySettings.yaml)

## Configure an isolated system profile

Record the existing settings for the test profile before changing them. Try
PAC first for a selective setup. Manual proxy mode sends all matching traffic
from participating apps to the listener, where unclassified origins are
blocked. Test each app's proxy credential handling in the profile. Some apps
can prompt on a 407, while non-interactive services need explicit credential
configuration.

Automated macOS and Windows loopback tests passed for private CA storage,
HTTPS Protect, opaque HTTPS Bypass, and plain HTTP Protect. The tests used
synthetic origins and CA bundles scoped to the test client. Interactive
system proxy settings, PAC evaluation, authentication prompts, and trust
stores still need separate verification. [Compatibility workflow run](https://github.com/ohp1x/privyx/actions/runs/49241369639)

| Platform | Steps in a test profile | Verification status |
| --- | --- | --- |
| Linux GNOME | Open **Settings → Network → Network Proxy**. Choose **Automatic** and enter the PAC URL, or **Manual** and enter the listener host and port in the HTTP and HTTPS fields. [GNOME proxy settings](https://help.gnome.org/gnome-help/net-proxy.html) | Desktop settings, PAC, and proxy authentication are unverified. |
| Linux KDE Plasma | Search **System Settings** for **Proxy**. Choose the proxy auto-configuration URL or enter the manual HTTP and HTTPS proxy. Test browser and sandboxed apps separately. CLI programs and daemons may require process environment or explicit proxy configuration. [KDE Proxy Handbook](https://docs.kde.org/stable_kf6/en/kio-extras/kcontrol6/proxy/proxy.pdf) | KDE settings and PAC are unverified. The Linux CLI evidence above uses explicit settings or environment variables. |
| macOS | Open **System Settings → Network**, choose the active service, then **Details → Proxies**. Enable **Automatic Proxy Configuration** and enter the PAC URL, or set **Web Proxy (HTTP)** and **Secure Web Proxy (HTTPS)** to the loopback listener. Repeat the check on each service you use, such as Wi-Fi and Ethernet. [Apple proxy settings](https://support.apple.com/en-euro/guide/mac-help/mchlp2591/27/mac/27) | Loopback CI passed, including rejection of extended ACLs on the private CA key. System routing, PAC, app authentication prompts, and Keychain trust are unverified. |
| Windows | Open **Settings → Network & internet → Proxy**. Use **Use setup script** with the PAC URL, or **Use a proxy server** with the listener address and port. Check exceptions and any separate VPN proxy configuration. [Windows proxy settings](https://support.microsoft.com/en-us/windows/experience/connectivity-networking/use-a-proxy-server-in-windows) | Loopback CI passed, including owner-only CA storage, rejection of broad DACLs and ancestor junctions, and encrypted leaf recovery after process exit. Windows proxy UI, WinINet and WinHTTP app behavior, PAC, authentication prompts, and system certificate trust are unverified. |

On affected versions of CPython for Windows, a peer reset can produce an
`asyncio` Proactor error during socket close. The Windows loopback job
completed its shutdown and TLS checks on Python 3.12. [CPython issue 160429](https://github.com/python/cpython/issues/160429)

On Windows, check which API and identity send requests. The user settings
are the ones used by WinINet. A WinHTTP client or service can use separate
settings or explicitly read the user settings. Inspect WinHTTP defaults with
`netsh winhttp show advproxy` where available or `netsh winhttp show proxy`,
then check the application's own settings and run the test under its service
identity. Changing the logged-in user's setup script alone gives no evidence
about a service. [WinHTTP and WinINet settings](https://learn.microsoft.com/en-us/windows/win32/winhttp/setting-wininet-proxy-configurations-in-winhttp) · [WinHTTP commands](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-winhttp)

Corporate chaining from Privyx to an upstream proxy is gated separately.
Privyx does not adopt the corporate proxy from the host's OS settings or
proxy environment. Keep the corporate proxy out of the Protect PAC result.
If an approved non-AI destination must use it today, route that exact host
to the corporate proxy in PAC and treat the traffic as outside Privyx.
Chaining support requires verification of the corporate proxy hop, its
separate authentication, origin TLS, destination enforcement, and failure
without a direct retry.

## Check what reaches the origin

Use synthetic data in an isolated test profile. Set up a stub for each
synthetic origin with a request counter and a log that records a unique test
ID, host, path, and body. In the lab, the client must be able to reach the
stubs directly so a fallback is observable. Use a test resolver and fixture
egress to map the synthetic names to the stubs, with TLS certificates for
those names. For a loopback test against the product, use its integration
fixtures. The normal listener rejects private and loopback origin addresses.
Use a DNS name for the destination. Browsers can bypass the proxy implicitly
for literal loopback destinations. [Chromium implicit bypass rules](https://chromium.googlesource.com/chromium/src/+/master/net/docs/proxy.md#implicit-bypass-rules)

1. With the listener running, send a synthetic completion containing
   `alice@example.test` along a configured Protect route. Use a stub that
   echoes the submitted content. Check that the origin gets one request with
   the expected URL and a token in place of the address. The client should
   receive the restored address. Try the Bypass host separately and verify
   that it presents the origin's own certificate. The unknown host should
   get zero origin requests.
2. Repeat with the wrong client CA and with invalid proxy credentials. The
   origin should get zero requests in each case. Use a fresh client process
   or profile to avoid reusing a connection or cached credentials.
3. Stop the loopback listener, keep PAC and the stubs running, and retry.
   Trigger the app's configured failover as well. Every Protect stub should
   get zero requests. Run a deliberate direct request to the fixture as a
   positive control to confirm the origin counter detects a bypass.
4. Restart the listener, then make the PAC URL unavailable or serve an
   invalid script. Retest with both a new profile and one that has loaded
   the previous PAC. Also test the case where both the PAC URL and listener
   are down. Inspect each origin log. A success, timeout, or error in the
   client alone cannot tell you whether a request escaped.

## Remove proxy settings and CA trust

Use browser or OS trust only in an isolated test profile or VM where the app
requires that store. Record the exact store and CA fingerprint at import
time. Browser profiles may also inherit OS roots. Installing a root broadens
trust for everything that uses that store. If needed, import the public PEM
into the browser profile's certificate authorities, the test user's login
keychain on macOS, or the Windows test user's **Trusted Root Certification
Authorities**. In Keychain Access, review the imported certificate's trust
settings for TLS. For Linux apps, confirm whether they use a profile store,
a runtime bundle, or the distro store before importing.

1. Stop the test client. Restore its previous proxy or PAC configuration and
   each OS network service or Windows service setting you changed. Remove any
   saved proxy credentials added for the test.
2. For process-level trust, remove the CA option or environment variable and
   delete the dedicated test bundle, or remove the matching CA from the copy
   you created. For browser-local trust, open the profile's certificate
   manager and remove the matching CA under its authorities list. For
   example, Firefox offers **Delete or Distrust** in its certificate manager.
   Check the OS store too if the browser inherits its roots. [Firefox certificate manager](https://support.mozilla.org/en-US/kb/Certificate-contains-the-same-serial-number-as-another-certificate) · [Firefox system root integration](https://support.mozilla.org/en-US/kb/automatically-trust-third-party-certificates)
3. If you added trust in an OS store, remove only the entry with the recorded
   fingerprint from the same store. On macOS, use Keychain Access and check
   the selected login, test, or System keychain. On Windows, use
   `certmgr.msc` for Current User or `certlm.msc` for Local Machine, under
   **Trusted Root Certification Authorities**. On Linux, remove the CA from
   the test app's NSS database or bundle if used. In a disposable Debian VM,
   remove the added `.crt` file from `/usr/local/share/ca-certificates/` and
   run `update-ca-certificates`. On Fedora or RHEL, remove the added file
   from `/etc/pki/ca-trust/source/anchors/` and run `update-ca-trust extract`.
   [Apple Keychain Access](https://support.apple.com/en-ca/guide/keychain-access/kyca11871/mac) · [Windows certificate stores](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/inspect-certificates-manage-certificate-stores) · [Debian trust bundle](https://manpages.debian.org/stable/ca-certificates/update-ca-certificates.8.en.html) · [RHEL trust store](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/securing_networks/using-shared-system-certificates_securing-networks)
4. If retiring a CA, repeat removal in every store that trusts it, including
   old profiles after rotation. Deleting a CA file from Privyx leaves copies
   in client stores. Restart the client and test a fresh HTTPS handshake
   through the controlled Protect listener. Once the test CA is removed, the
   client should reject it and the origin should receive zero requests.
