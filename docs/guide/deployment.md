---
description: What to decide before other machines use your Privyx. Where it listens, who may reach it, HTTPS, secrets, the vault, shutdown, logs, and running more than one instance.
---

# Deployment

On your own machine, the defaults are the deployment: Privyx listens on
`127.0.0.1`, keeps sessions in memory, and writes its audit trail to
`~/.privyx/audit.log`. This page covers what to decide once other machines, or other
people, use the same proxy. For a complete worked setup, see
[A shared gateway for a team](../tutorials/team-gateway.md).

## Supported setups

| | Local, one process | Team gateway, one host | Several instances with Redis |
|---|---|---|---|
| **Runs as** | `privyx run`, or `privyx proxy` on loopback | A reverse proxy in front of Privyx on `127.0.0.1` | A load balancer in front of several Privyx instances |
| **Requires** | One OS user. A `memory` vault, or `sqlite` on a local file for sessions that survive a restart. | TLS and one token per member at the reverse proxy, which removes `x-privyx-session` from client requests and sets `client_max_body_size`, `proxy_buffering off`, and a read timeout. `forward_client_auth: false` when Privyx holds the provider key. A `sqlite` vault on a local disk, or `redis`. | The same reverse proxy rules. One Privyx version, config, token format, and anchor or `encrypt` key on all instances; drain old instances during an upgrade. One worker per instance, each scraped on its own. Redis persistence is your choice. |
| **Session strategy** | `conversation` (`privyx run`) or `ephemeral` (`privyx proxy`) | `conversation`, keyed on each member's token, or `ephemeral` | `conversation` or `ephemeral` |
| **Provider fails** | `502`, `504`, or `503` with `Retry-After` when `provider.max_connections` is used up. A connection that cannot be opened is retried twice first. | The same | The same |
| **Vault fails before forwarding a stored session request** | `503` before the provider is called | `503` before the provider is called, also after waiting more than 10 s for a session's lock | `503` before the provider is called for a stored session. `ephemeral` requests do not use Redis. There is no fallback to memory. |
| **Audit write fails during a request** | The request goes on | The request goes on | The request goes on |
| **Process dies** | The client gets connection refused; `memory` sessions are gone | Requests on that process are cut off | Requests on that instance are cut off. Another instance can resume the session if Redis still holds the mapping. |
| **Body too large** | Not limited by Privyx | `413` from the reverse proxy, before Privyx | The same |
| **How you notice** | `privyx doctor`, the process log, `privyx audit tail`, `privyx session list`, `/metrics`, and the warnings of `privyx run` | `/metrics` of each process, `privyx_audit_write_failures_total`, `proxy.error` by phase, the reverse proxy's log (`413`, `5xx`) | `/metrics` of each instance, aggregated in Prometheus; `proxy.error` with phase `vault`; your Redis monitoring |

Under your own ASGI server (`Privyx.asgi()`), Privyx checks none of this for
you: the vault the workers share, a scrape per process, and the shutdown grace
are yours to set up.

### Stored session tests and recovery limits

Each case of `test_stored_session_integrity` masks two values in one session,
rejects a save with an old lock and checks that each token restores its own value.

| Setup and test case | What CI verifies | Recovery limit |
|---|---|---|
| Local SQLite, [`sqlite`][integrity] | The reader restores both values after closing and reopening the database. | This covers a clean reopen. A crash or loss of the file is outside the test. |
| SQLite on one host, [`sqlite-workers`][integrity] | Two processes with separate connections write concurrently to the same local file. Both mappings survive. | The test uses a local disk and does not restart a crashed worker. |
| Shared Redis, [`redis`][integrity] | Two processes write concurrently through separate clients. Redis drops the reader's connection and the reader reconnects to restore both values. | The server stays up. Server restarts, failover and network partitions are untested. |

[integrity]: https://github.com/ohp1x/privyx/blob/880105f8e0bcc1392ac103c8dc78bd887d0b5250/tests/integration/test_vault_integrity.py#L143-L200

The [CI check job](https://github.com/ohp1x/privyx/actions/runs/50785694632/job/156723151560)
ran all three cases and all nine [Redis vault tests](https://github.com/ohp1x/privyx/blob/880105f8e0bcc1392ac103c8dc78bd887d0b5250/tests/integration/test_redis_vault.py)
with `PRIVYX_TEST_REDIS_URL` set and no skips in either suite. These tests do not measure capacity.

In each case, losing the lock before saving makes the proxy return
`503 privyx_vault_unavailable` without calling the provider. The proxy emits
`proxy.error` with phase `vault` and increments
`privyx_proxy_errors_total{phase="vault"}`. Check the vault's availability
and lock contention. A separate `ephemeral` request still masks and restores
without accessing the stored vault.

## Who can reach it

[Forward mode](forward-proxy.md) requires proxy credentials and binds only
to loopback. The deployment options below apply to transparent and gateway modes.

These two modes **do not authenticate clients**. Anyone who can reach the
port can send requests with their own provider key or with yours if Privyx
holds one (`PRIVYX_API_KEY`).

| Setup | How access is limited |
|---|---|
| Your own machine | The default bind address, `127.0.0.1`. Nothing to do. |
| A container | The proxy listens on `0.0.0.0` inside the container; publish the port on the host's loopback only: `-p 127.0.0.1:8000:8000`. |
| A shared host | Keep Privyx on `127.0.0.1` and put a reverse proxy in front that authenticates callers; see [the gateway token recipe](../tutorials/team-gateway.md#2-decide-who-may-use-it). |
| A private network | A VPN, firewall rules, or security groups that admit only the clients you trust with the provider key. |

`--host 0.0.0.0` (or `host:` in a config file) makes the proxy listen on
every interface. Do that only when one of the last three rows applies.

`GET /health` and `GET /metrics` need no key either. `/metrics` exposes
counts, never content, but those counts say how much traffic you have.

## HTTPS

A client that talks to Privyx over a network sends its prompt, unmasked, to
Privyx. That hop needs TLS as much as the one to the provider.

### Built into Privyx

Give the proxy a certificate and its key:

```bash
privyx proxy --upstream https://api.openai.com \
  --ssl-certfile /etc/privyx/fullchain.pem --ssl-keyfile /etc/privyx/privkey.pem
```

```console
$ curl https://llm.internal.example:8000/health
{"status":"ok"}
```

The same settings exist as `server.tls` in a config file and as environment
variables:

```yaml
server:
  tls:
    certfile: /etc/privyx/fullchain.pem
    keyfile: /etc/privyx/privkey.pem
    keyfile_password: ""     # only for an encrypted key
    ca_certs: ""             # optional CA bundle
```

```bash
export PRIVYX_SSL_CERTFILE=/etc/privyx/fullchain.pem
export PRIVYX_SSL_KEYFILE=/etc/privyx/privkey.pem
```

HTTPS is on when both the certificate and the key are set; with only one of
them Privyx refuses to start. The proxy then serves HTTPS only, in both
modes.

### Behind a reverse proxy

A reverse proxy in front of Privyx can terminate TLS, renew certificates, and
authenticate callers. Privyx then keeps listening on `127.0.0.1` over plain
HTTP.

=== "nginx"

    ```nginx
    server {
        listen 443 ssl;
        server_name llm.internal.example;

        ssl_certificate     /etc/nginx/certs/fullchain.pem;
        ssl_certificate_key /etc/nginx/certs/privkey.pem;

        # Coding agents resend the whole conversation; the 1 MB default refuses it.
        client_max_body_size 32m;

        location / {
            proxy_pass http://127.0.0.1:8000;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            # A client must not choose its session.
            proxy_set_header x-privyx-session "";

            # Streamed replies (SSE) must not be buffered.
            proxy_buffering off;
            proxy_cache off;
            proxy_read_timeout 300s;

            # Keep unmasked request bodies out of nginx's temporary files.
            proxy_request_buffering off;
        }
    }
    ```

    Without `proxy_buffering off`, nginx holds a streamed reply back until it
    is complete, and the client receives it all at once. `proxy_read_timeout`
    should be at least Privyx's own `provider.timeout`, 300 seconds by default.

=== "Caddy"

    ```caddy
    llm.internal.example {
        reverse_proxy 127.0.0.1:8000 {
            # A client must not choose its session.
            header_up -x-privyx-session
        }
    }
    ```

    For a public host name, Caddy obtains and renews the certificate by
    itself.

## Keys and secrets

| Secret | What it is | Where it goes |
|---|---|---|
| Provider key | The key Privyx sends upstream, if it holds one | `PRIVYX_API_KEY`, or `PRIVYX_OPENAI_API_KEY` / `PRIVYX_ANTHROPIC_API_KEY` |
| Anchor secret | Makes a value's token the same in every session | `PRIVYX_ANCHOR_SECRET` |
| Encryption key | Key of the `encrypt` operator | `PRIVYX_ENCRYPT_KEY` |

- Set them through the environment, or have the config file read them with
  `${NAME}` or from a [password manager](configuration.md#secrets-from-a-password-manager),
  so the file itself, which tends to get committed, holds no secret.
  None of them has a command-line flag, since a command line ends up in
  shell history and in `ps`.
- Generate the anchor secret and the encryption key with
  `openssl rand -hex 32`, once, and store them like any other credential.
  A new anchor secret gives every value a new token. A lost encryption key
  makes the stored sessions unrecoverable.
- `privyx config show` prints the effective settings with keys, secrets,
  header values, word lists, and patterns masked, so you can check a
  deployment without printing them.

## Sessions and the vault

The default vault lives in the proxy's memory. That is fine for one process
and for sessions that may vanish on a restart. Otherwise:

| Need | Vault |
|---|---|
| Sessions survive a restart, one host | `sqlite` |
| Several instances, or sessions that outlive a host | `redis` |

Three settings go with a persistent vault:

- **`vault.ttl`.** Sessions hold original values. Without a time-to-live they
  stay until someone prunes them. Set one whenever `session.strategy` is
  `client` or `conversation`, or clients send their own session ids.
- **Protection of the store.** The SQLite file and the Redis instance contain
  the values Privyx hides from the provider. Restrict them like the data they
  mirror, or use the [`encrypt` operator](masking.md#encrypt) so that the
  vault holds ciphertext.
- **A local disk for SQLite.** The database uses a write-ahead log, which does
  not work on a network file system such as NFS.

See [Sessions and vault](sessions.md).

## Running it as a service

Privyx is a single foreground process that logs to standard output and stops
cleanly on `SIGTERM`. A systemd unit to start from:

```ini
# /etc/systemd/system/privyx.service
[Unit]
Description=Privyx privacy proxy
After=network-online.target
Wants=network-online.target

[Service]
User=privyx
Group=privyx
# The provider key and other secrets, as PRIVYX_... lines; mode 0600.
EnvironmentFile=/etc/privyx/privyx.env
# A system user has no home directory to write the audit trail to.
Environment=PRIVYX_AUDIT_PATH=/var/lib/privyx/audit.log
WorkingDirectory=/var/lib/privyx
StateDirectory=privyx
ExecStart=/opt/privyx/bin/privyx -c /etc/privyx/privyx.yaml proxy
Restart=on-failure
# Requests in flight get 5 s to finish after SIGTERM.
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
```

It assumes a virtual environment in `/opt/privyx`
(`python -m venv /opt/privyx && /opt/privyx/bin/pip install privyx`) and a
`privyx` system user. The audit trail and a SQLite vault with a relative path land in
`/var/lib/privyx`. Without `PRIVYX_AUDIT_PATH`, the audit trail would go to
`~/.privyx/audit.log` in the service user's home directory.

For containers, see [Docker](../docker.md).

## Shutdown and restarts

On `SIGTERM` or Ctrl-C, requests still running get five seconds to finish.
Longer ones, such as a long streamed reply, are then cut off: the client sees
the connection close. That fits inside the ten seconds `docker stop` waits
before it kills a container.

Restarting Privyx loses every `memory` session. With `sqlite` or `redis`,
Privyx can reuse saved mappings while the store is available and the session
has not expired. Keeping the same anchor secret makes tokens stable across
restarts, but cannot recover a missing mapping.

## Logs, audit trail, and metrics

- **Application log.** Standard output, as text or as JSON lines
  (`log.format: json`). It never contains request or reply text at the default
  level. `log.file` adds a file that also receives third-party logs; at
  `log.level: debug` it can hold original values and is created readable by
  its owner only.
- **Audit trail.** With audit enabled, failure to open `features.audit.path`
  at startup raises `ConfigError`. Check the directory and file permissions.
  Once running, Privyx writes and flushes one JSON line per event without
  syncing it to disk. If a write or flush fails, Privyx logs `audit write failed`
  and continues the request. Privyx does not queue or retry lost records. An increase in
  `privyx_audit_write_failures_total` counts failed records in that process.
  Check disk space and the process log. See the [audit tests](https://github.com/ohp1x/privyx/blob/880105f8e0bcc1392ac103c8dc78bd887d0b5250/tests/unit/observability/test_audit.py#L308-L360).
  Privyx keeps the file open, so rotate it with
  logrotate's `copytruncate`. See
  [Audit events and metrics](../observability/audit-events.md).
- **Metrics.** `GET /metrics` in the Prometheus text format: events, masked
  entities by type, errors by phase, restored tokens, and response time.
  The counters start at zero with each process, and each process counts its
  own. Even zero audit and vault errors cannot prove the trail is complete
  or that every token maps to the right value.
  With `server.workers` above `1`, a scrape reads whichever worker answers
  it, and Privyx warns about that at startup; for complete numbers, run one
  worker per instance and scrape each. Response time is a summary of `_sum` and
  `_count`, without quantiles.
- **Health.** `GET /health` answers `{"status":"ok"}` as long as the process
  serves requests. It is a liveness check only: it does not call the provider
  or the vault, so it stays green while either is down.

## More than one instance

Privyx keeps no state of its own between requests besides the vault, so
several instances can run behind a load balancer when they share a Redis
vault. Any instance can serve any request of a session.

Give all instances the same anchor secret (or `encrypt` key). Tokens are then
derived from the value. The default `anchor.secret: auto` is each host's own
key, so the same value would get a different token on each instance: set an
explicit secret. With or without one, an instance holds a Redis lock on a
stored session while it masks a request and saves the mapping, so requests of
one session wait for each other. See [Scaling](../architecture/scaling.md).

Run one worker per instance. `server.workers` is an option for a gateway bound
by CPU on one host: in a benchmark of independent sessions, 2 workers served
1.56 times the requests of one, and 4 workers 2.23 times. Each request holds its
session's mapping in memory while it waits for the upstream, about 1.7 MB for a
batch request on a session of 10,000 entries.

One piece of state is per process: the text of Anthropic `thinking` blocks,
which Privyx remembers so that an echoed block still matches its signature.
After a restart, or on another instance, the block is masked again instead,
and the provider may reject the turn if the model wrote a sensitive value in
its thinking. Session affinity at the load balancer avoids that.

## A checklist

- The port is reachable only by clients you would hand the provider key to.
- Clients reach Privyx over HTTPS, or over the loopback interface.
- Secrets come from the environment; the files that hold them are readable
  by their owner only.
- A persistent vault has a `vault.ttl` and is protected like the data it
  mirrors.
- `proxy.passthrough_unknown: false`, unless clients need unmasked paths such
  as file uploads.
- Your own names and terms are in the detector; see
  [Your own names and terms](../tutorials/custom-terms.md).
- Someone reads `privyx audit stats`, or a dashboard on `/metrics`.

## See also

- [Proxy modes and routes](proxy.md): what is forwarded, and with which key.
- [Threat model](../security/threat-model.md) and
  [Limitations](../security/limitations.md).
- [Configuration reference](configuration.md).
