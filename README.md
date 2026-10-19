# Rootless OpenVPN SOCKS5 proxy

This Rust workspace is a userspace OpenVPN SOCKS5 app. An application connects to its SOCKS5 listener, and the proxy carries that application's TCP traffic through a selected OpenVPN server. It creates no TUN device, changes no system routes, and needs no root permissions. The current host selection and routing behavior has been built and exercised with a real VPN profile on Linux. Idle shutdown and failover still need live tests. macOS also needs a build and live test.

## The networking model

There are **two distinct TCP connections** in a proxied HTTPS request:

1. The application opens a normal OS TCP connection to the local SOCKS5 listener. SOCKS5 is a short negotiation in which the application asks the proxy to connect to a destination. The application then sends its ordinary HTTPS bytes over that connection.
2. `smoltcp` creates a separate, virtual TCP connection to the destination. It turns those bytes into TCP segments inside IPv4 or IPv6 packets. The OpenVPN client encrypts those IP packets and sends them as UDP datagrams to the VPN server. The server forwards them to the destination.

The OS handles the first TCP connection and the UDP sockets to VPN servers. `smoltcp` handles the destination TCP connection. No OS socket connects directly to the requested website. HTTPS encryption remains between the application and the website; this proxy forwards its bytes and does not terminate HTTPS.

```text
Application ── local TCP / SOCKS5 ──> Proxy
                                      │
                                      ▼
                              DoT + smoltcp TCP/IP
                                      │ IPv4 or IPv6 packets
                                      ▼
                              OpenVPN data channel
                                      │ encrypted UDP
                                      ▼
                              VPN server ──> Website
```

Only applications configured to use this SOCKS5 proxy follow this path. The project does not install a system-wide VPN. DNS lookup of a **VPN server hostname** uses authenticated DNS over TLS (DoT) through the normal internet connection before the tunnel exists; lookup of a **SOCKS destination hostname** uses DoT inside its assigned tunnel. Both default to `1.1.1.1:853`, verify the resolver certificate, and never fall back to plaintext DNS or the OS resolver. Literal VPN server IPs need no DNS.

## Workspace architecture

| Crate | What it owns | Main boundary |
| --- | --- | --- |
| `ovpn-profile` | Parses the supported `.ovpn` directives into remotes, CA, `tls-crypt` key, and timing settings. | Profile text in; typed `Profile` out. No network runtime. |
| `ovpn-client` | OpenVPN UDP session, protected control channel, TLS, authentication exchange, pushed settings, encrypted data packets, keepalives, and key rotation. | Plain IP packets in/out through `Session`; no knowledge of SOCKS5 or `smoltcp`. |
| `ovpn-dns` | Shared authenticated DoT client, DNS message validation, and bounded address results. | Generic async TCP transport supplied by the caller; reusable TLS connections scoped to that client. |
| `ovpn-netstack` | Virtual IP interface, tunneled DoT queries, TCP connections, and IP packet production/consumption using `smoltcp`. | An exclusive `StackOwner` for the host; cloneable `Stack` connection handles and standard async `TunnelStream`s for clients. |
| `ovpn-socks5` | SOCKS5 negotiation and bidirectional stream forwarding, including TCP half-close. | An application-supplied `Connector` returns an async stream. No VPN or packet-stack dependency. |
| `ovpn-ui` | Embedded dashboard with shutdown control, WebSocket feeds, bounded log buffer, and in-memory one-minute chart history. | Transports serialized dashboard frames and log events; no VPN or SOCKS dependency. |
| `openvpn-proxy-app` | TOML config, saved configurations, activation, host discovery, connection manager, sticky routing, tunnel supervision, SOCKS and dashboard listeners, and shutdown. | Executable and composition root. |

The app composes `profile`, `client`, `dns`, `netstack`, `socks5`, and `ui`. The VPN client also uses the profile crate's pure policy types, so parsing and TLS negotiation share one definition of supported TLS versions. The app owns one OpenVPN session and one packet stack **per active VPN host**, connects their plain IP packet streams, and supplies routing/DNS/connection policy to SOCKS through its connector. Reusable crates expose typed errors with `thiserror`; the app adds context with `anyhow` and logs through `tracing`.

### Connection manager and sticky routing

Within the manager, `domain.rs` defines routing identities, host lifecycle types, and idle policies shared with observers. `routing.rs` owns the single routing task, message delivery, and cancellation-safe leases; `routing/state.rs` owns synchronous host selection, sticky accounting, pool transitions, and failover. Telemetry publishes observations using the domain types and defines no routing policy.

The app resolves every profile `remote` to IPv4 endpoints, deduplicates them, and groups ports under each server IP. Host discovery and baseline probing share a 30-second startup budget, with at most four probes running concurrently. Startup finishes earlier if all assessments complete. At the deadline, unfinished probes are cancelled and successful candidates are ranked by latency before accepting SOCKS connections. Each baseline tunnel closes after measurement. On each pool wake, the fastest scored `max_active_vpn_hosts` (default: 16) become selected; other scored hosts remain dormant as failover candidates. Each worker tries its preferred port first, establishes a VPN session and packet stack, obtains a fresh tunneled score, then becomes available for routing. A failed selected host yields its slot to a dormant candidate, preferring candidates that have not failed during the current wake. If none remains, the failed host retries with bounded exponential backoff.

The initial score is the median of three tunneled TCP connection times to `1.1.1.1:443`; at least two must succeed. Baseline and readiness assessments also require an authenticated DoT A lookup for `one.one.one.one` through that host's configured resolver and tunnel. DNS and TCP probes run concurrently; DNS timing does not change the TCP latency score. Logs report tunnel setup time, time spent obtaining the score, and total time for each host. Connected hosts refresh the score every minute on staggered schedules, smoothing new samples with the previous score; probes do not count as client activity. A dormant replacement gets a fresh score before receiving traffic. Scores remain in memory only and are measured again on app restart.

Each minute, host health checks run TCP connectivity and the tunneled DoT lookup concurrently. If the latency assessment fails, the TCP check also tries `8.8.8.8:443` and `9.9.9.9:443`; either successful fallback preserves the TCP result. Both TCP and DNS must work for a healthy assessment. Three consecutive assessments with a confirmed failure in either component end the host session through its normal failure path, clearing assignments and activating a scored standby or retrying the host. Only a jointly successful TCP/DNS assessment resets the failure count. A full local TCP socket table, including capacity failures wrapped by DNS transport errors, makes the affected component inconclusive. Inconclusive assessments neither increment nor reset the failure count unless the other component has a confirmed failure. Health logs identify TCP/DNS status and consecutive failures. The host session owns health tracking; routing receives its usual ready/down transitions.

For a SOCKS hostname, the application connector acquires a route **before DNS**. The manager uses the Public Suffix List to group a registrable domain and its subdomains: `abc.com` and `xyz.abc.com` share an assignment for the same client source IP. Direct IP requests use `(source IP, destination IP)` as the sticky key. A new group chooses among ready selected hosts using latency and current connection count. IPv6 requests require a matching IPv6 route on the selected tunnel. Existing assignments remain fixed until their host fails or they have no TCP connections for 30 minutes. On failure, the manager removes that host's assignments and shuts down its stack, closing existing proxied TCP connections. When the entire pool has no client routes for 30 minutes, all VPN sessions close and sticky state clears. The next request reopens the selected pool.

The sticky table is bounded. If it fills, new groups fail closed rather than silently losing their assignment. DNS for a hostname runs through its assigned host's packet stack, so DNS and TCP use the same VPN. On IPv6-capable tunnels, IPv4 resolution/connection starts first and an IPv6 attempt starts after 250 ms, or immediately if IPv4 fails. The first successful attempt wins; cancellation releases the losing query or socket.

DNS retains up to 16 answers per address family. Connection attempts within a family also start 250 ms apart, advancing immediately when no attempt remains pending. This allows a later address to succeed while an earlier address is unreachable. DNS and all address attempts share a 30-second deadline; successful connection or cancellation releases the remaining attempts.

### Inside the OpenVPN client

- `control.rs` implements reliable OpenVPN control packets over UDP: reset, acknowledgments, ordering, retries, and TLS record transport. `tlscrypt.rs` protects those control packets before TLS sees them.
- `client/tls.rs` builds `rustls` and validates the certificate against the profile CA. When the profile specifies `remote-cert-tls server`, it also requires an explicit key usage extension and server authentication extended key usage.
- `client/key_method.rs` exchanges credentials and key method messages inside TLS. `client/push.rs` parses the server's tunnel address, gateway, DNS servers, peer ID, cipher, and keepalive settings.
- `data.rs` encrypts and authenticates IP packets with AES-256-GCM. It checks packet IDs to reject replays. `client/mod.rs` coordinates the session and rekey states.

The control channel establishes trust and derives data keys. The data channel carries the actual IP packets. They share one UDP socket, but use different packet types and cryptographic state.

Profiles support `tls-version-min` and `tls-version-max`, with TLS 1.2 through 1.3 enabled by default. The bounds apply to initial connections and rekeys. Minimums below 1.2 retain the implementation's TLS 1.2 floor; maximums below 1.2 and conflicting bounds fail validation. `tls-version-min` also supports `or-highest`. Unsupported security directives and unknown options fail profile loading instead of disappearing silently. Native OS setup/script and scheduling options are explicitly ignored because this client owns its userspace networking and never runs profile scripts.

### Inside the packet stack

`Stack` is a cloneable async handle. Its commands go to one `smoltcp` engine task; callers receive connection events through channels. The engine polls a virtual IP device, runs TCP state machines, and emits IPv4 or IPv6 packets to the app according to the VPN server's routes. `ovpn-dns` wraps tunneled TCP streams in TLS for DNS. The device is an in-memory packet queue, not a TUN interface. The engine wakes for commands, consumed connection events, and the next TCP or application deadline; it does not need a dedicated OS thread for `smoltcp`.

`smoltcp` supplies the TCP behavior a SOCKS client expects: connection setup, sequencing, acknowledgments, retransmission, and teardown. The SOCKS handler works with byte streams and connection events; it does not construct TCP or IP headers. Each connection's `StreamWriter` has a bounded upload queue. When that queue fills, SOCKS pauses client reads while continuing to receive responses and monitor tunnel failure. Ready buffered work yields cooperatively without waiting on the timer wheel.

TCP handshakes retain their existing connection deadline. Established connections with outstanding data use a fixed 924.6-second failure limit (about 15 minutes), based on the Linux default `tcp_retries2` reference budget. Healthy idle connections remain open, and writing after an idle period starts a fresh wait for acknowledgements. There is no timeout configuration setting.

## Startup sequence

When configured, the dashboard binds first and remains available during profile loading, host probing, and configuration changes. The optional `[openvpn_config]` section supplies the read-only Default entry. Startup restores the last successfully active configuration using its latest saved settings. On the first launch, it uses Default if present; otherwise the dashboard waits for activation from Configuration. Headless operation requires either a saved startup selection or that section. The SOCKS listener binds after profile validation, but accepts clients only after host discovery and baseline probing. Baseline tunnels close after measurement; serving tunnels start when requests arrive.

```mermaid
sequenceDiagram
    participant App as App
    participant Profile as Profile parser
    participant Manager as Connection manager
    participant Dashboard as Web dashboard
    participant Listener as SOCKS listener

    App->>App: Read config.toml
    opt webui_address configured
        App->>Dashboard: Bind and start dashboard server
    end
    App->>Profile: Read and parse .ovpn
    Profile-->>App: Remotes, CA, keys, options
    App->>Listener: Bind socks5_address
    App->>Manager: Resolve all remotes; group endpoints by server IP
    Manager->>Manager: Assess all candidates, four at a time
    Manager->>Manager: Rank successful candidates; select fastest hosts
    Manager-->>App: Assessments complete; serving tunnels dormant
    App->>Listener: Begin accepting SOCKS5 clients
```

Profile or host discovery errors prevent proxy serving; an enabled dashboard remains available to show the failure. A candidate that fails or does not finish its baseline probe within the startup budget is ineligible; proxy startup fails if none pass. The manager does not benchmark throughput or refresh remote DNS records after startup yet.

## One proxied HTTPS request

This diagram uses `curl --socks5-hostname`, so curl sends the hostname to the proxy. For a direct IP address request, the DNS step is skipped. IPv6 uses the same packet path when the selected VPN host has an IPv6 route. The reverse path follows the same components in reverse order.

```mermaid
sequenceDiagram
    participant Client as Application
    participant Socks as SOCKS5 handler
    participant Connector as Application connector
    participant Manager as Connection manager
    participant Stack as Tunnel stack + DoT client
    participant App as Host worker packet loop
    participant VPN as OpenVPN session
    participant Server as VPN server
    participant Site as Website

    Client->>Socks: Local TCP; SOCKS5 CONNECT example.com:443
    Socks->>Connector: Connect example.com:443
    Connector->>Manager: Select sticky host for (source IP, example.com)
    Manager->>VPN: Wake selected pool; start sessions if dormant
    VPN->>Server: Protected reset, TLS handshake, credentials, PUSH_REQUEST
    Server-->>VPN: Tunnel settings
    VPN-->>Manager: Session established; activate stack and probe latency
    Manager-->>Connector: Lease for one ready host and its stack
    opt Destination is a hostname
        Connector->>Stack: Resolve A or AAAA record
        Stack->>App: TLS-encrypted DNS over tunneled TCP/IP
        App->>VPN: Encrypt packet
        VPN->>Server: UDP data packet
        Server-->>VPN: Encrypted DNS response
        VPN-->>App: Plain IP packet
        App-->>Stack: Deliver TLS-encrypted DNS response
        Stack-->>Connector: Destination IP address
    end
    Connector->>Stack: Connect virtual TCP stream to address:443
    Stack->>App: TCP SYN as IP packet
    App->>VPN: Encrypt packet
    VPN->>Server: UDP data packet
    Server->>Site: Forward TCP connection
    Site-->>Server: TCP response
    Server-->>VPN: Encrypted IP packet
    VPN-->>App: Decrypt packet
    App-->>Stack: Deliver TCP response
    Stack-->>Connector: Connected stream
    Connector-->>Socks: Stream owning its route lease
    Socks-->>Client: SOCKS5 success
    loop HTTPS byte stream
        Client->>Socks: TLS / HTTP bytes
        Socks->>Stack: Write virtual TCP stream
        Stack->>App: IP packets
        App->>VPN: Encrypt and send over UDP
        VPN->>Server: Encrypted data
        Server->>Site: Forward TCP data
        Site-->>Server: TCP data
        Server-->>VPN: Encrypted data
        VPN-->>App: Decrypted IP packets
        App-->>Stack: Deliver packets
        Stack-->>Socks: Async stream read
        Socks-->>Client: TLS / HTTP bytes
    end
```

The application owns a `JoinSet` of client tasks and the connection manager. Shutdown stops accepting clients, cancels and joins client handlers, stops host workers, then stops and joins routing. The manager observes unexpected routing/host task completion while serving. Dropping an owner cancels its task as a fallback during startup cancellation or error unwinding.

Each host worker owns a `HostSession`: its OpenVPN session, packet output receiver, and exclusive `StackOwner`. The stack actor alone changes stack lifecycle state and owns TCP state. Client `Stack` handles carry immutable session routes and connection access; they cannot configure, reset, or inject packets. Each stack also owns its DoT connection pool; a reconnect creates a new stack identity and resolver pool. Probe results from an old identity are rejected by routing. Probe tasks are children of their host session and are cancelled and joined on exit.

One routing actor owns selection policy, sticky assignments, lease accounting, pool idle time, and sticky expiry. Activation messages describe desired membership and preferred endpoints; host workers report actual connection state. Each connected client owns its route lease through its `LeasedStream`. Tokio's bidirectional forwarding allows upload and download to progress independently; write shutdown keeps the socket alive until queued bytes are acknowledged and its TCP write half closes, while reads can continue. A reset with unacknowledged upload data fails the stream.

A separate dashboard actor owns its read model, assignment display index, minute history, and serialized status feed. Routing emits ordered domain observations after assignment, lease, pool, and host changes without awaiting dashboard processing. Host workers own plain byte counters across reconnects and publish absolute totals once per second and on session exit; packet accounting sends no events. The actor computes snapshots every five seconds and answers group pages from its local state. HTTP and WebSocket handlers never query routing. Observations and dashboard queries are eventually consistent; the dashboard retains its last state after core failure. Shutdown joins the dashboard actor after core producers and the HTTP server stop. With the dashboard disabled, event payloads are not constructed and no aggregation task starts.

## Key rotation and failure behavior

OpenVPN may request a new data key, or the client may start renegotiation when its configured interval or packet ID threshold is reached. The client opens a replacement control/TLS state under the next key ID, exchanges key material, and briefly accepts data under old and new keys during the transition. It sends a probe with the new key and retains the old outbound key until it sees authenticated new-key data or a bounded grace period ends. This handoff has had a live test against one server; it is not a complete interoperability test.

The design fails closed for **traffic handled by this proxy**:

- The SOCKS listener begins accepting after startup baseline assessments complete or the shared 30-second discovery/probing deadline expires, provided at least one host passed. The fastest healthy hosts are selected before serving tunnels connect. A request waits for a selected host up to the profile handshake window plus 30 seconds for control setup (60 seconds with the default 30-second handshake window). A failed host clears its assignment; a scored standby may take its slot after a fresh probe. If no host becomes ready, the proxy returns a SOCKS5 network failure. A profile's `hand-window` setting overrides the default handshake window and also limits key renegotiation.
- During a session, SOCKS requests can select only a ready host. A VPN or stack error marks that host unhealthy, clears its sticky assignments, shuts down its stack, and closes its client connections. Other hosts continue serving. Packet ingress delivery failure or a closed packet output channel ends the affected host session. Full packet output and per-connection upload queues apply backpressure. The device queues at most 1,024 incoming IP packets during an output stall; further incoming packets are dropped, allowing protocol retries after output resumes.
- There is no direct-to-destination fallback in the SOCKS or stack crates. If every selected host is unavailable, new requests fail. The manager can activate a scored standby, retries failed hosts when no standby remains, and tries alternate ports; automatic DNS rediscovery and migration of existing TCP connections are not implemented.

This guarantee applies only to traffic sent to the proxy. An application that ignores its proxy setting can still use the ordinary network connection.

## Build and run

The OpenVPN protocol code is Rust. `rustls` uses the `aws-lc-rs` crypto provider, whose build needs a C compiler; an OpenVPN installation is not required.

```sh
cargo build --release -p openvpn-proxy-app
cp config.toml.example config.toml
# Open the dashboard to add a VPN, or define [openvpn_config] in config.toml.
cargo run --release -p openvpn-proxy-app
```

Pass a path as the sole argument to use a config file other than `config.toml`. Application settings (`socks5_address`, `webui_address`, and `dashboard_log_capacity`) stay at the top level. The optional `[openvpn_config]` section holds `profile_path`, `username`, `password`, `dns_override`, `dns_tls_name`, and `max_active_vpn_hosts`. Relative `profile_path` values resolve from the application TOML file's directory. Each VPN's `max_active_vpn_hosts` defaults to 16. Set `webui_address` to enable the dashboard; omitting it starts no web server. When enabled, the dashboard binds before profile loading, SOCKS binding, and VPN probing. A failed dashboard bind stops startup; a later proxy startup or listener failure appears in the dashboard, which stays available until shutdown. `dns_override` optionally sets the IPv4 DoT resolver for both VPN host discovery and SOCKS destination lookups; it defaults to `1.1.1.1`. Server-pushed DNS addresses are not used. `dns_tls_name` optionally supplies the certificate hostname (for example `cloudflare-dns.com`); without it, the certificate must cover the resolver IP. DoT uses TCP port 853 and trusted public certificate authorities. No plaintext bootstrap lookup is needed. Custom resolvers must be reachable before the VPN connects and through the VPN. Resolver connection, TLS, and response failures fail the lookup without plaintext fallback.

```sh
curl --socks5-hostname 127.0.0.1:1080 https://example.com
RUST_LOG=debug cargo run --release -p openvpn-proxy-app
```

With `webui_address = "127.0.0.1:8080"`, open `http://127.0.0.1:8080` for the dashboard. Overview, Hosts, and Routing status update through a WebSocket every five seconds. System and per-host TX/RX and latency charts show the latest 60 one-minute buckets; traffic charts show average bytes per second and latency charts show milliseconds, including on hover. The UI uses Alpine.js components and native JavaScript modules; Alpine and Chart.js load from pinned CDN URLs, so the browser needs CDN access. The Rust binary embeds the entire application assets directory; no Node or frontend build step is required. See [dashboard development](crates/ui/README.md) for the component structure and browser checks. The Hosts tab shows the selected host's assigned groups in a panel with its own scrollbar; entries load in pages and show source IP, destination group, and active or idle state. The dashboard actor maintains a local view from routing and host observations. Group pages read that view; WebSocket status reflects the most recent five-second sample. Dashboard and log WebSockets retry after 5, 10, and 30 seconds, then show Disconnected until the page is reloaded. The Profile tab shows loaded remotes, authentication policy, certificate checks, IPv6 policy, and timing settings for the current activation.

The Logs tab shows recent tracing events and receives new events immediately through its own WebSocket, which is open only while that tab is selected. `dashboard_log_capacity` sets the number of retained entries (default 1000, maximum 20000); each message is capped at 4096 bytes. History loads in batches, and the tab initially renders the latest 2000 matching rows; use Show older to view more. The Minimum level filter includes the selected severity and all more severe events: INFO includes WARN and ERROR. Under heavy logging, a full input queue drops log events and the tab reports the drop count rather than blocking traffic.

When the dashboard is enabled and `socks5_address` is non-loopback, `/proxy.pac` generates a PAC file on each request. For example, set your browser's automatic proxy configuration URL to `http://proxy-host:8080/proxy.pac`. The file routes all URLs through SOCKS5 using the configured SOCKS port, with no `DIRECT` fallback. A specific SOCKS bind IP is advertised as configured; a wildcard bind (`0.0.0.0`) uses the PAC request's hostname, so that hostname must also reach the SOCKS listener. Loopback SOCKS binds do not expose this endpoint. PAC responses disable caching.

The header’s Shut down button asks for confirmation, then requests graceful shutdown of the proxy and its VPN tunnels. It also works during startup or when startup has failed. Anyone with dashboard access can use this control.

The current chart minute is partial; history, counters, and buffered logs reset when the app restarts. The dashboard includes configuration management, activation/restart, and a Shut down button, and has no authentication; it binds only to loopback when configured with a loopback address. Logs can contain destination names and other operational details, so restrict dashboard access accordingly.

`RUST_LOG=info` shows process startup/PID, discovered hosts, SOCKS request parsing, route selection, DoT connection reuse and TLS verification, DNS answers/failure stages, destination TCP attempts, SOCKS replies, transferred bytes, cancellation, and readiness changes. Request logs carry a `socks_connection` span with `connection_id` and client address; DNS adds `query_id`, resolver, address family, and tunnel `stack_id`. The dashboard retains the same context. TCP failures include `stack_id`, `stream_id`, peer/local port, close reason, TCP state, and queued/delivered/unacknowledged byte counts. Received FIN/RST headers and outbound FIN/RST packets carry stack/stream IDs, sequence/ACK numbers, window and hop limit. Incoming control events include the preceding TCP/read state, local write shutdown, observed peer FIN, application idle time, and byte/queue counts. SOCKS forwarding logs first I/O, EOF, shutdown and I/O errors by client/destination side; final side summaries retain byte counts after failure or cancellation. Normal TCP close cleanup is at `debug`; packet payloads are never logged. Redirected logs omit ANSI colors. Latency measurements and per-host rankings are at `debug`; `info` retains one startup probe summary and host readiness changes. `RUST_LOG=debug` adds retries and per-host activity. `RUST_LOG=trace` adds packet flow details. `socks5_address = "0.0.0.0:1080"` accepts clients from other machines. The proxy has **no SOCKS authentication**, so choose the bind address and network exposure accordingly. `config.toml` contains credentials; it and `*.ovpn` are ignored by Git.

For a browser speed test, run the release build with `RUST_LOG=debug`. `VPN route acquired` and `VPN destination connected` include `stack_id`, route acquisition time, and total connection setup time. `SOCKS5 connection finished` reports total elapsed time and transferred bytes in each direction. Hosts and packet stacks report 10-second traffic windows. `packet stack activity` includes command, timer, and consumer wakeups, timer lateness, time spent per pass, full 4 KiB reads, event queue stalls, and the largest queued TCP write. Share these summaries and the matching `VPN host traffic` lines when investigating a slow request; debug logs also contain destination names.

## Saved configurations and activation

The Configuration tab manages multiple named VPN entries, with one active at a time.
Application listener settings remain fixed for the process lifetime. A default VPN is optional:

```toml
socks5_address = "127.0.0.1:1080"
webui_address = "127.0.0.1:8080"

# Omit this section to start the dashboard without an active VPN.
[openvpn_config]
profile_path = "client.ovpn"
username = "your-user"
password = "your-password"
max_active_vpn_hosts = 16
# dns_override = "1.1.1.1"
# dns_tls_name = "cloudflare-dns.com"
```

Existing installations must move their top-level VPN fields into `[openvpn_config]`.
The Default entry is read-only through the API and dashboard; changing its application
TOML settings requires restarting the executable. The referenced default `.ovpn` is
read again when Default is activated.

Custom entries contain a name, username/password, uploaded `.ovpn`, optional DoT resolver and TLS hostname,
and host limit. They are stored as `configs/<id>.toml` **under the current working directory**,
regardless of the application TOML file's location. Each record contains metadata plus
an `[openvpn_config]` section with the credentials and inline profile text. No database
or runtime asset directory is required. The directory is ignored by Git. On Unix, newly
created storage directories use mode `0700` and records use `0600`. Records contain
credentials in plaintext; files are flushed and atomically replaced when saved.

Saving validates the supported profile syntax and required credentials without opening
a VPN session. It does not change a running proxy. Editing can retain the existing password
and profile, replace either, or explicitly clear the password when the profile permits it.
API responses contain only metadata, never passwords or profile contents. Revisions reject
stale edits and activation requests. Up to 64 custom entries are supported; uploaded
profiles are limited to 256 KiB.

Activate (or Restart for the active saved revision) validates and captures the selected
revision, closes and joins existing SOCKS clients and VPN/routing workers, resets dashboard
status/counters/chart history, then runs host discovery and baseline assessment again.
The HTTP server and logs stay available. A failed activation leaves the proxy unavailable
and the dashboard usable for another activation; it does not silently select another VPN.
Existing TCP connections cannot survive activation. Saving changes leaves the running
settings unchanged; they take effect on explicit activation or the next app restart.

Saved entries survive executable restarts. Each successful activation atomically stores
only its configuration ID in `configs/active.toml`; no old settings or profile copies are
preserved. Startup loads that entry's latest saved settings, including in headless mode.
A failed switch does not replace the last successful selection. With no startup selection,
it uses Default if configured; otherwise the dashboard waits for a selection.

Custom entries can be deleted with confirmation. Default is read-only, and a running or
starting configuration must be switched away from before deletion. Deleting an entry also
clears its startup selection when applicable. IDs are never intentionally recycled, so a
stale browser cannot modify a newly created entry after deletion.

If the selected configuration or referenced OpenVPN profile file is missing, the app emits
an ERROR log and displays a prominent red alert across dashboard tabs. It keeps the
dashboard available for restoring the file or choosing another configuration; it does not
silently switch VPNs. A successful selection clears the warning.

The app's
configuration service owns persistence and prepared activation requests; the lifecycle loop
alone owns the running proxy. HTTP depends on a separate `ConfigurationControl` interface,
while `DashboardSource` remains read-only. Old observation producers are joined and drained
before the dashboard resets, and each activation has a generation to invalidate cached
profile, host, and rate data in the browser.

## Current scope

Supported profiles use UDP/IPv4 to reach the VPN server, an inline CA, `tls-crypt` v1, and AES-256-GCM. Username/password is supported when required. The SOCKS5 listener stays on the configured IPv4 address and supports unauthenticated TCP CONNECT to IPv4, IPv6, and hostnames. The client requests IPv6 by default using Proton VPN's `UV_IPV6=1` peer flag, including during key renegotiation. Profiles may include `push-peer-info` and `setenv UV_IPV6 1`; `setenv UV_IPV6 0` disables this request, and `block-ipv6` takes precedence. IPv6 destinations work only when the chosen VPN server pushes an IPv6 tunnel address and route and neither the profile nor server blocks IPv6; otherwise the request fails closed. Hostnames use tunneled A and AAAA queries on IPv6-capable hosts and can fall back to IPv4. UDP ASSOCIATE and throughput-based host selection are not implemented. macOS behavior remains unverified.
