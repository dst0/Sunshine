# Hardening

This build of Sunshine is meant for a LAN-only remote desktop: it makes no outbound connections,
announces nothing on the network by default, and does not gain privileges at install time. This page
lists what differs from upstream Sunshine and what that means for setup.

## Defaults

| Option | Default | Effect |
| --- | --- | --- |
| [lan_encryption_mode](configuration.md#lan_encryption_mode) | `2` | Streams on the LAN must be encrypted; clients that cannot encrypt are rejected. |
| [wan_encryption_mode](configuration.md#wan_encryption_mode) | `2` | The same for non-LAN addresses. |
| [origin_web_ui_allowed](configuration.md#origin_web_ui_allowed) | `pc` | The Web UI binds strictly to loopback (`127.0.0.1` / `::1`) and answers only local connections. |
| [mdns_advertise](configuration.md#mdns_advertise) | `disabled` | The host is not announced via mDNS; add it in Moonlight by numeric LAN IP address. |
| [upnp](configuration.md#upnp) | `disabled` | No port forwarding is requested from the router. |
| [address_family](configuration.md#address_family) | `ipv4` | Binds IPv4 only by default (`both` logs `IPV6_FAIRNESS_WARNING` because source-address fairness cannot defend against a `/48` IPv6 tunnel). |

Pairing, streaming and the GameStream HTTPS API still listen on the LAN as before; restrict them
with a host firewall to the client addresses you use (and keep plain HTTP `47989/tcp` closed outside
initial PIN pairing).

## Post-quantum TLS 1.3 & mTLS transport (`sds-http-rs`)

All three HTTP/HTTPS servers (`47989` HTTP, `47984` paired mTLS HTTPS, and `47990` Web UI HTTPS) run
on the in-tree Rust `sds-http-rs` transport (`tokio` + `rustls` + `aws-lc-rs`):

* **Mandatory post-quantum TLS 1.3:** Both HTTPS servers (`47984` and `47990`) enforce `TLS 1.3`
  with the `X25519MLKEM768` hybrid post-quantum key exchange group only. TLS 1.2 and classical
  ECDHE (`X25519`, `P-256`) handshakes are rejected, and TLS session resumption/tickets are disabled.
* **Live keep-alive revocation:** On `47984/tcp`, every request on a kept-alive mTLS connection
  re-verifies that the paired client certificate is still enabled; unpairing or disabling a client
  immediately rejects subsequent requests with `401` and closes the connection. Paired `/serverinfo` also
  exposes sanitized build provenance (`<sdsBuildCommit>`/`<sdsBuildVersion>`) strictly to mTLS peers.
* **Two-stage connection admission, fair-share eviction & deadlines:** All three servers share
  `http::connection_admission_t` with separate `pre_auth` (`64` base, growing up to `128` for busy
  running-handler or parked-response sockets) and `authenticated` (`64`, plus `8` per paired client cert on
  `47984`) budgets, per-source caps (`8` on `47984`/`47989`, `16` on `47990`; loopback coalesced as one
  source), half-pool IPv6 shared-prefix caps (`32` across `fe80::/64%scope`, on-link `/64`, and off-link
  `/56`), dynamic fair-share eviction preferring unprotected sockets over busy ones, a `2 s` TLS
  handshake / first-byte deadline, `10 s` pre-auth lifetime, `5 s` single-deadline header read (`64 KiB`
  cap, `Transfer-Encoding` rejected), and `4` requests per plain-HTTP `47989` connection.
* **Host-state lock, pairing caps & prep-command containment:** `http::host_state_mutex()` serializes
  mutating Web UI handlers and GameStream handlers (except `/sds*` and `/pair`). Unauthenticated `/pair`
  allows parked responses up to `5 min` with peer-EOF watching and caps pending pairing sessions (`32`
  total, `4` per source, `16` per IPv6 group) using dynamic replacement and closed-socket cleanup.
  Pre/post-command hooks (`global_prep_cmd`) time out after `60 s` and terminate the whole process tree
  (`killpg` / Windows no-breakaway Job Object, `5 s` wait).
* **Bounded staging & isolated mic:** `/sds/*` staging reserves declared unwritten bytes (`file_max` per
  client, `2 * file_max` global), enforces a `max(file_min_free_space, 64 MiB)` free-space floor on every
  chunk, shares `file_uploads_max_concurrent` across uploads and drops, and isolates lazy clipboard offers
  per owner/reader (`404 not_found`). Client microphone capture enforces one active session per `(IP, port)`
  and marks Linux PulseAudio streams `PA_STREAM_DONT_MOVE` over ref-counted null-sink modules.

## Web UI credentials

There is no first-run page that creates the admin account: anyone who reached the Web UI first could
otherwise claim it. Create the credentials on the host, as the user that runs Sunshine, **before**
starting Sunshine:

```bash
sunshine --creds <username>
```

The password is read from the terminal without being echoed and must be entered twice. When standard
input is not a terminal, the first line of standard input is used instead, for example
`printf '%s\n' "$PASSWORD" | sunshine --creds admin`. The older form
`sunshine --creds <username> <password>` still works but exposes the password in the process list and
the shell history.

If no credentials exist, Sunshine refuses to start and logs the command above.

Credentials are stored as PBKDF2-HMAC-SHA256 hashes (600000 iterations, 16-byte random salt) in the
credentials file (`sunshine_state.json` by default), which is made readable by its owner only. Hashes
written by older versions (a single SHA-256 round) are still accepted and are replaced by a PBKDF2 hash
on the next successful login.

## Web UI access

With `origin_web_ui_allowed = pc`, open the Web UI from another machine through an SSH tunnel:

```bash
ssh -L 47990:127.0.0.1:47990 <user>@<host>
```

then browse to `https://localhost:47990`. Any local port works (`-L 8443:127.0.0.1:47990` and
`https://localhost:8443`), because the Web UI accepts the `https://localhost`, `https://127.0.0.1` and
`https://[::1]` origins on any port.

Further protections of the Web UI:

* **Login rate limiting & session cookies.** After 5 failed logins from one address within 15 minutes, that
  address is locked out for 15 minutes; after 50 failed logins from all addresses within 15 minutes, every
  login is locked for 5 minutes (atomic in-flight slot reservation serializes one check per source with a
  `10 s` wait cap and counts concurrent checks toward the global ceiling). While locked, the Web UI answers
  `429 Too Many Requests` with a `Retry-After` header and does not check the password, while recording extra
  attempts to renew the source lockout. Non-loopback IPv6 addresses are grouped by `/64` prefix
  (IPv4-mapped IPv6 addresses normalize to IPv4, `::1` and `127.0.0.0/8` share `forget_failures = false` so
  one loopback login does not erase another local user's failure history). Every authenticated response sets
  or renews an `sds_session` cookie (`64`-hex, `HttpOnly; Secure; SameSite=Strict; Max-Age=3600`, capped at
  `64` sessions) bound to the `Authorization` header MAC and credentials fingerprint so an already-logged-in
  admin continues uninterrupted during a source lockout.
* **CSRF protection.** Every state-changing request (`POST`, `DELETE`) **unconditionally requires**
  a valid 64-hex `X-CSRF-Token` header obtained from `GET /api/csrf-token` (valid for 1 hour; query
  parameters are not accepted and `Origin`/`Referer` headers never bypass the token). When `Origin`
  (or `Referer`) is present, it must also match an allowed origin (`https://localhost`,
  `https://127.0.0.1`, `https://[::1]`, or `csrf_allowed_origins`); see the [API documentation](api.md).
* **Content-Security-Policy.** Every Web UI response carries `X-Frame-Options: DENY` and
  `default-src 'self'; connect-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`.
* **Request size & memory limits.** Headers are capped at `64 KiB` under a single `5 s` deadline,
  and `Transfer-Encoding` is rejected. The Web UI accepts bodies up to `4 MiB`, the GameStream HTTP
  server (`47989`) and non-`/sds` GameStream HTTPS routes (`47984`) accept up to `64 KiB`, and `/sds*`
  routes on `47984` accept up to `max(file_chunk_max, clipboard_image_max, clipboard_text_max, file_clipboard ? 12 MiB : 0) + 64 KiB`
  (`16 MiB + 64 KiB` by default) under bounded global (`256 MiB`) and per-client (`128 MiB`) memory leases.
  Larger requests close the connection before body allocation.

## No outbound connections

Sunshine and its Web UI do not contact any external service:

* no update or release checks (GitHub),
* no cover art search or download (GameDB, IGDB); covers are local image files,
* no featured-apps directory,
* no donation or download links in the system tray.

libcurl is no longer linked on Linux. Documentation links in the Web UI remain ordinary links that are
only followed when you click them. `scripts/check-no-external-urls.sh` checks the sources for new URLs
and network APIs.

## No file capabilities

The packages no longer run `setcap cap_sys_admin,cap_sys_nice+p` on the Sunshine binary, so Sunshine
runs with the privileges of the user that starts it.

Without `CAP_SYS_ADMIN`, **KMS capture** (`capture = kms`) cannot open the DRM framebuffers and is not
available. Choose a capture method that works without privileges:

| Desktop | Capture | Notes |
| --- | --- | --- |
| wlroots Wayland (`labwc`, Sway, etc.) | `capture = wlr` | Zero-copy DMA-BUF desktop capture over `wlr-screencopy-unstable-v1` (with `ext-image-copy-capture-v1` used for optional separate pointer cursor capture), works without privileges (including headless `labwc`). |
| KDE Plasma on Wayland | `capture = kwin` | Unprivileged KWin ScreenCast DBus/PipeWire capture inside Plasma Wayland sessions. |
| GNOME on Wayland | `capture = portal` | Uses the XDG Desktop Portal and PipeWire. GNOME asks once for permission to share the screen. |
| Virtual Portal session | `capture = portal-virtual` | Creates a virtual monitor via XDG Desktop Portal (`monitor_mode = virtual`). |
| LXQt or another X11 desktop | `capture = x11` | Works without privileges. |

The trade-off: KMS capture keeps frames on the GPU and scans out whatever is on screen (including the
login screen), but needs `CAP_SYS_ADMIN`, which also grants broad other powers to the process. X11
capture copies every frame through system memory and the CPU, which costs CPU time and some latency,
especially at high resolutions and frame rates. Portal capture hands frames over through PipeWire,
usually as GPU buffers, and only works inside a running Wayland session.

Without `CAP_SYS_NICE`, Sunshine cannot request high-priority GPU contexts; on a busy GPU encoding
latency can increase slightly.

If you decide to grant the capability anyway, do it yourself and be aware that every package update
removes it again:

```bash
sudo setcap cap_sys_admin+p "$(readlink -f "$(command -v sunshine)")"
```

The install scripts still load the `uhid` kernel module and reload the udev rules for virtual input
devices. In dedicated virtual-desktop mode (`SUNSHINE_PRIVATE_WAYLAND_INPUT` on headless `labwc` or
`SUNSHINE_PRIVATE_X11_INPUT` on private Xorg `:97`, or dual-display `capture` combining both), Sunshine
unconditionally disables `/dev/uinput` / `libvirtualhid` and confines pointer/keyboard injection strictly
to the private compositor via `zwlr_virtual_pointer_v1` + `zwp_virtual_keyboard_v1` or `XTEST`.
