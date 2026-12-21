2.0.1 (2026-12-21) — private test candidate
- Verify firewall against generated rules, reject drift and duplicate hooks; attempt repair before teardown.
- Normalize OpenVPN server identity to exact CN, require TLS 1.2 or newer.
- Shorter connection and reconnect deadlines; optional failover liveness checks; one authentication retry after prior successful connection.
- Restrict private credential and WireGuard profile reads; preserve all languages and original manuals.
- LibreELEC 12.2.1 / Kodi 21.3 Generic x86_64 was tested with 2.0.0; this update and ARM hardware require retesting.

2.0.0 (2026-12-21)
- Release packaging and reviewed user guides in Czech, English and German (DOCX, PDF, TXT).
- Eleven interface languages retained. All executable Python, network rules and UI assets unchanged from 1.7.0.
- Hardware validation of this exact release is pending; earlier hardware tests confirmed WireGuard and OpenVPN UDP failover, boot guard and clock restoration.

1.7.0 (localization release)
- Eleven UI languages: Czech, English, German, Italian, Polish, Russian, Simplified Chinese, Japanese, Spanish, Portuguese and Arabic.
- Automatic Kodi language detection and persistent manual override; dashboard updates without reconnecting.
- Localized country names, statistics, protection warnings, settings and diagnostics labels.
- Technical log output remains original; Arabic and CJK rendering depends on Kodi fonts/skin.
- VPN, firewall, Always-on and failover implementation unchanged.

1.6.0 (test release)
- Standard-server catalog by country for WireGuard and OpenVPN, bounded pagination and cache.
- Generate individual WireGuard profiles from an explicitly selected compatible seed, without overwriting existing files.
- Global/country recommendations, manual server and favorites support generated profiles.
- Optional guarded same-country, same-protocol failover: prepare up to three backups during a connected session, rotate only after retry and guard verification.
- Always-on remains pinned to saved server. No profile/API fetch during protected outage; no automatic firewall release.
- Prior dashboard, traffic history, graph, manual saved profiles and reconnect retained.

1.5.0 (test release)
- Live 60-second tunnel RX/TX chart, common automatic Mb/s scale, no network probes.
- Optional Quick connect best server: OpenVPN provider recommendations / WireGuard lowest advertised load among verified imported standard profiles.
- Explicit best-server selection in country/server menu. Existing manual, favorites, defaults and boot guard unchanged.
- Retain last failed connection attempt across automatic retries.
- No automatic WireGuard profile generation or failover in this release; planned for 1.6.0.

1.4.2 (test release)
- Store local clock checkpoint in standalone Always-on directory (30 s during verified connected session and orderly disconnect)
- Restore clock forwards only after boot firewall and before Kodi VPN connection; no NTP exception
- Missing/invalid checkpoint or clock permission failure retains protection and reports diagnostics
- Re-enable Always-on after upgrading to install new standalone boot code
- 93 passed tests, 1 skipped; physical clock-restore test pending

1.4.1 (test release)
- Fix LibreELEC platform detection: quoted and unquoted ID, exact match, no shell execution
- 84 passed tests, 1 skipped; physical boot test pending

1.4.0 (experimental boot protection)
- Optional persistent Kill Switch, independent early systemd unit before ConnMan and Kodi
- Restore exact saved numeric VPN endpoint and normal session firewall at boot, no unprotected bootstrap
- Preserve protection on manual disconnect and Kodi stop; explicit disable unlocks Internet
- Separate standalone emergency recovery outside add-on directory
- Preserve 1.3.0 features when disabled; pin server/protocol while enabled
- 82 passed tests, 1 skipped; real LibreELEC boot ordering and live leak tests pending

1.3.0 (test release)
- Optional manual 5-probe tunnel-bound TCP latency test, median/min/max and failed connection attempts
- Single or 3-run speed measurements with median, range and device-wide CPU during test
- Live aggregate CPU utilization and thermal zone 0 temperature
- Local bounded session, daily traffic and measurement history; today/month totals; clear after disconnect
- Checkpoint every 60 s; recover interrupted sessions after restart; statistics errors isolated from VPN state
- Preserve 1.2.1 OpenVPN/WireGuard routing and firewall; no pre-boot always-on guard in this release
- 73 passed tests, 1 skipped

1.2.1 (test release)
- Fix interface alias on LibreELEC BusyBox ip through sysfs; verify ownership before configuring WireGuard
- Full iproute2 alias fallback and more specific ip errors (never expose wg key diagnostics)
- Test BusyBox compatibility and cleanup on failure of both ownership methods

1.2.0 (test release)
- Import official one-peer IPv4 WireGuard profiles locally in Kodi; multiple profiles and selection
- Manage own wgvpnconn, endpoint route and split-default routes via wg/ip, no wg-quick required
- Require a fresh WireGuard handshake and monitor link; preserve OpenVPN UDP/TCP
- Reuse session kill switch, DNS/IPv6 rules, traffic counters and tunnel-bound speed test
- Private key kept in private local profile and transient 0600 setconf file; never included in status or logs
- Add simulated import, route, handshake, recovery, firewall and service regression tests

1.1.1 (test release)
- Validate actual DNS output interface in mangle POSTROUTING after DNAT reroute
- Keep strict forwarding and DNS destination checks; install guard before OUTPUT exception
- Retain egress guard if filter cleanup fails; support existing 1.1.0 markers
- Preserve all 1.1.0 features and settings

1.1.0 (test release)
- Optional session kill switch using own IPv4 OUTPUT/FORWARD chains and direct private LAN exceptions
- Conventional DNS redirection and filtering, IPv6 blocking; default off; fail if tools unavailable
- Protection retained through unexpected VPN loss; explicit disconnect releases rules
- Unique tunnel tunvpnconn, session RX/TX counters, live bitrate and user-initiated HTTPS speed test
- Country flags, status colours, improved diagnostics
- Emergency recovery script and acceptance tests

1.0.2
- Detect usable IPv4 uplink from default routes and link carrier, without hard-coding eth0 or wlan0
- Clear VPN state/IPs immediately on local network loss; wait and reconnect to selected server when network returns
- Reconnect on active network interface change; respect reconnect option
- Ignore server-pushed ping-restart/ping-exit and redirect-gateway settings to keep intended local timeout and def1 routing
- Hide repetitive management poll lines in diagnostics; reduce log verbosity

1.0.1
- Preserve official NordVPN remote ports including 1231-1234 for UDP/TCP
- Validate global and per-remote protocol; reject invalid port numbers
- Stop retrying malformed profiles
- Verified parsing of live cz118 UDP/TCP profiles

1.0.0
- LibreELEC 11 / Kodi 20 first test release
- OpenVPN TCP/UDP, country and server selection, Quick Connect
- Background service, reconnect, favorites, diagnostics, EN/CS UI
- IPv4 route handling; no kill switch, DNS/IPv6 protection or NordLynx
