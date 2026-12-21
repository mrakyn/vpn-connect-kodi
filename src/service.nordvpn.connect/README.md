# VPN Connect 2.0.1 | NordVPN

Independent Kodi add-on, not an official NordVPN product. Requires a valid NordVPN subscription.

## Compatibility
Target platform: Raspberry Pi 4, LibreELEC 11.0.6, Kodi 20.3, Python 3.11.2, OpenVPN 2.5.8 and Linux WireGuard. 2.0.0 also passed functional tests in VirtualBox on LibreELEC 12.2.1 / Kodi 21.3 Generic x86_64. The 2.0.1 candidate is not yet validated on either environment or on Pi 3/5.

## Installation / Instalace / Installation
- Disable Always-on (this restores direct Internet access), disconnect VPN and securely back up private add-on data before an update.
- Install the ZIP through Kodi's add-on browser using Install from zip file. Do not unpack it on the target. Restart Kodi.
- Open VPN Connect from Program add-ons. Enter NordVPN service credentials for OpenVPN, or import a compatible WireGuard client profile containing your own private key.
- Verify connection and protection before re-enabling Always-on.
- Disable Always-on and disconnect before uninstalling.

## User manuals / Uživatelské příručky / Benutzerhandbücher
The complete guides are in `docs/`. Each has Word (.docx), PDF (.pdf) and UTF-8 text (.txt) editions:
- Czech: VPN-Connect-2.0.0-Manual-CS
- English: VPN-Connect-2.0.0-Manual-EN
- German: VPN-Connect-2.0.0-Manual-DE

They explain setup, profiles, server selection, failover, the live graph, statistics, detection of Ethernet/Wi-Fi, security limitations, and emergency recovery.

## Protection and limitations
The IPv4 tunnel, optional Kill Switch, DNS redirection and IPv6 blocking are retained from 1.7.0. Enabling these controls is not proof of leak-free operation. Always-on is experimental and may block connectivity, including remote recovery; use only with local recovery access. Automatic server failover and unrestricted server selection are unavailable while Always-on is active. The server catalog depends on NordVPN metadata; automatic profile generation requires an existing compatible WireGuard profile, not a login token. Private keys and service credentials are stored locally with restricted permissions, not encrypted. Never share them or unredacted logs.

Eleven UI languages: Czech, English, German, Italian, Polish, Russian, Simplified Chinese, Japanese, Spanish, European Portuguese and Arabic. Rendering depends on Kodi fonts and skin; Arabic layout is not fully mirrored.

## Release status
2.0.1 hardens firewall verification, TLS and private file reads and introduces faster reconnect detection with optional TCP reachability checks over the tunnel to 1.1.1.1 and 9.9.9.9 when automatic failover is enabled. See the 2.0.1 update notes in docs/. Full packet capture and ARM hardware validation remain pending.

## Licenses
MIT (see LICENSE). Country-name translation data notices in resources/lib/locales/ISO-CODES-COPYRIGHT and ISO-CODES-LGPL-2.1.
