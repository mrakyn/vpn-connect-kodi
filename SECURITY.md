# Security policy

## Release status
2.0.0 is a **private development baseline**, not approved for public distribution. No release is currently approved. The next candidate is 2.0.1 after remediation, review and hardware testing.

## Reporting
Before making the project public, enable GitHub private vulnerability reporting in Settings → Security. Report security issues through that private channel when available. Do not post passwords, service credentials, VPN profiles, private keys or unredacted logs in public issues. Until private reporting is enabled, contact the owner through an independently agreed private channel.

## Release gate
Review changes to the root-running VPN and firewall code; pass unit tests and isolated hardware tests including WireGuard, OpenVPN UDP/TCP, Ethernet/Wi-Fi, DNS/IPv6, kill-switch recovery, and boot. Verify the archive and version; publish SHA-256 and independently verifiable release signatures. Document any residual risks. Keep the GitHub account secured with passkeys/2FA and protect the main branch. Do not automatically publish from a push. Signing and deployment workflows are not configured in this initial baseline.
