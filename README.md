# VPN Connect | NordVPN

Independent Kodi add-on for NordVPN using OpenVPN and WireGuard on LibreELEC.

> **Private development baseline: 2.0.0.** Security hardening is pending. Not approved for public distribution. Do not publish an active Kodi repository or enable automatic updates yet.

## Source and supported platform
The baseline was tested by the project owner on Raspberry Pi 4, LibreELEC 11.0.6 and Kodi 20.3. See security review for limitations. Newer platforms need testing; the legacy system components need security updates.

- [Source code](src/service.nordvpn.connect/)
- [Installation and usage manuals (CS/EN/DE)](src/service.nordvpn.connect/docs/)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Distribution tooling](repository/README.md)

## Local tests
Requires Python 3.11 or compatible newer Python. Unit tests use fake Kodi and fake network components; they do not require a VPN account or modify the host firewall.

```sh
python -m unittest discover -s src/service.nordvpn.connect/tests -v
```

The previous audit's reproduction script is private development evidence, not a passing regression suite. It intentionally confirms known 2.0.0 defects. Do not treat it as a release approval.

## License and affiliation
MIT; see LICENSE. Country translation data has separate notices in the add-on source. Independent project, not affiliated with NordVPN or Kodi.
