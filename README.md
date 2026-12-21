# VPN Connect | NordVPN

Independent Kodi add-on for NordVPN using OpenVPN and WireGuard on LibreELEC.

> **Private test candidate: 2.0.1.** Security remediation is partial; offline CI, functional VM and Raspberry Pi 4 regression tests have passed within the documented scope. Not approved for public distribution. Do not publish an active Kodi repository or enable automatic updates yet.

## Source and supported platform
The baseline was tested by the project owner on Raspberry Pi 4, LibreELEC 11.0.6 and Kodi 20.3. See security review for limitations. The 2.0.0 baseline also passed owner functional tests in VirtualBox on LibreELEC 12.2.1 / Kodi 21.3 Generic x86_64. This is not ARM validation. 2.0.1 has passed offline CI, isolated legacy netfilter integration and functional VM tests on that x86_64 platform. 2.0.1 also passed owner functional regression tests on physical Raspberry Pi 4 / LibreELEC 11.0.6 / Kodi 20.3. Physical Raspberry Pi 3/4/5 with LibreELEC 12.2.1, full IPv6 and independent packet capture validation remain pending; legacy system components need security review and updates.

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

See [security review and validation results (CS)](security/SECURITY-REVIEW-2.0.1-CS.md) for measured failover times, evidence, limitations and residual risks. The historical audit reproduction is archived as security/audit_checks_2_0_0.py; current archive checks are in security/audit_checks.py. Neither passing tests nor a GitHub commit constitutes release approval.

## License and affiliation
MIT; see LICENSE. Country translation data has separate notices in the add-on source. Independent project, not affiliated with NordVPN or Kodi.
