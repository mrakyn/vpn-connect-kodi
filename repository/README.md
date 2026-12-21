# Kodi distribution – staging only

Proposed Pages URL: https://mrakyn.github.io/vpn-connect-kodi/ (not deployed or confirmed).

The generator creates a static catalogue and bootstrap repository add-on, using SHA-256 package digests. It rejects app versions up to and including 2.0.1. A supplied hash does not constitute a security audit. It also generates Cloudflare _headers, which GitHub Pages does not interpret; those headers must not be assumed present. A separate staging repository confirmed manual install and upgrade of a harmless test script on Kodi. Downloaded catalogue SHA-256 matched; package hash enforcement and unattended updates were not established and the negative test was deferred. Before deployment, complete the remaining security review and independently verify signed or attested release assets. GitHub immutable releases are planned; no release has been approved. Their attestations do not establish that Kodi automatically verifies signatures.

Do not deploy until the security review is complete. For local staging only:

```sh
python repository/build_repository.py --out staging
```

The generator does not upload content. There is deliberately no public Pages output in this baseline.
