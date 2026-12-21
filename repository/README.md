# Kodi distribution – staging only

Proposed Pages URL: https://mrakyn.github.io/vpn-connect-kodi/ (not deployed or confirmed).

The generator creates a static catalogue and bootstrap repository add-on, using SHA-256 package digests. It rejects app versions up to 2.0.0. A supplied hash does not constitute a security audit. It also generates Cloudflare _headers, which GitHub Pages does not interpret; those headers must not be assumed present. Before deployment, verify Kodi download/checksum behavior on GitHub Pages and independently verify signed release assets.

Do not deploy until the security review is complete. For local staging only:

```sh
python repository/build_repository.py --out staging
```

The generator does not upload content. There is deliberately no public Pages output in this baseline.
