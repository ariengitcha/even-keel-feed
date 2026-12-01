# Even Keel data feed

A small, public, signed file that tells the Even Keel app Apple's latest macOS and XProtect versions.
Data only: no code, no user data. The app checks each Mac against it **on the Mac**; nothing about any Mac is sent here.

- `feed.json`: the data. `feed.json.sig`: an Ed25519 signature over its exact bytes.
- Built daily by `.github/workflows/feed.yml` from Apple's public software list and the SOFA feed (macadmins.io).
- The app only accepts a feed that is signed by a key built into the app, newer than the last one it accepted,
  not expired (7 days), and within sane bounds. Otherwise it keeps the last good feed.
- `feed-public-key.txt`: the public half of the signing key, so anyone can verify the feed.
