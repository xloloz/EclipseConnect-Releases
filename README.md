# Eclipse Connect Releases

Official public beta update feed for Eclipse Connect, owned by xloloz.

- Public website: https://xloloz.github.io/EclipseConnect-Releases/
- Signed runtime manifest: https://xloloz.github.io/EclipseConnect-Releases/latest.json
- The initial installer configures a pinned Ed25519 public verification key.
- GitHub Actions builds the runtime and connected installer, signs them with the
  repository's encrypted Actions signing secret, and deploys to GitHub Pages.
- To release a new beta, replace release/installer.zip with a validated, newer
  organized installer ZIP using the owner's Publish Next Update launcher.
- A weekly Actions job renews the manifest expiration. No PC settings, pairing
  keys, private account data or personal files belong in this repository.
- Do not rotate public-key.txt or the signing secret without an explicit migration
  plan: clients pinned to the old key will reject the new publisher.
- Only trusted maintainers should have write permission; a maintainer who can
  modify the signing workflow could authorize an update. Protect the owner account.
