# RCPU Core v2.2.19

## Documentation update: legacy CT guidance removed

v2.2.19 is a documentation-only release that ships the corrected README and
current address guidance inside the release artifact.

- README no longer presents the closed legacy CT migration as an active user path.
- Address guidance now reflects the current Bech32 / PQ behavior; `rcpux1...` is
  historical and must not be used for new payments.
- Legacy CT design and sunset documents are marked historical.
- No consensus, wallet, P2P or activation-height change.