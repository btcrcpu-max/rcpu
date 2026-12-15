# RCPU Release Process

This document describes the process for building, signing, and publishing
RCPU Core releases.

## Versioning

RCPU uses a three-part version number: `vMAJOR.MINOR.PATCH`

- **PATCH**: Bug fixes, doc updates, minor consensus parameter adjustments
  (e.g., new checkpoints)
- **MINOR**: New features, consensus parameter changes that require node
  upgrades
- **MAJOR**: Breaking changes, hard forks

The underlying Bitcoin Core version is tracked separately in `src/clientversion.h`
and `configure.ac`.

## Automated release gate

Never create a release tag by hand. Install the hook once:

```bash
contrib/install-hooks.sh
```

Then write `doc/release-notes-vX.Y.Z.md` and run:

```bash
contrib/release.sh vX.Y.Z
```

`contrib/release.sh` updates `configure.ac` and `README.md`, commits, creates
the signed tag, and only then runs `contrib/release_preflight.sh`. Preflight
reads **the tag's own tree** (`git show <tag>:...`), not the worktree, so a tag
pointing at an old commit cannot be made to pass by editing the worktree.
On failure the script deletes the local tag and rolls back the release commit.

The pre-push hook re-runs the same tag-tree preflight and verifies the
signature, so a tag whose version files disagree with the tag is rejected
before it reaches GitHub. Both Release Full and Release GUI run the preflight
in `tag-guard`, before Linux/Windows/AppImage builds.

Preflight requires all of:

- tag format `vX.Y.Z` and the tag exists;
- `configure.ac` in the tag tree equals the tag;
- `README.md` in the tag tree says `**Current release**: **vX.Y.Z**`;
- `doc/release-notes-vX.Y.Z.md` exists in the tag tree and is non-empty.

The pre-push hook additionally requires a valid signature; the release
workflow's `tag-guard` verifies the signature before building.

If a release build fails, do not publish assets or re-point the tag. Fix the
problem, bump to the next patch version, and create a new signed tag.

### Tag visibility decision

Node release tags are public source markers; binaries are published only after
the full Linux/Windows workflow succeeds. A failed `tag-guard` is followed by
the `tag-reject` job, which deletes the just-pushed node tag. This still leaves
a short public window, so the tag is never a substitute for a successful
Release page. For risky releases, use a `-rcN` branch/tag and a
workflow_dispatch dry build before creating the final signed tag.

## Building Release Binaries

### Prerequisites

- Ubuntu 22.04 LTS (or matching CI environment)
- All build dependencies (see [INSTALL.md](../INSTALL.md))
- GPG key `934D 5BC9 5DD4 B3AC FEF5 21B9 5476 3350 1FE4 B8EE`
  (public key in `RCPU-DEV-GPG-KEY.asc`)

### Build Steps

1. Create the release commit and tag through the guarded script (use the
   version being released, e.g. `v1.0.23`):

```bash
   contrib/release.sh v1.0.23
   ```

   The script creates the signed tag only after the version files and release
   notes pass preflight. Push the commit and tag only after reviewing them.

2. Build on a clean Ubuntu 22.04 environment:

   ```bash
   git clean -x -d -f
   sudo apt-get install -y build-essential libtool autotools-dev automake \
     pkg-config bsdmainutils python3 cmake curl ca-certificates patch \
     libevent-dev libboost-dev libsqlite3-dev
   sudo bash scripts/build-randomx.sh
   ./autogen.sh
   ./configure --without-gui --disable-bench
   make -j$(nproc)
   # Scoped test gate (see .github/workflows/ci.yml "make check scope"):
   #   ./src/test/test_bitcoin --run_test=blind_tests,confidential_validation_tests,\
   #     randomx_tests,dualalgo_tests,logging_tests,coinbase_confidential_tests,\
   #     group_outputs_tests,pow_tests,argsman_tests,tx_verify_tests,\
   #     transaction_tests/ct_taproot_sighash_single_is_rejected:transaction_tests/ct_nonce_shape_validation,\
   #     validation_block_tests,serialize_tests,bip324_tests,wallet_tests
   # Plain `make check` still cannot pass: the Bitcoin-legacy data-driven suites
   # (sighash, transaction, txpackage, script_standard) assume upstream
   # serialization, and several suites select ChainType::MAIN, which RCPU
   # disables on purpose. Re-enabling them is tracked as follow-up work.
   ```

3. Create the tarball:

   ```bash
   VERSION=1.0.25      # must equal the tag being released
   make install DESTDIR="$PWD/stage"
   tar -czf rcpu-${VERSION}-x86_64-linux-gnu.tgz \
     -C stage/usr/local/bin rcpud rcpu-cli rcpu-tx rcpu-util rcpu-wallet
   ```

4. Generate checksums (same name as the `release-full.yml` CI job):

   ```bash
   sha256sum rcpu-${VERSION}-x86_64-linux-gnu.tgz > SHA256SUMS.txt
   ```

5. Sign the checksums with a detached signature and **upload the resulting
   `.asc` file** — the release workflow publishes `SHA256SUMS.txt` and
   its detached signature `SHA256SUMS.txt.asc`:

   ```bash
   gpg --detach-sign --armor SHA256SUMS.txt
   # produces SHA256SUMS.txt.asc; both files must be uploaded
   ```

### Reproducible Builds

RCPU inherits Bitcoin Core's Guix-based reproducible build system from
`contrib/guix`. The Guix configuration is **not yet customized for RCPU
binaries**; RCPU releases are **not** advertised as reproducible builds. Until
Guix is fully adapted:

- Releases are built on Ubuntu 22.04; built the same way they are expected to
  be reproducible, but this is **not** cryptographically verified.
- Future releases may integrate Guix for cryptographically verified
  reproducibility; this will be announced before being claimed.

### Gitian (Legacy)

Bitcoin Core's Gitian build scripts remain in `contrib/guix` (migrated to Guix).
RCPU does not maintain separate Gitian descriptors. Contributors familiar with
the Bitcoin Core build process can adapt the Guix configuration for RCPU.

## Signing Policy

- **One key, one signer**: Only the key `934D 5BC9 ... 1FE4 B8EE` signs releases.
- **Tags must be signed** (`git tag -s`); commits do not require signatures.
- Tags must be signed with key `934D 5BC9 5DD4 B3AC FEF5 21B9 5476 3350 1FE4 B8EE`.
- The private key is held by the RCPU Dev Team (`rcpudevs@proton.me`).
- The public key is committed to the repository as `RCPU-DEV-GPG-KEY.asc`.
- Verify signatures:

```bash
   gpg --import RCPU-DEV-GPG-KEY.asc
   # Releases publish a detached signature; verify it against the checksums,
   # then verify the checksums against the tarball.
   gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
   sha256sum -c SHA256SUMS.txt
   ```

## Release Checklist

1. [ ] Scoped unit gate is green (the sixteen `--run_test` suites listed above,
       as enforced by CI). Plain `make check` is **not** a release gate today —
       see the note in step 2; re-enabling the remaining suites is follow-up work.
2. [ ] Release notes written in `doc/release-notes-vX.Y.Z.md`
3. [ ] `contrib/release.sh vX.Y.Z` created the commit and signed tag
4. [ ] `contrib/release_preflight.sh vX.Y.Z` passes (the hook also runs it)
5. [ ] Git tag created and signed with the release key
6. [ ] Binaries built on clean environment
7. [ ] SHA256SUMS.txt generated and signed (`SHA256SUMS.txt.asc`)
8. [ ] GitHub Release created with tarball, SHA256SUMS.txt and
      SHA256SUMS.txt.asc
9. [ ] `doc/consensus-params.md` matches `chainparams.cpp` (chainwork / assumevalid / checkpoints)
10. [ ] For CT strict-rules releases: re-read `getblockcount` from the release
       node, freeze `nCTStrictRulesHeight` (recommended `final_tip + 2016`,
       or `+ 2880` for a longer window), update `chainparams.cpp`,
       `doc/consensus-params.md` and the release notes together, and record
       the tip/formula/estimated activation date in the notes.
11. [ ] Announcement on Telegram
