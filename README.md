> [!IMPORTANT]
> **A study project with a long history.**
> `hq` was intentionally created years ago to study hash functions — not as a
> business-targeted solution, though it is fully functional. In the wake of
> current events where AI models weaken hash resistance and eliminate effective
> hash-round hardness (today's SHA-512 is the easy example), a hash-only design
> can be useful for long-term secure storage on a post-quantum / AI time horizon of
> **more than 25 years**.

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/hero-light.svg">
  <img src="docs/hero-light.svg" alt="hq: hash-based identity, signatures, and tamper-evident storage in pure Go" width="100%">
</picture>

# hq

**Hash-based identity, signatures, and tamper-evident storage.**

Pure Go. Minimal dependencies. Post-quantum assumptions without new math.

[![Go Reference](https://pkg.go.dev/badge/paepcke.de/hq.svg)](https://pkg.go.dev/paepcke.de/hq)
[![Go Report Card](https://goreportcard.com/badge/paepcke.de/hq)](https://goreportcard.com/report/paepcke.de/hq)
[![Go Build](https://github.com/paepckehh/hq/actions/workflows/golang.yml/badge.svg)](https://github.com/paepckehh/hq/actions/workflows/golang.yml)
[![License](https://img.shields.io/github/license/paepckehh/hq)](LICENSE)
[![Go Version](https://img.shields.io/badge/go-1.27.5-00ADD8)](go.mod)

<p align="center">
  <img src="https://img.shields.io/badge/BLAKE3-512-3B82F6?style=for-the-badge&logo=go&logoColor=white" alt="BLAKE3-512">
  <img src="https://img.shields.io/badge/SPHINCS+-hash--based-7C3AED?style=for-the-badge" alt="SPHINCS+ hash-based">
  <img src="https://img.shields.io/badge/CGO-free-10B981?style=for-the-badge" alt="CGO-free">
  <img src="https://img.shields.io/badge/CLI+API-pure_Go-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="CLI and API in pure Go">
  <img src="https://img.shields.io/badge/signify-optional-F59E0B?style=for-the-badge" alt="Optional OpenBSD signify compatibility">
</p>

`go install paepcke.de/hq/cmd/hq@latest`

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/established-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/established-light.svg">
  <img src="docs/established-light.svg" alt="hq: established in 2022, 4+ years and 42 tagged releases of continuous development" width="100%">
</picture>

<p align="center">
  <a href="#-why"><kbd>Why</kbd></a> ·
  <a href="#-quickstart"><kbd>Quickstart</kbd></a> ·
  <a href="#-showtime"><kbd>Showtime</kbd></a> ·
  <a href="#-how-it-works"><kbd>How it works</kbd></a> ·
  <a href="#-cli"><kbd>CLI</kbd></a> ·
  <a href="#-security-notes"><kbd>Security</kbd></a> ·
  <a href="AGENTS.md"><kbd>AGENTS.md</kbd></a>
</p>

</div>

---

## 💡 Why

Hash-based cryptography has been studied for decades. It does not need factoring,
discrete logarithms, or a fresh hardness assumption invented last year. `hq`
turns that conservative base into a small, usable tool:

- **Identity from passphrases.** Two passphrases, an owner ID, and a build-time
  KMAC are expanded through a multi-layer KDF cube into SPHINCS+ and optional
  OpenBSD `signify` keys. No raw private key needs to exist on disk unless you
  explicitly cache it with `hq unlock`.
- **Hash-only signatures.** Signing and verification use
  `SPHINCS+` with `BLAKE3-512`. No new post-quantum assumptions are required.
- **Memory- and round-hard key derivation.** The `cubetoken` hash cube layers
  Argon2d, scrypt, PBKDF2, SHA-2, SHA-3, BLAKE2b, BLAKE3, and SHAKE256 across
  configurable memory, layer, and parallelism settings. It is a deliberate
  attempt to make shortcut attacks, including bulk GPU/ASIC and model-assisted
  hash-round reduction, expensive rather than cheap.
- **Files, directories, and executables.** Sign a single file (`.hqs`), a whole
  directory map (`.hqMAP.*.zst`), or a self-contained executable container
  (`.hqx`).
- **Small and portable.** 100 % pure Go, `CGO_ENABLED=0` builds, minimal direct
  imports, usable as both CLI and library (`api.go`).
- **Code-review hashes.** `hq code` adds a compiler-relevant hash that ignores
  comment, formatting, argument-order, and rename noise.
- **Optional OpenBSD `signify` compatibility.** Generate and verify companion
  `.sig` signatures with `HQ_ADD_SIGNIFY=true`.

> [!WARNING]
> **Experimental — not audited.** Do not use this as the only protection for
> security-critical production secrets until it has received independent review.

## 🚀 Quickstart

```shell
go install paepcke.de/hq/cmd/hq@latest
```

Or build from source:

```shell
git clone https://github.com/paepckehh/hq.git
cd hq
CGO_ENABLED=0 go build -trimpath -o hq ./cmd/hq
```

Prebuilt binaries are available on the
[releases page](https://github.com/paepckehh/hq/releases).

Create an identity, sign a file, and verify it:

```shell
hq generate
hq sign notes.txt
hq verify notes.txt
```

`hq` is context-aware: a directory verifies when a `.hqMAP` exists and signs
when it does not; a script signs into an executable `.hqx` container; a `.hqs`
file verifies directly.

## 🎬 Showtime

### Generate an identity

```shell
hq generate
# Owner ID      : paepcke@example.com
# Passphrase ONE: **************
# Repeat     ONE: **************
# Passphrase TWO: **************
# Repeat     TWO: **************
# Layer  ############.#########.#######.#######.######.#####.###########.#########.#######.##.#!
# Name TAG      : TIES25-DE-NIIOAS-SO-F42EMA6WOW
# Time needed   : 1.132897239s
```

The public key is stored in `~/.hq/<NameTAG>`; `~/.hq/me` is a symlink to the
active identity.

### Sign and verify a file

```shell
hq sign notes.txt
# Owner ID      : paepcke@example.com
# Name TAG      : 6HZVBF-QJ-AFFNEA-JF-JVROQIBRRP
# File Name     : notes.txt
# Time Stamp    : Sunday, 30-Oct-22 05:25:53 UTC [1667107553]
# Time needed   : 1.16469552ms

hq verify notes.txt
# Name TAG      : 6HZVBF-QJ-AFFNEA-JF-JVROQIBRRP                       [CONFIRMED]
# File Name     : notes.txt.hqs                                        [CONFIRMED]
# Time Stamp    : Sunday, 30-Oct-22 05:25:53 UTC [1667107553]          [CONFIRMED]
```

You can also verify through a pipe: `cat notes.txt.hqs | hq`, or execute a
signed script directly: `./script.sh.hqx`.

### Sign a directory

```shell
hq sign .
# Files FAIL    : 0
# Files OK      : 4
# Files Total   : 4
# File Name     : .hqMAP.1667107763.2022-10-30T05.29.23Z.zst
# Time needed   : 4.331267865s
```

- `.hqMAP.<timestamp>.<rfc3339>.zst` records every file as a BLAKE3 checksum.
- `.hqMAP.*.zst.hqs` signs the map itself.

### Verify a directory

```shell
echo "MODIFICATION" > notes.txt
hq verify .
# File Name     : notes.txt
# Error Code    : FILE MODIFIED [FILE HASH MISSMATCH]
# File Expected : ac169ead597dac88b2d7223edd85c9895392532cfc7a3c5c29a3fbe3ccba37f2
# File Found    : 5eeef57bc6267c9804f8de7f75f0fac4af3b159f04b4a8a302c28f67450ed6b3
# Files FAIL    : 1
# Files OK      : 3
# Files Total   : 4
```

### More commands

```shell
hq c .                 # directory sign with additional code-review hashes
hq unlock              # cache private key for subsequent operations
hq lock                # wipe cached private key
HQ_ADD_SIGNIFY=true hq generate   # also create OpenBSD signify keys
HQ_ADD_SIGNIFY=true hq sign       # also create a .sig signature
hq pwd myservice       # derive a service-specific password
```

Every subcommand has a one-letter alias: `hq s .`, `hq v .`, `hq c .`, `hq g`,
`hq u`, `hq l`, `hq r`, `hq t`, `hq b`, `hq h`.

## 🧭 How it works

```mermaid
graph LR
    A[Owner ID<br/>Passphrase ONE<br/>Passphrase TWO] --> B[Build-time KMAC]
    B --> C[Hash Cube<br/>9 KDF nodes · N layers]
    C --> D[SPHINCS+ seed]
    C --> E[Optional signify seed]
    D --> F[SPHINCS+ keypair]
    F --> G[File .hqs / Dir .hqMAP / Exec .hqx]
    E --> H[Optional .sig]
    G --> I[Signature +<br/>BLAKE3-512 message hash]
    I --> J[Verify: map · hash · SPHINCS+ root]
    style C stroke:#7c3aed,stroke-width:2px
    style F stroke:#3b82f6,stroke-width:2px
    style J stroke:#10b981,stroke-width:2px
```

Hash-based signatures are well studied and need no new post-quantum assumptions.
`hq` combines them with a deliberately layered, memory- and round-hard KDF cube,
so the long-term story rests on hash functions rather than number theory.

### Key and signature sizes

| Item | Bytes |
| :--- | ---: |
| Public key | 1,056 |
| Private key / seed token | 1,088 |
| Signature | 41,000 |
| Hash | 64 |

All sizes are fixed byte arrays in the Go API.

## 🔐 Security notes

- **Two passphrases.** `ONE` and `TWO` must differ; both are expanded with the
  owner ID and build-time KMAC. Changing the KMAC changes derived keys and
  breaks released-key compatibility.
- **Hash cube policy.** `_memlimit` (default 128 MB), `_layer` (default 1), and
  `_parallel` (default 8) live in `builtTimeOptions.go` and control the cost of
  key derivation. They are part of the security policy and the hard-wired test
  vectors.
- **Unlock cache.** `hq unlock` stores the derived private key under
  `~/.hq/.unlocked/<TAG>`; `hq lock` overwrites and removes it. Keep that
  directory on encrypted storage and out of backups.
- **Executable containers.** `.hqx` payloads are zstd-compressed scripts inside
  the signed envelope. Only `/bin/sh` is enabled by default; other interpreters
  are compile-time disabled. Extracted scripts are written under `/var/tmp` and
  deleted after execution.
- **Padded legacy format.** File hashing streams 32 KiB blocks with the legacy
  padding format to preserve compatibility with existing maps and signatures.
- **Platform support.** Linux, FreeBSD, macOS, and Windows builds via
  GoReleaser, `CGO_ENABLED=0`, amd64 and arm64.

Report vulnerabilities to `alert.git (/AT/) paepcke.de`. See
[SECURITY.md](SECURITY.md).

## 🧰 CLI

```text
usage: hq <action> <opt:target> <opt:timestamp|exec-parameter>

action:
[s]ign      sign mode for <target>
[c]ode      sign mode for <target>, include additional code-review hashes
[v]erify    verify mode for <target>
[r]un       run .hqx exec container
[g]enerate  generate new hq id [or: re-produce public key]
[u]nlock    unlock id [raw sphincs key]
[l]ock      lock [remove] cached raw sphincs key
[p]wd       generate hq id and <target> specific password
[x]pwd      generate hq id and <target> specific legacy password
[t]est      verify crypto functions via hard-wired test vector suite
[b]ench     benchmark
[h]elp      show help
```

`hq` picks the action from the object type: `.hqs`, `.hqx`, directory, pipe,
script, or executable. Bare `hq <dir>` or `hq .` verifies when a matching
`.hqMAP` exists and signs otherwise.

### Environment variables

| Variable | Effect |
| :--- | :--- |
| `HQ_ADD_SIGNIFY` | Also generate OpenBSD `signify` keys and `.sig` signatures |
| `HQ_SIG_ONLY` | Sign executables as normal `.hqs` instead of `.hqx` |
| `HQ_MAP_ONLY` | Generate `.hqMAP` files without a map signature |
| `HQ_MAP_CLEAN` | Remove existing `.hqMAP*` entries before signing |
| `HQ_OWNER` | Set owner ID for batch `generate` operations |
| `NO_COLOR` | Disable colored terminal output |

Environment switches are detected by presence, not value parsing.

### Keystore layout

```text
~/.hq/
├── <TAG>                    public key (first 64 bytes owner, rest base64 SPHINCS key)
├── me                       symlink to active identity
├── <TAG>.signify.pub        optional OpenBSD signify public key
└── .unlocked/
    ├── <TAG>                optional cached base64 SPHINCS private key
    └── <TAG>.signify.seed   optional cached signify seed
```

## 📦 Go API

```go
package hq

cfg := hq.NewConfig()
cfg.FileName = "notes.txt"
cfg.ParseCmd()
if !cfg.RunAction() {
    os.Exit(1)
}
```

The exported surface lives in `api.go`:

- `NewConfig() *Config` — configure action, target, filename, and flags.
- `(*Config).ParseCmd()` — infer action from argv, pipe, extension, or shebang.
- `(*Config).RunAction() bool` — execute generate, sign, verify, run, unlock,
  lock, bench, or self-test.
- `NewHQ(*Config) *HQ`, `HQ.ID`, `HQ.IO` — typed identity and I/O exchange data.
- Constants `PublicKeySize`, `PrivateKeySize`, `SignatureSize`, `HashSize`.

Build the CLI with a thin `main.go`:

```go
package main

import (
    "os"
    "paepcke.de/hq"
)

func main() {
    c := hq.NewConfig()
    c.ParseCmd()
    if c.Action != "version" {
        hq.PrintVersion()
    }
    if !c.RunAction() {
        os.Exit(1)
    }
}
```

[Full API reference on pkg.go.dev](https://pkg.go.dev/paepcke.de/hq)

## 🧰 Under the hood

```text
cmd/hq/           thin CLI entry point
internal/version/ build-time version metadata (ldflags)
api.go            exported Config/HQ types and constants
cli.go            argv, pipe, extension, shebang dispatch
core.go           generate/sign/verify/unlock/lock flows
sphincs.go        SPHINCS+ signing and key validation
hash.go           BLAKE3/SHA-2/SHA-3 helpers and block-padded hashing
cubetoken/        multi-KDF hash cube (9 nodes, N layers, memory-hard)
blake3/           in-tree BLAKE3 fork with a 512-bit wrapper
scrypt/           in-tree scrypt fork exposing the hash constructor
dirSign.go        concurrent directory map signing
dirVerify.go      directory map verification and diffing
execute.go        .hqx container execution policy
ui.go             terminal reports, colors, version, help
builtTimeOptions.go  build-time security and format policy
```

### Built-in self-test and benchmark

```shell
hq test     # hard-wired crypto vectors: cube, SPHINCS+, signify
hq bench    # KDF cube, signing, verification, tag timings
```

### Tests

```shell
go test ./...                         # unit + regression suite
CGO_ENABLED=1 go test -race ./...     # race detector
go vet ./...
go build ./...
make check                            # gofmt, staticcheck, cmd check
```

Regression tests cover key derivation stability, hash formats, directory
signing/verification, executable containers, code-review hashes, unlock cache
round-trips, and CLI dispatch.

## 📚 Docs and references

- Project home: [paepcke.de/hq](https://paepcke.de/hq/)
- API reference: [pkg.go.dev/paepcke.de/hq](https://pkg.go.dev/paepcke.de/hq)
- Releases: [github.com/paepckehh/hq/releases](https://github.com/paepckehh/hq/releases)
- SPHINCS+ framework: Daniel J. Bernstein, Andreas Huelsing, Stefan Koelbl,
  Ruben Niederhagen, Joost Rijneveld, and Peter Schwabe,
  *The SPHINCS+ signature framework*, CCS 2019 —
  [paper](https://cryptojedi.org/papers/spx-20190923.pdf)
- [sphincs.org](https://sphincs.org)
- [yawning/sphincs256](https://github.com/yawning/sphincs256): original
  SPHINCS-256 implementation
- [zeebo/blake3](https://github.com/zeebo/blake3): fast pure-Go BLAKE3
- [NIST FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final):
  stateless hash-based signature standard

## 👯 Sibling projects

Same author, same small-tool philosophy:

- [sphincs](https://github.com/paepckehh/sphincs): stateless hash-based
  post-quantum signatures in pure Go
- [certinfo](https://github.com/paepckehh/certinfo): decode X.509, CSRs, and SSH
  keys
- [tlsinfo](https://github.com/paepckehh/tlsinfo): inspect TLS endpoints and
  certificates

## 🤝 Contributing

Yes, please. PRs, issue reports, benchmarks, and independent review are welcome.
See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).

## 🛡 License

BSD 3-Clause. See [LICENSE](LICENSE).

## 📃 Citation

```bibtex
@misc{hq,
  author = {Michael Paepcke},
  title = {hq: hash-based post-quantum signing and tamper-evident storage in pure Go},
  year = {2022},
  publisher = {GitHub},
  journal = {GitHub repository},
  howpublished = {\url{https://paepcke.de/hq}}
}
```

Special thanks to Daniel J. Bernstein, Andreas Huelsing, Stefan Koelbl, Ruben
Niederhagen, Joost Rijneveld, and Peter Schwabe for the SPHINCS framework, and
to the authors of `yawning/sphincs256` and `zeebo/blake3`.
