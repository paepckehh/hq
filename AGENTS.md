# AGENTS.md

## Project

`paepcke.de/hq` is a pure-Go CLI and library for post-quantum file/directory/executable signing and verification using SPHINCS+ with BLAKE3-512, plus an optional OpenBSD `signify` compatibility mode.

Root package `package hq` contains both the library API (`api.go`, exported `Config`/`HQ` types) and the CLI implementation. `cmd/hq/main.go` is a thin entry point calling `hq.NewConfig()`, `c.ParseCmd()`, and `c.RunAction()`.

## Commands

- Build all packages: `go build ./...` (CI and goreleaser use `CGO_ENABLED=0`)
- Build minimal static CLI binary: `make build` (`CGO_ENABLED=0`, `-trimpath`, `-s -w`, version/commit/date linked via `-ldflags`)
- Vet: `go vet ./...`
- Run CLI locally: `go run ./cmd/hq` or `make` (root Makefile delegates to `cmd/hq/Makefile` → `go run -ldflags ... main.go`)
- Format/lint: `make check` (runs `gofmt -w -s .` and `staticcheck`)
- Tests: `go test ./...` (regression tests live in `hq_test.go` and `cubetoken/cubetoken_test.go`; some use subprocess helpers to test `os.Exit`/`errExit` paths). CI still runs only `go build ./...` and `go vet ./...`.
- Race tests: `CGO_ENABLED=1 go test -race ./...` (race requires CGO)
- Crypto self-test: `hq test` (not a Go test; runs hard-wired vectors through the slow KDF cube, sphincs, and signify)
- Benchmark: `hq bench` (also slow; exercises KDF cube)

Cross-platform release builds are done by GoReleaser (`main: ./cmd/hq/main.go`, `CGO_ENABLED=0`, linux/freebsd/darwin/windows, amd64/arm64, stripped + `-trimpath`). Release workflow assumes GitHub hosting and triggers on `v*` tags.

## Versioning and release

- Build version lives in `internal/version/version.go` (`Version`, `Commit`, `BuildDate`; default `Version = "v0.1.62"`).
- Every release requires BOTH: manually update `Version` in `internal/version/version.go` to the new semver tag, and create the matching git tag (`git tag -a vX.Y.Z -m vX.Y.Z`). Keep code and tag in sync.
- Makefile and GoReleaser override `internal/version` via `-ldflags`; GoReleaser links `{{ .Tag }}` so release binaries show the exact tag.
- CLI prints the version line at startup (`hq.PrintVersion()` in `cmd/hq/main.go`); `hq version` prints it too. Library use can call `hq.PrintVersion()`.

## Important gotchas

- **Keep KDF/sphincs tests bounded.** The default cube is intentionally expensive: `_memlimit = 128*1024`, `_parallel = 8`, `_layer = 1`; argon2/scrypt loops can take seconds. Most unit tests bypass KDF with `Layer: 0` or `MapOnly: true`.
- **`go.mod` declares `go 1.27.5`**; workflows use `go-version-file: go.mod`. Trust the local toolchain/go.mod.
- **`builtTimeOptions.go` is format and security policy.** Constants below the "SECURITY POLICY SECTION"/`KEY INCOMPATIBLE` banner (`_hashKMAC`, `_memlimit`, `_layer`, `_parallel`, shebang tokens, interpreter paths) determine derived keys/signature compatibility and hard-wired test vectors in `cryptoVerify.go`. Changing them breaks `hq test` and interoperability with released versions; never edit casually.
- Non-Go/dot directories are ignored by the Go tool: `.attic/`, `.dev/`, `.todo/` hold drafts and experiments (including `cubetoken` scratch notes) and are not part of the build.
- In-tree forks: `blake3/` is a vendored/forked `zeebo/blake3` (adds `New512`; root `hash.go` deliberately imports `paepcke.de/hq/blake3` due to an upstream `hash.Hash` interface issue), and `scrypt/` is an in-tree fork. Edit these in-tree instead of swapping to upstream. `cubetoken/` is the project's multi-KDF "hash cube".
- Fixed-size `[64]byte` helpers (`setByte64`, `hashWrap512`, `pad`/`unpad`) assume exact 64-byte values and panic on mismatch. File/map hashing preserves the legacy 32 KiB block-padded format (`hashPadded`); golden tests lock these outputs.
- `FORCE_COLOR` is documented in README/help but **not implemented**; color is enabled by default and disabled by the `NO_COLOR` env var or `_forceNoColor`.
- `HQ_SIG_ONLY`, `HQ_MAP_ONLY`, `HQ_MAP_CLEAN`, `HQ_ADD_SIGNIFY`, `HQ_OWNER` are detected by env-var presence (`syscall.Getenv`), not value parsing.
- Unlock cache: `hq unlock` stores the raw SPHINCS private key at `~/.hq/.unlocked/<TAG>` and the signify seed at `~/.hq/.unlocked/<TAG>.signify.seed`; `_allowUnlockViaEnv = true` allows signing without prompting when present; `hq lock` overwrites/removes both. Security-policy constants gate this.
- Interpreter policy: only `/bin/sh` (`_sh`) is enabled; `_bash`, `_zsh`, `_fish`, `_js`, `_java`, etc. are `"disabled"` and execution of such containers exits with a policy error. `.hqx` payloads are extracted to a temp file under `/var/tmp` and deleted after execution.

## Keystore layout (`~/.hq/`)

- `<TAG>`: public key file; first 64 bytes are the padded owner, remaining bytes are base64 SPHINCS public key. File mode `0500`.
- `me`: symlink to the active key's `<TAG>`.
- `<TAG>.signify.pub`: optional signify public key (`0440`).
- `.unlocked/<TAG>`: optional cached base64 private key (`0400`), wiped by `hq lock`.
- `.unlocked/<TAG>.signify.seed`: cached base64 signify seed (`0400`), wiped by `hq lock`.
- Name TAG is derived via base32 of `sha512/sha3-256` wrap over `OWNER || KEY` in `genTag()`.

## Signature / container formats (hard-coded offsets)

Changing these requires updating all readers/writers together:

- `.hqs` / `.hqx` layout (`writeSig`, `parseSig`, `readPublicKey`):
  `#!/usr/bin/hq\n` + `#HQS#@@@@@@` or `#HQX#<6-byte token>` + 30-byte TAG + 10-byte Unix timestamp + base64 payload + trailing newline.
  `parseSig` indexes fixed positions (`filesig[16:19]`, `[20:26]`, `[27:57]`, `[58:68]`, payload from `69` to `len-1`). Exec payload base64-decodes to 41000-byte SPHINCS signature followed by zstd-compressed script (`id.IO.SCRIPT = filesig[41000:]`).
- Executable shebang tokens (`#HQX#` + 6-char token: `POSIX=`, `ZSH===`, `FISH==`, `BASH==`, `LUA===`, `PERL==`, `PYTHON`, `JS====`, `JAVA==`, `PWSH==`) are mapped in `generic.go` (`matchShebang`, `matchFileExt`).
- Directory map filenames are `.hqMAP.<unix-ts>.<RFC3339 with '.' instead of ':'>.zst`, length **42** characters. `getMap()` relies on `len(name) == 42` and `name[38:] == ".zst"`; `cleanMapFiles`/`recursiveFileList` use prefix/length checks (`len > 39`, prefix `.hqMAP`). Any format change must update all of these.
- Map plaintext format (zstd-compressed): repeated records of
  `filename\n<64-byte hex blake3>\n` or, with code-review hashes (`hq c` / `hq code`), `filename\n<hash>\n<chash>\n\n`. The verifier parser distinguishes records by checking whether the byte after a hash is another newline.
- `sphincs.go` uses the signify seed from `cubetoken.Generate` (`IO.SIGNIFYSEED`) for both `.signify.pub` generation and `.sig` signing; the unlocked cache persists the seed so cached signing matches the public key.

## CLI action dispatch (`cli.go`)

- `parseCmd()` infers action/target from argv, stdin-pipe state, file type, extension, and first 24-byte shebang (`#!/bin/sh` → plaintext script run, `#!/usr/bin/hqx` → exec verify/run).
- One-letter aliases: `s`, `c`, `v`, `r`, `g`, `p`, `x`, `u`, `l`, `t`, `b`, `h`, `-V`.
- Bare `hq <dir>` or `hq .`: verifies if a matching `.hqMAP` exists, otherwise signs.
- `hq verify <path>` appends `.hqs` when the target lacks `.hqs`/`.hqx`.
- `hq sign` on an executable extension generates `.hqx` unless `HQ_SIG_ONLY` is set.
- Directory/variable length timestamp argument (`hq v . 1633...`) selects map by timestamp prefix (3–10 digits).
- `runAction()` returns `bool`; `main` exits 1 on false. `main` prints the version banner before running actions except `version` (which prints it in `runAction`).

## Architecture and conventions

- Crypto flow: two passphrases (`ONE`, `TWO`, must differ) + owner + build-time KMAC → `cubetoken.Generate()` (9-function multi-KDF cube with argon2/sha2/sha3/blake2b/blake3/shake256/pbkdf2/scrypt layers) → deterministic seeds → `sphincs.GenerateKey` (public/private) and optional `signify` key. Signing hashes `OWNER # TAG # TSS # MSG #` (and compressed script for exec) with extra `#` separators from `multiSliceAppendSEP`.
- Message hashing streams files in 32 KiB blocks via `getMSGHash` / `blake3.New256`.
- Directory signing is concurrent: worker pool sized `CPU` (runtime.NumCPU()), feeder walks directories without following symlink targets, hashes stream, optional code-review hash via `paepcke.de/codereview`. Directory verification diffs map against current filesystem to report new/modified/missing files.
- Error handling convention: internal helpers call `errOut()` (print) or `errExit()` (print + `os.Exit(1)`) rather than propagating errors. Exported `Config` methods return `bool` success flags.
- UI/reporting (`ui.go`) uses package-level mutable globals (`cOFF`, `aON`, `bON`, …, color constants, message labels) mutated by report functions; output goes through `out`/`outPlain`. Keep this in mind for concurrency and testing.
- Package constants/vars use a leading-underscore style for internal identifiers (`_extSignature`, `_me`, etc.). Findings use American/typo-prone spellings in user-facing strings; don't "fix" message strings casually since output formats may be asserted or expected.
- `report()`/`reportDir()` emit the console/UI output; `Silent` suppresses reports (used by benchmarks and auto-detection).
- Exported API surface lives mostly in `api.go` (typed structs with detailed field comments, `NewConfig`, `NewHQ`, methods wrapping unexported implementations). See `README.md` for user-facing behavior/env vars and `hq help`/`hq examples` for CLI syntax.