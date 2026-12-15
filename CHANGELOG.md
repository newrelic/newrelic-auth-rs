# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

New changes are added as change files in `.changelog/`, not here: the release moves them into this file. See [CONTRIBUTING.md](CONTRIBUTING.md#changelog).

## Unreleased

## v0.8.0 - 2026-12-15

### 🚀 Enhancements
- Added a `--version` flag to print the CLI version.

### ⛓️ Dependencies
- Updated rust crate tokio to v1.54.2
- Updated alpine/kubectl to v1.37.4
- Updated tokio-tracing monorepo

## v0.7.1 - 2026-12-10

### 🐞 Bug fixes
- Replaced the unmaintained chrono with jiff. `Token::new` now takes a `jiff::Timestamp` instead of `chrono::DateTime<Utc>`, and fractional seconds in the serialized `expires_at` no longer keep trailing zeros.

### ⛓️ Dependencies
- Updated rust crate uuid to v1.29.3
- Updated alpine/kubectl to v1.37.3
- Updated rust to v1.100.1
- Updated rust crate jsonwebtoken to v12
- Updated rust crate clap to v4.6.10
- Updated rust crate rstest to v0.29.1
- Updated rust crate jiff to v1.1.1
- Updated rust crate sha2 to v0.11.3
- Updated rust crate http to v1.6.0
- Updated rust crate rcgen to v0.14.12
- Updated rust crate serde_json to v1.0.157
- Updated rust crate serde to v1.0.230

## v0.7.0 - 2026-10-22

### 🚀 Enhancements
- CI now lints GitHub Actions workflows via actionlint.

### ⛓️ Dependencies
- Updated rust crate uuid to v1.28.0
- Updated rust crate serde_json to v1.0.154
- Updated rust crate sha2 to v0.11.1
- Updated rust crate tokio to v1.54.1
- Updated rust crate rstest to 0.28.0
- Updated rust to v1.99.1
- Updated rust crate httpmock to 0.9.0

## v0.6.1 - 2026-10-09

### ⛓️ Dependencies
- Updated rust crate thiserror to v2.0.21
- Updated alpine/kubectl to v1.37.1
- Updated rust to v1.99.0
- Updated rust crate uuid to v1.27.0
- Updated rust crate tokio to v1.53.2

## v0.6.0 - 2026-09-23

### 🚀 Enhancements
- Support setting up CLI values through environment variables

## v0.5.4 - 2026-09-21

### 🐞 Bug fixes
- Include ca-certificates into the Docker image

## v0.5.3 - 2026-09-18

### ⛓️ Dependencies
- Updated rust to v1.98.1
- Updated rust crate uuid to v1.26.1
- Updated rust crate rcgen to v0.14.10
- Updated rust crate rstest to 0.27.0
- Updated rust crate reqwest to v0.13.5
- Updated rust crate jsonwebtoken to v11.1.0

## v0.5.2 - 2026-08-25

### ⛓️ Dependencies
- Updated rust crate uuid to 1.25.0
- Updated rust crate mockall to 0.15.0
- Updated rust to v1.97.1
- Updated rust crate clap to 4.6.6
- Updated rust crate tokio to 1.53.1
- Updated rust crate thiserror to 2.0.20
- Updated rust crate serde to 1.0.229
- Updated rust crate serde_json to 1.0.151
- Updated rust crate base64 to 0.23.1
- Updated rust crate http to 1.5.0
- Updated rust crate rcgen to 0.14.9
- Updated rust crate jsonwebtoken to v11

## v0.5.1 - 2026-06-16

### ⛓️ Dependencies
- Updated rust crate jsonwebtoken to 10.4.0
- Updated rust crate serde_json to 1.0.150
- Updated rust crate reqwest to 0.13.4
- Updated rust crate http to 1.4.2
- Updated rust to v1.96.0
- Updated rust crate uuid to 1.23.3
- Updated rust crate chrono to 0.4.45

## v0.5.0 - 2026-05-11

### 🚀 Enhancements
- Support JP endpoints

## v0.4.2 - 2026-04-30

### 🐛 Bug fixes
- Log oauth client errors

### ⛓️ Dependencies
- Upgraded github actions (major version bumps)
- Upgraded Rust to v1.95.0
- Upgraded uuid and other minor crates

## v0.4.1 - 2026-04-16

### ⛓️ Dependencies
- Upgraded github actions
- Upgraded uuid to 1.23.1
- Upgraded tokio to 1.52.0
- Upgraded clap to 4.6.1
- Lock file maintenance

## v0.4.0 - 2026-04-08

### ⚠️ Breaking Changes
- Identity generation simplification: Removes intermediate generator module (L1SystemIdentityGenerator, L2SystemIdentityGenerator) and Creator trait abstraction
- Callers can now invoke `iam_client.create_l1_system_identity()` and `iam_client.create_l2_system_identity()` directly
- The `key::creator` module is renamed to `key::generation` and components are renamed accordingly

## v0.3.0 - 2026-04-02

### 🚀 Enhancements
- `create-identity` command now supports New Relic User API Key as an alternative to bearer tokens
- Added `create-bootstrap-identity` command to create an identity capable of creating other identities

### ⚠️ Breaking Changes
- Internal library breaking changes leveraged to the agent control

## v0.2.0 - 2026-03-18

### 🚀 Enhancements
- Windows build support via CI/CD improvements

## v0.1.4 - 2026-03-02

### 🚀 Enhancements
- Replace ring with aws_lc_rs in rcgen dependency

### ⛓️ Dependencies
- Upgraded reqwest to 0.13.2
- Upgraded chrono, clap, uuid, tempfile and other minor crates
- Upgraded github actions and rust toolchain

## v0.1.3 - 2026-02-05

### ⛓️ Dependencies
- Upgraded multiple minor and patch dependencies

## v0.1.2 - 2026-01-09

### 🚀 Enhancements
- Add usage hints documentation
- Switch vaultrs to use rustls instead of native-tls
- Bump Rust edition to minimum supported version
- Pin action digests for improved supply-chain security

### ⛓️ Dependencies
- Upgraded reqwest to 0.13.1
- Upgraded mockall, http, rcgen, uuid, clap and other minor crates
- Upgraded github actions (including major version bumps)

## v0.1.1 - 2025-10-16

### 🐛 Bug fixes
- Make credential module public

## v0.1.0 - 2025-10-16

### 🚀 Enhancements
- Public API improvements
