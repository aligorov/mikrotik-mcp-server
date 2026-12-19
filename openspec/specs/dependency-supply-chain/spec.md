# dependency-supply-chain Specification

## Purpose

Eliminates known vulnerable and unmaintained Rust dependencies while preserving existing SQLite schema compatibility, YAML configuration compatibility, X.509 PEM Root CA parsing, and JSON schema pattern validation behavior.

## Requirements

### Requirement: Patched Bundled SQLite Dependency
The gateway SHALL build against `libsqlite3-sys >= 0.39.0` (bundling SQLite `>= 3.54.0` to address `RUSTSEC-2026-0459` / `CVE-2026-119375`) while maintaining existing `gateway.db` and `incidents.db` schema compatibility.

#### Scenario: Existing gateway database opens after upgrade
- **WHEN** the upgraded binary opens an existing `v3.0.3` `gateway.db` containing routers, settings, and access policies
- **THEN** all existing records load intact without destructive migration or data loss

#### Scenario: Multi-arch musl build succeeds with locked dependencies
- **WHEN** the container image is built for `linux/amd64` and `linux/arm64` musl targets using `Cargo.lock`
- **THEN** both targets compile and pass health checks cleanly

### Requirement: Maintained PEM Certificate Parsing
The gateway SHALL parse X.509 PEM Root CA certificates for both dashboard upload validation and Binary API TLS connections without depending on the unmaintained `rustls-pemfile` crate (`RUSTSEC-2025-0134`).

#### Scenario: Valid multi-certificate PEM bundle accepted
- **WHEN** an operator uploads or configures a PEM bundle containing one or more valid X.509 CA certificates
- **THEN** all valid certificates are appended to the trust store on top of `webpki_roots` and invalid PEM payloads are rejected with a validation error

### Requirement: Maintained YAML Configuration Parsing
The gateway SHALL load and serialize YAML configuration files without depending on deprecated `serde_yaml` / `unsafe-libyaml` (`RUSTSEC-2024-0449`), preserving existing config field semantics and environment-variable interpolation behavior.

#### Scenario: Existing YAML router configuration loads identically
- **WHEN** the gateway reads a YAML configuration file containing routers, tags, TLS options, and `${ENV_VAR}` placeholders
- **THEN** the parsed router profiles match prior behavior and malformed YAML returns a clear error without panicking

### Requirement: Cached Schema Validation Regexes
JSON schema `pattern` validation SHALL cache compiled regular expressions instead of recompiling them on every validated request, while rejecting invalid input identically.

#### Scenario: Repeated tool calls with schema pattern constraints
- **WHEN** multiple MCP tool invocations validate strings against a schema `pattern`
- **THEN** identical validation errors are returned for non-matching values without recompiling the regex on each request
