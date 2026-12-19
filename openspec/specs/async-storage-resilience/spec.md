# async-storage-resilience Specification

## Purpose

Ensures gateway storage, snapshot, audit-log, and host-network I/O stay non-blocking on the async runtime, fail closed on database corruption or read errors, and protect sensitive local files and directories from symlink or permission exposure.

## Requirements

### Requirement: Non-Blocking Storage, Snapshot, Audit, and Gateway-IP Operations
Async HTTP and MCP request paths SHALL offload blocking SQLite, snapshot file, audit log, and host routing-table inspection work from the Tokio worker threads without holding synchronous locks across `.await`.

#### Scenario: Dashboard queries large audit log and snapshots concurrently with MCP calls
- **WHEN** a client requests dashboard snapshots, audit history, or gateway IP discovery while MCP requests execute concurrently on a 2-worker runtime
- **THEN** active MCP request handling remains responsive without blocking worker threads on synchronous disk or SQLite operations

### Requirement: Tail-Based Audit Log Reading
Audit log queries SHALL read bounded entries from the tail of the log file rather than loading the entire file into memory.

#### Scenario: Querying a multi-megabyte audit log
- **WHEN** a dashboard or MCP client queries recent audit entries against a log file near the rotation threshold
- **THEN** the gateway returns the matching recent entries without allocating a full-file string buffer

### Requirement: Batched Incident Persistence
Flushing deferred incident updates to SQLite SHALL execute all pending upserts in a single database transaction.

#### Scenario: Burst of deferred incidents flushed
- **WHEN** multiple deferred incidents are flushed during periodic maintenance or shutdown
- **THEN** all queued incident cards are persisted atomically within one transaction, leaving zero partial batch commits on error

### Requirement: Fail-Closed Database Bootstrap and Settings Reads
Non-container gateway startup SHALL propagate SQLite and settings deserialization failures identically to container mode instead of silently falling back to empty defaults.

#### Scenario: Corrupted persisted settings JSON on startup
- **WHEN** the gateway starts in non-container mode and `gateway_settings` contains invalid JSON or fails to query
- **THEN** startup fails explicitly with an error rather than silently reverting to default runtime settings

#### Scenario: Database query failure during authorization
- **WHEN** a previously bootstrapped database fails during a security reload or authorization check
- **THEN** the gateway fails closed (`503` or access denial) rather than falling back to environment-variable tokens

### Requirement: Symlink-Safe Private File Creation and Scoped Directory Permissions
The gateway SHALL create database and audit log files with owner-only (`0600`) permissions while rejecting symlinks on Unix, and SHALL apply `0700` permissions only to parent directories that the gateway itself created.

#### Scenario: Audit log path points to a symlink
- **WHEN** the configured audit log path resolves to an existing symlink on Unix
- **THEN** the gateway refuses to open or overwrite the symlink target and records the failure safely without crashing

#### Scenario: Database or audit log placed inside an existing shared directory
- **WHEN** the gateway opens a database or audit log whose parent directory already existed (such as a shared directory)
- **THEN** the gateway does not alter permissions on the pre-existing parent directory, while setting `0600` on newly created files
