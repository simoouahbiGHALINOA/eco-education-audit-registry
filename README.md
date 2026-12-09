# ECO Education Audit Registry

An append-only Rust audit log for academic and workforce-training changes. Each validated change is SHA-256 hashed together with its sequence number and previous digest, creating a verifiable tamper-evident chain.

## What is recorded

Records identify an actor, timestamp, academic or training subject, action, field, and before/after values. Typed subjects cover learners, instructors, courses, enrollments, assessments, credentials, and training sessions. The registry rejects incomplete/no-op changes and duplicate record IDs.

## Integrity and limitations

`AuditRegistry::append` is the only mutation API; records are exposed as an immutable slice. `verify` revalidates record contents, sequence numbers, links, and hashes. The chain is deterministic and detects accidental or unauthorized edits when checked against a trusted digest. It does not provide external key management, signatures, durable storage, access control, or protection if an attacker can rewrite the entire registry and its trusted checkpoints.

## Run

```powershell
cargo run
```

## Validate

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --all-targets
```

See [the architecture notes](docs/architecture.md) and [the project site](docs/index.html).
