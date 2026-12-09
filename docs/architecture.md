# Architecture

## Purpose and scope

This crate models academic and professional-training changes as an ordered, append-only event history. It provides typed input, validation, canonical hashing, and chain verification; persistence and identity management belong to the integrating application.

## Record model

Each event carries a unique record ID, caller-supplied timestamp, actor ID, typed subject category and ID, action, field name, and optional before/after values. At least one value must be present, and equal before/after values are rejected as no-op updates.

## Hash construction

The digest is SHA-256 over a versioned domain separator, big-endian sequence number, previous digest, and all event fields. Strings are encoded as an eight-byte length followed by UTF-8 bytes; optional values include a presence byte. This unambiguous canonical encoding ensures identical records produce identical digests.

The first record points to a fixed all-zero genesis digest. Each following record points to the prior record's digest. `verify` checks sequence continuity, field validity, unique IDs, link integrity, and every digest from the beginning of the chain.

## Append-only boundary

The registry owns its vector and exposes only `&[AuditRecord]`. Consumers can append validated changes or verify the stored chain, but cannot mutate an existing record through the public API. The type is in-memory only; production deployments should persist records transactionally and retain a trusted digest checkpoint outside the same mutable storage.

## Security boundary

An unkeyed hash chain detects edits when compared with a trusted earlier digest; it cannot prove who created a record or prevent complete history replacement by an attacker who controls the registry and its checkpoint. Use signed checkpoints, protected storage, authentication, and authorization where stronger audit guarantees are required.
