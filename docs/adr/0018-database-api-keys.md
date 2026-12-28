# ADR-0018: API keys in the database and the revocation list

- Status: Accepted (2026-12-28)
- Date: 2026-12-28

## Context
API keys were a static list in the configuration. Keys must also live in the database, managed through the administration API, and a key must be cut off at once, on every gateway, without a reload (#35). [ADR-0003](0003-config-snapshots-and-plane-separation.md) keeps the data plane off the database on the request path, and foresaw that revocations might need a shorter path than configuration snapshots. The choices were discussed in #175.

## Decision
- **Database keys are not part of configuration revisions.** They have their own tables, so that rolling a configuration back cannot bring a revoked key back. Only the SHA-256 of a secret is stored. A key may hold several secrets, each with its own expiry, so that rotation keeps the identity of the key (its `id`, on which quotas, usage and audit records are kept).
- **Requests are authenticated from memory.** Every gateway holds the database keys and the revocation list, next to the keys of its file.
- **Propagation is PostgreSQL `LISTEN`/`NOTIFY` with polling** (`database.keys_poll_every`, 5 s). The gateway that serves a revocation applies it before it answers.
- **The revocation list is by key id, permanent, and wins** over the configuration file and the database keys.
- **A secret the database knows is governed by the database**, even if the configuration file lists it too. This is what lets a key of the file be imported without changing the secret its application holds.
- **A gateway that cannot read the database** serves the database keys for `database.keys_max_staleness` (15 minutes), then refuses them (`503 auth_unavailable`). The keys of its file and the revocations it already knows are not affected by that limit.

## Consequences
- A revocation reaches all gateways in milliseconds, and in one polling interval at worst, while they can read the database.
- A gateway cut off from the database does not learn of new revocations. For keys of the file there is no limit to this: refusing them would make the smallest deployments depend on the database to serve a request. The age of the last reading is a metric to alert on.
- Each gateway holds one more connection to PostgreSQL, for the notifications, and reads the whole of the keys and revocations at each poll. That is nothing at thousands of keys; far beyond, a version number read first would avoid the rest.
- A revoked id cannot be used again.
- The same mechanism is a candidate for the distribution of configuration revisions (#76), which this record does not settle.

## Alternatives considered
- **Polling only** — simpler, and a revoked key is accepted elsewhere for a whole interval.
- **A database query per request** — strict on every gateway, but adds latency, ties traffic to the database and contradicts ADR-0003.
- **Serving what was last read without limit** — the most available; a cut-off gateway could honour a revoked database key for as long as the cut lasts.
- **Refusing database keys at the first failed reading** — every database hiccup would stop the applications using them.
- **Revocation by secret hash** — would let a revoked `id` come back with another secret, and depends on each gateway running the same file.
