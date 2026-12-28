# 0014 — Pods prove who they are with a service account token

## Status

Accepted.

## Context

A program in the same cluster as the board cannot sign in through Cloudflare
Access. It had two ways in. A person's cached login copied into the pod, which
is that person with everything they may do. Or `AUTH_SERVICE_HEADER`, where the
presence of a header is the identity, so anything that reaches the port is that
caller and there can only be one.

Kubernetes already gives a pod a credential that is short-lived, rotated, bound
to an audience and stored by nobody: a projected service account token.

## Decision

In access mode, `X-Workload-Token` carries such a token. byge asks the API
server about it with a `TokenReview` naming its own audience, and accepts it
only when all of these hold: `status.authenticated` is true, `status.audiences`
contains the audience, and `status.user.username` is on the configured list.
The list maps the account to a service name and an idp group, so boards are
granted to it on the access page like any group.

The review is one HTTP call, written against the standard library. A Kubernetes
client library would be a large dependency for it.

### Fail closed

A request that carries the header is decided by it. A wrong audience, an
unknown account or a malformed or oversized answer is a `403`. When the token
cannot be checked at all, because a rate limit is spent or the API server does
not answer within 3 seconds, or answers 429 or 5xx, it is a `503` with
`Retry-After`: nothing is known against the token. Neither falls back to the
service header or to nobody. A token beside a verified Access assertion is
refused as ambiguous.

The audience in the answer is checked because an authenticator that does not
know about audiences answers without one, and then "authenticated" means for
the API server.

### What is bounded

An accepted token is remembered for 30 seconds, by its SHA-256, and never past
its expiry. Refusals are not remembered. Requests carrying the same token
share one review, which is charged once and goes on when one of them hangs up.

A token not seen before is charged to the address of the TCP connection, one
review a second with a burst of 5, and then to a total of ten a second with a
burst of 30. No forwarded header is read. One address therefore takes at most a
tenth of the total and cannot keep a rotated token from another address out.
Many addresses together still can. At most 1024 addresses are tracked; the one
heard from longest ago makes room. Tokens accepted before have their own budget,
and lose it when the API server stops accepting them.

Refusals are logged with method, path without query, peer address and reason,
at most one a second with a burst of 10, and a count of those left out.

### A restriction on a service

`AUTH_RESTRICTED_SERVICES` names services that may not delete or administer.
The service layer caps their role at write, which closes what an owner does,
and refuses card, comment and bulk deletes. The identity middleware also
refuses `DELETE` and `POST .../delete`, so a route added later starts closed.
Archiving is not deleting: it is undone by restoring, and stays allowed. So
does editing, which can empty a description or a checklist.

## Consequences

The app needs `create` on `tokenreviews`, which is one ClusterRole. It does not
need `system:auth-delegator`, which also allows subject access reviews.

The cluster CA is read on start. A rotated CA needs a restart.

While `AUTH_SERVICE_HEADER` is set, anything that reaches the port can leave the
token out and send the header. Move every caller to a token, then remove it.
