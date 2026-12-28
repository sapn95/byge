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

A request that carries the header is decided by it. An unreachable API server,
a malformed or oversized answer, a wrong audience or an unknown account is a
`403`, never a fall back to the service header or to nobody. A token beside a
verified Access assertion is refused as ambiguous.

The audience in the answer is checked because an authenticator that does not
know about audiences answers without one, and then "authenticated" means for
the API server.

### What is bounded

An accepted token is remembered for 30 seconds, by its SHA-256, and never past
its expiry. Refusals are not remembered. Tokens not seen before share a rate of
two reviews a second with a burst of ten; tokens accepted before have their own
budget, so junk cannot lock out a pod whose token was accepted. A pod whose
token has just rotated is new again, and during a flood it can be refused until
the flood stops.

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
