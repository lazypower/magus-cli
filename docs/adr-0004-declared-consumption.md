# ADR-0004 — Declared consumption: `X-Magus-Consumes=` restarts a service when a file it reads changes

**Status:** Proposed
**Date:** 2026-12-16
**Companion to:** `docs/adr-0002-apply-graph.md` (notify edges), `docs/adr-0003-principal-reconciliation.md` (user-scope activation), `docs/spec-reconciler.md` (Apply mechanics)

## Context

ADR-0002 closed the config-propagation gap for one case: a managed file named by
`EnvironmentFile=` notifies the unit or quadlet that consumes it, and a change to
the file restarts the running consumer. Two gaps remain.

1. **Consumption magus can't infer.** A service often reads a managed file by a
   route no unit key names: a quadlet bind-mounts it (`Volume=`), an
   `ExecStartPre=` renders a runtime copy from it, or the process opens a fixed
   path itself. When only that file changes, magus writes the new bytes and the
   service keeps running the old config until something else restarts it. The
   host converges on bytes but not on behavior, silently.
2. **User scope has no propagation at all.** ADR-0003 reconciles rootless
   quadlets through the owner's user manager, outside the system apply graph. A
   user quadlet restarts only when its own source changes; even an
   `EnvironmentFile=` change does not reach it.

ADR-0002 anticipated the first gap and named an escape hatch: "an explicit
dependency table in `policy.yaml`". This ADR revisits where that declaration
lives.

## Decision

A unit, drop-in, or quadlet declares a file it consumes with a key in its own
`[Unit]` section:

```ini
[Unit]
X-Magus-Consumes=/etc/app/settings.yml
```

A change to that file restarts the declaring service if it is active, exactly as
an `EnvironmentFile=` change does. The key may repeat.

### One rule for "what restarts when X changes"

`diff.ConsumedFiles` returns a unit body's consumed files: `EnvironmentFile=`
paths plus `X-Magus-Consumes=` declarations. Both scopes use it and nothing else
answers the question:

- the system apply graph derives its `notify` edges from it (provenance shows
  which key bound the edge in `magus graph`);
- the user-workload reconciler restarts an active rootless service when a file it
  consumes was created, updated, or deleted this apply. Adopts do not count: taking
  ownership of bytes already on disk changes nothing the service reads.

Only files the IR declares bind. For `EnvironmentFile=` that is ADR-0002's
soft-edge rule. For `X-Magus-Consumes=` it is enforced at load.

### Validation: explicit declarations fail loudly

Inference stays soft; a declaration is the operator's explicit statement, so a
typo must halt rather than silently never restart. `LoadButane` rejects an
`X-Magus-Consumes=` that:

- appears outside `[Unit]`. Quadlet refuses unknown keys in `[Container]`
  (`unsupported key ... in group 'Container'`), so the generator would drop the
  service entirely;
- is not an absolute, clean path. Specifiers such as `%h` are not expanded; magus
  binds the literal path it writes;
- names a path that is not a declared `storage.files` entry.

### Why a unit key, not a policy table

The binding is workload knowledge: "this service reads that file". The workload
already declares both ends.

- **Locality.** The declaration sits next to the consumer and moves, changes, and
  is deleted with it. A policy table would be a second place that must agree with
  the workload, which is a parallel source of truth.
- **Authority stays with policy.** `policy.yaml` answers what magus may touch.
  Hosts commonly share a fleet-default policy while carrying their own workloads;
  a per-workload table there would force a host-specific policy override (a full
  replacement that must carry `deny` forward) just to say a service reads a file.
- **No Butane extension.** Butane's strict parser rejects unknown fields, which is
  why ADR-0002 ruled out a Butane-level syntax. Unit contents are opaque strings
  to Butane. systemd ignores `X-`-prefixed keys (`systemd.unit(5)`), and quadlet
  copies `[Unit]` to the generated service unchanged. The key costs the unit
  nothing.

The tradeoff: the declaration is invisible to tools that read only policy, and an
operator must know the key exists. For system scope, `magus graph` lists every
notify edge with the key that bound it. User-scope quadlets are not in that graph
(ADR-0003); there the apply outcome names the file that caused the restart
(`restarted (user@): consumes <path>`).

### Security boundary

A declaration can restart only the unit that carries it. There is no syntax for
naming another unit as a target, so the set of restartable units is exactly the
set magus already reconciles, under the gates that already apply:

- a system unit must pass `unit_patterns` and `deny.units`; a quadlet's generated
  service must pass `deny.units` (a substrate-reserved service can't exist in the
  IR, so it can't consume anything);
- a user-scope quadlet runs only for a principal in `manage_users` that reconciled
  cleanly; unmanaged owners are filtered before activation, and blocked owners
  stage instead of activating;
- the consumed file must be declared, so it already passed `file_roots`,
  `deny.paths`, and the reserved-path check. A write outside magus's authority
  can't restart anything, because magus never makes that write.

The restart is `restart`-if-active, never `start`; a consumed-file change does not
bring up a service someone stopped. This does not change how magus activates
rootless quadlets: apply already starts an inactive user quadlet's service on
every run, because magus is that service's activator (ADR-0003). Consumption adds
no start on either path.

`magus adopt` and `magus reclaim --force` rewrite a file outside an apply, and a
later apply sees matching content and never restarts its consumers. So when either
command rewrites a declared file, it restarts the active system services that
consume it, as both already do for a unit or quadlet they rewrite. Rootless
consumers are reached only through their principal's user manager, which those
commands don't drive; they print the service and owner instead.

## What this does not do

- No inference from `Volume=` host paths or `ExecStartPre=` bodies. That stays
  rejected for ADR-0002's reason: a small honest subset beats a clever guess.
- No reload action. Restart is the only refresh, as in ADR-0002.
- No consumption of a quadlet source by another quadlet; quadlet-to-quadlet
  ordering stays with the existing `Network=`/`Volume=` require edges.
- No restart when a consumed file is deleted. An `X-Magus-Consumes=` file can't
  be deleted while declared, because the declaration must name a declared file.
  An `EnvironmentFile=` whose file leaves the declaration is a soft edge that
  disappears with it, as before this ADR; restarting a service whose required
  environment file is gone would fail it.
- The plan output does not yet show a disruption column (ADR-0002 deferred it).
  `magus graph` previews system-scope restarts; user-scope restarts are visible
  only in the apply outcome.

## Consequences

- A config-only edit to a file a service declares it consumes restarts that
  service on the next apply, at system and user scope.
- `EnvironmentFile=` propagation now reaches rootless user quadlets too.
- An invalid declaration halts `validate`, `plan`, and `apply` at load, with the
  resource, key, and reason in the error.
