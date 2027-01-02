# Health Checks

A concrete example first. Submit nginx with `--health-path /health` (below) and suppose `/health` stops returning 2xx. With the default `--health-action restart`, Concord stops the process and starts it again. With `--health-action signal`, the process keeps running and Concord writes one journal note (journal = the shared event log) saying this workload is sick.

That outcome is decided by the fast beat (the periodic alive check, every 500ms) asking each local workload one question: are you alive? The answer comes from exactly one of three probes, chosen per workload. The beat mechanics live in `docs/metrics.md`; the terms are defined where they first matter below, under Actions on sickness.

## The three probes

| Probe | Target | Healthy means |
|---|---|---|
| `http` | `GET http://127.0.0.1:host-port/path` | 2xx means healthy |
| `tcp` | Dial `127.0.0.1:host-port` | Connect means healthy |
| `exec` | Run a command on the host | Exit code zero means healthy |

Configure on submit; empty probe means HTTP, so every old spec behaves
exactly as before:

```sh
# HTTP (default): needs mapped ports, an endpoint, and a staged binary.
# The image positional is a label only; replace the --file local path
# with your binary.
concord workload run -p 8080:80 --health-path /health --file /usr/sbin/nginx=/path/to/nginx:0755 nginx:alpine


# TCP: needs mapped ports, speaks no HTTP, and a staged binary.
concord workload run -p 1883:1883 --health-probe tcp --file /usr/sbin/mosquitto=/path/to/mosquitto:0755 mosquitto:alpine


# Exec: needs a command as one string, split on whitespace (argv), and a
# staged binary. Below runs /bin/check --ready on the host.
concord workload run --health-probe exec \
  --health-cmd "/bin/check --ready" \
  --file /usr/bin/mydriver=/path/to/mydriver:0755 \
  mydriver:latest
```

Troubleshooting exec: bare binary names resolve only for host workloads (see Exec scope under Rules that bite). The probe environment gets a default `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` unless the spec sets its own `PATH`. For example, `--health-cmd "check --ready"` finds a bare `check` on that default `PATH`.

## Actions on sickness

When a check fails, the workload's configured action runs. There are
two of them, chosen at submit with `--health-action restart` (the
default) or `--health-action signal`.

A healthy answer writes nothing anywhere. Raw observations stay in memory; only the *edge* converges - an event is recorded once in the journal when the state flips from healthy to sick (the sickness edge), rather than for every raw observation.

**Restart:** Restart stops the process and starts it again, waiting
longer between tries each time it keeps failing. Use it for things that
crash: a dead driver should come back fresh.

**`--restart never` suppresses the health restart action entirely: no stop is sent, the process is left running, and no signal note is written either.**

**Signal:** Signal leaves the process running and writes one note into
the shared journal saying this workload is sick. Exactly one note per
sickness: nothing more until the workload recovers, then it may write
again. Use it for things that limp: a slow inference server should be
flagged, not killed.

## Rules that bite

**Loud failure:** Misconfiguration is loud, never silent. Unknown probe
names, TCP without a mapped host port, and exec without a command all
report unhealthy. Restart loops and signal edges surface the mistake
instead of hiding it. One exception, kept for old specs: HTTP without
mapped ports skips the check as healthy.

**Bounded:** Every probe carries a 5s cap (HTTP client, TCP dial, exec
run with SIGKILL escalation), matching the beat's existing latency
profile. Exec output discards into nothing: probe chatter stays out of
log rings by design.

**Exec scope:** Exec runs on the host against the workload's own ports and commands; there is no container to enter. Image workloads refuse exec probes at stage time, so they are treated unhealthy rather than running a command on the host. The default `PATH` resolution above applies only to host workloads.

## Where it lives

| Area | File |
|---|---|
| Probe selection | `HealthProbe` in `internal/workload/workload.go` |
| Checks | `CheckHealth` plus per-probe helpers in `internal/proc/health.go` |
| Beat | `runHealthChecks` in `internal/reconciler/fastpath.go` |
| Flags | `--health-path`, `--health-action`, `--health-probe`, `--health-cmd` in `internal/cli/workload.go` |
| SDK builder | `HealthProbe` in `sdk/builder.go`, mirrored types in `sdk/types.go` |
| Translation both ways | `internal/ipc/handlers.go` |
