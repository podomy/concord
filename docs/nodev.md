# Host Processes, No Device Rules

This document covers host-process execution mechanics for
staged-binary workloads. Concord's daemon (the long-running `concord`
process on a node) runs these as ordinary host processes. For
classification, what each workload type can touch (devices, mounts,
env, and ports), and where staged files land (the Mounts and root
dimension row), see `docs/devices.md`, which is canonical for those
dimension rows; for staging details, see `docs/files.md`.

## Staging and launch

A spec stages files and names a command, for example:

```yaml
files:
  - path: /app
    mode: 0755
  - path: /data.txt
    mode: 0644
command: ["/app", "--serve"]
```

(materialized by `proc.StageFiles` in `internal/proc`)

**Warning: staged workloads run with the daemon's UID (user ID).**
Under the documented systemd unit, which runs the daemon as root
(`User=root` in `docs/deployment.md`), staged workloads therefore run
as root, with root's access to host devices and files; treat staged
specs as trusted code.

Binary selection follows one flow:

1. **`Command` is set:** its first word must name a staged file path,
   and that file is the binary. In the example above, `Command` is
   `["/app", "--serve"]`, so `/app` is the binary.
2. **`Command` is empty:** the single staged file with an exec bit is
   the binary. In the example above with an empty `Command`, that is
   `/app` (mode `0755`); `/data.txt` (mode `0644`) has no exec bit.
   No exec-bit file, or more than one, is an error rather than a
   guess.

## Image workloads

Image workloads run as a payload process inside the sandbox in
`docs/devices.md`. The host-process mechanics above apply only to
staged-binary workloads.
