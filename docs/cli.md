# CLI Reference

Concord uses a noun-first command structure: concord noun action [flags].

---

Starting the Daemon

  # Start the node daemon in the foreground
  concord

Log Verbosity
  # Debug everything, including process start and destroy lines
  concord --log-level debug

Levels are debug, info (the default), warn, error; anything
else fails startup loudly instead of running quieter than asked.
Debug is verbose by design: every process start and every destroy
logs its initiation. Run it when
diagnosing, never in production.

Config Directory
  # Start with an explicit config root (certs, gossip secret, socket, state)
  concord --config-dir /etc/concord

Resolution order: --config-dir flag (daemon only; an explicit
empty value forces the default and ignores the sources below),
then the CONCORD_CONFIG_DIR environment variable, then a
CONCORD_CONFIG_DIR entry in a `.env` file in the working
directory (loaded by both daemon and CLI; under root the .env
must be root-owned and not group/world-writable), then the
default user config dir (~/.config/concord, honoring
XDG_CONFIG_HOME). An empty CONCORD_CONFIG_DIR counts as unset
and falls through to .env/default. Client commands take no
--config-dir flag;
they find the socket through the same env/.env/default
resolution, so run daemon and CLI with the same resolution.

Serve as a Rendezvous Anchor
  # Mark this node as an anchor in config.json, then start
  concord --anchor

The flag persists anchor into the node config and the node gossips
the role from its next start. Anchor addresses for off-LAN joins live
in the config file only, never on the command line. Provisioning is
detailed under Rendezvous Anchors in docs/deployment.md.

Provision the MQTT Broker
  # Persist the broker URL for dataplane discovery, then start
  concord --mqtt-broker mqtt://broker:1883

The flag persists mqtt_broker into the node config; empty (the
default) leaves the MQTT discovery source and MQTT hints off. While
Secure DDS is active, the plain MQTT planes do not open even with a
broker provisioned (no plain fallback), so discovery and hints ride
DDS alone. See Multi-Node Cluster Discovery in docs/deployment.md.

Secure DDS
  # Provision Secure DDS paths for both planes, then start
  concord --dds-security-cert /path/discovery.crt --dds-security-key /path/discovery.key --dds-security-hint-cert /path/hint.crt --dds-security-hint-key /path/hint.key --dds-security-ca /path/ca.crt --dds-security-governance /path/governance.xml --dds-security-permissions /path/permissions.xml [--dds-security-crl /path/crl.pem]

Flags (all default ""):
  --dds-security-cert: Secure DDS discovery-plane identity certificate path (provision all --dds-security-* paths together)
  --dds-security-key: Secure DDS discovery-plane identity private key path
  --dds-security-hint-cert: Secure DDS hint-plane identity certificate path (its own identity, distinct from the discovery cert)
  --dds-security-hint-key: Secure DDS hint-plane identity private key path
  --dds-security-ca: Secure DDS shared CA certificate path
  --dds-security-governance: Secure DDS signed governance document path
  --dds-security-permissions: Secure DDS signed permissions document path
  --dds-security-crl: Secure DDS revocation list path (optional)

The paths persist into config.json under dds_security; the daemon
reads the files at startup and the CLI never reads them. Each plane
needs its own cert/key pair: sharing one cert across both planes
collides the GUID prefix, so both pairs are required explicitly
(never defaulted). The CA, governance, and permissions paths are
shared by both planes and are required; the CRL is optional and
shared. Provision every required path in one invocation the first
time: a partial set is rejected and nothing is stored. Later
single-field edits work against the complete stored config. Passing
a flag with an empty value clears that field; clearing every path
together disables Secure DDS again. Provisioning detail and the
secure startup behavior live under Secure DDS in
docs/deployment.md.

---

Workload Commands

Run a Workload
  concord workload run [flags] [image] [command...]
  concord workload run [flags] <spec.yaml>

A first positional argument ending in .yaml or .yml (any case)
is read as a workload spec file instead of an image label
(prefix it with -- to keep the image-label meaning). Spec
fields mirror the SDK
workload spec (image, command, env, resources.cpu_shares,
resources.memory_mb, restart, host_port, container_port,
stop_timeout_seconds, health_action, health_path, health_probe,
health_command as an exact argv list, depends_on, qos,
files[].path/source/digest/mode; unknown keys are rejected, and
types are strict: no nulls anywhere, integer fields take plain
integers (YAML integer literals including hex/octal forms),
string fields must be quoted when YAML would resolve the text
as a non-string type (number, true/false bool, or valid
timestamp; e.g. env PORT: "8080"), merge keys (<<) are
rejected, and aliases are resolved and checked like literals).
Scalar flags override YAML values; env merges per key with the
flag winning, and --depends-on/--file append (duplicate
dependencies drop after resolution; a later staged path wins on
duplicates). Zero values in YAML mean unset (builder defaults),
while an explicitly-set flag can still set zero (e.g. --cpu 0);
host_port and container_port are paired, so setting only one is
an error.
Overriding health-probe alone does not clear health_command,
and overriding health-cmd alone does not imply exec. YAML file
entries push like --file in file order: source (resolved
relative to the spec file's directory when not absolute --
`..` is allowed -- defaulting to the staged path) pushes its
bytes, while a digest-pinned entry (digest set, source unset)
submits without a push; setting both source and digest on one
entry is an error. File modes are octal (0755, not decimal 755)
up to 0777. No [image] or [command...] positional args may
follow the spec file (flags may appear before or after it); set image and
command in the YAML. With no image, the spec must still resolve
to a staged binary (command names a staged path, or exactly one
executable file), as in flag mode. Example:

  image: /benchbase-workload
  restart: always
  host_port: 8080
  container_port: 8080
  health_path: /health
  files:
    - path: /benchbase-workload
      mode: 0755

Flags:
  --port, -p (default ""): port mapping host:container (e.g. 8080:80)
  --env, -e (default []): environment variables in KEY=VALUE format (repeatable)
  --restart (default always): policy always, never, on_failure
  --cpu (default 1024): CFS CPU shares (1024 = 1 core)
  --memory (default 0): memory limit in MB (0 = unlimited)
  --health-path (default /health): HTTP endpoint for health checks
  --health-action (default restart): action on failure restart or signal
  --health-probe (default http): check type http, tcp, or exec
  --health-cmd (default ""): exec probe command, split on whitespace
  --depends-on (default []): wait for this workload ID or prefix on the same node (repeatable; duplicate dependencies dropped after resolution)
  --qos (default besteffort): compute class besteffort, burstable, or guaranteed
  --file (default []): stage a file: --file /staged/path=/local/path[:mode] (repeatable; local path must not contain ':'; duplicate staged paths: last wins)

Files push to the registry before submit: the spec carries digests
only, and a failed push fails the run instead of submitting a workload
that can never start. Blobs pushed before a submit that then fails
stay in the store as orphans; blob garbage collection is
operator-owned, see docs/files.md. Local paths containing a colon are
unsupported: the flag splits on the first colon, and a trailing
colon segment must parse as an octal mode up to 0777.

Examples:
  # Run nginx with port mapping
  concord workload run -p 8080:80 nginx:alpine

  # Run with environment variables and memory limit
  concord workload run -e ENV=prod -e DB_HOST=10.0.0.5 --memory 512 redis:alpine

  # Run with custom entrypoint command
  concord workload run alpine:latest /bin/sh -c "while true; do echo hello; sleep 5; done"

  # Run from a YAML workload spec (flags override YAML values)
  concord workload run workload.yaml

Omitting the command runs the staged binary bare. The image
positional is an optional label only; the runtime starts host
processes from staged files, never from a fetch. The [command...]
is optional: without it the host process starts the binary selected
by proc.BinaryPath (first command word matching a staged path, else
the single executable entry). A command on the line passes as argv
wholesale; nothing is appended. A spec with no command and no
unambiguous binary fails the start with a logged error and retries
next tick. See buildStartConfig in
internal/reconciler/reconciler.go.

---

List Workloads
  concord workload list

Takes no flags and no args; -- ends flag parsing everywhere, so tokens
after -- are positionals and unexpected positionals are an error.

Output:
  ID          IMAGE              PORTS       RESTART   HEALTH
  4b8d7a12    nginx:alpine       8080:80     always    /health
  9c1e3f80    redis:alpine       -           always    -

---

Inspect a Workload
  # Accepts a full UUID or any-length ID prefix (ambiguous prefixes fail)
  concord workload inspect id

Returns the full JSON specification for the workload.

---

Workload Utilization
  # Live CPU and memory readings sampled on the fast beat.
  # Absent readings (never sampled, already stopped) report not found.
  concord workload stats id

Output:
  Workload 4b8d7a12
    CPU     25% (avg 22%)
    Memory  50% (512 of 1024 MB, avg 48%)
  Node 9f2c1a44
    CPU     10%
    Memory  20%
    Disk    30%

Labeled lines with units everywhere; the memory line names the limit so
the percent means something (512 MB alone when unlimited). The node
block is the local node's trio: stats exist only where the workload
runs, so the local node is always the relevant context.

Percents are 0-100 utilization: CPU from /proc/stat deltas between
beats (first sample reports 0), memory as used over total, disk as used
blocks over total on the concord data disk. A percent says how full the
resource is, never how much room it has; the scheduler reads fullness
from the trio and headroom from the node's totals together. Full
definitions live in docs/metrics.md.

---

Stop a Workload
  # Stops process and writes a tombstone event to the journal
  concord workload stop id

---

Update a Workload
  # Moves a live workload to a new image keeping its ID, assignment,
  # and history. Rollback is another bump
  concord workload update id --image nginx:1.28

The node stops the old process and starts on the new label; only the
image changes, everything else in the spec continues. Other
spec changes still mean stop plus run.

---

Node Commands

List Cluster Nodes
  concord node list

Output:
  NODE ID                                ADDRESS             STATE    WIREGUARD PUBLIC KEY    PRESSURE    LAT       LON        ANCHOR
  a1b2c3d4-e5f6-7890-abcd-ef1234567890   192.168.1.10:7946  alive    +abc123xyz...           23%         47.6000   8.9000     yes

PRESSURE is the highest of the node's gossiped CPU, memory, and disk
utilization: the number the scheduler places by. Each percent is 0-100
utilization of that resource, how full it is rather than how much room
remains. Full definitions live in docs/metrics.md.

Workload Logs
  # Last 1000 lines at most; rings are memory-only and start empty at
  # process start.
  concord workload logs id [--tail 200] [--follow]

Prints captured stdout/stderr oldest-first, one line per line. Absent
output (never logged, already stopped) reports not found, mirroring
stats. Follow polls every second until interrupted, tracking
(timestamp, count) so lines sharing a timestamp print once each.
Negative --tail
values are rejected client-side as a usage error; the server also
answers 400 for non-numeric or negative tail values.

---

Rotate the Noise Key
  concord node rotate-key

Deletes the static key and bumps the generation counter. Local file ops
only, no daemon involved: restart the daemon to apply. The full
procedure and the pin rules live in docs/noise.md.

Node Trail
  concord node trail

Prints this node's recorded positions oldest-first, one timestamped
coordinate per line. Positions record on 10m moves. The ring holds the
roam since boot (720 points); full history lives in track.jsonl.
Full behavior lives in docs/trail.md:

  2026-10-09T10:00:00Z 47.600000 8.900000
  2026-10-09T10:05:00Z 47.610000 8.910000

Node Position
  concord node position set --lat 47.6 --lon 8.9

Applies one live position fix: persisted for reboot, gossiped to the
fleet, recorded to trail and track log. Out-of-planet coordinates are
rejected. This is the only position writer; the config file is storage,
never polled. The exact zero point is allowed and means unknown: the
CLI prints unknown instead of a success coordinate.

---

Metrics

Scrape Node Metrics
  concord metrics

Prints sampler state in Prometheus text exposition format: per-workload
CPU, memory, and usage plus the node trio. Point readings from memory,
scraped by anything that speaks the format.

Output:
  # HELP concord_node_cpu_percent Node CPU utilization percent.
  # TYPE concord_node_cpu_percent gauge
  concord_node_cpu_percent 10
  # HELP concord_workload_cpu_percent Workload CPU utilization percent.
  # TYPE concord_workload_cpu_percent gauge
  concord_workload_cpu_percent{id="4b8d7a12-..."} 25

---

Shell completion is not provided; the CLI has no completion command.
