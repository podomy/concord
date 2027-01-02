# Devices: What Every Workload Can Touch

This document is the canonical account of what a workload can touch,
by row. `Image` is the workload spec's image field. A manifest
digest is a `sha256:<64 lowercase hex>` content digest of an OCI
(Open Container Initiative) image manifest, identifying that image's
config and layers.

Staged-binary workloads (every `Image` that is not a manifest digest)
are trusted submitted code, so they run as host processes. Image
workloads (`Image` set to a manifest digest) are confined payloads,
so they run as a payload process inside the sandbox (the sandbox:
the namespace-isolated execution mode with a pivoted, read-only
rootfs: the root directory swapped to the image rootfs before exec;
described under Image workloads below).

For staging and pull mechanics, see `docs/files.md`. For host-process
execution mechanics, see `docs/nodev.md`.

| Dimension | Staged-binary workloads | Image workloads |
| --- | --- | --- |
| Devices | <br>- Allowed: host devices directly<br>- No cgroup (Linux control group: the kernel facility for grouping processes and their resources) device program<br>- No device node provisioning | <br>- Refused: device nodes present in image layers; extraction fails and the stage fails, so the payload receives no devices from its layers<br>- Allowed: only the sandbox substrate devices `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, and `/dev/urandom`, bind-mounted into its `/dev`<br>- No host devices |
| Mounts and root | <br>- Staged files under `<config-root>/stages/<workload-id>` on the host (`<config-root>` is the resolved config root; see docs/deployment.md)<br>- No container bundle (a packaged rootfs plus runtime configuration)<br>- No sandbox mount namespace<br>- No pivoted rootfs | <br>- Mount namespace and pivoted read-only rootfs assembled under `<config-root>/stages/<workload-id>/rootfs` (same `<config-root>` as deployment.md) |
| Environment | <br>- Spec env; no image env to merge<br>- Refused at submit: spec `LD_` entries (dynamic-loader overrides such as `LD_PRELOAD` or `LD_LIBRARY_PATH`, which hijack the program loader) | <br>- Image env first, spec env overlays per key<br>- Refused at stage: image `LD_` entries, once the manifest is pulled and its env is known |
| Ports and network | <br>- Host ports<br>- Both `HostPort` (the spec's host-side port field) and `ContainerPort` (the spec's in-workload port field) at 0 (0/0): no port mapping is made<br>- Exactly one at 0: rejected at submit | <br>- Shared host network; the payload binds its own ports<br>- Spec ports are ignored, so keep both at 0/0, where no port mapping is made<br>- Exactly one at 0: rejected at submit |


## Staged-binary workloads

A camera attached to the truck is visible to every staged-binary
workload on that truck, with no device-rule layer in between.

Refusals surface at submit, before anything is staged or run; see
the Environment and Ports and network rows above for which specs are
refused.


## Image workloads

The payload runs in the sandbox: user, mount, PID (process ID),
IPC (inter-process communication), and UTS (hostname) namespaces, a
pivoted read-only rootfs, capabilities dropped, and seccomp (the
kernel syscall filter restricting which syscalls the payload may
make).

Refusals surface at stage, not at submit, once the image is pulled;
see the Devices and Environment rows above for which image contents
are refused.


## History

The historical cgroup device rules, bundle device nodes, and nodev
placement checks were deleted with the old container runtime; if
device isolation returns, it arrives as a new package with its own
document, not as a resurrection of this one.
