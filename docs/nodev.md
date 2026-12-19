# Host Processes, No Device Rules

Staged-binary workloads (every Image that is not a manifest digest) run as
host processes from staged files. The reconciler stages spec file artifacts
under $XDG_CONFIG_HOME/concord/stages/<workload-id> via proc.StageFiles and
runs the selected binary as a host process via internal/proc. For those
workloads there is no container bundle, no device-node provisioning, and no
nodev placement rule: the binary runs with the daemon's UID, on host ports,
with no cgroup device rules. For staging details see docs/files.md.

Image workloads (Image is a manifest digest) take a different row: the node
pulls the image config and layers, assembles a rootfs under the stage
directory, and runs the entrypoint inside the sandbox's Strong row (user,
mount, PID, IPC, and UTS namespaces, pivoted read-only root, capabilities
dropped, seccomp, shared host networking). See "Image workloads" in
docs/files.md.
