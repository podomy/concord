# Host Processes, No Device Rules

Workloads run as host processes from staged files.

Container bundles, rootfs trees, and device rules no longer exist. The reconciler stages spec file artifacts under $XDG_CONFIG_HOME/concord/stages/<workload-id> via proc.StageFiles and runs the selected binary as a host process via internal/proc. There is no bundle device failure mode and no nodev placement rule. For staging details see docs/files.md.
