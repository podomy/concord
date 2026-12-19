# Devices: What Every Workload Can Touch

Staged-binary workloads run as host processes and see the host's devices
directly: there is no container boundary, no cgroup device program, and no
device node provisioning. A camera on the truck is visible to every
staged-binary workload on the truck, same as before, now without any rule
machinery in between.

Image workloads (Image is a manifest digest) run in the sandbox row instead:
namespaces, a pivoted read-only rootfs, dropped capabilities, and seccomp,
with the host network shared. Device nodes inside image layers are refused
fail closed at extraction there. See "Image workloads" in docs/files.md.

The historical cgroup device rules, bundle device nodes, and nodev placement
checks were deleted with the old container runtime. If device isolation
returns, it arrives as a new package with its own document, not as a
resurrection of this one.
