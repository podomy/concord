#!/usr/bin/env python3
# Copyright (C) 2026 Forge Universal LLC.
# SPDX-License-Identifier: BUSL-1.1
"""Foreign CycloneDDS peer for the concord DDS live gate.

Modes:
  spdp  create a participant on the gate domain and hold it open so
        its periodic SPDP announcements reach the concord probe.
  data  create a participant plus a byte-sequence reader on the gate
        topic; print READY, then RECEIVED_RAW hex=<hex> for the first
        sample, and exit.

The data mode reads raw bytes on purpose: concord publishes a framed
envelope rather than raw CDR for a ROS String, so a typed string
reader cannot be the assertion. Asserting the marker bytes inside the
raw sample proves the wire path without pretending the formats agree.

The cyclonedds python API surface differs across releases, so imports
fall back between the layouts in use. A failure here exits nonzero
with a traceback on stderr, which the Go gate reports verbatim.
"""

import argparse
import sys
import time


def fail(message):
    print(f"ERROR {message}", file=sys.stderr, flush=True)
    sys.exit(2)


def make_participant(domain_id):
    try:
        from cyclonedds.domain import DomainParticipant
    except Exception as exc:  # noqa: BLE001 - report any import shape
        fail(f"cannot import cyclonedds.domain.DomainParticipant: {exc}")
    try:
        return DomainParticipant(domain_id)
    except TypeError:
        return DomainParticipant(domain_id=domain_id)


def run_spdp(domain_id, duration_s):
    make_participant(domain_id)
    print("READY mode=spdp", flush=True)
    time.sleep(duration_s)
    print("DONE", flush=True)


def run_data(domain_id, topic_name, duration_s):
    participant = make_participant(domain_id)

    try:
        from cyclonedds.topic import Topic
        from cyclonedds.sub import Subscriber, DataReader
    except Exception as exc:  # noqa: BLE001
        fail(f"cannot import cyclonedds topic/subscriber: {exc}")

    blob_type = make_blob_type()
    topic = Topic(participant, topic_name, blob_type)
    reader = DataReader(Subscriber(participant), topic)

    print("READY mode=data", flush=True)

    deadline = time.time() + duration_s
    while time.time() < deadline:
        try:
            samples = reader.take()
        except Exception:
            samples = []
        if samples:
            sample = samples[0]
            raw = bytes(sample)
            print(f"RECEIVED_RAW hex={raw.hex()}", flush=True)
            print("DONE", flush=True)
            return
        time.sleep(0.2)

    fail(f"no sample received on {topic_name} within {duration_s}s")


def make_blob_type():
    """Build the byte-sequence IDL type used as the raw topic type."""
    try:
        from cyclonedds.idl.types import Sequence, uint8

        class Blob(Sequence[uint8]):
            pass

        return Blob
    except Exception:
        pass

    try:
        from cyclonedds.idl import types

        class Blob(types.Sequence[types.uint8]):
            pass

        return Blob
    except Exception as exc:  # noqa: BLE001
        fail(f"cannot build byte-sequence topic type: {exc}")


def parse_duration(text):
    text = text.strip()
    if text.endswith("s"):
        text = text[:-1]
    return float(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["spdp", "data"], required=True)
    parser.add_argument("--domain", type=int, default=93)
    parser.add_argument("--topic", default="rt/gate/cyclone_dds")
    parser.add_argument("--duration", default="60s")
    args = parser.parse_args()

    duration_s = parse_duration(args.duration)
    if args.mode == "spdp":
        run_spdp(args.domain, duration_s)
    else:
        run_data(args.domain, args.topic, duration_s)


if __name__ == "__main__":
    main()
