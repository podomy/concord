// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package mqtt holds the always compatible MQTT live gate.
//
// The gate proves the backend against a real mosquitto broker instead
// of the scripted shims in internal unit tests: data with type hash,
// retained discovery for late joiners, services on rq plus rr, TLS,
// authentication, last will delivery, QoS 2 across a broker restart,
// mutual TLS, delivery QoS downgrade on a capped listener, and a
// broker restart under a QoS 1 publish. The committed certs are a
// throwaway test-only CA valid for localhost (see gen-certs.sh) and
// must never leave testing. Start the sidecar (CONCORD_MQTT_BROKER
// and friends override the localhost defaults; the legacy WELD_*
// names still work as fallback):
//
//	docker run -d --name concord-mosquitto -p 1883:1883 -p 8883:8883 -p 1884:1884 -p 8884:8884 -p 1885:1885 \
//	  -v "$PWD/testbed/live/mqtt/mosquitto.conf:/mosquitto/config/mosquitto.conf:ro" \
//	  -v "$PWD/testbed/live/mqtt/certs:/mosquitto/certs:ro" \
//	  -v "$PWD/testbed/live/mqtt/passwd:/mosquitto/passwd/passwd:ro" \
//	  eclipse-mosquitto:2
//	go test -count=1 -timeout 10m ./testbed/live/mqtt/
//
// Every test skips cleanly when the broker container is absent, so the
// gate never fails a tree without the sidecar. Tests never run in
// parallel and each uses its own topics on one fixed domain, so one
// run per topic holds while the ROS suites run alongside.
package mqtt
