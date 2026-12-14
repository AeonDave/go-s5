#!/usr/bin/env bash
# Runs every workload and writes the raw `go test` output to results/<goos>.txt.
# ConnectTunnel uses a fixed iteration count: each tunnel leaves two sockets in
# TIME_WAIT, and a time-based run can exhaust the ephemeral port range.
set -euo pipefail
cd "$(dirname "$0")"
out="results/$(go env GOOS).txt"
tunnels="${TUNNELS:-1000}"
{
	go version
	go test -run '^$' -bench 'ConnectTunnel' -benchmem -benchtime="${tunnels}x" -count=6 -timeout=30m .
	go test -run '^$' -bench 'TCP|UDP' -benchmem -benchtime=1s -count=6 -timeout=30m .
	go test -run '^$' -bench 'IdleTunnels' -benchtime=1x -count=3 -timeout=30m .
} >"$out" 2>&1
echo "wrote $out"
