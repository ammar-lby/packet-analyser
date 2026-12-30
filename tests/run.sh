#!/bin/bash
# Decodes the saved captures and compares the result with the expected output.
cd "$(dirname "$0")/.."
failed=0

check() { # expected output, analyser arguments...
    local name=$1
    shift
    if diff -u "tests/expected/$name.txt" <(build/analyser "$@" 2>/dev/null); then
        echo "ok    $name"
    else
        echo "FAIL  $name"
        failed=1
    fi
}

check lan -r tests/captures/lan.pcap
check lan-udp -r tests/captures/lan.pcap -p udp
check lan-port -r tests/captures/lan.pcap -P 9999
check edge-cases -r tests/captures/edge_cases.pcap
exit $failed
