#!/usr/bin/env bash
# Start a throwaway Wazuh manager container, load this repo's decoders, rules and
# lists the same way docs/runbook.md loads them on the lab server, then run
# tests/run_logtest.py against tests/samples/.
#
# Usage: tests/logtest-container.sh [wazuh-version]   (default 4.14.11)
set -euo pipefail

VERSION="${1:-4.14.11}"
NAME=wazuh-test
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" "wazuh/wazuh-manager:${VERSION}" >/dev/null

echo "Waiting for wazuh-analysisd..."
for _ in $(seq 1 60); do
  docker exec "$NAME" pgrep -f wazuh-analysisd >/dev/null 2>&1 && break
  sleep 3
done
# Let the image's own start-up finish before we restart it.
sleep 15

docker cp "$ROOT/rules/local_rules.xml" "$NAME:/var/ossec/etc/rules/local_rules.xml"
docker cp "$ROOT/rules/decoders/0505-paloalto_decoders.xml" "$NAME:/var/ossec/etc/decoders/0505-paloalto_decoders.xml"
for list in "$ROOT"/rules/lists/*; do
  docker cp "$list" "$NAME:/var/ossec/etc/lists/$(basename "$list")"
done

# Same ossec.conf changes as configs/ossec-ruleset.xml: exclude the stock PAN-OS
# decoder file (replaced by the copy above) and register the two CDB lists.
docker exec "$NAME" sed -i \
  -e 's#<decoder_dir>ruleset/decoders</decoder_dir>#&\n    <decoder_exclude>ruleset/decoders/0505-paloalto_decoders.xml</decoder_exclude>#' \
  -e 's#<list>etc/lists/audit-keys</list>#&\n    <list>etc/lists/lab-threat-ips</list>\n    <list>etc/lists/known-destinations</list>#' \
  /var/ossec/etc/ossec.conf
docker exec "$NAME" chown -R wazuh:wazuh /var/ossec/etc/rules /var/ossec/etc/decoders /var/ossec/etc/lists
docker exec "$NAME" /var/ossec/bin/wazuh-control restart >/dev/null 2>&1 || true

# wazuh-logtest answers once analysisd has reloaded the ruleset.
for _ in $(seq 1 30); do
  echo test | docker exec -i "$NAME" /var/ossec/bin/wazuh-logtest 2>&1 | grep -q "Phase 1" && break
  sleep 2
done

if docker exec "$NAME" grep -E "CRITICAL|ERROR: \(1[0-9]{3}\)|ERROR: \(2[0-9]{3}\)" /var/ossec/logs/ossec.log; then
  echo "Wazuh rejected the ruleset (lines above)"; exit 1
fi

python3 "$ROOT/tests/run_logtest.py" "$NAME"
