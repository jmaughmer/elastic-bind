#!/usr/bin/env bash
# Bootstraps both BIND ingest pipelines + their field mappings in
# Elasticsearch, and runs each pipeline against its sample documents before
# anything is wired to real traffic:
#   - logs-bind@custom         text logs      (dataset bind)
#   - logs-bind.dnstap@custom  dnstap NDJSON  (dataset bind.dnstap)
#
# Run this BEFORE adding/enabling the Custom Logs integrations in Fleet: a
# component template only composes into the logs-bind-* /
# logs-bind.dnstap-* index template that Fleet generates if it already
# exists at that point (or before the first rollover, if the integration is
# already running).
#
# Set KIBANA_URL as well to also import the Kibana dashboards
# (kibana/bind-dashboards.ndjson) and create the dnstap alerting rules
# (kibana/alert-rules.json); same credentials as ES_AUTH. Optionally set
# ALERT_CONNECTOR_ID to a Kibana connector the rules should notify.
#
# TLS certificates are verified. Set ES_CACERT to the cluster's CA file
# (e.g. a self-signed http_ca.crt), or ES_INSECURE=1 to skip verification
# on a lab cluster.
#
# Usage: ES_URL=https://localhost:9200 ES_AUTH=elastic:yourpassword ./setup.sh
#        ES_URL=... ES_AUTH=... KIBANA_URL=https://localhost:5601 ./setup.sh
#
# Any failed request (HTTP 4xx/5xx, or no connection) stops the script with
# the response body, so a banner is only followed by the next one on success.

set -euo pipefail

# The data files are referenced relative to this script, wherever it's run from.
cd "$(dirname "$0")"

ES_URL="${ES_URL:-https://localhost:9200}"
ES_AUTH="${ES_AUTH:-}"
KIBANA_URL="${KIBANA_URL:-}"
if [ -z "${ES_AUTH}" ]; then
  echo "set ES_AUTH=user:password (see the usage at the top of $0)" >&2
  exit 2
fi

CURL_OPTS=(-sS)
if [ -n "${ES_CACERT:-}" ]; then
  CURL_OPTS+=(--cacert "${ES_CACERT}")
elif [ "${ES_INSECURE:-0}" = "1" ]; then
  CURL_OPTS+=(-k)
fi

# The credentials go to curl in a private config file, not on its command
# line, where every local user could read them in ps.
CURL_CONFIG="$(mktemp)"
trap 'rm -f "${CURL_CONFIG}"' EXIT
chmod 600 "${CURL_CONFIG}"
printf 'user = "%s"\n' "$(printf '%s' "${ES_AUTH}" | sed 's/[\\"]/\\&/g')" > "${CURL_CONFIG}"

# request METHOD URL [curl args...]: prints the response body, and exits on
# an HTTP error status. curl alone exits 0 on 4xx/5xx, which set -e can't see.
request() {
  local method="$1" url="$2" body status
  shift 2
  body="$(curl "${CURL_OPTS[@]}" -K "${CURL_CONFIG}" -X "${method}" "${url}" -w '\n%{http_code}' "$@")"
  status="${body##*$'\n'}"
  body="${body%$'\n'*}"
  printf '%s\n' "${body}"
  if [ "${status}" -lt 200 ] || [ "${status}" -ge 300 ]; then
    echo "FAILED: ${method} ${url} returned HTTP ${status}" >&2
    exit 1
  fi
}

echo "== 1/6 Loading text-log ingest pipeline =="
request PUT "${ES_URL}/_ingest/pipeline/logs-bind@custom" \
  -H 'Content-Type: application/json' \
  --data-binary @bind-ingest-pipeline.json

echo "== 2/6 Loading logs-bind@custom component template =="
request PUT "${ES_URL}/_component_template/logs-bind@custom" \
  -H 'Content-Type: application/json' \
  --data-binary @logs-bind@custom.json

echo "== 3/6 Loading dnstap ingest pipeline =="
request PUT "${ES_URL}/_ingest/pipeline/logs-bind.dnstap@custom" \
  -H 'Content-Type: application/json' \
  --data-binary @bind-dnstap-pipeline.json

echo "== 4/6 Loading logs-bind.dnstap@custom component template =="
request PUT "${ES_URL}/_component_template/logs-bind.dnstap@custom" \
  -H 'Content-Type: application/json' \
  --data-binary @logs-bind.dnstap@custom.json

echo "== 5/6 Simulating text-log pipeline against sample BIND log lines =="
request POST "${ES_URL}/_ingest/pipeline/logs-bind@custom/_simulate?pretty" \
  -H 'Content-Type: application/json' \
  --data-binary @bind-pipeline-simulate-test.json

echo "== 6/6 Simulating dnstap pipeline against sample exported events =="
request POST "${ES_URL}/_ingest/pipeline/logs-bind.dnstap@custom/_simulate?pretty" \
  -H 'Content-Type: application/json' \
  --data-binary @bind-dnstap-simulate-test.json

if [ -n "${KIBANA_URL}" ]; then
  echo
  echo "== Importing Kibana dashboards (KIBANA_URL set) =="
  request POST "${KIBANA_URL}/api/saved_objects/_import?overwrite=true" \
    -H 'kbn-xsrf: true' \
    --form file=@kibana/bind-dashboards.ndjson

  # Alerting needs Elasticsearch security enabled and an encryption key in
  # Kibana (xpack.encryptedSavedObjects.encryptionKey); set
  # ALERT_CONNECTOR_ID to have every rule message that connector.
  echo "== Creating/updating Kibana alerting rules (kibana/alert-rules.json) =="
  KIBANA_URL="${KIBANA_URL}" ES_AUTH="${ES_AUTH}" python3 kibana/load_alert_rules.py
fi
