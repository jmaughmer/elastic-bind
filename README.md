# BIND log pipeline for Elasticsearch

Parses BIND9 `named` log lines from all 18 logging categories (`default`,
`general`, `database`, `security`, `config`, `resolver`, `xfer-in`,
`xfer-out`, `notify`, `client`, `unmatched`, `queries`, `query-errors`,
`network`, `update`, `dispatch`, `dnssec`, `lame-servers`) into ECS fields
plus a `bind.*` namespace for category-specific detail.

A second pipeline handles **DNS answers**: BIND's text logs only ever
record the question, so the `bind_dns` Ansible role can capture full
messages with dnstap and export them as JSON — see **dnstap answers**
below.

## Files

| File | Purpose |
|---|---|
| [named.conf.logging.conf](named.conf.logging.conf) | BIND logging stanza — routes all 18 categories into one file with `print-time yes` (9.11-compatible), `print-category yes`, `print-severity yes`. |
| [bind-ingest-pipeline.json](bind-ingest-pipeline.json) | The Elasticsearch ingest pipeline (`PUT _ingest/pipeline/logs-bind@custom`). |
| [logs-bind@custom.json](logs-bind@custom.json) | Component template with explicit field mappings (ip/long/keyword) that Fleet auto-composes into the `logs-bind-*` index template it generates for the dataset. |
| [elastic-agent-custom-logs.yml](elastic-agent-custom-logs.yml) | Stream YAML for Elastic Agent's **Custom Logs** integration (Fleet) — filestream input, wired to the pipeline. |
| [bind-pipeline-simulate-test.json](bind-pipeline-simulate-test.json) | One sample line per category, for `_simulate` testing. |
| [bind-dnstap-pipeline.json](bind-dnstap-pipeline.json) | Ingest pipeline for dnstap answers exported as NDJSON (`PUT _ingest/pipeline/logs-bind.dnstap@custom`). |
| [logs-bind.dnstap@custom.json](logs-bind.dnstap@custom.json) | Component template with the field mappings for the `logs-bind.dnstap-*` data stream. |
| [elastic-agent-dnstap.yml](elastic-agent-dnstap.yml) | Stream YAML for a second **Custom Logs** integration that ships the dnstap NDJSON through that pipeline. |
| [bind-dnstap-simulate-test.json](bind-dnstap-simulate-test.json) | Sample exported events (real converter output), for `_simulate` testing. |
| [kibana/bind-dashboards.ndjson](kibana/bind-dashboards.ndjson) | Kibana dashboards for both data streams, plus one combining dnstap with Network Packet Capture DNS data, with their data views (Saved Objects import). |
| [kibana/build_dashboards.py](kibana/build_dashboards.py) | Generates that NDJSON — edit panels here and re-run, rather than hand-editing the export. |
| [kibana/alert-rules.json](kibana/alert-rules.json) | Kibana alerting rules for the dnstap data (thresholds, queries, what each one means). |
| [kibana/load_alert_rules.py](kibana/load_alert_rules.py) | Creates or updates those rules through Kibana's alerting API. |
| [setup.sh](setup.sh) | Loads both pipelines + component templates, runs both simulate tests, and (with `KIBANA_URL`) imports the dashboards and creates the alerting rules. The same can be done by hand in Kibana Dev Tools: see **Manual setup with Kibana Dev Tools**. |

## How it works

1. **Envelope grok** splits every line into `bind.category`, `log.level`,
   and the remaining `bind.message`. It tries BIND's legacy `print-time yes`
   format first (`14-Aug-2026 10:23:45.678` — no UTC offset, what 9.11
   produces) and falls back to ISO8601 (`2026-08-14T10:23:45.678Z`, from
   `print-time iso8601-utc` on versions that support it) if the line looks
   like that instead. Because the legacy format carries no timezone, a
   later `date` processor resolves it using `event.timezone` (defaulting to
   UTC if the shipper didn't set it — see **Timezone** below, this needs
   your attention).
2. `bind.category` drives `event.action`, and a Painless script maps it to
   ECS `event.category`/`event.type` (e.g. `queries`/`query-errors`/
   `client`/`resolver` → `network`+`dns`; `xfer-in`/`xfer-out`/`notify` →
   `network`+`connection`; `update` → `configuration`+`change`;
   `security`/`unmatched` → `network`+`denied`). `query-errors` lines
   (`query failed (SERVFAIL) for ...` — BIND 9.11+) also land on
   `event.outcome: failure` via step 4's keyword scan.
3. A series of small, **unanchored** grok processors then run against
   `bind.message` and pull out whatever structure is present, regardless of
   category — because message shapes repeat across categories (a `client
   ...: query: ...` line looks the same whether it came from `client`,
   `queries`, or `security`). Each is `ignore_failure`/`ignore_missing`, so
   a category with a message shape not covered here just keeps its full
   text in `bind.message` and isn't dropped or errored.
4. `event.outcome` (`success`/`failure`) is inferred from keywords in the
   message (`denied`, `refused`, `failed`, `lame server`, ... vs.
   `approved`, `succeeded`, `completed`, ...) — useful for building a "DNS
   failures" view across categories without per-category logic in Kibana.
5. `related.ip` aggregates every IP found anywhere in the event
   (client, destination, resolver target, transfer peer, listener), and
   `source.ip` mirrors `client.ip` for compatibility with dashboards that
   expect `source.ip`.
6. The pipeline never drops a document: envelope parse failures are tagged
   (`bind_envelope_parse_failure`) rather than thrown, and there's a
   top-level `on_failure` safety net that tags and records
   `error.message` instead of rejecting the write.

### Timezone (important — required action)

BIND 9.11 doesn't support `print-time iso8601-utc`; `named-checkconf` will
reject it. `named.conf.logging.conf` here uses `print-time yes` instead,
which is accepted on every BIND version but only prints the server's local
clock with no UTC offset (e.g. `14-Aug-2026 10:23:45.678`).

Since the log line itself doesn't say what timezone that is,
[elastic-agent-custom-logs.yml](elastic-agent-custom-logs.yml) sets it
explicitly via `fields.event.timezone`, and the pipeline's `date` processor
resolves `@timestamp` using that value (`{{{event.timezone}}}`). **You must
edit that field to the BIND server's actual IANA timezone name** (e.g.
`America/Chicago`, `Europe/London`) — if left unset, the pipeline falls
back to `UTC`, which will be silently wrong for any server not actually
running in UTC. If you later confirm your BIND build does accept
`iso8601-utc`, switching to it removes this whole concern — the offset is
in the string, so `event.timezone` is ignored for that format.

### Key fields produced

- `@timestamp`, `log.level`, `bind.category`, `bind.message` (cleaned text), `event.action/category/type/outcome`
- `client.ip`, `client.port`, `bind.tsig_key`, `source.ip`, `related.ip`
- `dns.question.name/class/type`, `bind.query.flags`, `destination.ip`
- `bind.resolving.name/type/class/server_ip/server_port` (resolver, lame-servers, network, dnssec)
- `bind.zone.name/class/serial`
- `bind.transfer.zone/class/peer_ip/peer_port/status` (xfer-in, xfer-out)
- `bind.view`, `bind.security.target/decision` (security)
- `bind.update.zone/action/detail` (update)
- `bind.error.reason` (lame-servers, network, resolver errors)
- `bind.listen.ip/port` (config, network startup lines)

## Setup

```bash
ES_URL=https://localhost:9200 ES_AUTH=elastic:yourpassword ./setup.sh
```

TLS certificates are verified: add `ES_CACERT=/path/to/http_ca.crt` for a
cluster with its own CA, or `ES_INSECURE=1` to skip the check on a lab
cluster. The script stops at the first request that fails and prints the
error Elasticsearch or Kibana returned.

(No shell? The same steps can be done in Kibana's Dev Tools console: see
[Manual setup with Kibana Dev Tools](#manual-setup-with-kibana-dev-tools)
below.)

That loads both ingest pipelines and the component templates with their
field mappings, all named after the data stream they serve:
`logs-bind@custom` for the text logs and `logs-bind.dnstap@custom` for
dnstap. It then runs each
pipeline against its sample file and prints the parsed output — **check
that output before pointing real traffic at it**. Both have been run
against a single-node Elasticsearch 8.17.0, where every sample parsed
cleanly; BIND's exact wording still varies a bit by version, so treat the
simulate step as the acceptance test for your own servers.

Do this *before* enabling the integration below: Fleet only composes a
`@custom` component template into the index template it generates for a
data stream if the component template already exists (or, if the
integration is already running, before the next backing-index rollover).

Each pipeline shares its name with its component template.
Elasticsearch keeps ingest pipelines and component templates separately,
so they don't clash. `<type>-<dataset>@custom` is Fleet's naming
convention for a data stream's custom pipeline and mappings.

**Upgrading from the old pipeline names.** Earlier versions named the
pipelines `bind-log-pipeline` (text logs) and `bind-dnstap-pipeline`
(dnstap). To upgrade:

1. Load the pipelines under their new names: run `setup.sh` again, or
   steps 1 and 2 below.
2. In each Custom Logs integration's custom configuration, change
   `pipeline:` to `logs-bind@custom`
   ([elastic-agent-custom-logs.yml](elastic-agent-custom-logs.yml)) or
   `logs-bind.dnstap@custom`
   ([elastic-agent-dnstap.yml](elastic-agent-dnstap.yml)), and deploy the
   policy.
3. Once the agents use the new names, delete the old pipelines:

   ```console
   DELETE _ingest/pipeline/bind-log-pipeline
   DELETE _ingest/pipeline/bind-dnstap-pipeline
   ```

Agents keep using the old pipelines until step 2, so nothing breaks in
between.

### Manual setup with Kibana Dev Tools

If you can't run `setup.sh` (no shell with network access to
Elasticsearch, or you'd rather see each step), make the same requests in
Kibana's **Dev Tools** console. Open **Management → Dev Tools**. Each
request below is a method and path on one line, followed by the contents
of a file from this repository pasted on the lines under it. Put the
cursor in a request and press **Ctrl+Enter** (**⌘+Enter** on macOS), or
click its ▶ button. You need the `manage_pipeline` and
`manage_index_templates` cluster privileges; the `elastic` superuser has
both.

**1. Text-log pipeline and its field mappings** (dataset `bind`):

```console
PUT _ingest/pipeline/logs-bind@custom
<paste the contents of bind-ingest-pipeline.json>

PUT _component_template/logs-bind@custom
<paste the contents of logs-bind@custom.json>
```

**2. dnstap pipeline and its field mappings** (dataset `bind.dnstap`;
skip this if you don't use the dnstap export):

```console
PUT _ingest/pipeline/logs-bind.dnstap@custom
<paste the contents of bind-dnstap-pipeline.json>

PUT _component_template/logs-bind.dnstap@custom
<paste the contents of logs-bind.dnstap@custom.json>
```

Each of these should answer `{"acknowledged": true}`. Paste each file
whole, from its opening `{` to its closing `}`, on the line directly under
its request line.

**3. Run each pipeline against the sample documents**, the acceptance test
`setup.sh` also runs:

```console
POST _ingest/pipeline/logs-bind@custom/_simulate
<paste the contents of bind-pipeline-simulate-test.json>

POST _ingest/pipeline/logs-bind.dnstap@custom/_simulate
<paste the contents of bind-dnstap-simulate-test.json>
```

The response lists each sample document as the pipeline indexes it. Check
that every one has the parsed fields (`bind.category`, `@timestamp`,
`client.ip` and so on for the text logs; `event.action`,
`dns.question.registered_domain` for dnstap). Also check that none has an
`error` key or a `tags` entry ending in `_failure`. To test a real line
from your own servers, replace a sample's `message` with it and run the
request again.

**4. Check what's installed:**

```console
GET _ingest/pipeline/logs-bind*
GET _component_template/logs-bind*
```

To update later, pull the new files and run the same `PUT` requests
again. A `PUT` replaces the existing pipeline or component template.
Mapping changes in a component template only reach a data stream's next
backing index. Once the data streams exist, roll them over to apply the
changes straight away (replace `default` with your integration's
namespace):

```console
POST logs-bind-default/_rollover
POST logs-bind.dnstap-default/_rollover
```

The Kibana side has no Dev Tools equivalent here. Import the dashboards
under **Stack Management → Saved Objects → Import**, choosing
[kibana/bind-dashboards.ndjson](kibana/bind-dashboards.ndjson) (see
**Kibana dashboards** below). Create the alerting rules with
[kibana/load_alert_rules.py](kibana/load_alert_rules.py) from any machine
that can reach Kibana (see **Kibana alerting rules**).

Then:

1. Drop [named.conf.logging.conf](named.conf.logging.conf)'s content into
   `named.conf` (or an included file) and reload BIND (`rndc reconfig`).
2. In Kibana, go to **Fleet → Agent policies → \<your policy\> → Add
   integration → Custom Logs**. Set:
   - **Dataset name**: `bind`
   - **Paths**: `/var/log/named/named.log`. That's the file
     `named.conf.logging.conf` writes. Servers set up by the `bind_dns`
     Ansible role write it only with `bind_log_consolidated: true`; with
     the role's default layout (one file per category) use
     `/var/log/named/*.log` instead, or nothing is collected.
   - Under **Advanced options**, paste
     [elastic-agent-custom-logs.yml](elastic-agent-custom-logs.yml) into the
     "Custom configurations" YAML box (adds the pipeline reference and
     multiline handling the basic fields don't expose) — **first edit its
     `event.timezone` value** to the BIND server's real timezone; see
     **Timezone** above.
3. Save and deploy the policy to the Elastic Agent running on the BIND
   server. It uses the `filestream` input type under the hood — no
   standalone Filebeat/Elastic Agent config file needed.

If your Kibana version doesn't expose that YAML box, run Elastic Agent
standalone instead — the commented-out block at the bottom of
[elastic-agent-custom-logs.yml](elastic-agent-custom-logs.yml) is a
complete `elastic-agent.yml` input for that case.

## dnstap answers

BIND's text logs (above) only record the *question* of each query — no
text logging channel includes the answer records. The `bind_dns` Ansible
role can capture full DNS messages with dnstap (`bind_dnstap_enabled`) and
export them (`bind_dnstap_export_enabled`): a converter on the BIND server
turns the binary capture into one JSON object per message in
`/var/log/named/dnstap.ndjson`, already using ECS field names —
`dns.question.*`, `dns.answers[]` (name, type, class, TTL, data),
`dns.response_code`, `dns.header_flags`, `dns.resolved_ip`, `client.*`,
`server.*`, `network.*`, `event.duration`, `observer.*`, plus
`bind.dnstap.*` for what ECS has no field for (authority/additional
records, EDNS, the dnstap message type). Each event carries an absolute
UTC `@timestamp`, so there's no timezone to configure.

`logs-bind.dnstap@custom` adds what the converter can't:

- decodes the JSON line itself if Elastic Agent shipped it as plain text,
  and passes already-decoded documents (the agent's `ndjson` parser)
  through unchanged;
- splits `dns.question.name` into `dns.question.registered_domain`,
  `subdomain` and `top_level_domain` (names without a public suffix, like
  internal-only zones, are left as they are);
- sets `event.outcome` from the response code — `success` for an answer,
  including a definite NXDOMAIN, `failure` for SERVFAIL, REFUSED and other
  errors; queries get none;
- sets `event.action` from the dnstap message type (`client_response`,
  `resolver_response`, ...);
- collects `related.ip` (client, server and every answer address) and
  `related.hosts` (the queried name), so searching an IP finds the lookups
  that resolved to it;
- looks up the client's location (`client.geo.*`) and network
  (`client.as.number`, `client.as.organization.name`) in Elasticsearch's
  built-in GeoLite2 databases. Private and reserved addresses have no
  entry and are left alone, so this mostly matters on internet-facing
  authoritative servers.

**GeoIP databases.** Elasticsearch downloads its GeoIP databases the first
time a pipeline uses them, from `storage.googleapis.com`. That needs
outbound HTTPS from the cluster. Until they arrive, which usually takes a
minute, events get a `_geoip_database_unavailable_GeoLite2-City.mmdb`
(and `…-ASN.mmdb`) tag and no location. Check the download with
`GET _ingest/geoip/stats`. On a cluster without internet access, either
[supply the databases yourself](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/geoip-processor.html#manually-update-geoip-databases),
or remove the two `geoip` processors and their two `rename` processors
from `bind-dnstap-pipeline.json`.

Like the text-log pipeline it never drops a document: a line that isn't
valid JSON keeps its `message`, gets the `bind_dnstap_json_parse_failure`
tag and an `error.message`.

To ship it, after `setup.sh` (or the Dev Tools steps above), add a second
**Custom Logs** integration to the same agent policy:

- **Dataset name**: `bind.dnstap`
- **Paths**: `/var/log/named/dnstap.ndjson*` (the `*` also covers the
  converter's rotated files)
- **Advanced options → Custom configurations**: paste
  [elastic-agent-dnstap.yml](elastic-agent-dnstap.yml), which routes events
  through `logs-bind.dnstap@custom` and decodes each line on the agent.

Expect one document per DNS response — size the `bind.dnstap` data
stream's lifecycle (ILM) policy for your query rate.

## Kibana dashboards

[kibana/bind-dashboards.ndjson](kibana/bind-dashboards.ndjson) holds eight
dashboards, linked to each other by a navigation panel at the top, plus
the data views they use (`logs-bind.dnstap-*`, `logs-bind-*`, and
`logs-bind.dnstap-*,logs-network_traffic.dns-*` for the combined one). Import
them with `setup.sh` by also setting `KIBANA_URL` (same credentials as
`ES_AUTH`), or in Kibana under **Stack Management → Saved Objects →
Import**. They all open on the last 24 hours. Built and checked against
Kibana 8.17; newer versions migrate the objects on import.

Most of them read the dnstap export, and each needs different message
types captured. Set those with the `bind_dns` role's `bind_dnstap_types`
on the servers concerned. A dashboard whose messages aren't captured
simply stays empty.

| Dashboard | Servers | `bind_dnstap_types` it needs |
|---|---|---|
| DNS answers | all | `auth response`, `client response` (the role's default) |
| Response times on any dashboard | all | the queries too: `auth query` on authoritative servers, `client query` on resolvers |
| Resolver internals | recursive | `resolver query`, `resolver response`; `client query` for the cache comparison |
| Forwarders | recursive, with forwarders | `resolver query`, `resolver response` |
| Authoritative server | authoritative | `auth query`, `auth response`, `client response` |
| Threat hunting | recursive | `client response` |
| Capacity and tuning | all | the answers; the queries for the EDNS buffer panel |
| DNS traffic | all | the answers, plus the Network Packet Capture integration |

BIND logs an answer as `CLIENT_RESPONSE` only when the query asked for
recursion. Resolvers querying an authoritative server don't ask, so BIND
logs those answers as `AUTH_RESPONSE`. Every dashboard and alerting rule
that counts answers therefore counts both kinds. Forwarded lookups have no
message type of their own: BIND logs them as resolver messages, with
recursion desired set.

```bash
ES_URL=https://localhost:9200 ES_AUTH=elastic:yourpassword KIBANA_URL=https://localhost:5601 ./setup.sh
```

**[BIND] DNS answers (dnstap)** — from the dnstap export:

- KPIs: answers to clients, unique clients, failed answers
  (SERVFAIL/REFUSED/errors), NXDOMAIN answers, median and 95th-percentile
  response time.
- Answers over time by response code; response-code and query-type
  breakdowns; response time over time; answers by server and transport.
- Top queried names, top registered domains (with how many distinct names
  each), top clients (with their distinct names and NXDOMAIN count), top
  resolved addresses, slowest domains.

  **Response times** need the queries captured as well as the answers.
  BIND stamps each dnstap message with one time only, so the role's
  converter computes `event.duration` by pairing each answer with its
  query. Add `auth query` on authoritative servers, or `client query` on
  resolvers, to the answer types in `bind_dnstap_types`. Without the
  queries, the response-time panels and the slow-answers alert stay
  empty. The query events don't affect the other panels, which count only
  answers.
- Investigation panels: NXDOMAIN over time by client; NXDOMAIN by domain
  with distinct names, clients and average first-label length — many
  distinct, long, random-looking names under one domain is the signature of
  DGA malware or a random-subdomain attack; longest first labels (also a
  DNS-tunnelling signal); names answered with SERVFAIL/REFUSED.
- Upstream servers: lookups, failures and median time per forwarder/
  authority the resolver queried. This needs `resolver response` in the
  role's `bind_dnstap_types`, which the default doesn't capture; **Resolver
  internals** below goes into much more detail.
- A table of the individual answers (client, name, type, response code,
  answer data, response time).

**[BIND] DNS traffic (dnstap + packet capture)** — BIND's dnstap answers
next to the DNS transactions that Elastic's **Network Packet Capture**
integration sees on the wire (`logs-network_traffic.dns-*`, with its DNS
protocol enabled). Packetbeat records one event per lookup: the question
and, if one came back, the answer, with `event.duration` measured on the
wire. Its fields use the same ECS names as the dnstap export, so one data
view covers both. A `dns.source` runtime field labels every event
"BIND (dnstap)" or "Packet capture".

If the capture runs on, or in front of, the BIND servers, both sources see
the same lookups. The panels therefore compare the sources side by side
and never add them together; a "Both sources" column only serves to rank
rows. Compared with dnstap, the wire adds what BIND can't see:

- KPIs: answers sent by BIND, transactions on the wire, queries on the
  wire that never got an answer, how many DNS servers the wire saw, and the
  median response time measured by each.
- Traffic over time, response codes, query types, and median and
  95th-percentile response times, each split by source. BIND's times
  (from query pairing, see above) exclude the network; the wire's include
  it.
- **DNS servers clients use**: every server seen on the wire, with clients,
  unanswered queries and median time. A server that isn't one of your BIND
  servers means clients bypass them, e.g. a hard-coded 8.8.8.8.
- **Clients by number of DNS servers they use**: clients using more
  servers than you run BIND servers are the ones bypassing them.
- **Unanswered queries on the wire**, by name, server and client count.
  dnstap only records lookups BIND received.
- Top names, clients, resolved addresses, NXDOMAIN by domain, and
  SERVFAIL/REFUSED by server, with a column per source.
- A table of the individual events from both sources.

Without the packet-capture data the dashboard still works, showing BIND's
side only. Without the dnstap export, it shows the wire's side only.

**[BIND] Resolver internals (upstream lookups)** — what a recursive server
does behind its cache, from the lookups named sends to other servers while
resolving:

- KPIs: client queries, iterative upstream lookups, lookups sent to
  forwarders, failed upstream answers, servers contacted, median upstream
  response time.
- Client queries against upstream lookups over time. The gap between the
  lines is what the cache answered.
- Upstream servers with lookups, answers, failures, median and p95 time;
  the slowest servers by p95; and zones looked up. For each zone, dnstap
  records which zone the upstream server was asked as an authority for:
  `.` for the roots, `com` for a TLD server, and so on.
- Truncated upstream answers (retried over TCP) by server.
- Names needing the most upstream lookups, which are cache misses: names
  with tiny TTLs, NXDOMAIN noise, or tunnelling, where every name is new.
  Also failing upstream lookups.

**[BIND] Forwarders** — the forwarders recursive servers use
(`bind_forwarders`, or `type: forward` zones):

- KPIs: lookups sent, answered, forwarders used, failed answers, median
  and p95 response time.
- Lookups and median response time over time, by forwarder.
- A per-forwarder table of lookups sent and answered, failures and
  latency. Sent minus answered is the number of lookups the forwarder
  never answered, which are timeouts.
- Response codes by forwarder, forwarded zones, and names forwarders
  answered with an error.

**[BIND] Authoritative server** — what an authoritative server is asked and
answers, from answers carrying the AA flag plus REFUSED ones:

- KPIs: authoritative answers, querying resolvers, NXDOMAIN, REFUSED, ANY
  queries, median answer size.
- Answers over time by response code, and answers by zone.
- Top names asked. NXDOMAIN names show typos, stale links or zone
  walking. REFUSED clients ask for zones the server doesn't host, or for
  recursion: open-resolver probing, or misconfigured resolvers.
- Query types, the share of DNSSEC-aware resolvers (DO bit), and the EDNS
  buffer sizes resolvers advertise.
- Where queries come from (country) and which networks (ASN), from the
  pipeline's GeoIP lookups.
- The largest answers, by name and type: the amplification potential an
  attacker would abuse. Also the clients sent the most bytes, which
  spoofed-source floods target, and answers by server and transport.

**[BIND] Threat hunting** — lookups worth a second look, from what recursive
servers answered their own clients (answers with recursion available):

- KPIs: distinct domains and TLDs, lookups with 40+ character labels,
  random-looking names, TXT/NULL lookups, NXDOMAIN answers.
- **Possible DNS tunnelling by domain**: distinct names, average label
  length and entropy, TXT/NULL count, bytes and clients per domain. Data
  tunnelled through DNS shows up as one domain with many unique, long,
  random labels, usually TXT.
- Clients with the broadest query profile, which is how DGA malware shows
  up: hundreds of domains, mostly NXDOMAIN.
- The most recently first-seen domains in the time range, the
  least-queried TLDs, random-looking names, and unusual record types by
  client.

  "Random-looking" means a first label of 12+ characters with a Shannon
  entropy of 3.5 bits per character or more. That's computed by a runtime
  field, `dns.question.first_label_entropy`. Some CDNs and anti-spam
  services use names like that legitimately, so check before acting. To
  flag known-bad domains or addresses, add an
  [enrich processor](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/match-enrich-policy-type.html)
  with your threat feed to `logs-bind.dnstap@custom`.

**[BIND] Capacity and tuning** — load, and the settings it informs:

- KPIs: answers per second, answers over TCP, truncated answers (TC),
  answers over 1232 bytes, median and p99 response time.
- Answers per second over time, by server and by transport. Truncated
  answers over time, by server.
- The EDNS buffer sizes clients advertise, against answer sizes. Answers
  bigger than the buffer are truncated and retried over TCP; see
  `edns-udp-size`, 1232 by default.
- Response time and average size by query type, and the busiest clients
  and client networks (/24 for IPv4, /48 for IPv6).

Answer sizes need a role version whose converter records
`bind.dnstap.message_size`.

**[BIND] Server logs** — from the text logs:

- KPIs: log events, errors and warnings, failures, security denials, zone
  transfers, dynamic updates.
- Log volume over time by category; log levels.
- Security denials over time by target, and the denied clients.
- Zone transfers by zone and direction (with when each was last seen), and
  the latest serial seen per zone in notify/transfer logs.
- Resolver errors (lame servers, unreachable, timeouts) by name, reason and
  server; dynamic updates by zone, action and TSIG key.
- Query-log top names and top clients — the question side only; the
  dnstap dashboard has answers.
- A table of errors, warnings and failures.

The dnstap and combined data views add runtime fields the dashboards use:

| Runtime field | What it is |
|---|---|
| `dns.response_time_ms` | `event.duration` in milliseconds (see the note on response times above) |
| `dns.question.first_label_length` | length of the leftmost label |
| `dns.question.first_label_entropy` | Shannon entropy (bits per character) of the leftmost label |
| `dns.zone` | the zone an answer came from: `bind.dnstap.query_zone`, else the registered domain |
| `client.subnet` | the client's /24 (IPv4) or /48 (IPv6) |
| `bind.dnstap.message_size_class` | answer size class: up to 512 B, up to 1232 B, up to 4096 B, larger |
| `dns.source` (combined view only) | "BIND (dnstap)" or "Packet capture" |

To change a dashboard, edit
[kibana/build_dashboards.py](kibana/build_dashboards.py), run
`python3 kibana/build_dashboards.py`, and re-import: the export embeds
JSON inside JSON and is easy to break by hand. A change made in Kibana's
editor and exported instead works too, but the next regeneration
overwrites it.

## Kibana alerting rules

[kibana/alert-rules.json](kibana/alert-rules.json) defines six rules on the
dnstap data. `setup.sh` creates them (after importing the dashboards, whose
data view they use) when `KIBANA_URL` is set, or run the loader on its own:

```bash
KIBANA_URL=https://localhost:5601 ES_AUTH=elastic:yourpassword python3 kibana/load_alert_rules.py
```

| Rule | Fires when | Default threshold |
|---|---|---|
| NXDOMAIN spike from a client | one client gets many "no such domain" answers — DGA malware, a scanner, a broken app | > 100 in 5 min, per client |
| Many distinct NXDOMAIN names under one domain | many *different* non-existent names under one domain — DGA malware or a random-subdomain ("water torture") attack; one app repeating a bad name doesn't trip it | > 50 distinct names in 15 min |
| SERVFAIL / REFUSED spike | a server failing to answer — upstream trouble, DNSSEC failures, an ACL refusing real clients | > 50 in 5 min, per server |
| Slow answers | average time to answer clients is high (needs queries captured; see below) | > 500 ms over 5 min, per server |
| Possible DNS tunnelling | repeated queries with a 40+ character first label — data hidden in DNS names (or some CDN/anti-spam lookups; check before acting) | > 20 in 15 min, per client |
| dnstap export stopped | no answers indexed at all — the converter timer, Elastic Agent, the pipeline, or BIND itself has stopped | < 1 in 15 min |

They're Elasticsearch query rules (available on every license), running
every minute (the no-data rule every 5). Five use KQL against the dnstap
data view, so they can use its runtime fields; the distinct-names rule is
ES|QL, because KQL rules can't count distinct values, and it raises one
alert listing the domains rather than one per domain. Thresholds are
starting points for a small-to-medium site: tune `threshold` and
`timeWindowSize` in the JSON (or the 50 in the ES|QL query) to your query
volume and re-run the loader — it updates rules in place by id, keeping
whether each is enabled.

**Notifications.** Out of the box the rules record alerts in Kibana
(**Stack Management → Alerts and Insights → Rules**, or the Alerts page)
but notify no one. Create a connector in Kibana (Slack, Microsoft Teams,
webhook, server log, ...) and pass its id to attach it to every rule; the
message carries the rule name, what crossed the threshold, and a link to
the matching events in Discover:

```bash
KIBANA_URL=... ES_AUTH=... ALERT_CONNECTOR_ID=<connector id> python3 kibana/load_alert_rules.py
```

Re-running without `ALERT_CONNECTOR_ID` keeps whatever actions the rules
already have, so notifications added in Kibana aren't lost. Email
connectors need a recipient and subject as well, so add those in Kibana's
rule editor instead.

**Requirements.** Kibana alerting needs Elasticsearch security enabled
(rules run with API keys) and an encryption key set in Kibana
(`xpack.encryptedSavedObjects.encryptionKey`) — standard on production
clusters. The user running the loader needs privileges to manage rules.

All six were tested on Elasticsearch/Kibana 8.17 against events built to
trip each one; each fired with the expected group (client, server or
domain), the no-data rule fired on an empty window, and a server-log
connector logged the notification.

## Extending it

Coverage here focuses on the message shapes that recur most often across
categories (client/query lines, resolving, zone/serial, transfer, view,
security decisions, updates, errors, listeners). `database`, `general`,
`default`, and `dispatch` in particular carry a long tail of one-off
internal messages that aren't structured here — they'll still be searchable
via `bind.message`, but if you want specific fields out of them, add another
`ignore_failure` grok processor following the same pattern: unanchored,
tagged, targeting `bind.message`.
