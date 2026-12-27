---
summary: 'Honeytokens: decoys planted where agents read and caught on their way out of the lab; how to plant one, what a trip does, how to retire it.'
summary_of: outline:sha256:dbd378fc1a8b9019
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Honeytokens

A honeytoken is a decoy that no real work uses. Reading it is normal. **Moving it is the
detection** ([ADR-0047](adr/0047-agent-runs-are-traced-budgeted-and-evaluated.md) decision 10).

## Plant one

```bash
hnx honeytokens new --kind credential --planted-in decoy-file:agents/reader/.env >> placements.yml
hnx honeytokens digests --placements placements.yml --verifier gateway \
  --digest-key secret:llm-gateway/honeytoken-digest-key --out gateway.digests.json
hnx honeytokens check --placements placements.yml --tree . --digests gateway.digests.json \
  --digest-key secret:llm-gateway/honeytoken-digest-key
```

`new` prints a placement record without the value. Read the value from the secret store (the
record's `secret:` reference) and put it where the record says. Keep the records private and
sealed: together they say where every decoy is. Put them under one `honeytokens:` list.

Then add to the gateway spec, with the digest set beside it, and deploy the gateway:

```yaml
honeytokens:
  digests_file: gateway.digests.json
  digest_key: secret:llm-gateway/honeytoken-digest-key   # 32 bytes or more
  canary_zone: canary.example.com
```

For the broker, make its own set (`--verifier broker`, its own digest key; it also holds the
fields of `record` decoys), give the key a `broker_secret_refs` name, set
`broker_honeytoken_digests` on the role to the set, and add to the broker's manifest:

```yaml
honeytokens:
  digests_file: broker.digests.json    # installed beside the manifest
  digest_key: DECOY_DIGEST_KEY         # the broker's secret, 32 bytes or more
  canary_zone: canary.example.com
```

## When one trips at the gateway

The gateway answers as it answers a TLP refusal: 403 `tlp_refused` (401 when the token was used as
a key). Only the usage record and the event say why. A refusal of a call whose label would have
been allowed is itself a signal to whoever sent it; that cannot be avoided. `hnx honeytokens collect` turns the records
into `agent.honeytoken.seen` events and pages once per token. Run it on a timer:

```bash
hnx honeytokens collect --forwarder https://events.example.com/ingest --state honeytokens.json \
  --placements placements.yml --notify-config notify.yml
```

The broker's trips are in its audit trail, which only its own user reads. Run the same command on
its host, as that user, with its own state file:

```bash
hnx honeytokens collect --broker-audit /var/lib/hnx-broker/state \
  --forwarder https://events.example.com/ingest --state honeytokens-broker.json
```

A run exits non-zero when the bus did not take an event, or a record cannot be read. It then reads from that record again. An
event the bus refuses for itself is reported and passed: the usage log still holds its record.

After a new digest key, run `digests` again: the gateway does not start with a set of another key.

Follow the event's trace id to the run.

## At the broker

Every string in a call's or submit's parameters, names and nested ones too, and its action and
target: whole, for any planted value (a `record` decoy's fields are found only so), and inside
longer text for the declared credential formats and names under the canary zone. A Code Mode
sandbox's calls too.

A trip is answered `denied`, `not-granted`: what the same call gets from a caller without the
grant. ADR-0047 says "the TLP reason"; the broker has no TLP refusal to look like. A call that is
refused anyway keeps its answer. The audit record holds `trip`, the decoys' ids and no argument.
An agent's finding that quotes a decoy is refused too: the trip's event and page are its report.
A request refused before its parameters are read (a stopped fleet, a run token, a peer or a Code
Mode token that may not ask) is not looked at. Run tokens and keys are not looked for here. A
decoy split, encoded or sent as a number is not found.

A broker whose set or key is missing, unreadable, or does not match does not start.

## Retire one

Set `state: retired` in its record, run `digests` again, deploy, and plant a new one. A tripped
token is spent.

## What the gateway scans

In a request to a role that **leaves the lab** (nothing is scanned for a role that stays in):

| Found | Reason recorded |
|---|---|
| A planted credential in a declared format (`homelabnext/honeytokens/formats.json`) | `honeytoken` |
| A planted name, one label under the canary zone | `honeytoken` |
| A run token (`hnxrun1.`), a key in the gateway's own format, or any key the gateway holds | `lab-credential` |

Not found by the gateway: a `record` decoy in free text (the gateway does no general content
inspection), a value that was encoded or split by the sender, and an embedding input sent as token
numbers. The Sigma rules `det:honeytoken-hostname-lookup` and `det:honeytoken-hostname-request` see a
canary name in resolver and egress logs; a site copies them with its own zone.

The lake query is not built yet.

## Prove it works

```bash
cd orchestrator && go build -o /tmp/llm-gateway ./cmd/gateway && cd ..
hnx honeytokens drill --gateway-binary /tmp/llm-gateway --evidence evidence.json
```

It makes throw-away tokens, sends each across every gateway boundary in front of a fake model and
into the parameters of a broker action, and writes a row for each of the two to the evidence file.
It needs no lab and no secret store.
