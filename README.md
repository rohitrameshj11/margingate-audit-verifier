# MarginGate audit chain verifier

[MarginGate](https://margingate.dev) records every reservation, settlement and
agent spend on an API key in an append-only chain. Each entry's hash covers the
entry before it, so changing or removing any past event breaks the chain.

This repository holds the verifier: one file, `verify.mjs`, with no
dependencies. It recomputes every hash from the export alone, so you (or your
auditor) do not have to trust MarginGate to check it. It is the same file that
runs in your browser at [margingate.dev/verify](https://margingate.dev/verify).

## What it checks

- every entry's hash: `sha256(prev_hash + "|" + source + "|" + payload)`, lowercase hex
- that each entry links to the one before it, and the first (seq 1) to 64 zeros
- that no entries are missing, across several files (for example one per month)
- head hashes you saved earlier are still in the chain

A file can only prove it is consistent with itself. Someone who controls the
data could rebuild the whole chain from scratch. Saving the head hash from time
to time (the dashboard's **Verify now** shows it) closes that gap: a rebuilt
chain will not contain the head you saved.

## Use it

1. In the MarginGate dashboard, open a key, then **Export → Monthly spend
   statement and audit trail**.
2. Click **Verify now** and keep the head hash it shows.
3. Click **Download this period (JSON)**.
4. Run (Node 18 or later):

```sh
node verify.mjs --head <saved head hash> margingate-audit-<key>-<month>.json
```

Several files are checked as one chain. `--json` prints the result as JSON.
Exit code: `0` intact, `1` not intact or entries missing, `2` the files or
arguments could not be read.

Try it on the made-up examples:

```sh
node verify.mjs --head 6f88affe15e5ebc6f202ccaad128de63ccc53c7bde5a1941a7309a488a9f5c40 examples/intact.json   # Intact
node verify.mjs examples/tampered.json   # Not intact: entry 4 was changed
```

## Check that the website runs this code

```sh
curl -s https://margingate.dev/audit/verify.mjs | shasum -a 256
shasum -a 256 verify.mjs
```

The two hashes match for the same version.

## Payload format

Eight fields joined by `|`: event id, request or authorization id, budget
period, event type, reserved, settled, hold (or approver for spend events),
time in UTC. Amounts are USD with 8 decimals. The verifier hashes the payload
text exactly as exported; the fields are only read for the summary.

## Tests

```sh
node --test test/verify.test.mjs
```

## Licence

MIT. See [LICENSE](LICENSE).
