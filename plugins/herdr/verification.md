# Herdr handoff verification

The probes used a disposable SQLite store and a synthetic custody root supplied
in each hook's environment. The root was kept in process memory.

Three separate `hook.py event` processes handled successive completions for the
same agent. Replaying the last completion added no record. A process started
without a root exited with setup instructions before opening the store.

```text
missing_root exit=1 db_created=false
process=1 completion_seq=1 exit=0
process=2 completion_seq=2 exit=0
process=3 completion_seq=3 exit=0
signed_notes=3 unique_signing_keys=1 content_hash_matches=3 duplicate_writes=0
```

Startup delivered the eight latest verified handoffs in chronological order,
newest first. The 120- and 200-note cases used the default Heartwood models.

| Notes written | Positions delivered in write order |
|---|---|
| 60 | 60, 59, 58, 57, 56, 55, 54, 53 |
| 120 | 120, 119, 118, 117, 116, 115, 114, 113 |
| 200 | 200, 199, 198, 197, 196, 195, 194, 193 |

The [live smoke](smoke.py) ran two account-free agent fixtures inside Herdr
0.9.5. The receiving pane got both completions. Heartwood verified both
signatures and content hashes against one signing identity.

```text
first pane signed handoff committed
first pane's second signed handoff committed
second pane received startup recall
HERDR_TWO_PANE_SIGNED_HANDOFF=PASS
```
