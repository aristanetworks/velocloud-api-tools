# Changing configuration with pyvelo

A short tour of `pyvelo.config`. The [README](README.md) has the reference
("Configuration documents", "Layers and ownership").

## Load

```python
from pyvelo.config import build_default_pipeline

pipeline = build_default_pipeline(client)
state = await pipeline.load("branch-1")  # an edge, by name or ID
profile = await pipeline.load_profile("Branch profile")
```

A `ConfigState` is frozen: each module's stored JSON, version, ID and refs
(`units`, and `profile_units` for an edge), the facts the engine plans with,
and the documents applied so far. `state.view(module)` is a read-only typed
view of a stored module, which says who owns each inheritable value.

## Change

A document states what a module should hold and names only what it changes.
List items are named by their key: a rule by its name, a segment by its name,
a hub by its logical ID.

```python
state = await pipeline.apply(
    state,
    {"segments": {"Global Segment": {"outbound": {"web": {"_op": "delete"}}}}},
    at="firewall",
)
```

The directives are `"_op"` (`"add"`, `"delete"`, `"replace"`, or `"merge"`, the
default), `"_position"` for an ordered list, `"_exact"` to state a whole map and
`"_pin"` for a value an edge holds as its own. A document the engine refuses
raises `PlanRefused`, whose findings carry a rule and a path.

`pipeline.edit(state)` gives a `StateDraft` of typed models instead
(`draft.firewall`, `draft.qos`, `draft.device_settings`). At the end of the
block each changed module is applied as a document and `draft.state` is the new
state. Ownership is changed there with `set_local`, `inherit` and `localize`.

`pyvelo.engine.export.named(root, raw, scope)` gives a stored module as a
document; applying it plans nothing.

## Plan and save

`await pipeline.plan(state)` makes the reads `save` makes and gives a
`ConfigurationPlan`:
`plan.rounds` (module writes and hub role calls, in the order the VCO needs)
and `plan.findings`, then `repairs` (by module, the stored items to repair,
each with the document that fixes it) and `drift` (by module, what the VCO
changed where a document before stated it; empty without one).
`pipeline.save(state, expect=planned)` checks the
versions read, raises `PlanChanged` (with the fresh plan, sending nothing) when
the plan differs from `expect`, then sends the rounds and checks each answer.

The `SaveResult` gives `ok`, `sent`, `failed`, `not_sent`, `stale` (modules
another writer changed during the save), `lost` (edits the VCO did not store),
`redo` (the document that makes them again) and `server_changes`.
`pipeline.revert(state, module=...)` drops a module's document and sends
nothing.

## Hubs

A hub is added to or removed from a profile segment's VPN hub, bridge or
backhaul list by a device settings document. The plan holds the role calls
the change needs; removing a hub other edges still use is refused unless
`in_use="warn"`.

## Secrets

No document holds a secret. A secret set in a draft is held by the state's
`HeldSecrets`, and the document holds `{"_secret": key}` (one per item in a
list of secrets), which the sender fills only at a field marked `Secret`. Reading
any document refuses a literal secret (rule `literal_secret`); `***` (the mask)
is no change, and an `{ENCRYPTED}` value is accepted. Secrets, ref row data included,
are not in the repr of a state, a plan or a save result.

## Below the pipeline

`pyvelo.client.plan_send.send_plan` sends a plan's rounds.
