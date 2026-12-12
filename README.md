# mstream-p2p-sidecar

The iroh networking companion process for [mStream](https://github.com/IrosTheBeggar/mStream)'s
music-discovery network. mStream is Node, but the rich iroh stack
(iroh-blobs verified transfers, iroh-gossip for the catalog) only exists in
Rust — this binary is the application-specific wrapper n0 recommends,
spawned as a long-running child by the server
(`src/state/discovery-p2p.js` in mStream) and speaking line-delimited
JSON-RPC on stdin/stdout. It exits when stdin closes, so a dying parent can
never leave an orphan. The full protocol is documented at the top of
[`src/main.rs`](src/main.rs).

## Provenance

Extracted 2026-08-19 from the mStream repo at commit
`61eca273845f0fcbf431ef2089f2647ecd20cfd8` (path `p2p-sidecar/`, tree
`8080df40efa897a65991f6f249471f46c288b195`). This repo starts with fresh
history; everything before the extraction lives in
[mStream's git history](https://github.com/IrosTheBeggar/mStream/commits/master/p2p-sidecar).

## Releases and how mStream consumes them

- **No binaries live in git — here or in mStream.** Pushing a `v*` tag makes
  CI build all nine platform binaries (glibc/darwin/windows +
  statically-linked musl for Alpine), self-test each (identity round-trip;
  qemu for the ARM musl legs; a real-run socket smoke on Linux), and attach
  them to a **draft release** for that tag, together with two machine-readable
  manifest fragments (`manifest-fragment.json`, `manifest-fragment-musl.json`)
  listing `{file, sha256, size}` per binary. A maintainer reviews and
  publishes the draft — CI never publishes.
- **Published release assets are immutable.** Never replace or delete one;
  fix problems by cutting a new version. mStream's committed manifests
  (`bin/p2p-sidecar/manifest*.json` there) pin `{repo, tag, file, sha256,
  size}` and the server verifies every downloaded byte against them, so a
  swapped asset fails closed.
- Assets are **not code-signed**. The signing-sensitive path (Windows
  bundles, Smart App Control) is covered by mStream's bundle build, which
  stages the sidecar and signs it along with everything else at bundle time;
  the runtime fetch is only used by npm/source/Docker installs, where the
  sha256 pins are the integrity story.

## Versioning policy

`MAJOR.MINOR` mirrors the pinned iroh line; `PATCH` is this sidecar's own.
So `v1.0.x` releases pin iroh `1.0.*` and `v1.4.x` releases pin iroh
`1.4.*` (see `Cargo.toml` — the iroh crates are pinned exactly and bumped
together, deliberately). A new iroh line means at least a MINOR bump here.

`iroh-gossip` is back on "crates.io, pinned exactly" since v1.4.1 (0.102.0
is the first release that contains upstream PR #185). v1.4.0 was the
exception: it took the crate from a tag on the `IrosTheBeggar/iroh-gossip`
fork — upstream `main` plus PR #185 — because the 0.101.0 release wedges
the whole network under a slow peer (the 2026-10-22 outage; the comment in
`Cargo.toml` has the full story). Should a fork ever be needed again: pin a
tag like a version, never track a branch.

## Liveness (v1.4.0+)

The gossip actor is a single task. If it stops turning, every topic on the
node goes silent while the QUIC links — and so the neighbor lists on both
sides — stay up, which is exactly what the 2026-10-22 outage looked like:
`status` kept reporting the last neighbor count for 22 hours and nothing
noticed. Three guards now:

- `status` reports the **live** neighbor set (`neighbors`, from events)
  plus `lastGossipAgeSecs` / `lastEventAgeSecs` (seconds since the last
  received message / any gossip event, `null` before the first),
  `subscriberRestarts` and `actorAlive`. A server can treat "joined,
  neighbors > 0, lastGossipAgeSecs in the tens of minutes" as a dead mesh.
- A dead subscriber is re-created. The gossip API *closes* a lagged
  subscriber; the old loop logged "lagged" and died with it. On
  re-subscribe the sidecar emits `{"event":"neighbors","reset":true}` and
  the actor replays a `neighbor` up event per current neighbor.
- An actor probe: while there are neighbors, a fresh subscribe must yield
  the actor's NeighborUp replay within 20 s. Two misses in a row and the
  process exits with **code 3** so the parent respawns it (mStream's crash
  recovery replays the whole stack; a seed's container restart policy does
  the same). Exit code 0 stays "clean" (stdin EOF / `shutdown`).

## Plays topic (v1.4.3+)

A second gossip topic, `mstream/discovery/plays/v1`, next to the catalog
topic. A server that turned the feature on broadcasts one signed message
when a listener starts a track, and servers that are watching keep a log of
what they hear. It is a swarm of its own: a sidecar is on it only between
`joinPlays` and `leavePlays`, and a node that never joins relays none of
it. The community seeds sit on it from `mstream-discovery-seeds` v1.6.0, so
the seed tickets a server already has are a way in.

| Command | What it does |
|---|---|
| `joinPlays {bootstrap}` | Subscribes (tickets or bare ids, as for `join`). Called again, it feeds the new peers into the mesh, which is how a server re-joins after a quiet spell. |
| `play {payload}` | Signs the payload with this node's key and clock and broadcasts it once. Answers `broadcast: true` with the current neighbor count, or `broadcast: false` with a `reason` of `not-joined` or `rate-limited`. |
| `leavePlays` | Leaves the topic. A `joinPlays` within 5 seconds of it waits out the rest of those seconds first. |

Do not use `leavePlays` followed by `joinPlays` to heal a quiet topic: call
`joinPlays` again instead. A neighbor that sees the new join before the old
goodbye takes the node in and then drops it, and the node goes on believing
it has a neighbor that forwards it nothing. That is a limit of the gossip
wire format; the 5-second wait makes it unlikely and cannot rule it out.

Call `join` before `joinPlays`. The process's one liveness probe runs on the
catalog topic and needs neighbors there; a node on the plays topic alone has
none.

Events: `play {from, ts, payload}`, `playsNeighbor {up, id}` and
`playsNeighbors {reset}`. `status` gains a `plays` block: joined, neighbors,
the age of the last message, and counters for what was sent, accepted and
dropped. The catalog's own fields (`joined`, `neighbors`,
`lastGossipAgeSecs`) keep meaning the catalog alone.

**The payload is opaque to the sidecar.** It must be a JSON object and the
whole message must fit 3072 bytes. Beyond that the server composes it and
the server validates it on the way back in, so a new payload field never
needs a sidecar release. What the sidecar does check, in this order:

1. Size, envelope shape, `kind: "play"` and version.
2. The author id is in its canonical form, 64 lowercase hex characters.
   iroh also reads base32, and one key must not have two names.
3. The signature, over `mstream-discovery-play-v1|<from>|<ts>|<payload text>`.
   The payload text must then parse as a JSON object.
4. Freshness: `ts`, the sender's clock, is within 30 minutes of this node's
   clock, either way. This is what stops a captured play from being
   broadcast again later. It is not a display time.
5. Replays: the same signed play is forwarded once per run of this process,
   however its envelope was re-dressed.
6. Rate: per origin (a burst of 20, then one every 3 s) and in total (a
   burst of 300, then 30 a second).

Checks 4 to 6 drop quietly and count in `status.plays.dropped`; a clock that
is far out shows up there as `stale`.

What the server still has to do:

- **Put a unique id in every payload and key its log on `(from, id)`.** The
  replay cache is memory: after a restart of the sidecar, the plays of the
  last half hour can arrive once more.
- **Decide who gets room.** Identities are free. The total budget protects
  the server from a flood, but a flood of valid plays from fresh keys can
  fill it and crowd honest plays out while it lasts, and nothing at this
  layer can tell the two apart.

A sending server is held to a tighter budget than the per-origin one (a
burst of 10, then one every 4 s), so in normal running its plays stay inside
what receivers take from one origin.

A node on an older sidecar, or one that never called `joinPlays`, is not on
the topic. Given such a node as a bootstrap peer, iroh-gossip 0.102 answers
the join with "left" and older versions do not answer at all; neither does
harm. A node that leaves the topic while it keeps running is a different
case for peers on the older gossip line (the seeds, at the time of writing):
they keep it in their passive view and go on asking it, at a cost of a few
messages, until its process exits.

## Compatibility contract (server ↔ sidecar)

- The server **capability-probes before using newer RPCs**: it issues the
  new command once and treats an `{"ok":false,"error":"unknown command: …"}`
  reply as "this sidecar predates the feature", degrading that feature only.
  Therefore: unknown commands MUST keep answering with an error response —
  never a crash, never silence.
- New unsolicited events are additive; consumers ignore events they don't
  know.
- New OPTIONAL request params are additive too: the request parser tolerates
  unknown keys, so an older sidecar silently ignores a param it predates.
  That means a param can never be the only line of defense — the server
  keeps its own fallback until the pinned sidecar is new enough (e.g.
  `fetch.maxBytes`, added in v1.0.4: pre-1.0.4 sidecars download uncapped
  and the server's post-download size check does the rejecting).
- A change that breaks existing commands, events, or the signed wire formats
  (announcements, holds beacons, plays) requires at least a MINOR bump and a
  loud release note. The wire formats carry their own `v` field and reject
  unknown versions.

## Developing

```
cargo build --release
cargo test
```

To run your local build under a development mStream checkout, clone this
repo into it as `p2p-sidecar/` (the directory is gitignored there) and build
— mStream's binary resolution prefers `p2p-sidecar/target/release/` over
anything fetched or prebuilt:

```
cd <mstream-checkout>
git clone https://github.com/IrosTheBeggar/mstream-p2p-sidecar p2p-sidecar
cd p2p-sidecar && cargo build --release
```

`--print-id --data-dir <dir>` is the one-shot mode CI uses to self-test
(creates/loads an identity, prints the endpoint id, exits — no sockets).

## License

GPL-3.0, same as mStream.
