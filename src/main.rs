// mStream p2p-sidecar — the iroh networking companion process for the
// music-discovery network.
//
// WHY A SIDECAR: mStream is Node, but the rich iroh stack (iroh-blobs
// verified transfers, iroh-gossip for the catalog) only exists in Rust —
// the @number0/iroh NAPI binding exposes just the connection layer, and n0
// has deprioritized FFI parity. n0's own guidance is an
// application-specific Rust wrapper; this binary is that wrapper,
// delivered like rust-parser: per-platform prebuilt binaries in bin/,
// rebuilt + committed by CI on push to master (source-only PRs).
//
// SHAPE: a long-running child of the Node server (src/state/discovery-p2p.js),
// speaking line-delimited JSON-RPC on stdin/stdout; logs go to stderr. The
// process exits when stdin closes — the parent dying can never leave an
// orphan — or on an explicit `shutdown` command.
//
// IDENTITY: a persistent Ed25519 key at <data-dir>/identity.key, generated on
// first run. This is DELIBERATELY a separate keypair from the remote-access
// tunnel's (config.program.iroh.secretKey): the public discovery persona must
// not be linkable to the private paired-access endpoint.
//
// N1 (blobs): `publish` seeds a file (the discovery export snapshot) as a
// content-addressed blob and returns a ticket; `fetch` pulls a blob —
// BLAKE3-verified — into a local file, from a ticket or from {hash, provider}.
// Optional `maxBytes` (v1.0.4+) aborts the transfer past a byte ceiling —
// the hash proves WHAT the bytes are, never HOW MANY there will be, and the
// catalog flow's size expectation comes from the peer's own announcement.
// Optional `hold` (v1.0.4+) roots the fetched blob with a persistent tag so
// this node keeps SEEDING it (the holds/swarm flow) — without it a fetched
// blob has no GC root and the 15-min sweep silently deletes what the holds
// beacon is still advertising. `forget` releases held blobs.
//
// N2 (gossip catalog): `join` subscribes to the well-known catalog topic
// (bootstrap = endpoint tickets or bare ids); `announce` broadcasts a
// SIGNED snapshot announcement and keeps re-broadcasting it periodically
// (gossip has no history/replay — late joiners only hear periodic
// re-announcements). Incoming announcements are signature-verified and
// rate-limited here, then forwarded to Node as unsolicited events; the
// catalog itself lives on the Node side. Signing is mandatory because a
// gossip Message's `delivered_from` is the last hop, NOT the author —
// without app-level signatures any peer could impersonate any other.
//
// DM (direct messages): a third ALPN for ADDRESSED, non-gossip delivery —
// the transport under federation requests ("this discovery peer wants to
// pair"). `dm` dials ONE peer and hands over a small JSON payload; the
// receiving side forwards it to Node as an event and acks. Sender identity
// is the QUIC-authenticated remote endpoint id — no app-level signature
// needed (unlike gossip, where delivered_from is just the last hop).
// Fail-closed: inbound DMs are refused until Node opts in via
// `setDmAccept` (the operator's "accept requests" toggle), so the sender
// gets an immediate typed refusal instead of silence. Rust caps sizes and
// rate-limits; payload CONTENT is Node's problem.
//
// LIVENESS (v1.4.0+): the gossip actor is one task; when it stops turning
// (the 2026-10-22 network-wide wedge — a neighbor that stopped reading
// filled its send queue and the actor blocked on it; fixed in the pinned
// iroh-gossip, see Cargo.toml) every topic goes silent while the QUIC
// links, and so both sides' neighbor lists, stay up. Three guards: (1)
// `status` reports the LIVE neighbor set plus the age of the last gossip
// event, instead of a counter that froze with the actor; (2) a dead
// subscriber is re-created — the gossip API CLOSES a lagged subscriber,
// and the old loop just logged "lagged" and died with it; (3) an actor
// probe exits the process with code 3 when a fresh subscriber gets no
// NeighborUp replay twice in a row, so the parent's crash recovery
// (discovery-p2p-stack.js) replays the stack — a seed's restart policy
// does the same.
//
// PLAYS (v1.4.3+): a second gossip topic, mstream/discovery/plays/v1. A
// server that turned the feature on broadcasts ONE signed message when a
// listener starts a track, and servers that are watching keep a log of what
// they hear. `joinPlays` subscribes (same bootstrap forms as `join`),
// `play` signs and broadcasts one message, `leavePlays` drops the topic.
// It is a swarm of its own — only servers with the feature on are in it,
// and a node that never calls `joinPlays` relays none of it.
// The payload is OPAQUE here: Node composes it and Node validates it on the
// way back in, so a new payload field never needs a sidecar release. Rust
// owns what a hostile peer could abuse before Node sees a byte: the size,
// the signature, the age of the message, replays, and the rate (per origin
// and in total). Nothing is re-broadcast on a timer — a play happened once.
// Liveness: a dead plays subscriber is re-created the same way as the
// catalog's. There is still ONE actor probe and it runs on the catalog
// topic. One gossip actor serves both topics, so that probe covers the
// plays topic too — for a node that is on the catalog topic and has
// neighbors there, which is how mStream runs it (`join` first, then
// `joinPlays`). A node on the plays topic alone has no probe.
//
// Protocol (one JSON object per line):
//   → {"id":1,"cmd":"status"}
//        ← {"id":1,"ok":true,"endpointId":"...","hasRelay":bool,"ticket":"...",
//            "joined":bool,"neighbors":N,          (N = live gossip links)
//            "lastGossipAgeSecs":N|null,            (v1.4.0+: since the last received message)
//            "lastEventAgeSecs":N|null,             (v1.4.0+: since any gossip event)
//            "subscriberRestarts":N,"actorAlive":bool,   (v1.4.0+)
//            "plays":{"joined":bool,"neighbors":N,"lastGossipAgeSecs":N|null,   (v1.4.3+)
//                     "subscriberRestarts":N,"sent":N,"accepted":N,
//                     "dropped":{"invalid":N,"stale":N,"duplicate":N,"rateLimited":N}}}
//   → {"id":2,"cmd":"publish","path":"C:/.../discovery-export.db"}
//   → {"id":3,"cmd":"fetch","ticket":"blob...","outDir":"C:/.../discovery-peers"}
//   → {"id":4,"cmd":"fetch","hash":"<64 hex>","provider":"<endpoint id>","outDir":"..."}
//        ("providers":[...] for the swarm flow; optional "maxBytes" caps the
//         transfer; optional "hold":true keeps seeding the blob afterwards)
//   → {"id":5,"cmd":"join","bootstrap":["<endpoint ticket | endpoint id>",...]}
//   → {"id":6,"cmd":"announce","payload":{"hash":"...","size":1,"rowCount":1,
//        "modelId":"...","modelVersion":"...","snapshotSeq":1,"name":"...",
//        "description":"..."}}   (description optional, ≤180 chars)
//   → {"id":7,"cmd":"dm","to":"<endpoint ticket | endpoint id>","payload":{...}}
//        ← {"id":7,"ok":true,"delivered":true}                    (accepted)
//        ← {"id":7,"ok":true,"delivered":false,"reason":"..."}    (peer refused)
//        ← {"id":7,"ok":false,"error":"..."}                      (never reached)
//   → {"id":8,"cmd":"setDmAccept","accept":true}
//   → {"id":9,"cmd":"shutdown"}
//   → {"id":10,"cmd":"joinPlays","bootstrap":["<endpoint ticket | endpoint id>",...]}   (v1.4.3+)
//        ← {"id":10,"ok":true,"joined":true,"bootstrapPeers":N}
//   → {"id":11,"cmd":"play","payload":{...}}                                            (v1.4.3+)
//        ← {"id":11,"ok":true,"broadcast":true,"neighbors":N,"ts":<unix ms>}
//        ← {"id":11,"ok":true,"broadcast":false,"reason":"not-joined"|"rate-limited"}
//        ← {"id":11,"ok":false,"error":"..."}   (not an object, too large, broadcast failed)
//   → {"id":12,"cmd":"leavePlays"}                                                      (v1.4.3+)
//        ← {"id":12,"ok":true,"left":bool}
//   ← {"id":N,"ok":true,...} | {"id":N,"ok":false,"error":"..."}
// Unsolicited events:
//   ← {"event":"ready","endpointId":"...","ticket":"..."}
//   ← {"event":"announcement","from":"...","payload":{...}}
//   ← {"event":"neighbor","up":true|false,"id":"..."}
//   ← {"event":"neighbors","reset":true}   (v1.4.0+: the subscriber was re-created;
//        the parent clears its neighbor set, the replayed "neighbor" ups follow)
//   ← {"event":"dm","from":"<endpoint id>","payload":{...}}
//   ← {"event":"play","from":"<endpoint id>","ts":<unix ms>,"payload":{...}}   (v1.4.3+;
//        `ts` is the SENDER's clock, checked against ours only for freshness)
//   ← {"event":"playsNeighbor","up":true|false,"id":"..."}                     (v1.4.3+)
//   ← {"event":"playsNeighbors","reset":true}                                  (v1.4.3+; also sent by leavePlays)
// Exit codes: 0 = clean (stdin EOF / shutdown); 3 = the gossip layer is dead
// (actor probe or re-subscribe gave up) and the parent should respawn.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use iroh::{
    address_lookup::memory::MemoryLookup, endpoint::presets, protocol::Router, Endpoint,
    EndpointId, PublicKey, SecretKey, Signature,
};
use iroh_blobs::{
    api::downloader::DownloadProgressItem,
    api::remote::GetProgressItem,
    store::fs::{options::Options as StoreOptions, FsStore},
    store::GcConfig,
    ticket::BlobTicket, BlobsProtocol, Hash,
};
use iroh_gossip::{
    api::{Event, GossipReceiver, GossipSender},
    net::Gossip,
    proto::TopicId,
};
use iroh_tickets::endpoint::EndpointTicket;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, Mutex};
use tokio_stream::StreamExt;

// The well-known catalog topic. Deriving it from a versioned string means a
// future incompatible announcement format simply moves to .../v2 — old and
// new nodes stop hearing each other instead of choking on each other.
const CATALOG_TOPIC: &[u8] = b"mstream/discovery/catalog/v1";

// Gossip delivers no history: re-broadcast the current announcement on an
// interval so late joiners hear about us within one period.
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(15);
// Ignore announcements from the same origin arriving faster than this — a
// well-behaved peer re-announces every ANNOUNCE_INTERVAL, so anything much
// faster is a flood.
const MIN_ANNOUNCE_GAP: Duration = Duration::from_secs(5);
const MAX_ANNOUNCEMENT_BYTES: usize = 2048;
const SIGNING_CONTEXT: &str = "mstream-discovery-announce-v1";
// Holds beacons: each node periodically broadcasts the snapshot hashes it
// currently HOLDS (its own + fetched shelf). Receivers aggregate them into
// hash -> holders, which yields (a) live seeder counts — the honest
// popularity signal a decentralized network can actually observe — and
// (b) alternative providers for multi-source fetch.
const HOLDS_INTERVAL: Duration = Duration::from_secs(60);
const HOLDS_SIGNING_CONTEXT: &str = "mstream-discovery-holds-v1";
const MAX_HOLDS: usize = 64;
const MAX_HOLDS_BYTES: usize = 8192;
// Flood-guard hygiene (the last_accepted map): entries for origins gone
// quiet are dropped after a TTL, and the map is hard-capped — a hostile
// peer minting fresh identities (each valid signed announcement inserts a
// key) must not grow it without bound. Eviction is safe because this map
// is a RATE-LIMIT cache only: replay/rollback protection lives on the
// Node side, where discovery-catalog keeps the highest snapshotSeq per
// origin regardless of what slips through here.
const LAST_ACCEPTED_TTL: Duration = Duration::from_secs(30 * 60);
const LAST_ACCEPTED_CAP: usize = 4096;

// The plays topic (see PLAYS in the header). Versioned like the catalog
// topic: an incompatible message format moves to .../v2. The seeds sit on
// it too (mstream-discovery-seeds, PLAYS_TOPIC) — the string is a
// cross-repo contract, and a unit test in each repo pins the topic id.
const PLAYS_TOPIC: &[u8] = b"mstream/discovery/plays/v1";
const PLAY_SIGNING_CONTEXT: &str = "mstream-discovery-play-v1";
// One play on the wire, envelope included. Gossip carries about 4050 bytes
// of content (iroh-gossip's default max_message_size of 4096 less its
// framing — GossipSender::max_content_size), and every node on the topic
// has to agree on this number: a receiver drops what is over ITS cap, so
// raising it later would make new senders invisible to old receivers. 3072
// has room for long titles in multibyte scripts (title, artist and album at
// 200 CJK characters each are ~1800 bytes before the envelope) and for
// payload fields nobody has thought of yet.
const MAX_PLAY_BYTES: usize = 3072;
// How far a play's timestamp may be from this node's clock, either way.
// The timestamp is there for ONE reason: without it a captured play could
// be replayed for ever. Gossip forgets a message id after 90 seconds, any
// member of the topic can broadcast old bytes again, and the signature on
// them is still good. It is not a display time — the parent stamps arrival.
// The window is wide because the price of a wrong clock is silence (a
// server whose clock is further out than this publishes into the void and
// hears nothing — `status.plays.dropped.stale` is where that shows), while
// the price of a wide window is only that a node which was not there can
// be shown plays that are up to this old.
const PLAY_MAX_CLOCK_SKEW: Duration = Duration::from_secs(30 * 60);
// The replay cache keeps every accepted play for as long as its timestamp
// could still pass the freshness check: accepted at the far-future edge of
// the window, it stays fresh for twice the skew. The cap is sized so that
// it is never the reason a still-fresh play is forgotten: the total bucket
// below lets in at most its burst plus PLAY_TOTAL_PER_SEC for each second
// of the TTL (a unit test holds the two together). At the cap the cache is
// about 11 MB, which takes an hour at the full network-wide rate to reach.
// The cache is memory only: after a restart of this process the plays of
// the last half hour can be delivered once more, so the parent has to key
// its log on an id inside the signed payload.
const PLAY_SEEN_TTL: Duration = Duration::from_secs(2 * 30 * 60);
const PLAY_SEEN_CAP: usize = 108_300;
// Rate limits for the plays topic, as token buckets.
//  - Per origin, on receive: what one server may put into this node's log.
//    A listener produces a play every few minutes, so a burst of 20 and one
//    more every 3 s is room for dozens of people listening at once behind
//    one server, and a ceiling on what one key can do.
//  - In total, on receive: identities are free, so the per-origin bucket
//    alone bounds nothing. This one caps what reaches the parent however
//    many keys a flood is spread over. Generous on purpose: at one play per
//    listener every three minutes, 30 a second is about 5,000 people
//    listening at once across the whole network. It protects the PARENT,
//    not the feed: a flood of valid plays from fresh keys can fill it and
//    crowd honest plays out for as long as it lasts. Nothing at this layer
//    can tell the two apart; which origins deserve room is policy, and
//    policy belongs to the parent.
//  - On send: tighter than the per-origin receive bucket, so that a server
//    sending as fast as its own sidecar allows stays inside what receivers
//    take from one origin, bunched delivery included. (Not a guarantee: a
//    sidecar that restarts starts with a full send budget again.)
const PLAY_ORIGIN_BURST: f64 = 20.0;
const PLAY_ORIGIN_REFILL: Duration = Duration::from_secs(3);
const PLAY_TOTAL_BURST: f64 = 300.0;
const PLAY_TOTAL_PER_SEC: f64 = 30.0;
const PLAY_SEND_BURST: f64 = 10.0;
const PLAY_SEND_REFILL: Duration = Duration::from_secs(4);
// Per-origin buckets kept at most (see PlayGate::sweep_origins).
const PLAY_ORIGINS_CAP: usize = 4096;
// A topic that was just left is not joined again inside this gap. Leaving
// sends every neighbor a Disconnect and joining sends a Join, on different
// streams: if the Join overtakes the Disconnect, the neighbor takes us in
// and then throws us out, while this side goes on believing it has a
// neighbor that in fact forwards it nothing — and nothing repairs that (a
// known limit of the gossip wire format; upstream keeps an ignored test for
// it, `late_disconnect_keeps_a_rejoined_neighbor`). The gap lets the
// Disconnect land first. It narrows the race, it cannot close it, so the
// parent should not use leave-then-join as a way to heal a quiet topic:
// `joinPlays` called again on a live membership is the tool for that.
const PLAYS_REJOIN_GAP: Duration = Duration::from_secs(5);

// Gossip liveness (see LIVENESS in the header). The actor probe runs while
// we have neighbors: a fresh subscribe must yield the actor's NeighborUp
// replay within ACTOR_PROBE_TIMEOUT; ACTOR_PROBE_MAX_MISSES misses in a row
// = the actor is wedged = exit(EXIT_GOSSIP_DEAD). With no neighbors there
// is nothing to replay and nothing to judge — the parent's health watch
// owns that case (it re-joins on neighbors == 0). Broadcasts get a timeout
// so a wedged actor parks no loop forever (the probe decides what to do).
const ACTOR_PROBE_INTERVAL: Duration = Duration::from_secs(60);
const ACTOR_PROBE_TIMEOUT: Duration = Duration::from_secs(20);
const ACTOR_PROBE_MAX_MISSES: u32 = 2;
const RESUBSCRIBE_MAX_ATTEMPTS: u32 = 10;
const BROADCAST_TIMEOUT: Duration = Duration::from_secs(30);
const EXIT_GOSSIP_DEAD: i32 = 3;

// Direct messages. The ALPN is versioned like the catalog topic: a future
// incompatible envelope moves to /2 and old nodes fail the dial cleanly
// (the sender maps that to "older mStream or offline").
const DM_ALPN: &[u8] = b"mstream/discovery-dm/1";
// A DM is a federation request/accept/reject envelope — name, message,
// uuid, a ticket at most. 8 KB is generous; anything bigger is abuse.
const MAX_DM_BYTES: usize = 8192;
const MAX_DM_ACK_BYTES: usize = 256;
const DM_CONNECT_TIMEOUT: Duration = Duration::from_secs(25);
// Inbound abuse caps, enforced BEFORE the payload is even parsed. Legit
// traffic is a handful of messages per pairing, ever — these numbers are
// generous for humans and hostile to loops.
const DM_WINDOW: Duration = Duration::from_secs(60);
const DM_PER_REMOTE_MAX: usize = 6;
const DM_GLOBAL_MAX: usize = 30;

#[derive(Deserialize, Debug)]
struct Request {
    id: u64,
    cmd: String,
    path: Option<String>,
    ticket: Option<String>,
    hash: Option<String>,
    provider: Option<String>,
    providers: Option<Vec<String>>,
    #[serde(rename = "outDir")]
    out_dir: Option<String>,
    // Fetch byte ceiling. A catalog announcement's `size` is an unsigned
    // CLAIM — the blob behind the hash can be arbitrarily larger, and
    // without a cap a malicious announcer turns every auto-fetch into an
    // unbounded write into this store (disk-fill DoS). The parent passes
    // the tightest bound it knows (announced size, else its storage-cap
    // headroom); the transfer aborts as soon as the byte count passes it.
    // Absent = legacy uncapped behaviour (ticket fetches from a trusted
    // friend). Pre-1.0.4 sidecars ignore the field — same wire shape,
    // serde tolerates unknown request keys — so the parent must keep its
    // own post-download size check as the fallback.
    #[serde(rename = "maxBytes")]
    max_bytes: Option<u64>,
    // Keep the fetched blob rooted in the store after the transfer (a
    // persistent tag), so this node can go on SERVING it — the holds/swarm
    // flow. Without it a fetched blob has no GC root at all and the next
    // sweep (15-min interval) deletes it, leaving the holds beacon
    // advertising bytes the store no longer has. Default false: a plain
    // fetch (e.g. a one-off ticket pull) delivers the exported file and
    // lets the store copy evaporate — nothing would ever forget it
    // otherwise. `forget` releases held blobs by hash.
    #[serde(default)]
    hold: bool,
    bootstrap: Option<Vec<String>>,
    // Untyped here because two commands share it: `announce` parses it into
    // AnnouncePayload, `dm` forwards it opaquely (content is Node's concern).
    payload: Option<Value>,
    hashes: Option<Vec<String>>,
    to: Option<String>,
    accept: Option<bool>,
}

// What a server says about its current snapshot. `snapshot_seq` is the
// app-managed monotonic counter from discovery_meta.row_seq — receivers keep
// the highest-seq announcement per origin, so a replayed older announcement
// can never roll a catalog entry back (wall clocks are not monotonic; the
// counter is).
#[derive(Serialize, Deserialize, Debug, Clone)]
struct AnnouncePayload {
    hash: String,
    size: u64,
    #[serde(rename = "rowCount")]
    row_count: u64,
    #[serde(rename = "modelId")]
    model_id: String,
    #[serde(rename = "modelVersion")]
    model_version: String,
    #[serde(rename = "snapshotSeq")]
    snapshot_seq: u64,
    #[serde(default)]
    name: String,
    // Operator-written blurb shown in peers' catalog UIs ("what's in this
    // DB?"). Signed like `name` — free text a relaying peer could otherwise
    // rewrite in transit. Empty is omitted from the wire AND the signing
    // string, so description-less announcements stay byte- and
    // signature-compatible with pre-description builds.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    description: String,
}

// Holds beacon wire form (kind:"holds"). Signed like announcements — the
// holder list is a claim about WHO HAS WHAT, exactly the thing an attacker
// would want to inflate, so it gets the same origin-signature treatment.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct HoldsBeacon {
    v: u32,
    kind: String,
    from: String,
    holds: Vec<String>,
    sig: String,
    #[serde(default)]
    n: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct Announcement {
    v: u32,
    from: String,
    payload: AnnouncePayload,
    sig: String,
    // Heartbeat counter, bumped on every re-broadcast and deliberately NOT
    // part of the signature. Gossip (Plumtree) deduplicates by message
    // content, so byte-identical re-broadcasts are silently dropped — late
    // joiners would never hear us and receivers' last-heard timestamps (the
    // "online" indicator) would never refresh. The counter makes each
    // heartbeat unique bytes. Replaying with a fresh counter buys an
    // attacker nothing: the payload is still signed, snapshotSeq still
    // can't roll back, and the per-origin rate limit caps processing.
    #[serde(default)]
    n: u64,
}

struct Node {
    endpoint: Endpoint,
    store: FsStore,
    #[allow(dead_code)] // held for its Drop side (accept loop shutdown)
    router: Router,
    gossip: Gossip,
    memory_lookup: MemoryLookup,
    secret_key: SecretKey,
    // Some(sender) once `join` has run; join_peers() feeds later bootstrap adds.
    topic_sender: Mutex<Option<GossipSender>>,
    // The signed announcement the announcer loop re-broadcasts (with a fresh
    // heartbeat counter per send — see Announcement::n).
    current_announcement: Mutex<Option<Announcement>>,
    // The snapshot hashes this node currently holds (own + fetched shelf),
    // sorted — beaconed periodically by the holds loop.
    current_holds: Mutex<Vec<String>>,
    heartbeat: std::sync::atomic::AtomicU64,
    // Live direct neighbors on the catalog topic, tracked from the
    // subscriber's NeighborUp/Down events and rebuilt from the actor's
    // replay whenever the subscriber is re-created (see receive_loop).
    neighbors: Mutex<HashSet<EndpointId>>,
    // Liveness bookkeeping for `status` and the actor probe. std Mutexes:
    // never held across an await, and panic=abort makes poisoning moot.
    last_gossip_at: std::sync::Mutex<Option<Instant>>,
    last_event_at: std::sync::Mutex<Option<Instant>>,
    subscriber_restarts: AtomicU64,
    actor_alive: AtomicBool,
    // Set when the request loop ends: the gossip stream closing is then
    // the shutdown itself, not a dead subscriber to re-create.
    shutting_down: AtomicBool,
    // "kind:origin" -> (last accepted instant, seq/marker). Flood guard:
    // same-content heartbeats coalesce, genuinely-new content passes.
    last_accepted: Mutex<HashMap<String, (Instant, u64)>>,
    // Direct-message state shared with the DM_ALPN protocol handler
    // (accept flag + inbound rate limiter).
    dm: Arc<DmState>,
    // The plays topic: its own membership, neighbors, limits and counters.
    plays: Plays,
    out_tx: mpsc::UnboundedSender<Value>,
}

// Everything the plays topic keeps. Separate from the catalog's fields on
// purpose: `status.neighbors`, `lastGossipAgeSecs` and the rest keep meaning
// the catalog mesh alone, which is what the parent's health watch reads.
struct Plays {
    // Some while on the topic. One lock for the whole membership, so a
    // join and a leave can never interleave.
    membership: Mutex<Option<PlaysMembership>>,
    // `membership.is_some()`, readable without that lock: `status` must
    // answer at once even while a join is waiting on the gossip actor.
    joined: AtomicBool,
    neighbors: Mutex<HashSet<EndpointId>>,
    // std Mutexes below: never held across an await.
    last_gossip_at: std::sync::Mutex<Option<Instant>>,
    // When the topic was last left (see PLAYS_REJOIN_GAP).
    left_at: std::sync::Mutex<Option<Instant>>,
    gate: std::sync::Mutex<PlayGate>,
    send_bucket: std::sync::Mutex<Bucket>,
    subscriber_restarts: AtomicU64,
    sent: AtomicU64,
    accepted: AtomicU64,
    dropped_invalid: AtomicU64,
    dropped_stale: AtomicU64,
    dropped_duplicate: AtomicU64,
    dropped_rate_limited: AtomicU64,
}

struct PlaysMembership {
    // The handle that keeps the topic joined, `play`'s way out, and what
    // feeds later bootstrap peers into the mesh.
    sender: GossipSender,
    // The receive loop, which owns the subscriber. `leavePlays` stops it:
    // a topic is left when every handle to it has been dropped.
    task: tokio::task::JoinHandle<()>,
}

impl Plays {
    fn new(now: Instant) -> Self {
        Plays {
            membership: Mutex::new(None),
            joined: AtomicBool::new(false),
            neighbors: Mutex::new(HashSet::new()),
            last_gossip_at: std::sync::Mutex::new(None),
            left_at: std::sync::Mutex::new(None),
            gate: std::sync::Mutex::new(PlayGate::new(now)),
            send_bucket: std::sync::Mutex::new(Bucket::full(PLAY_SEND_BURST, now)),
            subscriber_restarts: AtomicU64::new(0),
            sent: AtomicU64::new(0),
            accepted: AtomicU64::new(0),
            dropped_invalid: AtomicU64::new(0),
            dropped_stale: AtomicU64::new(0),
            dropped_duplicate: AtomicU64::new(0),
            dropped_rate_limited: AtomicU64::new(0),
        }
    }
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut data_dir: Option<PathBuf> = None;
    let mut print_id_only = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => data_dir = Some(PathBuf::from(args.next().context("--data-dir needs a value")?)),
            // One-shot mode for CI self-tests: create/load the identity, print
            // the endpoint id, exit. No sockets, no network.
            "--print-id" => print_id_only = true,
            other => bail!("unknown argument: {other}"),
        }
    }
    let data_dir = data_dir.context("--data-dir is required")?;
    std::fs::create_dir_all(&data_dir)
        .with_context(|| format!("creating data dir {}", data_dir.display()))?;

    if print_id_only {
        let key = load_or_create_identity(&data_dir)?;
        println!("{}", key.public());
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = rt.block_on(run(data_dir));
    // tokio's stdin is an uncancellable blocking read on a pool thread, and
    // plain Drop waits for in-flight blocking work: after an explicit
    // `shutdown` command (stdin still open) that wait would hang until the
    // parent next wrote a line. Bounded shutdown keeps the no-orphan promise
    // on every exit path; on the EOF path no read is pending and this is
    // instant.
    rt.shutdown_timeout(Duration::from_secs(1));
    result
}

async fn run(data_dir: PathBuf) -> Result<()> {
    let key = load_or_create_identity(&data_dir)?;
    // MemoryLookup lets `join`/`fetch` seed full addresses from tickets, so
    // bootstrap works LAN-local (and in tests) without any external address
    // lookup; the N0 preset still provides relay + DNS discovery on top.
    let memory_lookup = MemoryLookup::new();
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(key.clone())
        .address_lookup(memory_lookup.clone())
        .bind()
        .await
        .map_err(|e| anyhow!("endpoint bind failed: {e}"))?;

    // GC on: `forget` unpins a blob's tags and the collector reclaims the
    // bytes on its next pass. Without this, every replaced snapshot (ours on
    // re-publish, peers' on refresh) would sit in the store forever.
    let blobs_root = data_dir.join("blobs");
    let mut store_opts = StoreOptions::new(&blobs_root);
    store_opts.gc = Some(GcConfig { interval: Duration::from_secs(15 * 60), add_protected: None });
    let store = FsStore::load_with_opts(blobs_root.join("blobs.db"), store_opts)
        .await
        .map_err(|e| anyhow!("blob store load failed: {e}"))?;
    // Single writer task owns stdout; handlers post JSON values to it. Keeps
    // concurrent responses from interleaving mid-line. Created before the
    // router because the DM protocol handler forwards inbound messages
    // through it.
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();

    let dm = Arc::new(DmState {
        accept: std::sync::atomic::AtomicBool::new(false),
        limiter: Mutex::new(DmLimiter::default()),
        out_tx: out_tx.clone(),
    });

    let blobs = BlobsProtocol::new(&store, None);
    let gossip = Gossip::builder().spawn(endpoint.clone());
    let router = Router::builder(endpoint.clone())
        .accept(iroh_blobs::ALPN, blobs)
        .accept(iroh_gossip::ALPN, gossip.clone())
        .accept(DM_ALPN, DmProtocol(dm.clone()))
        .spawn();

    // Bounded wait for a home relay so tickets carry relay info — mirrors the
    // awaitOnline race in src/state/iroh.js. Offline hosts proceed anyway
    // (tickets then hold direct addresses only, which still works on a LAN).
    let _ = tokio::time::timeout(Duration::from_secs(8), endpoint.online()).await;
    // The writer exits on a JSON `null` sentinel, NOT on channel close: a
    // sender clone lives inside the Arc<Node> (shared with the gossip loops,
    // which never finish), so the channel can never close — awaiting that
    // was exactly the shutdown hang this replaced. Handlers only ever send
    // objects, so `null` is unambiguous.
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(v) = out_rx.recv().await {
            if v.is_null() { break; }
            if stdout.write_all(stdout_line(&v).as_bytes()).await.is_err() { break; }
            let _ = stdout.flush().await;
        }
    });

    let node = Arc::new(Node {
        endpoint,
        store,
        router,
        gossip,
        memory_lookup,
        secret_key: key,
        topic_sender: Mutex::new(None),
        current_announcement: Mutex::new(None),
        current_holds: Mutex::new(Vec::new()),
        heartbeat: std::sync::atomic::AtomicU64::new(0),
        neighbors: Mutex::new(HashSet::new()),
        last_gossip_at: std::sync::Mutex::new(None),
        last_event_at: std::sync::Mutex::new(None),
        subscriber_restarts: AtomicU64::new(0),
        actor_alive: AtomicBool::new(true),
        shutting_down: AtomicBool::new(false),
        last_accepted: Mutex::new(HashMap::new()),
        dm,
        plays: Plays::new(Instant::now()),
        out_tx: out_tx.clone(),
    });

    out_tx.send(json!({
        "event": "ready",
        "endpointId": node.endpoint.id().to_string(),
        "ticket": endpoint_ticket(&node),
    }))?;

    // Request loop: one line = one request; each runs as its own task so a
    // long fetch doesn't block status/shutdown. EOF on stdin = parent is gone.
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => break,
            line = lines.next_line() => {
                let Some(line) = line? else { break }; // EOF
                if line.trim().is_empty() { continue; }
                let req: Request = match serde_json::from_str(&line) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("[p2p-sidecar] unparseable request: {e}");
                        let _ = out_tx.send(json!({"id": null, "ok": false, "error": format!("bad request: {e}")}));
                        continue;
                    }
                };
                let node = node.clone();
                let out = out_tx.clone();
                let shutdown = shutdown_tx.clone();
                tokio::spawn(async move {
                    let id = req.id;
                    let is_shutdown = req.cmd == "shutdown";
                    let result = handle(node, req).await;
                    let _ = out.send(match result {
                        Ok(mut v) => { v["id"] = json!(id); v["ok"] = json!(true); v }
                        Err(e) => json!({"id": id, "ok": false, "error": e.to_string()}),
                    });
                    if is_shutdown { let _ = shutdown.send(()).await; }
                });
            }
        }
    }

    // Cleanup is bounded end to end: the no-orphan promise in the header
    // outranks graceful network goodbyes, and the parent SIGKILLs 5s after
    // closing stdin anyway (discovery-p2p.js stop()), so everything here
    // must finish well inside that.
    eprintln!("[p2p-sidecar] shutting down");
    node.shutting_down.store(true, Ordering::Relaxed);
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        let _ = node.router.shutdown().await;
        node.endpoint.close().await;
    })
    .await;
    // Drain stdout (the channel is FIFO, so everything queued ahead of the
    // sentinel — including the `shutdown` response — is flushed), then exit.
    let _ = out_tx.send(Value::Null);
    let _ = tokio::time::timeout(Duration::from_secs(1), writer).await;
    Ok(())
}

async fn handle(node: Arc<Node>, req: Request) -> Result<Value> {
    match req.cmd.as_str() {
        "status" => {
            let addr = node.endpoint.addr();
            Ok(json!({
                "endpointId": node.endpoint.id().to_string(),
                "hasRelay": addr.relay_urls().next().is_some(),
                "ticket": endpoint_ticket(&node),
                "joined": node.topic_sender.lock().await.is_some(),
                "neighbors": node.neighbors.lock().await.len(),
                "lastGossipAgeSecs": age_secs(&node.last_gossip_at),
                "lastEventAgeSecs": age_secs(&node.last_event_at),
                "subscriberRestarts": node.subscriber_restarts.load(Ordering::Relaxed),
                "actorAlive": node.actor_alive.load(Ordering::Relaxed),
                "plays": {
                    "joined": node.plays.joined.load(Ordering::Relaxed),
                    "neighbors": node.plays.neighbors.lock().await.len(),
                    "lastGossipAgeSecs": age_secs(&node.plays.last_gossip_at),
                    "subscriberRestarts": node.plays.subscriber_restarts.load(Ordering::Relaxed),
                    "sent": node.plays.sent.load(Ordering::Relaxed),
                    "accepted": node.plays.accepted.load(Ordering::Relaxed),
                    "dropped": {
                        "invalid": node.plays.dropped_invalid.load(Ordering::Relaxed),
                        "stale": node.plays.dropped_stale.load(Ordering::Relaxed),
                        "duplicate": node.plays.dropped_duplicate.load(Ordering::Relaxed),
                        "rateLimited": node.plays.dropped_rate_limited.load(Ordering::Relaxed),
                    },
                },
            }))
        }

        "publish" => {
            let path = req.path.context("publish needs `path`")?;
            let abs = std::path::absolute(Path::new(&path))?;
            let size = tokio::fs::metadata(&abs)
                .await
                .with_context(|| format!("cannot stat {}", abs.display()))?
                .len();
            let tag = node.store.blobs().add_path(abs).await
                .map_err(|e| anyhow!("blob import failed: {e}"))?;
            let ticket = BlobTicket::new(node.endpoint.addr(), tag.hash, tag.format);
            Ok(json!({
                "hash": tag.hash.to_string(),
                "size": size,
                "ticket": ticket.to_string(),
            }))
        }

        "fetch" => {
            let out_dir = PathBuf::from(req.out_dir.context("fetch needs `outDir`")?);
            tokio::fs::create_dir_all(&out_dir).await?;

            // Three addressing modes:
            //  - ticket: full EndpointAddr — zero prior knowledge needed.
            //  - hash + provider: single origin (the N1/N2 catalog flow).
            //  - hash + providers[]: the swarm flow — the downloader walks
            //    the provider list (shuffled) with failover, so a snapshot
            //    stays fetchable while ANY holder is online, not just its
            //    author. Address resolution per provider is the usual
            //    MemoryLookup/discovery chain.
            if let Some(list) = &req.providers {
                let hash = Hash::from_str(&req.hash.context("fetch needs `hash` with `providers`")?)
                    .map_err(|e| anyhow!("bad hash: {e}"))?;
                let mut ids: Vec<EndpointId> = Vec::new();
                for p in list {
                    ids.push(EndpointId::from_str(p).map_err(|e| anyhow!("bad provider id '{p}': {e}"))?);
                }
                if ids.is_empty() { bail!("providers list is empty"); }
                // Temp tag across the transfer: downloads create no GC root
                // of their own, so without this a sweep racing a slow
                // transfer could delete the partial bytes mid-write. Dropped
                // on every exit path — an aborted/failed transfer's partial
                // data goes back to being sweepable.
                let _transfer_guard = node.store.tags().temp_tag(hash).await
                    .map_err(|e| anyhow!("temp tag failed: {e}"))?;
                let progress = node.store.downloader(&node.endpoint)
                    .download(hash, iroh_blobs::api::downloader::Shuffled::new(ids));
                if let Some(max) = req.max_bytes {
                    // Byte ceiling: walk the progress stream instead of
                    // awaiting completion, and abort — dropping the stream
                    // cancels the transfer — the moment the aggregated
                    // payload count passes the cap. Stream end without an
                    // error item is the success signal (same contract as the
                    // downloader's own complete()).
                    let mut stream = progress.stream().await
                        .map_err(|e| anyhow!("swarm transfer failed (no reachable provider): {e}"))?;
                    while let Some(item) = stream.next().await {
                        match item {
                            DownloadProgressItem::Progress(n) if n > max => {
                                bail!("transfer exceeded maxBytes ({n} > {max}) — aborted");
                            }
                            DownloadProgressItem::Error(e) => {
                                return Err(anyhow!("swarm transfer failed (no reachable provider): {e}"));
                            }
                            DownloadProgressItem::DownloadError => {
                                bail!("swarm transfer failed (no reachable provider)");
                            }
                            _ => {}
                        }
                    }
                } else {
                    progress.await
                        .map_err(|e| anyhow!("swarm transfer failed (no reachable provider): {e}"))?;
                }
                // Short filename on purpose: the full 64-hex hash + ".db" burned
                // 67 chars of Windows' 260-char MAX_PATH budget, so a deep
                // dbDirectory produced a file Node/SQLite could not open (Rust
                // writes long paths fine via \\?\ — that asymmetry is the trap).
                // 16 hex is plenty unique for a per-peer shelf; the full hash
                // travels in the RPC response and the Node-side registry.
                let out_path = out_dir.join(format!("{}.db", &hash.to_string()[..16]));
                node.store.blobs().export(hash, out_path.clone()).await
                    .map_err(|e| anyhow!("export to file failed: {e}"))?;
                let size = tokio::fs::metadata(&out_path).await?.len();
                // Belt over the streaming cap: a blob completed across several
                // capped-and-aborted attempts (resume skips already-held
                // ranges, so each attempt's counter starts over) can exceed
                // the cap in total. The exported file's true size settles it.
                if req.max_bytes.is_some_and(|max| size > max) {
                    let _ = tokio::fs::remove_file(&out_path).await;
                    bail!("fetched blob is {size} bytes — over maxBytes");
                }
                if req.hold {
                    // Persistent GC root so we keep seeding this blob (the
                    // holds flow). Deterministic name = idempotent re-fetch;
                    // `forget` deletes tags by hash value, so it reclaims
                    // this along with any others.
                    node.store.tags().set(format!("held-{hash}"), hash).await
                        .map_err(|e| anyhow!("hold tag failed: {e}"))?;
                }
                return Ok(json!({
                    "hash": hash.to_string(),
                    "size": size,
                    "path": out_path.to_string_lossy(),
                }));
            }

            let (hash, addr): (Hash, iroh::EndpointAddr) = if let Some(t) = &req.ticket {
                let ticket = BlobTicket::from_str(t).map_err(|e| anyhow!("bad ticket: {e}"))?;
                (ticket.hash(), ticket.addr().clone())
            } else {
                let hash = Hash::from_str(&req.hash.context("fetch needs `ticket` or `hash`+`provider`")?)
                    .map_err(|e| anyhow!("bad hash: {e}"))?;
                let provider = EndpointId::from_str(&req.provider.context("fetch by hash needs `provider`")?)
                    .map_err(|e| anyhow!("bad provider id: {e}"))?;
                (hash, provider.into())
            };

            // Same in-flight protection as the swarm branch above.
            let _transfer_guard = node.store.tags().temp_tag(hash).await
                .map_err(|e| anyhow!("temp tag failed: {e}"))?;
            let conn = node.endpoint.connect(addr, iroh_blobs::ALPN)
                .await
                .map_err(|e| anyhow!("cannot reach the blob's origin: {e}"))?;
            let progress = node.store.remote().fetch(conn, hash);
            if let Some(max) = req.max_bytes {
                // Byte ceiling — the single-origin twin of the swarm branch
                // above. GetProgress has explicit terminal items, so success
                // is Done, not stream end.
                let stream = progress.stream();
                tokio::pin!(stream);
                let mut outcome: Option<Result<()>> = None;
                while let Some(item) = stream.next().await {
                    match item {
                        GetProgressItem::Progress(n) if n > max => {
                            bail!("transfer exceeded maxBytes ({n} > {max}) — aborted");
                        }
                        GetProgressItem::Progress(_) => {}
                        GetProgressItem::Done(_) => { outcome = Some(Ok(())); }
                        GetProgressItem::Error(e) => {
                            outcome = Some(Err(anyhow!("transfer failed: {e}")));
                        }
                    }
                }
                outcome.unwrap_or_else(
                    || Err(anyhow!("transfer failed: stream ended without a result")))?;
            } else {
                progress.await.map_err(|e| anyhow!("transfer failed: {e}"))?;
            }

            // Short filename on purpose — see the swarm branch above for the
            // Windows MAX_PATH rationale.
            let out_path = out_dir.join(format!("{}.db", &hash.to_string()[..16]));
            node.store.blobs().export(hash, out_path.clone()).await
                .map_err(|e| anyhow!("export to file failed: {e}"))?;
            let size = tokio::fs::metadata(&out_path).await?.len();
            // Belt over the streaming cap — see the swarm branch.
            if req.max_bytes.is_some_and(|max| size > max) {
                let _ = tokio::fs::remove_file(&out_path).await;
                bail!("fetched blob is {size} bytes — over maxBytes");
            }
            if req.hold {
                // Persistent GC root — see the swarm branch.
                node.store.tags().set(format!("held-{hash}"), hash).await
                    .map_err(|e| anyhow!("hold tag failed: {e}"))?;
            }
            Ok(json!({
                "hash": hash.to_string(),
                "size": size,
                "path": out_path.to_string_lossy(),
            }))
        }

        "join" => {
            let ids = bootstrap_ids(&node, &req.bootstrap.unwrap_or_default())?;

            let mut sender_slot = node.topic_sender.lock().await;
            if let Some(sender) = sender_slot.as_ref() {
                // Already subscribed: just feed the new peers into the mesh.
                sender.join_peers(ids.clone()).await
                    .map_err(|e| anyhow!("join_peers failed: {e}"))?;
            } else {
                let topic = TopicId::from_bytes(*Hash::new(CATALOG_TOPIC).as_bytes());
                // subscribe() (NOT subscribe_and_join): returns immediately even
                // with zero reachable peers — the first node in the network must
                // not hang its RPC waiting for a mesh that doesn't exist yet.
                let topic_handle = node.gossip.subscribe(topic, ids.clone()).await
                    .map_err(|e| anyhow!("gossip subscribe failed: {e}"))?;
                let (sender, receiver) = topic_handle.split();
                *sender_slot = Some(sender.clone());
                tokio::spawn(receive_loop(node.clone(), topic, receiver));
                tokio::spawn(announce_loop(node.clone(), sender.clone()));
                tokio::spawn(holds_loop(node.clone(), sender));
                tokio::spawn(actor_probe_loop(node.clone(), topic));
            }
            Ok(json!({ "joined": true, "bootstrapPeers": ids.len() }))
        }

        "announce" => {
            let payload: AnnouncePayload =
                serde_json::from_value(req.payload.context("announce needs `payload`")?)
                    .map_err(|e| anyhow!("bad announce payload: {e}"))?;
            let payload = validate_payload(payload)?;
            let canonical = canonical_bytes(&node.endpoint.id().to_string(), &payload);
            let sig = node.secret_key.sign(&canonical);
            let ann = Announcement {
                v: 1,
                from: node.endpoint.id().to_string(),
                payload,
                sig: hex_encode(&sig.to_bytes()),
                n: 0,
            };
            let wire = announcement_wire(&node, &ann)?;
            *node.current_announcement.lock().await = Some(ann);
            // Broadcast immediately if we're on the topic; the announce loop
            // handles the periodic re-sends either way.
            let broadcast_now = node.topic_sender.lock().await.clone();
            if let Some(sender) = broadcast_now {
                sender.broadcast(wire.into()).await
                    .map_err(|e| anyhow!("broadcast failed: {e}"))?;
                Ok(json!({ "announced": true, "broadcast": true }))
            } else {
                Ok(json!({ "announced": true, "broadcast": false, "note": "not joined yet — will broadcast after join" }))
            }
        }

        // Update the set of snapshot hashes this node holds (own snapshot +
        // fetched shelf). Beaconed immediately when joined, then re-beaconed
        // by the holds loop. Node calls this after every shelf change.
        "setHolds" => {
            let mut hashes = req.hashes.context("setHolds needs `hashes`")?;
            if hashes.len() > MAX_HOLDS { bail!("too many holds ({} > {MAX_HOLDS})", hashes.len()); }
            for h in &hashes {
                if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!("holds entries must be 64-hex hashes");
                }
            }
            hashes.sort();
            hashes.dedup();
            *node.current_holds.lock().await = hashes;
            let sender = node.topic_sender.lock().await.clone();
            if let Some(sender) = sender {
                if let Ok(wire) = holds_wire(&node).await {
                    sender.broadcast(wire.into()).await
                        .map_err(|e| anyhow!("holds broadcast failed: {e}"))?;
                    return Ok(json!({ "set": true, "broadcast": true }));
                }
            }
            Ok(json!({ "set": true, "broadcast": false }))
        }

        // Unpin a blob so the store's GC reclaims it — called when a peer's
        // snapshot is replaced/removed, or when our own re-publish supersedes
        // the previous export. Deleting the TAGS is the whole job; the
        // collector (enabled at store load) sweeps untagged bytes.
        "forget" => {
            let hash = Hash::from_str(&req.hash.context("forget needs `hash`")?)
                .map_err(|e| anyhow!("bad hash: {e}"))?;
            use tokio_stream::StreamExt as _;
            let mut tags = node.store.tags().list().await
                .map_err(|e| anyhow!("tag list failed: {e}"))?;
            let mut removed = 0u32;
            while let Some(tag) = tags.next().await {
                let tag = tag.map_err(|e| anyhow!("tag stream error: {e}"))?;
                if tag.hash == hash {
                    node.store.tags().delete(tag.name.0.as_ref() as &[u8]).await
                        .map_err(|e| anyhow!("tag delete failed: {e}"))?;
                    removed += 1;
                }
            }
            Ok(json!({ "forgotten": removed > 0, "tagsRemoved": removed }))
        }

        // Send one direct message. Structured outcome (see the header):
        // Ok{delivered:true} = the peer took it; Ok{delivered:false,reason}
        // = the peer was REACHED and refused (terminal — don't retry);
        // Err = never reached (unreachable / timeout / no DM support).
        "dm" => {
            let to = req.to.context("dm needs `to`")?;
            let payload = req.payload.context("dm needs `payload`")?;
            if !payload.is_object() { bail!("dm payload must be a JSON object"); }
            let wire = serde_json::to_vec(&payload)?;
            if wire.len() > MAX_DM_BYTES {
                bail!("dm payload too large ({} > {MAX_DM_BYTES} bytes)", wire.len());
            }

            // Same dual addressing as `join` bootstrap entries: a ticket is
            // self-contained (and seeds MemoryLookup for future bare-id
            // dials — the catalog flow); a bare id leans on N0 discovery.
            let addr: iroh::EndpointAddr = if let Ok(t) = EndpointTicket::from_str(&to) {
                let a = t.endpoint_addr().clone();
                node.memory_lookup.add_endpoint_info(a.clone());
                a
            } else if let Ok(id) = EndpointId::from_str(&to) {
                id.into()
            } else {
                bail!("dm `to` is neither an endpoint ticket nor an endpoint id");
            };

            let conn = tokio::time::timeout(DM_CONNECT_TIMEOUT, node.endpoint.connect(addr, DM_ALPN))
                .await
                .map_err(|_| anyhow!("dm connect timed out after {}s", DM_CONNECT_TIMEOUT.as_secs()))?
                .map_err(|e| {
                    // ALPN rejection = the peer runs a build without the DM
                    // protocol. Best-effort string sniff — the sender's UX
                    // hint, not a security decision.
                    let msg = e.to_string();
                    if msg.to_ascii_lowercase().contains("protocol") || msg.to_ascii_lowercase().contains("alpn") {
                        anyhow!("peer does not support direct messages (older mStream, or offline): {msg}")
                    } else {
                        anyhow!("peer unreachable: {msg}")
                    }
                })?;
            let (mut send, mut recv) = conn.open_bi().await
                .map_err(|e| anyhow!("dm stream open failed: {e}"))?;
            send.write_all(&wire).await.map_err(|e| anyhow!("dm send failed: {e}"))?;
            send.finish().map_err(|e| anyhow!("dm send close failed: {e}"))?;
            let ack_bytes = recv.read_to_end(MAX_DM_ACK_BYTES).await
                .map_err(|e| anyhow!("dm ack read failed: {e}"))?;
            conn.close(0u32.into(), b"done");
            let ack: Value = serde_json::from_slice(&ack_bytes)
                .map_err(|e| anyhow!("dm ack unparseable: {e}"))?;
            if ack.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                Ok(json!({ "delivered": true }))
            } else {
                let reason = ack.get("reason").and_then(|v| v.as_str()).unwrap_or("refused");
                Ok(json!({ "delivered": false, "reason": reason }))
            }
        }

        // Node's inbound-DM policy switch (the "accept federation requests"
        // toggle). Fail-closed: the flag starts false on every boot and
        // stays false until Node says otherwise.
        "setDmAccept" => {
            let accept = req.accept.context("setDmAccept needs `accept`")?;
            node.dm.accept.store(accept, Ordering::Relaxed);
            Ok(json!({ "accept": accept }))
        }

        // Get on the plays topic (see PLAYS in the header). Same shape as
        // `join`: the first call subscribes, later calls feed their
        // bootstrap peers into the mesh — which is how the parent re-joins
        // a topic that has gone quiet. Both waits are bounded, because this
        // holds the membership lock and a wedged actor must not park it.
        "joinPlays" => {
            let ids = bootstrap_ids(&node, &req.bootstrap.unwrap_or_default())?;

            let mut slot = node.plays.membership.lock().await;
            if let Some(membership) = slot.as_ref() {
                tokio::time::timeout(BROADCAST_TIMEOUT, membership.sender.join_peers(ids.clone()))
                    .await
                    .map_err(|_| anyhow!("plays join_peers timed out — the gossip actor is not accepting commands"))?
                    .map_err(|e| anyhow!("plays join_peers failed: {e}"))?;
            } else {
                // Not straight after a leave (see PLAYS_REJOIN_GAP). The
                // wait is short and bounded, and it holds the membership
                // lock so that nothing can slip in between.
                let left_at = *lock(&node.plays.left_at);
                if let Some(wait) = left_at.and_then(|at| PLAYS_REJOIN_GAP.checked_sub(at.elapsed())) {
                    tokio::time::sleep(wait).await;
                }
                let topic = TopicId::from_bytes(*Hash::new(PLAYS_TOPIC).as_bytes());
                // subscribe(), not subscribe_and_join — as for the catalog,
                // the first node on the topic must not wait for a mesh.
                let handle = tokio::time::timeout(BROADCAST_TIMEOUT, node.gossip.subscribe(topic, ids.clone()))
                    .await
                    .map_err(|_| anyhow!("plays subscribe timed out — the gossip actor is not accepting commands"))?
                    .map_err(|e| anyhow!("plays subscribe failed: {e}"))?;
                let (sender, receiver) = handle.split();
                let task = tokio::spawn(plays_receive_loop(node.clone(), topic, receiver));
                *slot = Some(PlaysMembership { sender, task });
                node.plays.joined.store(true, Ordering::Relaxed);
            }
            Ok(json!({ "joined": true, "bootstrapPeers": ids.len() }))
        }

        // Broadcast one play. Signed here, with this node's clock; sent
        // once, never repeated. `broadcast:false` is an answer, not an
        // error: the parent asked for something that is simply not going
        // out (not on the topic, or over this node's own send budget).
        "play" => {
            let payload = req.payload.context("play needs `payload`")?;
            let ts = unix_ms();
            let wire = play_wire(&node.secret_key, ts, &payload)?;

            let sender = node.plays.membership.lock().await.as_ref().map(|m| m.sender.clone());
            let Some(sender) = sender else {
                return Ok(json!({ "broadcast": false, "reason": "not-joined" }));
            };
            let within_budget = lock(&node.plays.send_bucket).take(
                PLAY_SEND_BURST,
                per_sec(PLAY_SEND_REFILL),
                Instant::now(),
            );
            if !within_budget {
                return Ok(json!({ "broadcast": false, "reason": "rate-limited" }));
            }
            tokio::time::timeout(BROADCAST_TIMEOUT, sender.broadcast(wire.into()))
                .await
                .map_err(|_| anyhow!("play broadcast timed out — the gossip actor is not accepting commands"))?
                .map_err(|e| anyhow!("play broadcast failed: {e}"))?;
            node.plays.sent.fetch_add(1, Ordering::Relaxed);
            // `neighbors` tells the parent whether anyone was there to hear
            // it: a broadcast to an empty topic succeeds and reaches nobody.
            Ok(json!({
                "broadcast": true,
                "neighbors": node.plays.neighbors.lock().await.len(),
                "ts": ts,
            }))
        }

        // Get off the plays topic: stop relaying it, stop hearing it. A
        // topic is left when every handle to it is gone, so this stops the
        // receive loop (which owns the subscriber), waits until it really
        // has stopped — nothing of the old membership may write the
        // neighbor set after it is cleared — and drops the sender.
        "leavePlays" => {
            let mut slot = node.plays.membership.lock().await;
            let Some(membership) = slot.take() else {
                return Ok(json!({ "left": false }));
            };
            node.plays.joined.store(false, Ordering::Relaxed);
            membership.task.abort();
            let _ = tokio::time::timeout(Duration::from_secs(5), membership.task).await;
            drop(membership.sender);
            *lock(&node.plays.left_at) = Some(Instant::now());
            node.plays.neighbors.lock().await.clear();
            *lock(&node.plays.last_gossip_at) = None;
            let _ = node.out_tx.send(json!({"event":"playsNeighbors","reset":true}));
            Ok(json!({ "left": true }))
        }

        "shutdown" => Ok(json!({})),

        other => Err(anyhow!("unknown command: {other}")),
    }
}

// Bootstrap entries of a topic join (`join`, `joinPlays`) as endpoint ids,
// this node's own id left out.
fn bootstrap_ids(node: &Node, entries: &[String]) -> Result<Vec<EndpointId>> {
    let mut ids: Vec<EndpointId> = Vec::new();
    for entry in entries {
        // Tickets seed the MemoryLookup so the peer is dialable with
        // no external discovery; bare ids lean on the N0 preset.
        if let Ok(ticket) = EndpointTicket::from_str(entry) {
            let addr = ticket.endpoint_addr().clone();
            let id = addr.id;
            node.memory_lookup.add_endpoint_info(addr);
            ids.push(id);
        } else if let Ok(id) = EndpointId::from_str(entry) {
            ids.push(id);
        } else {
            bail!("bootstrap entry is neither an endpoint ticket nor an endpoint id: {entry}");
        }
    }
    ids.retain(|id| *id != node.endpoint.id());
    Ok(ids)
}

// One JSON value per stdout line. serde_json escapes control characters, so
// a raw line feed can never sit inside a value — but U+2028 and U+2029 can,
// and Node's readline (the parent's line splitter) breaks lines at both. An
// event carrying one would reach the parent as two unparseable halves and
// be lost: a track title with a stray U+2028 is enough. In JSON text those
// two code points can only occur inside a string, where the \u escape means
// exactly the same, so writing them escaped loses nothing.
fn stdout_line(v: &Value) -> String {
    let mut line = v.to_string();
    if line.contains(['\u{2028}', '\u{2029}']) {
        line = line.replace('\u{2028}', "\\u2028").replace('\u{2029}', "\\u2029");
    }
    line.push('\n');
    line
}

// A std Mutex, poisoning ignored (panic = "abort" makes it moot).
fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ── Direct messages (DM_ALPN) ───────────────────────────────────────────────

// Sliding-window counters for inbound DMs, per remote + global. Pure (the
// caller passes `now`) so the arithmetic gets direct unit tests. Vec scans
// are fine: the caps keep every list tiny by construction.
#[derive(Debug, Default)]
struct DmLimiter {
    per_remote: HashMap<String, Vec<Instant>>,
    global: Vec<Instant>,
}

impl DmLimiter {
    fn check(&mut self, remote: &str, now: Instant) -> Result<(), &'static str> {
        let fresh = |t: &Instant| now.duration_since(*t) < DM_WINDOW;
        self.global.retain(fresh);
        if self.global.len() >= DM_GLOBAL_MAX { return Err("rate-limited"); }
        let entries = self.per_remote.entry(remote.to_string()).or_default();
        entries.retain(fresh);
        if entries.len() >= DM_PER_REMOTE_MAX { return Err("rate-limited"); }
        entries.push(now);
        self.global.push(now);
        // Drop empty per-remote entries so a scanning stranger can't grow
        // the map unboundedly with one-shot identities.
        self.per_remote.retain(|_, v| !v.is_empty());
        Ok(())
    }
}

#[derive(Debug)]
struct DmState {
    // Fail-closed: refused until Node's setDmAccept says otherwise.
    accept: std::sync::atomic::AtomicBool,
    limiter: Mutex<DmLimiter>,
    out_tx: mpsc::UnboundedSender<Value>,
}

#[derive(Debug, Clone)]
struct DmProtocol(Arc<DmState>);

impl iroh::protocol::ProtocolHandler for DmProtocol {
    async fn accept(&self, conn: iroh::endpoint::Connection) -> Result<(), iroh::protocol::AcceptError> {
        let state = self.0.clone();
        let remote = conn.remote_id().to_string();

        let (mut send, mut recv) = conn.accept_bi().await?;
        // The refusal path still reads the (capped) payload first: QUIC
        // gives no way to ack before the peer finishes sending anyway, and
        // TooLong closes the read without buffering past the cap.
        let verdict: Result<Value, &'static str> = match recv.read_to_end(MAX_DM_BYTES).await {
            Err(_) => Err("too-large"),
            Ok(bytes) => {
                if !state.accept.load(Ordering::Relaxed) {
                    Err("not-accepting")
                } else if state.limiter.lock().await.check(&remote, Instant::now()).is_err() {
                    Err("rate-limited")
                } else {
                    match serde_json::from_slice::<Value>(&bytes) {
                        Ok(v) if v.is_object() => Ok(v),
                        _ => Err("malformed"),
                    }
                }
            }
        };

        let ack = match &verdict {
            Ok(payload) => {
                let _ = state.out_tx.send(json!({ "event": "dm", "from": remote, "payload": payload }));
                json!({ "ok": true })
            }
            Err(reason) => {
                eprintln!("[p2p-sidecar] refused dm from {remote}: {reason}");
                json!({ "ok": false, "reason": reason })
            }
        };
        // A failed ack write means the dialer already hung up — there is
        // nobody left to tell, so it is not an accept error.
        if send.write_all(&serde_json::to_vec(&ack).unwrap_or_default()).await.is_err() {
            return Ok(());
        }
        send.finish().ok();
        // Give the dialer a moment to read the ack before the Router drops
        // the connection; it closes from its side once it has the bytes.
        let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
        Ok(())
    }
}

// Serialize the current holds beacon with a fresh anti-dedup counter.
// Signing string: context|from|hash1,hash2,... (hashes sorted; hex only, so
// the comma/pipe separators are unambiguous).
async fn holds_wire(node: &Node) -> Result<Vec<u8>> {
    let holds = node.current_holds.lock().await.clone();
    let from = node.endpoint.id().to_string();
    let sig = node.secret_key.sign(&holds_canonical(&from, &holds));
    let wire = serde_json::to_vec(&HoldsBeacon {
        v: 1,
        kind: "holds".into(),
        from,
        holds,
        sig: hex_encode(&sig.to_bytes()),
        n: node.heartbeat.fetch_add(1, Ordering::Relaxed),
    })?;
    if wire.len() > MAX_HOLDS_BYTES { bail!("holds beacon too large ({} bytes)", wire.len()); }
    Ok(wire)
}

fn holds_canonical(from: &str, holds: &[String]) -> Vec<u8> {
    format!("{HOLDS_SIGNING_CONTEXT}|{from}|{}", holds.join(",")).into_bytes()
}

// Re-beacon the current holds periodically (same no-history rationale as
// announcements). Skips empty holds — a node with nothing offers nothing.
async fn holds_loop(node: Arc<Node>, sender: GossipSender) {
    loop {
        tokio::time::sleep(HOLDS_INTERVAL).await;
        if node.current_holds.lock().await.is_empty() { continue; }
        match holds_wire(&node).await {
            Ok(wire) => broadcast_logged(&sender, wire, "periodic holds beacon").await,
            Err(e) => eprintln!("[p2p-sidecar] holds serialization failed: {e}"),
        }
    }
}

// Serialize an announcement with a fresh heartbeat counter so every send is
// unique bytes (gossip dedups identical content — see Announcement::n).
fn announcement_wire(node: &Node, ann: &Announcement) -> Result<Vec<u8>> {
    let mut out = ann.clone();
    out.n = node.heartbeat.fetch_add(1, Ordering::Relaxed);
    let wire = serde_json::to_vec(&out)?;
    if wire.len() > MAX_ANNOUNCEMENT_BYTES {
        bail!("announcement too large ({} bytes)", wire.len());
    }
    Ok(wire)
}

// Periodically re-broadcast the current announcement. Errors are logged, not
// fatal — a transient mesh hiccup shouldn't kill the announcer.
async fn announce_loop(node: Arc<Node>, sender: GossipSender) {
    loop {
        tokio::time::sleep(ANNOUNCE_INTERVAL).await;
        let ann = node.current_announcement.lock().await.clone();
        if let Some(ann) = ann {
            match announcement_wire(&node, &ann) {
                Ok(wire) => broadcast_logged(&sender, wire, "periodic announce").await,
                Err(e) => eprintln!("[p2p-sidecar] periodic announce serialization failed: {e}"),
            }
        }
    }
}

// A broadcast that can't hang its loop: the sender's command channel is
// bounded, so a wedged actor would otherwise park the task forever and hide
// the wedge behind a silent loop. Logged, not fatal — the actor probe is
// the one that decides the actor is gone.
async fn broadcast_logged(sender: &GossipSender, wire: Vec<u8>, what: &str) {
    match tokio::time::timeout(BROADCAST_TIMEOUT, sender.broadcast(wire.into())).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("[p2p-sidecar] {what} failed: {e}"),
        Err(_) => eprintln!(
            "[p2p-sidecar] {what} timed out after {}s — the gossip actor is not accepting commands",
            BROADCAST_TIMEOUT.as_secs()
        ),
    }
}

// Seconds since an Instant, or null when it never happened — the shape the
// status route hands to the parent's "last heard" display.
fn age_secs(slot: &std::sync::Mutex<Option<Instant>>) -> Value {
    match *slot.lock().unwrap_or_else(|e| e.into_inner()) {
        Some(at) => json!(at.elapsed().as_secs()),
        None => Value::Null,
    }
}

fn mark_now(slot: &std::sync::Mutex<Option<Instant>>) {
    *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
}

// The actor probe (see the liveness constants): a fresh subscriber on a
// topic with neighbors gets the actor's NeighborUp replay as its first
// events, so a probe that sees no event in time proves the actor isn't
// turning. The probe subscriber is dropped right after — the topic stays
// joined through the sender clones the announce/holds loops hold.
async fn actor_probe_loop(node: Arc<Node>, topic: TopicId) {
    let mut misses = 0u32;
    loop {
        tokio::time::sleep(ACTOR_PROBE_INTERVAL).await;
        if node.shutting_down.load(Ordering::Relaxed) { return; }
        if node.neighbors.lock().await.is_empty() {
            misses = 0;
            continue;
        }
        let probe = async {
            let handle = node.gossip.subscribe(topic, Vec::new()).await?;
            let (_sender, mut rx) = handle.split();
            rx.next().await.transpose()
        };
        let alive = matches!(tokio::time::timeout(ACTOR_PROBE_TIMEOUT, probe).await, Ok(Ok(Some(_))));
        node.actor_alive.store(alive, Ordering::Relaxed);
        if alive {
            misses = 0;
            continue;
        }
        misses += 1;
        eprintln!(
            "[p2p-sidecar] gossip actor probe failed ({misses}/{ACTOR_PROBE_MAX_MISSES}): \
             no event within {}s on a fresh subscriber",
            ACTOR_PROBE_TIMEOUT.as_secs()
        );
        if misses >= ACTOR_PROBE_MAX_MISSES {
            eprintln!(
                "[p2p-sidecar] FATAL: the gossip actor is wedged — exiting with code \
                 {EXIT_GOSSIP_DEAD} so the parent replays the stack"
            );
            std::process::exit(EXIT_GOSSIP_DEAD);
        }
    }
}

// Verify + rate-limit incoming gossip, forward good announcements to Node —
// and outlive the subscriber. The gossip API closes a lagged subscriber
// (api.rs JoinOptions docs) and never revives a closed stream, while the
// topic itself stays joined through the GossipSender clones the
// announce/holds loops hold. So when the stream dies this loop subscribes
// again: the actor replays NeighborUp for every current neighbor into the
// fresh receiver, which is also how the live neighbor set gets rebuilt.
async fn receive_loop(node: Arc<Node>, topic: TopicId, mut receiver: GossipReceiver) {
    loop {
        let why = consume_events(&node, &mut receiver).await;
        if node.shutting_down.load(Ordering::Relaxed) { return; }
        node.subscriber_restarts.fetch_add(1, Ordering::Relaxed);
        eprintln!("[p2p-sidecar] gossip subscriber ended ({why}) — re-subscribing");
        node.neighbors.lock().await.clear();
        let _ = node.out_tx.send(json!({"event":"neighbors","reset":true}));
        receiver = resubscribe(&node, topic, "catalog").await;
    }
}

// A fresh subscriber for a topic whose old one died (`name` only labels the
// log lines). It does not return without one: an actor that takes no
// subscribe is dead for every topic, so after the last attempt the process
// exits and the parent replays the stack — whichever topic found it.
async fn resubscribe(node: &Node, topic: TopicId, name: &str) -> GossipReceiver {
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        match tokio::time::timeout(ACTOR_PROBE_TIMEOUT, node.gossip.subscribe(topic, Vec::new())).await {
            Ok(Ok(handle)) => return handle.split().1,
            Ok(Err(e)) => eprintln!("[p2p-sidecar] re-subscribe failed ({name} topic, attempt {attempt}): {e}"),
            Err(_) => eprintln!(
                "[p2p-sidecar] re-subscribe timed out ({name} topic, attempt {attempt}) — gossip actor unresponsive"
            ),
        }
        if attempt >= RESUBSCRIBE_MAX_ATTEMPTS {
            eprintln!(
                "[p2p-sidecar] FATAL: could not re-subscribe to the {name} topic after \
                 {attempt} attempts — exiting with code {EXIT_GOSSIP_DEAD} so the parent replays the stack"
            );
            std::process::exit(EXIT_GOSSIP_DEAD);
        }
        tokio::time::sleep(Duration::from_secs(1 << attempt.min(5))).await;
    }
}

// Drains one subscriber until its stream ends; returns why it ended.
async fn consume_events(node: &Node, receiver: &mut GossipReceiver) -> String {
    while let Some(event) = receiver.next().await {
        mark_now(&node.last_event_at);
        match event {
            Ok(Event::Received(msg)) => {
                mark_now(&node.last_gossip_at);
                if let Err(reason) = process_announcement(node, &msg.content).await {
                    eprintln!("[p2p-sidecar] dropped announcement from {}: {reason}", msg.delivered_from);
                }
            }
            Ok(Event::NeighborUp(id)) => {
                node.neighbors.lock().await.insert(id);
                let _ = node.out_tx.send(json!({"event":"neighbor","up":true,"id":id.to_string()}));
            }
            Ok(Event::NeighborDown(id)) => {
                node.neighbors.lock().await.remove(&id);
                let _ = node.out_tx.send(json!({"event":"neighbor","up":false,"id":id.to_string()}));
            }
            // The actor closes a lagged subscriber; don't wait for the close,
            // the stream is dead either way and the caller re-subscribes.
            Ok(Event::Lagged) => return "lagged — the actor closed the subscriber".into(),
            // Event is #[non_exhaustive]: a newer crate may add variants.
            Ok(other) => eprintln!("[p2p-sidecar] ignoring unknown gossip event: {other:?}"),
            Err(e) => return format!("stream error: {e}"),
        }
    }
    "stream closed".into()
}

// What a wire message proved itself to be. verify_wire() is PURE (no Node,
// no clocks) — it is the security boundary, so it gets direct unit tests
// (forged signatures, tampered fields, oversize, wrong kinds — see the
// tests module at the bottom of this file).
#[derive(Debug)]
enum Verified {
    Announce { from: String, payload: AnnouncePayload },
    Holds { from: String, holds: Vec<String> },
}

fn verify_wire(content: &[u8]) -> Result<Verified> {
    // Peek the kind before committing to a shape; absent kind = a v1
    // announcement (the original wire format predates the field).
    let peek: serde_json::Value = serde_json::from_slice(content).map_err(|e| anyhow!("unparseable: {e}"))?;
    let kind = peek.get("kind").and_then(|k| k.as_str()).unwrap_or("announce");

    match kind {
        "announce" => {
            if content.len() > MAX_ANNOUNCEMENT_BYTES { bail!("oversized ({} bytes)", content.len()); }
            let ann: Announcement = serde_json::from_slice(content).map_err(|e| anyhow!("unparseable: {e}"))?;
            if ann.v != 1 { bail!("unknown version {}", ann.v); }
            let payload = validate_payload(ann.payload)?;
            check_sig(&ann.from, &canonical_bytes(&ann.from, &payload), &ann.sig)?;
            Ok(Verified::Announce { from: ann.from, payload })
        }
        "holds" => {
            if content.len() > MAX_HOLDS_BYTES { bail!("oversized holds ({} bytes)", content.len()); }
            let b: HoldsBeacon = serde_json::from_slice(content).map_err(|e| anyhow!("unparseable: {e}"))?;
            if b.v != 1 { bail!("unknown version {}", b.v); }
            if b.holds.len() > MAX_HOLDS { bail!("too many holds ({})", b.holds.len()); }
            for h in &b.holds {
                if h.len() != 64 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
                    bail!("holds entries must be 64-hex hashes");
                }
            }
            check_sig(&b.from, &holds_canonical(&b.from, &b.holds), &b.sig)?;
            Ok(Verified::Holds { from: b.from, holds: b.holds })
        }
        other => bail!("unknown kind '{other}'"),
    }
}

// The signature is the ONLY thing tying a message to `from` — gossip's
// delivered_from is just the last hop. Shared by both topics' verifiers.
fn check_sig(from: &str, canonical: &[u8], sig_hex: &str) -> Result<()> {
    let author = PublicKey::from_str(from).map_err(|e| anyhow!("bad author id: {e}"))?;
    let sig_bytes: [u8; 64] = hex_decode(sig_hex)?
        .try_into()
        .map_err(|_| anyhow!("bad signature length"))?;
    author.verify(canonical, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| anyhow!("signature verification failed"))
}

async fn process_announcement(node: &Node, content: &[u8]) -> Result<()> {
    let verified = verify_wire(content)?;
    let (kind, from, marker) = match &verified {
        // For announcements, "news" = a higher snapshotSeq.
        Verified::Announce { from, payload } => ("announce", from.clone(), payload.snapshot_seq),
        // For holds, "news" = a changed hold set (order-insensitive marker).
        Verified::Holds { from, holds } => {
            use std::collections::hash_map::DefaultHasher;
            use std::hash::{Hash as _, Hasher};
            let mut sorted = holds.clone();
            sorted.sort();
            let mut h = DefaultHasher::new();
            sorted.hash(&mut h);
            ("holds", from.clone(), h.finish())
        }
    };
    if from == node.endpoint.id().to_string() { return Ok(()); } // our own echo

    // Flood guard, per (kind, origin): unchanged content coalesces to one
    // accept per gap (heartbeats), changed content passes immediately —
    // only the key holder can sign changed content, so third parties can't
    // exploit the fast path.
    {
        let mut last = node.last_accepted.lock().await;
        let now = Instant::now();
        let key = format!("{kind}:{from}");
        if let Some((prev, prev_marker)) = last.get(&key) {
            let is_news = marker != *prev_marker
                && !(kind == "announce" && marker < *prev_marker); // old seqs are never news
            if !is_news && now.duration_since(*prev) < MIN_ANNOUNCE_GAP { return Ok(()); } // coalesce
        }
        last.insert(key, (now, marker));
        sweep_last_accepted(&mut last, now);
    }

    match verified {
        Verified::Announce { from, payload } => {
            let _ = node.out_tx.send(json!({ "event": "announcement", "from": from, "payload": payload }));
        }
        Verified::Holds { from, holds } => {
            let _ = node.out_tx.send(json!({ "event": "holds", "from": from, "holds": holds }));
        }
    }
    Ok(())
}

// Drop stale flood-guard entries and enforce the hard cap. The len gate
// keeps the common case (a handful of known origins) a no-op; one insert
// exceeds the cap by at most one, so the oldest-eviction loop runs at most
// once per message.
fn sweep_last_accepted(map: &mut HashMap<String, (Instant, u64)>, now: Instant) {
    if map.len() > 64 {
        map.retain(|_, (t, _)| now.duration_since(*t) < LAST_ACCEPTED_TTL);
    }
    while map.len() > LAST_ACCEPTED_CAP {
        let oldest = map.iter().min_by_key(|(_, (t, _))| *t).map(|(k, _)| k.clone());
        match oldest {
            Some(k) => { map.remove(&k); }
            None => break,
        }
    }
}

// Field sanity: hashes are 64 hex chars; strings are capped and must not
// contain the signing-string separator.
fn validate_payload(mut p: AnnouncePayload) -> Result<AnnouncePayload> {
    if p.hash.len() != 64 || !p.hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("payload.hash must be 64 hex chars");
    }
    for (field, value, cap) in [
        ("modelId", &mut p.model_id, 128),
        ("modelVersion", &mut p.model_version, 128),
        ("name", &mut p.name, 64),
    ] {
        if value.len() > cap { bail!("payload.{field} too long"); }
        if value.contains('|') { bail!("payload.{field} must not contain '|'"); }
    }
    // Description is capped in CHARACTERS (180, abuse guard chosen for UI
    // real estate) rather than bytes so multibyte scripts get the same
    // budget. Worst case 720 UTF-8 bytes still fits MAX_ANNOUNCEMENT_BYTES.
    if p.description.chars().count() > 180 { bail!("payload.description too long (max 180 chars)"); }
    if p.description.contains('|') { bail!("payload.description must not contain '|'"); }
    if p.description.chars().any(char::is_control) { bail!("payload.description must not contain control characters"); }
    Ok(p)
}

// Deterministic signing input. Pipe-separated is safe because '|' is
// rejected in every free-text field above and the rest are hex/integers.
// The description segment is appended ONLY when non-empty: pre-description
// builds compute the string without it, so servers that leave the field
// blank stay verifiable by old peers in both directions. (A described
// announcement is dropped by old verifiers — acceptable while the network
// is young; a wholesale format break would move CATALOG_TOPIC to /v2.)
fn canonical_bytes(from: &str, p: &AnnouncePayload) -> Vec<u8> {
    let mut s = format!(
        "{SIGNING_CONTEXT}|{from}|{}|{}|{}|{}|{}|{}|{}",
        p.hash, p.size, p.row_count, p.model_id, p.model_version, p.snapshot_seq, p.name
    );
    if !p.description.is_empty() {
        s.push('|');
        s.push_str(&p.description);
    }
    s.into_bytes()
}

// ── Plays (PLAYS_TOPIC) ─────────────────────────────────────────────────────

// One play on the wire. `p` is the payload as JSON TEXT and the signature
// covers that text byte for byte: nothing is re-serialized between signing
// and verifying, so there is no canonical-JSON problem to have, and the
// payload's shape can grow without this file knowing.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct PlayWire {
    v: u32,
    kind: String,
    from: String,
    // The sender's clock in unix milliseconds. Signed; see PLAY_MAX_CLOCK_SKEW.
    ts: u64,
    p: String,
    sig: String,
}

// Signing string: context|from|ts|p. `from` is 64 hex characters and `ts`
// is digits, so the first three separators cannot move; `p` comes last and
// may contain anything, pipes included. `v` and `kind` are NOT in it: the
// context string is what says "a version 1 play". A later version, or
// another kind of message on this topic, must sign under a context of its
// own — otherwise a signature made for one would verify as the other.
fn play_canonical(from: &str, ts: u64, p: &str) -> Vec<u8> {
    format!("{PLAY_SIGNING_CONTEXT}|{from}|{ts}|{p}").into_bytes()
}

// Sign one play. Pure — key, clock and payload are passed in — so the wire
// format gets direct tests. The payload must be a JSON object; what is in
// it is the parent's business.
fn play_wire(key: &SecretKey, ts: u64, payload: &Value) -> Result<Vec<u8>> {
    if !payload.is_object() { bail!("play payload must be a JSON object"); }
    let from = key.public().to_string();
    let p = serde_json::to_string(payload)?;
    let sig = key.sign(&play_canonical(&from, ts, &p));
    let wire = serde_json::to_vec(&PlayWire {
        v: 1,
        kind: "play".into(),
        from,
        ts,
        p,
        sig: hex_encode(&sig.to_bytes()),
    })?;
    if wire.len() > MAX_PLAY_BYTES {
        bail!("play too large ({} bytes on the wire, the limit is {MAX_PLAY_BYTES})", wire.len());
    }
    Ok(wire)
}

// What a message on the plays topic proved itself to be.
#[derive(Debug)]
struct VerifiedPlay {
    from: String,
    ts: u64,
    payload: Value,
    // blake3 of the signed bytes: what makes two messages the SAME play for
    // the replay cache, however the envelope around them was re-dressed
    // (whitespace, an unknown field, another spelling of the signature).
    digest: [u8; 32],
}

// The plays topic's twin of verify_wire(), and like it PURE: size, shape,
// signature — no clock and no state (PlayGate has those). Only kind:"play"
// passes. An announcement or a holds beacon sent to this topic is refused
// here, and a play sent to the catalog topic is refused by verify_wire().
fn verify_play_wire(content: &[u8]) -> Result<VerifiedPlay> {
    if content.len() > MAX_PLAY_BYTES { bail!("oversized play ({} bytes)", content.len()); }
    let w: PlayWire = serde_json::from_slice(content).map_err(|e| anyhow!("unparseable: {e}"))?;
    if w.kind != "play" { bail!("not a play (kind '{}')", w.kind); }
    if w.v != 1 { bail!("unknown version {}", w.v); }
    // One key, one spelling. PublicKey::from_str also takes base32, in any
    // letter case, so without this a single key could show up under any
    // number of `from` strings — each with a rate-limit bucket of its own,
    // and each a new name to whatever the parent keys on `from` (its log,
    // its block list).
    let author = PublicKey::from_str(&w.from).map_err(|e| anyhow!("bad author id: {e}"))?;
    if author.to_string() != w.from { bail!("author id is not in its canonical form"); }
    let canonical = play_canonical(&w.from, w.ts, &w.p);
    check_sig(&w.from, &canonical, &w.sig)?;
    let payload: Value = serde_json::from_str(&w.p).map_err(|e| anyhow!("payload is not JSON: {e}"))?;
    if !payload.is_object() { bail!("payload is not a JSON object"); }
    Ok(VerifiedPlay { from: w.from, ts: w.ts, payload, digest: *Hash::new(&canonical).as_bytes() })
}

// A token bucket. Pure: the caller passes `now`.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn full(burst: f64, now: Instant) -> Self {
        Bucket { tokens: burst, at: now }
    }

    // Refill for the time that has passed, then take one token if there is one.
    fn take(&mut self, burst: f64, per_sec: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * per_sec).min(burst);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn per_sec(refill: Duration) -> f64 {
    1.0 / refill.as_secs_f64()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlayVerdict {
    Accept,
    // The timestamp is further than PLAY_MAX_CLOCK_SKEW from this node's clock.
    Stale,
    // This exact play was accepted before: somebody broadcast old bytes again.
    Duplicate,
    RateLimited,
}

// Admission for VERIFIED plays — the three things a signature cannot
// settle: is it fresh, has it been here before, is it too much. Pure (the
// caller passes both clocks), so the arithmetic gets direct unit tests.
#[derive(Debug)]
struct PlayGate {
    seen: HashSet<[u8; 32]>,
    // The same digests in arrival order, for expiry and for the cap.
    seen_order: VecDeque<([u8; 32], Instant)>,
    origins: HashMap<String, Bucket>,
    // When the origin map was last swept of refilled buckets.
    swept_at: Instant,
    total: Bucket,
}

impl PlayGate {
    fn new(now: Instant) -> Self {
        PlayGate {
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
            origins: HashMap::new(),
            swept_at: now,
            total: Bucket::full(PLAY_TOTAL_BURST, now),
        }
    }

    fn admit(&mut self, from: &str, ts: u64, digest: [u8; 32], now: Instant, now_ms: u64) -> PlayVerdict {
        if ts.abs_diff(now_ms) > PLAY_MAX_CLOCK_SKEW.as_millis() as u64 {
            return PlayVerdict::Stale;
        }
        // The replay check comes BEFORE the buckets: broadcasting a
        // server's own plays again must not spend that server's budget and
        // crowd its real ones out.
        self.expire_seen(now);
        if self.seen.contains(&digest) {
            return PlayVerdict::Duplicate;
        }
        // The origin's bucket first, so that one key over its rate never
        // gets as far as the shared budget.
        let origin = self.origins.entry(from.to_string())
            .or_insert_with(|| Bucket::full(PLAY_ORIGIN_BURST, now));
        let origin_ok = origin.take(PLAY_ORIGIN_BURST, per_sec(PLAY_ORIGIN_REFILL), now);
        self.sweep_origins(now);
        if !origin_ok {
            return PlayVerdict::RateLimited;
        }
        if !self.total.take(PLAY_TOTAL_BURST, PLAY_TOTAL_PER_SEC, now) {
            // The SHARED budget said no, not this origin's: its token goes
            // back. A flood spread over many keys must not drain every
            // honest server's own budget as well while it lasts.
            if let Some(bucket) = self.origins.get_mut(from) {
                bucket.tokens = (bucket.tokens + 1.0).min(PLAY_ORIGIN_BURST);
            }
            return PlayVerdict::RateLimited;
        }
        // Remembered only once ACCEPTED. A play that was over the rate may
        // still get in later, and nothing enters the cache faster than the
        // total bucket allows — which is what PLAY_SEEN_CAP is sized for.
        self.remember(digest, now);
        PlayVerdict::Accept
    }

    fn remember(&mut self, digest: [u8; 32], now: Instant) {
        self.seen.insert(digest);
        self.seen_order.push_back((digest, now));
        // A safety net: admit() cannot fill the cache past its cap (see
        // PLAY_SEEN_CAP), unless somebody changes one constant and not the
        // other.
        while self.seen_order.len() > PLAY_SEEN_CAP {
            if let Some((old, _)) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
    }

    fn expire_seen(&mut self, now: Instant) {
        while let Some(&(old, at)) = self.seen_order.front() {
            if now.saturating_duration_since(at) < PLAY_SEEN_TTL { break; }
            self.seen_order.pop_front();
            self.seen.remove(&old);
        }
    }

    // Keep the per-origin map bounded. A bucket left alone for a whole
    // refill is full again, which is exactly what a missing entry means, so
    // dropping it loses nothing. That sweep runs at most once a second and
    // only past a handful of origins, so the common case never pays for it;
    // the hard cap, oldest first, is for a flood of fresh keys inside one
    // refill time.
    fn sweep_origins(&mut self, now: Instant) {
        if self.origins.len() > 64 && now.saturating_duration_since(self.swept_at) >= Duration::from_secs(1) {
            self.swept_at = now;
            let refilled = PLAY_ORIGIN_REFILL.mul_f64(PLAY_ORIGIN_BURST);
            self.origins.retain(|_, b| now.saturating_duration_since(b.at) < refilled);
        }
        while self.origins.len() > PLAY_ORIGINS_CAP {
            let oldest = self.origins.iter().min_by_key(|(_, b)| b.at).map(|(k, _)| k.clone());
            match oldest {
                Some(k) => { self.origins.remove(&k); }
                None => break,
            }
        }
    }
}

// The plays topic's receive loop — receive_loop()'s twin, with its own
// neighbor set, events and counters. Same survival rule: a subscriber that
// lagged has missed events (its neighbor set can no longer be trusted) and
// one whose stream ended is gone, so either way this subscribes again and
// takes the actor's NeighborUp replay. The topic stays joined meanwhile
// through the sender in Plays::membership. `leavePlays` ends the loop by
// aborting the task.
async fn plays_receive_loop(node: Arc<Node>, topic: TopicId, mut receiver: GossipReceiver) {
    loop {
        let why = consume_play_events(&node, &mut receiver).await;
        if node.shutting_down.load(Ordering::Relaxed) { return; }
        node.plays.subscriber_restarts.fetch_add(1, Ordering::Relaxed);
        eprintln!("[p2p-sidecar] plays subscriber ended ({why}) — re-subscribing");
        node.plays.neighbors.lock().await.clear();
        let _ = node.out_tx.send(json!({"event":"playsNeighbors","reset":true}));
        receiver = resubscribe(&node, topic, "plays").await;
    }
}

// Drains one plays subscriber until its stream ends; returns why it ended.
// The catalog's liveness clocks (last_gossip_at, last_event_at) are left
// alone: a busy plays topic must not make a silent catalog look alive.
async fn consume_play_events(node: &Node, receiver: &mut GossipReceiver) -> String {
    while let Some(event) = receiver.next().await {
        match event {
            Ok(Event::Received(msg)) => {
                mark_now(&node.plays.last_gossip_at);
                if let Err(reason) = process_play(node, &msg.content) {
                    eprintln!("[p2p-sidecar] dropped play from {}: {reason}", msg.delivered_from);
                }
            }
            Ok(Event::NeighborUp(id)) => {
                node.plays.neighbors.lock().await.insert(id);
                let _ = node.out_tx.send(json!({"event":"playsNeighbor","up":true,"id":id.to_string()}));
            }
            Ok(Event::NeighborDown(id)) => {
                node.plays.neighbors.lock().await.remove(&id);
                let _ = node.out_tx.send(json!({"event":"playsNeighbor","up":false,"id":id.to_string()}));
            }
            Ok(Event::Lagged) => return "lagged — events were missed".into(),
            Ok(other) => eprintln!("[p2p-sidecar] ignoring unknown gossip event on the plays topic: {other:?}"),
            Err(e) => return format!("stream error: {e}"),
        }
    }
    "stream closed".into()
}

// Verify one message from the plays topic and, if the gate lets it in, hand
// it to the parent. Err = it was not a valid play at all, which is worth a
// log line. A VALID play that is stale, replayed or over the rate is
// dropped quietly and counted (`status.plays.dropped`): under a flood those
// would be a line per message.
fn process_play(node: &Node, content: &[u8]) -> Result<()> {
    let play = verify_play_wire(content).inspect_err(|_| {
        node.plays.dropped_invalid.fetch_add(1, Ordering::Relaxed);
    })?;
    // Our own play, relayed (or replayed) back to us.
    if play.from == node.endpoint.id().to_string() { return Ok(()); }
    let verdict = lock(&node.plays.gate).admit(&play.from, play.ts, play.digest, Instant::now(), unix_ms());
    let counter = match verdict {
        PlayVerdict::Accept => {
            let _ = node.out_tx.send(json!({
                "event": "play",
                "from": play.from,
                "ts": play.ts,
                "payload": play.payload,
            }));
            &node.plays.accepted
        }
        PlayVerdict::Stale => &node.plays.dropped_stale,
        PlayVerdict::Duplicate => &node.plays.dropped_duplicate,
        PlayVerdict::RateLimited => &node.plays.dropped_rate_limited,
    };
    counter.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn endpoint_ticket(node: &Node) -> String {
    EndpointTicket::new(node.endpoint.addr()).to_string()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// Decodes BYTES, never string slices. `s` is a signature field straight off
// the wire, so it can hold anything a JSON string can, and cutting a &str at
// a fixed byte offset panics when the cut lands inside a multi-byte
// character. A panic here is not an error path: the release profile is
// `panic = "abort"`. Hex digits in either case are taken, as they always
// were; nothing else is (u8::from_str_radix also read "+f" as 15).
fn hex_decode(s: &str) -> Result<Vec<u8>> {
    fn nibble(b: u8) -> Result<u8> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => bail!("bad hex"),
        }
    }
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 { bail!("odd-length hex"); }
    bytes
        .chunks_exact(2)
        .map(|pair| Ok(nibble(pair[0])? << 4 | nibble(pair[1])?))
        .collect()
}

// Load the persistent identity key, creating it on first run. Best-effort
// 0600 on unix — the key only grants control of this node's discovery
// persona, but there's no reason to leave it group-readable.
fn load_or_create_identity(data_dir: &Path) -> Result<SecretKey> {
    let key_path = data_dir.join("identity.key");
    if key_path.exists() {
        let bytes = std::fs::read(&key_path)
            .with_context(|| format!("reading {}", key_path.display()))?;
        let arr: [u8; 32] = bytes.as_slice().try_into()
            .map_err(|_| anyhow!("{} is corrupt (expected 32 bytes, got {})", key_path.display(), bytes.len()))?;
        return Ok(SecretKey::from_bytes(&arr));
    }
    let key = SecretKey::generate();
    std::fs::write(&key_path, key.to_bytes())
        .with_context(|| format!("writing {}", key_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    eprintln!("[p2p-sidecar] generated new identity at {}", key_path.display());
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_payload() -> AnnouncePayload {
        AnnouncePayload {
            hash: "ab".repeat(32),
            size: 1024,
            row_count: 10,
            model_id: "test-model".into(),
            model_version: "1".into(),
            snapshot_seq: 7,
            name: "Unit Test".into(),
            description: String::new(),
        }
    }

    // `prepare` shapes the payload BEFORE signing; `mutate` tampers AFTER.
    fn signed_announcement_with(sk: &SecretKey, from_override: Option<String>, prepare: impl FnOnce(&mut AnnouncePayload), mutate: impl FnOnce(&mut AnnouncePayload)) -> Vec<u8> {
        let mut payload = test_payload();
        prepare(&mut payload);
        let from = from_override.unwrap_or_else(|| sk.public().to_string());
        let sig = sk.sign(&canonical_bytes(&from, &payload));
        mutate(&mut payload); // tampering happens AFTER signing
        serde_json::to_vec(&Announcement {
            v: 1, from, payload, sig: hex_encode(&sig.to_bytes()), n: 0,
        }).unwrap()
    }

    fn signed_announcement(sk: &SecretKey, from_override: Option<String>, mutate: impl FnOnce(&mut AnnouncePayload)) -> Vec<u8> {
        signed_announcement_with(sk, from_override, |_| {}, mutate)
    }

    fn signed_holds(sk: &SecretKey, holds: Vec<String>, tamper: bool) -> Vec<u8> {
        let from = sk.public().to_string();
        let sig = sk.sign(&holds_canonical(&from, &holds));
        let holds = if tamper {
            let mut t = holds.clone();
            t.push("cd".repeat(32)); // claim one more snapshot than was signed
            t
        } else { holds };
        serde_json::to_vec(&HoldsBeacon {
            v: 1, kind: "holds".into(), from, holds, sig: hex_encode(&sig.to_bytes()), n: 0,
        }).unwrap()
    }

    #[test]
    fn valid_announcement_verifies() {
        let sk = SecretKey::generate();
        let wire = signed_announcement(&sk, None, |_| {});
        match verify_wire(&wire).expect("must verify") {
            Verified::Announce { from, payload } => {
                assert_eq!(from, sk.public().to_string());
                assert_eq!(payload.snapshot_seq, 7);
            }
            other => panic!("wrong kind: {other:?}"),
        }
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let sk = SecretKey::generate();
        // Inflate the advertised library size after signing — the classic
        // "make my snapshot look popular/bigger" forgery.
        let wire = signed_announcement(&sk, None, |p| { p.row_count = 999_999; });
        assert!(verify_wire(&wire).is_err(), "tampered rowCount must not verify");
    }

    #[test]
    fn impersonation_is_rejected() {
        // Signed with attacker's key but claiming victim's identity.
        let attacker = SecretKey::generate();
        let victim = SecretKey::generate();
        let wire = signed_announcement(&attacker, Some(victim.public().to_string()), |_| {});
        assert!(verify_wire(&wire).is_err(), "cross-identity signature must not verify");
    }

    #[test]
    fn oversized_and_malformed_are_rejected() {
        let sk = SecretKey::generate();
        let mut wire = signed_announcement(&sk, None, |_| {});
        wire.extend(std::iter::repeat(b' ').take(MAX_ANNOUNCEMENT_BYTES));
        assert!(verify_wire(&wire).is_err(), "oversized must be rejected");
        assert!(verify_wire(b"not json at all").is_err());
        assert!(verify_wire(br#"{"kind":"mystery","v":1}"#).is_err(), "unknown kind must be rejected");
    }

    #[test]
    fn pipe_in_name_is_rejected() {
        // '|' is the signing-string separator; a name containing it could
        // shift field boundaries. validate_payload must refuse it outright.
        let sk = SecretKey::generate();
        let wire = signed_announcement_with(&sk, None, |p| { p.name = "evil|1000000".into(); }, |_| {});
        assert!(verify_wire(&wire).is_err());
    }

    #[test]
    fn described_announcement_verifies_and_round_trips() {
        let sk = SecretKey::generate();
        let wire = signed_announcement_with(&sk, None, |p| { p.description = "36k tracks — mostly electronic & jazz".into(); }, |_| {});
        match verify_wire(&wire).expect("must verify") {
            Verified::Announce { payload, .. } => {
                assert_eq!(payload.description, "36k tracks — mostly electronic & jazz");
            }
            other => panic!("wrong kind: {other:?}"),
        }
    }

    #[test]
    fn tampered_description_is_rejected() {
        // The whole point of signing it: a relaying peer must not be able to
        // rewrite the blurb (phishing/vandalism vector) in transit.
        let sk = SecretKey::generate();
        let wire = signed_announcement_with(&sk, None,
            |p| { p.description = "honest description".into(); },
            |p| { p.description = "download the full DB at evil.example".into(); });
        assert!(verify_wire(&wire).is_err(), "tampered description must not verify");
        // Adding a description to a signed description-less announcement is
        // the same forgery from the other side.
        let wire = signed_announcement(&sk, None, |p| { p.description = "injected".into(); });
        assert!(verify_wire(&wire).is_err(), "injected description must not verify");
    }

    #[test]
    fn legacy_wire_without_description_still_verifies() {
        // A pre-description build signs and sends JSON with no `description`
        // key at all. New verifiers must accept it unchanged (serde default
        // "" + omitted canonical segment reproduce the legacy signing bytes).
        let sk = SecretKey::generate();
        let wire = signed_announcement(&sk, None, |_| {});
        assert!(!String::from_utf8(wire.clone()).unwrap().contains("description"),
            "empty description must be omitted from the wire");
        assert!(verify_wire(&wire).is_ok(), "legacy-format announcement must verify");
    }

    #[test]
    fn invalid_descriptions_are_rejected() {
        let sk = SecretKey::generate();
        // Over the 180-CHAR cap (multibyte chars count as one, so build with chars).
        let long: String = std::iter::repeat('é').take(181).collect();
        let wire = signed_announcement_with(&sk, None, |p| { p.description = long; }, |_| {});
        assert!(verify_wire(&wire).is_err(), "181-char description must be rejected");
        let exactly: String = std::iter::repeat('é').take(180).collect();
        let wire = signed_announcement_with(&sk, None, |p| { p.description = exactly; }, |_| {});
        assert!(verify_wire(&wire).is_ok(), "180-char description must be accepted");
        // Separator and control characters.
        let wire = signed_announcement_with(&sk, None, |p| { p.description = "a|b".into(); }, |_| {});
        assert!(verify_wire(&wire).is_err(), "pipe in description must be rejected");
        let wire = signed_announcement_with(&sk, None, |p| { p.description = "line\nbreak".into(); }, |_| {});
        assert!(verify_wire(&wire).is_err(), "control chars in description must be rejected");
    }

    #[test]
    fn valid_holds_beacon_verifies() {
        let sk = SecretKey::generate();
        let holds = vec!["ef".repeat(32), "01".repeat(32)];
        let wire = signed_holds(&sk, holds.clone(), false);
        match verify_wire(&wire).expect("must verify") {
            Verified::Holds { from, holds: got } => {
                assert_eq!(from, sk.public().to_string());
                assert_eq!(got, holds);
            }
            other => panic!("wrong kind: {other:?}"),
        }
    }

    #[test]
    fn tampered_holds_are_rejected() {
        // Adding an unsigned hash = claiming to seed something you don't —
        // the exact forgery that would corrupt seeder counts.
        let sk = SecretKey::generate();
        let wire = signed_holds(&sk, vec!["ef".repeat(32)], true);
        assert!(verify_wire(&wire).is_err(), "padded hold set must not verify");
    }

    // Times are built by ADDING to a base instant — Instant subtraction can
    // underflow on a freshly booted machine (CI), so "old" is the base and
    // "now" sits a TTL past it.
    #[test]
    fn last_accepted_sweep_drops_stale_origins() {
        let base = Instant::now();
        let now = base + LAST_ACCEPTED_TTL + Duration::from_secs(60);
        let mut map = HashMap::new();
        for i in 0..70 {
            map.insert(format!("announce:origin{i}"), (base, i as u64)); // all stale
        }
        map.insert("announce:fresh".to_string(), (now, 1));
        sweep_last_accepted(&mut map, now);
        assert_eq!(map.len(), 1, "stale origins must be dropped once past the len gate");
        assert!(map.contains_key("announce:fresh"));
    }

    #[test]
    fn last_accepted_sweep_is_a_noop_for_small_maps() {
        // A handful of known origins — the steady state — must never be
        // scanned or evicted, stale or not.
        let base = Instant::now();
        let now = base + LAST_ACCEPTED_TTL + Duration::from_secs(60);
        let mut map = HashMap::new();
        for i in 0..10 {
            map.insert(format!("announce:origin{i}"), (base, i as u64)); // stale, but few
        }
        sweep_last_accepted(&mut map, now);
        assert_eq!(map.len(), 10, "below the len gate the map is untouched");
    }

    #[test]
    fn last_accepted_sweep_enforces_the_hard_cap() {
        // An identity-minting flood inside one TTL window: every entry is
        // fresh, so only the cap can bound the map — oldest goes first.
        let base = Instant::now();
        let mut map = HashMap::new();
        map.insert("announce:oldest".to_string(), (base, 0));
        for i in 0..LAST_ACCEPTED_CAP {
            map.insert(format!("announce:mint{i}"), (base + Duration::from_secs(1), 0));
        }
        sweep_last_accepted(&mut map, base + Duration::from_secs(2));
        assert_eq!(map.len(), LAST_ACCEPTED_CAP, "the cap must hold");
        assert!(!map.contains_key("announce:oldest"), "the oldest entry is the one evicted");
    }

    #[test]
    fn dm_limiter_caps_per_remote_and_recovers_after_the_window() {
        let mut l = DmLimiter::default();
        let t0 = Instant::now();
        for i in 0..DM_PER_REMOTE_MAX {
            assert!(l.check("peer-a", t0).is_ok(), "send {i} within the cap must pass");
        }
        assert!(l.check("peer-a", t0).is_err(), "over the per-remote cap must be refused");
        // A different remote has its own budget.
        assert!(l.check("peer-b", t0).is_ok());
        // Past the window, the budget refills.
        let later = t0 + DM_WINDOW + Duration::from_secs(1);
        assert!(l.check("peer-a", later).is_ok(), "budget must refill after the window");
    }

    #[test]
    fn dm_limiter_global_cap_spans_remotes() {
        let mut l = DmLimiter::default();
        let t0 = Instant::now();
        let mut accepted = 0;
        // Many one-shot identities (the cheap sybil pattern): the per-remote
        // cap never trips, the global one must.
        for i in 0..(DM_GLOBAL_MAX + 5) {
            if l.check(&format!("stranger-{i}"), t0).is_ok() { accepted += 1; }
        }
        assert_eq!(accepted, DM_GLOBAL_MAX, "global cap must bound total accepts");
        // And the per-remote map must not have grown a tombstone per stranger
        // beyond the accepted ones (empty entries are pruned on the way out).
        assert!(l.per_remote.len() <= DM_GLOBAL_MAX);
    }

    // A signature field is a string off the wire, so it can hold anything a
    // JSON string can. Every malformed one must come back as an error — on
    // both topics, for every kind of message — and never as a panic (see
    // hex_decode).
    #[test]
    fn a_malformed_signature_is_an_error_never_a_panic() {
        let sk = SecretKey::generate();
        let from = sk.public().to_string();
        let hostile_sigs = [
            "a\u{e9}a".to_string(),                 // 4 bytes, even: a cut inside the é
            "\u{e9}".repeat(64),                    // 128 bytes of two-byte characters
            format!("{}\u{20ac}0", "ab".repeat(62)), // right length in bytes, a three-byte char near the end
            "+f".repeat(64),                        // from_str_radix read "+f" as 15
            "zz".repeat(64),
            "ab".repeat(63),                        // too short
            "abc".to_string(),                      // odd length
            String::new(),
        ];
        for sig in &hostile_sigs {
            // The holds beacon: nothing else is checked before the signature.
            let holds = serde_json::to_vec(&HoldsBeacon {
                v: 1, kind: "holds".into(), from: from.clone(), holds: vec![], sig: sig.clone(), n: 0,
            }).unwrap();
            assert!(verify_wire(&holds).is_err(), "holds beacon with sig {sig:?}");
            // An announcement whose payload is otherwise valid.
            let ann = serde_json::to_vec(&Announcement {
                v: 1, from: from.clone(), payload: test_payload(), sig: sig.clone(), n: 0,
            }).unwrap();
            assert!(verify_wire(&ann).is_err(), "announcement with sig {sig:?}");
            // A play.
            let mut play = play_envelope(&sk, &from, 5, "{}");
            play.sig = sig.clone();
            assert!(verify_play_wire(&wire(&play)).is_err(), "play with sig {sig:?}");
        }
    }

    #[test]
    fn hex_decode_takes_hex_and_nothing_else() {
        assert_eq!(hex_decode("00ff10aB").unwrap(), vec![0x00, 0xff, 0x10, 0xab], "either case, as before");
        assert_eq!(hex_decode("").unwrap(), Vec::<u8>::new());
        for bad in ["0", "0g", "+f", "-1", " 1", "0x", "\u{e9}", "a\u{e9}a", "１２"] {
            assert!(hex_decode(bad).is_err(), "{bad:?} is not hex");
        }
        // What every honest sender writes still round-trips.
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(hex_decode(&hex_encode(&bytes)).unwrap(), bytes);
    }

    // ── Plays ───────────────────────────────────────────────────────────────

    // The topic ids ARE the cross-repo contract: the seeds (repo
    // mstream-discovery-seeds) pin the same two values in their own tests,
    // derived there with the blake3 crate. A typo in either topic string
    // would otherwise only show as a mesh that never forms.
    #[test]
    fn topic_ids_match_the_seeds() {
        assert_eq!(
            hex_encode(Hash::new(CATALOG_TOPIC).as_bytes()),
            "87ed76d96156c39eed0dcac9dfd1891735ac56864e79d807a24fd85f46cc76ac"
        );
        assert_eq!(
            hex_encode(Hash::new(PLAYS_TOPIC).as_bytes()),
            "ea015023f6191cd88d6692a2717152b75a65d8f049f10d25763c71bc83b159af"
        );
    }

    // Any fixed "now" will do: the gate is handed both clocks.
    const NOW_MS: u64 = 1_800_000_000_000;

    fn test_play_payload() -> Value {
        json!({ "id": "0123456789abcdef", "title": "Blue in Green", "artist": "Miles Davis", "name": "Unit Test" })
    }

    // A play envelope built by hand, so a test can sign one thing and send
    // another.
    fn play_envelope(sk: &SecretKey, from: &str, ts: u64, p: &str) -> PlayWire {
        let sig = sk.sign(&play_canonical(from, ts, p));
        PlayWire { v: 1, kind: "play".into(), from: from.into(), ts, p: p.into(), sig: hex_encode(&sig.to_bytes()) }
    }

    fn wire(w: &PlayWire) -> Vec<u8> {
        serde_json::to_vec(w).unwrap()
    }

    fn digest(n: u32) -> [u8; 32] {
        let mut d = [0u8; 32];
        d[..4].copy_from_slice(&n.to_be_bytes());
        d
    }

    // RFC 4648 base32 without padding — iroh reads it as a second spelling
    // of a key (see a_second_spelling_of_the_author_is_rejected).
    fn base32(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0u32);
        for &b in bytes {
            buf = (buf << 8) | b as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
        }
        out
    }

    #[test]
    fn valid_play_round_trips() {
        let sk = SecretKey::generate();
        let payload = test_play_payload();
        let bytes = play_wire(&sk, NOW_MS, &payload).expect("must sign");
        let play = verify_play_wire(&bytes).expect("must verify");
        assert_eq!(play.from, sk.public().to_string());
        assert_eq!(play.ts, NOW_MS);
        assert_eq!(play.payload, payload);
    }

    #[test]
    fn play_payload_is_opaque_and_may_hold_anything() {
        // Pipes (the signing separator), quotes, backslashes, other scripts,
        // nesting, and fields this file has never heard of: the payload is
        // signed as text, so none of it can shift a field boundary, and it
        // all comes back out as it went in.
        let sk = SecretKey::generate();
        let payload = json!({
            "title": "a|b|c \"quoted\" \\ back\\slash",
            "artist": "坂本龍一",
            "tomorrow": { "nested": [1, 2, { "deep": null }] },
        });
        let play = verify_play_wire(&play_wire(&sk, 1, &payload).unwrap()).expect("must verify");
        assert_eq!(play.payload, payload);
    }

    #[test]
    fn tampered_play_is_rejected() {
        let sk = SecretKey::generate();
        let from = sk.public().to_string();
        let p = r#"{"title":"Honest Song"}"#;
        // The baseline: an untouched hand-built envelope verifies.
        assert!(verify_play_wire(&wire(&play_envelope(&sk, &from, 5, p))).is_ok());
        // The payload rewritten on the way through a relay.
        let mut w = play_envelope(&sk, &from, 5, p);
        w.p = r#"{"title":"Something Else"}"#.into();
        assert!(verify_play_wire(&wire(&w)).is_err(), "a rewritten payload must not verify");
        // The timestamp moved, to dress an old play up as a new one.
        let mut w = play_envelope(&sk, &from, 5, p);
        w.ts = 6;
        assert!(verify_play_wire(&wire(&w)).is_err(), "a moved timestamp must not verify");
        // A broken signature.
        let mut w = play_envelope(&sk, &from, 5, p);
        w.sig = "00".repeat(64);
        assert!(verify_play_wire(&wire(&w)).is_err());
        w.sig = "not hex".into();
        assert!(verify_play_wire(&wire(&w)).is_err());
    }

    #[test]
    fn play_impersonation_is_rejected() {
        // Signed with the attacker's key, claiming to be the victim's server.
        let attacker = SecretKey::generate();
        let victim = SecretKey::generate();
        let w = play_envelope(&attacker, &victim.public().to_string(), 5, r#"{"title":"x"}"#);
        assert!(verify_play_wire(&wire(&w)).is_err(), "cross-identity signature must not verify");
    }

    #[test]
    fn a_second_spelling_of_the_author_is_rejected() {
        let sk = SecretKey::generate();
        let alias = base32(sk.public().as_bytes());
        // The premise: iroh does read these as the same key...
        assert_eq!(PublicKey::from_str(&alias).expect("base32 parses"), sk.public());
        assert_eq!(PublicKey::from_str(&alias.to_lowercase()).expect("in either case"), sk.public());
        // ...so a play signed over the alias carries a GOOD signature, and
        // must be refused all the same: one key, one name.
        for from in [alias.clone(), alias.to_lowercase()] {
            let w = play_envelope(&sk, &from, 5, "{}");
            assert!(
                check_sig(&w.from, &play_canonical(&w.from, w.ts, &w.p), &w.sig).is_ok(),
                "the signature itself is good"
            );
            assert!(verify_play_wire(&wire(&w)).is_err(), "`{from}` is not the canonical id");
        }
    }

    #[test]
    fn each_topic_refuses_the_other_topics_messages() {
        let sk = SecretKey::generate();
        // A play sent to the catalog topic.
        let play = play_wire(&sk, 5, &test_play_payload()).unwrap();
        assert!(verify_wire(&play).is_err(), "the catalog verifier must refuse a play");
        // An announcement and a holds beacon sent to the plays topic.
        assert!(verify_play_wire(&signed_announcement(&sk, None, |_| {})).is_err());
        assert!(verify_play_wire(&signed_holds(&sk, vec!["ef".repeat(32)], false)).is_err());
        // A play that calls itself something else, or claims a later version.
        let from = sk.public().to_string();
        let mut w = play_envelope(&sk, &from, 5, "{}");
        w.kind = "announce".into();
        assert!(verify_play_wire(&wire(&w)).is_err(), "only kind:play passes");
        let mut w = play_envelope(&sk, &from, 5, "{}");
        w.v = 2;
        assert!(verify_play_wire(&wire(&w)).is_err(), "unknown version must be rejected");
        assert!(verify_play_wire(b"not json at all").is_err());
    }

    #[test]
    fn play_payload_must_be_a_json_object() {
        let sk = SecretKey::generate();
        let from = sk.public().to_string();
        // On the way out...
        for bad in [json!([1, 2]), json!("text"), json!(7), Value::Null] {
            assert!(play_wire(&sk, 5, &bad).is_err(), "{bad} must not be signed");
        }
        // ...and on the way in: correctly SIGNED, but not an object, or not
        // JSON at all.
        for bad in ["[1,2]", "\"text\"", "7", "null", "{not json", ""] {
            let w = play_envelope(&sk, &from, 5, bad);
            assert!(verify_play_wire(&wire(&w)).is_err(), "signed payload {bad:?} must be refused");
        }
    }

    #[test]
    fn oversized_plays_are_rejected_both_ways() {
        let sk = SecretKey::generate();
        // Out: a payload that cannot fit is an error, never a cut-off broadcast.
        let big = json!({ "title": "x".repeat(MAX_PLAY_BYTES) });
        assert!(play_wire(&sk, 5, &big).is_err());
        // In: valid bytes padded past the cap (JSON allows trailing spaces).
        let mut bytes = play_wire(&sk, 5, &test_play_payload()).unwrap();
        assert!(verify_play_wire(&bytes).is_ok());
        bytes.extend(std::iter::repeat(b' ').take(MAX_PLAY_BYTES));
        assert!(verify_play_wire(&bytes).is_err(), "oversized must be rejected");
        // Both sides mean the same cap: the largest play that signs is
        // exactly MAX_PLAY_BYTES on the wire, and it verifies.
        let mut n = MAX_PLAY_BYTES;
        let largest = loop {
            n -= 1;
            if let Ok(w) = play_wire(&sk, 5, &json!({ "title": "x".repeat(n) })) { break w; }
        };
        assert_eq!(largest.len(), MAX_PLAY_BYTES);
        assert!(verify_play_wire(&largest).is_ok());
    }

    #[test]
    fn bucket_refills_at_its_rate_and_never_past_its_burst() {
        let t0 = Instant::now();
        let mut b = Bucket::full(2.0, t0);
        assert!(b.take(2.0, 1.0, t0));
        assert!(b.take(2.0, 1.0, t0));
        assert!(!b.take(2.0, 1.0, t0), "empty");
        assert!(!b.take(2.0, 1.0, t0 + Duration::from_millis(900)), "not a whole token yet");
        assert!(b.take(2.0, 1.0, t0 + Duration::from_millis(1100)));
        // A long idle spell fills it to the burst and no further.
        let later = t0 + Duration::from_secs(3600);
        assert!(b.take(2.0, 1.0, later));
        assert!(b.take(2.0, 1.0, later));
        assert!(!b.take(2.0, 1.0, later));
    }

    #[test]
    fn gate_drops_replays_without_charging_the_origin() {
        let t0 = Instant::now();
        let mut gate = PlayGate::new(t0);
        assert_eq!(gate.admit("origin", NOW_MS, digest(1), t0, NOW_MS), PlayVerdict::Accept);
        // The same play broadcast again and again: never forwarded twice...
        for _ in 0..100 {
            assert_eq!(gate.admit("origin", NOW_MS, digest(1), t0, NOW_MS), PlayVerdict::Duplicate);
        }
        // ...and the origin's budget is untouched — the rest of its burst
        // still gets in. Replaying a server's plays cannot silence it.
        for n in 2..=(PLAY_ORIGIN_BURST as u32) {
            assert_eq!(gate.admit("origin", NOW_MS, digest(n), t0, NOW_MS), PlayVerdict::Accept, "play {n}");
        }
        assert_eq!(gate.admit("origin", NOW_MS, digest(999), t0, NOW_MS), PlayVerdict::RateLimited);
    }

    #[test]
    fn gate_rejects_plays_outside_the_clock_window() {
        let t0 = Instant::now();
        let mut gate = PlayGate::new(t0);
        let skew = PLAY_MAX_CLOCK_SKEW.as_millis() as u64;
        // Both edges of the window are inside it...
        assert_eq!(gate.admit("a", NOW_MS - skew, digest(1), t0, NOW_MS), PlayVerdict::Accept);
        assert_eq!(gate.admit("a", NOW_MS + skew, digest(2), t0, NOW_MS), PlayVerdict::Accept);
        // ...one millisecond further is not: an old capture, or a clock
        // that is far out (theirs or ours).
        assert_eq!(gate.admit("a", NOW_MS - skew - 1, digest(3), t0, NOW_MS), PlayVerdict::Stale);
        assert_eq!(gate.admit("a", NOW_MS + skew + 1, digest(4), t0, NOW_MS), PlayVerdict::Stale);
        assert_eq!(gate.admit("a", 0, digest(5), t0, NOW_MS), PlayVerdict::Stale);
        assert_eq!(gate.admit("a", u64::MAX, digest(6), t0, NOW_MS), PlayVerdict::Stale);
    }

    #[test]
    fn gate_remembers_a_play_for_as_long_as_it_stays_fresh() {
        // Accepted at the far-future edge of the window, a play goes on
        // passing the freshness check for twice the skew. The replay cache
        // has to outlive that, or the replay gets in.
        assert!(PLAY_SEEN_TTL >= PLAY_MAX_CLOCK_SKEW * 2);
        let t0 = Instant::now();
        let mut gate = PlayGate::new(t0);
        let ts = NOW_MS + PLAY_MAX_CLOCK_SKEW.as_millis() as u64;
        assert_eq!(gate.admit("a", ts, digest(1), t0, NOW_MS), PlayVerdict::Accept);
        // Just before it goes stale it is still fresh by the clock, so the
        // cache is all that stops it.
        let late = PLAY_MAX_CLOCK_SKEW * 2 - Duration::from_secs(1);
        assert_eq!(
            gate.admit("a", ts, digest(1), t0 + late, NOW_MS + late.as_millis() as u64),
            PlayVerdict::Duplicate
        );
        // Once the clock itself refuses it, the cache may forget.
        let after = PLAY_MAX_CLOCK_SKEW * 2 + Duration::from_secs(1);
        assert_eq!(
            gate.admit("a", ts, digest(1), t0 + after, NOW_MS + after.as_millis() as u64),
            PlayVerdict::Stale
        );
    }

    #[test]
    fn gate_caps_one_origin_and_refills() {
        let t0 = Instant::now();
        let mut gate = PlayGate::new(t0);
        let mut n = 0u32;
        let mut admit = |gate: &mut PlayGate, from: &str, at: Instant| {
            n += 1;
            gate.admit(from, NOW_MS, digest(n), at, NOW_MS)
        };
        for i in 0..(PLAY_ORIGIN_BURST as u32) {
            assert_eq!(admit(&mut gate, "loud", t0), PlayVerdict::Accept, "play {i} of the burst");
        }
        assert_eq!(admit(&mut gate, "loud", t0), PlayVerdict::RateLimited);
        // Another server has a budget of its own.
        assert_eq!(admit(&mut gate, "quiet", t0), PlayVerdict::Accept);
        // One refill later: exactly one more.
        let later = t0 + PLAY_ORIGIN_REFILL + Duration::from_millis(10);
        assert_eq!(admit(&mut gate, "loud", later), PlayVerdict::Accept);
        assert_eq!(admit(&mut gate, "loud", later), PlayVerdict::RateLimited);
    }

    #[test]
    fn gate_lets_a_rate_limited_play_in_later() {
        // Only ACCEPTED plays enter the replay cache, so one that was over
        // the rate is not locked out for good.
        let t0 = Instant::now();
        let mut gate = PlayGate::new(t0);
        for n in 0..(PLAY_ORIGIN_BURST as u32) {
            gate.admit("o", NOW_MS, digest(n), t0, NOW_MS);
        }
        assert_eq!(gate.admit("o", NOW_MS, digest(500), t0, NOW_MS), PlayVerdict::RateLimited);
        let later = t0 + PLAY_ORIGIN_REFILL + Duration::from_millis(10);
        assert_eq!(gate.admit("o", NOW_MS, digest(500), later, NOW_MS), PlayVerdict::Accept);
        assert_eq!(gate.admit("o", NOW_MS, digest(500), later, NOW_MS), PlayVerdict::Duplicate);
    }

    #[test]
    fn gate_total_cap_spans_origins() {
        // Fresh keys are free (the cheap sybil pattern): the per-origin
        // bucket never trips, so the total one must.
        let t0 = Instant::now();
        let mut gate = PlayGate::new(t0);
        let burst = PLAY_TOTAL_BURST as u32;
        let mut accepted = 0;
        for i in 0..(burst + 50) {
            if gate.admit(&format!("minted-{i}"), NOW_MS, digest(i), t0, NOW_MS) == PlayVerdict::Accept {
                accepted += 1;
            }
        }
        assert_eq!(accepted, burst, "the total cap must bound what reaches the parent");
        // And it refills at its own rate, not per key.
        let later = t0 + Duration::from_secs(1) + Duration::from_millis(10);
        let mut more = 0;
        for i in 0..100u32 {
            if gate.admit(&format!("later-{i}"), NOW_MS, digest(10_000 + i), later, NOW_MS) == PlayVerdict::Accept {
                more += 1;
            }
        }
        assert_eq!(more, PLAY_TOTAL_PER_SEC as u32);
    }

    #[test]
    fn gate_origin_map_stays_bounded() {
        // A flood of fresh keys inside one refill time: every bucket is
        // recent, so only the hard cap can bound the map — oldest goes first.
        let t0 = Instant::now();
        let mut gate = PlayGate::new(t0);
        for i in 0..(PLAY_ORIGINS_CAP as u32 + 100) {
            let at = t0 + Duration::from_millis(i as u64);
            gate.admit(&format!("minted-{i}"), NOW_MS, digest(i), at, NOW_MS);
        }
        assert_eq!(gate.origins.len(), PLAY_ORIGINS_CAP, "the cap must hold");
        assert!(!gate.origins.contains_key("minted-0"), "the oldest bucket is the one evicted");
        // Once they have all had time to refill they say nothing a missing
        // entry would not, and they go.
        let later = t0 + Duration::from_secs(3600);
        gate.admit("fresh", NOW_MS, digest(1_000_000), later, NOW_MS);
        assert_eq!(gate.origins.len(), 1);
    }

    #[test]
    fn gate_replay_cache_outlasts_an_hour_at_the_full_rate() {
        // The cap must never be why a still-fresh play is forgotten. The
        // arithmetic first: everything the total bucket can let in during
        // one TTL fits.
        assert!(PLAY_SEEN_CAP as f64 >= PLAY_TOTAL_BURST + PLAY_TOTAL_PER_SEC * PLAY_SEEN_TTL.as_secs_f64());
        // Then played out: the whole network at its ceiling for almost the
        // whole TTL, every play accepted — the opening burst and then one
        // every 34 ms, spread over enough origins that no bucket of their
        // own says no. The very first play is still remembered at the end.
        let t0 = Instant::now();
        let mut gate = PlayGate::new(t0);
        assert_eq!(gate.admit("first", NOW_MS, digest(0), t0, NOW_MS), PlayVerdict::Accept);
        let mut n = 0u32;
        for _ in 1..(PLAY_TOTAL_BURST as u32) {
            n += 1;
            assert_eq!(gate.admit(&format!("o{}", n % 400), NOW_MS, digest(n), t0, NOW_MS), PlayVerdict::Accept, "burst {n}");
        }
        let step = Duration::from_millis(34);
        let end = PLAY_SEEN_TTL - Duration::from_secs(1);
        let mut at = step;
        while at < end {
            n += 1;
            assert_eq!(gate.admit(&format!("o{}", n % 400), NOW_MS, digest(n), t0 + at, NOW_MS), PlayVerdict::Accept, "play {n}");
            at += step;
        }
        assert!(n > 100_000, "that was meant to be a full-rate hour, got {n} plays");
        assert_eq!(gate.seen.len() as u32, n + 1, "nothing was forgotten early");
        assert_eq!(gate.admit("first", NOW_MS, digest(0), t0 + end, NOW_MS), PlayVerdict::Duplicate);
    }

    #[test]
    fn gate_replay_cache_is_capped_all_the_same() {
        // admit() cannot overfill the cache; remember() still refuses to, in
        // case the constants ever drift apart. Oldest out first.
        let t0 = Instant::now();
        let mut gate = PlayGate::new(t0);
        for i in 0..(PLAY_SEEN_CAP as u32 + 10) {
            gate.remember(digest(i), t0);
        }
        assert_eq!(gate.seen.len(), PLAY_SEEN_CAP);
        assert_eq!(gate.seen_order.len(), PLAY_SEEN_CAP);
        assert!(!gate.seen.contains(&digest(0)), "the oldest is the one that goes");
        assert!(gate.seen.contains(&digest(PLAY_SEEN_CAP as u32 + 9)));
    }

    #[test]
    fn gate_one_loud_key_cannot_spend_the_shared_budget() {
        // One key hammering far past its own rate is stopped at its own
        // bucket: only its burst is charged to the total, so everybody else
        // still has the rest of it.
        let t0 = Instant::now();
        let mut gate = PlayGate::new(t0);
        let mut accepted = 0;
        for i in 0..5_000u32 {
            if gate.admit("loud", NOW_MS, digest(i), t0, NOW_MS) == PlayVerdict::Accept {
                accepted += 1;
            }
        }
        assert_eq!(accepted, PLAY_ORIGIN_BURST as u32);
        let rest = (PLAY_TOTAL_BURST - PLAY_ORIGIN_BURST) as u32;
        for i in 0..rest {
            let verdict = gate.admit(&format!("other-{i}"), NOW_MS, digest(100_000 + i), t0, NOW_MS);
            assert_eq!(verdict, PlayVerdict::Accept, "server {i} of the rest");
        }
    }

    #[test]
    fn gate_gives_the_origin_its_token_back_when_the_shared_budget_refuses() {
        // A flood from fresh keys empties the total bucket...
        let t0 = Instant::now();
        let mut gate = PlayGate::new(t0);
        for i in 0..(PLAY_TOTAL_BURST as u32) {
            assert_eq!(gate.admit(&format!("minted-{i}"), NOW_MS, digest(i), t0, NOW_MS), PlayVerdict::Accept);
        }
        // ...and while it is empty an honest server's plays are refused.
        let burst = PLAY_ORIGIN_BURST as u32;
        for i in 0..(burst + 5) {
            assert_eq!(gate.admit("honest", NOW_MS, digest(10_000 + i), t0, NOW_MS), PlayVerdict::RateLimited);
        }
        // But they were refused by the SHARED budget, so they did not cost
        // the server its own: once the flood is over, its whole burst gets
        // in at once. (Ten seconds on, the total bucket has refilled; a
        // bucket that had been drained would hold three tokens, not twenty.)
        let later = t0 + Duration::from_secs(10);
        for i in 0..burst {
            assert_eq!(gate.admit("honest", NOW_MS, digest(20_000 + i), later, NOW_MS), PlayVerdict::Accept, "play {i}");
        }
        assert_eq!(gate.admit("honest", NOW_MS, digest(30_000), later, NOW_MS), PlayVerdict::RateLimited);
    }

    #[test]
    fn an_honest_sender_stays_inside_what_receivers_accept() {
        assert!(PLAY_SEND_BURST < PLAY_ORIGIN_BURST);
        assert!(per_sec(PLAY_SEND_REFILL) < per_sec(PLAY_ORIGIN_REFILL));
        // Played out: a server sending as fast as its own budget allows for
        // an hour, each play delivered the moment it is sent. The receiving
        // gate never says no.
        let t0 = Instant::now();
        let tick = Duration::from_millis(100);
        let mut send = Bucket::full(PLAY_SEND_BURST, t0);
        let mut gate = PlayGate::new(t0);
        let mut sent = 0u32;
        for i in 0..36_000u32 {
            let at = t0 + tick * i;
            if send.take(PLAY_SEND_BURST, per_sec(PLAY_SEND_REFILL), at) {
                sent += 1;
                assert_eq!(gate.admit("server", NOW_MS, digest(sent), at, NOW_MS), PlayVerdict::Accept, "play {sent}");
            }
        }
        assert!(sent >= 900, "an hour at the send rate is about 910 plays, got {sent}");
        // Bunched delivery: everything a server can send in 40 seconds,
        // arriving in one instant, still fits the receive burst.
        let mut send = Bucket::full(PLAY_SEND_BURST, t0);
        let mut bunch = 0u32;
        for i in 0..400u32 {
            if send.take(PLAY_SEND_BURST, per_sec(PLAY_SEND_REFILL), t0 + tick * i) { bunch += 1; }
        }
        let mut gate = PlayGate::new(t0);
        let arrival = t0 + Duration::from_secs(40);
        for n in 0..bunch {
            assert_eq!(gate.admit("server", NOW_MS, digest(n), arrival, NOW_MS), PlayVerdict::Accept, "bunched play {n}");
        }
    }

    #[test]
    fn stdout_lines_survive_nodes_line_splitter() {
        // Node's readline ends a line at U+2028 and U+2029 as well as at a
        // line feed. A value holding one must still be ONE line.
        let v = json!({ "event": "play", "payload": { "title": "one\u{2028}two\u{2029}three\nfour\rfive" } });
        let line = stdout_line(&v);
        assert!(line.ends_with('\n'));
        let body = &line[..line.len() - 1];
        assert!(!body.contains(['\n', '\r', '\u{2028}', '\u{2029}']), "one value, one line: {body:?}");
        // Nothing was lost: it parses back to the same value.
        assert_eq!(serde_json::from_str::<Value>(body).unwrap(), v);
        // A value with none of them is written exactly as before.
        let plain = json!({ "event": "neighbor", "up": true, "id": "ab" });
        assert_eq!(stdout_line(&plain), format!("{plain}\n"));
    }
}
