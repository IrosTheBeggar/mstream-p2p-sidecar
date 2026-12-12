// What a hostile member of the plays topic can get past a sidecar: its own
// plays, inside its own budget, and nothing else.
//
// One real sidecar process (the victim) and, inside this test process, a
// bare iroh-gossip node on the same topic with its hands on the raw bytes:
// it signs with whatever key it likes and sends whatever it likes. The wire
// format is written out again here by hand, on purpose — it is the
// documented contract (README, "Plays topic"), and a second implementation
// of it is a check on the first.
//
// The unit tests in src/main.rs cover verify_play_wire() and PlayGate one
// rule at a time, with made-up clocks. This covers what they cannot: the
// rules wired together behind a real subscriber, the real clock (a play 31
// minutes old must go, one 29 minutes old must stay), and the counters the
// parent reads from `status`.
//
// Isolated like the other integration tests: two nodes, no seed.

mod common;

use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use common::{is_event, is_play, is_plays_neighbor, Sidecar, DELIVERY_TIMEOUT, MESH_TIMEOUT};
use iroh::{address_lookup::memory::MemoryLookup, endpoint::presets, protocol::Router, Endpoint, SecretKey};
use iroh_blobs::Hash;
use iroh_gossip::{
    api::{Event, GossipSender},
    net::Gossip,
    proto::TopicId,
};
use iroh_tickets::endpoint::EndpointTicket;
use serde_json::{json, Value};
use tokio_stream::StreamExt;

const PLAYS_TOPIC: &[u8] = b"mstream/discovery/plays/v1";
const MINUTE_MS: u64 = 60_000;

struct Attacker {
    endpoint: Endpoint,
    router: Router,
    sender: GossipSender,
    // The content of every message heard on the topic.
    heard: std::sync::mpsc::Receiver<Vec<u8>>,
}

impl Attacker {
    // Get on the plays topic through the victim and wait until the two are
    // neighbors.
    async fn join(victim_ticket: &str) -> Result<Self> {
        let lookup = MemoryLookup::new();
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(SecretKey::generate())
            .address_lookup(lookup.clone())
            .bind()
            .await
            .map_err(|e| anyhow!("endpoint bind failed: {e}"))?;
        let gossip = Gossip::builder().spawn(endpoint.clone());
        let router = Router::builder(endpoint.clone())
            .accept(iroh_gossip::ALPN, gossip.clone())
            .spawn();

        let ticket = EndpointTicket::from_str(victim_ticket).map_err(|e| anyhow!("bad ticket: {e}"))?;
        let victim = ticket.endpoint_addr().id;
        lookup.add_endpoint_info(ticket.endpoint_addr().clone());

        let topic = TopicId::from_bytes(*Hash::new(PLAYS_TOPIC).as_bytes());
        let (sender, mut receiver) = gossip
            .subscribe(topic, vec![victim])
            .await
            .map_err(|e| anyhow!("subscribe failed: {e}"))?
            .split();
        tokio::time::timeout(MESH_TIMEOUT, async {
            loop {
                match receiver.next().await {
                    Some(Ok(Event::NeighborUp(_))) => return Ok(()),
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return Err(anyhow!("gossip stream error: {e}")),
                    None => return Err(anyhow!("gossip stream closed")),
                }
            }
        })
        .await
        .map_err(|_| anyhow!("no neighbor within {MESH_TIMEOUT:?}"))??;

        let (tx, heard) = std::sync::mpsc::channel();
        tokio::spawn(async move {
            while let Some(event) = receiver.next().await {
                if let Ok(Event::Received(msg)) = event {
                    let _ = tx.send(msg.content.to_vec());
                }
            }
        });
        Ok(Attacker { endpoint, router, sender, heard })
    }

    async fn send(&self, bytes: Vec<u8>) {
        self.sender.broadcast(bytes.into()).await.expect("broadcast");
    }

    async fn close(self) {
        let _ = self.router.shutdown().await;
        self.endpoint.close().await;
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_millis() as u64
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// RFC 4648 base32 without padding: iroh reads it as a second spelling of a key.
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

// One play's envelope as the README documents it: `p` is the payload as
// JSON text, and the signature is over
// `mstream-discovery-play-v1|<from>|<ts>|<payload text>`.
fn envelope(signer: &SecretKey, from: &str, ts: u64, p: &str) -> Value {
    let sig = signer.sign(format!("mstream-discovery-play-v1|{from}|{ts}|{p}").as_bytes());
    json!({ "v": 1, "kind": "play", "from": from, "ts": ts, "p": p, "sig": hex(&sig.to_bytes()) })
}

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).expect("serialize")
}

fn play_text(id: &str) -> String {
    json!({ "id": id, "title": "Hostile Takeover" }).to_string()
}

// Every message the plays gate has judged: accepted plus each kind of drop.
fn judged(status: &Value) -> u64 {
    let plays = &status["plays"];
    let dropped = plays["dropped"].as_object().expect("plays.dropped");
    plays["accepted"].as_u64().expect("plays.accepted") + dropped.values().map(|n| n.as_u64().expect("a count")).sum::<u64>()
}

#[test]
fn a_hostile_peer_gets_nothing_past_the_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let mut victim = Sidecar::spawn("victim");
    victim.ok(json!({ "cmd": "joinPlays", "bootstrap": [] }));
    let attacker = rt.block_on(Attacker::join(&victim.ticket)).expect("the attacker gets on the topic");
    let attacker_node = attacker.endpoint.id().to_string();
    victim.wait_for("the attacker as a plays neighbor", MESH_TIMEOUT, |v| is_plays_neighbor(v, true, &attacker_node));
    let send = |b: Vec<u8>| rt.block_on(attacker.send(b));

    // An identity is only a key. The attacker signs as "mallory", who need
    // not be the gossip node the bytes come from.
    let mallory = SecretKey::generate();
    let mallory_id = mallory.public().to_string();
    let now = now_ms();

    // 1. An honest play from mallory gets through — the baseline everything
    //    below is measured against.
    let honest = envelope(&mallory, &mallory_id, now, &play_text("honest"));
    send(bytes(&honest));
    let got = victim.wait_for("mallory's honest play", DELIVERY_TIMEOUT, |v| is_play(v, "honest"));
    assert_eq!(got["from"], json!(mallory_id));
    assert_eq!(got["ts"], json!(now));

    // 2. The same play three more times, each re-dressed so that gossip
    //    takes it for a new message and the signature still holds.
    let mut padded = bytes(&honest);
    padded.extend_from_slice(b"   ");
    let mut extra_field = honest.clone();
    extra_field["note"] = json!("a field nobody signed");
    let mut loud_sig = honest.clone();
    loud_sig["sig"] = json!(honest["sig"].as_str().expect("sig").to_uppercase());
    send(padded);
    send(bytes(&extra_field));
    send(bytes(&loud_sig));

    // 3. Correctly signed, with a timestamp outside the clock window — and
    //    one just inside it, which must get through.
    send(bytes(&envelope(&mallory, &mallory_id, now - 31 * MINUTE_MS, &play_text("too-old"))));
    send(bytes(&envelope(&mallory, &mallory_id, now + 31 * MINUTE_MS, &play_text("from-the-future"))));
    send(bytes(&envelope(&mallory, &mallory_id, now - 29 * MINUTE_MS, &play_text("old-but-fresh"))));

    // 4. Not valid plays at all.
    let somebody = SecretKey::generate().public().to_string();
    let invalid: Vec<Vec<u8>> = vec![
        // Signed by mallory, claiming to be the victim, and somebody else.
        bytes(&envelope(&mallory, &victim.endpoint_id, now, &play_text("as-the-victim"))),
        bytes(&envelope(&mallory, &somebody, now, &play_text("as-somebody-else"))),
        // The payload swapped after signing.
        {
            let mut e = envelope(&mallory, &mallory_id, now, &play_text("as-signed"));
            e["p"] = json!(play_text("swapped"));
            bytes(&e)
        },
        // An old play re-dated after signing.
        {
            let mut e = envelope(&mallory, &mallory_id, now - 31 * MINUTE_MS, &play_text("re-dated"));
            e["ts"] = json!(now);
            bytes(&e)
        },
        // A play calling itself an announcement, and one from a later version.
        {
            let mut e = envelope(&mallory, &mallory_id, now, &play_text("wrong-kind"));
            e["kind"] = json!("announce");
            bytes(&e)
        },
        {
            let mut e = envelope(&mallory, &mallory_id, now, &play_text("v2"));
            e["v"] = json!(2);
            bytes(&e)
        },
        // Well signed, but the payload is not an object.
        bytes(&envelope(&mallory, &mallory_id, now, "[1,2,3]")),
        // Well signed over a second spelling of mallory's own key.
        bytes(&envelope(&mallory, &base32(mallory.public().as_bytes()), now, &play_text("alias"))),
        // Well signed and over the size cap (but small enough for gossip to carry).
        bytes(&envelope(&mallory, &mallory_id, now, &json!({ "id": "huge", "t": "x".repeat(3200) }).to_string())),
        // A signature that is not hex: a multi-byte character, and a sign.
        // These must be dropped like any other bad signature — the steps
        // after this one show the sidecar is still there and still judging.
        {
            let mut e = envelope(&mallory, &mallory_id, now, &play_text("sig-not-ascii"));
            e["sig"] = json!("a\u{e9}a");
            bytes(&e)
        },
        {
            let mut e = envelope(&mallory, &mallory_id, now, &play_text("sig-with-a-sign"));
            e["sig"] = json!("+f".repeat(64));
            bytes(&e)
        },
        // A catalog announcement on the wrong topic, and plain garbage.
        bytes(&json!({
            "v": 1,
            "from": mallory_id,
            "payload": { "hash": "ab".repeat(32), "size": 1, "rowCount": 1, "modelId": "m", "modelVersion": "1", "snapshotSeq": 1, "name": "x" },
            "sig": "00".repeat(64),
        })),
        b"not json at all".to_vec(),
    ];
    let invalid_count = invalid.len() as u64;
    for b in invalid {
        send(b);
    }

    // 5. A flood from one fresh key: its burst gets in, the rest does not.
    const FLOOD: u64 = 30;
    let flooder = SecretKey::generate();
    let flooder_id = flooder.public().to_string();
    for i in 0..FLOOD {
        send(bytes(&envelope(&flooder, &flooder_id, now, &play_text(&format!("flood-{i}")))));
    }

    // All of it has been judged once the counters add up.
    let sent_so_far = 1 + 3 + 3 + invalid_count + FLOOD;
    let status = victim.status_when("every hostile message to be judged", DELIVERY_TIMEOUT, |s| judged(s) == sent_so_far);
    let plays = &status["plays"];
    assert_eq!(plays["dropped"]["duplicate"], json!(3), "one play, re-dressed three times: {plays}");
    assert_eq!(plays["dropped"]["stale"], json!(2), "outside the clock window: {plays}");
    assert_eq!(plays["dropped"]["invalid"], json!(invalid_count), "{plays}");
    // The burst is 20. One refill (a token every 3 s) may land mid-flood.
    let limited = plays["dropped"]["rateLimited"].as_u64().expect("rateLimited");
    assert!((FLOOD - 21..=FLOOD - 20).contains(&limited), "the flood beyond its burst: {plays}");
    assert_eq!(plays["accepted"], json!(2 + FLOOD - limited), "{plays}");

    // What reached the parent, besides the honest play read above: the one
    // old-but-fresh play and the flood's burst. Nothing else, and nothing
    // under a name mallory does not hold the key to.
    victim.drain(Duration::from_secs(1));
    let events: Vec<&Value> = victim.backlog.iter().filter(|v| is_event(v, "play")).collect();
    assert_eq!(events.len() as u64, 1 + FLOOD - limited, "{events:?}");
    for event in &events {
        let id = event["payload"]["id"].as_str().expect("payload.id");
        if id == "old-but-fresh" {
            assert_eq!(event["from"], json!(mallory_id), "{event}");
        } else {
            assert!(id.starts_with("flood-"), "this play should never have arrived: {event}");
            assert_eq!(event["from"], json!(flooder_id), "{event}");
        }
    }

    // 6. The victim's own play, thrown back at it re-dressed, is not news to
    //    it. A marker sent right behind the echo shows the echo arrived.
    let mine = victim.ok(json!({ "cmd": "play", "payload": { "id": "mine" } }));
    assert_eq!(mine["broadcast"], json!(true), "{mine}");
    let mut echo = attacker.heard.recv_timeout(DELIVERY_TIMEOUT).expect("the attacker hears the victim's play");
    echo.extend_from_slice(b" ");
    send(echo);
    send(bytes(&envelope(&mallory, &mallory_id, now_ms(), &play_text("marker"))));
    victim.wait_for("the marker behind the echo", DELIVERY_TIMEOUT, |v| is_play(v, "marker"));
    victim.expect_none("its own play as news", Duration::from_secs(2), |v| is_play(v, "mine"));
    let status = victim.ok(json!({ "cmd": "status" }));
    assert_eq!(judged(&status), sent_so_far + 1, "the marker is judged, the echo is not: {status}");
    assert_eq!(status["plays"]["sent"], json!(1), "{status}");

    // Only what was not a valid play at all got a log line; the stale, the
    // replayed and the rate-limited were dropped quietly.
    let log = victim.stderr_log();
    assert_eq!(log.matches("dropped play from").count() as u64, invalid_count, "{log}");

    rt.block_on(attacker.close());
    victim.shut_down();
}
