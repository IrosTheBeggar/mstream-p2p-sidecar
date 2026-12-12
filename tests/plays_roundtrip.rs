// End-to-end check of the plays topic (see PLAYS in src/main.rs): two real
// sidecar processes, each with an identity of its own, meshed with each
// other and with nobody else. One publishes a play and the other must hand
// it to its parent unchanged; after `leavePlays` it must hear nothing; a
// second `joinPlays` puts it back.
//
// Real binary, real endpoints. The two find each other through a ticket
// (direct addresses, no lookup), so no external service is needed — an
// offline host just eats each sidecar's bounded relay wait (~8 s). Neither
// is given a seed, so neither ever meets the public network.

mod common;

use std::time::{Duration, Instant};

use common::{is_event, is_play, is_plays_neighbor, Sidecar, DELIVERY_TIMEOUT, MESH_TIMEOUT, RPC_TIMEOUT};
use serde_json::json;

#[test]
fn plays_cross_the_topic_and_stop_after_leaving() {
    let mut a = Sidecar::spawn("a");
    let mut b = Sidecar::spawn("b");
    let (id_a, id_b, ticket_a) = (a.endpoint_id.clone(), b.endpoint_id.clone(), a.ticket.clone());

    // Off the topic, a play is answered but goes nowhere, and there is
    // nothing to leave.
    let early = a.ok(json!({ "cmd": "play", "payload": { "id": "too-early" } }));
    assert_eq!(early["broadcast"], json!(false));
    assert_eq!(early["reason"], json!("not-joined"));
    assert_eq!(b.ok(json!({ "cmd": "leavePlays" }))["left"], json!(false));
    // A payload that is not an object is the caller's bug: an error.
    let bad = a.rpc(json!({ "cmd": "play", "payload": [1, 2, 3] }));
    assert_eq!(bad["ok"], json!(false), "{bad}");

    // A is the first node on the topic; B joins through A's ticket.
    assert_eq!(a.ok(json!({ "cmd": "joinPlays", "bootstrap": [] }))["bootstrapPeers"], json!(0));
    assert_eq!(b.ok(json!({ "cmd": "joinPlays", "bootstrap": [ticket_a] }))["bootstrapPeers"], json!(1));
    a.wait_for("B as a plays neighbor", MESH_TIMEOUT, |v| is_plays_neighbor(v, true, &id_b));
    b.wait_for("A as a plays neighbor", MESH_TIMEOUT, |v| is_plays_neighbor(v, true, &id_a));

    // A publishes. B's parent gets the payload exactly as A's parent wrote
    // it: the signing separator, quotes, a backslash, another script, a
    // U+2028 (which must not split the stdout line) and a field the sidecar
    // knows nothing about.
    let payload = json!({
        "id": "play-1",
        "title": "Blue in Green | take \"2\" \\ one\u{2028}two",
        "artist": "坂本龍一",
        "durationMs": 337_000,
        "extra": { "a field": ["the sidecar", "has never heard of"] },
    });
    let sent = a.ok(json!({ "cmd": "play", "payload": payload }));
    assert_eq!(sent["broadcast"], json!(true), "{sent}");
    assert_eq!(sent["neighbors"], json!(1), "{sent}");
    let got = b.wait_for("the play from A", DELIVERY_TIMEOUT, |v| is_play(v, "play-1"));
    assert_eq!(got["from"], json!(id_a));
    assert_eq!(got["payload"], payload);
    assert_eq!(got["ts"], sent["ts"], "the signed timestamp arrives as sent");
    a.expect_none("its own play back", Duration::from_secs(2), |v| is_event(v, "play"));

    // `status` keeps the two topics apart: both nodes are on the plays topic
    // and neither ever joined the catalog.
    let status = b.ok(json!({ "cmd": "status" }));
    assert_eq!(status["joined"], json!(false), "the catalog topic was never joined: {status}");
    assert_eq!(status["neighbors"], json!(0), "{status}");
    assert_eq!(status["plays"]["joined"], json!(true), "{status}");
    assert_eq!(status["plays"]["neighbors"], json!(1), "{status}");
    assert_eq!(status["plays"]["accepted"], json!(1), "{status}");
    assert!(status["plays"]["lastGossipAgeSecs"].is_u64(), "{status}");
    assert_eq!(a.ok(json!({ "cmd": "status" }))["plays"]["sent"], json!(1));

    // The other way round.
    b.ok(json!({ "cmd": "play", "payload": { "id": "play-2", "title": "So What" } }));
    let got = a.wait_for("the play from B", DELIVERY_TIMEOUT, |v| is_play(v, "play-2"));
    assert_eq!(got["from"], json!(id_b));

    // B leaves. Its parent is told the neighbor set is gone, A sees the
    // neighbor go, and what A publishes next reaches nobody.
    assert_eq!(b.ok(json!({ "cmd": "leavePlays" }))["left"], json!(true));
    b.wait_for("the neighbor reset", RPC_TIMEOUT, |v| is_event(v, "playsNeighbors") && v["reset"] == json!(true));
    a.wait_for("B going away", MESH_TIMEOUT, |v| is_plays_neighbor(v, false, &id_b));
    let status = b.ok(json!({ "cmd": "status" }));
    assert_eq!(status["plays"]["joined"], json!(false), "{status}");
    assert_eq!(status["plays"]["neighbors"], json!(0), "{status}");
    let sent = a.ok(json!({ "cmd": "play", "payload": { "id": "play-3" } }));
    assert_eq!(sent["broadcast"], json!(true), "{sent}");
    assert_eq!(sent["neighbors"], json!(0), "nobody is left to hear it: {sent}");
    b.expect_none("a play after leaving", Duration::from_secs(5), |v| is_event(v, "play"));

    // B comes back with no way in of its own, and A — on the topic all
    // along — is handed B as a new bootstrap peer. That is `joinPlays`
    // called AGAIN on a live membership: the path a server takes to re-join
    // a topic that has gone quiet. What B missed stays missed: gossip has no
    // history.
    b.ok(json!({ "cmd": "joinPlays", "bootstrap": [] }));
    assert_eq!(a.ok(json!({ "cmd": "joinPlays", "bootstrap": [b.ticket.clone()] }))["bootstrapPeers"], json!(1));
    a.wait_for("B as a plays neighbor again", MESH_TIMEOUT, |v| is_plays_neighbor(v, true, &id_b));
    b.wait_for("A as a plays neighbor again", MESH_TIMEOUT, |v| is_plays_neighbor(v, true, &id_a));
    a.ok(json!({ "cmd": "play", "payload": { "id": "play-4" } }));
    b.wait_for("a play after re-joining", DELIVERY_TIMEOUT, |v| is_play(v, "play-4"));
    assert!(!b.backlog.iter().any(|v| is_play(v, "play-3")), "play-3 was sent while B was away");

    // A server cannot flood the topic through its own sidecar. Past the
    // send budget (a burst of 10; one refill may land mid-loop) `play`
    // answers rate-limited and nothing goes out.
    let mut went_out = Vec::new();
    for i in 0..15 {
        let id = format!("burst-{i}");
        let res = a.ok(json!({ "cmd": "play", "payload": { "id": id } }));
        if res["broadcast"] == json!(true) {
            went_out.push(id);
        } else {
            assert_eq!(res["reason"], json!("rate-limited"), "{res}");
        }
    }
    assert!((1..=11).contains(&went_out.len()), "{} of 15 went out", went_out.len());
    for id in &went_out {
        b.wait_for("a play from inside the budget", DELIVERY_TIMEOUT, |v| is_play(v, id));
    }
    b.expect_none("a play that was held back", Duration::from_secs(2), |v| is_event(v, "play"));
    // play-1, play-3, play-4 and the ones that went out just now.
    assert_eq!(a.ok(json!({ "cmd": "status" }))["plays"]["sent"], json!(3 + went_out.len()));

    // Leaving and joining again at once. The sidecar holds such a join back
    // for a few seconds — the neighbor has to see the Disconnect before the
    // new Join, or it would take B in and then throw it out — and the topic
    // works afterwards.
    assert_eq!(b.ok(json!({ "cmd": "leavePlays" }))["left"], json!(true));
    let asked = Instant::now();
    b.ok(json!({ "cmd": "joinPlays", "bootstrap": [a.ticket.clone()] }));
    let held = asked.elapsed();
    assert!(held >= Duration::from_secs(4), "a join straight after a leave is held back; this one took {held:?}");
    a.wait_for("B back after the quick re-join", MESH_TIMEOUT, |v| is_plays_neighbor(v, true, &id_b));
    b.wait_for("A back after the quick re-join", MESH_TIMEOUT, |v| is_plays_neighbor(v, true, &id_a));
    // A's send budget was just emptied above: ask until a token is back.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let res = a.ok(json!({ "cmd": "play", "payload": { "id": "after-quick-rejoin" } }));
        if res["broadcast"] == json!(true) {
            break;
        }
        assert!(Instant::now() < deadline, "A's send budget never refilled: {res}");
        std::thread::sleep(Duration::from_millis(500));
    }
    b.wait_for("a play after the quick re-join", DELIVERY_TIMEOUT, |v| is_play(v, "after-quick-rejoin"));

    // The compatibility contract: a command this build does not know still
    // gets an answer, which is how a server probes for `joinPlays` itself.
    let unknown = a.rpc(json!({ "cmd": "noSuchCommand" }));
    assert_eq!(unknown["ok"], json!(false));
    assert!(unknown["error"].as_str().unwrap_or("").contains("unknown command"), "{unknown}");

    a.shut_down();
    b.shut_down();
}
