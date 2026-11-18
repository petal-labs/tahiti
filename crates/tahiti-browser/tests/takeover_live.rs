//! Real Chromium: a human operator takes over the agent's live session,
//! completes the form, and hands control back. Set `TAHITI_CHROMIUM` (and
//! `TAHITI_REQUIRE_CHROMIUM=1` in CI).

mod support;

use std::sync::Arc;

use rustls::RootCertStore;
use serde_json::json;
use tahiti_browser::{BrowserErrorCode, BrowserRequest, BrowserResponse};
use tahiti_driver::CancellationToken;
use tahiti_egress::ProxyOptions;
use tokio::runtime::Runtime;

use support::{Live, LocalConnector, Site, chromium, denied, find, local_site_policy};

#[test]
fn real_chromium_takeover_pauses_the_agent_and_hands_back_fresh_state() {
    let Some(executable) = chromium() else {
        return;
    };
    let runtime = Runtime::new().expect("runtime");
    let site = runtime.block_on(Site::start());
    let mut roots = RootCertStore::empty();
    roots.add(site.root.clone()).expect("root");
    let live = Live::start(
        &runtime,
        executable,
        local_site_policy(),
        ProxyOptions::new(Arc::new(LocalConnector(site.address)), roots),
    );
    live.navigate("https://forms.example.com/form")
        .expect("agent opens the form");
    let agent_submit = live.element("button", "Submit order");

    let operator = Live::operator();
    let send = |request: serde_json::Value| {
        live.broker.handle(
            &operator,
            &BrowserRequest::from_json(request.to_string().as_bytes()).expect("typed request"),
            &CancellationToken::new(),
        )
    };
    let BrowserResponse::ControlTaken {
        control_id,
        snapshot,
        ..
    } = send(json!({"operation": "take_control", "session_id": live.session().as_str()}))
        .expect("operator takes control")
    else {
        panic!("control expected");
    };
    let name = find(snapshot.root(), "textbox", "Customer name")
        .and_then(tahiti_browser::SnapshotNode::element_id)
        .expect("fresh snapshot of the real page")
        .clone();
    let submit = find(snapshot.root(), "button", "Submit order")
        .and_then(tahiti_browser::SnapshotNode::element_id)
        .expect("submit")
        .clone();
    assert_ne!(submit, agent_submit);

    assert_eq!(
        denied(live.act("click", &agent_submit, json!({}))),
        BrowserErrorCode::ControlHeldByUser,
        "the agent is paused"
    );
    let user = |action: serde_json::Value| {
        send(json!({
            "operation": "user_action",
            "session_id": live.session().as_str(),
            "control_id": control_id.as_str(),
            "action": action,
        }))
    };
    user(json!({"kind": "type_text", "element_id": name.as_str(), "text": "Grace Hopper"}))
        .expect("operator types");
    let BrowserResponse::ActionCompleted { page, .. } =
        user(json!({"kind": "click", "element_id": submit.as_str()})).expect("operator submits")
    else {
        panic!("page expected");
    };
    assert_eq!(page.url(), "https://forms.example.com/submit");
    send(json!({
        "operation": "release_control",
        "session_id": live.session().as_str(),
        "control_id": control_id.as_str(),
    }))
    .expect("operator releases");

    assert_eq!(
        denied(live.act("click", &agent_submit, json!({}))),
        BrowserErrorCode::ElementExpired,
        "pre-takeover IDs never act again"
    );
    let resumed = live.snapshot();
    assert!(
        find(resumed.root(), "heading", "Order received").is_some(),
        "the agent re-observes the page the operator left"
    );
    let posted = site
        .hits()
        .into_iter()
        .find(|(_host, method, path, _body)| method == "POST" && path == "/submit")
        .expect("the operator's submission");
    assert!(posted.3.contains("customer=Grace+Hopper"));
}
