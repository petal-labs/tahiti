//! Real Chromium through the broker egress bridge and the real lease-bound
//! egress proxy. Set `TAHITI_CHROMIUM` (and `TAHITI_REQUIRE_CHROMIUM=1` in CI).
//!
//! The "public" site is a local HTTPS server reached the way the egress tests
//! reach one: a table resolver answers public addresses and the proxy's
//! upstream connector dials the local server in their place.
//! `TAHITI_PUBLIC_FORM_SITE=1` additionally runs a form on a real public site.

mod support;

use std::{sync::Arc, time::Duration};

use rustls::RootCertStore;
use serde_json::json;
use tahiti_browser::BrowserErrorCode;
use tahiti_egress::{AllowRule, EgressDecision, ProxyOptions, ResolvingPolicy, SystemResolver};
use tokio::runtime::Runtime;

use support::{Live, LocalConnector, Site, chromium, denied, local_site_policy};

#[test]
fn real_chromium_completes_a_public_form_through_the_egress_proxy() {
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

    let url = live
        .navigate("https://forms.example.com/form?ref=agent")
        .expect("navigate to the public form");
    assert_eq!(url, "https://forms.example.com/form");
    let name = live.element("textbox", "Customer name");
    live.act("type_text", &name, json!({"text": "Ada Lovelace"}))
        .expect("type name");
    let size_select = live.element("combobox", "Size");
    live.act("select_option", &size_select, json!({"option": "Large"}))
        .expect("select size");
    let cheese = live.element("checkbox", "Extra cheese");
    live.act("click", &cheese, json!({})).expect("tick box");
    let submit = live.element("button", "Submit order");
    let url = live.act("click", &submit, json!({})).expect("submit form");
    assert_eq!(url, "https://forms.example.com/submit");

    let submission = site
        .hits()
        .into_iter()
        .find(|(_host, method, path, _body)| method == "POST" && path == "/submit")
        .expect("form was posted");
    assert_eq!(submission.0, "forms.example.com");
    assert_eq!(submission.3, "customer=Ada+Lovelace&size=large&cheese=on");
    assert_eq!(
        denied(live.act("click", &submit, json!({}))),
        BrowserErrorCode::ElementExpired,
        "IDs from the form page do not survive the navigation"
    );
    assert!(
        live.egress_decisions().contains(&EgressDecision::Allowed),
        "traffic went through the egress proxy"
    );
}

#[test]
fn real_chromium_denies_cross_origin_private_disallowed_and_popup_escapes() {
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

    assert_eq!(
        denied(live.navigate("https://forms.example.com/redirect-cross")),
        BrowserErrorCode::NavigationDenied
    );
    assert_eq!(
        denied(live.navigate("https://forms.example.com/redirect-private")),
        BrowserErrorCode::NavigationDenied
    );
    assert_eq!(
        denied(live.navigate("https://unlisted.example.net/")),
        BrowserErrorCode::NavigationDenied
    );
    assert!(
        live.egress_decisions()
            .contains(&EgressDecision::DeniedByPolicy),
        "the egress proxy refused the unlisted destination"
    );

    live.navigate("https://forms.example.com/form")
        .expect("navigate to form");
    let other = live.element("link", "Other site");
    assert_eq!(
        denied(live.act("click", &other, json!({}))),
        BrowserErrorCode::NavigationDenied
    );

    live.navigate("https://forms.example.com/form")
        .expect("navigate back");
    for (role, name) in [("button", "Open window"), ("link", "New tab")] {
        let opener = live.element(role, name);
        assert_eq!(
            denied(live.act("click", &opener, json!({}))),
            BrowserErrorCode::PopupDenied,
            "{name} must not open a window"
        );
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(live.page_url(), "https://forms.example.com/form");
    }

    let hits = site.hits();
    for (host, _method, path, _body) in &hits {
        assert_ne!(host, "other.example.com", "cross-origin target was reached");
        assert_ne!(host, "internal.example.com", "private target was reached");
        assert!(
            !path.starts_with("/popup"),
            "popup escaped the session: {path}"
        );
    }
}

#[test]
fn real_public_site_form_through_system_egress() {
    if std::env::var("TAHITI_PUBLIC_FORM_SITE").as_deref() != Ok("1") {
        return;
    }
    let Some(executable) = chromium() else {
        return;
    };
    let runtime = Runtime::new().expect("runtime");
    let policy = ResolvingPolicy::new(
        vec![AllowRule::new("httpbin.org", &[443]).expect("rule")],
        Arc::new(SystemResolver),
    )
    .expect("policy");
    let live = Live::start(
        &runtime,
        executable,
        policy,
        ProxyOptions::system().expect("system roots"),
    );
    live.navigate("https://httpbin.org/forms/post")
        .expect("open public form");
    let name = live.element("textbox", "Customer name:");
    live.act("type_text", &name, json!({"text": "Ada Lovelace"}))
        .expect("type");
    let submit = live.element("button", "Submit order");
    let url = live.act("click", &submit, json!({})).expect("submit");
    assert_eq!(url, "https://httpbin.org/post");
}
