//! Scripted usability tests: drive the real UI through its accessibility
//! tree (the same tree Windows UI Automation and screen readers see), the
//! way a user would: find controls by their visible label, click, type.
//!
//! `MULTIVPN_SNAPSHOTS=<dir>` additionally renders PNG screenshots of each
//! page in light and dark theme for visual review.

use eframe::egui::{self, accesskit::Role};
use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;
use multivpn_core::model::RuleKind;
use multivpn_core::{AppConfig, Profile};

use crate::app::{App, Page};
use crate::store::{temp_store, ThemeChoice};

fn app_with(tag: &str, profiles: Vec<Profile>) -> App {
    let store = temp_store(tag);
    if !profiles.is_empty() {
        store.save_config(&AppConfig { profiles, ..Default::default() }).unwrap();
    }
    App::new(store, false)
}

fn harness(app: App) -> Harness<'static, App> {
    let mut h = Harness::builder().with_size(egui::vec2(1100.0, 760.0)).build_state(|ctx, app: &mut App| app.ui(ctx), app);
    h.run_ok();
    h
}

/// Click the interactive control with exactly this label (not plain text).
fn click(h: &mut Harness<'_, App>, label: &str) {
    let l = label.to_string();
    h.get_by(move |n| n.label().as_deref() == Some(l.as_str()) && n.role() != Role::Label).click();
    h.run_ok();
}

/// Click an editor tab; its label may carry a problem count, e.g. "Routing rules (1)".
fn tab(h: &mut Harness<'_, App>, name: &str) {
    let l = name.to_string();
    h.get_by(move |n| n.label().is_some_and(|x| x == l || x.starts_with(&format!("{l} ("))) && n.role() != Role::Label).click();
    h.run_ok();
}

fn type_into(h: &mut Harness<'_, App>, field: &str, text: &str) {
    let node = h.get_by_label(field);
    node.focus();
    node.type_text(text);
    h.run_ok();
}

fn visible(h: &Harness<'_, App>, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

fn is_disabled(h: &Harness<'_, App>, label: &str) -> bool {
    let l = label.to_string();
    h.get_by(move |n| n.label().as_deref() == Some(l.as_str()) && n.role() != Role::Label).is_disabled()
}

fn office() -> Profile {
    let mut p = Profile::new("office", "Office VPN", "vpn.example.com")
        .with_rule(RuleKind::Domain, "abc.example.com")
        .with_rule(RuleKind::Wildcard, "*.example.com")
        .with_rule(RuleKind::Cidr, "10.210.0.0/24");
    p.username = Some("alice".into());
    p
}

fn client() -> Profile {
    let mut p = Profile::new("client", "Client VPN", "vpn.example2.com")
        .with_rule(RuleKind::Wildcard, "*.example2.com")
        .with_rule(RuleKind::Cidr, "10.220.0.0/24");
    p.username = Some("bob".into());
    p
}

#[test]
fn first_run_shows_guidance_and_disables_connect() {
    let mut h = harness(app_with("first", vec![]));
    assert!(visible(&h, "No VPN profiles yet"));
    assert!(is_disabled(&h, "Connect all"), "nothing to connect yet");
    assert!(visible(&h, "Connections are unavailable"), "user is told why");
    click(&mut h, "Add profile");
    assert_eq!(h.state().page, Page::Profiles);
    assert!(h.state().editor.is_some());
}

#[test]
fn create_profile_with_rules_end_to_end() {
    let mut h = harness(app_with("create", vec![]));
    click(&mut h, "VPN profiles");
    click(&mut h, "➕ Add profile");
    type_into(&mut h, "Name", "Office VPN");
    type_into(&mut h, "Server", "vpn.example.com");
    assert!(visible(&h, "office-vpn"), "ID is derived from the name");
    assert!(visible(&h, "MultiVPN-office-vpn"), "adapter name is shown");

    tab(&mut h, "Routing rules");
    type_into(&mut h, "Rule value", "10.210.0.0/24");
    click(&mut h, "Add rule");
    assert_eq!(h.state().editor.as_ref().unwrap().draft.rules.len(), 1);

    click(&mut h, "Save");
    let st = h.state();
    let p = st.cfg.profile("office-vpn").expect("saved");
    assert_eq!(p.rules[0].value, "10.210.0.0/24");
    let on_disk = st.store.load_config().0;
    assert_eq!(on_disk.profiles.len(), 1, "persisted");
    assert!(st.toasts.iter().any(|t| t.text.contains("Saved")));
}

#[test]
fn invalid_input_blocks_save_with_explanation() {
    let mut h = harness(app_with("invalid", vec![]));
    click(&mut h, "VPN profiles");
    click(&mut h, "➕ Add profile");
    type_into(&mut h, "Name", "Bad");
    type_into(&mut h, "Server", "vpn.example.com;calc");
    click(&mut h, "Save");
    assert!(h.state().cfg.profiles.is_empty(), "nothing saved");
    assert!(visible(&h, "Fix 1 problem(s) before saving"));
    assert!(visible(&h, "server must be a hostname"));
}

#[test]
fn bad_rule_is_explained_and_not_added() {
    let mut h = harness(app_with("badrule", vec![]));
    click(&mut h, "VPN profiles");
    click(&mut h, "➕ Add profile");
    tab(&mut h, "Routing rules");
    type_into(&mut h, "Rule value", "10.20.5.10/16");
    click(&mut h, "Add rule");
    assert!(h.state().editor.as_ref().unwrap().draft.rules.is_empty());
    assert!(visible(&h, "did you mean '10.20.0.0/16'"));
}

#[test]
fn hostname_typed_as_dns_server_can_become_a_rule() {
    let mut h = harness(app_with("dnsname", vec![]));
    click(&mut h, "VPN profiles");
    click(&mut h, "➕ Add profile");
    tab(&mut h, "DNS");
    type_into(&mut h, "DNS servers (optional)", "gitlab.example.io");
    assert!(visible(&h, "'gitlab.example.io' is not an IP address"));
    click(&mut h, "Route \"gitlab.example.io\" through this VPN instead");
    let ed = h.state().editor.as_ref().unwrap();
    assert_eq!(ed.draft.rules, vec![multivpn_core::Rule::new(RuleKind::Domain, "gitlab.example.io")]);
    assert!(ed.dns_text.is_empty() && ed.dns_error.is_none(), "the name left the DNS field");
    assert_eq!(ed.tab, crate::pages::profiles::EditorTab::Rules);
}

#[test]
fn rule_type_is_detected_and_several_values_can_be_pasted() {
    let mut h = harness(app_with("paste", vec![]));
    click(&mut h, "VPN profiles");
    click(&mut h, "➕ Add profile");
    tab(&mut h, "Routing rules");
    type_into(&mut h, "Rule value", "https://git.example.com/group/repo, *.corp.example.com 10.20.0.0/16 10.20.5.10");
    click(&mut h, "Add rule");
    let rules = &h.state().editor.as_ref().unwrap().draft.rules;
    let got: Vec<(RuleKind, &str)> = rules.iter().map(|r| (r.kind.clone(), r.value.as_str())).collect();
    assert_eq!(
        got,
        [
            (RuleKind::Domain, "git.example.com"),
            (RuleKind::Wildcard, "*.corp.example.com"),
            (RuleKind::Cidr, "10.20.0.0/16"),
            (RuleKind::Ip, "10.20.5.10"),
        ]
    );
}

#[test]
fn oc_gui_import_brings_the_saved_password_by_default() {
    let raw = crate::import::RawOcGuiProfile {
        name: "ui import test".into(),
        server: Some("vpn.import-test.example".into()),
        username: Some("carol".into()),
        // OpenConnect-GUI's unencrypted fallback format; DPAPI is covered in import.rs.
        password_blob: Some("@ByteArray(s3cret-for-test)".into()),
        ..Default::default()
    };
    let c = crate::import::convert(&raw, &[]).unwrap();
    let mut app = app_with("ocimport", vec![]);
    app.page = Page::Profiles;
    app.dialog = Some(crate::pages::import_dialog(vec![(c, true)]));
    let mut h = harness(app);
    assert!(visible(&h, "password saved"));
    click(&mut h, "Import 1 profile(s) and passwords");
    let st = h.state();
    let p = st.cfg.profile("ui-import-test").expect("imported");
    let target = p.credential_ref.clone().expect("password stored");
    let (user, pw) = crate::creds::load(&target).expect("in Credential Manager");
    crate::creds::delete(&target);
    assert_eq!((user.as_str(), pw.expose()), ("carol", "s3cret-for-test"));
}

const OVPN: &str = "client\ndev tun\nproto udp\nremote vpn.ovpn-test.example 22940\nsetenv opt block-outside-dns\n<ca>\nAAA\n</ca>\n<cert>\nBBB\n</cert>\n<key>\nCCC\n</key>\n";

#[test]
fn openvpn_profiles_import_and_show_their_own_settings() {
    let c = crate::ovpn_import::candidate("OpenVPN Connect", "Work OpenVPN", OVPN, &[]).unwrap();
    let mut app = app_with("ovpnimport", vec![office()]);
    app.page = Page::Profiles;
    app.dialog = Some(crate::pages::Dialog::ImportOpenvpn { items: vec![(c, true)], problems: vec![] });
    let mut h = harness(app);
    assert!(visible(&h, "vpn.ovpn-test.example:22940 (udp), certificate sign-in"));
    click(&mut h, "Import 1 profile(s)");
    let p = h.state().cfg.profile("work-openvpn").cloned().expect("imported");
    assert!(p.protocol.is_openvpn());
    assert!(p.openvpn_config.is_some());

    click(&mut h, "⚪ Work OpenVPN");
    assert!(visible(&h, "vpn.ovpn-test.example:22940 (udp), certificate sign-in"), "General shows the .ovpn summary");
    assert!(h.query_by_label("Server").is_none(), "the server comes from the file");
    tab(&mut h, "Authentication");
    assert!(visible(&h, "No password is needed"));
    tab(&mut h, "Advanced");
    assert!(visible(&h, "OpenVPN (imported .ovpn profile)"));
    assert!(!visible(&h, "Use DTLS"));
    // Rules work the same as for any profile.
    tab(&mut h, "Routing rules");
    type_into(&mut h, "Rule value", "10.99.0.0/16");
    click(&mut h, "Add rule");
    click(&mut h, "Save");
    let saved = h.state().cfg.profile("work-openvpn").cloned().unwrap();
    assert_eq!(saved.rules.len(), 1);
    assert_eq!(saved.openvpn_config, p.openvpn_config, "saving keeps the configuration");
}

#[test]
fn conflicts_are_visible_before_connecting() {
    let mut a = office();
    a.rules = vec![multivpn_core::Rule::new(RuleKind::Cidr, "10.50.0.0/16")];
    let mut b = client();
    b.rules = vec![multivpn_core::Rule::new(RuleKind::Cidr, "10.50.0.0/16")];
    let mut h = harness(app_with("conflict", vec![a, b]));
    assert!(visible(&h, "1 conflict(s) block routes"), "dashboard flags it");
    click(&mut h, "Routing  ⚠ 1");
    assert!(visible(&h, "[Blocked]"));
    assert!(visible(&h, "Windows cannot route one address through two tunnels"));
}

#[test]
fn destination_tester_predicts_without_network() {
    let mut h = harness(app_with("tester", vec![office(), client()]));
    click(&mut h, "Destination tester");
    type_into(&mut h, "Hostname or IP", "abc.example.com");
    click(&mut h, "Test");
    assert!(visible(&h, "VPN: Office VPN"));
    assert!(visible(&h, "Matched rule: abc.example.com"));

    h.state_mut().tester.input = "not a host!".into();
    h.run_ok();
    click(&mut h, "Test");
    assert!(visible(&h, "Enter a hostname"), "invalid input explained");
}

#[test]
fn delete_needs_confirmation() {
    let mut h = harness(app_with("delete", vec![office()]));
    click(&mut h, "VPN profiles");
    click(&mut h, "⚪ Office VPN");
    click(&mut h, "Delete…");
    assert!(visible(&h, "This cannot be undone"));
    assert_eq!(h.state().cfg.profiles.len(), 1, "not deleted yet");
    h.get_by_role_and_label(Role::Button, "Delete profile").click();
    h.run_ok();
    assert!(h.state().cfg.profiles.is_empty());
}

#[test]
fn unsaved_changes_are_not_lost_silently() {
    let mut h = harness(app_with("dirty", vec![office()]));
    click(&mut h, "VPN profiles");
    click(&mut h, "⚪ Office VPN");
    type_into(&mut h, "Name", " 2");
    assert!(visible(&h, "● unsaved"));
    click(&mut h, "Dashboard");
    assert!(visible(&h, "This profile has changes that are not saved"));
    click(&mut h, "Keep editing");
    assert_eq!(h.state().page, Page::Profiles);
    assert_eq!(h.state().editor.as_ref().unwrap().draft.name, "Office VPN 2");
    click(&mut h, "Dashboard");
    click(&mut h, "Discard changes");
    assert_eq!(h.state().page, Page::Dashboard);
    assert_eq!(h.state().cfg.profile("office").unwrap().name, "Office VPN");
}

#[test]
fn connect_controls_disabled_without_service() {
    let h = harness(app_with("svc", vec![office()]));
    assert!(is_disabled(&h, "Connect"));
    assert!(is_disabled(&h, "Connect all"));
    assert!(visible(&h, "background service is not running"));
}

#[test]
fn export_excludes_credentials() {
    let mut p = office();
    p.credential_ref = Some("MultiVPN/office".into());
    let mut h = harness(app_with("export", vec![p]));
    click(&mut h, "VPN profiles");
    click(&mut h, "⚪ Office VPN");
    click(&mut h, "Export…");
    let path = h.state().store.dir().join("multivpn-office.json");
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.contains("vpn.example.com"));
    assert!(!text.contains("credentialRef"));
}

#[test]
fn every_page_renders_in_both_themes() {
    for theme in [ThemeChoice::Light, ThemeChoice::Dark] {
        let mut app = app_with(&format!("theme-{theme:?}"), vec![office(), client()]);
        app.settings.theme = theme;
        let mut h = harness(app);
        for page in Page::ALL {
            h.state_mut().navigate(page);
            h.run_ok();
            assert_eq!(h.state().page, page);
        }
    }
}

/// Renders screenshots for visual review. Needs a GPU adapter, so it only runs
/// when MULTIVPN_SNAPSHOTS is set.
#[test]
fn snapshots_for_review() {
    let Ok(dir) = std::env::var("MULTIVPN_SNAPSHOTS") else { return };
    let dir = std::path::PathBuf::from(dir);
    std::fs::create_dir_all(&dir).unwrap();
    for theme in [ThemeChoice::Light, ThemeChoice::Dark] {
        let mut app = app_with(&format!("snap-{theme:?}"), vec![office(), client()]);
        app.settings.theme = theme;
        let mut h = Harness::builder().with_size(egui::vec2(1100.0, 720.0)).wgpu().build_state(|ctx, app: &mut App| app.ui(ctx), app);
        h.run_ok();
        let shot = |h: &mut Harness<'_, App>, name: &str| {
            h.run_ok();
            h.render().unwrap().save(dir.join(format!("{name}-{theme:?}.png").to_lowercase())).unwrap();
        };
        shot(&mut h, "1-dashboard");
        click(&mut h, "VPN profiles");
        click(&mut h, "⚪ Office VPN");
        shot(&mut h, "2-profile-general");
        tab(&mut h, "Routing rules");
        shot(&mut h, "3-profile-rules");
        tab(&mut h, "Advanced");
        shot(&mut h, "4-profile-advanced");
        click(&mut h, "Routing");
        shot(&mut h, "5-routing");
        click(&mut h, "Destination tester");
        type_into(&mut h, "Hostname or IP", "abc.example.com");
        click(&mut h, "Test");
        shot(&mut h, "6-tester");
        click(&mut h, "Settings");
        shot(&mut h, "7-settings");
    }
}
