//! Render and SQLite persistence tests for the `Engines` tab.

use ratatui::backend::TestBackend;
use ratatui::Terminal;
use throbber_widgets_tui::ThrobberState;
use zero_engines::EngineId;

use zeronet_tui::caps::{ColorDepth, TerminalCaps};
use zeronet_tui::daemon::DaemonStats;
use zeronet_tui::db::{AppSettings, Database};
use zeronet_tui::effects::VisualEffects;
use zeronet_tui::engines::{EnginesState, EnginesView};
use zeronet_tui::interaction::InteractionEngine;
use zeronet_tui::modal::ModalState;
use zeronet_tui::theme::Theme;
use zeronet_tui::toast::ToastManager;
use zeronet_tui::ui::{ActiveTab, UiRenderer};

fn render_engines_frame(tab: ActiveTab, engines: &EnginesState, width: u16, height: u16) -> String {
    let caps = TerminalCaps {
        depth: ColorDepth::TrueColor,
        animations: false,
        remote: false,
    };
    let theme = Theme::from_caps(&caps);
    let mut interaction = InteractionEngine::new();
    let mut effects = VisualEffects::with_caps(caps.depth, caps.animations);
    let mut toasts = ToastManager::new();
    let mut throbber = ThrobberState::default();
    let settings = AppSettings::default();
    let stats = DaemonStats::default();
    let servers = zeronet_tui::servers::ServersState::default();
    let marked = std::collections::HashSet::new();
    let modal = ModalState::None;

    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal
        .draw(|frame| {
            let mut renderer = UiRenderer {
                theme: &theme,
                caps: &caps,
                interaction: &mut interaction,
                effects: &mut effects,
                settings: &settings,
                stats: &stats,
                active_tab: tab,
                engines,
                servers: &servers,
                configs: &[],
                subscriptions: &[],
                selected_config_idx: 0,
                node_scroll: 0,
                marked: &marked,
                filter: "",
                filter_focused: false,
                advanced_open: false,
                filter_select_all: false,
                inline_rename: None,
                system_proxy: zeronet_tui::sysproxy::SystemProxyMode::Unmanaged,
                modal_anim: Default::default(),
                settings_scroll: zeronet_tui::scroll::ScrollState::new(),
                help_scroll: zeronet_tui::scroll::ScrollState::new(),
                selection_tick: 0,
                context_menu: None,
                drag: None,
                latency_history: &[],
                is_elevated: false,
                elevation_prompt: None,
                modal_state: &modal,
                image_view: None,
                throbber_state: &mut throbber,
                scanner_tested: 0,
                scanner_healthy: 0,
                scanner_speed: 0.0,
                is_scanning: false,
                scanner_results: &[],
                toasts: &mut toasts,
                usage: Default::default(),
                perf: None,
                session: None,
                speed_history: (&[], &[]),
                update_status: &zeronet_tui::update::Status::Idle,
                finder_status: None,
            };
            renderer.render(frame);
        })
        .unwrap();

    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn engines_list_auto_detail_firewall_tools_and_dashboard_render() {
    let mut st = EnginesState::default();

    // Dashboard shows active engine label cleanly.
    let dash = render_engines_frame(ActiveTab::Dashboard, &st, 120, 40);
    assert!(dash.contains("Engine: Auto"));
    assert!(dash.contains("Engines"));

    // List view renders Auto card, category chips, 25-row catalog, and Smart & Tools bar.
    let list = render_engines_frame(ActiveTab::Engines, &st, 120, 42);
    assert!(list.contains("AUTO · RECOMMENDED"));
    assert!(list.contains("V2 Multi"));
    assert!(list.contains("Zray"));
    assert!(list.contains("MASQUE Edge"));
    assert!(list.contains("Smart & Tools:"));
    assert!(list.contains("Game DNS"));
    assert!(list.contains("25 manual catalog"));

    // Auto Settings view renders 6 smart toggles and 30-engine order list.
    st.view = EnginesView::AutoSettings;
    let auto_view = render_engines_frame(ActiveTab::Engines, &st, 120, 42);
    assert!(auto_view.contains("Auto Order & Smart Options"));
    assert!(auto_view.contains("Smart Auto: engine race"));
    assert!(auto_view.contains("Engine memory per network"));

    // Detail view for BridgeAdapter shows honest external account note.
    st.view = EnginesView::Detail;
    st.detail_engine = EngineId::Geph;
    let detail = render_engines_frame(ActiveTab::Engines, &st, 120, 42);
    assert!(detail.contains("Engine Detail · Geph"));
    assert!(detail.contains("Bridge adapter"));

    // Manual Firewall editor renders carriers and fields.
    st.open_firewall_for(EngineId::MasqueEdge);
    let fw = render_engines_frame(ActiveTab::Engines, &st, 120, 42);
    assert!(fw.contains("Manual Firewall · WARP MASQUE"));
    assert!(fw.contains("SNI / Front domain"));
    assert!(fw.contains("IRANCELL"));

    // Tools view renders Game DNS port 10853 and resolver catalog.
    st.view = EnginesView::Tools;
    let tools = render_engines_frame(ActiveTab::Engines, &st, 120, 42);
    assert!(tools.contains("127.0.0.1:10853"));
    assert!(tools.contains("Built-in Game DNS resolvers:"));
}

#[test]
fn engines_config_json_persists_in_sqlite_settings() {
    let dir = std::env::temp_dir().join(format!(
        "zeronet-engines-db-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("zeronet.db");

    let db = Database::open(&db_path).unwrap();
    let mut settings = db.load_settings();
    assert!(settings.engines_config_json.is_empty());

    let mut st = EnginesState::default();
    st.bundle.selected_engine = EngineId::Direct;
    st.bundle.auto.enabled = false;
    st.bundle.direct_preset = "s09".into();
    st.bundle.chains.direct_tor = true;
    settings.engines_config_json = st.to_json();
    db.save_settings(&settings).unwrap();

    let reloaded = db.load_settings();
    let restored = EnginesState::from_json(&reloaded.engines_config_json);
    assert_eq!(restored.bundle.selected_engine, EngineId::Direct);
    assert_eq!(restored.bundle.direct_preset, "s09");
    assert!(restored.bundle.chains.direct_tor);

    let _ = std::fs::remove_dir_all(&dir);
}
