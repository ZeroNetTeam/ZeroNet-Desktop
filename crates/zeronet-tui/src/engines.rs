//! State, navigation, configuration editing, and key handling for the
//! `Engines` tab.
//!
//! Mirrors the canonical 30-engine catalog in `zero-engines` (`Auto` + 25
//! visible manual rows + 5 folded chain/variant engines), validates manual
//! firewall overrides through `zero_config::firewall`, and persists state as
//! backward-compatible JSON via `EngineBundleConfig`.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use zero_config::firewall::{CarrierPreset, FirewallEngine, FirewallOverride};
use zero_engines::gamedns::{builtin_resolvers, DEFAULT_GAME_DNS_PORT};
use zero_engines::{
    resolve_effective_engine, ChainOptions, EngineBundleConfig, EngineCategory, EngineId,
    SupportTier,
};

const SHAPING_PRESETS: [&str; 13] = [
    "auto", "s01", "s02", "s03", "s04", "s05", "s06", "s07", "s08", "s09", "s10", "s11", "s12",
];
const OUTLINE_PREFIXES: [&str; 5] = ["none", "tls_hello", "post", "get", "ssh"];
const OPERA_REGIONS: [&str; 3] = ["EU", "AS", "AM"];
const FLUXCORE_MODES: [&str; 4] = ["auto", "wg", "awg", "wg_tls"];
const V2_FRAGMENTS: [&str; 4] = ["off", "tcp", "record", "both"];
const V2_MUXES: [&str; 4] = ["off", "smux", "yamux", "h2mux"];
const WARP_TRANSPORTS: [&str; 4] = ["auto", "masque", "gool", "wireguard"];
const MASQUE_MODES: [&str; 5] = ["auto", "plain", "fragment", "record_fragment", "clean_ip"];
const CF_MODES: [&str; 2] = ["vless", "warp"];

/// Category filter chips displayed above the manual engine list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EngineFilterCategory {
    All,
    Builtin,
    Config,
    Stealth,
    Relay,
    Pool,
}

impl EngineFilterCategory {
    pub const ALL: [Self; 6] = [
        Self::All,
        Self::Builtin,
        Self::Config,
        Self::Stealth,
        Self::Relay,
        Self::Pool,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Builtin => "Built-in",
            Self::Config => "Config",
            Self::Stealth => "Stealth",
            Self::Relay => "Relay",
            Self::Pool => "Pool",
        }
    }

    pub fn matches(self, category: EngineCategory) -> bool {
        match self {
            Self::All => true,
            Self::Builtin => category == EngineCategory::Builtin,
            Self::Config => category == EngineCategory::Config,
            Self::Stealth => category == EngineCategory::Stealth,
            Self::Relay => category == EngineCategory::Relay,
            Self::Pool => category == EngineCategory::Pool,
        }
    }

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|c| *c == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let idx = Self::ALL.iter().position(|c| *c == self).unwrap_or(0);
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

/// Active screen/panel inside the `Engines` tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnginesView {
    List,
    AutoSettings,
    Detail,
    Firewall,
    Tools,
}

/// Editable fields in the Manual Firewall editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallField {
    Sni,
    Host,
    Port,
    Resolver,
}

impl FirewallField {
    pub const ALL: [Self; 4] = [Self::Sni, Self::Host, Self::Port, Self::Resolver];

    pub fn label(self) -> &'static str {
        match self {
            Self::Sni => "SNI / Front domain",
            Self::Host => "Endpoint host",
            Self::Port => "Endpoint port",
            Self::Resolver => "DNS resolver",
        }
    }
}

/// Editor buffer for one `(FirewallEngine, CarrierPreset)` override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallEditorState {
    pub engine: FirewallEngine,
    pub carrier: CarrierPreset,
    pub field_idx: usize,
    pub editing: Option<FirewallField>,
    pub sni: String,
    pub host: String,
    pub port: String,
    pub resolver: String,
    pub status: Option<String>,
    pub is_error: bool,
}

impl FirewallEditorState {
    pub fn open(
        engine: FirewallEngine,
        carrier: CarrierPreset,
        bundle: &EngineBundleConfig,
    ) -> Self {
        let existing = bundle.firewall.get(engine, carrier);
        Self {
            engine,
            carrier,
            field_idx: 0,
            editing: None,
            sni: existing.and_then(|o| o.sni.clone()).unwrap_or_default(),
            host: existing.and_then(|o| o.host.clone()).unwrap_or_default(),
            port: existing
                .and_then(|o| o.port.map(|p| p.to_string()))
                .unwrap_or_default(),
            resolver: existing
                .and_then(|o| o.resolver.clone())
                .unwrap_or_default(),
            status: None,
            is_error: false,
        }
    }

    pub fn reload(&mut self, bundle: &EngineBundleConfig) {
        let existing = bundle.firewall.get(self.engine, self.carrier);
        self.sni = existing.and_then(|o| o.sni.clone()).unwrap_or_default();
        self.host = existing.and_then(|o| o.host.clone()).unwrap_or_default();
        self.port = existing
            .and_then(|o| o.port.map(|p| p.to_string()))
            .unwrap_or_default();
        self.resolver = existing
            .and_then(|o| o.resolver.clone())
            .unwrap_or_default();
        self.editing = None;
        self.status = None;
        self.is_error = false;
    }

    pub fn field_value(&self, field: FirewallField) -> &str {
        match field {
            FirewallField::Sni => &self.sni,
            FirewallField::Host => &self.host,
            FirewallField::Port => &self.port,
            FirewallField::Resolver => &self.resolver,
        }
    }

    pub fn field_value_mut(&mut self, field: FirewallField) -> &mut String {
        match field {
            FirewallField::Sni => &mut self.sni,
            FirewallField::Host => &mut self.host,
            FirewallField::Port => &mut self.port,
            FirewallField::Resolver => &mut self.resolver,
        }
    }

    pub fn to_override(&self) -> Result<FirewallOverride, String> {
        let opt = |s: &str| {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        };
        let port = match self.port.trim() {
            "" => None,
            raw => Some(
                raw.parse::<u16>()
                    .map_err(|_| format!("invalid port '{raw}' (expected 1..=65535)"))?,
            ),
        };
        Ok(FirewallOverride {
            sni: opt(&self.sni),
            host: opt(&self.host),
            port,
            resolver: opt(&self.resolver),
        })
    }
}

/// Side effects requested by [`EnginesState::on_key`] or clicks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEffect {
    Persist,
    Toast(String),
    OpenIpScanner,
}

/// Interactive state for the `Engines` tab.
#[derive(Debug, Clone)]
pub struct EnginesState {
    pub bundle: EngineBundleConfig,
    pub view: EnginesView,
    pub category: EngineFilterCategory,
    pub selected_row: usize,
    pub list_scroll: usize,
    /// `0` = master Auto toggle, `1..=6` = smart toggles, `7..=36` = 30 concrete engines.
    pub auto_cursor: usize,
    pub auto_scroll: usize,
    pub detail_engine: EngineId,
    pub detail_cursor: usize,
    pub firewall_editor: Option<FirewallEditorState>,
    pub tools_cursor: usize,
}

impl Default for EnginesState {
    fn default() -> Self {
        Self {
            bundle: EngineBundleConfig::default(),
            view: EnginesView::List,
            category: EngineFilterCategory::All,
            selected_row: 0,
            list_scroll: 0,
            auto_cursor: 0,
            auto_scroll: 0,
            detail_engine: EngineId::V2Multi,
            detail_cursor: 0,
            firewall_editor: None,
            tools_cursor: 0,
        }
    }
}

impl EnginesState {
    /// Restore from saved JSON, falling back cleanly on empty or malformed data.
    pub fn from_json(raw: &str) -> Self {
        let trimmed = raw.trim();
        let bundle = if trimmed.is_empty() {
            EngineBundleConfig::default()
        } else {
            EngineBundleConfig::from_json(trimmed).unwrap_or_default()
        };
        Self {
            bundle,
            ..Self::default()
        }
    }

    pub fn to_json(&self) -> String {
        self.bundle.to_json().unwrap_or_default()
    }

    /// Concise active/selected engine name for the Dashboard hero card.
    pub fn active_label(&self) -> String {
        if self.bundle.selected_engine == EngineId::Auto || self.bundle.auto.enabled {
            let head = self
                .bundle
                .auto
                .order
                .iter()
                .copied()
                .find(|id| self.bundle.auto.included.contains(id))
                .map(|id| id.meta().title);
            match head {
                Some(first) => format!("Auto ({first}…)"),
                None => "Auto".into(),
            }
        } else {
            let eff = resolve_effective_engine(self.bundle.selected_engine, &self.bundle.chains);
            eff.meta().title.to_string()
        }
    }

    /// Ordered preview of included Auto engines (`V2 Multi → Zray → …`).
    pub fn auto_chain_preview(&self, max_items: usize) -> String {
        let names: Vec<&'static str> = self
            .bundle
            .auto
            .order
            .iter()
            .copied()
            .filter(|id| self.bundle.auto.included.contains(id))
            .map(|id| id.meta().title)
            .collect();
        if names.is_empty() {
            return "No engines included in Auto".into();
        }
        let shown: Vec<&str> = names.iter().copied().take(max_items).collect();
        if names.len() > max_items {
            format!("{} → +{} more", shown.join(" → "), names.len() - max_items)
        } else {
            shown.join(" → ")
        }
    }

    /// Visible manual engine rows after applying the active category filter.
    pub fn visible_rows(&self) -> Vec<EngineId> {
        EngineId::VISIBLE_MANUAL
            .into_iter()
            .filter(|id| self.category.matches(id.meta().category))
            .collect()
    }

    pub fn current_engine(&self) -> EngineId {
        let rows = self.visible_rows();
        rows.get(self.selected_row)
            .copied()
            .unwrap_or(EngineId::V2Multi)
    }

    /// Whether keyboard input is currently going into a text buffer.
    pub fn typing(&self) -> bool {
        self.view == EnginesView::Firewall
            && self
                .firewall_editor
                .as_ref()
                .is_some_and(|e| e.editing.is_some())
    }

    pub fn paste(&mut self, text: &str) {
        if let Some(ed) = self.firewall_editor.as_mut() {
            if let Some(field) = ed.editing {
                let first_line = text.lines().next().unwrap_or_default();
                ed.field_value_mut(field).push_str(first_line);
            }
        }
    }

    /// Labels and current values for Auto Settings toggles (`[0]` = master).
    pub fn auto_toggles(&self) -> [(&'static str, bool); 7] {
        let a = &self.bundle.auto;
        [
            ("Auto engine mode", a.enabled),
            ("Engine memory per network", a.network_memory),
            ("Smart Auto: engine race", a.smart_race),
            ("Learn order from latency", a.learn_order),
            ("Auto-reconnect on drop", a.auto_reconnect),
            ("Automatic failover", a.failover),
            ("Automatic exit rotation", a.exit_rotation),
        ]
    }

    /// Summary of any folded chain/variant options attached to `engine`.
    pub fn chain_summary(&self, engine: EngineId) -> Option<String> {
        let c = &self.bundle.chains;
        match engine {
            EngineId::Warp => Some(if c.warp_psiphon {
                "WARP → Psiphon"
            } else {
                "WARP only"
            }
            .into()),
            EngineId::Psiphon => Some(if c.direct_psiphon {
                "Psiphon over Direct"
            } else if c.warp_psiphon {
                "Psiphon over WARP"
            } else {
                "Standalone"
            }
            .into()),
            EngineId::Direct => Some(if c.direct_tor {
                "Direct → Tor"
            } else if c.direct_psiphon {
                "Direct → Psiphon"
            } else if c.direct_urnetwork {
                "Direct → URnetwork"
            } else {
                "Direct only"
            }
            .into()),
            EngineId::Tor => Some(if c.direct_tor {
                "Tor over Direct"
            } else {
                "Standalone"
            }
            .into()),
            EngineId::Lantern => Some(if c.unbounded {
                "Unbounded"
            } else {
                "Lantern JSON"
            }
            .into()),
            EngineId::Urnetwork => Some(if c.direct_urnetwork {
                "URnetwork over Direct"
            } else {
                "Direct adapter"
            }
            .into()),
            _ => None,
        }
    }

    /// Selectable detail controls for `self.detail_engine`, rendered by
    /// `ui_engines` and mutated by [`Self::activate_detail_item`].
    pub fn detail_items(&self) -> Vec<(String, String)> {
        let e = self.detail_engine;
        let meta = e.meta();
        let mut items = Vec::new();
        if let Some(chain) = self.chain_summary(e) {
            items.push(("Chain / mode".into(), chain));
        }
        match e {
            EngineId::Direct => {
                items.push(("Shaping preset".into(), self.bundle.direct_preset.clone()));
                items.push((
                    "TCP fragment".into(),
                    on_off(self.bundle.direct_tcp_fragment).into(),
                ));
                items.push((
                    "UDP noise".into(),
                    on_off(self.bundle.direct_udp_noise).into(),
                ));
                items.push((
                    "Block QUIC".into(),
                    on_off(self.bundle.direct_block_quic).into(),
                ));
            }
            EngineId::Outline => {
                items.push(("Prefix preset".into(), self.bundle.outline_prefix.clone()));
                items.push((
                    "Saved keys".into(),
                    format!("{} key(s)", self.bundle.outline_keys.len()),
                ));
            }
            EngineId::Opera => {
                items.push(("Region".into(), self.bundle.opera_region.clone()));
                items.push((
                    "Fake SNI".into(),
                    non_empty_or(&self.bundle.opera_fake_sni, "(default)").into(),
                ));
            }
            EngineId::Fluxcore => {
                items.push(("Transport".into(), self.bundle.fluxcore_transport.clone()));
            }
            EngineId::V2Multi | EngineId::Zray => {
                items.push(("Fragment".into(), self.bundle.v2_fragment.clone()));
                items.push(("Mux".into(), self.bundle.v2_mux.clone()));
                items.push(("Mux padding".into(), on_off(self.bundle.v2_mux_pad).into()));
                items.push(("UDP noise".into(), on_off(self.bundle.v2_noise).into()));
            }
            EngineId::Warp => {
                items.push((
                    "Outer transport".into(),
                    self.bundle.warp_outer_transport.clone(),
                ));
            }
            EngineId::MasqueEdge => {
                items.push((
                    "Anti-filter mode".into(),
                    self.bundle.masque_anti_filter.clone(),
                ));
            }
            EngineId::Cloudflare => {
                items.push(("Mode".into(), self.bundle.cloudflare_mode.clone()));
                items.push((
                    "Clean IPs".into(),
                    format!("{} saved", self.bundle.cloudflare_clean_ips.len()),
                ));
            }
            EngineId::Quic => {
                items.push((
                    "Privacy notice".into(),
                    if self.bundle.quic_privacy_accepted {
                        "Accepted".into()
                    } else {
                        "Not accepted".into()
                    },
                ));
                items.push((
                    "Saved links".into(),
                    format!("{} link(s)", self.bundle.quic_links.len()),
                ));
            }
            EngineId::Amnezia => {
                items.push((
                    "Plain WG junk".into(),
                    on_off(self.bundle.amnezia_plain_wg_junk).into(),
                ));
            }
            EngineId::Dnstt => {
                items.push((
                    "Domain".into(),
                    non_empty_or(&self.bundle.dnstt_domain, "(unset)").into(),
                ));
                items.push((
                    "Resolver".into(),
                    non_empty_or(&self.bundle.dnstt_resolver, "(default)").into(),
                ));
            }
            _ => {}
        }
        if let Some(fw) = meta.firewall_engine {
            let count = CarrierPreset::ALL
                .into_iter()
                .filter(|c| self.bundle.firewall.get(fw, *c).is_some())
                .count();
            items.push((
                format!("Manual Firewall ({})", fw.label()),
                if count == 0 {
                    "Default [Enter/f]".into()
                } else {
                    format!("{count} carrier override(s) [Enter/f]")
                },
            ));
        }
        if items.is_empty() {
            items.push((
                "Support tier".into(),
                support_tier_label(meta.support_tier).into(),
            ));
        }
        items
    }

    pub fn open_firewall_for(&mut self, engine: EngineId) {
        let fw = engine
            .meta()
            .firewall_engine
            .unwrap_or(FirewallEngine::Masque);
        self.firewall_editor = Some(FirewallEditorState::open(
            fw,
            CarrierPreset::Auto,
            &self.bundle,
        ));
        self.view = EnginesView::Firewall;
    }

    pub fn set_category(&mut self, cat: EngineFilterCategory) {
        self.category = cat;
        self.selected_row = 0;
        self.list_scroll = 0;
    }

    pub fn toggle_auto(&mut self) -> Vec<EngineEffect> {
        self.bundle.auto.enabled = !self.bundle.auto.enabled;
        if self.bundle.auto.enabled {
            self.bundle.selected_engine = EngineId::Auto;
            vec![
                EngineEffect::Persist,
                EngineEffect::Toast("Auto engine mode enabled.".into()),
            ]
        } else {
            if self.bundle.selected_engine == EngineId::Auto {
                self.bundle.selected_engine = self.current_engine();
            }
            vec![
                EngineEffect::Persist,
                EngineEffect::Toast(format!(
                    "Manual engine: {}.",
                    self.bundle.selected_engine.meta().title
                )),
            ]
        }
    }

    pub fn select_row(&mut self, idx: usize) -> Vec<EngineEffect> {
        let rows = self.visible_rows();
        if let Some(&id) = rows.get(idx) {
            self.selected_row = idx;
            self.bundle.selected_engine = id;
            self.bundle.auto.enabled = false;
            return vec![
                EngineEffect::Persist,
                EngineEffect::Toast(format!("Selected engine: {}.", id.meta().title)),
            ];
        }
        Vec::new()
    }

    /// Built-in Game DNS resolvers shown in the `Smart & Tools` screen.
    pub fn game_dns_summary(&self) -> (u16, usize, Vec<String>) {
        let port = if self.bundle.game_dns_port == 0 {
            DEFAULT_GAME_DNS_PORT
        } else {
            self.bundle.game_dns_port
        };
        let list = builtin_resolvers();
        let preview = list
            .iter()
            .take(8)
            .map(|r| format!("{} ({})", r.name, r.addr))
            .collect();
        (port, list.len(), preview)
    }

    /// Handle a key event while the `Engines` tab is active.
    /// Returns `None` for keys the tab leaves to global navigation (`Tab`, `Ctrl+Q`, etc.).
    pub fn on_key(&mut self, key: KeyEvent) -> Option<Vec<EngineEffect>> {
        // Leave Ctrl+C / Ctrl+Q / Tab / Shift+Tab to the global app shell.
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('q'))
        {
            return None;
        }
        if matches!(key.code, KeyCode::Tab | KeyCode::BackTab) && self.view != EnginesView::Firewall
        {
            return None;
        }

        match self.view {
            EnginesView::List => self.on_list_key(key),
            EnginesView::AutoSettings => self.on_auto_key(key),
            EnginesView::Detail => self.on_detail_key(key),
            EnginesView::Firewall => self.on_firewall_key(key),
            EnginesView::Tools => self.on_tools_key(key),
        }
    }

    fn on_list_key(&mut self, key: KeyEvent) -> Option<Vec<EngineEffect>> {
        let rows = self.visible_rows();
        let len = rows.len();
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                if self.selected_row > 0 {
                    self.selected_row -= 1;
                }
                Some(Vec::new())
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.selected_row + 1 < len {
                    self.selected_row += 1;
                }
                Some(Vec::new())
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.selected_row = 0;
                self.list_scroll = 0;
                Some(Vec::new())
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.selected_row = len.saturating_sub(1);
                Some(Vec::new())
            }
            KeyCode::Left | KeyCode::Char('h') | KeyCode::Char('[') => {
                self.set_category(self.category.prev());
                Some(Vec::new())
            }
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Char(']') => {
                self.set_category(self.category.next());
                Some(Vec::new())
            }
            KeyCode::Char(' ') => Some(self.toggle_auto()),
            KeyCode::Enter => Some(self.select_row(self.selected_row)),
            KeyCode::Char('c') => {
                if len > 0 {
                    self.detail_engine = self.current_engine();
                    self.detail_cursor = 0;
                    self.view = EnginesView::Detail;
                }
                Some(Vec::new())
            }
            KeyCode::Char('a') => {
                self.auto_cursor = 0;
                self.auto_scroll = 0;
                self.view = EnginesView::AutoSettings;
                Some(Vec::new())
            }
            KeyCode::Char('f') => {
                self.open_firewall_for(self.current_engine());
                Some(Vec::new())
            }
            KeyCode::Char('t') => {
                self.tools_cursor = 0;
                self.view = EnginesView::Tools;
                Some(Vec::new())
            }
            _ => None,
        }
    }

    fn on_auto_key(&mut self, key: KeyEvent) -> Option<Vec<EngineEffect>> {
        let total = 7 + self.bundle.auto.order.len();
        match key.code {
            KeyCode::Esc | KeyCode::Backspace | KeyCode::Char('a') => {
                self.view = EnginesView::List;
                Some(Vec::new())
            }
            KeyCode::Up if key.modifiers.contains(KeyModifiers::SHIFT) => {
                Some(self.move_auto_engine(-1))
            }
            KeyCode::Down if key.modifiers.contains(KeyModifiers::SHIFT) => {
                Some(self.move_auto_engine(1))
            }
            KeyCode::Char('K') => Some(self.move_auto_engine(-1)),
            KeyCode::Char('J') => Some(self.move_auto_engine(1)),
            KeyCode::Up | KeyCode::Char('k') => {
                if self.auto_cursor > 0 {
                    self.auto_cursor -= 1;
                }
                Some(Vec::new())
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.auto_cursor + 1 < total {
                    self.auto_cursor += 1;
                }
                Some(Vec::new())
            }
            KeyCode::Char(' ') | KeyCode::Enter => {
                match self.auto_cursor {
                    0 => {
                        self.bundle.auto.enabled = !self.bundle.auto.enabled;
                        if self.bundle.auto.enabled {
                            self.bundle.selected_engine = EngineId::Auto;
                        }
                    }
                    1 => self.bundle.auto.network_memory = !self.bundle.auto.network_memory,
                    2 => self.bundle.auto.smart_race = !self.bundle.auto.smart_race,
                    3 => self.bundle.auto.learn_order = !self.bundle.auto.learn_order,
                    4 => self.bundle.auto.auto_reconnect = !self.bundle.auto.auto_reconnect,
                    5 => self.bundle.auto.failover = !self.bundle.auto.failover,
                    6 => self.bundle.auto.exit_rotation = !self.bundle.auto.exit_rotation,
                    i => {
                        if let Some(&id) = self.bundle.auto.order.get(i - 7) {
                            if !self.bundle.auto.included.remove(&id) {
                                self.bundle.auto.included.insert(id);
                            }
                        }
                    }
                }
                Some(vec![EngineEffect::Persist])
            }
            _ => None,
        }
    }

    fn move_auto_engine(&mut self, delta: isize) -> Vec<EngineEffect> {
        if self.auto_cursor < 7 {
            return Vec::new();
        }
        let idx = self.auto_cursor - 7;
        let len = self.bundle.auto.order.len();
        let next = idx as isize + delta;
        if next < 0 || next as usize >= len {
            return Vec::new();
        }
        let next = next as usize;
        self.bundle.auto.order.swap(idx, next);
        self.auto_cursor = next + 7;
        vec![EngineEffect::Persist]
    }

    fn on_detail_key(&mut self, key: KeyEvent) -> Option<Vec<EngineEffect>> {
        let count = self.detail_items().len();
        match key.code {
            KeyCode::Esc | KeyCode::Backspace | KeyCode::Char('c') => {
                self.view = EnginesView::List;
                Some(Vec::new())
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if self.detail_cursor > 0 {
                    self.detail_cursor -= 1;
                }
                Some(Vec::new())
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.detail_cursor + 1 < count {
                    self.detail_cursor += 1;
                }
                Some(Vec::new())
            }
            KeyCode::Char('f') => {
                if self.detail_engine.meta().firewall_engine.is_some() {
                    self.open_firewall_for(self.detail_engine);
                }
                Some(Vec::new())
            }
            KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Right | KeyCode::Char('l') => {
                Some(self.activate_detail_item(1))
            }
            KeyCode::Left | KeyCode::Char('h') => Some(self.activate_detail_item(-1)),
            _ => None,
        }
    }

    fn activate_detail_item(&mut self, dir: isize) -> Vec<EngineEffect> {
        let e = self.detail_engine;
        let items = self.detail_items();
        let Some((label, _)) = items.get(self.detail_cursor) else {
            return Vec::new();
        };
        let label = label.as_str();
        if label.starts_with("Manual Firewall") {
            self.open_firewall_for(e);
            return Vec::new();
        }
        if label == "Chain / mode" {
            cycle_chain(e, &mut self.bundle.chains);
            return vec![EngineEffect::Persist];
        }
        match (e, label) {
            (EngineId::Direct, "Shaping preset") => {
                self.bundle.direct_preset =
                    cycle_str(&self.bundle.direct_preset, &SHAPING_PRESETS, dir);
            }
            (EngineId::Direct, "TCP fragment") => {
                self.bundle.direct_tcp_fragment = !self.bundle.direct_tcp_fragment;
            }
            (EngineId::Direct, "UDP noise") => {
                self.bundle.direct_udp_noise = !self.bundle.direct_udp_noise;
            }
            (EngineId::Direct, "Block QUIC") => {
                self.bundle.direct_block_quic = !self.bundle.direct_block_quic;
            }
            (EngineId::Outline, "Prefix preset") => {
                self.bundle.outline_prefix =
                    cycle_str(&self.bundle.outline_prefix, &OUTLINE_PREFIXES, dir);
            }
            (EngineId::Opera, "Region") => {
                self.bundle.opera_region =
                    cycle_str(&self.bundle.opera_region, &OPERA_REGIONS, dir);
            }
            (EngineId::Fluxcore, "Transport") => {
                self.bundle.fluxcore_transport =
                    cycle_str(&self.bundle.fluxcore_transport, &FLUXCORE_MODES, dir);
            }
            (EngineId::V2Multi | EngineId::Zray, "Fragment") => {
                self.bundle.v2_fragment =
                    cycle_str(&self.bundle.v2_fragment, &V2_FRAGMENTS, dir);
            }
            (EngineId::V2Multi | EngineId::Zray, "Mux") => {
                self.bundle.v2_mux = cycle_str(&self.bundle.v2_mux, &V2_MUXES, dir);
            }
            (EngineId::V2Multi | EngineId::Zray, "Mux padding") => {
                self.bundle.v2_mux_pad = !self.bundle.v2_mux_pad;
            }
            (EngineId::V2Multi | EngineId::Zray, "UDP noise") => {
                self.bundle.v2_noise = !self.bundle.v2_noise;
            }
            (EngineId::Warp, "Outer transport") => {
                self.bundle.warp_outer_transport =
                    cycle_str(&self.bundle.warp_outer_transport, &WARP_TRANSPORTS, dir);
            }
            (EngineId::MasqueEdge, "Anti-filter mode") => {
                self.bundle.masque_anti_filter =
                    cycle_str(&self.bundle.masque_anti_filter, &MASQUE_MODES, dir);
            }
            (EngineId::Cloudflare, "Mode") => {
                self.bundle.cloudflare_mode =
                    cycle_str(&self.bundle.cloudflare_mode, &CF_MODES, dir);
            }
            (EngineId::Quic, "Privacy notice") => {
                self.bundle.quic_privacy_accepted = !self.bundle.quic_privacy_accepted;
            }
            (EngineId::Amnezia, "Plain WG junk") => {
                self.bundle.amnezia_plain_wg_junk = !self.bundle.amnezia_plain_wg_junk;
            }
            _ => return Vec::new(),
        }
        vec![EngineEffect::Persist]
    }

    fn on_firewall_key(&mut self, key: KeyEvent) -> Option<Vec<EngineEffect>> {
        let Some(ed) = self.firewall_editor.as_mut() else {
            self.view = EnginesView::List;
            return Some(Vec::new());
        };
        if let Some(field) = ed.editing {
            match key.code {
                KeyCode::Esc => {
                    ed.editing = None;
                    return Some(Vec::new());
                }
                KeyCode::Backspace => {
                    ed.field_value_mut(field).pop();
                    return Some(Vec::new());
                }
                KeyCode::Enter => {
                    ed.editing = None;
                    return Some(self.save_firewall_override());
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    ed.field_value_mut(field).push(c);
                    return Some(Vec::new());
                }
                _ => return Some(Vec::new()),
            }
        }

        match key.code {
            KeyCode::Esc | KeyCode::Backspace => {
                self.view = EnginesView::List;
                Some(Vec::new())
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if ed.field_idx > 0 {
                    ed.field_idx -= 1;
                }
                Some(Vec::new())
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if ed.field_idx + 1 < FirewallField::ALL.len() {
                    ed.field_idx += 1;
                }
                Some(Vec::new())
            }
            KeyCode::Left | KeyCode::Char('h') => {
                let idx = CarrierPreset::ALL
                    .iter()
                    .position(|c| *c == ed.carrier)
                    .unwrap_or(0);
                ed.carrier = CarrierPreset::ALL
                    [(idx + CarrierPreset::ALL.len() - 1) % CarrierPreset::ALL.len()];
                ed.reload(&self.bundle);
                Some(Vec::new())
            }
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Char('c') => {
                let idx = CarrierPreset::ALL
                    .iter()
                    .position(|c| *c == ed.carrier)
                    .unwrap_or(0);
                ed.carrier = CarrierPreset::ALL[(idx + 1) % CarrierPreset::ALL.len()];
                ed.reload(&self.bundle);
                Some(Vec::new())
            }
            KeyCode::Tab | KeyCode::Char(']') => {
                let idx = FirewallEngine::ALL
                    .iter()
                    .position(|e| *e == ed.engine)
                    .unwrap_or(0);
                ed.engine = FirewallEngine::ALL[(idx + 1) % FirewallEngine::ALL.len()];
                ed.reload(&self.bundle);
                Some(Vec::new())
            }
            KeyCode::BackTab | KeyCode::Char('[') => {
                let idx = FirewallEngine::ALL
                    .iter()
                    .position(|e| *e == ed.engine)
                    .unwrap_or(0);
                ed.engine = FirewallEngine::ALL
                    [(idx + FirewallEngine::ALL.len() - 1) % FirewallEngine::ALL.len()];
                ed.reload(&self.bundle);
                Some(Vec::new())
            }
            KeyCode::Enter => {
                let field = FirewallField::ALL[ed.field_idx];
                ed.editing = Some(field);
                Some(Vec::new())
            }
            KeyCode::Char('s') => Some(self.save_firewall_override()),
            KeyCode::Char('r') => {
                let engine = ed.engine;
                let carrier = ed.carrier;
                self.bundle.firewall.remove(engine, carrier);
                if let Some(ed) = self.firewall_editor.as_mut() {
                    ed.reload(&self.bundle);
                    ed.status = Some(format!(
                        "Reset {} / {} to defaults.",
                        engine.label(),
                        carrier.id()
                    ));
                }
                Some(vec![EngineEffect::Persist])
            }
            _ => None,
        }
    }

    pub fn save_firewall_override(&mut self) -> Vec<EngineEffect> {
        let Some(ed) = self.firewall_editor.as_mut() else {
            return Vec::new();
        };
        let engine = ed.engine;
        let carrier = ed.carrier;
        match ed.to_override() {
            Ok(ov) => match self.bundle.firewall.set(engine, carrier, ov) {
                Ok(()) => {
                    ed.reload(&self.bundle);
                    ed.status = Some(format!(
                        "Saved {} / {} override.",
                        engine.label(),
                        carrier.id()
                    ));
                    ed.is_error = false;
                    vec![
                        EngineEffect::Persist,
                        EngineEffect::Toast(format!(
                            "Firewall override saved ({} · {}).",
                            engine.label(),
                            carrier.id()
                        )),
                    ]
                }
                Err(err) => {
                    ed.status = Some(err.to_string());
                    ed.is_error = true;
                    Vec::new()
                }
            },
            Err(err) => {
                ed.status = Some(err);
                ed.is_error = true;
                Vec::new()
            }
        }
    }

    fn on_tools_key(&mut self, key: KeyEvent) -> Option<Vec<EngineEffect>> {
        match key.code {
            KeyCode::Esc | KeyCode::Backspace | KeyCode::Char('t') => {
                self.view = EnginesView::List;
                Some(Vec::new())
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if self.tools_cursor > 0 {
                    self.tools_cursor -= 1;
                }
                Some(Vec::new())
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.tools_cursor < 2 {
                    self.tools_cursor += 1;
                }
                Some(Vec::new())
            }
            KeyCode::Enter | KeyCode::Char(' ') => Some(self.activate_tool(self.tools_cursor)),
            _ => None,
        }
    }

    pub fn activate_tool(&mut self, idx: usize) -> Vec<EngineEffect> {
        match idx {
            0 => {
                self.bundle.auto.smart_race = !self.bundle.auto.smart_race;
                let state = on_off(self.bundle.auto.smart_race);
                vec![
                    EngineEffect::Persist,
                    EngineEffect::Toast(format!("Flux route racing: {state}.")),
                ]
            }
            1 => vec![EngineEffect::OpenIpScanner],
            2 => {
                let (port, count, _) = self.game_dns_summary();
                vec![EngineEffect::Toast(format!(
                    "Game DNS ready on 127.0.0.1:{port} ({count} built-in resolvers)."
                ))]
            }
            _ => Vec::new(),
        }
    }
}

pub fn support_tier_label(tier: SupportTier) -> &'static str {
    match tier {
        SupportTier::NativeFull => "Native",
        SupportTier::NativeChain => "Chain",
        SupportTier::BridgeAdapter => "Bridge",
    }
}

fn on_off(v: bool) -> &'static str {
    if v {
        "ON"
    } else {
        "OFF"
    }
}

fn non_empty_or<'a>(s: &'a str, fallback: &'a str) -> &'a str {
    let t = s.trim();
    if t.is_empty() {
        fallback
    } else {
        t
    }
}

fn cycle_str(current: &str, options: &[&str], dir: isize) -> String {
    let idx = options
        .iter()
        .position(|opt| opt.eq_ignore_ascii_case(current))
        .unwrap_or(0);
    let len = options.len() as isize;
    let next = (idx as isize + dir).rem_euclid(len) as usize;
    options[next].to_string()
}

fn cycle_chain(engine: EngineId, c: &mut ChainOptions) {
    match engine {
        EngineId::Warp => c.warp_psiphon = !c.warp_psiphon,
        EngineId::Psiphon => {
            if !c.direct_psiphon && !c.warp_psiphon {
                c.warp_psiphon = true;
            } else if c.warp_psiphon {
                c.warp_psiphon = false;
                c.direct_psiphon = true;
            } else {
                c.direct_psiphon = false;
            }
        }
        EngineId::Direct => {
            if !c.direct_tor && !c.direct_psiphon && !c.direct_urnetwork {
                c.direct_tor = true;
            } else if c.direct_tor {
                c.direct_tor = false;
                c.direct_psiphon = true;
            } else if c.direct_psiphon {
                c.direct_psiphon = false;
                c.direct_urnetwork = true;
            } else {
                c.direct_urnetwork = false;
            }
        }
        EngineId::Tor => c.direct_tor = !c.direct_tor,
        EngineId::Lantern => c.unbounded = !c.unbounded,
        EngineId::Urnetwork => c.direct_urnetwork = !c.direct_urnetwork,
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn catalog_rows_category_filter_and_json_roundtrip() {
        let mut st = EnginesState::default();
        assert_eq!(st.visible_rows().len(), 25);
        assert_eq!(st.bundle.auto.order.len(), 30);

        st.set_category(EngineFilterCategory::Builtin);
        let builtins = st.visible_rows();
        assert!(!builtins.is_empty() && builtins.len() < 25);
        assert!(builtins
            .iter()
            .all(|id| id.meta().category == EngineCategory::Builtin));

        st.set_category(EngineFilterCategory::All);
        st.bundle.direct_preset = "s07".into();
        st.bundle.chains.warp_psiphon = true;
        st.bundle.selected_engine = EngineId::Warp;
        st.bundle.auto.enabled = false;
        assert_eq!(st.active_label(), "WARP → Psiphon");

        let json = st.to_json();
        let restored = EnginesState::from_json(&json);
        assert_eq!(restored.bundle.direct_preset, "s07");
        assert!(restored.bundle.chains.warp_psiphon);
        assert_eq!(restored.bundle.selected_engine, EngineId::Warp);

        // Malformed or empty JSON falls back safely.
        assert_eq!(
            EnginesState::from_json("{broken").bundle.selected_engine,
            EngineId::Auto
        );
        assert_eq!(
            EnginesState::from_json("").bundle.selected_engine,
            EngineId::Auto
        );
    }

    #[test]
    fn auto_settings_toggles_and_reorders_all_30_engines() {
        let mut st = EnginesState::default();
        st.on_key(key(KeyCode::Char('a')));
        assert_eq!(st.view, EnginesView::AutoSettings);

        // Toggle smart_race (cursor 2)
        st.auto_cursor = 2;
        let before = st.bundle.auto.smart_race;
        let fx = st.on_key(key(KeyCode::Char(' '))).unwrap();
        assert!(fx.contains(&EngineEffect::Persist));
        assert_ne!(st.bundle.auto.smart_race, before);

        // Reorder first engine down using 'J'
        let first = st.bundle.auto.order[0];
        let second = st.bundle.auto.order[1];
        st.auto_cursor = 7;
        st.on_key(key(KeyCode::Char('J')));
        assert_eq!(st.bundle.auto.order[0], second);
        assert_eq!(st.bundle.auto.order[1], first);
        assert_eq!(st.auto_cursor, 8);

        // Toggle include off for engine at cursor 8
        let inc_before = st.bundle.auto.included.contains(&first);
        st.on_key(key(KeyCode::Char(' ')));
        assert_ne!(st.bundle.auto.included.contains(&first), inc_before);
    }

    #[test]
    fn detail_chains_presets_and_firewall_validation() {
        let mut st = EnginesState::default();
        st.detail_engine = EngineId::Direct;
        st.detail_cursor = 0;
        st.view = EnginesView::Detail;
        // Cycle chain on Direct
        st.on_key(key(KeyCode::Enter));
        assert!(st.bundle.chains.direct_tor);
        // Cycle Direct shaping preset auto -> s01
        st.detail_cursor = 1;
        st.on_key(key(KeyCode::Enter));
        assert_eq!(st.bundle.direct_preset, "s01");

        // Open Manual Firewall on Masque and reject invalid port without host.
        st.open_firewall_for(EngineId::MasqueEdge);
        assert_eq!(st.view, EnginesView::Firewall);
        {
            let ed = st.firewall_editor.as_mut().unwrap();
            ed.port = "8443".into();
        }
        st.save_firewall_override();
        assert!(st.firewall_editor.as_ref().unwrap().is_error);

        // Valid SNI (scheme stripped) + host + port saves cleanly.
        {
            let ed = st.firewall_editor.as_mut().unwrap();
            ed.sni = "https://cdn.example.com".into();
            ed.host = "198.51.100.7".into();
            ed.port = "8443".into();
        }
        let fx = st.save_firewall_override();
        assert!(fx.contains(&EngineEffect::Persist));
        let saved = st
            .bundle
            .firewall
            .get(FirewallEngine::Masque, CarrierPreset::Auto)
            .unwrap();
        assert_eq!(saved.sni.as_deref(), Some("cdn.example.com"));
        assert_eq!(saved.host.as_deref(), Some("198.51.100.7"));
        assert_eq!(saved.port, Some(8443));

        // Reset clears override.
        st.on_key(key(KeyCode::Char('r')));
        assert!(st
            .bundle
            .firewall
            .get(FirewallEngine::Masque, CarrierPreset::Auto)
            .is_none());
    }

    #[test]
    fn tools_screen_opens_ip_scanner_and_exposes_game_dns() {
        let mut st = EnginesState::default();
        st.on_key(key(KeyCode::Char('t')));
        assert_eq!(st.view, EnginesView::Tools);
        let (port, count, _) = st.game_dns_summary();
        assert_eq!(port, DEFAULT_GAME_DNS_PORT);
        assert!(count >= 8);

        st.tools_cursor = 1;
        let fx = st.on_key(key(KeyCode::Enter)).unwrap();
        assert_eq!(fx, vec![EngineEffect::OpenIpScanner]);
    }
}
