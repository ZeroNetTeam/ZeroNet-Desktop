//! Rendering for the `Engines` tab (`List`, `AutoSettings`, `Detail`,
//! `Firewall` editor, and `Smart & Tools`).

use crate::engines::{
    support_tier_label, EngineFilterCategory, EnginesView, FirewallField,
};
use crate::interaction::ComponentId;
use crate::ui::{truncate, UiRenderer};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Wrap,
};
use ratatui::Frame;
use zero_config::firewall::{CarrierPreset, FirewallEngine};
use zero_engines::{EngineId, SupportTier};

impl UiRenderer<'_> {
    pub(crate) fn render_engines(&mut self, frame: &mut Frame, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(5), // Auto hero card
                Constraint::Length(3), // Category filter strip
                Constraint::Min(6),    // 25 manual rows
                Constraint::Length(3), // Smart & Tools + key hints
            ])
            .split(area);

        self.render_engines_auto_card(frame, chunks[0]);
        self.render_engines_filter_bar(frame, chunks[1]);
        self.render_engines_list(frame, chunks[2]);
        self.render_engines_tools_bar(frame, chunks[3]);

        match self.engines.view {
            EnginesView::List => {}
            EnginesView::AutoSettings => self.render_engines_auto_modal(frame, area),
            EnginesView::Detail => self.render_engines_detail_modal(frame, area),
            EnginesView::Firewall => self.render_engines_firewall_modal(frame, area),
            EnginesView::Tools => self.render_engines_tools_modal(frame, area),
        }
    }

    fn render_engines_auto_card(&mut self, frame: &mut Frame, area: Rect) {
        let active = self.engines.bundle.selected_engine == EngineId::Auto
            || self.engines.bundle.auto.enabled;
        let hovered = self.interaction.is_hovered(ComponentId::EngineAutoCard);
        self.interaction
            .register_hit_box(ComponentId::EngineAutoCard, area);

        let block = Block::default()
            .title(" AUTO · RECOMMENDED ")
            .title_style(if active {
                Style::default()
                    .fg(self.theme.ok)
                    .add_modifier(Modifier::BOLD)
            } else {
                self.theme.title_style()
            })
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(if active {
                Style::default().fg(self.theme.ok)
            } else {
                self.theme.border_style(hovered)
            })
            .style(self.theme.card_style());

        let radio = if active { "●" } else { "○" };
        let status = if active { "ON" } else { "OFF" };
        let status_color = if active {
            self.theme.ok
        } else {
            self.theme.muted
        };
        let chain_preview = self.engines.auto_chain_preview(4);
        let max_w = area.width.saturating_sub(4) as usize;

        let lines = vec![
            Line::from(vec![
                Span::styled(
                    format!("{radio} Auto "),
                    Style::default()
                        .fg(if active {
                            self.theme.ok
                        } else {
                            self.theme.accent_bright
                        })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("[{status}]"),
                    Style::default()
                        .fg(status_color)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "  Smart selection & failover  ·  ",
                    Style::default().fg(self.theme.muted),
                ),
                Span::styled("[Space]", Style::default().fg(self.theme.accent)),
                Span::styled(" toggle  ", Style::default().fg(self.theme.muted)),
                Span::styled("[a]", Style::default().fg(self.theme.accent)),
                Span::styled(" order & options", Style::default().fg(self.theme.muted)),
            ]),
            Line::from(vec![
                Span::styled("  Chain: ", Style::default().fg(self.theme.muted)),
                Span::styled(
                    truncate(&chain_preview, max_w.saturating_sub(9)),
                    Style::default().fg(self.theme.text),
                ),
            ]),
            Line::from(vec![Span::styled(
                truncate(
                    &format!(
                        "  Active selection: {}  ·  Smart race: {}  ·  Network memory: {}",
                        self.engines.active_label(),
                        if self.engines.bundle.auto.smart_race {
                            "ON"
                        } else {
                            "OFF"
                        },
                        if self.engines.bundle.auto.network_memory {
                            "ON"
                        } else {
                            "OFF"
                        },
                    ),
                    max_w,
                ),
                Style::default().fg(self.theme.muted),
            )]),
        ];
        frame.render_widget(Paragraph::new(lines).block(block), area);
    }

    fn render_engines_filter_bar(&mut self, frame: &mut Frame, area: Rect) {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(self.theme.border))
            .style(self.theme.card_style());
        let inner = block.inner(area);
        frame.render_widget(block, area);

        let chips = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Ratio(1, 6); 6])
            .split(inner);

        for (i, cat) in EngineFilterCategory::ALL.iter().enumerate() {
            let active = self.engines.category == *cat;
            let comp = ComponentId::EngineCategoryChip(i);
            self.interaction.register_hit_box(comp, chips[i]);
            let style = if active {
                Style::default()
                    .bg(self.theme.accent)
                    .fg(self.theme.bg)
                    .add_modifier(Modifier::BOLD)
            } else if self.interaction.is_hovered(comp) {
                Style::default()
                    .bg(self.theme.surface_hi)
                    .fg(self.theme.accent_bright)
            } else {
                Style::default().fg(self.theme.muted)
            };
            frame.render_widget(
                Paragraph::new(format!(" {} ", cat.label()))
                    .style(style)
                    .alignment(ratatui::layout::Alignment::Center),
                chips[i],
            );
        }
    }

    fn render_engines_list(&mut self, frame: &mut Frame, area: Rect) {
        let visible = self.engines.visible_rows();
        let title = format!(" ENGINES · {} shown (25 manual catalog) ", visible.len());
        let block = Block::default()
            .title(title)
            .title_style(self.theme.title_style())
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(self.theme.border))
            .style(self.theme.card_style());
        let inner = block.inner(area);
        frame.render_widget(block, area);

        let row_cap = inner.height.saturating_sub(1) as usize;
        let selected = self.engines.selected_row.min(visible.len().saturating_sub(1));
        let scroll = if row_cap == 0 {
            0
        } else if selected < self.engines.list_scroll {
            selected
        } else if selected >= self.engines.list_scroll + row_cap {
            selected + 1 - row_cap
        } else {
            self.engines.list_scroll
        };

        let header = Row::new(vec![
            Cell::from(" "),
            Cell::from("#"),
            Cell::from("Engine"),
            Cell::from("Description"),
            Cell::from("Tier"),
            Cell::from("Status"),
        ])
        .style(
            Style::default()
                .fg(self.theme.muted)
                .add_modifier(Modifier::BOLD),
        );

        let desc_w = inner.width.saturating_sub(42) as usize;
        let rows: Vec<Row> = visible
            .iter()
            .enumerate()
            .skip(scroll)
            .take(row_cap.max(1))
            .map(|(idx, &id)| {
                let meta = id.meta();
                let is_active = !self.engines.bundle.auto.enabled
                    && self.engines.bundle.selected_engine == id;
                let radio = if is_active { "●" } else { "○" };
                let radio_style = if is_active {
                    Style::default().fg(self.theme.ok).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(self.theme.muted)
                };
                let tier_text = match meta.support_tier {
                    SupportTier::BridgeAdapter => "[Bridge]",
                    SupportTier::NativeChain => "[Chain]",
                    SupportTier::NativeFull => {
                        if meta.firewall_engine.is_some() {
                            "[FW]"
                        } else {
                            "Native"
                        }
                    }
                };
                let tier_style = match meta.support_tier {
                    SupportTier::BridgeAdapter => Style::default().fg(self.theme.warn),
                    SupportTier::NativeChain => Style::default().fg(self.theme.info),
                    SupportTier::NativeFull => Style::default().fg(self.theme.muted),
                };
                let configured = self.engines.bundle.is_engine_configured(id);
                let status_text = if is_active {
                    "Selected"
                } else if configured {
                    "Ready"
                } else {
                    "Needs cfg"
                };
                let status_style = if is_active {
                    Style::default().fg(self.theme.ok).add_modifier(Modifier::BOLD)
                } else if configured {
                    Style::default().fg(self.theme.text)
                } else {
                    Style::default().fg(self.theme.warn)
                };

                let row_y = inner.y + 1 + (idx - scroll) as u16;
                if row_y < inner.y + inner.height {
                    self.interaction.register_hit_box(
                        ComponentId::EngineRow(idx),
                        Rect::new(inner.x, row_y, inner.width, 1),
                    );
                }

                let row_style = if idx == selected {
                    Style::default().bg(self.theme.surface_hi)
                } else {
                    Style::default()
                };

                Row::new(vec![
                    Cell::from(Span::styled(radio, radio_style)),
                    Cell::from(format!("{:02}", meta.number))
                        .style(Style::default().fg(self.theme.muted)),
                    Cell::from(truncate(meta.title, 18)).style(
                        Style::default()
                            .fg(if is_active {
                                self.theme.ok
                            } else {
                                self.theme.text
                            })
                            .add_modifier(Modifier::BOLD),
                    ),
                    Cell::from(truncate(meta.subtitle, desc_w.max(12)))
                        .style(Style::default().fg(self.theme.muted)),
                    Cell::from(tier_text).style(tier_style),
                    Cell::from(status_text).style(status_style),
                ])
                .style(row_style)
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(2),
                Constraint::Length(3),
                Constraint::Length(18),
                Constraint::Min(14),
                Constraint::Length(9),
                Constraint::Length(10),
            ],
        )
        .header(header);

        let mut ts = TableState::default();
        frame.render_stateful_widget(table, inner, &mut ts);
    }

    fn render_engines_tools_bar(&mut self, frame: &mut Frame, area: Rect) {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(self.theme.border))
            .style(self.theme.card_style());
        let inner = block.inner(area);
        frame.render_widget(block, area);

        let (game_dns_port, _, _) = self.engines.game_dns_summary();
        let line = Line::from(vec![
            Span::styled(
                " Smart & Tools: ",
                Style::default()
                    .fg(self.theme.accent_bright)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "Flux ({}) · Clean IP scanner · Game DNS (:{game_dns_port})  ",
                    if self.engines.bundle.auto.smart_race {
                        "ON"
                    } else {
                        "OFF"
                    }
                ),
                Style::default().fg(self.theme.text),
            ),
            Span::styled("│ ", Style::default().fg(self.theme.border)),
            Span::styled(
                "↵ Select  Space Auto  c Detail  a Auto opts  f Firewall  t Tools  ←/→ Filter",
                Style::default().fg(self.theme.muted),
            ),
        ]);
        frame.render_widget(Paragraph::new(line), inner);
    }

    fn render_engines_auto_modal(&self, frame: &mut Frame, host: Rect) {
        let area = centered_box(host, 78, 28);
        frame.render_widget(Clear, area);
        let block = Block::default()
            .title(" Auto Order & Smart Options ")
            .title_style(self.theme.title_style())
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(self.theme.accent))
            .style(self.theme.card_style());
        let inner = block.inner(area);
        frame.render_widget(block, area);

        let mut lines = Vec::new();
        let toggles = self.engines.auto_toggles();
        for (i, (label, val)) in toggles.iter().enumerate() {
            let cur = self.engines.auto_cursor == i;
            let mark = if *val { "[✓]" } else { "[ ]" };
            let style = if cur {
                Style::default()
                    .bg(self.theme.surface_hi)
                    .fg(self.theme.accent_bright)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(self.theme.text)
            };
            lines.push(Line::styled(format!(" {mark} {label}"), style));
        }
        lines.push(Line::styled(
            " ── Order (30 engines · Space include · J/K reorder) ──",
            Style::default().fg(self.theme.muted),
        ));

        let eng_rows_cap = inner.height.saturating_sub(lines.len() as u16 + 1) as usize;
        let eng_cursor = self.engines.auto_cursor.saturating_sub(7);
        let start = eng_cursor.saturating_sub(eng_rows_cap.saturating_sub(1) / 2);
        for (idx, id) in self
            .engines
            .bundle
            .auto
            .order
            .iter()
            .enumerate()
            .skip(start)
            .take(eng_rows_cap.max(1))
        {
            let cur = self.engines.auto_cursor == idx + 7;
            let inc = self.engines.bundle.auto.included.contains(id);
            let mark = if inc { "[✓]" } else { "[ ]" };
            let meta = id.meta();
            let style = if cur {
                Style::default()
                    .bg(self.theme.surface_hi)
                    .fg(self.theme.accent_bright)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(if inc {
                    self.theme.text
                } else {
                    self.theme.muted
                })
            };
            lines.push(Line::styled(
                format!(
                    " {:02}. {mark} {} ({})",
                    idx + 1,
                    meta.title,
                    support_tier_label(meta.support_tier)
                ),
                style,
            ));
        }
        if inner.height > 1 {
            let hint_area = Rect::new(inner.x, inner.y + inner.height - 1, inner.width, 1);
            let body_area = Rect::new(inner.x, inner.y, inner.width, inner.height - 1);
            frame.render_widget(Paragraph::new(lines), body_area);
            frame.render_widget(
                Paragraph::new(Span::styled(
                    " ↑/↓ Move  Space Toggle  J/K or Shift+↑/↓ Reorder  Esc Back",
                    Style::default().fg(self.theme.muted),
                )),
                hint_area,
            );
        }
    }

    fn render_engines_detail_modal(&self, frame: &mut Frame, host: Rect) {
        let meta = self.engines.detail_engine.meta();
        let area = centered_box(host, 74, 22);
        frame.render_widget(Clear, area);
        let block = Block::default()
            .title(format!(" Engine Detail · {} ", meta.title))
            .title_style(self.theme.title_style())
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(self.theme.accent))
            .style(self.theme.card_style());
        let inner = block.inner(area);
        frame.render_widget(block, area);

        let mut lines = vec![
            Line::from(vec![
                Span::styled(
                    format!(" {} ", support_tier_label(meta.support_tier)),
                    Style::default()
                        .fg(match meta.support_tier {
                            SupportTier::BridgeAdapter => self.theme.warn,
                            SupportTier::NativeChain => self.theme.info,
                            SupportTier::NativeFull => self.theme.ok,
                        })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(meta.subtitle, Style::default().fg(self.theme.muted)),
            ]),
            Line::from(""),
        ];
        if meta.support_tier == SupportTier::BridgeAdapter {
            lines.push(Line::styled(
                " Note: Bridge adapter — requires an external account/peer to connect.",
                Style::default().fg(self.theme.warn),
            ));
            lines.push(Line::from(""));
        }

        let items = self.engines.detail_items();
        for (i, (label, val)) in items.iter().enumerate() {
            let selected = i == self.engines.detail_cursor;
            let style = if selected {
                Style::default()
                    .bg(self.theme.surface_hi)
                    .fg(self.theme.accent_bright)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(self.theme.text)
            };
            lines.push(Line::styled(format!("  {label:<28} {val}"), style));
        }
        if inner.height > 1 {
            let hint_area = Rect::new(inner.x, inner.y + inner.height - 1, inner.width, 1);
            let body_area = Rect::new(inner.x, inner.y, inner.width, inner.height - 1);
            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body_area);
            frame.render_widget(
                Paragraph::new(Span::styled(
                    " ↑/↓ Move  ↵/←/→ Cycle  f Firewall  Esc Back",
                    Style::default().fg(self.theme.muted),
                )),
                hint_area,
            );
        }
    }

    fn render_engines_firewall_modal(&self, frame: &mut Frame, host: Rect) {
        let Some(ed) = self.engines.firewall_editor.as_ref() else {
            return;
        };
        let area = centered_box(host, 78, 19);
        frame.render_widget(Clear, area);
        let block = Block::default()
            .title(format!(
                " Manual Firewall · {} ({}/{}) ",
                ed.engine.label(),
                FirewallEngine::ALL
                    .iter()
                    .position(|e| *e == ed.engine)
                    .unwrap_or(0)
                    + 1,
                FirewallEngine::ALL.len()
            ))
            .title_style(self.theme.title_style())
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(self.theme.accent))
            .style(self.theme.card_style());
        let inner = block.inner(area);
        frame.render_widget(block, area);

        let carriers: Vec<Span> = CarrierPreset::ALL
            .into_iter()
            .map(|c| {
                let active = c == ed.carrier;
                Span::styled(
                    format!(" {} ", c.id().to_ascii_uppercase()),
                    if active {
                        Style::default()
                            .bg(self.theme.accent)
                            .fg(self.theme.bg)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(self.theme.muted)
                    },
                )
            })
            .collect();

        let mut lines = vec![
            Line::from(
                std::iter::once(Span::styled(" Carrier: ", Style::default().fg(self.theme.muted)))
                    .chain(carriers)
                    .collect::<Vec<_>>(),
            ),
            Line::from(""),
        ];

        for (i, field) in FirewallField::ALL.iter().enumerate() {
            let selected = i == ed.field_idx;
            let editing = ed.editing == Some(*field);
            let value = ed.field_value(*field);
            let display = if editing {
                format!("{value}_")
            } else if value.is_empty() {
                "(default)".into()
            } else {
                value.to_string()
            };
            let supported = match field {
                FirewallField::Sni => ed.engine.supports_sni(),
                FirewallField::Host | FirewallField::Port => ed.engine.supports_endpoint(),
                FirewallField::Resolver => ed.engine.supports_resolver(),
            };
            let style = if editing {
                Style::default()
                    .bg(self.theme.surface_hi)
                    .fg(self.theme.ok)
                    .add_modifier(Modifier::BOLD)
            } else if selected {
                Style::default()
                    .bg(self.theme.surface_hi)
                    .fg(self.theme.accent_bright)
                    .add_modifier(Modifier::BOLD)
            } else if !supported {
                Style::default().fg(self.theme.muted)
            } else {
                Style::default().fg(self.theme.text)
            };
            let tag = if supported { "" } else { " (unused by engine)" };
            lines.push(Line::styled(
                format!("  {:<20} {display}{tag}", field.label()),
                style,
            ));
        }

        lines.push(Line::from(""));
        if let Some(status) = &ed.status {
            lines.push(Line::styled(
                format!("  {status}"),
                Style::default().fg(if ed.is_error {
                    self.theme.err
                } else {
                    self.theme.ok
                }),
            ));
        } else {
            lines.push(Line::styled(
                "  Empty fields keep engine defaults. Enter validates immediately.",
                Style::default().fg(self.theme.muted),
            ));
        }

        if inner.height > 1 {
            let hint_area = Rect::new(inner.x, inner.y + inner.height - 1, inner.width, 1);
            let body_area = Rect::new(inner.x, inner.y, inner.width, inner.height - 1);
            frame.render_widget(Paragraph::new(lines), body_area);
            frame.render_widget(
                Paragraph::new(Span::styled(
                    " ↑/↓ Field  ↵ Edit  ←/→ Carrier  Tab Engine  s Save  r Reset  Esc Back",
                    Style::default().fg(self.theme.muted),
                )),
                hint_area,
            );
        }
    }

    fn render_engines_tools_modal(&self, frame: &mut Frame, host: Rect) {
        let area = centered_box(host, 74, 20);
        frame.render_widget(Clear, area);
        let block = Block::default()
            .title(" Smart & Tools ")
            .title_style(self.theme.title_style())
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(self.theme.accent))
            .style(self.theme.card_style());
        let inner = block.inner(area);
        frame.render_widget(block, area);

        let (port, count, resolvers) = self.engines.game_dns_summary();
        let entries = [
            (
                "Flux route racing",
                format!(
                    "Smart race: {} (per-network latency memory)",
                    if self.engines.bundle.auto.smart_race {
                        "ON"
                    } else {
                        "OFF"
                    }
                ),
            ),
            (
                "Clean IP scanner",
                "Press Enter to open the IP Scanner tab".into(),
            ),
            (
                "Game DNS",
                format!("127.0.0.1:{port} · {count} built-in resolvers"),
            ),
        ];

        let mut lines = Vec::new();
        for (i, (title, sub)) in entries.iter().enumerate() {
            let selected = i == self.engines.tools_cursor;
            let style = if selected {
                Style::default()
                    .bg(self.theme.surface_hi)
                    .fg(self.theme.accent_bright)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(self.theme.text)
            };
            lines.push(Line::styled(format!("  {title:<20} {sub}"), style));
        }
        lines.push(Line::from(""));
        lines.push(Line::styled(
            "  Built-in Game DNS resolvers:",
            Style::default().fg(self.theme.muted),
        ));
        for r in resolvers {
            lines.push(Line::styled(
                format!("    · {r}"),
                Style::default().fg(self.theme.text),
            ));
        }
        if inner.height > 1 {
            let hint_area = Rect::new(inner.x, inner.y + inner.height - 1, inner.width, 1);
            let body_area = Rect::new(inner.x, inner.y, inner.width, inner.height - 1);
            frame.render_widget(Paragraph::new(lines), body_area);
            frame.render_widget(
                Paragraph::new(Span::styled(
                    " ↑/↓ Move  ↵ Activate  Esc Back",
                    Style::default().fg(self.theme.muted),
                )),
                hint_area,
            );
        }
    }
}

fn centered_box(host: Rect, max_w: u16, max_h: u16) -> Rect {
    let width = host.width.saturating_sub(4).min(max_w).max(20);
    let height = host.height.saturating_sub(2).min(max_h).max(8);
    Rect {
        x: host.x + (host.width.saturating_sub(width)) / 2,
        y: host.y + (host.height.saturating_sub(height)) / 2,
        width,
        height,
    }
}
