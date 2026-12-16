//! Home: the kill switch chip, the connect button and what the connection is doing, one
//! banner slot, the profile menu, and the connection card (live figures, details, gateway).

use eframe::egui::{self, Align2, CornerRadius, Rect, Sense, Shadow, Ui, pos2, vec2};
use polytunnel_core::ipc::{KillSwitchMode, KillSwitchSettings, Status};
use polytunnel_core::profile::{Profile, ZscalerProfile};

use super::profiles::{GatewayMode, gateway_mode};
use super::{body, body_at};
use crate::connect;
use crate::gui::icons::{self, Icon};
use crate::gui::integrations::{self, Gateways};
use crate::gui::widgets::{self, Banner, Kind as Button, Lead, Mood, Tone};
use crate::gui::{App, Confirm, Level, Page, active_profile, bytes, elapsed, theme};

/// What Home shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// No profiles yet.
    First,
    /// The service has not answered yet.
    Checking,
    Idle,
    /// Lockdown is on and nothing is connected: no internet.
    Lockdown,
    /// The connection dropped and the kill switch holds traffic.
    Blocked,
    Connecting,
    /// A question is open (sign-in, code, key, certificate).
    Waiting,
    /// Sign-in is in the browser.
    Browser,
    /// Sign-in is in Polytunnel's window because the kill switch holds traffic.
    Held,
    Connected,
    Limited,
    Reconnecting,
    Disconnecting,
    Failed,
    Service,
}

/// What the big button does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Connect,
    Cancel,
    Disconnect,
    TryAgain,
    Nothing,
}

/// The hero for `state`: button mood and label, the action, the state word and its colour
/// (None: the normal text colour).
pub fn hero_of(state: State) -> (Mood, &'static str, Action, &'static str) {
    match state {
        State::First | State::Idle => (Mood::Cta, "Connect", Action::Connect, "Not connected"),
        State::Checking => (Mood::Busy, "", Action::Nothing, "Checking…"),
        State::Lockdown => (Mood::Cta, "Connect", Action::Connect, "Internet blocked"),
        State::Blocked => (
            Mood::Blocked,
            "Try again",
            Action::TryAgain,
            "Internet blocked",
        ),
        State::Connecting => (Mood::Busy, "Cancel", Action::Cancel, "Connecting…"),
        State::Waiting | State::Browser | State::Held => {
            (Mood::Busy, "Cancel", Action::Cancel, "Waiting for you")
        }
        State::Connected => (Mood::Good, "Disconnect", Action::Disconnect, "Connected"),
        State::Limited => (
            Mood::Warn,
            "Disconnect",
            Action::Disconnect,
            "Connected, limited",
        ),
        State::Reconnecting => (
            Mood::WarnSpin,
            "Disconnect",
            Action::Disconnect,
            "Reconnecting…",
        ),
        State::Disconnecting => (Mood::Busy, "", Action::Nothing, "Disconnecting…"),
        State::Failed => (Mood::Bad, "Try again", Action::TryAgain, "Couldn't connect"),
        State::Service => (Mood::Off, "Connect", Action::Nothing, "Service stopped"),
    }
}

/// A short title for a failure message (the banner's first line).
pub fn failure_title(message: &str) -> &'static str {
    let m = message.to_ascii_lowercase();
    if m.contains("certificate") {
        "The gateway's certificate wasn't trusted"
    } else if m.contains("authentication") || m.contains("rejected") || m.contains("password") {
        "The gateway rejected the sign-in"
    } else if m.contains("cannot be reached")
        || m.contains("network error")
        || m.contains("timed out")
    {
        "Couldn't reach the gateway"
    } else {
        "The connection couldn't be set up"
    }
}

/// What to do about a failure (the banner's second sentence).
pub fn failure_hint(message: &str) -> &'static str {
    match failure_title(message) {
        "Couldn't reach the gateway" => "Check your internet connection, then try again.",
        "The gateway rejected the sign-in" => "Check your username and password, then try again.",
        "The gateway's certificate wasn't trusted" => {
            "Ask IT whether the gateway's certificate changed."
        }
        _ => "Open Details to see what happened.",
    }
}

/// The tunnel in plain words.
fn tunnel_name(transport: &str) -> String {
    match transport.to_ascii_lowercase().as_str() {
        "esp" => "Fast (UDP, ESP)".into(),
        "tls" => "Steady (TCP, TLS)".into(),
        "ppp" => "TCP (PPP over TLS)".into(),
        other => other.to_uppercase(),
    }
}

/// Does "Find a profile" text `needle` match a profile (its name or a server, any case)?
fn found(needle: &str, name: &str, servers: &[String]) -> bool {
    let needle = needle.trim().to_lowercase();
    needle.is_empty()
        || name.to_lowercase().contains(&needle)
        || servers.iter().any(|s| s.to_lowercase().contains(&needle))
}

/// The pinned bar's status: a dot in the hero's colour, or its spinning arc while busy.
fn status_dot(ui: &Ui, center: egui::Pos2, mood: Mood) {
    let p = widgets::pal(ui);
    let painter = ui.painter();
    match mood {
        Mood::Busy | Mood::WarnSpin => {
            let (soft, strong) = if mood == Mood::Busy {
                (p.accent_soft, p.accent)
            } else {
                (p.amber_soft, p.amber)
            };
            painter.circle_stroke(center, 7.0, egui::Stroke::new(2.0, soft));
            let t = ui.input(|i| i.time) as f32;
            let start = (t / 1.1).fract() * std::f32::consts::TAU;
            painter.add(egui::Shape::line(
                icons::arc(center, 7.0, start, std::f32::consts::TAU * 0.3, 16),
                egui::Stroke::new(2.0, strong),
            ));
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(16));
        }
        Mood::Cta | Mood::Off => {
            painter.circle_stroke(center, 5.0, egui::Stroke::new(1.5, p.text3));
        }
        _ => {
            let color = match mood {
                Mood::Good => p.green,
                Mood::Warn | Mood::Blocked => p.amber,
                _ => p.red,
            };
            painter.circle_filled(center, 5.0, color);
        }
    }
}

/// The current profile's pill on its row, for `state`.
fn row_pill(state: State) -> Option<(&'static str, Tone)> {
    match state {
        State::Connecting => Some(("Connecting…", Tone::Accent)),
        State::Waiting | State::Browser | State::Held => Some(("Waiting", Tone::Accent)),
        State::Connected => Some(("Connected", Tone::Good)),
        State::Limited => Some(("Limited", Tone::Warn)),
        State::Reconnecting => Some(("Reconnecting…", Tone::Warn)),
        State::Failed => Some(("Failed", Tone::Bad)),
        State::Blocked => Some(("Dropped", Tone::Warn)),
        _ => None,
    }
}

/// The profile menu shows "Find a profile" with more profiles than this.
const FIND_FROM: usize = 6;

/// "Find a profile"'s id.
const FIND_ID: &str = "home-find";

/// The profile menu's id (Ctrl+F opens it).
const MENU_ID: &str = "home-profile-menu";

/// A row of the profile menu, and its footer.
const MENU_ROW: f32 = 56.0;
const MENU_FOOTER: f32 = 48.0;

/// The bar pinned under the header once the hero has scrolled away.
const BAR_HEIGHT: f32 = 56.0;

/// Where Home keeps the hero's and the cards' heights from the last pass.
const SIZES_ID: &str = "home-sizes";

/// Keeps Home's measured heights. When one changed (a banner came, a card opened), the pass
/// runs again so nothing is drawn out of place; not on two frames in a row, though: while a
/// card's opening is animated, last frame's heights are close enough.
fn settle(ctx: &egui::Context, now: (f32, f32), before: (f32, f32)) {
    if (now.0 - before.0).abs() < 0.5 && (now.1 - before.1).abs() < 0.5 {
        return;
    }
    ctx.data_mut(|d| d.insert_temp(egui::Id::unique(SIZES_ID), now));
    let frame = ctx.cumulative_frame_nr();
    let last_id = egui::Id::unique(SIZES_ID).with("discarded");
    let last = ctx.data(|d| d.get_temp::<u64>(last_id));
    if last != Some(frame.wrapping_sub(1)) {
        ctx.data_mut(|d| d.insert_temp(last_id, frame));
        ctx.request_discard("Home: place the cards at the bottom");
    }
}

/// Things pressed on Home, done after drawing.
enum Do {
    Hero(Action),
    /// Back to the top of Home (the pinned bar).
    Top,
    Connect(String),
    Select(String),
    Go(Page),
    Settings,
    Activity,
    Install(String),
    UpdateLater,
    SaveReport,
    Dismiss,
    Unblock,
    WhileConnected,
    StartService,
    AddProfile,
    Import,
    ToggleDetails,
    OpenBrowser,
    PasteToggle,
    UsePaste,
    /// Zscaler: open Zscaler's check page in the browser.
    CheckProxy,
}

impl App {
    /// The state Home shows now.
    pub(in crate::gui) fn home_state(&self) -> State {
        if self.profiles.profiles.is_empty() && self.load_error.is_none() && self.worker.is_none() {
            return State::First;
        }
        let busy = || {
            if self.browser.is_some() {
                State::Browser
            } else if self.signin_held {
                State::Held
            } else if self.prompt.is_some()
                || matches!(&self.status, Some(Ok(Status::NeedsInput { .. })))
            {
                State::Waiting
            } else {
                State::Connecting
            }
        };
        let mode = self.killswitch.as_ref().map(|(s, _, _)| s.mode);
        // A Zscaler profile needs no service: without it, it is only "not connected".
        let idle = Ok(Status::Idle {});
        let status = match &self.status {
            Some(Err(_)) if self.current_is_proxy() => Some(&idle),
            other => other.as_ref(),
        };
        match status {
            None => State::Checking,
            Some(Err(_)) => State::Service,
            Some(Ok(status)) => match status {
                _ if self.worker.is_some()
                    && !matches!(
                        status,
                        Status::Connected { .. } | Status::Reconnecting { .. }
                    ) =>
                {
                    busy()
                }
                Status::Connecting { .. } | Status::NeedsInput { .. } => busy(),
                Status::Connected { notice: None, .. } => State::Connected,
                Status::Connected { .. } => State::Limited,
                Status::Reconnecting { .. } => State::Reconnecting,
                Status::Disconnecting { .. } => State::Disconnecting,
                Status::Failed { .. } => State::Failed,
                Status::Idle {} => {
                    if mode == Some(KillSwitchMode::Always) {
                        State::Lockdown
                    } else if self.traffic_held() {
                        State::Blocked
                    } else if self
                        .last_attempt
                        .as_ref()
                        .is_some_and(|a| a.result.is_err() && !a.dismissed)
                    {
                        State::Failed
                    } else {
                        State::Idle
                    }
                }
            },
        }
    }

    /// Is Home's profile a Zscaler one (the system proxy, not a tunnel)?
    fn current_is_proxy(&self) -> bool {
        self.current_profile()
            .and_then(|name| self.profiles.get(&name))
            .is_some_and(|p| matches!(p, Profile::Zscaler(_)))
    }

    /// The failure Home shows (the service's, or this window's last attempt).
    fn failure_message(&self) -> String {
        match &self.status {
            Some(Ok(Status::Failed { message, .. })) => message.clone(),
            _ => self
                .last_attempt
                .as_ref()
                .and_then(|a| a.result.clone().err())
                .unwrap_or_default(),
        }
    }

    pub(in crate::gui) fn home_page(&mut self, ui: &mut Ui) {
        let state = self.home_state();
        let mut todo: Vec<Do> = Vec::new();
        self.home_header(ui, state, &mut todo);
        if state == State::First {
            self.first_run(ui, &mut todo);
        } else {
            // Ctrl+F: the profile menu, ready to type into.
            if ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::F)) {
                self.home_find = true;
            }
            let to_top = std::mem::take(&mut self.home_to_top);
            let mut word_bottom = 0.0;
            let ((), scrolled) = body_at(ui, "home", self.home_scroll.take(), |ui| {
                let top = ui.next_widget_position().y;
                if to_top {
                    ui.scroll_to_rect(
                        Rect::from_min_size(pos2(ui.max_rect().left(), top), vec2(1.0, 1.0)),
                        Some(egui::Align::TOP),
                    );
                }
                // No empty band under everything: the cards sit at the bottom, near the
                // window's edge, and the hero in the middle of the height they leave.
                let (hero_h, cards_h) = ui
                    .ctx()
                    .data(|d| d.get_temp::<(f32, f32)>(egui::Id::unique(SIZES_ID)))
                    .unwrap_or_default();
                // The body keeps 16 points under the cards.
                let spare = (ui.clip_rect().height() - 16.0 - hero_h - cards_h).max(0.0);
                ui.add_space(spare / 2.0);
                let hero_top = ui.next_widget_position().y;
                word_bottom = self.hero(ui, state, &mut todo) - top;
                let hero_now = ui.next_widget_position().y - hero_top;
                ui.add_space(spare / 2.0);
                let cards_top = ui.next_widget_position().y;
                self.banner_slot(ui, state, &mut todo);
                self.profile_picker(ui, state, &mut todo);
                self.connection_card(ui, state, &mut todo);
                let cards_now = ui.next_widget_position().y - cards_top;
                settle(ui.ctx(), (hero_now, cards_now), (hero_h, cards_h));
            });
            self.pinned_bar(ui, state, &scrolled, word_bottom, &mut todo);
        }
        let ctx = ui.ctx().clone();
        for action in todo {
            self.home_do(&ctx, state, action);
        }
    }

    fn home_header(&self, ui: &mut Ui, state: State, todo: &mut Vec<Do>) {
        let p = widgets::pal(ui);
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 52.0), Sense::hover());
        widgets::place(
            ui,
            egui::UiBuilder::new()
                .max_rect(Rect::from_min_max(
                    pos2(rect.left() + 16.0, rect.top()),
                    pos2(rect.right() - 12.0, rect.bottom()),
                ))
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
            |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if state != State::First
                    && let Some((settings, active, _)) = &self.killswitch
                {
                    // A Zscaler connection is a proxy: the kill switch has no tunnel to hold to.
                    let proxy = self
                        .status
                        .as_ref()
                        .and_then(|s| s.as_ref().ok())
                        .is_some_and(crate::zscaler::is_proxy);
                    let connected = !proxy
                        && matches!(
                            state,
                            State::Connected | State::Limited | State::Reconnecting
                        );
                    let (icon, text, warn) = match settings.mode {
                        KillSwitchMode::Off => (Icon::Shield, "Kill switch off", false),
                        KillSwitchMode::Always => (Icon::Lock, "Lockdown", true),
                        KillSwitchMode::Connected if connected => {
                            (Icon::ShieldCheck, "Kill switch on", false)
                        }
                        KillSwitchMode::Connected if *active => {
                            (Icon::Shield, "Blocking internet", true)
                        }
                        KillSwitchMode::Connected => (Icon::Shield, "Kill switch ready", false),
                    };
                    if widgets::chip(ui, icon, text, warn)
                        .on_hover_text("Kill switch settings")
                        .clicked()
                    {
                        todo.push(Do::Settings);
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::icon_button(ui, Icon::Gear, "Settings", 36.0, None).clicked() {
                        todo.push(Do::Settings);
                    }
                    let problem = matches!(state, State::Service | State::Blocked)
                        || self
                            .last_attempt
                            .as_ref()
                            .is_some_and(|a| a.result.is_err() && !a.dismissed);
                    let tip = if problem {
                        "Activity: the last attempt failed"
                    } else {
                        "Activity"
                    };
                    if widgets::icon_button(ui, Icon::Log, tip, 36.0, problem.then_some(p.red))
                        .clicked()
                    {
                        todo.push(Do::Activity);
                    }
                });
            },
        );
    }

    fn first_run(&mut self, ui: &mut Ui, todo: &mut Vec<Do>) {
        let p = widgets::pal(ui);
        if cfg!(windows) && self.import_count.is_none() && !self.fake {
            self.import_count = Some(
                crate::forticlient::ssl_tunnels().len()
                    + crate::forticlient::ipsec_tunnels().tunnels.len(),
            );
        }
        let found = if self.fake {
            2
        } else {
            self.import_count.unwrap_or(0)
        };
        body(ui, "first", |ui| {
            let height = ui.available_height().max(480.0);
            let content = 88.0 + 24.0 + 32.0 + 8.0 + 40.0 + 32.0 + 36.0 + 8.0 + 36.0 + 16.0 + 16.0;
            ui.add_space(((height - content) / 2.0 - 24.0).max(16.0));
            ui.vertical_centered(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(88.0, 88.0), Sense::hover());
                ui.painter().add(
                    Shadow {
                        offset: [0, 12],
                        blur: 28,
                        spread: 0,
                        color: p.accent_shadow,
                    }
                    .as_shape(r.shrink(4.0), CornerRadius::same(20)),
                );
                let logo = widgets::logo_texture(ui.ctx());
                ui.painter().image(
                    logo.id(),
                    r,
                    Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                    egui::Color32::WHITE,
                );
                ui.add_space(24.0);
                ui.label(
                    egui::RichText::new("Welcome to Polytunnel")
                        .font(theme::semibold(26.0))
                        .color(p.text),
                );
                ui.add_space(8.0);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(
                            "Add your organization's VPN once. After that, connecting is one \
                             click.",
                        )
                        .size(14.0)
                        .color(p.text2),
                    )
                    .wrap(),
                );
            });
            ui.add_space(32.0);
            if widgets::button_block(ui, Button::Primary, "Add a profile", Some(Icon::Plus))
                .clicked()
            {
                todo.push(Do::AddProfile);
            }
            if cfg!(windows) && found > 0 {
                ui.add_space(8.0);
                let label = format!("Import from FortiClient · {found} found");
                if widgets::button_block(ui, Button::Secondary, &label, Some(Icon::Download))
                    .clicked()
                {
                    todo.push(Do::Import);
                }
            }
            ui.add_space(16.0);
            let names: Vec<&str> = integrations::ALL.iter().map(|i| i.name).collect();
            ui.vertical_centered(|ui| {
                ui.label(
                    egui::RichText::new(format!("Works with {}.", names.join(" and ")))
                        .size(12.0)
                        .color(p.text3),
                );
            });
        });
    }

    /// The big button, the state and the line under it; returns the bottom of the state word.
    fn hero(&self, ui: &mut Ui, state: State, todo: &mut Vec<Do>) -> f32 {
        let p = widgets::pal(ui);
        let (mood, label, action, word) = hero_of(state);
        let current = self.current_profile();
        let profile = current.as_deref().and_then(|n| self.profiles.get(n));
        // The main server only: the gateway row below says how many backups there are.
        let hosts = profile
            .and_then(|pr| integrations::servers(pr).into_iter().next())
            .map(|s| s.trim_start_matches("https://").to_string())
            .unwrap_or_default();
        let name = current.clone().unwrap_or_default();
        let proxy = matches!(profile, Some(Profile::Zscaler(_)));
        let server = match &self.status {
            Some(Ok(Status::Connected { server, .. } | Status::Reconnecting { server, .. })) => {
                server.clone()
            }
            _ => hosts.clone(),
        };
        let line = match state {
            State::Connecting if proxy => "Setting the proxy…".into(),
            // Connecting shows its steps here instead.
            State::Checking | State::Disconnecting | State::Connecting => String::new(),
            State::Idle | State::Failed if name.is_empty() => "Choose a profile below.".into(),
            State::Idle | State::Failed => format!("{name} · {hosts}"),
            State::Lockdown => "Lockdown is on. Connect to use the internet.".into(),
            State::Blocked => format!("{name} dropped, so the kill switch is holding traffic."),
            State::Waiting => format!("{name} needs your sign-in."),
            State::Browser => format!("Finish signing in to {name} in your browser."),
            State::Held => format!("Sign in to {name} in the Polytunnel window."),
            State::Connected | State::Limited => format!("{name} · {server}"),
            State::Reconnecting => match &self.status {
                Some(Ok(Status::Reconnecting { attempt, .. })) => {
                    let left = self
                        .reconnect_started
                        .map_or(300, |t| 300u64.saturating_sub(t.elapsed().as_secs()));
                    format!(
                        "{name} · attempt {attempt} · trying until {}",
                        crate::gui::clock_in(left)
                    )
                }
                _ => name.clone(),
            },
            State::Service => "Connecting needs the Polytunnel service.".into(),
            State::First => String::new(),
        };
        let word_color = match state {
            State::Failed => p.red_text,
            State::Blocked | State::Lockdown => p.amber_text,
            State::Service => p.text2,
            _ => p.text,
        };
        let connected = matches!(state, State::Connected | State::Limited);
        let light_on = if matches!(mood, Mood::Good | Mood::Warn) {
            ui.ctx()
                .animate_bool_with_time(egui::Id::unique("hero-light"), connected, 0.24)
        } else {
            1.0
        };
        let mut word_bottom = 0.0;
        ui.add_space(4.0);
        ui.vertical_centered(|ui| {
            let response = widgets::hero_button(ui, mood, label, light_on);
            let response = match action {
                Action::Connect => response.on_hover_text("Connect"),
                Action::Cancel => response.on_hover_text("Stop connecting"),
                Action::Disconnect => response.on_hover_text("Disconnect"),
                Action::TryAgain => response.on_hover_text("Try again"),
                Action::Nothing if state == State::Service => {
                    response.on_hover_text("Connecting needs the Polytunnel service")
                }
                Action::Nothing => response,
            };
            if response.clicked() && action != Action::Nothing {
                todo.push(Do::Hero(action));
            }
            ui.add_space(12.0);
            word_bottom = ui
                .label(
                    egui::RichText::new(word)
                        .font(theme::semibold(26.0))
                        .color(word_color),
                )
                .rect
                .bottom();
            // One line under the word, the same height in every state, so the profile field
            // under the hero never moves: the profile and server, or while connecting, the
            // steps (the field names the profile).
            ui.add_space(4.0);
            let (slot, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), 24.0), Sense::hover());
            if state == State::Connecting && !proxy {
                self.steps(ui, slot);
            } else if !line.is_empty() {
                ui.put(
                    slot,
                    egui::Label::new(egui::RichText::new(&line).size(14.0).color(p.text2))
                        .truncate(),
                );
            }
        });
        ui.add_space(16.0);
        word_bottom
    }

    /// The connecting steps (gateway found, signing in, tunnel), centred in `slot`.
    fn steps(&self, ui: &mut Ui, slot: Rect) {
        let p = widgets::pal(ui);
        // The window signs in first; then the service brings the tunnel up.
        let tunnel =
            matches!(&self.status, Some(Ok(Status::Connecting { .. }))) && self.worker.is_none();
        let steps = [
            (Icon::Check, "Gateway found", true, false),
            (
                if tunnel { Icon::Check } else { Icon::Refresh },
                "Signing in",
                tunnel,
                !tunnel,
            ),
            (
                if tunnel { Icon::Refresh } else { Icon::Lock },
                "Tunnel",
                false,
                tunnel,
            ),
        ];
        let font = theme::regular(12.0);
        let semi = theme::semibold(12.0);
        let widths: Vec<f32> = steps
            .iter()
            .map(|(_, t, _, now)| {
                20.0 + ui
                    .painter()
                    .layout_no_wrap(
                        t.to_string(),
                        if *now { semi.clone() } else { font.clone() },
                        p.text,
                    )
                    .size()
                    .x
            })
            .collect();
        let total: f32 = widths.iter().sum::<f32>() + 16.0 * 2.0;
        let rect = Rect::from_center_size(slot.center(), vec2(slot.width(), 16.0));
        let mut x = rect.center().x - total / 2.0;
        for ((icon, text, done, now), w) in steps.iter().zip(widths) {
            let ink = if *now {
                p.accent
            } else if *done {
                p.text2
            } else {
                p.text3
            };
            icons::paint(
                ui.painter(),
                Rect::from_min_size(pos2(x, rect.top()), vec2(16.0, 16.0)),
                *icon,
                ink,
            );
            ui.painter().text(
                pos2(x + 20.0, rect.center().y),
                Align2::LEFT_CENTER,
                *text,
                if *now { semi.clone() } else { font.clone() },
                ink,
            );
            x += w + 16.0;
        }
    }

    fn banner_slot(&mut self, ui: &mut Ui, state: State, todo: &mut Vec<Do>) {
        let ks_on = self
            .killswitch
            .as_ref()
            .is_some_and(|(s, _, _)| s.mode != KillSwitchMode::Off);
        let before = ui.cursor().top();
        match state {
            State::Idle | State::Lockdown if self.update.is_some() && !self.update_later => {
                let version = self.update.clone().unwrap_or_default();
                widgets::banner(
                    ui,
                    Banner::Info,
                    Icon::Download,
                    &format!("Polytunnel {version} is ready"),
                    "Installs in about a minute and reopens by itself.",
                    |ui| {
                        if widgets::button(ui, Button::Secondary, "Install now", None, true)
                            .clicked()
                        {
                            todo.push(Do::Install(version.clone()));
                        }
                        if widgets::button(ui, Button::Quiet, "Later", None, true).clicked() {
                            todo.push(Do::UpdateLater);
                        }
                    },
                );
            }
            _ => {}
        }
        match state {
            State::Limited => {
                let notice = match &self.status {
                    Some(Ok(Status::Connected {
                        notice: Some(n), ..
                    })) => n.clone(),
                    _ => String::new(),
                };
                widgets::banner(
                    ui,
                    Banner::Warn,
                    Icon::Warning,
                    "Some sites may be blocked",
                    &format!("{notice} Send IT the report."),
                    |ui| {
                        if widgets::button(
                            ui,
                            Button::Secondary,
                            "Save report for IT",
                            Some(Icon::Download),
                            true,
                        )
                        .clicked()
                        {
                            todo.push(Do::SaveReport);
                        }
                        if widgets::button(ui, Button::Quiet, "Details", None, true).clicked() {
                            todo.push(Do::Activity);
                        }
                    },
                );
            }
            State::Reconnecting => widgets::banner(
                ui,
                Banner::Info,
                Icon::Info,
                "Your network changed",
                if ks_on {
                    "Polytunnel reconnects with the same sign-in. The kill switch holds traffic \
                     meanwhile."
                } else {
                    "Polytunnel reconnects with the same sign-in."
                },
                |_| {},
            ),
            State::Failed => {
                let message = self.failure_message();
                widgets::banner(
                    ui,
                    Banner::Bad,
                    Icon::Error,
                    failure_title(&message),
                    &format!(
                        "{}. {}",
                        message
                            .split(" (")
                            .next()
                            .unwrap_or(&message)
                            .trim_end_matches('.'),
                        failure_hint(&message)
                    ),
                    |ui| {
                        if widgets::button(ui, Button::Secondary, "Details", None, true).clicked() {
                            todo.push(Do::Activity);
                        }
                        if widgets::button(ui, Button::Quiet, "Dismiss", None, true).clicked() {
                            todo.push(Do::Dismiss);
                        }
                    },
                );
            }
            State::Blocked => widgets::banner(
                ui,
                Banner::Warn,
                Icon::Shield,
                "Nothing leaves this PC until the VPN is back",
                "Try again, or unblock to use the internet without the VPN.",
                |ui| {
                    if widgets::button(
                        ui,
                        Button::Secondary,
                        "Unblock until I reconnect",
                        None,
                        true,
                    )
                    .clicked()
                    {
                        todo.push(Do::Unblock);
                    }
                },
            ),
            State::Lockdown => widgets::banner(
                ui,
                Banner::Warn,
                Icon::Lock,
                "Lockdown keeps the internet off without the VPN",
                "Hotel and airport Wi-Fi sign-in pages won't load either.",
                |ui| {
                    if widgets::button(
                        ui,
                        Button::Secondary,
                        "Switch to While connected",
                        None,
                        true,
                    )
                    .clicked()
                    {
                        todo.push(Do::WhileConnected);
                    }
                },
            ),
            State::Service => widgets::banner(
                ui,
                Banner::Bad,
                Icon::Error,
                "The Polytunnel service isn't running",
                "It normally restarts by itself. Starting it needs administrator approval.",
                |ui| {
                    if widgets::button(
                        ui,
                        Button::Secondary,
                        "Start service",
                        Some(Icon::Uac),
                        true,
                    )
                    .clicked()
                    {
                        todo.push(Do::StartService);
                    }
                    if widgets::button(ui, Button::Quiet, "Details", None, true).clicked() {
                        todo.push(Do::Activity);
                    }
                },
            ),
            State::Held => {
                let lockdown = self
                    .killswitch
                    .as_ref()
                    .is_some_and(|(s, _, _)| s.mode == KillSwitchMode::Always);
                widgets::banner(
                    ui,
                    Banner::Info,
                    Icon::Info,
                    "Your browser is offline for now",
                    if lockdown {
                        "Lockdown keeps traffic inside the VPN, so sign-in opens in Polytunnel's \
                         own window instead."
                    } else {
                        "The kill switch is holding traffic, so sign-in opens in Polytunnel's own \
                         window instead."
                    },
                    |_| {},
                );
            }
            State::Browser => self.browser_card(ui, todo),
            _ => {}
        }
        if ui.cursor().top() > before + 1.0 {
            ui.add_space(8.0);
        }
    }

    /// While sign-in is in the browser: open it again, or paste the sign-in link.
    fn browser_card(&mut self, ui: &mut Ui, todo: &mut Vec<Do>) {
        let p = widgets::pal(ui);
        let paste_open = ui.data(|d| {
            d.get_temp::<bool>(egui::Id::unique("paste-open"))
                .unwrap_or(false)
        });
        let Some(browser) = &mut self.browser else {
            return;
        };
        widgets::card(ui, true, |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(
                egui::RichText::new("Didn't see the page?")
                    .font(theme::semibold(14.0))
                    .color(p.text),
            );
            let text = match &browser.not_opened {
                None => {
                    "Open it again, or paste the sign-in link from a browser on another device."
                        .to_string()
                }
                Some(e) => {
                    format!("The browser couldn't be opened ({e}). Copy the link into a browser.")
                }
            };
            ui.add(
                egui::Label::new(egui::RichText::new(text).size(12.0).color(
                    if browser.not_opened.is_some() {
                        p.red_text
                    } else {
                        p.text2
                    },
                ))
                .wrap(),
            );
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
                if widgets::button(
                    ui,
                    Button::Secondary,
                    "Open the page again",
                    Some(Icon::External),
                    true,
                )
                .clicked()
                {
                    todo.push(Do::OpenBrowser);
                }
                if widgets::button(
                    ui,
                    Button::Secondary,
                    "Paste the sign-in link",
                    Some(Icon::Paste),
                    true,
                )
                .clicked()
                {
                    todo.push(Do::PasteToggle);
                }
            });
            if paste_open {
                ui.add_space(12.0);
                ui.spacing_mut().item_spacing.y = 0.0;
                widgets::Field::new("Sign-in link or the final page's source")
                    .hint("globalprotectcallback:…")
                    .error(browser.paste_error.as_deref())
                    .show(ui, &mut browser.pasted);
                ui.add_space(8.0);
                let ready = !browser.pasted.trim().is_empty();
                ui.add_enabled_ui(ready, |ui| {
                    if widgets::button(ui, Button::Primary, "Use it", None, true).clicked() {
                        todo.push(Do::UsePaste);
                    }
                });
            }
        });
        ui.add_space(8.0);
    }

    fn connection_card(&self, ui: &mut Ui, state: State, todo: &mut Vec<Do>) {
        let Some(name) = self.current_profile() else {
            return;
        };
        let Some(profile) = self.profiles.get(&name).cloned() else {
            return;
        };
        if matches!(state, State::Checking) {
            return;
        }
        if let Profile::Zscaler(z) = &profile {
            self.proxy_card(ui, state, z, todo);
            return;
        }
        let live = match &self.status {
            Some(Ok(Status::Connected {
                server,
                addresses,
                transport,
                since_unix,
                notice,
                gateway,
                bytes_in,
                bytes_out,
                ..
            })) if matches!(state, State::Connected | State::Limited) => Some((
                server.clone(),
                addresses.join(", "),
                connect::transport_name(transport),
                *since_unix,
                notice.is_some(),
                gateway.clone(),
                *bytes_in,
                *bytes_out,
            )),
            _ => None,
        };
        widgets::card(ui, false, |ui| {
            let mut first = true;
            if let Some((server, addresses, tunnel, since, limited, gateway, rx, tx)) = &live {
                if widgets::stats_row(
                    ui,
                    &bytes(*rx),
                    &bytes(*tx),
                    &elapsed(*since),
                    self.details_open,
                )
                .clicked()
                {
                    todo.push(Do::ToggleDetails);
                }
                if self.details_open {
                    let p = widgets::pal(ui);
                    widgets::value_row(ui, "Server", server, None);
                    if let Some(gateway) = gateway {
                        widgets::value_row(ui, "Gateway address", gateway, None);
                    }
                    widgets::value_row(ui, "Your VPN address", addresses, None);
                    widgets::value_row(ui, "Tunnel", &tunnel_name(tunnel), None);
                    if let Profile::GlobalProtect(_) = &profile {
                        let (text, ink) = if *limited {
                            ("Limited", Some(p.amber_text))
                        } else {
                            ("Passed", None)
                        };
                        widgets::value_row(ui, "Device check", text, ink);
                    }
                }
                first = false;
            }
            self.gateway_row(ui, &name, &profile, first, todo);
        });
    }

    /// A Zscaler profile's card: while connected, what the proxy does and "Check" (opens
    /// Zscaler's page in the browser, only when clicked); the PAC file's server.
    fn proxy_card(&self, ui: &mut Ui, state: State, profile: &ZscalerProfile, todo: &mut Vec<Do>) {
        let connected = matches!(state, State::Connected | State::Limited);
        let host = polytunnel_core::profile::host_of(&profile.pac_url);
        widgets::card(ui, false, |ui| {
            if connected {
                let p = widgets::pal(ui);
                egui::Frame::NONE
                    .inner_margin(egui::Margin::same(16))
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(crate::zscaler::CONNECTED)
                                    .font(theme::semibold(14.0))
                                    .color(p.text),
                            )
                            .wrap(),
                        );
                        let line = match &profile.cloud {
                            Some(cloud) => format!(
                                "Private company apps (ZPA) aren't covered. Check opens \
                                 Zscaler's page, which should name {cloud}."
                            ),
                            None => "Private company apps (ZPA) aren't covered. Check opens \
                                     Zscaler's page in your browser."
                                .to_string(),
                        };
                        ui.add(
                            egui::Label::new(egui::RichText::new(line).size(12.0).color(p.text2))
                                .wrap(),
                        );
                        ui.add_space(8.0);
                        if widgets::button(
                            ui,
                            Button::Secondary,
                            "Check",
                            Some(Icon::External),
                            true,
                        )
                        .on_hover_text(crate::zscaler::CHECK_URL)
                        .clicked()
                        {
                            todo.push(Do::CheckProxy);
                        }
                    });
                widgets::value_row(ui, "PAC address", &host, None);
            } else {
                widgets::nav_row(
                    ui,
                    "PAC address",
                    &host,
                    None,
                    true,
                    profile.cloud.is_none(),
                );
            }
            if let Some(cloud) = &profile.cloud {
                widgets::value_row(ui, "Zscaler cloud", cloud, None);
            }
        });
    }

    /// The gateway row, from what the profile's integration can do.
    fn gateway_row(
        &self,
        ui: &mut Ui,
        name: &str,
        profile: &Profile,
        first: bool,
        todo: &mut Vec<Do>,
    ) {
        let (_, t) = integrations::of(profile);
        match (t.gateways, profile) {
            (Gateways::Ranked, Profile::GlobalProtect(gp)) => {
                let connected_to = match &self.status {
                    Some(Ok(Status::Connected {
                        profile: active,
                        server,
                        ..
                    })) if active == name => Some(server.clone()),
                    _ => None,
                };
                let value = match (gateway_mode(gp), &gp.gateway, &gp.preferred_gateway) {
                    (GatewayMode::Always, Some(g), _) => format!("Only {g}"),
                    (GatewayMode::Prefer, _, Some(g)) => format!("Prefer {g}"),
                    _ => match connected_to {
                        Some(server) => format!("Fastest · {server}"),
                        None => "Fastest".into(),
                    },
                };
                if widgets::nav_row(ui, "Gateway", &value, Some(Icon::ChevronRight), first, true)
                    .on_hover_text("Choose the gateway")
                    .clicked()
                {
                    todo.push(Do::Go(Page::Gateways(name.to_string())));
                }
            }
            _ => {
                let servers = integrations::servers(profile);
                let value = integrations::hosts_line(&servers);
                let label = "Gateway";
                let chevron = (servers.len() > 1).then_some(Icon::ChevronRight);
                if widgets::nav_row(ui, label, &value, chevron, first, true).clicked()
                    && chevron.is_some()
                {
                    todo.push(Do::Go(Page::GatewayOrder(name.to_string())));
                }
            }
        }
    }

    /// The profile menu: the current profile, as a field; clicked, every profile opens over
    /// the page, always in the same order (as in the tray menu), with "Find a profile" when
    /// there are many, then Manage and Add. Choosing one makes it the hero's profile; while a
    /// connection is up, choosing another switches to it.
    fn profile_picker(&mut self, ui: &mut Ui, state: State, todo: &mut Vec<Do>) {
        if let Some(e) = &self.load_error {
            widgets::banner(
                ui,
                Banner::Bad,
                Icon::Error,
                "Your profiles file could not be read",
                &format!(
                    "{e}\nFix or remove it, then reopen Polytunnel. Nothing is changed until then."
                ),
                |_| {},
            );
            ui.add_space(8.0);
            return;
        }
        let Some(current) = self.current_profile() else {
            return;
        };
        let Some(profile) = self.profiles.get(&current) else {
            return;
        };
        let p = widgets::pal(ui);
        let ctx = ui.ctx().clone();
        let menu_id = egui::Id::unique(MENU_ID);
        let was_open = egui::Popup::is_id_open(&ctx, menu_id);
        let (integration, _) = integrations::of(profile);
        let line = integrations::profile_line(profile);
        // Drawn as a select box: a control's border and the up-down chevrons (the stats card's
        // chevron below folds open in place; this one opens a list).
        let frame = egui::Frame::NONE
            .fill(p.surface)
            .stroke(egui::Stroke::new(1.0, p.line_strong))
            .corner_radius(12)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                widgets::list_row(
                    ui,
                    Lead::Badge(integration.badge),
                    &current,
                    &line,
                    false,
                    true,
                    true,
                    |ui| {
                        let (r, _) = ui.allocate_exact_size(vec2(24.0, 24.0), Sense::hover());
                        icons::paint(
                            ui.painter(),
                            Rect::from_center_size(r.center(), vec2(16.0, 16.0)),
                            Icon::Selector,
                            p.text2,
                        );
                    },
                )
            });
        // The row's clicks with the border's rect, which the menu lines up with (a popup
        // goes by the interact rect).
        let mut field = frame.inner.on_hover_text("Choose a profile");
        field.rect = frame.response.rect;
        field.interact_rect = frame.response.rect;
        ui.add_space(8.0);
        let find = std::mem::take(&mut self.home_find);
        if find {
            field.scroll_to_me(None);
            egui::Popup::open_id(&ctx, menu_id);
        }
        // A popup's first pass only measures it; a second pass shows it in the same frame.
        if !was_open && field.clicked() {
            ctx.request_discard("show the profile menu at once");
        }

        // Everything the menu shows, gathered first: the menu borrows the filter text.
        let active = active_profile(&self.status).is_some() || self.worker.is_some();
        let switching = active
            && !matches!(
                state,
                State::Failed
                    | State::Blocked
                    | State::Idle
                    | State::Lockdown
                    | State::Service
                    | State::Checking
            );
        let entries: Vec<(String, &'static str, String, Vec<String>)> = self
            .profiles
            .profiles
            .iter()
            .map(|(name, profile)| {
                (
                    name.clone(),
                    integrations::of(profile).0.badge,
                    integrations::profile_line(profile),
                    integrations::servers(profile),
                )
            })
            .collect();
        let many = entries.len() > FIND_FROM;

        // Below the field when the whole list fits there or there is more room below; else
        // above it, under the header. The list scrolls inside whatever room it gets, cut
        // between rows.
        let page = ui.clip_rect();
        let search_h = if many { 52.0 } else { 0.0 };
        let extras = search_h + MENU_FOOTER + 2.0;
        let below = page.bottom() - field.rect.bottom() - 12.0;
        let above = field.rect.top() - page.top() - 12.0;
        let wanted = entries.len() as f32 * MENU_ROW + extras;
        let (align, room) = if wanted <= below || below >= above {
            (egui::RectAlign::BOTTOM_START, below)
        } else {
            (egui::RectAlign::TOP_START, above)
        };
        let rows = ((room - extras) / MENU_ROW).floor().max(2.0);
        // The menu's 1-point border lies outside its content.
        let width = field.rect.width() - 2.0;
        // For its first passes after opening, the menu shows the current profile.
        let age_id = menu_id.with("age");
        let age = if was_open {
            ctx.data(|d| d.get_temp::<u32>(age_id).unwrap_or(0))
                .saturating_add(1)
        } else {
            0
        };
        ctx.data_mut(|d| d.insert_temp(age_id, age));
        let reveal = age < 3;

        let mut chosen: Option<String> = None;
        let mut go: Option<Do> = None;
        let filter = &mut self.profile_filter;
        egui::Popup::from_response(&field)
            .id(menu_id)
            .open_memory(field.clicked().then_some(egui::SetOpenCommand::Toggle))
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .align(align)
            .align_alternatives(&[])
            .gap(4.0)
            .width(width)
            .frame(
                egui::Frame::NONE
                    .fill(p.dialog)
                    .stroke(egui::Stroke::new(1.0, p.line_strong))
                    .corner_radius(12)
                    .shadow(Shadow {
                        offset: [0, 8],
                        blur: 24,
                        spread: 0,
                        color: egui::Color32::from_black_alpha(if p.dark { 140 } else { 40 }),
                    }),
            )
            .show(|ui| {
                ui.set_width(width);
                ui.spacing_mut().item_spacing.y = 0.0;
                let mut enter = false;
                if many {
                    egui::Frame::NONE
                        .inner_margin(egui::Margin::same(8))
                        .show(ui, |ui| {
                            let r = widgets::search_field(
                                ui,
                                filter,
                                "Find a profile",
                                egui::Id::unique(FIND_ID),
                            );
                            if !was_open || find {
                                r.request_focus();
                            }
                            // Enter takes the first match.
                            enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        });
                }
                let needle = filter.trim().to_string();
                let shown: Vec<_> = entries
                    .iter()
                    .filter(|(name, _, _, servers)| found(&needle, name, servers))
                    .collect();
                if shown.is_empty() {
                    egui::Frame::NONE
                        .inner_margin(egui::Margin::symmetric(16, 16))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(format!(
                                        "No profile name or server matches \u{201c}{needle}\u{201d}."
                                    ))
                                    .size(14.0)
                                    .color(p.text2),
                                )
                                .wrap(),
                            );
                        });
                } else {
                    let mut list = egui::ScrollArea::vertical()
                        .id_salt("home-profile-menu-list")
                        .max_height(rows * MENU_ROW)
                        .auto_shrink([false, true]);
                    // Opening: the current profile near the middle, starting on a whole row.
                    if reveal && let Some(i) = shown.iter().position(|(n, ..)| *n == current) {
                        let rows = rows as usize;
                        let top = i
                            .saturating_sub((rows - 1) / 2)
                            .min(shown.len().saturating_sub(rows));
                        list = list.vertical_scroll_offset(top as f32 * MENU_ROW);
                    }
                    let output = list.show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            for (i, (name, badge, line, _)) in shown.iter().enumerate() {
                                let is_current = *name == current;
                                let row = widgets::list_row(
                                    ui,
                                    Lead::Badge(badge),
                                    name,
                                    line,
                                    is_current,
                                    i == 0 && !many,
                                    false,
                                    |ui| {
                                        if is_current {
                                            match row_pill(state) {
                                                Some((text, tone)) => {
                                                    widgets::pill(ui, text, tone);
                                                }
                                                None => {
                                                    let (r, _) = ui.allocate_exact_size(
                                                        vec2(24.0, 24.0),
                                                        Sense::hover(),
                                                    );
                                                    icons::paint(
                                                        ui.painter(),
                                                        Rect::from_center_size(
                                                            r.center(),
                                                            vec2(16.0, 16.0),
                                                        ),
                                                        Icon::Check,
                                                        p.accent,
                                                    );
                                                }
                                            }
                                        } else if switching {
                                            ui.label(
                                                egui::RichText::new("Switch")
                                                    .font(theme::semibold(14.0))
                                                    .color(p.accent),
                                            );
                                        }
                                    },
                                );
                                let row = if switching && !is_current {
                                    row.on_hover_text(format!(
                                        "Stop this connection and connect to {name}"
                                    ))
                                } else {
                                    row
                                };
                                if row.clicked() {
                                    chosen = Some(name.clone());
                                }
                            }
                        });
                    // Under the search field, a divider over the rows that scroll under it.
                    if many {
                        let top = output.inner_rect;
                        ui.painter().hline(
                            top.x_range(),
                            top.top() + 0.5,
                            egui::Stroke::new(1.0, p.line),
                        );
                    }
                }
                if enter && chosen.is_none() {
                    chosen = shown.first().map(|(name, ..)| name.clone());
                }
                // Manage and Add, under a divider.
                let (rect, _) =
                    ui.allocate_exact_size(vec2(width, MENU_FOOTER), Sense::hover());
                ui.painter().hline(
                    rect.x_range(),
                    rect.top() + 0.5,
                    egui::Stroke::new(1.0, p.line),
                );
                widgets::place(
                    ui,
                    egui::UiBuilder::new()
                        .max_rect(rect.shrink2(vec2(8.0, 0.0)))
                        .layout(egui::Layout::left_to_right(egui::Align::Center)),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        if widgets::button(
                            ui,
                            Button::Quiet,
                            "Manage profiles",
                            Some(Icon::Gear),
                            true,
                        )
                        .clicked()
                        {
                            go = Some(Do::Go(Page::Profiles));
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if widgets::button(
                                ui,
                                Button::Quiet,
                                "Add a profile",
                                Some(Icon::Plus),
                                true,
                            )
                            .clicked()
                            {
                                go = Some(Do::AddProfile);
                            }
                        });
                    },
                );
            });
        if let Some(name) = chosen {
            if name != current {
                todo.push(if switching {
                    Do::Connect(name)
                } else {
                    Do::Select(name)
                });
            }
            egui::Popup::close_id(&ctx, menu_id);
        }
        if let Some(action) = go {
            todo.push(action);
            egui::Popup::close_id(&ctx, menu_id);
        }
        // Closed (chosen, clicked outside, Esc): the next time it opens with everything.
        if was_open && !egui::Popup::is_id_open(&ctx, menu_id) {
            self.profile_filter.clear();
        }
    }

    /// Scrolled past the hero: a bar under the header with the state and the same action, so
    /// connecting never needs scrolling back. It lies over the list (nothing moves), and its
    /// left part goes back to the top.
    fn pinned_bar(
        &mut self,
        ui: &mut Ui,
        state: State,
        scrolled: &super::Scrolled,
        word_bottom: f32,
        todo: &mut Vec<Do>,
    ) {
        // Shown once the state word has gone under the header; hidden again a little lower,
        // so it doesn't flicker at the edge.
        let show = if self.home_bar {
            scrolled.offset > word_bottom - 16.0
        } else {
            scrolled.offset > word_bottom
        };
        self.home_bar = show && word_bottom > 0.0;
        let t = ui
            .ctx()
            .animate_bool_with_time(egui::Id::unique("home-bar"), self.home_bar, 0.12);
        if t <= 0.0 {
            return;
        }
        let p = widgets::pal(ui);
        let (mood, label, action, word) = hero_of(state);
        let v = scrolled.viewport;
        let rect = Rect::from_min_size(v.min, vec2(v.width(), BAR_HEIGHT));
        let line = self.bar_line(state);
        let word_color = match state {
            State::Failed => p.red_text,
            State::Blocked | State::Lockdown => p.amber_text,
            State::Service => p.text2,
            _ => p.text,
        };
        widgets::place(ui, egui::UiBuilder::new().max_rect(rect), |ui| {
            ui.set_opacity(t);
            let painter = ui.painter().clone();
            let fill = if p.dark { p.surface } else { p.bg };
            painter.add(
                Shadow {
                    offset: [0, 4],
                    blur: 12,
                    spread: 0,
                    color: egui::Color32::from_black_alpha(if p.dark { 90 } else { 28 }),
                }
                .as_shape(rect, CornerRadius::ZERO),
            );
            painter.rect_filled(rect, CornerRadius::ZERO, fill);
            painter.hline(
                rect.x_range(),
                rect.bottom() - 0.5,
                egui::Stroke::new(1.0, p.line),
            );
            // The whole bar takes the pointer (the list under it doesn't); the button is on top.
            let back = ui
                .interact(rect, egui::Id::unique("home-bar-back"), Sense::click())
                .on_hover_text("Back to top");
            let mut button_left = rect.right() - 16.0;
            if action != Action::Nothing {
                let kind = match action {
                    Action::Connect | Action::TryAgain => Button::Primary,
                    _ => Button::Secondary,
                };
                let r = widgets::place(
                    ui,
                    egui::UiBuilder::new()
                        .max_rect(Rect::from_min_max(
                            pos2(rect.left() + 12.0, rect.top()),
                            pos2(rect.right() - 16.0, rect.bottom()),
                        ))
                        .layout(egui::Layout::right_to_left(egui::Align::Center)),
                    |ui| widgets::button(ui, kind, label, None, true),
                )
                .inner;
                if r.clicked() {
                    todo.push(Do::Hero(action));
                }
                button_left = r.rect.left();
            }
            let left = Rect::from_min_max(
                pos2(rect.left() + 8.0, rect.top() + 4.0),
                pos2(button_left - 8.0, rect.bottom() - 4.0),
            );
            let over_left = back.hovered()
                && ui
                    .ctx()
                    .pointer_hover_pos()
                    .is_some_and(|pos| left.contains(pos));
            if over_left {
                painter.rect_filled(left, CornerRadius::same(8), p.hover);
            }
            widgets::focus_ring(ui, left, 8.0, true, &back);
            status_dot(ui, pos2(left.left() + 16.0, left.center().y), mood);
            let arrow = if over_left || back.has_focus() {
                24.0
            } else {
                0.0
            };
            let text_left = left.left() + 32.0;
            let text_width = left.right() - 8.0 - arrow - text_left;
            widgets::text_cut(
                ui,
                pos2(text_left, left.center().y - 9.0),
                Align2::LEFT_CENTER,
                word,
                theme::semibold(14.0),
                word_color,
                text_width,
            );
            widgets::text_cut(
                ui,
                pos2(text_left, left.center().y + 10.0),
                Align2::LEFT_CENTER,
                &line,
                theme::regular(12.0),
                p.text2,
                text_width,
            );
            if arrow > 0.0 {
                icons::paint(
                    &painter,
                    Rect::from_center_size(
                        pos2(left.right() - 16.0, left.center().y),
                        vec2(16.0, 16.0),
                    ),
                    Icon::Up,
                    p.text2,
                );
            }
            if back.clicked() {
                todo.push(Do::Top);
            }
        });
    }

    /// The pinned bar's second line: the profile and what is going on (the reason, when there
    /// is one).
    fn bar_line(&self, state: State) -> String {
        let name = self.current_profile().unwrap_or_default();
        let host = self
            .profiles
            .get(&name)
            .and_then(|pr| integrations::servers(pr).into_iter().next())
            .map(|s| s.trim_start_matches("https://").to_string())
            .unwrap_or_default();
        let with = |what: &str| {
            if name.is_empty() {
                what.to_string()
            } else if what.is_empty() {
                name.clone()
            } else {
                format!("{name} · {what}")
            }
        };
        match state {
            State::Idle | State::Connecting | State::Disconnecting | State::Checking => with(&host),
            State::Waiting => with("needs your sign-in"),
            State::Browser => with("finish signing in in your browser"),
            State::Held => with("sign in in the Polytunnel window"),
            State::Connected => match &self.status {
                Some(Ok(Status::Connected { since_unix, .. })) => with(&elapsed(*since_unix)),
                _ => with(&host),
            },
            State::Limited => with("some sites may be blocked"),
            State::Reconnecting => match &self.status {
                Some(Ok(Status::Reconnecting { attempt, .. })) => {
                    with(&format!("attempt {attempt}"))
                }
                _ => with(&host),
            },
            State::Failed => with(failure_title(&self.failure_message())),
            State::Blocked => with("dropped; traffic is held"),
            State::Lockdown => "Lockdown is on: connect to use the internet".into(),
            State::Service => "The Polytunnel service isn't running".into(),
            State::First => String::new(),
        }
    }

    fn home_do(&mut self, ctx: &egui::Context, state: State, action: Do) {
        match action {
            Do::Hero(Action::Connect | Action::TryAgain) => {
                if (state == State::Blocked || state == State::Failed)
                    && let Some(a) = &mut self.last_attempt
                {
                    a.dismissed = true;
                }
                if let Some(name) = self.current_profile() {
                    self.connect(ctx, name);
                }
            }
            Do::Hero(Action::Cancel | Action::Disconnect) => {
                if !self.running.disconnect {
                    self.disconnect(ctx);
                }
            }
            Do::Hero(Action::Nothing) => {}
            Do::Top => self.home_to_top = true,
            Do::Connect(name) => self.connect(ctx, name),
            Do::Select(name) => {
                if let Some(a) = &mut self.last_attempt {
                    a.dismissed = true;
                }
                self.selected = Some(name);
            }
            Do::Go(page) => self.go(page),
            Do::Settings => self.go(Page::Settings),
            Do::Activity => self.go(Page::Activity),
            Do::Install(version) => self.confirm = Some(Confirm::Install(version)),
            Do::UpdateLater => self.update_later = true,
            Do::SaveReport => self.save_report(),
            Do::Dismiss => {
                if let Some(a) = &mut self.last_attempt {
                    a.dismissed = true;
                }
                if matches!(&self.status, Some(Ok(Status::Failed { .. }))) && !self.fake {
                    self.disconnect(ctx);
                }
            }
            Do::Unblock => self.disconnect(ctx),
            Do::WhileConnected => {
                let allow_lan = self
                    .killswitch
                    .as_ref()
                    .is_some_and(|(s, _, _)| s.allow_lan);
                self.set_killswitch(
                    ctx,
                    KillSwitchSettings {
                        mode: KillSwitchMode::Connected,
                        allow_lan,
                    },
                );
            }
            Do::StartService => self.start_service(),
            Do::AddProfile => self.go(Page::AddIntegration),
            Do::Import => self.scan_import(),
            Do::ToggleDetails => self.details_open = !self.details_open,
            Do::OpenBrowser => {
                if let Some(browser) = &mut self.browser {
                    browser.not_opened = crate::browser::open(&browser.url).err();
                }
            }
            Do::PasteToggle => {
                let id = egui::Id::unique("paste-open");
                let open = ctx.data(|d| d.get_temp::<bool>(id).unwrap_or(false));
                ctx.data_mut(|d| d.insert_temp(id, !open));
            }
            Do::UsePaste => {
                if let Some(browser) = &mut self.browser {
                    browser.paste_error = None;
                    let _ = browser.paste.send(browser.pasted.clone());
                }
            }
            Do::CheckProxy if self.fake => {}
            Do::CheckProxy => match crate::browser::open(crate::zscaler::CHECK_URL) {
                Ok(()) => self.log(format!(
                    "Opened {} in your browser: it says whether web traffic goes through Zscaler.",
                    crate::zscaler::CHECK_URL
                )),
                Err(e) => self.log_at(Level::Problem, format!("Could not open the browser: {e}")),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heroes_say_what_the_button_does() {
        assert_eq!(hero_of(State::Idle).2, Action::Connect);
        assert_eq!(hero_of(State::Connecting).2, Action::Cancel);
        assert_eq!(hero_of(State::Waiting).3, "Waiting for you");
        assert_eq!(hero_of(State::Browser).3, "Waiting for you");
        assert_eq!(hero_of(State::Connected).1, "Disconnect");
        assert_eq!(hero_of(State::Reconnecting).1, "Disconnect");
        assert_eq!(hero_of(State::Failed).1, "Try again");
        assert_eq!(hero_of(State::Blocked).1, "Try again");
        assert_eq!(hero_of(State::Service).2, Action::Nothing);
        // Four verbs only.
        for state in [
            State::Idle,
            State::Lockdown,
            State::Blocked,
            State::Connecting,
            State::Waiting,
            State::Connected,
            State::Limited,
            State::Reconnecting,
            State::Failed,
        ] {
            assert!(["Connect", "Cancel", "Disconnect", "Try again"].contains(&hero_of(state).1));
        }
    }

    #[test]
    fn find_matches_names_and_servers_in_any_case() {
        let servers = vec!["chi.example.com".to_string()];
        assert!(found("", "Chicago", &servers));
        assert!(found("  chic ", "Chicago", &servers));
        assert!(found("EXAMPLE", "Chicago", &servers));
        assert!(found("ch", "Branch", &[]));
        assert!(!found("london", "Chicago", &servers));
    }

    #[test]
    fn failures_get_a_short_title() {
        assert_eq!(
            failure_title("gw.example.net cannot be reached (network error: timed out)"),
            "Couldn't reach the gateway"
        );
        assert_eq!(
            failure_title("authentication failed: bad password"),
            "The gateway rejected the sign-in"
        );
        assert_eq!(
            failure_title("the server's certificate (AA) is not the trusted one"),
            "The gateway's certificate wasn't trusted"
        );
        assert_eq!(
            failure_title("something odd"),
            "The connection couldn't be set up"
        );
    }
}
