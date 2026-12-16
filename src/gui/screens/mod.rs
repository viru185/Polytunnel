//! The window's pages (`design/mockups.html`). Each is a method on the window's state
//! ([`super::App`]): Home, and the pages opened from it with a back arrow.

mod activity;
mod connection;
mod editor;
mod gateways;
mod home;
mod profiles;
mod settings;

use eframe::egui::{self, Color32, Margin, Mesh, Rect, Ui, pos2};

/// A page's scrolling body: 16 points at the sides and the bottom.
pub(super) fn body<R>(ui: &mut Ui, id: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    // Debug builds: `POLYTUNNEL_PAGE_SCROLL` holds pages scrolled there, for screenshots.
    let offset = crate::gui::debug_env("POLYTUNNEL_PAGE_SCROLL").and_then(|s| s.parse().ok());
    body_at(ui, id, offset, add).0
}

/// Where a page's body is scrolled to, and the part of the window it shows.
pub(super) struct Scrolled {
    pub offset: f32,
    pub viewport: Rect,
}

/// [`body`], first scrolled to `offset` when given.
pub(super) fn body_at<R>(
    ui: &mut Ui,
    id: &str,
    offset: Option<f32>,
    add: impl FnOnce(&mut Ui) -> R,
) -> (R, Scrolled) {
    let mut area = egui::ScrollArea::vertical()
        .id_salt(id)
        .auto_shrink([false, false]);
    if let Some(offset) = offset {
        area = area.vertical_scroll_offset(offset);
    }
    let output = area.show(ui, |ui| {
        egui::Frame::NONE
            .inner_margin(Margin {
                left: 16,
                right: 16,
                top: 0,
                bottom: 16,
            })
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 0.0;
                add(ui)
            })
            .inner
    });
    let viewport = output.inner_rect;
    let offset = output.state.clamped_offset().y;
    // More below: the last 24 points fade into the page.
    if offset + viewport.height() < output.content_size.y - 0.5 {
        let bg = crate::gui::widgets::pal(ui).bg;
        ui.painter().add(fade(
            viewport.left(),
            viewport.right(),
            viewport.bottom(),
            bg,
        ));
    }
    (output.inner, Scrolled { offset, viewport })
}

/// A 24 point band above `bottom` going from clear to `color`.
fn fade(left: f32, right: f32, bottom: f32, color: Color32) -> Mesh {
    let mut mesh = Mesh::default();
    let top = bottom - 24.0;
    mesh.colored_vertex(pos2(left, top), Color32::TRANSPARENT);
    mesh.colored_vertex(pos2(right, top), Color32::TRANSPARENT);
    mesh.colored_vertex(pos2(left, bottom), color);
    mesh.colored_vertex(pos2(right, bottom), color);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(1, 2, 3);
    mesh
}
