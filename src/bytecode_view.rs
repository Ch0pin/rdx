//! One transient, virtualized bytecode listing for the active class.
use eframe::egui::{self, Align2, Color32, FontId, Rect, Sense, Vec2};
use rdx::{
    bytecode::Listing,
    engine::{CodeDefinition, CodeLink},
    native_dex::DexClass,
    project_snapshot::ProjectSnapshot,
};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

#[derive(Default)]
pub struct State {
    // Method declaration ranges are scalar offsets into the *unchanged* Java document.
    spans: Vec<(usize, usize)>,
    view: Option<Box<View>>,
}

struct View {
    cancel: Arc<AtomicBool>,
    receive: mpsc::Receiver<Result<Ready, String>>,
    ready: Option<Result<Ready, String>>,
    find: Option<String>,
    focus_find: bool,
}

struct Ready {
    listing: Listing,
    anchors: Vec<Option<usize>>,
    selected: Option<usize>,
    scroll_to: Option<usize>,
    java_target: Option<usize>,
    miss: bool,
}

impl Drop for View {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

impl State {
    pub fn declarations(&mut self, defs: &[CodeDefinition]) {
        self.spans = defs
            .iter()
            .filter(|d| d.kind == "method")
            .map(|d| (d.start, d.end))
            .collect();
        self.spans.sort_unstable();
    }
    pub fn retained_bytes(&self) -> usize {
        self.spans.capacity() * std::mem::size_of::<(usize, usize)>()
    }
    pub fn select_java(&mut self) {
        self.view = None;
    }
    pub fn open_find(&mut self) -> bool {
        if let Some(view) = &mut self.view {
            view.find.get_or_insert_default();
            view.focus_find = true;
            return true;
        }
        false
    }

    /// The status row lays out controls from right to left, starting at the tip.
    pub fn tabs(&mut self, ui: &mut egui::Ui, input: Input<'_>) -> Option<usize> {
        let active = self.view.is_some();
        let dark = ui.visuals().dark_mode;
        let mut clicked_bytecode = false;
        let mut clicked_java = false;
        let _frame_resp = egui::Frame::new()
            .fill(ui.visuals().faint_bg_color)
            .stroke(egui::Stroke::new(
                1.0_f32,
                if dark {
                    egui::Color32::from_rgb(56, 66, 82)
                } else {
                    egui::Color32::from_rgb(212, 220, 232)
                },
            ))
            .corner_radius(egui::CornerRadius::same(7))
            .inner_margin(egui::Margin::symmetric(2, 1))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                if tab(ui, "Bytecode", active)
                    .on_hover_text("Original Dalvik opcodes, Smali and binary")
                    .clicked()
                {
                    clicked_bytecode = true;
                }
                if tab(ui, "Java", !active).clicked() {
                    clicked_java = true;
                }
            });
        if clicked_bytecode && !active {
            let declarations = anchors(input.source, input.links, &self.spans);
            self.view = Some(Box::new(View::start(
                ui.ctx().clone(),
                &input,
                declarations,
            )));
        }
        if clicked_java && active {
            let target = self
                .view
                .as_ref()
                .and_then(|v| v.ready.as_ref()?.as_ref().ok()?.java_target);
            self.select_java();
            return target;
        }
        None
    }

    pub fn show(&mut self, ui: &mut egui::Ui, class: &DexClass, font: FontId) -> Action {
        if let Some(view) = &mut self.view {
            let result = view.show(ui, class, font);
            if let Some(target) = result {
                self.select_java();
                return Action::Java(Some(target));
            }
            Action::Bytecode
        } else {
            Action::Java(None)
        }
    }
}

fn tab(ui: &mut egui::Ui, label: &str, active: bool) -> egui::Response {
    let dark = ui.visuals().dark_mode;
    let accent = ui.visuals().selection.stroke.color;
    let font = egui::TextStyle::Button.resolve(ui.style());
    let color = if active {
        accent
    } else {
        ui.visuals().weak_text_color()
    };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font, egui::Color32::PLACEHOLDER);
    let pad_x = 8.0;
    let size = egui::vec2(galley.size().x + pad_x * 2.0, 22.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let rounding = egui::CornerRadius::same(5);
    if active {
        ui.painter().rect_filled(
            rect.translate(egui::vec2(0.0, 1.0)),
            rounding,
            egui::Color32::from_black_alpha(if dark { 85 } else { 26 }),
        );
        ui.painter()
            .rect_filled(rect, rounding, ui.visuals().window_fill);
        ui.painter().rect_stroke(
            rect,
            rounding,
            egui::Stroke::new(1.0_f32, accent.gamma_multiply(0.35_f32)),
            egui::StrokeKind::Inside,
        );
    } else if response.hovered() {
        ui.painter().rect_filled(
            rect,
            rounding,
            if dark {
                egui::Color32::from_rgb(48, 57, 72)
            } else {
                egui::Color32::from_rgb(224, 232, 244)
            },
        );
    }
    let text_pos = egui::pos2(rect.left() + pad_x, rect.center().y - galley.size().y * 0.5);
    ui.painter().galley(text_pos, galley, color);
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, active, label)
    });
    response
}

pub enum Action {
    Java(Option<usize>),
    Bytecode,
}

pub struct Input<'a> {
    pub project: &'a ProjectSnapshot,
    pub name: &'a str,
    pub hash: &'a str,
    pub source: &'a str,
    pub links: &'a [CodeLink],
    pub position: usize,
}

// Exact linked declaration spans distinguish overloads. A native DEX fallback
// declaration instead contains its entire method ID after ".method ".
fn anchors(source: &str, links: &[CodeLink], spans: &[(usize, usize)]) -> HashMap<String, usize> {
    let mut result = HashMap::new();
    let mut chars = source.char_indices();
    let mut cursor = 0;
    for &(start, end) in spans {
        if start >= end {
            continue;
        }
        let index = links.partition_point(|l| l.start < start);
        if let Some(l) = links
            .get(index..)
            .unwrap_or_default()
            .iter()
            .take_while(|l| l.start == start)
            .find(|l| l.end == end)
        {
            result.insert(l.label.clone(), start);
        } else if start >= cursor {
            let Some((byte, _)) = chars.nth(start - cursor) else {
                break;
            };
            cursor = start + 1;
            if source[..byte].ends_with(".method ") {
                result.insert(source[byte..].chars().take(end - start).collect(), start);
            }
        }
    }
    result
}

impl View {
    fn start(
        ctx: egui::Context,
        input: &Input<'_>,
        mut declarations: HashMap<String, usize>,
    ) -> Self {
        let (send, receive) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let stopped = cancel.clone();
        let snapshot = input.project.clone();
        let name = input.name.to_owned();
        let hash = input.hash.to_owned();
        let position = input.position;
        std::thread::spawn(move || {
            let result = (|| -> anyhow::Result<Ready> {
                let listing = rdx::bytecode::render(&snapshot, &name, &stopped)?;
                // Cached native search hits may have links but no definitions.
                // Recover positions only when the exact document hash agrees.
                if declarations.is_empty()
                    && !listing.methods.is_empty()
                    && !stopped.load(Ordering::Relaxed)
                {
                    let mut engine = snapshot.engine().native_source_view();
                    if let Ok(code) = engine.decompile_shared_cancellable(&name, &stopped)
                        && code.source_hash == hash
                    {
                        let mut spans: Vec<_> = code
                            .definitions
                            .iter()
                            .filter(|d| d.kind == "method")
                            .map(|d| (d.start, d.end))
                            .collect();
                        spans.sort_unstable();
                        declarations = anchors(&code.source, &code.links, &spans);
                    }
                }
                Ok(Ready::new(listing, &declarations, position))
            })()
            .map_err(|e| format!("{e:#}"));
            if send.send(result).is_ok() {
                ctx.request_repaint();
            }
        });
        Self {
            cancel,
            receive,
            ready: None,
            find: None,
            focus_find: false,
        }
    }
    fn show(&mut self, ui: &mut egui::Ui, class: &DexClass, font: FontId) -> Option<usize> {
        if self.ready.is_none() {
            match self.receive.try_recv() {
                Ok(data) => self.ready = Some(data),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.ready = Some(Err("Bytecode renderer stopped".into()))
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Reading bytecode…");
                    });
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(100));
                    return None;
                }
            }
        }
        match self.ready.as_mut()? {
            Err(message) => {
                ui.colored_label(ui.visuals().error_fg_color, message.as_str());
                None
            }
            Ok(ready) => {
                ready.toolbar(ui);
                if let Some(text) = &mut self.find {
                    let mut close = false;
                    ui.horizontal(|ui| {
                        ui.label("Find in Smali");
                        let response = ui.text_edit_singleline(text);
                        if self.focus_find {
                            response.request_focus();
                            self.focus_find = false;
                        }
                        let enter =
                            response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if ui.button("Previous").clicked() {
                            ready.find(text, true);
                        }
                        if ui.button("Next").clicked() || enter {
                            ready.find(text, false);
                            response.request_focus();
                        }
                        if ready.miss {
                            ui.weak("No match");
                        }
                        close = ui.button("Close").clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Escape));
                    });
                    if close {
                        self.find = None;
                    }
                }
                ready.table(ui, class, font)
            }
        }
    }
}

impl Ready {
    fn new(listing: Listing, declarations: &HashMap<String, usize>, position: usize) -> Self {
        let anchors: Vec<_> = listing
            .methods
            .iter()
            .map(|m| declarations.get(&m.id).copied())
            .collect();
        let selected = anchors
            .iter()
            .enumerate()
            .filter_map(|(i, pos)| pos.filter(|p| *p <= position).map(|p| (p, i)))
            .max()
            .map(|(_, i)| listing.methods[i].row);
        Self {
            listing,
            anchors,
            selected,
            scroll_to: Some(selected.unwrap_or(0)),
            java_target: None,
            miss: false,
        }
    }
    fn select(&mut self, row: usize) {
        self.selected = Some(row);
        self.java_target = self.listing.method_at(row).and_then(|i| self.anchors[i]);
    }
    fn find(&mut self, text: &str, reverse: bool) {
        self.miss = false;
        if text.is_empty() {
            return;
        }
        let len = self.listing.len();
        let start = self.selected.unwrap_or(if reverse { 0 } else { len - 1 });
        let found = (1..=len)
            .map(|n| {
                if reverse {
                    (start + len - n) % len
                } else {
                    (start + n) % len
                }
            })
            .find(|&n| self.listing.row_text(n).contains(text));
        if let Some(row) = found {
            self.select(row);
            self.scroll_to = Some(row);
        } else {
            self.miss = true;
        }
    }
    fn toolbar(&mut self, ui: &mut egui::Ui) {
        let method = self.selected.and_then(|row| self.listing.method_at(row));
        ui.horizontal_wrapped(|ui| {
            let methods = &self.listing.methods;
            let title = method.map_or("Class and fields", |i| short_id(&methods[i].id));
            let mut choice = None;
            egui::ComboBox::from_id_salt("bytecode-method")
                .selected_text(title)
                .truncate()
                .width((ui.available_width() - 285.).clamp(150., 470.))
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_label(method.is_none(), "Class and fields")
                        .clicked()
                    {
                        choice = Some(0);
                    }
                    for (i, m) in methods.iter().enumerate() {
                        if ui
                            .selectable_label(method == Some(i), short_id(&m.id))
                            .on_hover_text(&m.id)
                            .clicked()
                        {
                            choice = Some(m.row);
                        }
                    }
                });
            if let Some(row) = choice {
                self.select(row);
                self.scroll_to = Some(row);
            }
            let smali = self.listing.class_smali();
            if ui
                .add_enabled(smali.is_some(), egui::Button::new("Copy class Smali"))
                .clicked()
                && let Some(s) = smali
            {
                ui.ctx().copy_text(s.to_owned());
            }
            let part = method.and_then(|i| self.listing.method_smali(i));
            if ui
                .add_enabled(part.is_some(), egui::Button::new("Copy method"))
                .clicked()
                && let Some(s) = part
            {
                ui.ctx().copy_text(s.to_owned());
            }
        });
        if let Some(reason) = self.listing.warnings.first() {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                format!("Some methods show raw data only. {reason}"),
            )
            .on_hover_text(self.listing.warnings.join("\n"));
        }
    }

    fn table(&mut self, ui: &mut egui::Ui, class: &DexClass, font: FontId) -> Option<usize> {
        let row_height = (font.size + 6.).max(20.);
        let cw = ui.fonts(|f| f.glyph_width(&font, '0'));
        let binary_width = (cw * (self.listing.widest_instruction_bytes * 9) as f32).max(168.);
        // Keep enough Smali visible on narrow windows. Long byte columns
        // remain available by scrolling horizontally.
        let smali_width =
            (ui.available_width() - binary_width.min(cw * 54.) - 17. * cw - 26.).max(cw * 42.);
        let width = ui
            .ctx()
            .data(|d| d.get_temp::<f32>(ui.id().with("smali-width")))
            .unwrap_or(smali_width);
        let width = width.max(24. * cw);
        let x = [6., cw * 9., cw * 17., cw * 17. + width];
        let full_width = x[3] + binary_width + 10.;
        let header = ui
            .allocate_exact_size(
                Vec2::new(ui.available_width(), row_height + 3.),
                Sense::hover(),
            )
            .0;
        let mut area = egui::ScrollArea::both()
            .id_salt("bytecode-table")
            .auto_shrink([false, false]);
        if let Some(row) = self.scroll_to.take() {
            area = area.scroll_offset(egui::vec2(
                0.,
                row as f32 * (row_height + ui.spacing().item_spacing.y),
            ));
        }
        let mut jump = None;
        let output = area.show_rows(ui, row_height, self.listing.len(), |ui, range| {
            ui.set_min_width(full_width);
            for i in range {
                let (rect, response) =
                    ui.allocate_exact_size(Vec2::new(full_width, row_height), Sense::click());
                if response.clicked() || response.double_clicked() {
                    self.select(i);
                }
                if response.double_clicked() {
                    jump = self.java_target;
                }
                let line = self.listing.line(class, i);
                let painter = ui.painter();
                if self.selected == Some(i) {
                    painter.rect_filled(
                        rect,
                        2.,
                        ui.visuals().selection.bg_fill.gamma_multiply(0.55),
                    );
                } else if response.hovered() {
                    painter.rect_filled(rect, 2., ui.visuals().faint_bg_color);
                }
                let label = |col: usize, text: &str, color: Color32| {
                    let p = rect.left_center() + egui::vec2(x[col], 0.);
                    let end = if col == 2 {
                        rect.left() + x[3] - 10.
                    } else {
                        rect.right()
                    };
                    let clip = Rect::from_min_max(
                        egui::pos2(p.x, rect.top()),
                        egui::pos2(end, rect.bottom()),
                    );
                    painter.with_clip_rect(clip.intersect(ui.clip_rect())).text(
                        p,
                        Align2::LEFT_CENTER,
                        text,
                        font.clone(),
                        color,
                    );
                };
                if let Some(pc) = line.pc {
                    label(0, &format!("{pc:04x}"), ui.visuals().weak_text_color());
                }
                if let Some(op) = line.opcode {
                    label(1, &format!("0x{op:02x}"), ui.visuals().hyperlink_color);
                }
                let text = line.smali;
                let visible = ((width - 12.) / cw).floor().max(1.) as usize;
                let preview = text
                    .char_indices()
                    .nth(visible)
                    .map(|(byte, _)| format!("{}…", &text[..byte]));
                if preview.is_some() && response.hovered() {
                    response
                        .clone()
                        .on_hover_text(text.chars().take(2048).collect::<String>());
                }
                label(
                    2,
                    preview.as_deref().unwrap_or(text),
                    if text.trim_start().starts_with(['.', ':']) {
                        ui.visuals().hyperlink_color
                    } else {
                        ui.visuals().text_color()
                    },
                );
                if !line.words.is_empty() {
                    label(3, &binary(line.words), ui.visuals().weak_text_color());
                }
                response.context_menu(|ui| {
                    if ui.button("Copy Smali line").clicked() {
                        ui.ctx().copy_text(text.to_owned());
                        ui.close_menu();
                    }
                    if !line.words.is_empty() && ui.button("Copy binary").clicked() {
                        ui.ctx().copy_text(binary(line.words));
                        ui.close_menu();
                    }
                });
            }
        });
        let painter = ui.painter_at(header);
        painter.rect_filled(header, 2., ui.visuals().faint_bg_color);
        for (i, title) in ["Offset", "Opcode", "Smali", "Binary · DEX byte order"]
            .iter()
            .enumerate()
        {
            painter.text(
                header.left_center() + egui::vec2(x[i] - output.state.offset.x, 0.),
                Align2::LEFT_CENTER,
                title,
                egui::TextStyle::Button.resolve(ui.style()),
                ui.visuals().text_color(),
            );
        }
        let divider = header.left() + x[3] - 6. - output.state.offset.x;
        let handle = Rect::from_center_size(
            egui::pos2(divider, header.center().y),
            egui::vec2(9., header.height()),
        );
        let id = ui.id().with("smali-width");
        let drag = ui
            .interact(handle.intersect(header), id, Sense::click_and_drag())
            .on_hover_cursor(egui::CursorIcon::ResizeHorizontal)
            .on_hover_text("Drag to resize the Smali column. Double-click to reset.");
        painter.vline(
            divider,
            header.y_range(),
            ui.visuals().widgets.noninteractive.bg_stroke,
        );
        if drag.double_clicked() {
            ui.ctx().data_mut(|d| d.remove::<f32>(id));
        } else if drag.dragged() {
            let new_width = (width + drag.drag_delta().x).clamp(cw * 24., cw * 4096.);
            ui.ctx().data_mut(|d| d.insert_temp(id, new_width));
        }
        jump
    }
}

fn short_id(id: &str) -> &str {
    id.split_once('(')
        .and_then(|(name, _)| name.rfind('.'))
        .map_or(id, |i| &id[i + 1..])
}
fn binary(words: &[u16]) -> String {
    words
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .map(|b| format!("{b:08b}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        path::Path,
        time::{Duration, Instant},
    };

    #[test]
    fn opcode_and_bits_use_original_byte_order() {
        assert_eq!(binary(&[0x0412]), "00010010 00000100");
        assert_eq!(
            binary(&[0x106e, 0x8599, 0x0000]),
            "01101110 00010000 10011001 10000101 00000000 00000000"
        );
    }

    #[test]
    fn subtab_click_resolves_method_and_jump_restores_java() {
        let project = ProjectSnapshot::open(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hello.apk"),
        )
        .unwrap();
        let name = "sample.Hello";
        let mut engine = project.engine().clone();
        let code = engine.decompile_shared(name).unwrap();
        let mut doc = crate::code_view::CodeDocument::from_shared(
            code.source.clone(),
            code.links.clone(),
            "java",
        );
        doc.bytecode.declarations(&code.definitions);
        let target = code
            .definitions
            .iter()
            .find(|d| d.name == "answer")
            .unwrap()
            .start;
        doc.jump_to(target).unwrap();
        let ctx = egui::Context::default();
        crate::ui_style::install(&ctx);
        let frame = |doc: &mut crate::code_view::CodeDocument, events| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1024., 560.),
                )),
                events,
                ..Default::default()
            };
            ctx.run(input, |ctx| {
                egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
                    crate::ui::status_row(
                        ui,
                        &"Long status ".repeat(100),
                        false,
                        false,
                        Some(512 * 1024 * 1024),
                        None,
                        |ui| {
                            doc.show_class_tabs(ui, &project, name, &code.source_hash);
                        },
                    );
                });
                egui::CentralPanel::default().show(ctx, |ui| {
                    if !doc.show_bytecode(
                        ui,
                        project.engine().dex_class(name).unwrap(),
                        FontId::monospace(14.),
                    ) {
                        doc.show(ui, crate::code_view::CodeTheme::Ocean, 14.0);
                    }
                });
            })
        };
        let locate = |out: &egui::FullOutput, label: &str| {
            out.shapes.iter().find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == label => {
                    Some(t.pos + t.galley.size() / 2.)
                }
                _ => None,
            })
        };
        let click = |doc: &mut crate::code_view::CodeDocument, pos| {
            for pressed in [true, false] {
                frame(
                    doc,
                    vec![
                        egui::Event::PointerMoved(pos),
                        egui::Event::PointerButton {
                            pos,
                            button: egui::PointerButton::Primary,
                            pressed,
                            modifiers: egui::Modifiers::NONE,
                        },
                    ],
                );
            }
        };
        let initial = frame(&mut doc, vec![]);
        assert!(doc.bytecode.view.is_none());
        let tabs = locate(&initial, "Bytecode").unwrap();
        assert!(tabs.y > 520., "subtabs should sit below the editor");
        let java = locate(&initial, "Java").unwrap();
        let memory = locate(&initial, "usage: 0.50 GB").unwrap();
        let tip = locate(&initial, crate::screenshot::gesture_tip()).unwrap();
        assert!(java.x < tabs.x && tabs.x < memory.x && memory.x < tip.x);
        assert!(
            (tabs.y - memory.y).abs() <= 2.0 && (tabs.y - tip.y).abs() <= 2.0,
            "tabs, memory usage, and tip share one row"
        );
        assert!(doc.document_body_rect().unwrap().bottom() < tabs.y);
        click(&mut doc, tabs);
        let deadline = Instant::now() + Duration::from_secs(5);
        let shown = loop {
            let out = frame(&mut doc, vec![]);
            if locate(&out, "Smali").is_some() {
                break out;
            }
            assert!(Instant::now() < deadline, "Bytecode never became ready");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(locate(&shown, "Opcode").is_some());
        assert!(locate(&shown, "Binary · DEX byte order").is_some());
        assert_eq!(locate(&shown, "Bytecode").unwrap(), tabs);
        let view = doc.bytecode.view.as_ref().unwrap();
        let ready = view.ready.as_ref().unwrap().as_ref().unwrap();
        let index = ready.listing.method_at(ready.selected.unwrap()).unwrap();
        assert_eq!(ready.listing.methods[index].id, "sample.Hello.answer()I");
        assert_eq!(ready.anchors[index], Some(target));
        doc.open_find();
        let out = frame(&mut doc, vec![]);
        assert!(locate(&out, "Find in Smali").is_some());
        assert_eq!(locate(&out, "Bytecode").unwrap(), tabs);
        click(&mut doc, locate(&out, "Java").unwrap());
        assert!(doc.bytecode.view.is_none());
        assert_eq!(doc.navigation_position(), target);
        assert_eq!(doc.text(), code.source.as_str());
        let again = frame(&mut doc, vec![]);
        click(&mut doc, locate(&again, "Bytecode").unwrap());
        assert!(doc.bytecode.view.is_some());
        doc.jump_to_range(target, target + 6).unwrap();
        assert!(doc.bytecode.view.is_none());
    }
}
