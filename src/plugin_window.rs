//! Human-readable plugin presentation in an independent desktop viewport.
use eframe::egui;
use serde_json::Value;

pub fn manager_id() -> egui::ViewportId {
    egui::ViewportId::from_hash_of("rdx_plugin_manager")
}
pub fn results_id() -> egui::ViewportId {
    egui::ViewportId::from_hash_of("rdx_plugin_results")
}
#[derive(Default)]
pub struct ResultsWindow {
    pub visible: bool,
    pub previous_offsets: Vec<usize>,
    pub query_history: Vec<QueryPosition>,
    pub paging_error: Option<String>,
    pub selected_row: Option<usize>,
    pub export_status: Option<Value>,
    last_export_status: Option<Value>,
}
#[derive(Clone, Debug)]
pub struct QueryPosition {
    pub query_offset: usize,
    pub view_offset: usize,
    pub previous_offsets: Vec<usize>,
}
#[derive(Default)]
pub struct Actions {
    pub method: Option<String>,
    pub class: Option<String>,
    pub next: Option<usize>,
    pub previous: bool,
    pub next_query: bool,
    pub previous_query: bool,
    pub cancel: bool,
    pub export: Option<rdx::plugin_analysis::ExportScope>,
    pub cancel_export: bool,
}
impl ResultsWindow {
    pub fn open(&mut self) {
        self.visible = true;
        self.previous_offsets.clear();
        self.query_history.clear();
        self.paging_error = None;
        self.selected_row = None;
    }

    pub fn show(&mut self, ctx: &egui::Context, page: &Value) -> Actions {
        if !self.visible {
            return Actions::default();
        }
        ctx.show_viewport_immediate(
            results_id(),
            egui::ViewportBuilder::default()
                .with_title("RDX — Plugin results")
                .with_inner_size([900.0, 700.0])
                .with_min_inner_size([500.0, 320.0]),
            |ctx, _| self.contents(ctx, page),
        )
    }
    fn contents(&mut self, ctx: &egui::Context, page: &Value) -> Actions {
        let mut actions = Actions::default();
        if self.last_export_status != self.export_status {
            // The bottom panel needs another layout pass when the progress or
            // destination message changes its height.
            self.last_export_status = self.export_status.clone();
            ctx.request_repaint();
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            self.visible = false;
            return actions;
        }
        egui::TopBottomPanel::bottom("plugin_results_footer").show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                let ready = page["status"] != "running";
                let query_busy=self.export_status.as_ref().is_some_and(|s|s["status"]=="running" && s["loads_query_pages"]==true);
                let previous = ui
                    .add_enabled(
                        ready
                            && (page["offset"].as_u64().unwrap_or(0) > 0
                                || (!query_busy && !self.query_history.is_empty())),
                        egui::Button::new("Previous page"),
                    )
                    .clicked();
                if previous {
                    if page["offset"].as_u64().unwrap_or(0) > 0 {
                        actions.previous = true;
                    } else {
                        actions.previous_query = true;
                    }
                }
                if let Some(next) = page["next_offset"].as_u64()
                    && ui.button("Next page").clicked()
                {
                    actions.next = Some(next as usize);
                } else if page["next_offset"].is_null() && page["next_query_arguments"].is_object()
                {
                    actions.next_query = ui.add_enabled(!query_busy,egui::Button::new("Next page")).clicked();
                }
                if ui.button("Copy JSON for an agent").clicked() {
                    ctx.copy_text(serde_json::to_string_pretty(page).unwrap_or_default());
                }
                let exporting=self.export_status.as_ref().is_some_and(|s|matches!(s["status"].as_str(),Some("running"|"choosing_path")));
                ui.add_enabled_ui(page["status"]=="complete" && page["result"].is_object() && !exporting,|ui| {
                    ui.menu_button("Export…",|ui| {
                        if ui.button("All results (JSON)…").on_hover_text("Save all results and coverage. Paged analyses retrieve every query page in the background.").clicked(){actions.export=Some(rdx::plugin_analysis::ExportScope::AllResults);ui.close_menu();}
                        if page["query_page"]["kind"]=="rdx_offset_pages" && ui.button("Current query page (JSON)…").on_hover_text("Save every row retained for this query page, including rows outside the visible slice.").clicked(){actions.export=Some(rdx::plugin_analysis::ExportScope::CurrentQueryPage);ui.close_menu();}
                    });
                });
            });
            if let Some(status)=&self.export_status {
                ui.horizontal_wrapped(|ui| {
                    if status["status"]=="running" {
                        ui.spinner();
                        ui.label(format!("Exporting {}: {} results · {} pages",status["plugin_name"].as_str().unwrap_or("results"),status["items"].as_u64().unwrap_or(0),status["pages"].as_u64().unwrap_or(0)));
                        actions.cancel_export=ui.button("Cancel export").clicked();
                    } else if let Some(message)=status["message"].as_str(){ui.label(message);}
                });
            }
        });
        egui::CentralPanel::default().show(ctx,|ui| {
            if let Some(error)=&self.paging_error {ui.colored_label(ui.visuals().warn_fg_color,error);}
            if page["status"]=="running" {
                ui.heading("Analyzing the loaded project…");ui.spinner();
                ui.label("You can keep browsing source while the analysis runs.");
                actions.cancel=ui.button("Cancel analysis").clicked();
                ctx.request_repaint_after(std::time::Duration::from_millis(200));
                ctx.request_repaint_after_for(std::time::Duration::from_millis(200),egui::ViewportId::ROOT);
                return;
            }
            if page["status"]=="cancelled" {ui.heading("Analysis cancelled");return;}
            if let Some(error)=page["error"].as_str() {ui.heading("Analysis could not finish");ui.label(error);return;}
            let Some(result)=page.get("result") else {ui.label("Select an analysis from the Plugins window.");return;};
            ui.heading(result["title"].as_str().unwrap_or("Analysis results"));
            if let Some(summary)=result["summary"].as_str() {ui.label(summary);}
            if let Some(note)=result["human_note"].as_str() {ui.weak(note);}
            if let Some(note)=result["scan_note"].as_str() {ui.label(note);}
            ui.separator();
            egui::ScrollArea::vertical().id_salt("plugin_human_results").auto_shrink([false,false]).show(ui,|ui| {
                if let Some(items)=result["items"].as_array() {
                    if items.is_empty() {ui.label("No matching references were found in the inspected scope. See Scan details for coverage.");}
                    let columns=result["table"]["columns"].as_array().filter(|_|result["presentation"]=="rdx.metadata_table.v1").filter(|columns| !columns.is_empty() && columns.len()<=8 && columns.iter().all(Value::is_string));
                    if let Some(columns)=columns {
                        egui::ScrollArea::both().id_salt("metadata_plugin_table").max_height((ui.available_height()*0.55).max(120.0)).show(ui,|ui| {
                            egui::Grid::new("metadata_plugin_rows").striped(true).show(ui,|ui| {
                                for column in columns {ui.strong(column.as_str().unwrap());}
                                ui.strong("Action");ui.end_row();
                                for (index,item) in items.iter().enumerate() {
                                    for (column,_) in columns.iter().enumerate() {
                                        let value=item["table_cells"][column].as_str().unwrap_or("—");
                                        if column==0 {
                                            if ui.selectable_label(self.selected_row==Some(index),value).clicked(){self.selected_row=Some(index);}
                                        } else {ui.add(egui::Label::new(value).wrap_mode(egui::TextWrapMode::Extend));}
                                    }
                                    if ui.small_button("Open owner").clicked() {
                                        if let Some(method)=item["method_id"].as_str(){actions.method=Some(method.into());}
                                        else if let Some(class)=item["class_id"].as_str(){actions.class=Some(class.into());}
                                    }
                                    ui.end_row();
                                }
                            });
                        });
                        if self.selected_row.is_none() && !items.is_empty(){ui.weak("Select a row for decoded values and full evidence.");}
                    }
                    for (index,item) in items.iter().enumerate() {
                        if columns.is_some() && self.selected_row!=Some(index){continue;}
                        ui.push_id(item["group_id"].as_str().unwrap_or("item"),|ui| {
                            let human=&item["human"];
                            let highlight_kind = human["highlight"]
                                .as_str()
                                .or_else(|| item["highlight"].as_str());
                            let dark = ui.visuals().dark_mode;
                            let highlight_palette = |kind: Option<&str>| -> Option<(
                                egui::Color32,
                                egui::Color32,
                                egui::Color32,
                                egui::Color32,
                            )> {
                                match kind {
                                    Some("red" | "danger" | "high") => Some((
                                        if dark {
                                            egui::Color32::from_rgb(255, 105, 105)
                                        } else {
                                            egui::Color32::from_rgb(185, 28, 28)
                                        },
                                        if dark {
                                            egui::Color32::from_rgba_unmultiplied(170, 32, 32, 36)
                                        } else {
                                            egui::Color32::from_rgb(255, 241, 242)
                                        },
                                        if dark {
                                            egui::Color32::from_rgb(220, 68, 68)
                                        } else {
                                            egui::Color32::from_rgb(205, 42, 42)
                                        },
                                        egui::Color32::from_rgb(198, 40, 40),
                                    )),
                                    Some("amber" | "yellow" | "warning" | "medium") => Some((
                                        if dark {
                                            egui::Color32::from_rgb(245, 185, 66)
                                        } else {
                                            egui::Color32::from_rgb(146, 84, 10)
                                        },
                                        if dark {
                                            egui::Color32::from_rgba_unmultiplied(180, 120, 20, 34)
                                        } else {
                                            egui::Color32::from_rgb(255, 250, 235)
                                        },
                                        if dark {
                                            egui::Color32::from_rgb(217, 148, 36)
                                        } else {
                                            egui::Color32::from_rgb(202, 138, 4)
                                        },
                                        egui::Color32::from_rgb(180, 105, 14),
                                    )),
                                    Some("green" | "ok" | "low") => Some((
                                        if dark {
                                            egui::Color32::from_rgb(96, 214, 142)
                                        } else {
                                            egui::Color32::from_rgb(21, 128, 61)
                                        },
                                        if dark {
                                            egui::Color32::from_rgba_unmultiplied(24, 132, 74, 28)
                                        } else {
                                            egui::Color32::from_rgb(240, 253, 244)
                                        },
                                        if dark {
                                            egui::Color32::from_rgb(52, 168, 102)
                                        } else {
                                            egui::Color32::from_rgb(34, 160, 88)
                                        },
                                        egui::Color32::from_rgb(22, 130, 68),
                                    )),
                                    _ => None,
                                }
                            };
                            let card_palette = highlight_palette(highlight_kind);
                            let mut frame = egui::Frame::group(ui.style());
                            if let Some((_, fill, stroke, _)) = card_palette {
                                frame = frame.fill(fill).stroke(egui::Stroke::new(1.5_f32, stroke));
                            }
                            frame.show(ui,|ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    let title_color = card_palette
                                        .map(|(title, _, _, _)| title)
                                        .unwrap_or_else(|| ui.visuals().hyperlink_color);
                                    ui.label(egui::RichText::new(format!("{}. {}",page["query_page"]["offset"].as_u64().unwrap_or(0)+page["offset"].as_u64().unwrap_or(0)+index as u64+1,
                                        human["title"].as_str().or_else(||item["label"].as_str()).unwrap_or("Analysis item")))
                                        .strong().color(title_color));
                                    if let Some(badge)=human["badge"].as_str().filter(|b|!b.is_empty()) {
                                        let badge_fill = card_palette
                                            .map(|(_, _, _, fill)| fill)
                                            .unwrap_or_else(|| ui.visuals().selection.bg_fill);
                                        egui::Frame::new()
                                            .fill(badge_fill)
                                            .corner_radius(egui::CornerRadius::same(4))
                                            .inner_margin(egui::Margin::symmetric(6,1))
                                            .show(ui,|ui| {
                                                ui.label(egui::RichText::new(badge).small().strong().color(egui::Color32::WHITE));
                                            });
                                    }
                                });
                                if let Some(explanation)=human["explanation"].as_str().or_else(||item["description"].as_str()) {ui.label(explanation);}
                                ui.add_space(5.0);
                                if let Some(facts)=human["observations"].as_array().or_else(||item["facts"].as_array()) {
                                    for fact in facts {
                                        let fact_color = highlight_palette(fact["highlight"].as_str())
                                            .map(|(title, _, _, _)| title);
                                        ui.horizontal_wrapped(|ui| {
                                            let label_text=fact["label"].as_str().unwrap_or("");
                                            let value_text=fact["value"].as_str().unwrap_or("");
                                            if let Some(color) = fact_color {
                                                ui.label(egui::RichText::new(label_text).strong().color(color));
                                                ui.label(egui::RichText::new(value_text).strong().color(color));
                                            } else {
                                                ui.strong(label_text);
                                                ui.label(value_text);
                                            }
                                        });
                                    }
                                }
                                ui.collapsing("Show code locations",|ui| {
                                    if let Some(locations)=human["locations"].as_array() {
                                        for location in locations {
                                            if let Some(method)=location["method_id"].as_str()
                                                && ui.link(location["label"].as_str().unwrap_or(method)).on_hover_text(method).clicked() {actions.method=Some(method.into());}
                                            if let Some(class)=location["class_id"].as_str()
                                                && ui.link(location["label"].as_str().unwrap_or(class)).on_hover_text(class).clicked() {actions.class=Some(class.into());}
                                        }
                                    } else if let Some(method)=item["method_id"].as_str() {
                                        if ui.link(method).clicked() {actions.method=Some(method.into());}
                                    } else if let Some(class)=item["class_id"].as_str() && ui.link(class).clicked() {actions.class=Some(class.into());}
                                });
                                ui.collapsing("Technical evidence",|ui| {
                                    egui::ScrollArea::horizontal().id_salt("evidence_horizontal").show(ui,|ui| {ui.monospace(serde_json::to_string_pretty(item).unwrap_or_default());});
                                });
                            });
                            ui.add_space(8.0);
                        });
                    }
                }
                ui.collapsing("Scan details",|ui| {
                    ui.label("These limits describe what the analysis checked. A missing connection means it was not established by this scan.");
                    egui::ScrollArea::horizontal().id_salt("coverage_horizontal").show(ui,|ui| {ui.monospace(serde_json::to_string_pretty(&result["coverage"]).unwrap_or_default());});
                });
            });
        });
        if actions.method.is_some() || actions.class.is_some() {
            ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Focus);
        }
        if actions.next.is_some()
            || actions.previous
            || actions.next_query
            || actions.previous_query
        {
            self.selected_row = None;
        }
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_windows_have_distinct_ids_and_closing_preserves_results() {
        assert_ne!(manager_id(), egui::ViewportId::ROOT);
        assert_ne!(results_id(), egui::ViewportId::ROOT);
        assert_ne!(manager_id(), results_id());
        assert_ne!(
            results_id(),
            crate::search_window::SearchWindow::viewport_id()
        );
        let ctx = egui::Context::default();
        let mut window = ResultsWindow {
            visible: true,
            ..Default::default()
        };
        let mut input = egui::RawInput::default();
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .events
            .push(egui::ViewportEvent::Close);
        let _ = ctx.run(input, |ctx| {
            let a = window.contents(ctx, &serde_json::json!({"status":"complete"}));
            assert!(!a.cancel);
        });
        assert!(!window.visible);
    }
    #[test]
    fn cards_render_human_text_without_raw_terms_by_default() {
        let ctx = egui::Context::default();
        let mut window = ResultsWindow {
            visible: true,
            ..Default::default()
        };
        let page = serde_json::json!({"status":"complete","offset":0,"result":{"title":"WebView inventory","items":[{"group_id":"x","label":"call_result","human":{"title":"demo.Screen.create()","explanation":"The app uses the returned WebView.","observations":[{"label":"Creation","value":"Not determined from the inspected code"}]},"receiver_origin":{"kind":"unresolved"}}]}});
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            window.contents(ctx, &page);
        });
        fn text(shape: &egui::epaint::Shape, out: &mut String) {
            match shape {
                egui::epaint::Shape::Text(t) => out.push_str(t.galley.text()),
                egui::epaint::Shape::Vec(v) => {
                    for s in v {
                        text(s, out)
                    }
                }
                _ => {}
            }
        }
        let mut labels = String::new();
        for s in output.shapes {
            text(&s.shape, &mut labels);
        }
        assert!(labels.contains("demo.Screen.create()"), "{labels}");
        assert!(!labels.contains("call_result"), "{labels}");
        assert!(!labels.contains("unresolved"), "{labels}");
    }

    #[test]
    fn red_highlighted_cards_render_red_stroke_and_badge() {
        let ctx = egui::Context::default();
        let mut window = ResultsWindow {
            visible: true,
            ..Default::default()
        };
        let page = serde_json::json!({
            "status":"complete",
            "offset":0,
            "result":{
                "title":"Intent redirection tracker",
                "items":[{
                    "group_id":"exp-1",
                    "human":{
                        "title":"[REDIRECTION] ProxyActivity.onCreate()",
                        "highlight":"red",
                        "badge":"EXPORTED",
                        "explanation":"Embedded Intent flows to startActivity().",
                        "observations":[
                            {"label":"External exposure:","value":"Exported activity com.example.ProxyActivity","highlight":"red"}
                        ]
                    }
                }]
            }
        });
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            window.contents(ctx, &page);
        });
        fn collect(shape: &egui::epaint::Shape, labels: &mut String, has_red_rect: &mut bool) {
            match shape {
                egui::epaint::Shape::Text(t) => labels.push_str(t.galley.text()),
                egui::epaint::Shape::Rect(r) => {
                    if r.stroke.color.r() >= 180 && r.stroke.color.g() <= 90 {
                        *has_red_rect = true;
                    }
                }
                egui::epaint::Shape::Vec(v) => {
                    for s in v {
                        collect(s, labels, has_red_rect);
                    }
                }
                _ => {}
            }
        }
        let mut labels = String::new();
        let mut has_red_rect = false;
        for s in output.shapes {
            collect(&s.shape, &mut labels, &mut has_red_rect);
        }
        assert!(labels.contains("EXPORTED"), "{labels}");
        assert!(
            labels.contains("Exported activity com.example.ProxyActivity"),
            "{labels}"
        );
        assert!(
            has_red_rect,
            "Expected red-stroked card frame for exported finding"
        );
    }

    #[test]
    fn metadata_tables_keep_class_navigation_and_query_page_controls() {
        let ctx = egui::Context::default();
        let mut window = ResultsWindow {
            visible: true,
            ..Default::default()
        };
        let page = serde_json::json!({"status":"complete","offset":0,"next_offset":null,"next_query_arguments":{"offset":2},"query_page":{"offset":0},"result":{"title":"Annotation Search","presentation":"rdx.metadata_table.v1","table":{"columns":["Owner","Annotation","Element"]},"items":[{"class_id":"demo.Owner","group_id":"a","table_cells":["demo.Owner","demo.Tag","class"],"human":{"title":"demo.Owner","observations":[]}}]}});
        let render = |window: &mut ResultsWindow, time, events| {
            let mut actions = Actions::default();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1000.0, 700.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ctx| actions = window.contents(ctx, &page),
            );
            (actions, output)
        };
        render(&mut window, 0.0, vec![]);
        let (_, output) = render(&mut window, 0.1, vec![]);
        let point = |label: &str| {
            output
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::epaint::Shape::Text(t) if t.galley.job.text == label => {
                        Some(t.pos + t.galley.rect.center().to_vec2())
                    }
                    _ => None,
                })
                .unwrap()
        };
        let click = |window: &mut ResultsWindow, position, time| {
            let button = |pressed| egui::Event::PointerButton {
                pos: position,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            render(
                window,
                time,
                vec![egui::Event::PointerMoved(position), button(true)],
            );
            render(window, time + 0.1, vec![button(false)])
        };
        let (actions, _) = click(&mut window, point("Open owner"), 0.2);
        assert_eq!(actions.class.as_deref(), Some("demo.Owner"));
        assert!(actions.method.is_none());
        let (actions, _) = click(&mut window, point("Next page"), 0.5);
        assert!(actions.next_query && actions.next.is_none());
        window.query_history.push(QueryPosition {
            query_offset: 0,
            view_offset: 25,
            previous_offsets: vec![0],
        });
        // Let egui register the newly enabled button before pressing it.
        render(&mut window, 0.75, vec![]);
        let (actions, _) = click(&mut window, point("Previous page"), 0.8);
        assert!(actions.previous_query && !actions.previous);
    }

    #[test]
    fn completed_plugin_results_offer_json_export_and_running_exports_offer_cancel() {
        let ctx = egui::Context::default();
        let mut window = ResultsWindow {
            visible: true,
            ..Default::default()
        };
        let page = serde_json::json!({"analysis_id":"a","status":"complete","offset":0,"result":{"title":"A plugin","items":[]}});
        let render = |window: &mut ResultsWindow, time, events| {
            let mut actions = Actions::default();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1000.0, 700.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ctx| actions = window.contents(ctx, &page),
            );
            (actions, output)
        };
        let position = |out: &egui::FullOutput, label: &str| {
            out.shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::epaint::Shape::Text(t) if t.galley.job.text.starts_with(label) => {
                        Some(t.pos + t.galley.rect.center().to_vec2())
                    }
                    _ => None,
                })
                .unwrap_or_else(|| {
                    panic!(
                        "Missing {label}; labels: {:?}",
                        out.shapes
                            .iter()
                            .filter_map(|s| match &s.shape {
                                egui::epaint::Shape::Text(t) => Some(t.galley.job.text.clone()),
                                _ => None,
                            })
                            .collect::<Vec<_>>()
                    )
                })
        };
        let click = |window: &mut ResultsWindow, point, time| {
            let button = |pressed| egui::Event::PointerButton {
                pos: point,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            render(
                window,
                time,
                vec![egui::Event::PointerMoved(point), button(true)],
            );
            render(window, time + 0.1, vec![button(false)])
        };
        render(&mut window, 0.0, vec![]);
        let (_, out) = render(&mut window, 0.1, vec![]);
        click(&mut window, position(&out, "Export…"), 0.2);
        let (_, menu) = render(&mut window, 0.4, vec![]);
        let (actions, _) = click(&mut window, position(&menu, "All results (JSON)…"), 0.5);
        assert_eq!(
            actions.export,
            Some(rdx::plugin_analysis::ExportScope::AllResults)
        );
        window.export_status =
            Some(serde_json::json!({"status":"running","plugin_name":"test","items":20,"pages":1}));
        render(&mut window, 0.8, vec![]);
        let (_, out) = render(&mut window, 0.85, vec![]);
        let (actions, _) = click(&mut window, position(&out, "Cancel export"), 0.9);
        assert!(actions.cancel_export);
    }
}
