//! The desktop loader captures the selected budget once per project open.
use eframe::egui;
use rdx::load_limits::{LoadLimitExceeded, LoadLimits, LoadResource};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

const GIB: u64 = 1 << 30;
const PRESETS: [u32; 5] = [2, 4, 8, 16, 32];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Preference {
    #[default]
    Automatic,
    Preset(u32),
    Custom(u32),
}

fn installed_ram() -> Option<u64> {
    static RAM: OnceLock<Option<u64>> = OnceLock::new();
    *RAM.get_or_init(system_memory_bytes)
}

fn max_gib() -> u32 {
    let physical = installed_ram().unwrap_or(32 * GIB);
    (physical.min(usize::MAX as u64) / GIB).clamp(1, u32::MAX as u64) as u32
}

fn automatic_gib(ram: Option<u64>) -> u32 {
    let target = ram.unwrap_or_default() / 8 / GIB;
    PRESETS
        .into_iter()
        .rev()
        .find(|&n| u64::from(n) <= target)
        .unwrap_or(2)
}

impl Preference {
    pub fn normalize(&mut self) {
        match *self {
            Self::Preset(n) if !PRESETS.contains(&n) || n > max_gib() => *self = Self::Automatic,
            Self::Custom(n) if n == 0 || n > max_gib() => *self = Self::Automatic,
            _ => {}
        }
    }

    fn gib(self) -> u32 {
        match self {
            Self::Automatic => automatic_gib(installed_ram()),
            Self::Preset(n) | Self::Custom(n) => n,
        }
        .clamp(1, max_gib())
    }

    pub fn limits(self) -> LoadLimits {
        LoadLimits::Desktop {
            dex_bytes: (u64::from(self.gib()) * GIB) as usize,
        }
    }

    fn label(self) -> String {
        match self {
            Self::Automatic => format!("Automatic ({} GiB per project)", self.gib()),
            Self::Preset(n) => format!("{n} GiB per project"),
            Self::Custom(_) => "Custom".to_owned(),
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui, active_bytes: Option<usize>) {
        ui.heading("Memory");
        ui.add_space(12.0);
        ui.strong("Parsed DEX memory limit");
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("dex_memory_limit")
                .width(265.0)
                .selected_text(self.label())
                .show_ui(ui, |ui| {
                    ui.selectable_value(self, Self::Automatic, Self::Automatic.label());
                    for n in PRESETS.into_iter().filter(|n| *n <= max_gib()) {
                        ui.selectable_value(self, Self::Preset(n), Self::Preset(n).label());
                    }
                    if ui
                        .selectable_label(matches!(self, Self::Custom(_)), "Custom")
                        .clicked()
                    {
                        *self = Self::Custom(self.gib());
                    }
                });
            if let Self::Custom(value) = self {
                ui.add(
                    egui::DragValue::new(value)
                        .range(1..=max_gib())
                        .suffix(" GiB"),
                );
            }
        });
        ui.add_space(6.0);
        if let Some(ram) = installed_ram() {
            ui.weak(format!(
                "{:.0} GiB of installed RAM detected.",
                ram as f64 / GIB as f64
            ))
            .on_hover_text(
                "One eighth of installed RAM, rounded down to a preset between 2 and 32 GiB.",
            );
        } else {
            ui.weak("RAM detection unavailable. Automatic uses 2 GiB per project.");
        }
        ui.add_space(10.0);
        ui.label("RDX allocates memory as needed. Search indexes, resources and the interface use additional memory.");
        ui.add_space(8.0);
        if let Some(bytes) = active_bytes
            && bytes != self.limits().retained_bytes()
        {
            ui.strong(format!(
                "Current project limit is {} GiB. Reopen it to use {} GiB.",
                bytes as u64 / GIB,
                self.gib()
            ));
        } else {
            ui.weak("Changes apply when you open or reload a project.");
        }
    }
}

pub(crate) fn load_error(error: &anyhow::Error) -> String {
    if let Some(limit) = error.downcast_ref::<LoadLimitExceeded>()
        && limit.resource == LoadResource::RetainedDex
    {
        return format!(
            "Parsed DEX memory needs at least {} MiB. The limit is {} GiB. Increase it in Preferences → Memory and reopen the project.\n{error:#}",
            limit.required_at_least.div_ceil(1 << 20),
            limit.limit / GIB
        );
    }
    format!("{error:#}")
}

fn system_memory_bytes() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut mem: u64 = 0;
        let mut size = std::mem::size_of::<u64>();
        let mut mib = [libc::CTL_HW, libc::HW_MEMSIZE];
        // SAFETY: HW_MEMSIZE returns a u64 and size is the buffer length.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                2,
                (&mut mem as *mut u64).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0 && mem > 0).then_some(mem)
    }
    #[cfg(target_os = "linux")]
    {
        let content = std::fs::read_to_string("/proc/meminfo").ok()?;
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
                return kb.checked_mul(1024);
            }
        }
        None
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            dw_length: u32,
            dw_memory_load: u32,
            ull_total_phys: u64,
            ull_avail_phys: u64,
            ull_total_page_file: u64,
            ull_avail_page_file: u64,
            ull_total_virtual: u64,
            ull_avail_virtual: u64,
            ull_avail_extended_virtual: u64,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        }
        // SAFETY: MEMORYSTATUSEX is a C structure of integers. Set the required size before calling Windows.
        let mut status: MemoryStatusEx = unsafe { std::mem::zeroed() };
        status.dw_length = std::mem::size_of::<MemoryStatusEx>() as u32;
        let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
        (ok != 0 && status.ull_total_phys > 0).then_some(status.ull_total_phys)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_uses_a_bounded_preset_and_handles_missing_ram() {
        for (ram, expected) in [
            (8, 2),
            (16, 2),
            (32, 4),
            (64, 8),
            (94, 8),
            (96, 8),
            (128, 16),
            (256, 32),
            (1024, 32),
        ] {
            assert_eq!(automatic_gib(Some(ram * GIB)), expected);
        }
        assert_eq!(automatic_gib(None), 2);
    }

    #[test]
    fn displayed_automatic_limit_matches_desktop_loader() {
        let automatic = Preference::Automatic;
        let actual = automatic.limits().retained_bytes() as u64 / GIB;
        assert_eq!(
            automatic.label(),
            format!("Automatic ({actual} GiB per project)")
        );
        eprintln!("Detected RAM {:?}, {}", installed_ram(), automatic.label());
        let mut selected = automatic;
        let ctx = egui::Context::default();
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| selected.show(ui, None));
        });
        assert!(output.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(t) if t.galley.text()==automatic.label())));
    }

    #[test]
    fn invalid_budgets_restore_automatic_and_custom_values_reach_the_parser() {
        for mut bad in [
            Preference::Custom(0),
            Preference::Preset(3),
            Preference::Custom(u32::MAX),
        ] {
            bad.normalize();
            assert_eq!(bad, Preference::Automatic);
        }
        assert_eq!(
            Preference::Custom(1).limits().retained_bytes(),
            GIB as usize
        );
        for n in PRESETS.into_iter().filter(|n| *n <= max_gib()) {
            assert_eq!(
                Preference::Preset(n).limits().retained_bytes() as u64,
                u64::from(n) * GIB
            );
        }
    }

    #[test]
    fn actionable_limit_errors_preserve_the_dex_location() {
        let err = anyhow::Error::new(LoadLimitExceeded {
            resource: LoadResource::RetainedDex,
            limit: 2 * GIB,
            required_at_least: 2 * GIB + 1,
        })
        .context("Parsing classes9.dex");
        let text = load_error(&err);
        for expected in ["2049 MiB", "2 GiB", "Preferences → Memory", "classes9.dex"] {
            assert!(text.contains(expected), "{text}");
        }
        assert_eq!(
            load_error(&anyhow::anyhow!("Malformed DEX")),
            "Malformed DEX"
        );
    }
}
