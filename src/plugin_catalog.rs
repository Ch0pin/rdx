//! Shared installed/manually registered plugin metadata. Discovery never runs code.
use crate::plugin::{Plugin, bundled_directory, discover};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
};

#[derive(Clone, Default)]
pub(super) struct Catalog {
    pub entries: BTreeMap<String, Arc<Plugin>>,
    manual: BTreeSet<String>,
    directory: Option<PathBuf>,
    initialized: bool,
    messages: Vec<String>,
    complete: bool,
}
impl Catalog {
    pub fn at(directory: PathBuf) -> Self {
        Self {
            directory: Some(directory),
            ..Self::default()
        }
    }
    pub fn ensure_loaded(&mut self) {
        if !self.initialized {
            self.refresh();
        }
    }
    pub fn refresh(&mut self) {
        self.initialized = true;
        self.messages.clear();
        if self.directory.is_none() {
            match bundled_directory() {
                Ok(path) => self.directory = Some(path),
                Err(error) => {
                    self.complete = false;
                    self.messages
                        .push(format!("Cannot locate plugin folder: {error:#}"));
                    return;
                }
            }
        }
        let report = discover(self.directory.as_ref().unwrap());
        self.messages = report.messages;
        self.complete = report.complete;
        let found: BTreeSet<_> = report.plugins.iter().map(|p| p.id.clone()).collect();
        if report.complete {
            self.entries
                .retain(|id, _| self.manual.contains(id) || found.contains(id));
        }
        for plugin in report.plugins {
            if self.manual.contains(&plugin.id) {
                if self
                    .entries
                    .get(&plugin.id)
                    .is_some_and(|p| p.as_ref() != &plugin)
                {
                    self.messages.push(format!(
                        "Plugin ID {} is already manually loaded; keeping that definition.",
                        plugin.id
                    ));
                }
                continue;
            }
            self.entries.insert(plugin.id.clone(), Arc::new(plugin));
        }
    }
    pub fn register(&mut self, plugin: Plugin) -> Result<()> {
        self.ensure_loaded();
        ensure!(
            !self.entries.contains_key(&plugin.id),
            "PLUGIN_ALREADY_LOADED: {}",
            plugin.id
        );
        self.manual.insert(plugin.id.clone());
        self.entries.insert(plugin.id.clone(), Arc::new(plugin));
        Ok(())
    }
    pub fn info(&self) -> Value {
        json!({"directory":self.directory.as_ref().map(|p|p.display().to_string()),"complete":self.complete,"messages":self.messages,
            "scope":"Installation plugin folder plus explicitly registered manifests; discovery reads metadata only"})
    }
}
