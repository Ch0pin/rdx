use crate::transport::Transport;
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

#[path = "plugin_discovery.rs"]
mod discovery;
pub use discovery::{Discovery, bundled_directory, discover};
#[path = "plugin_input.rs"]
mod input;

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InputExample {
    pub label: String,
    pub arguments: Value,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecutableBase {
    #[default]
    Environment,
    Application,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plugin {
    pub protocol: u32,
    pub id: String,
    pub name: String,
    pub executable: String,
    #[serde(default)]
    pub executable_base: ExecutableBase,
    #[serde(default)]
    pub args: Vec<String>,
    pub capability: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub input_schema: Option<Value>,
    #[serde(default)]
    pub examples: Vec<InputExample>,
    #[serde(skip)]
    pub directory: PathBuf,
}
impl Plugin {
    /// Reading a manifest never executes it. Execution requires an explicit run.
    pub fn load(path: &Path) -> Result<Self> {
        let path = path.canonicalize()?;
        ensure!(
            std::fs::metadata(&path)?.len() <= 65536,
            "Plugin manifest exceeds 64 KiB"
        );
        let mut plugin: Self = serde_json::from_slice(&std::fs::read(&path)?)?;
        ensure!(
            matches!(plugin.protocol, 1 | 2),
            "Unsupported plugin protocol"
        );
        ensure!(
            (plugin.protocol == 1 && plugin.capability == "source.analyze")
                || (plugin.protocol == 2 && plugin.capability == "project.analyze"),
            "Unsupported plugin capability"
        );
        ensure!(
            !plugin.id.is_empty() && !plugin.executable.is_empty(),
            "Plugin ID and executable are required"
        );
        plugin.directory = path.parent().unwrap().into();
        if let Some(schema) = &plugin.input_schema {
            input::check_schema(schema)?;
        }
        ensure!(
            plugin.examples.len() <= 16,
            "Plugin supports at most 16 input examples"
        );
        for example in &plugin.examples {
            plugin.validate_arguments(&example.arguments)?;
        }
        Ok(plugin)
    }

    pub fn validate_arguments(&self, arguments: &Value) -> Result<()> {
        ensure!(arguments.is_object(), "Options must be a JSON object");
        ensure!(
            serde_json::to_vec(arguments)?.len() <= 16384,
            "Plugin options exceed 16 KiB"
        );
        if let Some(schema) = &self.input_schema {
            input::validate(schema, arguments, "options")?;
        }
        Ok(())
    }

    pub fn has_options(&self) -> bool {
        if self.validate_arguments(&json!({})).is_err() {
            return true;
        }
        self.input_schema.as_ref().is_none_or(|schema| {
            schema["additionalProperties"] != false
                || schema["properties"]
                    .as_object()
                    .is_some_and(|p| !p.is_empty())
                || schema.get("oneOf").is_some()
                || schema.get("anyOf").is_some()
                || schema.get("allOf").is_some()
        })
    }

    pub fn metadata(&self) -> Value {
        let defaults: serde_json::Map<String, Value> = self
            .input_schema
            .as_ref()
            .and_then(|schema| schema["properties"].as_object())
            .into_iter()
            .flatten()
            .filter_map(|(name, schema)| schema.get("default").map(|v| (name.clone(), v.clone())))
            .collect();
        json!({"id":self.id,"name":self.name,"protocol":self.protocol,"capability":self.capability,
            "description":self.description,"input_schema":self.input_schema,"examples":self.examples,
            "defaults":defaults,"options_required":self.input_schema.as_ref().map(|_|self.validate_arguments(&json!({})).is_err()),"input_metadata_declared":self.input_schema.is_some(),
            "execution_scope":if self.protocol==1 {"class"} else {"project"},
            "requires_class_id":self.protocol==1,"enablement_required":false})
    }
    pub(crate) fn resolve_executable(&self) -> Result<PathBuf> {
        if self.executable_base == ExecutableBase::Application {
            ensure!(
                Path::new(&self.executable).components().count() == 1
                    && !self.executable.contains(['/', '\\'])
                    && self.executable != "."
                    && self.executable != "..",
                "Application plugin executable must be a bare filename"
            );
            let mut filename = self.executable.clone();
            if cfg!(windows) && !filename.ends_with(".exe") {
                filename.push_str(".exe");
            }
            let current = std::env::current_exe()?;
            let directory = current
                .parent()
                .ok_or_else(|| anyhow::anyhow!("Application executable has no directory"))?;
            let adjacent = directory.join(&filename);
            if adjacent.is_file() {
                return Ok(adjacent);
            }
            // Cargo integration tests live in target/<profile>/deps; binaries are one level up.
            if directory.file_name().is_some_and(|name| name == "deps") {
                let target = directory.parent().unwrap().join(&filename);
                if target.is_file() {
                    return Ok(target);
                }
            }
            anyhow::bail!(
                "Native plugin {} is missing beside the application; build with cargo build --bins or install the bundled plugin binary",
                filename
            );
        }
        if Path::new(&self.executable).components().count() > 1 {
            Ok(self.directory.join(&self.executable))
        } else {
            Ok(PathBuf::from(&self.executable))
        }
    }

    pub fn analyze(&self, class: &str, source: &str) -> Result<Value> {
        self.analyze_with_arguments(class, source, &json!({}))
    }

    pub fn analyze_with_arguments(
        &self,
        class: &str,
        source: &str,
        arguments: &Value,
    ) -> Result<Value> {
        ensure!(self.protocol == 1, "Use project analysis for protocol v2");
        self.validate_arguments(arguments)?;
        let executable = self.resolve_executable()?;
        let mut command = Command::new(executable);
        command.args(&self.args).current_dir(&self.directory);
        let mut worker = Transport::spawn(&mut command)?;
        let mut request = json!({"method":"source.analyze","class":class,"source":source});
        if arguments.as_object().is_some_and(|args| !args.is_empty()) {
            request["arguments"] = arguments.clone();
        }
        worker.request(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn example_manifest_is_valid() {
        let plugin = Plugin::load(
            &PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("examples/plugins/source-stats/plugin.json"),
        )
        .unwrap();
        assert_eq!(plugin.capability, "source.analyze");
    }

    #[test]
    fn bundled_input_schemas_validate_required_selectors_and_optional_defaults() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let guard = Plugin::load(&root.join("plugins/semantic-guard-summary/plugin.json")).unwrap();
        for args in [
            json!({}),
            json!({"method_id":""}),
            json!({"caller_method_id":"a.b()Z"}),
            json!({"caller_method_id":"a.b()Z","call_site_offset":-1}),
            json!({"method_id":"a.b()Z","call_site_offset":1}),
            json!({"method_id":true}),
        ] {
            assert!(guard.validate_arguments(&args).is_err(), "{args}");
        }
        for args in [
            json!({"method_id":"a.b()Z"}),
            json!({"method_signature":"a.b()Z"}),
            json!({"signature":"a.b()Z"}),
            json!({"caller_method_id":"a.b()Z","call_site_offset":0}),
        ] {
            guard.validate_arguments(&args).unwrap();
        }
        assert_eq!(guard.metadata()["options_required"], true);
        let web =
            Plugin::load(&root.join("plugins/logical-webview-inventory/plugin.json")).unwrap();
        web.validate_arguments(&json!({})).unwrap();
        assert_eq!(web.metadata()["defaults"]["max_sites"], 100);
        assert_eq!(web.metadata()["options_required"], false);
        for args in [
            json!({"max_sites":201}),
            json!({"max_sites":0}),
            json!({"include_callers":"true"}),
            json!({"method_id":"a.b()Z"}),
        ] {
            assert!(web.validate_arguments(&args).is_err(), "{args}");
        }
        let sinks = Plugin::load(&root.join("plugins/webview-sink-tracker/plugin.json")).unwrap();
        sinks.validate_arguments(&json!({})).unwrap();
        assert_eq!(sinks.metadata()["defaults"]["caller_depth"], 2);
        assert_eq!(sinks.metadata()["options_required"], false);
        for args in [
            json!({"max_sites":201}),
            json!({"caller_depth":5}),
            json!({"caller_depth":-1}),
            json!({"only_tainted":"true"}),
            json!({"unknown_flag":true}),
        ] {
            assert!(sinks.validate_arguments(&args).is_err(), "{args}");
        }
        let intents =
            Plugin::load(&root.join("plugins/intent-redirection-tracker/plugin.json")).unwrap();
        intents.validate_arguments(&json!({})).unwrap();
        assert_eq!(intents.metadata()["defaults"]["max_sites"], 120);
        assert_eq!(intents.metadata()["defaults"]["trace_depth"], 2);
        assert_eq!(intents.metadata()["options_required"], false);
        for args in [
            json!({"max_sites":201}),
            json!({"max_sites":0}),
            json!({"trace_depth":5}),
            json!({"trace_depth":-1}),
            json!({"only_confirmed_sinks":"true"}),
            json!({"unknown_flag":true}),
        ] {
            assert!(intents.validate_arguments(&args).is_err(), "{args}");
        }
        let deps =
            Plugin::load(&root.join("plugins/dependency-confusion-auditor/plugin.json")).unwrap();
        deps.validate_arguments(&json!({})).unwrap();
        assert_eq!(deps.metadata()["defaults"]["check_registries"], true);
        assert_eq!(deps.metadata()["defaults"]["stale_years"], 2);
        assert_eq!(deps.metadata()["options_required"], false);
        for args in [
            json!({"stale_years": 0}),
            json!({"stale_years": 11}),
            json!({"max_registry_checks": 301}),
            json!({"check_registries": "true"}),
            json!({"unknown_flag": true}),
        ] {
            assert!(deps.validate_arguments(&args).is_err(), "{args}");
        }
        let discovered = discover(&root.join("plugins"));
        assert!(discovered.complete);
        assert!(
            discovered.messages.is_empty(),
            "unexpected discovery messages: {:?}",
            discovered.messages
        );
        assert!(
            discovered
                .plugins
                .iter()
                .any(|p| p.id == "webview-sink-tracker")
        );
        assert!(
            discovered
                .plugins
                .iter()
                .any(|p| p.id == "intent-redirection-tracker")
        );
        assert!(
            discovered
                .plugins
                .iter()
                .any(|p| p.id == "dependency-confusion-auditor")
        );
        for plugin in [&web, &guard, &sinks, &intents, &deps] {
            for example in &plugin.examples {
                plugin.validate_arguments(&example.arguments).unwrap();
            }
        }
    }

    #[test]
    fn input_schema_rejects_unsupported_rules_and_excessive_depth() {
        assert!(input::check_schema(&json!({"$ref":"https://invalid.example/schema"})).is_err());
        let mut deep = json!({"type":"string"});
        for _ in 0..18 {
            deep = json!({"type":"object","properties":{"next":deep}});
        }
        assert!(input::check_schema(&deep).is_err());
        let schema = json!({"type":"object","properties":{"name":{"type":"string","minLength":2,"maxLength":3},"items":{"type":"array","items":{"type":"integer"},"maxItems":2}},"required":["name"],"additionalProperties":false});
        input::check_schema(&schema).unwrap();
        input::validate(&schema, &json!({"name":"é😀","items":[1,2]}), "options").unwrap();
        assert!(input::validate(&schema, &json!({"name":"x"}), "options").is_err());
        assert!(input::validate(&schema, &json!({"name":"ok","items":[true]}), "options").is_err());
    }
}
