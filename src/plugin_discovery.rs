//! Read plugin manifests without starting executables or importing scripts.
use super::Plugin;
use anyhow::{Context, Result};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

#[derive(Default)]
pub struct Discovery {
    pub plugins: Vec<Plugin>,
    pub messages: Vec<String>,
    /// False when directory enumeration failed, so a refresh must not prune entries.
    pub complete: bool,
}

pub fn bundled_directory() -> Result<PathBuf> {
    directory_for(&std::env::current_exe()?)
}

fn directory_for(executable: &Path) -> Result<PathBuf> {
    let directory = executable
        .parent()
        .context("Application executable has no directory")?;
    if directory.file_name().is_some_and(|n| n == "MacOS")
        && let Some(contents) = directory.parent()
        && contents.file_name().is_some_and(|n| n == "Contents")
        && contents
            .parent()
            .is_some_and(|p| p.extension().is_some_and(|e| e == "app"))
    {
        return Ok(contents.join("Resources/plugins"));
    }
    let adjacent = directory.join("plugins");
    if adjacent.is_dir() {
        return Ok(adjacent);
    }
    let profile = if directory.file_name().is_some_and(|n| n == "deps") {
        directory.parent().unwrap_or(directory)
    } else {
        directory
    };
    if profile
        .file_name()
        .is_some_and(|n| n == "debug" || n == "release")
    {
        for target in profile.ancestors().skip(1).take(2) {
            if target.file_name().is_some_and(|n| n == "target")
                && let Some(checkout) = target.parent()
                && checkout.join("Cargo.toml").is_file()
                && checkout.join("plugins").is_dir()
            {
                return Ok(checkout.join("plugins"));
            }
        }
    }
    Ok(adjacent)
}

/// A flat manifest or one plugin directory per entry; never recurse into source/test trees.
pub fn discover(directory: &Path) -> Discovery {
    let mut report = Discovery::default();
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) => {
            report.messages.push(format!(
                "Cannot read plugin folder {}: {error}",
                directory.display()
            ));
            return report;
        }
    };
    report.complete = true;
    let mut manifests = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                report.complete = false;
                report
                    .messages
                    .push(format!("Cannot read plugin folder entry: {error}"));
                continue;
            }
        };
        let path = entry.path();
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                report.complete = false;
                report
                    .messages
                    .push(format!("Cannot inspect {}: {error}", path.display()));
                continue;
            }
        };
        if metadata.is_dir() {
            let manifest = path.join("plugin.json");
            match std::fs::metadata(&manifest) {
                Ok(metadata) if metadata.is_file() => manifests.push(manifest),
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    report.complete = false;
                    report
                        .messages
                        .push(format!("Cannot inspect {}: {error}", manifest.display()));
                }
                _ => {}
            }
        } else if metadata.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            manifests.push(path);
        }
    }
    manifests.sort();
    let mut ids = BTreeSet::new();
    for manifest in manifests {
        match Plugin::load(&manifest) {
            Ok(plugin) if ids.insert(plugin.id.clone()) => report.plugins.push(plugin),
            Ok(plugin) => report.messages.push(format!(
                "Duplicate plugin ID {} in {}; keeping the first manifest.",
                plugin.id,
                manifest.display()
            )),
            Err(error) => report
                .messages
                .push(format!("{}: {error:#}", manifest.display())),
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(id: &str) -> String {
        serde_json::json!({"protocol":2,"id":id,"name":id,"executable":"must-not-run","capability":"project.analyze"}).to_string()
    }

    #[test]
    fn discovers_flat_and_nested_metadata_without_execution_or_recursive_scanning() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join("nested/tests/deep")).unwrap();
        std::fs::write(root.join("flat.json"), manifest("flat")).unwrap();
        std::fs::write(root.join("nested/plugin.json"), manifest("nested")).unwrap();
        std::fs::write(
            root.join("nested/tests/deep/plugin.json"),
            manifest("ignored"),
        )
        .unwrap();
        std::fs::write(root.join("invalid.json"), "not JSON").unwrap();
        std::fs::write(root.join("duplicate.json"), manifest("flat")).unwrap();
        std::fs::write(root.join("large.json"), vec![b' '; 65537]).unwrap();
        let result = discover(root);
        assert!(result.complete);
        assert_eq!(
            result
                .plugins
                .iter()
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>(),
            ["flat", "nested"]
        );
        assert_eq!(result.messages.len(), 3);
        assert!(
            result
                .messages
                .iter()
                .any(|m| m.contains("Duplicate plugin ID"))
        );
        assert!(result.messages.iter().any(|m| m.contains("64 KiB")));
        assert!(!discover(&root.join("missing")).complete);
        assert!(result.plugins.iter().all(|p| p.directory.is_absolute()));
    }

    #[test]
    fn resolves_packaged_portable_and_cargo_layouts_without_cwd_dependency() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::write(root.join("Cargo.toml"), "").unwrap();
        std::fs::create_dir(root.join("plugins")).unwrap();
        for relative in [
            "target/debug/rdx",
            "target/release/rdx",
            "target/debug/deps/test",
            "target/aarch64-apple-darwin/release/rdx",
        ] {
            assert_eq!(
                directory_for(&root.join(relative)).unwrap(),
                root.join("plugins")
            );
        }
        assert_eq!(
            directory_for(&root.join("target/RDX.app/Contents/MacOS/rdx")).unwrap(),
            root.join("target/RDX.app/Contents/Resources/plugins")
        );
        assert_eq!(
            directory_for(&root.join("installed/rdx.exe")).unwrap(),
            root.join("installed/plugins")
        );
        std::fs::create_dir_all(root.join("target/release/plugins")).unwrap();
        assert_eq!(
            directory_for(&root.join("target/release/rdx")).unwrap(),
            root.join("target/release/plugins")
        );
    }
}
