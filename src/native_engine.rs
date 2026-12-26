//! Native DEX backend. Unsupported reconstruction is explicit, never fabricated source.
#[path = "native_disassembly.rs"]
pub(crate) mod disassembly;
#[path = "native_implementations.rs"]
mod implementations;
use crate::{
    engine::{DecompiledCode, DecompilerEngine, DefinitionName, DefinitionNameIndex, Project},
    native_dex::{self, DexClass},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeMap,
    fmt,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::{Arc, OnceLock},
};

const MAX_DEX_BYTES: u64 = 256 * 1024 * 1024;
// Parsed code and symbol tables are wider than their packed DEX representation.
// Keep this separate from the input-byte limit and bounded for hostile archives.
use crate::load_limits::{LoadLimitExceeded, LoadLimits, LoadResource};
const MAX_ZIP_ENTRIES: usize = 100_000;
const MAX_ARCHIVE_METADATA: u64 = 32 * 1024 * 1024;

#[derive(Debug)]
pub struct UnsupportedNative(pub String);
impl fmt::Display for UnsupportedNative {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Native DEX engine does not yet support {}", self.0)
    }
}
impl std::error::Error for UnsupportedNative {}
fn unsupported<T>(reason: impl Into<String>) -> Result<T> {
    Err(UnsupportedNative(reason.into()).into())
}

#[derive(Default)]
struct HierarchyIndex {
    children: BTreeMap<String, Vec<String>>,
    direct: BTreeMap<String, Vec<String>>,
    names: BTreeMap<String, String>,
}
#[derive(Clone, Default)]
pub struct NativeDexEngine {
    classes: Arc<BTreeMap<String, DexClass>>,
    nested_children: Arc<BTreeMap<String, Vec<String>>>,
    hierarchy_index: Arc<OnceLock<HierarchyIndex>>,
    opened: bool,
    #[cfg(test)]
    test_total_dex_limits: Option<[u64; 2]>,
}
impl NativeDexEngine {
    #[cfg(test)]
    pub(crate) fn from_test_classes(classes: BTreeMap<String, DexClass>) -> Self {
        Self {
            classes: Arc::new(classes),
            opened: true,
            ..Self::default()
        }
    }

    /// Conservative admission estimate, including nested classes rendered in this document.
    pub(crate) fn search_work_bytes(&self, name: &str) -> usize {
        let mut pending = vec![name];
        let mut seen = std::collections::HashSet::new();
        let mut units = 0usize;
        while let Some(name) = pending.pop() {
            if !seen.insert(name) {
                continue;
            }
            if let Some(class) = self.classes.get(name) {
                for method in &class.methods {
                    if let Some(code) = &method.code {
                        units = units.saturating_add(code.instructions.len());
                    }
                }
            }
            if let Some(children) = self.nested_children.get(name) {
                pending.extend(children.iter().map(String::as_str));
            }
        }
        // SSA, control-flow recovery, source metadata and compressed index output
        // coexist during rendering. This is admission accounting, not a heap limit.
        units.saturating_mul(256).saturating_add(1024 * 1024)
    }
    fn nested_children(&self, name: &str) -> Vec<&DexClass> {
        self.nested_children
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|child| self.classes.get(child))
            .collect()
    }
    pub(crate) fn graph_classes(&self) -> impl Iterator<Item = &DexClass> {
        self.classes.values()
    }
    pub(crate) fn graph_entries(&self) -> impl ExactSizeIterator<Item = (&String, &DexClass)> {
        self.classes.iter()
    }
    pub(crate) fn shared_classes(&self) -> Arc<BTreeMap<String, DexClass>> {
        Arc::clone(&self.classes)
    }
    pub(crate) fn shared_nested_children(&self) -> Arc<BTreeMap<String, Vec<String>>> {
        Arc::clone(&self.nested_children)
    }
    pub fn render(&self, name: &str) -> Result<DecompiledCode> {
        self.render_reported(name, &|| false).map(|(code, _)| code)
    }
    pub fn render_cancellable(
        &self,
        name: &str,
        cancelled: &impl Fn() -> bool,
    ) -> Result<DecompiledCode> {
        self.render_reported(name, cancelled).map(|(code, _)| code)
    }
    pub(crate) fn render_reported(
        &self,
        name: &str,
        cancelled: &impl Fn() -> bool,
    ) -> Result<(DecompiledCode, serde_json::Value)> {
        let class = self
            .classes
            .get(name)
            .with_context(|| format!("Unknown class: {name}"))?;
        let (mut code, mut coverage) = crate::native_java::render_mixed_reported_with_nested(
            name,
            class,
            &self.nested_children(name),
            Some(&self.classes),
            cancelled,
        )?;
        crate::source_coverage::prepend_incomplete_header(&mut code, &mut coverage);
        Ok((code, coverage))
    }
    fn render_class(&self, name: &str, _class: &DexClass) -> Result<DecompiledCode> {
        self.render(name)
    }

    pub fn definition_names(&self, names: &[String]) -> Result<DefinitionNameIndex> {
        let mut entries = Vec::new();
        for name in names {
            let class = self
                .classes
                .get(name)
                .with_context(|| format!("Unknown class: {name}"))?;
            entries.push(DefinitionName {
                class: name.clone(),
                kind: "class".into(),
                name: name.clone(),
            });
            entries.extend(class.fields.iter().map(|f| DefinitionName {
                class: name.clone(),
                kind: "field".into(),
                name: f.name.to_string(),
            }));
            entries.extend(class.methods.iter().map(|m| DefinitionName {
                class: name.clone(),
                kind: "method".into(),
                name: m.name.to_string(),
            }));
        }
        Ok(DefinitionNameIndex {
            entries,
            unindexed_classes: Vec::new(),
        })
    }
    pub fn class(&self, name: &str) -> Option<&DexClass> {
        self.classes.get(name)
    }
    fn hierarchy_index(&self) -> &HierarchyIndex {
        self.hierarchy_index.get_or_init(|| {
            let mut index = HierarchyIndex::default();
            for (name, class) in self.classes.iter() {
                index
                    .names
                    .insert(class.descriptor.to_string(), name.clone());
                for parent in class.superclass.iter().chain(class.interfaces.iter()) {
                    index
                        .children
                        .entry(parent.to_string())
                        .or_default()
                        .push(class.descriptor.to_string());
                }
                if class.access_flags & 0x200 == 0
                    && let Some(parent) = &class.superclass
                    && parent != &class.descriptor
                {
                    index
                        .direct
                        .entry(parent.to_string())
                        .or_default()
                        .push(name.clone());
                }
            }
            index
        })
    }
    /// Exact DEX declaration edges establish external hierarchy query roots.
    pub fn references_supertype(&self, name: &str) -> bool {
        let descriptor = format!("L{};", name.replace('.', "/"));
        self.hierarchy_index().children.contains_key(&descriptor)
    }

    /// Loaded classes and referenced external hierarchy roots sharing a short name.
    pub fn hierarchy_name_candidates(&self, short: &str) -> Vec<String> {
        let index = self.hierarchy_index();
        index
            .names
            .keys()
            .chain(index.children.keys())
            .map(|descriptor| disassembly::type_name(descriptor))
            .filter(|name| name.rsplit('.').next() == Some(short))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Immediate superclass edges only, including references to external parents.
    /// Uses original DEX identity, independently of source reconstruction/aliases.
    pub fn direct_subclasses(&self, name: &str) -> Vec<String> {
        let descriptor = format!("L{};", name.replace('.', "/"));
        self.hierarchy_index()
            .direct
            .get(&descriptor)
            .cloned()
            .unwrap_or_default()
    }
}

fn dex_entry(name: &str) -> bool {
    if name == "classes.dex" {
        return true;
    }
    name.strip_prefix("classes")
        .and_then(|s| s.strip_suffix(".dex"))
        .is_some_and(|s| !s.starts_with('0') && s.parse::<u32>().is_ok_and(|n| n >= 2))
}
fn read_bounded(mut reader: impl Read, remaining: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take(remaining + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= remaining,
        "Native DEX input exceeds the 256 MiB aggregate limit"
    );
    Ok(bytes)
}
// Bound the ZIP directory before the ZIP library allocates its entry table.
pub(crate) fn check_zip_directory(file: &mut File) -> Result<()> {
    let size = file.metadata()?.len();
    let tail_size = size.min(65_557) as usize;
    file.seek(SeekFrom::End(-(tail_size as i64)))?;
    let mut tail = vec![0; tail_size];
    file.read_exact(&mut tail)?;
    let position = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| {
            tail[i..i + 4] == *b"PK\x05\x06"
                && i + 22 + usize::from(u16::from_le_bytes([tail[i + 20], tail[i + 21]]))
                    == tail.len()
        })
        .context("Missing standard ZIP end record")?;
    let short = |i: usize| u16::from_le_bytes([tail[position + i], tail[position + i + 1]]);
    let word = |i: usize| {
        u32::from_le_bytes(
            tail[position + i..position + i + 4]
                .try_into()
                .expect("end record bounds"),
        )
    };
    ensure!(
        short(4) == 0 && short(6) == 0 && short(8) == short(10),
        "Split APK ZIP archives are unsupported"
    );
    ensure!(
        short(10) != u16::MAX && word(12) != u32::MAX && word(16) != u32::MAX,
        "ZIP64 APK metadata is not supported by the native backend yet"
    );
    ensure!(
        usize::from(short(10)) <= MAX_ZIP_ENTRIES,
        "APK has too many entries"
    );
    ensure!(
        u64::from(word(12)) <= MAX_ARCHIVE_METADATA,
        "APK central directory exceeds native metadata budget"
    );
    let end_record = size - tail_size as u64 + position as u64;
    ensure!(
        u64::from(word(16)) + u64::from(word(12)) <= end_record,
        "Invalid APK central directory range"
    );
    file.rewind()?;
    Ok(())
}
impl DecompilerEngine for NativeDexEngine {
    fn open(&mut self, path: &Path) -> Result<Project> {
        self.open_input(path, None, LoadLimits::Standard)
    }
    fn decompile(&mut self, name: &str) -> Result<String> {
        ensure!(self.opened, "Open an APK or DEX first");
        let class = self
            .classes
            .get(name)
            .with_context(|| format!("Unknown class: {name}"))?;
        Ok(self.render_class(name, class)?.source)
    }
    fn read_resource(&mut self, _path: &str) -> Result<String> {
        ensure!(self.opened, "Open an APK or DEX first");
        unsupported("decoded Android resources")
    }
}
impl NativeDexEngine {
    pub(crate) fn open_input(
        &mut self,
        path: &Path,
        prepared: Option<Arc<crate::package_container::PackageContainer>>,
        limits: LoadLimits,
    ) -> Result<Project> {
        // Clear stale state even if the replacement input fails.
        self.classes = Arc::default();
        self.hierarchy_index = Arc::default();
        self.nested_children = Arc::default();
        self.opened = false;
        let total_dex_limit = limits.total_dex_bytes();
        #[cfg(test)]
        let total_dex_limit = self
            .test_total_dex_limits
            .map_or(total_dex_limit, |values| {
                values[usize::from(limits != LoadLimits::Standard)]
            });
        let mut classes = BTreeMap::new();
        let mut class_origins = BTreeMap::<String, String>::new();
        let mut resources = Vec::new();
        let mut parse_budget = limits.retained_bytes();
        let mut add_dex = |bytes: &[u8], origin: &str| -> Result<()> {
            let dex = native_dex::parse_with_budget(bytes, &mut parse_budget).map_err(|error| {
                if let Some(limit) = error.downcast_ref::<native_dex::RetainedAllocationLimit>() {
                    anyhow::Error::new(LoadLimitExceeded {
                        resource: LoadResource::RetainedDex,
                        limit: limits.retained_bytes() as u64,
                        required_at_least: limits
                            .retained_bytes()
                            .saturating_sub(limit.available)
                            .saturating_add(limit.required)
                            as u64,
                    })
                } else if error.downcast_ref::<native_dex::UnsupportedDex>().is_some() {
                    anyhow::Error::new(UnsupportedNative(error.to_string()))
                } else {
                    error
                }
            })?;
            for class in dex.classes {
                class.symbols.origin.get_or_init(|| origin.to_owned());
                let name = class
                    .descriptor
                    .strip_prefix('L')
                    .and_then(|s| s.strip_suffix(';'))
                    .context("Invalid class descriptor")?
                    .replace('/', ".");
                ensure!(
                    classes.len() < limits.classes(),
                    LoadLimitExceeded {
                        resource: LoadResource::Classes,
                        limit: limits.classes() as u64,
                        required_at_least: classes.len() as u64 + 1
                    }
                );
                if let Some(first) = class_origins.get(&name) {
                    bail!("Duplicate class across DEX inputs: {name} in {first} and {origin}");
                }
                class_origins.insert(name.clone(), origin.to_owned());
                classes.insert(name, class);
            }
            Ok(())
        };
        let file = File::open(path)?;
        match path
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("dex") => {
                ensure!(
                    file.metadata()?.len() <= MAX_DEX_BYTES,
                    "Native DEX input exceeds size limit"
                );
                add_dex(
                    &read_bounded(file, MAX_DEX_BYTES)?,
                    &path.display().to_string(),
                )?;
            }
            Some("apk" | "apks" | "xapk") => {
                let container = match prepared {
                    Some(container) => container,
                    None => crate::package_container::PackageContainer::open(path)?,
                };
                ensure!(
                    container.entries().len() <= MAX_ZIP_ENTRIES,
                    "Package has too many entries"
                );
                let mut remaining = total_dex_limit;
                let mut dex_count = 0;
                let mut resource_name_bytes = 0;
                for entry in container.entries() {
                    resource_name_bytes += entry.path.len() as u64 + 24;
                    ensure!(
                        resource_name_bytes <= MAX_ARCHIVE_METADATA,
                        "APK resource inventory exceeds native metadata budget"
                    );
                    resources.push(entry.path.clone());
                    if !entry.is_apk_member || !dex_entry(&entry.member_path) {
                        continue;
                    }
                    ensure!(
                        entry.size <= MAX_DEX_BYTES,
                        "Native DEX input exceeds per-file size limit"
                    );
                    ensure!(
                        entry.size <= remaining,
                        LoadLimitExceeded {
                            resource: LoadResource::TotalDex,
                            limit: total_dex_limit,
                            required_at_least: total_dex_limit - remaining + entry.size
                        }
                    );
                    let bytes = container.read_member(entry.index, remaining.min(MAX_DEX_BYTES))?;
                    remaining -= bytes.len() as u64;
                    let origin = if entry.source_path.is_empty() {
                        entry.member_path.clone()
                    } else {
                        format!("{} / {}", entry.source_path, entry.member_path)
                    };
                    add_dex(&bytes, &origin).with_context(|| format!("Parsing {origin}"))?;
                    dex_count += 1;
                }
                ensure!(
                    dex_count > 0,
                    "APK contains no standard classes*.dex entries"
                );
            }
            _ => bail!("Choose an APK, APKS, XAPK, or DEX file"),
        }
        ensure!(!classes.is_empty(), "No classes in DEX input");
        let hierarchy = std::sync::Arc::new(crate::native_hierarchy::TypeHierarchy::from_classes(
            classes.values(),
        )?);
        for class in classes.values() {
            // Symbols are shared per DEX. All DEX files use the same immutable
            // project hierarchy, so cross-DEX ancestry is available to rendering.
            class
                .symbols
                .hierarchy
                .get_or_init(|| std::sync::Arc::clone(&hierarchy));
        }
        let project = Project {
            classes: classes.keys().cloned().collect(),
            resources,
        };
        self.nested_children = Arc::new(crate::native_java::anonymous::index(&classes));
        self.classes = Arc::new(classes);
        self.hierarchy_index();
        self.opened = true;
        Ok(project)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_render_paths_share_explicit_fallback_header_and_offsets() {
        let mut class = crate::native_dex::parse(include_bytes!("../tests/fixtures/hello.dex"))
            .unwrap()
            .classes
            .remove(0);
        let method = &mut class.methods[0];
        method.code.as_mut().unwrap().instructions = vec![0x001d, 0x000e];
        let name = disassembly::type_name(&class.descriptor);
        let engine = NativeDexEngine {
            classes: Arc::new(BTreeMap::from([(name.clone(), class)])),
            ..Default::default()
        };
        let (reported, coverage) = engine.render_reported(&name, &|| false).unwrap();
        assert!(
            reported
                .source
                .starts_with("// RDX Java reconstruction incomplete:")
        );
        assert!(coverage["counts"]["dex-fallback"].as_u64().unwrap() > 0);
        for code in [
            engine.render(&name).unwrap(),
            engine.render_cancellable(&name, &|| false).unwrap(),
        ] {
            assert_eq!(code.source, reported.source);
            assert_eq!(
                code.source_hash,
                crate::engine::source_identity(&code.source)
            );
            for method in coverage["methods"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|m| m["status"] == "dex-fallback")
            {
                if let Some(start) = method["declaration_offset"]["start"].as_u64() {
                    let definition = code
                        .definitions
                        .iter()
                        .find(|d| d.start == start as usize)
                        .unwrap();
                    assert_eq!(
                        code.source
                            .chars()
                            .skip(definition.start)
                            .take(definition.end - definition.start)
                            .collect::<String>(),
                        method["method_id"].as_str().unwrap()
                    );
                }
            }
        }
        assert!(engine.render_cancellable(&name, &|| true).is_err());
    }
    #[test]
    fn direct_subclasses_use_exact_immediate_superclass_metadata() {
        let mut engine = NativeDexEngine::default();
        for (name, parent, interface) in [
            ("sample.Child", "sample.Parent", false),
            ("sample.Grandchild", "sample.Child", false),
            ("sample.Other", "other.Parent", false),
            ("sample.Implementer", "java.lang.Object", false),
            ("sample.Contract", "java.lang.Object", true),
            ("sample.ΔChild", "sample.Parent", false),
        ] {
            let mut class = native_dex::parse(include_bytes!("../tests/fixtures/hello.dex"))
                .unwrap()
                .classes
                .remove(0);
            class.descriptor = format!("L{};", name.replace('.', "/")).into();
            class.superclass = Some(format!("L{};", parent.replace('.', "/")).into());
            class.interfaces = vec!["Lsample/Parent;".into()];
            class.access_flags = if interface { 0x601 } else { 1 };
            Arc::get_mut(&mut engine.classes)
                .unwrap()
                .insert(name.into(), class);
        }
        // Parent need not be defined in the APK; all DEX files share this catalog.
        assert_eq!(
            engine.direct_subclasses("sample.Parent"),
            ["sample.Child", "sample.ΔChild"]
        );
        assert_eq!(
            engine.direct_subclasses("java.lang.Object"),
            ["sample.Implementer"]
        );
        assert!(engine.direct_subclasses("sample.Missing").is_empty());
        assert_eq!(
            engine.hierarchy_name_candidates("Parent"),
            ["other.Parent", "sample.Parent"]
        );
        assert_eq!(
            engine.hierarchy_name_candidates("Object"),
            ["java.lang.Object"]
        );
        assert_eq!(engine.hierarchy_name_candidates("Child"), ["sample.Child"]);
    }
    fn fixture(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }
    #[test]
    fn opens_and_reconstructs_without_java() {
        for file in ["hello.dex", "hello.apk"] {
            let mut engine = NativeDexEngine::default();
            assert_eq!(
                engine.open(&fixture(file)).unwrap().classes,
                ["sample.Hello"]
            );
            let source = engine.decompile("sample.Hello").unwrap();
            assert!(source.contains("public static int answer()"));
            assert!(source.contains("return 42;"));
            assert!(
                engine
                    .decompile("sample.Missing")
                    .unwrap_err()
                    .downcast_ref::<UnsupportedNative>()
                    .is_none()
            );
        }
    }
    #[test]
    fn desktop_parsing_enforces_the_selected_budget_without_a_fixed_600k_cutoff() {
        let path = fixture("navigation.apk");
        let mut engine = NativeDexEngine::default();
        let small = LoadLimits::Desktop { dex_bytes: 32 };
        let error = engine.open_input(&path, None, small).unwrap_err();
        let failure = error.downcast_ref::<LoadLimitExceeded>().unwrap();
        assert_eq!(failure.resource, LoadResource::RetainedDex);
        assert_eq!(failure.limit, 32);
        assert!(!engine.opened);
        let larger = LoadLimits::Desktop { dex_bytes: 1 << 30 };
        assert!(larger.classes() > LoadLimits::Large.classes());
        assert_eq!(larger.classes(), crate::native_hierarchy::MAX_CLASSES);
        let project = engine.open_input(&path, None, larger).unwrap();
        assert_eq!(project.classes.len(), engine.graph_classes().count());
    }

    #[test]
    fn explicit_larger_profile_retries_limit_failure_without_partial_project() {
        let mut engine = NativeDexEngine {
            test_total_dex_limits: Some([1, 1024 * 1024]),
            ..Default::default()
        };
        let error = engine
            .open_input(&fixture("navigation.apk"), None, LoadLimits::Standard)
            .unwrap_err();
        let limit = error
            .downcast_ref::<LoadLimitExceeded>()
            .expect("typed load failure");
        assert_eq!(limit.resource, LoadResource::TotalDex);
        assert_eq!(limit.limit, 1);
        assert!(engine.graph_classes().next().is_none());
        assert!(!engine.opened);
        let project = engine
            .open_input(&fixture("navigation.apk"), None, LoadLimits::Large)
            .unwrap();
        assert!(engine.opened);
        assert_eq!(project.classes.len(), engine.graph_classes().count());
        let mut standard = NativeDexEngine::default();
        assert_eq!(
            project.classes,
            standard.open(&fixture("navigation.apk")).unwrap().classes
        );
    }

    #[test]
    fn navigation_fixture_keeps_native_declarations() {
        let mut engine = NativeDexEngine::default();
        engine.open(&fixture("navigation.dex")).unwrap();
        let code = engine.render("sample.Target").unwrap();
        assert!(code.source.contains("doubleValue"));
        assert!(!code.definitions.is_empty());
        assert!(engine.open(&fixture("missing.dex")).is_err());
        assert!(engine.class("sample.Target").is_none());
    }
    #[test]
    fn constant_widths_and_signs_are_preserved() {
        for (instructions, expected) in [
            (vec![0xf012, 0x000f], -1),
            (vec![0x0013, 0x8000, 0x000f], -32768),
            (vec![0x0014, 0xffff, 0x7fff, 0x000f], i32::MAX),
            (vec![0x0015, 0x8000, 0x000f], i32::MIN),
        ] {
            let mut dex = native_dex::parse(include_bytes!("../tests/fixtures/hello.dex")).unwrap();
            let method = &mut dex.classes[0].methods[0];
            method.code.as_mut().unwrap().instructions = instructions;
            assert!(
                crate::native_java::render("sample.Hello", &dex.classes[0])
                    .unwrap()
                    .source
                    .contains(&format!("return {expected};"))
            );
        }
    }
    #[test]
    fn unsupported_instructions_are_not_rendered_as_fake_source() {
        for instructions in [
            vec![0x0028],
            vec![0x0013, 42, 0x010f],
            vec![0x0013, 42, 0x000f, 0x0000],
        ] {
            let mut dex = native_dex::parse(include_bytes!("../tests/fixtures/hello.dex")).unwrap();
            dex.classes[0].methods[0]
                .code
                .as_mut()
                .unwrap()
                .instructions = instructions;
            assert!(crate::native_java::render("sample.Hello", &dex.classes[0]).is_err());
        }
    }

    #[test]
    #[ignore = "Set RDX_EXPEDIA_APK to the pinned Expedia APK and run --ignored"]
    fn expedia_multidex_inventory_fits_bounded_retained_budget() {
        let input = std::env::var_os("RDX_EXPEDIA_APK").expect("RDX_EXPEDIA_APK required");
        let mut engine = NativeDexEngine::default();
        let project = engine.open(Path::new(&input)).unwrap();
        assert_eq!(project.classes.len(), 228_363);
        assert_eq!(
            project
                .resources
                .iter()
                .filter(|name| dex_entry(name))
                .count(),
            25
        );
    }
}
