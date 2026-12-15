use rdx::{bytecode, project_snapshot::ProjectSnapshot};
use std::{path::Path, sync::atomic::AtomicBool};

fn fixture(file: &str) -> ProjectSnapshot {
    ProjectSnapshot::open(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(file),
    )
    .unwrap()
}

#[test]
fn bytecode_preserves_every_original_word_and_method_identity() {
    for file in [
        "hello.dex",
        "bytecode.dex",
        "navigation.apk",
        "metadata-plugins/classes.dex",
        "androguard_context.dex",
    ] {
        let project = fixture(file);
        for owner in &project.project().classes {
            let class = project.engine().dex_class(owner).unwrap();
            let listing = bytecode::render(&project, owner, &AtomicBool::new(false)).unwrap();
            let text = listing
                .class_smali()
                .unwrap_or_else(|| panic!("{owner}: {:?}", listing.warnings));
            assert!(text.starts_with(".class "));
            assert!(text.contains(class.descriptor.as_ref()));
            assert_eq!(listing.methods.len(), class.methods.len());
            for (index, method) in class.methods.iter().enumerate() {
                let start = listing.methods[index].row;
                let end = listing
                    .methods
                    .get(index + 1)
                    .map_or(listing.len(), |m| m.row);
                assert!(
                    listing
                        .method_smali(index)
                        .unwrap()
                        .trim_end()
                        .ends_with(".end method")
                );
                let mut words = vec![];
                for n in start..end {
                    let line = listing.line(class, n);
                    if let Some(pc) = line.pc {
                        assert_eq!(pc as usize, words.len());
                    }
                    if let Some(op) = line.opcode {
                        assert_eq!(op, line.words[0].to_le_bytes()[0]);
                    }
                    words.extend_from_slice(line.words);
                }
                assert_eq!(
                    words,
                    method
                        .code
                        .as_ref()
                        .map_or(&[][..], |c| &c.instructions[..])
                );
            }
        }
    }
}

#[test]
fn bytecode_handles_switches_dynamic_references_and_wide_arguments() {
    let project = fixture("bytecode.dex");
    let listing = bytecode::render(&project, "sample.Bytecode", &AtomicBool::new(false)).unwrap();
    let text = listing.class_smali().unwrap();
    for token in [
        ".packed-switch -2",
        "-100 -> :loc_",
        ".catchall {:loc_",
        ".array-data 1",
        ".param p2",
        ".subannotation Lsample/Nested;",
        "invoke-static@Lsample/Bytecode;->data()[B",
        "invoke-custom {}, call_site_0(",
    ] {
        assert!(text.contains(token), "missing {token}");
    }
    assert!(bytecode::render(&project, "sample.Bytecode", &AtomicBool::new(true)).is_err());
}

#[test]
fn malformed_method_keeps_raw_data_and_other_methods_copyable() {
    let intact = fixture("bytecode.dex");
    let class = intact.engine().dex_class("sample.Bytecode").unwrap();
    let code = class.methods[0].code.as_ref().unwrap();
    let mut bytes = include_bytes!("fixtures/bytecode.dex").to_vec();
    bytes[code.offset as usize + 16] = 0x73; // reserved opcode
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("reserved.dex");
    std::fs::write(&path, bytes).unwrap();
    let project = ProjectSnapshot::open(&path).unwrap();
    let class = project.engine().dex_class("sample.Bytecode").unwrap();
    let listing = bytecode::render(&project, "sample.Bytecode", &AtomicBool::new(false)).unwrap();
    assert!(listing.class_smali().is_none());
    assert!(listing.method_smali(0).is_none());
    assert!(listing.method_smali(1).is_some());
    let raw = (0..listing.methods[1].row)
        .flat_map(|i| listing.line(class, i).words.iter().copied())
        .collect::<Vec<_>>();
    assert_eq!(raw, class.methods[0].code.as_ref().unwrap().instructions);
}

#[test]
fn bytecode_includes_parameter_annotations_and_descriptors() {
    let project = fixture("metadata-plugins/classes.dex");
    let text = project
        .project()
        .classes
        .iter()
        .map(|name| {
            bytecode::render(&project, name, &AtomicBool::new(false))
                .unwrap()
                .class_smali()
                .unwrap()
                .to_owned()
        })
        .collect::<String>();
    assert!(text.contains(".annotation runtime Lretrofit2/http/GET;"));
    assert!(text.contains(".param p1"));
    assert!(text.contains(".end param"));
    assert!(text.contains(".end field"));
}

#[test]
#[ignore = "Set RDX_SMALI_JAR to an Apktool jar containing SmaliBuilder; development check only"]
fn bytecode_assembles_and_round_trips() {
    let jar = std::env::var("RDX_SMALI_JAR").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let runner = root.join("Assemble.java");
    std::fs::write(
        &runner,
        r#"
import brut.androlib.src.SmaliBuilder;
import brut.directory.ExtFile;
import java.io.File;
class Assemble {
    public static void main(String[] args) throws Exception {
        SmaliBuilder.build(new ExtFile(args[0]), new File(args[1]), 35);
    }
}
"#,
    )
    .unwrap();
    let assemble = |dir: &Path, dex: &Path| {
        let status = std::process::Command::new("java")
            .arg("-cp")
            .arg(&jar)
            .arg(&runner)
            .arg(dir)
            .arg(dex)
            .status()
            .unwrap();
        assert!(status.success());
    };
    let complex = root.join("complex");
    std::fs::create_dir(&complex).unwrap();
    std::fs::write(
        complex.join("Bytecode.smali"),
        include_str!("fixtures/bytecode.smali"),
    )
    .unwrap();
    let input = root.join("complex.dex");
    assemble(&complex, &input);
    let mut projects: Vec<_> = [
        "hello.dex",
        "navigation.dex",
        "metadata-plugins/classes.dex",
        "androguard_context.dex",
    ]
    .into_iter()
    .map(fixture)
    .collect();
    projects.push(ProjectSnapshot::open(&input).unwrap());
    if let Some(path) = std::env::var_os("RDX_SMALI_EXTRA_DEX") {
        projects.push(ProjectSnapshot::open(Path::new(&path)).unwrap());
    }
    for (n, project) in projects.iter().enumerate() {
        let dir = root.join(format!("classes{n}"));
        std::fs::create_dir(&dir).unwrap();
        let dex = root.join(format!("classes{n}.dex"));
        for (i, owner) in project.project().classes.iter().enumerate() {
            let listing = bytecode::render(project, owner, &AtomicBool::new(false)).unwrap();
            let text = listing
                .class_smali()
                .unwrap_or_else(|| panic!("{owner}: {:?}", listing.warnings));
            std::fs::write(dir.join(format!("{i}.smali")), text).unwrap();
        }
        assemble(&dir, &dex);
        let again = ProjectSnapshot::open(&dex).unwrap();
        assert_eq!(project.project().classes, again.project().classes);
        for owner in &project.project().classes {
            let original = bytecode::render(project, owner, &AtomicBool::new(false)).unwrap();
            let rebuilt = bytecode::render(&again, owner, &AtomicBool::new(false)).unwrap();
            assert_eq!(original.class_smali(), rebuilt.class_smali(), "{owner}");
        }
    }
}
