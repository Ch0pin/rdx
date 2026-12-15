use super::*;
use crate::native_dex::{DynamicSymbols, dynamic_symbols};
use std::cell::OnceCell;

pub(super) struct Symbols<'a> {
    pool: &'a DexSymbols,
    snapshot: &'a ProjectSnapshot,
    extra: OnceCell<Result<DynamicSymbols, String>>,
}

pub(super) fn identifier(name: &str) -> Result<&str> {
    ensure!(
        !name.is_empty()
            && name.chars().all(|c| c.is_alphanumeric()
                || matches!(c, '_' | '$' | '-' | '<' | '>')
                || (!c.is_ascii() && !c.is_control() && !c.is_whitespace())),
        "Unsupported Smali identifier"
    );
    Ok(name)
}

fn quoted(units: impl Iterator<Item = u16>, quote: char) -> String {
    let mut result = String::new();
    result.push(quote);
    for unit in units {
        match unit {
            0x22 | 0x27 | 0x5c if unit == quote as u16 || unit == 0x5c => {
                result.push('\\');
                result.push(unit as u8 as char);
            }
            0x20..=0x7e => result.push(unit as u8 as char),
            9 => result.push_str("\\t"),
            10 => result.push_str("\\n"),
            13 => result.push_str("\\r"),
            _ => write!(result, "\\u{unit:04x}").unwrap(),
        }
    }
    result.push(quote);
    result
}

impl<'a> Symbols<'a> {
    pub fn new(pool: &'a DexSymbols, snapshot: &'a ProjectSnapshot) -> Self {
        Self {
            pool,
            snapshot,
            extra: OnceCell::new(),
        }
    }
    pub fn ty(&self, index: u32) -> Result<&str> {
        Ok(self
            .pool
            .types
            .get(index as usize)
            .context("Invalid type")?)
    }
    pub fn name(&self, index: u32) -> Result<&str> {
        identifier(
            self.pool
                .strings
                .get(index as usize)
                .context("Invalid name")?,
        )
    }
    pub fn proto(&self, index: u32) -> Result<String> {
        let (ret, args) = self
            .pool
            .protos
            .get(index as usize)
            .context("Invalid prototype")?;
        Ok(format!("({}){ret}", args.join("")))
    }
    pub fn method(&self, index: u32) -> Result<String> {
        let &(owner, proto, name) = self
            .pool
            .methods
            .get(index as usize)
            .context("Invalid method")?;
        Ok(format!(
            "{}->{}{}",
            self.ty(owner.into())?,
            self.name(name)?,
            self.proto(proto.into())?
        ))
    }
    pub fn field(&self, index: u32) -> Result<String> {
        let &(owner, ty, name) = self
            .pool
            .fields
            .get(index as usize)
            .context("Invalid field")?;
        Ok(format!(
            "{}->{}:{}",
            self.ty(owner.into())?,
            self.name(name)?,
            self.ty(ty.into())?
        ))
    }

    fn load_extra(&self) -> Result<DynamicSymbols> {
        let snapshot = self.snapshot;
        snapshot.verify_current()?;
        let origin = self.pool.origin.get().context("Missing DEX origin")?;
        let bytes = if let Some(container) = snapshot.engine().prepared_container() {
            let entry = container
                .entries()
                .iter()
                .find(|e| {
                    e.is_apk_member
                        && if e.source_path.is_empty() {
                            &e.member_path == origin
                        } else {
                            format!("{} / {}", e.source_path, e.member_path) == *origin
                        }
                })
                .context("Original DEX member unavailable")?;
            container.read_member(entry.index, 256 * 1024 * 1024)?
        } else {
            std::fs::read(&snapshot.identity.path)?
        };
        snapshot.verify_current()?;
        dynamic_symbols(&bytes, self.pool)
    }
    fn extra(&self) -> Result<&DynamicSymbols> {
        self.extra
            .get_or_init(|| self.load_extra().map_err(|e| e.to_string()))
            .as_ref()
            .map_err(|e| anyhow::anyhow!("{e}"))
    }
    pub fn handle(&self, index: u32) -> Result<String> {
        let &(kind, member) = self
            .extra()?
            .handles
            .get(index as usize)
            .context("Missing method handle")?;
        let kind_name = [
            "static-put",
            "static-get",
            "instance-put",
            "instance-get",
            "invoke-static",
            "invoke-instance",
            "invoke-constructor",
            "invoke-direct",
            "invoke-interface",
        ]
        .get(kind as usize)
        .context("Unknown handle kind")?;
        let symbol = if kind <= 3 {
            self.field(member.into())?
        } else {
            self.method(member.into())?
        };
        Ok(format!("{kind_name}@{symbol}"))
    }
    pub fn call_site(&self, index: u32) -> Result<String> {
        let site = self
            .extra()?
            .sites
            .get(index as usize)
            .context("Missing call site")?;
        let [
            DexValue::MethodHandle(handle),
            name @ DexValue::String(_),
            proto @ DexValue::MethodType(_),
            args @ ..,
        ] = &site[..]
        else {
            bail!("Invalid call site")
        };
        let bootstrap = self.handle(*handle)?;
        let target = bootstrap
            .strip_prefix("invoke-static@")
            .context("Non-static bootstrap")?;
        let mut out = format!(
            "call_site_{index}({}, {}",
            self.value(name)?,
            self.value(proto)?
        );
        for arg in args {
            write!(out, ", {}", self.value(arg)?)?;
            ensure!(out.len() < MAX_TEXT, "Call site too large");
        }
        Ok(format!("{out})@{target}"))
    }
    pub fn value(&self, v: &DexValue) -> Result<String> {
        let mut result = String::new();
        self.write_value(&mut result, v)?;
        Ok(result)
    }
    fn write_value(&self, out: &mut String, v: &DexValue) -> Result<()> {
        use DexValue::*;
        match v {
            Byte(n) => write!(out, "{n}t")?,
            Short(n) => write!(out, "{n}s")?,
            Char(c) => out.push_str(&quoted(std::iter::once(*c), '\'')),
            Int(n) => write!(out, "{n}")?,
            Long(n) => write!(out, "{n}L")?,
            Float(bits) => {
                let v = f32::from_bits(*bits);
                if v.is_infinite() {
                    out.push_str(if v.is_sign_negative() {
                        "-Infinityf"
                    } else {
                        "Infinityf"
                    });
                } else {
                    write!(out, "{v:?}f")?;
                }
            }
            Double(bits) => {
                let v = f64::from_bits(*bits);
                if v.is_infinite() {
                    out.push_str(if v.is_sign_negative() {
                        "-Infinity"
                    } else {
                        "Infinity"
                    });
                } else {
                    write!(out, "{v:?}")?;
                }
            }
            Boolean(v) => write!(out, "{v}")?,
            Null => out.push_str("null"),
            String(i) => out.push_str(&quoted(
                self.pool
                    .strings
                    .get(*i as usize)
                    .context("Invalid string")?
                    .encode_utf16(),
                '"',
            )),
            Type(i) => out.push_str(self.ty(*i)?),
            MethodType(i) => out.push_str(&self.proto(*i)?),
            MethodHandle(i) => out.push_str(&self.handle(*i)?),
            Field(i) => out.push_str(&self.field(*i)?),
            Method(i) => out.push_str(&self.method(*i)?),
            Enum(i) => write!(out, ".enum {}", self.field(*i)?)?,
            Array(values) => {
                out.push('{');
                for (i, item) in values.iter().enumerate() {
                    if i != 0 {
                        out.push_str(", ");
                    }
                    self.write_value(out, item)?;
                }
                out.push('}');
            }
            Annotation { type_idx, elements } => {
                writeln!(out, ".subannotation {}", self.ty(*type_idx)?)?;
                for (name, item) in elements {
                    write!(out, "        {} = ", self.name(*name)?)?;
                    self.write_value(out, item)?;
                    out.push('\n');
                }
                out.push_str("    .end subannotation");
            }
        }
        ensure!(
            out.len() < MAX_TEXT,
            "Annotation exceeds Smali display limit"
        );
        Ok(())
    }
}
