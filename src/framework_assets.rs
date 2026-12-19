//! Bounded read-only inspection of binary/compressed cross-platform framework
//! assets (Flutter NOTICES.Z / AssetManifest.bin / libapp.so, React Native JS /
//! Hermes bundles) for RDX analysis plugins.
use crate::engine::NativeEngine;
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{collections::BTreeSet, io::Read};

const MAX_BINARY_ASSET_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DECOMPRESSED_NOTICES_BYTES: u64 = 12 * 1024 * 1024;
const MAX_ITEMS: usize = 1000;
const HERMES_MAGIC: &[u8; 8] = &[0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f];

pub fn inspect_asset(engine: &NativeEngine, resource_path: &str) -> Result<Value> {
    let lower = resource_path.to_ascii_lowercase();
    if lower.ends_with("/notices.z") || lower.ends_with("/notices") || lower == "notices.z" {
        let raw = engine.read_archive_bytes(resource_path, MAX_DECOMPRESSED_NOTICES_BYTES)?;
        let text = decompress_notices(&raw)?;
        let packages = parse_flutter_notices(&text);
        return Ok(json!({
            "kind": "flutter_notices",
            "resource_path": resource_path,
            "bytes_read": raw.len(),
            "packages": packages,
        }));
    }
    if lower.ends_with("assetmanifest.bin") || lower.ends_with("assetmanifest.json") {
        let raw = engine.read_archive_bytes(resource_path, MAX_DECOMPRESSED_NOTICES_BYTES)?;
        let packages = extract_flutter_asset_packages(&raw);
        return Ok(json!({
            "kind": "flutter_asset_manifest",
            "resource_path": resource_path,
            "bytes_read": raw.len(),
            "packages": packages,
        }));
    }
    if lower.ends_with("/libapp.so") || lower == "libapp.so" {
        let raw = engine.read_archive_bytes(resource_path, MAX_BINARY_ASSET_BYTES)?;
        let (packages, channels) = extract_flutter_aot_signals(&raw);
        return Ok(json!({
            "kind": "flutter_aot",
            "resource_path": resource_path,
            "bytes_read": raw.len(),
            "packages": packages,
            "channels": channels,
        }));
    }
    if lower.ends_with(".bundle")
        || lower.ends_with(".hbc")
        || lower.ends_with("index.android.js")
        || lower.contains("hermes")
    {
        let raw = engine.read_archive_bytes(resource_path, MAX_BINARY_ASSET_BYTES)?;
        return Ok(extract_rn_bundle_signals(resource_path, &raw));
    }

    anyhow::bail!(
        "Unsupported binary asset path for inspect_archive_asset: {resource_path}. Use get_resource_file for text/XML files."
    )
}

fn decompress_notices(raw: &[u8]) -> Result<String> {
    let bytes = if raw.starts_with(&[0x1f, 0x8b]) {
        let mut decoder = flate2::read::GzDecoder::new(raw).take(MAX_DECOMPRESSED_NOTICES_BYTES);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out)?;
        out
    } else if raw.len() >= 2 && raw[0] == 0x78 && matches!(raw[1], 0x01 | 0x5e | 0x9c | 0xda) {
        let mut decoder = flate2::read::ZlibDecoder::new(raw).take(MAX_DECOMPRESSED_NOTICES_BYTES);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out)?;
        out
    } else {
        raw.to_vec()
    };
    ensure!(!bytes.is_empty(), "Empty NOTICES payload");
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn is_valid_dart_package(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() < 2 || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub(crate) fn parse_flutter_notices(text: &str) -> Vec<String> {
    let mut packages = BTreeSet::new();
    let separator =
        "--------------------------------------------------------------------------------";
    for block in text.split(separator) {
        let mut saw_header_line = false;
        for line in block.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                if saw_header_line {
                    break;
                }
                continue;
            }
            if trimmed.len() > 160
                || trimmed.contains("Copyright")
                || trimmed.contains("License")
                || trimmed.contains("http://")
                || trimmed.contains("https://")
            {
                break;
            }
            let tokens: Vec<&str> = trimmed
                .split([',', ' '])
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .collect();
            if !tokens.is_empty() && tokens.iter().all(|t| is_valid_dart_package(t)) {
                saw_header_line = true;
                for token in tokens {
                    packages.insert(token.to_owned());
                    if packages.len() >= MAX_ITEMS {
                        return packages.into_iter().collect();
                    }
                }
            } else {
                break;
            }
        }
        if packages.len() >= MAX_ITEMS {
            break;
        }
    }
    packages.into_iter().collect()
}

pub(crate) fn extract_flutter_asset_packages(raw: &[u8]) -> Vec<String> {
    let mut packages = BTreeSet::new();
    let needle = b"packages/";
    let mut i = 0;
    while i + needle.len() < raw.len() {
        if let Some(rel) = find_subslice(&raw[i..], needle) {
            let start = i + rel + needle.len();
            let mut end = start;
            while end < raw.len()
                && end - start < 64
                && (raw[end].is_ascii_lowercase() || raw[end].is_ascii_digit() || raw[end] == b'_')
            {
                end += 1;
            }
            if end < raw.len() && raw[end] == b'/' {
                let candidate = std::str::from_utf8(&raw[start..end]).unwrap_or("");
                if is_valid_dart_package(candidate) {
                    packages.insert(candidate.to_owned());
                    if packages.len() >= MAX_ITEMS {
                        break;
                    }
                }
            }
            i = end.max(start + 1);
        } else {
            break;
        }
    }
    packages.into_iter().collect()
}

pub(crate) fn extract_flutter_aot_signals(raw: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut packages = BTreeSet::new();
    let mut channels = BTreeSet::new();

    // Scan for `package:<dart_pkg>/` URIs embedded in Dart AOT object pool.
    let pkg_needle = b"package:";
    let mut i = 0;
    while i + pkg_needle.len() < raw.len() {
        if let Some(rel) = find_subslice(&raw[i..], pkg_needle) {
            let start = i + rel + pkg_needle.len();
            let mut end = start;
            while end < raw.len()
                && end - start < 64
                && (raw[end].is_ascii_lowercase() || raw[end].is_ascii_digit() || raw[end] == b'_')
            {
                end += 1;
            }
            if end < raw.len() && raw[end] == b'/' {
                let candidate = std::str::from_utf8(&raw[start..end]).unwrap_or("");
                if is_valid_dart_package(candidate) {
                    packages.insert(candidate.to_owned());
                    if packages.len() >= MAX_ITEMS {
                        break;
                    }
                }
            }
            i = end.max(start + 1);
        } else {
            break;
        }
    }

    // Scan for standard Flutter MethodChannel prefix `plugins.flutter.io/<name>`.
    let chan_needle = b"plugins.flutter.io/";
    i = 0;
    while i + chan_needle.len() < raw.len() {
        if let Some(rel) = find_subslice(&raw[i..], chan_needle) {
            let start = i + rel;
            let mut end = start + chan_needle.len();
            while end < raw.len()
                && end - start < 120
                && (raw[end].is_ascii_alphanumeric()
                    || matches!(raw[end], b'_' | b'-' | b'/' | b'.'))
            {
                end += 1;
            }
            if end > start + chan_needle.len() {
                let chan = std::str::from_utf8(&raw[start..end]).unwrap_or("");
                channels.insert(chan.to_owned());
                if channels.len() >= MAX_ITEMS {
                    break;
                }
            }
            i = end;
        } else {
            break;
        }
    }

    (
        packages.into_iter().collect(),
        channels.into_iter().collect(),
    )
}

fn is_npm_segment_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
}

fn is_valid_npm_package(name: &str) -> bool {
    if name.is_empty() || name.len() > 214 {
        return false;
    }
    if let Some(rest) = name.strip_prefix('@') {
        let Some((scope, pkg)) = rest.split_once('/') else {
            return false;
        };
        !scope.is_empty()
            && !pkg.is_empty()
            && !scope.starts_with('.')
            && !pkg.starts_with('.')
            && scope.bytes().all(is_npm_segment_byte)
            && pkg.bytes().all(is_npm_segment_byte)
    } else {
        !name.starts_with('.') && !name.starts_with('_') && name.bytes().all(is_npm_segment_byte)
    }
}

pub(crate) fn extract_rn_bundle_signals(resource_path: &str, raw: &[u8]) -> Value {
    let is_hermes = raw.len() >= 12 && &raw[..8] == HERMES_MAGIC;
    let hermes_version = is_hermes.then(|| u32::from_le_bytes(raw[8..12].try_into().unwrap()));

    let mut npm_packages = BTreeSet::new();
    let mut native_modules = BTreeSet::new();
    let mut native_components = BTreeSet::new();

    // Extract `node_modules/@scope/pkg` and `node_modules/pkg`.
    let nm_needle = b"node_modules/";
    let mut i = 0;
    while i + nm_needle.len() < raw.len() && npm_packages.len() < MAX_ITEMS {
        if let Some(rel) = find_subslice(&raw[i..], nm_needle) {
            let start = i + rel + nm_needle.len();
            let mut end = start;
            if start < raw.len() && raw[start] == b'@' {
                end += 1;
                while end < raw.len() && end - start < 100 && is_npm_segment_byte(raw[end]) {
                    end += 1;
                }
                if end < raw.len() && raw[end] == b'/' {
                    end += 1;
                    while end < raw.len() && end - start < 200 && is_npm_segment_byte(raw[end]) {
                        end += 1;
                    }
                }
            } else {
                while end < raw.len() && end - start < 120 && is_npm_segment_byte(raw[end]) {
                    end += 1;
                }
            }
            if end > start && (end == raw.len() || matches!(raw[end], b'/' | b'"' | b'\'' | 0)) {
                let candidate = std::str::from_utf8(&raw[start..end]).unwrap_or("");
                if is_valid_npm_package(candidate) {
                    npm_packages.insert(candidate.to_owned());
                }
            }
            i = end.max(start + 1);
        } else {
            break;
        }
    }

    // Extract JS references to `NativeModules.<Name>`, `TurboModuleRegistry.get*("<Name>")`,
    // and `requireNativeComponent("<Name>")`.
    extract_ident_after(raw, b"NativeModules.", &mut native_modules);
    extract_quoted_after(raw, b"TurboModuleRegistry.get(", &mut native_modules);
    extract_quoted_after(
        raw,
        b"TurboModuleRegistry.getEnforcing(",
        &mut native_modules,
    );
    extract_quoted_after(raw, b"requireNativeComponent(", &mut native_components);

    json!({
        "kind": "rn_bundle",
        "resource_path": resource_path,
        "bytes_read": raw.len(),
        "is_hermes": is_hermes,
        "hermes_version": hermes_version,
        "npm_packages": npm_packages.into_iter().collect::<Vec<_>>(),
        "native_modules": native_modules.into_iter().collect::<Vec<_>>(),
        "native_components": native_components.into_iter().collect::<Vec<_>>(),
    })
}

fn extract_ident_after(raw: &[u8], prefix: &[u8], out: &mut BTreeSet<String>) {
    let mut i = 0;
    while i + prefix.len() < raw.len() && out.len() < MAX_ITEMS {
        if let Some(rel) = find_subslice(&raw[i..], prefix) {
            let start = i + rel + prefix.len();
            let mut end = start;
            while end < raw.len()
                && end - start < 80
                && (raw[end].is_ascii_alphanumeric() || raw[end] == b'_' || raw[end] == b'$')
            {
                end += 1;
            }
            if end > start
                && raw[start].is_ascii_alphabetic()
                && let Ok(name) = std::str::from_utf8(&raw[start..end])
            {
                out.insert(name.to_owned());
            }
            i = end.max(start + 1);
        } else {
            break;
        }
    }
}

fn extract_quoted_after(raw: &[u8], prefix: &[u8], out: &mut BTreeSet<String>) {
    let mut i = 0;
    while i + prefix.len() + 2 < raw.len() && out.len() < MAX_ITEMS {
        if let Some(rel) = find_subslice(&raw[i..], prefix) {
            let mut start = i + rel + prefix.len();
            while start < raw.len() && raw[start].is_ascii_whitespace() {
                start += 1;
            }
            if start < raw.len() && matches!(raw[start], b'"' | b'\'') {
                let quote = raw[start];
                start += 1;
                let mut end = start;
                while end < raw.len()
                    && end - start < 80
                    && raw[end] != quote
                    && (raw[end].is_ascii_alphanumeric() || matches!(raw[end], b'_' | b'-' | b'$'))
                {
                    end += 1;
                }
                if end > start
                    && end < raw.len()
                    && raw[end] == quote
                    && let Ok(name) = std::str::from_utf8(&raw[start..end])
                {
                    out.insert(name.to_owned());
                }
                i = end.max(start + 1);
            } else {
                i = start + 1;
            }
        } else {
            break;
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut offset = 0;
    while offset + needle.len() <= haystack.len() {
        let pos = haystack[offset..].iter().position(|&b| b == first)?;
        let idx = offset + pos;
        if idx + needle.len() > haystack.len() {
            return None;
        }
        if &haystack[idx..idx + needle.len()] == needle {
            return Some(idx);
        }
        offset = idx + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flutter_notices_and_assets_and_aot() {
        let notices = "flutter_secure_storage\nflutter_secure_storage_android\n\nBSD 3-Clause License\n--------------------------------------------------------------------------------\nshared_preferences_android\nCopyright 2024\n--------------------------------------------------------------------------------\nmy_internal_corp_sdk\nProprietary\n";
        let pkgs = parse_flutter_notices(notices);
        assert_eq!(
            pkgs,
            vec![
                "flutter_secure_storage",
                "flutter_secure_storage_android",
                "my_internal_corp_sdk",
                "shared_preferences_android"
            ]
        );

        let manifest = b"\x00\x01packages/company_auth_kit/assets/logo.png\x00packages/webview_flutter/index.html";
        assert_eq!(
            extract_flutter_asset_packages(manifest),
            vec!["company_auth_kit", "webview_flutter"]
        );

        let aot = b"junk package:corp_pay_plugin/main.dart \x00 plugins.flutter.io/shared_preferences\x00";
        let (aot_pkgs, chans) = extract_flutter_aot_signals(aot);
        assert_eq!(aot_pkgs, vec!["corp_pay_plugin"]);
        assert_eq!(chans, vec!["plugins.flutter.io/shared_preferences"]);
    }

    #[test]
    fn parses_rn_bundle_and_hermes_header() {
        let mut raw = Vec::new();
        raw.extend_from_slice(HERMES_MAGIC);
        raw.extend_from_slice(&96u32.to_le_bytes());
        raw.extend_from_slice(
            b"\x00node_modules/@acme/secret-rn-sdk/index.js\x00node_modules/react-native-webview/lib.js\x00NativeModules.RNCWebView\x00TurboModuleRegistry.getEnforcing(\"CorpBiometrics\")\x00requireNativeComponent('RNCWebView')\x00",
        );
        let parsed = extract_rn_bundle_signals("assets/index.android.bundle", &raw);
        assert_eq!(parsed["is_hermes"], true);
        assert_eq!(parsed["hermes_version"], 96);
        assert_eq!(
            parsed["npm_packages"],
            json!(["@acme/secret-rn-sdk", "react-native-webview"])
        );
        assert_eq!(
            parsed["native_modules"],
            json!(["CorpBiometrics", "RNCWebView"])
        );
        assert_eq!(parsed["native_components"], json!(["RNCWebView"]));
    }
}
