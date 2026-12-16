<p align="center">
  <img src="assets/icons/rdx.png" width="128" height="128" alt="RDX: a magnifying glass inspecting a bug">
</p>

<h1 align="center">RDX</h1>
<p align="center"><strong>Explore Android apps. Follow the code. Understand what happens.</strong></p>
<p align="center">Native Rust APK/XAPK/APKS/DEX decompiler · macOS, Windows & Linux · Built-in MCP server</p>

**RDX** is a rust decompiler for Android reverse engineering and code review, built for security researchers. Open APK, XAPK, or APKS files, explore the decompiled Java code, navigate declarations, usages, callers, and callees, and inspect manifests and resources in one interface.
At its core, RDX uses a native Java decompilation engine written in Rust, so it needs no JVM or Java installation, with fallback decompilers for code the engine can't handle. It is designed to keep memory and CPU usage low and stay responsive on large Android apps. RDX is agent-ready out of the box. Its built-in MCP server gives AI assistants programmatic access to local projects and supports separate instances for parallel investigations. Search performance and resource usage depend on app size, cache state, and enabled services. See the [performance measurements](docs/search-performance.md) for benchmarks.

## Screenshots

Click an image to view it at full size.

**Light theme**

<a href="docs/images/rdx-light.png"><img src="docs/images/rdx-light.png" width="540" alt="Java source in RDX light theme"></a>

**Dark theme**

<a href="docs/images/rdx-dark.png"><img src="docs/images/rdx-dark.png" width="540" alt="Java source in RDX dark theme"></a>

**Manifest inspection with exported components highlighted**

<a href="docs/images/rdx-manifest.png"><img src="docs/images/rdx-manifest.png" width="540" alt="Decoded Android manifest with an exported receiver highlighted"></a>

## MCP: connect your assistant

Let an MCP-compatible assistant browse classes, read Java or DEX, inspect methods
and fields, find direct subclasses, and retrieve manifests, resources and strings.
The server runs locally and is included in RDX—no separate server installation.

1. Open an APK, XAPK, or APKS in RDX and select **Tools → MCP Server…**.
2. Click **Start server**, then **Copy MCP client configuration**.
3. Paste the configuration into your assistant's MCP settings and reconnect it.

Open multiple RDX instances to let agents work on different APKs in parallel.
Requests identify both the instance and project to keep their work separate.
See [MCP setup and available tools](docs/mcp.md).

## Get started

**[Download RDX](https://github.com/Ch0pin/rdx/releases)** for macOS, Windows or Linux.
Extract the archive and launch the app. No Java, Rust, Python or Android SDK is
needed for prebuilt releases. See [installation and runtime requirements](docs/install.md)
for platform dependencies and first-launch instructions.

To build from source, install [Rust](https://rustup.rs/), then run from the repository directory:

```sh
cargo run --release -- /path/to/app.apk
```

Or launch with `cargo run --release` and drag an APK, XAPK, APKS, or DEX into the window.
Platform build requirements, macOS app packaging and CLI commands are in the
[user guide](docs/user-guide.md).

## More

[User guide](docs/user-guide.md) · [MCP tools](docs/mcp.md) ·
[Validation](docs/validation.md) · [Plugins](docs/plugins.md)

## License

RDX is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE)
for attribution. Third-party material retains its respective licenses.

RDX includes adaptations of JADX algorithms. See [JADX attribution](third_party/jadx/README.md),
[Android notices](third_party/android/README.md), [font licenses](third_party/fonts/README.md),
[theme licenses](third_party/themes/README.md), and [icon rendering licenses](third_party/icon-rendering/README.md).
The optional helpers have their own [Androguard attribution and dependency notices](https://github.com/Ch0pin/rdx/blob/main/third_party/androguard/README.md) and [RadGuard attribution and dependency notices](https://github.com/Ch0pin/rdx/blob/main/third_party/radguard/README.md).
