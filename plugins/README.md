# Bundled RDX plugins

Each plugin has its own directory containing a manifest, documentation, and any source, tests, or demo fixtures. Plugins are discovered automatically. Expand an entry in **Tools → Plugins**, supply its required options, and choose **Run analysis**. Agents can use the same catalog through MCP.

| Plugin | Capability | Requirements |
| --- | --- | --- |
| [Annotation Search](https://github.com/Ch0pin/rdx/tree/main/plugins/annotation-search) | Paged DEX annotation usages and decoded values | Bundled native `rdx-metadata-plugin` executable |
| [Retrofit Services](https://github.com/Ch0pin/rdx/tree/main/plugins/retrofit-services) | Paged HTTP service declarations and creation evidence | Bundled native `rdx-metadata-plugin` executable |
| [Logical WebView inventory](https://github.com/Ch0pin/rdx/tree/main/plugins/logical-webview-inventory) | Analyze the loaded project (protocol 2) | Python 3.9+; no third-party Python packages |
| [WebView sink tracker](https://github.com/Ch0pin/rdx/tree/main/plugins/webview-sink-tracker) | Track input sources (Intent extras, URI query params, etc.) into WebView sinks (protocol 2) | Python 3.9+; no third-party Python packages |
| [Intent redirection tracker](https://github.com/Ch0pin/rdx/tree/main/plugins/intent-redirection-tracker) | Track embedded Intent Parcelable extras and `Intent.parseUri()` flows into `startActivity` and IPC sinks (protocol 2) | Python 3.9+; no third-party Python packages |
| [Plugin & dependency confusion auditor](https://github.com/Ch0pin/rdx/tree/main/plugins/dependency-confusion-auditor) | Identify Flutter, React Native, Cordova, Capacitor, and Android Maven plugins/dependencies and flag code-orphaned, unmaintained, deprecated, or unclaimed (dependency confusion) packages (protocol 2) | Python 3.9+; no third-party Python packages |
| [Semantic guard summary](https://github.com/Ch0pin/rdx/tree/main/plugins/semantic-guard-summary) | Present a native DEX comparison proof (protocol 2) | Python 3.9+ standard library |

Discovery reads metadata only. Each entry supplies its own options and examples; code runs only after a GUI Run action or an explicit MCP invocation. See the [plugin protocol](https://github.com/Ch0pin/rdx/blob/main/docs/plugins.md) for developing another plugin.

Release archives contain a `plugins` directory. Standalone macOS bundles also contain plugin files under `RDX.app/Contents/Resources/plugins`. The native RDX application runs independently of the optional Python plugins.
