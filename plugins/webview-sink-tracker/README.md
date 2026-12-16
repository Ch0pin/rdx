# WebView sink tracker

Protocol 2 (`project.analyze`) plugin for RDX that tracks Android input sources flowing into WebView sinks.

## What it tracks

**Sinks**
- `android.webkit.WebView.loadUrl(String)` (including `javascript:` URL construction)
- `android.webkit.WebView.loadUrl(String, Map)` (URL and HTTP headers map)
- `android.webkit.WebView.postUrl(String, byte[])` (URL and POST body)
- `android.webkit.WebView.loadData(String, String, String)` (HTML payload)
- `android.webkit.WebView.loadDataWithBaseURL(String, String, String, String, String)` (base URL, HTML payload, history URL)
- `android.webkit.WebView.evaluateJavascript(String, ValueCallback)` (JavaScript string)
- `android.webkit.WebView.postWebMessage(WebMessage, Uri)` (WebMessage and target origin)
- `android.webkit.WebView.addJavascriptInterface(Object, String)` (optional, enabled by default)

**Recognized input sources**
- Intent extras (`Intent.getStringExtra`, `getCharSequenceExtra`, `getByteArrayExtra`, `getParcelableExtra`, `getExtras`, `Bundle.getString`, `BaseBundle.getString`, `SavedStateHandle.get`)
- Intent data / deep links (`Intent.getData`, `Intent.getDataString`, `Activity.getIntent`)
- URI query parameters and components (`Uri.getQueryParameter`, `getQueryParameters`, `getQuery`, `getEncodedQuery`, `getFragment`, `getPath`, `getLastPathSegment`, `getSchemeSpecificPart`)
- Fragment arguments (`Fragment.getArguments`)
- WebMessage & WebResourceRequest (`WebMessage.getData`, `WebResourceRequest.getUrl`)
- Clipboard, Cursor, and SharedPreferences reads

**Propagation**
- Bounded may-taint forward dataflow over DEX disassembly (`StringBuilder`, `StringBuffer`, `Uri.Builder`, `String.*`, `Map.put`, arrays, intra-method fields, branches, and exception handlers)
- Multi-hop caller tracing (`caller_depth`, default `2`) when sink arguments arrive via method parameters
- Callback/FlowCollector/lambda creator tracing (`get_class_hierarchy` + `find_instantiations`) for anonymous, `Lambda`-named, `FlowCollector`, and Kotlin `Function*`/`SuspendFunction`/`Continuation` classes — including constructor-captured fields (e.g. `webView.post(() -> webView.loadUrl(extra))`)
- 1-hop helper return tracing for non-framework getter methods
- Local validation hints (`Uri.getHost`, `getScheme`, `String.startsWith`, etc.) reported for manual review without suppressing findings
- **External exposure highlighting**: Queries `AndroidManifest.xml` (`get_manifest_components`) and Navigation XML deep links (`list_nav_deeplinks`) to highlight tainted WebView sinks and JavaScript bridges in **red** (and sort them first) when the source/component is exported, targeted by an exported `activity-alias`, a Navigation deep-link destination, a base class of an exported component, or reachable via callers/callbacks from an exported component

## Options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `max_sites` | integer (`1..=200`) | `100` | Maximum WebView sink sites to inspect |
| `caller_depth` | integer (`0..=4`) | `2` | Maximum caller hops to trace for parameter-fed sink arguments |
| `package_prefix` | string | `""` | Optional package or class prefix filter |
| `only_tainted` | boolean | `false` | Report only sink sites traced to a recognized input source |
| `include_js_interfaces` | boolean | `true` | Include `addJavascriptInterface` bridge registrations |

## Requirements

Python 3.9+ standard library only; no third-party Python packages required.
