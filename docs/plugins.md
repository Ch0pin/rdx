# Local plugin protocol

Protocol 1 supports `source.analyze`: a plugin receives the selected class's native source representation (Java or explicitly labelled DEX) and returns JSON. Protocol 2 `project.analyze` is available as a preview, with bounded host queries against the already-loaded project. Plugins cannot replace an engine or inject decompilation passes. Project results use the host's generic evidence-group viewer.

Bundled plugins live in the repository's dedicated [plugins directory](https://github.com/Ch0pin/rdx/tree/main/plugins). The [Logical WebView inventory](https://github.com/Ch0pin/rdx/tree/main/plugins/logical-webview-inventory) is the first project-analysis plugin. It requires Python 3.9+; the native application does not. Release archives include plugin manifests, implementations and demos; discovery reads metadata only and execution requires an explicit Run action or MCP call.

Opening **Plugins** discovers manifests from the bundled plugin folder: macOS
applications use `Contents/Resources/plugins`; portable installations use
`plugins` beside the executable. Standard Cargo debug/release builds use the
checkout's `plugins` directory when no adjacent plugin folder is present.
The **Plugin folder** disclosure shows the resolved path.

Discovery reads JSON manifests directly in that folder and `plugin.json` in
its immediate subdirectories. It does not recursively scan source/test trees,
import scripts, start executables, or analyze an APK. The resulting list is
cached between explicit opens or **Refresh** clicks. Each entry starts collapsed.
Expand it for its description, its own JSON options, copyable examples, and
**Run analysis**. Required options are validated before execution; optional
options can remain `{}`. Explicit no-option schemas hide the JSON editor.
There is no enable checkbox. Entries identify whether they use the active class
or loaded project. **Add plugin…** still loads a manifest from any other folder.

Refreshing deduplicates IDs and updates bundled definitions for future runs;
removed entries disappear after a complete directory scan. Manually registered
definitions are preserved. Refresh does not cancel an already-running analysis;
use its Cancel action when needed.
Invalid manifests and duplicate IDs appear under **Plugin discovery messages**;
other valid plugins remain available.

## Manifest

Create a UTF-8 JSON manifest:

```json
{
  "protocol": 1,
  "id": "example.source-analyzer",
  "name": "Example source analyzer",
  "executable": "rdx-source-stats",
  "executable_base": "application",
  "capability": "source.analyze"
}
```

Unknown fields are rejected. `args`, `executable_base`, `description`, `input_schema`, and `examples` may be omitted; the protocol/identity/executable/capability fields are required. The manifest is limited to 64 KiB. Accepted pairs are protocol `1` / `source.analyze` and protocol `2` / `project.analyze`.

With the default `executable_base: "environment"`, a bare executable name is resolved through the process environment. An executable containing path components is resolved against the manifest directory; absolute executable paths are also accepted. The child process runs with the manifest directory as its working directory. Arguments are passed directly to the executable, without a shell.

With `executable_base: "application"`, the host loads a bare executable filename beside the RDX executable, automatically adding `.exe` on Windows. Cargo test executables also resolve the sibling binary from their parent target profile directory. No PATH fallback is used in this mode. Build the native developer example with `cargo build --bins` (or `cargo build --release --bins`); application packaging must place `rdx-source-stats` beside `rdx`.

## Request and response

Read a newline-terminated JSON object from stdin:

```json
{"protocol":1,"id":1,"method":"source.analyze","class":"example.Main","source":"package example;\nclass Main {}"}
```

Write a matching response to stdout and flush:

```json
{"protocol":1,"id":1,"result":{"message":"Analysis complete"}}
```

Or return an error:

```json
{"protocol":1,"id":1,"error":"Could not analyze this source"}
```

Use stderr for logs. Response lines must not exceed 16 MiB. The host applies a 60-second request timeout after serialization and queuing; this covers blocked stdin writes as well as waiting for the response. Fatal transport errors terminate and reap the direct child process and close the transport. A new process is started for each analysis invocation and disposed after the result, so plugins should not rely on persistent process state. Request IDs must always be echoed rather than assumed.

## Input metadata and agent access

Manifests can provide `description`, `input_schema`, and `examples`. Each example
is an object with `label` and `arguments`; its arguments must pass the declared
schema. Examples containing sample method IDs need adaptation to the loaded APK.
Legacy manifests without input metadata continue to load and accept JSON objects;
the host cannot infer their undeclared requirements.

`input_schema` supports a bounded JSON Schema subset: boolean schemas; `type`
(object, array, string, boolean, integer, number, null, or a list of these);
`properties`, `required`, boolean `additionalProperties`, `items`, `anyOf`,
`oneOf`, `allOf`, `enum`, `const`, string/item count limits, and numeric bounds.
JSON integers must use integer representation. `title`, `description`, `default`,
`examples`, `$schema`, and `$id` are metadata. Unsupported validation keywords
and external references are rejected, with a maximum depth of 16 and 512 schema
nodes. Defaults describe plugin behavior; the host does not insert them into
arguments. Arguments must be an object and fit in 16 KiB of serialized JSON.

For example, the following optional manifest fields describe a required selector:

```json
{
  "description": "Analyze one method from the loaded project.",
  "input_schema": {
    "type": "object",
    "properties": {"method_id": {"type": "string", "minLength": 1}},
    "required": ["method_id"],
    "additionalProperties": false
  },
  "examples": [{"label": "Replace the sample method ID", "arguments": {"method_id": "example.Guard.check(Ljava/lang/String;)Z"}}]
}
```

`list_analysis_plugins` automatically discovers the installation folder on its
first call, including in headless MCP sessions. It lists all registered plugins,
with descriptions, schemas, defaults, examples and execution context. A missing
schema means requirements are undeclared (`options_required: null`). Set
`refresh: true` to rescan. Discovery does not run code or accept an APK-supplied
plugin directory. GUI enablement is not part of this model.

`run_plugin_analysis` accepts a known `plugin_id` and its `arguments`. Protocol-1
source plugins also require a top-level `class_id`; source comes from that class
in the pinned project. Project plugins reject `class_id`. Poll
`get_plugin_analysis` for status and paged results. Source-plugin results are
wrapped as evidence with native source coverage; project-plugin results retain
their existing result shape. Both use the same job controls. MCP accepts no
arbitrary executable or manifest path. GUI **Add plugin…** registers other
manifests for the session.

For source plugins, nonempty options are included as the optional `arguments`
field of the protocol-1 request. Empty options retain the original wire shape.
The GUI provides the active class; MCP source runs use native class reconstruction
from the shared project. Source-worker responses have a 60-second timeout and
support job cancellation; the overall preparation/job deadline remains 300 seconds.

## Trust and compatibility

Loading a manifest reads metadata only. Use **Plugins**, expand an entry, supply
its required options, and choose **Run analysis**. Agents can discover and run
plugins without opening the GUI or enabling anything. Discovered and manually
registered plugin definitions form one session catalog shared with MCP.
A plugin process inherits ordinary user privileges and can access files or the
network regardless of its declared capability. The capability describes the
protocol, not an enforced permission boundary. Run only plugins you trust.

This is an initial RDX-specific protocol. Existing JADX GUI plugins are not compatible, and there is no plugin marketplace, signature verification, dependency installer, automatic update mechanism, or operating-system sandbox.

See [`src/bin/rdx-source-stats.rs`](../src/bin/rdx-source-stats.rs) and [`examples/plugins/source-stats`](../examples/plugins/source-stats) for the developer-only Rust example. Its manifest is outside the automatically discovered plugin folder. It needs no interpreter and counts Unicode characters, rather than UTF-8 bytes. External plugins may still use any executable explicitly selected by the user.

## Project analysis preview (protocol 2)

Use a manifest with `protocol: 2` and `capability: "project.analyze"`. **Run analysis** starts a background job using the options in that plugin's expanded entry. Protocol 1 plugins analyze the active class using the same button.

The host sends `{"protocol":2,"id":1,"method":"project.analyze","project":{"apk_sha256":"...","class_count":10},"arguments":{}}`. To query the project, the plugin writes `{"protocol":2,"id":1,"method":"host.query","query_id":1,"tool":"get_method_source","arguments":{"method_id":"example.C.m()V"}}` and reads the matching response. The host returns `result` or `error`, echoing the analysis and query IDs. Query IDs must be unique positive or zero integers within an invocation.

The allowlist is `get_call_graph`, `get_method_source`, `get_methods_of_class`, `get_class_hierarchy`, `find_implementations`, `find_instantiations`, `get_guard_summary`, `find_annotation_usages`, and `find_network_stacks`. Metadata queries are limited to 40 rows per host request; network-stack queries expose only the `services` projection. Call graphs use direct, paged `call_sites`. Method source uses original DEX. Normal MCP selector validation applies. Queries share the existing parsed project and indexes. The plugin receives no local service credentials. Trusted executables retain their OS permissions.

The bundled [Semantic guard summary](https://github.com/Ch0pin/rdx/tree/main/plugins/semantic-guard-summary)
requests `get_guard_summary` once for an exact helper or call site. It presents
the native proof in a human card and carries the exact JSON evidence with it.
Expand its entry in **Tools → Plugins**, supply a method or call-site selector, and run it.

Finish with `{"protocol":2,"id":1,"result":{"title":"Analysis","summary":"...","items":[{"group_id":"stable-id","label":"Group","method_id":"example.C.m()V"}],"coverage":{"status":"partial"}}}`. The Plugins manager and analysis results use independent native desktop windows. The results window renders optional `human` cards (title, explanation, observations and labelled source locations), while exact evidence stays under Technical evidence and in MCP JSON. Closing either window retains completed analyses. It shares results with MCP through `list_analysis_plugins`, `run_plugin_analysis`, `get_plugin_analysis`, and `cancel_plugin_analysis`.

One project analysis runs per session. The last four results are retained, each at most 4 MiB, with rows at most 512 KiB. Result pages contain at most 100 rows and 512 KiB of row data. Host responses are bounded to 2 MiB and analyses to 512 queries and 300 seconds. Cancellation stops the direct child process and signals cancellable host queries. A fresh process is created per run; no process persistence is assumed. Explicit cancellation or changing projects cancels running work. Project identity is checked before and after analysis.

Job `status: complete` means execution finished; it does not assert complete analysis. Plugins must describe skipped scopes and unsupported flows in their result coverage. The GUI result selector includes jobs started through MCP.

## Paged native-query presenters

Annotation Search and Retrofit Services share the native `rdx-metadata-plugin`
worker. They use the original metadata APIs and retain complete per-row evidence;
their direct MCP tools remain available. No Python or JVM is required to run
these two plugins. Packaging installs the worker beside RDX on every platform.

A presenter returns one native query page at a time, keeping the existing
4 MiB result/512 KiB row bounds. `page_size` is 1–40, default 40; reduce it when
large metadata records exceed the host-response budget. Exact record limits stay
explicit rather than silently dropping rows. The synthetic DEX fixture under
`tests/fixtures/metadata-plugins` verifies class/field/method/parameter annotations,
fixed/dynamic URL service rows and multi-page parity with the direct APIs.

The opt-in result extension is
`query_page: {kind:"rdx_offset_pages", version:1, offset, total, next_offset}`.
Offsets count native matching rows. A non-null next offset must advance past
exactly the returned items. Original filters are echoed in the job's `arguments`.
The ordinary `get_plugin_analysis.next_offset` still pages rows within that
retained result; consume it first. Only the last local page exposes
`next_query_arguments`. Pass those arguments to a new `run_plugin_analysis`
with the same plugin and pinned project. Continue until both continuations end,
and retain coverage diagnostics from every query page. Job completion alone
does not establish full query or analysis coverage.

GUI Next/Previous handles both layers. Its history keeps offsets rather than
old result bodies, so it can re-query earlier pages after the four-job retention
limit evicts them. Editing an options draft does not change an ongoing result's
pagination filters. New runs and project changes reset the paging history.

`presentation:"rdx.metadata_table.v1"` opts into compact tables with
`table.columns` and per-item `table_cells`. Selecting a row shows its human
facts and original technical evidence. Method/class owner links keep original
DEX identities. Other plugin presentations retain the existing cards.

## Exporting results

Completed plugin results offer **Export… → All results (JSON)…** in the shared
results window. Native paged analyses also offer **Current query page (JSON)…**.
The latter saves every row in that retained query page, including rows outside
the visible display slice. Legacy class-plugin output has an **Export results
(JSON)…** action in the manager.

Ordinary completed results are copied from their retained snapshot without
re-running the plugin. Full-query exports preserve the query filters and start
at offset zero, fetching each continuation on a background worker. They stream
to disk one query page at a time and do not evict the analysis being viewed.
Progress and **Cancel export** remain available. While an export is fetching
query pages, another plugin analysis in that controller waits or reports busy;
ordinary source browsing remains available.

The native save dialog chooses the exact destination. Publication is atomic:
cancellation or a failed page removes the temporary export and preserves an
existing destination. Changing projects cancels an active export and discards
stale save-dialog replies.

The JSON format is `rdx-plugin-results-v1`. It records the source analysis,
plugin identity, arguments, APK/source identity when available, and a `pages`
array containing each page's arguments and complete result. Coverage and
warnings remain inside their original results. It also reports exported item
and page counts, whether query export began at zero, and whether continuations
were exhausted. `export_status: complete` describes successful file writing;
it does not certify complete analysis or runtime behavior. Legacy source-plugin
results retain their original JSON shape inside `pages[].result`.
