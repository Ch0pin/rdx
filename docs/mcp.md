# MCP server

Open **Tools → MCP Server…** in RDX. Open an APK/DEX, select **Start server**,
then **Copy MCP client configuration** and paste that JSON into your client's MCP
configuration. Restart the client connection after changing its configuration.
The server panel shows status, instance/project IDs, APK SHA-256, request count,
current request and errors. **Stop server** disables access without closing RDX.
**Cancel current request** cooperatively cancels active service requests, including
source reconstruction, literal indexing/search, and graph batches.

The native `rdx mcp` command is the stdio gateway. No Python, JVM or separate
server install is required. Each enabled GUI instance has an authenticated
loopback service; the gateway discovers it through a private per-user registry.
The instance backend shares the GUI's parsed DEX, hierarchy, resources, archive
and project indexes. Starting or restarting MCP does not parse a second project.
Interactive and service workers keep separate bounded interactive source-cache LRU state and
request cancellation state; cache clones share immutable document allocations. GUI project
search and MCP source search additionally share one bounded, query-independent session
source index, so a completed render in either interface serves subsequent queries in both.
Source-cache documents, identifier postings and literal postings share a 384 MiB
retention admission budget per parsed project. When an analysis index cannot be
retained, its complete streaming scan remains available. This budget covers
optional caches, not the parsed DEX or total process memory.
The original file identity is checked before serving; a
changed input requires reopening the project. Opening/reloading a GUI project
stops its old service. Standalone/headless services load their own project once.

## Agent flow

1. Call `list_instances`, or `open_apk` with an absolute local APK `path` and a
   unique `request_key`. Agent-opened APKs launch new GUI windows and automatically
   enable their service. Repeating a request key on the same gateway connection
   returns the same launch ID; different gateway connections have separate keys.
2. Poll `get_instance_info` until `state` is `Running`. Use its `instance_id` and
   `project_id` on each project tool call. `Loading` and `Failed` are explicit.
3. Get classes, then supply the exact returned `class_id` to source/metadata tools.
   A short class name also resolves when exactly one class matches; responses
   include both `requested_class_id` and the resolved `class_id`. Ambiguous names
   require a fully qualified ID. Class-scoped tools also accept `class_name` as an
   alias for `class_id`: `get_class_source`, `get_class_disassembly`,
   `get_methods_of_class`, `get_fields_of_class`, `find_direct_subclasses`,
   `find_implementations`, `get_class_hierarchy`, `find_instantiations`,
   `resolve_reference`, and `get_dex_strings`. Supplying both requires them to
   resolve to the same class; conflicts return `CONFLICTING_CLASS_SELECTORS`.
   This alias differs from the component-name and call-graph filters also named
   `class_name`. Restarting the server changes project identity;
   stale project requests are rejected.

Headless project lifecycle: reuse an already loaded matching project before opening
another one. `list_instances` and `get_instance_info` report `instance_mode`
(`gui`, `headless`, or `unknown` for legacy registrations). They also report
`owned_by_this_connection` and `can_close_project`. When finished, call
`close_project(instance_id, project_id)` on the same MCP connection that opened
the headless project. It cancels outstanding work, drains source-search results,
unregisters the project, and releases its retained state as workers finish
cooperative cancellation. APKs and exported files remain on disk. GUI windows and
other connections' projects are preserved. For a Loading/Failed project with no
assigned identity, omit `project_id`. A closed project's `request_key` can be
reused to launch a fresh project. Older running executables need a restart to
provide mode metadata; an unknown mode is never assumed to be headless.

Parameter aliases: every tool advertises the alias names it accepts in its
schema, and an alias is rewritten to its canonical parameter before validation,
so the pair never changes meaning. `find_string_references` takes `query` and
accepts `value`, `string`, `literal`, or `text`; `find_type_references` and
`find_layout_references` take `class_name` and accept `type_name`, `class_id`,
or `type`; `find_integer_references` takes `values` and accepts `value` (one
value or a list); `find_config_key_consumers` takes `key` and accepts `query`,
`value`, or `config_key`; the `search_*` tools and the optional `query` of
`get_all_classes`, `get_all_resource_file_names`, `get_strings`, and
`get_dex_strings` accept `keyword`, `text`, or `value`. `get_class_source`
accepts `max_chars` for its Unicode character `limit` (1–128,000).
`export_source` accepts `class_id` for `class_name`. Method tools accept
`method_signature` or `signature` for `method_id`. `get_call_graph_batch`
accepts `method_id`, `method_signature`, or `signature` for `method_ids`,
wrapping one selector into a one-element list. An alias supplied alongside its
canonical parameter must carry the same value; otherwise the call fails with
`CONFLICTING_ARGUMENTS` (method selectors: `CONFLICTING_METHOD_SELECTORS`). An
unknown parameter name fails with `Unknown argument: <name>; accepted
arguments: ...`, listing every accepted name, before any missing-selector check.

A missing FQCN returns `SYMBOL_NOT_FOUND` with JSON-formatted `candidates`,
`candidate_count`, and `candidates_truncated`. Suggestions list loaded classes
with the same exact simple name, sorted by FQCN, capped at 20 IDs and 16 KiB.
For example, `com.baogong.app_login.activity.LoginActivity` can suggest
`com.baogong.app_login.LoginActivity`. Retry explicitly with the intended ID;
suggestions preserve exact FQCN and unique short-name selection rules.

## Background source sweeps

For a broad generated-source sweep, call `start_source_search` once with pinned
`instance_id`/`project_id` and the same query, regex, case and package/resource filters
that `search_code` source mode accepts. This is an explicit source-text operation;
identifier searches retain their existing separate semantics. `query` also accepts
`keyword`, `text`, or `value`. The existing synchronous `search_code` defaults and
GUI search are unchanged. Opening a project starts no eager source scan or source
index build.

```json
{"instance_id":"PINNED_INSTANCE","project_id":"PINNED_PROJECT","query":"loadUrl|WebView","regex":true,"scope":"all","limit":100}
```

1. Send that object to `start_source_search`; save its `job_id`. Serialized start
   arguments are capped at 32 KiB to bound retained query metadata.
2. Poll `get_source_search_status` with the pinned IDs and `job_id`, about once per
   second. `get_instance_info.source_search_jobs` discovers active/retained job IDs.
3. Read `get_source_search_results` using result `offset`/`next_offset` (default
   100 hits, maximum 500). Results become visible after each whole page commits.
   If a running scan has published no new hits, `next_offset` can equal the current
   offset: wait before polling again. `max_output_bytes` bounds the serialized
   result, default 65536, accepted range 16384–1048576.
4. Inspect cumulative coverage, then call `release_source_search` to remove the
   job and its retained results. `cancel_source_search` requests cancellation while
   preserving committed hits and an exact continuation.

The server follows every existing source cursor automatically. One background job
runs per project, sharing the existing immutable parsed project and bounded source
render index. It acquires source-page admission per page and keeps neither the
interactive engine mutex nor a request work slot for the job lifetime. Status,
cancel and release have reserved control paths even when eight ordinary work
requests are active. Live `progress` describes uncommitted matching/prepared
lookahead; `committed_position` and `committed_source_offset` are the exact stored
frontier. Class/resource visit counts can include a partially searched document on
several pages; completed-document frontier fields avoid double-counting those
visits as distinct completed classes.

`scan_complete` means all source continuations from this job's starting point were
consumed. `coverage_complete` additionally requires a start at the beginning and
no errors, lost error details or truncated resources across any committed page.
A clean final page cannot erase earlier coverage gaps. `worker_finished` describes
worker resource lifetime; `results_exhausted` describes retained results only.
Neither establishes scan coverage. A completed empty search establishes absence
within scope only when `coverage_complete=true`.

Hits are private disk-backed JSONL with a disk offset index, not one retained
in-memory hit vector. `disk_budget_bytes` includes both files: default 16 MiB,
minimum 16 KiB, maximum 64 MiB. Four jobs, including released spools still held by in-flight readers, may be
retained per project (at most 256 MiB of result spool); release an earlier job when the explicit retention limit
is reached. Existing shared source-index storage is independent of this result
budget. Result reads do not free stored hits or restart a scan.

When another complete page will exceed the disk cap, the job stops with
`status=storage_limit`. The entire unpublished page remains uncommitted. Its
`continuation` contains exact pinned query/scope arguments for `start_source_search`
at the first unpublished page, replaying that page in full. A first-page limit
explicitly returns `from_beginning=true` even though `next_cursor` is null; null
there is not exhaustion. Preserve the earlier job's hits and diagnostics, retrieve
or export them, and release it before starting more retained jobs. Increase the
budget or reduce `limit` if one page alone cannot fit. A resumed suffix reports
`prior_coverage_unknown=true` and cannot independently establish whole-scope
absence. Cancellation and worker failures use the same committed checkpoint;
partial writes rewind both spool files before publishing a checkpoint.

Project/service shutdown cancels work. Files are removed after the final worker
and in-flight reader release their handles, preserving safe cleanup on Windows as
well as Unix. Retained jobs belong to one project session and are unavailable
through another project or after service shutdown.

## Currently available (61 tools)

| Area | Tools |
| --- | --- |
| Instances | `list_instances`, `resolve_instance`, `get_health`, `get_instance_info`, `open_apk`, `close_project`, `forget_instance` |
| Classes | `get_all_classes`, `search_classes_by_keyword`, `find_direct_subclasses`, `find_implementations`, `get_class_hierarchy` |
| Code search | `search_code` (source text or indexed identifiers), `search_method_source`, `start_source_search`, `get_source_search_status`, `get_source_search_results`, `cancel_source_search`, `release_source_search` |
| Source and metadata | `get_class_source`, `get_method_source`, `get_class_disassembly`, `get_methods_of_class`, `get_fields_of_class`, `export_source`, `export_package_source`, `get_export_status`, `cancel_export`, `resolve_reference`, `search_kotlin_metadata` |
| Resources | `get_all_resource_file_names`, `get_android_manifest`, `get_manifest_summary`, `get_manifest_components`, `get_resource_file`, `get_strings`, `get_resource_value`, `search_resources`, `search_resource_xml`, `list_nav_deeplinks`, `find_layout_references` |
| Call graphs | `get_call_graph_batch`, `get_call_graph` (root by `method_id` or class and method name, `direction`: `callers` / `callees` / `both`, `depth`: 1–100, default 20 for graph / 1 for call sites) |
| DEX analysis | `find_field_references`, `get_lambda_branch`, `resolve_switch_case_callers`, `find_network_stacks`, `get_hook_targets`, `get_guard_summary`, `find_config_key_consumers`, `find_instantiations`, `find_integer_references`, `find_annotation_usages`, `find_type_references`, `find_webview_chooser_flows` |
| Analysis plugins | `list_analysis_plugins`, `run_plugin_analysis`, `get_plugin_analysis`, `cancel_plugin_analysis` |
| DEX strings | `get_dex_strings` (strings from the DEX containing `class_id`), `find_string_references` |

`search_classes_by_keyword` searches literal class-name substrings only; its
`package_prefix` accepts one prefix, an array of prefixes, or `obfuscated-root`.
`search_code` searches generated Java and mixed DEX source using a case-sensitive
literal query by default, paging matching occurrences across classes;
`mode: "identifiers"` searches the native symbol index.
Use `search_resources` for decoded ARSC names and values across configurations.
Class identifiers currently follow the native engine's class-name identity.
Disassembly is `rdx-dex`, not assemblable Smali. Java source can contain explicit
DEX fallbacks. Method IDs retain full DEX signatures.

`rdx-dex` output emits DEX annotations as directives next to their owners, so
annotation values are readable even when class, interface, or annotation names
are obfuscated. Class annotations follow `.implements`; field annotations follow
the `.field` line; method annotations open the method body; parameter annotations
sit under `.param <index>` (zero-based, receiver excluded) and close with
`.end param`. Each block is `.annotation <build|runtime|system> <Type>`, one
`name = value` line per element, and `.end annotation`. Values render strings
quoted and escaped, numbers with `t`/`s`/`L`/`f` suffixes for byte/short/long/
float, types as dotted names, enum constants as field IDs, arrays in braces, and
nested annotations as `@Type(name = value)`. Strings beyond 2048 characters,
arrays beyond 64 items and nesting beyond 8 levels are cut with an explicit
`/* +N ... */` or `@<nesting limit>` marker; invalid DEX indices print as
`<invalid s index N>`. A Retrofit service therefore shows its `@GET`/`@Url`/
`@Path` values in `get_class_disassembly` and in `get_method_source` with
`format: "dex"`, and `dalvik.annotation.Signature` exposes generic signatures.

```text
.method ff.g.a(Ljava/lang/String;)Lretrofit2/Call; // access=0x401
    .annotation runtime retrofit2.http.GET
        value = "v1/profile/{id}"
    .end annotation
    .param 0 // zero-based, receiver excluded; type Ljava/lang/String;
        .annotation runtime retrofit2.http.Path
            value = "id"
        .end annotation
    .end param
    // No DEX code item (abstract/native declaration).
.end method
```

List responses contain `next_offset`; text responses use Unicode character
`offset` and `next_offset`. Continue until `next_offset` is null. Text paging
only limits tool responses: it does not truncate the GUI viewer. Lists default
to 100 items (maximum 500); all text, including `get_method_source`, defaults to
32,000 characters (maximum 128,000). Long methods return `next_offset`, a source
hash and an `export_source` hint instead of an oversized complete response.
The same filters and project identity must be retained across pages.
Responses exceeding the 8 MiB transport frame limit return `RESPONSE_TOO_LARGE`
while keeping the connection available. Retry with a smaller page or narrower
filter.

The broader [v1 design](/Users/ch0pin/Desktop/Git-Projects/rdx/docs/mcp-v1.md) includes tools not implemented yet: method
search by method metadata, general X-Refs, main-application helpers,
resource resolution and GUI selection. Those tools
are deliberately absent from `tools/list`. Renaming and debugging are excluded.
The gateway runs up to eight background requests across
`find_string_references`, `search_code`, `resolve_switch_case_callers`, `find_network_stacks`, call-graph queries, `resolve_reference`, type/metadata/XML/chooser scans, and bulk source export, so the same MCP connection can send health checks and
`notifications/cancelled`. Cancellation targets that request ID; gateway EOF
cancels its outstanding background requests. Other calls
remain sequential, preserving `open_apk` mutation ordering. Cross-connection
open-request deduplication remains future work.

Protocol reference: [MCP lifecycle](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle)
and [tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools).

### Batch graphs, source references, and helper calls

`get_call_graph_batch` accepts `method_ids` (1–16 exact signatures) and the same
options as `get_call_graph`. Its defaults are `direction: "callers"` and
`projection: "call_sites"`, hence depth 1. One shared index serves the batch.
Each result contains `method_id` and either `data` or an explicit `error`;
`failed_queries` counts errors on that input page. The default array is
`.data.results[].data.call_sites[]`. `complete` indicates the end of the input
list, including roots reported with errors. Each root's edge pages have their
own cursor.

```json
{
  "instance_id": "<instance>", "project_id": "<project>",
  "method_ids": ["sample.Target.doubleValue(I)I", "sample.Caller.compute()I"],
  "projection": "compact",
  "direction": "callees",
  "limit": 1
}
```

With `projection: "compact"`, short edge rows are in
`.data.results[].data.edges[]`. The edge and source hash descriptions appear
once per batch in `.data.edge_semantics` and `.data.source_hash_semantics`.
The parallel `.data.root_summaries[]` array
follows the original input order, including repeated method IDs. Each
`method_index` identifies its input entry. A `processed` summary reports
`matching_total`, `returned_count`, exact and inferred counts, root resolution
and scan coverage, and the root's `next_offset`. An `error` summary has the
query error. `pending` marks a result withheld from this page.
`before_method_offset` marks an entry earlier than this page. Counts and
coverage are `null` for those three states.

`max_output_bytes` bounds the serialized `.data` object, including summaries
and metadata. The batch default is 65,536 bytes, with a range of 32,768 to
1,048,576 bytes. The single-query minimum is 16,384 bytes. MCP framing and
client presentation are additional. Batch progress appears in
`get_instance_info.invoke_index.active_batches` until completion or
cancellation.

1. To page the inputs, call `get_call_graph_batch` again with the same
   `method_ids`, project identity and options. For example, when
   `.data.next_method_offset` is `1`, add `"method_offset": 1`.
2. To page one root, use `get_call_graph` with that result's `method_id` and
   `.data.results[].data.next_offset` as `offset`. Carry over the project
   identity, direction, projection, depth and filters. For example, to fetch
   the next compact edge of `sample.Caller.compute()I` when its cursor is `1`:

   ```json
   {
     "instance_id": "<instance>", "project_id": "<project>",
     "method_id": "sample.Caller.compute()I",
     "projection": "compact", "direction": "callees",
     "offset": 1, "limit": 1
   }
   ```

For `projection: "call_sites"`, `include_source_locations: true` optionally
renders up to 20 distinct caller methods per page. Every site keeps its DEX
offset and receives `source_mapping` with a status, reconstruction status,
method ID, and source hash when available:

- `unique_target_reference`: one DEX invoke and one source link to that target in
  the method. This is a structural association, not an instruction emission map.
- `exact_dex_line`: the exact offset line in the fallback disassembly.
- `ambiguous`: repeated or rewritten calls prevent a unique Java association.
- `unavailable` or `not_attempted`: includes the failure or enrichment-budget
  reason. Smaller pages allow remaining methods to be mapped.

Locations use the **method-local document** from `get_method_source`, with
one-based line/column and zero-based Unicode scalar offsets. They are not lines
in the whole class. Optional mapping incurs reconstruction cost; ordinary
call-site queries use the DEX index alone.

`resolve_reference` resolves a linked source token to its full DEX target ID,
including nested constructors and static calls. Supply `class_id` or
`class_name`, the current `source_hash`, and either `source_offset` or `line`
with optional `column`. A line without a column returns all linked references
on that line. For a method-local document, also supply `method_id` and the same
`format` (`auto` or `dex`) used by `get_method_source`. A stale hash returns
`SOURCE_CHANGED`. Resolution uses emitted symbol links, not guesses from short
names or arbitrary expressions.

`include_forwarders: true` adds verified `forwarder` metadata and separately
labelled `cross_namespace_calls` for small static helpers. Exact forwarding
requires one static invoke, entry arguments forwarded through moves, unchanged
return, and no branches, handlers, field accesses, or allocations. The separate
helper-call list reports exact DEX targets and offsets even when guards or other
work prevent that proof. It does not assert that a call always executes. Actual
DEX ownership and package names remain unchanged; no semantic owner is inferred.
`resolve_reference` includes the same bounded helper evidence for method links.

### Method call graph

`get_call_graph` requires `instance_id` and `project_id`. An exact root
`method_id` from `get_methods_of_class` looks like `sample.Target.doubleValue(I)I`.
Other accepted spellings include `sample.Target.doubleValue:(I)I`,
`Lsample/Target;->doubleValue(I)I`, and
`Lsample/Target;->doubleValue:(I)I`. The optional colon immediately before `(`
is normalized while preserving the complete parameter and return descriptors;
selection remains exact.
Use `direction: "callers"` to trace into a method, `"callees"` (default) to
follow outgoing calls, or `"both"`. Edges always point from caller to callee.

To select a root by name, pass `class_name` and `method_name`, with an optional
DEX `descriptor` such as `(I)I`. The resolver uses the loaded class, its
superclasses and inherited interface declarations. Ambiguous overloads
return candidate IDs. In this form,
`neighbor_class_name` filters neighboring declarations after traversal. With
`method_id`, `class_name` retains its existing neighbor-filter meaning and
`neighbor_class_name` is an alias. Named roots report the requested selector,
declaring class and inheritance metadata described for `get_method_source`.

Method selectors may be short. A missing return descriptor, as in
`sample.Target.doubleValue(I)`, selects the one declaration with that name and
those parameters; a bare name such as `sample.Caller.compute` selects the one
declaration with that name. Candidates come from the requested class, its
superclasses and interfaces (up to 256 types). Constructors use only their own
class. The response then carries `requested_method_id`, the selected
`method_id`, and `method_selection` with `status` (`exact` or
`unique_candidate`), `owner_qualified`, and the selection `scope`. A short or
unique simple-name owner such as `Target.doubleValue(I)I` or
`LandingActivity.m2` resolves like a class selector first; ambiguous short
owners fail with `AMBIGUOUS_CLASS`. Several matching overloads fail with
`AMBIGUOUS_METHOD` and list them with parameter and return descriptors, so one
can be retried exactly; no overload is chosen silently. No match fails with
`SYMBOL_NOT_FOUND` and the bounded same-name declarations. Complete signatures
of classes outside the loaded DEX set keep their external semantics. An
incomplete selector for an unloaded class cannot be completed; the error shows
both ID formats and the required return descriptor, for example
`Lpkg/Class;->m()V` or `pkg.Class.m()V` for a void method.
`get_call_graph_batch` applies the same selection per entry; an ambiguous entry
is reported in that entry's `error` and counted in `failed_queries` while the
other entries proceed.

The response includes numbered nodes, method IDs, distance from the root,
component classifications, available declarations, call-site counts, and
component-path highlights. `truncated` reports the 5,000-node/20,000-edge cap;
`depth_boundary_reached` is true when some traversed method lies at the
requested depth, so its own neighbors were not expanded and deeper
relationships may exist; false means every reachable method in the requested
direction was expanded before the limit (`depth_boundary_semantics` repeats
this). Every response also carries `resolved_root_method_id`: when `method_id`
names a member its class inherits rather than declares, traversal uses the
declaring ancestor, `root_resolution_note` says so, and callers include invokes
naming any class that resolves to that declaration. `root_body` is `code`,
`no_code` (abstract or native declaration) or `not_loaded` (class outside the
DEX set). Graph node IDs for non-root methods are declaring methods resolved
through known superclasses or a unique most-specific interface (`node_id_semantics`).

Method bodies whose instructions cannot be decoded (reserved opcodes, truncated
instructions or invalid symbol indexes) do not pass DEX verification and
contribute no calls. They never fail a query silently: `scan_complete` is false
and `undecodable_methods` lists `count` plus up to 25 `samples` with the method
and the decode error. The scope is every loaded method for caller or
bidirectional queries and only the reachable bodies for callee queries.
The graph is returned as one response, without pagination. The first caller or
bidirectional query builds a project-owned disk invoke index. Subsequent queries
reuse its per-direction shards. Candidates are verified against the original
DEX class/name/prototype before emission. The cache is shared by immutable
project snapshots and discarded when the project is released; reopening starts
a fresh cache. Failed or cancelled builds can be retried. Callee-only queries
walk reachable methods directly. The GUI call graph window shares the same
index for its Callers and Both graphs.

`get_instance_info.invoke_index` reports `state`, `scanned_classes`,
`total_classes`, `invoke_sites`, `undecodable_methods`, and `active_batches`. Poll it from the same MCP
connection while a query runs. Cancellation is cooperative during construction,
shard scans, traversal, and between method reconstructions. The gateway's 120-second
request deadline still applies; a cancelled build publishes no partial index.

Use `direct_only: true` for immediate neighbors (effective depth 1). An explicit
`depth` greater than 1 conflicts with this option. To retrieve complete caller
IDs and offsets without the node/edge payload, use:

```json
{
  "instance_id": "<instance>",
  "project_id": "<project>",
  "method_id": "sample.Target.doubleValue(I)I",
  "direction": "callers",
  "direct_only": true,
  "projection": "call_sites",
  "limit": 100
}
```

The `call_sites` and `compact` projections default to depth 1, so omitted depth
returns only direct neighbors. Graph projection defaults to depth 20. Set an explicit
depth to request transitive sites: each record includes its traversal `depth`,
and `direct_matching_total` counts only depth-1 matches. Method selectors accept
`pkg.Class.method(desc)ret` and `Lpkg/Class;->method(desc)ret`.

`projection: "call_sites"` returns one record per DEX call site, including
`caller_method_id`, `caller_signature`, `callee_method_id`, and
`call_site_offset` in DEX code units. Multiple calls in the same caller remain
separate. Evidence fields include `raw_callee_method_id` (the operand exactly as
encoded), `resolved_callee_method_id` (the declaring method reached through
loaded classes or interfaces, or the raw operand when nothing resolves), `dex_entry`,
`method_index` (local to that DEX), `invoke_instruction` (readable raw invoke), `invoke_opcode`, `invoke_words` (numeric
16-bit instruction words), and `caller_code_offset_bytes`, the `code_off` of the
caller's `code_item` header inside `dex_entry`. The instruction array starts 16
bytes after that header, so the invoke lives at
`caller_code_offset_bytes + 16 + 2 * call_site_offset` within the DEX file. The raw operand is
resolved using the caller's own DEX table. `matching_total` counts all matching records; follow `next_offset`
until null. `source_hash` identifies the complete ordered matching record set
and stays stable across pages. Both paged projections are independent of the
graph node/edge caps and accept `offset` and `limit` (maximum 500).

`projection: "compact"` returns `.data.edges[]` with `caller_method_id`,
`callee_method_id`, `depth` and `relationship`. Exact rows use the raw invoke
target. Inferred rows use the possible implementation or semantic target and
label the relationship. Rows with `relationship: "semantic_edge"` also
identify the producer in `kind`. Each selected site or inferred relationship
produces a row in the same order as `call_sites`. Repeated rows preserve
multiple DEX sites between the same methods. The compact `source_hash`
identifies that ordered compact edge list and stays stable across pages.
Use `call_sites` for raw evidence, source locations, constant arguments,
argument filtering or forwarder metadata. A zero exact count describes static
DEX evidence within the reported resolution and scan scope. Runtime
reachability remains a separate question.

Optional filters combine with AND: `package_prefix` matches package boundaries
(`app`, `app.` and `app/` are equivalent; a bare `.` is rejected rather than
matching nothing), `class_name` is an exact class in FQCN, slash or descriptor
form (`app.Root`, `app/Root`, `Lapp/Root;`), `annotation` matches a method or class annotation
by descriptor or FQCN, and `component_type` is `activity`, `service`, `receiver`,
or `provider`, based on known DEX ancestry. Filters select neighboring method
declarations after depth-bounded traversal; intermediate methods remain
traversable. Filtered graphs retain the root and edges between retained nodes.
For direct caller queries, filters apply to callers. Compact records preserve
the callee operand declared at the DEX instruction even when hierarchy lookup
resolves it to an inherited implementation.

The editor and graph resolve inherited calls to a class declaration first,
then a unique most-specific interface declaration. A conflicting interface
diamond keeps the raw target. The GUI and MCP follow the same component paths.
For `callers`, highlights flow from a component to the selected method. For
`callees`, they lead to components. `both` combines these paths. The original
DEX operand remains available in the call-site projection.

By default the graph follows declared calls. Optional dispatch and callback
relationships are described below. Reflection, Intent routing and
`invoke-custom` bootstrap targets remain outside the analysis. The graph
lists the declared `MethodHandle` target for `invoke-polymorphic`.
Traversal stops at external bodies.

`find_direct_subclasses` follows immediate superclass edges. Use `find_implementations` with `class_id` to list concrete direct and indirect implementations of an interface or class; it supports the same instance/project scope and offset/limit pagination.

Pass `declares_method` to keep classes that declare an exact DEX method,
for example `draw(Landroid/graphics/Canvas;)V`. The filter compares the
name and full descriptor, including the return type, against each concrete
candidate's own declarations. A matching bridge, static method or private
method qualifies. An inherited body or a different covariant return type alone
does not qualify. Pagination counts filtered classes. Each result includes
`matched_method.method_id`, `access_flags`, and `body_available`.
`coverage.declares_method` reports the number of known candidates checked
and any missing candidate definitions. External or dynamically loaded
ancestry may hide additional candidates.

### Class source coverage

`get_class_source` returns `coverage` for the entire class on every page.
`total_methods`, `counts`, and `methods` account for each exact method ID as
`decompiled`, `dex-fallback`, or `omitted`, with `representation` and `reason`.
`omitted_methods` identifies absent standalone declarations. Proven enum sugar
can appear as `source_sugar`; abstract/native declarations can appear as
`declaration_only`. `source_complete` means no methods are omitted;
`java_complete` also requires no DEX fallbacks. This measures declaration presence;
semantic equivalence requires separate verification.

When a method uses DEX fallback or is omitted, source text starts with an
`RDX Java reconstruction incomplete` comment. It reports the counts and up to
20 exact method IDs with concise reasons (16 KiB header budget); coverage keeps
the complete list and full reasons. The same header appears in the GUI source.
Navigation offsets and `source_hash` include the header. Fully reconstructed
classes retain their usual Java header.

To start near a method in its enclosing class source, pass `method_name` and
optionally its full DEX `descriptor`. For example, `class_id: "sample.Target"`,
`method_name: "doubleValue"`, `descriptor: "(I)I"`, and `limit: 4000` select a
window near the declaration. An ambiguous name returns candidate method IDs.
The requested class must own the method, and `SOURCE_ANCHOR_UNAVAILABLE`
means the renderer has no standalone declaration span for it. Java and labelled
DEX fallback declarations both support anchors.

`anchor` reports the method name, exact ID, representation status and
Unicode scalar declaration range in the full class source. Its
`declaration_in_page` flag reports whether the full range appears in `text`.
`class_context` provides a bounded excerpt of the enclosing class declaration
when its position is available. The response's `source_hash` identifies the
same full class document as a request without an anchor. An explicit `offset`
still selects an absolute character position. To continue, pass `next_offset`
as `offset` with the same selector and `source_hash`.

For paged text, `returned_chars`, `page_end`, `has_more`, and
`full_text_in_response` describe the returned slice. `full_text_in_response: true`
means this response contains the complete document. Follow `next_offset` until
null with the same selector; a terminal page starting after zero is still a
slice. `source_hash` identifies the complete document, not a request cursor.
Pass it back as the optional `source_hash` argument of `get_class_source`,
`get_method_source`, `get_class_disassembly`, `get_android_manifest`,
`get_resource_file` or `get_manifest_summary` to fail with `SOURCE_CHANGED`
instead of paging a document that changed underneath. Coverage remains
class-wide even when only a small source slice is returned.

`get_class_source`, `get_class_disassembly`, and `get_method_source` include
`class_identity.descriptor` and `class_identity.runtime_binary_name`, taken
from the original DEX class definition. For example, `Lsample/Outer$Inner;`
has binary name `sample.Outer$Inner`, and `LRoot;` has binary name `Root`.
The binary name retains original Unicode and obfuscated names when the Java
renderer uses an alias. Method responses identify the declaring class, even
when an inherited lookup started from another class. This metadata leaves
source text, source hashes and character offsets unchanged.

### Method source

`get_method_source` requires `instance_id`, `project_id`, and either a
`method_id` or `class_name` plus `method_name` (optional `descriptor`). For
example, `sample.Target.doubleValue(I)I` selects that overload alone. Short
selectors such as `Target.doubleValue(I)` or `Caller.compute` resolve as
described for `get_call_graph`; the response echoes `requested_method_id`, the
selected `method_id`, and `method_selection`.

Every successful method source query reports `requested_selector` with the
original class/member spelling or method ID, `requested_class_name` with the
requested owner, `requested_class_id` with its canonical DEX class ID, and
`declaring_class_id` with the owner of the resolved `method_id`. An
`inherited: true` result identifies resolution to a superclass declaration.
These fields describe static DEX ownership.

`search_method_source` uses the same selectors and `format` as
`get_method_source`. For example, use `{"method_id":"sample.Target.doubleValue(I)I","query":"return|if","context_lines":2}`
with the pinned instance and project IDs. The regex runs independently on each
complete logical line. Each row reports the first match on that line, with
one-based line and Unicode column coordinates and zero-based method-local Unicode
offsets. End positions are exclusive. Zero-width matches, blank lines and the
final empty line after a line break are included when the regex matches them.

Each window has up to eight context lines on either side. Preview text clips
at 512 characters per line and flags clipping. The regex searches the underlying
line before clipping. Lines larger than 256 KiB are explicitly counted as
unsearched. A sealed `next_cursor` resumes the exact next unconsumed line
with the same selector, regex, case sensitivity and format. `limit` and
`context_lines` may change between pages. `start_line` starts a suffix
search. A start immediately after the final logical line returns an empty suffix.

At the end, `scan_complete` means no continuation remains.
`coverage_complete` also requires a search from line one and zero unsearched
lines across all pages. `source_status`, `body_available` and reconstruction
fields identify the representation searched and any fallback. The project
caches one eligible method document within a 16 MiB shared-retention cap.
The result reports whether it used or retained that document.

The response renders only the requested method. It contains `method_id`, `text`,
`format` (`java` or `rdx-dex`), `requested_format` (`auto` or `dex`),
`reconstruction_attempted`, `fallback_reason`, `source_hash`, `offset`,
`total_chars`, and `next_offset`, alongside the usual APK/project identity.

The optional request parameter `format` defaults to `auto`: attempt Java, then
return explicit DEX fallback if reconstruction fails. Use `format: "dex"` to
read native RDX DEX disassembly of the selected method directly. This bypasses
Java reconstruction and reports `format: "rdx-dex"`, `requested_format: "dex"`,
`reconstruction_attempted: false`, and `fallback_reason: null`. An automatic DEX
fallback instead reports `requested_format: "auto"`,
`reconstruction_attempted: true`, and the reconstruction failure reason. RDX DEX
is a diagnostic disassembly format with original instruction offsets, rather
than assemblable Smali. Both modes retain exact method lookup, cancellation,
source hashes, and method-local pagination.
Enclosing imports and generated helper declarations are available through
`get_class_source`. A DEX fallback retains the complete selected method's
instructions, switch payloads, and exception table.
Its first source line explicitly flags Java reconstruction failure with the
exact method ID and a concise reason, before the raw DEX declaration.

Standalone Java keeps fully qualified types; SDK classfile membership and the
loaded hierarchy authorize canonical nested spelling such as `java.util.Map.Entry`.
Binary method/type IDs remain unchanged for navigation and lookup.

Omit `limit` to retrieve the whole method. Optional `offset` and `limit` use
Unicode scalar characters relative to this method's source; explicit pages have
a maximum of 128,000 characters. Every page carries the hash of the complete
method. If a complete response exceeds the transport budget, request explicit
pages using the same method and project IDs. Oversized responses report an
error rather than silently truncating source.

`include_call_sites: true` adds a `call_sites` table that ties the rendered
text back to the bytecode. `items` lists every invoke instruction of the
selected method in DEX order (bounded to 500; `total` and `truncated` report
the rest) with `call_site_offset` (16-bit code units, the same unit as
`get_call_graph` call sites and the rdx-dex line markers),
`call_site_offset_hex`, `dispatch`, `callee_method_id`, `constant_arguments`,
and `source_mapping`. `constant_arguments` names each argument's DEX `register`
and the string or 32-bit constant proven to reach it on every path, so a folded
Java argument such as `f3(true, true)` can be traced to `const/4 v0, 1` at a
specific offset; anything not proven stays `unresolved`. `source_mapping`
places the invoke in this response's text: `exact_dex_line` for rdx-dex text,
`unique_target_reference` when the callee is referenced exactly once in both
the DEX body and the Java text, otherwise `ambiguous` with up to eight
`candidate_locations`. The Java mapping is a structural association, not an
instruction emission trace; `reconstruction_status` reports `decompiled`,
`dex-requested`, or `dex-fallback`. The table covers the whole method
regardless of text paging. To find the callers that pass a specific constant,
use `get_call_graph` with `direction: "callers"` and `argument_literal`.

## Bounded code search

Agents must finish source searches using this completion contract:

1. Keep the pinned `instance_id` and `project_id`, query, filters, scopes,
   pagination mode unchanged across requests. Honor the requested page size;
   `limit` is a page control and can change between pages.
2. Inspect **every page** and accumulate `errors`, `page_error_count`,
   `errors_truncated`, `truncated_resources` and other coverage diagnostics.
   Carry earlier failures and truncated content into the final assessment.
3. Prefer every returned `next_cursor` as the next request's `resume_cursor`.
   Legacy clients use **both** `next_offset` and `next_source_offset`. Continue
   until `exhausted: true` and no continuation remains. Zero hits on a partial
   page mean the search is still incomplete.
4. Report complete coverage or absence within the requested scope only after
   every continuation is consumed and no unresolved coverage gaps remain across
   **any page**. Otherwise report the completed scan with its coverage limits.

`page_status.complete` retains its page-local boolean semantics;
`page_status.completion_scope: "page"` makes that scope explicit. A clean final
page cannot erase an earlier page's errors or truncation. These instructions
are exposed through MCP initialize instructions, the `search_code` description
and page messages. They guide agents; arbitrary clients remain responsible for
following them. The server continues to return bounded pages at the requested
limits, with client-driven pagination.

Source-mode `search_code` uses case-sensitive literal text by default. Set
`regex: true` for a Rust regular expression, or `case_sensitive: false` for
Unicode-aware case-insensitive matching. Zero-width regex matches are skipped.
`scope: "code"` is the default; `scope: "resources"` or `"all"` explicitly includes
archive text and decoded Android XML. `resource_prefix` filters resource paths
independently of `package_prefix`. Resource hits include `path` and their syntax;
class hits include `class_id` and `source_hash`. Both use Unicode `start`/`end`,
one-based `line`, and bounded snippets. Binary previews are skipped and counted;
truncated text and decode failures carry coverage diagnostics. Text or unknown
entries beyond the generic 8 MiB archive preview limit report incomplete
coverage instead of ordinary binary skips; decoded manifest/res XML retains its
separate 32 MiB decoder bound.

For example, search application source and asset text together:

```json
{"instance_id":"INSTANCE","project_id":"PROJECT","mode":"source","query":"addJavascriptInterface|loadUrl","regex":true,"case_sensitive":false,"scope":"all","package_prefix":"com.example","resource_prefix":"assets/","limit":100}
```

Continue the same search by adding `"resume_cursor": "NEXT_CURSOR"`, using the
returned `next_cursor` and retaining those filters. For decoded XML alone, use
`"scope": "resources"` and `"resource_prefix": "res/"`.

The default `pagination: "hits"` returns at most `limit` occurrences (default 100,
maximum 500) across deterministic filtered-class order, followed by resource
archive order when selected. A page stops at the hit limit, end of scope, or a
20-second budget checked between reportable documents. One expensive class can
exceed that budget; cancellation remains cooperative. Empty pages may carry
remaining work. Follow `next_cursor` as `resume_cursor`, keeping the project,
query, matching options, scopes and pagination unchanged. Cursors validate those
bindings and retain only numeric positions. Existing clients may instead pass
**both** `next_offset` and `next_source_offset`; omit these offsets when using a
cursor. With resource scope enabled, `offset` counts classes followed by selected
resources, or selected resources alone for `scope: "resources"`.

`scan_boundary` explains each page boundary. `scanned_classes`, `total_classes`,
`scanned_resources` and `total_resources` show page coverage; `page_error_count`
includes all diagnostics even when the bounded `errors` list is truncated.
Apply the completion contract above: consume every continuation and retain
coverage diagnostics from every page before interpreting absence. First exhaustive source searches reconstruct uncached
classes; warm queries reuse shared rendered documents and conservative filters.
There is no project-wide source rendering at project load or MCP startup.
Identifier-shaped empty or unfinished searches carry a hint for
`mode: "identifiers"`; DEX string literals use `find_string_references`.

MCP uses the same completion-order worker collection and bounded reporting
pipeline as GUI search, with up to four render workers and a 32 MiB estimated
in-flight target per page. One cancellable MCP source page runs per project;
additional source requests wait without holding the interactive engine or index
I/O lock. The existing GUI scan keeps its 128 MiB target and configured worker
count (automatic maximum twelve, explicit maximum sixteen). A simultaneous GUI
and MCP scan therefore uses at most sixteen automatic or twenty explicitly
configured workers, and a combined 160 MiB in-flight estimate. Each scan's
required class may exceed its target to guarantee progress; these are work
estimates, not a total-process RAM ceiling. Per-class claims deduplicate
simultaneous renders; matching and rendering occur outside the index I/O lock.
MCP adds no persistent source RAM tier. Failed renders remain retryable.

`package_prefix` accepts a single prefix, an array of prefixes, or the
pseudo-prefix `obfuscated-root` on `search_code` (both modes), `get_all_classes`
and `search_classes_by_keyword`. Each prefix matches the named class itself or
classes below it at a `.` boundary; entries combine with OR and trailing dots are
ignored. `obfuscated-root` selects default-package classes and classes whose
every package segment has at most three characters, such as `wr.b$a`, `tk.a` or
`a.b.C`: a superset heuristic for R8/ProGuard package renaming that also admits
short conventional roots such as `com.a`. Pair it with the application prefix,
for example `["com.example.app", "obfuscated-root"]`, to cover relocated classes
that a single prefix misses. Responses echo the applied scope as
`package_scope`. Other scoped tools still take one string prefix.

`pagination: "classes"` keeps the class-window contract: `offset` is a class
index, `limit` counts classes to scan (default 25, maximum 500), and
`source_offset` is the Unicode character offset inside the first class. With
resource scope selected, this window counts the combined document order described
above. Each response contains at most 100 matches. Prefer `next_cursor` as
`resume_cursor`; legacy clients use both `next_offset` and `next_source_offset`.
Keep pinned IDs, query, scopes and pagination unchanged; the page-size `limit`
can change between requests.
Accumulate every page's coverage diagnostics through exhaustion before
interpreting an empty result as absence. A failed class is reported and does not silently count
as successfully searched.

Hits include `class_id`, `source_hash`, Unicode `start`/`end`, one-based `line`,
and a bounded snippet. Source hashes identify generated text; the response
identity's APK SHA-256 identifies the input binary.
An exact decimal or hexadecimal Android resource-ID query also matches its
resolved displayed symbol. The hit range points to that symbol in the returned
source, preserving navigation and pagination after resource-name substitution.

## Instance filters and manifest summary

`list_instances` accepts `apk_path`, `apk_sha256` (exact), and
`package_name` (exact). Bare APK names match filename substrings; paths match
canonical filesystem identity. A legacy basename-only registration requires an
exact `apk_sha256` alongside an absolute-path filter. Filters combine with AND
and apply before pagination.
Loading instances may not have a package name yet. Filtering never replaces
explicit instance/project IDs on subsequent calls.

Discovery scans fixed batches of 16 registrations. Exhaust `next_offset` within
the current batch, then continue with `registration_offset` set to
`next_registration_offset` and `offset: 0`. Keep filters unchanged. `total`
counts matching instances in the current batch; `registered_instances` counts
registry entries. `discovery_complete` describes registration scanning;
`next_offset` describes result pagination. Connection failures appear in
`diagnostics`. With identity filters, known-unrelated detail is suppressed
and unknown identities have compact instance IDs and statuses. Counts include
both. Set `diagnostics="all"` for details and recovery guidance. Unfiltered
legacy discovery retains the detailed connection diagnostics.

`selection.recommended_pin` supplies the sole ready instance/project pair matching
the supplied exact package, hash or absolute-path filters in the inspected scope.
`selection.reachable_exact_match_count` counts those ready matches **before result
pagination**. Both are null when no exact identity filter was supplied (for example,
an unfiltered or bare-filename-only lookup). A package-only recommendation is an
observed candidate: compare its APK hash before correlating it with an installed app.

`recommendation_basis`, `recommendation_status`, `recommendation_scope` and
`recommendation_provisional` explain the recommendation. A registration-batch scope
contains its starting offset and number checked; continue discovery to check other
registrations. Multiple ready matches produce no recommendation even when `limit=1`.
Existing `selection.selected`, `exact_match_unique` and discovery warnings retain
their stricter meanings. A registry change during `resolve_instance` clears both
its selected and recommended pins.

Call `resolve_instance(package_name, apk_sha256)` to evaluate exact running
project matches across a registry snapshot, independently of 16-item pages.
It probes up to 128 registrations with eight concurrent connections and a
five-second probe budget. It reports checked and unchecked registrations,
identity uncertainty and timeouts. `selection.selected` contains the exact
instance/project pair only after complete, unambiguous discovery. Pin that
pair explicitly on subsequent requests.

New registrations include an owner PID. On Unix, discovery automatically removes
only records whose owner is confirmed absent by the OS; unknown, legacy and
reused PIDs are retained. Other platforms retain records conservatively.
For an unreachable stale record, call `forget_instance` with its exact
`instance_id`. Reachable instances are refused. This action removes only the
selected registration, leaving GUI processes and project files intact.

`open_apk.request_key` is required and described in the schema. Its uniqueness
scope is one gateway connection: reuse the same key for retries of the same
canonical path, launch mode and effective load profile, and choose a new key to
launch another window. A different path, mode or profile with the same key is
rejected. A failed launch keeps that key's identity; retrying with higher limits
requires a new key.

Desktop projects use the large input and resource limits with the desktop DEX memory preference. `get_instance_info.retained_dex_limit_bytes` reports the actual per-project DEX limit.
Headless loads default to the standard profile. To use the large profile in a headless session, pass
`{"path":"/absolute/path/app.apk","request_key":"large-retry-1","headless":true,"load_profile":"large"}`.
Only headless launches accept an explicit `load_profile`. Launch responses and
`get_instance_info.load_profile` report the effective profile. If a loading limit is exceeded,
RDX stops before publishing a partial class inventory.

`get_health` accepts the same filters and discovery pagination. It reports
`transport: "connected"`, gateway executable path, version, PID, and executable
SHA-256 captured at process startup, plus instance connection diagnostics.
`get_instance_info` includes the GUI service's build identity. Compare these
identities when diagnosing an older executable or a different running instance.
A failed class query leaves the project in `Running`. Its diagnostic appears
under `last_request_error`, with `tool` and `requested_class_id`; `error` is
reserved for a failed project load. The next successful project request clears
the request diagnostic. Discovery preserves it until then and continues to
report the available project.
For legacy GUI builds that report `Unknown class: ...` in `error` while the
project is `Running`, the gateway preserves it as `selection_diagnostic` with
`source: "legacy_gui"`, clears that stale project error, and supplies reload
instructions. Use the diagnostic and executable/build identities to select the
current GUI instance.

If the gateway advertises a tool but the selected GUI returns `Unknown tool`,
the gateway reports `INSTANCE_TOOL_UNAVAILABLE` with the tool, instance ID,
original GUI error, and `advertised_by_gateway`. Run `get_health` and compare the
gateway/GUI build identities, select the intended running GUI, and reconnect
or restart the relevant process when needed. Different build versions are one
possible cause of this capability mismatch.

A closed client transport requires reconnecting or restarting the MCP connector
before `get_health` can run. An unreachable registration calls for checking the
GUI MCP panel and retrying discovery; it alone does not establish process state.

`get_manifest_summary` defaults to the GUI's Markdown summary with Unicode
character pagination. `format: "records"`, or any filter, selects structured
component and permission records with matching-record offsets and a maximum
`limit` of 500. Filters combine with AND: `component` and `permission` are
literal substrings, `component_type` is exact (`activity`, `activity-alias`,
`service`, `receiver`, or `provider`), and `query` is a case-insensitive substring
of the serialized record. By default, `host` and `scheme` match exact declarations;
`path` matches substrings of declared path attributes. `route_match_mode: "exact"`
or `"contains"` explicitly applies that case-sensitive literal comparison to all
three route fields. Route predicates must match
within the same intent-filter. Records preserve separate data elements and
relative-filter groups, including their declared allow/block attributes.
`matching_filter_indexes` identifies matching filters. These are declaration
queries; runtime route delivery and callback reachability require separate proof.

`exported_state: "true"`, `"false"` or `"unresolved"` selects component records by
their effective resolved `android:exported` state and excludes permission records.
Both manifest tools also accept `exported_only: true` as an alias for
`exported_state: "true"`. `exported_only: false` adds no restriction and preserves
an explicitly supplied `exported_state`. Combining `exported_only: true` with
`exported_state: "false"` or `"unresolved"` returns a conflict error.
`format: "counts"` returns one unpaged object instead of records: `components`
carries overall and per-`component_type` totals split into `exported`,
`non_exported` and `unresolved_exported` buckets, `permissions` counts matching
permission records by declaration tag, and `source_hash` identifies the same
filtered record set, so a later `format: "records"` query with identical filters
and default projection pages exactly the counted records. `projection`, `fields`,
`offset` and `limit` do not apply to counts. Whole-manifest `coverage` accompanies
every structured response for comparison with filtered counts. On manifests with
hundreds of components, start with counts, then page `exported_state: "true"` or
one `component_type` with `projection: "compact"` or an explicit `fields` list.

Both tools resolve `@string`, `@integer`, and `@bool` references (including
package-qualified names and numeric IDs) before filtering, using the default
configuration. `resource_resolution.attributes` preserves raw references,
resolved values, explicit failure status, and every configuration encountered
through aliases. Alias traversal is bounded at 32 entries and detects cycles. Configuration
inventory admits at most 32 resource IDs and 4096 configurations/declarations;
`configuration_inventory_truncated` marks incomplete inventory. Split-origin
qualifiers retain their declared origin; conflicting values for one qualifier
return `ambiguous_configuration`. Hexadecimal integer resources resolve to signed
decimal values while declared raw representations remain available.
Missing defaults remain unresolved; locale variants never substitute for them.
Configuration overrides are inventory evidence; route filters select defaults.

For records, `projection: "compact"` retains identity, flags, effective permissions, provider authorities, concise
intent-filter constraints, matching-filter indexes and resource resolution.
Compact resource metadata retains relevant route/flag/permission references with
raw value, default status/value and configuration overrides; cosmetic references
and duplicate alias declarations stay available in full projection. The default `"full"` retains
all fields. `fields: "name,exported,intent_filters"` selects an explicit validated
comma-separated field list and overrides projection. Filtering and coverage
precede projection and matching-record pagination remains unchanged.
Compact records omit empty fields and targets equal to the component name.
Permission entries retain effective values, resolution status, source and concise
protection levels; full records retain declaration and catalog details. Resource
metadata belongs to the original declaration subtree; only application attributes
affecting reachability or permissions are inherited by component records.

`format: "exposure"` on an unfiltered summary returns the existing exported
component, deep-link, custom-permission and unresolved-flag sections with Unicode
character pagination. Deep-link literal examples combine direct data declarations
under Android matching semantics, preserving host/port pairing. Patterns without
a literal witness are explicitly labeled as templates. Scheme-only declarations can produce `scheme:example`, using an arbitrary
opaque scheme-specific part allowed by that filter. Examples use declared
hosts and make no domain-verification or runtime-delivery claim.
Exposure resource metadata includes relevant route, permission and flag references
once per original attribute, including their configuration overrides.

### Component lookup

`get_manifest_components` reads the decoded manifest directly, including binary
Android XML in the APK. It returns component records with the same project/APK
identity and matching-record pagination (`limit` defaults to 100, maximum 500).
`source_hash` covers the full filtered record set and remains stable across pages.

Use `class_name: "DeepLinkEntryActivity"` for a case-sensitive substring search.
For exact lookup, set `match_mode: "exact"` and supply an FQCN, `.RelativeName`,
or a simple name relative to the manifest package. Exact target lookup also
returns aliases targeting that activity. Each activity lists its `aliases`;
each alias retains its own permissions, flags and intent filters.

Optional `component_type`, `permission`, `query`, `host`, `scheme`, and `path`
filters combine with AND. Route filters use the same declaration semantics as
`get_manifest_summary` above. For example, `scheme: "https"` and
`host: "www.example.com"` find components declaring both in one intent-filter.

Records include `exported_state` with declared value, effective boolean (or null
when unresolved), and reason. `permission`, `read_permission`, and
`write_permission` describe declared/effective values, inheritance source, and
`resolved` status; read/write fields apply to providers. Alias permission
inheritance follows its target activity. An explicit empty permission clears
inheritance. `effective: null` with `resolved: true` means no permission is
required by that declaration; `resolved: false` means the value or target could
not be resolved. These fields describe manifest configuration.

### Activity launch fields

Component records expose `launchMode`, `taskAffinity`, `allowTaskReparenting`,
`documentLaunchMode`, and `excludeFromRecents` as projectable state objects.
Each contains `declared`, `raw`, `value`, `source`, and `resolved`. Sources
identify an activity declaration, application inheritance, a default, or a
unique preceding alias target. Missing/ambiguous alias targets and unresolved
resource references retain unknown values. Explicit empty task affinity stays
empty. `targetActivity` mirrors the alias target name or unresolved reference
(null for activities); the existing `target` and `permission` fields remain available.

```json
{"instance_id":"INSTANCE","project_id":"PROJECT","component_type":"activity","class_name":"com.example.MainActivity","match_mode":"exact","fields":"name,launchMode,exported,taskAffinity"}
```

`value` describes manifest configuration with defaults, not observed runtime
launch behavior. Intent flags, document-launch interactions, existing task state,
API level and runtime control flow still matter. Resource-backed states preserve
the raw reference and indicate default-configuration resolution; request
`resource_resolution` for the existing configuration inventory.

Unknown projection fields return `invalid_fields` and `allowed_fields` in error
details. The input schema also lists `x-allowed-fields` for `fields`.

The declaration rules follow Android's [activity](https://developer.android.com/guide/topics/manifest/activity-element),
[application](https://developer.android.com/guide/topics/manifest/application-element),
and [activity-alias](https://developer.android.com/guide/topics/manifest/activity-alias-element)
documentation. These records do not establish `onNewIntent` delivery or a task
hijacking vulnerability.

### Route matching and zero-result diagnostics

`get_manifest_components` and `get_manifest_summary` accept `route_match_mode`.
Use `"contains"` for declaration substring searches such as:

```json
{"instance_id":"INSTANCE","project_id":"PROJECT","host":"madison","route_match_mode":"contains"}
```

`match_mode` continues to control `class_name` only. For example, an exact class
selection can be combined with substring route matching. Omitting
`route_match_mode` preserves the previous defaults: exact host/scheme and
substring path. Explicit `"exact"` means equality with the declared path value,
including `pathPrefix`/`pathPattern` text; it does not evaluate Android URI
matching or wildcard patterns. Comparisons remain case-sensitive.

`coverage.filters` retains the requested filter values and adds
`effective_matching`, which lists the actual mode and case sensitivity for each
active filter. Route comparisons still belong to the same intent-filter, and
resource references are resolved before matching.

When the full filtered record count is zero, `warnings` may contain
`MANIFEST_ROUTE_NEAR_MATCH`. Each hint relaxes only one route field to substring
matching, first case-sensitive and then ASCII-case-insensitive if necessary.
All other selectors and filters remain fixed, including exported state. Hints
report distinct component counts and up to five examples with bounded declared
value previews. They never add records to `items` or establish runtime routing.
An empty continuation page with a nonzero total does not trigger these hints.

`near_match_diagnostics.status` describes whether hints completed, were
unnecessary/not applicable, or were skipped. Diagnostics are limited to manifests
up to 1 MiB and 1,000 component declarations. Cancellation is checked between
comparisons. A skipped diagnostic makes no claim about relaxed matches. Use the
shown declaration spelling for case differences; `route_match_mode=contains`
itself remains case-sensitive and applies to all three route fields.

### Permission protection levels and component coverage

Component permission states include `protection_level` with `status`, `source`,
`raw`, `base`, and `flags` when available. App-defined permissions use their
manifest definition, including the `normal` default when `protectionLevel` is
omitted. Platform permissions use the checked-in Android 16 / API 36 catalog,
tag `android-16.0.0_r1`; catalog metadata includes source URL and SHA-256.
Unknown definitions, resource references, duplicate definitions, conflicting
platform redeclarations, and unknown protection bits remain unresolved.
The catalog describes that pinned platform declaration set; actual device/OEM
policy, grants, signing identity, AppOps, and runtime authorization need separate
verification.

Both manifest tools include `coverage`: unfiltered `total`, `by_kind`, `exported`,
`non_exported`, and `unresolved_exported` counts, with
`scope: "all_manifest_component_declarations"` and `excludes_non_exported: false`.
Non-exported declarations participate in queries. Active `filters` describe any
narrowing; component lookup also reports `matching_components` and `page_complete`.
Exhaust `next_offset` with unchanged filters to retrieve the matching declaration
set. Exported counts describe configuration; callback execution requires runtime
proof.

## DEX field reads and writes

`find_field_references` takes the exact `field_id` returned by
`get_fields_of_class`, retaining its owner, name, and DEX type descriptor.
For example, supply the returned ID in this template:

```json
{
  "instance_id": "<instance_id>",
  "project_id": "<project_id>",
  "field_id": "<field_id_from_get_fields_of_class>",
  "access": "read",
  "offset": 0,
  "limit": 100
}
```

`access` accepts `all` (default), `read`, or `write`. The scan covers original
DEX `iget`/`iput`/`sget`/`sput` variants without Java reconstruction, resolving
provable inherited-owner aliases through loaded declarations and hierarchy.
The query owner is resolved too: `sample.Child.value:I` can resolve to
`sample.Parent.value:I`. Responses preserve `requested_field_id`, expose the
canonical `field_id` and `resolved_field_id`, and enumerate accesses through
both owners. Shadowing fields remain separate. Missing or ambiguous hierarchy
information leaves `resolved_field_id` null and `complete` false; a zero count
in that response is not proof that there are no readers. Equivalent resolved
selectors share the same result-set hash and pagination order.
Each record in `items` includes `method_id`, `symbolic_field_id`, `access`, opcode name
and value, `code_unit_offset` in 16-bit DEX code units, and
`byte_offset_in_method`. `read_count` and `write_count` count confirmed accesses
before the access filter; `counts_complete` covers both counts and
`unresolved_all_access_count` counts relevant unresolved accesses across both
kinds. `source_hash` identifies the full ordered matching reference set and stays
stable across pages. `total` counts filtered occurrences; follow
`next_offset` with unchanged arguments (`limit` maximum 500).

`scan_complete` describes traversal. `complete` additionally requires a unique
loaded query declaration and no unresolved relevant accesses for the selected
filter. Check `declaration_resolved`, `identity_scope`,
`unresolved_access_count`, and bounded `unresolved_examples`: missing, cyclic,
ambiguous, or overly deep hierarchy information can leave relevant operands
unresolved. A symbolic-only query retains exact operand matches with
`complete: false`. Zero confirmed reads establishes absence only within that
reported static scope; reflection, native code, and generated accesses require
runtime analysis. Each page performs a cancellable scan, sharing operand match
tables across classes in the same DEX during that scan.

`find_implementations` accepts exact FQCN/descriptor roots referenced anywhere in
loaded DEX type tables, including framework types without local definitions.
A referenced type alone does not establish an implementation. Results distinguish
`definition_available`, `referenced_type`, and `declared_hierarchy_edge`; coverage
reports the loaded-class scan and missing external ancestry. Zero known declared
implementations is not proof about classes loaded dynamically or missing external
superclasses.

## Merged lambda branch analysis

Use `get_lambda_branch` for a constructor call of an R8 merged lambda. First
obtain the exact caller ID and constructor `invoke-direct` offset from DEX
call-site records or disassembly. This template uses `0` as an offset placeholder;
replace it with the actual constructor instruction offset in 16-bit code units:

```json
{
  "instance_id": "<instance_id>",
  "project_id": "<project_id>",
  "caller_method_id": "<exact_caller_method_id>",
  "call_site_offset": 0
}
```

A `status: "resolved"` response connects caller constant/move dataflow through a
constructor parameter, or a fixed constant inside the constructor, to a field store,
and dispatcher field/move dataflow to a validated switch. Results include
`constructor_method_id`, allocation offset, dispatcher `method_id`,
`discriminator`, `field_id`, constructor argument/store offsets, selected switch
target, and `provenance`. DEX `blocks` include successor closure, shared
continuations (`shared_with_other_case`), exception edges, and referenced helper
method IDs. Prelude instructions and their exception blocks remain visible.
`discriminator_source` distinguishes `caller_argument` from `constructor_constant`.
For fixed constructor constants, `constructor_argument_word` is null. Both paths
retain final-field, mutation, allocation and control-flow checks.
Each returned DEX instruction includes readable native disassembly text alongside
its code-unit offset and raw words. Selected branch blocks, the executed prelude,
and the prelude exception closure are reported separately.

The proof assumes normal constructor completion, verified DEX final-field
semantics, and no reflective/native field writes. Unsupported or ambiguous
control/dataflow returns `status: "unresolved"` with a reason. A selected static
branch establishes the documented discriminator path; active route registration,
callback execution, attacker-controlled delivery, and runtime impact need
separate evidence.

`resolve_switch_case_callers` performs the reverse lookup. Supply `class_id` or
`class_name`, a signed integer `case`, and optionally an exact dispatcher
`method_id`. Results connect proven constructor arguments to dispatcher switch
targets using the same proof as `get_lambda_branch`. `limit` bounds candidate
constructor sites per page (default 25, maximum 100), rather than matching rows.
Continue with `next_cursor` as `resume_cursor` until `scan_complete=true`.
`unresolved_sites` names every candidate whose mapping could not be proven;
`page_proofs_complete` applies only to the current page. Keep unresolved records
across pages when assessing total coverage. A complete scan can still contain
unresolved constructor inputs.

```json
{"instance_id":"INSTANCE","project_id":"PROJECT","class_name":"je.j","case":23,"limit":25}
```

## DEX literal owners

`find_string_references` requires `instance_id`, `project_id`, and `query`.
`match_mode` is `contains` (default) or `exact`, both case-sensitive.
`package_prefix` restricts results at package boundaries. `offset` counts matching
occurrences; `limit` defaults to 100 and has a maximum of 500. Continue using
`next_offset` with the same query, filters, and project identity.

The project-local index builds lazily in one background worker on the first
request, without Java decompilation. Concurrent literal queries share that build;
health, instance information and other operations remain available. The pending
query returns its ordinary complete result when indexing finishes. It indexes
`const-string`/`const-string/jumbo` instructions and
encoded string values in static fields and class, field, method, and parameter
annotations, including nested arrays and annotations. Results include exact
class/member IDs, occurrence kind, DEX string index, a class identifying that
DEX, and instruction code-unit offsets when applicable. The scope covers literal
owners; dynamically constructed strings and unreferenced pool entries require
other analysis.

`get_instance_info.literal_index` reports `state`, `completed_classes`,
`total_classes`, `progress`, `attempt`, `active_waiters`, `error`, `retryable`, and
`index_complete`. States are `idle`, `indexing`, `cancelling`, `ready`, `failed`,
`cancelled`, `streaming`, and `invalidated`.

Index construction has a 120-second deadline and a conservative 128 MiB
allocation budget (override with `RDX_LITERAL_INDEX_MIB=1..4096` on the GUI/server process). Cancelling a query or closing its connection removes its
waiter; the final departing waiter cancels the build. MCP cancellation
notifications and gateway shutdown also cancel pending literal queries. Failed
or cancelled builds publish no partial index. Memory overflow switches to complete
streaming scans; other failures can retry on the next query.
Successful indexes are cached for the running project service. Stopping the
server cancels indexing; a changed APK invalidates the project index and requires
restarting the service. Package filters apply to search results across the
complete project index or streaming scan. Streaming status preserves the
index-budget reason as `fallback_reason`; queries continue to cover all classes.

The local service admits at most eight active operations and 32 connections.
`get_instance_info` has reserved operation admission. A saturated operation pool
returns retryable `INSTANCE_BUSY`; a partial request frame occupies only its own
connection. This keeps instance discovery and health checks responsive during a
long first query.

Pages also have a 1 MiB serialized-item byte budget, so a page can contain fewer
than `limit` occurrences. Follow `next_offset` even when a page is short.
Literal previews contain at most 4,096 Unicode characters; `value_chars` and
`value_truncated` describe the full value. Use `get_dex_strings` with the returned
`dex_class_id`, then locate the returned `string_index`, to retrieve full values.

## Dispatch guidance

Call graphs expose `dispatch_targets`: matching virtual method declarations in
known superclasses and interfaces, including interfaces introduced by subclasses that inherit the root implementation. `dispatch_targets_truncated`
indicates a bounded ancestor traversal. These are navigation/query suggestions,
not additional call edges or proven runtime targets. Query their callers
separately. The GUI offers the same declarations in a collapsed section. Enable
**Possible dispatch** in Callers mode to follow compatible calls.

Component highlights describe ancestry. An accepted service start does not
prove an app callback executed. Constructor/provider callers do not prove a
route is registered; route-table data flow and runtime intent delivery are not
inferred by this static graph.

## Config-key consumers

`find_config_key_consumers` takes `instance_id`, `project_id`, an exact `key`,
`offset` and `limit` (default 20, maximum 100 candidate methods). It scans DEX
literal operands without reconstructing Java. Follow `next_offset` until null.
Pages are also bounded by encoded output size.

Each method includes candidate key/default retrieval calls, `default_raw`,
parsed `default_json`, and arrays identified by JSON Pointer paths such as
`/suffix`. Arrays include their packaged default value (including whether the
path exists and contains an array) and observed operations: `equals`,
`equalsIgnoreCase`, `endsWith`, `startsWith`, `regex_matches` or `regex_find`.
Case-folding/trim transformations, argument word position, exact target,
method ID, DEX offset and static helper call chain accompany each operation.

The query infers retrieval candidates from an exact key passed to a method
with two String parameters and a String return. It does not assert that an
obfuscated method is a remote-config API. `contract` labels this inference;
analysts can inspect `reader_method_id` to verify it. Defaults are literal APK
arguments, not current server values. `default_status` distinguishes parsed
JSON, non-JSON text and unresolved defaults.

Analysis follows normal DEX register flow, supported org.json operations,
and static/direct app helpers up to depth 2. Conflicting joins discard
provenance; unknown calls invalidate mutable JSON-container aliases. Dynamic
keys, field storage, collection adapters and virtual helper dispatch are
outside this coverage. `literal_only`, `analysis_error`, `unresolved_uses` and
`scan_errors` expose those boundaries. Empty operation lists do not prove an
array is unused. Results describe static possible uses, not runtime acceptance
or reachability. No best-effort decompiled text is used as proof.

## Exact superclass metadata

`get_class_hierarchy` returns the queried descriptor, definition availability,
and immediate `superclass` and `interfaces`, each with an exact `class_id` and
DEX `descriptor`. External definitions have unknown parent/interface metadata.
Class-scoped queries accept loaded FQCNs or `Lpackage/Class;` descriptors.
Hierarchy queries additionally accept unique short names across loaded classes
and referenced external parents. Ambiguous short names list candidate FQCNs;
use an exact descriptor to disambiguate across packages.

## Allocation references

`find_instantiations` takes `instance_id`, `project_id`, `class_id` or
`class_name`, `offset` and `limit` (default 100, maximum 500). Select a loaded
or DEX-referenced class using its FQCN, `Lpackage/Class;` descriptor, or a unique
short name. Referenced external classes can be queried without their definition.
Ambiguous short names list candidates.

Results are exact `new-instance` instructions, resolved against each caller's
own DEX type table. Each item contains `method_id`, `dex_entry`,
`allocated_descriptor`, `allocation_offset` in 16-bit code units,
`method_code_offset_bytes`, destination register, raw type index, instruction
words and readable instruction text. `call_site_offset` is an alias for the
allocation offset; it identifies the allocation rather than a constructor call.
The query scans original instructions without Java reconstruction. It skips
payload data, rejects malformed instruction/operand metadata and supports
cancellation independently of the interactive engine lock.

Follow `next_offset` until null; `total` counts all matching instructions across
loaded classes, and `source_hash` identifies the ordered reference set. Pages
also have a 1 MiB item budget. `scan_complete` describes the loaded DEX scan.
Unreachable instructions are included. These sites do not establish successful
construction or runtime reachability; arrays, reflection, native code and other
runtime allocations are outside the query's scope.

Reverse lookup uses `allocating_class` or `allocating_method_id` instead of the
allocated-type selector. For example, `find_instantiations(allocating_class="ye.b")`
returns every exact type allocated by that class's methods. Supplying `class_name`
as well intersects the two filters. Pagination and DEX evidence use the same
format in both directions.

## Method lookup suggestions

`get_method_source` accepts canonical `pkg.Class.method(desc)ret` and smali-style
`Lpkg/Class;->method(desc)ret` IDs. An optional colon immediately before the
parameter descriptor is accepted in both forms: `pkg.Class.method:(I)V` and
`Lpkg/Class;->method:(I)V`. This separator is normalized to the canonical ID
without guessing an overload. The response reports the canonical `method_id`
and the original `requested_method_id`. A missing return descriptor or a bare
method name selects the one matching declaration
(`method_selection.status: "unique_candidate"`); several matches return
`AMBIGUOUS_METHOD` and a wrong descriptor returns `SYMBOL_NOT_FOUND`, both with
JSON-formatted `candidates`, `candidate_count`, `candidates_truncated`, `scope`,
and a `hint` in the error message. Candidates are actual same-name declarations
in the requested class and its known superclass chain; exact parameter matches
rank first when only the return type differs. At most 20 IDs / 16 KiB of
candidate text are included. Use `get_methods_of_class` for the full list.
Unknown names return an empty candidate list. The same selection applies to
`get_call_graph`, `export_source`, `resolve_reference`,
`resolve_switch_case_callers`, `get_lambda_branch` (`caller_method_id`), and
`find_instantiations` (`allocating_method_id`); call graphs retain their
external-symbol semantics for complete signatures.


## Integer constant references

`find_integer_references` takes `instance_id`, `project_id`, `values`, optional
`bit_width` (32 by default, or 64), `offset`, and `limit` (default 100, maximum
500). A batch contains 1–64 signed decimal JSON integers or decimal/hex strings.
Equivalent normalized values are deduplicated. Decimal inputs must fit the signed
range for the selected width. Positive hex strings express raw bit patterns:
`"0xffffffff"` equals -1 at 32 bits and 4294967295 at 64 bits. Negative hex is
accepted within the signed range. Use strings for exact 64-bit values in clients
whose JSON number type cannot preserve them.

Example arguments (replace the instance and project identities):

```json
{"instance_id":"INSTANCE","project_id":"PROJECT","values":["0x02000000",268435456],"bit_width":32,"limit":100}
```

The query scans original DEX once for the whole batch per page, without Java
reconstruction. It matches `const/4`, `const/16`, `const`, and `const/high16` in
32-bit mode, or the four `const-wide` forms in 64-bit mode. Sign extension and
high-bit shifts are decoded before matching. Each result contains the owning
method ID, DEX entry, instruction offset in 16-bit code units, byte offset,
code-item offset, destination register, opcode, raw instruction words, and exact
`value_decimal`/`value_hex` strings. `values` reports full per-value totals,
including zero matches; `total` counts matching instructions, not methods.

Follow `next_offset` until null. Each page has a 1 MiB item budget and a stable
`source_hash` for the ordered reference set. The full scan computes exact totals
even when the page fills. Cancellation and immutable analysis snapshots keep the
interactive engine lock free. Malformed instruction/register data returns an
error with method and offset rather than a successful incomplete result.

These are raw constant loads, including unreachable instructions. DEX bit
patterns can represent integers, floats, doubles or null; no semantic flag use
is inferred. Arithmetic literals, computed constants, encoded field initializers,
and array/switch payloads are outside this query's scope.

## Indexed identifier/API search

Use `search_code` with `mode="identifiers"` for original DEX names and references:

```json
{"instance_id":"INSTANCE","project_id":"PROJECT","mode":"identifiers","query":"parseUri","match_mode":"exact","case_sensitive":false,"symbol_kind":"method","occurrence":"reference","limit":100}
```

For an exact owner-qualified method-name search across overloads, use
`query="android.webkit.WebView.loadUrl"` with `symbol_kind="method"`.
An exact signature selects one overload, for example
`Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V`. A colon before
`(` is optional. Identifier queries with `->` require a DEX class descriptor
on the left. Source-mode queries continue to use the supplied literal or regex.

`search_mode="auto"` (default) sends method-reference queries
(`symbol_kind="method", occurrence="reference"`) through a direct method-table
filter and resumable DEX scan. It avoids building the global identifier index.
Use `search_mode="scan"` for this pagination model with any identifier kind.
Each page stops at the result limit, response budget, or a cooperative 15-second
scan budget. Pass `next_cursor` as `resume_cursor`, keeping query, filters and
projection unchanged, until `coverage_complete=true`. The cursor is bound to the
open project and advances within a method; it survives transport retries during
the same project session. Reopening the project requires a fresh scan.

Scan pages report `scanned_classes / total_classes`, `matches_so_far`, and
`unique_classes_so_far / unique_methods_so_far`. `total` and final unique counts
remain null until the entire scope has been scanned. A short or empty page can
still carry a continuation cursor. `next_offset` is null in this mode; use the
cursor even when no hits appeared. Cancellation and malformed DEX remain explicit
errors. A transport error does not create a partial page: retry the same cursor.
The MCP gateway retries transient socket read failures while preserving its
response buffer, cancellation and absolute deadline.

Choose `projection="summary"` for counts without instruction records, or
`projection="callers"` for paginated unique enclosing method IDs and their match
counts. Both use the resumable scanner. Class/field-only matches count in the
summary but have no enclosing-method row. `projection="full"` retains the
original instruction evidence. For example:

```json
{"instance_id":"INSTANCE","project_id":"PROJECT","mode":"identifiers","query":"java.io.File.delete()Z","match_mode":"exact","symbol_kind":"method","occurrence":"reference","projection":"summary"}
```

The following offset-based index behavior applies to other `auto` queries and
explicit `search_mode="index"` with `projection="full"`.
Unscoped requests build a project-local postings index directly from DEX;
subsequent queries and pages reuse it. The build runs on the request worker
outside the interactive engine mutex, with cancellation while waiting or building.
The index has a 256 MiB conservative allocation budget. Overflow automatically
switches the project to a complete streaming scan; subsequent requests skip the
failed build. Other build errors remain retryable. Reopening resets this state.

Requests with `package_prefix` always stream only classes inside that scope,
without building or waiting for global postings. References from those classes
to external packages remain included. Streaming retains one bounded result page
and the current symbol, scans the full requested scope for exact totals, and
supports cancellation. It requires no Java reconstruction or partial index.
Each streaming page rescans its requested scope; it is not a persistent disk index.

`query` matches a simple name or full original ID. `match_mode` is `contains`
(default) or `exact`; `case_sensitive` defaults to true. Full smali-style class,
method and field IDs are normalized to canonical IDs. `symbol_kind` accepts
`all` (default), `class`, `method`, or `field`; `occurrence` accepts `all`
(default), `declaration`, or `reference`. `package_prefix` filters the owning
class with package-segment boundaries. These filters are specific to identifier
mode; source mode rejects them rather than silently ignoring them.

`offset` and `next_offset` count matching identifier occurrences, with `limit`
default 100 / maximum 500 and a 1 MiB item budget. Omit `pagination`, or set it
to `hits`; `source_offset` is not used. `total` counts the entire filtered result
set. Follow `next_offset` until null; `exhausted` then indicates all matches have
been returned. `coverage_complete: true` means the entire requested scope was
searched, independently of page completion and index availability. Streaming
returns `index_complete: false`, `indexed_classes: 0`, `scanned_classes`,
`scanned_code_methods`, `out_of_scope_classes`, and `skipped_classes: 0`.
Malformed in-scope DEX and cancellation return errors rather than a complete result.

`execution_mode` is `index` or `streaming`. Indexed pages use
`pagination_order: "symbol_then_occurrence"` and `index_hash` identifies the
immutable index. Streaming pages use `pagination_order: "class_then_dex_occurrence"`,
with classes sorted by name and declarations/instructions in DEX traversal order.
Their `source_hash` hashes every matching record in order (JSON plus newline),
independently of page size and offset; `index_hash` is null. Keep the same project,
query and filters across pages. Mode and ordering remain stable for those requests.
`index_cached` and build/wait/total timing fields expose first-use work.

Each hit identifies the symbol, owning class/method/field, DEX entry and context.
Instruction references also contain the exact opcode value, operand index,
raw instruction words, method code-item offset, and `code_unit_offset` (16-bit
DEX code units). Declaration and signature references have no instruction
offset. Only actual instruction operands produce instruction hits; an unused
DEX table entry is not a reference.

Coverage includes class/method/field declarations, superclass/interface edges,
field/return/parameter types, and direct type/field/method instruction operands.
Method operands identify declared targets, including unreachable instructions.
Generated aliases, local-variable names, comments, string literals, annotations,
encoded values, catch metadata, dynamic call sites/handles/prototypes and runtime
dispatch are outside this index. Dynamic instruction sites excluded from the
index are counted explicitly. Use `mode="source"` for generated Java/mixed DEX
text or `find_string_references` for string literals.

### Tool argument errors

Tool failures retain `isError: true` and return a JSON error object in both
`structuredContent` and the text content. Schema-validation failures use
`error.code = "INVALID_ARGUMENT"`; other tool failures use `"TOOL_ERROR"`.
For numeric bounds/type failures, `error.details` includes `tool`, `parameter`,
`received`, `expected_type`, `minimum`, `maximum`, and a correction `hint`.
For example, `get_call_graph` with `limit: 501` reports the valid range 1–500.
A rejected query leaves the gateway available for subsequent requests.

## Large-APK review queries

`find_string_references` automatically switches to a complete streaming DEX scan
when its literal-owner index exceeds the memory budget. The service remembers
this mode for the project instead of rebuilding the failing index on every query.
`search_mode: "streaming"` bypasses index construction explicitly. Streaming
retains only a bounded response page, reports `scan_complete: true`,
`index_complete: false`, exact `total`, `source_hash`, and `next_offset`. A
completed scan covers all loaded classes matching `package_prefix`; an exhausted
page is distinct from a completed scan. Continue with the same search mode,
query, project and filters. Cancellation or malformed DEX produces an error,
never a successful partial negative result. No Java decompilation is involved.

For API/class references, use the existing identifier index rather than source
pagination:

```json
{"instance_id":"INSTANCE","project_id":"PROJECT","mode":"identifiers","query":"ServerDrivenActionService","symbol_kind":"class","occurrence":"reference","package_prefix":"com.mercadolibre.android.sc_feed","limit":500}
```

Pass that object to `search_code`. Source-mode `limit` counts matching
occurrences by default (`pagination: "hits"`, 100, maximum 500);
`pagination: "classes"` instead counts classes to scan (25, maximum 500).

`find_annotation_usages` accepts `annotation_type` as an FQCN or DEX descriptor,
`element: "all"|"class"|"field"|"method"|"parameter"`, `package_prefix`, and
`match_mode`:

- `exact_descriptor` (default) matches the complete descriptor, for example
  `retrofit2.http.GET` or `Lretrofit2/http/GET;`.
- `simple_name` matches the class name after the last package separator, so
  `GET` finds `retrofit2.http.GET` and a relocated `ff.a.GET` alike. Qualified
  spellings reduce to their simple name. Nested names keep their `$` segment.
- `prefix` matches a literal FQCN or package prefix on the internal name, so
  `retrofit2.http` finds every Retrofit HTTP annotation and `retrofit2.http.`
  stops at the package boundary.

Results include owner IDs, zero-based parameter indices excluding the receiver,
DEX entry, visibility (0 build / 1 runtime / 2 system), the item's actual
`annotation_type` descriptor, and typed decoded values. It searches explicit
declarations, including obfuscated annotation names. It does not infer inherited
annotations or fill in annotation defaults. Pages count matching annotations;
follow `next_offset`. Oversized individual annotation values fail explicitly
instead of being silently truncated.

The response includes the normalized `annotation_type` pattern, the effective
`match_mode`, `matched_types` (distinct matched descriptors, bounded at 200 with
`matched_types_complete`), and `requested_type_present`. Type presence applies
the same match mode to DEX type tables of all loaded classes before package or
element filters; it does not require an annotation class definition. An absent
type returns a structured `warnings` entry with code `ANNOTATION_TYPE_ABSENT`.
Obfuscation, removal, or an incorrect name can explain absence. A present type
with zero filtered usages returns an empty warnings array. `complete: true`
describes the scan for the selected match mode within the supplied filters, not
coverage of semantic equivalents under obfuscation. Semantic aliases are not
inferred here: an obfuscated annotation class renamed to `a.b` is found by its
actual name, by a prefix covering its package, or through `get_class_disassembly`
annotation directives on a known service. For Retrofit specifically,
`find_network_stacks` recovers renamed annotation roles from the bundled parser's
control flow and reports them under `retrofit_recovered_roles`.

`get_method_source` also accepts `class_name` plus `method_name` and optional
`descriptor` (for example `(Ljava/lang/String;)V`). `find_field_references`
accepts `class_name` plus `field_name` and an optional field descriptor. Unique
matches resolve to canonical IDs; ambiguous names return candidate IDs. Field
lookup preserves subclass shadowing. Use the original DEX names. Supply either
a canonical member ID or the separate class/member selector, not both.

`export_source` writes full source and coverage metadata directly on the RDX
host. `out_path` must be an absolute path to a **new directory**. Its parent
must exist by default. Set `create_parents: true` to create missing parents
after the selected source resolves and renders. The export directory contains
`source.txt` and `coverage.json`, and the tool returns their absolute
paths, hashes and source size without the source text. Existing paths are never
overwritten. Source may contain Java or explicitly labelled DEX fallback.
Select `class_name` (alias `class_id`), an exact `method_id`, or `class_name`
plus `method_name` and optional `descriptor`. Method exports accept
`format: "auto"|"dex"`. The response and sidecar include the original
`descriptor` and `runtime_binary_name` under `identity`. The sidecar also
records project/instance and APK identity, the source hash and reconstruction coverage.
A failed write reports the incomplete export directory so it can be inspected.

`get_resource_value` accepts exactly one of `resource_id` (decimal or `0x` hex
string) and `resource_name` (`[package:]type/name`). `search_resources(query)`
searches names and decoded values by case-sensitive substring. Both page resource
variants and accept `config` as an exact stored configuration label. Scalar aliases
include effective configurations inherited from their targets. Scalars
include reference resolution status; other resource kinds expose decoded ARSC
text and reference/file metadata. Configuration selection does not simulate
Android's device best-match algorithm. `get_strings` remains the convenient
string-only query.

For APK-wide callers, use `get_call_graph` with `direction: "callers"`,
`projection: "call_sites"`, and `direct_only: true`. Set `include_const_args: true`
to attach constant-argument evidence to the returned page. Analysis follows
constant loads/moves and CFG joins; conflicting predecessors, exception entry
state, arithmetic, wide values, fields and call results remain unresolved.
Arguments exclude the receiver and retain their parameter descriptor and source
register. Literal size/work budgets are reported explicitly. A preceding nearby
string is never assumed to be an argument without register-flow evidence.

To exhaust the callers that pass one specific value, add `argument_index` (zero-based,
receiver excluded) and `argument_literal` (exact string, or a signed 32-bit integer)
to the same query. This implies the constant-argument analysis and partitions the
returned page: `call_sites` keeps only invokes whose dataflow proves the literal at
that position (each retains `constant_arguments` as the proof), `excluded_call_sites`
lists invokes that provably carry a different constant, kind or parameter count,
and `unresolved_call_sites` lists invokes the analysis could neither prove nor
refute (merged registers, exception entries, arithmetic, fields, parameters, call
results) with the reason and the source register. `argument_filter` reports the
counts for the page so the negative coverage stays bounded: every site on the page
is in exactly one of the three lists. The filter is applied per page; `matching_total`,
`offset` and `next_offset` keep their unfiltered meaning, so follow `next_offset`
until it is null before claiming the writer has been exhausted. The parameters are
accepted only with `projection: "call_sites"` and are not available on
`get_call_graph_batch`.

### Reviewer discovery and XML queries

All queries below require `instance_id` and `project_id`. New scans support cancellation and stable occurrence pagination (`offset`, `limit <= 500`), bounded response pages, and explicit error coverage. `complete` describes the documented scan, never application security coverage.

- `get_all_classes` and `search_classes_by_keyword` accept `case_sensitive:false`. Returned IDs preserve case; an empty case-sensitive search includes up to 20 case-insensitive near matches. Resolution never silently substitutes a case variant. Missing-class errors describe absence from the loaded DEX set, without asserting runtime loading. `package_prefix` accepts one prefix, an array of prefixes, or `obfuscated-root`; near-match `suggestions` ignore it and say so in `suggestions_scope`.
- Validation errors can include `accepted_parameters` with the tool input schema and selector alternatives. `get_class_source` and `export_source` show short selection hints in text and provide the schema in structured error details. `get_call_graph_batch` wraps a single `method_id` alias into `method_ids`.
- `find_type_references(class_name, package_prefix?)` pages exact original DEX type references. Use FQCN or a DEX descriptor. It includes class literals, casts, type checks, allocations, inheritance, field/parameter/return declaration types, and explicit class/field/method/parameter annotation types with decoded values. Annotation hits follow identifier hits; the combined source hash covers both. Array component matches preserve the actual array operand. Annotation defaults and nested value types are outside this projection.

For `Widget.class` or `const-class v0, Lsample/Widget;`, use
`find_type_references(class_name="Lsample/Widget;")`. Inspect full-projection
instruction rows for `opcode_value: 28` (`0x1c`) to identify `const-class`.
`search_code` and `start_source_search` still run the selected search and add
`class_literal_search_hint` for recognizable literal queries. Its optional
class selector is a candidate from the query text. Supply the intended class
when the query only names the opcode. A single literal `package_prefix`
carries over to the suggested query. Other scoped forms include guidance for
choosing explicit prefixes.

- `search_kotlin_metadata(query, case_sensitive?, package_prefix?)` searches `kotlin.Metadata.d2`, returning owning DEX class, table index and matched string. These are discovery evidence, **not verified original-name aliases**: a d2 entry may describe a referenced type or member. Canonical lookup continues to use DEX identities.

`find_type_references(projection="compact")` keeps the occurrence ordering and
`next_offset` paging of the default full projection. It reuses the existing
identifier cache where available and the same streaming fallback for scoped or
oversized queries. Each row carries its
target, class and applicable method or field ID, reference kind, DEX entry,
and instruction offset or parameter index where applicable. Annotation rows
keep their annotated element and type. Use the full projection for raw
instruction evidence and decoded annotation values. A component-type query
includes matching single- and multidimensional array operands and preserves
the original array identity. An exact array descriptor selects that array.

Add `group_by="owner_and_kind"` to the compact projection to page groups.
`total`, `offset` and `next_offset` count groups, while `occurrence_total`
counts all matched sites and each group has an exact `occurrence_count`.
Parameter-type declarations group by method. Parameter annotations retain
their separate parameter owners. Each group page runs a bounded scan of DEX
declarations and instructions in the requested package scope, followed by
annotation owners. The scan counts all matching sites within that scope.
`first_site` is a representative DEX location. To enumerate every site, query
the full projection with
`package_prefix` set to the group's `owner.class_id` and follow occurrence pages.

`export_package_source(out_path, package_prefix)` starts a background job by
default and returns `job_id` immediately. Poll `get_export_status(job_id)` and
use `cancel_export(job_id)` for cooperative cancellation. Both tools require the
same instance/project IDs. One export runs per project; at most eight recent job
statuses are retained. Source rendering shares the parsed project and runs off
the interactive engine mutex. Closing the hosting GUI/headless service cancels
its jobs. A one-shot headless connector must stay alive for the export.

`package_prefix` accepts one dotted package or class prefix, or an array of
1–64 prefixes. The normalized list must fit in 16 KiB of JSON. A class
matching overlapping prefixes is exported once in
deterministic class order. An empty string selects every loaded class. Files
retain collision-safe numeric names (`class-00000000.txt`, etc.).
`manifest.jsonl` maps class IDs, exact descriptors and runtime binary names
to absolute paths, source hashes and reconstruction coverage.

An unmatched `package_prefix` returns `NO_CLASSES` before creating output.
`error.details` includes up to eight loaded DEX package candidates ranked by
direct class count, and up to eight packages derived from manifest component
names and alias targets. Each candidate's `matching_classes` counts the loaded
classes its prefix would select, including subpackages. The manifest application
ID can differ from the DEX class packages. Choose a candidate prefix explicitly
to retry with that scope.

`export-status.json` is an atomically replaced checkpoint with job identity,
`status`, `next_class`, `exported`, `failed`, `total`, and any terminal error.
`completion.json` records termination, including cancellation or incomplete
output: check `status` and `complete`, not just file existence. After a crash,
a persisted `running` state without a live job denotes interrupted work.

Continue with the same `out_path` and normalized `package_prefix`, setting
`resume:true`. Trailing dots, duplicate prefixes and list order are normalized.
Resume requires the same normalized prefix set, exact APK hash, renderer
executable hash and class selection. It verifies committed source hashes before
continuing. File locking excludes
concurrent writers. An uncommitted manifest tail is discarded; a source file
published just before interruption is reused only if re-rendering matches its
hash. Existing source files are never overwritten. Previously recorded class
failures remain explicit and are not automatically retried. Completed exports
reject resume. Job IDs belong to a project session; after reopening, resume by
path to obtain a new job ID. Pre-checkpoint exports from older versions cannot
be resumed by this mechanism.

`background:false` waits on the same per-project worker and remains subject
to request timeouts. Cancelling the waiting request cancels that export.

For standalone use, `rdx --export-source INPUT OUTPUT_DIRECTORY` uses the same
exporter without a GUI or MCP connection. It prints progress/errors to stderr,
returns terminal JSON on stdout, and supports `--package-prefix` and `--resume`.

`search_resource_xml(query, resource_prefix?, case_sensitive?)` searches decoded XML lines, including binary XML and resource files whose archive names were obfuscated. Stripped application attribute names are recovered by exact resource-map IDs against ARSC; names removed from the table retain explicit resource-ID identities. A request-local ZIP reader reuses the central directory without caching decompressed documents. Results carry archive path, decoded line number, source hash and stored configurations. Each line is one occurrence; previews longer than 4096 characters are explicitly truncated. Fetch the resource for full text. Failed XML files are counted and listed separately (first 50 diagnostics).

`list_nav_deeplinks(resource_prefix?)` returns deep-link declarations and graph-include edges. Each deep link includes its graph, nested graph IDs, destination tag/ID/class, URI/action/MIME attributes and destination arguments. Resource-backed scalar attributes carry raw spelling, default resolution and per-configuration overrides. Includes list referenced graph files; graphs are inventoried once, preserving cycles instead of recursively duplicating destinations. Runtime argument substitution, device best-match resource selection and verified-app-link state are outside this inventory.

When APK optimization replaces application attribute names with decimal resource IDs, decoded XML preserves them as `app:resource_0xID`. Navigation records expose these exact IDs and scalar values in `unresolved_attributes`; semantic names such as `uri` are not guessed. `attribute_semantics_complete` and `unresolved_attribute_count` distinguish decoded coverage from semantic recovery. Unqualified layout tags such as `WebView` are reported as possible platform-prefix inflation matches, with the original tag preserved.

`find_layout_references(class_name, resource_prefix?)` locates fully qualified custom view tags, `<view class=...>` and fragment class declarations. These are **possible inflation sites**, explicitly distinct from the `new-instance` instructions returned by `find_instantiations`. ARSC file identity covers obfuscated layout paths. Resource-backed class names expose default resolution; dynamic layout factories and alternate class-name configurations require further review.

### Interface caller expansion

`get_hook_targets(method_id, projection="targets")` expands an exact virtual
interface or class method to deduplicated declaring DEX methods for possible
loaded receivers. `projection="receivers"` pages each receiver and its
resolved declaration or unresolved status. Target rows cap receiver previews
and flag bridges. Use the receiver projection to enumerate all retained pairs.
The scan stops at 4,096 matched receivers or its bounded lookup budget. Narrow
`package_prefix` when coverage is truncated. Missing ancestry and unresolved
interface defaults remain explicit. Runtime receiver identity requires
observation.

`get_guard_summary` proves supported small String/boolean DEX helpers. Pass
`method_id` for the full conditional rules, or `caller_method_id` and the
exact `call_site_offset` for a static invoke. Results preserve the platform
comparison operation, operand direction, null returns and exceptions, original
method IDs, DEX code-unit offsets, and evidence SHA-256 hashes. Caller literals
specialize possible cases. Packaged resource evidence follows a proved
`Context.getString` resource ID and reports an identical table value across
decoded configurations when available. Runtime resources remain conditional.
Unsupported effects, cycles, and ambiguous values produce unresolved results.
The proof applies to comparison behavior inside the helper body. Entry,
linkage, class initialization and runtime inputs require separate evidence.
`get_hook_targets` and `get_guard_summary` accept `method_signature` and
`signature` as aliases for `method_id`.

`find_network_stacks(projection="hook_maps")` pages a project-local inventory
built on demand. It combines named OkHttp declaration proof and structural
candidates. `package_prefix` filters map declaration owners. A prefix for
application code can exclude the OkHttp library map even when the application
calls it. Coverage counts excluded maps. Omit the prefix to page all available
maps, or use `projection="all"` or `"services"` for usage and service evidence.
Proposed roles use exact original IDs with bounded DEX provenance, and
ambiguity remains explicit. Use `include_observer:true` to request a
local static template when an installation declaration and capture roles are
proven. Its event fields include origin components, allowlisted HTTP methods and
header names, and credential-presence booleans for the template's named set.
Header events include the allowlist scope, omitted-name count, and completeness.
A credential can be reported absent only after every proved header slot was
read successfully. Unresolved capture roles are omitted. Generating the template
leaves the target untouched.

Use `get_call_graph(method_id, direction="callers", projection="call_sites", depth=1, dispatch_through_interfaces=true)` to include `invoke-interface` and `invoke-virtual` sites whose raw target names the root member on any interface the root class implements, directly or through superinterfaces and superclasses, including interfaces introduced by a subclass that inherits the implementation. A subclass override stops that branch. The original `callee_method_id`, `raw_callee_method_id`, opcode and offset remain unchanged. Rows have `relationship="exact_declared_call"` or `"possible_interface_dispatch"`; inferred rows add `possible_implementation_method_id`. `exact_matching_total` and `possible_dispatch_total` keep the counts separate. A runtime receiver may select another implementation. Direct caller queries support this option in `call_sites` and `compact`, including batch queries. Transitive expansion of the same inference, for every traversed method, is the `semantic_edges` option below.

Superclass dispatch uses `dispatch_through_superclasses=true` with the same
direct caller projection. It includes `invoke-virtual` sites whose raw target
names the root member on a superclass of the root class (declaring or not,
abstract or concrete, loaded or framework) and labels them
`possible_virtual_dispatch`. Superclasses count only while the root method
overrides their declarations under the runtime's rules. The first loaded
superclass declaration the root does not override is named in
`dispatch_superclass_stop`; neither it nor the non-declaring superclasses below
it are inferred, because an invoke on any of them resolves to that declaration.
A final declaration, or a package-private one in another package, also
excludes every superclass above it, since it holds their vtable slot; a private
or static declaration is a direct method, so superclasses above it stay
possible. Overriding is transitive, so a same-package intermediate override
carries a cross-package subclass through. Unloaded superclasses and interfaces
anywhere in the ancestry remain possible targets. `invoke-super`, static and
direct calls, and sites on sibling or unrelated receiver types are never
inferred. Both options can be
combined. `dispatch_expansion` reports `applied`, `not_requested` or a
`skipped_*` reason. An inherited root expands through its declaring method.
Calls resolving directly to that declaration stay exact. Constructors, static
or private methods, abstract declarations and interface roots skip expansion.

### Semantic edges

Caller graphs stop where the application hands control to a framework: a
listener is registered and later invoked through an interface, or a lambda
object is created and later run. `get_call_graph(method_id, direction="callers",
semantic_edges=true)`, and the same option on `get_call_graph_batch`, adds
labelled inferred edges for every traversed method, in all projections and at
any depth, and traverses their sources too. Three producers exist.
`lambda_creation` links an allocation to a recognized callback entry
signature. RDX checks Runnable, Callable, Kotlin functions, continuations,
Flow collectors and matching abstract contracts on generated or anonymous
classes. A class name by itself is insufficient. `callback_class_marker`
identifies the carrier. Execution remains an inference.
`possible_interface_dispatch` and `possible_virtual_dispatch` are the dispatch
expansion above applied to each traversed method. In `call_sites`, declared calls keep
`relationship="exact_declared_call"`; inferred rows have
`relationship="semantic_edge"`, a `kind`, `semantic_target_method_id` (the
traversed method the edge leads to) and `confidence` (`exact_allocation` for an
allocation whose callback relationship is inferred, `possible` for dispatch).
Allocation rows carry `instruction`, `opcode_value`, `instruction_words`,
`allocated_class_id` and a null `callee_method_id`; their `call_site_offset` is
the `new-instance` offset. `semantic_edge_total` and `semantic_edge_kinds` are
counted apart from `exact_matching_total`; graph edges add `semantic_edges`
beside `call_sites`, so an edge supported only by inference shows
`call_sites=0`. The `semantic_edges` object in every response states `enabled`,
`complete`, `methods_expanded`, `budget_skips`, `method_budget` and
`skipped_samples`. With `semantic_edges=true`, both graph tools accept
`semantic_method_limit` (1–5,000, default 2,048 per root). If
`retry_with_semantic_method_limit` is present and non-null, rerun with
that value and start pagination from zero because new edges can change
the result order. Check `scan_complete` separately for decoding failures. Not covered, and left absent rather than
guessed: invoke-custom lambdas, named listener classes without those markers,
reflection, LiveData, Flow or RxJava value delivery, dependency-injection
factories, and Intent, Handler or executor delivery. `semantic_edges` requires
`direction="callers"` and conflicts with `dispatch_through_*`, which it
subsumes. The GUI offers **Lambda creators** and **Possible dispatch** independently.
It draws callback links dashed and possible dispatch links dotted. Source locations, forwarders and constant arguments mark allocation
rows `not_applicable`.

### Asset contents

`get_all_resource_file_names(query="assets/")` lists asset paths.
`get_resource_file(resource_path="assets/json/android_v10.json")` reads UTF-8
text, including JSON. XML retains decoded XML output. Binary content returns an
explicit `BINARY_RESOURCE` error.

`search_resources(scope="assets", query="path-configuration", asset_prefix="assets/json/", case_sensitive=false)`
searches text content and paths, returning one record per matching file with
line-numbered previews and a content hash. Follow `next_offset` for stable pages.
The scan reads one file at a time with an 8 MiB per-file ceiling. Coverage reports
scanned and skipped files; `complete=false` identifies binary, oversized or
unreadable entries. Previews have their own truncation markers; use
`get_resource_file` or export for full content. The default resource-table scope
is unchanged and assets have no ARSC configuration selector.

Use `queries` with `scope="assets"` to search up to 16 literals together, for
example `search_resources(scope="assets", queries=["base_url", "region"])`.
The `query` argument remains the single-literal form. Batches allow 4096 UTF-8
bytes per literal and 16 KiB across the list. Each selected asset is read and
scanned once per request. `groups` follows input order and repeats entries for
duplicate inputs. Each `groups[].total` counts files matching that query across
the whole scope. Paths and contents together can produce one row per file per
query. The top-level `offset`, `limit`, `total`, and `next_offset` count those
matching pairs in archive-path order, then by input query index. Repeat the
same query list and filters with `offset=next_offset` to continue. Group items
contain the current page only and can be empty even when their full-scope
total is positive. All groups share one coverage report and diagnostics ID.
The 1 MiB page byte budget applies to matching rows. With
`include_skipped_details=true`, batch diagnostics include up to 100 reasons
within a separate 128 KiB budget and report truncation when either bound is hit.

### WebView chooser-flow candidates

`find_webview_chooser_flows(package_prefix?)` locates `onShowFileChooser` callback storage and normal-control-flow activity-result URI propagation to `ValueCallback.onReceiveValue`. Models include Intent data, ClipData items, FileChooserParams.parseResult, explicit ActivityResultCallback signatures, casts, moves, local URI arrays, and direct callback fields shared across methods, including verified straight-line getter/setter accessors. Intent action/URI literals and chooser launch calls are retained as evidence. Results retain DEX offsets, sources, sinks, callback-field associations and validation-related calls. Provider declarations are returned as authority candidates for review; actual UID ownership and access must be checked at runtime.

The rule emits candidates and unresolved flows, never a vulnerability verdict. Field aliasing/object identity, helper-method transfer, heap containers, exceptional paths, path feasibility, and validation dominance/adequacy remain explicit analysis boundaries. External results can refer to private `file://` paths or target-owned content authorities even without a FileProvider producer call. Runtime proof must establish accepted URI, actual read and delivery to the web origin. A reported validation call alone does not establish that a candidate is safe.

## Networking usage and relocated member maps

The desktop GUI exposes **Annotation Search** and **Retrofit Services** as native
bundled plugins under **Plugins**. They use the existing parsed-project queries,
without opening another APK or requiring Python. Expand an entry for its options
and examples, then run it. Results retain compact tables, decoded evidence,
coverage/warnings and method/class owner navigation. Next/Previous fetch native
query pages without collecting a whole inventory into one retained result.
The direct `find_annotation_usages` and `find_network_stacks(projection="services")`
MCP APIs remain available with their existing semantics.

`find_network_stacks` returns three kinds of static evidence:

- `kind:"api_usage"`: exact named OkHttp/Retrofit declarations and invoke sites.
  Detectors cover loaded hierarchy paths to `okhttp3.Interceptor` or
  `okhttp3.Authenticator`, selected builder/configuration signatures, exact typed
  builder-field writes (including optimized setters), and known
  Retrofit method/parameter annotation descriptors. Definitions of external
  library classes are not required for an exact referenced descriptor to match.
- `kind:"structural_stack"`: the existing OkHttp-compatible request/response/URL/
  headers/chain/interceptor profile, independent of package/member renaming.
  These records carry `hook_map` and unresolved-role information.
- `kind:"retrofit_service_method"`: a service-method row with HTTP verb,
  explicit path or dynamic URL flag, header/query parameter names and indices,
  original annotation descriptors and decoded explicit values. Renamed roles
  carry parser branch and state-field evidence. Unknown roles remain explicit.

```json
{"instance_id":"INSTANCE","project_id":"PROJECT","package_prefix":"com.example","limit":25}
```

Use `"projection":"services"` to page only Retrofit service-method rows. This
projection skips the OkHttp structural pass; `offset`, `next_offset`, and `total`
count service rows. Creation sites include a base URL candidate only when a
literal is tracked through the same local builder and build result. The library
setter/build semantics are labelled conditional on their recovered fingerprint.
Dynamic values, branched callers, fields, and unsupported flows stay unresolved.

The package prefix selects evidence owners at package boundaries; dependencies
may be anywhere in the loaded DEX set. Obfuscated builds commonly declare Retrofit
service interfaces, and SDK endpoints such as upload or fallback services, in
renamed top-level packages (`ff.g`, `a.b.c`) rather than under the application
ID, so a prefix matching the application ID can exclude every service. When
`package_prefix` is set, both projections count Retrofit-annotated classes
outside the prefix (exact `retrofit2.http` descriptors and recovered renamed
annotation classes alike) and, if any exist, add a `warnings` entry with code
`RETROFIT_SERVICES_OUTSIDE_PREFIX` carrying `classes`, `methods`, up to ten
`examples` and `count_complete`. The raw count is in
`coverage.detector_coverage[0].retrofit_annotations_outside_prefix` for the
combined inventory and in `coverage.retrofit_annotations_outside_prefix` for
`projection: "services"`. Repeat the query without `package_prefix`, or with the
example packages, to include them. Retrofit detection keys on annotation
descriptors and recovered roles, never on interface names, so renamed service
interfaces are found either way. Named API evidence is ordered before
structural maps. `offset`/`next_offset` page the combined evidence list (default
25, maximum 100). Counts represent evidence records, not unique runtime clients
or stacks. The same class may have multiple distinct records.

Invoke records include the exact caller/callee IDs, DEX entry, DEX-local method
index, code-unit offset and a configuration role. Supported roles include client
construction, application/network interceptor registration, authenticators,
certificate-pinner configuration, hostname verifiers, TLS socket factories and
Retrofit client construction. Instruction payload data is excluded. These are
configuration observations; `client_identity`, `execution_order` and
`effective_pinning` remain `not_analyzed`. Field-write evidence carries the exact
field ID, DEX-local field index, opcode and code-unit offset. Field reads alone
are not treated as configuration writes.

Retrofit evidence includes the annotated method and, where applicable, the
zero-based parameter index excluding the receiver. `@Url` and `@HeaderMap`
identify argument-supplied URL/header-map values. `external_control` remains
`not_analyzed`: the argument may be constant, validated or externally influenced.
The service projection returns explicit annotation values; parameter names are
metadata, not runtime credential values.

`coverage.scan_complete`/`complete` describe whether the configured detector
scans finished within their budgets. `detector_coverage` describes the known-API
and structural passes, including detectors run, selected/visited classes,
errors and work limits. `total` is null if either pass is incomplete. Pagination
retrieves observed evidence; it does not resume an unfinished detector pass. An empty
result explicitly states that unsupported/renamed libraries, reflection,
unavailable hierarchy definitions and unmodeled layouts may still provide
networking. Scan completion is not exhaustive networking-library identification.

Structural maps retain their original evidence requirements and redaction
policy. Header name/value ordering is inferred from the structural profile;
recognized accessor bytecode additionally provides an indexing proof. Static
maps require runtime validation before instrumentation. No hooks are installed
and no runtime values are collected; `runtime_verified` remains false.

### Recovery and reviewer query diagnostics

`list_instances` reports `reachability`, `owner_pid`, `registered_at_unix_ms`
and the timestamp of this successful health check as `last_seen_unix_ms`.
Detailed diagnostics include the check timestamp, error and `open_apk`
recovery arguments for unreachable records. Set `diagnostics="all"` to see
these details with a filter. A failed current check leaves the last-seen
timestamp unknown. A complete single-batch discovery with an absolute
`apk_path` or exact `apk_sha256` can return one healthy match. Use
`resolve_instance` for an exact package/hash match across batches. Pass
the returned instance and project IDs explicitly.

For a closed MCP transport, reconnect the client's RDX connector using the
configured absolute executable path and `mcp` argument. Then:

1. Call `list_instances` with the intended absolute APK path.
2. If no healthy project exists, call `open_apk` with that path, a new
   `request_key`, and `headless: true`.
3. Poll `get_instance_info(instance_id)` until `state: "Running"`, then pass
   its `project_id` with the instance ID on project queries.

Headless mode hosts the project for the lifetime of that MCP gateway connection;
closing the connector cancels the service and removes its registration. Use a
persistent MCP connector: a one-shot `rdx call` exits and closes its headless
service immediately. GUI mode
remains the default. A request key identifies both canonical path and launch
mode, so retries cannot accidentally launch the other mode. A new connector
requires a new headless open. This recovery does not terminate another GUI.

`find_field_references` also accepts `field`, including
`Lsample/Owner;->name:Ljava/lang/String;`, as an alternative to `field_id`.
Conflicting selector forms are rejected with accepted-parameter details.
`get_lambda_branch` reports nearby constructor instruction offsets on an invalid
call site, in 16-bit DEX code units. Choose an exact listed site; a switch-case
query uses `resolve_switch_case_callers`. Source lines and byte offsets are
not interchangeable with instruction offsets.

Source-mode `search_code` includes a page-local `page_status.complete`,
`completion_scope: "page"` and continuation guidance. Follow every cursor through
exhaustion with the same pinned IDs and filters, accumulating coverage errors
and truncation from every page. A zero-hit partial page remains incomplete, and
a clean final page preserves earlier coverage failures in the agent's final
assessment. Identifier-shaped queries also carry a `hint` for a separate
`mode: "identifiers"` search. Identifier filters require that mode. `format: "dex"` returns RDX's labeled DEX listing;
it is not advertised as assemblable Smali.

`list_nav_deeplinks` includes `hotwire_annotation` records for exact
`HotwireDestinationDeepLink.uri` class annotations. Bounded class-array analysis
adds construction method, call offset, argument word and zero-based array index.
The library's ordinal route-string loop is verified separately when supported;
conditional route strings are labeled with their registration-order assumption.
Array evidence alone establishes neither runtime registration nor numeric Android
destination IDs. `hotwire_coverage` records analysis failures and unsupported
flow boundaries. A `resource_prefix` selects only XML resources; a package prefix
selects destination classes.

Set `include_compose:true` on `list_nav_deeplinks` to append
`compose_registration` rows after XML and Hotwire records. The inventory
matches supported typed destination construction, build and graph insertion
in original DEX. When proven, rows retain route classes, serializer-derived
destination IDs, argument fields, target components and extras forwarding.
An unresolved field has its own status or coverage count. `package_prefix`
scopes the Compose registration methods. A nonempty `resource_prefix`
selects XML paths and reports the excluded Compose scope explicitly.
`compose_coverage` describes supported-pattern coverage, with failures,
work limits and unavailable models reported separately. Singleton serializer
binding uses a Kotlin Lazy initializer model. Activity extras evidence records
the Bundle copy and launch of the same Intent, with argument values at launch
left unresolved. Static registration evidence leaves external reachability to
a separate analysis.

Config consumers additionally recognize literal map-key reads, split signatures,
local list accumulation/iteration and URI host extraction. Map reads have no
implied default. Operations distinguish modeled possible flow at joins from
unanimous register provenance, and retain explicit conditional-use offsets.
Signature-based Kotlin library models are labeled. Arbitrary mutable-container
calls invalidate the tracked collection. Remote settings values and runtime
branch feasibility remain outside this static evidence.

Config `caller_context` adds up to 64 exact invoke sites over two caller levels,
including an immediate `result_use` (`conditional`, `returned`, or `other_use`)
when straight-line register use proves it. This makes the enclosing method's
caller chain inspectable while keeping value provenance separate from call
reachability. Follow its `next_offset` with `get_call_graph` using the same root,
`direction: "callers"`, `projection: "call_sites"`, and `depth: 2`. The query runs
as a cancellable background MCP request; health checks remain available.

### Reviewer query reliability

Method-addressed tools with a singular `method_id` also accept
`method_signature` or `signature`; `get_call_graph_batch` accepts one
`method_id`, `method_signature`, or `signature` for `method_ids`. Reviewer
query parameters accept the aliases listed under "Parameter aliases" at the top
of this document (`value` for `query`, `type_name` for `class_name`, `value`
for `values`, `query` for `key`, `keyword` for `query`). Matching values are
accepted; conflicting values fail explicitly with
`CONFLICTING_METHOD_SELECTORS` or `CONFLICTING_ARGUMENTS`. Constructor
`caller_method_id` remains a distinct selector.

Instance selection lists reachable running `candidates` independently of result
pagination. `matching_candidate_discovery_incomplete` means a matching pair can
be explicitly pinned, while global uniqueness is not yet established.
`exact_match_unique` is null until uniqueness is known, false for multiple
candidates, and true only after all registrations were checked from offset zero.
Multiple instances may open the same APK path/hash. Registration continuation
pages are not accumulated into an implicit selection.

`get_manifest_components` accepts `exported_state:"true"|"false"|"unresolved"`,
or `exported_only:true`, filtering effective exported state before projection and pagination. Existing
class/type/route filters compose with it. `max_bytes` bounds the serialized
items array (default 32768, maximum 1048576; response metadata is additional).
Follow `next_offset` even when fewer than `limit` records are returned. A single
oversized record gives `MANIFEST_RECORD_TOO_LARGE` with advice to use compact
projection, field selection or a larger budget. Records are never silently cut.

Call-site projections always include `caller_reconstruction` and a reminder that
an invoke does not establish absence of caller guards. Without source enrichment,
the status is `not_attempted`. `include_source_locations:true` supplies bounded
reconstruction status, reasons and source/DEX locations as already documented.
This feedback adds no source rendering to default call-graph queries.


### Bounded reviewer output

`get_call_graph` and `get_call_graph_batch` accept `max_output_bytes` (default
65,536; range 16,384–1,048,576 for a single query, minimum 32,768 for a batch), measured over serialized result data before the
MCP text/structured wrapper. Call-site responses are bounded after optional
constant/source enrichment and filtering. `result_offset` is the absolute record
position; `next_offset` resumes at the first record withheld by the byte budget.
Filtered matched, excluded and unresolved arrays share that position sequence.
A single record larger than the requested budget fails explicitly with guidance.

Graph output remains a bounded node/edge overview. If clipped by size or graph
limits, `continuation` supplies a complete call-site query starting at offset 0;
follow that query's `next_offset` to enumerate relationships. This is a switch
to call-site projection, not pagination of graph node IDs. Batch results retain
both `next_method_offset` and each query's individual continuation.

Asset searches return skipped counts and `diagnostics_id` by default. The ID
hashes the ordered skipped-path/reason records; identical diagnostics share an
ID across queries. Set `include_skipped_details=true` with `scope="assets"` to
include up to 100 details. Withheld details are null, not an empty assertion of
no skipped files. The existing `complete=false` boundary remains unchanged.

DEX method headers identify physical input aliases (`p0=vN`, etc.). These names
include the receiver and both words of wide parameters; registers may be reused
later in the method. `get_method_source(include_dex_summary=true)` also reports
parameter roles and up to 32 Bundle/BaseBundle `getString`/`getBoolean` reads.
Keys require agreement across the supported constant-flow analysis; result
registers identify the immediate `move-result`, not subsequent taint flow.
Unsupported or over-budget proofs remain explicit. This optional summary does
not trigger Java reconstruction beyond the requested source format.

### Call-graph root resolution

Complete signatures on loaded owners are checked against declarations and known
superclass aliases. Missing signatures return `SYMBOL_NOT_FOUND` with bounded
same-name candidates in both `get_call_graph` and per-query batch errors;
`failed_queries` counts those errors. Declared methods remain valid with zero
callers, including abstract methods and declarations without code.

`root_resolution` distinguishes `declared`, `inherited_declaration`,
`external_reference`, `inherited_external_reference`, `unresolved_inherited_reference`
and `unresolved_external`.
Reference statuses establish an exact DEX method reference while the external
implementation may be unavailable. A reference naming a loaded subclass whose
ancestor is external remains `unresolved_inherited_reference` when no declaration
or matching reference on the external ancestor is available. Unknown external signatures remain queryable
with `root_resolution_complete: false` and an explicit diagnostic: zero matches
cannot establish a valid target with no callers. `scan_complete` retains its
DEX traversal meaning independently of root resolution. Batch `complete` means
all input queries were processed, including explicit errors.
