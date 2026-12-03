# Annotation Search

A bundled native presenter for RDX's `find_annotation_usages` API. Open
**Plugins → Annotation Search**, provide options, and choose **Run analysis**.
No Python, JVM, or separate APK loading is required.

```json
{"annotation_type":"android.webkit.JavascriptInterface","element":"method"}
```

```json
{"annotation_type":"retrofit2.http.Url","element":"parameter"}
```

Use the actual original annotation name when it is obfuscated. `match_mode`
can be `exact_descriptor` (default), `simple_name`, or `prefix`. `element` can
be `all`, `class`, `field`, `method`, or `parameter`. Leave `package_prefix`
empty to inspect the loaded project. Absence and incomplete coverage remain
explicit in the output.

The table links to owner methods/classes and exposes decoded values, parameter
indices and original evidence. Next/Previous fetch native query pages. Agents
can use the direct native API or run plugin ID `annotation-search`; drain each
job's local result pages, then follow `next_query_arguments` in a new run.
