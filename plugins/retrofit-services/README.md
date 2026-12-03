# Retrofit Services

A bundled native presenter for RDX's
`find_network_stacks(projection="services")` API. Open **Plugins → Retrofit
Services** and choose **Run analysis**. Default options `{}` inspect the loaded
project; no Python, JVM, or separate APK loading is required.

An optional package filter:

```json
{"package_prefix":"com.example"}
```

Use an empty filter to include obfuscated owners outside the application's
package. Rows show HTTP verbs, declared paths or recognized dynamic URL
parameters, headers/query parameters and supported service-creation evidence.
The original annotations and coverage remain available under Technical evidence
and Scan details. Candidate destinations are not verified runtime traffic.

Next/Previous fetch native query pages. Agents can use the native API directly
or plugin ID `retrofit-services`; drain each job's local result pages, then
follow `next_query_arguments` in a new run with the same project.
