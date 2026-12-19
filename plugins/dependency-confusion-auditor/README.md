# Plugin & Dependency Confusion Auditor

RDX protocol-2 analysis plugin that inventories plugins and SDK dependencies inside compiled APKs across **Flutter**, **React Native**, **Cordova**, **Capacitor**, and **Android Maven/Gradle** metadata, and flags:

- **Dependency confusion (HTTP 404 on npm / pub.dev)** — unclaimed package names recovered from `cordova_plugins.js`, `capacitor.plugins.json`, Flutter `NOTICES.Z` / `AssetManifest` / `libapp.so`, or React Native `index.android.bundle` (`node_modules/...`). Highlighted in **red**.
- **Deprecated / discontinued / unmaintained (orphaned) plugins** — packages marked `deprecated` (npm), `isDiscontinued` (pub.dev), or without a release for `>= stale_years` (default 2 years), plus a built-in offline EOL catalog. Highlighted in **amber**.
- **Code-orphaned native bridges (offline)** — plugins declared in `config.xml` / `capacitor.plugins.json` whose Java class is missing from DEX, or native `FlutterPlugin` / `ReactPackage` / `CordovaPlugin` / `@CapacitorPlugin` classes compiled in DEX but never registered or unreferenced from JS. Highlighted in **amber**.
- **Active & maintained upstream packages** — verified present and maintained on npm / pub.dev / Maven Central. Highlighted in **green**.

## Options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `check_registries` | boolean | `true` | Read-only checks against `registry.npmjs.org`, `pub.dev`, and `repo1.maven.org`. Set `false` for 100% offline analysis. |
| `stale_years` | integer (`1..10`) | `2` | Years without a release before marking a package as unmaintained/orphaned. |
| `only_flagged` | boolean | `false` | Show only flagged findings (dependency confusion, deprecated, unmaintained, or code-orphaned). |
| `include_android_maven` | boolean | `false` | Include native Android libraries from `META-INF/*.version` and `META-INF/maven/*/pom.properties`. |
| `max_registry_checks` | integer (`0..300`) | `120` | Cap on upstream registry queries per run. |

## Tests

```bash
python3 -m unittest discover -s plugins/dependency-confusion-auditor/tests -v
```
