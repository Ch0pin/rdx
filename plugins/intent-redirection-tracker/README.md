# Intent redirection tracker

Protocol 2 (`project.analyze`) plugin for RDX that finds where embedded `Intent` Parcelable extras and parsed Intent URIs are fetched and traces them into `startActivity` and similar Android IPC dispatch sinks.

## What it tracks

**Embedded Intent fetch sources**
- `Intent.getParcelableExtra(String)` and Android 13+ `Intent.getParcelableExtra(String, Class)`
- `Intent.getParcelableArrayExtra(String)` and `Intent.getParcelableArrayExtra(String, Class)`
- `Intent.getParcelableArrayListExtra(String)` and `Intent.getParcelableArrayListExtra(String, Class)`
- `Bundle.getParcelable(String)` and `Bundle.getParcelable(String, Class)`
- `Bundle.getParcelableArray(String)` and `Bundle.getParcelableArray(String, Class)`
- `Bundle.getParcelableArrayList(String)` and `Bundle.getParcelableArrayList(String, Class)`
- `androidx.core.content.IntentCompat.getParcelableExtra(Intent, String, Class)`
- `androidx.core.os.BundleCompat.getParcelable(Bundle, String, Class)`

**Parsed Intent URI sources**
- `Intent.parseUri(String, int)` (including flag decoding for `URI_INTENT_SCHEME`, `URI_ANDROID_APP_SCHEME`, `URI_ALLOW_UNSAFE`)
- `Intent.getIntent(String)` and `Intent.getIntentOld(String)`
- Backward tracing of the URI string argument into Intent extras (`getStringExtra`, `Bundle.getString`), Intent data (`getDataString`, `getData`), URI query parameters (`Uri.getQueryParameter`, `getFragment`, `getPath`), `WebResourceRequest.getUrl`, `WebMessage.getData`, Clipboard, Cursor, and SharedPreferences

**IPC dispatch sinks**
- `startActivity`, `startActivities`, `startActivityForResult`, `startActivityIfNeeded`, `startNextMatchingActivity`, `startActivityAsUser`, `startActivityFromChild`, `startActivityFromFragment`, `ContextCompat.startActivity`, `ContextCompat.startActivities`
- `setResult(int, Intent)`
- `startService`, `startForegroundService`, `bindService`, `ContextCompat.startForegroundService`
- `sendBroadcast`, `sendOrderedBroadcast`, `sendStickyBroadcast`, `sendBroadcastAsUser`
- `PendingIntent.getActivity`, `getActivities`, `getService`, `getForegroundService`, `getBroadcast`
- `ActivityResultLauncher.launch(Object)` (when typed/cast to `Intent` or returned from `parseUri`)
- `TaskStackBuilder.addNextIntent`, `TaskStackBuilder.addNextIntentWithParentStack`

**Propagation & filtering**
- Source-anchored forward may-taint dataflow over DEX disassembly (`Intent.createChooser`, `new Intent(Intent)`, `Intent.putExtra`/`setFlags`/mutators, arrays via `aput-object`/`filled-new-array`, branches, and exception handlers)
- Automatically skips Parcelable fetches explicitly typed or cast to non-`Intent` classes (e.g., `Uri`, `Bitmap`) that never reach an IPC sink
- Interprocedural forward tracing up to `trace_depth` hops across:
  - Direct app helper callees receiving the fetched `Intent` as a parameter
  - Helper return values consumed by callers
  - Same-class field stores read by sibling methods
- Local sanitization hints (`setComponent`, `setClass`, `setClassName`, `setPackage`, `setSelector`, `removeFlags`, `resolveActivity`, `getCallingActivity`, `getCallingPackage`, `checkCallingPermission`) reported for manual review without suppressing findings
- **External exposure highlighting**: Queries `AndroidManifest.xml` (`get_manifest_components`) and Navigation XML deep links (`list_nav_deeplinks`) to highlight confirmed redirection flows in **red** (and sort them first) when the source/fetch component is directly exported, targeted by an exported `activity-alias`, a Navigation deep-link destination, a base class of an exported component, or reachable via callers from an exported component

## Options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `max_sites` | integer (`1..=200`) | `120` | Maximum Intent-fetch sites to inspect |
| `trace_depth` | integer (`0..=4`) | `2` | Maximum interprocedural hops to trace fetched Intents to sinks and `parseUri` inputs to callers |
| `package_prefix` | string | `""` | Optional package or class prefix filter |
| `only_confirmed_sinks` | boolean | `false` | Report only fetched Intents connected to a `startActivity` or IPC sink |

## Requirements

Python 3.9+ standard library only; no third-party Python packages required.
