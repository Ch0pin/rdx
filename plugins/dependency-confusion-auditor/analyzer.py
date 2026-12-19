"""Cross-platform plugin & dependency-confusion auditor for RDX (protocol 2).

Covers Flutter, React Native, Expo, Cordova, Capacitor, and optional Android
Maven/Gradle metadata. Detects both:
  1. Code-orphaned plugins (missing native class, unregistered DEX plugin, or
     native bridge unreferenced from the JS bundle).
  2. Upstream-orphaned & dependency-confusion risks (404 unclaimed packages on
     npm/pub.dev, deprecated/discontinued packages, and stale unmaintained
     packages), using read-only registry queries plus a built-in offline EOL
     catalog.

Python 3.9+ standard library only.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

USER_AGENT = "rdx-dependency-confusion-auditor/1.1"
REGISTRY_TIMEOUT_SECS = 6.0

# Built-in Dart / Flutter SDK packages that never exist on pub.dev.
FLUTTER_BUILTIN_PACKAGES = {
    "flutter",
    "flutter_test",
    "flutter_driver",
    "flutter_localizations",
    "flutter_web_plugins",
    "sky_engine",
    "dart",
    "engine",
    "fuchsia_remote_debug_protocol",
    "integration_test",
    "material_color_utilities",
    "vector_math",
    "skia",
    "boringssl",
    "icu",
    "zlib",
    "libpng",
    "libjpeg_turbo",
    "libwebp",
    "freetype2",
    "harfbuzz",
    "expat",
    "angle",
    "vulkan",
    "dart_sdk",
    "impeller",
}

# Well-known Google/Android/Kotlin/JetBrains Maven group prefixes.
KNOWN_VENDOR_MAVEN_PREFIXES = (
    "androidx.",
    "android.",
    "com.android.",
    "com.google.",
    "org.jetbrains.",
    "com.facebook.",
    "io.flutter",
)

# Android Java package prefix -> canonical npm package name for popular React Native
# libraries (ordered most-specific first when matched via prefix).
RN_ANDROID_TO_NPM = [
    ("com.margelo.nitro.mmkv", "react-native-mmkv"),
    ("com.margelo.nitro", "react-native-nitro-modules"),
    ("com.horcrux.svg", "react-native-svg"),
    ("com.oblador.performance", "react-native-performance"),
    ("com.oblador.vectoricons", "react-native-vector-icons"),
    ("com.oblador.keychain", "react-native-keychain"),
    ("com.reactcommunity.rndatetimepicker", "@react-native-community/datetimepicker"),
    ("com.reactnativecommunity.netinfo", "@react-native-community/netinfo"),
    ("com.reactnativecommunity.webview", "react-native-webview"),
    ("com.reactnativecommunity.asyncstorage", "@react-native-async-storage/async-storage"),
    ("com.reactnativecommunity.clipboard", "@react-native-clipboard/clipboard"),
    ("com.reactnativecommunity.geolocation", "@react-native-community/geolocation"),
    ("com.reactnativecommunity.picker", "@react-native-picker/picker"),
    ("com.reactnativecommunity.slider", "@react-native-community/slider"),
    ("com.reactnativecommunity.blur", "@react-native-community/blur"),
    ("com.reactnative.googlecast", "react-native-google-cast"),
    ("com.reactnativelegal", "react-native-legal"),
    ("com.reactnativevolumemanager", "react-native-volume-manager"),
    ("com.reactnativeasyncstorage", "@react-native-async-storage/async-storage"),
    ("com.reactnativepagerview", "react-native-pager-view"),
    ("com.reactnativegooglesignin", "@react-native-google-signin/google-signin"),
    ("com.rnmapbox.rnmbx", "@rnmapbox/maps"),
    ("com.shopify.reactnative.skia", "@shopify/react-native-skia"),
    ("com.shopify.reactnative.flash_list", "@shopify/flash-list"),
    ("com.swmansion.gesturehandler", "react-native-gesture-handler"),
    ("com.swmansion.reanimated", "react-native-reanimated"),
    ("com.swmansion.rnscreens", "react-native-screens"),
    ("com.swmansion.worklets", "react-native-worklets"),
    ("com.th3rdwave.safeareacontext", "react-native-safe-area-context"),
    ("com.useinsider.react", "react-native-insider"),
    ("com.usercentrics.reactnative", "@usercentrics/react-native-sdk"),
    ("com.zoontek.rnedgetoedge", "react-native-edge-to-edge"),
    ("com.zoontek.rnbootsplash", "react-native-bootsplash"),
    ("com.zoontek.rnpermissions", "react-native-permissions"),
    ("com.zoontek.rnlocalize", "react-native-localize"),
    ("org.reactnative.maskedview", "@react-native-masked-view/masked-view"),
    ("com.lugg.RNCConfig", "react-native-config"),
    ("com.RNFetchBlob", "rn-fetch-blob"),
    ("com.ReactNativeBlobUtil", "react-native-blob-util"),
    ("org.devio.rn.splashscreen", "react-native-splash-screen"),
    ("com.dieam.reactnativepushnotification", "react-native-push-notification"),
    ("com.BV.LinearGradient", "react-native-linear-gradient"),
    ("com.brentvatne.react", "react-native-video"),
    ("com.brentvatne.exoplayer", "react-native-video"),
    ("com.dylanvann.fastimage", "react-native-fast-image"),
    ("com.learnium.RNDeviceInfo", "react-native-device-info"),
    ("com.mrousavy.camera", "react-native-vision-camera"),
    ("com.airbnb.android.react.maps", "react-native-maps"),
    ("com.airbnb.android.react.lottie", "lottie-react-native"),
    ("com.rnbiometrics", "react-native-biometrics"),
    ("io.sentry.react", "@sentry/react-native"),
    ("com.microsoft.codepush", "react-native-code-push"),
    ("com.onesignal.rnonesignalandroid", "react-native-onesignal"),
    ("com.braze.reactbridge", "@braze/react-native-sdk"),
    ("com.appsflyer.reactnative", "react-native-appsflyer"),
    ("com.adjust.nativemodule", "react-native-adjust"),
    ("com.amplitude.reactnative", "@amplitude/analytics-react-native"),
    ("com.stripe.reactnative", "@stripe/stripe-react-native"),
    ("com.revenuecat.purchases.react", "react-native-purchases"),
    ("com.rnfs", "react-native-fs"),
    ("com.imagepicker", "react-native-image-picker"),
    ("com.rnziparchive", "react-native-zip-archive"),
    ("com.agontuk.RNFusedLocation", "react-native-geolocation-service"),
    ("com.mkuczera.RNReactNativeHapticFeedback", "react-native-haptic-feedback"),
    ("cl.json", "react-native-share"),
    ("io.invertase.notifee", "@notifee/react-native"),
    ("io.invertase.firebase.analytics", "@react-native-firebase/analytics"),
    ("io.invertase.firebase.app", "@react-native-firebase/app"),
    ("io.invertase.firebase.common", "@react-native-firebase/app"),
    ("io.invertase.firebase.utils", "@react-native-firebase/app"),
    ("io.invertase.firebase.auth", "@react-native-firebase/auth"),
    ("io.invertase.firebase.config", "@react-native-firebase/remote-config"),
    ("io.invertase.firebase.crashlytics", "@react-native-firebase/crashlytics"),
    ("io.invertase.firebase.database", "@react-native-firebase/database"),
    ("io.invertase.firebase.dynamiclinks", "@react-native-firebase/dynamic-links"),
    ("io.invertase.firebase.firestore", "@react-native-firebase/firestore"),
    ("io.invertase.firebase.functions", "@react-native-firebase/functions"),
    ("io.invertase.firebase.messaging", "@react-native-firebase/messaging"),
    ("io.invertase.firebase.perf", "@react-native-firebase/perf"),
    ("io.invertase.firebase.storage", "@react-native-firebase/storage"),
]

# Expo Android subpackage (expo.modules.<key>) -> canonical npm package name.
EXPO_SUBPKG_TO_NPM = {
    "application": "expo-application",
    "asset": "expo-asset",
    "audio": "expo-audio",
    "av": "expo-av",
    "backgroundfetch": "expo-background-fetch",
    "backgroundtask": "expo-background-task",
    "barcodescanner": "expo-barcode-scanner",
    "battery": "expo-battery",
    "blur": "expo-blur",
    "brightness": "expo-brightness",
    "calendar": "expo-calendar",
    "camera": "expo-camera",
    "cellular": "expo-cellular",
    "clipboard": "expo-clipboard",
    "constants": "expo-constants",
    "contacts": "expo-contacts",
    "crypto": "expo-crypto",
    "device": "expo-device",
    "devlauncher": "expo-dev-launcher",
    "devmenu": "expo-dev-menu",
    "documentpicker": "expo-document-picker",
    "easclient": "expo-eas-client",
    "fetch": "expo",
    "filesystem": "expo-file-system",
    "font": "expo-font",
    "gl": "expo-gl",
    "haptics": "expo-haptics",
    "image": "expo-image",
    "imagemanipulator": "expo-image-manipulator",
    "imagepicker": "expo-image-picker",
    "intentlauncher": "expo-intent-launcher",
    "keepawake": "expo-keep-awake",
    "lineargradient": "expo-linear-gradient",
    "linking": "expo-linking",
    "localauthentication": "expo-local-authentication",
    "localization": "expo-localization",
    "location": "expo-location",
    "mailcomposer": "expo-mail-composer",
    "medialibrary": "expo-media-library",
    "navigationbar": "expo-navigation-bar",
    "network": "expo-network",
    "notifications": "expo-notifications",
    "permissions": "expo-permissions",
    "print": "expo-print",
    "router": "expo-router",
    "screencapture": "expo-screen-capture",
    "screenorientation": "expo-screen-orientation",
    "securestore": "expo-secure-store",
    "sensors": "expo-sensors",
    "sharing": "expo-sharing",
    "sms": "expo-sms",
    "speech": "expo-speech",
    "splashscreen": "expo-splash-screen",
    "sqlite": "expo-sqlite",
    "storereview": "expo-store-review",
    "systemui": "expo-system-ui",
    "taskmanager": "expo-task-manager",
    "trackingtransparency": "expo-tracking-transparency",
    "updates": "expo-updates",
    "video": "expo-video",
    "videothumbnails": "expo-video-thumbnails",
    "webbrowser": "expo-web-browser",
    "webview": "@expo/dom-webview",
}

EXPO_INTERNAL_SUBPKGS = {"kotlin", "core", "adapters", "logbox"}

# Offline curated catalog of well-known deprecated / discontinued / abandoned
# mobile plugins so offline scans still flag high-signal orphaned packages.
CURATED_EOL = {
    # Cordova
    ("npm", "cordova-plugin-whitelist"): (
        "deprecated",
        "Merged into cordova-android 10+ core; obsolete and unmaintained.",
    ),
    ("npm", "cordova-plugin-console"): (
        "deprecated",
        "Deprecated by Apache Cordova (built into modern WebViews).",
    ),
    ("npm", "cordova-plugin-compat"): (
        "deprecated",
        "Deprecated compatibility shim; unmaintained.",
    ),
    ("npm", "cordova-plugin-uiwebview-engine"): (
        "deprecated",
        "Deprecated UIWebView engine; unmaintained.",
    ),
    ("npm", "cordova-plugin-crosswalk-webview"): (
        "deprecated",
        "Crosswalk project discontinued in 2017; severe unpatched WebView CVEs.",
    ),
    ("npm", "cordova-plugin-ionic-webview"): (
        "deprecated",
        "Superseded by Capacitor / cordova-android WebViewAssetLoader.",
    ),
    ("npm", "cordova-plugin-legacy-whitelist"): (
        "deprecated",
        "Legacy whitelist plugin; discontinued.",
    ),
    # React Native & Expo
    ("npm", "@react-native-community/async-storage"): (
        "deprecated",
        "Renamed to @react-native-async-storage/async-storage.",
    ),
    ("npm", "@react-native-community/masked-view"): (
        "deprecated",
        "Deprecated; replaced by @react-native-masked-view/masked-view.",
    ),
    ("npm", "react-native-camera"): (
        "deprecated",
        "Deprecated and archived; replaced by react-native-vision-camera.",
    ),
    ("npm", "rn-fetch-blob"): (
        "deprecated",
        "Unmaintained and deprecated; replaced by react-native-blob-util.",
    ),
    ("npm", "react-native-push-notification"): (
        "unmaintained",
        "Unmaintained upstream; migrate to @notifee/react-native or Firebase Messaging.",
    ),
    ("npm", "react-native-firebase"): (
        "deprecated",
        "Legacy v5 monolith; superseded by @react-native-firebase/* scoped packages.",
    ),
    ("npm", "react-native-splash-screen"): (
        "unmaintained",
        "Unmaintained upstream; superseded by react-native-bootsplash.",
    ),
    ("npm", "react-native-fast-image"): (
        "unmaintained",
        "Unmaintained upstream since 2022; consider expo-image or maintained forks.",
    ),
    ("npm", "react-native-code-push"): (
        "deprecated",
        "App Center CodePush was retired by Microsoft in March 2025.",
    ),
    ("npm", "@react-native-firebase/dynamic-links"): (
        "deprecated",
        "Firebase Dynamic Links was shut down by Google in August 2025.",
    ),
    ("npm", "expo-barcode-scanner"): (
        "deprecated",
        "Deprecated in Expo SDK 50+; replaced by expo-camera barcode scanning.",
    ),
    ("npm", "expo-permissions"): (
        "deprecated",
        "Deprecated in Expo SDK 41+; use per-module permission hooks.",
    ),
    ("npm", "expo-av"): (
        "deprecated",
        "Deprecated in Expo SDK 52+; replaced by expo-audio and expo-video.",
    ),
    # Flutter (pub.dev)
    ("pub", "flutter_webview_plugin"): (
        "discontinued",
        "Discontinued community WebView plugin; replaced by webview_flutter.",
    ),
    ("pub", "connectivity"): (
        "discontinued",
        "Discontinued; replaced by connectivity_plus.",
    ),
    ("pub", "package_info"): (
        "discontinued",
        "Discontinued; replaced by package_info_plus.",
    ),
    ("pub", "device_info"): (
        "discontinued",
        "Discontinued; replaced by device_info_plus.",
    ),
    ("pub", "sensors"): (
        "discontinued",
        "Discontinued; replaced by sensors_plus.",
    ),
    ("pub", "battery"): (
        "discontinued",
        "Discontinued; replaced by battery_plus.",
    ),
    ("pub", "share"): (
        "discontinued",
        "Discontinued; replaced by share_plus.",
    ),
    ("pub", "wifi_info_flutter"): (
        "discontinued",
        "Discontinued; replaced by network_info_plus.",
    ),
    ("pub", "android_alarm_manager"): (
        "discontinued",
        "Discontinued; replaced by android_alarm_manager_plus.",
    ),
    ("pub", "firebase_admob"): (
        "discontinued",
        "Discontinued; replaced by google_mobile_ads.",
    ),
    ("pub", "pedantic"): (
        "discontinued",
        "Discontinued; replaced by flutter_lints / lints.",
    ),
}

LIMITATIONS = [
    "Static APK analysis inspects embedded plugin manifests (cordova_plugins.js, config.xml, capacitor.plugins.json, Flutter NOTICES.Z / AssetManifest / libapp.so, React Native PackageList / ExpoModulesPackageList / index.android.bundle) and DEX implementations.",
    "Pure-JS npm packages without a native Android module or surviving node_modules/ paths in index.android.bundle cannot always be recovered from minified/Hermes bundles.",
    "A 404 on npm or pub.dev indicates the package name is not publicly registered; verify whether it is an internal/private dependency or an app-local module before reporting dependency confusion.",
    "Maven Central enforces reverse-DNS domain verification; 404 Maven coordinates indicate private/vendor repositories (check for expired domain takeover rather than open-namespace registration).",
]


class Host:
    """Protocol-2 JSON-RPC client back to the RDX host."""

    def __init__(self, request):
        self.request_id = request["id"]
        self.serial = 0
        self.queries = 0

    def query(self, tool, **arguments):
        self.serial += 1
        self.queries += 1
        print(
            json.dumps(
                dict(
                    protocol=2,
                    id=self.request_id,
                    method="host.query",
                    query_id=self.serial,
                    tool=tool,
                    arguments=arguments,
                )
            ),
            flush=True,
        )
        line = sys.stdin.buffer.readline(8 * 1024 * 1024 + 1)
        if not line:
            raise RuntimeError("Host closed plugin pipe")
        if len(line) > 8 * 1024 * 1024:
            raise ValueError("Host response exceeds 8 MiB")
        reply = json.loads(line)
        if (
            reply.get("query_id") != self.serial
            or reply.get("id") != self.request_id
            or reply.get("protocol") != 2
        ):
            raise ValueError("Host response identity mismatch")
        if reply.get("error"):
            raise RuntimeError(reply["error"])
        return reply["result"]


def safe_query(host, tool, **arguments):
    try:
        return host.query(tool, **arguments)
    except Exception:
        return None


def list_resources_matching(host, query, limit=500):
    paths = []
    offset = 0
    while len(paths) < limit:
        page_limit = min(500, limit - len(paths))
        res = safe_query(
            host,
            "get_all_resource_file_names",
            query=query,
            offset=offset,
            limit=page_limit,
        )
        if not res:
            break
        items = res.get("items") or []
        for item in items:
            path = item.get("path") if isinstance(item, dict) else item
            if isinstance(path, str):
                paths.append(path)
        nxt = res.get("next_offset")
        if nxt is None or not items:
            break
        offset = nxt
    return paths


def read_text_resource(host, resource_path, max_bytes=256000):
    chunks = []
    offset = 0
    while offset < max_bytes:
        res = safe_query(
            host,
            "get_resource_file",
            resource_path=resource_path,
            offset=offset,
            limit=min(64000, max_bytes - offset),
        )
        if not res:
            break
        text = res.get("text") or res.get("content") or res.get("resource") or ""
        if not isinstance(text, str) or not text:
            break
        chunks.append(text)
        nxt = res.get("next_offset")
        if nxt is None:
            break
        offset = nxt
    return "".join(chunks)


def read_manifest_package(host):
    res = safe_query(host, "get_android_manifest", offset=0, limit=16000)
    if not res:
        return None
    xml = res.get("text") or res.get("xml") or res.get("content") or ""
    m = re.search(r'\bpackage\s*=\s*["\']([A-Za-z0-9_.]+)["\']', xml)
    return m.group(1) if m else None


def find_implementations_all(host, base_type, limit=250):
    classes = []
    offset = 0
    while len(classes) < limit:
        res = safe_query(
            host,
            "find_implementations",
            class_id=base_type,
            offset=offset,
            limit=min(100, limit - len(classes)),
        )
        if not res:
            break
        items = res.get("items") or []
        for item in items:
            cid = item.get("class_id") if isinstance(item, dict) else item
            if isinstance(cid, str):
                classes.append(cid)
        nxt = res.get("next_offset")
        if nxt is None or not items:
            break
        offset = nxt
    return classes


def class_exists_in_dex(host, class_name):
    res = safe_query(host, "get_methods_of_class", class_id=class_name, offset=0, limit=1)
    return res is not None and isinstance(res.get("items"), list)


def get_class_strings(host, class_name, limit=100):
    res = safe_query(host, "get_dex_strings", class_id=class_name, offset=0, limit=limit)
    if not res:
        return []
    out = []
    for item in res.get("items") or []:
        val = item.get("value") if isinstance(item, dict) else None
        if isinstance(val, str):
            out.append(val)
    return out


def get_class_method_dex(host, class_name, method_prefix):
    methods = safe_query(host, "get_methods_of_class", class_id=class_name, offset=0, limit=100)
    if not methods:
        return ""
    texts = []
    for item in methods.get("items") or []:
        mid = item.get("method_id") or ""
        if f".{method_prefix}(" in mid:
            src = safe_query(host, "get_method_source", method_id=mid, offset=0, limit=64000)
            if src:
                body = src.get("text") or src.get("source") or src.get("disassembly") or ""
                if isinstance(body, str):
                    texts.append(body)
    return "\n".join(texts)


# ---------------------------------------------------------------------------
# Framework-specific parsers (pure functions, unit-testable)
# ---------------------------------------------------------------------------

def map_rn_android_class_to_npm(class_name):
    """Map an Android ReactPackage/module class to its canonical npm package if known."""
    for prefix, npm_pkg in RN_ANDROID_TO_NPM:
        if class_name == prefix or class_name.startswith(prefix + "."):
            return npm_pkg
    return None


def map_expo_class_to_info(class_name):
    """For `expo.modules.<subpkg>...`, return (subpkg, canonical_npm_or_None)."""
    if not class_name.startswith("expo.modules."):
        return None, None
    rest = class_name[len("expo.modules.") :]
    if "." not in rest:
        return None, None
    subpkg = rest.split(".", 1)[0]
    if subpkg in EXPO_INTERNAL_SUBPKGS:
        return None, None
    return subpkg, EXPO_SUBPKG_TO_NPM.get(subpkg)


def find_annotation_usages_all(host, annotation_type, limit=200):
    items = []
    offset = 0
    while len(items) < limit:
        res = safe_query(
            host,
            "find_annotation_usages",
            annotation_type=annotation_type,
            offset=offset,
            limit=min(40, limit - len(items)),
        )
        if not res:
            break
        page_items = res.get("items") or []
        items.extend(page_items)
        nxt = res.get("next_offset")
        if nxt is None or not page_items:
            break
        offset = nxt
    return items


def extract_annotation_str(values, key):
    """Extract a string element from RDX's decoded annotation values map."""
    if not isinstance(values, dict):
        return None
    raw = values.get(key)
    if isinstance(raw, str):
        return raw
    if isinstance(raw, dict):
        val = raw.get("value")
        if isinstance(val, str):
            return val
    return None


def parse_cordova_plugins_js(text):
    """Parse assets/www/cordova_plugins.js -> (metadata_dict, plugin_ids)."""
    metadata = {}
    meta_match = re.search(
        r"(?:\b[A-Za-z_$]\w*\.)?exports\.metadata\s*=\s*(\{[^}]*\})", text, re.DOTALL
    )
    if meta_match:
        raw_obj = meta_match.group(1)
        cleaned = re.sub(r"//[^\n]*", "", raw_obj)
        cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.DOTALL)
        cleaned = re.sub(r",\s*}", "}", cleaned)
        cleaned = cleaned.replace("'", '"')
        try:
            parsed = json.loads(cleaned)
            if isinstance(parsed, dict):
                for k, v in parsed.items():
                    if isinstance(k, str):
                        metadata[k.strip()] = str(v).strip()
        except Exception:
            for pair in re.finditer(r'["\']([^"\']+)["\']\s*:\s*["\']([^"\']*)["\']', raw_obj):
                metadata[pair.group(1).strip()] = pair.group(2).strip()

    plugin_ids = set(metadata.keys())
    for m in re.finditer(r'["\']pluginId["\']\s*:\s*["\']([^"\']+)["\']', text):
        plugin_ids.add(m.group(1).strip())
    return metadata, sorted(plugin_ids)


def parse_cordova_config_xml(xml_text):
    """Parse res/xml/config.xml -> list of {feature, android_package}."""
    features = []
    if not xml_text.strip():
        return features
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        for block in re.finditer(
            r"<feature\b[^>]*name=[\"']([^\"']+)[\"'][^>]*>(.*?)</feature>",
            xml_text,
            re.DOTALL,
        ):
            fname = block.group(1)
            pkg_m = re.search(
                r"<param\b[^>]*name=[\"']android-package[\"'][^>]*value=[\"']([^\"']+)[\"']",
                block.group(2),
            )
            if pkg_m:
                features.append(dict(feature=fname, android_package=pkg_m.group(1)))
        return features

    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        if tag != "feature":
            continue
        fname = elem.attrib.get("name", "").strip()
        android_pkg = None
        for child in elem:
            ctag = child.tag.rsplit("}", 1)[-1]
            if ctag == "param" and child.attrib.get("name") == "android-package":
                android_pkg = child.attrib.get("value", "").strip()
        if fname or android_pkg:
            features.append(dict(feature=fname, android_package=android_pkg))
    return features


def parse_capacitor_plugins_json(text):
    """Parse assets/capacitor.plugins.json -> list of {pkg, classpath}."""
    if not text.strip():
        return []
    try:
        data = json.loads(text)
    except Exception:
        return []
    if not isinstance(data, list):
        return []
    out = []
    for entry in data:
        if isinstance(entry, dict):
            pkg = entry.get("pkg") or entry.get("name")
            classpath = entry.get("classpath")
            if isinstance(pkg, str) and pkg.strip():
                out.append(
                    dict(
                        pkg=pkg.strip(),
                        classpath=classpath.strip() if isinstance(classpath, str) else None,
                    )
                )
    return out


def parse_maven_version_path(path, content):
    """Parse META-INF/<group>_<artifact>.version or pom.properties."""
    version = content.strip().splitlines()[0].strip() if content.strip() else ""
    if path.endswith(".version") and path.startswith("META-INF/"):
        stem = path[len("META-INF/") : -len(".version")]
        if "_" in stem:
            group, artifact = stem.split("_", 1)
            if group and artifact and "." in group:
                return dict(group=group, artifact=artifact, version=version, source=path)
    if path.endswith("/pom.properties"):
        props = {}
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()
        if props.get("groupId") and props.get("artifactId"):
            return dict(
                group=props["groupId"],
                artifact=props["artifactId"],
                version=props.get("version", ""),
                source=path,
            )
    return None


def extract_referenced_classes_from_dex(dex_source):
    """Extract class names referenced by new-instance, const-class, or <init> in DEX."""
    classes = set()
    for op in ("new-instance", "const-class"):
        for m in re.finditer(rf"{op}\s+v\d+,\s*L([A-Za-z0-9_/$]+);", dex_source):
            classes.add(m.group(1).replace("/", "."))
        for m in re.finditer(rf"{op}\s+v\d+,\s*([A-Za-z0-9_.$]+)\b", dex_source):
            cand = m.group(1)
            if "." in cand:
                classes.add(cand)
    for m in re.finditer(r"invoke-direct[^\n]*?([A-Za-z0-9_.$]+)\.<init>\(", dex_source):
        cand = m.group(1)
        if "." in cand and not cand.startswith("java."):
            classes.add(cand)
    return classes


def normalize_npm_name(name):
    name = (name or "").strip()
    if not name or len(name) > 214:
        return None
    if name.startswith("@"):
        if "/" not in name:
            return None
        scope, pkg = name[1:].split("/", 1)
        if not re.fullmatch(r"[a-z0-9._-]+", scope) or not re.fullmatch(r"[a-z0-9._-]+", pkg):
            return None
        return f"@{scope}/{pkg}"
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", name):
        return None
    return name


# ---------------------------------------------------------------------------
# Read-only upstream registry checks (npm, pub.dev, Maven Central)
# ---------------------------------------------------------------------------

def parse_iso_timestamp(ts):
    if not ts or not isinstance(ts, str):
        return None
    try:
        cleaned = ts.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def age_years(dt, now=None):
    if dt is None:
        return None
    now = now or datetime.now(timezone.utc)
    delta = now - dt
    return round(delta.total_seconds() / (365.25 * 86400.0), 2)


def http_get(url, timeout=REGISTRY_TIMEOUT_SECS, accept=None):
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": accept or "application/json, text/xml, */*",
    }
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(4 * 1024 * 1024)
    except urllib.error.HTTPError as err:
        return err.code, b""
    except Exception as err:
        return None, str(err).encode("utf-8", "replace")


def check_npm_package(pkg_name, stale_years, fetch=http_get, now=None):
    encoded = urllib.parse.quote(pkg_name, safe="")
    url = f"https://registry.npmjs.org/{encoded}"
    # Prefer npm abbreviated metadata (corresponds to npm install) — ~50x smaller and
    # still includes dist-tags, modified timestamp, and per-version deprecated notices.
    try:
        status, body = fetch(url, accept="application/vnd.npm.install-v1+json")
    except TypeError:
        status, body = fetch(url)
    if status is None:
        return dict(registry="npm", status="error", error=body.decode("utf-8", "replace"))
    if status == 404:
        scope_status = None
        if pkg_name.startswith("@"):
            scope = pkg_name[1:].split("/", 1)[0]
            s_code, s_body = fetch(
                f"https://registry.npmjs.org/-/v1/search?text=scope:{urllib.parse.quote(scope)}&size=1"
            )
            if s_code == 200:
                try:
                    s_data = json.loads(s_body.decode("utf-8", "replace"))
                    scope_status = "claimed" if (s_data.get("total") or 0) > 0 else "unclaimed_or_empty"
                except Exception:
                    scope_status = "unknown"
        return dict(
            registry="npm",
            status="not_found",
            scoped=pkg_name.startswith("@"),
            scope_status=scope_status,
            registry_url=f"https://www.npmjs.com/package/{pkg_name}",
        )
    if status != 200:
        return dict(registry="npm", status="error", error=f"HTTP {status}")
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except Exception:
        # Mega-packages with thousands of nightly releases (e.g. react-native-reanimated)
        # can exceed the abbreviated metadata cap; fall back to the tiny `/latest` doc.
        l_status, l_body = fetch(f"{url}/latest")
        if l_status != 200:
            return dict(registry="npm", status="error", error=f"Metadata too large and /latest returned HTTP {l_status}")
        try:
            latest_meta = json.loads(l_body.decode("utf-8", "replace"))
        except Exception as err:
            return dict(registry="npm", status="error", error=f"Invalid JSON: {err}")
        deprecated = latest_meta.get("deprecated")
        return dict(
            registry="npm",
            status="deprecated" if deprecated else "active",
            latest_version=latest_meta.get("version"),
            deprecated_message=str(deprecated) if deprecated else None,
            last_published=None,
            age_years=None,
            maintainer_count=len(latest_meta.get("maintainers") or []),
            repository=None,
            registry_url=f"https://www.npmjs.com/package/{pkg_name}",
        )

    latest = (data.get("dist-tags") or {}).get("latest")
    versions = data.get("versions") or {}
    latest_meta = versions.get(latest) if isinstance(versions, dict) and latest else {}
    deprecated = latest_meta.get("deprecated") if isinstance(latest_meta, dict) else None
    times = data.get("time") or {}
    last_ts = times.get(latest) or times.get("modified") or data.get("modified")
    dt = parse_iso_timestamp(last_ts)
    years = age_years(dt, now=now)
    maintainers = data.get("maintainers") or []
    repo = data.get("repository")
    repo_url = repo.get("url") if isinstance(repo, dict) else (repo if isinstance(repo, str) else None)
    return dict(
        registry="npm",
        status="deprecated"
        if deprecated
        else ("unmaintained" if (years is not None and years >= stale_years) else "active"),
        latest_version=latest,
        deprecated_message=str(deprecated) if deprecated else None,
        last_published=last_ts,
        age_years=years,
        maintainer_count=len(maintainers) if isinstance(maintainers, list) else None,
        repository=repo_url,
        registry_url=f"https://www.npmjs.com/package/{pkg_name}",
    )


def check_pub_package(pkg_name, stale_years, fetch=http_get, now=None):
    encoded = urllib.parse.quote(pkg_name, safe="")
    status, body = fetch(f"https://pub.dev/api/packages/{encoded}")
    if status is None:
        return dict(registry="pub.dev", status="error", error=body.decode("utf-8", "replace"))
    if status == 404:
        return dict(
            registry="pub.dev",
            status="not_found",
            registry_url=f"https://pub.dev/packages/{pkg_name}",
        )
    if status != 200:
        return dict(registry="pub.dev", status="error", error=f"HTTP {status}")
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except Exception as err:
        return dict(registry="pub.dev", status="error", error=f"Invalid JSON: {err}")

    latest_obj = data.get("latest") or {}
    latest = latest_obj.get("version")
    last_ts = latest_obj.get("published")
    dt = parse_iso_timestamp(last_ts)
    years = age_years(dt, now=now)
    discontinued = bool(data.get("isDiscontinued"))
    replaced_by = data.get("replacedBy")
    return dict(
        registry="pub.dev",
        status="discontinued"
        if discontinued
        else ("unmaintained" if (years is not None and years >= stale_years) else "active"),
        latest_version=latest,
        discontinued=discontinued,
        replaced_by=replaced_by,
        last_published=last_ts,
        age_years=years,
        registry_url=f"https://pub.dev/packages/{pkg_name}",
    )


def check_maven_artifact(group, artifact, stale_years, fetch=http_get, now=None):
    group_path = group.replace(".", "/")
    url = f"https://repo1.maven.org/maven2/{group_path}/{artifact}/maven-metadata.xml"
    status, body = fetch(url)
    if status is None:
        return dict(registry="maven_central", status="error", error=body.decode("utf-8", "replace"))
    if status == 404:
        return dict(
            registry="maven_central",
            status="not_found",
            registry_url=f"https://central.sonatype.com/artifact/{group}/{artifact}",
        )
    if status != 200:
        return dict(registry="maven_central", status="error", error=f"HTTP {status}")
    latest = None
    last_ts = None
    years = None
    try:
        root = ET.fromstring(body.decode("utf-8", "replace"))
        versioning = root.find("versioning")
        if versioning is not None:
            latest = versioning.findtext("release") or versioning.findtext("latest")
            updated = versioning.findtext("lastUpdated")
            if updated and len(updated) >= 8 and updated[:8].isdigit():
                dt = datetime.strptime(updated[:8], "%Y%m%d").replace(tzinfo=timezone.utc)
                last_ts = dt.strftime("%Y-%m-%d")
                years = age_years(dt, now=now)
    except Exception:
        pass
    return dict(
        registry="maven_central",
        status="unmaintained" if (years is not None and years >= stale_years) else "active",
        latest_version=latest,
        last_published=last_ts,
        age_years=years,
        registry_url=f"https://central.sonatype.com/artifact/{group}/{artifact}",
    )


# ---------------------------------------------------------------------------
# Risk evaluation & card presentation
# ---------------------------------------------------------------------------

SEVERITY_RANK = {
    "dependency_confusion": 0,
    "deprecated_or_discontinued": 1,
    "unmaintained": 2,
    "code_orphaned": 3,
    "private_maven_artifact": 4,
    "outdated": 5,
    "active": 6,
}

FRAMEWORK_SORT = {
    "Cordova": 0,
    "Capacitor": 1,
    "Flutter": 2,
    "React Native": 3,
    "Expo": 4,
    "Android Maven": 5,
}


def evaluate_record(rec, stale_years):
    """Compute risk flags, severity rank, and human card for one dependency/plugin."""
    flags = []
    reasons = []
    highlight = None
    badge = None

    registry = rec.get("registry_info")
    eco_registry = rec.get("registry_kind")  # "npm", "pub", "maven", or None
    code_orphan = rec.get("code_orphan_reasons") or []

    # 1. Registry-based dependency confusion / maintenance findings
    if registry:
        r_status = registry.get("status")
        if r_status == "not_found":
            if eco_registry == "npm":
                if registry.get("scoped") and registry.get("scope_status") == "claimed":
                    flags.append("dependency_confusion")
                    reasons.append(
                        f"Scoped npm package '{rec['name']}' returned 404 on public npm (org scope appears claimed — verify private scope ownership and .npmrc registry pinning)."
                    )
                    highlight = "red"
                    badge = "UNPUBLISHED SCOPED (404)"
                else:
                    flags.append("dependency_confusion")
                    reasons.append(
                        f"Package '{rec['name']}' does NOT exist on public npm (HTTP 404) — anyone can register it to trigger dependency confusion in CI/developer builds."
                    )
                    highlight = "red"
                    badge = "DEPENDENCY CONFUSION (404)"
            elif eco_registry == "pub":
                if rec.get("likely_app_root"):
                    reasons.append(
                        f"'{rec['name']}' is not on pub.dev (likely the app's own root Dart package — verify pubspec.yaml name)."
                    )
                else:
                    flags.append("dependency_confusion")
                    reasons.append(
                        f"Flutter/Dart package '{rec['name']}' does NOT exist on pub.dev (HTTP 404) — unclaimed name could be registered on pub.dev for dependency confusion."
                    )
                    highlight = "red"
                    badge = "DEPENDENCY CONFUSION (404)"
            elif eco_registry == "maven":
                flags.append("private_maven_artifact")
                reasons.append(
                    f"Maven artifact '{rec['name']}' is not on Maven Central (HTTP 404) — likely private/vendor repo. Verify reverse-DNS domain '{rec.get('maven_group', '')}' is still owned to prevent domain-takeover hijacking."
                )
                highlight = highlight or "amber"
                badge = badge or "PRIVATE MAVEN (404)"
        elif r_status in ("deprecated", "discontinued"):
            flags.append("deprecated_or_discontinued")
            msg = registry.get("deprecated_message") or (
                f"Replaced by {registry['replaced_by']}" if registry.get("replaced_by") else "Marked discontinued/deprecated upstream."
            )
            reasons.append(f"Upstream package is {r_status} (exists on registry — maintenance/migration warning, not dependency confusion): {msg}")
            highlight = highlight or "amber"
            badge = badge or ("DISCONTINUED" if r_status == "discontinued" else "DEPRECATED")
        elif r_status == "unmaintained":
            flags.append("unmaintained")
            yrs = registry.get("age_years")
            reasons.append(
                f"Unmaintained upstream: last release was {yrs} years ago ({registry.get('last_published')}), exceeding the {stale_years}-year threshold. Abandoned plugins increase takeover and unpatched-CVE risk."
            )
            highlight = highlight or "amber"
            badge = badge or f"ORPHANED ({yrs}y)"
        elif r_status == "active":
            latest = registry.get("latest_version")
            installed = rec.get("version")
            if installed and latest and installed != latest:
                flags.append("outdated")
                reasons.append(f"Installed version {installed} differs from latest upstream {latest}.")

    # 2. Offline curated EOL fallback
    curated_key = (eco_registry, rec["name"])
    if curated_key in CURATED_EOL and "deprecated_or_discontinued" not in flags:
        c_kind, c_msg = CURATED_EOL[curated_key]
        if c_kind in ("deprecated", "discontinued"):
            flags.append("deprecated_or_discontinued")
            reasons.append(f"Known {c_kind} plugin: {c_msg}")
            highlight = highlight or "amber"
            badge = badge or c_kind.upper()
        elif c_kind == "unmaintained" and "unmaintained" not in flags:
            flags.append("unmaintained")
            reasons.append(f"Known unmaintained plugin: {c_msg}")
            highlight = highlight or "amber"
            badge = badge or "ORPHANED"

    # 3. Code-orphaned checks (always offline)
    if code_orphan:
        flags.append("code_orphaned")
        for r in code_orphan:
            reasons.append(f"Code-orphaned: {r}")
        if not highlight:
            highlight = "amber"
            badge = "CODE-ORPHANED"

    # 4. Verified active & maintained upstream package -> subtle green
    if not flags and registry and registry.get("status") == "active":
        highlight = "green"
        badge = badge or "ACTIVE"

    primary = "active"
    for candidate in (
        "dependency_confusion",
        "deprecated_or_discontinued",
        "unmaintained",
        "code_orphaned",
        "private_maven_artifact",
        "outdated",
    ):
        if candidate in flags:
            primary = candidate
            break

    rec["flags"] = flags
    rec["primary_status"] = primary
    rec["severity_rank"] = SEVERITY_RANK[primary]
    rec["reasons"] = reasons
    rec["highlight"] = highlight
    rec["badge"] = badge or rec["framework"].upper()

    observations = [
        dict(label="Framework:", value=rec["framework"]),
        dict(label="Discovery source:", value=", ".join(rec.get("sources") or ["APK"])),
    ]
    if rec.get("version"):
        observations.append(dict(label="APK version:", value=rec["version"]))
    if rec.get("android_class"):
        observations.append(dict(label="Android class:", value=rec["android_class"]))
    if rec.get("native_modules"):
        observations.append(
            dict(
                label="Native modules:",
                value=", ".join(sorted(rec["native_modules"])[:12]),
            )
        )
    if rec.get("js_module"):
        observations.append(dict(label="JS/Bridge name:", value=rec["js_module"]))
    if registry:
        if registry.get("latest_version"):
            observations.append(dict(label="Latest upstream:", value=str(registry["latest_version"])))
        if registry.get("last_published"):
            age_str = f" ({registry['age_years']} years ago)" if registry.get("age_years") is not None else ""
            observations.append(dict(label="Last published:", value=f"{registry['last_published']}{age_str}"))
        if registry.get("registry_url"):
            observations.append(dict(label="Registry:", value=registry["registry_url"]))
        if registry.get("error"):
            observations.append(dict(label="Registry check:", value=f"Unavailable ({registry['error']})"))
    for reason in reasons:
        obs = dict(label="Finding:", value=reason)
        if highlight in ("red", "amber"):
            obs["highlight"] = highlight
        observations.append(obs)

    locations = []
    if rec.get("android_class") and rec.get("android_class_in_dex", False):
        locations.append(dict(label=rec["android_class"], class_id=rec["android_class"]))

    explanation = reasons[0] if reasons else f"Detected {rec['framework']} plugin/dependency."
    human = dict(
        title=f"{rec['name']} ({rec['framework']})",
        badge=rec["badge"],
        explanation=explanation,
        observations=observations,
        locations=locations,
    )
    if highlight:
        human["highlight"] = highlight
    rec["human"] = human
    rec["label"] = rec["name"]
    rec["group_id"] = hashlib.sha256(
        f"{rec['framework']}:{rec['name']}:{rec.get('android_class') or ''}".encode("utf-8")
    ).hexdigest()[:16]
    if rec.get("android_class") and rec.get("android_class_in_dex", False):
        rec["class_id"] = rec["android_class"]
    return rec


# ---------------------------------------------------------------------------
# Main project audit orchestrator
# ---------------------------------------------------------------------------

def audit_project(host, arguments, project_info, fetch=http_get, now=None):
    check_registries = bool(arguments.get("check_registries", True))
    stale_years = int(arguments.get("stale_years", 2))
    only_flagged = bool(arguments.get("only_flagged", False))
    include_android_maven = bool(arguments.get("include_android_maven", False))
    max_registry_checks = int(arguments.get("max_registry_checks", 120))

    app_package = read_manifest_package(host) or ""
    app_pkg_tail = app_package.rsplit(".", 1)[-1].lower() if app_package else ""

    # Targeted resource listing (avoids paginating thousands of drawables).
    cordova_paths = list_resources_matching(host, "cordova")
    config_paths = list_resources_matching(host, "config.xml")
    capacitor_paths = list_resources_matching(host, "capacitor")
    flutter_paths = list_resources_matching(host, "flutter_assets")
    libapp_paths = list_resources_matching(host, "libapp.so")
    bundle_paths = sorted(
        set(
            list_resources_matching(host, "index.android")
            + list_resources_matching(host, ".bundle")
            + list_resources_matching(host, ".hbc")
        )
    )
    so_paths = list_resources_matching(host, ".so", limit=500)
    meta_inf_paths = list_resources_matching(host, "META-INF/", limit=500) if include_android_maven else []

    so_names = {p.rsplit("/", 1)[-1] for p in so_paths}
    detected_frameworks = []
    records = {}  # key -> record dict

    def upsert(
        key,
        framework,
        name,
        registry_kind=None,
        version=None,
        source=None,
        android_class=None,
        js_module=None,
        maven_group=None,
    ):
        rec = records.get(key)
        if rec is None:
            rec = dict(
                framework=framework,
                name=name,
                registry_kind=registry_kind,
                version=version,
                sources=[],
                android_class=android_class,
                android_class_in_dex=False,
                js_module=js_module,
                maven_group=maven_group,
                native_modules=[],
                code_orphan_reasons=[],
            )
            records[key] = rec
        if version and not rec["version"]:
            rec["version"] = version
        if source and source not in rec["sources"]:
            rec["sources"].append(source)
        if android_class and not rec["android_class"]:
            rec["android_class"] = android_class
        if js_module and not rec["js_module"]:
            rec["js_module"] = js_module
        if maven_group and not rec["maven_group"]:
            rec["maven_group"] = maven_group
        return rec

    # ------------------------------------------------------------------
    # 1. CORDOVA
    # ------------------------------------------------------------------
    cordova_plugins_js_path = next((p for p in cordova_paths if p.endswith("cordova_plugins.js")), None)
    cordova_config_path = next(
        (p for p in config_paths if p.endswith("res/xml/config.xml")),
        next((p for p in config_paths if p.endswith("/config.xml")), None),
    )
    cordova_www_plugin_dirs = sorted(
        {
            m.group(1)
            for p in list_resources_matching(host, "/plugins/")
            for m in [re.search(r"assets/(?:www|public)/plugins/([^/]+)/", p)]
            if m
        }
    )
    cordova_dex_plugins = find_implementations_all(host, "org.apache.cordova.CordovaPlugin")
    is_cordova = bool(cordova_plugins_js_path or cordova_dex_plugins or cordova_www_plugin_dirs)

    if is_cordova:
        detected_frameworks.append("Cordova")
        config_classes = set()
        if cordova_plugins_js_path:
            js_text = read_text_resource(host, cordova_plugins_js_path)
            meta, pids = parse_cordova_plugins_js(js_text)
            for pid in pids:
                norm = normalize_npm_name(pid)
                upsert(
                    ("cordova", pid),
                    "Cordova",
                    pid,
                    registry_kind="npm" if norm else None,
                    version=meta.get(pid),
                    source=cordova_plugins_js_path,
                )
        for pid in cordova_www_plugin_dirs:
            norm = normalize_npm_name(pid)
            upsert(
                ("cordova", pid),
                "Cordova",
                pid,
                registry_kind="npm" if norm else None,
                source=f"assets/www/plugins/{pid}/",
            )
        if cordova_config_path:
            cfg_xml = read_text_resource(host, cordova_config_path)
            for feat in parse_cordova_config_xml(cfg_xml):
                cls = feat.get("android_package")
                fname = feat.get("feature") or cls or "unknown"
                if cls:
                    config_classes.add(cls)
                    in_dex = class_exists_in_dex(host, cls)
                    rec = upsert(
                        ("cordova-feature", cls),
                        "Cordova",
                        fname,
                        registry_kind=None,
                        source=cordova_config_path,
                        android_class=cls,
                    )
                    rec["android_class_in_dex"] = in_dex
                    if not in_dex:
                        rec["code_orphan_reasons"].append(
                            f"Declared in {cordova_config_path} as android-package '{cls}', but class is missing from DEX."
                        )
        for cls in cordova_dex_plugins:
            if cls.startswith("org.apache.cordova."):
                continue
            if config_classes and cls not in config_classes:
                rec = upsert(
                    ("cordova-dex", cls),
                    "Cordova",
                    cls.rsplit(".", 1)[-1],
                    registry_kind=None,
                    source="DEX (CordovaPlugin)",
                    android_class=cls,
                )
                rec["android_class_in_dex"] = True
                rec["code_orphan_reasons"].append(
                    f"Implements CordovaPlugin in DEX but is not registered in {cordova_config_path or 'res/xml/config.xml'}."
                )

    # ------------------------------------------------------------------
    # 2. CAPACITOR
    # ------------------------------------------------------------------
    cap_json_path = next((p for p in capacitor_paths if p.endswith("capacitor.plugins.json")), None)
    cap_config_path = next((p for p in capacitor_paths if p.endswith("capacitor.config.json")), None)
    cap_ann_items = find_annotation_usages_all(
        host, "com.getcapacitor.annotation.CapacitorPlugin"
    )
    cap_dex_plugins = set(find_implementations_all(host, "com.getcapacitor.Plugin"))
    cap_annotated_classes = set(cap_dex_plugins)
    for item in cap_ann_items:
        cid = item.get("class_id") or item.get("owner_class")
        if isinstance(cid, str):
            cap_annotated_classes.add(cid)
    is_capacitor = bool(cap_json_path or cap_config_path or cap_annotated_classes)

    if is_capacitor:
        detected_frameworks.append("Capacitor")
        registered_cap_classes = set()
        if cap_json_path:
            raw_cap = read_text_resource(host, cap_json_path)
            for entry in parse_capacitor_plugins_json(raw_cap):
                pkg = entry["pkg"]
                cls = entry.get("classpath")
                norm = normalize_npm_name(pkg)
                rec = upsert(
                    ("capacitor", pkg),
                    "Capacitor",
                    pkg,
                    registry_kind="npm" if norm else None,
                    source=cap_json_path,
                    android_class=cls,
                )
                if cls:
                    registered_cap_classes.add(cls)
                    in_dex = class_exists_in_dex(host, cls)
                    rec["android_class_in_dex"] = in_dex
                    if not in_dex:
                        rec["code_orphan_reasons"].append(
                            f"Listed in {cap_json_path} with classpath '{cls}', but class is missing from DEX."
                        )
        for cls in sorted(cap_annotated_classes):
            if cls.startswith("com.getcapacitor."):
                continue
            if registered_cap_classes and cls not in registered_cap_classes:
                rec = upsert(
                    ("capacitor-dex", cls),
                    "Capacitor",
                    cls.rsplit(".", 1)[-1],
                    registry_kind=None,
                    source="DEX (@CapacitorPlugin)",
                    android_class=cls,
                )
                rec["android_class_in_dex"] = True
                rec["code_orphan_reasons"].append(
                    f"Annotated with @CapacitorPlugin in DEX but missing from {cap_json_path or 'capacitor.plugins.json'}."
                )

    # ------------------------------------------------------------------
    # 3. FLUTTER
    # ------------------------------------------------------------------
    notices_path = next(
        (p for p in flutter_paths if p.lower().endswith("/notices.z") or p.lower().endswith("/notices")),
        None,
    )
    asset_manifest_path = next(
        (p for p in flutter_paths if p.lower().endswith("assetmanifest.bin") or p.lower().endswith("assetmanifest.json")),
        None,
    )
    flutter_dex_plugins = find_implementations_all(
        host, "io.flutter.embedding.engine.plugins.FlutterPlugin"
    )
    is_flutter = bool(
        "libflutter.so" in so_names
        or flutter_paths
        or libapp_paths
        or flutter_dex_plugins
    )

    if is_flutter:
        detected_frameworks.append("Flutter")
        flutter_packages = {}

        if notices_path:
            inspected = safe_query(host, "inspect_archive_asset", resource_path=notices_path)
            if inspected:
                for pkg in inspected.get("packages") or []:
                    flutter_packages.setdefault(pkg, []).append(notices_path)

        if asset_manifest_path:
            inspected = safe_query(host, "inspect_archive_asset", resource_path=asset_manifest_path)
            if inspected:
                for pkg in inspected.get("packages") or []:
                    flutter_packages.setdefault(pkg, []).append(asset_manifest_path)

        if libapp_paths:
            # Prefer arm64-v8a if multiple ABIs exist; scan even when NOTICES.Z is
            # present because internal/private Dart packages without a LICENSE file
            # are omitted from NOTICES.Z and only appear as package:<name>/ in libapp.so.
            preferred_aot = next(
                (p for p in libapp_paths if "arm64-v8a" in p), libapp_paths[0]
            )
            inspected = safe_query(host, "inspect_archive_asset", resource_path=preferred_aot)
            if inspected:
                for pkg in inspected.get("packages") or []:
                    flutter_packages.setdefault(pkg, []).append(preferred_aot)

        for pkg, srcs in sorted(flutter_packages.items()):
            if pkg in FLUTTER_BUILTIN_PACKAGES:
                continue
            rec = upsert(
                ("flutter-pub", pkg),
                "Flutter",
                pkg,
                registry_kind="pub",
                source=srcs[0],
            )
            for s in srcs[1:]:
                if s not in rec["sources"]:
                    rec["sources"].append(s)
            if app_pkg_tail and (pkg == app_pkg_tail or pkg.replace("_", "") == app_pkg_tail.replace("_", "")):
                rec["likely_app_root"] = True

        registrant_dex = get_class_method_dex(
            host, "io.flutter.plugins.GeneratedPluginRegistrant", "registerWith"
        )
        registered_flutter_classes = extract_referenced_classes_from_dex(registrant_dex)
        for cls in flutter_dex_plugins:
            if cls.startswith("io.flutter.embedding."):
                continue
            is_registered = (not registered_flutter_classes) or (cls in registered_flutter_classes)
            rec = upsert(
                ("flutter-dex", cls),
                "Flutter",
                cls.rsplit(".", 1)[-1],
                registry_kind=None,
                source="DEX (FlutterPlugin)",
                android_class=cls,
            )
            rec["android_class_in_dex"] = True
            if not is_registered:
                rec["code_orphan_reasons"].append(
                    "Implements FlutterPlugin in DEX but is NOT registered in GeneratedPluginRegistrant.registerWith()."
                )

    # ------------------------------------------------------------------
    # 4. REACT NATIVE & EXPO
    # ------------------------------------------------------------------
    rn_bundle_path = next(
        (p for p in bundle_paths if p.startswith("assets/")),
        bundle_paths[0] if bundle_paths else None,
    )
    rn_packages = find_implementations_all(host, "com.facebook.react.ReactPackage")
    rn_modules = find_implementations_all(
        host, "com.facebook.react.bridge.ReactContextBaseJavaModule"
    )
    expo_modules = find_implementations_all(host, "expo.modules.kotlin.modules.Module")
    is_rn = bool(
        rn_bundle_path
        or rn_packages
        or rn_modules
        or expo_modules
        or "libhermes.so" in so_names
        or "libreactnativejni.so" in so_names
        or "libreactnative.so" in so_names
    )
    hermes_info = None

    if is_rn:
        detected_frameworks.append("React Native")
        if expo_modules or any(c.startswith("expo.modules.") for c in rn_packages):
            detected_frameworks.append("Expo")

        js_native_modules = set()
        js_native_components = set()
        bundle_inspected = False
        if rn_bundle_path:
            inspected = safe_query(host, "inspect_archive_asset", resource_path=rn_bundle_path)
            if inspected:
                bundle_inspected = True
                if inspected.get("is_hermes"):
                    hermes_info = dict(
                        bundle=rn_bundle_path,
                        hermes_version=inspected.get("hermes_version"),
                    )
                for pkg in inspected.get("npm_packages") or []:
                    norm = normalize_npm_name(pkg)
                    if norm:
                        upsert(
                            ("rn-npm", norm),
                            "React Native",
                            norm,
                            registry_kind="npm",
                            source=rn_bundle_path,
                        )
                js_native_modules = set(inspected.get("native_modules") or [])
                js_native_components = set(inspected.get("native_components") or [])

        # Inspect com.facebook.react.PackageList.getPackages() and ExpoModulesPackageList.<clinit>()
        pkg_list_dex = get_class_method_dex(host, "com.facebook.react.PackageList", "getPackages")
        autolinked_packages = extract_referenced_classes_from_dex(pkg_list_dex)
        expo_list_dex = get_class_method_dex(host, "expo.modules.ExpoModulesPackageList", "<clinit>")
        expo_registered_classes = extract_referenced_classes_from_dex(expo_list_dex)
        all_registered_rn_packages = autolinked_packages | expo_registered_classes

        rn_pkg_owners = []  # (java_pkg_prefix, record_key)
        for cls in rn_packages:
            if (
                cls.startswith("com.facebook.react.")
                or cls.startswith("com.facebook.hermes.")
                or cls in ("expo.modules.ExpoModulesPackage", "expo.modules.adapters.react.ModuleRegistryAdapter")
            ):
                continue
            npm_pkg = map_rn_android_class_to_npm(cls)
            expo_subpkg, expo_npm = map_expo_class_to_info(cls)
            if expo_npm and not npm_pkg:
                npm_pkg = expo_npm
            fw = "Expo" if cls.startswith("expo.modules.") else "React Native"
            display_name = npm_pkg or cls.rsplit(".", 1)[-1]
            key = ("rn-npm", npm_pkg) if npm_pkg else ("rn-pkg", cls)
            src = (
                "PackageList (autolinked)"
                if cls in autolinked_packages
                else ("ExpoModulesPackageList" if cls in expo_registered_classes else "DEX (ReactPackage)")
            )
            rec = upsert(
                key,
                fw,
                display_name,
                registry_kind="npm" if npm_pkg else None,
                source=src,
                android_class=cls,
            )
            rec["android_class_in_dex"] = True
            if "." in cls:
                rn_pkg_owners.append((cls.rsplit(".", 1)[0], key))
            if all_registered_rn_packages and cls not in all_registered_rn_packages:
                rec["code_orphan_reasons"].append(
                    "Implements ReactPackage in DEX but is NOT registered in PackageList.getPackages() or ExpoModulesPackageList."
                )

        # Expo Kotlin Modules (grouped by Expo plugin package so e.g. 14 notifications classes become 1 expo-notifications entry).
        for cls in expo_modules:
            subpkg, expo_npm = map_expo_class_to_info(cls)
            if subpkg is None:
                continue
            display_name = expo_npm or f"expo.modules.{subpkg}"
            key = ("rn-npm", expo_npm) if expo_npm else ("expo-custom", subpkg)
            src = (
                "ExpoModulesPackageList"
                if cls in expo_registered_classes
                else "DEX (expo.modules.kotlin.modules.Module)"
            )
            rec = upsert(
                key,
                "Expo",
                display_name,
                registry_kind="npm" if expo_npm else None,
                source=src,
                android_class=cls,
            )
            rec["android_class_in_dex"] = True
            simple = cls.rsplit(".", 1)[-1]
            if simple not in rec["native_modules"]:
                rec["native_modules"].append(simple)
            if expo_registered_classes and cls not in expo_registered_classes:
                rec["code_orphan_reasons"].append(
                    f"Expo module '{simple}' implements Module in DEX but is NOT listed in ExpoModulesPackageList."
                )

        # Attach ReactContextBaseJavaModule classes to their owning ReactPackage (or list standalone ones).
        rn_ann_names = {}
        for item in find_annotation_usages_all(
            host, "com.facebook.react.module.annotations.ReactModule"
        ):
            cid = item.get("class_id") or item.get("owner_class")
            vals = item.get("values") or item.get("decoded_values") or {}
            mname = extract_annotation_str(vals, "name")
            if isinstance(cid, str) and mname:
                rn_ann_names[cid] = mname

        rn_pkg_owners.sort(key=lambda pair: len(pair[0]), reverse=True)
        for cls in rn_modules:
            if cls.startswith("com.facebook.react.") or cls.startswith("expo.modules."):
                continue
            owner_key = next(
                (k for pref, k in rn_pkg_owners if cls.startswith(pref + ".")),
                None,
            )
            if owner_key is None:
                mapped_npm = map_rn_android_class_to_npm(cls)
                if mapped_npm and ("rn-npm", mapped_npm) in records:
                    owner_key = ("rn-npm", mapped_npm)
            simple = cls.rsplit(".", 1)[-1]
            if owner_key is not None and owner_key in records:
                if simple not in records[owner_key]["native_modules"]:
                    records[owner_key]["native_modules"].append(simple)
                continue
            js_name = rn_ann_names.get(cls)
            if not js_name:
                strs = get_class_strings(host, cls, limit=25)
                for s in strs:
                    if s == simple or (
                        re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{2,48}", s)
                        and (s.endswith("Module") or s.startswith("RN") or s in js_native_modules)
                    ):
                        js_name = s
                        break
            rec = upsert(
                ("rn-mod", cls),
                "React Native",
                simple,
                registry_kind=None,
                source="DEX (ReactContextBaseJavaModule)",
                android_class=cls,
                js_module=js_name,
            )
            rec["android_class_in_dex"] = True
            if (
                bundle_inspected
                and js_name
                and (js_native_modules or js_native_components)
                and js_name not in js_native_modules
                and js_name not in js_native_components
            ):
                rec["code_orphan_reasons"].append(
                    f"Native module '{js_name}' is compiled in DEX but no explicit NativeModules/TurboModuleRegistry reference was found in {rn_bundle_path}."
                )

    # ------------------------------------------------------------------
    # 5. ANDROID MAVEN / GRADLE METADATA (optional)
    # ------------------------------------------------------------------
    if include_android_maven and meta_inf_paths:
        maven_candidates = [
            p
            for p in meta_inf_paths
            if p.endswith(".version") or p.endswith("/pom.properties")
        ][:120]
        for mpath in maven_candidates:
            content = read_text_resource(host, mpath, max_bytes=4096)
            parsed = parse_maven_version_path(mpath, content)
            if not parsed:
                continue
            coord = f"{parsed['group']}:{parsed['artifact']}"
            is_vendor = any(parsed["group"].startswith(pref) for pref in KNOWN_VENDOR_MAVEN_PREFIXES)
            upsert(
                ("maven", coord),
                "Android Maven",
                coord,
                registry_kind=None if is_vendor else "maven",
                version=parsed["version"] or None,
                source=mpath,
                maven_group=parsed["group"],
            )

    if not detected_frameworks:
        detected_frameworks.append("Native Android")

    # ------------------------------------------------------------------
    # 6. READ-ONLY UPSTREAM REGISTRY LOOKUPS (PARALLEL, BOUNDED)
    # ------------------------------------------------------------------
    registry_targets = []
    if check_registries and max_registry_checks > 0:
        priority = {"npm": 0, "pub": 1, "maven": 2}
        candidates = [
            (key, rec)
            for key, rec in records.items()
            if rec.get("registry_kind") in priority and not rec.get("likely_app_root")
        ]
        candidates.sort(key=lambda pair: (priority[pair[1]["registry_kind"]], pair[1]["name"]))
        registry_targets = candidates[:max_registry_checks]

    registry_checked = 0
    registry_errors = 0
    if registry_targets:
        def _lookup(item):
            key, rec = item
            kind = rec["registry_kind"]
            if kind == "npm":
                return key, check_npm_package(rec["name"], stale_years, fetch=fetch, now=now)
            if kind == "pub":
                return key, check_pub_package(rec["name"], stale_years, fetch=fetch, now=now)
            if kind == "maven":
                grp, art = rec["name"].split(":", 1)
                return key, check_maven_artifact(grp, art, stale_years, fetch=fetch, now=now)
            return key, None

        with ThreadPoolExecutor(max_workers=min(8, len(registry_targets))) as pool:
            futures = [pool.submit(_lookup, item) for item in registry_targets]
            for fut in as_completed(futures):
                key, info = fut.result()
                if info is not None:
                    records[key]["registry_info"] = info
                    registry_checked += 1
                    if info.get("status") == "error":
                        registry_errors += 1

    # ------------------------------------------------------------------
    # 7. EVALUATE, SORT, AND FORMAT RESULTS
    # ------------------------------------------------------------------
    evaluated = [evaluate_record(rec, stale_years) for rec in records.values()]
    evaluated.sort(
        key=lambda r: (
            r["severity_rank"],
            FRAMEWORK_SORT.get(r["framework"], 99),
            r["name"].lower(),
        )
    )

    counts = dict(
        total=len(evaluated),
        dependency_confusion=sum(1 for r in evaluated if "dependency_confusion" in r["flags"]),
        deprecated_or_discontinued=sum(
            1 for r in evaluated if "deprecated_or_discontinued" in r["flags"]
        ),
        unmaintained=sum(1 for r in evaluated if "unmaintained" in r["flags"]),
        code_orphaned=sum(1 for r in evaluated if "code_orphaned" in r["flags"]),
        private_maven_artifact=sum(1 for r in evaluated if "private_maven_artifact" in r["flags"]),
    )

    if only_flagged:
        items = [r for r in evaluated if r["flags"]]
    else:
        items = evaluated

    frameworks_label = ", ".join(detected_frameworks)
    summary = (
        f"Frameworks: {frameworks_label} · {counts['total']} plugins/dependencies · "
        f"{counts['dependency_confusion']} dependency confusion (404) · "
        f"{counts['deprecated_or_discontinued']} deprecated/discontinued · "
        f"{counts['unmaintained']} unmaintained (>={stale_years}y) · "
        f"{counts['code_orphaned']} code-orphaned"
    )
    human_note = (
        "Color legend — Red: unclaimed package (HTTP 404 dependency confusion risk); "
        "Amber: deprecated, discontinued, unmaintained/orphaned, or code-orphaned warning; "
        "Green: active and maintained upstream package."
    )
    scan_note = (
        f"Registry checks: {registry_checked} checked ({registry_errors} errors)"
        if check_registries
        else "Registry checks disabled (offline mode — using APK static checks + built-in EOL catalog)."
    )

    return dict(
        title="Plugin & Dependency Confusion Audit",
        summary=summary,
        human_note=human_note,
        scan_note=scan_note,
        frameworks=detected_frameworks,
        hermes=hermes_info,
        counts=counts,
        items=items,
        coverage=dict(
            app_package=app_package or None,
            frameworks_detected=detected_frameworks,
            host_queries=host.queries,
            check_registries=check_registries,
            registry_checked=registry_checked,
            registry_errors=registry_errors,
            stale_years=stale_years,
            limitations=LIMITATIONS,
        ),
    )


def main():
    request = json.loads(sys.stdin.buffer.readline(65537))
    try:
        if request.get("protocol") != 2 or request.get("method") != "project.analyze":
            raise ValueError("Requires RDX project plugin protocol 2")
        result = audit_project(
            Host(request),
            request.get("arguments", {}),
            request["project"],
        )
        response = dict(protocol=2, id=request["id"], result=result)
    except Exception as error:
        response = dict(protocol=2, id=request.get("id"), error=str(error))
    print(json.dumps(response), flush=True)


if __name__ == "__main__":
    main()
