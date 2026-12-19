from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import analyzer


class FakeHost:
    def __init__(
        self,
        resources=None,
        text_files=None,
        manifest_xml='<manifest package="com.acme.shop"/>',
        implementations=None,
        annotations=None,
        methods=None,
        method_sources=None,
        dex_strings=None,
        inspected_assets=None,
    ):
        self.resources = resources or []
        self.text_files = text_files or {}
        self.manifest_xml = manifest_xml
        self.implementations = implementations or {}
        self.annotations = annotations or {}
        self.methods = methods or {}
        self.method_sources = method_sources or {}
        self.dex_strings = dex_strings or {}
        self.inspected_assets = inspected_assets or {}
        self.queries = 0

    def query(self, tool, **args):
        self.queries += 1
        if tool == "get_all_resource_file_names":
            q = args.get("query", "")
            matched = [dict(path=p) for p in self.resources if q in p]
            return dict(items=matched, next_offset=None)
        if tool == "get_resource_file":
            path = args["resource_path"]
            if path not in self.text_files:
                raise RuntimeError("RESOURCE_NOT_FOUND")
            return dict(text=self.text_files[path], next_offset=None)
        if tool == "get_android_manifest":
            return dict(xml=self.manifest_xml, next_offset=None)
        if tool == "find_implementations":
            t = args["class_id"]
            items = [dict(class_id=c) for c in self.implementations.get(t, [])]
            return dict(items=items, next_offset=None)
        if tool == "find_annotation_usages":
            ann = args["annotation_type"]
            return dict(items=self.annotations.get(ann, []), next_offset=None)
        if tool == "get_methods_of_class":
            cid = args["class_id"]
            if cid not in self.methods:
                raise RuntimeError("SYMBOL_NOT_FOUND")
            return dict(items=[dict(method_id=m) for m in self.methods[cid]], next_offset=None)
        if tool == "get_method_source":
            mid = args["method_id"]
            return dict(text=self.method_sources.get(mid, ""), next_offset=None)
        if tool == "get_dex_strings":
            cid = args["class_id"]
            return dict(
                items=[dict(string_index=i, value=s) for i, s in enumerate(self.dex_strings.get(cid, []))],
                next_offset=None,
            )
        if tool == "inspect_archive_asset":
            path = args["resource_path"]
            if path not in self.inspected_assets:
                raise RuntimeError("RESOURCE_NOT_FOUND")
            return self.inspected_assets[path]
        raise RuntimeError(f"Unexpected tool {tool}")


NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


class DependencyConfusionAuditorTests(unittest.TestCase):
    def test_plugin_manifest_schema(self):
        manifest = json.loads(
            (Path(__file__).resolve().parents[1] / "plugin.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["protocol"], 2)
        self.assertEqual(manifest["id"], "dependency-confusion-auditor")
        self.assertEqual(manifest["capability"], "project.analyze")

    def test_cordova_dependency_confusion_and_code_orphan(self):
        cordova_js = """
cordova.define('cordova/plugin_list', function(require, exports, module) {
  module.exports = [
    {"id": "acme-internal-pay.Pay", "file": "plugins/acme-internal-pay/www/pay.js", "pluginId": "acme-internal-pay"},
    {"id": "cordova-plugin-whitelist.wl", "file": "plugins/cordova-plugin-whitelist/whitelist.js", "pluginId": "cordova-plugin-whitelist"}
  ];
  module.exports.metadata = {
    "acme-internal-pay": "1.2.0",
    "cordova-plugin-whitelist": "1.3.5",
    "old-abandoned-plugin": "0.9.1"
  };
});
"""
        config_xml = """
<widget>
  <feature name="MissingBridge">
    <param name="android-package" value="com.acme.MissingCordovaPlugin" />
  </feature>
  <feature name="ActiveBridge">
    <param name="android-package" value="com.acme.ActiveCordovaPlugin" />
  </feature>
</widget>
"""
        host = FakeHost(
            resources=[
                "assets/www/cordova_plugins.js",
                "res/xml/config.xml",
            ],
            text_files={
                "assets/www/cordova_plugins.js": cordova_js,
                "res/xml/config.xml": config_xml,
            },
            implementations={
                "org.apache.cordova.CordovaPlugin": [
                    "com.acme.ActiveCordovaPlugin",
                    "com.acme.LeftoverCordovaPlugin",
                ]
            },
            methods={
                "com.acme.ActiveCordovaPlugin": ["com.acme.ActiveCordovaPlugin.execute()Z"],
                "com.acme.LeftoverCordovaPlugin": ["com.acme.LeftoverCordovaPlugin.execute()Z"],
            },
        )

        def fake_fetch(url):
            if "acme-internal-pay" in url:
                return 404, b""
            if "cordova-plugin-whitelist" in url:
                return 200, json.dumps(
                    {
                        "dist-tags": {"latest": "1.3.5"},
                        "versions": {"1.3.5": {"deprecated": "Merged into cordova-android 10"}},
                        "time": {"1.3.5": "2021-06-01T00:00:00Z"},
                    }
                ).encode()
            if "old-abandoned-plugin" in url:
                return 200, json.dumps(
                    {
                        "dist-tags": {"latest": "0.9.1"},
                        "versions": {"0.9.1": {}},
                        "time": {"0.9.1": "2020-01-10T00:00:00Z"},
                    }
                ).encode()
            return 404, b""

        res = analyzer.audit_project(host, {}, {}, fetch=fake_fetch, now=NOW)
        self.assertIn("Cordova", res["frameworks"])
        by_name = {item["name"]: item for item in res["items"]}

        # Unclaimed npm package -> red dependency confusion
        self.assertIn("dependency_confusion", by_name["acme-internal-pay"]["flags"])
        self.assertEqual(by_name["acme-internal-pay"]["human"]["highlight"], "red")

        # Deprecated plugin -> amber warning (exists on npm; not dependency confusion)
        self.assertIn("deprecated_or_discontinued", by_name["cordova-plugin-whitelist"]["flags"])
        self.assertEqual(by_name["cordova-plugin-whitelist"]["human"]["highlight"], "amber")

        # Stale (>2y) plugin -> amber unmaintained warning
        self.assertIn("unmaintained", by_name["old-abandoned-plugin"]["flags"])
        self.assertEqual(by_name["old-abandoned-plugin"]["human"]["highlight"], "amber")

        # Missing native class & unregistered DEX plugin -> code_orphaned
        self.assertIn("code_orphaned", by_name["MissingBridge"]["flags"])
        self.assertIn("code_orphaned", by_name["LeftoverCordovaPlugin"]["flags"])

    def test_flutter_notices_pub_confusion_and_unregistered_plugin(self):
        host = FakeHost(
            resources=[
                "lib/arm64-v8a/libflutter.so",
                "assets/flutter_assets/NOTICES.Z",
            ],
            manifest_xml='<manifest package="com.acme.shop"/>',
            implementations={
                "io.flutter.embedding.engine.plugins.FlutterPlugin": [
                    "com.acme.RegisteredFlutterPlugin",
                    "com.acme.OrphanedFlutterPlugin",
                ]
            },
            methods={
                "io.flutter.plugins.GeneratedPluginRegistrant": [
                    "io.flutter.plugins.GeneratedPluginRegistrant.registerWith(Lio/flutter/embedding/engine/FlutterEngine;)V"
                ],
            },
            method_sources={
                "io.flutter.plugins.GeneratedPluginRegistrant.registerWith(Lio/flutter/embedding/engine/FlutterEngine;)V": (
                    "0000: new-instance v0, Lcom/acme/RegisteredFlutterPlugin;\n"
                )
            },
            inspected_assets={
                "assets/flutter_assets/NOTICES.Z": {
                    "kind": "flutter_notices",
                    "packages": [
                        "flutter",
                        "shop",
                        "acme_internal_flutter_auth",
                        "connectivity",
                        "shared_preferences",
                    ],
                }
            },
        )

        def fake_fetch(url):
            if "acme_internal_flutter_auth" in url:
                return 404, b""
            if "connectivity" in url:
                return 200, json.dumps(
                    {
                        "isDiscontinued": True,
                        "replacedBy": "connectivity_plus",
                        "latest": {"version": "3.0.6", "published": "2021-05-01T00:00:00Z"},
                    }
                ).encode()
            if "shared_preferences" in url:
                return 200, json.dumps(
                    {
                        "isDiscontinued": False,
                        "latest": {"version": "2.3.3", "published": "2026-10-01T00:00:00Z"},
                    }
                ).encode()
            return 404, b""

        res = analyzer.audit_project(host, {}, {}, fetch=fake_fetch, now=NOW)
        self.assertIn("Flutter", res["frameworks"])
        by_name = {item["name"]: item for item in res["items"]}

        # Builtin SDK skipped
        self.assertNotIn("flutter", by_name)
        # App root package not falsely flagged as dependency confusion
        self.assertNotIn("dependency_confusion", by_name["shop"]["flags"])
        # Internal pub package 404 -> red dependency confusion
        self.assertIn("dependency_confusion", by_name["acme_internal_flutter_auth"]["flags"])
        self.assertEqual(by_name["acme_internal_flutter_auth"]["human"]["highlight"], "red")
        # Discontinued pub package
        self.assertIn("deprecated_or_discontinued", by_name["connectivity"]["flags"])
        # Active package verified on pub.dev -> green
        self.assertEqual(by_name["shared_preferences"]["flags"], [])
        self.assertEqual(by_name["shared_preferences"]["human"]["highlight"], "green")
        # Unregistered FlutterPlugin flagged as code_orphaned
        self.assertIn("code_orphaned", by_name["OrphanedFlutterPlugin"]["flags"])
        self.assertEqual(by_name["RegisteredFlutterPlugin"]["flags"], [])

    def test_react_native_hermes_and_capacitor_and_maven_offline(self):
        host = FakeHost(
            resources=[
                "assets/index.android.bundle",
                "assets/capacitor.plugins.json",
                "META-INF/androidx.core_core.version",
                "META-INF/com.acme_secret-sdk.version",
            ],
            text_files={
                "assets/capacitor.plugins.json": json.dumps(
                    [{"pkg": "@acme/cap-vault", "classpath": "com.acme.CapVaultPlugin"}]
                ),
                "META-INF/androidx.core_core.version": "1.13.1\n",
                "META-INF/com.acme_secret-sdk.version": "2.0.0\n",
            },
            implementations={
                "com.facebook.react.ReactPackage": [
                    "com.acme.LinkedPackage",
                    "com.acme.DeadPackage",
                ],
                "com.facebook.react.bridge.ReactContextBaseJavaModule": [
                    "com.other.UnusedBridgeModule",
                ],
            },
            annotations={
                "com.facebook.react.module.annotations.ReactModule": [
                    {
                        "class_id": "com.other.UnusedBridgeModule",
                        "values": {"name": "UnusedBridge"},
                    }
                ]
            },
            methods={
                "com.facebook.react.PackageList": [
                    "com.facebook.react.PackageList.getPackages()Ljava/util/ArrayList;"
                ],
                "com.acme.CapVaultPlugin": ["com.acme.CapVaultPlugin.load()V"],
            },
            method_sources={
                "com.facebook.react.PackageList.getPackages()Ljava/util/ArrayList;": (
                    "0000: new-instance v1, Lcom/acme/LinkedPackage;\n"
                )
            },
            inspected_assets={
                "assets/index.android.bundle": {
                    "kind": "rn_bundle",
                    "is_hermes": True,
                    "hermes_version": 96,
                    "npm_packages": ["react-native-camera", "@acme/rn-internal-sdk"],
                    "native_modules": ["RNCWebView"],
                    "native_components": [],
                }
            },
        )

        # Offline mode should still detect curated EOL (react-native-camera) + code orphans.
        res_offline = analyzer.audit_project(
            host,
            {"check_registries": False, "only_flagged": True, "include_android_maven": True},
            {},
            now=NOW,
        )
        self.assertIn("React Native", res_offline["frameworks"])
        self.assertIn("Capacitor", res_offline["frameworks"])
        self.assertEqual(res_offline["hermes"]["hermes_version"], 96)
        flagged_names = {item["name"] for item in res_offline["items"]}
        self.assertIn("react-native-camera", flagged_names)
        self.assertIn("DeadPackage", flagged_names)
        self.assertIn("UnusedBridgeModule", flagged_names)

        # Online mode should flag unclaimed scoped npm & private Maven artifact (without flagging androidx).
        def fake_fetch(url):
            if "registry.npmjs.org" in url and "search" in url:
                return 200, json.dumps({"total": 0}).encode()
            if "repo1.maven.org" in url:
                return 404, b""
            return 404, b""

        res_online = analyzer.audit_project(
            host,
            {"check_registries": True, "include_android_maven": True},
            {},
            fetch=fake_fetch,
            now=NOW,
        )
        by_name = {item["name"]: item for item in res_online["items"]}
        self.assertIn("dependency_confusion", by_name["@acme/rn-internal-sdk"]["flags"])
        self.assertIn("dependency_confusion", by_name["@acme/cap-vault"]["flags"])
        self.assertIn("private_maven_artifact", by_name["com.acme:secret-sdk"]["flags"])
        # Vendor androidx artifact is NOT queried/flagged as private_maven_artifact.
        self.assertEqual(by_name["androidx.core:core"]["flags"], [])

    def test_expo_modules_grouping_and_custom_module_detection(self):
        host = FakeHost(
            resources=["assets/index.android.bundle"],
            implementations={
                "com.facebook.react.ReactPackage": [
                    "com.horcrux.svg.SvgPackage",
                    "expo.modules.ExpoModulesPackage",
                ],
                "expo.modules.kotlin.modules.Module": [
                    "expo.modules.notifications.badge.BadgeModule",
                    "expo.modules.notifications.tokens.PushTokenModule",
                    "expo.modules.securestore.SecureStoreModule",
                    "expo.modules.tomorrowlandradio.RadioModule",
                    "expo.modules.barcodescanner.BarCodeScannerModule",
                ],
            },
            methods={
                "com.facebook.react.PackageList": [
                    "com.facebook.react.PackageList.getPackages()Ljava/util/ArrayList;"
                ],
                "expo.modules.ExpoModulesPackageList": [
                    "expo.modules.ExpoModulesPackageList.<clinit>()V"
                ],
            },
            method_sources={
                "com.facebook.react.PackageList.getPackages()Ljava/util/ArrayList;": (
                    "0000: new-instance v2, com.horcrux.svg.SvgPackage\n"
                    "0010: new-instance v2, expo.modules.ExpoModulesPackage\n"
                ),
                "expo.modules.ExpoModulesPackageList.<clinit>()V": (
                    "0010: const-class v0, expo.modules.notifications.badge.BadgeModule\n"
                    "0020: const-class v0, expo.modules.notifications.tokens.PushTokenModule\n"
                    "0030: const-class v0, expo.modules.securestore.SecureStoreModule\n"
                    "0040: const-class v0, expo.modules.tomorrowlandradio.RadioModule\n"
                ),
            },
        )
        res = analyzer.audit_project(host, {"check_registries": False}, {}, now=NOW)
        self.assertIn("React Native", res["frameworks"])
        self.assertIn("Expo", res["frameworks"])
        by_name = {item["name"]: item for item in res["items"]}
        self.assertIn("react-native-svg", by_name)
        self.assertIn("expo-notifications", by_name)
        self.assertEqual(
            sorted(by_name["expo-notifications"]["native_modules"]),
            ["BadgeModule", "PushTokenModule"],
        )
        self.assertIn("expo-secure-store", by_name)
        self.assertIn("expo.modules.tomorrowlandradio", by_name)
        # BarCodeScannerModule is both curated deprecated AND missing from ExpoModulesPackageList.
        self.assertIn("expo-barcode-scanner", by_name)
        self.assertIn("deprecated_or_discontinued", by_name["expo-barcode-scanner"]["flags"])
        self.assertIn("code_orphaned", by_name["expo-barcode-scanner"]["flags"])


if __name__ == "__main__":
    unittest.main()
