import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

PLUGIN_DIR = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location("webview_sink_tracker", PLUGIN_DIR / "analyzer.py")
tracker = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = tracker
spec.loader.exec_module(tracker)


def dex_method(method, body, registers=8, inputs=1, access=0x1):
    return (
        f".method {method} // access=0x{access:x}\n"
        f".registers {registers} // inputs={inputs}\n"
        + body
    )


class FakeHost:
    def __init__(
        self,
        call_sites_by_method,
        dex_by_method,
        hierarchies=None,
        instantiations=None,
        exported_components=None,
        nav_deeplinks=None,
        implementations=None,
        type_references=None,
        nav_page_size=500,
        budget=450,
    ):
        self.call_sites_by_method = call_sites_by_method
        self.dex_by_method = dex_by_method
        self.hierarchies = hierarchies or {}
        self.instantiations = instantiations or {}
        self.exported_components = exported_components or []
        self.nav_deeplinks = nav_deeplinks or []
        self.implementations = implementations or {}
        self.type_references = type_references or {}
        self.nav_page_size = nav_page_size
        self.serial = 0
        self.budget = budget
        self.budget_exhausted = False

    def remaining(self):
        return max(0, self.budget - self.serial)

    def query(self, tool, args):
        if self.serial >= self.budget:
            self.budget_exhausted = True
            raise tracker.BudgetExceeded("budget reached")
        self.serial += 1
        if tool == "get_call_graph":
            rows = self.call_sites_by_method.get(args["method_id"], [])
            offset = args.get("offset", 0)
            limit = args.get("limit", 100)
            page = rows[offset : offset + limit]
            next_offset = offset + len(page) if offset + len(page) < len(rows) else None
            return {
                "call_sites": page,
                "matching_total": len(rows),
                "next_offset": next_offset,
                "scan_complete": True,
            }
        if tool == "get_method_source":
            text = self.dex_by_method[args["method_id"]]
            return {"text": text, "next_offset": None}
        if tool == "get_class_hierarchy":
            return self.hierarchies.get(args["class_id"], {})
        if tool == "find_instantiations":
            rows = self.instantiations.get(args["class_id"], [])
            return {"items": rows[: args.get("limit", 10)], "next_offset": None}
        if tool == "get_manifest_components":
            return {"items": list(self.exported_components), "next_offset": None}
        if tool == "list_nav_deeplinks":
            offset = args.get("offset", 0)
            limit = min(args.get("limit", 500), self.nav_page_size)
            page = self.nav_deeplinks[offset : offset + limit]
            next_offset = offset + len(page) if offset + len(page) < len(self.nav_deeplinks) else None
            return {"items": page, "next_offset": next_offset}
        if tool == "find_implementations":
            rows = [{"class_id": c} for c in self.implementations.get(args["class_id"], [])]
            return {"items": rows, "next_offset": None}
        if tool == "find_type_references":
            rows = self.type_references.get(args["class_name"], [])
            return {"items": rows[: args.get("limit", 40)], "next_offset": None}
        raise ValueError(f"unexpected tool {tool}")


class WebViewSinkTrackerTests(unittest.TestCase):
    def test_intent_extra_to_load_url_preserves_key_and_https_literals(self):
        method = "demo.WebActivity.onCreate(Landroid/os/Bundle;)V"
        dex = dex_method(
            method,
            '''
0000: invoke-virtual {v6}, demo.WebActivity.getIntent()Landroid/content/Intent;
0003: move-result-object v0
0004: const-string v1, "target_url"
0006: invoke-virtual {v0, v1}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
0009: move-result-object v2
000a: iget-object v3, v6, demo.WebActivity.webView:Landroid/webkit/WebView;
000c: invoke-virtual {v3, v2}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
000f: return-void
''',
            registers=8,
            inputs=2,
        )
        host = FakeHost(
            {
                "android.webkit.WebView.loadUrl(Ljava/lang/String;)V": [
                    {
                        "caller_method_id": method,
                        "call_site_offset": 0x0C,
                        "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V",
                    }
                ]
            },
            {method: dex},
        )
        res = tracker.track_sinks(host, {}, {"apk_sha256": "abc"})
        self.assertEqual(len(res["items"]), 1)
        item = res["items"][0]
        self.assertEqual(item["flow_classification"], "tainted_source")
        self.assertFalse(item["javascript_scheme"])
        categories = {s["category"] for s in item["sources"]}
        keys = {s["key"] for s in item["sources"]}
        self.assertIn("intent_extra", categories)
        self.assertIn("target_url", keys)
        self.assertIn("[TAINTED]", item["human"]["title"])

    def test_uri_query_parameter_through_string_builder_to_load_url_and_eval_js(self):
        method = "demo.DeepLinkActivity.handle(Landroid/content/Intent;)V"
        dex = dex_method(
            method,
            '''
0000: invoke-virtual {v7}, android.content.Intent.getData()Landroid/net/Uri;
0003: move-result-object v0
0004: const-string v1, "next"
0006: invoke-virtual {v0, v1}, android.net.Uri.getQueryParameter(Ljava/lang/String;)Ljava/lang/String;
0009: move-result-object v2
000a: new-instance v3, java.lang.StringBuilder
000c: const-string v4, "https://app.example.com/go?u="
000e: invoke-direct {v3, v4}, java.lang.StringBuilder.<init>(Ljava/lang/String;)V
0011: invoke-virtual {v3, v2}, java.lang.StringBuilder.append(Ljava/lang/String;)Ljava/lang/StringBuilder;
0014: invoke-virtual {v3}, java.lang.StringBuilder.toString()Ljava/lang/String;
0017: move-result-object v4
0018: invoke-virtual {v6, v4}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
001b: new-instance v3, java.lang.StringBuilder
001d: const-string v5, "window.open('"
001f: invoke-direct {v3, v5}, java.lang.StringBuilder.<init>(Ljava/lang/String;)V
0022: invoke-virtual {v3, v2}, java.lang.StringBuilder.append(Ljava/lang/String;)Ljava/lang/StringBuilder;
0025: invoke-virtual {v3}, java.lang.StringBuilder.toString()Ljava/lang/String;
0028: move-result-object v5
0029: const/4 v1, 0
002a: invoke-virtual {v6, v5, v1}, android.webkit.WebView.evaluateJavascript(Ljava/lang/String;Landroid/webkit/ValueCallback;)V
002d: return-void
''',
            registers=8,
            inputs=2,
        )
        host = FakeHost(
            {
                "android.webkit.WebView.loadUrl(Ljava/lang/String;)V": [
                    {
                        "caller_method_id": method,
                        "call_site_offset": 0x18,
                        "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V",
                    }
                ],
                "android.webkit.WebView.evaluateJavascript(Ljava/lang/String;Landroid/webkit/ValueCallback;)V": [
                    {
                        "caller_method_id": method,
                        "call_site_offset": 0x2A,
                        "callee_method_id": "android.webkit.WebView.evaluateJavascript(Ljava/lang/String;Landroid/webkit/ValueCallback;)V",
                    }
                ],
            },
            {method: dex},
        )
        res = tracker.track_sinks(host, {}, {"apk_sha256": "abc"})
        self.assertEqual(len(res["items"]), 2)
        # evaluateJavascript is ranked before loadUrl among tainted flows
        self.assertEqual(res["items"][0]["sink"]["name"], "evaluateJavascript")
        self.assertEqual(res["items"][1]["sink"]["name"], "loadUrl")
        for item in res["items"]:
            self.assertEqual(item["flow_classification"], "tainted_source")
            self.assertTrue(any(s["category"] == "uri_query_param" and s["key"] == "next" for s in item["sources"]))
        # Verify https:// URL literal was NOT truncated at '//'
        self.assertIn("https://app.example.com/go?u=", res["items"][1]["string_literals"])

    def test_javascript_scheme_in_load_url_is_flagged(self):
        method = "demo.Bridge.run(Landroid/content/Intent;)V"
        dex = dex_method(
            method,
            '''
0000: const-string v0, "payload"
0002: invoke-virtual {v5, v0}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
0005: move-result-object v1
0006: new-instance v2, java.lang.StringBuilder
0008: const-string v3, "javascript:notify("
000a: invoke-direct {v2, v3}, java.lang.StringBuilder.<init>(Ljava/lang/String;)V
000d: invoke-virtual {v2, v1}, java.lang.StringBuilder.append(Ljava/lang/String;)Ljava/lang/StringBuilder;
0010: invoke-virtual {v2}, java.lang.StringBuilder.toString()Ljava/lang/String;
0013: move-result-object v3
0014: invoke-virtual {v4, v3}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
0017: return-void
''',
            registers=6,
            inputs=2,
        )
        host = FakeHost(
            {
                "android.webkit.WebView.loadUrl(Ljava/lang/String;)V": [
                    {
                        "caller_method_id": method,
                        "call_site_offset": 0x14,
                        "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V",
                    }
                ]
            },
            {method: dex},
        )
        res = tracker.track_sinks(host, {}, {"apk_sha256": "abc"})
        item = res["items"][0]
        self.assertTrue(item["javascript_scheme"])
        self.assertIn("[TAINTED · JS]", item["human"]["title"])

    def test_interprocedural_caller_chain_and_helper_return_and_validation_hint(self):
        sink_method = "demo.Manager.initWebView(JLjava/lang/String;)V"
        mid_method = "demo.Manager.open(Ljava/lang/String;)V"
        entry_method = "demo.MainActivity.onCreate()V"
        helper_method = "demo.MainActivity.readExtraUrl()Ljava/lang/String;"

        sink_dex = dex_method(
            sink_method,
            '''
0000: iget-object v0, v1, demo.Manager.wv:Landroid/webkit/WebView;
0002: invoke-virtual {v0, v4}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
0005: return-void
''',
            registers=5,
            inputs=4,  # this(v1), long(v2,v3), String(v4)
        )
        mid_dex = dex_method(
            mid_method,
            '''
0000: const-string v0, "https://trusted.example"
0002: invoke-virtual {v4, v0}, java.lang.String.startsWith(Ljava/lang/String;)Z
0005: const-wide/16 v1, 0
0007: invoke-virtual {v3, v1, v2, v4}, demo.Manager.initWebView(JLjava/lang/String;)V
000a: return-void
''',
            registers=5,
            inputs=2,  # this(v3), String(v4)
        )
        entry_dex = dex_method(
            entry_method,
            '''
0000: invoke-virtual {v2}, demo.MainActivity.readExtraUrl()Ljava/lang/String;
0003: move-result-object v0
0004: iget-object v1, v2, demo.MainActivity.mgr:Ldemo/Manager;
0006: invoke-virtual {v1, v0}, demo.Manager.open(Ljava/lang/String;)V
0009: return-void
''',
            registers=3,
            inputs=1,
        )
        helper_dex = dex_method(
            helper_method,
            '''
0000: invoke-virtual {v2}, demo.MainActivity.getIntent()Landroid/content/Intent;
0003: move-result-object v0
0004: const-string v1, "redirect"
0006: invoke-virtual {v0, v1}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
0009: move-result-object v0
000a: return-object v0
''',
            registers=3,
            inputs=1,
        )
        host = FakeHost(
            {
                "android.webkit.WebView.loadUrl(Ljava/lang/String;)V": [
                    {
                        "caller_method_id": sink_method,
                        "call_site_offset": 0x02,
                        "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V",
                    }
                ],
                sink_method: [
                    {
                        "caller_method_id": mid_method,
                        "call_site_offset": 0x07,
                        "callee_method_id": sink_method,
                    }
                ],
                mid_method: [
                    {
                        "caller_method_id": entry_method,
                        "call_site_offset": 0x06,
                        "callee_method_id": mid_method,
                    }
                ],
            },
            {
                sink_method: sink_dex,
                mid_method: mid_dex,
                entry_method: entry_dex,
                helper_method: helper_dex,
            },
        )
        res = tracker.track_sinks(host, {"caller_depth": 3}, {"apk_sha256": "abc"})
        self.assertEqual(len(res["items"]), 1)
        item = res["items"][0]
        self.assertEqual(item["flow_classification"], "tainted_source")
        self.assertTrue(any(s["category"] == "intent_extra" and s["key"] == "redirect" for s in item["sources"]))
        self.assertTrue(any(v["check"] == "String.startsWith()" for v in item["validation_hints"]))
        self.assertGreaterEqual(len(item["trace_hops"]), 2)

    def test_load_data_post_url_headers_post_web_message_and_js_interface(self):
        method = "demo.MultiSink.run(Landroid/content/Intent;)V"
        dex = dex_method(
            method,
            '''
0000: const-string v0, "html"
0002: invoke-virtual {v7, v0}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
0005: move-result-object v1
0006: const-string v2, "text/html"
0008: const-string v3, "UTF-8"
000a: invoke-virtual {v6, v1, v2, v3}, android.webkit.WebView.loadData(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V
000d: new-instance v4, java.util.HashMap
000f: const-string v0, "X-Token"
0011: invoke-virtual {v4, v0, v1}, java.util.HashMap.put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;
0014: const-string v5, "https://example.com"
0016: invoke-virtual {v6, v5, v4}, android.webkit.WebView.loadUrl(Ljava/lang/String;Ljava/util/Map;)V
0019: invoke-virtual {v1}, java.lang.String.getBytes()[B
001c: move-result-object v2
001d: invoke-virtual {v6, v5, v2}, android.webkit.WebView.postUrl(Ljava/lang/String;[B)V
0020: new-instance v3, android.webkit.WebMessage
0022: invoke-direct {v3, v1}, android.webkit.WebMessage.<init>(Ljava/lang/String;)V
0025: invoke-virtual {v6, v3, v5}, android.webkit.WebView.postWebMessage(Landroid/webkit/WebMessage;Landroid/net/Uri;)V
0028: new-instance v2, demo.JsBridge
002a: const-string v3, "AndroidBridge"
002c: invoke-virtual {v6, v2, v3}, android.webkit.WebView.addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V
002f: return-void
''',
            registers=8,
            inputs=2,
        )
        host = FakeHost(
            {
                "android.webkit.WebView.loadData(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V": [
                    {"caller_method_id": method, "call_site_offset": 0x0A, "callee_method_id": "android.webkit.WebView.loadData(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"}
                ],
                "android.webkit.WebView.loadUrl(Ljava/lang/String;Ljava/util/Map;)V": [
                    {"caller_method_id": method, "call_site_offset": 0x16, "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;Ljava/util/Map;)V"}
                ],
                "android.webkit.WebView.postUrl(Ljava/lang/String;[B)V": [
                    {"caller_method_id": method, "call_site_offset": 0x1D, "callee_method_id": "android.webkit.WebView.postUrl(Ljava/lang/String;[B)V"}
                ],
                "android.webkit.WebView.postWebMessage(Landroid/webkit/WebMessage;Landroid/net/Uri;)V": [
                    {"caller_method_id": method, "call_site_offset": 0x25, "callee_method_id": "android.webkit.WebView.postWebMessage(Landroid/webkit/WebMessage;Landroid/net/Uri;)V"}
                ],
                "android.webkit.WebView.addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V": [
                    {"caller_method_id": method, "call_site_offset": 0x2C, "callee_method_id": "android.webkit.WebView.addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V"}
                ],
            },
            {method: dex},
        )
        res = tracker.track_sinks(host, {}, {"apk_sha256": "abc"})
        by_name = {item["sink"]["name"]: item for item in res["items"]}
        for name in ("loadData", "loadUrl", "postUrl", "postWebMessage"):
            self.assertEqual(by_name[name]["flow_classification"], "tainted_source", name)
            self.assertTrue(any(s["key"] == "html" for s in by_name[name]["sources"]), name)
        bridge = by_name["addJavascriptInterface"]
        self.assertEqual(bridge["flow_classification"], "js_interface")
        self.assertIn("demo.JsBridge", bridge["bridge_types"])
        self.assertIn("window.AndroidBridge", bridge["human"]["explanation"])

    def test_only_tainted_filters_constants_and_branch_join_keeps_may_taint(self):
        const_method = "demo.Help.show()V"
        branch_method = "demo.Branch.show(Landroid/content/Intent;Z)V"
        const_dex = dex_method(
            const_method,
            '''
0000: const-string v0, "https://docs.example.com/help"
0002: invoke-virtual {v1, v0}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
0005: return-void
''',
            registers=2,
            inputs=1,
        )
        branch_dex = dex_method(
            branch_method,
            '''
0000: if-eqz v5, @0009
0002: const-string v0, "url"
0004: invoke-virtual {v4, v0}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
0007: move-result-object v1
0008: goto @000b
0009: const-string v1, "https://default.example.com"
000b: invoke-virtual {v3, v1}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
000e: return-void
''',
            registers=6,
            inputs=3,
        )
        host = FakeHost(
            {
                "android.webkit.WebView.loadUrl(Ljava/lang/String;)V": [
                    {"caller_method_id": const_method, "call_site_offset": 0x02, "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V"},
                    {"caller_method_id": branch_method, "call_site_offset": 0x0B, "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V"},
                ]
            },
            {const_method: const_dex, branch_method: branch_dex},
        )
        all_res = tracker.track_sinks(host, {"include_js_interfaces": False}, {"apk_sha256": "abc"})
        self.assertEqual(len(all_res["items"]), 2)
        self.assertEqual(all_res["items"][0]["flow_classification"], "tainted_source")
        self.assertEqual(all_res["items"][1]["flow_classification"], "constant")

        host2 = FakeHost(host.call_sites_by_method, host.dex_by_method)
        tainted_only = tracker.track_sinks(
            host2, {"only_tainted": True, "include_js_interfaces": False}, {"apk_sha256": "abc"}
        )
        self.assertEqual(len(tainted_only["items"]), 1)
        self.assertEqual(tainted_only["items"][0]["method_id"], branch_method)

    def test_protocol2_stdio_round_trip(self):
        with subprocess.Popen(
            [sys.executable, str(PLUGIN_DIR / "analyzer.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as proc:
            try:
                req = {
                    "protocol": 2,
                    "id": 7,
                    "method": "project.analyze",
                    "project": {"apk_sha256": "deadbeef", "class_count": 1},
                    "arguments": {"include_js_interfaces": False},
                }
                proc.stdin.write(json.dumps(req) + "\n")
                proc.stdin.flush()
                while True:
                    line = proc.stdout.readline()
                    self.assertTrue(line, "plugin closed stdout unexpectedly")
                    msg = json.loads(line)
                    self.assertEqual(msg["protocol"], 2)
                    self.assertEqual(msg["id"], 7)
                    if msg.get("method") == "host.query":
                        reply = {
                            "protocol": 2,
                            "id": 7,
                            "query_id": msg["query_id"],
                            "result": {
                                "call_sites": [],
                                "matching_total": 0,
                                "next_offset": None,
                                "scan_complete": True,
                            },
                        }
                        proc.stdin.write(json.dumps(reply) + "\n")
                        proc.stdin.flush()
                    else:
                        self.assertIn("result", msg)
                        self.assertEqual(msg["result"]["items"], [])
                        self.assertEqual(msg["result"]["coverage"]["status"], "complete_supported_sinks")
                        break
            finally:
                proc.stdin.close()
                proc.wait(timeout=10)
            self.assertEqual(proc.returncode, 0)

    def test_r8_flow_collector_and_lambda_constructor_capture(self):
        # Case 1: R8-minified FlowCollector `b0b.emit` -> created by `f0b.invokeSuspend` (Function2)
        # -> created by `demo.WebPageFragment.onViewCreated`.
        emit_method = "b0b.emit(Ljava/lang/Object;Lkotlin/coroutines/Continuation;)Ljava/lang/Object;"
        f0b_method = "f0b.invokeSuspend(Ljava/lang/Object;)Ljava/lang/Object;"
        frag_method = "demo.WebPageFragment.onViewCreated()V"
        emit_dex = dex_method(
            emit_method,
            '''
0000: check-cast v6, android.content.Intent
0002: const-string v0, "extra_url"
0004: invoke-virtual {v6, v0}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
0007: move-result-object v1
0008: iget-object v2, v5, b0b.wv:Landroid/webkit/WebView;
000a: invoke-virtual {v2, v1}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
000d: return-object v1
''',
            registers=8,
            inputs=3,
        )

        # Case 2: Lambda constructor-captured field: `onCreate` passes getStringExtra("u") to
        # `new demo.Screen$$ExternalSyntheticLambda0(wv, url)` and `run()` loads `this.f$1`.
        lambda_method = "demo.Screen$$ExternalSyntheticLambda0.run()V"
        creator_method = "demo.Screen.onCreate()V"
        lambda_dex = dex_method(
            lambda_method,
            '''
0000: iget-object v0, v2, demo.Screen$$ExternalSyntheticLambda0.f$0:Landroid/webkit/WebView;
0002: iget-object v1, v2, demo.Screen$$ExternalSyntheticLambda0.f$1:Ljava/lang/String;
0004: invoke-virtual {v0, v1}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
0007: return-void
''',
            registers=3,
            inputs=1,
        )
        creator_dex = dex_method(
            creator_method,
            '''
0000: invoke-virtual {v4}, demo.Screen.getIntent()Landroid/content/Intent;
0003: move-result-object v0
0004: const-string v1, "u"
0006: invoke-virtual {v0, v1}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
0009: move-result-object v1
000a: new-instance v2, demo.Screen$$ExternalSyntheticLambda0
000c: iget-object v3, v4, demo.Screen.wv:Landroid/webkit/WebView;
000e: invoke-direct {v2, v3, v1}, demo.Screen$$ExternalSyntheticLambda0.<init>(Landroid/webkit/WebView;Ljava/lang/String;)V
0011: return-void
''',
            registers=5,
            inputs=1,
        )

        host = FakeHost(
            {
                "android.webkit.WebView.loadUrl(Ljava/lang/String;)V": [
                    {
                        "caller_method_id": emit_method,
                        "call_site_offset": 0x0A,
                        "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V",
                    },
                    {
                        "caller_method_id": lambda_method,
                        "call_site_offset": 0x04,
                        "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V",
                    },
                ]
            },
            {
                emit_method: emit_dex,
                lambda_method: lambda_dex,
                creator_method: creator_dex,
            },
            hierarchies={
                "b0b": {
                    "superclass": {"class_id": "java.lang.Object"},
                    "interfaces": [{"class_id": "kotlinx.coroutines.flow.FlowCollector"}],
                },
                "f0b": {
                    "superclass": {"class_id": "iq9"},
                    "interfaces": [{"class_id": "kotlin.jvm.functions.Function2"}],
                },
                "demo.WebPageFragment": {
                    "superclass": {"class_id": "androidx.fragment.app.Fragment"},
                    "interfaces": [],
                },
                "demo.Screen": {
                    "superclass": {"class_id": "android.app.Activity"},
                    "interfaces": [],
                },
            },
            instantiations={
                "b0b": [{"method_id": f0b_method, "call_site_offset": 71}],
                "f0b": [
                    {"method_id": "f0b.create(Ljava/lang/Object;Lkotlin/coroutines/Continuation;)Lkotlin/coroutines/Continuation;", "call_site_offset": 7},
                    {"method_id": frag_method, "call_site_offset": 30},
                ],
                "demo.Screen$$ExternalSyntheticLambda0": [
                    {"method_id": creator_method, "call_site_offset": 0x0A}
                ],
            },
        )
        res = tracker.track_sinks(host, {"caller_depth": 3, "include_js_interfaces": False}, {"apk_sha256": "abc"})
        by_method = {item["method_id"]: item for item in res["items"]}

        # FlowCollector b0b.emit connects back through f0b -> WebPageFragment (skipping f0b.create self-alloc)
        b0b_item = by_method[emit_method]
        self.assertEqual(b0b_item["flow_classification"], "tainted_source")
        hop_callers = [h["caller_method_id"] for h in b0b_item["trace_hops"]]
        self.assertIn(f0b_method, hop_callers)
        self.assertIn(frag_method, hop_callers)
        self.assertTrue(any("Callback creator:" in loc["label"] for loc in b0b_item["human"]["locations"]))

        # Constructor-captured lambda field connects Screen.onCreate getStringExtra("u") -> lambda.run loadUrl
        lam_item = by_method[lambda_method]
        self.assertEqual(lam_item["flow_classification"], "tainted_source")
        self.assertTrue(any(s["category"] == "intent_extra" and s["key"] == "u" for s in lam_item["sources"]))
        self.assertTrue(any(h["caller_method_id"] == creator_method for h in lam_item["trace_hops"]))

    def test_exported_and_externally_reachable_sinks_highlighted_red(self):
        m_exported_tainted = "demo.ExportedWeb.onCreate(Landroid/os/Bundle;)V"
        m_exported_const = "demo.ExportedWeb.loadStatic()V"
        m_helper = "demo.WebHelper.open(Ljava/lang/String;)V"
        m_entry = "demo.DeepLinkEntry.onCreate(Landroid/os/Bundle;)V"
        m_internal = "demo.InternalWeb.onCreate(Landroid/os/Bundle;)V"

        dex_map = {
            m_exported_tainted: dex_method(
                m_exported_tainted,
                '''
0000: invoke-virtual {v6}, demo.ExportedWeb.getIntent()Landroid/content/Intent;
0003: move-result-object v0
0004: const-string v1, "url"
0006: invoke-virtual {v0, v1}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
0009: move-result-object v2
000a: iget-object v3, v6, demo.ExportedWeb.wv:Landroid/webkit/WebView;
000c: invoke-virtual {v3, v2}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
000f: return-void
''',
                registers=8,
                inputs=2,
            ),
            m_exported_const: dex_method(
                m_exported_const,
                '''
0000: const-string v0, "https://static.example.com"
0002: iget-object v1, v3, demo.ExportedWeb.wv:Landroid/webkit/WebView;
0004: invoke-virtual {v1, v0}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
0007: return-void
''',
                registers=4,
                inputs=1,
            ),
            m_helper: dex_method(
                m_helper,
                '''
0000: iget-object v0, v2, demo.WebHelper.wv:Landroid/webkit/WebView;
0002: invoke-virtual {v0, v3}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
0005: return-void
''',
                registers=4,
                inputs=2,
            ),
            m_entry: dex_method(
                m_entry,
                '''
0000: invoke-virtual {v4}, demo.DeepLinkEntry.getIntent()Landroid/content/Intent;
0003: move-result-object v0
0004: const-string v1, "page"
0006: invoke-virtual {v0, v1}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
0009: move-result-object v1
000a: iget-object v2, v4, demo.DeepLinkEntry.helper:Ldemo/WebHelper;
000c: invoke-virtual {v2, v1}, demo.WebHelper.open(Ljava/lang/String;)V
000f: return-void
''',
                registers=6,
                inputs=2,
            ),
            m_internal: dex_method(
                m_internal,
                '''
0000: invoke-virtual {v6}, demo.InternalWeb.getIntent()Landroid/content/Intent;
0003: move-result-object v0
0004: const-string v1, "url"
0006: invoke-virtual {v0, v1}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
0009: move-result-object v2
000a: iget-object v3, v6, demo.InternalWeb.wv:Landroid/webkit/WebView;
000c: invoke-virtual {v3, v2}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
000f: return-void
''',
                registers=8,
                inputs=2,
            ),
        }

        host = FakeHost(
            {
                "android.webkit.WebView.loadUrl(Ljava/lang/String;)V": [
                    {"caller_method_id": m_internal, "call_site_offset": 0x0C, "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V"},
                    {"caller_method_id": m_exported_const, "call_site_offset": 0x04, "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V"},
                    {"caller_method_id": m_exported_tainted, "call_site_offset": 0x0C, "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V"},
                    {"caller_method_id": m_helper, "call_site_offset": 0x02, "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V"},
                ],
                m_helper: [
                    {"caller_method_id": m_entry, "call_site_offset": 0x0C, "callee_method_id": m_helper},
                ],
            },
            dex_map,
            exported_components=[
                {
                    "component_type": "activity",
                    "name": "demo.ExportedWeb",
                    "exported_state": {"effective": True},
                    "enabled": "true",
                    "permission": {
                        "declared": None,
                        "effective": None,
                        "protection_level": {"status": "none"},
                    },
                },
                {
                    "component_type": "receiver",
                    "name": "demo.InternalWeb",
                    "exported_state": {"effective": True},
                    "enabled": "true",
                    "permission": {
                        "declared": "android.permission.DUMP",
                        "effective": "android.permission.DUMP",
                        "protection_level": {"base": "signature", "status": "resolved"},
                    },
                },
                {
                    "component_type": "activity",
                    "name": "demo.DeepLinkEntry",
                    "exported_state": {"effective": True},
                    "enabled": "true",
                },
            ],
        )
        res = tracker.track_sinks(host, {"include_js_interfaces": False}, {"apk_sha256": "abc"})
        by_method = {item["method_id"]: item for item in res["items"]}

        # Directly exported tainted sink -> red EXPORTED
        self.assertEqual(by_method[m_exported_tainted]["human"].get("highlight"), "red")
        self.assertEqual(by_method[m_exported_tainted]["human"].get("badge"), "EXPORTED")

        # Helper called from exported DeepLinkEntry -> red (EXPORTED since source is in DeepLinkEntry)
        self.assertEqual(by_method[m_helper]["human"].get("highlight"), "red")
        self.assertEqual(by_method[m_helper]["external_exposure"]["component"], "demo.DeepLinkEntry")

        # Exported component with hardcoded constant URL -> NOT highlighted red
        self.assertNotIn("highlight", by_method[m_exported_const]["human"])
        self.assertTrue(by_method[m_exported_const]["external_exposure"]["externally_reachable"])

        # Non-exported tainted component -> NOT highlighted red, sorted after highlighted ones
        self.assertNotIn("highlight", by_method[m_internal]["human"])
        self.assertEqual(res["coverage"]["externally_reachable_findings"], 2)
        self.assertEqual(res["items"][0]["human"].get("highlight"), "red")
        self.assertEqual(res["items"][1]["human"].get("highlight"), "red")

    def test_disabled_exported_const_class_launch_instantiation_nav_dicts_and_amber_dynamic(self):
        m_disabled = "demo.DisabledExportedWeb.onCreate(Landroid/os/Bundle;)V"
        m_launched = "demo.SsoWebViewActivity.onCreate(Landroid/os/Bundle;)V"
        m_router = "demo.AuthRouter.openWeb(Landroid/content/Context;Landroid/net/Uri;)V"
        m_exported_entry = "demo.ExportedDeepLink.onCreate(Landroid/os/Bundle;)V"
        m_client = "demo.CustomWebClient.shouldOverrideUrlLoading(Landroid/webkit/WebView;Ljava/lang/String;)Z"
        m_nav_frag = "demo.NavWebFragment.onViewCreated()V"

        dex_map = {
            m_disabled: dex_method(
                m_disabled,
                '''
0000: invoke-virtual {v6}, demo.DisabledExportedWeb.getIntent()Landroid/content/Intent;
0003: move-result-object v0
0004: const-string v1, "u"
0006: invoke-virtual {v0, v1}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
0009: move-result-object v2
000a: iget-object v3, v6, demo.DisabledExportedWeb.wv:Landroid/webkit/WebView;
000c: invoke-virtual {v3, v2}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
000f: return-void
''',
                registers=8,
                inputs=2,
            ),
            m_launched: dex_method(
                m_launched,
                '''
0000: invoke-virtual {v6}, demo.SsoWebViewActivity.getIntent()Landroid/content/Intent;
0003: move-result-object v0
0004: const-string v1, "target"
0006: invoke-virtual {v0, v1}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
0009: move-result-object v2
000a: iget-object v3, v6, demo.SsoWebViewActivity.wv:Landroid/webkit/WebView;
000c: invoke-virtual {v3, v2}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
000f: return-void
''',
                registers=8,
                inputs=2,
            ),
            m_client: dex_method(
                m_client,
                '''
0000: invoke-virtual {v3, v4}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
0003: return-void
''',
                registers=5,
                inputs=3,
            ),
            m_nav_frag: dex_method(
                m_nav_frag,
                '''
0000: iget-object v0, v2, demo.NavWebFragment.wv:Landroid/webkit/WebView;
0002: iget-object v1, v2, demo.NavWebFragment.url:Ljava/lang/String;
0004: invoke-virtual {v0, v1}, android.webkit.WebView.loadUrl(Ljava/lang/String;)V
0007: return-void
''',
                registers=3,
                inputs=1,
            ),
        }

        host = FakeHost(
            call_sites_by_method={
                "android.webkit.WebView.loadUrl(Ljava/lang/String;)V": [
                    {"caller_method_id": m_disabled, "call_site_offset": 0x0C, "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V"},
                    {"caller_method_id": m_launched, "call_site_offset": 0x0C, "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V"},
                    {"caller_method_id": m_client, "call_site_offset": 0x00, "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V"},
                    {"caller_method_id": m_nav_frag, "call_site_offset": 0x04, "callee_method_id": "android.webkit.WebView.loadUrl(Ljava/lang/String;)V"},
                ],
                m_router: [
                    {"caller_method_id": m_exported_entry, "call_site_offset": 0x10, "callee_method_id": m_router},
                ],
            },
            dex_by_method=dex_map,
            exported_components=[
                {
                    "component_type": "activity",
                    "name": "demo.DisabledExportedWeb",
                    "exported_state": {"effective": True},
                    "enabled": "false",
                },
                {
                    "component_type": "activity",
                    "name": "demo.ExportedDeepLink",
                    "exported_state": {"effective": True},
                    "enabled": "true",
                },
            ],
            nav_deeplinks=[
                {"kind": "graph_entry", "destination_class": {"value": "demo.IgnoreMe"}, "uri_pattern": None},
                {
                    "kind": "deep_link",
                    "destination_tag": "fragment",
                    "destination_class": {"raw": "demo.NavWebFragment", "status": "literal", "value": "demo.NavWebFragment"},
                    "uri_pattern": {"raw": "@0x7f150001", "status": "resolved", "value": "demo://web/{url}"},
                },
            ],
            nav_page_size=1,
            instantiations={
                "demo.CustomWebClient": [
                    {"method_id": m_exported_entry, "call_site_offset": 0x08},
                ],
            },
            type_references={
                "demo.SsoWebViewActivity": [
                    {"reference_kind": "instruction", "opcode_value": 28, "method_id": m_router},
                ],
            },
        )

        res = tracker.track_sinks(host, {"include_js_interfaces": False}, {"apk_sha256": "abc"})
        by_method = {item["method_id"]: item for item in res["items"]}

        # 1. Cross-activity const-class launch -> RED + launched_from_exported
        self.assertEqual(by_method[m_launched]["external_exposure"]["reason"], "launched_from_exported")
        self.assertEqual(by_method[m_launched]["external_exposure"]["component"], "demo.ExportedDeepLink")
        self.assertEqual(by_method[m_launched]["human"].get("highlight"), "red")

        # 2. Initially disabled exported component -> AMBER + EXPORTED (DISABLED)
        self.assertTrue(by_method[m_disabled]["external_exposure"]["initially_disabled"])
        self.assertEqual(by_method[m_disabled]["human"].get("highlight"), "amber")
        self.assertEqual(by_method[m_disabled]["human"].get("badge"), "EXPORTED (DISABLED)")
        obs_vals = " ".join(o["value"] for o in by_method[m_disabled]["human"]["observations"])
        self.assertIn("initially disabled in manifest", obs_vals)

        # 3. WebViewClient instantiated by exported Activity -> AMBER [DYNAMIC]
        self.assertEqual(by_method[m_client]["flow_classification"], "dynamic_unresolved")
        self.assertTrue(by_method[m_client]["external_exposure"]["externally_reachable"])
        self.assertEqual(by_method[m_client]["external_exposure"]["component"], "demo.ExportedDeepLink")
        self.assertEqual(by_method[m_client]["human"].get("highlight"), "amber")

        # 4. Paginated dict-shaped list_nav_deeplinks -> AMBER [DYNAMIC] without TypeError crash
        self.assertEqual(by_method[m_nav_frag]["external_exposure"]["reason"], "nav_deeplink")
        self.assertIn("demo://web/{url}", by_method[m_nav_frag]["external_exposure"]["routes"])
        self.assertEqual(by_method[m_nav_frag]["human"].get("highlight"), "amber")

        # Ranking: red first, then amber
        self.assertEqual(res["items"][0]["method_id"], m_launched)
        self.assertEqual(res["coverage"]["externally_reachable_red"], 1)
        self.assertEqual(res["coverage"]["externally_reachable_amber"], 3)
        self.assertEqual(res["coverage"]["externally_reachable_findings"], 4)


if __name__ == "__main__":
    unittest.main()
