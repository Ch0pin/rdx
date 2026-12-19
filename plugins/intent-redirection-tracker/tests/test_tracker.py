import json
import pathlib
import subprocess
import sys
import unittest

PLUGIN_DIR = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_DIR))
import analyzer  # noqa: E402


class FakeHost:
    def __init__(
        self,
        call_sites,
        dex_by_method,
        class_methods=None,
        exported_components=None,
        nav_deeplinks=None,
        implementations=None,
        instantiations=None,
        type_references=None,
        nav_page_size=500,
        budget=450,
    ):
        self.call_sites = call_sites
        self.dex_by_method = dex_by_method
        self.class_methods = class_methods or {}
        self.exported_components = exported_components or []
        self.nav_deeplinks = nav_deeplinks or []
        self.implementations = implementations or {}
        self.instantiations = instantiations or {}
        self.type_references = type_references or {}
        self.nav_page_size = nav_page_size
        self.budget = budget
        self.serial = 0
        self.budget_exhausted = False
        self.queries = []

    def remaining(self):
        return max(0, self.budget - self.serial)

    def query(self, tool, arguments):
        if self.serial >= self.budget:
            self.budget_exhausted = True
            raise analyzer.BudgetExceeded("budget")
        self.serial += 1
        self.queries.append((tool, arguments))
        if tool == "get_call_graph":
            target = arguments["method_id"]
            prefix = arguments.get("package_prefix", "")
            rows = [
                row
                for row in self.call_sites.get(target, [])
                if not prefix or row["caller_method_id"].startswith(prefix)
            ]
            offset = arguments.get("offset", 0)
            limit = arguments.get("limit", 100)
            page = rows[offset : offset + limit]
            next_offset = offset + limit if offset + limit < len(rows) else None
            return dict(
                call_sites=page,
                matching_total=len(rows),
                next_offset=next_offset,
                scan_complete=True,
            )
        if tool == "get_method_source":
            method_id = arguments["method_id"]
            if method_id not in self.dex_by_method:
                raise ValueError("SYMBOL_NOT_FOUND")
            return dict(text=self.dex_by_method[method_id], next_offset=None)
        if tool == "get_methods_of_class":
            cls = arguments["class_id"]
            return dict(
                items=[dict(method_id=m) for m in self.class_methods.get(cls, [])],
                next_offset=None,
            )
        if tool == "get_manifest_components":
            return dict(items=list(self.exported_components), next_offset=None)
        if tool == "list_nav_deeplinks":
            offset = arguments.get("offset", 0)
            limit = min(arguments.get("limit", 500), self.nav_page_size)
            page = self.nav_deeplinks[offset : offset + limit]
            next_offset = offset + len(page) if offset + len(page) < len(self.nav_deeplinks) else None
            return dict(items=page, next_offset=next_offset)
        if tool == "find_implementations":
            cls = arguments["class_id"]
            return dict(
                items=[dict(class_id=c) for c in self.implementations.get(cls, [])],
                next_offset=None,
            )
        if tool == "find_instantiations":
            cls = arguments["class_id"]
            return dict(
                items=self.instantiations.get(cls, [])[: arguments.get("limit", 10)],
                next_offset=None,
            )
        if tool == "find_type_references":
            cls = arguments["class_name"]
            return dict(
                items=self.type_references.get(cls, [])[: arguments.get("limit", 40)],
                next_offset=None,
            )
        raise ValueError(f"Unsupported tool: {tool}")


PROJECT = dict(apk_sha256="deadbeef0123456789")


class IntentRedirectionTrackerTests(unittest.TestCase):
    def test_parcelable_extra_to_start_activity_and_skips_non_intent_parcelable(self):
        on_create = "com.example.ProxyActivity.onCreate(Landroid/os/Bundle;)V"
        dex = """
        .method public onCreate(Landroid/os/Bundle;)V // access=0x0001
        .registers 6 // inputs=2
        0000: invoke-virtual {v4}, com.example.ProxyActivity.getIntent()Landroid/content/Intent;
        0003: move-result-object v0
        0004: const-string v1, "next_intent"
        0006: invoke-virtual {v0, v1}, android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;
        0009: move-result-object v2
        000a: check-cast v2, Landroid/content/Intent;
        000c: invoke-virtual {v4, v2}, com.example.ProxyActivity.startActivity(Landroid/content/Intent;)V
        000f: const-string v1, "photo_uri"
        0011: invoke-virtual {v0, v1}, android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;
        0014: move-result-object v3
        0015: check-cast v3, Landroid/net/Uri;
        0017: return-void
        """
        host = FakeHost(
            call_sites={
                "android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;": [
                    dict(caller_method_id=on_create, call_site_offset=0x0006, dex_entry="classes.dex"),
                    dict(caller_method_id=on_create, call_site_offset=0x0011, dex_entry="classes.dex"),
                ]
            },
            dex_by_method={on_create: dex},
        )
        result = analyzer.track_redirections(host, {}, PROJECT)
        self.assertEqual(len(result["items"]), 1)
        self.assertEqual(result["coverage"]["skipped_non_intent_parcelables"], 1)
        item = result["items"][0]
        self.assertEqual(item["classification"], "parcelable_intent_to_sink")
        self.assertEqual(item["fetch"]["extra_key"], "next_intent")
        self.assertEqual(item["fetch"]["offset"], 0x0006)
        self.assertEqual(len(item["sinks"]), 1)
        self.assertEqual(item["sinks"][0]["name"], "startActivity")
        self.assertEqual(item["sinks"][0]["offset"], 0x000C)
        self.assertIn("REDIRECTION · PARCELABLE", item["human"]["title"])

    def test_android13_typed_parcelable_and_intent_compat_and_bundle_to_multiple_sinks(self):
        typed_method = "com.example.ModernRouter.route(Landroid/content/Intent;Landroid/os/Bundle;)V"
        dex = """
        .method public route(Landroid/content/Intent;Landroid/os/Bundle;)V // access=0x0001
        .registers 7 // inputs=3
        0000: const-string v0, "target_service"
        0002: const-class v1, Landroid/content/Intent;
        0004: invoke-virtual {v5, v0, v1}, android.content.Intent.getParcelableExtra(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;
        0007: move-result-object v2
        0008: check-cast v2, Landroid/content/Intent;
        000a: invoke-virtual {v4, v2}, com.example.ModernRouter.startService(Landroid/content/Intent;)Landroid/content/ComponentName;
        000d: const-string v0, "compat_next"
        000f: invoke-static {v5, v0, v1}, androidx.core.content.IntentCompat.getParcelableExtra(Landroid/content/Intent;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;
        0012: move-result-object v2
        0013: check-cast v2, Landroid/content/Intent;
        0015: const/4 v3, 0
        0016: invoke-static {v4, v3, v2, v3}, android.app.PendingIntent.getActivity(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;
        0019: const-string v0, "bundle_next"
        001b: invoke-virtual {v6, v0}, android.os.Bundle.getParcelable(Ljava/lang/String;)Landroid/os/Parcelable;
        001e: move-result-object v2
        001f: check-cast v2, Landroid/content/Intent;
        0021: const/4 v3, -1
        0022: invoke-virtual {v4, v3, v2}, com.example.ModernRouter.setResult(ILandroid/content/Intent;)V
        0025: return-void
        """
        host = FakeHost(
            call_sites={
                "android.content.Intent.getParcelableExtra(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;": [
                    dict(caller_method_id=typed_method, call_site_offset=0x0004),
                ],
                "androidx.core.content.IntentCompat.getParcelableExtra(Landroid/content/Intent;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;": [
                    dict(caller_method_id=typed_method, call_site_offset=0x000F),
                ],
                "android.os.Bundle.getParcelable(Ljava/lang/String;)Landroid/os/Parcelable;": [
                    dict(caller_method_id=typed_method, call_site_offset=0x001B),
                ],
            },
            dex_by_method={typed_method: dex},
        )
        result = analyzer.track_redirections(host, {}, PROJECT)
        self.assertEqual(len(result["items"]), 3)
        by_key = {item["fetch"]["extra_key"]: item for item in result["items"]}
        self.assertEqual(by_key["target_service"]["sinks"][0]["name"], "startService")
        self.assertEqual(by_key["target_service"]["fetch"]["class_literal"], "android.content.Intent")
        self.assertEqual(by_key["compat_next"]["sinks"][0]["name"], "PendingIntent.getActivity")
        self.assertEqual(by_key["bundle_next"]["sinks"][0]["name"], "setResult")

    def test_parse_uri_from_caller_query_param_with_flags_to_start_activity_for_result(self):
        entry = "com.example.DeepLinkActivity.onCreate(Landroid/os/Bundle;)V"
        helper = "com.example.DeepLinkActivity.launchUri(Ljava/lang/String;)V"
        entry_dex = """
        .method public onCreate(Landroid/os/Bundle;)V // access=0x0001
        .registers 5 // inputs=2
        0000: invoke-virtual {v3}, com.example.DeepLinkActivity.getIntent()Landroid/content/Intent;
        0003: move-result-object v0
        0004: invoke-virtual {v0}, android.content.Intent.getData()Landroid/net/Uri;
        0007: move-result-object v1
        0008: const-string v2, "intent_uri"
        000a: invoke-virtual {v1, v2}, android.net.Uri.getQueryParameter(Ljava/lang/String;)Ljava/lang/String;
        000d: move-result-object v0
        000e: invoke-virtual {v3, v0}, com.example.DeepLinkActivity.launchUri(Ljava/lang/String;)V
        0011: return-void
        """
        helper_dex = """
        .method private launchUri(Ljava/lang/String;)V // access=0x0002
        .registers 5 // inputs=2
        0000: const/4 v0, 1
        0001: invoke-static {v4, v0}, android.content.Intent.parseUri(Ljava/lang/String;I)Landroid/content/Intent;
        0004: move-result-object v1
        0005: const/16 v2, 100
        0007: invoke-virtual {v3, v1, v2}, com.example.DeepLinkActivity.startActivityForResult(Landroid/content/Intent;I)V
        000a: return-void
        """
        host = FakeHost(
            call_sites={
                "android.content.Intent.parseUri(Ljava/lang/String;I)Landroid/content/Intent;": [
                    dict(caller_method_id=helper, call_site_offset=0x0001),
                ],
                helper: [
                    dict(caller_method_id=entry, call_site_offset=0x000E),
                ],
            },
            dex_by_method={entry: entry_dex, helper: helper_dex},
        )
        result = analyzer.track_redirections(host, {"trace_depth": 2}, PROJECT)
        self.assertEqual(len(result["items"]), 1)
        item = result["items"][0]
        self.assertEqual(item["classification"], "parse_uri_tainted_to_sink")
        self.assertEqual(item["fetch"]["parse_uri_flags"], 1)
        self.assertIn("URI_INTENT_SCHEME", item["fetch"]["parse_uri_flags_decoded"])
        self.assertEqual(item["sinks"][0]["name"], "startActivityForResult")
        keys = {src["key"] for src in item["uri_input_sources"]}
        self.assertIn("intent_uri", keys)
        self.assertTrue(any(h["kind"] == "uri_caller" for h in item["trace_hops"]))

    def test_interprocedural_callee_return_and_same_class_field_flows(self):
        # 1) Fetch in onCreate -> passed to callee helper -> startActivity
        # 2) Fetch in extractIntent() -> returned to caller -> sendBroadcast
        # 3) Fetch in storeIntent() -> written to field -> read in resumePending() -> startActivities(array)
        m_on_create = "com.example.FlowActivity.onCreate(Landroid/os/Bundle;)V"
        m_dispatch = "com.example.FlowActivity.dispatch(Landroid/content/Intent;)V"
        m_extract = "com.example.Helper.extractIntent(Landroid/content/Intent;)Landroid/content/Intent;"
        m_consume = "com.example.Receiver.handle(Landroid/content/Intent;)V"
        m_store = "com.example.DeferredActivity.storeIntent(Landroid/content/Intent;)V"
        m_resume = "com.example.DeferredActivity.resumePending()V"

        dex_map = {
            m_on_create: """
            .method public onCreate(Landroid/os/Bundle;)V // access=0x0001
            .registers 5 // inputs=2
            0000: invoke-virtual {v3}, com.example.FlowActivity.getIntent()Landroid/content/Intent;
            0003: move-result-object v0
            0004: const-string v1, "forward"
            0006: invoke-virtual {v0, v1}, android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;
            0009: move-result-object v2
            000a: check-cast v2, Landroid/content/Intent;
            000c: invoke-virtual {v3, v2}, com.example.FlowActivity.dispatch(Landroid/content/Intent;)V
            000f: return-void
            """,
            m_dispatch: """
            .method private dispatch(Landroid/content/Intent;)V // access=0x0002
            .registers 4 // inputs=2
            0000: const-string v0, "Choose"
            0002: invoke-static {v3, v0}, android.content.Intent.createChooser(Landroid/content/Intent;Ljava/lang/CharSequence;)Landroid/content/Intent;
            0005: move-result-object v1
            0006: invoke-virtual {v2, v1}, com.example.FlowActivity.startActivity(Landroid/content/Intent;)V
            0009: return-void
            """,
            m_extract: """
            .method public static extractIntent(Landroid/content/Intent;)Landroid/content/Intent; // access=0x0009
            .registers 3 // inputs=1
            0000: const-string v0, "wrapped"
            0002: invoke-virtual {v2, v0}, android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;
            0005: move-result-object v1
            0006: check-cast v1, Landroid/content/Intent;
            0008: return-object v1
            """,
            m_consume: """
            .method public handle(Landroid/content/Intent;)V // access=0x0001
            .registers 4 // inputs=2
            0000: invoke-static {v3}, com.example.Helper.extractIntent(Landroid/content/Intent;)Landroid/content/Intent;
            0003: move-result-object v0
            0004: invoke-virtual {v2, v0}, com.example.Receiver.sendBroadcast(Landroid/content/Intent;)V
            0007: return-void
            """,
            m_store: """
            .method public storeIntent(Landroid/content/Intent;)V // access=0x0001
            .registers 4 // inputs=2
            0000: const-string v0, "deferred"
            0002: invoke-virtual {v3, v0}, android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;
            0005: move-result-object v1
            0006: check-cast v1, Landroid/content/Intent;
            0008: iput-object v1, v2, com.example.DeferredActivity.mPending:Landroid/content/Intent;
            000a: return-void
            """,
            m_resume: """
            .method public resumePending()V // access=0x0001
            .registers 4 // inputs=1
            0000: iget-object v0, v3, com.example.DeferredActivity.mPending:Landroid/content/Intent;
            0002: filled-new-array {v0}, [Landroid/content/Intent;
            0005: move-result-object v1
            0006: invoke-virtual {v3, v1}, com.example.DeferredActivity.startActivities([Landroid/content/Intent;)V
            0009: return-void
            """,
        }
        host = FakeHost(
            call_sites={
                "android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;": [
                    dict(caller_method_id=m_on_create, call_site_offset=0x0006),
                    dict(caller_method_id=m_extract, call_site_offset=0x0002),
                    dict(caller_method_id=m_store, call_site_offset=0x0002),
                ],
                m_extract: [
                    dict(caller_method_id=m_consume, call_site_offset=0x0000),
                ],
            },
            dex_by_method=dex_map,
            class_methods={"com.example.DeferredActivity": [m_store, m_resume]},
        )
        result = analyzer.track_redirections(host, {"trace_depth": 2}, PROJECT)
        self.assertEqual(len(result["items"]), 3)
        by_key = {item["fetch"]["extra_key"]: item for item in result["items"]}

        self.assertEqual(by_key["forward"]["sinks"][0]["name"], "startActivity")
        self.assertTrue(any(h["kind"] == "callee_helper" for h in by_key["forward"]["trace_hops"]))

        self.assertEqual(by_key["wrapped"]["sinks"][0]["name"], "sendBroadcast")
        self.assertTrue(any(h["kind"] == "return_to_caller" for h in by_key["wrapped"]["trace_hops"]))

        self.assertEqual(by_key["deferred"]["sinks"][0]["name"], "startActivities")
        self.assertTrue(any(h["kind"] == "field_flow" for h in by_key["deferred"]["trace_hops"]))

    def test_sanitization_hints_reported_without_suppressing_and_only_confirmed_filter(self):
        guarded = "com.example.GuardedActivity.onCreate(Landroid/os/Bundle;)V"
        unresolved = "com.example.UnresolvedActivity.parseOnly(Landroid/content/Intent;)V"
        dex_map = {
            guarded: """
            .method public onCreate(Landroid/os/Bundle;)V // access=0x0001
            .registers 5 // inputs=2
            0000: invoke-virtual {v3}, com.example.GuardedActivity.getIntent()Landroid/content/Intent;
            0003: move-result-object v0
            0004: const-string v1, "safe_next"
            0006: invoke-virtual {v0, v1}, android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;
            0009: move-result-object v2
            000a: check-cast v2, Landroid/content/Intent;
            000c: const-string v1, "com.example"
            000e: invoke-virtual {v2, v1}, android.content.Intent.setPackage(Ljava/lang/String;)Landroid/content/Intent;
            0011: invoke-virtual {v3, v2}, com.example.GuardedActivity.startActivity(Landroid/content/Intent;)V
            0014: return-void
            """,
            unresolved: """
            .method public parseOnly(Landroid/content/Intent;)V // access=0x0001
            .registers 4 // inputs=2
            0000: const-string v0, "extra_uri"
            0002: invoke-virtual {v3, v0}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
            0005: move-result-object v1
            0006: const/4 v0, 0
            0007: invoke-static {v1, v0}, android.content.Intent.parseUri(Ljava/lang/String;I)Landroid/content/Intent;
            000a: move-result-object v2
            000b: return-void
            """,
        }
        call_sites = {
            "android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;": [
                dict(caller_method_id=guarded, call_site_offset=0x0006),
            ],
            "android.content.Intent.parseUri(Ljava/lang/String;I)Landroid/content/Intent;": [
                dict(caller_method_id=unresolved, call_site_offset=0x0007),
            ],
        }
        host_all = FakeHost(call_sites=call_sites, dex_by_method=dex_map)
        res_all = analyzer.track_redirections(host_all, {"only_confirmed_sinks": False}, PROJECT)
        self.assertEqual(len(res_all["items"]), 2)
        confirmed = [i for i in res_all["items"] if i["classification"] == "parcelable_intent_to_sink"][0]
        self.assertTrue(any(g["guard"] == "Intent.setPackage()" for g in confirmed["sanitization_hints"]))

        host_only = FakeHost(call_sites=call_sites, dex_by_method=dex_map)
        res_only = analyzer.track_redirections(host_only, {"only_confirmed_sinks": True}, PROJECT)
        self.assertEqual(len(res_only["items"]), 1)
        self.assertEqual(res_only["items"][0]["method_id"], guarded)

    def test_protocol2_stdio_roundtrip(self):
        target_method = "com.example.Bounce.go(Landroid/content/Intent;)V"
        dex = """
        .method public go(Landroid/content/Intent;)V // access=0x0001
        .registers 4 // inputs=2
        0000: const-string v0, "u"
        0002: invoke-virtual {v3, v0}, android.content.Intent.getStringExtra(Ljava/lang/String;)Ljava/lang/String;
        0005: move-result-object v1
        0006: const/4 v0, 1
        0007: invoke-static {v1, v0}, android.content.Intent.parseUri(Ljava/lang/String;I)Landroid/content/Intent;
        000a: move-result-object v1
        000b: invoke-virtual {v2, v1}, com.example.Bounce.startActivity(Landroid/content/Intent;)V
        000e: return-void
        """
        with subprocess.Popen(
            [sys.executable, str(PLUGIN_DIR / "analyzer.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as proc:
            req = dict(
                protocol=2,
                id="req-1",
                method="project.analyze",
                arguments={"max_sites": 20, "trace_depth": 1},
                project=PROJECT,
            )
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()

            final = None
            while True:
                line = proc.stdout.readline()
                if not line:
                    self.fail(f"Plugin exited early: {proc.stderr.read()}")
                msg = json.loads(line)
                if msg.get("method") == "host.query":
                    tool = msg["tool"]
                    args = msg["arguments"]
                    if tool == "get_call_graph":
                        if args["method_id"] == "android.content.Intent.parseUri(Ljava/lang/String;I)Landroid/content/Intent;":
                            res = dict(
                                call_sites=[dict(caller_method_id=target_method, call_site_offset=0x0007)],
                                matching_total=1,
                                next_offset=None,
                                scan_complete=True,
                            )
                        else:
                            res = dict(call_sites=[], matching_total=0, next_offset=None, scan_complete=True)
                    elif tool == "get_method_source":
                        res = dict(text=dex, next_offset=None)
                    else:
                        res = dict(items=[], next_offset=None)
                    reply = dict(protocol=2, id=msg["id"], query_id=msg["query_id"], result=res)
                    proc.stdin.write(json.dumps(reply) + "\n")
                    proc.stdin.flush()
                else:
                    final = msg
                    break

            proc.stdin.close()
            proc.wait(timeout=5)
            self.assertEqual(proc.returncode, 0, proc.stderr.read())
            self.assertIsNotNone(final)
            self.assertNotIn("error", final)
            items = final["result"]["items"]
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["classification"], "parse_uri_tainted_to_sink")
            self.assertEqual(items[0]["uri_input_sources"][0]["key"], "u")
            self.assertEqual(items[0]["sinks"][0]["name"], "startActivity")

    def test_exported_and_externally_reachable_components_highlighted_red(self):
        m_exported = "com.example.PublicProxy.onCreate(Landroid/os/Bundle;)V"
        m_alias_target = "com.example.AliasedTarget.onCreate(Landroid/os/Bundle;)V"
        m_helper = "com.example.RouterHelper.forward(Landroid/content/Intent;)V"
        m_caller = "com.example.EntryActivity.onCreate(Landroid/os/Bundle;)V"
        m_base = "com.example.BaseProxy.handle(Landroid/content/Intent;)V"
        m_nav_frag = "com.example.DeepLinkFrag.open(Landroid/content/Intent;)V"
        m_internal = "com.example.InternalOnly.onCreate(Landroid/os/Bundle;)V"

        def simple_redirect_dex(cls, method_name, sig, key):
            return f"""
            .method public {method_name}{sig} // access=0x0001
            .registers 5 // inputs=2
            0000: const-string v0, "{key}"
            0002: invoke-virtual {{v4, v0}}, android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;
            0005: move-result-object v1
            0006: check-cast v1, Landroid/content/Intent;
            0008: invoke-virtual {{v3, v1}}, {cls}.startActivity(Landroid/content/Intent;)V
            000b: return-void
            """

        dex_map = {
            m_exported: simple_redirect_dex("com.example.PublicProxy", "onCreate", "(Landroid/os/Bundle;)V", "k_exp"),
            m_alias_target: simple_redirect_dex("com.example.AliasedTarget", "onCreate", "(Landroid/os/Bundle;)V", "k_alias"),
            m_helper: simple_redirect_dex("com.example.RouterHelper", "forward", "(Landroid/content/Intent;)V", "k_helper"),
            m_base: simple_redirect_dex("com.example.BaseProxy", "handle", "(Landroid/content/Intent;)V", "k_base"),
            m_nav_frag: simple_redirect_dex("com.example.DeepLinkFrag", "open", "(Landroid/content/Intent;)V", "k_nav"),
            m_internal: simple_redirect_dex("com.example.InternalOnly", "onCreate", "(Landroid/os/Bundle;)V", "k_internal"),
        }
        host = FakeHost(
            call_sites={
                "android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;": [
                    dict(caller_method_id=m_internal, call_site_offset=0x0002),
                    dict(caller_method_id=m_exported, call_site_offset=0x0002),
                    dict(caller_method_id=m_alias_target, call_site_offset=0x0002),
                    dict(caller_method_id=m_helper, call_site_offset=0x0002),
                    dict(caller_method_id=m_base, call_site_offset=0x0002),
                    dict(caller_method_id=m_nav_frag, call_site_offset=0x0002),
                ],
                m_helper: [
                    dict(caller_method_id=m_caller, call_site_offset=0x0004),
                ],
            },
            dex_by_method=dex_map,
            exported_components=[
                dict(
                    component_type="activity",
                    name="com.example.PublicProxy",
                    exported_state=dict(effective=True),
                    enabled="true",
                    permission=dict(
                        declared=None,
                        effective=None,
                        protection_level=dict(status="none"),
                    ),
                    intent_filters=[
                        dict(
                            elements=[
                                dict(tag="action", attributes=[["name", "android.intent.action.VIEW"]]),
                                dict(tag="data", attributes=[["scheme", "myapp"], ["host", "jump"]]),
                            ]
                        )
                    ],
                ),
                dict(
                    component_type="service",
                    name="com.example.InternalOnly",
                    exported_state=dict(effective=True),
                    enabled="true",
                    permission=dict(
                        declared="android.permission.BIND_JOB_SERVICE",
                        effective="android.permission.BIND_JOB_SERVICE",
                        protection_level=dict(base="signature", status="resolved"),
                    ),
                ),
                dict(
                    component_type="activity-alias",
                    name="com.example.PublicAlias",
                    target="com.example.AliasedTarget",
                    exported_state=dict(effective=True),
                    enabled="true",
                ),
                dict(
                    component_type="activity",
                    name="com.example.EntryActivity",
                    exported_state=dict(effective=True),
                    enabled="true",
                ),
                dict(
                    component_type="activity",
                    name="com.example.ExportedSubProxy",
                    exported_state=dict(effective=True),
                    enabled="true",
                ),
            ],
            nav_deeplinks=[
                dict(
                    kind="deep_link",
                    destination_tag="fragment",
                    destination_class="com.example.DeepLinkFrag",
                    uri_pattern="myapp://frag/{next}",
                )
            ],
            implementations={
                "com.example.BaseProxy": ["com.example.ExportedSubProxy"],
            },
        )
        result = analyzer.track_redirections(host, {}, PROJECT)
        self.assertEqual(len(result["items"]), 6)
        by_key = {item["fetch"]["extra_key"]: item for item in result["items"]}

        self.assertEqual(by_key["k_exp"]["human"].get("highlight"), "red")
        self.assertEqual(by_key["k_exp"]["human"].get("badge"), "EXPORTED")
        self.assertIn("myapp://jump", by_key["k_exp"]["external_exposure"]["routes"])

        self.assertEqual(by_key["k_alias"]["human"].get("highlight"), "red")
        self.assertEqual(by_key["k_alias"]["human"].get("badge"), "EXPORTED (ALIAS)")

        self.assertEqual(by_key["k_helper"]["human"].get("highlight"), "red")
        self.assertEqual(by_key["k_helper"]["human"].get("badge"), "EXTERNALLY REACHABLE")
        self.assertEqual(by_key["k_helper"]["external_exposure"]["component"], "com.example.EntryActivity")

        self.assertEqual(by_key["k_base"]["human"].get("highlight"), "red")
        self.assertEqual(by_key["k_base"]["human"].get("badge"), "EXPORTED SUBCLASS")

        self.assertEqual(by_key["k_nav"]["human"].get("highlight"), "red")
        self.assertEqual(by_key["k_nav"]["human"].get("badge"), "EXTERNALLY REACHABLE")

        # Internal-only component is NOT highlighted red and sorts after highlighted findings.
        self.assertNotIn("highlight", by_key["k_internal"]["human"])
        self.assertEqual(result["items"][-1]["fetch"]["extra_key"], "k_internal")
        self.assertEqual(result["coverage"]["externally_reachable_findings"], 5)

    def test_disabled_exported_const_class_launch_nav_dicts_and_amber_unresolved(self):
        m_disabled = "com.example.DisabledReceiver.onReceive(Landroid/content/Context;Landroid/content/Intent;)V"
        m_launched = "com.example.HiddenTrampoline.onCreate(Landroid/os/Bundle;)V"
        m_exported_launcher = "com.example.ExportedLauncher.onCreate(Landroid/os/Bundle;)V"
        m_nav_unresolved = "com.example.DeepFrag.onCreate(Landroid/os/Bundle;)V"

        dex_map = {
            m_disabled: """
            .method public onReceive(Landroid/content/Context;Landroid/content/Intent;)V // access=0x0001
            .registers 6 // inputs=3
            0000: const-string v0, "k_disabled"
            0002: invoke-virtual {v5, v0}, android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;
            0005: move-result-object v1
            0006: check-cast v1, Landroid/content/Intent;
            0008: invoke-virtual {v4, v1}, android.content.Context.startActivity(Landroid/content/Intent;)V
            000b: return-void
            """,
            m_launched: """
            .method public onCreate(Landroid/os/Bundle;)V // access=0x0001
            .registers 6 // inputs=2
            0000: invoke-virtual {v4}, com.example.HiddenTrampoline.getIntent()Landroid/content/Intent;
            0003: move-result-object v0
            0004: const-string v1, "k_launched"
            0006: invoke-virtual {v0, v1}, android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;
            0009: move-result-object v2
            000a: check-cast v2, Landroid/content/Intent;
            000c: invoke-virtual {v4, v2}, com.example.HiddenTrampoline.startActivity(Landroid/content/Intent;)V
            000f: return-void
            """,
            m_nav_unresolved: """
            .method public onCreate(Landroid/os/Bundle;)V // access=0x0001
            .registers 6 // inputs=2
            0000: invoke-virtual {v4}, com.example.DeepFrag.getIntent()Landroid/content/Intent;
            0003: move-result-object v0
            0004: const-string v1, "k_unresolved"
            0006: invoke-virtual {v0, v1}, android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;
            0009: move-result-object v2
            000a: check-cast v2, Landroid/content/Intent;
            000c: return-void
            """,
        }

        host = FakeHost(
            call_sites={
                "android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;": [
                    dict(caller_method_id=m_disabled, call_site_offset=0x0002, dex_entry="classes.dex"),
                    dict(caller_method_id=m_launched, call_site_offset=0x0006, dex_entry="classes.dex"),
                    dict(caller_method_id=m_nav_unresolved, call_site_offset=0x0006, dex_entry="classes.dex"),
                ],
            },
            dex_by_method=dex_map,
            exported_components=[
                dict(
                    component_type="receiver",
                    name="com.example.DisabledReceiver",
                    exported_state=dict(effective=True),
                    enabled="false",
                ),
                dict(
                    component_type="activity",
                    name="com.example.ExportedLauncher",
                    exported_state=dict(effective=True),
                    enabled="true",
                ),
            ],
            nav_deeplinks=[
                dict(kind="other", destination_class=dict(value="com.example.Other"), uri_pattern=None),
                dict(
                    kind="deep_link",
                    destination_tag="fragment",
                    destination_class=dict(raw="com.example.DeepFrag", status="literal", value="com.example.DeepFrag"),
                    uri_pattern=dict(raw="@0x7f150009", status="resolved", value="myapp://deep/{x}"),
                ),
            ],
            nav_page_size=1,
            type_references={
                "com.example.HiddenTrampoline": [
                    dict(reference_kind="instruction", opcode_value=28, method_id=m_exported_launcher),
                ],
            },
        )

        result = analyzer.track_redirections(host, {}, PROJECT)
        by_key = {item["fetch"]["extra_key"]: item for item in result["items"]}

        # 1. Cross-activity const-class launch -> RED + launched_from_exported
        self.assertEqual(by_key["k_launched"]["external_exposure"]["reason"], "launched_from_exported")
        self.assertEqual(by_key["k_launched"]["human"].get("highlight"), "red")

        # 2. Initially disabled exported component -> AMBER + EXPORTED (DISABLED)
        self.assertTrue(by_key["k_disabled"]["external_exposure"]["initially_disabled"])
        self.assertEqual(by_key["k_disabled"]["human"].get("highlight"), "amber")
        self.assertEqual(by_key["k_disabled"]["human"].get("badge"), "EXPORTED (DISABLED)")

        # 3. Paginated dict-shaped nav deeplink with unresolved sink -> AMBER
        self.assertEqual(by_key["k_unresolved"]["external_exposure"]["reason"], "nav_deeplink")
        self.assertIn("myapp://deep/{x}", by_key["k_unresolved"]["external_exposure"]["routes"])
        self.assertEqual(by_key["k_unresolved"]["human"].get("highlight"), "amber")

        self.assertEqual(result["items"][0]["fetch"]["extra_key"], "k_launched")
        self.assertEqual(result["coverage"]["externally_reachable_red"], 1)
        self.assertEqual(result["coverage"]["externally_reachable_amber"], 2)
        self.assertEqual(result["coverage"]["externally_reachable_findings"], 3)


if __name__ == "__main__":
    unittest.main()
