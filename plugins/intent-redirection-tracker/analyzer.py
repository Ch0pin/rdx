"""Track embedded Intent Parcelable extras and Intent.parseUri() flows into startActivity
and similar Android IPC dispatch sinks over RDX's loaded DEX project.
Python 3.9+ standard library only.
"""
from collections import deque
from dataclasses import dataclass
import hashlib
import json
import re
import sys

# Intent-extraction / Intent-deserialization sources to query via get_call_graph(callers).
# Each entry: signature, kind, label, key_arg (or None), class_arg (or None), uri_arg (or None), flags_arg (or None)
FETCH_SOURCES = [
    # Parcelable extras on Intent (legacy & Android 13+ typed API)
    dict(
        signature="android.content.Intent.getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;",
        kind="parcelable_extra",
        label="Intent.getParcelableExtra",
        key_arg=1,
        class_arg=None,
        uri_arg=None,
        flags_arg=None,
    ),
    dict(
        signature="android.content.Intent.getParcelableExtra(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;",
        kind="parcelable_extra",
        label="Intent.getParcelableExtra(Class)",
        key_arg=1,
        class_arg=2,
        uri_arg=None,
        flags_arg=None,
    ),
    dict(
        signature="android.content.Intent.getParcelableArrayExtra(Ljava/lang/String;)[Landroid/os/Parcelable;",
        kind="parcelable_extra",
        label="Intent.getParcelableArrayExtra",
        key_arg=1,
        class_arg=None,
        uri_arg=None,
        flags_arg=None,
    ),
    dict(
        signature="android.content.Intent.getParcelableArrayExtra(Ljava/lang/String;Ljava/lang/Class;)[Ljava/lang/Object;",
        kind="parcelable_extra",
        label="Intent.getParcelableArrayExtra(Class)",
        key_arg=1,
        class_arg=2,
        uri_arg=None,
        flags_arg=None,
    ),
    dict(
        signature="android.content.Intent.getParcelableArrayListExtra(Ljava/lang/String;)Ljava/util/ArrayList;",
        kind="parcelable_extra",
        label="Intent.getParcelableArrayListExtra",
        key_arg=1,
        class_arg=None,
        uri_arg=None,
        flags_arg=None,
    ),
    dict(
        signature="android.content.Intent.getParcelableArrayListExtra(Ljava/lang/String;Ljava/lang/Class;)Ljava/util/ArrayList;",
        kind="parcelable_extra",
        label="Intent.getParcelableArrayListExtra(Class)",
        key_arg=1,
        class_arg=2,
        uri_arg=None,
        flags_arg=None,
    ),
    # Parcelables on Bundle
    dict(
        signature="android.os.Bundle.getParcelable(Ljava/lang/String;)Landroid/os/Parcelable;",
        kind="bundle_parcelable",
        label="Bundle.getParcelable",
        key_arg=1,
        class_arg=None,
        uri_arg=None,
        flags_arg=None,
    ),
    dict(
        signature="android.os.Bundle.getParcelable(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;",
        kind="bundle_parcelable",
        label="Bundle.getParcelable(Class)",
        key_arg=1,
        class_arg=2,
        uri_arg=None,
        flags_arg=None,
    ),
    dict(
        signature="android.os.Bundle.getParcelableArray(Ljava/lang/String;)[Landroid/os/Parcelable;",
        kind="bundle_parcelable",
        label="Bundle.getParcelableArray",
        key_arg=1,
        class_arg=None,
        uri_arg=None,
        flags_arg=None,
    ),
    dict(
        signature="android.os.Bundle.getParcelableArray(Ljava/lang/String;Ljava/lang/Class;)[Ljava/lang/Object;",
        kind="bundle_parcelable",
        label="Bundle.getParcelableArray(Class)",
        key_arg=1,
        class_arg=2,
        uri_arg=None,
        flags_arg=None,
    ),
    dict(
        signature="android.os.Bundle.getParcelableArrayList(Ljava/lang/String;)Ljava/util/ArrayList;",
        kind="bundle_parcelable",
        label="Bundle.getParcelableArrayList",
        key_arg=1,
        class_arg=None,
        uri_arg=None,
        flags_arg=None,
    ),
    dict(
        signature="android.os.Bundle.getParcelableArrayList(Ljava/lang/String;Ljava/lang/Class;)Ljava/util/ArrayList;",
        kind="bundle_parcelable",
        label="Bundle.getParcelableArrayList(Class)",
        key_arg=1,
        class_arg=2,
        uri_arg=None,
        flags_arg=None,
    ),
    # AndroidX IntentCompat / BundleCompat
    dict(
        signature="androidx.core.content.IntentCompat.getParcelableExtra(Landroid/content/Intent;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;",
        kind="parcelable_extra",
        label="IntentCompat.getParcelableExtra",
        key_arg=1,
        class_arg=2,
        uri_arg=None,
        flags_arg=None,
    ),
    dict(
        signature="androidx.core.os.BundleCompat.getParcelable(Landroid/os/Bundle;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;",
        kind="bundle_parcelable",
        label="BundleCompat.getParcelable",
        key_arg=1,
        class_arg=2,
        uri_arg=None,
        flags_arg=None,
    ),
    # Intent.parseUri & legacy aliases (static calls: arg 0 is URI string, arg 1 is flags)
    dict(
        signature="android.content.Intent.parseUri(Ljava/lang/String;I)Landroid/content/Intent;",
        kind="parse_uri",
        label="Intent.parseUri",
        key_arg=None,
        class_arg=None,
        uri_arg=0,
        flags_arg=1,
    ),
    dict(
        signature="android.content.Intent.getIntent(Ljava/lang/String;)Landroid/content/Intent;",
        kind="parse_uri",
        label="Intent.getIntent(String)",
        key_arg=None,
        class_arg=None,
        uri_arg=0,
        flags_arg=None,
    ),
    dict(
        signature="android.content.Intent.getIntentOld(Ljava/lang/String;)Landroid/content/Intent;",
        kind="parse_uri",
        label="Intent.getIntentOld(String)",
        key_arg=None,
        class_arg=None,
        uri_arg=0,
        flags_arg=None,
    ),
]

# Input sources that may feed a URI / String into Intent.parseUri(uri, flags).
URI_INPUT_RULES = [
    ("android.content.Intent.getStringExtra(", "intent_extra", "Intent extra", 1),
    ("android.content.Intent.getCharSequenceExtra(", "intent_extra", "Intent extra", 1),
    ("android.os.Bundle.getString(", "bundle_extra", "Bundle extra", 1),
    ("android.os.BaseBundle.getString(", "bundle_extra", "Bundle extra", 1),
    ("android.os.Bundle.get(", "bundle_extra", "Bundle extra", 1),
    ("androidx.lifecycle.SavedStateHandle.get(", "bundle_extra", "SavedStateHandle", 1),
    ("android.content.Intent.getDataString(", "intent_uri", "Intent data URI", None),
    ("android.content.Intent.getData(", "intent_uri", "Intent data URI", None),
    (".getIntent()Landroid/content/Intent;", "intent_object", "Activity Intent", None),
    ("android.net.Uri.getQueryParameter(", "uri_query_param", "URI query parameter", 1),
    ("android.net.Uri.getQuery(", "uri_query_param", "URI query string", None),
    ("android.net.Uri.getEncodedQuery(", "uri_query_param", "URI query string", None),
    ("android.net.Uri.getFragment(", "uri_component", "URI fragment", None),
    ("android.net.Uri.getPath(", "uri_component", "URI path", None),
    ("android.net.Uri.getSchemeSpecificPart(", "uri_component", "URI scheme-specific part", None),
    ("android.webkit.WebResourceRequest.getUrl(", "web_request", "WebResourceRequest URL", None),
    ("android.webkit.WebView.getUrl(", "webview_url", "WebView URL", None),
    ("android.webkit.WebMessage.getData(", "web_message", "WebMessage data", None),
    ("android.content.ClipboardManager.getPrimaryClip(", "clipboard", "Clipboard data", None),
    ("android.content.ClipData$Item.getText(", "clipboard", "Clipboard text", None),
    ("android.content.SharedPreferences.getString(", "shared_prefs", "SharedPreferences value", 1),
    ("android.database.Cursor.getString(", "content_cursor", "Cursor value", None),
]

# IPC dispatch sinks matched directly on DEX invoke targets (works across Context,
# ContextWrapper, Activity, AppCompatActivity, Fragment, custom subclasses, etc.).
# Tuple: (member_prefix, arg_index_in_invoke_regs, sink_name, sink_category, is_static)
SINK_RULES = [
    (".startActivity(Landroid/content/Intent;)", 1, "startActivity", "start_activity", False),
    (".startActivity(Landroid/content/Intent;Landroid/os/Bundle;)", 1, "startActivity", "start_activity", False),
    (".startActivities([Landroid/content/Intent;)", 1, "startActivities", "start_activity", False),
    (".startActivities([Landroid/content/Intent;Landroid/os/Bundle;)", 1, "startActivities", "start_activity", False),
    (".startActivityForResult(Landroid/content/Intent;I)", 1, "startActivityForResult", "start_activity", False),
    (".startActivityForResult(Landroid/content/Intent;ILandroid/os/Bundle;)", 1, "startActivityForResult", "start_activity", False),
    (".startActivityIfNeeded(Landroid/content/Intent;I)", 1, "startActivityIfNeeded", "start_activity", False),
    (".startActivityIfNeeded(Landroid/content/Intent;ILandroid/os/Bundle;)", 1, "startActivityIfNeeded", "start_activity", False),
    (".startNextMatchingActivity(Landroid/content/Intent;)", 1, "startNextMatchingActivity", "start_activity", False),
    (".startNextMatchingActivity(Landroid/content/Intent;Landroid/os/Bundle;)", 1, "startNextMatchingActivity", "start_activity", False),
    (".startActivityAsUser(Landroid/content/Intent;", 1, "startActivityAsUser", "start_activity", False),
    (".startActivityFromChild(Landroid/app/Activity;Landroid/content/Intent;", 2, "startActivityFromChild", "start_activity", False),
    (".startActivityFromFragment(Landroid/app/Fragment;Landroid/content/Intent;", 2, "startActivityFromFragment", "start_activity", False),
    (".startActivityFromFragment(Landroidx/fragment/app/Fragment;Landroid/content/Intent;", 2, "startActivityFromFragment", "start_activity", False),
    ("androidx.core.content.ContextCompat.startActivity(Landroid/content/Context;Landroid/content/Intent;", 1, "ContextCompat.startActivity", "start_activity", True),
    ("androidx.core.content.ContextCompat.startActivities(Landroid/content/Context;[Landroid/content/Intent;", 1, "ContextCompat.startActivities", "start_activity", True),
    (".setResult(ILandroid/content/Intent;)V", 2, "setResult", "set_result", False),
    (".startService(Landroid/content/Intent;)", 1, "startService", "start_service", False),
    (".startForegroundService(Landroid/content/Intent;)", 1, "startForegroundService", "start_service", False),
    (".bindService(Landroid/content/Intent;", 1, "bindService", "bind_service", False),
    ("androidx.core.content.ContextCompat.startForegroundService(Landroid/content/Context;Landroid/content/Intent;)", 1, "ContextCompat.startForegroundService", "start_service", True),
    (".sendBroadcast(Landroid/content/Intent;", 1, "sendBroadcast", "send_broadcast", False),
    (".sendOrderedBroadcast(Landroid/content/Intent;", 1, "sendOrderedBroadcast", "send_broadcast", False),
    (".sendStickyBroadcast(Landroid/content/Intent;", 1, "sendStickyBroadcast", "send_broadcast", False),
    (".sendBroadcastAsUser(Landroid/content/Intent;", 1, "sendBroadcastAsUser", "send_broadcast", False),
    ("android.app.PendingIntent.getActivity(Landroid/content/Context;ILandroid/content/Intent;", 2, "PendingIntent.getActivity", "pending_intent", True),
    ("android.app.PendingIntent.getActivities(Landroid/content/Context;I[Landroid/content/Intent;", 2, "PendingIntent.getActivities", "pending_intent", True),
    ("android.app.PendingIntent.getService(Landroid/content/Context;ILandroid/content/Intent;", 2, "PendingIntent.getService", "pending_intent", True),
    ("android.app.PendingIntent.getForegroundService(Landroid/content/Context;ILandroid/content/Intent;", 2, "PendingIntent.getForegroundService", "pending_intent", True),
    ("android.app.PendingIntent.getBroadcast(Landroid/content/Context;ILandroid/content/Intent;", 2, "PendingIntent.getBroadcast", "pending_intent", True),
    ("androidx.activity.result.ActivityResultLauncher.launch(Ljava/lang/Object;)", 1, "ActivityResultLauncher.launch", "start_activity", False),
    (".addNextIntent(Landroid/content/Intent;)", 1, "TaskStackBuilder.addNextIntent", "start_activity", False),
    (".addNextIntentWithParentStack(Landroid/content/Intent;)", 1, "TaskStackBuilder.addNextIntentWithParentStack", "start_activity", False),
]

# Intent sanitization / guard calls to report for manual analyst review (never suppress findings).
GUARD_RULES = (
    ("android.content.Intent.setComponent(", "Intent.setComponent()"),
    ("android.content.Intent.setClass(", "Intent.setClass()"),
    ("android.content.Intent.setClassName(", "Intent.setClassName()"),
    ("android.content.Intent.setPackage(", "Intent.setPackage()"),
    ("android.content.Intent.setSelector(", "Intent.setSelector()"),
    ("android.content.Intent.removeFlags(", "Intent.removeFlags()"),
    ("android.content.Intent.setFlags(", "Intent.setFlags()"),
    ("android.content.Intent.getComponent(", "Intent.getComponent()"),
    ("android.content.Intent.resolveActivity(", "Intent.resolveActivity()"),
    ("android.content.pm.PackageManager.resolveActivity(", "PackageManager.resolveActivity()"),
    ("android.content.pm.PackageManager.queryIntentActivities(", "PackageManager.queryIntentActivities()"),
    (".getCallingActivity(", "getCallingActivity()"),
    (".getCallingPackage(", "getCallingPackage()"),
    (".checkCallingPermission(", "checkCallingPermission()"),
    (".checkCallingOrSelfPermission(", "checkCallingOrSelfPermission()"),
    ("android.content.Intent.addCategory(", "Intent.addCategory()"),
)

INTENT_MUTATING_METHODS = (
    "android.content.Intent.<init>(Landroid/content/Intent;)",
    "android.content.Intent.setAction(",
    "android.content.Intent.setData(",
    "android.content.Intent.setDataAndType(",
    "android.content.Intent.setType(",
    "android.content.Intent.setFlags(",
    "android.content.Intent.addFlags(",
    "android.content.Intent.removeFlags(",
    "android.content.Intent.addCategory(",
    "android.content.Intent.putExtra(",
    "android.content.Intent.putExtras(",
    "android.content.Intent.setComponent(",
    "android.content.Intent.setClass(",
    "android.content.Intent.setClassName(",
    "android.content.Intent.setPackage(",
    "android.content.Intent.setSelector(",
)

STRING_MUTATING_METHODS = (
    "java.lang.StringBuilder.append(",
    "java.lang.StringBuilder.<init>(",
    "java.lang.StringBuffer.append(",
    "java.lang.StringBuffer.<init>(",
    "android.net.Uri$Builder.appendQueryParameter(",
    "android.net.Uri$Builder.appendPath(",
    "android.net.Uri$Builder.encodedQuery(",
    "android.net.Uri$Builder.query(",
    "android.net.Uri$Builder.fragment(",
)

FRAMEWORK_PREFIXES = (
    "android.",
    "androidx.",
    "java.",
    "javax.",
    "kotlin.",
    "kotlinx.",
    "dalvik.",
    "org.json.",
    "org.xml.",
    "org.w3c.",
)

LIMITATIONS = [
    "Anchors on Intent Parcelable fetches (getParcelableExtra, Bundle.getParcelable, IntentCompat/BundleCompat) and Intent.parseUri / Intent.getIntent(String) calls; custom Parcelable wrappers or non-Intent Parcelables not cast to Intent are filtered out.",
    "Tracks intra-method flows, direct callee helpers, helper return values into callers, and same-class fields up to trace_depth hops; reflection, native code, and cross-class field stores remain unresolved.",
    "Sanitization hints (setComponent, setPackage, setSelector, resolveActivity, getCallingPackage, etc.) indicate local checks to review manually; they do not prove an Intent redirection is safe.",
    "URI input tracing for Intent.parseUri() follows string/URI builders and caller parameters up to trace_depth hops.",
]

MAX_ITEMS = 12
MAX_LITERAL_LEN = 160


@dataclass(frozen=True)
class ValueState:
    fetches: frozenset = frozenset()  # (kind, label, key, method_id, pc, flags, uri_sources_tuple)
    uri_sources: frozenset = frozenset()  # (category, label, api, key, method_id, pc)
    params: frozenset = frozenset()
    fields: frozenset = frozenset()
    literals: frozenset = frozenset()
    ints: frozenset = frozenset()
    class_lits: frozenset = frozenset()
    cast_types: frozenset = frozenset()
    dynamic: bool = False

    def is_empty(self):
        return (
            not self.fetches
            and not self.uri_sources
            and not self.params
            and not self.fields
            and not self.literals
            and not self.ints
            and not self.class_lits
            and not self.cast_types
            and not self.dynamic
        )


EMPTY = ValueState()


def _cap(items, limit=MAX_ITEMS):
    if len(items) <= limit:
        return frozenset(items)
    return frozenset(sorted(items, key=repr)[:limit])


def join_values(a, b):
    if a is EMPTY or a is None:
        return b if b is not None else EMPTY
    if b is EMPTY or b is None:
        return a
    if a == b:
        return a
    return ValueState(
        fetches=_cap(a.fetches | b.fetches),
        uri_sources=_cap(a.uri_sources | b.uri_sources),
        params=_cap(a.params | b.params, 8),
        fields=_cap(a.fields | b.fields, 8),
        literals=_cap(a.literals | b.literals, 8),
        ints=_cap(a.ints | b.ints, 6),
        class_lits=_cap(a.class_lits | b.class_lits, 6),
        cast_types=_cap(a.cast_types | b.cast_types, 6),
        dynamic=a.dynamic or b.dynamic,
    )


def merge_states(old, new):
    if old is None:
        return dict(new)
    merged = dict(old)
    for reg, val in new.items():
        merged[reg] = join_values(merged[reg], val) if reg in merged else val
    return merged


class BudgetExceeded(ValueError):
    pass


class Host:
    def __init__(self, request, budget=450):
        self.request_id = request["id"]
        self.serial = 0
        self.budget = budget
        self.budget_exhausted = False

    def remaining(self):
        return max(0, self.budget - self.serial)

    def query(self, tool, arguments):
        if self.serial >= self.budget:
            self.budget_exhausted = True
            raise BudgetExceeded(
                f"Plugin query budget reached ({self.budget}); narrow package_prefix, max_sites, or trace_depth"
            )
        self.serial += 1
        message = dict(
            protocol=2,
            id=self.request_id,
            method="host.query",
            query_id=self.serial,
            tool=tool,
            arguments=arguments,
        )
        print(json.dumps(message), flush=True)
        line = sys.stdin.buffer.readline(8 * 1024 * 1024 + 1)
        if len(line) > 8 * 1024 * 1024:
            raise ValueError("Host response exceeds 8 MiB")
        answer = json.loads(line)
        if (
            answer.get("query_id") != self.serial
            or answer.get("id") != self.request_id
            or answer.get("protocol") != 2
        ):
            raise ValueError("Host response identity mismatch")
        if "error" in answer:
            raise ValueError(answer["error"])
        return answer["result"]


def owner(method):
    return method.split("(", 1)[0].rsplit(".", 1)[0]


def short_method(method):
    head = method.split("(", 1)[0]
    parts = head.rsplit(".", 2)
    return ".".join(parts[-2:]) + "()"


def parameters(method):
    if "(" not in method or ")" not in method:
        return []
    sig = method.split("(", 1)[1].split(")", 1)[0]
    return re.findall(r"\[*L[^;]+;|\[*[ZBCSIJFD]", sig)


def return_type(method):
    if ")" not in method:
        return "V"
    return method.split(")", 1)[1]


def param_register_offset(method, param_index, is_static):
    slot = 0 if is_static else 1
    for idx, desc in enumerate(parameters(method)):
        if idx == param_index:
            return slot
        slot += 2 if desc in ("J", "D") else 1
    return None


def regs(operand):
    region = re.search(r"\{([^}]*)\}", operand)
    if not region:
        return []
    text = region.group(1)
    values = [int(x) for x in re.findall(r"v(\d+)", text)]
    if ".." in text and len(values) == 2:
        return list(range(values[0], values[1] + 1))
    return values


def strip_line_comment(text):
    in_quote = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_quote:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_quote = False
            continue
        if ch == '"':
            in_quote = True
        elif ch == "/" and idx + 1 < len(text) and text[idx + 1] == "/":
            return text[:idx].rstrip()
    return text.rstrip()


def parse_const_string(operand):
    match = re.match(r"\s*v(\d+)\s*,\s*\"((?:\\.|[^\"\\])*)\"", operand)
    if not match:
        return None, None
    reg = int(match.group(1))
    raw = match.group(2)
    try:
        value = json.loads('"' + raw + '"')
    except ValueError:
        value = raw
    if len(value) > MAX_LITERAL_LEN:
        value = value[:MAX_LITERAL_LEN] + "…"
    return reg, value


def parse_const_int(operand):
    match = re.match(r"\s*v(\d+)\s*,\s*(-?(?:0x[0-9a-fA-F]+|\d+))", operand)
    if not match:
        return None, None
    return int(match.group(1)), int(match.group(2), 0)


def normalize_type(raw):
    t = raw.strip()
    while t.startswith("["):
        t = t[1:]
    if t.startswith("L") and t.endswith(";"):
        return t[1:-1].replace("/", ".")
    return t.replace("/", ".")


def is_intent_type(type_name):
    return normalize_type(type_name) == "android.content.Intent"


def decode_parse_uri_flags(flags):
    if flags is None:
        return None
    names = []
    if flags & 1:
        names.append("URI_INTENT_SCHEME")
    if flags & 2:
        names.append("URI_ANDROID_APP_SCHEME")
    if flags & 4:
        names.append("URI_ALLOW_UNSAFE")
    if not names:
        return f"{flags} (no scheme restriction)"
    return f"{flags} ({' | '.join(names)})"


def match_sink(target, is_static):
    for pattern, arg_idx, sink_name, category, rule_static in SINK_RULES:
        if rule_static != is_static:
            continue
        if pattern in target:
            return dict(
                name=sink_name,
                category=category,
                arg_index=arg_idx,
                target=target,
            )
    return None


def match_fetch_rule(target):
    if "(" not in target:
        return None
    for rule in FETCH_SOURCES:
        sig = rule["signature"]
        if target == sig:
            return rule
        head, tail = sig.split("(", 1)
        rule_owner, member_name = head.rsplit(".", 1)
        member_sig = "." + member_name + "(" + tail
        if target.endswith(member_sig):
            target_owner = owner(target)
            if target_owner == rule_owner or (
                rule_owner in ("android.content.Intent", "android.os.Bundle")
                and not target_owner.startswith(("java.", "kotlin."))
            ):
                return rule
    return None


def classify_uri_input(target, arg_states, method, pc):
    for needle, category, label, key_arg in URI_INPUT_RULES:
        if needle in target:
            key = ""
            if key_arg is not None and key_arg < len(arg_states):
                lits = sorted(arg_states[key_arg].literals)
                if lits:
                    key = lits[0]
            return (category, label, short_method(target), key, method, pc)
    return None


def is_app_helper(target_method):
    return "(" in target_method and not target_method.startswith(FRAMEWORK_PREFIXES)


def analyze_method_dex(method, text, seed_param_fetches=None, seed_field_fetches=None):
    """Forward may-taint over DEX disassembly tracking Intent fetches and IPC sinks."""
    instructions = []
    for line in text.splitlines():
        match = re.match(r"\s*([0-9a-f]+):\s+([\w/-]+)\s*(.*)$", line)
        if not match:
            continue
        pc = int(match.group(1), 16)
        opcode = match.group(2)
        operand = strip_line_comment(match.group(3))
        instructions.append((pc, opcode, operand))

    header = re.search(r"\.registers (\d+) // inputs=(\d+)", text)
    access = re.search(r"// access=0x([0-9a-f]+)", text)
    initial = {}
    is_static = False
    if header and access:
        total_regs = int(header.group(1))
        input_words = int(header.group(2))
        first = total_regs - input_words
        is_static = bool(int(access.group(1), 16) & 8)
        if not is_static:
            initial[first] = ValueState(cast_types=frozenset([owner(method)]))
            first += 1
        for index, ty in enumerate(parameters(method)):
            extra_fetches = (seed_param_fetches or {}).get(index, frozenset())
            initial[first] = ValueState(
                fetches=extra_fetches,
                params=frozenset([index]),
                cast_types=frozenset([normalize_type(ty)]) if "L" in ty else frozenset(),
                dynamic=True,
            )
            first += 2 if ty in ("J", "D") else 1

    by_pc = {pc: (opcode, operand) for pc, opcode, operand in instructions}
    normal = {}
    exceptional = {}
    status = "complete"
    if not header or not access or not instructions or len(instructions) > 4096 or int(header.group(1)) > 512:
        status = "unsupported_or_budget"
    if any("switch" in opcode for _, opcode, _ in instructions) and status == "complete":
        status = "partial_switch_fallthrough"

    handlers = [
        (int(start, 16), int(end, 16), int(handler, 16))
        for start, end, handler in re.findall(
            r"\.catch[^\n]*?\{\s*@([0-9a-f]+)\s*\.\.\s*@([0-9a-f]+)\s*\}\s*@([0-9a-f]+)",
            text,
        )
    ]

    for index, (pc, opcode, operand) in enumerate(instructions):
        following = [instructions[index + 1][0]] if index + 1 < len(instructions) else []
        targets = [int(x, 16) for x in re.findall(r"@([0-9a-f]+)", operand)]
        valid_targets = [t for t in targets if t in by_pc]
        if opcode.startswith("goto"):
            normal[pc] = valid_targets
        elif opcode.startswith("if-"):
            normal[pc] = following + valid_targets
        elif opcode.startswith(("return", "throw")):
            normal[pc] = []
        else:
            normal[pc] = following
        exceptional[pc] = [
            handler for start, end, handler in handlers if start <= pc < end and handler in by_pc
        ]

    field_writes = dict(seed_field_fetches or {})
    cast_to_intent_fetches = set()
    non_intent_cast_fetches = set()
    observed_fetches = {}  # pc -> details dict

    def transfer(pc, incoming):
        opcode, operand = by_pc[pc]
        state = dict(incoming)
        pending = state.pop(-1, None)

        if opcode.startswith("const-string"):
            reg, lit = parse_const_string(operand)
            if reg is not None:
                state[reg] = ValueState(literals=frozenset([lit]))
            return state

        if opcode == "const-class":
            match = re.match(r"\s*v(\d+)\s*,\s*(.+)$", operand)
            if match:
                state[int(match.group(1))] = ValueState(
                    class_lits=frozenset([normalize_type(match.group(2))])
                )
            return state

        if opcode.startswith("const") and "wide" not in opcode:
            reg, val = parse_const_int(operand)
            if reg is not None:
                state[reg] = ValueState(ints=frozenset([val]))
            return state

        rr = [int(x) for x in re.findall(r"\bv(\d+)\b", operand)]

        if opcode.startswith("move-result"):
            if rr:
                state.pop(rr[0], None)
                if pending is not None and not pending.is_empty():
                    state[rr[0]] = pending
                if "wide" in opcode:
                    state.pop(rr[0] + 1, None)
        elif opcode.startswith("invoke-"):
            arg_regs = regs(operand)
            target = operand.split("},", 1)[-1].strip()
            arg_states = [incoming.get(r, EMPTY) for r in arg_regs]
            is_static_call = "static" in opcode
            ret = return_type(target)

            propagated = EMPTY
            for a_state in arg_states:
                propagated = join_values(propagated, a_state)

            fetch_rule = match_fetch_rule(target)
            if fetch_rule is not None:
                key = None
                if fetch_rule["key_arg"] is not None and fetch_rule["key_arg"] < len(arg_states):
                    lits = sorted(arg_states[fetch_rule["key_arg"]].literals)
                    if lits:
                        key = lits[0]
                cls_lit = None
                if fetch_rule["class_arg"] is not None and fetch_rule["class_arg"] < len(arg_states):
                    clits = sorted(arg_states[fetch_rule["class_arg"]].class_lits)
                    if clits:
                        cls_lit = clits[0]
                flags = None
                if fetch_rule["flags_arg"] is not None and fetch_rule["flags_arg"] < len(arg_states):
                    ints = sorted(arg_states[fetch_rule["flags_arg"]].ints)
                    if ints:
                        flags = ints[0]
                uri_arg_state = (
                    arg_states[fetch_rule["uri_arg"]]
                    if fetch_rule["uri_arg"] is not None and fetch_rule["uri_arg"] < len(arg_states)
                    else EMPTY
                )
                fetch_id = (fetch_rule["kind"], fetch_rule["label"], key or "", method, pc)
                observed_fetches[pc] = dict(
                    fetch_id=fetch_id,
                    kind=fetch_rule["kind"],
                    label=fetch_rule["label"],
                    target=target,
                    key=key,
                    class_literal=cls_lit,
                    flags=flags,
                    uri_arg_state=uri_arg_state,
                    receiver_state=arg_states[0] if arg_states and not is_static_call else EMPTY,
                )
                if fetch_rule["kind"] == "parse_uri" or (cls_lit and is_intent_type(cls_lit)):
                    cast_to_intent_fetches.add(fetch_id)
                elif cls_lit and not is_intent_type(cls_lit):
                    non_intent_cast_fetches.add(fetch_id)
                state[-1] = ValueState(
                    fetches=frozenset([fetch_id]),
                    uri_sources=uri_arg_state.uri_sources,
                    params=uri_arg_state.params,
                    fields=uri_arg_state.fields,
                    literals=uri_arg_state.literals if fetch_rule["kind"] == "parse_uri" else frozenset(),
                    cast_types=frozenset(["android.content.Intent"])
                    if fetch_rule["kind"] == "parse_uri" or (cls_lit and is_intent_type(cls_lit))
                    else frozenset(),
                    dynamic=True,
                )
                return state

            if not is_static_call and arg_regs and any(m in target for m in INTENT_MUTATING_METHODS):
                recv_reg = arg_regs[0]
                updated = propagated
                if not updated.is_empty():
                    state[recv_reg] = updated
                    if ret != "V":
                        state[-1] = updated
                return state

            if not is_static_call and arg_regs and any(m in target for m in STRING_MUTATING_METHODS):
                recv_reg = arg_regs[0]
                if not propagated.is_empty():
                    state[recv_reg] = propagated
                    if ret != "V":
                        state[-1] = propagated
                return state

            uri_src = classify_uri_input(target, arg_states, method, pc)
            if uri_src is not None and ret != "V":
                base_uri_sources = propagated.uri_sources
                if uri_src[0] != "intent_object":
                    base_uri_sources = frozenset(
                        s for s in base_uri_sources if s[0] != "intent_object"
                    )
                state[-1] = ValueState(
                    fetches=propagated.fetches,
                    uri_sources=_cap(base_uri_sources | {uri_src}),
                    params=propagated.params,
                    fields=propagated.fields,
                    dynamic=True,
                )
                return state

            # Intent.createChooser / Intent.clone / List.get / Iterator.next / general propagators
            if ret != "V" and not propagated.is_empty():
                if target.startswith("android.content.Intent.createChooser(") and arg_states:
                    state[-1] = arg_states[0]
                else:
                    state[-1] = propagated
        elif opcode.startswith("move") and len(rr) >= 2:
            val = incoming.get(rr[1])
            state.pop(rr[0], None)
            if val is not None and not val.is_empty():
                state[rr[0]] = val
            if "wide" in opcode:
                state.pop(rr[0] + 1, None)
        elif opcode == "check-cast" and rr:
            cls = normalize_type(operand.split(",", 1)[1]) if "," in operand else ""
            prev = incoming.get(rr[0], EMPTY)
            if cls:
                if is_intent_type(cls):
                    for fid in prev.fetches:
                        cast_to_intent_fetches.add(fid)
                elif cls != "java.lang.Object" and cls != "android.os.Parcelable":
                    for fid in prev.fetches:
                        non_intent_cast_fetches.add(fid)
                state[rr[0]] = join_values(prev, ValueState(cast_types=frozenset([cls])))
        elif opcode in ("iput-object", "sput-object") and rr:
            field_id = operand.rsplit(",", 1)[-1].strip()
            val = incoming.get(rr[0], EMPTY)
            if not val.is_empty():
                field_writes[field_id] = join_values(field_writes.get(field_id, EMPTY), val)
        elif opcode in ("iget-object", "sget-object") and rr:
            field_id = operand.rsplit(",", 1)[-1].strip()
            written = field_writes.get(field_id, EMPTY)
            base_field = ValueState(fields=frozenset([field_id]), dynamic=True)
            state[rr[0]] = join_values(base_field, written)
        elif opcode.startswith("filled-new-array"):
            joined = EMPTY
            for r in regs(operand):
                joined = join_values(joined, incoming.get(r, EMPTY))
            if not joined.is_empty():
                state[-1] = joined
        elif opcode == "aput-object" and len(rr) >= 2:
            val = incoming.get(rr[0], EMPTY)
            if not val.is_empty():
                state[rr[1]] = join_values(incoming.get(rr[1], EMPTY), val)
        elif opcode == "aget-object" and len(rr) >= 2:
            arr = incoming.get(rr[1], EMPTY)
            if not arr.is_empty():
                state[rr[0]] = arr
            else:
                state.pop(rr[0], None)
        elif rr and not opcode.startswith(
            (
                "if-",
                "goto",
                "return",
                "throw",
                "iput",
                "sput",
                "aput",
                "monitor",
                "filled-new-array",
                "fill-array-data",
                "packed-switch",
                "sparse-switch",
            )
        ):
            state.pop(rr[0], None)
            if "wide" in opcode or (
                opcode.split("/")[0].endswith(("-long", "-double")) and not opcode.startswith("cmp")
            ):
                state.pop(rr[0] + 1, None)
        return state

    states = {}
    steps = 0
    if status in ("complete", "partial_switch_fallthrough") and instructions:
        states[instructions[0][0]] = initial
        queue = deque([instructions[0][0]])
        queued = set(queue)
        while queue:
            pc = queue.popleft()
            queued.remove(pc)
            steps += 1
            if steps > 30000:
                status = "dataflow_budget_exhausted"
                break
            before = states[pc]
            after = transfer(pc, before)
            exc_state = {r: v for r, v in before.items() if r != -1}
            for targets_list, candidate in ((normal[pc], after), (exceptional[pc], exc_state)):
                for target_pc in targets_list:
                    prev = states.get(target_pc)
                    merged = merge_states(prev, candidate)
                    if prev is None or merged != prev:
                        states[target_pc] = merged
                        if target_pc not in queued:
                            queue.append(target_pc)
                            queued.add(target_pc)

    calls = {}
    sinks_hit = []
    guards = []
    return_state = EMPTY
    stored_fields = {}

    for pc, opcode, operand in instructions:
        st = states.get(pc, {})
        if opcode.startswith("invoke-"):
            arg_regs = regs(operand)
            target = operand.split("},", 1)[-1].strip()
            is_static_call = "static" in opcode
            arg_vals = [st.get(r, EMPTY) for r in arg_regs]
            calls[pc] = dict(
                pc=pc,
                target=target,
                is_static=is_static_call,
                registers=arg_regs,
                arg_states=arg_vals,
            )
            sink_info = match_sink(target, is_static_call)
            if sink_info is not None:
                idx = sink_info["arg_index"]
                if idx < len(arg_vals):
                    arg_val = arg_vals[idx]
                    if arg_val.fetches:
                        # ActivityResultLauncher.launch(Object) accepts any type; require Intent cast or parse_uri.
                        if (
                            sink_info["name"] == "ActivityResultLauncher.launch"
                            and "android.content.Intent" not in arg_val.cast_types
                            and not any(f[0] == "parse_uri" for f in arg_val.fetches)
                        ):
                            pass
                        else:
                            sinks_hit.append(
                                dict(
                                    method_id=method,
                                    offset=pc,
                                    sink_name=sink_info["name"],
                                    sink_category=sink_info["category"],
                                    target=target,
                                    fetches=arg_val.fetches,
                                )
                            )
            for needle, guard_label in GUARD_RULES:
                if needle in target:
                    if any(a.fetches or a.params for a in arg_vals) or needle.startswith("."):
                        guards.append(dict(method_id=method, offset=pc, guard=guard_label))
        elif opcode == "return-object":
            rr = [int(x) for x in re.findall(r"\bv(\d+)\b", operand)]
            if rr:
                return_state = join_values(return_state, st.get(rr[0], EMPTY))
        elif opcode in ("iput-object", "sput-object"):
            rr = [int(x) for x in re.findall(r"\bv(\d+)\b", operand)]
            if rr:
                val = st.get(rr[0], EMPTY)
                if val.fetches:
                    field_id = operand.rsplit(",", 1)[-1].strip()
                    stored_fields[field_id] = join_values(stored_fields.get(field_id, EMPTY), val)

    return dict(
        method_id=method,
        status=status,
        is_static=is_static,
        calls=calls,
        observed_fetches=observed_fetches,
        cast_to_intent_fetches=cast_to_intent_fetches,
        non_intent_cast_fetches=non_intent_cast_fetches,
        sinks_hit=sinks_hit,
        guards=guards,
        return_state=return_state,
        stored_fields=stored_fields,
        instruction_count=len(instructions),
        transfer_steps=steps,
    )


def format_uri_source(src):
    category, label, api, key, method_id, pc = src
    return dict(
        category=category,
        label=label,
        api=api,
        key=key or None,
        method_id=method_id,
        offset=pc,
    )


def describe_uri_source(src):
    text = f"{src['label']} ({src['api']})"
    if src.get("key"):
        text += f' key="{src["key"]}"'
    return text


def parse_component_permission(raw_perm):
    """Extract (permission_name_or_None, is_signature_restricted) from RDX manifest permission."""
    if isinstance(raw_perm, dict):
        name = raw_perm.get("effective") or raw_perm.get("declared") or None
        prot = raw_perm.get("protection_level")
        base = prot.get("base") if isinstance(prot, dict) else None
        return name, base == "signature"
    if isinstance(raw_perm, str) and raw_perm:
        return raw_perm, False
    return None, False


def enclosing_class(class_name):
    return class_name.split("$", 1)[0] if "$" in class_name else class_name


def extract_filter_routes(intent_filters):
    routes = []
    seen = set()
    for flt in intent_filters or []:
        elements = flt.get("elements") if isinstance(flt, dict) else None
        if not isinstance(elements, list):
            continue
        actions = []
        schemes = []
        hosts = []
        paths = []
        for elem in elements:
            if not isinstance(elem, dict):
                continue
            tag = elem.get("tag")
            attrs = dict(elem.get("attributes") or [])
            if tag == "action":
                act = attrs.get("name") or attrs.get("android:name")
                if act:
                    actions.append(act.rsplit(".", 1)[-1])
            elif tag == "data":
                scheme = attrs.get("scheme") or attrs.get("android:scheme")
                host = attrs.get("host") or attrs.get("android:host")
                path = (
                    attrs.get("pathPrefix")
                    or attrs.get("android:pathPrefix")
                    or attrs.get("pathPattern")
                    or attrs.get("android:pathPattern")
                    or attrs.get("path")
                    or attrs.get("android:path")
                )
                if scheme:
                    schemes.append(scheme)
                if host:
                    hosts.append(host)
                if path:
                    paths.append(path)
        if schemes:
            for sc in schemes[:3]:
                if hosts:
                    for hs in hosts[:2]:
                        route = f"{sc}://{hs}{paths[0] if paths else ''}"
                        if route not in seen:
                            seen.add(route)
                            routes.append(route)
                else:
                    route = f"{sc}://"
                    if route not in seen:
                        seen.add(route)
                        routes.append(route)
        elif actions:
            for act in actions[:2]:
                if act not in seen:
                    seen.add(act)
                    routes.append(act)
        if len(routes) >= 4:
            break
    return routes[:4]


def extract_nav_scalar(value):
    if isinstance(value, dict):
        val = value.get("value")
        if isinstance(val, str):
            return val
        raw = value.get("raw")
        return raw if isinstance(raw, str) else ""
    if isinstance(value, str):
        return value
    return ""


def _should_replace_entrypoint(existing, candidate):
    if existing is None:
        return True
    return bool(existing.get("initially_disabled")) and not bool(
        candidate.get("initially_disabled")
    )


def load_external_entrypoints(host, diagnostics):
    exported = {}
    nav_deeplinks = {}
    offset = 0
    for _ in range(4):
        if host.remaining() <= 0:
            host.budget_exhausted = True
            break
        try:
            res = host.query(
                "get_manifest_components",
                dict(
                    exported_only=True,
                    fields="component_type,name,target,exported_state,enabled,permission,intent_filters",
                    limit=500,
                    offset=offset,
                ),
            )
        except BudgetExceeded as err:
            diagnostics.append(dict(tool="get_manifest_components", error=str(err)))
            break
        except ValueError:
            break
        for rec in res.get("items") or []:
            if not isinstance(rec, dict):
                continue
            initially_disabled = str(rec.get("enabled", "")).lower() == "false"
            state = rec.get("exported_state")
            if isinstance(state, dict) and state.get("effective") is not True:
                continue
            name = rec.get("name") or ""
            if not name:
                continue
            comp_type = rec.get("component_type") or "component"
            permission, sig_only = parse_component_permission(rec.get("permission"))
            if sig_only:
                continue
            routes = extract_filter_routes(rec.get("intent_filters"))
            entry = dict(
                kind="exported_component",
                component_type=comp_type,
                component=name,
                via_alias=None,
                permission=permission,
                routes=routes,
                initially_disabled=initially_disabled,
            )
            if _should_replace_entrypoint(exported.get(name), entry):
                exported[name] = entry
            target = rec.get("target") or ""
            if comp_type == "activity-alias" and target:
                alias_entry = dict(
                    kind="exported_alias",
                    component_type="activity",
                    component=target,
                    via_alias=name,
                    permission=permission,
                    routes=routes,
                    initially_disabled=initially_disabled,
                )
                if _should_replace_entrypoint(exported.get(target), alias_entry):
                    exported[target] = alias_entry
        next_offset = res.get("next_offset")
        if next_offset is None:
            break
        offset = next_offset

    nav_offset = 0
    for _ in range(4):
        if host.remaining() <= 0:
            break
        try:
            nav_res = host.query("list_nav_deeplinks", dict(limit=500, offset=nav_offset))
        except BudgetExceeded as err:
            diagnostics.append(dict(tool="list_nav_deeplinks", error=str(err)))
            break
        except ValueError:
            break
        if not isinstance(nav_res, dict):
            break
        for row in nav_res.get("items") or []:
            if not isinstance(row, dict) or row.get("kind") != "deep_link":
                continue
            dest_cls = extract_nav_scalar(row.get("destination_class"))
            route = extract_nav_scalar(row.get("uri_pattern")) or extract_nav_scalar(
                row.get("action")
            )
            if not dest_cls or not route:
                continue
            entry = nav_deeplinks.setdefault(
                dest_cls,
                dict(
                    kind="nav_deeplink",
                    component_type=row.get("destination_tag") or "destination",
                    component=dest_cls,
                    via_alias=None,
                    permission=None,
                    routes=[],
                    initially_disabled=False,
                ),
            )
            if route not in entry["routes"] and len(entry["routes"]) < 4:
                entry["routes"].append(route)
        next_nav = nav_res.get("next_offset")
        if next_nav is None:
            break
        nav_offset = next_nav

    return exported, nav_deeplinks


def format_exposure_summary(exposure):
    if not exposure or not exposure.get("externally_reachable"):
        return None
    comp = exposure.get("component") or ""
    comp_type = exposure.get("component_type") or "component"
    reason = exposure.get("reason")
    if reason == "exported_alias":
        text = f"Exported alias {exposure.get('via_alias')} → {comp}"
    elif reason == "nav_deeplink":
        text = f"Navigation deep-link {comp_type} {comp}"
    elif reason == "exported_subclass":
        text = f"Inherited by exported {comp_type} {comp} (subclass of {exposure.get('base_class')})"
    elif reason == "launched_from_exported":
        entry = exposure.get("entry_method")
        via = f" via {short_method(entry)}" if entry else ""
        text = f"Launched via Intent/const-class from exported {comp_type} {comp}{via}"
    elif reason == "reachable_from_exported":
        entry = exposure.get("entry_method")
        via = f" via {short_method(entry)}" if entry else ""
        text = f"Reachable from exported {comp_type} {comp}{via}"
    else:
        text = f"Exported {comp_type} {comp}"
    if exposure.get("routes"):
        text += f" [{', '.join(exposure['routes'][:2])}]"
    if exposure.get("permission"):
        text += f" (permission: {exposure['permission']})"
    if exposure.get("initially_disabled"):
        text += " (initially disabled in manifest — verify if enabled at runtime)"
    return text


def track_redirections(host, arguments, project):
    allowed = {"max_sites", "trace_depth", "package_prefix", "only_confirmed_sinks"}
    if set(arguments) - allowed:
        raise ValueError(
            "Accepted arguments: max_sites, trace_depth, package_prefix, only_confirmed_sinks"
        )
    max_sites = arguments.get("max_sites", 120)
    if type(max_sites) is not int or not 1 <= max_sites <= 200:
        raise ValueError("max_sites must be an integer in 1..200")
    trace_depth = arguments.get("trace_depth", 2)
    if type(trace_depth) is not int or not 0 <= trace_depth <= 4:
        raise ValueError("trace_depth must be an integer in 0..4")
    prefix = arguments.get("package_prefix", "")
    if not isinstance(prefix, str):
        raise ValueError("package_prefix must be a string")
    prefix = prefix.rstrip(".")
    only_confirmed_sinks = arguments.get("only_confirmed_sinks", False)
    if not isinstance(only_confirmed_sinks, bool):
        raise ValueError("only_confirmed_sinks must be a boolean")

    raw_sites = []
    queries = []
    diagnostics = []

    for src_rule in FETCH_SOURCES:
        target = src_rule["signature"]
        query = dict(
            method_id=target,
            direction="callers",
            projection="call_sites",
            depth=1,
            limit=100,
        )
        if prefix:
            query["package_prefix"] = prefix
        offset = 0
        while True:
            if len(raw_sites) >= max_sites:
                queries.append(dict(target=target, status="site_budget", next_offset=offset))
                break
            query["offset"] = offset
            query["limit"] = min(100, max_sites - len(raw_sites))
            try:
                response = host.query("get_call_graph", query)
            except BudgetExceeded as err:
                diagnostics.append(dict(tool="get_call_graph", target=target, error=str(err)))
                break
            except ValueError as err:
                diagnostics.append(dict(tool="get_call_graph", target=target, error=str(err)))
                break
            rows = response.get("call_sites", [])
            for row in rows:
                raw_sites.append((src_rule, row))
            queries.append(
                dict(
                    target=target,
                    total=response.get("matching_total"),
                    returned=len(rows),
                    next_offset=response.get("next_offset"),
                    scan_complete=response.get("scan_complete"),
                )
            )
            if response.get("next_offset") is None:
                break
            offset = response["next_offset"]
        if host.budget_exhausted:
            break

    dex_cache = {}
    base_analysis_cache = {}
    caller_cache = {}
    class_methods_cache = {}
    impl_cache = {}
    instantiation_cache = {}
    type_ref_cache = {}

    exported_map, nav_deeplinks = load_external_entrypoints(host, diagnostics)
    exposure_reserve = min(90, host.budget // 5) if (exported_map or nav_deeplinks) else 0
    trace_budget_paused = False

    def get_instantiations(class_name):
        if class_name in instantiation_cache:
            return instantiation_cache[class_name]
        if not class_name or class_name.startswith(FRAMEWORK_PREFIXES) or host.remaining() <= 0:
            return []
        try:
            res = host.query("find_instantiations", {"class_id": class_name, "limit": 10})
        except BudgetExceeded as err:
            diagnostics.append(dict(tool="find_instantiations", class_id=class_name, error=str(err)))
            return []
        except ValueError:
            instantiation_cache[class_name] = []
            return []
        rows = res.get("items") or []
        instantiation_cache[class_name] = rows
        return rows

    def get_type_launchers(class_name):
        if class_name in type_ref_cache:
            return type_ref_cache[class_name]
        if not class_name or class_name.startswith(FRAMEWORK_PREFIXES) or host.remaining() <= 0:
            return []
        try:
            res = host.query(
                "find_type_references",
                dict(class_name=class_name, projection="compact", limit=40),
            )
        except BudgetExceeded as err:
            diagnostics.append(dict(tool="find_type_references", class_name=class_name, error=str(err)))
            return []
        except ValueError:
            type_ref_cache[class_name] = []
            return []
        launchers = []
        seen_launchers = set()
        for row in res.get("items") or []:
            if not isinstance(row, dict):
                continue
            if row.get("reference_kind") != "instruction":
                continue
            op_val = row.get("opcode_value")
            op_name = row.get("opcode")
            if op_val != 28 and op_name != "const-class":
                continue
            mid = row.get("method_id") or ""
            if not mid or owner(mid) == class_name or mid in seen_launchers:
                continue
            seen_launchers.add(mid)
            launchers.append(mid)
            if len(launchers) >= 12:
                break
        type_ref_cache[class_name] = launchers
        return launchers

    def get_subclasses(class_name):
        if class_name in impl_cache:
            return impl_cache[class_name]
        if not class_name or class_name.startswith(FRAMEWORK_PREFIXES) or host.remaining() <= 0:
            return []
        try:
            res = host.query("find_implementations", dict(class_id=class_name, limit=100))
        except BudgetExceeded as err:
            diagnostics.append(dict(tool="find_implementations", class_id=class_name, error=str(err)))
            return []
        except ValueError:
            impl_cache[class_name] = []
            return []
        subs = [
            row["class_id"]
            for row in (res.get("items") or [])
            if isinstance(row, dict) and row.get("class_id")
        ]
        impl_cache[class_name] = subs
        return subs

    def direct_entrypoint(class_name):
        if not class_name:
            return None
        candidates = []
        outer = enclosing_class(class_name)
        for cls in (class_name, outer) if outer != class_name else (class_name,):
            if cls in exported_map:
                candidates.append(exported_map[cls])
            if cls in nav_deeplinks:
                candidates.append(nav_deeplinks[cls])
        if not candidates:
            return None
        for info in candidates:
            if not info.get("initially_disabled"):
                return info
        return candidates[0]

    def resolve_external_exposure(primary_method, candidate_methods, bfs_seeds, max_hops):
        not_exposed = dict(
            externally_reachable=False,
            initially_disabled=False,
            reason="not_exported",
            badge=None,
            component=None,
            component_type=None,
            via_alias=None,
            base_class=None,
            permission=None,
            routes=[],
            entry_method=None,
        )
        if not exported_map and not nav_deeplinks:
            return not_exposed

        def build_result(info, reason, badge, entry_method=None, base_class=None):
            disabled = bool(info.get("initially_disabled", False))
            if disabled:
                if badge == "EXPORTED":
                    badge = "EXPORTED (DISABLED)"
                elif badge == "EXPORTED (ALIAS)":
                    badge = "EXPORTED ALIAS (DISABLED)"
                elif badge == "EXPORTED SUBCLASS":
                    badge = "EXPORTED SUBCLASS (DISABLED)"
                else:
                    badge = "REACHABLE (DISABLED)"
            return dict(
                externally_reachable=True,
                initially_disabled=disabled,
                reason=reason,
                badge=badge,
                component=info["component"],
                component_type=info["component_type"],
                via_alias=info.get("via_alias"),
                base_class=base_class,
                permission=info.get("permission"),
                routes=list(info.get("routes") or []),
                entry_method=entry_method,
            )

        fallback_disabled = None

        def record_or_return(res):
            nonlocal fallback_disabled
            if not res["initially_disabled"]:
                return res
            if fallback_disabled is None:
                fallback_disabled = res
            return None

        # 1. Direct / enclosing / nav-deeplink match on fetch, URI sources, hops, or sinks.
        for role, m in candidate_methods:
            if not m:
                continue
            info = direct_entrypoint(owner(m))
            if info is None:
                continue
            if info["kind"] == "exported_alias":
                hit = record_or_return(build_result(info, "exported_alias", "EXPORTED (ALIAS)", entry_method=m))
            elif info["kind"] == "nav_deeplink":
                hit = record_or_return(build_result(info, "nav_deeplink", "EXTERNALLY REACHABLE", entry_method=m))
            elif m == primary_method or role in ("fetch", "uri_source"):
                hit = record_or_return(build_result(info, "exported_component", "EXPORTED", entry_method=m))
            else:
                hit = record_or_return(build_result(info, "reachable_from_exported", "EXTERNALLY REACHABLE", entry_method=m))
            if hit is not None:
                return hit

        # 2. Subclass check: is any candidate class a base class of an exported component?
        checked_classes = set()
        for _, m in candidate_methods:
            if not m:
                continue
            for cls in (owner(m), enclosing_class(owner(m))):
                if not cls or cls in checked_classes or cls.startswith(FRAMEWORK_PREFIXES):
                    continue
                checked_classes.add(cls)
                for sub in get_subclasses(cls):
                    info = direct_entrypoint(sub)
                    if info is not None:
                        hit = record_or_return(
                            build_result(
                                info,
                                "exported_subclass",
                                "EXPORTED SUBCLASS",
                                entry_method=m,
                                base_class=cls,
                            )
                        )
                        if hit is not None:
                            return hit

        # 3. Bounded caller / instantiation / const-class BFS from fetch & URI source methods.
        if max_hops > 0:
            visited = set(bfs_seeds)
            queue = deque((m, 0, False) for m in bfs_seeds if m)
            bfs_sub_checks = 0
            bfs_expand_checks = 0
            expanded_classes = set()
            while queue and len(visited) < 25 and host.remaining() > 0:
                cur, depth, cur_via_launch = queue.popleft()
                if depth >= max_hops:
                    continue
                direct_callers = [
                    site.get("caller_method_id")
                    for site in get_callers(cur)
                    if site.get("caller_method_id")
                ]
                next_edges = [(cid, cur_via_launch) for cid in direct_callers]
                cur_owner = owner(cur)
                has_external_caller = any(owner(cid) != cur_owner for cid in direct_callers)
                if (
                    cur_owner
                    and not cur_owner.startswith(FRAMEWORK_PREFIXES)
                    and not has_external_caller
                    and cur_owner not in expanded_classes
                    and bfs_expand_checks < 4
                ):
                    expanded_classes.add(cur_owner)
                    bfs_expand_checks += 1
                    allocs = get_instantiations(cur_owner)
                    for a in allocs:
                        mid = a.get("method_id")
                        if mid and owner(mid) != cur_owner:
                            next_edges.append((mid, cur_via_launch))
                    for launcher_id in get_type_launchers(cur_owner):
                        next_edges.append((launcher_id, True))

                for caller_id, via_launch in next_edges:
                    if not caller_id:
                        continue
                    c_owner = owner(caller_id)
                    reason = "launched_from_exported" if via_launch else "reachable_from_exported"
                    info = direct_entrypoint(c_owner)
                    if info is not None:
                        hit = record_or_return(
                            build_result(
                                info,
                                reason,
                                "EXTERNALLY REACHABLE",
                                entry_method=caller_id,
                            )
                        )
                        if hit is not None:
                            return hit
                    if bfs_sub_checks < 4 and c_owner not in checked_classes and not c_owner.startswith(FRAMEWORK_PREFIXES):
                        checked_classes.add(c_owner)
                        bfs_sub_checks += 1
                        for sub in get_subclasses(c_owner):
                            sub_info = direct_entrypoint(sub)
                            if sub_info is not None:
                                hit = record_or_return(
                                    build_result(
                                        sub_info,
                                        reason,
                                        "EXTERNALLY REACHABLE",
                                        entry_method=caller_id,
                                        base_class=c_owner,
                                    )
                                )
                                if hit is not None:
                                    return hit
                    if caller_id not in visited and len(visited) < 25:
                        visited.add(caller_id)
                        queue.append((caller_id, depth + 1, via_launch))

        return fallback_disabled if fallback_disabled is not None else not_exposed

    def get_dex(method_id):
        if method_id in dex_cache:
            return dex_cache[method_id]
        if host.remaining() <= 0:
            host.budget_exhausted = True
            return None
        try:
            response = host.query(
                "get_method_source",
                {"method_id": method_id, "format": "dex", "limit": 128000},
            )
        except BudgetExceeded as err:
            diagnostics.append(dict(method_id=method_id, error=str(err)))
            return None
        except ValueError as err:
            diagnostics.append(dict(method_id=method_id, error=str(err)))
            dex_cache[method_id] = None
            return None
        if response.get("next_offset") is not None:
            diagnostics.append(
                dict(method_id=method_id, error="DEX body exceeds 128000 character analysis budget")
            )
            dex_cache[method_id] = None
            return None
        text = response.get("text", "")
        dex_cache[method_id] = text
        return text

    def get_base_analysis(method_id):
        if method_id in base_analysis_cache:
            return base_analysis_cache[method_id]
        text = get_dex(method_id)
        if text is None:
            base_analysis_cache[method_id] = None
            return None
        analysis = analyze_method_dex(method_id, text)
        base_analysis_cache[method_id] = analysis
        return analysis

    def get_callers(method_id):
        if method_id in caller_cache:
            return caller_cache[method_id]
        if host.remaining() <= 0:
            host.budget_exhausted = True
            return []
        try:
            response = host.query(
                "get_call_graph",
                dict(
                    method_id=method_id,
                    direction="callers",
                    projection="call_sites",
                    depth=1,
                    limit=15,
                ),
            )
        except BudgetExceeded as err:
            diagnostics.append(dict(tool="get_call_graph", method_id=method_id, error=str(err)))
            return []
        except ValueError as err:
            diagnostics.append(dict(tool="get_call_graph", method_id=method_id, error=str(err)))
            caller_cache[method_id] = []
            return []
        rows = response.get("call_sites", [])
        if response.get("next_offset") is not None:
            diagnostics.append(
                dict(method_id=method_id, error="Caller trace limited to 15 sites for this method")
            )
        caller_cache[method_id] = rows
        return rows

    def get_class_methods(class_name):
        if class_name in class_methods_cache:
            return class_methods_cache[class_name]
        if host.remaining() <= 0:
            host.budget_exhausted = True
            return []
        try:
            res = host.query("get_methods_of_class", {"class_id": class_name, "limit": 50})
        except BudgetExceeded as err:
            diagnostics.append(dict(tool="get_methods_of_class", class_id=class_name, error=str(err)))
            return []
        except ValueError:
            class_methods_cache[class_name] = []
            return []
        methods = [
            m["method_id"]
            for m in (res.get("items") or res.get("methods") or [])
            if isinstance(m, dict) and m.get("method_id")
        ]
        class_methods_cache[class_name] = methods
        return methods

    def trace_uri_param_in_callers(callee_method, param_index, depth_left, visited, out_sources, out_literals, out_hops):
        nonlocal trace_budget_paused
        if depth_left <= 0 or host.remaining() <= 0:
            return
        if host.remaining() <= exposure_reserve:
            trace_budget_paused = True
            return
        visit_key = (callee_method, param_index)
        if visit_key in visited:
            return
        visited.add(visit_key)
        for site in get_callers(callee_method):
            if host.remaining() <= exposure_reserve:
                trace_budget_paused = True
                break
            caller_id = site["caller_method_id"]
            call_pc = site["call_site_offset"]
            caller_an = get_base_analysis(caller_id)
            if not caller_an:
                continue
            call = caller_an["calls"].get(call_pc)
            if not call:
                continue
            slot = param_register_offset(callee_method, param_index, call["is_static"])
            if slot is None or slot >= len(call["arg_states"]):
                continue
            arg_val = call["arg_states"][slot]
            if arg_val.is_empty():
                continue
            out_hops.append(
                dict(
                    kind="uri_caller",
                    caller_method_id=caller_id,
                    call_site_offset=call_pc,
                    callee_method_id=callee_method,
                    parameter_index=param_index,
                )
            )
            for s in arg_val.uri_sources:
                out_sources.add(s)
            for lit in arg_val.literals:
                out_literals.add(lit)
            for p in sorted(arg_val.params):
                trace_uri_param_in_callers(
                    caller_id, p, depth_left - 1, visited, out_sources, out_literals, out_hops
                )

    def trace_forward_to_sinks(
        fetch_id,
        current_method,
        current_analysis,
        depth_left,
        visited_callees,
        out_sinks,
        out_hops,
        out_guards,
    ):
        nonlocal trace_budget_paused
        for hit in current_analysis["sinks_hit"]:
            if fetch_id in hit["fetches"] and hit not in out_sinks:
                out_sinks.append(hit)
        for g in current_analysis["guards"]:
            if g not in out_guards:
                out_guards.append(g)
        if depth_left <= 0 or host.remaining() <= 0:
            return
        if host.remaining() <= exposure_reserve:
            trace_budget_paused = True
            return

        # 1. Trace into called app helper methods receiving the fetched Intent as an argument.
        for pc, call in current_analysis["calls"].items():
            target = call["target"]
            if (
                not is_app_helper(target)
                or target == current_method
                or match_sink(target, call["is_static"]) is not None
            ):
                continue
            # Find logical parameter index corresponding to each arg slot carrying fetch_id.
            param_types = parameters(target)
            slot = 0 if call["is_static"] else 1
            matching_params = {}
            for p_idx, desc in enumerate(param_types):
                if slot < len(call["arg_states"]) and fetch_id in call["arg_states"][slot].fetches:
                    matching_params[p_idx] = frozenset([fetch_id])
                slot += 2 if desc in ("J", "D") else 1
            if not matching_params:
                continue
            visit_key = (target, tuple(sorted(matching_params.keys())))
            if visit_key in visited_callees:
                continue
            visited_callees.add(visit_key)
            callee_dex = get_dex(target)
            if not callee_dex:
                continue
            callee_an = analyze_method_dex(target, callee_dex, seed_param_fetches=matching_params)
            before_count = len(out_sinks)
            sub_hops = []
            trace_forward_to_sinks(
                fetch_id,
                target,
                callee_an,
                depth_left - 1,
                visited_callees,
                out_sinks,
                sub_hops,
                out_guards,
            )
            if len(out_sinks) > before_count:
                out_hops.append(
                    dict(
                        kind="callee_helper",
                        caller_method_id=current_method,
                        call_site_offset=pc,
                        callee_method_id=target,
                    )
                )
                out_hops.extend(sub_hops)

        # 2. If this method returns the fetched Intent, inspect callers consuming the return value.
        if fetch_id in current_analysis["return_state"].fetches:
            for site in get_callers(current_method):
                caller_id = site["caller_method_id"]
                call_pc = site["call_site_offset"]
                visit_key = ("ret", caller_id, call_pc)
                if visit_key in visited_callees:
                    continue
                visited_callees.add(visit_key)
                caller_dex = get_dex(caller_id)
                if not caller_dex:
                    continue
                # Seed the return of current_method by re-analyzing caller with a synthetic
                # fetch marker injected at call_pc.
                caller_an = analyze_caller_return_site(caller_id, caller_dex, call_pc, fetch_id)
                before_count = len(out_sinks)
                sub_hops = []
                trace_forward_to_sinks(
                    fetch_id,
                    caller_id,
                    caller_an,
                    depth_left - 1,
                    visited_callees,
                    out_sinks,
                    sub_hops,
                    out_guards,
                )
                if len(out_sinks) > before_count:
                    out_hops.append(
                        dict(
                            kind="return_to_caller",
                            caller_method_id=caller_id,
                            call_site_offset=call_pc,
                            callee_method_id=current_method,
                        )
                    )
                    out_hops.extend(sub_hops)

        # 3. If stored into a class field, inspect sibling methods of the same class (1 hop).
        for field_id, fval in current_analysis["stored_fields"].items():
            if fetch_id not in fval.fetches:
                continue
            field_owner = field_id.split(":", 1)[0].rsplit(".", 1)[0]
            if field_owner != owner(current_method):
                continue
            for sibling in get_class_methods(field_owner):
                if sibling == current_method or host.remaining() <= 0:
                    continue
                visit_key = ("field", sibling, field_id)
                if visit_key in visited_callees:
                    continue
                visited_callees.add(visit_key)
                sib_dex = get_dex(sibling)
                if not sib_dex or field_id not in sib_dex:
                    continue
                sib_an = analyze_method_dex(
                    sibling,
                    sib_dex,
                    seed_field_fetches={field_id: ValueState(fetches=frozenset([fetch_id]), cast_types=frozenset(["android.content.Intent"]), dynamic=True)},
                )
                before_count = len(out_sinks)
                sub_hops = []
                trace_forward_to_sinks(
                    fetch_id,
                    sibling,
                    sib_an,
                    depth_left - 1,
                    visited_callees,
                    out_sinks,
                    sub_hops,
                    out_guards,
                )
                if len(out_sinks) > before_count:
                    out_hops.append(
                        dict(
                            kind="field_flow",
                            field_id=field_id,
                            writer_method_id=current_method,
                            reader_method_id=sibling,
                        )
                    )
                    out_hops.extend(sub_hops)

    def analyze_caller_return_site(caller_id, caller_dex, call_pc, fetch_id):
        """Inject `fetch_id` into the move-result-object immediately following `call_pc`."""
        # Replace the invoke at call_pc's target with a synthetic Intent.parseUri-equivalent
        # marker by running standard analysis and propagating from call_pc.
        lines = caller_dex.splitlines()
        patched = []
        target_prefix = f"{call_pc:04x}:"
        replaced = False
        for line in lines:
            stripped = line.lstrip()
            if not replaced and stripped.lower().startswith(target_prefix) and "invoke-" in stripped:
                # Re-label this invoke target as a synthetic Intent fetch so analyze_method_dex
                # seeds move-result-object cleanly across branches & loops.
                m = re.match(r"(\s*[0-9a-fA-F]+:\s+)([\w/-]+)(\s*\{[^}]*\},\s*)(.+)$", line)
                if m:
                    patched.append(
                        f"{m.group(1)}invoke-static{m.group(3)}android.content.Intent.getIntent(Ljava/lang/String;)Landroid/content/Intent;"
                    )
                    replaced = True
                    continue
            patched.append(line)
        an = analyze_method_dex(caller_id, "\n".join(patched))
        # Remap the synthetic fetch_id created at call_pc back to the original fetch_id.
        synth = ("parse_uri", "Intent.getIntent(String)", "", caller_id, call_pc)
        for hit in an["sinks_hit"]:
            if synth in hit["fetches"]:
                hit["fetches"] = frozenset(fetch_id if f == synth else f for f in hit["fetches"])
        if synth in an["return_state"].fetches:
            an["return_state"] = ValueState(
                fetches=frozenset(fetch_id if f == synth else f for f in an["return_state"].fetches),
                cast_types=an["return_state"].cast_types | frozenset(["android.content.Intent"]),
                dynamic=True,
            )
        for fid_key, fval in list(an["stored_fields"].items()):
            if synth in fval.fetches:
                an["stored_fields"][fid_key] = ValueState(
                    fetches=frozenset(fetch_id if f == synth else f for f in fval.fetches),
                    cast_types=fval.cast_types | frozenset(["android.content.Intent"]),
                    dynamic=True,
                )
        for call in an["calls"].values():
            new_args = []
            for a in call["arg_states"]:
                if synth in a.fetches:
                    new_args.append(
                        ValueState(
                            fetches=frozenset(fetch_id if f == synth else f for f in a.fetches),
                            cast_types=a.cast_types | frozenset(["android.content.Intent"]),
                            dynamic=True,
                        )
                    )
                else:
                    new_args.append(a)
            call["arg_states"] = new_args
        return an

    pending_items = []
    seen_fetches = set()
    skipped_non_intent = 0

    for src_rule, site in raw_sites:
        method_id = site["caller_method_id"]
        pc = site["call_site_offset"]
        fetch_key = (method_id, pc, src_rule["signature"])
        if fetch_key in seen_fetches:
            continue
        seen_fetches.add(fetch_key)

        if method_id not in base_analysis_cache and host.remaining() <= exposure_reserve // 2:
            trace_budget_paused = True
            continue
        analysis = get_base_analysis(method_id)
        if not analysis:
            continue
        obs = analysis["observed_fetches"].get(pc)
        if not obs:
            continue
        fetch_id = obs["fetch_id"]

        # Fast-filter Parcelables that were explicitly cast/typed to a non-Intent class and never hit an Intent sink.
        is_explicit_intent = fetch_id in analysis["cast_to_intent_fetches"]
        is_non_intent = fetch_id in analysis["non_intent_cast_fetches"] and not is_explicit_intent

        sinks_found = []
        hops = []
        guards = []
        if not is_non_intent:
            trace_forward_to_sinks(
                fetch_id,
                method_id,
                analysis,
                trace_depth,
                set(),
                sinks_found,
                hops,
                guards,
            )

        if not sinks_found and not is_explicit_intent:
            skipped_non_intent += 1
            continue

        if only_confirmed_sinks and not sinks_found:
            continue

        # For Intent.parseUri, also trace the URI input argument back to callers/sources.
        uri_sources = set(obs["uri_arg_state"].uri_sources)
        uri_literals = set(obs["uri_arg_state"].literals)
        uri_hops = []
        if obs["kind"] == "parse_uri":
            for p_idx in sorted(obs["uri_arg_state"].params):
                trace_uri_param_in_callers(
                    method_id,
                    p_idx,
                    trace_depth,
                    set(),
                    uri_sources,
                    uri_literals,
                    uri_hops,
                )

        formatted_uri_sources = [format_uri_source(s) for s in sorted(uri_sources)]
        if sinks_found:
            if obs["kind"] == "parse_uri":
                classification = (
                    "parse_uri_tainted_to_sink" if formatted_uri_sources else "parse_uri_to_sink"
                )
            else:
                classification = "parcelable_intent_to_sink"
        else:
            classification = (
                "parse_uri_unresolved_sink"
                if obs["kind"] == "parse_uri"
                else "parcelable_intent_unresolved_sink"
            )

        gid = hashlib.sha256(
            f"{project['apk_sha256']}|{method_id}|{pc}|{obs['target']}".encode()
        ).hexdigest()[:20]

        stored_field_names = sorted(
            f.split(":", 1)[0]
            for f, v in analysis["stored_fields"].items()
            if fetch_id in v.fetches
        )

        candidate_methods = [("fetch", method_id)]
        for src in formatted_uri_sources:
            candidate_methods.append(("uri_source", src["method_id"]))
        for h in uri_hops + hops:
            for k in ("caller_method_id", "writer_method_id", "reader_method_id"):
                if h.get(k):
                    candidate_methods.append(("hop", h[k]))
        for s in sinks_found:
            candidate_methods.append(("sink", s["method_id"]))
        bfs_seeds = [method_id] + [src["method_id"] for src in formatted_uri_sources if src.get("method_id")]

        item = dict(
            group_id=gid,
            label=f"{obs['label']} · {short_method(method_id)} @ {hex(pc)}",
            method_id=method_id,
            classification=classification,
            external_exposure=None,
            fetch=dict(
                kind=obs["kind"],
                label=obs["label"],
                target=obs["target"],
                method_id=method_id,
                offset=pc,
                dex_entry=site.get("dex_entry"),
                extra_key=obs["key"],
                class_literal=obs["class_literal"],
                parse_uri_flags=obs["flags"],
                parse_uri_flags_decoded=decode_parse_uri_flags(obs["flags"])
                if obs["kind"] == "parse_uri"
                else None,
            ),
            uri_input_sources=formatted_uri_sources,
            uri_input_literals=sorted(uri_literals)[:8],
            sinks=[
                dict(
                    name=s["sink_name"],
                    category=s["sink_category"],
                    target=s["target"],
                    method_id=s["method_id"],
                    offset=s["offset"],
                )
                for s in sinks_found
            ],
            trace_hops=(uri_hops + hops)[:25],
            stored_fields=stored_field_names[:8],
            sanitization_hints=guards[:10],
            method_analysis_status=analysis["status"],
        )
        pending_items.append((item, candidate_methods, bfs_seeds))

    if trace_budget_paused:
        diagnostics.append(
            dict(
                tool="budget_reserve",
                error=f"Deep fetch tracing paused with {exposure_reserve} queries reserved for external exposure resolution",
            )
        )

    priority = {
        "parse_uri_tainted_to_sink": 0,
        "parcelable_intent_to_sink": 1,
        "parse_uri_to_sink": 2,
        "parse_uri_unresolved_sink": 3,
        "parcelable_intent_unresolved_sink": 4,
    }
    pending_items.sort(
        key=lambda entry: (
            priority.get(entry[0]["classification"], 9),
            entry[0]["method_id"],
            entry[0]["fetch"]["offset"],
        )
    )

    items = []
    exposure_hops = max(3, trace_depth + 1)
    for item, candidate_methods, bfs_seeds in pending_items:
        item["external_exposure"] = resolve_external_exposure(
            item["method_id"],
            candidate_methods,
            bfs_seeds,
            exposure_hops,
        )
        item["human"] = build_human_card(item)
        item["description"] = item["human"]["explanation"]
        items.append(item)

    highlight_rank = {"red": 0, "amber": 1}
    items.sort(
        key=lambda x: (
            highlight_rank.get(x["human"].get("highlight"), 2),
            priority.get(x["classification"], 9),
            x["method_id"],
            x["fetch"]["offset"],
        )
    )

    confirmed_parcelable = sum(1 for i in items if i["classification"] == "parcelable_intent_to_sink")
    confirmed_parse_uri = sum(
        1 for i in items if i["classification"] in ("parse_uri_tainted_to_sink", "parse_uri_to_sink")
    )
    unresolved_count = len(items) - confirmed_parcelable - confirmed_parse_uri
    highlighted_red = sum(1 for i in items if i["human"].get("highlight") == "red")
    highlighted_amber = sum(1 for i in items if i["human"].get("highlight") == "amber")
    highlighted_exposed = highlighted_red + highlighted_amber

    complete = (
        not diagnostics
        and not host.budget_exhausted
        and all(
            q.get("status") != "site_budget"
            and q.get("next_offset") is None
            and q.get("scan_complete")
            for q in queries
        )
    )
    scan_note = (
        "Finished scanning supported Intent Parcelable and parseUri fetches in this scope."
        if complete
        else "Some fetch sites or trace hops hit analysis limits. Open Scan details for coverage and diagnostics."
    )
    amber_part = (
        f" ({highlighted_red} red, {highlighted_amber} amber)"
        if highlighted_amber
        else ""
    )
    summary = (
        f"Inspected {len(raw_sites)} fetch site(s) ({skipped_non_intent} non-Intent Parcelables skipped): "
        f"{confirmed_parcelable} Parcelable Intent → sink flow(s), "
        f"{confirmed_parse_uri} Intent.parseUri → sink flow(s), "
        f"{highlighted_exposed} in exported/externally reachable component(s){amber_part}, "
        f"{unresolved_count} Intent-typed fetch(es) with unresolved sink."
    )

    return dict(
        title="Intent redirection tracker",
        summary=summary,
        human_note="Confirmed flows in enabled exported or externally reachable components are highlighted in red and ranked first; externally reachable unresolved-sink fetches and initially-disabled exported components are highlighted in amber. Presence of a sanitization hint (setComponent/setPackage/resolveActivity) does not guarantee protection; verify each path directly.",
        scan_note=scan_note,
        items=items,
        coverage=dict(
            status="complete_supported_fetches" if complete else "partial",
            scan_complete=complete,
            max_sites=max_sites,
            trace_depth=trace_depth,
            package_prefix=prefix,
            only_confirmed_sinks=only_confirmed_sinks,
            skipped_non_intent_parcelables=skipped_non_intent,
            exported_components_indexed=len(exported_map),
            nav_deeplinks_indexed=len(nav_deeplinks),
            externally_reachable_findings=highlighted_exposed,
            externally_reachable_red=highlighted_red,
            externally_reachable_amber=highlighted_amber,
            host_queries_used=host.serial,
            host_query_budget=host.budget,
            budget_exhausted=host.budget_exhausted,
            queried_sources=[s["signature"] for s in FETCH_SOURCES],
            queries=queries,
            diagnostics=diagnostics[:50],
            diagnostics_truncated=len(diagnostics) > 50,
            limitations=LIMITATIONS,
        ),
    )


def build_human_card(item):
    fetch = item["fetch"]
    cls = item["classification"]
    sinks = item["sinks"]
    sink_names = sorted({s["name"] + "()" for s in sinks})
    fetch_where = f"{fetch['label']}() in {short_method(fetch['method_id'])}"
    if fetch.get("extra_key"):
        fetch_where = f'{fetch["label"]}("{fetch["extra_key"]}") in {short_method(fetch["method_id"])}'

    if cls == "parse_uri_tainted_to_sink":
        title = f"[REDIRECTION · PARSE_URI] {fetch_where} → {', '.join(sink_names[:2])}"
        srcs = sorted({describe_uri_source(s) for s in item["uri_input_sources"]})
        explanation = (
            f"External input ({', '.join(srcs[:2])}) is parsed into an Intent via {fetch['label']}() "
            f"and dispatched to {', '.join(sink_names)}."
        )
    elif cls == "parcelable_intent_to_sink":
        title = f"[REDIRECTION · PARCELABLE] {fetch_where} → {', '.join(sink_names[:2])}"
        explanation = (
            f"An embedded Intent fetched via {fetch['label']}("
            + (f'"{fetch["extra_key"]}"' if fetch.get("extra_key") else "...")
            + f") flows into {', '.join(sink_names)}."
        )
    elif cls == "parse_uri_to_sink":
        title = f"[REDIRECTION · PARSE_URI] {fetch_where} → {', '.join(sink_names[:2])}"
        explanation = (
            f"An Intent parsed via {fetch['label']}() flows into {', '.join(sink_names)}."
        )
    elif cls == "parse_uri_unresolved_sink":
        title = f"[PARSE_URI · CHECK SINK] {fetch_where}"
        explanation = (
            f"{fetch['label']}() constructs an Intent, but no startActivity/IPC sink was reached within the configured trace depth."
        )
    else:
        title = f"[PARCELABLE INTENT · CHECK SINK] {fetch_where}"
        explanation = (
            f"An Intent-typed Parcelable is fetched via {fetch['label']}("
            + (f'"{fetch["extra_key"]}"' if fetch.get("extra_key") else "...")
            + "), but no startActivity/IPC sink was reached within the configured trace depth."
        )

    observations = []
    exposure = item.get("external_exposure") or {}
    highlight_tier = None
    if exposure.get("externally_reachable"):
        if sinks and not exposure.get("initially_disabled"):
            highlight_tier = "red"
        else:
            highlight_tier = "amber"
    exposure_text = format_exposure_summary(exposure)
    if exposure_text:
        obs_entry = dict(label="External exposure:", value=exposure_text)
        if highlight_tier:
            obs_entry["highlight"] = highlight_tier
        observations.append(obs_entry)
    observations.append(
        dict(
            label="Fetched at:",
            value=f"{fetch['label']}() in {short_method(fetch['method_id'])} @ {hex(fetch['offset'])}"
            + (f' · key="{fetch["extra_key"]}"' if fetch.get("extra_key") else ""),
        )
    )
    if fetch.get("parse_uri_flags_decoded"):
        observations.append(dict(label="parseUri flags:", value=fetch["parse_uri_flags_decoded"]))
    if item["uri_input_sources"]:
        observations.append(
            dict(
                label="URI string source(s):",
                value="; ".join(sorted({describe_uri_source(s) for s in item["uri_input_sources"]})),
            )
        )
    if sinks:
        sink_desc = "; ".join(
            f"{s['name']}() in {short_method(s['method_id'])} @ {hex(s['offset'])}"
            for s in sinks[:4]
        )
        observations.append(dict(label="Dispatch sink(s):", value=sink_desc))
    if item["stored_fields"]:
        observations.append(dict(label="Stored in field(s):", value=", ".join(item["stored_fields"])))
    if item["sanitization_hints"]:
        guards = sorted({g["guard"] for g in item["sanitization_hints"]})
        observations.append(
            dict(
                label="Local guards (unverified):",
                value=", ".join(guards) + " — verify manually for bypasses",
            )
        )

    locations = [
        dict(
            label=f"Fetch: {fetch['label']}() in {short_method(fetch['method_id'])} @ {hex(fetch['offset'])}",
            method_id=fetch["method_id"],
            offset=fetch["offset"],
        )
    ]
    seen_locs = {(fetch["method_id"], fetch["offset"])}
    for src in item["uri_input_sources"]:
        key = (src["method_id"], src["offset"])
        if key not in seen_locs:
            seen_locs.add(key)
            locations.append(
                dict(
                    label=f"URI source: {describe_uri_source(src)} in {short_method(src['method_id'])} @ {hex(src['offset'])}",
                    method_id=src["method_id"],
                    offset=src["offset"],
                )
            )
    for sink in sinks:
        key = (sink["method_id"], sink["offset"])
        if key not in seen_locs:
            seen_locs.add(key)
            locations.append(
                dict(
                    label=f"Sink: {sink['name']}() in {short_method(sink['method_id'])} @ {hex(sink['offset'])}",
                    method_id=sink["method_id"],
                    offset=sink["offset"],
                )
            )
    for hop in item["trace_hops"]:
        m = hop.get("caller_method_id") or hop.get("reader_method_id")
        off = hop.get("call_site_offset", 0)
        if m and (m, off) not in seen_locs:
            seen_locs.add((m, off))
            locations.append(
                dict(
                    label=f"Trace hop ({hop['kind']}): {short_method(m)} @ {hex(off)}",
                    method_id=m,
                    offset=off,
                )
            )

    if exposure.get("entry_method"):
        em = exposure["entry_method"]
        if (em, 0) not in seen_locs and not any(m == em for m, _ in seen_locs):
            seen_locs.add((em, 0))
            locations.append(
                dict(
                    label=f"External entry: {short_method(em)}",
                    method_id=em,
                    offset=0,
                )
            )

    card = dict(
        title=title,
        explanation=explanation,
        observations=observations,
        locations=locations,
    )
    if highlight_tier:
        card["highlight"] = highlight_tier
        card["badge"] = exposure.get("badge") or "EXPORTED"
    return card


def main():
    request = json.loads(sys.stdin.buffer.readline(65537))
    try:
        if request.get("protocol") != 2 or request.get("method") != "project.analyze":
            raise ValueError("Requires RDX project plugin protocol 2")
        result = track_redirections(Host(request), request.get("arguments", {}), request["project"])
        response = dict(protocol=2, id=request["id"], result=result)
    except Exception as error:
        response = dict(protocol=2, id=request.get("id"), error=str(error))
    print(json.dumps(response), flush=True)


if __name__ == "__main__":
    main()
