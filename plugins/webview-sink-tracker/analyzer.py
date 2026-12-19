"""Track Android input sources flowing into WebView sinks over RDX's loaded DEX project.
Python 3.9+ standard library only.
"""
from collections import deque
from dataclasses import dataclass
import hashlib
import json
import re
import sys

SINKS = [
    dict(
        signature="android.webkit.WebView.loadUrl(Ljava/lang/String;)V",
        name="loadUrl",
        category="load_url",
        args=[(1, "url")],
    ),
    dict(
        signature="android.webkit.WebView.loadUrl(Ljava/lang/String;Ljava/util/Map;)V",
        name="loadUrl",
        category="load_url",
        args=[(1, "url"), (2, "headers")],
    ),
    dict(
        signature="android.webkit.WebView.postUrl(Ljava/lang/String;[B)V",
        name="postUrl",
        category="post_url",
        args=[(1, "url"), (2, "post_data")],
    ),
    dict(
        signature="android.webkit.WebView.loadData(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
        name="loadData",
        category="load_data",
        args=[(1, "html_data")],
    ),
    dict(
        signature="android.webkit.WebView.loadDataWithBaseURL(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
        name="loadDataWithBaseURL",
        category="load_data",
        args=[(1, "base_url"), (2, "html_data"), (5, "history_url")],
    ),
    dict(
        signature="android.webkit.WebView.evaluateJavascript(Ljava/lang/String;Landroid/webkit/ValueCallback;)V",
        name="evaluateJavascript",
        category="evaluate_javascript",
        args=[(1, "javascript")],
    ),
    dict(
        signature="android.webkit.WebView.postWebMessage(Landroid/webkit/WebMessage;Landroid/net/Uri;)V",
        name="postWebMessage",
        category="post_web_message",
        args=[(1, "web_message"), (2, "target_origin")],
    ),
]

JS_INTERFACE_SINK = dict(
    signature="android.webkit.WebView.addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V",
    name="addJavascriptInterface",
    category="js_interface",
    args=[(1, "bridge_object"), (2, "interface_name")],
)

LIMITATIONS = [
    "May-taint analysis tracks register, string-builder, URI-builder, map, array and intra-method field flows; cross-method field writes (other than callback constructor captures), reflection, native code and dynamic invocation are not resolved.",
    "Caller tracing follows declared call-graph edges and callback-class allocations (anonymous, Lambda-named, Kotlin Function*/SuspendFunction/Continuation, and FlowCollector classes) up to caller_depth hops; framework lifecycle delivery and Compose/Navigation routes are not inferred.",
    "Helper return tracing inspects at most one hop into non-framework methods returning a sink argument.",
    "Validation hints note local host/scheme/string checks on tainted values for analyst review; they do not prove that a check is sufficient or bypass-free.",
    "Only the listed android.webkit.WebView sink signatures and their indexed inherited aliases are queried; custom WebView subclasses overriding or wrapping other methods may require separate inspection.",
]

CALLBACK_BASES = {
    "kotlin.jvm.internal.Lambda",
    "kotlin.coroutines.jvm.internal.SuspendLambda",
    "kotlin.coroutines.jvm.internal.RestrictedSuspendLambda",
    "kotlin.coroutines.jvm.internal.ContinuationImpl",
    "kotlin.coroutines.jvm.internal.BaseContinuationImpl",
}

COMPONENT_BASES = {
    "android.app.Activity",
    "android.app.Service",
    "android.content.BroadcastReceiver",
    "android.content.ContentProvider",
}


def callback_interface_marker(iface_name):
    if iface_name == "kotlinx.coroutines.flow.FlowCollector":
        return "kotlin_flow_collector"
    if iface_name == "kotlin.jvm.internal.FunctionBase":
        return "kotlin_function_interface"
    if iface_name.startswith("kotlin.jvm.functions.Function"):
        suffix = iface_name[len("kotlin.jvm.functions.Function") :]
        if suffix == "N" or suffix.isdigit():
            return "kotlin_function_interface"
    if iface_name in (
        "kotlin.coroutines.jvm.internal.SuspendFunction",
        "kotlin.coroutines.Continuation",
    ):
        return "kotlin_continuation_interface"
    return None

# Source rules: (substring_match_in_target, source_category, label, key_arg_index_or_None)
SOURCE_RULES = [
    # Intent extras
    ("android.content.Intent.getStringExtra(", "intent_extra", "Intent extra", 1),
    ("android.content.Intent.getCharSequenceExtra(", "intent_extra", "Intent extra", 1),
    ("android.content.Intent.getByteArrayExtra(", "intent_extra", "Intent extra", 1),
    ("android.content.Intent.getParcelableExtra(", "intent_extra", "Intent extra", 1),
    ("android.content.Intent.getSerializableExtra(", "intent_extra", "Intent extra", 1),
    ("android.content.Intent.getStringArrayExtra(", "intent_extra", "Intent extra", 1),
    ("android.content.Intent.getStringArrayListExtra(", "intent_extra", "Intent extra", 1),
    ("android.content.Intent.getExtras(", "intent_extra", "Intent extras Bundle", None),
    # Bundle / BaseBundle / SavedStateHandle
    ("android.os.Bundle.getString(", "bundle_extra", "Bundle extra", 1),
    ("android.os.Bundle.getCharSequence(", "bundle_extra", "Bundle extra", 1),
    ("android.os.Bundle.getByteArray(", "bundle_extra", "Bundle extra", 1),
    ("android.os.Bundle.getParcelable(", "bundle_extra", "Bundle extra", 1),
    ("android.os.Bundle.getStringArray(", "bundle_extra", "Bundle extra", 1),
    ("android.os.Bundle.getStringArrayList(", "bundle_extra", "Bundle extra", 1),
    ("android.os.Bundle.get(", "bundle_extra", "Bundle extra", 1),
    ("android.os.BaseBundle.getString(", "bundle_extra", "Bundle extra", 1),
    ("android.os.BaseBundle.get(", "bundle_extra", "Bundle extra", 1),
    ("androidx.lifecycle.SavedStateHandle.get(", "bundle_extra", "SavedStateHandle", 1),
    # Intent data / deep link URI
    ("android.content.Intent.getDataString(", "intent_uri", "Intent data URI", None),
    ("android.content.Intent.getData(", "intent_uri", "Intent data URI", None),
    (".getIntent()Landroid/content/Intent;", "intent_object", "Activity Intent", None),
    # URI query parameters & components
    ("android.net.Uri.getQueryParameter(", "uri_query_param", "URI query parameter", 1),
    ("android.net.Uri.getQueryParameters(", "uri_query_param", "URI query parameter", 1),
    ("android.net.Uri.getQuery(", "uri_query_param", "URI query string", None),
    ("android.net.Uri.getEncodedQuery(", "uri_query_param", "URI query string", None),
    ("android.net.Uri.getFragment(", "uri_component", "URI fragment", None),
    ("android.net.Uri.getEncodedFragment(", "uri_component", "URI fragment", None),
    ("android.net.Uri.getPath(", "uri_component", "URI path", None),
    ("android.net.Uri.getEncodedPath(", "uri_component", "URI path", None),
    ("android.net.Uri.getLastPathSegment(", "uri_component", "URI path segment", None),
    ("android.net.Uri.getPathSegments(", "uri_component", "URI path segments", None),
    ("android.net.Uri.getSchemeSpecificPart(", "uri_component", "URI scheme-specific part", None),
    # Fragment arguments
    ("android.app.Fragment.getArguments(", "fragment_args", "Fragment arguments", None),
    ("androidx.fragment.app.Fragment.getArguments(", "fragment_args", "Fragment arguments", None),
    # WebMessage / WebResourceRequest
    ("android.webkit.WebMessage.getData(", "web_message", "WebMessage data", None),
    ("androidx.webkit.WebMessageCompat.getData(", "web_message", "WebMessage data", None),
    ("android.webkit.WebResourceRequest.getUrl(", "web_request", "WebResourceRequest URL", None),
    # Clipboard / Cursor / SharedPreferences
    ("android.content.ClipboardManager.getPrimaryClip(", "clipboard", "Clipboard data", None),
    ("android.content.ClipData$Item.getText(", "clipboard", "Clipboard text", None),
    ("android.content.ClipData$Item.coerceToText(", "clipboard", "Clipboard text", None),
    ("android.database.Cursor.getString(", "content_cursor", "Cursor column value", None),
    ("android.content.SharedPreferences.getString(", "shared_prefs", "SharedPreferences value", 1),
]

VALIDATION_METHODS = (
    "android.net.Uri.getHost(",
    "android.net.Uri.getScheme(",
    "android.net.Uri.getAuthority(",
    "java.lang.String.startsWith(",
    "java.lang.String.endsWith(",
    "java.lang.String.equals(",
    "java.lang.String.equalsIgnoreCase(",
    "java.lang.String.matches(",
    "java.lang.String.contains(",
    "java.util.regex.Pattern.matcher(",
    "android.webkit.URLUtil.isHttpsUrl(",
    "android.webkit.URLUtil.isHttpUrl(",
    "android.webkit.URLUtil.isValidUrl(",
    "kotlin.text.StringsKt.startsWith",
)

MUTATING_RECEIVER_METHODS = (
    "java.lang.StringBuilder.append(",
    "java.lang.StringBuilder.<init>(",
    "java.lang.StringBuffer.append(",
    "java.lang.StringBuffer.<init>(",
    "android.net.Uri$Builder.appendQueryParameter(",
    "android.net.Uri$Builder.appendPath(",
    "android.net.Uri$Builder.appendEncodedPath(",
    "android.net.Uri$Builder.encodedQuery(",
    "android.net.Uri$Builder.query(",
    "android.net.Uri$Builder.fragment(",
    "android.net.Uri$Builder.encodedFragment(",
    "android.net.Uri$Builder.scheme(",
    "android.net.Uri$Builder.authority(",
    "android.net.Uri$Builder.encodedAuthority(",
    "android.net.Uri$Builder.path(",
    "java.util.Map.put(",
    "java.util.HashMap.put(",
    "java.util.LinkedHashMap.put(",
    "java.util.TreeMap.put(",
    "android.util.ArrayMap.put(",
    "androidx.collection.ArrayMap.put(",
    "android.os.Bundle.putString(",
    "android.os.BaseBundle.putString(",
    "org.json.JSONObject.put(",
    "org.json.JSONObject.<init>(",
    "android.webkit.WebMessage.<init>(",
    "androidx.webkit.WebMessageCompat.<init>(",
    "java.lang.String.<init>(",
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

MAX_SOURCES_PER_REG = 12
MAX_LITERALS_PER_REG = 8
MAX_CALLS_PER_REG = 6
MAX_PARAMS_PER_REG = 8
MAX_FIELDS_PER_REG = 8
MAX_TYPES_PER_REG = 4
MAX_LITERAL_LEN = 160


@dataclass(frozen=True)
class ValueState:
    sources: frozenset = frozenset()
    params: frozenset = frozenset()
    fields: frozenset = frozenset()
    literals: frozenset = frozenset()
    calls: frozenset = frozenset()
    types: frozenset = frozenset()
    dynamic: bool = False

    def is_empty(self):
        return (
            not self.sources
            and not self.params
            and not self.fields
            and not self.literals
            and not self.calls
            and not self.types
            and not self.dynamic
        )


EMPTY = ValueState()


def _cap(items, limit):
    if len(items) <= limit:
        return frozenset(items)
    return frozenset(sorted(items)[:limit])


def join_values(a, b):
    if a is EMPTY or a is None:
        return b if b is not None else EMPTY
    if b is EMPTY or b is None:
        return a
    if a == b:
        return a
    return ValueState(
        sources=_cap(a.sources | b.sources, MAX_SOURCES_PER_REG),
        params=_cap(a.params | b.params, MAX_PARAMS_PER_REG),
        fields=_cap(a.fields | b.fields, MAX_FIELDS_PER_REG),
        literals=_cap(a.literals | b.literals, MAX_LITERALS_PER_REG),
        calls=_cap(a.calls | b.calls, MAX_CALLS_PER_REG),
        types=_cap(a.types | b.types, MAX_TYPES_PER_REG),
        dynamic=a.dynamic or b.dynamic,
    )


def merge_states(old, new):
    if old is None:
        return dict(new)
    merged = dict(old)
    for reg, val in new.items():
        if reg in merged:
            merged[reg] = join_values(merged[reg], val)
        else:
            merged[reg] = val
    return merged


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
                f"Plugin query budget reached ({self.budget}); narrow package_prefix, max_sites, or caller_depth"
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


class BudgetExceeded(ValueError):
    pass


def owner(method):
    return method.split("(", 1)[0].rsplit(".", 1)[0]


def short_method(method):
    head = method.split("(", 1)[0]
    parts = head.rsplit(".", 2)
    return ".".join(parts[-2:]) + "()"


def parameters(method):
    if "(" not in method or ")" not in method:
        return []
    signature = method.split("(", 1)[1].split(")", 1)[0]
    return re.findall(r"\[*L[^;]+;|\[*[ZBCSIJFD]", signature)


def return_type(method):
    if ")" not in method:
        return "V"
    return method.split(")", 1)[1]


def param_register_offset(method, param_index, is_static):
    """Map 0-based logical parameter index to register slot index in an invoke argument list."""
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
    """Strip trailing ` // ...` comment while preserving `//` inside double-quoted strings."""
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
    """Extract (dest_reg, decoded_string) from `v0, "literal"`."""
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


def classify_source(target, arg_states, method, pc):
    for needle, category, label, key_arg in SOURCE_RULES:
        if needle in target:
            key = ""
            if key_arg is not None and key_arg < len(arg_states):
                lits = sorted(arg_states[key_arg].literals)
                if lits:
                    key = lits[0]
            return (category, label, short_method(target), key, method, pc)
    return None


def analyze_method_dex(method, text):
    """Bounded may-taint and provenance dataflow over RDX DEX disassembly."""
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
            initial[first] = ValueState(types=frozenset([owner(method)]))
            first += 1
        for index, ty in enumerate(parameters(method)):
            initial[first] = ValueState(params=frozenset([index]), dynamic=True)
            first += 2 if ty in ("J", "D") else 1

    by_pc = {pc: (opcode, operand) for pc, opcode, operand in instructions}
    normal = {}
    exceptional = {}
    status = "complete"
    if not header or not access or not instructions or len(instructions) > 4096 or int(header.group(1)) > 512:
        status = "unsupported_or_budget"
    has_switch = any("switch" in opcode for _, opcode, _ in instructions)
    if has_switch and status == "complete":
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

    # Track same-method field writes conservatively (field_id -> ValueState)
    field_writes = {}

    def transfer(pc, incoming):
        opcode, operand = by_pc[pc]
        state = dict(incoming)
        pending = state.pop(-1, None)

        if opcode.startswith("const-string"):
            reg, lit = parse_const_string(operand)
            if reg is not None:
                state[reg] = ValueState(literals=frozenset([lit]))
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

            # Check if this call is a recognized input source.
            src = classify_source(target, arg_states, method, pc)
            ret = return_type(target)

            # Collect union of argument taint for propagation.
            propagated = EMPTY
            for a_state in arg_states:
                propagated = join_values(propagated, a_state)

            # Handle mutating receiver methods (StringBuilder.append, Uri.Builder.*, Map.put, <init>, etc.)
            if not is_static_call and arg_regs and any(m in target for m in MUTATING_RECEIVER_METHODS):
                recv_reg = arg_regs[0]
                updated = propagated
                if src is not None:
                    updated = join_values(
                        updated,
                        ValueState(sources=frozenset([src]), dynamic=True),
                    )
                if not updated.is_empty():
                    state[recv_reg] = updated
                    if ret != "V":
                        state[-1] = updated
                return state

            if src is not None:
                # Preserve existing sources (e.g., Intent -> getData -> getQueryParameter) plus the new source.
                src_state = ValueState(
                    sources=_cap(propagated.sources | {src}, MAX_SOURCES_PER_REG),
                    params=propagated.params,
                    fields=propagated.fields,
                    literals=EMPTY.literals,
                    calls=propagated.calls,
                    dynamic=True,
                )
                if ret != "V":
                    state[-1] = src_state
            elif ret != "V":
                # Propagate taint/params/fields/literals across transforms & helpers.
                res = propagated
                # Record non-trivial call target for helper return tracing & evidence.
                if ret.startswith(("L", "[")) and not target.startswith(
                    ("java.lang.StringBuilder.", "java.lang.StringBuffer.", "java.lang.Object.toString(")
                ):
                    is_string_op = target.startswith(
                        (
                            "java.lang.String.",
                            "android.net.Uri.",
                            "android.net.Uri$Builder.",
                            "java.net.URL",
                            "kotlin.text.",
                            "kotlin.jvm.internal.Intrinsics.stringPlus(",
                        )
                    )
                    res = ValueState(
                        sources=res.sources,
                        params=res.params,
                        fields=res.fields,
                        literals=res.literals if is_string_op or not res.dynamic else EMPTY.literals,
                        calls=_cap(res.calls | {target}, MAX_CALLS_PER_REG),
                        types=res.types,
                        dynamic=True if not is_string_op or res.dynamic else res.dynamic,
                    )
                if not res.is_empty():
                    state[-1] = res
        elif opcode.startswith("move") and len(rr) >= 2:
            val = incoming.get(rr[1])
            state.pop(rr[0], None)
            if val is not None and not val.is_empty():
                state[rr[0]] = val
            if "wide" in opcode:
                state.pop(rr[0] + 1, None)
        elif opcode == "new-instance" and rr:
            cls = operand.split(",", 1)[1].strip() if "," in operand else ""
            state[rr[0]] = ValueState(types=frozenset([cls]) if cls else frozenset())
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
        elif opcode == "check-cast" and rr:
            cls = operand.split(",", 1)[1].strip() if "," in operand else ""
            prev = incoming.get(rr[0], EMPTY)
            if cls:
                state[rr[0]] = join_values(prev, ValueState(types=frozenset([cls])))
        elif rr and not opcode.startswith(
            ("if-", "goto", "return", "throw", "iput", "sput", "aput", "monitor", "filled-new-array", "fill-array-data", "packed-switch", "sparse-switch")
        ):
            state.pop(rr[0], None)
            if "wide" in opcode or (opcode.split("/")[0].endswith(("-long", "-double")) and not opcode.startswith("cmp")):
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
    validations = []
    return_state = EMPTY
    for pc, opcode, operand in instructions:
        st = states.get(pc, {})
        if opcode.startswith("invoke-"):
            arg_regs = regs(operand)
            target = operand.split("},", 1)[-1].strip()
            arg_vals = [st.get(r, EMPTY) for r in arg_regs]
            calls[pc] = dict(
                pc=pc,
                opcode=opcode,
                target=target,
                is_static="static" in opcode,
                registers=arg_regs,
                arg_states=arg_vals,
            )
            if any(v in target for v in VALIDATION_METHODS):
                if any(a.sources or a.params for a in arg_vals):
                    lits = sorted({lit for a in arg_vals for lit in a.literals})[:4]
                    validations.append(
                        dict(
                            method_id=method,
                            offset=pc,
                            check=short_method(target),
                            literals=lits,
                        )
                    )
        elif opcode == "return-object":
            rr = [int(x) for x in re.findall(r"\bv(\d+)\b", operand)]
            if rr:
                return_state = join_values(return_state, st.get(rr[0], EMPTY))

    return dict(
        method_id=method,
        status=status,
        is_static=is_static,
        calls=calls,
        validations=validations,
        return_state=return_state,
        instruction_count=len(instructions),
        transfer_steps=steps,
    )


def format_source_tuple(src):
    category, label, api, key, method_id, pc = src
    return dict(
        category=category,
        label=label,
        api=api,
        key=key or None,
        method_id=method_id,
        offset=pc,
    )


def describe_source(src_dict):
    base = f"{src_dict['label']} ({src_dict['api']})"
    if src_dict.get("key"):
        base += f' key="{src_dict["key"]}"'
    return base


def has_javascript_scheme(literals):
    return any("javascript:" in lit.lower() for lit in literals)


def is_app_helper(target_method):
    return "(" in target_method and not target_method.startswith(FRAMEWORK_PREFIXES)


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


def track_sinks(host, arguments, project):
    allowed = {
        "max_sites",
        "caller_depth",
        "package_prefix",
        "only_tainted",
        "include_js_interfaces",
    }
    if set(arguments) - allowed:
        raise ValueError(
            "Accepted arguments: max_sites, caller_depth, package_prefix, only_tainted, include_js_interfaces"
        )
    max_sites = arguments.get("max_sites", 100)
    if type(max_sites) is not int or not 1 <= max_sites <= 200:
        raise ValueError("max_sites must be an integer in 1..200")
    caller_depth = arguments.get("caller_depth", 2)
    if type(caller_depth) is not int or not 0 <= caller_depth <= 4:
        raise ValueError("caller_depth must be an integer in 0..4")
    prefix = arguments.get("package_prefix", "")
    if not isinstance(prefix, str):
        raise ValueError("package_prefix must be a string")
    prefix = prefix.rstrip(".")
    only_tainted = arguments.get("only_tainted", False)
    if not isinstance(only_tainted, bool):
        raise ValueError("only_tainted must be a boolean")
    include_js_interfaces = arguments.get("include_js_interfaces", True)
    if not isinstance(include_js_interfaces, bool):
        raise ValueError("include_js_interfaces must be a boolean")

    active_sinks = list(SINKS) + ([JS_INTERFACE_SINK] if include_js_interfaces else [])
    sink_by_sig = {s["signature"]: s for s in active_sinks}

    raw_sites = []
    queries = []
    diagnostics = []

    for sink in active_sinks:
        target = sink["signature"]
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
                raw_sites.append((sink, row))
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

    method_cache = {}
    caller_cache = {}
    hierarchy_cache = {}
    callback_cache = {}
    instantiation_cache = {}
    type_ref_cache = {}
    impl_cache = {}

    exported_map, nav_deeplinks = load_external_entrypoints(host, diagnostics)
    exposure_reserve = min(90, host.budget // 5) if (exported_map or nav_deeplinks) else 0
    trace_budget_paused = False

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
            elif m == primary_method or role == "source":
                hit = record_or_return(build_result(info, "exported_component", "EXPORTED", entry_method=m))
            else:
                hit = record_or_return(build_result(info, "reachable_from_exported", "EXTERNALLY REACHABLE", entry_method=m))
            if hit is not None:
                return hit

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

                if cur_owner and not cur_owner.startswith(FRAMEWORK_PREFIXES) and cur_owner not in expanded_classes:
                    is_cb = bool(is_callback_class(cur_owner))
                    if is_cb or (not has_external_caller and bfs_expand_checks < 4):
                        expanded_classes.add(cur_owner)
                        if not is_cb:
                            bfs_expand_checks += 1
                        allocs = get_instantiations(cur_owner)
                        ext_allocs = [a for a in allocs if owner(a.get("method_id", "")) != cur_owner]
                        chosen_allocs = ext_allocs if ext_allocs else (allocs if is_cb else [])
                        for a in chosen_allocs:
                            if a.get("method_id"):
                                next_edges.append((a["method_id"], cur_via_launch))
                        if not is_cb and not has_external_caller:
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

    def get_hierarchy(class_name):
        if class_name in hierarchy_cache:
            return hierarchy_cache[class_name]
        if host.remaining() <= 0:
            host.budget_exhausted = True
            return None
        try:
            res = host.query("get_class_hierarchy", {"class_id": class_name})
        except BudgetExceeded as err:
            diagnostics.append(dict(tool="get_class_hierarchy", class_id=class_name, error=str(err)))
            return None
        except ValueError:
            hierarchy_cache[class_name] = {}
            return {}
        hierarchy_cache[class_name] = res
        return res

    def is_callback_class(class_name):
        if class_name in callback_cache:
            return callback_cache[class_name]
        simple = class_name.rsplit(".", 1)[-1]
        if "$" in simple:
            tail = simple.rsplit("$", 1)[1]
            if tail.isdigit():
                callback_cache[class_name] = "anonymous_class"
                return "anonymous_class"
        if "Lambda" in simple:
            callback_cache[class_name] = "lambda_named_class"
            return "lambda_named_class"
        current = class_name
        seen = {class_name}
        marker = None
        for _ in range(6):
            if current in COMPONENT_BASES:
                callback_cache[class_name] = None
                return None
            hier = get_hierarchy(current)
            if not hier:
                break
            if marker is None:
                for iface in hier.get("interfaces") or []:
                    m = callback_interface_marker(iface.get("class_id", ""))
                    if m:
                        marker = m
                        break
            parent = (hier.get("superclass") or {}).get("class_id")
            if not parent or parent == "java.lang.Object":
                break
            if parent in COMPONENT_BASES:
                callback_cache[class_name] = None
                return None
            if marker is None and parent in CALLBACK_BASES:
                marker = "kotlin_lambda_base"
            if parent in seen:
                break
            seen.add(parent)
            current = parent
        callback_cache[class_name] = marker
        return marker

    def get_instantiations(class_name):
        if class_name in instantiation_cache:
            return instantiation_cache[class_name]
        if host.remaining() <= 0:
            host.budget_exhausted = True
            return []
        try:
            res = host.query("find_instantiations", {"class_id": class_name, "limit": 10})
        except BudgetExceeded as err:
            diagnostics.append(dict(tool="find_instantiations", class_id=class_name, error=str(err)))
            return []
        except ValueError as err:
            diagnostics.append(dict(tool="find_instantiations", class_id=class_name, error=str(err)))
            instantiation_cache[class_name] = []
            return []
        items_list = res.get("items", [])
        if res.get("next_offset") is not None:
            diagnostics.append(
                dict(
                    class_id=class_name,
                    error="Callback instantiations limited to 10 sites for this class",
                )
            )
        instantiation_cache[class_name] = items_list
        return items_list

    def trace_callback_creators(
        method_id,
        depth_left,
        visited_classes,
        hops,
        out_sources,
        out_fields,
        out_literals,
        out_validations,
        wants_ctor_taint,
    ):
        nonlocal trace_budget_paused
        if depth_left <= 0 or host.remaining() <= 0:
            return
        if host.remaining() <= exposure_reserve:
            trace_budget_paused = True
            return
        cls = owner(method_id)
        if not cls or cls in visited_classes:
            return
        marker = is_callback_class(cls)
        if not marker:
            return
        visited_classes.add(cls)
        allocs = get_instantiations(cls)
        external = [a for a in allocs if owner(a.get("method_id", "")) != cls]
        chosen = external if external else allocs
        init_prefix = cls + ".<init>("
        for alloc in chosen:
            creator_id = alloc.get("method_id")
            alloc_pc = alloc.get("call_site_offset", alloc.get("allocation_offset", 0))
            if not creator_id:
                continue
            hop = dict(
                caller_method_id=creator_id,
                call_site_offset=alloc_pc,
                callee_method_id=method_id,
                kind="callback_creator",
                callback_marker=marker,
            )
            if hop not in hops:
                hops.append(hop)
            if wants_ctor_taint:
                creator_analysis = get_analysis(creator_id)
                if creator_analysis:
                    for v in creator_analysis["validations"]:
                        if v not in out_validations:
                            out_validations.append(v)
                    for call in creator_analysis["calls"].values():
                        if call["target"].startswith(init_prefix):
                            for arg_val in call["arg_states"][1:]:
                                for s in arg_val.sources:
                                    out_sources.add(s)
                                for f in arg_val.fields:
                                    out_fields.add(f)
                                for lit in arg_val.literals:
                                    out_literals.add(lit)
                                for p_idx in sorted(arg_val.params):
                                    trace_param_in_callers(
                                        creator_id,
                                        p_idx,
                                        depth_left - 1,
                                        set(),
                                        hops,
                                        out_sources,
                                        out_fields,
                                        out_literals,
                                        out_validations,
                                    )
            trace_callback_creators(
                creator_id,
                depth_left - 1,
                visited_classes,
                hops,
                out_sources,
                out_fields,
                out_literals,
                out_validations,
                wants_ctor_taint,
            )

    def get_analysis(method_id):
        if method_id in method_cache:
            return method_cache[method_id]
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
            method_cache[method_id] = None
            return None
        if response.get("next_offset") is not None:
            diagnostics.append(
                dict(method_id=method_id, error="DEX body exceeds 128000 character analysis budget")
            )
            method_cache[method_id] = None
            return None
        analysis = analyze_method_dex(method_id, response.get("text", ""))
        method_cache[method_id] = analysis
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
                dict(
                    method_id=method_id,
                    error="Caller trace limited to 15 call sites for this method",
                )
            )
        caller_cache[method_id] = rows
        return rows

    def trace_param_in_callers(callee_method, param_index, depth_left, visited, hops, out_sources, out_fields, out_literals, out_validations):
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
            caller_analysis = get_analysis(caller_id)
            if not caller_analysis:
                continue
            call = caller_analysis["calls"].get(call_pc)
            if not call:
                continue
            slot = param_register_offset(callee_method, param_index, call["is_static"])
            if slot is None or slot >= len(call["arg_states"]):
                continue
            arg_val = call["arg_states"][slot]
            if arg_val.is_empty():
                continue
            hops.append(
                dict(
                    caller_method_id=caller_id,
                    call_site_offset=call_pc,
                    callee_method_id=callee_method,
                    parameter_index=param_index,
                )
            )
            for s in arg_val.sources:
                out_sources.add(s)
            for f in arg_val.fields:
                out_fields.add(f)
            for lit in arg_val.literals:
                out_literals.add(lit)
            for v in caller_analysis["validations"]:
                if v not in out_validations:
                    out_validations.append(v)
            # Also trace 1-hop app helper returns passed as this caller argument.
            for helper_target in sorted(arg_val.calls):
                if is_app_helper(helper_target) and helper_target != caller_id:
                    trace_helper_return(
                        helper_target, out_sources, out_fields, out_literals, out_validations, hops, caller_id, call_pc
                    )
            for caller_param in sorted(arg_val.params):
                trace_param_in_callers(
                    caller_id,
                    caller_param,
                    depth_left - 1,
                    visited,
                    hops,
                    out_sources,
                    out_fields,
                    out_literals,
                    out_validations,
                )

    def trace_helper_return(helper_method, out_sources, out_fields, out_literals, out_validations, hops, caller_id, call_pc):
        nonlocal trace_budget_paused
        if host.remaining() <= 0:
            return
        if host.remaining() <= exposure_reserve:
            trace_budget_paused = True
            return
        helper = get_analysis(helper_method)
        if not helper:
            return
        ret_val = helper["return_state"]
        if ret_val.is_empty():
            return
        if ret_val.sources or ret_val.fields or ret_val.literals:
            hops.append(
                dict(
                    caller_method_id=caller_id,
                    call_site_offset=call_pc,
                    helper_method_id=helper_method,
                    kind="helper_return",
                )
            )
        for s in ret_val.sources:
            out_sources.add(s)
        for f in ret_val.fields:
            out_fields.add(f)
        for lit in ret_val.literals:
            out_literals.add(lit)
        for v in helper["validations"]:
            if v not in out_validations:
                out_validations.append(v)

    pending_items = []
    seen_site_keys = set()

    for sink_def, site in raw_sites:
        method_id = site["caller_method_id"]
        pc = site["call_site_offset"]
        callee_id = site.get("callee_method_id", sink_def["signature"])
        site_key = (method_id, pc, callee_id)
        if site_key in seen_site_keys:
            continue
        seen_site_keys.add(site_key)

        if method_id not in method_cache and host.remaining() <= exposure_reserve // 2:
            trace_budget_paused = True
            analysis = None
        else:
            analysis = get_analysis(method_id)
        call = analysis["calls"].get(pc) if analysis else None
        arg_states = call["arg_states"] if call else []

        arg_reports = []
        all_sources = set()
        all_fields = set()
        all_literals = set()
        all_params = set()
        all_types = set()
        all_hops = []
        all_validations = list(analysis["validations"]) if analysis else []
        any_dynamic = False

        for arg_idx, arg_name in sink_def["args"]:
            val = arg_states[arg_idx] if arg_idx < len(arg_states) else EMPTY
            arg_sources = set(val.sources)
            arg_fields = set(val.fields)
            arg_literals = set(val.literals)
            arg_hops = []
            visited = set()

            for helper_target in sorted(val.calls):
                if is_app_helper(helper_target) and helper_target != method_id:
                    trace_helper_return(
                        helper_target,
                        arg_sources,
                        arg_fields,
                        arg_literals,
                        all_validations,
                        arg_hops,
                        method_id,
                        pc,
                    )

            for p_idx in sorted(val.params):
                all_params.add(p_idx)
                trace_param_in_callers(
                    method_id,
                    p_idx,
                    caller_depth,
                    visited,
                    arg_hops,
                    arg_sources,
                    arg_fields,
                    arg_literals,
                    all_validations,
                )

            # If this sink lives inside a callback/FlowCollector/lambda class, trace its
            # allocating creators (and constructor-captured arguments when needed).
            if caller_depth > 0:
                wants_ctor_taint = bool(arg_fields) or (not arg_sources and (val.dynamic or not arg_literals))
                trace_callback_creators(
                    method_id,
                    caller_depth,
                    set(),
                    arg_hops,
                    arg_sources,
                    arg_fields,
                    arg_literals,
                    all_validations,
                    wants_ctor_taint,
                )

            all_sources |= arg_sources
            all_fields |= arg_fields
            all_literals |= arg_literals
            all_types |= set(val.types)
            all_hops.extend(arg_hops)
            if val.dynamic or arg_sources or arg_fields or val.params:
                any_dynamic = True

            arg_reports.append(
                dict(
                    name=arg_name,
                    register=(call["registers"][arg_idx] if call and arg_idx < len(call["registers"]) else None),
                    sources=[format_source_tuple(s) for s in sorted(arg_sources)],
                    parameters=sorted(val.params),
                    fields=sorted(arg_fields),
                    literals=sorted(arg_literals)[:MAX_LITERALS_PER_REG],
                    types=sorted(val.types),
                    dynamic=bool(val.dynamic or arg_sources or arg_fields or val.params),
                )
            )

        formatted_sources = [format_source_tuple(s) for s in sorted(all_sources)]
        js_scheme = sink_def["category"] == "load_url" and has_javascript_scheme(all_literals)

        if sink_def["category"] == "js_interface":
            classification = "js_interface"
        elif formatted_sources:
            classification = "tainted_source"
        elif any_dynamic or not all_literals:
            classification = "dynamic_unresolved"
        else:
            classification = "constant"

        if only_tainted and classification != "tainted_source":
            continue

        gid = hashlib.sha256(
            f"{project['apk_sha256']}|{method_id}|{pc}|{callee_id}".encode()
        ).hexdigest()[:20]

        candidate_methods = []
        for src in formatted_sources:
            if src.get("method_id"):
                candidate_methods.append(("source", src["method_id"]))
        for h in all_hops:
            hm = h.get("helper_method_id") or h.get("caller_method_id")
            if hm:
                candidate_methods.append(("hop", hm))
        candidate_methods.append(("sink", method_id))
        bfs_seeds = (
            [src["method_id"] for src in formatted_sources if src.get("method_id")]
            + [h["caller_method_id"] for h in all_hops if h.get("caller_method_id")]
            + [method_id]
        )

        item = dict(
            group_id=gid,
            label=f"{sink_def['name']} · {short_method(method_id)} @ {hex(pc)}",
            method_id=method_id,
            external_exposure=None,
            sink=dict(
                name=sink_def["name"],
                category=sink_def["category"],
                signature=sink_def["signature"],
                callee_method_id=callee_id,
                raw_callee_method_id=site.get("raw_callee_method_id"),
                offset=pc,
                dex_entry=site.get("dex_entry"),
            ),
            flow_classification=classification,
            javascript_scheme=js_scheme,
            sources=formatted_sources,
            arguments=arg_reports,
            trace_hops=all_hops[:25],
            trace_hops_truncated=len(all_hops) > 25,
            fields=sorted(all_fields)[:12],
            string_literals=sorted(all_literals)[:12],
            bridge_types=sorted(all_types)[:4] if sink_def["category"] == "js_interface" else [],
            validation_hints=all_validations[:10],
            method_analysis_status=analysis["status"] if analysis else "unavailable",
        )
        pending_items.append((item, candidate_methods, bfs_seeds))

    if trace_budget_paused:
        diagnostics.append(
            dict(
                tool="budget_reserve",
                error=f"Deep caller tracing paused with {exposure_reserve} queries reserved for external exposure resolution",
            )
        )

    priority = {
        "tainted_source": 0,
        "js_interface": 1,
        "dynamic_unresolved": 2,
        "constant": 3,
    }
    pending_items.sort(
        key=lambda entry: (
            priority.get(entry[0]["flow_classification"], 9),
            entry[0]["method_id"],
            entry[0]["sink"]["offset"],
        )
    )

    items = []
    exposure_hops = max(3, caller_depth + 1)
    for item, candidate_methods, bfs_seeds in pending_items:
        item_hops = (
            0
            if item["flow_classification"] == "constant" and host.remaining() <= 20
            else exposure_hops
        )
        item["external_exposure"] = resolve_external_exposure(
            item["method_id"],
            candidate_methods,
            bfs_seeds,
            item_hops,
        )
        item["human"] = build_human_card(item)
        item["description"] = item["human"]["explanation"]
        items.append(item)

    highlight_rank = {"red": 0, "amber": 1}
    items.sort(
        key=lambda x: (
            highlight_rank.get(x["human"].get("highlight"), 2),
            priority.get(x["flow_classification"], 9),
            0 if x["javascript_scheme"] or x["sink"]["category"] == "evaluate_javascript" else 1,
            x["method_id"],
            x["sink"]["offset"],
        )
    )

    tainted_count = sum(1 for i in items if i["flow_classification"] == "tainted_source")
    dynamic_count = sum(1 for i in items if i["flow_classification"] == "dynamic_unresolved")
    js_bridge_count = sum(1 for i in items if i["flow_classification"] == "js_interface")
    const_count = sum(1 for i in items if i["flow_classification"] == "constant")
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
        "Finished scanning all supported WebView sinks in this scope."
        if complete
        else "Some sink sites, callers, or methods hit analysis limits. Open Scan details for coverage and diagnostics."
    )
    amber_part = (
        f" ({highlighted_red} red, {highlighted_amber} amber)"
        if highlighted_amber
        else ""
    )
    summary = (
        f"Inspected {len(raw_sites)} WebView sink site(s): "
        f"{tainted_count} traced to external input, "
        f"{js_bridge_count} JavaScript bridge(s), "
        f"{highlighted_exposed} in exported/externally reachable component(s){amber_part}, "
        f"{dynamic_count} dynamic/unresolved, "
        f"{const_count} constant."
    )

    return dict(
        title="WebView sink tracker",
        summary=summary,
        human_note="Tainted flows and JS bridges in enabled exported or externally reachable components are highlighted in red and ranked first; externally reachable dynamic sinks and initially-disabled exported components are highlighted in amber. Presence of a validation hint does not prove input sanitization is safe; inspect each location directly.",
        scan_note=scan_note,
        items=items,
        coverage=dict(
            status="complete_supported_sinks" if complete else "partial",
            sink_scan_complete=complete,
            max_sites=max_sites,
            caller_depth=caller_depth,
            package_prefix=prefix,
            only_tainted=only_tainted,
            include_js_interfaces=include_js_interfaces,
            exported_components_indexed=len(exported_map),
            nav_deeplinks_indexed=len(nav_deeplinks),
            externally_reachable_findings=highlighted_exposed,
            externally_reachable_red=highlighted_red,
            externally_reachable_amber=highlighted_amber,
            host_queries_used=host.serial,
            host_query_budget=host.budget,
            budget_exhausted=host.budget_exhausted,
            queried_sinks=[s["signature"] for s in active_sinks],
            queries=queries,
            diagnostics=diagnostics[:50],
            diagnostics_truncated=len(diagnostics) > 50,
            limitations=LIMITATIONS,
        ),
    )


def build_human_card(item):
    sink = item["sink"]
    method_id = item["method_id"]
    classification = item["flow_classification"]
    sources = item["sources"]
    js_scheme = item["javascript_scheme"]

    sink_title = f"{sink['name']}() in {short_method(method_id)}"
    if js_scheme:
        sink_title = f"javascript: {sink_title}"

    if classification == "tainted_source":
        src_labels = sorted({describe_source(s) for s in sources})
        prefix = "[TAINTED · JS] " if (js_scheme or sink["category"] == "evaluate_javascript") else "[TAINTED] "
        title = prefix + sink_title
        explanation = (
            f"Input from {', '.join(src_labels[:3])} flows into WebView.{sink['name']}()."
            + (" Constructed with a javascript: URL prefix." if js_scheme else "")
        )
    elif classification == "js_interface":
        iface_names = next(
            (a["literals"] for a in item["arguments"] if a["name"] == "interface_name"),
            [],
        )
        bridges = [t.rsplit(".", 1)[-1] for t in item.get("bridge_types", [])]
        title = f"[JS BRIDGE] {sink_title}"
        explanation = (
            f"Exposes Java object ({', '.join(bridges) or 'unknown class'}) to JavaScript"
            + (f' as window.{iface_names[0]}.' if iface_names else ".")
        )
    elif classification == "dynamic_unresolved":
        title = f"[DYNAMIC] {sink_title}"
        explanation = (
            f"WebView.{sink['name']}() receives a non-constant argument whose origin was not connected to a known input source within the configured trace depth."
        )
    else:
        title = f"[CONSTANT] {sink_title}"
        explanation = f"WebView.{sink['name']}() receives only hardcoded string literal(s) in the inspected method."

    observations = []
    exposure = item.get("external_exposure") or {}
    highlight_tier = None
    if exposure.get("externally_reachable"):
        if classification in ("tainted_source", "js_interface"):
            highlight_tier = "amber" if exposure.get("initially_disabled") else "red"
        elif classification == "dynamic_unresolved":
            highlight_tier = "amber"
    exposure_text = format_exposure_summary(exposure)
    if exposure_text:
        obs_entry = dict(label="External exposure:", value=exposure_text)
        if highlight_tier:
            obs_entry["highlight"] = highlight_tier
        observations.append(obs_entry)
    observations.append(
        dict(label="Sink:", value=f"WebView.{sink['name']}() at offset {hex(sink['offset'])}"),
    )
    if sources:
        observations.append(
            dict(
                label="Input source(s):",
                value="; ".join(sorted({describe_source(s) for s in sources})),
            )
        )
    if item["fields"]:
        short_fields = [f.split(":", 1)[0] for f in item["fields"][:4]]
        observations.append(dict(label="Field(s):", value=", ".join(short_fields)))
    if item["string_literals"]:
        preview = ", ".join(f'"{lit}"' for lit in item["string_literals"][:4])
        observations.append(dict(label="String literal(s):", value=preview))
    if item["trace_hops"]:
        hops_summary = " → ".join(
            short_method(h.get("helper_method_id") or h["caller_method_id"])
            for h in item["trace_hops"][:4]
        )
        observations.append(
            dict(label="Trace chain:", value=f"{hops_summary} → {short_method(method_id)}")
        )
    if item["validation_hints"]:
        checks = sorted({v["check"] for v in item["validation_hints"]})
        observations.append(
            dict(
                label="Local checks (unverified):",
                value=", ".join(checks) + " — verify manually for bypasses",
            )
        )

    locations = [
        dict(
            label=f"Sink: WebView.{sink['name']}() in {short_method(method_id)} @ {hex(sink['offset'])}",
            method_id=method_id,
            offset=sink["offset"],
        )
    ]
    seen_locs = {(method_id, sink["offset"])}
    for src in sources:
        loc_key = (src["method_id"], src["offset"])
        if loc_key not in seen_locs:
            seen_locs.add(loc_key)
            locations.append(
                dict(
                    label=f"Source: {describe_source(src)} in {short_method(src['method_id'])} @ {hex(src['offset'])}",
                    method_id=src["method_id"],
                    offset=src["offset"],
                )
            )
    for hop in item["trace_hops"]:
        hop_method = hop.get("helper_method_id") or hop["caller_method_id"]
        hop_offset = hop.get("call_site_offset", 0)
        loc_key = (hop_method, hop_offset)
        if loc_key not in seen_locs:
            seen_locs.add(loc_key)
            role = (
                "Helper"
                if hop.get("helper_method_id")
                else "Callback creator"
                if hop.get("kind") == "callback_creator"
                else "Caller"
            )
            locations.append(
                dict(
                    label=f"{role}: {short_method(hop_method)} @ {hex(hop_offset)}",
                    method_id=hop_method,
                    offset=hop_offset,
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
        result = track_sinks(Host(request), request.get("arguments", {}), request["project"])
        response = dict(protocol=2, id=request["id"], result=result)
    except Exception as error:
        response = dict(protocol=2, id=request.get("id"), error=str(error))
    print(json.dumps(response), flush=True)


if __name__ == "__main__":
    main()
