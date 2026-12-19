#!/usr/bin/env python3
"""Fail-closed check that every action a workflow runs is immutably pinned.

A tag (`@v4`, `@v1.2.3`) or a branch (`@main`) can be moved upstream to point
at different code; a full commit SHA cannot (F-5). This reads every `uses:` in

  .github/workflows/**/*.yml|yaml      (workflows; job-level reusable
                                        workflows and step-level actions)
  .github/actions/**/action.yml|yaml   (local composite actions)
  any other local action a scanned file refers to

and accepts only:

  ./path                                  a local action or workflow that exists
  owner/repo[/path]@<40 lowercase hex> # vX.Y.Z
                                          an external action or reusable
                                          workflow, with its release on the line
  docker://image@sha256:<64 lowercase hex>

Anything else exits non-zero, including a `uses:` line this script cannot
parse (flow style, quoted key, value on the next line, `uses:` in a comment
after other text): it never skips one. Only whole-line comments are ignored.
New workflow files are picked up by the glob; nothing lists them.

The form of a pin says nothing about where the commit comes from: GitHub also
runs `owner/repo@<sha>` for a commit that exists only in a fork of that
repository (R-74). So every external pin is then compared with the action's
own repository: the GitHub API is asked which commit the tag named in the
comment (`vX.Y.Z`, its first word) points at in `owner/repo`
(`git/ref/tags/<tag>`, an annotated tag followed to its commit), and that
commit must be the pinned SHA. A tag that does not exist, a different commit,
a redirect (a renamed or moved repository) or an answer of another shape
fails. So does the network: a request that gets no usable answer (no
connection, a timeout, HTTP 403, 429 or 5xx, a body that is not JSON) is tried
ATTEMPTS times in all and then fails; nothing is skipped and no result is
remembered between runs. $GITHUB_TOKEN, when set, is sent to api.github.com
only (unauthenticated requests are limited to a few dozen an hour).

Not covered: a pin whose `owner/repo` itself was changed to another
repository with such a tag (the name is in the diff for review); an upstream
that moves its tag (the check then fails until the pin is looked at); what the
pinned commit does.

Usage: check_action_pins.py              check the repository this file is in
       check_action_pins.py --self-test  check the checker itself (no network)
"""

import contextlib
import http.client
import http.server
import io
import json
import os
import re
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SHA_RE = re.compile(r"[0-9a-f]{40}")
EXTERNAL_RE = re.compile(r"([A-Za-z0-9-]+/[A-Za-z0-9._-]+)(/[^@\s]+)?@([^@\s]*)")
DOCKER_RE = re.compile(r"docker://[^@\s]+@sha256:[0-9a-f]{64}")
VERSION_RE = re.compile(r"v\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?(\s.*)?")
# The one form a `uses:` line may take: optional list dash, the key, a plain or
# quoted value, an optional comment after whitespace.
USES_RE = re.compile(
    r"\s*(?:-\s+)?uses\s*:"
    r"(?:\s+(?:\"(?P<dq>[^\"]*)\"|'(?P<sq>[^']*)'|(?P<bare>[^\s\"'#]\S*)))?"
    r"(?:\s+#(?P<comment>.*))?\s*"
)
# Any line where `uses` may be a key, in whatever YAML form.
MAYBE_USES_RE = re.compile(r"(?:^|[\s{,\-])[\"']?uses[\"']?\s*:")

API = "https://api.github.com"
ATTEMPTS = 4  # per request, in all
RETRY_DELAYS = (2, 4, 8)  # seconds before attempts 2, 3 and 4
TIMEOUT = 10  # seconds, per attempt
MAX_BODY = 1 << 20
MAX_TAG_DEPTH = 4  # a tag object may point at another tag object


class PinError(Exception):
    """The pin is not confirmed, and asking again would not change that."""


class Transient(Exception):
    """No usable answer this time; worth another attempt."""


def check_value(value, comment, root):
    """(kind, error or None, local path or None, pin or None) for one `uses:` value.

    pin is (owner/repo, tag, sha) for an external reference whose form is
    accepted: what verify_pins then compares with the repository itself."""
    if value.startswith("./"):
        target = (root / value[2:]).resolve()
        if not target.is_relative_to(root.resolve()):
            return "local", "local path leaves the repository", None, None
        if value.endswith((".yml", ".yaml")):
            return "local", None if target.is_file() else "local workflow not found", None, None
        for name in ("action.yml", "action.yaml"):
            if (target / name).is_file():
                return "local", None, target / name, None
        return "local", "local action not found (no action.yml or action.yaml)", None, None
    if value.startswith("docker://"):
        if DOCKER_RE.fullmatch(value):
            return "docker", None, None, None
        return "docker", "docker image is not pinned by @sha256:<64 hex> digest", None, None
    m = EXTERNAL_RE.fullmatch(value)
    if not m:
        return "external", "not a local path, owner/repo@ref or docker:// reference", None, None
    ref = m.group(3)
    if not ref:
        return "external", "missing ref after @", None, None
    if not SHA_RE.fullmatch(ref):
        if re.fullmatch(r"[0-9a-fA-F]{40}", ref):
            return "external", "commit SHA must be lowercase", None, None
        if re.fullmatch(r"[0-9a-fA-F]{7,64}", ref):
            return "external", f"{len(ref)}-character SHA; a full SHA has 40", None, None
        return "external", f"mutable ref @{ref} (tag or branch); pin a full commit SHA", None, None
    if comment is None or not VERSION_RE.fullmatch(comment.strip()):
        return "external", "pinned SHA needs its release as a comment: # vX.Y.Z", None, None
    return "external", None, None, (m.group(1), comment.split()[0], ref)


def check_line(line, root):
    """None if `line` has no `uses:` key, else (kind, error or None, local path, pin)."""
    if line.lstrip().startswith("#") or not MAYBE_USES_RE.search(line):
        return None
    m = USES_RE.fullmatch(line)
    if not m:
        return "unknown", "cannot parse this uses: line", None, None
    value = m.group("dq") if m.group("dq") is not None else m.group("sq")
    if value is None:
        value = m.group("bare")
    if not value:
        return "unknown", "uses: without a value on the same line", None, None
    return check_value(value, m.group("comment"), root)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer about some other address: refuse to follow it."""

    def redirect_request(self, *args, **kwargs):
        return None


def github_get(path, base=API, token=None, timeout=TIMEOUT):
    """One GET of `base + path`: the parsed JSON, else Transient or PinError."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "check-action-pins"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(base + path, headers=headers)
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=timeout) as response:
            body = response.read(MAX_BODY + 1)
    except urllib.error.HTTPError as e:
        if e.code in (403, 429) or e.code >= 500:
            raise Transient(f"HTTP {e.code}") from None
        if 300 <= e.code < 400:
            raise PinError(f"HTTP {e.code} redirect (repository renamed or moved?)") from None
        raise PinError(f"HTTP {e.code}") from None
    except (OSError, http.client.HTTPException) as e:  # no connection, timeout, cut answer
        raise Transient(f"{type(e).__name__}: {e}") from None
    if len(body) > MAX_BODY:
        raise PinError(f"answer longer than {MAX_BODY} bytes")
    try:
        return json.loads(body)
    except ValueError:
        raise Transient("answer is not JSON") from None


def get_retrying(path, get, sleep=time.sleep):
    """get(path), tried up to ATTEMPTS times while it raises Transient."""
    last = None
    for attempt in range(ATTEMPTS):
        if attempt:
            sleep(RETRY_DELAYS[attempt - 1])
        try:
            return get(path)
        except Transient as e:
            last = e
    raise PinError(f"no usable answer after {ATTEMPTS} attempts ({last})")


def tag_commit(repo, tag, fetch):
    """The commit that tag `tag` points at in `repo` itself, read with fetch(path)."""
    answer = fetch(f"/repos/{repo}/git/ref/tags/{urllib.parse.quote(tag, safe='')}")
    if not isinstance(answer, dict) or answer.get("ref") != f"refs/tags/{tag}":
        raise PinError("unexpected answer for the tag")
    for _ in range(MAX_TAG_DEPTH + 1):
        obj = answer.get("object") if isinstance(answer, dict) else None
        if not isinstance(obj, dict) or not SHA_RE.fullmatch(str(obj.get("sha"))):
            raise PinError("unexpected answer for the tag")
        if obj.get("type") == "commit":
            return obj["sha"]
        if obj.get("type") != "tag":
            raise PinError(f"the tag points at a {obj.get('type')}, not a commit")
        answer = fetch(f"/repos/{repo}/git/tags/{obj['sha']}")
    raise PinError(f"more than {MAX_TAG_DEPTH} tag objects in a row")


def verify_pins(pins, fetch):
    """{pin: error or None}: is each (repo, tag, sha) the commit of `tag` in `repo`?"""
    commits, results = {}, {}
    for repo, tag, sha in sorted(pins):
        if (repo, tag) not in commits:
            try:
                commits[repo, tag] = tag_commit(repo, tag, fetch)
            except PinError as e:
                commits[repo, tag] = e
        found = commits[repo, tag]
        if isinstance(found, PinError):
            results[repo, tag, sha] = f"cannot confirm that tag {tag} of {repo} is the pinned commit: {found}"
        elif found != sha:
            results[repo, tag, sha] = f"tag {tag} of {repo} is commit {found}, not the pinned one"
        else:
            results[repo, tag, sha] = None
    return results


def scan(root, fetch):
    """(errors, counts) for every workflow and local action under `root`.

    fetch(path) answers a GitHub API GET (JSON) or raises PinError."""
    root = root.resolve()
    github = root / ".github"
    queue = sorted(p for ext in ("yml", "yaml") for p in (github / "workflows").rglob(f"*.{ext}"))
    if not queue:
        return [f"{github / 'workflows'}: no workflow files found"], {}
    queue += sorted(p for ext in ("yml", "yaml") for p in (github / "actions").rglob(f"action.{ext}"))
    seen, errors, pins = set(), [], {}
    counts = {"files": 0, "external": 0, "local": 0, "docker": 0, "pins": 0}
    while queue:
        path = queue.pop(0).resolve()
        if path in seen:
            continue
        seen.add(path)
        counts["files"] += 1
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            result = check_line(line, root)
            if result is None:
                continue
            kind, error, local, pin = result
            if error:
                errors.append(f"{path.relative_to(root)}:{n}: {error}: {line.strip()}")
            elif pin is not None:
                pins.setdefault(pin, []).append((f"{path.relative_to(root)}:{n}", line.strip()))
            else:
                counts[kind] += 1
            if local is not None:
                queue.append(local)
    # An external pin counts only once its repository confirmed it.
    for pin, error in verify_pins(pins, fetch).items():
        if error:
            errors += [f"{where}: {error}: {text}" for where, text in pins[pin]]
        else:
            counts["external"] += len(pins[pin])
            counts["pins"] += 1
    return errors, counts


def online_fetch(token, base=API, sleep=time.sleep):
    """fetch(path) for scan: the GitHub API over the network, with the retries."""
    return lambda path: get_retrying(path, lambda p: github_get(p, base=base, token=token), sleep)


def run(root, fetch):
    """Check the tree under `root` and print the result; returns the exit status."""
    errors, counts = scan(root, fetch)
    for e in errors:
        print(f"ERROR: {e}")
    print(
        f"{counts.get('files', 0)} files: {counts.get('external', 0)} pinned external "
        f"({counts.get('pins', 0)} distinct pins, each the commit of its tag in its own repository), "
        f"{counts.get('local', 0)} local, {counts.get('docker', 0)} docker; {len(errors)} errors"
    )
    return 1 if errors else 0


class _FakeApi:
    """Answers fetch(path) from a table; an Exception in the table is raised."""

    def __init__(self, table):
        self.table, self.calls = table, []

    def __call__(self, path):
        self.calls.append(path)
        answer = self.table.get(path, PinError("HTTP 404"))
        if isinstance(answer, Exception):
            raise answer
        return answer


def _ref(tag, sha, kind="commit"):
    return {"ref": f"refs/tags/{tag}", "object": {"type": kind, "sha": sha}}


class _LocalApi(http.server.BaseHTTPRequestHandler):
    """A stand-in for api.github.com on 127.0.0.1, for the real HTTP path."""

    seen = []

    def do_GET(self):
        type(self).seen.append((self.path, self.headers.get("Authorization")))
        status, location, body = {
            "/ok": (200, None, b'{"a": 1}'),
            "/moved": (301, "/ok", b"{}"),
            "/found": (302, "/ok", b"{}"),
            "/missing": (404, None, b"{}"),
            "/limited": (403, None, b"{}"),
            "/slow-down": (429, None, b"{}"),
            "/broken": (500, None, b"{}"),
            "/html": (200, None, b"<html>"),
            "/long": (200, None, b'"' + b"x" * MAX_BODY + b'"'),
            "/repos/o/r/git/ref/tags/v1.0.0": (200, None, json.dumps(_ref("v1.0.0", "a" * 40)).encode()),
            "/repos/o/down/git/ref/tags/v1.0.0": (500, None, b"{}"),
        }.get(self.path, (404, None, b"{}"))
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def self_test_network():
    """Cases for the comparison with the action's repository. No network: the API
    is a table, or a server on 127.0.0.1 for github_get itself."""
    a, b, t1, t2 = "a" * 40, "b" * 40, "1" * 40, "2" * 40
    failed, cases = [], []

    def expect(name, ok):
        cases.append(name)
        if not ok:
            failed.append(name)

    def commit_of(table, repo="o/r", tag="v1.0.0"):
        api = _FakeApi(table)
        try:
            return tag_commit(repo, tag, api), api
        except PinError as e:
            return e, api

    ref = "/repos/o/r/git/ref/tags/v1.0.0"
    obj = "/repos/o/r/git/tags/"
    annotated = {"object": {"type": "commit", "sha": a}}
    # The tag is the commit, directly or through tag objects.
    expect("lightweight tag", commit_of({ref: _ref("v1.0.0", a)})[0] == a)
    expect("annotated tag", commit_of({ref: _ref("v1.0.0", t1, "tag"), obj + t1: annotated})[0] == a)
    nested = {ref: _ref("v1.0.0", t1, "tag"), obj + t1: {"object": {"type": "tag", "sha": t2}}, obj + t2: annotated}
    expect("tag object pointing at a tag object", commit_of(nested)[0] == a)
    got, api = commit_of({"/repos/o/r/git/ref/tags/v1.0.0%2Bbuild.1": _ref("v1.0.0+build.1", a)}, tag="v1.0.0+build.1")
    expect("tag name is URL-quoted", got == a)
    # Everything else is refused.
    loop = {ref: _ref("v1.0.0", t1, "tag"), obj + t1: {"object": {"type": "tag", "sha": t1}}}
    got, api = commit_of(loop)
    expect("tag objects in a loop", isinstance(got, PinError) and len(api.calls) == MAX_TAG_DEPTH + 2)
    for name, table in [
        ("tag does not exist", {}),
        ("another tag answered", {ref: _ref("v1.0.00", a)}),
        ("a list of refs answered", {ref: [_ref("v1.0.0", a)]}),
        ("no object", {ref: {"ref": "refs/tags/v1.0.0"}}),
        ("object is a string", {ref: {"ref": "refs/tags/v1.0.0", "object": a}}),
        ("tag points at a tree", {ref: _ref("v1.0.0", a, "tree")}),
        ("short sha", {ref: _ref("v1.0.0", a[:39])}),
        ("uppercase sha", {ref: _ref("v1.0.0", "A" * 40)}),
        ("sha is not a string", {ref: _ref("v1.0.0", None)}),
        ("tag object missing", {ref: _ref("v1.0.0", t1, "tag")}),
        ("tag object without object", {ref: _ref("v1.0.0", t1, "tag"), obj + t1: {"tag": "v1.0.0"}}),
        ("tag object is a list", {ref: _ref("v1.0.0", t1, "tag"), obj + t1: [annotated]}),
        ("network gone", {ref: PinError("no usable answer after 4 attempts")}),
    ]:
        expect(name, isinstance(commit_of(table)[0], PinError))

    # verify_pins: the pinned SHA must be that commit; one question per tag.
    api = _FakeApi({ref: _ref("v1.0.0", a), "/repos/o/gone/git/ref/tags/v1.0.0": PinError("HTTP 404")})
    results = verify_pins({("o/r", "v1.0.0", a): 1, ("o/r", "v1.0.0", b): 1, ("o/gone", "v1.0.0", a): 1}, api)
    expect("matching pin accepted", results["o/r", "v1.0.0", a] is None)
    expect("commit of a fork or of another release refused", "not the pinned one" in str(results["o/r", "v1.0.0", b]))
    expect("unanswered pin refused", "cannot confirm" in str(results["o/gone", "v1.0.0", a]))
    expect("one question per tag", api.calls.count(ref) == 1)

    # get_retrying: Transient is retried ATTEMPTS times in all, PinError is final.
    def attempt(outcomes):
        calls, sleeps = [], []

        def get(path):
            calls.append(path)
            outcome = outcomes[len(calls) - 1]
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        try:
            return get_retrying("/x", get, sleeps.append), len(calls), sleeps
        except PinError as e:
            return e, len(calls), sleeps

    down = Transient("URLError: no route")
    expect("first answer", attempt([{"a": 1}]) == ({"a": 1}, 1, []))
    expect("answer on the last attempt", attempt([down] * 3 + [{"a": 1}]) == ({"a": 1}, 4, list(RETRY_DELAYS)))
    got, calls, sleeps = attempt([down] * 9)
    expect("network down fails after ATTEMPTS", isinstance(got, PinError) and calls == ATTEMPTS == 4 and sleeps == [2, 4, 8])
    got, calls, sleeps = attempt([PinError("HTTP 404"), {"a": 1}])
    expect("a final answer is not retried", isinstance(got, PinError) and calls == 1 and sleeps == [])

    # github_get over real HTTP: which answers are final, which are retried,
    # no redirect is followed, the token is sent.
    _LocalApi.seen = []
    server = http.server.HTTPServer(("127.0.0.1", 0), _LocalApi)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def outcome(path, **kwargs):
        try:
            return github_get(path, base=base, **kwargs)
        except (PinError, Transient) as e:
            return type(e)

    try:
        expect("200 with JSON", outcome("/ok", token="s3cret") == {"a": 1})
        expect("token sent as a bearer", _LocalApi.seen == [("/ok", "Bearer s3cret")])
        expect("no token, no header", outcome("/ok") == {"a": 1} and _LocalApi.seen[-1] == ("/ok", None))
        for path, kind in [("/moved", PinError), ("/found", PinError), ("/missing", PinError), ("/long", PinError),
                           ("/limited", Transient), ("/slow-down", Transient), ("/broken", Transient),
                           ("/html", Transient)]:
            before = len(_LocalApi.seen)
            expect(f"github_get {path}", outcome(path) is kind)
            expect(f"github_get {path}: one request, no redirect followed", len(_LocalApi.seen) == before + 1)

        # The whole check as main runs it, over real HTTP: the exit status
        # follows the repository's answer, with the token and the retries.
        def whole(uses):
            sleeps, printed = [], io.StringIO()
            _LocalApi.seen = []
            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / ".github/workflows").mkdir(parents=True)
                (Path(tmp) / ".github/workflows/ci.yml").write_text(f"steps:\n  - uses: {uses}\n")
                with contextlib.redirect_stdout(printed):
                    status = run(Path(tmp), online_fetch("s3cret", base, sleeps.append))
            return status, printed.getvalue(), sleeps

        status, printed, sleeps = whole(f"o/r@{a} # v1.0.0")
        expect("run: confirmed pin exits 0", status == 0 and "1 pinned external" in printed and "; 0 errors" in printed)
        expect("run: the token is sent", _LocalApi.seen == [("/repos/o/r/git/ref/tags/v1.0.0", "Bearer s3cret")])
        status, printed, sleeps = whole(f"o/r@{b} # v1.0.0")
        expect(
            "run: commit of a fork or of another release exits 1",
            status == 1 and "ERROR: .github/workflows/ci.yml:2: tag v1.0.0 of o/r is commit" in printed
            and "0 pinned external" in printed and "; 1 errors" in printed,
        )
        status, printed, sleeps = whole(f"o/none@{a} # v1.0.0")
        expect("run: a tag that does not exist exits 1", status == 1 and "HTTP 404" in printed and sleeps == [])
        status, printed, sleeps = whole(f"o/down@{a} # v1.0.0")
        expect(
            "run: no usable answer exits 1 after ATTEMPTS requests",
            status == 1 and f"no usable answer after {ATTEMPTS} attempts" in printed
            and len(_LocalApi.seen) == ATTEMPTS and sleeps == list(RETRY_DELAYS),
        )
    finally:
        server.shutdown()
        server.server_close()
    expect("nothing listens: Transient", outcome("/ok", timeout=2) is Transient)
    return failed, len(cases)


def self_test():
    sha = "11d5960a326750d5838078e36cf38b85af677262"
    digest = "a" * 64
    api = _FakeApi(
        {
            "/repos/actions/checkout/git/ref/tags/v4.4.0": _ref("v4.4.0", sha),
            "/repos/someone/thing/git/ref/tags/v1.0.0": _ref("v1.0.0", "c" * 40),
        }
    )
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / ".github/workflows").mkdir(parents=True)
        (root / ".github/actions/local").mkdir(parents=True)
        (root / ".github/actions/local/action.yml").write_text("runs:\n  using: composite\n")
        (root / ".github/workflows/ok.yml").write_text(f"steps:\n  - uses: actions/checkout@{sha} # v4.4.0\n")
        cases = [
            (f"      - uses: actions/checkout@{sha} # v4.4.0", True),
            (f"        uses: actions/checkout@{sha}   # v4.4.0", True),
            (f'      - uses: "actions/checkout@{sha}" # v4.4.0', True),
            (f"      - uses: 'actions/checkout@{sha}' # v4.4.0", True),
            (f"    uses: org/repo/.github/workflows/ci.yml@{sha} # v1.0.0", True),
            (f"      - uses: org/repo/sub/dir@{sha} # v2.0.0-rc.1", True),
            ("        uses: ./.github/actions/local", True),
            ("        uses: ./.github/workflows/ok.yml", True),
            (f"      - uses: docker://alpine@sha256:{digest}", True),
            ("      - name: build  # this step uses: nothing", False),
            ('      - {name: "a #b", uses: actions/checkout@v4}', False),
            ("      # - uses: actions/checkout@v4", None),
            ("      - run: echo hi", None),
            ("      - uses: actions/checkout@v4", False),
            ("      - uses: actions/checkout@v4 # v4.4.0", False),
            ("      - uses: actions/checkout@v1.2.3", False),
            ("      - uses: actions/checkout@main", False),
            ("      - uses: actions/checkout@master", False),
            ("      - uses: actions/checkout@11d5960", False),
            (f"      - uses: actions/checkout@{sha[:39]} # v4.4.0", False),
            (f"      - uses: actions/checkout@{sha}a # v4.4.0", False),
            (f"      - uses: actions/checkout@{sha.upper()} # v4.4.0", False),
            (f"      - uses: actions/checkout@{sha}", False),
            (f"      - uses: actions/checkout@{sha} # latest", False),
            (f"      - uses: actions/checkout@{sha}#v4.4.0", False),
            ("      - uses: actions/checkout", False),
            ("      - uses: actions/checkout@", False),
            ("      - uses: checkout@" + sha + " # v4.4.0", False),
            ("      - uses: ${{ matrix.action }}", False),
            ("      - uses: *anchor", False),
            ("      - uses: docker://alpine:3", False),
            ("      - uses: docker://alpine", False),
            ("      - uses: docker://alpine@sha256:abc", False),
            ("        uses: ./.github/actions/missing", False),
            ("        uses: ../outside", False),
            ("        uses: ./../outside", False),
            ("      - uses:", False),
            ("      - {uses: actions/checkout@v4}", False),
            ('      - "uses": actions/checkout@v4', False),
            ("      - uses: actions/checkout@v4 extra", False),
        ]
        failed = []
        for line, ok in cases:
            result = check_line(line, root)
            got = None if result is None else result[1] is None
            if got is not ok:
                failed.append(f"expected {ok}, got {got}: {line.strip()}")
            if result is not None and (result[3] is not None) is not (result[0] == "external" and got):
                failed.append(f"a pin to verify for exactly the accepted external lines: {line.strip()}")
        # What is compared with the repository: owner/repo without the path
        # inside it, and the first word of the comment.
        for line, pin in [
            (f"    uses: org/repo/.github/workflows/ci.yml@{sha} # v1.0.0", ("org/repo", "v1.0.0", sha)),
            (f"      - uses: org/repo/sub/dir@{sha} # v2.0.0-rc.1", ("org/repo", "v2.0.0-rc.1", sha)),
            (f"      - uses: actions/checkout@{sha} #  v4.4.0 (the newest v4)", ("actions/checkout", "v4.4.0", sha)),
        ]:
            if check_line(line, root)[3] != pin:
                failed.append(f"expected the pin {pin}: {line.strip()}")

        # A workflow nobody lists is scanned, and a local action is followed.
        errors, counts = scan(root, api)
        if errors or counts["files"] != 2 or counts["external"] != 1 or counts["pins"] != 1:
            failed.append(f"clean tree: {errors} {counts}")
        (root / ".github/workflows/new.yaml").write_text(
            "jobs:\n  x:\n    steps:\n      - uses: ./.github/actions/local\n      - uses: someone/thing@v1\n"
        )
        errors, counts = scan(root, api)
        if len(errors) != 1 or "new.yaml:5" not in errors[0] or counts["local"] != 1:
            failed.append(f"new workflow: {errors} {counts}")
        (root / ".github/actions/local/action.yml").write_text(
            "runs:\n  using: composite\n  steps:\n    - uses: actions/cache@v4\n"
        )
        errors, _ = scan(root, api)
        if not any("actions/local/action.yml:4" in e for e in errors):
            failed.append(f"composite action not scanned: {errors}")
        empty = root / "empty"
        empty.mkdir()
        if not scan(empty, api)[0]:
            failed.append("a tree without workflows passed")

        # A pin of the accepted form whose repository does not confirm it fails
        # at every line that uses it, and is not counted.
        (root / ".github/workflows/new.yaml").write_text(
            f"steps:\n  - uses: actions/checkout@{sha} # v4.4.0\n"
            f"  - uses: someone/thing/sub@{sha} # v1.0.0\n  - uses: someone/thing@{sha} # v1.0.0 ${{{{ x }}}}\n"
            f"  - uses: someone/thing@{sha} # v9.9.9\n"
        )
        (root / ".github/actions/local/action.yml").write_text("runs:\n  using: composite\n")
        errors, counts = scan(root, api)
        wrong = [e for e in errors if "is commit " + "c" * 40 + ", not the pinned one" in e]
        absent = [e for e in errors if "new.yaml:5: cannot confirm that tag v9.9.9 of someone/thing" in e]
        if len(errors) != 3 or len(wrong) != 2 or len(absent) != 1 or counts["external"] != 2 or counts["pins"] != 1:
            failed.append(f"unconfirmed pins: {errors} {counts}")
        errors, counts = scan(root, _FakeApi({}))
        if len(errors) != 5 or counts["external"] != 0 or counts["pins"] != 0:
            failed.append(f"no answer for any pin: {errors} {counts}")
    network_failed, network_cases = self_test_network()
    failed += network_failed
    for f in failed:
        print(f"SELF-TEST FAIL: {f}")
    print(
        f"self-test: {len(cases)} line cases + 3 pin cases + 6 tree cases + {network_cases} repository cases, "
        f"{len(failed)} failed"
    )
    return 1 if failed else 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if argv[1:]:
        print(__doc__)
        return 2
    return run(Path(__file__).resolve().parents[2], online_fetch(os.environ.get("GITHUB_TOKEN") or None))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
