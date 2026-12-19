#!/usr/bin/env python3
"""Fail-closed check of the Gradle wrapper against the checksums Gradle publishes.

`android/gradlew` runs `gradle/wrapper/gradle-wrapper.jar`, a binary that a
diff review cannot read, and that jar downloads and runs the Gradle
distribution named in `gradle-wrapper.properties` (R-72). This exits 0 only
when all of the following hold:

  1. `distributionUrl` is exactly
     https\\://services.gradle.org/distributions/gradle-<version>-<bin|all>.zip
  2. `distributionSha256Sum` is set, and is the SHA-256 Gradle publishes for
     that file (<the same URL>.sha256). The wrapper jar itself refuses a
     download whose SHA-256 is not `distributionSha256Sum`; this check ties
     that value to Gradle's own.
  3. The SHA-256 of `gradle-wrapper.jar` is the one Gradle publishes for the
     wrapper jar of release WRAPPER_JAR_RELEASE
     (.../gradle-<release>-wrapper.jar.sha256). A wrapper jar need not be of
     the same release as the distribution it downloads; when the jar is
     regenerated (`gradle wrapper`), WRAPPER_JAR_RELEASE changes with it.

Gradle's checksums are read over HTTPS from services.gradle.org, which
redirects to the host that serves the file; a redirect is followed only to an
https URL on one of ALLOWED_HOSTS, at most MAX_REDIRECTS times. A request that
gets no usable answer (no connection, a timeout, HTTP 403, 429 or 5xx) is tried
ATTEMPTS times in all and then fails; any other status, a redirect elsewhere
or an answer that is not 64 hex digits fails. Nothing is skipped and nothing
is remembered between runs.

Not covered: the Gradle plugins and Maven dependencies the build downloads
(no dependency verification); `android/gradlew`, a text file open to review;
a wrapper jar or distribution replaced at Gradle's own site together with its
published checksum.

Usage: check_gradle_wrapper.py              check the repository this file is in
       check_gradle_wrapper.py --self-test  check the checker itself (no network)
"""

import contextlib
import hashlib
import http.client
import http.server
import io
import re
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

WRAPPER_DIR = Path("android/gradle/wrapper")
# The Gradle release whose published wrapper jar is the tracked one.
WRAPPER_JAR_RELEASE = "8.14.3"
DISTRIBUTIONS = "https://services.gradle.org/distributions/"
ALLOWED_HOSTS = ("services.gradle.org", "downloads.gradle.org")
MAX_REDIRECTS = 3
ATTEMPTS = 4  # per checksum, in all
RETRY_DELAYS = (2, 4, 8)  # seconds before attempts 2, 3 and 4
TIMEOUT = 10  # seconds, per request
MAX_BODY = 1024

DISTRIBUTION_URL_RE = re.compile(
    r"https\\://services\.gradle\.org/distributions/(gradle-(\d+(?:\.\d+){1,2})-(?:bin|all)\.zip)"
)
RELEASE_RE = re.compile(r"\d+(?:\.\d+){1,2}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")


class CheckError(Exception):
    """The wrapper is not confirmed, and asking again would not change that."""


class Transient(Exception):
    """No usable answer this time; worth another attempt."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are followed by http_get itself, one checked step at a time."""

    def redirect_request(self, *args, **kwargs):
        return None


def allowed(url, hosts):
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "https" and parts.hostname in hosts and parts.port in (None, 443) and not parts.username


def http_get(url, timeout=TIMEOUT, permitted=lambda url: allowed(url, ALLOWED_HOSTS)):
    """The body of `url` as text, following permitted redirects; else Transient or CheckError."""
    for _ in range(MAX_REDIRECTS + 1):
        if not permitted(url):
            raise CheckError(f"refusing to read {url}: not https on one of {', '.join(ALLOWED_HOSTS)}")
        request = urllib.request.Request(url, headers={"User-Agent": "check-gradle-wrapper"})
        try:
            with urllib.request.build_opener(_NoRedirect).open(request, timeout=timeout) as response:
                body = response.read(MAX_BODY + 1)
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308) and e.headers.get("Location"):
                url = urllib.parse.urljoin(url, e.headers["Location"])
                continue
            if e.code in (403, 429) or e.code >= 500:
                raise Transient(f"HTTP {e.code} from {url}") from None
            raise CheckError(f"HTTP {e.code} from {url}") from None
        except (OSError, http.client.HTTPException) as e:  # no connection, timeout, cut answer
            raise Transient(f"{type(e).__name__}: {e}") from None
        if len(body) > MAX_BODY:
            raise CheckError(f"answer from {url} is longer than {MAX_BODY} bytes")
        return body.decode("ascii", "replace")
    raise CheckError(f"more than {MAX_REDIRECTS} redirects")


def get_retrying(url, get, sleep=time.sleep):
    """get(url), tried up to ATTEMPTS times while it raises Transient."""
    last = None
    for attempt in range(ATTEMPTS):
        if attempt:
            sleep(RETRY_DELAYS[attempt - 1])
        try:
            return get(url)
        except Transient as e:
            last = e
    raise CheckError(f"no usable answer after {ATTEMPTS} attempts ({last})")


def published_sha256(name, fetch):
    """The SHA-256 Gradle publishes for distributions/<name>, read with fetch(url)."""
    answer = fetch(DISTRIBUTIONS + name + ".sha256").strip()
    if not SHA256_RE.fullmatch(answer):
        raise CheckError(f"the published checksum of {name} is not 64 hex digits: {answer[:80]!r}")
    return answer


def read_properties(path):
    """{key: value} of a .properties file with one `key=value` per line; no duplicates."""
    properties = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith(("#", "!")):
            continue
        key, separator, value = line.partition("=")
        if not separator or key != key.strip() or value != value.strip() or key in properties:
            raise CheckError(f"{path.name}: cannot read the line {line!r}")
        properties[key] = value
    return properties


def check(root, fetch):
    """Errors (empty when the wrapper is the one Gradle publishes)."""
    errors = []
    try:
        properties = read_properties(root / WRAPPER_DIR / "gradle-wrapper.properties")
        jar_sha256 = hashlib.sha256((root / WRAPPER_DIR / "gradle-wrapper.jar").read_bytes()).hexdigest()
    except (OSError, UnicodeDecodeError, CheckError) as e:
        return [f"{WRAPPER_DIR}: {e}"]

    url = DISTRIBUTION_URL_RE.fullmatch(properties.get("distributionUrl", ""))
    pinned = properties.get("distributionSha256Sum", "")
    if not url:
        errors.append(
            "distributionUrl is not https\\://services.gradle.org/distributions/gradle-<version>-<bin|all>.zip: "
            + repr(properties.get("distributionUrl"))
        )
    elif not SHA256_RE.fullmatch(pinned):
        errors.append(f"distributionSha256Sum is not set to 64 lowercase hex digits: {pinned!r}")
    else:
        try:
            published = published_sha256(url.group(1), fetch)
            if published != pinned:
                errors.append(f"distributionSha256Sum is {pinned}, Gradle publishes {published} for {url.group(1)}")
        except CheckError as e:
            errors.append(f"cannot confirm distributionSha256Sum of {url.group(1)}: {e}")

    jar = f"gradle-{WRAPPER_JAR_RELEASE}-wrapper.jar"
    try:
        if not RELEASE_RE.fullmatch(WRAPPER_JAR_RELEASE):
            raise CheckError(f"WRAPPER_JAR_RELEASE is not a release number: {WRAPPER_JAR_RELEASE!r}")
        published = published_sha256(jar, fetch)
        if published != jar_sha256:
            errors.append(f"gradle-wrapper.jar has SHA-256 {jar_sha256}, Gradle publishes {published} for {jar}")
    except CheckError as e:
        errors.append(f"cannot confirm gradle-wrapper.jar against {jar}: {e}")
    return errors


def online_fetch(sleep=time.sleep, get=http_get):
    """fetch(url) for check: Gradle's site over the network, with the retries."""
    return lambda url: get_retrying(url, get, sleep)


def run(root, fetch):
    """Check the tree under `root` and print the result; returns the exit status."""
    errors = check(root, fetch)
    for e in errors:
        print(f"ERROR: {e}")
    if not errors:
        print(
            "Gradle wrapper: gradle-wrapper.jar and distributionSha256Sum are the SHA-256 values Gradle "
            f"publishes (wrapper jar of release {WRAPPER_JAR_RELEASE})"
        )
    return 1 if errors else 0


class _LocalSite(http.server.BaseHTTPRequestHandler):
    """A stand-in for Gradle's site on 127.0.0.1, for the real HTTP path."""

    seen = []
    table = {}

    def do_GET(self):
        type(self).seen.append(self.path)
        status, location, body = type(self).table.get(self.path, (404, None, b"not found"))
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def self_test():
    failed, cases = [], []

    def expect(name, ok):
        cases.append(name)
        if not ok:
            failed.append(name)

    jar_bytes = b"PK wrapper jar"
    jar_sum = hashlib.sha256(jar_bytes).hexdigest()
    zip_sum, other = "1" * 64, "2" * 64
    jar_url = f"{DISTRIBUTIONS}gradle-{WRAPPER_JAR_RELEASE}-wrapper.jar.sha256"
    zip_url = f"{DISTRIBUTIONS}gradle-8.9-bin.zip.sha256"
    good_properties = (
        "distributionBase=GRADLE_USER_HOME\n"
        f"distributionSha256Sum={zip_sum}\n"
        "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.9-bin.zip\n"
        "validateDistributionUrl=true\n"
    )
    site = {jar_url: jar_sum + "\n", zip_url: zip_sum}

    def errors_for(properties=good_properties, jar=jar_bytes, answers=site):
        calls = []

        def fetch(url):
            calls.append(url)
            answer = answers.get(url, CheckError("HTTP 404"))
            if isinstance(answer, Exception):
                raise answer
            return answer

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / WRAPPER_DIR).mkdir(parents=True)
            if properties is not None:
                (Path(tmp) / WRAPPER_DIR / "gradle-wrapper.properties").write_text(properties)
            if jar is not None:
                (Path(tmp) / WRAPPER_DIR / "gradle-wrapper.jar").write_bytes(jar)
            return check(Path(tmp), fetch), calls

    def swap(old, new):
        assert old in good_properties
        return good_properties.replace(old, new)

    errors, calls = errors_for()
    expect("the published wrapper passes", errors == [] and sorted(calls) == sorted([jar_url, zip_url]))
    errors, calls = errors_for(swap("-bin.zip", "-all.zip"), answers={**site, f"{DISTRIBUTIONS}gradle-8.9-all.zip.sha256": zip_sum})
    expect("an -all distribution is read from its own checksum", errors == [])

    # The jar.
    for name, kwargs in [
        ("a jar with one byte changed", {"jar": jar_bytes + b"\0"}),
        ("an empty jar", {"jar": b""}),
        ("no jar", {"jar": None}),
        ("Gradle publishes another checksum for the jar", {"answers": {**site, jar_url: other}}),
        ("no published checksum for the jar", {"answers": {zip_url: zip_sum}}),
        ("no answer for the jar", {"answers": {**site, jar_url: CheckError("no usable answer after 4 attempts")}}),
        ("an HTML page instead of the jar's checksum", {"answers": {**site, jar_url: "<html>" + jar_sum}}),
        ("an uppercase checksum for the jar", {"answers": {**site, jar_url: jar_sum.upper()}}),
        ("a checksum with a file name after it", {"answers": {**site, jar_url: jar_sum + "  gradle-wrapper.jar"}}),
        ("an empty answer for the jar", {"answers": {**site, jar_url: ""}}),
    ]:
        errors, _ = errors_for(**kwargs)
        expect(name, len(errors) == 1 and "gradle-wrapper" in errors[0])

    # The distribution.
    for name, kwargs in [
        ("no distributionSha256Sum", {"properties": swap(f"distributionSha256Sum={zip_sum}\n", "")}),
        ("an empty distributionSha256Sum", {"properties": swap(zip_sum, "")}),
        ("a short distributionSha256Sum", {"properties": swap(zip_sum, zip_sum[:63])}),
        ("an uppercase distributionSha256Sum", {"properties": swap(zip_sum, "A" * 64)}),
        ("a distributionSha256Sum Gradle does not publish", {"properties": swap(zip_sum, other)}),
        ("Gradle publishes another checksum for the distribution", {"answers": {**site, zip_url: other}}),
        ("no published checksum for the distribution", {"answers": {jar_url: jar_sum}}),
        ("no answer for the distribution", {"answers": {**site, zip_url: CheckError("no usable answer")}}),
        ("a distribution Gradle does not publish", {"properties": swap("gradle-8.9-bin", "gradle-8.99-bin")}),
        ("a distribution on another host", {"properties": swap("services.gradle.org", "example.org")}),
        ("a host that only starts like Gradle's", {"properties": swap("services.gradle.org", "services.gradle.org.example.org")}),
        ("http instead of https", {"properties": swap("https\\://", "http\\://")}),
        ("another directory", {"properties": swap("/distributions/", "/distributions-snapshots/")}),
        ("a path that climbs out", {"properties": swap("gradle-8.9-bin.zip", "../x/gradle-8.9-bin.zip")}),
        ("a query after the file", {"properties": swap("gradle-8.9-bin.zip", "gradle-8.9-bin.zip?x=1")}),
        ("a release candidate", {"properties": swap("gradle-8.9-bin", "gradle-8.9-rc-1-bin")}),
        ("no distributionUrl", {"properties": swap("distributionUrl=", "distributionUrlX=")}),
    ]:
        errors, _ = errors_for(**kwargs)
        expect(name, len(errors) == 1 and "distribution" in errors[0])

    # The properties file.
    for name, properties in [
        ("no properties file", None),
        ("distributionSha256Sum given twice", good_properties + f"distributionSha256Sum={zip_sum}\n"),
        ("distributionUrl given twice", good_properties + "distributionUrl=https\\://example.org/gradle.zip\n"),
        ("a key with a space before =", swap("distributionSha256Sum=", "distributionSha256Sum =")),
        ("a value with a space after =", swap("distributionSha256Sum=", "distributionSha256Sum= ")),
        ("a line without =", good_properties + "distributionSha256Sum\n"),
    ]:
        errors, calls = errors_for(properties=properties)
        expect(name, len(errors) == 1 and calls == [])
    errors, _ = errors_for(properties="# a comment\n\n! another\n" + good_properties)
    expect("comments and blank lines are skipped", errors == [])
    errors, _ = errors_for(properties=swap(zip_sum, other), jar=b"other")
    expect("both wrong: both reported", len(errors) == 2)

    # get_retrying: Transient is retried ATTEMPTS times in all, CheckError is final.
    def attempt(outcomes):
        calls, sleeps = [], []

        def get(url):
            calls.append(url)
            outcome = outcomes[len(calls) - 1]
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        try:
            return get_retrying("u", get, sleeps.append), len(calls), sleeps
        except CheckError as e:
            return e, len(calls), sleeps

    down = Transient("URLError: no route")
    expect("first answer", attempt(["x"]) == ("x", 1, []))
    expect("answer on the last attempt", attempt([down] * 3 + ["x"]) == ("x", 4, list(RETRY_DELAYS)))
    got, calls, sleeps = attempt([down] * 9)
    expect("network down fails after ATTEMPTS", isinstance(got, CheckError) and calls == ATTEMPTS == 4 and sleeps == [2, 4, 8])
    got, calls, sleeps = attempt([CheckError("HTTP 404"), "x"])
    expect("a final answer is not retried", isinstance(got, CheckError) and calls == 1 and sleeps == [])

    # Which addresses may be read at all.
    for url, ok in [
        ("https://services.gradle.org/distributions/x.sha256", True),
        ("https://downloads.gradle.org/distributions/x.sha256", True),
        ("https://downloads.gradle.org:443/x", True),
        ("http://services.gradle.org/distributions/x.sha256", False),
        ("https://services.gradle.org.example.org/x", False),
        ("https://example.org/services.gradle.org", False),
        ("https://services.gradle.org@example.org/x", False),
        ("https://user@services.gradle.org/x", False),
        ("https://services.gradle.org:8443/x", False),
        ("https://gradle.org/x", False),
        ("file:///etc/passwd", False),
        ("//services.gradle.org/x", False),
    ]:
        expect(f"allowed({url})", allowed(url, ALLOWED_HOSTS) is ok)

    # http_get over real HTTP against 127.0.0.1 (permitted is widened to that
    # server only): statuses, redirects one checked step at a time.
    server = http.server.HTTPServer(("127.0.0.1", 0), _LocalSite)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    _LocalSite.table = {
        "/sum": (200, None, jar_sum.encode() + b"\n"),
        "/moved": (301, "/sum", b""),
        "/moved-absolute": (302, base + "/sum", b""),
        "/moved-away": (301, "https://example.org/sum", b""),
        "/moved-to-http": (301, "http://services.gradle.org/sum", b""),
        "/loop": (301, "/loop", b""),
        "/redirect-without-location": (301, None, b""),
        "/limited": (403, None, b""),
        "/slow-down": (429, None, b""),
        "/broken": (500, None, b""),
        "/long": (200, None, b"x" * (MAX_BODY + 1)),
        f"/distributions/gradle-{WRAPPER_JAR_RELEASE}-wrapper.jar.sha256": (200, None, jar_sum.encode()),
        "/distributions/gradle-8.9-bin.zip.sha256": (301, "/zip-sum", b""),
        "/zip-sum": (200, None, zip_sum.encode()),
    }

    def local(url):
        return url.startswith(base + "/")

    def outcome(path):
        _LocalSite.seen = []
        try:
            return http_get(base + path, timeout=5, permitted=local), list(_LocalSite.seen)
        except (CheckError, Transient) as e:
            return type(e), list(_LocalSite.seen)

    try:
        expect("200", outcome("/sum") == (jar_sum + "\n", ["/sum"]))
        expect("a relative redirect is followed", outcome("/moved") == (jar_sum + "\n", ["/moved", "/sum"]))
        expect("an absolute redirect is followed", outcome("/moved-absolute") == (jar_sum + "\n", ["/moved-absolute", "/sum"]))
        expect("a redirect to another host is refused unread", outcome("/moved-away") == (CheckError, ["/moved-away"]))
        expect("a redirect to http is refused unread", outcome("/moved-to-http") == (CheckError, ["/moved-to-http"]))
        expect("a redirect loop ends", outcome("/loop") == (CheckError, ["/loop"] * (MAX_REDIRECTS + 1)))
        expect("a redirect without Location", outcome("/redirect-without-location")[0] is CheckError)
        expect("404 is final", outcome("/missing") == (CheckError, ["/missing"]))
        expect("an answer that is too long", outcome("/long")[0] is CheckError)
        for path in ("/limited", "/slow-down", "/broken"):
            expect(f"{path} is worth another attempt", outcome(path) == (Transient, [path]))
        _LocalSite.seen = []
        try:
            http_get(base + "/sum", timeout=5)
            expect("an address outside ALLOWED_HOSTS is refused", False)
        except CheckError:
            expect("an address outside ALLOWED_HOSTS is refused unread", _LocalSite.seen == [])

        # The whole check as main runs it, over real HTTP, with the retries.
        def whole(properties=good_properties, jar=jar_bytes):
            sleeps, printed = [], io.StringIO()
            _LocalSite.seen = []

            def get(url):  # Gradle's address, answered by the local server
                assert url.startswith(DISTRIBUTIONS)
                return http_get(base + "/distributions/" + url[len(DISTRIBUTIONS):], timeout=5, permitted=local)

            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / WRAPPER_DIR).mkdir(parents=True)
                (Path(tmp) / WRAPPER_DIR / "gradle-wrapper.properties").write_text(properties)
                (Path(tmp) / WRAPPER_DIR / "gradle-wrapper.jar").write_bytes(jar)
                with contextlib.redirect_stdout(printed):
                    status = run(Path(tmp), online_fetch(sleeps.append, get))
            return status, printed.getvalue(), sleeps

        status, printed, sleeps = whole()
        expect("run: the published wrapper exits 0", status == 0 and "ERROR" not in printed and sleeps == [])
        status, printed, sleeps = whole(jar=jar_bytes + b"\0")
        expect("run: a changed jar exits 1", status == 1 and "ERROR: gradle-wrapper.jar has SHA-256" in printed)
        status, printed, sleeps = whole(properties=swap(zip_sum, other))
        expect("run: a wrong distributionSha256Sum exits 1", status == 1 and "ERROR: distributionSha256Sum is" in printed)
        _LocalSite.table["/distributions/gradle-8.9-bin.zip.sha256"] = (500, None, b"")
        status, printed, sleeps = whole()
        expect(
            "run: no usable answer exits 1 after ATTEMPTS requests",
            status == 1 and f"no usable answer after {ATTEMPTS} attempts" in printed
            and _LocalSite.seen.count("/distributions/gradle-8.9-bin.zip.sha256") == ATTEMPTS
            and sleeps == list(RETRY_DELAYS),
        )
    finally:
        server.shutdown()
        server.server_close()
    try:
        http_get(base + "/sum", timeout=2, permitted=local)
        expect("nothing listens: Transient", False)
    except Transient:
        expect("nothing listens: Transient", True)

    for f in failed:
        print(f"SELF-TEST FAIL: {f}")
    print(f"self-test: {len(cases)} cases, {len(failed)} failed")
    return 1 if failed else 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if argv[1:]:
        print(__doc__)
        return 2
    return run(Path(__file__).resolve().parents[2], online_fetch())


if __name__ == "__main__":
    sys.exit(main(sys.argv))
