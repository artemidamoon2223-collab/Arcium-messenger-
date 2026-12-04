#!/usr/bin/env python3
"""PreToolUse guard: asks the owner before known merge and deploy paths.

CLAUDE.md says a merge needs the owner's instruction naming the PR, and that
deploy and airdrop do not run from the sandbox (`docs/HOME-DEPLOY.md` is a
separate task). Text alone relies on the session remembering it. This hook
answers `ask` for the known forms of those calls:

  - mcp__github__merge_pull_request, mcp__github__enable_pr_auto_merge;
  - mcp__github__push_files, create_or_update_file, delete_file when the
    branch is main or master (a direct write to main);
  - Bash: `gh ... pr merge`, `gh api` calls with `/merge`, `/merges`,
    `mergePullRequest` or `git/refs/heads/main|master`, any command naming
    api.github.com with one of those, `git ... push` naming main or master;
    `solana ... airdrop`, `solana ... program deploy|upgrade|close`,
    `anchor ... deploy|upgrade`, `arcium ... deploy`, a devnet or mainnet
    cluster (`--provider.cluster`, `-u`/`--url devnet|mainnet`), `test:devnet`,
    and any command naming api.devnet.solana.com or api.mainnet-beta.solana.com.
  - Bash, in one simple command that is a `gh api` call or names
    api.github.com, by its endpoint: `/auto_merge` (and GraphQL
    `enablePullRequestAutoMerge`); any non-GET call on `/contents/` unless it
    names a branch in a field (`-f`/`-F`/`--field`/`--raw-field branch=`, not
    with `--input`, which sends fields as the query string) or in a curl JSON
    body, and none is main or master (GitHub writes to the default branch when
    none is given; a branch read from a file or a variable counts as main); a
    non-GET call on `git/refs` naming `refs/heads/main|master` or whose ref is
    not seen (`--input`, `ref=@file`, a variable); a non-GET call on
    `branches/main|master/protection` or `/rulesets`.
  - A backslash-newline joins lines before any Bash rule is applied.
  - MCP file writes with no branch given also ask.

The platform has retired the `mcp__github__*` tools, so GitHub is reached
with `gh api`; their names stay here and in `.claude/settings.json` in case
they come back. A `gh api` call is a GET unless `-X`/`--method` says
otherwise (`-X PUT`, `-XPUT`, `-X=PUT`, `--method PUT`, `--method=PUT`) or a
field (`-f`, `-F`, `--field`, `--raw-field`, `--input`) makes it a POST; for
curl, `-X` (also joined, as in `-sX`), `--request`, `-T` (PUT), or a POST when
it sends data.

It is a denylist of known forms, not a sandbox: a command built another way
(a script, an alias, `eval`, a bare `git push` while on main) is not seen, and
the rules in CLAUDE.md still apply. Everything else passes through (no output, exit 0). Unreadable input
answers `ask`. If python is missing or the script fails, the command in
`.claude/settings.json` prints the same `ask`; a hook killed by its timeout
gets no answer from either. It never answers `allow`.
Whether the harness shows the prompt in every permission mode is decided by
Claude Code, not here.

Usage: guard.py               read the hook JSON on stdin
       guard.py --self-test   check the guard itself
"""

import json
import re
import shlex
import sys

MERGE_TOOLS = {"mcp__github__merge_pull_request", "mcp__github__enable_pr_auto_merge"}
WRITE_TOOLS = {"mcp__github__push_files", "mcp__github__create_or_update_file", "mcp__github__delete_file"}
START = r"(?:^|[\s;&|()`'\"])"
ARGS = r"[^;&|\n]*?"
MERGE_API = r"(?:/merges?\b|mergePullRequest|git/refs/heads/(?:main|master)\b)"
BASH_RULES = [
    (re.compile(START + r"(?:\S*/)?gh\b" + ARGS + r"\bpr\s+merge\b"), "merge"),
    (re.compile(START + r"(?:\S*/)?gh\b" + ARGS + r"\bapi\b" + ARGS + MERGE_API), "merge"),
    (re.compile(r"api\.github\.com" + ARGS + MERGE_API), "merge"),
    (re.compile(START + r"git\b" + ARGS + r"\bpush\b" + ARGS + r"(?:[\s:/]|^)(?:main|master)\b"), "merge"),
    (re.compile(START + r"solana\b" + ARGS + r"\bairdrop\b"), "deploy"),
    (re.compile(START + r"solana\b" + ARGS + r"\bprogram\s+(?:deploy|upgrade|close)\b"), "deploy"),
    (re.compile(START + r"anchor\b" + ARGS + r"\b(?:deploy|upgrade)\b"), "deploy"),
    (re.compile(START + r"arcium\b" + ARGS + r"\bdeploy\b"), "deploy"),
    (re.compile(r"--provider\.cluster[\s=]+(?:devnet|mainnet)"), "deploy"),
    (re.compile(START + r"solana\b" + ARGS + r"(?:-u|--url)[\s=]+(?:d|m|devnet|mainnet-beta|mainnet)\b"), "deploy"),
    (re.compile(r"\btest:devnet\b"), "deploy"),
    (re.compile(r"api\.(?:devnet|mainnet-beta)\.solana\.com"), "deploy"),
]
# GitHub REST calls, checked per simple command: the command is split into
# words as a shell would (shlex: quotes kept together, ; & | and newlines
# outside quotes end a simple command; with unbalanced quotes, every such
# character ends one), so a branch named in one command does not excuse
# another. Only the endpoint argument (the first word after `api` that is not
# an option or its value; for other tools, a word naming api.github.com) is
# matched against the paths below, so a body text that mentions a path does
# not ask.
SEGMENT = re.compile(r"[;&|\n]")
SEPARATORS = set(";&|\n")
KEYWORDS = ("/contents/", "auto_merge", "AutoMerge", "git/refs", "/protection", "rulesets")
GH_VALUE_OPTIONS = {"-X", "--method", "-f", "-F", "--field", "--raw-field", "-H", "--header", "--input",
                    "-q", "--jq", "-t", "--template", "--hostname", "--cache", "-p", "--preview"}
GH_FIELD_OPTIONS = {"-f", "-F", "--field", "--raw-field"}
CURL_BODY = re.compile(r"-[A-Za-z]*[dF].*|--data(?:-raw|-binary|-urlencode|-ascii)?(?:=.*)?|--json(?:=.*)?|--form(?:=.*)?")
SHORT_METHOD = re.compile(r"-[A-Za-z]*X=?(.*)")
JSON_BRANCH = re.compile(r"\"branch\"\s*:\s*\"([^\"]*)\"")
MAIN_NAMES = {"main", "master", "heads/main", "heads/master", "refs/heads/main", "refs/heads/master"}
HIDDEN = re.compile(r"^@|[$`]")  # a value read from a file or a variable is not seen
HEADS_MAIN = re.compile(r"\brefs/heads/(?:main|master)\b")
PROTECTION = re.compile(r"\bbranches/(?:main|master)/protection\b|/rulesets\b")
UNKNOWN = object()


def simple_commands(command):
    """Word lists of the simple commands in `command`."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        words = list(lexer)
    except ValueError:
        return [[w.strip("'\"") for w in part.split()] for part in SEGMENT.split(command)]
    parts, current = [], []
    for word in words:
        if word and set(word) <= SEPARATORS:
            parts.append(current)
            current = []
        else:
            current.append(word)
    parts.append(current)
    return parts


def method_of(words, curl):
    """The HTTP method of a gh api or curl call, as gh and curl choose it."""
    for i, word in enumerate(words):
        nxt = words[i + 1] if i + 1 < len(words) else ""
        short = SHORT_METHOD.fullmatch(word)
        if short:
            return (short.group(1) or nxt).upper()
        if word in ("--method", "--request"):
            return nxt.upper()
        if word.startswith(("--method=", "--request=")):
            return word.split("=", 1)[1].upper()
        if curl and (word in ("-T", "--upload-file") or word.startswith("--upload-file=")):
            return "PUT"
    if curl:
        return "POST" if any(CURL_BODY.fullmatch(w) for w in words) else "GET"
    sends = any(w in GH_FIELD_OPTIONS or w == "--input" or w.startswith(("--field=", "--raw-field=", "--input="))
                or (len(w) > 2 and w[:2] in ("-f", "-F")) for w in words)
    return "POST" if sends else "GET"


def branches_of(words, curl):
    """The branches a contents write names in its body; UNKNOWN if unseen."""
    found = []
    if curl:
        for word in words:
            if word.startswith("@") or word.startswith(("-d@", "--data=@", "--data-binary=@")):
                return UNKNOWN
            found += JSON_BRANCH.findall(word)
        return UNKNOWN if any(HIDDEN.search(b) for b in found) else found
    if "--input" in words or any(w.startswith("--input=") for w in words):
        return UNKNOWN  # gh then sends the fields as the query string
    for i, word in enumerate(words):
        value = None
        if word in GH_FIELD_OPTIONS and i + 1 < len(words):
            value = words[i + 1]
        elif word.startswith(("--field=", "--raw-field=")):
            value = word.split("=", 1)[1]
        elif len(word) > 2 and word[:2] in ("-f", "-F"):
            value = word[2:]
        if value is not None and value.startswith("branch="):
            if HIDDEN.search(value[7:]):
                return UNKNOWN
            found.append(value[7:])
    return found


def gh_endpoint(words):
    """The endpoint argument of `gh ... api ...`, or None if not a gh api call."""
    for i, word in enumerate(words):
        if word.rsplit("/", 1)[-1] == "gh" and "api" in words[i + 1:]:
            rest = words[words.index("api", i + 1) + 1:]
            j = 0
            while j < len(rest):
                if rest[j] in GH_VALUE_OPTIONS:
                    j += 2
                elif rest[j].startswith("-"):
                    j += 1
                else:
                    return rest[j]
            return ""
    return None


def rest_kind(command):
    """The kind of a known GitHub REST write to main in `command`, or None."""
    if not any(key in command for key in KEYWORDS):
        return None
    for words in simple_commands(command):
        endpoint = gh_endpoint(words)
        curl = endpoint is None
        if curl:
            endpoint = " ".join(w for w in words if "api.github.com" in w)
            if not endpoint:
                continue
        method = method_of(words, curl)
        if re.search(r"/auto_merge\b", endpoint) or (
                endpoint.rstrip("/").endswith("graphql") and any("enablePullRequestAutoMerge" in w for w in words)):
            return "merge"
        if "/contents/" in endpoint and method != "GET":
            branches = branches_of(words, curl)
            if branches is UNKNOWN or not branches or any(b in MAIN_NAMES for b in branches):
                return "merge"
        if "git/refs" in endpoint and method != "GET" and any(
                HEADS_MAIN.search(w) or w.startswith("--input") or (w.startswith("ref=") and HIDDEN.search(w[4:]))
                for w in words):
            return "merge"
        if PROTECTION.search(endpoint) and method != "GET":
            return "protect"
    return None


REASONS = {
    "merge": "Merge or write to main: CLAUDE.md allows a merge only on the owner's instruction "
    "naming the PR. Owner, confirm only if you asked for this.",
    "protect": "Change to main's branch protection or rules: only the owner changes them, "
    "on github.com. Owner, confirm only if you asked for this.",
    "deploy": "Deploy/airdrop/devnet: CLAUDE.md («Окружение») keeps it out of the sandbox; "
    "it is a separate task (docs/HOME-DEPLOY.md). Owner, confirm only if you asked for it.",
    "unparsed": "guard.py could not read the tool call, so it asks instead of guessing.",
}


def decide(event):
    tool = event.get("tool_name", "")
    if tool in MERGE_TOOLS:
        return "merge"
    if tool in WRITE_TOOLS:
        branch = str((event.get("tool_input") or {}).get("branch", "")).strip()
        return "merge" if branch in ("", "main", "master", "refs/heads/main", "refs/heads/master") else None
    if tool == "Bash":
        command = (event.get("tool_input") or {}).get("command", "")
        command = re.sub(r"\\\r?\n", " ", command)  # a backslash-newline continues the line
        for pattern, kind in BASH_RULES:
            if pattern.search(command):
                return kind
        return rest_kind(command)
    return None


def answer(kind):
    return json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": REASONS[kind],
        }
    })


def self_test():
    cases = [
        ({"tool_name": "mcp__github__merge_pull_request", "tool_input": {}}, "merge"),
        ({"tool_name": "mcp__github__enable_pr_auto_merge", "tool_input": {}}, "merge"),
        ({"tool_name": "mcp__github__pull_request_read", "tool_input": {}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh pr merge 12 --merge"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "cd x && anchor deploy"}}, "deploy"),
        ({"tool_name": "Bash", "tool_input": {"command": "solana airdrop 2"}}, "deploy"),
        ({"tool_name": "Bash", "tool_input": {"command": "solana program deploy a.so"}}, "deploy"),
        ({"tool_name": "Bash", "tool_input": {"command": "(arcium deploy --x)"}}, "deploy"),
        ({"tool_name": "Bash", "tool_input": {"command": "anchor build && anchor test"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "grep -rn 'anchor deploy' docs"}}, "deploy"),
        ({"tool_name": "Bash", "tool_input": {"command": "cargo test --workspace"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "solana --version"}}, None),
        ({"tool_name": "Read", "tool_input": {"file_path": "docs/HOME-DEPLOY.md"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh -R o/r pr merge 12"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "/usr/bin/gh pr merge 1"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/pulls/12/merge"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api graphql -f query='mutation{mergePullRequest}'"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "git push origin HEAD:main"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "git push -u origin main"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "git push -u origin fix/x"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "git push origin continuity"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "git push origin docs/maintenance"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "git fetch origin main"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "solana -u devnet airdrop 2"}}, "deploy"),
        ({"tool_name": "Bash", "tool_input": {"command": "solana --url devnet program deploy x.so"}}, "deploy"),
        ({"tool_name": "Bash", "tool_input": {"command": "solana config set --url devnet"}}, "deploy"),
        ({"tool_name": "Bash", "tool_input": {"command": "anchor test --provider.cluster devnet"}}, "deploy"),
        ({"tool_name": "Bash", "tool_input": {"command": "cd arcium-psi/tests && npm run test:devnet"}}, "deploy"),
        ({"tool_name": "mcp__github__push_files", "tool_input": {"branch": "main"}}, "merge"),
        ({"tool_name": "mcp__github__create_or_update_file", "tool_input": {"branch": "fix/x"}}, None),
        ({"tool_name": "mcp__github__delete_file", "tool_input": {"branch": "master"}}, "merge"),
        ({"tool_name": "mcp__github__create_or_update_file", "tool_input": {}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/merges -f base=main"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PATCH repos/o/r/git/refs/heads/main"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "curl -X PUT https://api.github.com/repos/o/r/pulls/1/merge"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "SOLANA_RPC_URL=https://api.devnet.solana.com npm test"}}, "deploy"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/pulls/1"}}, None),
        # auto-merge: any mention in a GitHub REST or GraphQL call
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/pulls/12/ccr/auto_merge"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X DELETE repos/o/r/pulls/12/ccr/auto_merge"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/pulls/12/ccr/auto_merge"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "curl -X PUT https://api.github.com/repos/o/r/pulls/1/ccr/auto_merge"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api graphql -f query='mutation{enablePullRequestAutoMerge(input:{})}'"}}, "merge"),
        # file writes through the contents API
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/contents/README.md -f branch=main -f message=x -f content=eA=="}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api --method PUT repos/o/r/contents/a.md -F branch=master -f message=x"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -XPUT repos/o/r/contents/a.md --raw-field branch=refs/heads/main"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/contents/README.md -f message=x -f content=eA=="}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/contents/a.md --input body.json"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X DELETE repos/o/r/contents/README.md -f branch=main -f message=x -f sha=abc"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "curl -X PUT https://api.github.com/repos/o/r/contents/a -d '{\"branch\":\"main\"}'"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/contents/a.md -f branch=fix/x -f message=x"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/contents/main.txt -f branch=docs/main-notes"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "echo branch=fix/x; gh api -X PUT repos/o/r/contents/a -f message=x"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/contents/README.md"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api 'repos/o/r/contents/README.md?ref=main' --jq .sha"}}, None),
        # references and protection
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X POST repos/o/r/git/refs -f ref=refs/heads/main -f sha=abc"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/git/refs -f ref=refs/heads/master -f sha=abc"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/git/refs -f ref=refs/heads/fix/x -f sha=abc"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/branches/main/protection --input p.json"}}, "protect"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X DELETE repos/o/r/branches/main/protection/enforce_admins"}}, "protect"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/rulesets -f name=x"}}, "protect"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/branches/main"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/rulesets"}}, None),
        # ordinary calls of the merge procedure and of review work pass
        ({"tool_name": "Bash", "tool_input": {"command": "gh api 'repos/o/r/commits/abc/check-runs?per_page=100'"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/pulls/12/update-branch -f expected_head_sha=abc"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X POST repos/o/r/pulls/12/ccr/ready_for_review"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/pulls -f title=x -f head=fix/x -f base=main"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT \\\nrepos/o/r/pulls/12/ccr/auto_merge"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api \\\n-X PUT \\\nrepos/o/r/contents/README.md \\\n-f message=x"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT \\\nrepos/o/r/branches/main/protection --input p.json"}}, "protect"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api \\\n-X PUT repos/o/r/pulls/12/merge -f merge_method=merge -f sha=abc"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -f message='docs: a & b' -X PUT repos/o/r/contents/a.md"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X=DELETE repos/o/r/branches/main/protection"}}, "protect"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api --method=PUT repos/o/r/contents/a.md -f message=x"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api \"-XPUT\" repos/o/r/contents/a.md -f message=x"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X=DELETE repos/o/r/contents/a.md -f message=x -f sha=abc"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "curl -sX DELETE https://api.github.com/repos/o/r/rulesets/5"}}, "protect"),
        ({"tool_name": "Bash", "tool_input": {"command": "curl --request DELETE https://api.github.com/repos/o/r/rulesets/5"}}, "protect"),
        ({"tool_name": "Bash", "tool_input": {"command": "curl -sX PUT https://api.github.com/repos/o/r/contents/a -d @body.json"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "curl -T a.json https://api.github.com/repos/o/r/contents/a"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/contents/a.md -f branch=fix/x --input body.json"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/contents/a.md -f message='fix branch=fix/x' -f content=eA=="}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "curl -X PUT 'https://api.github.com/repos/o/r/contents/a?branch=fix/x' -d @body.json"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/contents/a.md -F branch=@b.txt -f message=x"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/contents/a.md --field=branch=main -f message=x"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/contents/a.md -fbranch=fix/x -f message=x"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "curl -X PUT https://api.github.com/repos/o/r/contents/a -d '{\"branch\":\"fix/x\",\"message\":\"m\"}'"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/contents/a -f branch=fix/x -f message=x && gh api -X PUT repos/o/r/contents/b -f message=x"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X=GET repos/o/r/branches/main/protection"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/contents/a.md -f branch=$B -f message=x"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api -X PUT repos/o/r/contents/a.md -f branch=heads/main -f message=x"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/git/refs --input ref.json"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/git/refs -F ref=@ref.txt -f sha=abc"}}, "merge"),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/pulls/12 --jq .auto_merge"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api repos/o/r/issues/5/comments -f body='see /rulesets and /auto_merge and /contents/x'"}}, None),
        ({"tool_name": "Bash", "tool_input": {"command": "gh api 'repos/o/r/commits/abc/check-runs?per_page=100&page=2'"}}, None),
    ]
    failures = [f"{c} -> {decide(c)!r}, expected {e!r}" for c, e in cases if decide(c) != e]
    for failure in failures:
        print(f"SELF-TEST FAIL {failure}")
    print(f"self-test: {len(cases) - len(failures)}/{len(cases)} cases passed")
    return 1 if failures else 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    try:
        event = json.load(sys.stdin)
        kind = decide(event) if isinstance(event, dict) else "unparsed"
    except Exception:  # noqa: BLE001 - any failure to read the call asks
        kind = "unparsed"
    if kind:
        print(answer(kind))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
