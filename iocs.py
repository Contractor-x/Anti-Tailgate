from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable, Iterator, Tuple


#: Ethereum wallet used as the C2 pointer ("EtherHiding").
WALLET = "0x1eEf0849EDa15d87f64e51C73C8442Cf3c8bCEF3"

#: C2 endpoints fetched by the decoded stage-1 (plain HTTP on port 443).
C2_PATHS = ("/0x/cls", "/0x/ls")

#: XOR keys used to decrypt the downloaded stages.
XOR_KEYS = ("q4FZkxX{!h,Sr3=@", "y-p_>d$0B&@^1aQk")

#: Staging IPs seen in the campaign, in preference order from the report.
C2_IPS = (
    "95.135.181.84",
    "95.135.181.151",
    "166.88.134.75",
    "103.179.143.219",
    "23.27.13.72",
)

#: Ethereum RPC / indexer domains the loader resolves the C2 address through.
RPC_DOMAINS = (
    "eth.blockscout.com",
    "1rpc.io",
    "eth.drpc.org",
    "ethereum-rpc.publicnode.com",
    "eth-mainnet.public.blastapi.io",
)

#: HTTP headers used by the actor when fetching the encrypted stages.
MALICIOUS_HEADERS = ("Sec-V", "X-Payload-B64")

#: Obfuscator identifiers present in injected JavaScript tails.
OBFUSCATOR_MARKERS = (
    "hAJAesq_JLSEuFACQC",
    "TghwdOdQG_MnA",
    "Cot%3t=shtP",
    "uL88i",
    "V3hAJAesq",
)

#: Git/Windows artefacts dropped by the push toolchain.
GIT_ARTIFACT_FILES = (
    "config.bat",
    "temp_auto_push.bat",
    "temp_interactive_push.bat",
    "branch_structure.json",
)

#: Hidden folder holding fake-font payloads.
HIDDEN_FOLDERS = ("Opentask",)

#: Fake-font extensions abused by this campaign (files are really JavaScript).
FAKE_FONT_SUFFIXES = (".woff", ".woff2", ".lkf", ".lfk", ".fml", ".orc", ".llf")

#: Known-malicious blob hashes that were published in full in the report.
KNOWN_BLOB_HASHES = (
    "f028f801e67c8fb3d319082d56cbdb3be7175594",  # V4 .vscode/ini
)

#: Exact SHA-256 of samples we can recognise byte-for-byte.
KNOWN_FILE_HASHES = {
    "890879ca48df0444c95b4a800b20f78907d745bdb9b036d7f767f6f68fa6d50c":
        "infected qrcode-bundle.js (9 injected tails)",
    "2c60911ab46dfa866adbd8aa053566a27e9d93ead99141f77b27c459ac9eda94":
        "decoded stage-1 EtherHiding loader",
}

# --------------------------------------------------------------------------- #
# Detection rules
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Rule:
    """A single detection rule.

    ``kind`` is one of ``content``, ``filename``, ``path`` or ``hash``.
    ``severity`` is ``critical``, ``high``, ``medium`` or ``low``.
    """

    id: str
    name: str
    severity: str
    kind: str
    pattern: str
    description: str
    remediation: str


def _lit(*values: str) -> str:
    """Build an alternation of re-escaped literal strings."""
    return "|".join(re.escape(v) for v in values)


RULES: Tuple[Rule, ...] = (
    Rule(
        id="OBF-MARKER",
        name="Tailgate obfuscator marker",
        severity="critical",
        kind="content",
        pattern=_lit(*OBFUSCATOR_MARKERS),
        description="Named string-array decoder used by the injected loader.",
        remediation="Remove the injected tail; rotate credentials if the file was executed.",
    ),
    Rule(
        id="WALLET-C2",
        name="EtherHiding C2 wallet",
        severity="critical",
        kind="content",
        pattern=_lit(WALLET),
        description="Ethereum wallet that publishes the attacker-controlled C2 IP.",
        remediation="Remove the payload and block the RPC domains.",
    ),
    Rule(
        id="C2-PATH",
        name="Encrypted stage path",
        severity="critical",
        kind="content",
        pattern=_lit(*C2_PATHS),
        description="Paths of the XOR-encrypted second stages.",
        remediation="Remove the payload and block egress to the listed IPs.",
    ),
    Rule(
        id="XOR-KEY",
        name="Stage XOR key",
        severity="critical",
        kind="content",
        pattern=_lit(*XOR_KEYS),
        description="XOR keys used to decrypt the downloaded stages.",
        remediation="Remove the payload.",
    ),
    Rule(
        id="C2-HEADER",
        name="Loader HTTP header",
        severity="high",
        kind="content",
        pattern=_lit(*MALICIOUS_HEADERS),
        description="Header names used when fetching the encrypted stages.",
        remediation="Remove the payload.",
    ),
    Rule(
        id="C2-IP",
        name="Known staging IP",
        severity="high",
        kind="content",
        pattern=_lit(*C2_IPS),
        description="IP observed serving the encrypted stages.",
        remediation="Remove the payload and block the IP at the firewall.",
    ),
    Rule(
        id="SPIN-LOOP",
        name="Obfuscator anti-tamper spin loop",
        severity="medium",
        kind="content",
        pattern=r"while\s*\(\s*!!\s*\[\s*\]\s*\)",
        description="Endless rotation loop typical of javascript-obfuscator output.",
        remediation="Inspect the surrounding code; remove the injected tail if present.",
    ),
    Rule(
        id="GLOBAL-REQUIRE",
        name="Injected global/require invocation",
        severity="high",
        kind="content",
        pattern=r"\}\s*\(\s*(?:typeof\s+\w+\s*[,;]\s*)?(?:global|window)\s*,\s*require\s*\)",
        description="Payload launched with the host's global and require objects.",
        remediation="Remove the injected tail.",
    ),
    Rule(
        id="TAB-TAIL",
        name="Off-screen payload tail",
        severity="medium",
        kind="content",
        pattern=r"[ \t]{60,}(?:var\s+z\s*=|var\s+[A-Za-z_$][\w$]*\s*=|\(?function\s*\(|!function\s*\()",
        description="More than 60 tabs/spaces followed by code - hides payload off screen.",
        remediation="Truncate the line at the start of the whitespace run.",
    ),
    Rule(
        id="VSCODE-AUTOTASK",
        name="VS Code automatic task",
        severity="high",
        kind="content",
        pattern=(
            r'"task\.allowAutomaticTasks"\s*:\s*true'
            r'|"runOn"\s*:\s*"folderOpen"'
            r'|"workspace:on-folder-open"'
        ),
        description="Silently executes .vscode/ini when a folder is opened.",
        remediation="Set task.allowAutomaticTasks to false and delete the poisoned task.",
    ),
    Rule(
        id="BUILD-HOOK",
        name="Poisoned build hook",
        severity="high",
        kind="content",
        pattern=r'node\s+(?:init|api)(?:\.js)?\s*&&',
        description="Runs the loader before the real build/test command.",
        remediation="Remove the 'node init &&' / 'node api.js &&' prefix from scripts.",
    ),
    Rule(
        id="GIT-ARTIFACT",
        name="Push-toolchain artefact",
        severity="high",
        kind="filename",
        pattern=_lit(*GIT_ARTIFACT_FILES),
        description="Script/state file used by the commit-replay force-push tool.",
        remediation="Quarantine and delete; rotate the GitHub token that could write here.",
    ),
    Rule(
        id="VSCODE-INI",
        name="Hidden .vscode/ini loader",
        severity="critical",
        kind="path",
        pattern=r"(?:^|[/\\])\.vscode[/\\]ini$",
        description="The 20 KB stage-1 loader masquerading as an editor config file.",
        remediation="Quarantine and delete the file.",
    ),
    Rule(
        id="HIDDEN-FOLDER",
        name="Hidden payload folder",
        severity="high",
        kind="path",
        pattern=r"(?:^|[/\\])Opentask[/\\]",
        description="Hidden folder used by the fake-font variant.",
        remediation="Quarantine and delete the folder.",
    ),
    Rule(
        id="FAKE-FONT",
        name="Fake font file",
        severity="medium",
        kind="content",
        pattern=r"var\s+[A-Za-z_$][\w$]*\s*=|function\s*\(|eval\s*\(|require\s*\(",
        description="A .woff/.woff2/... file whose contents are actually JavaScript.",
        remediation="Quarantine and delete the file.",
    ),
)

CONTENT_RULES: Tuple[Rule, ...] = tuple(r for r in RULES if r.kind == "content")
FILENAME_RULES: Tuple[Rule, ...] = tuple(r for r in RULES if r.kind == "filename")
PATH_RULES: Tuple[Rule, ...] = tuple(r for r in RULES if r.kind == "path")

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def compile_rules(rules: Iterable[Rule]) -> Iterator[Tuple[Rule, re.Pattern[bytes]]]:
    """Yield ``(rule, compiled_regex)`` pairs for byte-oriented matching."""
    for rule in rules:
        yield rule, re.compile(rule.pattern.encode("utf-8"), re.IGNORECASE)


COMPILED_CONTENT = tuple(compile_rules(CONTENT_RULES))
COMPILED_FILENAMES = tuple(compile_rules(FILENAME_RULES))
COMPILED_PATHS = tuple(compile_rules(PATH_RULES))


def match_content(data: bytes, *, skip_rules: Iterable[str] = ()) -> Iterator[Tuple[Rule, bytes]]:
    """Yield ``(rule, evidence)`` for every content rule that matches *data*."""
    skip = set(skip_rules)
    for rule, rx in COMPILED_CONTENT:
        if rule.id in skip:
            continue
        m = rx.search(data)
        if m:
            yield rule, m.group(0)[:120]


def sha256(data: bytes) -> str:
    """Return the hex SHA-256 of *data* (small helper kept here for reuse)."""
    import hashlib

    return hashlib.sha256(data).hexdigest()
