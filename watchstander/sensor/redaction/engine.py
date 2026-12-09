"""Redaction engine for device XML (SEN-07). Deny by default, three layers:

1. Name rule, then path rules (allowlist). Anywhere in the document, an element or attribute
   whose name contains a secret word (secret, password, key, psk, ...; see SECRET_NAME_RE)
   is replaced whole, so a new `<foo-secret>` with a short plain value is never kept.
   A Ruleset names the subtrees Watchstander uses. Inside them: known secret tags
   (phash, serial, ...) are replaced whole, free-text tags are replaced,
   username fields are pseudonymised. Anything outside them is unrecognised: its values become
   [REDACTED:unrecognised] and its tag path (never a value) is counted for the manifest.
2. Value rules, on every value that is kept: PEM blocks, PAN-OS encrypted values, crypt
   hashes, MACs, UUIDs, serial-like numbers, long base64/hex blobs, and IP addresses
   (FW1 untrust address -> [UNTRUST-IP], home networks -> [HOME-NET], public -> [PUBLIC-IP];
   private lab addresses such as 10.20.0.0/16 are kept).
3. Final check (`verify`) on the serialised output with the same detectors plus every
   sensitive value seen during redaction. Any hit raises RedactionFailed: write nothing.
   The exception carries every hit's location (document, tag path, part, length,
   character classes; see locate.py), never the value or any part of it. Known-value hits
   carry no length: it would be the length of a secret. In the JSON manifest, tag-path keys
   under "unrecognised" get the blob detector per '/' segment (TAG_PATH_KEY_RE); everything
   else is checked whole.

Error messages never contain the matched value, only the detector name and its location.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from xml.etree.ElementTree import Element

from ..common import CollectorError
from .locate import Hit, char_classes, json_keys, locate_all
from .pseudonym import Pseudonymizer

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

UNRECOGNISED = "[REDACTED:unrecognised]"
FREE_TEXT = "[REDACTED:free-text]"

# Tags whose whole content is secret or identifying, wherever they appear in a kept subtree.
SECRET_TAGS = frozenset(
    {
        "phash",
        "password",
        "passwd",
        "key",
        "secret",
        "pre-shared-key",
        "authentication-key",
        "community",
        "community-string",
        "authpwd",
        "privpwd",
        "private-key",
        "public-key",
        "certificate",
        "serial",
        "mac-address",
        "uuid",
    }
)
SECRET_NAME = "[REDACTED:secret-name]"
# Any element or attribute name containing one of these words (case-insensitive) is secret,
# wherever it appears, even if it is not in SECRET_TAGS. Checked before the value rules.
SECRET_NAME_RE = re.compile(r"secret|password|passwd|key|psk|community|phash|private", re.I)
# Names that match SECRET_NAME_RE but are known not to be secret. Empty on purpose: no tag or
# attribute in the FR-061 subtrees needs one. Adding a name here is an R3 change.
SECRET_NAME_EXCEPTIONS: frozenset[str] = frozenset()
FREE_TEXT_TAGS = frozenset({"description", "comment"})
# source-user values that are PAN-OS keywords, not usernames.
USER_KEYWORDS = frozenset({"any", "known-user", "unknown", "pre-logon"})

PEM_RE = re.compile(r"-----BEGIN[ A-Z0-9]*-----")
# Assumption: PAN-OS shows master-key-encrypted values as "-AQ==..." (seen on PAN-OS configs).
ENCRYPTED_RE = re.compile(r"-AQ==\S*")
CRYPT_RE = re.compile(r"\$(?:1|2[abxy]|5|6|sha256|sha512)\$\S+")
MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f:.-])(?:[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}"
    r"|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})(?![0-9A-Fa-f:.-])"
)
UUID_RE = re.compile(
    r"(?<![0-9A-Fa-f-])[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}(?![0-9A-Fa-f-])"
)
SERIAL_RE = re.compile(r"(?<![\w-])\d{12,15}(?![\w-])")
BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=_-])")
IPV4_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?(?![\w.])")
IPV6_RE = re.compile(
    r"(?<![\w:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?:/\d{1,3})?(?![\w:.])"
)

KEPT_RANGES: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    )
)
NETMASKS = frozenset(str(ipaddress.IPv4Network(f"0.0.0.0/{n}").netmask) for n in range(33))

# Detectors used by the final check, in order. Name -> pattern.
DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pem", PEM_RE),
    ("encrypted", ENCRYPTED_RE),
    ("hash", CRYPT_RE),
    ("mac", MAC_RE),
    ("uuid", UUID_RE),
    ("serial", SERIAL_RE),
    ("blob", BLOB_RE),
)
# Manifest keys built from element tag paths (Report.unrecognised, written to manifest.json
# under "unrecognised" -> document): ASCII tag names joined by '/', optionally ending in
# '@attr' or '#text'. For these keys only, the blob detector checks each '/' segment on its
# own, because '/' is a blob character and real paths such as
# config/devices/entry/vsys/entry/profiles are 40+ characters (mon1, 2026-12-08, 0.2.1).
# A key with any other character gets the whole-string check. Changing this is R3.
_TAG_NAME = r"[A-Za-z_][A-Za-z0-9_.:-]*"
TAG_PATH_KEY_RE = re.compile(rf"{_TAG_NAME}(?:/{_TAG_NAME})*(?:@{_TAG_NAME}|#text)?")
TAG_PATH_KEY_PARENT = "unrecognised"
KNOWN_VALUE = "known-value"  # detector name for sensitive literals seen during redaction
MIN_LITERAL = 6  # shorter sensitive literals are not searched for (too many false hits)


class RedactionFailed(CollectorError):
    """The final check found something sensitive in the output. Nothing may be written."""

    def __init__(self, detector: str, hits: tuple[Hit, ...] = ()) -> None:
        super().__init__("redaction-failed")
        self.detector = detector
        self.hits = hits


@dataclass(frozen=True)
class Ruleset:
    """Path rules for one document. Paths are tag names joined by '/', from the root tag."""

    name: str
    root: str
    keep_subtrees: tuple[str, ...]
    keep_ancestor_attrs: frozenset[tuple[str, str]] = frozenset()
    user_attrs: frozenset[tuple[str, str]] = frozenset()
    user_text: frozenset[str] = frozenset()
    user_path_text: frozenset[str] = frozenset()
    redact_text: frozenset[str] = frozenset()
    ancestors: frozenset[str] = field(init=False)

    def __post_init__(self) -> None:
        anc = set()
        for path in self.keep_subtrees:
            parts = path.split("/")
            anc.update("/".join(parts[:i]) for i in range(1, len(parts)))
        object.__setattr__(self, "ancestors", frozenset(anc))


@dataclass
class Report:
    counts: Counter[str] = field(default_factory=Counter)
    unrecognised: Counter[str] = field(default_factory=Counter)


class Redactor:
    """Redacts documents in place. One Redactor per snapshot run, so pseudonyms and the
    sensitive-value list are shared across the system info, config and log documents."""

    def __init__(
        self,
        pseudonymizer: Pseudonymizer,
        home_networks: Iterable[IPNetwork] = (),
        untrust_ips: Iterable[IPAddress] = (),
    ) -> None:
        self._pseudo = pseudonymizer
        self._home = tuple(home_networks)
        self._untrust: set[IPAddress] = set(untrust_ips)
        self._usernames: set[str] = set()
        self._sensitive: set[str] = set()
        self.reports: dict[str, Report] = {}
        self._report = Report()

    # --- setup --------------------------------------------------------------------------

    def learn_untrust(self, config: Element, zones: Iterable[str]) -> int:
        """Find the addresses of interfaces in the untrust zone(s) of a raw <config>.

        Returns how many interface addresses could not be resolved (e.g. an address object
        name instead of a literal, or DHCP); those fall back to the home/public IP rules.
        """
        zones = set(zones)
        ifaces: set[str] = set()
        for zone in config.iterfind("devices/entry/vsys/entry/zone/entry"):
            if zone.get("name") in zones:
                ifaces.update(
                    (m.text or "").strip() for m in zone.iterfind("network/layer3/member")
                )
        unresolved = 0
        for root in config.iterfind("devices/entry/network/interface"):
            for entry in root.iter("entry"):
                if entry.get("name") not in ifaces:
                    continue
                for ip in [*entry.iterfind("layer3/ip/entry"), *entry.iterfind("ip/entry")]:
                    try:
                        addr = ipaddress.ip_interface(ip.get("name", "")).ip
                    except ValueError:
                        unresolved += 1
                        continue
                    self._untrust.add(addr)
                    self._sensitive.add(str(addr))
        return unresolved

    # --- redaction ----------------------------------------------------------------------

    def redact(self, root: Element, rules: Ruleset) -> Element:
        if root.tag != rules.root:
            raise CollectorError("parse")
        self._report = self.reports.setdefault(rules.name, Report())
        self._collect_usernames(root, rules)
        self._walk(root, root.tag, rules, in_keep=False)
        return root

    def _collect_usernames(self, root: Element, rules: Ruleset) -> None:
        def visit(el: Element, path: str) -> None:
            for attr, value in el.attrib.items():
                if (path, attr) in rules.user_attrs and value.strip():
                    self._usernames.add(value.strip())
            if path in rules.user_text and el.text and el.text.strip():
                name = el.text.strip()
                if name not in USER_KEYWORDS:
                    self._usernames.add(name)
            for child in el:
                visit(child, f"{path}/{child.tag}")

        visit(root, root.tag)

    def _walk(self, el: Element, path: str, rules: Ruleset, in_keep: bool) -> None:
        if el.tag not in SECRET_TAGS and self._secret_name_element(el):
            return
        if in_keep or path in rules.keep_subtrees:
            self._kept(el, path, rules)
            return
        if path not in rules.ancestors:
            self._replace(el, UNRECOGNISED)
            self._report.unrecognised[path] += 1
            return
        for attr, value in list(el.attrib.items()):
            if self._secret_name_attr(el, attr, value):
                continue
            if (path, attr) in rules.keep_ancestor_attrs:
                el.set(attr, self._value(value))
            else:
                el.set(attr, UNRECOGNISED)
                self._report.unrecognised[f"{path}@{attr}"] += 1
        if el.text and el.text.strip():
            el.text = UNRECOGNISED
            self._report.unrecognised[f"{path}#text"] += 1
        for child in el:
            self._walk(child, f"{path}/{child.tag}", rules, in_keep=False)

    def _kept(self, el: Element, path: str, rules: Ruleset) -> None:
        tag = el.tag
        if tag in SECRET_TAGS:
            if (el.text or "").strip() or len(el) or el.attrib:
                self._remember_secret(el)
                self._replace(el, f"[REDACTED:{tag}]")
                self._report.counts[tag] += 1
            return
        if self._secret_name_element(el):
            return
        if tag in FREE_TEXT_TAGS or path in rules.redact_text:
            if (el.text or "").strip() or len(el):
                self._replace(el, FREE_TEXT)
                self._report.counts["free-text"] += 1
            return
        for attr, value in list(el.attrib.items()):
            if self._secret_name_attr(el, attr, value):
                continue
            if (path, attr) in rules.user_attrs:
                el.set(attr, self._user(value))
            else:
                el.set(attr, self._value(value))
        if el.text and el.text.strip():
            if path in rules.user_text:
                el.text = self._user(el.text)
            elif path in rules.user_path_text:
                el.text = self._value(self._users_in_text(el.text))
            else:
                el.text = self._value(el.text)
        for child in el:
            self._kept(child, f"{path}/{child.tag}", rules)

    @staticmethod
    def _is_secret_name(name: str) -> bool:
        return name not in SECRET_NAME_EXCEPTIONS and SECRET_NAME_RE.search(name) is not None

    def _secret_name_element(self, el: Element) -> bool:
        """Replace el whole if its name is secret-like. True if the name matched."""
        if not self._is_secret_name(el.tag):
            return False
        if (el.text or "").strip() or len(el) or el.attrib:
            self._remember_secret(el)
            self._replace(el, SECRET_NAME)
            self._report.counts["secret-name"] += 1
        return True

    def _secret_name_attr(self, el: Element, attr: str, value: str) -> bool:
        """Replace one attribute if its name is secret-like. True if the name matched."""
        if not self._is_secret_name(attr):
            return False
        if value.strip():
            self._remember_tokens(value)
            el.set(attr, SECRET_NAME)
            self._report.counts["secret-name"] += 1
        return True

    @staticmethod
    def _replace(el: Element, text: str) -> None:
        tail = el.tail
        el.clear()
        el.text = text
        el.tail = tail

    def _remember_secret(self, el: Element) -> None:
        for value in [*el.itertext(), *(v for e in el.iter() for v in e.attrib.values())]:
            self._remember_tokens(value)

    def _remember_tokens(self, text: str) -> None:
        for token in text.split():
            if len(token) >= MIN_LITERAL:
                self._sensitive.add(token)

    def _user(self, value: str) -> str:
        name = value.strip()
        if not name or name in USER_KEYWORDS:
            return value
        self._report.counts["username"] += 1
        return self._pseudo.user(name)

    def _users_in_text(self, text: str) -> str:
        """Pseudonymise known usernames inside free text (config log `path`), whole tokens
        only, plus the token after a `users`/`user` path element."""
        for name in sorted(self._usernames, key=len, reverse=True):
            pattern = re.compile(rf"(?<![\w.@\\-]){re.escape(name)}(?![\w.@\\-])")
            text, n = pattern.subn(self._pseudo.user(name), text)
            if n:
                self._report.counts["username"] += n

        def after_users(m: re.Match[str]) -> str:
            name = m.group(2)
            if name.startswith("user-") or name in USER_KEYWORDS:
                return m.group(0)
            self._usernames.add(name)
            self._report.counts["username"] += 1
            return m.group(1) + self._pseudo.user(name)

        return re.sub(r"(\busers?\s+)([^\s\]'\"]+)", after_users, text)

    def _value(self, value: str) -> str:
        counts = self._report.counts
        if PEM_RE.search(value):
            counts["pem"] += 1
            return "[REDACTED:pem]"
        for name, pattern, placeholder in (
            ("encrypted", ENCRYPTED_RE, "[REDACTED:encrypted]"),
            ("hash", CRYPT_RE, "[REDACTED:hash]"),
            ("mac", MAC_RE, "[MAC]"),
            ("uuid", UUID_RE, "[REDACTED:uuid]"),
            ("serial", SERIAL_RE, "[REDACTED:serial]"),
            ("blob", BLOB_RE, "[REDACTED:blob]"),
        ):
            value, n = pattern.subn(self._remembered(placeholder), value)
            if n:
                counts[name] += n
        value = IPV4_RE.sub(self._ip_sub, value)
        return IPV6_RE.sub(self._ip_sub, value)

    def _remembered(self, placeholder: str):
        def sub(m: re.Match[str]) -> str:
            if len(m.group(0)) >= MIN_LITERAL:
                self._sensitive.add(m.group(0))
            return placeholder

        return sub

    def _ip_sub(self, m: re.Match[str]) -> str:
        try:
            ip = ipaddress.ip_address(m.group(1))
        except ValueError:
            return m.group(0)
        label = self._classify(ip)
        if label is None:
            return m.group(0)
        self._report.counts[label.strip("[]").lower()] += 1
        self._sensitive.add(str(ip))
        return label

    def _classify(self, ip: IPAddress) -> str | None:
        if ip in self._untrust:
            return "[UNTRUST-IP]"
        if any(ip.version == n.version and ip in n for n in self._home):
            return "[HOME-NET]"
        if ip.is_unspecified or (ip.version == 4 and str(ip) in NETMASKS):
            return None
        if any(ip.version == n.version and ip in n for n in KEPT_RANGES):
            return None
        return "[PUBLIC-IP]"

    # --- final check --------------------------------------------------------------------

    def verify(self, text: str, document: str = "document", fmt: str = "xml") -> None:
        """Raise RedactionFailed if the serialised output still holds anything sensitive.

        Every hit is collected and located (fmt "xml" or "json"). `detector` on the exception
        is the first hit in detector order: the patterns, then "ip", then "known-value".
        """
        spans: list[tuple[str, int, int]] = []
        for name, pattern in DETECTORS:
            if name == "blob" and fmt == "json":
                spans.extend((name, start, end) for start, end in _json_blob_spans(text))
            else:
                spans.extend((name, m.start(), m.end()) for m in pattern.finditer(text))
        for regex in (IPV4_RE, IPV6_RE):
            for m in regex.finditer(text):
                try:
                    ip = ipaddress.ip_address(m.group(1))
                except ValueError:
                    continue
                if self._classify(ip) is not None:
                    spans.append(("ip", m.start(), m.end()))
        for literal in sorted(self._sensitive):
            if len(literal) < MIN_LITERAL:
                continue
            i = text.find(literal)
            while i != -1:
                spans.append((KNOWN_VALUE, i, i + len(literal)))
                i = text.find(literal, i + 1)
        if not spans:
            return
        places = locate_all(text, [(start, end) for _, start, end in spans], fmt)
        hits = tuple(
            Hit(
                name,
                document,
                path,
                part,
                None if name == KNOWN_VALUE else end - start,
                char_classes(text[start:end]),
            )
            for (name, start, end), (path, part) in zip(spans, places, strict=True)
        )
        raise RedactionFailed(spans[0][0], hits)


def _tag_path_keys(text: str) -> list[tuple[int, int]]:
    """Spans of the JSON keys directly under "unrecognised" -> <document> that are tag paths.
    On any parse problem, none: every key then gets the whole-string blob check."""
    try:
        return [
            (start, end)
            for start, end, path in json_keys(text)
            if len(path) == 2
            and path[0] == TAG_PATH_KEY_PARENT
            and TAG_PATH_KEY_RE.fullmatch(text, start, end)
        ]
    except Exception:
        return []


def _json_blob_spans(text: str) -> list[tuple[int, int]]:
    """BLOB_RE hits in a JSON text. Tag-path keys are checked one '/' segment at a time;
    the rest of the text (other keys, all values) is checked whole, as before."""
    keys = _tag_path_keys(text)
    spans = [
        (m.start(), m.end())
        for m in BLOB_RE.finditer(text)
        if not any(ks <= m.start() and m.end() <= ke for ks, ke in keys)
    ]
    for ks, ke in keys:
        pos = ks
        for segment in text[ks:ke].split("/"):
            spans.extend((pos + m.start(), pos + m.end()) for m in BLOB_RE.finditer(segment))
            pos += len(segment) + 1
    return sorted(spans)
