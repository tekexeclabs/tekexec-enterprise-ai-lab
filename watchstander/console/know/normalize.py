"""KNOW-01: normalize the product/version text that hello_inventory collects.

Turns a row such as ("PA-220", "PAN-OS 9.1.15-h1") into an internal product key, parsed
version parts, a comparable ordering and a list of NVD CPE 2.3 candidates.

Standard library only; no imports from `sensor`. Deterministic: no I/O, no randomness.
CPE forms used here were verified against NVD on 2026-12-11; do not add CPEs without a
verified source (Dell R730 BIOS has none: the curated table KNOW-06 covers it).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import total_ordering

MAX_INPUT = 64


class VersionError(ValueError):
    """The text does not match the version grammar of its scheme."""


# --- grammars ---------------------------------------------------------------------------

_PANOS_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:-h(\d+))?")
# 15.0(2)SE10a, 15.0(2a)SE9, 12.4(25). Train is all upper or all lower case, so that
# "15.0(2)SEa" (a respin letter without a rebuild number) is rejected, not read as train SEA.
_IOS_RE = re.compile(r"(\d+)\.(\d+)\((\d+)([a-z]?)\)([A-Z]+|[a-z]+)?(?:(\d+)([a-z])?)?")
_DOTTED_RE = re.compile(r"\d+(?:\.\d+){1,3}")
# Proxmox: 9.3.1 or package-style 7.2-3.
_PVE_RE = re.compile(r"(\d+)\.(\d+)(?:[.-](\d+))?")


def _check_text(text: str) -> str:
    if not isinstance(text, str):
        raise VersionError("not-text")
    text = text.strip()
    if not text or len(text) > MAX_INPUT or not text.isprintable():
        raise VersionError("bad-text")
    return text


@total_ordering
@dataclass(frozen=True, eq=False)
class Version:
    scheme: str  # "panos" | "ios" | "dotted" | "pve"
    raw: str
    release: tuple[int, ...]
    hotfix: int | None = None  # PAN-OS -hN
    throttle: str = ""  # IOS letter inside the parentheses: 15.0(2a)
    train: str = ""  # IOS, upper case: "SE"
    rebuild: int | None = None  # IOS: SE10 -> 10
    respin: str = ""  # IOS, lower case: SE10a -> "a"
    _key: tuple = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.scheme == "panos":
            key: tuple = (*self.release, self.hotfix or 0)
        elif self.scheme == "ios":
            key = (*self.release, -1 if self.rebuild is None else self.rebuild, self.respin)
        else:  # dotted, pve: 2.19 == 2.19.0, 7.2-3 == 7.2.3
            rel = list(self.release)
            while len(rel) > 1 and rel[-1] == 0:
                rel.pop()
            key = tuple(rel)
        object.__setattr__(self, "_key", key)

    def _group(self) -> tuple[str, ...]:
        """Versions are comparable only within one group."""
        if self.scheme == "ios":
            return (self.scheme, self.train, self.throttle)
        return (self.scheme,)

    def _check(self, other: object) -> Version:
        if not isinstance(other, Version):
            raise TypeError("not a Version")
        if self._group() != other._group():
            raise TypeError(f"cannot compare {self.raw!r} with {other.raw!r}")
        return other

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version) or self._group() != other._group():
            return NotImplemented
        return self._key == other._key

    def __lt__(self, other: object) -> bool:
        return self._key < self._check(other)._key

    def __hash__(self) -> int:
        return hash((self._group(), self._key))


def parse_version(scheme: str, text: str) -> Version:
    """Parse `text` under `scheme`. Raises VersionError if it does not match."""
    text = _check_text(text)
    if scheme == "panos":
        m = _PANOS_RE.fullmatch(text)
        if not m:
            raise VersionError("panos")
        hotfix = None if m[4] is None else int(m[4])
        return Version("panos", text, (int(m[1]), int(m[2]), int(m[3])), hotfix=hotfix)
    if scheme == "ios":
        m = _IOS_RE.fullmatch(text)
        if not m:
            raise VersionError("ios")
        return Version(
            "ios",
            text,
            (int(m[1]), int(m[2]), int(m[3])),
            throttle=m[4],
            train=(m[5] or "").upper(),
            rebuild=None if m[6] is None else int(m[6]),
            respin=m[7] or "",
        )
    if scheme == "dotted":
        if not _DOTTED_RE.fullmatch(text):
            raise VersionError("dotted")
        return Version("dotted", text, tuple(int(p) for p in text.split(".")))
    if scheme == "pve":
        m = _PVE_RE.fullmatch(text)
        if not m:
            raise VersionError("pve")
        return Version("pve", text, tuple(int(g) for g in m.groups() if g is not None))
    raise VersionError("scheme")


# --- products and CPE candidates -----------------------------------------------------------

# key -> (scheme, [(part, vendor, product), ...]). Only NVD names verified on 2026-12-11.
PRODUCTS: dict[str, tuple[str, tuple[tuple[str, str, str], ...]]] = {
    "paloaltonetworks:pan-os": ("panos", (("o", "paloaltonetworks", "pan-os"),)),
    "cisco:ios": ("ios", (("o", "cisco", "ios"),)),
    "dell:idrac8": (
        "dotted",
        (
            ("o", "dell", "idrac8_firmware"),
            ("o", "dell", "integrated_dell_remote_access_controller_8_firmware"),
        ),
    ),
    "dell:idrac": ("dotted", ()),  # generation unknown: no CPE
    "dell:poweredge_r730_bios": ("dotted", ()),  # no verified CPE: KNOW-06
    "dell:poweredge_bios": ("dotted", ()),
    "proxmox:virtual_environment": ("pve", (("a", "proxmox", "virtual_environment"),)),
}


def _cpe_escape(value: str) -> str:
    return "".join(c if c.isalnum() or c in "._-" else "\\" + c for c in value)


def cpe_candidates(key: str, version: Version) -> tuple[str, ...]:
    _scheme, names = PRODUCTS[key]
    if version.scheme == "panos":
        ver = ".".join(str(n) for n in version.release)
        update = "-" if version.hotfix is None else f"h{version.hotfix}"
    else:
        ver, update = _cpe_escape(version.raw.lower()), "*"
    return tuple(
        f"cpe:2.3:{part}:{vendor}:{product}:{ver}:{update}:*:*:*:*:*:*"
        for part, vendor, product in names
    )


@dataclass(frozen=True)
class Product:
    key: str
    raw_version: str
    version: Version | None
    cpes: tuple[str, ...] = ()
    error: str | None = None  # short class: "unparsed", "unrecognised"


def _product(key: str, raw: str) -> Product:
    scheme, _names = PRODUCTS[key]
    try:
        version = parse_version(scheme, raw)
    except VersionError:
        return Product(key, raw, None, (), "unparsed")
    return Product(key, version.raw, version, cpe_candidates(key, version))


_IDRAC_CELL_RE = re.compile(r"iDRAC (\S+) / BIOS (\S+)")


def normalize_row(model: str, version_cell: str) -> tuple[Product, ...]:
    """Normalize one hello_inventory row (model, version cell). Never raises."""
    model = model.strip() if isinstance(model, str) else ""
    cell = version_cell.strip() if isinstance(version_cell, str) else ""
    if cell.startswith("PAN-OS "):
        return (_product("paloaltonetworks:pan-os", cell[len("PAN-OS ") :]),)
    if cell.startswith("IOS "):
        return (_product("cisco:ios", cell[len("IOS ") :]),)
    m = _IDRAC_CELL_RE.fullmatch(cell)
    if m:
        r730 = model == "PowerEdge R730"  # verified: iDRAC8 release notes list the R730
        return (
            _product("dell:idrac8" if r730 else "dell:idrac", m[1]),
            _product("dell:poweredge_r730_bios" if r730 else "dell:poweredge_bios", m[2]),
        )
    if model.startswith("Proxmox VE"):
        return (_product("proxmox:virtual_environment", cell),)
    return (Product("unknown", cell, None, (), "unrecognised"),)


# --- CVE IDs (KNOW-05) --------------------------------------------------------------------

CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")


def normalize_cve(value: object) -> str | None:
    """ "  cve-2024-3400 " -> "CVE-2024-3400"; None for anything that is not a CVE ID."""
    if not isinstance(value, str):
        return None
    text = value.strip().upper()
    return text if CVE_RE.fullmatch(text) else None
