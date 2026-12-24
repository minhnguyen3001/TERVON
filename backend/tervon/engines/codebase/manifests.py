"""Read the packages named in dependency manifests (never fetches or installs anything).

Only these file names, at any depth, compared case-insensitively like files.classify:
- requirements.txt: `name==version` lines only (extras dropped, `; markers`, `# comments` and
  options after the version ignored); unpinned, `-r`/`-e`/option and URL lines are not packages.
- package.json: `dependencies` and `devDependencies`, the version string as written; entries
  whose version is not a string are not packages.
- go.mod: `require` lines and blocks (`// indirect` ones included); replace/exclude are not.
- pom.xml: every `<dependency>` with a groupId and an artifactId, named `groupId:artifactId`;
  its version only when written out (no `${`).

Bounds: a manifest over MAX_MANIFEST_BYTES characters is refused before parsing. XML is parsed
by the stdlib only after any `<!DOCTYPE` or `<!ENTITY` was refused, so no entity is ever
declared or expanded (the str is fed to expat as UTF-8, its encoding declaration ignored, so
the check sees what expat sees). JSON and XML nesting is bounded by json's recursion guard
and by ElementTree's iterative walk. A name with whitespace or an unprintable character, a
version with an unprintable character, or an indicator value over 2,048 characters (the
database column) is not a package. Errors carry fixed messages, never input text.
"""

import json
import re
import xml.etree.ElementTree as ET
from pathlib import PurePosixPath
from typing import Any, NamedTuple

MAX_MANIFEST_BYTES = 1_000_000
MAX_PACKAGES = 5000  # different packages per repository
# The values' size as the child's JSON reply writes them (ensure_ascii: a non-ASCII character
# costs 6 or 12 bytes), well under isolation.MAX_REPLY_BYTES (16 MiB) with the findings.
MAX_PACKAGE_REPLY_BYTES = 4_000_000
_MAX_VALUE = 2048

# One pinned requirement per line: name, optional [extras], ==, a version that ends the token.
_PINNED = re.compile(
    r"^[ \t]*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]\n]*\])?[ \t]*==[ \t]*"
    r"([A-Za-z0-9][A-Za-z0-9.*+!_-]*)(?=[ \t\r;#\\]|$)",
    re.MULTILINE,
)


class Package(NamedTuple):
    ecosystem: str  # OSV ecosystem name: PyPI, npm, Go, Maven
    name: str
    version: str | None


class ManifestError(Exception):
    """Fixed message: never text from the manifest."""

    def __init__(self, message: str = "manifest could not be read") -> None:
        super().__init__(message)


def indicator_value(package: Package) -> str:
    """`ecosystem:name@version`, or `ecosystem:name` when the version is not known."""
    head = f"{package.ecosystem}:{package.name}"
    return head if package.version is None else f"{head}@{package.version}"


def parse_manifest(path: str, text: str) -> list[Package]:
    """Packages of one manifest in file order; [] for a file that is not a manifest. Raises
    ManifestError for a manifest that is too large, malformed or (XML) declares a DTD."""
    reader = _READERS.get(PurePosixPath(path.replace("\\", "/")).name.lower())
    if reader is None:
        return []
    if len(text) > MAX_MANIFEST_BYTES:
        raise ManifestError("manifest is too large")
    return [p for p in reader(text) if _is_package(p)]


def _is_package(p: Package) -> bool:
    name_ok = p.name.isprintable() and " " not in p.name  # isprintable: no other whitespace
    version_ok = p.version is None or p.version.isprintable()
    return bool(p.name) and name_ok and version_ok and len(indicator_value(p)) <= _MAX_VALUE


def _requirements(text: str) -> list[Package]:
    return [Package("PyPI", m[1], m[2]) for m in _PINNED.finditer(text)]


def _package_json(text: str) -> list[Package]:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):  # ValueError covers JSONDecodeError and digit limits
        raise ManifestError() from None
    if not isinstance(data, dict):
        raise ManifestError()
    out = []
    for key in ("dependencies", "devDependencies"):
        deps: Any = data.get(key)
        if isinstance(deps, dict):
            out += [Package("npm", n, v or None) for n, v in deps.items() if isinstance(v, str)]
    return out


def _go_mod(text: str) -> list[Package]:
    out = []
    block = None  # the keyword of the ( ... ) block we are in
    for raw in text.splitlines():
        words = raw.split("//", 1)[0].split()  # `// indirect` and other comments dropped
        if not words:
            continue
        if block is not None:
            if words[0] == ")":
                block = None
            elif block == "require" and len(words) >= 2:
                out.append(Package("Go", words[0].strip('"'), words[1]))
        elif len(words) == 2 and words[1] == "(":
            block = words[0]
        elif words[0] == "require" and len(words) >= 3:
            out.append(Package("Go", words[1].strip('"'), words[2]))
    return out


def _local(tag: object) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""  # drop the {namespace}


def _pom_xml(text: str) -> list[Package]:
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ManifestError()  # refused before parsing: no entity is ever declared
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, RecursionError):
        raise ManifestError() from None
    out = []
    for element in root.iter():  # iterative, so deep nesting is fine
        if _local(element.tag) != "dependency":
            continue
        fields = {_local(c.tag): (c.text or "").strip() for c in element}
        group, artifact = fields.get("groupId"), fields.get("artifactId")
        if group and artifact:
            version = fields.get("version") or None
            if version is not None and "${" in version:
                version = None  # a property, not written out
            out.append(Package("Maven", f"{group}:{artifact}", version))
    return out


_READERS = {
    "requirements.txt": _requirements,
    "package.json": _package_json,
    "go.mod": _go_mod,
    "pom.xml": _pom_xml,
}
