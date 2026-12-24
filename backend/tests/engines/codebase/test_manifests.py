"""Dependency manifests read as package indicators (synthetic manifests only)."""

import json
import time

import pytest

from tervon.engines.codebase.manifests import (
    MAX_MANIFEST_BYTES,
    ManifestError,
    Package,
    indicator_value,
    parse_manifest,
)
from tervon.engines.codebase.rules import RULES


def test_requirements_txt_pinned_only() -> None:
    text = (
        "# comment==1.0\n"
        "requests==2.31.0\n"
        "  Flask[async] == 3.0.0  # web\n"
        "urllib3==2.0.7 ; python_version >= '3.8'\n"
        "numpy==1.26.4 --hash=sha256:abc \\\n"
        "-r other.txt\n"
        "-e git+https://example.invalid/x.git#egg=x\n"
        "--index-url https://example.invalid/simple\n"
        "django>=4.2\n"
        "pytest\n"
        "click==8.1,<9\n"
        "arb===1.0\n"
        "pkg @ https://example.invalid/pkg.whl\n"
        "crlf==1.0\r\n"
    )
    assert parse_manifest("requirements.txt", text) == [
        Package("PyPI", "requests", "2.31.0"),
        Package("PyPI", "Flask", "3.0.0"),
        Package("PyPI", "urllib3", "2.0.7"),
        Package("PyPI", "numpy", "1.26.4"),
        Package("PyPI", "crlf", "1.0"),
    ]


def test_package_json_dependencies_and_dev_dependencies() -> None:
    text = json.dumps(
        {
            "name": "app",
            "version": "1.0.0",
            "dependencies": {"express": "^4.18.2", "@scope/lib": "1.0.0", "odd": 3, "e": ""},
            "devDependencies": {"jest": ">=29 <30"},
            "peerDependencies": {"react": "18.0.0"},
        }
    )
    assert parse_manifest("web/package.json", text) == [
        Package("npm", "express", "^4.18.2"),
        Package("npm", "@scope/lib", "1.0.0"),
        Package("npm", "e", None),
        Package("npm", "jest", ">=29 <30"),
    ]


def test_go_mod_single_lines_and_blocks() -> None:
    text = (
        "module example.invalid/app\n\ngo 1.22\n\n"
        "require golang.org/x/text v0.14.0\n"
        "require (\n"
        "\tgithub.com/a/b v1.2.3\n"
        "\tgithub.com/c/d v0.0.0-20240101000000-abcdef123456 // indirect\n"
        '\t"github.com/q/r" v2.0.0+incompatible\n'
        ")\n"
        "replace (\n\tgithub.com/a/b v1.2.3 => ../b\n)\n"
        "exclude github.com/x/y v1.0.0\n"
        "// require github.com/commented/out v1.0.0\n"
    )
    assert parse_manifest("go.mod", text) == [
        Package("Go", "golang.org/x/text", "v0.14.0"),
        Package("Go", "github.com/a/b", "v1.2.3"),
        Package("Go", "github.com/c/d", "v0.0.0-20240101000000-abcdef123456"),
        Package("Go", "github.com/q/r", "v2.0.0+incompatible"),
    ]


_POM = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId>
      <version>2.0.9</version></dependency>
    <dependency><groupId>junit</groupId><artifactId>junit</artifactId>
      <version>${junit.version}</version><scope>test</scope></dependency>
    <dependency><groupId> com.x </groupId><artifactId>noversion</artifactId></dependency>
    <dependency><artifactId>nogroup</artifactId><version>1</version></dependency>
    <!-- <dependency><groupId>c</groupId><artifactId>c</artifactId></dependency> -->
  </dependencies>
</project>
"""


def test_pom_xml_group_artifact_and_literal_version() -> None:
    assert parse_manifest("java/pom.xml", _POM) == [
        Package("Maven", "org.slf4j:slf4j-api", "2.0.9"),
        Package("Maven", "junit:junit", None),
        Package("Maven", "com.x:noversion", None),
    ]


def test_indicator_value_format() -> None:
    assert indicator_value(Package("PyPI", "requests", "2.31.0")) == "PyPI:requests@2.31.0"
    assert indicator_value(Package("Maven", "junit:junit", None)) == "Maven:junit:junit"


def test_only_exact_manifest_names() -> None:
    assert parse_manifest("requirements-dev.txt", "a==1\n") == []
    assert parse_manifest("a/b/requirements.txt", "a==1\n") == [Package("PyPI", "a", "1")]
    assert parse_manifest("x\\Package.json", '{"dependencies": {"a": "1"}}') == [
        Package("npm", "a", "1")
    ]  # classify reads names case-insensitively, so this does too


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("package.json", "{not json"),
        ("package.json", "[1, 2]"),
        ("package.json", "1" * 5000),  # past Python's integer-digit limit
        ("pom.xml", "<project><dependencies>"),
        ("pom.xml", "not xml at all"),
    ],
)
def test_malformed_manifest_raises_fixed_error(path: str, text: str) -> None:
    with pytest.raises(ManifestError) as caught:
        parse_manifest(path, text)
    assert str(caught.value) == "manifest could not be read"


def test_billion_laughs_and_external_entities_are_rejected_before_parsing() -> None:
    laughs = (
        '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
        + "".join(f'<!ENTITY lol{i} "{f"&lol{i - 1};" * 10}">' for i in range(1, 10))
        + "]><project><dependencies><dependency><groupId>&lol9;</groupId>"
        "<artifactId>a</artifactId></dependency></dependencies></project>"
    ).replace("&lol0;", "&lol;")
    xxe = (
        '<?xml version="1.0"?><!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        "<project><dependencies><dependency><groupId>&x;</groupId><artifactId>a</artifactId>"
        "</dependency></dependencies></project>"
    )
    bare_entity = "<project><!ENTITY x 'y'></project>"
    dep = "<dependency><groupId>&g;</groupId><artifactId>a</artifactId></dependency>"
    # Expat itself refuses the three above; these two it would parse, so only the DTD check
    # rejects them.
    harmless_entity = f'<!DOCTYPE p [<!ENTITY g "made.up">]><project>{dep}</project>'
    plain_doctype = "<!DOCTYPE project><project></project>"
    for text in (laughs, xxe, bare_entity, harmless_entity, plain_doctype):
        t0 = time.perf_counter()
        with pytest.raises(ManifestError):
            parse_manifest("pom.xml", text)
        assert time.perf_counter() - t0 < 1


def test_oversize_manifest_raises_without_parsing() -> None:
    big = '{"dependencies": {' + ", ".join(f'"p{i}": "1"' for i in range(800_000)) + "}}"
    assert len(big) > 10 * MAX_MANIFEST_BYTES  # 10 MB of JSON
    t0 = time.perf_counter()
    with pytest.raises(ManifestError) as caught:
        parse_manifest("package.json", big)
    assert time.perf_counter() - t0 < 0.5
    assert str(caught.value) == "manifest is too large"


def test_deeply_nested_json_and_xml_do_not_crash() -> None:
    deep_json = '{"dependencies": ' + "[" * 400_000 + "]" * 400_000 + "}"
    assert len(deep_json) < MAX_MANIFEST_BYTES
    with pytest.raises(ManifestError):  # json's recursion guard, caught
        parse_manifest("package.json", deep_json)
    deep_xml = "<project>" + "<a>" * 140_000 + "</a>" * 140_000 + "</project>"
    assert len(deep_xml) < MAX_MANIFEST_BYTES
    assert parse_manifest("pom.xml", deep_xml) == []


def test_unprintable_or_overlong_entries_are_not_packages() -> None:
    text = json.dumps(
        {
            "dependencies": {
                "bidi\u202e": "1",
                "ok": "1\u200b",
                "two words": "1",
                "long": "1" * 3000,
                "fine": "2",
            }
        }
    )
    assert parse_manifest("package.json", text) == [Package("npm", "fine", "2")]


def test_large_manifests_parse_in_linear_time() -> None:
    lines = "".join(f"pkg-{i}==1.{i}\n" for i in range(50_000))
    assert len(lines) < MAX_MANIFEST_BYTES
    go = "require (\n" + "".join(f"\tex.invalid/m{i} v1.0.{i}\n" for i in range(30_000)) + ")\n"
    pom = (
        "<project><dependencies>"
        + "<dependency><groupId>g</groupId><artifactId>a</artifactId></dependency>" * 13_000
        + "</dependencies></project>"
    )
    for path, text, n in (
        ("requirements.txt", lines, 50_000),
        ("go.mod", go, 30_000),
        ("pom.xml", pom, 13_000),
    ):
        assert len(text) < MAX_MANIFEST_BYTES
        t0 = time.perf_counter()
        assert len(parse_manifest(path, text)) == n
        assert time.perf_counter() - t0 < 2, path  # about 0.1 s each; tolerant of load


def test_no_vulnerability_claim_anywhere() -> None:
    rule = RULES["code.dependencies"]
    text = " ".join((rule.explanation, rule.remediation, rule.plain)).lower()
    assert "inventory" in rule.explanation.lower() and "inventory" in rule.plain.lower()
    for word in ("vulnerab", "safe", "insecure", "outdated", "risk", "cve", "malicious"):
        assert word not in text, word
    assert rule.cwe is None and rule.severity == "INFO"
