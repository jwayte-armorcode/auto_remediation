"""
Deterministic fixer for SCA / dependency vulnerability findings.

Handles version bumps in common manifest files:
  - package.json (npm/yarn)
  - requirements.txt (pip)
  - pom.xml (Maven)
  - build.gradle (Gradle)
  - Gemfile (Ruby)
  - go.mod (Go)
"""

import re
from .base import BaseFixer, FixResult

# SCA tool names as they appear in ArmorCode's `source` field
SCA_SOURCES = {
    "dependabot", "github dependabot", "snyk", "snyk open source",
    "whitesource", "mend", "mend sca", "black duck", "blackduck",
    "sonatype", "nexus iq", "jfrog xray", "xray", "trivy",
    "grype", "npm audit", "yarn audit", "pip-audit", "safety",
    "owasp dependency-check", "dependency-check",
}

# Map manifest filenames to their bump function
MANIFEST_FILES = {
    "package.json", "package-lock.json",
    "requirements.txt", "Pipfile", "setup.py", "setup.cfg", "pyproject.toml",
    "pom.xml",
    "build.gradle", "build.gradle.kts",
    "Gemfile", "Gemfile.lock",
    "go.mod", "go.sum",
    "Cargo.toml",
    "composer.json",
}


def _extract_package_and_version(finding: dict):
    """
    Extract (package_name, vulnerable_version, fixed_version) from a finding.

    ArmorCode findings from SCA tools typically include:
      - title: "CVE-2024-XXXX in lodash < 4.17.21"
      - description: contains package name and version info
      - remediation: "Upgrade lodash to version 4.17.21 or later"
      - componentName / packageName: direct field if available
      - componentVersion: current vulnerable version
    """
    pkg_name = None
    vuln_version = None
    fixed_version = None

    # Direct fields (some tools populate these)
    pkg_name = (
        finding.get("componentName")
        or finding.get("packageName")
        or finding.get("component")
        or finding.get("library")
    )
    vuln_version = (
        finding.get("componentVersion")
        or finding.get("packageVersion")
        or finding.get("currentVersion")
    )

    # Try to extract fixed version from remediation text
    remediation = finding.get("remediation", "") or ""
    title = finding.get("title", "") or ""
    description = finding.get("description", "") or ""

    # Pattern: "Upgrade X to version Y" or "Update X to Y" or "Bump to Y"
    for text in [remediation, description, title]:
        if fixed_version:
            break
        # Match "upgrade/update/bump [anything] to [version] X.Y.Z"
        m = re.search(
            r'(?:upgrade|update|bump)\s+.*?(?:to\s+)?(?:version\s+)?(\d+\.\d+[\w.\-]*)',
            text, re.IGNORECASE
        )
        if m:
            fixed_version = m.group(1)

    # Pattern: "X >= Y" or "X > Y"
    if not fixed_version:
        for text in [remediation, description]:
            m = re.search(r'>=?\s*(\d+\.\d+[\w.\-]*)', text)
            if m:
                fixed_version = m.group(1)
                break

    # Try to extract package name from title if not already found
    # Pattern: "CVE-XXXX-XXXX in package_name" or "Vulnerability in package_name"
    if not pkg_name:
        m = re.search(r'(?:CVE-\d{4}-\d+|vulnerability|vuln)\s+in\s+(\S+)', title, re.IGNORECASE)
        if m:
            pkg_name = m.group(1).strip(".,;:")

    # Pattern: "package_name < version"
    if not pkg_name:
        m = re.search(r'(\S+)\s*<\s*\d+\.\d+', title)
        if m:
            pkg_name = m.group(1).strip(".,;:")

    return pkg_name, vuln_version, fixed_version


def _guess_manifest_path(finding: dict):
    """Guess the manifest file path from finding data."""
    # Check if the finding directly references a manifest file
    for key in ("filePath", "file_path", "fileName", "path", "location"):
        val = finding.get(key, "")
        if val and any(val.endswith(m) or ("/" + m) in val for m in MANIFEST_FILES):
            return val

    # Check asset details
    asset = finding.get("assetDetails", {})
    if isinstance(asset, dict):
        for key in ("filePath", "path", "fileName"):
            val = asset.get(key, "")
            if val and any(val.endswith(m) or ("/" + m) in val for m in MANIFEST_FILES):
                return val

    return None


def _bump_package_json(content: str, package: str, new_version: str) -> str:
    """Bump a dependency version in package.json."""
    # Match "package": "^1.2.3" or "package": "~1.2.3" or "package": "1.2.3"
    pattern = re.compile(
        r'("' + re.escape(package) + r'"\s*:\s*")([~^]?)[\d][\w.\-]*([""])',
        re.IGNORECASE
    )
    new_content, count = pattern.subn(lambda m: f'{m.group(1)}{m.group(2)}{new_version}{m.group(3)}', content)
    if count == 0:
        # Try without version prefix
        pattern2 = re.compile(
            r'("' + re.escape(package) + r'"\s*:\s*")[^"]*(")',
            re.IGNORECASE
        )
        new_content, count = pattern2.subn(lambda m: f'{m.group(1)}{new_version}{m.group(2)}', content)
    return new_content


def _bump_requirements_txt(content: str, package: str, new_version: str) -> str:
    """Bump a pinned version in requirements.txt."""
    # Match package==1.2.3 or package>=1.2.3 or package~=1.2.3
    pattern = re.compile(
        r'^(' + re.escape(package) + r'\s*(?:==|>=|~=|<=|!=)\s*)[\d][\w.\-]*',
        re.MULTILINE | re.IGNORECASE
    )
    return pattern.sub(lambda m: f'{m.group(1)}{new_version}', content)


def _bump_pom_xml(content: str, package: str, new_version: str) -> str:
    """Bump a dependency version in pom.xml. Package format: groupId:artifactId or just artifactId."""
    artifact = package.split(":")[-1] if ":" in package else package
    # Find <artifactId>X</artifactId> followed by <version>Y</version>
    pattern = re.compile(
        r'(<artifactId>\s*' + re.escape(artifact) + r'\s*</artifactId>\s*'
        r'<version>)[^<]*(</version>)',
        re.IGNORECASE
    )
    return pattern.sub(lambda m: f'{m.group(1)}{new_version}{m.group(2)}', content)


def _bump_build_gradle(content: str, package: str, new_version: str) -> str:
    """Bump a dependency version in build.gradle."""
    # Match 'group:artifact:version' or 'artifact:version' pattern
    # The package may be "group:artifact" and the content has "group:artifact:version"
    pkg_pattern = re.escape(package)
    pattern = re.compile(
        r"(['\"]" + pkg_pattern + r':)[\d][\w.\-]*([\'"])',
        re.IGNORECASE
    )
    return pattern.sub(lambda m: f'{m.group(1)}{new_version}{m.group(2)}', content)


def _bump_gemfile(content: str, package: str, new_version: str) -> str:
    """Bump a gem version in Gemfile."""
    # Match gem 'name', '~> 1.2.3' or gem "name", ">= 1.2.3"
    pattern = re.compile(
        r"""(gem\s+['"]""" + re.escape(package) + r"""['"]\s*,\s*['"][~><=]*\s*)[\d][\w.\-]*(['"])""",
        re.IGNORECASE
    )
    return pattern.sub(lambda m: f'{m.group(1)}{new_version}{m.group(2)}', content)


def _bump_go_mod(content: str, package: str, new_version: str) -> str:
    """Bump a module version in go.mod."""
    if not new_version.startswith("v"):
        new_version = f"v{new_version}"
    pattern = re.compile(
        r'^(\s*' + re.escape(package) + r'\s+)v[\d][\w.\-]*',
        re.MULTILINE
    )
    return pattern.sub(lambda m: f'{m.group(1)}{new_version}', content)


# Map file name to bump function
BUMPERS = {
    "package.json": _bump_package_json,
    "requirements.txt": _bump_requirements_txt,
    "pom.xml": _bump_pom_xml,
    "build.gradle": _bump_build_gradle,
    "build.gradle.kts": _bump_build_gradle,
    "Gemfile": _bump_gemfile,
    "go.mod": _bump_go_mod,
}


class DependencyFixer(BaseFixer):
    """Fixes SCA/dependency findings by bumping versions in manifest files."""

    name = "dependency"

    def can_fix(self, finding: dict) -> bool:
        source = (finding.get("source") or "").lower()
        if not any(s in source for s in SCA_SOURCES):
            return False
        pkg, _, fixed = _extract_package_and_version(finding)
        if not pkg or not fixed:
            return False
        manifest = _guess_manifest_path(finding)
        if not manifest:
            return False
        manifest_name = manifest.rsplit("/", 1)[-1]
        return manifest_name in BUMPERS

    def get_target_file(self, finding: dict):
        return _guess_manifest_path(finding)

    def get_fix(self, finding: dict, file_content: str):
        pkg, vuln_ver, fixed_ver = _extract_package_and_version(finding)
        if not pkg or not fixed_ver:
            return None

        manifest = _guess_manifest_path(finding)
        if not manifest:
            return None

        manifest_name = manifest.rsplit("/", 1)[-1]
        bumper = BUMPERS.get(manifest_name)
        if not bumper:
            return None

        new_content = bumper(file_content, pkg, fixed_ver)
        if new_content == file_content:
            return None

        ver_info = f"{vuln_ver} -> {fixed_ver}" if vuln_ver else f"-> {fixed_ver}"
        return FixResult(
            file_path=manifest,
            original=file_content,
            fixed=new_content,
            description=f"Bump {pkg} ({ver_info}) in {manifest_name}",
        )
