#!/usr/bin/env python3
"""Quick validation tests for all auto-remediation modules."""

import subprocess
import yaml


def main():
    # Config
    with open('config.yaml') as f:
        config = yaml.safe_load(f)
    print('Config: OK')

    # Imports
    from armorcode_client import ArmorCodeClient
    from github_client import GitHubClient
    from fixers import find_fixer, ALL_FIXERS
    from fixers.dependency import (
        _extract_package_and_version, _bump_package_json,
        _bump_requirements_txt, _bump_pom_xml, _bump_go_mod,
        _bump_gemfile, _bump_build_gradle,
    )
    print(f'Imports: OK (fixers: {[f.name for f in ALL_FIXERS]})')

    # Version bumpers
    assert '4.17.21' in _bump_package_json(
        '{"dependencies": {"lodash": "^4.17.15"}}', 'lodash', '4.17.21'
    ), "package.json bump failed"

    assert '2.3.3' in _bump_requirements_txt(
        'flask==2.0.1', 'flask', '2.3.3'
    ), "requirements.txt bump failed"

    assert '2.17.1' in _bump_pom_xml(
        '<artifactId>log4j</artifactId>\n<version>2.14.1</version>', 'log4j', '2.17.1'
    ), "pom.xml bump failed"

    assert 'v1.5.0' in _bump_go_mod(
        '  github.com/foo/bar v1.2.3', 'github.com/foo/bar', '1.5.0'
    ), "go.mod bump failed"

    gemfile_result = _bump_gemfile("gem 'rails', '~> 2.7.1'", 'rails', '3.0.0')
    assert '3.0.0' in gemfile_result, f"Gemfile bump failed: {gemfile_result!r}"

    assert '2.0.0' in _bump_build_gradle(
        "'com.google:gson:1.8.0'", 'com.google:gson', '2.0.0'
    ), "build.gradle bump failed"

    print('Bumpers: OK (6/6)')

    # Package extraction
    finding = {
        'source': 'Dependabot',
        'title': 'CVE-2024-1234 in lodash < 4.17.21',
        'remediation': 'Upgrade lodash to version 4.17.21',
        'filePath': 'package.json',
    }
    pkg, vuln, fixed = _extract_package_and_version(finding)
    assert pkg == 'lodash', f'Expected lodash, got {pkg}'
    assert fixed == '4.17.21', f'Expected 4.17.21, got {fixed}'
    print(f'Extraction: OK (pkg={pkg}, fixed={fixed})')

    # Fixer match
    fixer = find_fixer(finding)
    assert fixer and fixer.name == 'dependency'
    assert find_fixer({'source': 'Checkmarx', 'title': 'SQLi'}) is None
    print('Fixer match: OK')

    # Full fix generation
    content = '{"dependencies": {"lodash": "^4.17.15"}}'
    result = fixer.get_fix(finding, content)
    assert result and result.changed
    assert '4.17.21' in result.fixed
    print(f'Fix generation: OK ({result.description})')

    # Repo extraction
    from auto_remediate import extract_repo_info
    assert extract_repo_info({'repoUrl': 'https://github.com/org/repo'}, {}) == ('org', 'repo')
    assert extract_repo_info({'repoName': 'a/b'}, {}) == ('a', 'b')
    assert extract_repo_info({'tags': ['armorcode.repo:x/y']}, {}) == ('x', 'y')
    assert extract_repo_info({}, {'github': {'default_owner': 'o', 'default_repo': 'r'}}) == ('o', 'r')
    assert extract_repo_info({}, {}) is None
    print('Repo extraction: OK (5 cases)')

    # CLI help
    r = subprocess.run(['python3', 'auto_remediate.py', '--help'], capture_output=True, text=True)
    assert r.returncode == 0
    print('CLI --help: OK')

    print()
    print('=== ALL TESTS PASSED ===')


if __name__ == '__main__':
    main()
