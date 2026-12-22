"""Exact Auth Admin source boundary for trusted ZooBlog enrollment.

The base, candidate and deployed function archive all represent reviewed
artifacts. The transition cannot be reused for other changes or tenants.
"""
from __future__ import annotations

import hashlib

BASE_SHA256 = 'bef7b3b31ef6643adcbadef4dd1d7d2e7e1f82ed0dbfc3c728d910c8db2de67f'
CANDIDATE_SHA256 = '42d494fb36e51eee54607d1928bbc4c04730734d110ee406c5797c56f1e97e9c'
DEPLOYED_ZIP_SHA256 = '0040a5fbc3149e1c671181b55c35d2af9b132909afdff963ad6586d4a0ee24c6'
SUPPORT_FILES = frozenset({
    '.github/workflows/deploy-production.yml',
    'tools/classify_production_promotion.py',
    'tools/v1_zooblog_devices_patch.py',
    'tools/release_v1_zooblog_devices.py',
    'tests/test_v1_zooblog_devices_patch.py',
    'tests/test_v1_zooblog_devices_release.py',
    'tests/test_repository_contract.py',
    'tests/test_blog_mfa_evidence.py',
    'changelog/README.md',
    'changelog/2026-12-22-zooblog-mfa-evidence.md',
})


class PatchRejected(ValueError):
    """Only fixed, nonprivate reasons may leave a release guard."""


def require(condition, message='v1_zooblog_devices_patch_rejected'):
    if not condition:
        raise PatchRejected(message)


def _digest(text):
    return hashlib.sha256(text.replace('\r\n', '\n').encode('utf-8')).hexdigest()


def validate_mfa_evidence_change(before: str, after: str) -> bool:
    require(isinstance(before, str) and isinstance(after, str), 'v1_existing_python_source_required')
    require(_digest(before) == BASE_SHA256, 'v1_unreviewed_source_base')
    require(_digest(after) == CANDIDATE_SHA256, 'v1_unreviewed_candidate')
    # Independently reconstruct the only three permitted insertions. This keeps
    # a future pin edit from permitting unrelated Python behavior.
    expected = before.replace('\r\n', '\n')
    additions = (
        ('    clear_challenge: bool = False,\n', '    completed_challenge: Optional[str] = None,\n'),
        ('        "revokedAt": None,\n    }\n    store.put_session(session)',
         '    # The last server-validated challenge alone attests to a fresh TOTP sign-in.\n'
         '    # Keep this evidence on the private session, outside all public projections.\n'
         '    if (\n'
         '        completed_challenge == "SOFTWARE_TOKEN_MFA"\n'
         '        and domain == "zoositioweb.com.mx"\n'
         '        and profile["authProfileId"] == "staff"\n'
         '    ):\n'
         '        session["blogMfaAt"] = now\n'),
        ('        username=record["username"],\n        clear_challenge=True,\n',
         '        completed_challenge=record["challengeName"],\n'),
    )
    for marker, addition in additions:
        require(expected.count(marker) == 1, 'v1_mfa_anchor_mismatch')
        position = expected.index(marker) + len(marker)
        if marker.endswith('store.put_session(session)'):
            position -= len('    store.put_session(session)')
        expected = expected[:position] + addition + expected[position:]
    require(expected == after.replace('\r\n', '\n'), 'v1_source_outside_mfa_evidence_patch')
    return True


def validate_source_patch(before: dict, after: dict) -> bool:
    changed = {name for name in set(before) | set(after) if before.get(name) != after.get(name)}
    require('lambda_function.py' in changed, 'v1_runtime_patch_missing')
    require(changed <= SUPPORT_FILES | {'lambda_function.py'}, 'v1_unrelated_source_changed')
    require(all(isinstance(after.get(name), str) for name in changed), 'v1_source_deletion_rejected')
    validate_mfa_evidence_change(before.get('lambda_function.py'), after.get('lambda_function.py'))
    return True
