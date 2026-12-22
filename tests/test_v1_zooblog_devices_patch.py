"""Offline tests of the source boundary and promotion selector."""
import hashlib
import json
from pathlib import Path
import unittest

from tools.classify_production_promotion import classify_selection, PromotionSelectionError
from tools.v1_zooblog_devices_patch import (
    BASE_SHA256, CANDIDATE_SHA256, PatchRejected, SUPPORT_FILES,
    validate_mfa_evidence_change, validate_source_patch,
)

AFTER = (Path(__file__).resolve().parents[1]/"lambda_function.py").read_text(encoding="utf-8")
# Derive the previous handler without a network, Git checkout or provider.
lines = AFTER.splitlines(keepends=True)
BEFORE = "".join(line for n, line in enumerate(lines, 1)
                 if n != 283 and n not in range(331,339) and n != 745)
CONTEXT = dict(sourceSha="a"*40,sourceTree="b"*40,targetBaseSha="c"*40,mergeTree="d"*40)
MODE = "v1-zooblog-devices"


class ZooBlogReleaseBoundaryTests(unittest.TestCase):
    def test_pins_and_exact_patch(self):
        self.assertEqual(hashlib.sha256(BEFORE.encode()).hexdigest(), BASE_SHA256)
        self.assertEqual(hashlib.sha256(AFTER.encode()).hexdigest(), CANDIDATE_SHA256)
        self.assertTrue(validate_mfa_evidence_change(BEFORE,AFTER))
        self.assertTrue(validate_mfa_evidence_change(BEFORE.replace("\n","\r\n"),AFTER))
        for challenge in ("MFA_SETUP","PASSWORD",""):
            with self.assertRaises(PatchRejected):
                validate_mfa_evidence_change(BEFORE, AFTER.replace("SOFTWARE_TOKEN_MFA",challenge))
        with self.assertRaises(PatchRejected):
            validate_mfa_evidence_change(BEFORE,AFTER+"\n")
        with self.assertRaises(PatchRejected):
            validate_mfa_evidence_change(AFTER,AFTER)
        with self.assertRaises(PatchRejected):
            validate_mfa_evidence_change(None,AFTER)

    def test_source_only_changes_outside_the_allowlist_never_deploy(self):
        before = {"lambda_function.py":BEFORE}
        after = {"lambda_function.py":AFTER, **{name:"support" for name in SUPPORT_FILES}}
        self.assertTrue(validate_source_patch(before,after))
        for other in ("template.yaml","requirements.txt","auth_admin_session_v2.py","new.py",
                      ".github/workflows/deploy-test.yml","tools/thn_production_release.py"):
            with self.subTest(other=other), self.assertRaises(PatchRejected):
                validate_source_patch(before, {**after,other:"new"})
        with self.assertRaises(PatchRejected):
            validate_source_patch({**before,"changelog/README.md":"old"}, {**after,"changelog/README.md":None})
        with self.assertRaises(PatchRejected):
            validate_source_patch(before,before)

    def test_verified_selector_binds_all_four_git_coordinates_and_patch(self):
        value = dict(schemaVersion=1,mode=MODE,**CONTEXT)
        documents = ({"lambda_function.py":BEFORE}, {"lambda_function.py":AFTER})
        self.assertEqual(classify_selection(json.dumps(value), **CONTEXT, v1_documents=documents),MODE)
        for key in CONTEXT:
            with self.subTest(coord=key), self.assertRaises(PromotionSelectionError):
                classify_selection(json.dumps({**value,key:'f'*40}), **CONTEXT, v1_documents=documents)
        for invalid in (None,(),({},{}),({"lambda_function.py":BEFORE},{"lambda_function.py":AFTER+"\n"})):
            with self.assertRaises(PromotionSelectionError):
                classify_selection(json.dumps(value), **CONTEXT, v1_documents=invalid)
        for invalid in (json.dumps({**value,"extra":1}),json.dumps({**value,"mode":"legacy"}),
                        json.dumps(value)[:-1]+',"mode":"thn-source-only"}'):
            with self.assertRaises(PromotionSelectionError):
                classify_selection(invalid, **CONTEXT, v1_documents=documents)
