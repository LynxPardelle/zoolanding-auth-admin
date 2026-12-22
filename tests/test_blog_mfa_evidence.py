"""Private v1 sign-in evidence for ZooBlog. All dependencies are local fakes."""

import json
import unittest
from uuid import uuid4

import test_auth_admin_handler as fixtures


class BlogMfaEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.store = fixtures.FakeDynamo()
        self.context = {"domain": "zoositioweb.com.mx", "authProfileId": "staff"}
        self.cookies = {}

    def request(self, path, *, payload=None, cognito=None, claims=None, csrf=None, expected=200):
        event = fixtures.http_event(
            "GET" if path == "me" else "POST", "/auth/session/" + path,
            {**self.context, **(payload or {})},
            headers={"x-zlp-csrf": self.cookies[csrf]} if csrf else {},
            cookies=[f"{key}={value}" for key, value in self.cookies.items()],
        )
        response, _, _ = fixtures.AuthAdminHandlerTests().run_with_fakes(
            event, fake_dynamo=self.store, fake_cognito=cognito, claims=claims or fixtures.admin_claims(),
            env={"AUTH_ADMIN_CONFIG_JSON_BASE64": fixtures.encoded_config(**self.context)},
            random_values=[uuid4().hex, uuid4().hex],
        )
        self.assertEqual(response["statusCode"], expected)
        self.assertNotIn("blogMfaAt", json.dumps(response))
        for cookie in response.get("cookies", []):
            key, value = cookie.split(";", 1)[0].split("=", 1)
            self.cookies[key] = value
        return fixtures.body(response)

    def sign_in(self, challenge="SOFTWARE_TOKEN_MFA"):
        initial = {"ChallengeName": challenge, "Session": uuid4().hex} if challenge else None
        result = self.request(
            "signin", cognito=fixtures.FakeCognito(auth_response=initial),
            payload={
                "email": fixtures.admin_claims()["email"], "password": uuid4().hex,
                "blogMfaAt": 1, "challengeName": "SOFTWARE_TOKEN_MFA",
            },
        )
        self.assertEqual(result["status"], "challenge-required" if challenge else "signed-in")
        self.assert_no_evidence()
        return result

    def respond(self, **kwargs):
        return self.request("challenge/respond", payload={"code": "123456"}, csrf="zlp_challenge_csrf", **kwargs)

    def assert_no_evidence(self):
        for record in self.store.sessions.values():
            self.assertNotIn("blogMfaAt", record)

    def test_final_software_token_response_marks_only_the_new_private_session(self):
        self.sign_in()
        self.assertEqual(self.respond()["status"], "signed-in")
        self.request("me")
        sessions = [item for item in self.store.sessions.values() if not item.get("recordType")]
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["blogMfaAt"], 1_800_000_000)
        self.assertEqual(sessions[0]["blogMfaAt"], sessions[0]["createdAt"])
        for item in [*self.store.users.values(), *self.store.sessions.values()]:
            if item is not sessions[0]:
                self.assertNotIn("blogMfaAt", item)

    def test_password_signin_cannot_supply_its_own_evidence(self):
        self.sign_in(None)
        self.request("me")
        self.assert_no_evidence()

    def test_public_projection_permissions_and_expiry_do_not_change(self):
        password_result = self.sign_in(None)
        initial = next(iter(self.store.sessions.values()))
        self.sign_in()
        self.assertEqual(self.respond(), password_result)
        marked = next(item for item in self.store.sessions.values() if "blogMfaAt" in item)
        for key in ("expiresAt", "roles", "approvalStatus", "enabled", "sessionVersion", "tenantProfileKey"):
            self.assertEqual(marked[key], initial[key])
        self.assertNotIn("blogMfaAt", self.store.sessions[initial["sessionIdHash"]])

    def test_other_profiles_and_domains_get_unmodified_sessions(self):
        for overrides in ({"domain": "example.test"}, {"authProfileId": "other"}):
            with self.subTest(overrides=overrides):
                self.setUp()
                self.context.update(overrides)
                self.sign_in()
                self.assertEqual(self.respond()["status"], "signed-in")
                self.assert_no_evidence()

    def test_rejected_code_or_invalid_final_auth_result_creates_no_evidence(self):
        for kwargs, status in (
            ({"cognito": fixtures.FakeCognito(respond_error=ValueError())}, 401),
            ({"cognito": fixtures.FakeCognito(respond_response={})}, 401),
            ({"claims": {**fixtures.admin_claims(), "custom:zoolanding_env": "dev"}}, 403),
            ({"claims": {**fixtures.admin_claims(), "exp": 1}}, 401),
        ):
            with self.subTest(status=status):
                self.setUp()
                self.sign_in()
                self.respond(expected=status, **kwargs)
                self.assert_no_evidence()

    def test_followup_setup_never_inherits_an_earlier_software_token_challenge(self):
        self.sign_in()
        result = self.respond(cognito=fixtures.FakeCognito(respond_response={
            "ChallengeName": "MFA_SETUP", "Session": uuid4().hex,
        }))
        self.assertEqual(result["status"], "challenge-required")
        self.assert_no_evidence()
        self.request("mfa/setup", csrf="zlp_challenge_csrf")
        result = self.request("mfa/verify", payload={"code": "123456"}, csrf="zlp_challenge_csrf")
        self.assertEqual(result["status"], "signed-in")
        self.assert_no_evidence()

    def test_enrollment_and_disable_do_not_authorize_a_password_session(self):
        self.sign_in(None)
        result = {"AuthenticationResult": {"IdToken": uuid4().hex, "AccessToken": uuid4().hex}}
        self.request("mfa/enroll/start", payload={"password": uuid4().hex}, csrf="zlp_csrf",
                     cognito=fixtures.FakeCognito(auth_response=result))
        self.request("mfa/enroll/verify", payload={"code": "123456"}, csrf="zlp_mfa_enroll_csrf")
        self.assert_no_evidence()
        self.request("mfa/disable", payload={"password": uuid4().hex, "code": "123456"}, csrf="zlp_csrf",
                     cognito=fixtures.FakeCognito(auth_response={
                         "ChallengeName": "SOFTWARE_TOKEN_MFA", "Session": uuid4().hex,
                     }, respond_response=result))
        self.assert_no_evidence()
