import pytest

import accounts
import app as app_module
import auth
import db

PASSWORD = "correct horse"


def _new_client():
    app_module.app.config["TESTING"] = True
    return app_module.app.test_client()


@pytest.fixture
def anon():
    """A test client with no session."""
    return _new_client()


def _register(client, password=PASSWORD, username="alice"):
    return client.post(
        "/auth/register", json={"password": password, "username": username}
    )


@pytest.fixture
def alice():
    client = _new_client()
    assert _register(client).status_code == 201
    return client


class TestHostAllowlist:
    @pytest.mark.parametrize(
        "host",
        ["localhost", "localhost:5000", "127.0.0.1:5000", "[::1]:5000", "LOCALHOST"],
    )
    def test_local_hosts_are_allowed(self, host):
        assert auth.host_is_allowed(host, auth.allowed_hosts())

    @pytest.mark.parametrize(
        "host",
        ["attacker.example", "attacker.example:5000", "", None, "localhost.evil"],
    )
    def test_other_hosts_are_refused(self, host):
        assert not auth.host_is_allowed(host, auth.allowed_hosts())

    def test_rebound_hostname_is_refused_even_when_signed_in(self, alice):
        # DNS rebinding: the attacker's name now points at 127.0.0.1, so the
        # request arrives here, but its Host header still names the attacker.
        response = alice.get("/targets", headers={"Host": "rebind.example"})
        assert response.status_code == 403

    def test_registration_is_also_behind_the_host_check(self, anon):
        response = anon.post(
            "/auth/register",
            headers={"Host": "rebind.example"},
            json={"password": PASSWORD, "username": "mallory"},
        )
        assert response.status_code == 403

    def test_allowlist_is_configurable(self, monkeypatch):
        monkeypatch.setenv("ALLOWED_HOSTS", "scanner.lan, 10.0.0.5")
        assert auth.allowed_hosts() == {"scanner.lan", "10.0.0.5"}


class TestSessionRequired:
    @pytest.mark.parametrize(
        "method,path",
        [
            ("GET", "/targets"),
            ("GET", "/targets/1/scans"),
            ("GET", "/targets/1/checklist"),
            ("GET", "/targets/1/checklist.md"),
            ("PATCH", "/targets/1/checklist/abc"),
            ("GET", "/models"),
            ("POST", "/crawl"),
            ("GET", "/auth/session"),
        ],
    )
    def test_endpoints_reject_anonymous_requests(self, anon, method, path):
        assert anon.open(path, method=method).status_code == 401

    def test_unknown_session_token_is_rejected(self, anon):
        anon.set_cookie(auth.COOKIE_NAME, "forged")
        assert anon.get("/targets").status_code == 401

    def test_session_token_works_as_a_bearer_token(self, alice, anon):
        token = alice.get_cookie(auth.COOKIE_NAME).value
        response = anon.get("/targets", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 200

    def test_health_is_public(self, anon):
        assert anon.get("/health").status_code == 200

    def test_cors_preflight_needs_no_session(self, anon):
        response = anon.options(
            "/crawl",
            headers={
                "Access-Control-Request-Method": "POST",
                "Origin": "http://localhost:4000",
            },
        )
        assert response.status_code == 200
        assert response.headers["Access-Control-Allow-Credentials"] == "true"


class TestRegistration:
    def test_register_signs_you_in_with_an_httponly_strict_cookie(self, anon):
        response = _register(anon)

        assert response.status_code == 201
        assert response.get_json() == {"username": "alice"}
        cookie = response.headers["Set-Cookie"]
        assert cookie.startswith(f"{auth.COOKIE_NAME}=")
        assert "HttpOnly" in cookie
        assert "SameSite=Strict" in cookie
        assert anon.get("/auth/session").get_json() == {"username": "alice"}

    def test_usernames_are_unique_ignoring_case(self, alice, anon):
        response = _register(anon, username="ALICE")

        assert response.status_code == 409
        assert "username" in response.get_json()["error"]

    @pytest.mark.parametrize(
        "username,password,field",
        [
            ("al", PASSWORD, "username"),
            ("has space", PASSWORD, "username"),
            ("x" * 33, PASSWORD, "username"),
            ("bob", "short", "password"),
            ("bob", "x" * 257, "password"),
        ],
    )
    def test_invalid_details_are_rejected(self, anon, username, password, field):
        response = _register(anon, password=password, username=username)

        assert response.status_code == 400
        assert field in response.get_json()["error"]

    def test_password_is_not_stored_in_plain_text(self, alice):
        with db._connect() as conn:
            (stored,) = conn.execute("SELECT password_hash FROM account").fetchone()
        assert PASSWORD not in stored


class TestLogin:
    def test_correct_password_signs_in(self, alice, anon):
        response = anon.post(
            "/auth/login", json={"password": PASSWORD, "username": "alice"}
        )

        assert response.status_code == 200
        assert anon.get("/targets").status_code == 200

    def test_username_is_case_insensitive_and_returned_as_registered(self, alice, anon):
        response = anon.post(
            "/auth/login", json={"password": PASSWORD, "username": "Alice"}
        )

        assert response.get_json() == {"username": "alice"}

    @pytest.mark.parametrize(
        "username,password", [("alice", "wrong password"), ("nobody", PASSWORD)]
    )
    def test_bad_credentials_get_the_same_answer(self, alice, anon, username, password):
        response = anon.post(
            "/auth/login", json={"password": password, "username": username}
        )

        assert response.status_code == 401
        assert response.get_json() == {"error": "Incorrect username or password"}
        assert "Set-Cookie" not in response.headers

    def test_missing_fields_are_a_400(self, anon):
        assert anon.post("/auth/login", json={}).status_code == 400

    def test_logout_ends_the_session_server_side(self, alice, anon):
        token = alice.get_cookie(auth.COOKIE_NAME).value
        alice.post("/auth/logout")

        assert alice.get("/auth/session").status_code == 401
        # A copy of the cookie taken before logout is dead too.
        anon.set_cookie(auth.COOKIE_NAME, token)
        assert anon.get("/auth/session").status_code == 401

    def test_expired_sessions_are_rejected(self, alice):
        with db._connect() as conn:
            conn.execute("UPDATE session SET expires_at = '2000-01-01T00:00:00+00:00'")
        assert alice.get("/auth/session").status_code == 401

    def test_session_tokens_are_stored_hashed(self, alice):
        token = alice.get_cookie(auth.COOKIE_NAME).value
        with db._connect() as conn:
            (stored,) = conn.execute("SELECT token_hash FROM session").fetchone()
        assert stored != token
        assert accounts.session_user(token)["username"] == "alice"


class TestPerUserData:
    def _seed_target(self, monkeypatch, client):
        def fake_crawl_website_stream(url, base_url, **kwargs):
            yield {
                "certificate": None,
                "pages_not_visited": 0,
                "robots_txt": None,
                "type": "done",
            }

        monkeypatch.setattr(
            app_module, "crawl_website_stream", fake_crawl_website_stream
        )
        monkeypatch.setattr(app_module, "_is_ssrf_safe", lambda host: True)
        client.post("/crawl", json={"url": "https://ctf.example"}).get_data()
        return client.get("/targets").get_json()["targets"][0]["id"]

    def test_users_only_see_their_own_targets(self, monkeypatch, alice):
        self._seed_target(monkeypatch, alice)
        bob = _new_client()
        _register(bob, username="bob")

        assert bob.get("/targets").get_json() == {"targets": []}

    @pytest.mark.parametrize(
        "method,suffix",
        [
            ("GET", "/scans"),
            ("GET", "/checklist"),
            ("GET", "/checklist.md"),
            ("PATCH", "/checklist/abc"),
        ],
    )
    def test_another_users_target_looks_missing(
        self, monkeypatch, alice, method, suffix
    ):
        target_id = self._seed_target(monkeypatch, alice)
        bob = _new_client()
        _register(bob, username="bob")

        response = bob.open(
            f"/targets/{target_id}{suffix}", json={"status": "fixed"}, method=method
        )

        assert response.status_code == 404
        assert alice.get(f"/targets/{target_id}/scans").status_code == 200
