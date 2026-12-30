import base64
import hashlib
import json
import os
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import Page, Request, Response, Route, sync_playwright

FANTASY_CLIENT_ID = "cf110827-e4a9-4d20-affb-8ea0c6f15f94"
FANTASY_POLICY = "b2c_1a_5ulaip_parametrized_signin"
FANTASY_REDIRECT_URI = "authredirect://com.lfp.laligafantasy"
FANTASY_SCOPE = f"openid {FANTASY_CLIENT_ID} offline_access"
AUTHORIZE_ENDPOINT = (
    "https://login.laliga.es/laligadspprob2c.onmicrosoft.com/oauth2/v2.0/authorize"
)
TOKEN_ENDPOINT = (
    "https://login.laliga.es/laligadspprob2c.onmicrosoft.com/oauth2/v2.0/token"
)

TARGET_PATTERNS = ("llt-services.com", "/oauth2/v2.0/token")
ENV_PATH = Path(__file__).resolve().parent / ".env"
GRACE_SECONDS = 3.0


def is_target_url(url: str) -> bool:
    lowered = url.lower()
    return any(pattern in lowered for pattern in TARGET_PATTERNS)


def mask_token(token: str) -> str:
    if len(token) <= 20:
        return "***"
    return f"{token[:10]}...{token[-6:]}"


def generate_pkce() -> tuple[str, str]:
    verifier = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_fantasy_authorize_url(code_challenge: str, oauth_state: str) -> str:
    params = urllib.parse.urlencode(
        {
            "p": FANTASY_POLICY,
            "client_id": FANTASY_CLIENT_ID,
            "redirect_uri": FANTASY_REDIRECT_URI,
            "response_type": "code",
            "response_mode": "query",
            "scope": FANTASY_SCOPE,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": oauth_state,
        }
    )
    return f"{AUTHORIZE_ENDPOINT}?{params}"


def exchange_code_for_tokens(code: str, code_verifier: str) -> dict:
    url = f"{TOKEN_ENDPOINT}?{urllib.parse.urlencode({'p': FANTASY_POLICY})}"
    data = urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "client_id": FANTASY_CLIENT_ID,
            "redirect_uri": FANTASY_REDIRECT_URI,
            "code": code,
            "code_verifier": code_verifier,
            "scope": FANTASY_SCOPE,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, context=ctx, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def update_env_file(env_path: Path, updates: dict[str, str]) -> None:
    if not updates:
        return

    existing_lines: list[str] = []
    if env_path.exists():
        existing_lines = env_path.read_text(encoding="utf-8").splitlines()

    remaining = dict(updates)
    new_lines: list[str] = []

    for line in existing_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            new_lines.append(line)
            continue

        key = line.split("=", 1)[0].strip()
        if key in remaining:
            new_lines.append(f"{key}={remaining.pop(key)}")
        else:
            new_lines.append(line)

    for key, value in remaining.items():
        new_lines.append(f"{key}={value}")

    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")


def main() -> int:
    custom_url = sys.argv[1] if len(sys.argv) > 1 else None
    code_verifier, code_challenge = generate_pkce()
    oauth_state = secrets.token_urlsafe(16)
    start_url = (
        custom_url
        if custom_url
        else build_fantasy_authorize_url(code_challenge, oauth_state)
    )

    state: dict[str, Optional[object]] = {
        "access_token": None,
        "refresh_token": None,
        "auth_code": None,
        "first_captured_at": None,
    }

    def persist_tokens() -> None:
        updates: dict[str, str] = {}
        access_token = state["access_token"]
        refresh_token = state["refresh_token"]
        if isinstance(access_token, str) and access_token:
            updates["FANTASY_TOKEN"] = access_token
        if isinstance(refresh_token, str) and refresh_token:
            updates["FANTASY_REFRESH_TOKEN"] = refresh_token
        if updates:
            update_env_file(ENV_PATH, updates)

    def record_token(kind: str, value: str, source: str) -> None:
        value = value.strip()
        if not value or state[kind] == value:
            return
        state[kind] = value
        if state["first_captured_at"] is None:
            state["first_captured_at"] = time.monotonic()
        print(
            f"[OK] {kind} detectado ({mask_token(value)}) desde {source}",
            flush=True,
        )
        persist_tokens()

    def try_capture_redirect_code(url: str, source: str) -> None:
        if not url:
            return
        lowered = url.lower()
        if "authredirect://" not in lowered and "code=" not in lowered:
            return

        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query)
        frag_qs = urllib.parse.parse_qs(parsed.fragment)

        if lowered.startswith(FANTASY_REDIRECT_URI.lower()):
            code_list = qs.get("code") or frag_qs.get("code")
            if code_list and code_list[0] and not state["auth_code"]:
                state["auth_code"] = code_list[0]
                print(f"[OK] Codigo OAuth capturado desde {source}", flush=True)
                return

            err_list = qs.get("error") or frag_qs.get("error")
            if err_list:
                desc = (qs.get("error_description") or frag_qs.get("error_description") or [""])[0]
                print(f"[WARN] Redireccion OAuth con error ({source}): {err_list[0]} - {desc}", flush=True)

            tok_list = qs.get("access_token") or frag_qs.get("access_token")
            if tok_list and tok_list[0]:
                record_token("access_token", tok_list[0], f"{source} redirect")

    def attach_cdp_listeners(pg: Page) -> None:
        try:
            cdp = pg.context.new_cdp_session(pg)
            cdp.send("Network.enable")

            def on_response_extra(params: dict) -> None:
                headers = params.get("headers") or {}
                for k, v in headers.items():
                    if k.lower() == "location" and isinstance(v, str):
                        if "authredirect://" in v.lower():
                            try_capture_redirect_code(v, "CDP Network.responseReceivedExtraInfo")

            def on_request_will_be_sent(params: dict) -> None:
                req = params.get("request") or {}
                req_url = req.get("url", "")
                if isinstance(req_url, str) and "authredirect://" in req_url.lower():
                    try_capture_redirect_code(req_url, "CDP Network.requestWillBeSent")
                redir = params.get("redirectResponse") or {}
                rheaders = redir.get("headers") or {}
                for k, v in rheaders.items():
                    if k.lower() == "location" and isinstance(v, str):
                        if "authredirect://" in v.lower():
                            try_capture_redirect_code(v, "CDP redirectResponse Location")

            cdp.on("Network.responseReceivedExtraInfo", on_response_extra)
            cdp.on("Network.requestWillBeSent", on_request_will_be_sent)
        except Exception as e:
            print(f"[INFO] No se pudo adjuntar CDP a una pestana: {e}", flush=True)

        pg.on("framenavigated", lambda frame: try_capture_redirect_code(frame.url, "framenavigated"))

    def handle_redirect_route(route: Route) -> None:
        try_capture_redirect_code(route.request.url, "route authredirect")
        try:
            route.abort()
        except Exception:
            pass

    def handle_request(request: Request) -> None:
        try_capture_redirect_code(request.url, "request")
        if not is_target_url(request.url):
            return
        try:
            headers = {k.lower(): v for k, v in request.headers.items()}
        except Exception:
            return
        auth_header = headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header.split(None, 1)[1].strip()
            if token:
                record_token("access_token", token, f"request Bearer -> {request.url}")

    def handle_request_failed(request: Request) -> None:
        try_capture_redirect_code(request.url, "requestfailed")

    def handle_response(response: Response) -> None:
        try:
            headers = {k.lower(): v for k, v in response.headers.items()}
            location = headers.get("location", "")
            if location:
                try_capture_redirect_code(location, "response Location")
        except Exception:
            pass

        if not is_target_url(response.url):
            return
        try:
            if response.request.method.upper() == "OPTIONS":
                return
            body = response.text()
        except Exception:
            return

        if not body or not body.lstrip().startswith("{"):
            return

        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            return

        if not isinstance(payload, dict):
            return

        access_token = payload.get("access_token")
        if isinstance(access_token, str) and access_token.strip():
            record_token("access_token", access_token, f"response JSON -> {response.url}")

        refresh_token = payload.get("refresh_token")
        if isinstance(refresh_token, str) and refresh_token.strip():
            record_token("refresh_token", refresh_token, f"response JSON -> {response.url}")

    print("Abriendo Chromium en el inicio de sesion oficial de LaLiga Fantasy...", flush=True)
    print(
        "Inicia sesion manualmente con tu correo, Google o Apple.\n"
        "Esperando autorizacion OAuth2 (con captura CDP de 'authredirect://com.lfp.laligafantasy')...",
        flush=True,
    )

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=False,
            args=["--disable-blink-features=AutomationControlled"],
            ignore_default_args=["--enable-automation"],
        )
        try:
            context = browser.new_context(
                locale="es-ES",
                no_viewport=True,
            )
            context.route("authredirect://**", handle_redirect_route)
            context.on("request", handle_request)
            context.on("requestfailed", handle_request_failed)
            context.on("response", handle_response)
            context.on("page", attach_cdp_listeners)

            page = context.new_page()
            attach_cdp_listeners(page)
            page.goto(start_url, wait_until="domcontentloaded")

            while True:
                if state["auth_code"]:
                    break

                if state["access_token"] and state["refresh_token"]:
                    break

                first_captured_at = state["first_captured_at"]
                if (
                    state["access_token"]
                    and isinstance(first_captured_at, float)
                    and (time.monotonic() - first_captured_at) >= GRACE_SECONDS
                ):
                    break

                if not browser.is_connected():
                    break

                active_page = next((pg for pg in context.pages if not pg.is_closed()), None)
                if active_page is None:
                    break

                try:
                    active_page.wait_for_timeout(500)
                except PlaywrightError:
                    if not browser.is_connected():
                        break
                    time.sleep(0.2)
        except KeyboardInterrupt:
            print("\nInterrumpido por el usuario.", flush=True)
        finally:
            try:
                browser.close()
            except Exception:
                pass

    auth_code = state["auth_code"]
    if isinstance(auth_code, str) and auth_code:
        print("Canjeando codigo OAuth por tokens en /oauth2/v2.0/token...", flush=True)
        try:
            token_payload = exchange_code_for_tokens(auth_code, code_verifier)
            access_token = token_payload.get("access_token")
            refresh_token = token_payload.get("refresh_token")
            if isinstance(access_token, str) and access_token.strip():
                record_token("access_token", access_token, "POST /oauth2/v2.0/token")
            if isinstance(refresh_token, str) and refresh_token.strip():
                record_token("refresh_token", refresh_token, "POST /oauth2/v2.0/token")
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")
            print(f"[ERROR] Fallo al canjear el codigo ({e.code}): {err_body}", flush=True)
            return 1
        except Exception as e:
            print(f"[ERROR] Fallo al canjear el codigo: {e}", flush=True)
            return 1

    persist_tokens()

    access_token = state["access_token"]
    refresh_token = state["refresh_token"]

    if isinstance(access_token, str) and access_token:
        print(f"\nTokens guardados correctamente en: {ENV_PATH}", flush=True)
        print(f"  FANTASY_TOKEN={mask_token(access_token)}", flush=True)
        if isinstance(refresh_token, str) and refresh_token:
            print(f"  FANTASY_REFRESH_TOKEN={mask_token(refresh_token)}", flush=True)
        else:
            print(
                "  FANTASY_REFRESH_TOKEN no estuvo presente en las respuestas capturadas.",
                flush=True,
            )
        return 0

    print("\nNo se detecto ningun access_token antes de cerrar el navegador.", flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
