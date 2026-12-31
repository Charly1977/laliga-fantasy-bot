from __future__ import annotations

import base64
import html
import json
import math
import os
import smtplib
import ssl
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any

import pandas as pd
import requests
from dotenv import load_dotenv, set_key
from requests.adapters import HTTPAdapter

BASE_URL = "https://fantasy-api.llt-services.com"
COMPETITION_PREFIX = "/api/v1/competition/1"

OAUTH_TOKEN_URL = (
    "https://login.laliga.es/laligadspprob2c.onmicrosoft.com/oauth2/v2.0/token"
    "?p=b2c_1a_5ulaip_parametrized_signin"
)
FANTASY_CLIENT_ID = "cf110827-e4a9-4d20-affb-8ea0c6f15f94"
FANTASY_SCOPE = f"openid {FANTASY_CLIENT_ID} offline_access"

BASE_DIR = Path(__file__).resolve().parent
ENV_PATH = BASE_DIR / ".env"
REPORT_PATH = BASE_DIR / "informe.html"
WEB_DOCS_DIR = BASE_DIR / "docs"
DEFAULT_WEB_DASHBOARD_URL = "https://charly1977.github.io/laliga-fantasy-bot/"

POSITION_MAP: dict[str, str] = {
    "1": "POR",
    "2": "DEF",
    "3": "MED",
    "4": "DEL",
    "5": "ENT",
}
POSITION_ORDER: dict[str, int] = {
    "POR": 1,
    "DEF": 2,
    "MED": 3,
    "DEL": 4,
    "ENT": 5,
}
POSITION_COLORS: dict[str, tuple[str, str]] = {
    "POR": ("#fef3c7", "#92400e"),
    "DEF": ("#dbeafe", "#1e40af"),
    "MED": ("#dcfce7", "#166534"),
    "DEL": ("#fee2e2", "#991b1b"),
    "ENT": ("#f3e8ff", "#6b21a8"),
}

STATUS_LABELS: dict[str, tuple[str, str, str]] = {
    "injured": ("Lesionado", "#fee2e2", "#991b1b"),
    "suspended": ("Sancionado", "#ffedd5", "#9a3412"),
    "doubtful": ("Duda", "#fef9c3", "#854d0e"),
    "out_of_league": ("Fuera de liga", "#e2e8f0", "#475569"),
}

UNAVAILABLE_STATUSES = {"injured", "suspended", "out_of_league"}

# Formaciones validas en Liga Premium (DEF, MED, DEL) + 1 POR
PREMIUM_FORMATIONS: list[tuple[int, int, int]] = [
    (3, 4, 3),
    (3, 5, 2),
    (3, 6, 1),
    (3, 3, 4),
    (4, 3, 3),
    (4, 4, 2),
    (4, 5, 1),
    (4, 2, 4),
    (4, 6, 0),
    (5, 3, 2),
    (5, 4, 1),
    (5, 2, 3),
]


class SystemSSLAdapter(HTTPAdapter):
    """HTTPAdapter que valida TLS usando el almacen de certificados del sistema."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._ssl_context = ssl.create_default_context()
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> Any:
        kwargs["ssl_context"] = self._ssl_context
        return super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, *args: Any, **kwargs: Any) -> Any:
        kwargs["ssl_context"] = self._ssl_context
        return super().proxy_manager_for(*args, **kwargs)


def _encrypt_github_secret(public_key_b64: str, secret_value: str) -> str:
    """Cifra un secreto usando libsodium SealedBox (PyNaCl) para la API de GitHub Actions."""
    from nacl import encoding, public

    pub_key = public.PublicKey(public_key_b64.encode("utf-8"), encoding.Base64Encoder())
    sealed_box = public.SealedBox(pub_key)
    encrypted = sealed_box.encrypt(secret_value.encode("utf-8"))
    return base64.b64encode(encrypted).decode("utf-8")


def sync_github_actions_secrets(
    session: requests.Session, secrets_map: dict[str, str]
) -> None:
    """Actualiza secretos del repositorio en GitHub Actions mediante GH_PAT."""
    if os.getenv("GITHUB_ACTIONS", "").lower() != "true":
        return

    gh_pat = os.getenv("GH_PAT", "").strip()
    repo = os.getenv("GITHUB_REPOSITORY", "").strip()
    if not gh_pat or not repo:
        print(
            "[WARN] Ejecutando en GitHub Actions, pero faltan GH_PAT o GITHUB_REPOSITORY; "
            "no se pudieron actualizar los secretos renovados.",
            flush=True,
        )
        return

    to_update = {k: v for k, v in secrets_map.items() if v}
    if not to_update:
        return

    gh_headers = {
        "Authorization": f"Bearer {gh_pat}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    try:
        key_resp = session.get(
            f"https://api.github.com/repos/{repo}/actions/secrets/public-key",
            headers=gh_headers,
            timeout=20,
        )
        if key_resp.status_code != 200:
            print(
                f"[WARN] No se pudo obtener la clave publica de secretos en GitHub "
                f"({key_resp.status_code}): {key_resp.text[:200]}",
                flush=True,
            )
            return

        key_data = key_resp.json()
        key_id = str(key_data["key_id"])
        public_key = str(key_data["key"])

        for secret_name, secret_val in to_update.items():
            encrypted_value = _encrypt_github_secret(public_key, secret_val)
            put_resp = session.put(
                f"https://api.github.com/repos/{repo}/actions/secrets/{secret_name}",
                headers=gh_headers,
                json={"encrypted_value": encrypted_value, "key_id": key_id},
                timeout=20,
            )
            if put_resp.status_code in (201, 204):
                print(
                    f"[AUTH] Secreto de GitHub Actions actualizado: {secret_name}",
                    flush=True,
                )
            else:
                print(
                    f"[WARN] Error al actualizar secreto {secret_name} en GitHub "
                    f"({put_resp.status_code}): {put_resp.text[:200]}",
                    flush=True,
                )
    except Exception as exc:
        print(f"[WARN] Fallo al sincronizar secretos en GitHub Actions: {exc}", flush=True)


class FantasyClient:
    """Cliente HTTP para LaLiga Fantasy con renovacion automatica OAuth2 ante 401."""

    def __init__(self, env_path: Path = ENV_PATH) -> None:
        self.env_path = env_path
        if self.env_path.exists():
            load_dotenv(dotenv_path=self.env_path, override=False)

        self.access_token = os.getenv("FANTASY_TOKEN", "").strip()
        self.refresh_token = os.getenv("FANTASY_REFRESH_TOKEN", "").strip()
        self.preferred_league_id = os.getenv("FANTASY_LEAGUE_ID", "").strip()

        if not self.access_token and not self.refresh_token:
            raise RuntimeError(
                f"No se encontraron FANTASY_TOKEN ni FANTASY_REFRESH_TOKEN en {self.env_path} "
                "ni en las variables de entorno. Ejecuta primero obtener_token.py."
            )

        self._refresh_lock = threading.Lock()
        self.session = requests.Session()
        adapter = SystemSSLAdapter(pool_connections=16, pool_maxsize=16)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)
        self.session.headers.update(
            {
                "Accept": "application/json",
                "x-app": "Fantasy-web",
                "x-lang": "es",
            }
        )

        if not self.access_token and self.refresh_token:
            self.refresh_access_token()

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.access_token}"}

    def refresh_access_token(self, failed_token: str | None = None) -> str:
        with self._refresh_lock:
            # Si otro hilo ya renovo el token mientras esperabamos, reutilizarlo.
            if failed_token and self.access_token and self.access_token != failed_token:
                return self.access_token

            if not self.refresh_token:
                raise RuntimeError(
                    "La API devolvio 401 Unauthorized y no existe FANTASY_REFRESH_TOKEN."
                )

            print("[AUTH] Token caducado (401). Renovando con FANTASY_REFRESH_TOKEN...", flush=True)
            resp = self.session.post(
                OAUTH_TOKEN_URL,
                data={
                    "grant_type": "refresh_token",
                    "client_id": FANTASY_CLIENT_ID,
                    "refresh_token": self.refresh_token,
                    "scope": FANTASY_SCOPE,
                },
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
                timeout=20,
            )
            if resp.status_code != 200:
                raise RuntimeError(
                    f"Error al renovar token ({resp.status_code}): {resp.text[:300]}"
                )

            payload = resp.json()
            new_access = (payload.get("access_token") or "").strip()
            new_refresh = (payload.get("refresh_token") or "").strip()
            if not new_access:
                raise RuntimeError("La respuesta de refresco OAuth no incluyo access_token.")

            updated_secrets: dict[str, str] = {"FANTASY_TOKEN": new_access}
            self.access_token = new_access
            os.environ["FANTASY_TOKEN"] = new_access
            if self.env_path.exists():
                set_key(str(self.env_path), "FANTASY_TOKEN", new_access, quote_mode="never")

            if new_refresh:
                self.refresh_token = new_refresh
                os.environ["FANTASY_REFRESH_TOKEN"] = new_refresh
                updated_secrets["FANTASY_REFRESH_TOKEN"] = new_refresh
                if self.env_path.exists():
                    set_key(
                        str(self.env_path),
                        "FANTASY_REFRESH_TOKEN",
                        new_refresh,
                        quote_mode="never",
                    )

            sync_github_actions_secrets(self.session, updated_secrets)

            if self.env_path.exists():
                print("[AUTH] Token renovado y actualizado en .env correctamente.", flush=True)
            else:
                print("[AUTH] Token renovado correctamente.", flush=True)
            return self.access_token

    def get_json(self, path: str, params: dict[str, Any] | None = None, timeout: int = 20) -> Any:
        url = f"{BASE_URL}{path}"
        query = {"x-lang": "es"}
        if params:
            query.update(params)

        used_token = self.access_token
        resp = self.session.get(url, params=query, headers=self._auth_headers(), timeout=timeout)

        if resp.status_code == 401:
            self.refresh_access_token(failed_token=used_token)
            resp = self.session.get(
                url, params=query, headers=self._auth_headers(), timeout=timeout
            )

        resp.raise_for_status()
        return resp.json()

    def get_me(self) -> dict[str, Any]:
        return self.get_json("/api/v4/user/me")

    def get_leagues(self) -> list[dict[str, Any]]:
        data = self.get_json(f"{COMPETITION_PREFIX}/leagues")
        return data if isinstance(data, list) else []

    def get_standing(self, league_id: str) -> list[dict[str, Any]]:
        data = self.get_json(f"{COMPETITION_PREFIX}/leagues/{league_id}/standing")
        return data if isinstance(data, list) else []

    def get_team(self, league_id: str, team_id: str) -> dict[str, Any]:
        return self.get_json(f"{COMPETITION_PREFIX}/leagues/{league_id}/teams/{team_id}")

    def get_market(self, league_id: str) -> list[dict[str, Any]]:
        data = self.get_json(f"{COMPETITION_PREFIX}/league/{league_id}/market")
        return data if isinstance(data, list) else []

    def get_player_market_value(self, player_id: str) -> list[dict[str, Any]]:
        data = self.get_json(f"{COMPETITION_PREFIX}/player/{player_id}/market-value")
        return data if isinstance(data, list) else []

    def get_current_week(self) -> dict[str, Any]:
        data = self.get_json(f"{COMPETITION_PREFIX}/week/current")
        return data if isinstance(data, dict) else {}

    def get_calendar(self, week_number: int) -> list[dict[str, Any]]:
        data = self.get_json(
            f"{COMPETITION_PREFIX}/calendar", params={"weekNumber": week_number}
        )
        return data if isinstance(data, list) else []

    def get_players_catalog(self) -> list[dict[str, Any]]:
        data = self.get_json(f"{COMPETITION_PREFIX}/players")
        return data if isinstance(data, list) else []

    def get_market_history(self, league_id: str) -> list[dict[str, Any]]:
        data = self.get_json(f"{COMPETITION_PREFIX}/league/{league_id}/market/history")
        return data if isinstance(data, list) else []

    def get_activity(self, league_id: str, page: int) -> list[dict[str, Any]]:
        data = self.get_json(f"{COMPETITION_PREFIX}/leagues/{league_id}/activity/{page}")
        return data if isinstance(data, list) else []


def select_main_league(
    leagues: list[dict[str, Any]], preferred_league_id: str = ""
) -> dict[str, Any]:
    if not leagues:
        raise RuntimeError("No se encontraron ligas activas en tu cuenta de LaLiga Fantasy.")

    if preferred_league_id:
        for lg in leagues:
            if str(lg.get("id", "")) == preferred_league_id:
                return lg

    for lg in leagues:
        if lg.get("premium") is True:
            return lg

    return leagues[0]


def compute_price_metrics(
    history: list[dict[str, Any]], fallback_value: float
) -> dict[str, float]:
    valid_entries = [
        item
        for item in history
        if isinstance(item, dict) and item.get("marketValue") is not None
    ]
    valid_entries.sort(key=lambda item: str(item.get("date", "")))
    values = [float(item["marketValue"]) for item in valid_entries]

    current_price = values[-1] if values else float(fallback_value or 0.0)
    prev_day_price = values[-2] if len(values) >= 2 else current_price

    diff_1d = current_price - prev_day_price
    pct_1d = (diff_1d / prev_day_price * 100.0) if prev_day_price > 0 else 0.0

    # Media de los 7 dias anteriores al dia actual
    if len(values) >= 2:
        prev_7_window = values[-8:-1]
    elif values:
        prev_7_window = values[-1:]
    else:
        prev_7_window = [current_price]

    avg_7d = sum(prev_7_window) / len(prev_7_window) if prev_7_window else current_price
    diff_7d = current_price - avg_7d
    pct_7d = (diff_7d / avg_7d * 100.0) if avg_7d > 0 else 0.0

    return {
        "precio_actual": current_price,
        "precio_ayer": prev_day_price,
        "subida_1d": diff_1d,
        "pct_1d": pct_1d,
        "media_7d": avg_7d,
        "subida_7d": diff_7d,
        "pct_7d": pct_7d,
    }


def _build_week_fixtures(
    calendars: dict[int, list[dict[str, Any]]],
    week_num: int,
    club_names_by_id: dict[str, str],
) -> dict[str, dict[str, Any]]:
    """Construye la clasificacion previa a week_num y los cruces de week_num."""
    table: dict[str, dict[str, int]] = {}
    for w in range(1, week_num):
        for match in calendars.get(w, []):
            lid = str(match.get("localId") or "")
            vid = str(match.get("visitorId") or "")
            lscore = match.get("localScore")
            vscore = match.get("visitorScore")
            if not lid or not vid:
                continue
            for tid in (lid, vid):
                if tid not in table:
                    table[tid] = {"pts": 0, "gf": 0, "ga": 0, "played": 0}
            if lscore is None or vscore is None:
                continue
            ls = int(lscore)
            vs = int(vscore)
            table[lid]["gf"] += ls
            table[lid]["ga"] += vs
            table[lid]["played"] += 1
            table[vid]["gf"] += vs
            table[vid]["ga"] += ls
            table[vid]["played"] += 1
            if ls > vs:
                table[lid]["pts"] += 3
            elif vs > ls:
                table[vid]["pts"] += 3
            else:
                table[lid]["pts"] += 1
                table[vid]["pts"] += 1

    sorted_teams = sorted(
        table.items(),
        key=lambda kv: (kv[1]["pts"], kv[1]["gf"] - kv[1]["ga"], kv[1]["gf"]),
        reverse=True,
    )
    rank_by_team: dict[str, int] = {
        tid: idx for idx, (tid, _) in enumerate(sorted_teams, start=1)
    }

    fixtures_by_team: dict[str, dict[str, Any]] = {}
    for match in calendars.get(week_num, []):
        lid = str(match.get("localId") or "")
        vid = str(match.get("visitorId") or "")
        if not lid or not vid:
            continue
        l_name = club_names_by_id.get(lid, f"Equipo {lid}")
        v_name = club_names_by_id.get(vid, f"Equipo {vid}")
        l_rank = rank_by_team.get(lid, 10)
        v_rank = rank_by_team.get(vid, 10)

        fixtures_by_team[lid] = {
            "opponent_id": vid,
            "opponent_name": v_name,
            "team_rank": l_rank,
            "opponent_rank": v_rank,
            "is_home": True,
        }
        fixtures_by_team[vid] = {
            "opponent_id": lid,
            "opponent_name": l_name,
            "team_rank": v_rank,
            "opponent_rank": l_rank,
            "is_home": False,
        }
    return fixtures_by_team


def build_laliga_fixture_context(
    client: FantasyClient, club_names_by_id: dict[str, str], max_workers: int = 8
) -> tuple[int, dict[str, dict[str, Any]], int | None, dict[str, dict[str, Any]]]:
    """Calcula la clasificacion real de LaLiga y los cruces de la proxima y ultima jornada."""
    week_info = client.get_current_week()
    is_live = bool(week_info.get("isLive"))
    current_wk = int(week_info.get("weekNumber") or 1)
    next_wk = int(week_info.get("nextWeek") or (current_wk + 1))
    target_week = next_wk if is_live else current_wk
    prev_wk_raw = week_info.get("previousWeek")
    prev_week = int(prev_wk_raw) if prev_wk_raw else (target_week - 1 if target_week > 1 else None)

    weeks_to_fetch = list(range(1, target_week + 1))
    calendars: dict[int, list[dict[str, Any]]] = {}

    def _fetch_week(w: int) -> tuple[int, list[dict[str, Any]]]:
        try:
            return w, client.get_calendar(w)
        except Exception:
            return w, []

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(_fetch_week, w) for w in weeks_to_fetch]
        for fut in as_completed(futures):
            w, matches = fut.result()
            calendars[w] = matches

    next_fixture_by_team = _build_week_fixtures(calendars, target_week, club_names_by_id)
    prev_fixture_by_team = (
        _build_week_fixtures(calendars, prev_week, club_names_by_id)
        if prev_week and prev_week >= 1
        else {}
    )
    return target_week, next_fixture_by_team, prev_week, prev_fixture_by_team


def round_estimated_points(value: float) -> float:
    """Redondea la estimacion de un jugador al entero mas cercano (0,5 hacia arriba)."""
    if value <= 0:
        return 0.0
    return float(math.floor(value + 0.5))


def _coach_recent_outcome_rates(
    last_stats: list[Any],
) -> tuple[float, float, float, int]:
    """Devuelve (p_win, p_draw, p_loss, n) a partir de las ultimas jornadas del entrenador."""
    wins = draws = losses = 0
    entries = sorted(
        (s for s in last_stats if isinstance(s, dict)),
        key=lambda s: int(s.get("weekNumber") or 0),
    )[-5:]
    for st in entries:
        stats = st.get("stats") or {}
        won = stats.get("won_match")
        drawn = stats.get("drawn_match")
        lost = stats.get("lost_match")
        if isinstance(won, list) and won and float(won[0] or 0) > 0:
            wins += 1
        elif isinstance(drawn, list) and drawn and float(drawn[0] or 0) > 0:
            draws += 1
        elif isinstance(lost, list) and lost and float(lost[0] or 0) > 0:
            losses += 1
        else:
            pts = st.get("totalPoints")
            if pts is None:
                continue
            pts_f = float(pts)
            if pts_f >= 5:
                wins += 1
            elif pts_f >= 2:
                draws += 1
            else:
                losses += 1
    n = wins + draws + losses
    if n <= 0:
        return 0.0, 0.0, 0.0, 0
    return wins / n, draws / n, losses / n, n


def estimate_coach_outcome_probs(
    fixture: dict[str, Any] | None,
    last_stats: list[Any] | None = None,
) -> dict[str, float]:
    """Estima P(ganar), P(empatar) y P(perder) del equipo del entrenador."""
    # Base LaLiga aproximada: ventaja local y empate mas frecuente en partidos igualados.
    p_draw = 0.27
    if fixture:
        team_rank = int(fixture.get("team_rank") or 10)
        opp_rank = int(fixture.get("opponent_rank") or 10)
        is_home = bool(fixture.get("is_home"))
        # gap > 0 => el equipo del entrenador esta mejor clasificado
        gap = float(opp_rank - team_rank) + (2.5 if is_home else -2.5)
        p_draw = 0.30 * math.exp(-((gap / 8.0) ** 2))
        p_draw = min(0.34, max(0.16, p_draw))
        p_win_share = 1.0 / (1.0 + math.exp(-gap / 4.0))
        p_win = (1.0 - p_draw) * p_win_share
        p_loss = 1.0 - p_draw - p_win
    else:
        p_win = 0.38
        p_loss = 0.35
        p_draw = 0.27

    rw, rd, rl, n = _coach_recent_outcome_rates(last_stats or [])
    if n > 0:
        weight = min(0.40, 0.08 * n)
        p_win = (1.0 - weight) * p_win + weight * rw
        p_draw = (1.0 - weight) * p_draw + weight * rd
        p_loss = (1.0 - weight) * p_loss + weight * rl

    total = p_win + p_draw + p_loss
    if total <= 0:
        p_win, p_draw, p_loss = 0.38, 0.27, 0.35
        total = 1.0
    return {
        "prob_ganar": p_win / total,
        "prob_empatar": p_draw / total,
        "prob_perder": p_loss / total,
    }


def coach_points_from_probs(probs: dict[str, float]) -> tuple[float, str]:
    """Asigna 5/2/0 segun el resultado mas probable (ganar / empatar / perder)."""
    outcomes = (
        ("ganar", float(probs.get("prob_ganar") or 0.0), 5.0),
        ("empatar", float(probs.get("prob_empatar") or 0.0), 2.0),
        ("perder", float(probs.get("prob_perder") or 0.0), 0.0),
    )
    # Si hay empate de probabilidad, se elige el resultado de mayor puntuacion.
    best_label, _, best_pts = max(outcomes, key=lambda item: (item[1], item[2]))
    return best_pts, best_label


def compute_expected_points(
    player_master: dict[str, Any],
    next_fixture_by_team: dict[str, dict[str, Any]] | None = None,
    catalog_entry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    avg_points = float(
        player_master.get("averagePoints")
        or (catalog_entry or {}).get("averagePoints")
        or 0.0
    )
    pos_id = str(player_master.get("positionId") or (catalog_entry or {}).get("positionId") or "")
    last_stats = player_master.get("lastStats") or []

    # Factor 1: Forma reciente ponderada por recencia (pesos 1..k, mas peso a la ultima jornada)
    recent_entries: list[dict[str, Any]] = []
    if isinstance(last_stats, list) and last_stats:
        recent_entries = sorted(
            (s for s in last_stats if isinstance(s, dict)),
            key=lambda s: int(s.get("weekNumber") or 0),
        )[-5:]

    weighted_pts_sum = 0.0
    weighted_pts_w = 0.0
    weighted_mins_sum = 0.0
    weighted_mins_w = 0.0

    if recent_entries:
        for idx, st in enumerate(recent_entries, start=1):
            weight = float(idx)
            pts = st.get("totalPoints")
            if pts is not None:
                weighted_pts_sum += weight * float(pts)
                weighted_pts_w += weight

            if pos_id != "5":
                stats_dict = st.get("stats") or {}
                mins_pair = stats_dict.get("mins_played")
                if isinstance(mins_pair, list) and mins_pair:
                    mins_val = float(mins_pair[0] or 0.0)
                    weighted_mins_sum += weight * mins_val
                    weighted_mins_w += weight
    elif catalog_entry and isinstance(catalog_entry.get("weekPoints"), list):
        wp_entries = sorted(
            (w for w in catalog_entry["weekPoints"] if isinstance(w, dict)),
            key=lambda w: int(w.get("weekNumber") or 0),
        )[-5:]
        for idx, wp in enumerate(wp_entries, start=1):
            pts = wp.get("points")
            if pts is not None:
                weight = float(idx)
                weighted_pts_sum += weight * float(pts)
                weighted_pts_w += weight

    weighted_recent_avg = (
        weighted_pts_sum / weighted_pts_w if weighted_pts_w > 0 else avg_points
    )
    base_expected = 0.50 * avg_points + 0.50 * weighted_recent_avg

    # Factor 2: Regularidad de minutos jugados (solo jugadores, no entrenadores)
    avg_mins: float | None = None
    if pos_id != "5" and weighted_mins_w > 0:
        avg_mins = weighted_mins_sum / weighted_mins_w
        mins_factor = 1.0 if avg_mins >= 75.0 else 0.55 + 0.45 * (max(0.0, avg_mins) / 75.0)
    else:
        mins_factor = 1.0

    # Factor 3: Dificultad del rival + Local/Visitante en la proxima jornada
    team_id = str(
        (player_master.get("team") or {}).get("id")
        or player_master.get("teamId")
        or ""
    )
    fixture = (next_fixture_by_team or {}).get(team_id)
    if fixture:
        is_home = bool(fixture["is_home"])
        opp_rank = int(fixture["opponent_rank"])
        opp_name = str(fixture["opponent_name"])
        home_away_adj = 0.05 if is_home else -0.04
        # opp_rank=1 (lider) -> -12%, opp_rank=20 (colista) -> +12%
        difficulty_adj = ((opp_rank - 10.5) / 9.5) * 0.12
        fixture_factor = 1.0 + home_away_adj + difficulty_adj
        fixture_label = f"{'vs' if is_home else '@'} {opp_name} ({'C' if is_home else 'F'} · #{opp_rank})"
    else:
        fixture_factor = 1.0
        fixture_label = "N/D"

    status = str(player_master.get("playerStatus") or "ok").lower()
    coach_probs: dict[str, float] | None = None

    coach_result: str | None = None
    if pos_id == "5":
        # Entrenador: se elige el resultado mas probable y se puntua 5 / 2 / 0.
        coach_probs = estimate_coach_outcome_probs(fixture, last_stats if isinstance(last_stats, list) else [])
        expected, coach_result = coach_points_from_probs(coach_probs)
        if status == "out_of_league":
            expected = 0.0
            coach_result = None
    elif status in UNAVAILABLE_STATUSES:
        expected = 0.0
    elif status == "doubtful":
        expected = round_estimated_points(base_expected * mins_factor * fixture_factor * 0.75)
    else:
        expected = round_estimated_points(base_expected * mins_factor * fixture_factor)

    result = {
        "media_puntos": avg_points,
        "forma_reciente": weighted_recent_avg,
        "min_recientes": avg_mins,
        "mins_factor": mins_factor,
        "fixture_label": fixture_label,
        "fixture_factor": fixture_factor,
        "puntos_esperados": expected,
    }
    if coach_probs:
        result.update(coach_probs)
    if coach_result:
        result["resultado_probable"] = coach_result
    return result


def fetch_histories_parallel(
    client: FantasyClient, player_ids: set[str], max_workers: int = 12
) -> dict[str, list[dict[str, Any]]]:
    histories: dict[str, list[dict[str, Any]]] = {}

    def _fetch(pid: str) -> tuple[str, list[dict[str, Any]]]:
        try:
            return pid, client.get_player_market_value(pid)
        except Exception:
            return pid, []

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(_fetch, pid) for pid in player_ids]
        for fut in as_completed(futures):
            pid, data = fut.result()
            histories[pid] = data

    return histories


def fetch_other_teams_parallel(
    client: FantasyClient,
    league_id: str,
    standing: list[dict[str, Any]],
    my_team_id: str,
    max_workers: int = 8,
) -> list[tuple[str, dict[str, Any]]]:
    targets: list[tuple[str, str]] = []
    for entry in standing:
        team = entry.get("team") or {}
        tid = str(team.get("id", ""))
        if not tid or tid == my_team_id:
            continue
        manager_name = (
            (team.get("manager") or {}).get("managerName")
            or f"Equipo {tid}"
        )
        targets.append((tid, str(manager_name)))

    results: list[tuple[str, dict[str, Any]]] = []

    def _fetch(tid: str, mname: str) -> tuple[str, dict[str, Any]]:
        return mname, client.get_team(league_id, tid)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(_fetch, tid, mname) for tid, mname in targets]
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
            except Exception as exc:
                print(f"[WARN] No se pudo descargar una plantilla rival: {exc}", flush=True)

    return results


def format_price_bucket(price: float) -> tuple[int, str]:
    step = 10_000_000
    bucket_idx = max(0, int(price // step))
    low_m = bucket_idx * 10
    high_m = (bucket_idx + 1) * 10
    return bucket_idx, f"{low_m}M - {high_m}M €"


def build_buy_proposals(
    other_teams: list[tuple[str, dict[str, Any]]],
    market: list[dict[str, Any]],
    my_player_ids: set[str],
    histories: dict[str, list[dict[str, Any]]],
    catalog_by_id: dict[str, dict[str, Any]],
    club_names_by_id: dict[str, str],
    next_fixture_by_team: dict[str, dict[str, Any]],
    team_money: float,
    max_per_bucket: int = 4,
) -> list[tuple[str, pd.DataFrame]]:
    """Genera propuestas de compra agrupadas en tramos de 10.000.000 EUR."""
    candidates_by_id: dict[str, dict[str, Any]] = {}

    def _evaluate_candidate(
        pm: dict[str, Any],
        origin: str,
        buy_cost: float,
        clause_label: str,
        clause_open: bool,
        es_libre: bool,
        blindado: bool,
        lock_days: float,
    ) -> None:
        pid = str(pm.get("id", ""))
        pos_id = str(pm.get("positionId", ""))
        if not pid or pid in my_player_ids or pos_id not in {"1", "2", "3", "4"}:
            return
        status = str(pm.get("playerStatus") or "ok").lower()
        if status in UNAVAILABLE_STATUSES:
            return

        cat = catalog_by_id.get(pid)
        metrics = compute_price_metrics(histories.get(pid, []), float(pm.get("marketValue") or 0))
        proj = compute_expected_points(pm, next_fixture_by_team, catalog_entry=cat)

        precio = metrics["precio_actual"]
        if precio <= 0:
            return

        # Filtrar candidatos debiles (baja proyeccion y sin tendencia alcista real)
        if proj["puntos_esperados"] < 2.0 and metrics["subida_1d"] < 50_000:
            return
        if proj["puntos_esperados"] < 3.2 and metrics["pct_1d"] <= 0.5:
            return
        if metrics["subida_1d"] < 0 and metrics["subida_7d"] < 0 and proj["puntos_esperados"] < 6.0:
            return

        trend_bonus = min(3.0, max(-2.0, metrics["pct_1d"] * 0.9 + metrics["pct_7d"] * 0.25))
        value_eff = min(2.0, (proj["puntos_esperados"] / max(0.5, precio / 10_000_000.0)) * 0.30)

        access_bonus = 0.0
        if es_libre:
            access_bonus += 1.3
        elif clause_open and not blindado:
            access_bonus += 0.9
        elif not blindado and lock_days <= 3.0:
            access_bonus += 0.3
        else:
            access_bonus -= 0.4

        if blindado:
            access_bonus -= 2.2

        cost_ratio = buy_cost / precio if precio > 0 else 1.0
        if not es_libre and cost_ratio > 1.35:
            access_bonus -= min(2.2, (cost_ratio - 1.35) * 1.4)

        buy_score = proj["puntos_esperados"] + trend_bonus + value_eff + access_bonus

        reasons: list[str] = []
        if es_libre:
            reasons.append("Libre en mercado hoy")
        elif clause_open and not blindado:
            reasons.append("Cláusula abierta")
        elif not blindado and lock_days <= 3.0:
            reasons.append(f"Abre en {clause_label}")

        if metrics["pct_1d"] >= 1.0:
            reasons.append(f"Sube hoy ({fmt_pct(metrics['pct_1d'])})")
        elif metrics["pct_7d"] >= 3.0:
            reasons.append(f"Alza 7d ({fmt_pct(metrics['pct_7d'])})")

        if proj["puntos_esperados"] >= 6.0:
            reasons.append(f"Alta proy. ({fmt_pts(proj['puntos_esperados'])} pts)")
        elif proj["forma_reciente"] >= 5.0:
            reasons.append(f"Buena forma ({fmt_pts(proj['forma_reciente'])})")

        if proj["fixture_factor"] >= 1.06:
            reasons.append("Partido favorable")
        if not reasons:
            reasons.append("Buen valor/rendimiento")

        bucket_idx, bucket_label = format_price_bucket(buy_cost)
        club_name = str(
            (pm.get("team") or {}).get("name")
            or club_names_by_id.get(str(pm.get("teamId") or (cat or {}).get("teamId") or ""), "")
        )

        dif_clausula_actual = buy_cost - precio
        pct_clausula_actual = (dif_clausula_actual / precio * 100.0) if precio > 0 else 0.0
        record = {
            "id": pid,
            "bucket_idx": bucket_idx,
            "bucket_label": bucket_label,
            "jugador": str(pm.get("nickname") or pm.get("name") or "Desconocido"),
            "club": club_name,
            "posicion": POSITION_MAP.get(pos_id, "?"),
            "origen": origin,
            "estado": status,
            "precio_actual": precio,
            "subida_1d": metrics["subida_1d"],
            "pct_1d": metrics["pct_1d"],
            "media_7d": metrics["media_7d"],
            "subida_7d": metrics["subida_7d"],
            "pct_7d": metrics["pct_7d"],
            "coste_fichaje": buy_cost,
            "dif_clausula_actual": dif_clausula_actual,
            "pct_clausula_actual": pct_clausula_actual,
            "en_saldo": buy_cost <= team_money,
            "dias_clausula": clause_label,
            "clausula_abierta": clause_open,
            "es_libre": es_libre,
            "blindado": blindado,
            "puntos_esperados": proj["puntos_esperados"],
            "fixture_label": proj["fixture_label"],
            "buy_score": buy_score,
            "motivo": " · ".join(reasons[:3]),
        }

        prev = candidates_by_id.get(pid)
        if prev is None or record["buy_score"] > prev["buy_score"]:
            candidates_by_id[pid] = record

    def _lock_days_remaining(locked_end_time: str | None) -> float:
        if not locked_end_time:
            return 0.0
        try:
            raw = str(locked_end_time).strip().replace("Z", "+00:00")
            lock_dt = datetime.fromisoformat(raw)
            now = datetime.now(lock_dt.tzinfo) if lock_dt.tzinfo else datetime.now()
            return max(0.0, (lock_dt - now).total_seconds() / 86400.0)
        except Exception:
            return 99.0

    # 1) Jugadores de otros managers (solo con clausula ABIERTA y sin blindaje)
    for rival_manager, team_data in other_teams:
        for p in team_data.get("players") or []:
            pm = p.get("playerMaster") or {}
            clause_val = float(p.get("buyoutClause") or pm.get("marketValue") or 0)
            clause_label, clause_open = format_clause_lock(p.get("buyoutClauseLockedEndTime"))
            blindado = bool(p.get("isShielded"))
            if not clause_open or blindado:
                continue
            lock_days = _lock_days_remaining(p.get("buyoutClauseLockedEndTime"))
            _evaluate_candidate(
                pm=pm,
                origin=rival_manager,
                buy_cost=clause_val,
                clause_label=clause_label,
                clause_open=clause_open,
                es_libre=False,
                blindado=blindado,
                lock_days=lock_days,
            )

    # 2) Jugadores libres de la LIGA en mercado actual
    for m in market:
        if str(m.get("discr") or "") != "marketPlayerLeague":
            continue
        pm = m.get("playerMaster") or {}
        sale_price = float(m.get("salePrice") or pm.get("marketValue") or 0)
        _evaluate_candidate(
            pm=pm,
            origin="LIGA",
            buy_cost=sale_price,
            clause_label="Libre",
            clause_open=False,
            es_libre=True,
            blindado=False,
            lock_days=0.0,
        )

    if not candidates_by_id:
        return []

    df_all = pd.DataFrame(candidates_by_id.values())
    grouped_results: list[tuple[str, pd.DataFrame]] = []
    for b_idx in sorted(df_all["bucket_idx"].unique()):
        sub = (
            df_all[df_all["bucket_idx"] == b_idx]
            .sort_values(by=["buy_score", "puntos_esperados"], ascending=[False, False])
            .head(max_per_bucket)
        )
        if not sub.empty:
            grouped_results.append((str(sub.iloc[0]["bucket_label"]), sub))

    return grouped_results


def fetch_league_activities(
    client: FantasyClient, league_id: str, max_pages: int = 30
) -> list[dict[str, Any]]:
    """Descarga el historial paginado de actividad de la liga."""
    all_acts: list[dict[str, Any]] = []
    for page in range(max_pages):
        try:
            acts = client.get_activity(league_id, page)
        except Exception:
            break
        if not acts:
            break
        all_acts.extend(acts)
    return all_acts


def fetch_my_purchase_info(
    client: FantasyClient,
    league_id: str,
    my_user_id: str,
    my_player_ids: set[str],
    activities: list[dict[str, Any]] | None = None,
    max_pages: int = 30,
) -> dict[str, tuple[float, str]]:
    """Obtiene el ultimo precio y fecha ISO de adquisicion de cada jugador de mi plantilla."""
    records: list[tuple[str, str, float]] = []  # (iso_date, player_id, amount)
    acts_list = (
        activities
        if activities is not None
        else fetch_league_activities(client, league_id, max_pages=max_pages)
    )

    for a in acts_list:
        pid = str(a.get("playerMasterId", ""))
        if pid not in my_player_ids:
            continue
        act_type = a.get("activityTypeId")
        # type 1 (u1==me): compra/clausulazo a rival; type 31 (u1==me): compra al mercado Liga
        if str(a.get("user1Id", "")) == my_user_id and act_type in (1, 31, 32):
            amount = a.get("amount")
            if amount is not None:
                records.append((str(a.get("createdAt", "")), pid, float(amount)))

    try:
        mh = client.get_market_history(league_id)
    except Exception:
        mh = []

    for item in mh:
        if item.get("operation") != "purchase":
            continue
        pid = str((item.get("player") or {}).get("id", ""))
        money = item.get("money")
        if pid in my_player_ids and money is not None:
            records.append((str(item.get("date", "")), pid, float(money)))

    records.sort(key=lambda r: r[0])
    purchase_info: dict[str, tuple[float, str]] = {}
    for iso_date, pid, amount in records:
        purchase_info[pid] = (amount, iso_date)
    return purchase_info


def build_team_value_history_30d(
    client: FantasyClient,
    my_players: list[dict[str, Any]],
    activities: list[dict[str, Any]],
    histories: dict[str, list[dict[str, Any]]],
    my_user_id: str,
    days: int = 30,
) -> list[dict[str, Any]]:
    """Reconstruye el valor real diario de tu equipo durante los ultimos N dias."""
    today = datetime.now().date()
    cutoff = today - timedelta(days=days)

    curr_pids: set[str] = set()
    curr_mv_by_pid: dict[str, float] = {}
    for p in my_players:
        pm = p.get("playerMaster") or {}
        pid = str(pm.get("id", ""))
        if pid:
            curr_pids.add(pid)
            curr_mv_by_pid[pid] = float(pm.get("marketValue") or 0)

    my_tx: list[tuple[str, Any, str, str]] = []
    for a in activities:
        pid = str(a.get("playerMasterId") or "")
        if not pid:
            continue
        t = a.get("activityTypeId")
        u1 = str(a.get("user1Id") or "")
        u2 = str(a.get("user2Id") or "")
        op: str | None = None
        if u1 == my_user_id and t in (1, 31, 32):
            op = "buy"
        elif (u1 == my_user_id and t == 33) or (u2 == my_user_id and t == 1):
            op = "sell"
        if not op:
            continue
        raw_dt = str(a.get("createdAt") or "")
        try:
            d = datetime.strptime(raw_dt[:10], "%Y-%m-%d").date()
        except Exception:
            continue
        if d >= cutoff:
            my_tx.append((raw_dt, d, pid, op))

    my_tx.sort(key=lambda x: x[0], reverse=True)

    roster = set(curr_pids)
    all_needed_pids = set(curr_pids)
    rosters_by_day: dict[Any, set[str]] = {}
    tx_idx = 0
    for offset in range(days):
        day = today - timedelta(days=offset)
        rosters_by_day[day] = set(roster)
        all_needed_pids |= roster
        while tx_idx < len(my_tx) and my_tx[tx_idx][1] >= day:
            _, _, pid, op = my_tx[tx_idx]
            if op == "buy":
                roster.discard(pid)
            elif op == "sell":
                roster.add(pid)
            tx_idx += 1

    # Descargar historicos faltantes de jugadores vendidos en los ultimos 30 dias
    missing_pids = {pid for pid in all_needed_pids if pid not in histories}
    if missing_pids:
        extra_histories = fetch_histories_parallel(client, missing_pids)
        histories.update(extra_histories)

    # Indexar valor por fecha YYYY-MM-DD para cada jugador requerido
    price_by_pid_date: dict[str, dict[str, float]] = {}
    for pid in all_needed_pids:
        entries = histories.get(pid) or []
        by_day: dict[str, float] = {}
        for item in entries:
            d_key = str(item.get("date") or "")[:10]
            if d_key and item.get("marketValue") is not None:
                by_day[d_key] = float(item["marketValue"])
        price_by_pid_date[pid] = by_day

    series: list[dict[str, Any]] = []
    sorted_days = sorted(rosters_by_day.keys())
    prev_val: float | None = None
    for day in sorted_days:
        d_key = day.isoformat()
        total_val = 0.0
        for pid in rosters_by_day[day]:
            by_day = price_by_pid_date.get(pid) or {}
            if d_key in by_day:
                val = by_day[d_key]
            elif day == today and pid in curr_mv_by_pid:
                val = curr_mv_by_pid[pid]
            else:
                # Fallback al registro mas cercano anterior o posterior
                prior_keys = [k for k in by_day if k <= d_key]
                if prior_keys:
                    val = by_day[max(prior_keys)]
                elif by_day:
                    val = by_day[min(by_day)]
                else:
                    val = curr_mv_by_pid.get(pid, 0.0)
            total_val += val

        diff_prev = (total_val - prev_val) if prev_val is not None else 0.0
        pct_prev = (diff_prev / prev_val * 100.0) if (prev_val and prev_val > 0) else 0.0
        series.append(
            {
                "date": d_key,
                "label": day.strftime("%d/%m"),
                "value": total_val,
                "diff_prev": diff_prev,
                "pct_prev": pct_prev,
                "n_players": len(rosters_by_day[day]),
            }
        )
        prev_val = total_val

    return series


def days_since_iso(iso_date: str | None) -> int | None:
    """Devuelve el numero de dias transcurridos desde una fecha ISO hasta hoy."""
    if not iso_date:
        return None
    try:
        raw = str(iso_date).strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(raw)
        now = datetime.now(dt.tzinfo) if dt.tzinfo else datetime.now()
        return max(0, (now.date() - dt.date()).days)
    except Exception:
        return None


def build_sell_proposals(
    my_players: list[dict[str, Any]],
    histories: dict[str, list[dict[str, Any]]],
    next_fixture_by_team: dict[str, dict[str, Any]],
    lineup: dict[str, Any],
    purchase_prices: dict[str, float] | None = None,
    max_per_bucket: int = 3,
) -> list[tuple[str, pd.DataFrame]]:
    """Identifica jugadores de mi plantilla aconsejables para vender."""
    starter_ids = {p["id"] for p in (lineup.get("starters") or [])}
    selected_coach_id = (lineup.get("coach") or {}).get("id", "")

    rows: list[dict[str, Any]] = []
    for p in my_players:
        pm = p.get("playerMaster") or {}
        pid = str(pm.get("id", ""))
        pos = POSITION_MAP.get(str(pm.get("positionId", "")), "?")
        status = str(pm.get("playerStatus") or "ok").lower()
        metrics = compute_price_metrics(histories.get(pid, []), float(pm.get("marketValue") or 0))
        proj = compute_expected_points(pm, next_fixture_by_team)
        clause_label, clause_open = format_clause_lock(p.get("buyoutClauseLockedEndTime"))

        sell_score = 0.0
        reasons: list[str] = []

        if status == "injured":
            sell_score += 65
            reasons.append("Lesionado")
        elif status == "suspended":
            sell_score += 55
            reasons.append("Sancionado")
        elif status == "out_of_league":
            sell_score += 90
            reasons.append("Fuera de liga")
        elif status == "doubtful":
            sell_score += 18
            reasons.append("En duda")

        if metrics["subida_1d"] < 0:
            sell_score += 30 if metrics["pct_1d"] <= -1.0 else 20
            reasons.append(f"Baja hoy ({fmt_eur(metrics['subida_1d'], signed=True)})")

        if metrics["subida_7d"] < 0:
            sell_score += 22 if metrics["pct_7d"] <= -3.0 else 12
            reasons.append(f"Caída 7d ({fmt_pct(metrics['pct_7d'])})")

        min_rec = proj["min_recientes"]
        if min_rec is not None and min_rec < 45:
            sell_score += 32
            reasons.append(f"Pocos minutos ({int(round(min_rec))}')")
        elif min_rec is not None and min_rec < 65 and pid not in starter_ids:
            sell_score += 12
            reasons.append(f"Rol suplente ({int(round(min_rec))}')")

        if pos == "ENT":
            if pid != selected_coach_id:
                sell_score += 35
                reasons.append("2º entrenador (suplente)")
        else:
            if pid not in starter_ids:
                sell_score += 14
                reasons.append("Fuera del 11 titular")
                if proj["puntos_esperados"] < 4.0:
                    sell_score += 16
                    reasons.append(f"Proy. baja ({fmt_pts(proj['puntos_esperados'])} pts)")
                if metrics["precio_actual"] >= 15_000_000:
                    sell_score += 14
                    reasons.append("Capital alto en banquillo")
            elif status == "ok":
                # Proteger titulares clave sanos frente a ligeras correcciones de mercado
                if proj["puntos_esperados"] >= 7.0:
                    continue
                if proj["puntos_esperados"] >= 5.0:
                    sell_score -= 22

        # Solo recomendar venta cuando existan senales reales (>= 28 puntos de alerta)
        if sell_score < 28:
            continue

        if sell_score >= 60:
            prioridad = "Alta"
        elif sell_score >= 40:
            prioridad = "Media"
        else:
            prioridad = "Vigilar"

        buy_price = (purchase_prices or {}).get(pid)
        clausula_val = float(p.get("buyoutClause") or 0)
        diff_buy = (metrics["precio_actual"] - buy_price) if buy_price is not None else None
        pct_buy = (
            (diff_buy / buy_price * 100.0)
            if (buy_price is not None and buy_price > 0 and diff_buy is not None)
            else None
        )
        dif_clausula_compra = (
            (clausula_val - buy_price)
            if (buy_price is not None and clausula_val > 0)
            else None
        )
        pct_clausula_compra = (
            (dif_clausula_compra / buy_price * 100.0)
            if (buy_price is not None and buy_price > 0 and dif_clausula_compra is not None)
            else None
        )

        bucket_idx, bucket_label = format_price_bucket(metrics["precio_actual"])
        rows.append(
            {
                "bucket_idx": bucket_idx,
                "bucket_label": bucket_label,
                "jugador": str(pm.get("nickname") or pm.get("name") or "Desconocido"),
                "club": str((pm.get("team") or {}).get("name") or ""),
                "posicion": pos,
                "estado": status,
                "precio_compra": buy_price,
                "precio_actual": metrics["precio_actual"],
                "dif_compra": diff_buy,
                "pct_compra": pct_buy,
                "clausula": clausula_val,
                "dif_clausula_compra": dif_clausula_compra,
                "pct_clausula_compra": pct_clausula_compra,
                "subida_1d": metrics["subida_1d"],
                "pct_1d": metrics["pct_1d"],
                "subida_7d": metrics["subida_7d"],
                "pct_7d": metrics["pct_7d"],
                "puntos_esperados": proj["puntos_esperados"],
                "dias_clausula": clause_label,
                "clausula_abierta": clause_open,
                "prioridad": prioridad,
                "sell_score": sell_score,
                "motivo": " · ".join(reasons[:3]),
            }
        )

    if not rows:
        return []

    df_all = pd.DataFrame(rows)
    grouped_results: list[tuple[str, pd.DataFrame]] = []
    for b_idx in sorted(df_all["bucket_idx"].unique()):
        sub = (
            df_all[df_all["bucket_idx"] == b_idx]
            .sort_values(by=["sell_score", "precio_actual"], ascending=[False, False])
            .head(max_per_bucket)
        )
        if not sub.empty:
            grouped_results.append((str(sub.iloc[0]["bucket_label"]), sub))
    return grouped_results


def recommend_premium_lineup(
    my_players: list[dict[str, Any]],
    next_fixture_by_team: dict[str, dict[str, Any]] | None = None,
    target_week: int | None = None,
) -> dict[str, Any]:
    available_by_pos: dict[str, list[dict[str, Any]]] = {
        "POR": [],
        "DEF": [],
        "MED": [],
        "DEL": [],
    }
    coaches: list[dict[str, Any]] = []
    discarded: list[dict[str, Any]] = []

    for item in my_players:
        pm = item.get("playerMaster") or {}
        pos = POSITION_MAP.get(str(pm.get("positionId", "")), "?")
        status = str(pm.get("playerStatus") or "ok").lower()
        name = str(pm.get("nickname") or pm.get("name") or "Desconocido")
        club = str((pm.get("team") or {}).get("name") or "")
        proj = compute_expected_points(pm, next_fixture_by_team)

        record = {
            "id": str(pm.get("id", "")),
            "jugador": name,
            "club": club,
            "posicion": pos,
            "estado": status,
            "media_puntos": proj["media_puntos"],
            "forma_reciente": proj["forma_reciente"],
            "min_recientes": proj["min_recientes"],
            "mins_factor": proj["mins_factor"],
            "fixture_label": proj["fixture_label"],
            "fixture_factor": proj["fixture_factor"],
            "puntos_esperados": proj["puntos_esperados"],
            "prob_ganar": proj.get("prob_ganar"),
            "prob_empatar": proj.get("prob_empatar"),
            "prob_perder": proj.get("prob_perder"),
            "resultado_probable": proj.get("resultado_probable"),
            "puntos_totales": int(pm.get("points") or 0),
        }

        if status in UNAVAILABLE_STATUSES:
            discarded.append(record)
            continue

        if pos == "ENT":
            coaches.append(record)
        elif pos in available_by_pos:
            available_by_pos[pos].append(record)

    for pos in available_by_pos:
        available_by_pos[pos].sort(
            key=lambda p: (p["puntos_esperados"], p["media_puntos"], p["puntos_totales"]),
            reverse=True,
        )
    coaches.sort(
        key=lambda p: (p["puntos_esperados"], p["media_puntos"], p["puntos_totales"]),
        reverse=True,
    )

    best_choice: dict[str, Any] | None = None

    for d_req, m_req, f_req in PREMIUM_FORMATIONS:
        if (
            len(available_by_pos["POR"]) < 1
            or len(available_by_pos["DEF"]) < d_req
            or len(available_by_pos["MED"]) < m_req
            or len(available_by_pos["DEL"]) < f_req
        ):
            continue

        starters = (
            available_by_pos["POR"][:1]
            + available_by_pos["DEF"][:d_req]
            + available_by_pos["MED"][:m_req]
            + available_by_pos["DEL"][:f_req]
        )
        captain = max(
            starters,
            key=lambda p: (p["puntos_esperados"], p["media_puntos"], p["puntos_totales"]),
        )
        # El capitan puntua doble (suma una vez mas su proyeccion)
        total_expected = sum(p["puntos_esperados"] for p in starters) + captain["puntos_esperados"]

        if best_choice is None or total_expected > best_choice["total_expected"]:
            best_choice = {
                "formation": f"{d_req}-{m_req}-{f_req}",
                "starters": starters,
                "captain": captain,
                "total_expected": total_expected,
            }

    if best_choice is None:
        return {
            "formation": "Sin formacion completa disponible",
            "starters": [],
            "captain": None,
            "bench": [],
            "coach": coaches[0] if coaches else None,
            "discarded": discarded,
            "total_expected": 0.0,
        }

    starter_ids = {p["id"] for p in best_choice["starters"]}

    # Banquillo: hasta 4 reservas, maximo 1 por posicion (POR, DEF, MED, DEL), ordenados por prioridad
    bench: list[dict[str, Any]] = []
    for pos in ("POR", "DEF", "MED", "DEL"):
        candidates = [p for p in available_by_pos[pos] if p["id"] not in starter_ids]
        if candidates:
            bench.append(candidates[0])
    bench.sort(
        key=lambda p: (p["puntos_esperados"], p["media_puntos"], p["puntos_totales"]),
        reverse=True,
    )
    bench = bench[:4]

    selected_coach = coaches[0] if coaches else None
    total_with_coach = best_choice["total_expected"] + (
        selected_coach["puntos_esperados"] if selected_coach else 0.0
    )

    return {
        "target_week": target_week,
        "formation": best_choice["formation"],
        "starters": best_choice["starters"],
        "captain": best_choice["captain"],
        "bench": bench,
        "coach": selected_coach,
        "backup_coaches": coaches[1:],
        "discarded": discarded,
        "total_expected": total_with_coach,
        "total_expected_players": best_choice["total_expected"],
    }


def fmt_eur(value: float, signed: bool = False) -> str:
    rounded = int(round(value))
    sign = "+" if signed and rounded > 0 else ""
    formatted = f"{rounded:,}".replace(",", ".")
    return f"{sign}{formatted} €"


def fmt_pct(value: float) -> str:
    sign = "+" if value > 0 else ""
    return f"{sign}{value:.2f}%".replace(".", ",")


def fmt_pts(value: float) -> str:
    return f"{value:.2f}".replace(".", ",")


def format_clause_lock(locked_end_time: str | None) -> tuple[str, bool]:
    """Devuelve (etiqueta_tiempo_restante, clausula_abierta)."""
    if not locked_end_time:
        return "Abierta", True
    try:
        raw = str(locked_end_time).strip().replace("Z", "+00:00")
        lock_dt = datetime.fromisoformat(raw)
        now = datetime.now(lock_dt.tzinfo) if lock_dt.tzinfo else datetime.now()
        delta = lock_dt - now
        total_secs = delta.total_seconds()
        if total_secs <= 0:
            return "Abierta", True
        days = delta.days
        hours = delta.seconds // 3600
        if days >= 1:
            return f"{days}d {hours}h", False
        return f"{max(1, hours)}h", False
    except Exception:
        return "N/D", False


def delta_color(value: float) -> str:
    if value > 0.005:
        return "#15803d"
    if value < -0.005:
        return "#b91c1c"
    return "#475569"


def pos_badge(pos: str) -> str:
    bg, fg = POSITION_COLORS.get(pos, ("#e2e8f0", "#334155"))
    return (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:999px;'
        f'font-size:11px;font-weight:700;letter-spacing:0.3px;background:{bg};color:{fg};">'
        f"{html.escape(pos)}</span>"
    )


def status_badge(status: str) -> str:
    info = STATUS_LABELS.get(status)
    if not info:
        return ""
    label, bg, fg = info
    return (
        f' <span style="display:inline-block;padding:1px 6px;border-radius:4px;'
        f'font-size:10px;font-weight:600;background:{bg};color:{fg};vertical-align:middle;">'
        f"{html.escape(label)}</span>"
    )


def clause_lock_badge(label: str, is_open: bool, is_free: bool = False) -> str:
    if is_free:
        return (
            '<span style="display:inline-block;padding:2px 8px;border-radius:999px;'
            'font-size:11px;font-weight:700;background:#f1f5f9;color:#475569;">Libre</span>'
        )
    if is_open:
        return (
            '<span style="display:inline-block;padding:2px 8px;border-radius:999px;'
            'font-size:11px;font-weight:700;background:#dcfce7;color:#166534;">Abierta</span>'
        )
    return (
        '<span style="display:inline-block;padding:2px 8px;border-radius:999px;'
        'font-size:11px;font-weight:700;background:#fef3c7;color:#92400e;">'
        f"{html.escape(label)}</span>"
    )


def render_delta_cell(
    diff_val: Any, pct_val: Any, pad: str, invert_color: bool = False
) -> str:
    """Renderiza una celda con diferencia absoluta en EUR y porcentaje debajo en la misma columna."""
    if diff_val is None or pd.isna(diff_val):
        return (
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;'
            f'font-size:12px;color:#64748b;white-space:nowrap;">N/D</td>'
        )
    diff_f = float(diff_val)
    color = delta_color(-diff_f if invert_color else diff_f)
    pct_sub = (
        f'<div style="font-size:11px;font-weight:600;color:{color};margin-top:2px;">{fmt_pct(float(pct_val))}</div>'
        if pct_val is not None and pd.notna(pct_val)
        else ""
    )
    return (
        f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;'
        f'font-size:12px;font-weight:700;color:{color};white-space:nowrap;">'
        f"{fmt_eur(diff_f, signed=True)}{pct_sub}</td>"
    )


def render_price_table(
    df: pd.DataFrame,
    empty_message: str,
    include_clause_col: bool = True,
    include_manager_col: bool = False,
    include_purchase_cols: bool = False,
    include_clause_amount_col: bool = False,
) -> str:
    pad = "8px 5px" if include_purchase_cols else ("9px 7px" if include_manager_col else "9px 8px")
    th_left = (
        f"padding:{pad};text-align:left;font-size:10.5px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.3px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )
    th_right = (
        f"padding:{pad};text-align:right;font-size:10.5px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.3px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )
    th_center = (
        f"padding:{pad};text-align:center;font-size:10.5px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.3px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )

    if df.empty:
        return (
            f'<p style="margin:8px 0 0;padding:14px;background:#f8fafc;border:1px solid #e2e8f0;'
            f'border-radius:8px;color:#64748b;font-size:13px;">{html.escape(empty_message)}</p>'
        )

    rows_html: list[str] = []
    for idx, row in enumerate(df.itertuples(index=False)):
        row_bg = "#ffffff" if idx % 2 == 0 else "#f8fafc"
        club_html = (
            f'<div style="font-size:11px;color:#64748b;margin-top:2px;">{html.escape(row.club)}</div>'
            if getattr(row, "club", "")
            else ""
        )
        manager_val = str(getattr(row, "manager", "LIGA"))
        manager_cell_html = (
            '<span style="display:inline-block;padding:2px 7px;border-radius:4px;'
            'font-size:11px;font-weight:700;background:#e2e8f0;color:#334155;">LIGA</span>'
            if manager_val == "LIGA"
            else html.escape(manager_val)
        )
        manager_td = (
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;font-size:12px;color:#334155;white-space:nowrap;">{manager_cell_html}</td>'
            if include_manager_col
            else ""
        )
        buy_price_val = getattr(row, "precio_compra", None)
        has_buy = buy_price_val is not None and pd.notna(buy_price_val)
        buy_price_td = (
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12px;color:#475569;white-space:nowrap;">'
            f"{fmt_eur(float(buy_price_val)) if has_buy else 'N/D'}</td>"
            if include_purchase_cols
            else ""
        )
        dias_val = getattr(row, "dias_comprado", None)
        has_dias = dias_val is not None and pd.notna(dias_val)
        dias_str = f"{int(dias_val)}d" if has_dias else "N/D"
        dias_td = (
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:center;font-size:12px;font-weight:600;color:#334155;white-space:nowrap;">{dias_str}</td>'
            if include_purchase_cols
            else ""
        )
        diff_buy_td = (
            render_delta_cell(
                getattr(row, "dif_compra", None),
                getattr(row, "pct_compra", None),
                pad,
            )
            if include_purchase_cols
            else ""
        )
        rent_diaria_td = (
            render_delta_cell(
                getattr(row, "rent_diaria", None),
                getattr(row, "pct_rent_diaria", None),
                pad,
            )
            if include_purchase_cols
            else ""
        )
        diff_1d_td = render_delta_cell(row.subida_1d, row.pct_1d, pad)
        diff_7d_td = render_delta_cell(row.subida_7d, row.pct_7d, pad)
        diff_buy_7d_td = (
            render_delta_cell(
                getattr(row, "dif_compra_7d", None),
                getattr(row, "pct_compra_7d", None),
                pad,
            )
            if include_purchase_cols
            else ""
        )
        show_clause_amt = include_purchase_cols or include_clause_amount_col
        clausula_val = getattr(row, "clausula", None)
        has_clausula = clausula_val is not None and pd.notna(clausula_val) and float(clausula_val) > 0
        clausula_amt_td = (
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12px;color:#334155;white-space:nowrap;">'
            f"{fmt_eur(float(clausula_val)) if has_clausula else 'N/D'}</td>"
            if show_clause_amt
            else ""
        )
        diff_clausula_buy_td = (
            render_delta_cell(
                getattr(row, "dif_clausula_compra", None),
                getattr(row, "pct_clausula_compra", None),
                pad,
            )
            if include_purchase_cols
            else ""
        )
        clause_td = (
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:center;white-space:nowrap;">'
            f'{clause_lock_badge(str(getattr(row, "dias_clausula", "Libre")), bool(getattr(row, "clausula_abierta", False)), bool(getattr(row, "es_libre", False)))}</td>'
            if include_clause_col
            else ""
        )
        rows_html.append(
            f'<tr style="background:{row_bg};">'
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;font-size:12.5px;font-weight:600;color:#0f172a;">'
            f"{html.escape(row.jugador)}{status_badge(getattr(row, 'estado', 'ok'))}{club_html}</td>"
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:center;">{pos_badge(row.posicion)}</td>'
            f"{manager_td}"
            f"{buy_price_td}"
            f"{dias_td}"
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12.5px;font-weight:600;color:#0f172a;white-space:nowrap;">{fmt_eur(row.precio_actual)}</td>'
            f"{diff_buy_td}"
            f"{rent_diaria_td}"
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12px;color:#475569;white-space:nowrap;">{fmt_eur(row.precio_ayer)}</td>'
            f"{diff_1d_td}"
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12px;color:#475569;white-space:nowrap;">{fmt_eur(row.media_7d)}</td>'
            f"{diff_7d_td}"
            f"{diff_buy_7d_td}"
            f"{clausula_amt_td}"
            f"{diff_clausula_buy_td}"
            f"{clause_td}"
            f"</tr>"
        )

    manager_th = f'<th style="{th_left}">Mánager propietario</th>' if include_manager_col else ""
    buy_price_th = f'<th style="{th_right}">Precio compra</th>' if include_purchase_cols else ""
    dias_th = f'<th style="{th_center}">Días compra</th>' if include_purchase_cols else ""
    diff_buy_th = f'<th style="{th_right}">Dif. compra (€)</th>' if include_purchase_cols else ""
    rent_diaria_th = f'<th style="{th_right}">Rent./día (€)</th>' if include_purchase_cols else ""
    diff_buy_7d_th = f'<th style="{th_right}">Dif. 7d vs. compra</th>' if include_purchase_cols else ""
    clausula_amt_th = (
        f'<th style="{th_right}">Cláusula</th>'
        if (include_purchase_cols or include_clause_amount_col)
        else ""
    )
    diff_clausula_buy_th = f'<th style="{th_right}">Cláusula vs. compra</th>' if include_purchase_cols else ""
    clause_th = f'<th style="{th_center}">Días cláusula</th>' if include_clause_col else ""

    return (
        '<div style="overflow-x:auto;">'
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
        'style="border-collapse:collapse;width:100%;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">'
        "<thead><tr>"
        f'<th style="{th_left}">Jugador</th>'
        f'<th style="{th_center}">Pos.</th>'
        f"{manager_th}"
        f"{buy_price_th}"
        f"{dias_th}"
        f'<th style="{th_right}">Precio actual</th>'
        f"{diff_buy_th}"
        f"{rent_diaria_th}"
        f'<th style="{th_right}">Precio día ant.</th>'
        f'<th style="{th_right}">Dif. 1d (€)</th>'
        f'<th style="{th_right}">Media 7d ant.</th>'
        f'<th style="{th_right}">Dif. vs. 7d (€)</th>'
        f"{diff_buy_7d_th}"
        f"{clausula_amt_th}"
        f"{diff_clausula_buy_th}"
        f"{clause_th}"
        "</tr></thead>"
        f'<tbody>{"".join(rows_html)}</tbody>'
        "</table>"
        "</div>"
    )


def render_top10_rivals_table(df: pd.DataFrame, empty_message: str) -> str:
    pad = "9px 9px"
    th_left = (
        f"padding:{pad};text-align:left;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )
    th_right = (
        f"padding:{pad};text-align:right;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )
    th_center = (
        f"padding:{pad};text-align:center;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )

    if df.empty:
        return (
            f'<p style="margin:8px 0 0;padding:14px;background:#f8fafc;border:1px solid #e2e8f0;'
            f'border-radius:8px;color:#64748b;font-size:13px;">{html.escape(empty_message)}</p>'
        )

    rows_html: list[str] = []
    for idx, row in enumerate(df.itertuples(index=False)):
        row_bg = "#ffffff" if idx % 2 == 0 else "#f8fafc"
        club_html = (
            f'<div style="font-size:11px;color:#64748b;margin-top:2px;">{html.escape(row.club)}</div>'
            if getattr(row, "club", "")
            else ""
        )
        shield_html = (
            ' <span style="display:inline-block;padding:1px 5px;border-radius:4px;'
            'font-size:10px;font-weight:600;background:#e0e7ff;color:#3730a3;">Blindado</span>'
            if getattr(row, "blindado", False)
            else ""
        )
        clause_lock_badge = (
            '<span style="display:inline-block;padding:2px 8px;border-radius:999px;'
            'font-size:11px;font-weight:700;background:#dcfce7;color:#166534;">Abierta</span>'
            if getattr(row, "clausula_abierta", False)
            else f'<span style="display:inline-block;padding:2px 8px;border-radius:999px;'
            f'font-size:11px;font-weight:700;background:#fef3c7;color:#92400e;">'
            f'{html.escape(str(getattr(row, "dias_clausula", "N/D")))}</span>'
        )
        rows_html.append(
            f'<tr style="background:{row_bg};">'
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;font-size:13px;font-weight:600;color:#0f172a;">'
            f"{html.escape(row.jugador)}{status_badge(getattr(row, 'estado', 'ok'))}{club_html}</td>"
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:center;">{pos_badge(row.posicion)}</td>'
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;font-size:13px;color:#334155;">{html.escape(row.manager)}</td>'
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;font-weight:600;color:#0f172a;white-space:nowrap;">{fmt_eur(row.precio_actual)}</td>'
            f"{render_delta_cell(row.subida_1d, getattr(row, 'pct_1d', None), pad)}"
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;color:#475569;white-space:nowrap;">{fmt_eur(row.media_7d)}</td>'
            f"{render_delta_cell(row.subida_7d, getattr(row, 'pct_7d', None), pad)}"
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;color:#334155;white-space:nowrap;">{fmt_eur(row.clausula)}{shield_html}</td>'
            f"{render_delta_cell(getattr(row, 'dif_clausula_actual', None), getattr(row, 'pct_clausula_actual', None), pad, invert_color=True)}"
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:center;white-space:nowrap;">{clause_lock_badge}</td>'
            f"</tr>"
        )

    return (
        '<div style="overflow-x:auto;">'
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
        'style="border-collapse:collapse;width:100%;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">'
        "<thead><tr>"
        f'<th style="{th_left}">Jugador</th>'
        f'<th style="{th_center}">Posición</th>'
        f'<th style="{th_left}">Mánager propietario</th>'
        f'<th style="{th_right}">Precio actual</th>'
        f'<th style="{th_right}">Subida 1d (€)</th>'
        f'<th style="{th_right}">Media 7 días ant.</th>'
        f'<th style="{th_right}">Subida vs. 7d (€)</th>'
        f'<th style="{th_right}">Cláusula</th>'
        f'<th style="{th_right}">Cláusula vs. actual</th>'
        f'<th style="{th_center}">Días cláusula</th>'
        "</tr></thead>"
        f'<tbody>{"".join(rows_html)}</tbody>'
        "</table>"
        "</div>"
    )


def render_lineup_section(lineup: dict[str, Any]) -> str:
    th_left = (
        "padding:10px 12px;text-align:left;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )
    th_right = (
        "padding:10px 12px;text-align:right;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )
    th_center = (
        "padding:10px 12px;text-align:center;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )

    captain_id = (lineup.get("captain") or {}).get("id", "")
    coach = lineup.get("coach")
    bench = lineup.get("bench") or []
    discarded = lineup.get("discarded") or []
    starters = lineup.get("starters") or []

    summary_cards = (
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:18px;">'
        "<tr>"
        '<td width="33%" style="padding:12px 14px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;">'
        '<div style="font-size:11px;font-weight:700;text-transform:uppercase;color:#64748b;">Formación óptima</div>'
        f'<div style="font-size:20px;font-weight:800;color:#0f172a;margin-top:4px;">{html.escape(str(lineup["formation"]))}</div>'
        "</td>"
        '<td width="2%"></td>'
        '<td width="32%" style="padding:12px 14px;background:#fffbeb;border:1px solid #fde68a;border-radius:8px;">'
        '<div style="font-size:11px;font-weight:700;text-transform:uppercase;color:#92400e;">Capitán (puntúa x2)</div>'
        f'<div style="font-size:16px;font-weight:800;color:#78350f;margin-top:4px;">{html.escape((lineup.get("captain") or {}).get("jugador", "N/D"))}</div>'
        "</td>"
        '<td width="2%"></td>'
        '<td width="31%" style="padding:12px 14px;background:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;">'
        '<div style="font-size:11px;font-weight:700;text-transform:uppercase;color:#166534;">Proyección total</div>'
        f'<div style="font-size:20px;font-weight:800;color:#14532d;margin-top:4px;">{fmt_pts(lineup["total_expected"])} pts</div>'
        "</td>"
        "</tr></table>"
    )

    starter_rows: list[str] = []
    for idx, p in enumerate(starters):
        is_cap = p["id"] == captain_id
        row_bg = "#fffbeb" if is_cap else ("#ffffff" if idx % 2 == 0 else "#f8fafc")
        cap_badge = (
            ' <span style="display:inline-block;padding:2px 7px;border-radius:4px;'
            'font-size:10px;font-weight:800;background:#f59e0b;color:#ffffff;vertical-align:middle;">'
            "CAPITÁN x2</span>"
            if is_cap
            else ""
        )
        effective_pts = p["puntos_esperados"] * (2.0 if is_cap else 1.0)
        club_html = (
            f'<div style="font-size:11px;color:#64748b;margin-top:2px;">{html.escape(p["club"])}</div>'
            if p.get("club")
            else ""
        )
        min_str = f'{int(round(p["min_recientes"]))}\'' if p.get("min_recientes") is not None else "—"
        fix_mult = float(p.get("fixture_factor", 1.0))
        fix_pct = (fix_mult - 1.0) * 100.0
        fix_color = "#15803d" if fix_pct > 1.5 else ("#b91c1c" if fix_pct < -1.5 else "#475569")
        starter_rows.append(
            f'<tr style="background:{row_bg};">'
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;font-size:13px;font-weight:600;color:#0f172a;">'
            f"{html.escape(p['jugador'])}{cap_badge}{status_badge(p['estado'])}{club_html}</td>"
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;text-align:center;">{pos_badge(p["posicion"])}</td>'
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;font-size:12px;color:{fix_color};white-space:nowrap;">{html.escape(p.get("fixture_label", "N/D"))}</td>'
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;color:#475569;">{fmt_pts(p["media_puntos"])}</td>'
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;color:#475569;">{fmt_pts(p["forma_reciente"])}</td>'
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;text-align:right;font-size:12px;color:#475569;white-space:nowrap;">{min_str}</td>'
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;font-weight:700;color:#0f172a;white-space:nowrap;">'
            f"{fmt_pts(effective_pts)} pts{' (x2)' if is_cap else ''}</td>"
            f"</tr>"
        )

    week_tag = f" · Jornada {lineup['target_week']}" if lineup.get("target_week") else ""
    starters_table = (
        f'<h3 style="margin:0 0 10px;font-size:14px;font-weight:700;color:#1e293b;">11 Titular{html.escape(week_tag)}</h3>'
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
        'style="border-collapse:collapse;width:100%;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;margin-bottom:20px;">'
        "<thead><tr>"
        f'<th style="{th_left}">Jugador</th>'
        f'<th style="{th_center}">Posición</th>'
        f'<th style="{th_left}">Próximo partido</th>'
        f'<th style="{th_right}">Media temp.</th>'
        f'<th style="{th_right}">Forma pond. (5J)</th>'
        f'<th style="{th_right}">Min. rec.</th>'
        f'<th style="{th_right}">Puntos esperados</th>'
        "</tr></thead>"
        f'<tbody>{"".join(starter_rows)}</tbody>'
        "</table>"
    )

    # Banquillo (hasta 4 reservas, max 1 por posicion, ordenados por prioridad)
    bench_rows: list[str] = []
    for priority, p in enumerate(bench, start=1):
        row_bg = "#ffffff" if priority % 2 == 1 else "#f8fafc"
        club_html = (
            f'<div style="font-size:11px;color:#64748b;margin-top:2px;">{html.escape(p["club"])}</div>'
            if p.get("club")
            else ""
        )
        min_str = f'{int(round(p["min_recientes"]))}\'' if p.get("min_recientes") is not None else "—"
        fix_mult = float(p.get("fixture_factor", 1.0))
        fix_pct = (fix_mult - 1.0) * 100.0
        fix_color = "#15803d" if fix_pct > 1.5 else ("#b91c1c" if fix_pct < -1.5 else "#475569")
        bench_rows.append(
            f'<tr style="background:{row_bg};">'
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;text-align:center;font-size:12px;font-weight:700;color:#475569;">#{priority}</td>'
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;font-size:13px;font-weight:600;color:#0f172a;">'
            f"{html.escape(p['jugador'])}{status_badge(p['estado'])}{club_html}</td>"
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;text-align:center;">{pos_badge(p["posicion"])}</td>'
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;font-size:12px;color:{fix_color};white-space:nowrap;">{html.escape(p.get("fixture_label", "N/D"))}</td>'
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;color:#475569;">{fmt_pts(p["media_puntos"])}</td>'
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;color:#475569;">{fmt_pts(p["forma_reciente"])}</td>'
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;text-align:right;font-size:12px;color:#475569;white-space:nowrap;">{min_str}</td>'
            f'<td style="padding:9px 10px;border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;font-weight:700;color:#0f172a;white-space:nowrap;">{fmt_pts(p["puntos_esperados"])} pts</td>'
            f"</tr>"
        )

    bench_table = (
        '<h3 style="margin:0 0 10px;font-size:14px;font-weight:700;color:#1e293b;">'
        "Banquillo recomendado (hasta 4 reservas, máx. 1 por posición, por prioridad)</h3>"
        + (
            '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
            'style="border-collapse:collapse;width:100%;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;margin-bottom:20px;">'
            "<thead><tr>"
            f'<th style="{th_center}">Prioridad</th>'
            f'<th style="{th_left}">Jugador</th>'
            f'<th style="{th_center}">Posición</th>'
            f'<th style="{th_left}">Próximo partido</th>'
            f'<th style="{th_right}">Media temp.</th>'
            f'<th style="{th_right}">Forma pond. (5J)</th>'
            f'<th style="{th_right}">Min. rec.</th>'
            f'<th style="{th_right}">Puntos esperados</th>'
            "</tr></thead>"
            f'<tbody>{"".join(bench_rows)}</tbody>'
            "</table>"
            if bench_rows
            else '<p style="margin:0 0 20px;color:#64748b;font-size:13px;">No hay reservas disponibles adicionales en tu plantilla.</p>'
        )
    )

    # Entrenador seleccionado
    if coach:
        backup_note = ""
        backup_coaches = lineup.get("backup_coaches") or []
        if backup_coaches:
            others = ", ".join(
                f"{c['jugador']} ({c.get('fixture_label', 'N/D')} · {fmt_pts(c['puntos_esperados'])} pts)"
                for c in backup_coaches
            )
            backup_note = f'<div style="font-size:12px;color:#64748b;margin-top:4px;">Alternativa en plantilla: {html.escape(others)}</div>'

        coach_block = (
            '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
            'style="border-collapse:collapse;width:100%;background:#faf5ff;border:1px solid #e9d5ff;border-radius:8px;margin-bottom:16px;">'
            "<tr><td style=\"padding:12px 14px;\">"
            f'{pos_badge("ENT")} '
            f'<strong style="font-size:14px;color:#3b0764;margin-left:6px;">Entrenador recomendado: {html.escape(coach["jugador"])}</strong>'
            f'<span style="font-size:13px;color:#6b21a8;margin-left:10px;">'
            f'{html.escape(coach.get("fixture_label", "N/D"))} · '
            f'P(G/E/P): {(coach.get("prob_ganar") or 0) * 100:.0f}% / '
            f'{(coach.get("prob_empatar") or 0) * 100:.0f}% / '
            f'{(coach.get("prob_perder") or 0) * 100:.0f}% · '
            f'Resultado más probable: <strong>{html.escape(str(coach.get("resultado_probable") or "N/D"))}</strong> · '
            f'Proyección: <strong>{fmt_pts(coach["puntos_esperados"])} pts</strong></span>'
            f"{backup_note}"
            "</td></tr></table>"
        )
    else:
        coach_block = (
            '<p style="margin:0 0 16px;padding:12px;background:#f8fafc;border:1px solid #e2e8f0;'
            'border-radius:8px;font-size:13px;color:#64748b;">No tienes ningún entrenador disponible en tu plantilla.</p>'
        )

    discarded_block = ""
    if discarded:
        items = ", ".join(
            f"{html.escape(p['jugador'])} ({html.escape(p['posicion'])}{status_badge(p['estado'])})"
            for p in discarded
        )
        discarded_block = (
            '<div style="padding:10px 14px;background:#fef2f2;border:1px solid #fecaca;'
            'border-radius:8px;font-size:12px;color:#7f1d1d;">'
            f"<strong>Descartados para la próxima jornada (lesión/sanción):</strong> {items}"
            "</div>"
        )

    return summary_cards + starters_table + bench_table + coach_block + discarded_block


def render_buy_proposals_section(
    buy_groups: list[tuple[str, pd.DataFrame]], team_money: float
) -> str:
    pad = "9px 8px"
    th_left = (
        f"padding:{pad};text-align:left;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )
    th_right = (
        f"padding:{pad};text-align:right;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )
    th_center = (
        f"padding:{pad};text-align:center;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )

    if not buy_groups:
        return (
            '<p style="margin:8px 0 0;padding:14px;background:#f8fafc;border:1px solid #e2e8f0;'
            'border-radius:8px;color:#64748b;font-size:13px;">No hay propuestas de compra destacadas en este momento.</p>'
        )

    blocks: list[str] = [
        f'<div style="margin:0 0 16px;padding:10px 14px;background:#f0fdf4;border:1px solid #bbf7d0;'
        f'border-radius:8px;font-size:12px;color:#166534;">'
        f'<strong>Tu saldo disponible actual:</strong> {fmt_eur(team_money)} · '
        f'Los jugadores cuyo coste entra en tu saldo llevan la etiqueta <strong>En saldo</strong>.'
        f"</div>"
    ]

    for bucket_label, df_bucket in buy_groups:
        rows_html: list[str] = []
        for idx, row in enumerate(df_bucket.itertuples(index=False)):
            row_bg = "#ffffff" if idx % 2 == 0 else "#f8fafc"
            club_html = (
                f'<div style="font-size:11px;color:#64748b;margin-top:2px;">{html.escape(row.club)}</div>'
                if getattr(row, "club", "")
                else ""
            )
            origin_html = (
                '<span style="display:inline-block;padding:2px 7px;border-radius:4px;'
                'font-size:11px;font-weight:700;background:#e2e8f0;color:#334155;">LIGA</span>'
                if row.origen == "LIGA"
                else html.escape(row.origen)
            )
            budget_badge = (
                ' <span style="display:inline-block;padding:1px 5px;border-radius:4px;'
                'font-size:10px;font-weight:700;background:#dcfce7;color:#166534;">En saldo</span>'
                if row.en_saldo
                else ""
            )
            shield_html = (
                ' <span style="display:inline-block;padding:1px 5px;border-radius:4px;'
                'font-size:10px;font-weight:600;background:#e0e7ff;color:#3730a3;">Blindado</span>'
                if row.blindado
                else ""
            )
            rows_html.append(
                f'<tr style="background:{row_bg};">'
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;font-size:13px;font-weight:600;color:#0f172a;">'
                f"{html.escape(row.jugador)}{status_badge(row.estado)}{club_html}</td>"
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:center;">{pos_badge(row.posicion)}</td>'
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;font-size:12px;color:#334155;white-space:nowrap;">{origin_html}</td>'
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;font-weight:600;color:#0f172a;white-space:nowrap;">{fmt_eur(row.precio_actual)}</td>'
                f"{render_delta_cell(row.subida_1d, getattr(row, 'pct_1d', None), pad)}"
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12px;color:#475569;white-space:nowrap;">{fmt_eur(getattr(row, "media_7d", 0))}</td>'
                f"{render_delta_cell(getattr(row, 'subida_7d', None), getattr(row, 'pct_7d', None), pad)}"
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;color:#334155;white-space:nowrap;">{fmt_eur(row.coste_fichaje)}{budget_badge}{shield_html}</td>'
                f"{render_delta_cell(getattr(row, 'dif_clausula_actual', None), getattr(row, 'pct_clausula_actual', None), pad, invert_color=True)}"
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:center;white-space:nowrap;">{clause_lock_badge(row.dias_clausula, row.clausula_abierta, row.es_libre)}</td>'
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;font-weight:700;color:#0f172a;white-space:nowrap;">{fmt_pts(row.puntos_esperados)} pts</td>'
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;font-size:12px;color:#475569;">{html.escape(row.motivo)}</td>'
                f"</tr>"
            )

        blocks.append(
            f'<h3 style="margin:18px 0 8px;font-size:14px;font-weight:700;color:#1e293b;">'
            f'Tramo de cláusula: {html.escape(bucket_label)}</h3>'
            '<div style="overflow-x:auto;">'
            '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
            'style="border-collapse:collapse;width:100%;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">'
            "<thead><tr>"
            f'<th style="{th_left}">Jugador</th>'
            f'<th style="{th_center}">Posición</th>'
            f'<th style="{th_left}">Origen</th>'
            f'<th style="{th_right}">Precio actual</th>'
            f'<th style="{th_right}">Dif. 1d (€)</th>'
            f'<th style="{th_right}">Media 7d ant.</th>'
            f'<th style="{th_right}">Dif. vs. 7d (€)</th>'
            f'<th style="{th_right}">Cláusula</th>'
            f'<th style="{th_right}">Cláusula vs. actual</th>'
            f'<th style="{th_center}">Días cláusula</th>'
            f'<th style="{th_right}">Proy.</th>'
            f'<th style="{th_left}">Motivo</th>'
            "</tr></thead>"
            f'<tbody>{"".join(rows_html)}</tbody>'
            "</table>"
            "</div>"
        )

    return "".join(blocks)


def render_sell_proposals_section(sell_groups: list[tuple[str, pd.DataFrame]]) -> str:
    pad = "9px 8px"
    th_left = (
        f"padding:{pad};text-align:left;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )
    th_right = (
        f"padding:{pad};text-align:right;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )
    th_center = (
        f"padding:{pad};text-align:center;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )

    if not sell_groups:
        return (
            '<p style="margin:8px 0 0;padding:14px;background:#f0fdf4;border:1px solid #bbf7d0;'
            'border-radius:8px;color:#166534;font-size:13px;">Tu plantilla está en buen momento: no hay jugadores con alertas claras de venta hoy.</p>'
        )

    prio_styles = {
        "Alta": ("#fee2e2", "#991b1b"),
        "Media": ("#fef3c7", "#92400e"),
        "Vigilar": ("#e2e8f0", "#334155"),
    }

    priority_cash = sum(
        float(df_b[df_b["prioridad"].isin(["Alta", "Media"])]["precio_actual"].sum())
        for _, df_b in sell_groups
    )
    blocks: list[str] = [
        f'<div style="margin:0 0 14px;padding:10px 14px;background:#fef2f2;border:1px solid #fecaca;'
        f'border-radius:8px;font-size:12px;color:#7f1d1d;">'
        f'<strong>Liquidez potencial (ventas prioridad Alta/Media mostradas):</strong> {fmt_eur(priority_cash)}'
        f"</div>"
    ]

    for bucket_label, df_bucket in sell_groups:
        rows_html: list[str] = []
        for idx, row in enumerate(df_bucket.itertuples(index=False)):
            row_bg = "#ffffff" if idx % 2 == 0 else "#f8fafc"
            p_bg, p_fg = prio_styles.get(row.prioridad, ("#e2e8f0", "#334155"))
            prio_badge = (
                f'<span style="display:inline-block;padding:2px 8px;border-radius:999px;'
                f'font-size:11px;font-weight:700;background:{p_bg};color:{p_fg};">'
                f"{html.escape(row.prioridad)}</span>"
            )
            club_html = (
                f'<div style="font-size:11px;color:#64748b;margin-top:2px;">{html.escape(row.club)}</div>'
                if getattr(row, "club", "")
                else ""
            )
            buy_price_val = getattr(row, "precio_compra", None)
            has_buy = buy_price_val is not None and pd.notna(buy_price_val)
            buy_price_str = fmt_eur(float(buy_price_val)) if has_buy else "N/D"
            clausula_val = getattr(row, "clausula", None)
            has_clausula = clausula_val is not None and pd.notna(clausula_val) and float(clausula_val) > 0
            clausula_str = fmt_eur(float(clausula_val)) if has_clausula else "N/D"
            diff_buy_html = render_delta_cell(
                getattr(row, "dif_compra", None),
                getattr(row, "pct_compra", None),
                pad,
            )
            diff_clausula_buy_html = render_delta_cell(
                getattr(row, "dif_clausula_compra", None),
                getattr(row, "pct_clausula_compra", None),
                pad,
            )

            rows_html.append(
                f'<tr style="background:{row_bg};">'
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;font-size:13px;font-weight:600;color:#0f172a;">'
                f"{html.escape(row.jugador)}{status_badge(row.estado)}{club_html}</td>"
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:center;">{pos_badge(row.posicion)}</td>'
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12px;color:#475569;white-space:nowrap;">{buy_price_str}</td>'
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;font-weight:600;color:#0f172a;white-space:nowrap;">{fmt_eur(row.precio_actual)}</td>'
                f"{diff_buy_html}"
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12px;color:#334155;white-space:nowrap;">{clausula_str}</td>'
                f"{diff_clausula_buy_html}"
                f"{render_delta_cell(row.subida_1d, getattr(row, 'pct_1d', None), pad)}"
                f"{render_delta_cell(row.subida_7d, getattr(row, 'pct_7d', None), pad)}"
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:13px;color:#334155;white-space:nowrap;">{fmt_pts(row.puntos_esperados)} pts</td>'
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:center;white-space:nowrap;">{clause_lock_badge(row.dias_clausula, row.clausula_abierta, False)}</td>'
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:center;white-space:nowrap;">{prio_badge}</td>'
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;font-size:12px;color:#475569;">{html.escape(row.motivo)}</td>'
                f"</tr>"
            )

        blocks.append(
            f'<h3 style="margin:18px 0 8px;font-size:14px;font-weight:700;color:#1e293b;">'
            f'Tramo de valor: {html.escape(bucket_label)}</h3>'
            '<div style="overflow-x:auto;">'
            '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
            'style="border-collapse:collapse;width:100%;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">'
            "<thead><tr>"
            f'<th style="{th_left}">Jugador</th>'
            f'<th style="{th_center}">Posición</th>'
            f'<th style="{th_right}">Precio compra</th>'
            f'<th style="{th_right}">Precio actual</th>'
            f'<th style="{th_right}">Dif. compra (€)</th>'
            f'<th style="{th_right}">Cláusula</th>'
            f'<th style="{th_right}">Cláusula vs. compra</th>'
            f'<th style="{th_right}">Dif. 1d (€)</th>'
            f'<th style="{th_right}">Dif. vs. 7d (€)</th>'
            f'<th style="{th_right}">Proy.</th>'
            f'<th style="{th_center}">Días cláusula</th>'
            f'<th style="{th_center}">Prioridad</th>'
            f'<th style="{th_left}">Motivo recomendado</th>'
            "</tr></thead>"
            f'<tbody>{"".join(rows_html)}</tbody>'
            "</table>"
            "</div>"
        )

    return "".join(blocks)


def render_team_value_chart_section(series: list[dict[str, Any]]) -> str:
    """Renderiza tarjetas KPI y grafico de barras SVG del valor del equipo (ultimos 30 dias)."""
    if not series:
        return (
            '<p style="margin:8px 0 0;padding:14px;background:#f8fafc;border:1px solid #e2e8f0;'
            'border-radius:8px;color:#64748b;font-size:13px;">No hay datos históricos suficientes para generar el gráfico.</p>'
        )

    first_pt = series[0]
    last_pt = series[-1]
    max_pt = max(series, key=lambda x: x["value"])
    min_pt = min(series, key=lambda x: x["value"])

    diff_30d = last_pt["value"] - first_pt["value"]
    pct_30d = (diff_30d / first_pt["value"] * 100.0) if first_pt["value"] > 0 else 0.0
    diff_color = delta_color(diff_30d)

    kpi_cards = (
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:18px;">'
        "<tr>"
        '<td width="24%" style="padding:12px 14px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;">'
        '<div style="font-size:11px;font-weight:700;text-transform:uppercase;color:#64748b;">Valor hoy</div>'
        f'<div style="font-size:17px;font-weight:800;color:#0f172a;margin-top:4px;">{fmt_eur(last_pt["value"])}</div>'
        f'<div style="font-size:11px;color:#64748b;margin-top:2px;">{last_pt["n_players"]} jugadores ({html.escape(last_pt["label"])})</div>'
        "</td>"
        '<td width="1.3%"></td>'
        '<td width="24%" style="padding:12px 14px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;">'
        f'<div style="font-size:11px;font-weight:700;text-transform:uppercase;color:#64748b;">Variación ({len(series)} días)</div>'
        f'<div style="font-size:17px;font-weight:800;color:{diff_color};margin-top:4px;">{fmt_eur(diff_30d, signed=True)}</div>'
        f'<div style="font-size:11px;font-weight:700;color:{diff_color};margin-top:2px;">{fmt_pct(pct_30d)} vs. {html.escape(first_pt["label"])}</div>'
        "</td>"
        '<td width="1.3%"></td>'
        '<td width="24%" style="padding:12px 14px;background:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;">'
        '<div style="font-size:11px;font-weight:700;text-transform:uppercase;color:#166534;">Máximo 30 días</div>'
        f'<div style="font-size:17px;font-weight:800;color:#14532d;margin-top:4px;">{fmt_eur(max_pt["value"])}</div>'
        f'<div style="font-size:11px;color:#166534;margin-top:2px;">{html.escape(max_pt["label"])} · {max_pt["n_players"]} jug.</div>'
        "</td>"
        '<td width="1.3%"></td>'
        '<td width="24%" style="padding:12px 14px;background:#fef2f2;border:1px solid #fecaca;border-radius:8px;">'
        '<div style="font-size:11px;font-weight:700;text-transform:uppercase;color:#991b1b;">Mínimo 30 días</div>'
        f'<div style="font-size:17px;font-weight:800;color:#7f1d1d;margin-top:4px;">{fmt_eur(min_pt["value"])}</div>'
        f'<div style="font-size:11px;color:#991b1b;margin-top:2px;">{html.escape(min_pt["label"])} · {min_pt["n_players"]} jug.</div>'
        "</td>"
        "</tr></table>"
    )

    # Grafico de barras compatible con navegadores y clientes de correo (Gmail/Outlook)
    vals = [pt["value"] for pt in series]
    raw_min = min(vals)
    raw_max = max(vals)
    span = max(raw_max - raw_min, raw_max * 0.08, 1_000_000.0)
    y_min = max(0.0, raw_min - span * 0.25)
    y_max = raw_max + span * 0.12
    y_range = max(1.0, y_max - y_min)

    def _fmt_m(v: float) -> str:
        return f"{v / 1_000_000.0:.1f}M".replace(".", ",")

    max_bar_px = 210
    n = len(series)
    max_idx = max(range(n), key=lambda k: series[k]["value"])
    min_idx = min(range(n), key=lambda k: series[k]["value"])

    bar_cells: list[str] = []
    label_cells: list[str] = []
    for idx, pt in enumerate(series):
        v = pt["value"]
        bar_h = max(8, int(round(((v - y_min) / y_range) * max_bar_px)))

        if idx == n - 1:
            fill = "#1d4ed8"
        elif idx == 0:
            fill = "#64748b"
        elif pt["diff_prev"] > 0:
            fill = "#16a34a"
        elif pt["diff_prev"] < 0:
            fill = "#dc2626"
        else:
            fill = "#94a3b8"

        tooltip = (
            f"{pt['label']} ({pt['date']}): {fmt_eur(v)} | "
            f"Dif. día ant.: {fmt_eur(pt['diff_prev'], signed=True)} ({fmt_pct(pt['pct_prev'])}) | "
            f"{pt['n_players']} jugadores"
        )
        is_key = idx in {0, n - 1, max_idx, min_idx} or (
            idx % 5 == 0
            and abs(idx - max_idx) > 1
            and abs(idx - min_idx) > 1
            and abs(idx - (n - 1)) > 1
        )
        val_lbl = (
            f'<div style="font-size:9px;line-height:1.1;font-weight:{"700" if idx in {n - 1, max_idx, min_idx} else "600"};'
            f'color:{"#1d4ed8" if idx == n - 1 else "#0f172a"};margin-bottom:3px;white-space:nowrap;">{_fmt_m(v)}</div>'
            if is_key
            else ""
        )
        bar_cells.append(
            f'<td style="vertical-align:bottom;text-align:center;padding:0 2px;height:{max_bar_px + 22}px;" '
            f'title="{html.escape(tooltip)}">'
            f"{val_lbl}"
            f'<div style="height:{bar_h}px;background:{fill};border-radius:3px 3px 0 0;min-width:10px;margin:0 auto;">&nbsp;</div>'
            f"</td>"
        )

        show_date = idx == 0 or idx == n - 1 or (idx % 2 == 0 and idx < n - 1)
        label_cells.append(
            f'<td style="text-align:center;padding:6px 1px 0;font-size:9.5px;'
            f'font-weight:{"700" if idx == n - 1 else "400"};'
            f'color:{"#0f172a" if idx == n - 1 else "#64748b"};white-space:nowrap;">'
            f'{html.escape(pt["label"]) if show_date else "&nbsp;"}</td>'
        )

    y_mid = (y_min + y_max) / 2.0
    chart_html = (
        '<div style="overflow-x:auto;border:1px solid #e2e8f0;border-radius:8px;background:#ffffff;padding:14px 12px 10px;">'
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;width:100%;min-width:680px;">'
        "<tr>"
        f'<td style="width:62px;vertical-align:top;padding-right:8px;border-right:1px solid #e2e8f0;height:{max_bar_px + 22}px;">'
        f'<table width="100%" cellpadding="0" cellspacing="0" border="0" style="height:{max_bar_px + 22}px;">'
        f'<tr><td style="vertical-align:top;text-align:right;font-size:10px;color:#64748b;white-space:nowrap;">{_fmt_m(y_max)} €</td></tr>'
        f'<tr><td style="vertical-align:middle;text-align:right;font-size:10px;color:#64748b;white-space:nowrap;">{_fmt_m(y_mid)} €</td></tr>'
        f'<tr><td style="vertical-align:bottom;text-align:right;font-size:10px;color:#64748b;white-space:nowrap;">{_fmt_m(y_min)} €</td></tr>'
        "</table>"
        "</td>"
        '<td style="vertical-align:bottom;padding-left:6px;border-bottom:1px solid #cbd5e1;">'
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;width:100%;table-layout:fixed;">'
        f'<tr>{"".join(bar_cells)}</tr>'
        "</table>"
        "</td>"
        "</tr>"
        "<tr>"
        "<td></td>"
        '<td style="padding-left:6px;">'
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;width:100%;table-layout:fixed;">'
        f'<tr>{"".join(label_cells)}</tr>'
        "</table>"
        "</td>"
        "</tr>"
        "</table>"
        "</div>"
    )

    legend_html = (
        '<div style="margin:8px 0 0;font-size:11px;color:#64748b;">'
        '<span style="margin-right:14px;"><span style="display:inline-block;width:10px;height:10px;border-radius:2px;background:#16a34a;margin-right:5px;vertical-align:middle;"></span>Subida vs. día anterior</span>'
        '<span style="margin-right:14px;"><span style="display:inline-block;width:10px;height:10px;border-radius:2px;background:#dc2626;margin-right:5px;vertical-align:middle;"></span>Bajada vs. día anterior</span>'
        '<span style="margin-right:14px;"><span style="display:inline-block;width:10px;height:10px;border-radius:2px;background:#1d4ed8;margin-right:5px;vertical-align:middle;"></span>Hoy</span>'
        '<span style="color:#94a3b8;">· Pasa el ratón sobre cada barra para ver el detalle exacto</span>'
        "</div>"
    )

    return kpi_cards + chart_html + legend_html


def build_estimated_vs_real_report(
    my_players: list[dict[str, Any]],
    lineup: dict[str, Any],
    prev_week: int | None,
    prev_fixture_by_team: dict[str, dict[str, Any]],
    next_fixture_by_team: dict[str, dict[str, Any]],
    target_week: int | None,
) -> dict[str, Any]:
    """Compara puntos estimados por el modelo vs. puntos reales en la ultima jornada disputada."""
    starter_ids = {p["id"] for p in (lineup.get("starters") or [])}
    coach_id = (lineup.get("coach") or {}).get("id", "")
    captain_id = (lineup.get("captain") or {}).get("id", "")
    bench_order = {p["id"]: idx for idx, p in enumerate(lineup.get("bench") or [], start=1)}

    rows: list[dict[str, Any]] = []
    for p in my_players:
        pm = p.get("playerMaster") or {}
        pid = str(pm.get("id", ""))
        pos = POSITION_MAP.get(str(pm.get("positionId", "")), "?")
        status = str(pm.get("playerStatus") or "ok").lower()

        if pid in starter_ids or (pos == "ENT" and pid == coach_id):
            role = "Titular"
            role_order = 0
            bench_rank = None
        elif pid in bench_order:
            role = "Reserva"
            role_order = 1
            bench_rank = bench_order[pid]
        else:
            role = "No convocado"
            role_order = 2
            bench_rank = None

        es_capitan = pid == captain_id

        # Proyeccion actual (proxima jornada)
        proj_next = compute_expected_points(pm, next_fixture_by_team)

        # Backtest sin fuga de datos para la ultima jornada disputada (prev_week)
        last_stats = pm.get("lastStats") or []
        prev_entry = None
        prior_stats: list[dict[str, Any]] = []
        if prev_week is not None and isinstance(last_stats, list):
            for st in last_stats:
                if not isinstance(st, dict):
                    continue
                wn = int(st.get("weekNumber") or 0)
                if wn == prev_week:
                    prev_entry = st
                elif 0 < wn < prev_week:
                    prior_stats.append(st)

        real_pts_prev: float | None = None
        mins_prev: int | None = None
        if prev_entry is not None and prev_entry.get("totalPoints") is not None:
            real_pts_prev = float(prev_entry["totalPoints"])
            stats_dict = prev_entry.get("stats") or {}
            mins_pair = stats_dict.get("mins_played")
            if isinstance(mins_pair, list) and mins_pair:
                mins_prev = int(round(float(mins_pair[0] or 0)))

        # Reconstruir media de temporada previa a prev_week para evitar fuga de datos
        total_pts_season = float(pm.get("points") or 0.0)
        avg_pts_season = float(pm.get("averagePoints") or 0.0)
        if real_pts_prev is not None and avg_pts_season > 0 and total_pts_season > 0:
            est_games = max(1, int(round(total_pts_season / avg_pts_season)))
            prior_avg = (
                (total_pts_season - real_pts_prev) / (est_games - 1)
                if est_games > 1
                else avg_pts_season
            )
        else:
            prior_avg = avg_pts_season

        pm_prior = dict(pm)
        pm_prior["lastStats"] = prior_stats
        pm_prior["averagePoints"] = max(0.0, prior_avg)
        proj_prev = compute_expected_points(pm_prior, prev_fixture_by_team)
        est_pts_prev = float(proj_prev["puntos_esperados"])

        if real_pts_prev is not None:
            dif_pts = real_pts_prev - est_pts_prev
            pct_dif = (dif_pts / est_pts_prev * 100.0) if est_pts_prev > 0.01 else None
        else:
            dif_pts = None
            pct_dif = None

        rows.append(
            {
                "id": pid,
                "jugador": str(pm.get("nickname") or pm.get("name") or "Desconocido"),
                "club": str((pm.get("team") or {}).get("name") or ""),
                "posicion": pos,
                "pos_order": POSITION_ORDER.get(pos, 99),
                "estado": status,
                "rol": role,
                "role_order": role_order,
                "reserva_num": bench_rank,
                "es_capitan": es_capitan,
                "partido_prev": proj_prev["fixture_label"],
                "minutos_prev": mins_prev,
                "estimado_prev": round(est_pts_prev, 2),
                "real_prev": round(real_pts_prev, 2) if real_pts_prev is not None else None,
                "dif_pts": round(dif_pts, 2) if dif_pts is not None else None,
                "pct_dif": round(pct_dif, 2) if pct_dif is not None else None,
                "media_temp": round(avg_pts_season, 2),
                "estimado_next": round(float(proj_next["puntos_esperados"]), 2),
                "partido_next": proj_next["fixture_label"],
            }
        )

    # Ordenar por rol (Titular -> Reserva -> No convocado) y dentro por posicion (POR -> DEF -> MED -> DEL -> ENT)
    rows.sort(key=lambda r: (r["role_order"], r["pos_order"], -r["estimado_next"]))

    # Resumen KPI de la ultima jornada disputada
    titulares = [r for r in rows if r["rol"] == "Titular"]
    tit_est_total = sum(
        r["estimado_prev"] * (2.0 if r["es_capitan"] else 1.0) for r in titulares
    )
    tit_real_total = sum(
        (r["real_prev"] or 0.0) * (2.0 if r["es_capitan"] else 1.0) for r in titulares
    )
    all_with_real = [r for r in rows if r["real_prev"] is not None]
    mae = (
        sum(abs(r["real_prev"] - r["estimado_prev"]) for r in all_with_real) / len(all_with_real)
        if all_with_real
        else 0.0
    )
    total_est_all = sum(r["estimado_prev"] for r in all_with_real)
    total_real_all = sum(r["real_prev"] for r in all_with_real)

    return {
        "prev_week": prev_week,
        "target_week": target_week,
        "summary": {
            "titulares_estimado": round(tit_est_total, 2),
            "titulares_real": round(tit_real_total, 2),
            "titulares_dif": round(tit_real_total - tit_est_total, 2),
            "plantilla_estimado": round(total_est_all, 2),
            "plantilla_real": round(total_real_all, 2),
            "plantilla_dif": round(total_real_all - total_est_all, 2),
            "mae": round(mae, 2),
            "jugadores_evaluados": len(all_with_real),
        },
        "rows": rows,
    }


def render_estimated_vs_real_section(est_real: dict[str, Any]) -> str:
    """Renderiza el apartado 8: Estimado vs. Real de mi plantilla en HTML."""
    rows = est_real.get("rows") or []
    prev_week = est_real.get("prev_week")
    target_week = est_real.get("target_week")
    summary = est_real.get("summary") or {}

    if not rows:
        return (
            '<p style="margin:8px 0 0;padding:14px;background:#f8fafc;border:1px solid #e2e8f0;'
            'border-radius:8px;color:#64748b;font-size:13px;">No hay datos suficientes de tu plantilla.</p>'
        )

    pw_lbl = f"J{prev_week}" if prev_week else "Últ. J"
    nw_lbl = f"J{target_week}" if target_week else "Próx. J"

    tit_dif = float(summary.get("titulares_dif") or 0.0)
    tit_dif_color = delta_color(tit_dif)
    all_dif = float(summary.get("plantilla_dif") or 0.0)
    all_dif_color = delta_color(all_dif)

    kpi_cards = (
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:16px;">'
        "<tr>"
        '<td width="24%" style="padding:12px 14px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;">'
        f'<div style="font-size:11px;font-weight:700;text-transform:uppercase;color:#64748b;">11 Titular + ENT (Est. {html.escape(pw_lbl)})</div>'
        f'<div style="font-size:18px;font-weight:800;color:#0f172a;margin-top:4px;">{fmt_pts(summary.get("titulares_estimado", 0))} pts</div>'
        '<div style="font-size:11px;color:#64748b;margin-top:2px;">Con Capitán x2</div>'
        "</td>"
        '<td width="1.3%"></td>'
        '<td width="24%" style="padding:12px 14px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;">'
        f'<div style="font-size:11px;font-weight:700;text-transform:uppercase;color:#64748b;">11 Titular + ENT (Real {html.escape(pw_lbl)})</div>'
        f'<div style="font-size:18px;font-weight:800;color:{tit_dif_color};margin-top:4px;">{fmt_pts(summary.get("titulares_real", 0))} pts</div>'
        f'<div style="font-size:11px;font-weight:700;color:{tit_dif_color};margin-top:2px;">{"+" if tit_dif > 0 else ""}{fmt_pts(tit_dif)} pts vs. estimado</div>'
        "</td>"
        '<td width="1.3%"></td>'
        '<td width="24%" style="padding:12px 14px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;">'
        f'<div style="font-size:11px;font-weight:700;text-transform:uppercase;color:#64748b;">Plantilla completa ({html.escape(pw_lbl)})</div>'
        f'<div style="font-size:18px;font-weight:800;color:{all_dif_color};margin-top:4px;">{fmt_pts(summary.get("plantilla_real", 0))} vs {fmt_pts(summary.get("plantilla_estimado", 0))}</div>'
        f'<div style="font-size:11px;font-weight:700;color:{all_dif_color};margin-top:2px;">{"+" if all_dif > 0 else ""}{fmt_pts(all_dif)} pts (sin Cap. x2 · {summary.get("jugadores_evaluados", 0)} jug.)</div>'
        "</td>"
        '<td width="1.3%"></td>'
        '<td width="24%" style="padding:12px 14px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;">'
        '<div style="font-size:11px;font-weight:700;text-transform:uppercase;color:#64748b;">Error medio (MAE)</div>'
        f'<div style="font-size:18px;font-weight:800;color:#0f172a;margin-top:4px;">±{fmt_pts(summary.get("mae", 0))} pts</div>'
        '<div style="font-size:11px;color:#64748b;margin-top:2px;">Desviación media por jugador</div>'
        "</td>"
        "</tr></table>"
    )

    pad = "8px 7px"
    th_left = (
        f"padding:{pad};text-align:left;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )
    th_right = (
        f"padding:{pad};text-align:right;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )
    th_center = (
        f"padding:{pad};text-align:center;font-size:11px;font-weight:700;"
        "text-transform:uppercase;letter-spacing:0.4px;color:#475569;"
        "background:#f8fafc;border-bottom:2px solid #e2e8f0;"
    )

    role_styles = {
        "Titular": ("#dcfce7", "#166534"),
        "Reserva": ("#fef3c7", "#92400e"),
        "No convocado": ("#e2e8f0", "#475569"),
    }

    rows_html: list[str] = []
    for idx, r in enumerate(rows):
        row_bg = "#fffbeb" if r["es_capitan"] else ("#ffffff" if idx % 2 == 0 else "#f8fafc")
        r_bg, r_fg = role_styles.get(r["rol"], ("#e2e8f0", "#475569"))
        role_txt = f'Reserva #{r["reserva_num"]}' if r["rol"] == "Reserva" and r.get("reserva_num") else r["rol"]
        role_badge = (
            f'<span style="display:inline-block;padding:2px 8px;border-radius:999px;'
            f'font-size:11px;font-weight:700;background:{r_bg};color:{r_fg};">'
            f"{html.escape(role_txt)}</span>"
        )
        cap_badge = (
            ' <span style="display:inline-block;padding:1px 6px;border-radius:4px;'
            'font-size:10px;font-weight:800;background:#f59e0b;color:#ffffff;">CAP x2</span>'
            if r["es_capitan"]
            else ""
        )
        club_html = (
            f'<div style="font-size:11px;color:#64748b;margin-top:2px;">{html.escape(r["club"])}</div>'
            if r.get("club")
            else ""
        )
        min_str = f'{r["minutos_prev"]}\'' if r.get("minutos_prev") is not None else "—"
        if r["real_prev"] is not None:
            real_str = f'{fmt_pts(r["real_prev"])} pts'
            dif_val = float(r["dif_pts"])
            dif_col = delta_color(dif_val)
            sign = "+" if dif_val > 0 else ""
            pct_sub = (
                f'<div style="font-size:10.5px;font-weight:600;color:{dif_col};margin-top:2px;">{fmt_pct(float(r["pct_dif"]))}</div>'
                if r.get("pct_dif") is not None
                else ""
            )
            dif_td = (
                f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12px;font-weight:700;color:{dif_col};white-space:nowrap;">'
                f"{sign}{fmt_pts(dif_val)} pts{pct_sub}</td>"
            )
        else:
            real_str = "N/J"
            dif_td = f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12px;color:#94a3b8;white-space:nowrap;">N/J</td>'

        rows_html.append(
            f'<tr style="background:{row_bg};">'
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:center;white-space:nowrap;">{role_badge}</td>'
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;font-size:12.5px;font-weight:600;color:#0f172a;">'
            f'{html.escape(r["jugador"])}{cap_badge}{status_badge(r["estado"])}{club_html}</td>'
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:center;">{pos_badge(r["posicion"])}</td>'
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;font-size:12px;color:#475569;white-space:nowrap;">{html.escape(r["partido_prev"])}</td>'
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12px;color:#475569;white-space:nowrap;">{min_str}</td>'
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12.5px;color:#334155;white-space:nowrap;">{fmt_pts(r["estimado_prev"])} pts</td>'
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12.5px;font-weight:700;color:#0f172a;white-space:nowrap;">{real_str}</td>'
            f"{dif_td}"
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12px;color:#475569;white-space:nowrap;">{fmt_pts(r["media_temp"])}</td>'
            f'<td style="padding:{pad};border-bottom:1px solid #e2e8f0;text-align:right;font-size:12.5px;font-weight:700;color:#1d4ed8;white-space:nowrap;">{fmt_pts(r["estimado_next"])} pts</td>'
            f"</tr>"
        )

    return (
        kpi_cards
        + '<div style="overflow-x:auto;">'
        + '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
        + 'style="border-collapse:collapse;width:100%;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">'
        + "<thead><tr>"
        + f'<th style="{th_center}">Rol</th>'
        + f'<th style="{th_left}">Jugador</th>'
        + f'<th style="{th_center}">Pos.</th>'
        + f'<th style="{th_left}">Partido {html.escape(pw_lbl)}</th>'
        + f'<th style="{th_right}">Min. {html.escape(pw_lbl)}</th>'
        + f'<th style="{th_right}">Estimado {html.escape(pw_lbl)}</th>'
        + f'<th style="{th_right}">Real {html.escape(pw_lbl)}</th>'
        + f'<th style="{th_right}">Dif. (Real - Est.)</th>'
        + f'<th style="{th_right}">Media temp.</th>'
        + f'<th style="{th_right}">Estimado {html.escape(nw_lbl)}</th>'
        + "</tr></thead>"
        + f'<tbody>{"".join(rows_html)}</tbody>'
        + "</table></div>"
    )


def generate_html_report(
    league_name: str,
    manager_name: str,
    team_position: Any,
    team_money: float,
    team_value: float,
    df_my_squad: pd.DataFrame,
    df_rivals_top10: pd.DataFrame,
    df_market_up: pd.DataFrame,
    df_market_down: pd.DataFrame,
    lineup: dict[str, Any],
    buy_groups: list[tuple[str, pd.DataFrame]],
    sell_groups: list[tuple[str, pd.DataFrame]],
    team_value_series: list[dict[str, Any]],
    estimated_vs_real: dict[str, Any],
) -> str:
    now_str = datetime.now().strftime("%d/%m/%Y %H:%M")
    web_url = os.getenv("WEB_DASHBOARD_URL", DEFAULT_WEB_DASHBOARD_URL).strip()
    web_header_html = (
        f'<div style="margin-top:14px;">'
        f'<a href="{html.escape(web_url)}" target="_blank" '
        f'style="display:inline-block;padding:9px 16px;background:#ef4444;color:#ffffff;'
        f'font-size:13px;font-weight:700;text-decoration:none;border-radius:8px;">'
        f'Abrir panel web interactivo &#8594;</a>'
        f'<div style="font-size:11px;color:#94a3b8;margin-top:6px;">'
        f'Web: <a href="{html.escape(web_url)}" target="_blank" style="color:#93c5fd;text-decoration:underline;">'
        f'{html.escape(web_url)}</a></div></div>'
        if web_url
        else ""
    )
    web_footer_html = (
        f' · <a href="{html.escape(web_url)}" target="_blank" style="color:#2563eb;text-decoration:underline;">'
        f'Ver panel web ({html.escape(web_url)})</a>'
        if web_url
        else ""
    )

    section_card_open = (
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
        'style="background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;margin-bottom:22px;">'
        '<tr><td style="padding:22px 24px;">'
    )
    section_card_close = "</td></tr></table>"

    sec1 = (
        section_card_open
        + '<h2 style="margin:0 0 6px;font-size:18px;font-weight:800;color:#0f172a;">1. Mi plantilla</h2>'
        + '<p style="margin:0 0 16px;font-size:13px;color:#64748b;">Evolución del valor de mercado (diferencia en € y % en la misma columna), días desde la compra, rentabilidad diaria (Dif. compra / días) y comparación frente a la media de 7 días, ordenada de mayor a menor subida respecto al día anterior.</p>'
        + render_price_table(
            df_my_squad,
            "No se encontraron jugadores en tu plantilla.",
            include_purchase_cols=True,
        )
        + section_card_close
    )

    sec2 = (
        section_card_open
        + '<h2 style="margin:0 0 6px;font-size:18px;font-weight:800;color:#0f172a;">2. Top 10 jugadores de otros entrenadores</h2>'
        + '<p style="margin:0 0 16px;font-size:13px;color:#64748b;">Top 10 de jugadores rivales con cláusula ABIERTA ordenados por mayor subida bruta (€ y %) hoy vs. día anterior, incluyendo media de los 7 días anteriores, subida frente a esa media y cláusula.</p>'
        + render_top10_rivals_table(
            df_rivals_top10,
            empty_message="No hay jugadores rivales con cláusula abierta disponibles.",
        )
        + section_card_close
    )

    sec3 = (
        section_card_open
        + '<h2 style="margin:0 0 6px;font-size:18px;font-weight:800;color:#0f172a;">3. Jugadores en el mercado</h2>'
        + '<p style="margin:0 0 16px;font-size:13px;color:#64748b;">Jugadores disponibles en el mercado con cláusula ABIERTA o LIBRE ordenados por diferencia (€ y %) hoy vs. día anterior.</p>'
        + f'<h3 style="margin:0 0 10px;font-size:14px;font-weight:700;color:#15803d;">Jugadores con subida hoy ({len(df_market_up)})</h3>'
        + render_price_table(
            df_market_up,
            "Hoy no hay jugadores en el mercado (cláusula abierta o libre) con subida de valor.",
            include_manager_col=True,
            include_clause_amount_col=True,
        )
        + f'<h3 style="margin:22px 0 10px;font-size:14px;font-weight:700;color:#b91c1c;">Jugadores con bajada hoy ({len(df_market_down)})</h3>'
        + render_price_table(
            df_market_down,
            "Hoy no hay jugadores en el mercado (cláusula abierta o libre) con bajada de valor.",
            include_manager_col=True,
            include_clause_amount_col=True,
        )
        + section_card_close
    )

    sec4 = (
        section_card_open
        + '<h2 style="margin:0 0 6px;font-size:18px;font-weight:800;color:#0f172a;">4. Alineación recomendada (Reglas Liga Premium)</h2>'
        + '<p style="margin:0 0 16px;font-size:13px;color:#64748b;">'
        + "Optimización entre las 12 formaciones válidas de Liga Premium. La estimación de cada jugador se redondea al entero más cercano. El entrenador recibe 5, 2 o 0 puntos según el resultado más probable (ganar, empatar o perder)."
        + "</p>"
        + render_lineup_section(lineup)
        + section_card_close
    )

    sec5 = (
        section_card_open
        + '<h2 style="margin:0 0 6px;font-size:18px;font-weight:800;color:#0f172a;">5. Propuestas comprar</h2>'
        + '<p style="margin:0 0 16px;font-size:13px;color:#64748b;">'
        + "Mejores objetivos fichables hoy (jugadores de otros mánagers con cláusula ABIERTA sin blindaje o libres de la LIGA) agrupados por tramos de 10.000.000 € de cláusula."
        + "</p>"
        + render_buy_proposals_section(buy_groups, team_money)
        + section_card_close
    )

    sec6 = (
        section_card_open
        + '<h2 style="margin:0 0 6px;font-size:18px;font-weight:800;color:#0f172a;">6. Propuestas vender</h2>'
        + '<p style="margin:0 0 16px;font-size:13px;color:#64748b;">'
        + "Jugadores de tu plantilla con alertas de venta agrupados por tramos de 10.000.000 € (máximo 3 jugadores por tramo)."
        + "</p>"
        + render_sell_proposals_section(sell_groups)
        + section_card_close
    )

    sec7 = (
        section_card_open
        + '<h2 style="margin:0 0 6px;font-size:18px;font-weight:800;color:#0f172a;">7. Evolución del valor del equipo (últimos 30 días)</h2>'
        + '<p style="margin:0 0 16px;font-size:13px;color:#64748b;">'
        + "Valor diario real de tu plantilla reconstruido día a día según los jugadores que tenías en cada fecha (incorporando tus compras y ventas registradas en la liga)."
        + "</p>"
        + render_team_value_chart_section(team_value_series)
        + section_card_close
    )

    pw_tag = f"Jornada {estimated_vs_real.get('prev_week')}" if estimated_vs_real.get("prev_week") else "última jornada"
    sec8 = (
        section_card_open
        + '<h2 style="margin:0 0 6px;font-size:18px;font-weight:800;color:#0f172a;">8. Puntos estimados vs. reales (Mi plantilla)</h2>'
        + '<p style="margin:0 0 16px;font-size:13px;color:#64748b;">'
        + f"Comparativa del valor estimado por el modelo (sin fuga de datos, usando solo estadísticas previas a la {html.escape(pw_tag)}) frente a los puntos reales obtenidos, ordenada por Titular, Reserva y No convocado, y por posición (POR → DEF → MED → DEL → ENT)."
        + "</p>"
        + render_estimated_vs_real_section(estimated_vs_real)
        + section_card_close
    )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Informe LaLiga Fantasy - {html.escape(league_name)}</title>
  <style>
    body {{ margin: 0; padding: 0; background-color: #f1f5f9; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #0f172a; }}
    @media only screen and (max-width: 680px) {{
      .wrapper {{ padding: 12px !important; }}
    }}
  </style>
</head>
<body style="margin:0;padding:0;background-color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">
  <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f1f5f9;">
    <tr>
      <td align="center" class="wrapper" style="padding:24px 16px;">
        <table width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:1460px;">
          <tr>
            <td>
              <!-- Cabecera -->
              <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#0f172a;border-radius:14px;overflow:hidden;margin-bottom:22px;">
                <tr>
                  <td style="height:5px;background:#ef4444;font-size:0;line-height:0;">&nbsp;</td>
                </tr>
                <tr>
                  <td style="padding:24px 28px;">
                    <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:1.2px;color:#fca5a5;">Informe Diario · LaLiga Fantasy</div>
                    <h1 style="margin:6px 0 4px;font-size:24px;font-weight:800;color:#ffffff;">{html.escape(league_name)}</h1>
                    <div style="font-size:13px;color:#cbd5e1;">Mánager: <strong style="color:#ffffff;">{html.escape(manager_name)}</strong> · Generado el {html.escape(now_str)}</div>
                    {web_header_html}

                    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-top:18px;">
                      <tr>
                        <td width="32%" style="padding:10px 14px;background:#1e293b;border-radius:8px;">
                          <div style="font-size:11px;color:#94a3b8;text-transform:uppercase;font-weight:600;">Posición</div>
                          <div style="font-size:18px;font-weight:800;color:#ffffff;margin-top:2px;">#{html.escape(str(team_position))}</div>
                        </td>
                        <td width="2%"></td>
                        <td width="33%" style="padding:10px 14px;background:#1e293b;border-radius:8px;">
                          <div style="font-size:11px;color:#94a3b8;text-transform:uppercase;font-weight:600;">Saldo disponible</div>
                          <div style="font-size:18px;font-weight:800;color:#4ade80;margin-top:2px;">{fmt_eur(team_money)}</div>
                        </td>
                        <td width="2%"></td>
                        <td width="31%" style="padding:10px 14px;background:#1e293b;border-radius:8px;">
                          <div style="font-size:11px;color:#94a3b8;text-transform:uppercase;font-weight:600;">Valor de equipo</div>
                          <div style="font-size:18px;font-weight:800;color:#ffffff;margin-top:2px;">{fmt_eur(team_value)}</div>
                        </td>
                      </tr>
                    </table>
                  </td>
                </tr>
              </table>

              {sec1}
              {sec2}
              {sec3}
              {sec4}
              {sec5}
              {sec6}
              {sec7}
              {sec8}

              <table width="100%" cellpadding="0" cellspacing="0" border="0">
                <tr>
                  <td style="text-align:center;padding:8px 0 16px;font-size:11px;color:#94a3b8;">
                    Generado automáticamente desde la API de LaLiga Fantasy ({html.escape(now_str)}).{web_footer_html}
                  </td>
                </tr>
              </table>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
"""


def _df_to_clean_records(df: pd.DataFrame) -> list[dict[str, Any]]:
    """Convierte un DataFrame a lista de dicts sin NaN/Inf para JSON valido."""
    if df is None or df.empty:
        return []
    records: list[dict[str, Any]] = []
    for raw in df.to_dict(orient="records"):
        clean: dict[str, Any] = {}
        for k, v in raw.items():
            if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
                clean[k] = None
            elif pd.isna(v):
                clean[k] = None
            else:
                clean[k] = v
        records.append(clean)
    return records


def export_web_data(
    league_name: str,
    manager_name: str,
    team_position: Any,
    team_money: float,
    team_value: float,
    df_my_squad: pd.DataFrame,
    df_rivals_top10: pd.DataFrame,
    df_market_up: pd.DataFrame,
    df_market_down: pd.DataFrame,
    lineup: dict[str, Any],
    buy_groups: list[tuple[str, pd.DataFrame]],
    sell_groups: list[tuple[str, pd.DataFrame]],
    team_value_series: list[dict[str, Any]],
    estimated_vs_real: dict[str, Any],
) -> Path:
    """Exporta todos los datos estructurados a docs/data.json y docs/data.js para la app web."""
    WEB_DOCS_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "meta": {
            "league_name": league_name,
            "manager_name": manager_name,
            "team_position": team_position,
            "team_money": team_money,
            "team_value": team_value,
            "target_week": lineup.get("target_week"),
            "generated_at": datetime.now().strftime("%d/%m/%Y %H:%M"),
            "generated_iso": datetime.now().isoformat(timespec="seconds"),
        },
        "my_squad": _df_to_clean_records(df_my_squad),
        "rivals_top10": _df_to_clean_records(df_rivals_top10),
        "market_up": _df_to_clean_records(df_market_up),
        "market_down": _df_to_clean_records(df_market_down),
        "lineup": lineup,
        "buy_proposals": [
            {"bucket": label, "rows": _df_to_clean_records(df_b)}
            for label, df_b in buy_groups
        ],
        "sell_proposals": [
            {"bucket": label, "rows": _df_to_clean_records(df_s)}
            for label, df_s in sell_groups
        ],
        "team_value_30d": team_value_series,
        "estimated_vs_real": estimated_vs_real,
    }
    json_str = json.dumps(payload, ensure_ascii=False, indent=2)
    json_path = WEB_DOCS_DIR / "data.json"
    js_path = WEB_DOCS_DIR / "data.js"
    json_path.write_text(json_str, encoding="utf-8")
    js_path.write_text(f"window.FANTASY_DATA = {json_str};\n", encoding="utf-8")
    return json_path


def send_report_email(
    report_html: str,
    league_name: str,
    team_value: float,
    lineup: dict[str, Any],
) -> bool:
    """Envia informe.html por Gmail SMTP SSL (puerto 465) usando variables de entorno o .env."""
    sender = os.getenv("EMAIL_SENDER", "").strip()
    password = os.getenv("EMAIL_PASSWORD", "").replace(" ", "").strip()
    receiver_raw = os.getenv("EMAIL_RECEIVER", "").strip()

    if not sender or not password or not receiver_raw:
        print(
            "[INFO] Correo no enviado: faltan EMAIL_SENDER, EMAIL_PASSWORD o EMAIL_RECEIVER "
            "en .env o en las variables de entorno.",
            flush=True,
        )
        return False

    recipients = [addr.strip() for addr in receiver_raw.split(",") if addr.strip()]
    if not recipients:
        print("[INFO] Correo no enviado: EMAIL_RECEIVER esta vacio.", flush=True)
        return False

    today_str = datetime.now().strftime("%d/%m/%Y")
    subject = f"Informe LaLiga Fantasy · {league_name} ({today_str})"

    captain_name = (lineup.get("captain") or {}).get("jugador", "N/D")
    web_url = os.getenv("WEB_DASHBOARD_URL", DEFAULT_WEB_DASHBOARD_URL).strip()
    web_line = f"Panel web interactivo: {web_url}\n" if web_url else ""
    plain_text = (
        f"Informe Diario LaLiga Fantasy - {league_name} ({today_str})\n"
        f"{web_line}"
        f"Valor de equipo: {fmt_eur(team_value)}\n"
        f"Alineacion recomendada: {lineup.get('formation', 'N/D')} "
        f"(Capitan: {captain_name} | Proyeccion: {lineup.get('total_expected', 0):.2f} pts)\n\n"
        "Abre este mensaje en un cliente compatible con HTML para ver todas las tablas y graficos."
    )

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.attach(MIMEText(plain_text, "plain", "utf-8"))
    msg.attach(MIMEText(report_html, "html", "utf-8"))

    context = ssl.create_default_context()
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=context, timeout=20) as server:
            server.login(sender, password)
            server.sendmail(sender, recipients, msg.as_string())
        print(f"[OK] Correo enviado correctamente (SSL 465) a: {', '.join(recipients)}", flush=True)
    except (smtplib.SMTPServerDisconnected, ssl.SSLError, OSError) as exc:
        print(
            f"[WARN] Puerto 465 SSL fallo ({type(exc).__name__}: {exc}). "
            "Reintentando por smtp.gmail.com:587 (STARTTLS)...",
            flush=True,
        )
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=30) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            server.login(sender, password)
            server.sendmail(sender, recipients, msg.as_string())
        print(
            f"[OK] Correo enviado correctamente (STARTTLS 587) a: {', '.join(recipients)}",
            flush=True,
        )
    return True


def main() -> int:
    client = FantasyClient(ENV_PATH)

    print("1/6 Conectando con la API de LaLiga Fantasy...", flush=True)
    me = client.get_me()
    leagues = client.get_leagues()
    league = select_main_league(leagues, client.preferred_league_id)

    league_id = str(league["id"])
    league_name = str(league.get("name") or f"Liga {league_id}")
    my_team_summary = league.get("team") or {}
    my_team_id = str(my_team_summary.get("id", ""))
    manager_name = str(me.get("managerName") or "Mánager")

    print(f"    Liga principal seleccionada: {league_name} (ID: {league_id})", flush=True)

    print("2/6 Descargando clasificación, tu plantilla, mercado y catálogo...", flush=True)
    standing = client.get_standing(league_id)
    my_team = client.get_team(league_id, my_team_id)
    market = client.get_market(league_id)
    try:
        catalog_list = client.get_players_catalog()
    except Exception:
        catalog_list = []
    catalog_by_id: dict[str, dict[str, Any]] = {
        str(item.get("id", "")): item
        for item in catalog_list
        if isinstance(item, dict) and item.get("id") is not None
    }

    print("3/6 Descargando plantillas de los demás entrenadores...", flush=True)
    other_teams = fetch_other_teams_parallel(client, league_id, standing, my_team_id)

    my_players = my_team.get("players") or []

    # Recopilar playerIds, nombres de clubes, propietario y estado de clausula por jugador
    all_player_ids: set[str] = set()
    club_names_by_id: dict[str, str] = {}
    clause_by_player_id: dict[str, tuple[str, bool]] = {}
    buyout_by_player_id: dict[str, float] = {}
    manager_by_player_id: dict[str, str] = {}

    def _register_team_player(p: dict[str, Any], owner_name: str) -> None:
        pm = p.get("playerMaster") or {}
        pid = str(pm.get("id", ""))
        if pid:
            all_player_ids.add(pid)
            clause_by_player_id[pid] = format_clause_lock(p.get("buyoutClauseLockedEndTime"))
            buyout_by_player_id[pid] = float(p.get("buyoutClause") or 0)
            manager_by_player_id[pid] = owner_name
        team_obj = pm.get("team") or {}
        tid = str(team_obj.get("id") or "")
        tname = str(team_obj.get("name") or "")
        if tid and tname:
            club_names_by_id[tid] = tname

    for p in my_players:
        _register_team_player(p, manager_name)
    for rival_manager, team_data in other_teams:
        for p in team_data.get("players") or []:
            _register_team_player(p, rival_manager)
    for m in market:
        pm = m.get("playerMaster") or {}
        pid = str(pm.get("id", ""))
        if pid:
            all_player_ids.add(pid)

    print(
        f"4/6 Descargando histórico de precios ({len(all_player_ids)} jugadores) y calendario LaLiga...",
        flush=True,
    )
    histories = fetch_histories_parallel(client, all_player_ids)
    target_week, next_fixture_by_team, prev_week, prev_fixture_by_team = (
        build_laliga_fixture_context(client, club_names_by_id)
    )

    print("5/6 Procesando tablas con pandas y optimizando alineación...", flush=True)

    # --- Seccion 1: Mi plantilla ---
    my_user_id = str(me.get("id") or my_team.get("managerId") or "")
    my_player_ids = {
        str((p.get("playerMaster") or {}).get("id", ""))
        for p in my_players
        if (p.get("playerMaster") or {}).get("id") is not None
    }
    league_activities = fetch_league_activities(client, league_id)
    purchase_info = fetch_my_purchase_info(
        client, league_id, my_user_id, my_player_ids, activities=league_activities
    )
    purchase_prices = {pid: info[0] for pid, info in purchase_info.items()}

    my_rows: list[dict[str, Any]] = []
    for p in my_players:
        pm = p.get("playerMaster") or {}
        pid = str(pm.get("id", ""))
        pos = POSITION_MAP.get(str(pm.get("positionId", "")), "?")
        metrics = compute_price_metrics(histories.get(pid, []), float(pm.get("marketValue") or 0))
        clause_label, clause_open = format_clause_lock(p.get("buyoutClauseLockedEndTime"))
        p_info = purchase_info.get(pid)
        buy_price = p_info[0] if p_info is not None else None
        dias_comprado = days_since_iso(p_info[1]) if p_info is not None else None
        dif_compra = (metrics["precio_actual"] - buy_price) if buy_price is not None else None
        pct_compra = (
            (dif_compra / buy_price * 100.0)
            if (buy_price is not None and buy_price > 0 and dif_compra is not None)
            else None
        )
        if dif_compra is not None and dias_comprado is not None:
            denom_dias = max(1, dias_comprado)
            rent_diaria = dif_compra / denom_dias
            pct_rent_diaria = (
                (rent_diaria / buy_price * 100.0)
                if (buy_price is not None and buy_price > 0)
                else None
            )
        else:
            rent_diaria = None
            pct_rent_diaria = None
        dif_compra_7d = (metrics["media_7d"] - buy_price) if buy_price is not None else None
        pct_compra_7d = (
            (dif_compra_7d / buy_price * 100.0)
            if (buy_price is not None and buy_price > 0 and dif_compra_7d is not None)
            else None
        )
        clausula_val = float(p.get("buyoutClause") or 0)
        dif_clausula_compra = (
            (clausula_val - buy_price)
            if (buy_price is not None and clausula_val > 0)
            else None
        )
        pct_clausula_compra = (
            (dif_clausula_compra / buy_price * 100.0)
            if (buy_price is not None and buy_price > 0 and dif_clausula_compra is not None)
            else None
        )
        my_rows.append(
            {
                "jugador": str(pm.get("nickname") or pm.get("name") or "Desconocido"),
                "club": str((pm.get("team") or {}).get("name") or ""),
                "posicion": pos,
                "pos_order": POSITION_ORDER.get(pos, 99),
                "estado": str(pm.get("playerStatus") or "ok").lower(),
                "precio_compra": buy_price,
                "dias_comprado": dias_comprado,
                "dif_compra": dif_compra,
                "pct_compra": pct_compra,
                "rent_diaria": rent_diaria,
                "pct_rent_diaria": pct_rent_diaria,
                "dif_compra_7d": dif_compra_7d,
                "pct_compra_7d": pct_compra_7d,
                "clausula": clausula_val,
                "dif_clausula_compra": dif_clausula_compra,
                "pct_clausula_compra": pct_clausula_compra,
                "dias_clausula": clause_label,
                "clausula_abierta": clause_open,
                "es_libre": False,
                **metrics,
            }
        )
    df_my_squad = pd.DataFrame(my_rows)
    if not df_my_squad.empty:
        df_my_squad = df_my_squad.sort_values(
            by=["subida_1d", "precio_actual"], ascending=[False, False]
        )

    # --- Seccion 2: Top 10 jugadores de otros entrenadores (solo clausula ABIERTA) ---
    rival_rows: list[dict[str, Any]] = []
    for rival_manager, team_data in other_teams:
        for p in team_data.get("players") or []:
            pm = p.get("playerMaster") or {}
            pos_id = str(pm.get("positionId", ""))
            # Excluir entrenadores para mostrar solo jugadores de campo y porteros
            if pos_id not in {"1", "2", "3", "4"}:
                continue
            clause_label, clause_open = format_clause_lock(p.get("buyoutClauseLockedEndTime"))
            blindado = bool(p.get("isShielded"))
            if not clause_open or blindado:
                continue
            pid = str(pm.get("id", ""))
            pos = POSITION_MAP.get(pos_id, "?")
            metrics = compute_price_metrics(
                histories.get(pid, []), float(pm.get("marketValue") or 0)
            )
            clausula_val = float(p.get("buyoutClause") or 0)
            dif_clausula_actual = clausula_val - metrics["precio_actual"]
            pct_clausula_actual = (
                (dif_clausula_actual / metrics["precio_actual"] * 100.0)
                if metrics["precio_actual"] > 0
                else 0.0
            )
            rival_rows.append(
                {
                    "jugador": str(pm.get("nickname") or pm.get("name") or "Desconocido"),
                    "club": str((pm.get("team") or {}).get("name") or ""),
                    "posicion": pos,
                    "manager": rival_manager,
                    "estado": str(pm.get("playerStatus") or "ok").lower(),
                    "clausula": clausula_val,
                    "dif_clausula_actual": dif_clausula_actual,
                    "pct_clausula_actual": pct_clausula_actual,
                    "dias_clausula": clause_label,
                    "clausula_abierta": clause_open,
                    "blindado": blindado,
                    **metrics,
                }
            )
    df_rivals = pd.DataFrame(rival_rows)
    if not df_rivals.empty:
        df_rivals_top10 = df_rivals.sort_values(
            by=["subida_1d", "precio_actual"], ascending=[False, False]
        ).head(10)
    else:
        df_rivals_top10 = pd.DataFrame()

    # --- Seccion 3: Jugadores en el mercado (solo clausula ABIERTA o LIBRE) ---
    seen_market_ids: set[str] = set()
    market_rows: list[dict[str, Any]] = []
    for m in market:
        pm = m.get("playerMaster") or {}
        pid = str(pm.get("id", ""))
        if not pid or pid in seen_market_ids:
            continue
        seen_market_ids.add(pid)
        if pid in clause_by_player_id:
            clause_label, clause_open = clause_by_player_id[pid]
            es_libre = False
        else:
            clause_label, clause_open, es_libre = "Libre", False, True
        if not (es_libre or clause_open):
            continue
        pos = POSITION_MAP.get(str(pm.get("positionId", "")), "?")
        metrics = compute_price_metrics(histories.get(pid, []), float(pm.get("marketValue") or 0))
        club_name = str(
            (pm.get("team") or {}).get("name")
            or club_names_by_id.get(str(pm.get("teamId") or ""), "")
        )
        clausula_val = (
            float(m.get("salePrice") or pm.get("marketValue") or 0)
            if es_libre
            else (
                buyout_by_player_id.get(pid)
                or float((m.get("playerTeam") or {}).get("buyoutClause") or m.get("salePrice") or 0)
            )
        )
        market_rows.append(
            {
                "jugador": str(pm.get("nickname") or pm.get("name") or "Desconocido"),
                "club": club_name,
                "posicion": pos,
                "manager": manager_by_player_id.get(pid, "LIGA"),
                "estado": str(pm.get("playerStatus") or "ok").lower(),
                "clausula": clausula_val,
                "dias_clausula": clause_label,
                "clausula_abierta": clause_open,
                "es_libre": es_libre,
                **metrics,
            }
        )
    df_market = pd.DataFrame(market_rows)
    if not df_market.empty:
        df_market_up = df_market[df_market["subida_1d"] > 0].sort_values(
            by=["subida_1d", "precio_actual"], ascending=[False, False]
        )
        df_market_down = df_market[df_market["subida_1d"] < 0].sort_values(
            by=["subida_1d", "precio_actual"], ascending=[True, True]
        )
    else:
        df_market_up = pd.DataFrame()
        df_market_down = pd.DataFrame()

    # --- Seccion 4: Alineacion recomendada Liga Premium ---
    lineup = recommend_premium_lineup(my_players, next_fixture_by_team, target_week)

    # --- Seccion 5: Propuestas comprar (tramos de 10M EUR) ---
    team_money_val = float(my_team.get("teamMoney") or 0)
    buy_groups = build_buy_proposals(
        other_teams=other_teams,
        market=market,
        my_player_ids=my_player_ids,
        histories=histories,
        catalog_by_id=catalog_by_id,
        club_names_by_id=club_names_by_id,
        next_fixture_by_team=next_fixture_by_team,
        team_money=team_money_val,
    )

    # --- Seccion 6: Propuestas vender (tramos de 10M EUR, max 3 por tramo) ---
    sell_groups = build_sell_proposals(
        my_players=my_players,
        histories=histories,
        next_fixture_by_team=next_fixture_by_team,
        lineup=lineup,
        purchase_prices=purchase_prices,
        max_per_bucket=3,
    )

    # --- Seccion 7: Evolucion del valor del equipo (ultimos 30 dias) ---
    team_value_series = build_team_value_history_30d(
        client=client,
        my_players=my_players,
        activities=league_activities,
        histories=histories,
        my_user_id=my_user_id,
        days=30,
    )

    # --- Seccion 8: Puntos estimados vs. reales (Mi plantilla) ---
    estimated_vs_real = build_estimated_vs_real_report(
        my_players=my_players,
        lineup=lineup,
        prev_week=prev_week,
        prev_fixture_by_team=prev_fixture_by_team,
        next_fixture_by_team=next_fixture_by_team,
        target_week=target_week,
    )

    print(f"6/6 Generando {REPORT_PATH.name}...", flush=True)
    report_html = generate_html_report(
        league_name=league_name,
        manager_name=manager_name,
        team_position=my_team.get("position", "-"),
        team_money=team_money_val,
        team_value=float(my_team.get("teamValue") or 0),
        df_my_squad=df_my_squad,
        df_rivals_top10=df_rivals_top10,
        df_market_up=df_market_up,
        df_market_down=df_market_down,
        lineup=lineup,
        buy_groups=buy_groups,
        sell_groups=sell_groups,
        team_value_series=team_value_series,
        estimated_vs_real=estimated_vs_real,
    )
    REPORT_PATH.write_text(report_html, encoding="utf-8")
    data_json_path = export_web_data(
        league_name=league_name,
        manager_name=manager_name,
        team_position=my_team.get("position", "-"),
        team_money=team_money_val,
        team_value=float(my_team.get("teamValue") or 0),
        df_my_squad=df_my_squad,
        df_rivals_top10=df_rivals_top10,
        df_market_up=df_market_up,
        df_market_down=df_market_down,
        lineup=lineup,
        buy_groups=buy_groups,
        sell_groups=sell_groups,
        team_value_series=team_value_series,
        estimated_vs_real=estimated_vs_real,
    )

    total_buys = sum(len(df_b) for _, df_b in buy_groups)
    total_sells = sum(len(df_s) for _, df_s in sell_groups)
    print(
        f"\n[OK] Informe generado en: {REPORT_PATH}\n"
        f"[OK] Datos web exportados en: {data_json_path}\n"
        f"     Mi plantilla: {len(df_my_squad)} | Rivales abiertos: {len(df_rivals)} | "
        f"Mercado subida/bajada: {len(df_market_up)}/{len(df_market_down)}\n"
        f"     Propuestas comprar: {total_buys} en {len(buy_groups)} tramos de 10M EUR (clausula) | "
        f"Propuestas vender: {total_sells} en {len(sell_groups)} tramos de 10M EUR (max 3/tramo)\n"
        f"     Alineacion recomendada: {lineup['formation']} "
        f"(Capitan: {(lineup.get('captain') or {}).get('jugador', 'N/D')} | "
        f"Entrenador: {(lineup.get('coach') or {}).get('jugador', 'N/D')} | "
        f"Proyeccion: {lineup['total_expected']:.2f} pts)",
        flush=True,
    )

    if "--no-email" in sys.argv:
        print("[INFO] Envio de correo omitido (--no-email).", flush=True)
    else:
        send_report_email(
            report_html=report_html,
            league_name=league_name,
            team_value=float(my_team.get("teamValue") or 0),
            lineup=lineup,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
