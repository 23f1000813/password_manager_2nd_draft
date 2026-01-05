import json
import os
import secrets
import hashlib
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError

try:
    from dotenv import load_dotenv

    load_dotenv()
except Exception:
    # dotenv is optional; cloud providers usually inject env vars directly
    pass


PORT = int(os.environ.get("PORT", "8080"))
MONGODB_URI = os.environ.get("MONGODB_URI")
DB_NAME = os.environ.get("DB_NAME", "password_manager")

if not MONGODB_URI:
    raise RuntimeError("Missing MONGODB_URI env var")


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def random_hex(bytes_len: int) -> str:
    return secrets.token_hex(bytes_len)


def now_dt() -> datetime:
    return datetime.utcnow()


def sanitize_identifier(v) -> str:
    if not isinstance(v, str):
        return ""
    return v.strip().lower()[:254]


def sanitize_user_field(v, max_len: int = 128) -> str:
    if not isinstance(v, str):
        return ""
    return v.strip()[:max_len]


def sanitize_url_origin(v) -> str:
    if not isinstance(v, str):
        return ""
    v = v.strip()
    if not v.startswith("http://") and not v.startswith("https://"):
        return ""

    # origin only (scheme + host + optional port)
    # very small parser to avoid external deps
    try:
        scheme_split = v.split("://", 1)
        scheme = scheme_split[0]
        rest = scheme_split[1]
        host_port = rest.split("/", 1)[0]
        if not host_port:
            return ""
        return f"{scheme}://{host_port}"
    except Exception:
        return ""


def require_hex(v, max_len: int) -> bool:
    if not isinstance(v, str):
        return False
    if len(v) < 16 or len(v) > max_len:
        return False
    for ch in v:
        if ch not in "0123456789abcdefABCDEF":
            return False
    return True


class CPU:
    def __init__(self):
        self.client = MongoClient(MONGODB_URI)
        self.db = self.client[DB_NAME]
        self.users = self.db["users"]
        self.sessions = self.db["sessions"]
        self.vault = self.db["vault_entries"]
        self.recovery = self.db["recovery"]
        self._ensure_indexes()

    def _ensure_indexes(self):
        self.users.create_index("username", unique=True, sparse=True)
        self.users.create_index("email", unique=True, sparse=True)
        self.users.create_index("user_id", unique=True)
        self.sessions.create_index("token_hash", unique=True)
        self.sessions.create_index("user_id")
        self.vault.create_index([("user_id", 1), ("url_origin", 1)])
        self.recovery.create_index("identifier", unique=True)

    def resolve_session(self, auth_header: str):
        if not auth_header or not isinstance(auth_header, str):
            return None
        if not auth_header.lower().startswith("bearer "):
            return None
        token = auth_header.split(" ", 1)[1].strip()
        if not token:
            return None
        token_hash = sha256_hex(token)
        return self.sessions.find_one({"token_hash": token_hash})


CPU_INSTANCE = CPU()


class Handler(BaseHTTPRequestHandler):
    server_version = "PasswordManagerCPU/0.1"

    def _send_json(self, status: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type,Authorization")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            raise ValueError("Invalid JSON")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type,Authorization")
        self.send_header("Access-Control-Max-Age", "86400")
        self.end_headers()

    def do_GET(self):
        try:
            if self.path == "/health":
                self._send_json(200, {"ok": True})
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})
        except Exception as e:
            print("[CPU]", e)
            self._send_json(500, {"ok": False, "error": "INTERNAL_ERROR"})

    def do_POST(self):
        try:
            route = ("POST", self.path)
            routes = {
                ("POST", "/v1/auth/register"): self._auth_register,
                ("POST", "/v1/auth/salt"): self._auth_salt,
                ("POST", "/v1/auth/login"): self._auth_login,
                ("POST", "/v1/auth/logout"): self._auth_logout,
                ("POST", "/v1/recovery/start"): self._recovery_start,
                ("POST", "/v1/recovery/verify"): self._recovery_verify,
                ("POST", "/v1/recovery/reset"): self._recovery_reset,
                ("POST", "/v1/vault/save"): self._vault_save,
            }
            handler = routes.get(route)
            if not handler:
                self._send_json(404, {"ok": False, "error": "NOT_FOUND"})
                return
            handler()
        except ValueError as e:
            self._send_json(400, {"ok": False, "error": str(e)})
        except Exception as e:
            print("[CPU]", e)
            self._send_json(500, {"ok": False, "error": "INTERNAL_ERROR"})

    def _auth_register(self):
        body = self._read_json()

        username = sanitize_identifier(body.get("username"))
        email = sanitize_identifier(body.get("email"))
        identifier = username or email
        if not identifier:
            self._send_json(400, {"ok": False, "error": "USERNAME_OR_EMAIL_REQUIRED"})
            return

        password_salt = body.get("password_salt", "")
        password_hash = body.get("password_hash", "")
        recovery_question = sanitize_user_field(body.get("recovery_question"), 128)
        recovery_answer_salt = body.get("recovery_answer_salt", "")
        recovery_answer_hash = body.get("recovery_answer_hash", "")

        if not require_hex(password_salt, 128) or not require_hex(password_hash, 128):
            self._send_json(400, {"ok": False, "error": "INVALID_PASSWORD_HASH"})
            return

        if not recovery_question:
            self._send_json(400, {"ok": False, "error": "RECOVERY_QUESTION_REQUIRED"})
            return

        if not require_hex(recovery_answer_salt, 128) or not require_hex(recovery_answer_hash, 128):
            self._send_json(400, {"ok": False, "error": "INVALID_RECOVERY_ANSWER_HASH"})
            return

        user_id = f"uid_{random_hex(16)}"
        doc = {
            "user_id": user_id,
            "username": username if username else None,
            "email": email if email else None,
            "password_salt": password_salt,
            "password_hash": password_hash,
            "recovery_question": recovery_question,
            "recovery_answer_salt": recovery_answer_salt,
            "recovery_answer_hash": recovery_answer_hash,
            "login_timestamp": None,
            "created_at": now_dt(),
        }

        try:
            CPU_INSTANCE.users.insert_one(doc)
        except DuplicateKeyError:
            self._send_json(409, {"ok": False, "error": "USER_EXISTS"})
            return

        self._send_json(201, {"ok": True, "user_id": user_id})

    def _auth_salt(self):
        body = self._read_json()
        identifier = sanitize_identifier(body.get("identifier"))
        if not identifier:
            self._send_json(400, {"ok": False, "error": "IDENTIFIER_REQUIRED"})
            return

        user = CPU_INSTANCE.users.find_one({"$or": [{"username": identifier}, {"email": identifier}]})
        if not user:
            self._send_json(404, {"ok": False, "error": "USER_NOT_FOUND"})
            return

        self._send_json(200, {"ok": True, "password_salt": user.get("password_salt")})

    def _auth_login(self):
        body = self._read_json()
        identifier = sanitize_identifier(body.get("identifier"))
        password_hash = body.get("password_hash", "")

        if not identifier:
            self._send_json(400, {"ok": False, "error": "IDENTIFIER_REQUIRED"})
            return

        if not require_hex(password_hash, 128):
            self._send_json(400, {"ok": False, "error": "INVALID_PASSWORD_HASH"})
            return

        user = CPU_INSTANCE.users.find_one({"$or": [{"username": identifier}, {"email": identifier}]})
        if not user:
            self._send_json(404, {"ok": False, "error": "USER_NOT_FOUND"})
            return

        if user.get("password_hash") != password_hash:
            self._send_json(401, {"ok": False, "error": "INVALID_CREDENTIALS"})
            return

        token = random_hex(32)
        token_hash = sha256_hex(token)
        ua = (self.headers.get("User-Agent") or "")[:512]

        CPU_INSTANCE.sessions.insert_one(
            {"token_hash": token_hash, "user_id": user.get("user_id"), "user_agent": ua, "created_at": now_dt()}
        )
        CPU_INSTANCE.users.update_one({"user_id": user.get("user_id")}, {"$set": {"login_timestamp": now_dt()}})

        self._send_json(200, {"ok": True, "token": token, "user_id": user.get("user_id")})

    def _auth_logout(self):
        sess = CPU_INSTANCE.resolve_session(self.headers.get("Authorization"))
        if not sess:
            self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
            return

        CPU_INSTANCE.sessions.delete_one({"token_hash": sess.get("token_hash")})
        self._send_json(200, {"ok": True})

    def _recovery_start(self):
        body = self._read_json()
        identifier = sanitize_identifier(body.get("identifier"))
        if not identifier:
            self._send_json(400, {"ok": False, "error": "IDENTIFIER_REQUIRED"})
            return

        user = CPU_INSTANCE.users.find_one({"$or": [{"username": identifier}, {"email": identifier}]})
        if not user:
            self._send_json(404, {"ok": False, "error": "USER_NOT_FOUND"})
            return

        rec = {
            "identifier": identifier,
            "recovery_question": user.get("recovery_question"),
            "recovery_answer_salt": user.get("recovery_answer_salt"),
            "updated_at": now_dt(),
        }
        CPU_INSTANCE.recovery.update_one({"identifier": identifier}, {"$set": rec}, upsert=True)

        self._send_json(
            200,
            {
                "ok": True,
                "recovery_question": user.get("recovery_question"),
                "recovery_answer_salt": user.get("recovery_answer_salt"),
            },
        )

    def _recovery_verify(self):
        body = self._read_json()
        identifier = sanitize_identifier(body.get("identifier"))
        recovery_answer_hash = body.get("recovery_answer_hash", "")

        if not identifier:
            self._send_json(400, {"ok": False, "error": "IDENTIFIER_REQUIRED"})
            return

        if not require_hex(recovery_answer_hash, 128):
            self._send_json(400, {"ok": False, "error": "INVALID_RECOVERY_ANSWER_HASH"})
            return

        user = CPU_INSTANCE.users.find_one({"$or": [{"username": identifier}, {"email": identifier}]})
        if not user:
            self._send_json(404, {"ok": False, "error": "USER_NOT_FOUND"})
            return

        if user.get("recovery_answer_hash") != recovery_answer_hash:
            self._send_json(401, {"ok": False, "error": "INVALID_RECOVERY_ANSWER"})
            return

        reset_token = random_hex(32)
        reset_token_hash = sha256_hex(reset_token)
        CPU_INSTANCE.recovery.update_one(
            {"identifier": identifier},
            {"$set": {"reset_token_hash": reset_token_hash, "reset_created_at": now_dt()}},
            upsert=True,
        )

        self._send_json(200, {"ok": True, "reset_token": reset_token})

    def _recovery_reset(self):
        body = self._read_json()
        reset_token = body.get("reset_token", "")
        new_password_salt = body.get("new_password_salt", "")
        new_password_hash = body.get("new_password_hash", "")

        if not require_hex(reset_token, 128):
            self._send_json(400, {"ok": False, "error": "INVALID_RESET_TOKEN"})
            return

        if not require_hex(new_password_salt, 128) or not require_hex(new_password_hash, 128):
            self._send_json(400, {"ok": False, "error": "INVALID_PASSWORD_HASH"})
            return

        reset_token_hash = sha256_hex(reset_token)
        rec = CPU_INSTANCE.recovery.find_one({"reset_token_hash": reset_token_hash})
        if not rec:
            self._send_json(401, {"ok": False, "error": "INVALID_RESET_TOKEN"})
            return

        user = CPU_INSTANCE.users.find_one({"$or": [{"username": rec.get("identifier")}, {"email": rec.get("identifier")}]})
        if not user:
            self._send_json(404, {"ok": False, "error": "USER_NOT_FOUND"})
            return

        CPU_INSTANCE.users.update_one(
            {"user_id": user.get("user_id")},
            {"$set": {"password_salt": new_password_salt, "password_hash": new_password_hash}},
        )

        CPU_INSTANCE.recovery.update_one(
            {"reset_token_hash": reset_token_hash},
            {"$unset": {"reset_token_hash": "", "reset_created_at": ""}},
        )

        self._send_json(200, {"ok": True})

    def _vault_save(self):
        sess = CPU_INSTANCE.resolve_session(self.headers.get("Authorization"))
        if not sess:
            self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
            return

        body = self._read_json()
        url_origin = sanitize_url_origin(body.get("url_origin"))
        entry_username = sanitize_user_field(body.get("username"), 128)
        password_salt = body.get("password_salt", "")
        password_hash = body.get("password_hash", "")

        if not url_origin:
            self._send_json(400, {"ok": False, "error": "INVALID_URL"})
            return

        if not entry_username:
            self._send_json(400, {"ok": False, "error": "USERNAME_REQUIRED"})
            return

        if not require_hex(password_salt, 128) or not require_hex(password_hash, 128):
            self._send_json(400, {"ok": False, "error": "INVALID_PASSWORD_HASH"})
            return

        ua = (self.headers.get("User-Agent") or "")[:512]

        CPU_INSTANCE.vault.update_one(
            {"user_id": sess.get("user_id"), "url_origin": url_origin},
            {
                "$set": {
                    "user_id": sess.get("user_id"),
                    "url_origin": url_origin,
                    "username": entry_username,
                    "password_salt": password_salt,
                    "password_hash": password_hash,
                    "user_agent": ua,
                    "updated_at": now_dt(),
                },
                "$setOnInsert": {"created_at": now_dt()},
            },
            upsert=True,
        )

        self._send_json(200, {"ok": True})


def run():
    httpd = HTTPServer(("0.0.0.0", PORT), Handler)
    print(f"[CPU_PY] Listening on :{PORT}")
    httpd.serve_forever()


if __name__ == "__main__":
    run()
