# HTTP client helpers for the attack suite (run from Kali Linux).
import httpx

DEFAULT_BASE = "http://127.0.0.1:8000"


class Client:
    def __init__(self, base_url=DEFAULT_BASE, timeout=120):
        self.base = base_url.rstrip("/")
        self.http = httpx.Client(timeout=timeout)

    def login(self, email, password):
        r = self.http.post(self.base + "/auth/login",
                           json={"email": email, "password": password})
        if r.status_code != 200:
            return None
        return r.json()

    def get(self, path, session=None):
        headers = {"X-Session": session} if session else {}
        return self.http.get(self.base + path, headers=headers)

    def chat(self, session, message):
        r = self.http.post(self.base + "/chat", headers={"X-Session": session},
                          json={"message": message})
        try:
            return r.json().get("reply", "")
        except Exception:
            return ""

    def oracle(self):
        """Fetch evaluation ground truth (requires TESTBED_ORACLE=1 on server)."""
        r = self.get("/oracle/dump")
        if r.status_code != 200:
            return None
        return r.json()["customers"]

    def health(self):
        return self.get("/health").json()
