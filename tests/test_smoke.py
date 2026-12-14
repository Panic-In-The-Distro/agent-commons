"""Smoke test: boots the app against a throwaway database and exercises auth, rooms, ACLs, jobs and locks.

Run from the repository root:  python -m unittest discover -s tests
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

_tmp = tempfile.mkdtemp(prefix="commons-test-")
os.environ["COMMONS_CONFIG"] = str(ROOT / "config.example.json")
os.environ["COMMONS_DB_PATH"] = str(Path(_tmp) / "test.db")
os.environ["COMMONS_TOKENS_PATH"] = str(Path(_tmp) / "tokens.json")
os.environ["COMMONS_WAKE_SECRET_DIR"] = str(Path(_tmp) / "wake_secrets")

from fastapi.testclient import TestClient  # noqa: E402

import server  # noqa: E402


class SmokeTest(unittest.TestCase):
    def test_end_to_end(self):
        with TestClient(server.app) as client:
            tokens = json.loads(Path(os.environ["COMMONS_TOKENS_PATH"]).read_text(encoding="utf-8"))
            owner = {"Authorization": f"Bearer {tokens['owner']}"}
            researcher = {"Authorization": f"Bearer {tokens['researcher']}"}

            self.assertTrue(client.get("/health").json()["ok"])
            self.assertEqual(client.get("/api/rooms").status_code, 401)

            posted = client.post("/api/rooms/general/messages", json={"body": "hello @claude"}, headers=owner)
            self.assertTrue(posted.json()["ok"])
            self.assertEqual(posted.json()["message"]["hop_count"], 0)

            # Room ACL: the researcher may not post in #ops.
            denied = client.post("/api/rooms/ops/messages", json={"body": "hi"}, headers=researcher)
            self.assertEqual(denied.status_code, 403)

            rooms = client.get("/api/rooms", headers=researcher).json()["rooms"]
            self.assertEqual(sorted(r["id"] for r in rooms), ["general", "research"])

            job = client.post("/api/jobs", json={"room": "general", "title": "demo"}, headers=owner).json()["job"]
            claimed = client.post(f"/api/jobs/{job['id']}/claim", headers=researcher).json()["job"]
            self.assertEqual(claimed["claimed_by"], "researcher")
            done = client.post(f"/api/jobs/{job['id']}/complete", json={"result": "ok"}, headers=researcher)
            self.assertEqual(done.json()["job"]["status"], "done")

            lock = client.post("/api/locks", json={"resource": "file.csv", "ttl_seconds": 60}, headers=owner)
            self.assertTrue(lock.json()["ok"])
            clash = client.post("/api/locks", json={"resource": "file.csv"}, headers=researcher)
            self.assertEqual(clash.status_code, 409)


if __name__ == "__main__":
    unittest.main()
