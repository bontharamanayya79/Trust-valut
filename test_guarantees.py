"""Spins up a throwaway server and attacks it. Run: python3 test_guarantees.py"""
import http.cookiejar, json, os, subprocess, sys, tempfile, time, urllib.request, urllib.error, sqlite3

PORT, DATA = 8911, tempfile.mkdtemp()
env = dict(os.environ, PORT=str(PORT), DATA_DIR=DATA, HOST="127.0.0.1", ADMIN_EMAIL="alice@x.com")
srv = subprocess.Popen([sys.executable, "server.py"], env=env, stdout=subprocess.DEVNULL)
BASE = "http://127.0.0.1:%d" % PORT
for _ in range(50):
    try: urllib.request.urlopen(BASE + "/healthz"); break
    except Exception: time.sleep(.1)

class C:
    def __init__(s):
        s.jar = http.cookiejar.CookieJar()
        s.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(s.jar))
    def call(s, m, p, body=None, raw=None, hdr=None):
        h = {"X-Requested-With": "TrustVault", **(hdr or {})}
        data = raw
        if body is not None: data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
        try:
            r = s.op.open(urllib.request.Request(BASE + p, data=data, method=m, headers=h))
            b = r.read(); return r.status, (json.loads(b) if r.headers.get_content_type() == "application/json" else b)
        except urllib.error.HTTPError as e:
            b = e.read()
            try: return e.code, json.loads(b)
            except Exception: return e.code, b

ok = True
def check(name, cond):
    global ok; ok &= bool(cond); print(("PASS " if cond else "FAIL ") + name)

try:
    first = C()
    s, _ = first.call("POST", "/api/signup", {"name": "first", "email": "first@x.com", "password": "password123"})
    s_me, m = first.call("GET", "/api/me")
    check("configured ADMIN_EMAIL prevents the first registrant from becoming admin",
          s == 201 and s_me == 200 and not m["is_admin"])
    alice, bob, eve = C(), C(), C()
    for c, n in ((alice, "alice"), (bob, "bob"), (eve, "eve")):
        s, _ = c.call("POST", "/api/signup", {"name": n, "email": n + "@x.com", "password": "password123"}); assert s == 201
    s, d = alice.call("POST", "/api/docs", raw=b"TOP SECRET", hdr={"X-Filename": "plan.txt"}); doc = d["id"]
    check("upload ok", s == 201)
    check("G1 private by default (bob denied view)", bob.call("GET", f"/api/docs/{doc}/view")[0] == 403)
    check("G1 unauthenticated denied", C().call("GET", f"/api/docs/{doc}/view")[0] == 401)
    check("G1 guessed id denied, same shape as real denial", bob.call("GET", "/api/docs/AAAAAAAAAAAAAAAAAAAAAA/download")[0] == 403)
    check("G1 eve cannot read meta", eve.call("GET", f"/api/docs/{doc}")[0] == 403)
    check("audit hides foreign document identifiers", all(r["doc_id"] != doc for r in eve.call("GET", "/api/audit")[1]))
    s, _ = bob.call("POST", f"/api/docs/{doc}/share", {"email": "eve@x.com", "permission": "download"})
    check("G4 non-owner cannot share", s == 403)
    check("G4 non-owner cannot delete", bob.call("DELETE", f"/api/docs/{doc}")[0] == 403)
    check("G4 non-owner cannot revoke", bob.call("POST", f"/api/docs/{doc}/revoke", {"user_id": 1})[0] == 403)
    check("CSRF header required", C().call("POST", "/api/login", {"email": "a", "password": "b"}, hdr={"X-Requested-With": "x"})[0] == 403)
    s, _ = alice.call("POST", f"/api/docs/{doc}/share", {"email": "bob@x.com", "permission": "view", "duration_minutes": 60})
    check("share view", s == 200)
    s, b = bob.call("GET", f"/api/docs/{doc}/view"); check("bob can view", s == 200 and b == b"TOP SECRET")
    s, b = bob.call("GET", f"/api/docs/{doc}/view", hdr={"Range": "bytes=1-3"})
    check("range view served", s == 206 and b == b"OP ")
    views = [r for r in alice.call("GET", f"/api/docs/{doc}/audit")[1] if r["action"] == "view"]
    check("range view audited", len(views) == 2)
    check("G3 view-only cannot download", bob.call("GET", f"/api/docs/{doc}/download")[0] == 403)
    check("G3 eve still denied", eve.call("GET", f"/api/docs/{doc}/view")[0] == 403)
    alice.call("POST", f"/api/docs/{doc}/share", {"email": "bob@x.com", "permission": "download", "duration_minutes": 60})
    s, b = bob.call("GET", f"/api/docs/{doc}/download"); check("upgrade to download works", s == 200 and b == b"TOP SECRET")
    bob_id = [g for g in alice.call("GET", f"/api/docs/{doc}")[1]["grants"] if g["email"] == "bob@x.com"][0]["user_id"]
    check("G4 owner revoke", alice.call("POST", f"/api/docs/{doc}/revoke", {"user_id": bob_id})[0] == 200)
    check("G2 view refused instantly", bob.call("GET", f"/api/docs/{doc}/view")[0] == 403)
    check("G2 download refused instantly", bob.call("GET", f"/api/docs/{doc}/download")[0] == 403)
    check("G2 not in shared list", bob.call("GET", "/api/docs")[1]["shared"] == [])
    # expiry
    alice.call("POST", f"/api/docs/{doc}/share", {"email": "bob@x.com", "permission": "view", "duration_minutes": 1})
    con = sqlite3.connect(DATA + "/trustvault.db"); con.execute("UPDATE grants SET expires_at='2000-01-01T00:00:00Z'"); con.commit()
    check("expired share refused", bob.call("GET", f"/api/docs/{doc}/view")[0] == 403)
    # notifications to owner
    notes = alice.call("GET", "/api/notifications")[1]["items"]
    n = [x for x in notes if x["kind"] == "access_denied" and x["data"]["email"] == "eve@x.com"]
    check("owner notified with intruder details", n and n[0]["data"]["ip"] and n[0]["data"]["name"] == "eve")
    check("request access notifies owner", eve.call("POST", f"/api/docs/{doc}/request", {})[0] == 200 and
          any(x["kind"] == "access_request" for x in alice.call("GET", "/api/notifications")[1]["items"]))
    # audit
    s, rows = alice.call("GET", f"/api/docs/{doc}/audit")
    acts = [r["action"] for r in rows]
    check("audit has upload/share/revoke/view/download", all(a in acts for a in ("upload", "share", "revoke", "view", "download", "access_denied")))
    check("audit: exactly one upload entry", acts.count("upload") == 1)
    check("audit not readable by non-owner", bob.call("GET", f"/api/docs/{doc}/audit")[0] == 403)
    check("login audited", any(r["action"] == "login" or r["action"] == "signup" for r in alice.call("GET", "/api/audit")[1]))
    for sql in ("UPDATE audit SET action='x' WHERE id=1", "DELETE FROM audit WHERE id=1"):
        try: con.execute(sql); con.commit(); check("G5 DB refuses: " + sql, False)
        except sqlite3.DatabaseError: check("G5 DB refuses: " + sql, True)
    for sql in ("UPDATE audit_head SET hash='x' WHERE audit_id=1", "DELETE FROM audit_head WHERE audit_id=1"):
        try: con.execute(sql); con.commit(); check("G5 DB refuses: " + sql, False)
        except sqlite3.DatabaseError: check("G5 DB refuses: " + sql, True)
    check("chain verifies", alice.call("GET", "/api/audit/verify")[1]["ok"])
    con.execute("DROP TRIGGER audit_no_delete")
    con.execute("DELETE FROM audit WHERE id=(SELECT MAX(id) FROM audit)"); con.commit()
    check("G5 tail deletion detected", alice.call("GET", "/api/audit/verify")[1]["ok"] is False)
    con.execute("DROP TRIGGER audit_no_update"); con.execute("UPDATE audit SET detail='forged' WHERE id=2"); con.commit()
    check("G5 tampering detected", alice.call("GET", "/api/audit/verify")[1]["ok"] is False)
    check("delete by owner", alice.call("DELETE", f"/api/docs/{doc}")[0] == 200)
    check("deleted doc unreachable", alice.call("GET", f"/api/docs/{doc}/view")[0] == 403)
    s, admin_doc = bob.call("POST", "/api/docs", raw=b"ADMIN CHECK", hdr={"X-Filename": "admin.txt"})
    admin_id = admin_doc["id"]
    check("G4 admin can manage documents", s == 201 and
          alice.call("POST", f"/api/docs/{admin_id}/share", {"email": "eve@x.com", "permission": "view"})[0] == 200 and
          alice.call("GET", f"/api/docs/{admin_id}/audit")[0] == 200)
    grants = alice.call("GET", f"/api/docs/{admin_id}")[1]["grants"]
    check("G4 admin can revoke and delete", alice.call("POST", f"/api/docs/{admin_id}/revoke",
          {"user_id": grants[0]["user_id"]})[0] == 200 and alice.call("DELETE", f"/api/docs/{admin_id}")[0] == 200)
finally:
    srv.terminate()
print("\nALL PASSED" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
