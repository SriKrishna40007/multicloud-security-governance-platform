"""Minimal SCIM 2.0 server (Users) used as a local identity provider stand-in for the PowerShell module.
Not Entra ID, Okta or SailPoint. Bearer-token protected, in-memory."""
import uuid
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
EXT = "urn:lab:scim:schemas:extension:identity:1.0"

def create_app(token="lab-token"):
    app = FastAPI(); store = {}
    def auth(authorization: str | None = Header(default=None)):
        if authorization != f"Bearer {token}": raise HTTPException(401, "unauthorized")
    def err(code, detail): return JSONResponse({"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": str(code), "detail": detail}, status_code=code)
    @app.post("/scim/v2/Users", status_code=201, dependencies=[Depends(auth)])
    def create(body: dict):
        if not body.get("userName"): return err(400, "userName required")
        if any(u["userName"].lower() == body["userName"].lower() for u in store.values()): return err(409, "userName must be unique")
        uid = str(uuid.uuid4()); u = {"schemas": [USER_SCHEMA], "id": uid, "active": True, "roles": [], **body}
        u.setdefault(EXT, {"department": None, "manager": None, "lastLoginDays": 0, "privilegedApprovedBy": None}); store[uid] = u; return u
    @app.get("/scim/v2/Users", dependencies=[Depends(auth)])
    def list_users(filter: str | None = Query(default=None)):
        res = list(store.values())
        if filter:
            f = filter.split(" eq ")
            if len(f) != 2 or f[0] != "userName": return err(400, "only userName eq is supported")
            res = [u for u in res if u["userName"].lower() == f[1].strip('"').lower()]
        return {"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], "totalResults": len(res), "Resources": res}
    @app.get("/scim/v2/Users/{uid}", dependencies=[Depends(auth)])
    def get(uid: str): return store[uid] if uid in store else err(404, "not found")
    @app.patch("/scim/v2/Users/{uid}", dependencies=[Depends(auth)])
    def patch(uid: str, body: dict):
        if uid not in store: return err(404, "not found")
        for op in body.get("Operations", []):
            path, val = op.get("path"), op.get("value")
            if path == "active": store[uid]["active"] = bool(val)
            elif path == "roles": store[uid]["roles"] = list(val)
            elif path and path.startswith(EXT + ":"): store[uid][EXT][path.split(":")[-1]] = val
            else: return err(400, f"unsupported path {path}")
        return store[uid]
    @app.delete("/scim/v2/Users/{uid}", status_code=204, dependencies=[Depends(auth)])
    def delete(uid: str): store.pop(uid, None)
    return app
