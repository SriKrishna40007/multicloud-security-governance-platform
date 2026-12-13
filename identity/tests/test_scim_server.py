from fastapi.testclient import TestClient
from scim_mock.server import create_app
H = {"Authorization": "Bearer t"}
def c(): return TestClient(create_app("t"))
def test_requires_bearer_token(): assert c().get("/scim/v2/Users").status_code == 401
def test_create_filter_patch_delete_and_uniqueness():
    cl = c(); u = cl.post("/scim/v2/Users", json={"userName": "x1"}, headers=H).json()
    assert cl.post("/scim/v2/Users", json={"userName": "X1"}, headers=H).status_code == 409
    assert cl.get('/scim/v2/Users?filter=userName eq "x1"', headers=H).json()["totalResults"] == 1
    assert cl.patch(f"/scim/v2/Users/{u['id']}", json={"Operations": [{"op": "replace", "path": "active", "value": False}]}, headers=H).json()["active"] is False
    assert cl.patch(f"/scim/v2/Users/{u['id']}", json={"Operations": [{"op": "replace", "path": "bogus", "value": 1}]}, headers=H).status_code == 400
    assert cl.delete(f"/scim/v2/Users/{u['id']}", headers=H).status_code == 204
