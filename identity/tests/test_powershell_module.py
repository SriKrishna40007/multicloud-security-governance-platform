import socket, subprocess, threading, time, shutil, os
from pathlib import Path
import pytest, uvicorn
from scim_mock.server import create_app

ROOT = Path(__file__).resolve().parent.parent
PWSH = shutil.which("pwsh") or os.environ.get("PWSH", "pwsh")

@pytest.fixture(scope="module")
def server():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    srv = uvicorn.Server(uvicorn.Config(create_app("lab-token"), host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=srv.run, daemon=True); t.start()
    for _ in range(50):
        try: socket.create_connection(("127.0.0.1", port), 0.2).close(); break
        except OSError: time.sleep(0.1)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True

def test_powershell_module_joiner_mover_leaver_and_access_review(server):
    p = subprocess.run([PWSH, "-NoProfile", "-File", str(ROOT / "tests" / "Run-Tests.ps1"), "-BaseUri", server, "-Token", "lab-token"], capture_output=True, text=True, cwd=ROOT)
    print(p.stdout, p.stderr)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "FAIL" not in p.stdout and "TOTAL 25" in p.stdout
