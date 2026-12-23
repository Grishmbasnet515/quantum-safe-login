"""Compare token size and speed for each algorithm.

    python scripts/benchmark.py           size and speed
    python scripts/benchmark.py --nginx   also find where a default nginx refuses
                                          the Authorization header (needs nginx)

Times depend on your machine. Sizes do not, apart from the claims you add.
"""

import argparse
import http.client
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

from pqlogin import tokens
from pqlogin.config import SUPPORTED_ALGS, Settings
from pqlogin.keystore import KeyStore

COOKIE_LIMIT = 4096  # browsers refuse a cookie whose name + value is larger
COOKIE_NAME = "session"
PORT = 18080
ROUNDS = 500


def median_ms(fn) -> float:
    times = []
    for _ in range(ROUNDS):
        start = time.perf_counter()
        fn()
        times.append((time.perf_counter() - start) * 1000)
    return statistics.median(times)


def roles(n: int) -> list[str]:
    """Role names of a realistic length, 20 characters each."""
    return [f"app-payments-read-{i:02d}" for i in range(n)]


def nginx_status(token: str) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
    conn.request("GET", "/", headers={"Authorization": f"Bearer {token}"})
    status = conn.getresponse().status
    conn.close()
    return status


def start_nginx(folder: Path) -> subprocess.Popen:
    conf = folder / "nginx.conf"
    # Header limits are left out on purpose, so nginx uses its defaults.
    conf.write_text(
        f"daemon off; pid {folder}/pid; error_log {folder}/error.log;"
        "events {} http { access_log off;"
        f"client_body_temp_path {folder}/a; proxy_temp_path {folder}/b;"
        f"fastcgi_temp_path {folder}/c; uwsgi_temp_path {folder}/d; scgi_temp_path {folder}/e;"
        f"server {{ listen 127.0.0.1:{PORT}; location / {{ return 204; }} }} }}"
    )
    process = subprocess.Popen([shutil.which("nginx"), "-c", str(conf)])  # noqa: S603
    for _ in range(50):
        try:
            nginx_status("ready")
            return process
        except OSError:
            time.sleep(0.1)
    process.kill()
    raise SystemExit("nginx did not start")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--nginx", action="store_true")
    args = parser.parse_args()
    if args.nginx and not shutil.which("nginx"):
        raise SystemExit("nginx is not installed")

    with tempfile.TemporaryDirectory() as tmp:
        stores = {}
        print("| Algorithm | Token (chars) | Fits one cookie | Issue (ms) | Verify (ms) |")
        print("|---|---|---|---|---|")
        for alg in SUPPORTED_ALGS:
            settings = Settings(data_dir=Path(tmp) / alg)
            store = KeyStore(settings)
            store.init(alg)
            stores[alg] = store, settings
            token = tokens.issue(store, settings, "alice", ["user"])
            fits = "yes" if len(COOKIE_NAME) + len(token) <= COOKIE_LIMIT else "**no**"
            issue = median_ms(lambda s=store, c=settings: tokens.issue(s, c, "alice", ["user"]))
            check = median_ms(lambda s=store, c=settings, t=token: tokens.verify(s, c, t))
            print(f"| {alg} | {len(token):,} | {fits} | {issue:.2f} | {check:.2f} |")

        if args.nginx:
            process = start_nginx(Path(tmp))
            try:
                print("\n| Algorithm | Most roles nginx accepts | First refused token (chars) |")
                print("|---|---|---|")
                for alg, (store, settings) in stores.items():
                    n = 0
                    while True:
                        token = tokens.issue(store, settings, "alice", roles(n))
                        if nginx_status(token) != 204:
                            break
                        n += 1
                    print(f"| {alg} | {n - 1} | {len(token):,} (HTTP {nginx_status(token)}) |")
            finally:
                process.terminate()
                process.wait()


if __name__ == "__main__":
    main()
