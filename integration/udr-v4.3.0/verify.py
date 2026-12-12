"""Run the actual PCF consumer against the supplied UDR checkout and a disposable mongod."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

here = Path(__file__).resolve().parent
pcf = here.parents[1]
udr = Path(sys.argv[1]).resolve(strict=True)


def build(root, package, name, tmp):
    overlay = tmp / f"{name}.json"
    test = here / "testdata" / f"{name}_test.go"
    overlay.write_text(json.dumps({"Replace": {str(root / package / "pcf_clear_test.go"): str(test)}}))
    binary = tmp / name
    subprocess.run(["go", "test", "-c", f"-overlay={overlay}", "-o", binary, f"./{package}"],
                   cwd=root, check=True)
    return str(binary)


with tempfile.TemporaryDirectory(prefix="pcf-clear-") as work:
    tmp = Path(work)
    client = build(pcf, "internal/sbi/consumer", "pcf", tmp)
    server = build(udr, "internal/sbi", "udr", tmp)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    log = tmp / "mongo.log"
    with subprocess.Popen(["mongod", "--bind_ip", "127.0.0.1", "--port", str(port),
                           "--dbpath", work, "--logpath", log, "--nounixsocket"]) as mongo:
        try:
            for _ in range(300):
                if mongo.poll() is not None:
                    raise RuntimeError(log.read_text()[-2000:])
                if log.exists() and "Waiting for connections" in log.read_text():
                    break
                time.sleep(0.1)
            else:
                raise TimeoutError("mongod did not start")
            env = dict(os.environ, TEST_PCF_BIN=client, TEST_MONGO_URL=f"mongodb://127.0.0.1:{port}",
                       GIN_MODE="release")
            sys.exit(subprocess.run([server, "-test.run=^TestClearAgainstMongo$", "-test.v",
                                     "-test.timeout=60s"], cwd=tmp, env=env).returncode)
        finally:
            mongo.terminate()
