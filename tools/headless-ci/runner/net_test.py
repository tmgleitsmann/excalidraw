"""Credential-free tests of the Unix socket, TLS policy and isolated network namespace."""
import os
from pathlib import Path
import selectors
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from native import libraries


def headers(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(16384)
        if not chunk:
            break
        data += chunk
        if len(data) > 65536:
            raise ValueError("headers too large")
    return data.split(b"\r\n", 1)[0]


class Gateway:
    def __init__(self, region):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.ca = self.directory / "ca.pem"
        self.proxy = self.directory / "proxy.sock"
        self.proc = subprocess.Popen(
            ["/usr/bin/node", HERE / "net.mjs", "--directory", self.directory, "--region", region],
            cwd="/", stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={})
        with selectors.DefaultSelector() as selector:
            selector.register(self.proc.stdout, selectors.EVENT_READ)
            if not selector.select(5) or self.proc.stdout.readline() != b"READY\n":
                self.close()
                raise RuntimeError("gateway not ready")

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=5)
        self.proc.stdout.close()
        self.proc.stderr.close()
        self.temp.cleanup()

    def socket(self):
        sock = socket.socket(socket.AF_UNIX)
        sock.settimeout(3)
        sock.connect(str(self.proxy))
        return sock

    def connect(self, sock, authority, host=None):
        sock.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {host or authority}\r\n\r\n".encode())
        return headers(sock)


class Tests(unittest.TestCase):
    def test_regions_authority_and_key_cleanup(self):
        for region, allowed, other in [("global", "api.factory.ai", "api.eu.factory.ai"),
                                        ("eu", "api.eu.factory.ai", "api.factory.ai")]:
            gateway = Gateway(region)
            self.addCleanup(gateway.close)
            self.assertEqual(sorted(p.name for p in gateway.directory.iterdir()), ["ca.pem", "proxy.sock"])
            for authority in ["example.org:443", other + ":443", "93.184.216.34:443", "[::1]:443",
                              "169.254.169.254:80", "127.0.0.1:3128", "downloads.factory.ai:443",
                              "telemetry.factory.ai:443", "connectors-api.factory.ai:443",
                              allowed + ":8443", allowed + ".:443", allowed + ".invalid:443"]:
                with self.subTest(region=region, authority=authority), gateway.socket() as sock:
                    self.assertIn(b" 403 ", gateway.connect(sock, authority))
            with gateway.socket() as sock:
                self.assertIn(b" 403 ", gateway.connect(sock, allowed + ":443", "different.invalid:443"))
            with gateway.socket() as sock:
                sock.sendall(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n")
                self.assertIn(b" 403 ", headers(sock))
            with gateway.socket() as sock:
                self.assertIn(b" 200 ", gateway.connect(sock, allowed + ":443"))

    def test_sni_authority_and_no_nested_tunnel(self):
        gateway = Gateway("global")
        self.addCleanup(gateway.close)
        context = ssl.create_default_context(cafile=gateway.ca)
        for name in ["example.org", "prem.factory.ai"]:
            with self.subTest(name=name), gateway.socket() as sock:
                self.assertIn(b" 200 ", gateway.connect(sock, "api.factory.ai:443"))
                with self.assertRaises((ssl.SSLError, ConnectionResetError)):
                    context.wrap_socket(sock, server_hostname=name).close()
        for line, host in [("GET /", "example.org"), ("GET /", "prem.factory.ai"),
                           ("GET https://example.org/", "api.factory.ai"),
                           ("CONNECT example.org:443", "api.factory.ai")]:
            with self.subTest(line=line, host=host), gateway.socket() as sock:
                self.assertIn(b" 200 ", gateway.connect(sock, "api.factory.ai:443"))
                with context.wrap_socket(sock, server_hostname="api.factory.ai") as secured:
                    secured.sendall(f"{line} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                    self.assertIn(b" 403 ", headers(secured))

    def test_invalid_setup_exits_silently(self):
        with tempfile.TemporaryDirectory() as tmp:
            for region, mode in [("global", 0o755), ("unreviewed", 0o700)]:
                os.chmod(tmp, mode)
                completed = subprocess.run(["/usr/bin/node", HERE / "net.mjs", "--directory", tmp,
                                            "--region", region], env={}, stdin=subprocess.DEVNULL,
                                           capture_output=True, timeout=5)
                self.assertNotEqual(completed.returncode, 0)
                self.assertEqual((completed.stdout, completed.stderr), (b"", b""))

    @unittest.skipUnless(os.environ.get("TEST_FACTORY_PUBLIC_TLS") == "1", "public TLS probe is opt-in")
    def test_real_network_namespace(self):
        for region, allowed, other in [("global", ["api.factory.ai", "prem.factory.ai"], "api.eu.factory.ai"),
                                       ("eu", ["api.eu.factory.ai", "prem.eu.factory.ai"], "api.factory.ai")]:
            gateway = Gateway(region)
            self.addCleanup(gateway.close)
            bins = [Path("/bin/dash"), Path("/usr/bin/curl"), Path("/usr/bin/socat")]
            args = ["/usr/bin/bwrap", "--die-with-parent", "--new-session", "--unshare-all",
                    "--unshare-user", "--disable-userns", "--uid", "10001", "--gid", "10001",
                    "--cap-drop", "ALL", "--clearenv", "--dev", "/dev"]
            for source, dest in [*zip(bins, ["/bin/sh", "/bin/curl", "/bin/socat"]),
                                 *((dep, dep) for dep in libraries(bins)),
                                 (gateway.proxy, "/control/proxy.sock"), (gateway.ca, "/control/ca.pem")]:
                args += ["--ro-bind", str(source), str(dest)]
            result = subprocess.run(args + ["--remount-ro", "/", "/bin/sh", "-c", r"""
set -eu
/bin/socat TCP4-LISTEN:3128,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/control/proxy.sock &
for host in "$1" "$2"; do
  result=$(/bin/curl -qsS --retry-connrefused --retry 2 --retry-delay 1 --max-time 12 \
    -x http://127.0.0.1:3128 --cacert /control/ca.pem -o /dev/null -w '%{http_connect}/%{http_code}/%{ssl_verify_result}' \
    "https://$host/")
  printf '%s %s\n' "$host" "$result"
  case "$result" in 200/[234]??/0) ;; *) exit 1;; esac
done
for host in "$3" example.org 192.0.2.1 '[2001:db8::1]'; do
  result=$(/bin/curl -qs --max-time 2 -x http://127.0.0.1:3128 -o /dev/null -w '%{http_connect}' "https://$host/" || :)
  printf 'proxy %s %s\n' "$host" "$result"
  [ "$result" = 403 ] || exit 1
done
for host in api.factory.ai 192.0.2.1 '[2001:db8::1]'; do
  rc=0; /bin/curl -qs --noproxy '*' --max-time 2 -o /dev/null "https://$host/" || rc=$?
  printf 'direct %s curl=%s\n' "$host" "$rc"
  case "$rc" in 6|7) ;; *) exit 1;; esac
done
if printf x | /bin/socat -u - UDP4-DATAGRAM:192.0.2.1:53 2>/dev/null; then exit 1; fi
printf 'direct UDP DNS blocked\n'
""", "probe", *allowed, other], env={}, cwd="/", timeout=48, capture_output=True, text=True)
            detail = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, detail)
            print(detail, end="", flush=True)


if __name__ == "__main__":
    unittest.main()
