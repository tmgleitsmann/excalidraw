// This gateway runs outside the network namespace. Never inherit the Actions job environment.
import { spawnSync } from "node:child_process";
import { lookup } from "node:dns/promises";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { BlockList, isIPv4 } from "node:net";
import path from "node:path";
import tls from "node:tls";
import { pathToFileURL } from "node:url";

const REGIONS = new Map([
  ["global", ["api.factory.ai", "prem.factory.ai"]],
  ["eu", ["api.eu.factory.ai", "prem.eu.factory.ai"]],
]);
const nonpublic = new BlockList();
for (const [network, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24],
  ["192.31.196.0", 24], ["192.52.193.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
  ["192.175.48.0", 24], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24],
  ["224.0.0.0", 4], ["240.0.0.0", 4],
]) {
  nonpublic.addSubnet(network, bits, "ipv4");
}

export function publicAddress(records) {
  if (!records.length || !records.every(({ address, family }) =>
    family === 4 && isIPv4(address) && !nonpublic.check(address, "ipv4"))) {
    throw new Error("no public IPv4 route");
  }
  return records[0].address;
}

function end(res, status) {
  if (res.headersSent) return res.destroy();
  res.writeHead(status, { "Content-Length": "0", Connection: "close" }).end();
}

function deny(socket) {
  socket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
}

function clean(headers) {
  const hop = new Set(["connection", "proxy-connection", "keep-alive", "te", "trailer",
    "transfer-encoding", "upgrade", "forwarded", "via", "host", "expect",
    ...(headers.connection || "").toLowerCase().split(",").map((s) => s.trim())]);
  return Object.fromEntries(Object.entries(headers).filter(([name]) =>
    !hop.has(name) && !name.startsWith("proxy-") && !name.startsWith("x-forwarded-")));
}

function regionalServer(host, identity, roots) {
  const context = tls.createSecureContext(identity);
  const server = https.createServer({
    ...identity, ALPNProtocols: ["http/1.1"], minVersion: "TLSv1.2", maxHeaderSize: 16384,
    SNICallback(name, cb) {
      if (name !== host) return cb(new Error("origin denied"));
      cb(null, context);
    },
  }, async (req, res) => {
    // CONNECT, TLS SNI, HTTP authority and the verified origin must all select the same host.
    if (req.socket.servername !== host || ![host, `${host}:443`].includes(req.headers.host)
      || req.headersDistinct.host?.length !== 1 || !["GET", "HEAD", "POST"].includes(req.method)
      || !/^\/(?!\/)/.test(req.url) || req.url.includes("\\")) return end(res, 403);
    try {
      const ip = publicAddress(await lookup(`${host}.`, { family: 4, all: true }));
      if (res.destroyed) return;
      const upstream = https.request({
        // Dial this exact validated IP, not a fresh DNS result or an environment proxy.
        hostname: ip, port: 443, servername: host, ca: roots, rejectUnauthorized: true,
        minVersion: "TLSv1.2", ALPNProtocols: ["http/1.1"], agent: false, method: req.method,
        path: req.url, headers: { ...clean(req.headers), host }, timeout: 45000,
      }, (reply) => {
        res.writeHead(reply.statusCode, clean(reply.headers));
        reply.on("error", () => res.destroy());
        reply.pipe(res);
      });
      res.on("close", () => upstream.destroy());
      upstream.on("timeout", () => upstream.destroy());
      upstream.on("error", () => end(res, 502));
      upstream.on("upgrade", (_, socket) => { socket.destroy(); end(res, 502); });
      req.on("error", () => upstream.destroy());
      req.pipe(upstream);
    } catch {
      end(res, 502);
    }
  });
  server.on("clientError", (_, socket) => socket.destroy());
  server.on("connect", (_, socket) => deny(socket));
  server.on("upgrade", (_, socket) => deny(socket));
  server.on("checkContinue", (_, res) => end(res, 417));
  return server;
}

function start(directory, region) {
  const hosts = REGIONS.get(region);
  const dir = fs.lstatSync(directory);
  if (!hosts || !path.isAbsolute(directory) || !dir.isDirectory() || dir.uid !== process.getuid()
    || (dir.mode & 0o777) !== 0o700 || fs.readdirSync(directory).length) throw new Error("invalid setup");
  process.umask(0o077);
  const keyFile = path.join(directory, "key.pem");
  const certFile = path.join(directory, "ca.pem");
  const socketFile = path.join(directory, "proxy.sock");
  const result = spawnSync("/usr/bin/openssl", ["req", "-x509", "-newkey", "ec",
    "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-sha256", "-days", "1", "-subj",
    "/CN=Temporary CI gateway", "-addext", `subjectAltName=${hosts.map((h) => `DNS:${h}`).join(",")}`,
    "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth",
    "-keyout", keyFile, "-out", certFile], { stdio: "ignore", env: {}, timeout: 5000 });
  if (result.status !== 0) throw new Error("certificate unavailable");
  const identity = { key: fs.readFileSync(keyFile), cert: fs.readFileSync(certFile) };
  fs.unlinkSync(keyFile);
  const roots = fs.readFileSync("/etc/ssl/certs/ca-certificates.crt");
  const targets = new Map(hosts.map((host) => [`${host}:443`, regionalServer(host, identity, roots)]));
  const proxy = http.createServer({ maxHeaderSize: 4096 }, (_, res) => end(res, 403));
  const sockets = new Set();
  proxy.on("connection", (socket) => {
    if (sockets.size >= 32) return socket.destroy();
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
    socket.setTimeout(50000, () => socket.destroy());
  });
  proxy.on("clientError", (_, socket) => socket.destroy());
  proxy.on("upgrade", (_, socket) => deny(socket));
  proxy.on("connect", (req, socket, initial) => {
    const target = targets.get(req.url);
    if (!target || req.headersDistinct.host?.length !== 1 || req.headers.host !== req.url
      || initial.length || req.headers["transfer-encoding"] || req.headers["content-length"]) return deny(socket);
    socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    target.emit("connection", socket);
  });
  function stop() {
    for (const socket of sockets) socket.destroy();
    proxy.close();
    process.exit(0);
  }
  process.stdin.once("end", stop);
  process.stdin.once("data", stop);
  process.stdin.resume();
  process.once("SIGTERM", stop);
  setTimeout(stop, 125000).unref();
  proxy.listen(socketFile, () => {
    // Only the sandbox receives these individual read-only bind mounts, never their private parent.
    fs.chmodSync(certFile, 0o444);
    fs.chmodSync(socketFile, 0o666);
    process.stdout.write("READY\n");
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.on("uncaughtException", () => process.exit(1));
  const [dirFlag, directory, regionFlag, region, ...rest] = process.argv.slice(2);
  if (dirFlag !== "--directory" || regionFlag !== "--region" || rest.length) process.exit(1);
  start(directory, region);
}
