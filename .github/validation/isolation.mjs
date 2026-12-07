// Executed by the immutable image before reading source from stdin.
import { readFileSync } from "node:fs";
import { networkInterfaces } from "node:os";
import { pathToFileURL } from "node:url";

export function inspectBoundary({ uid, interfaces, status, cpu, memory, pids, mounts }) {
  const fail = () => { throw new Error("Container boundary not established"); };
  const quota = cpu.trim().split(/\s+/).map(Number);
  if (uid !== 10001 || interfaces.some((s) => s !== "lo") ||
      !/^NoNewPrivs:\s+1$/m.test(status) || !/^Seccomp:\s+2$/m.test(status) ||
      !/^CapEff:\s+0+$/m.test(status) || quota.length !== 2 ||
      !quota.every((n) => Number.isSafeInteger(n) && n > 0) || quota[0] / quota[1] > 4 ||
      !(Number(memory) > 0 && Number(memory) <= 10 * 1024 ** 3) ||
      !(Number(pids) > 0 && Number(pids) <= 512)) fail();
  const found = new Set();
  for (const line of mounts.trim().split("\n")) {
    const [mount, fs] = line.split(" - ");
    const [, , , , dest, options] = mount.split(" ");
    const type = fs.split(" ")[0];
    if (dest === "/") {
      if (!options.split(",").includes("ro")) fail();
    } else if (dest === "/work" || dest === "/tmp") {
      if (type !== "tmpfs" || !["rw", "nosuid", "nodev"].every(o => options.split(",").includes(o))) fail();
    } else if (!/^\/(?:proc|sys|dev)(?:\/|$)/.test(dest) &&
               !["/etc/hostname", "/etc/hosts", "/etc/resolv.conf", "/run/.containerenv"].includes(dest)) fail();
    found.add(dest);
  }
  if (!["/", "/work", "/tmp"].every(p => found.has(p))) fail();
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const read = (p) => readFileSync(p, "utf8");
  inspectBoundary({ uid: process.getuid(), interfaces: Object.keys(networkInterfaces()),
    status: read("/proc/self/status"), cpu: read("/sys/fs/cgroup/cpu.max"),
    memory: read("/sys/fs/cgroup/memory.max"), pids: read("/sys/fs/cgroup/pids.max"),
    mounts: read("/proc/self/mountinfo") });
}
