import assert from "node:assert/strict";
import test from "node:test";
import { publicAddress } from "./net.mjs";

test("DNS selects only a vetted public IPv4 answer, without mixed or special-use results", () => {
  const record = (address) => ({ address, family: 4 });
  assert.equal(publicAddress([record("93.184.216.34")]), "93.184.216.34");
  assert.throws(() => publicAddress([]));
  for (const addr of ["0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
    "172.31.255.255", "192.168.1.5", "198.19.1.5", "203.0.113.9", "224.0.0.10", "255.255.255.255",
    "192.0.2.5", "::ffff:10.0.0.1", "not-a-host"]) {
    assert.throws(() => publicAddress([record("93.184.216.34"), record(addr)]));
  }
  assert.throws(() => publicAddress([{ address: "2001:db8::1", family: 6 }]));
});
