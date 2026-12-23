// Tests against a running Ekant server. Set EKANT_URL and EKANT_API_KEY;
// skipped otherwise.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Ekant, EkantError } from "../dist/index.js";

const live = Boolean(process.env.EKANT_URL && process.env.EKANT_API_KEY);

test("run, files, fork and errors", { skip: !live && "set EKANT_URL and EKANT_API_KEY" }, async () => {
  const ek = new Ekant();
  assert.equal((await ek.health()).status, "ok");
  const sb = await ek.create({ ttl_secs: 120 });
  try {
    const r = await sb.run("echo hi; exit 2");
    assert.equal(r.exit_code, 2);
    assert.equal(r.stdout, "hi\n");
    assert.equal((await sb.run(["sh", "-c", "echo $A"], { env: { A: "x" } })).stdout, "x\n");
    await sb.write("/tmp/f.txt", "hello");
    assert.equal(await sb.readText("/tmp/f.txt"), "hello");
    const forks = await sb.fork(2);
    assert.equal(forks.length, 2);
    for (const f of forks) {
      assert.equal(await f.readText("/tmp/f.txt"), "hello");
      await f.delete();
    }
    assert.deepEqual(await sb.networkLog(), []);
  } finally {
    await sb.delete();
  }
  await assert.rejects(ek.get(sb.id), (e) => e instanceof EkantError && e.status === 404);
  await assert.rejects(ek.create({ cpus: 999 }), (e) => e instanceof EkantError && e.status === 400);
});
