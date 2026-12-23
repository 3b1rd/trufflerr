// Run with node --test tests/clock.cjs
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const html = fs.readFileSync(__dirname + "/../internal/app/webui/index.html", "utf8");
const script = html.split("<script>")[1].split("</script>")[0];
new vm.Script(script);

test("clock follows device offset, rolls over and stops when hidden", () => {
  let elapsed = 0, active = true, delay;
  const nodes = { "page-clock": { classList: { contains: () => active } } };
  const ctx = {
    performance: { now: () => elapsed },
    byId: id => nodes[id] ??= {},
    setTimeout: (_, ms) => { delay = ms; },
    clearTimeout: () => { delay = undefined; }
  };
  vm.runInNewContext(script.slice(script.indexOf("const clockDate"), script.indexOf("function showPage")), ctx);
  ctx.syncClock("2026-12-31T23:59:59.500000001+05:30");
  assert.equal(nodes["clock-time"].textContent, "23:59:59");
  assert.equal(delay, 500);
  elapsed = 500;
  ctx.drawClock();
  assert.equal(nodes["clock-time"].textContent, "00:00:00");
  assert.match(nodes["clock-date"].textContent, /1 January 2027/);
  elapsed = 16000;
  ctx.drawClock();
  assert.equal(nodes["clock-time"].textContent, "--:--:--");
  ctx.syncClock("2027-01-01T04:05:06Z");
  assert.equal(nodes["clock-time"].textContent, "04:05:06");
  active = false;
  ctx.drawClock();
  assert.equal(delay, undefined);
});

test("clock is first and active on login", () => {
  const nav = html.split('<nav class="nav"')[1].split('</nav>')[0];
  assert.equal(nav.match(/data-page="([^"]+)"/)[1], "clock");
  assert.match(html, /class="page active" id="page-clock"/);
  assert.match(script, /showPage\("clock"\)/);
});
