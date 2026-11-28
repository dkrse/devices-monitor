// Unit tests for pure helpers of static/index.html. Run: node tests/ui.test.js
const fs = require("fs"), path = require("path"), assert = require("assert");
const html = fs.readFileSync(path.join(__dirname, "../static/index.html"), "utf8");
const script = html.split("<script>")[1].split("</script>")[0];
// pull out single top-level definitions by name
function grab(name) {
  const re = new RegExp(`^((?:async )?function ${name}\\b[\\s\\S]*?^}|const ${name} = .*)$`, "m");
  const m = script.match(re); if (!m) throw new Error("not found: " + name); return m[1];
}
const src = ["p2", "fdate", "isoDay", "isoToDmy", "parseDmy", "paginate", "dur"].map(grab).join("\n");
const ctx = new Function("ui", src + "\nreturn {fdate, isoDay, isoToDmy, parseDmy, paginate, dur};");
let ui = {};
const H = ctx(ui);
H.paginate10 = (l, p, e, cb) => H.paginate(l, p, e, cb, 10);
let n = 0; const t = (name, f) => { f(); n++; console.log("ok -", name); };

t("fdate is dd-mm-yyyy", () => assert.strictEqual(H.fdate(new Date(2026, 0, 5)), "05-01-2026"));
t("isoToDmy", () => assert.strictEqual(H.isoToDmy("2026-11-28"), "28-11-2026"));
t("parseDmy valid", () => { const d = H.parseDmy(" 1.2.2026 "); assert.strictEqual(H.isoDay(d), "2026-02-01"); });
t("parseDmy separators", () => { assert.ok(H.parseDmy("28-11-2026")); assert.ok(H.parseDmy("28/11/2026")); });
t("parseDmy rejects invalid", () => {
  for (const s of ["31-02-2026", "00-01-2026", "1-13-2026", "2026-11-28", "28-11-26", "", "abc"]) assert.strictEqual(H.parseDmy(s), null, s);
});
t("parseDmy leap day", () => { assert.ok(H.parseDmy("29-02-2028")); assert.strictEqual(H.parseDmy("29-02-2027"), null); });
t("accent presets match the backend list", () => {
  const js = Object.keys(new Function(script.match(/^const ACCENTS = (\{[\s\S]*?\});$/m)[0] + "\nreturn ACCENTS;")());
  const rs = fs.readFileSync(path.join(__dirname, "../src/main.rs"), "utf8").match(/pub const ACCENTS: &\[&str\] = &\[(.*?)\];/)[1].match(/"(\w+)"/g).map(x => x.slice(1, -1));
  assert.deepStrictEqual(js, rs);
  const def = script.match(/const UI_DEFAULT = \{.*accent:"(\w+)"/)[1]; assert.ok(js.includes(def));
});
t("settings tab has no save buttons (auto-save)", () => {
  const sec = html.split('data-page="settings"')[1].split("</section>")[0];
  assert.ok(!/<button class="b"[^>]*>Save/.test(sec) && !/>Save</.test(sec));
});
t("dur", () => { assert.strictEqual(H.dur(59), "59 s"); assert.strictEqual(H.dur(3660), "1 h 1 min"); assert.strictEqual(H.dur(90000), "1 d 1 h"); });

const el = () => ({ innerHTML: "", onclick: null });
const list = Array.from({ length: 95 }, (_, i) => i);
t("paginate first page", () => { const e = el(), r = H.paginate10(list, 1, e, () => {}); assert.deepStrictEqual(r.items, list.slice(0, 10)); assert.strictEqual(r.page, 1); assert.ok(e.innerHTML.includes("1–10 of 95")); });
t("paginate last page is partial", () => { const r = H.paginate10(list, 10, el(), () => {}); assert.deepStrictEqual(r.items, [90, 91, 92, 93, 94]); });
t("paginate clamps page", () => { assert.strictEqual(H.paginate10(list, 99, el(), () => {}).page, 10); assert.strictEqual(H.paginate10(list, -3, el(), () => {}).page, 1); });
t("paginate shrinking list (filter) clamps", () => { assert.deepStrictEqual(H.paginate10(list.slice(0, 12), 7, el(), () => {}).items, [10, 11]); });
t("paginate small list has no buttons", () => { const e = el(); H.paginate10([1, 2], 1, e, () => {}); assert.ok(!e.innerHTML.includes("<button")); assert.ok(e.innerHTML.includes("2 row(s)")); });
t("paginate empty list", () => { const e = el(), r = H.paginate10([], 1, e, () => {}); assert.deepStrictEqual(r.items, []); assert.strictEqual(e.innerHTML, ""); });
t("paginate buttons and ellipsis", () => {
  const e = el(); H.paginate10(list, 5, e, () => {});
  for (const p of [1, 3, 4, 5, 6, 7, 10]) assert.ok(e.innerHTML.includes(`data-p="${p}">${p}<`), "page " + p);
  assert.ok(!e.innerHTML.includes(`>2<`)); assert.ok(e.innerHTML.includes("…"));
});
t("paginate click calls back with page", () => {
  const e = el(); let got; H.paginate10(list, 1, e, p => got = p);
  e.onclick({ target: { closest: () => ({ dataset: { p: "4" } }) } }); assert.strictEqual(got, 4);
});
t("paginate respects page size", () => { assert.strictEqual(H.paginate(list, 2, el(), () => {}, 50).items.length, 45); assert.strictEqual(H.paginate(list, 1, el(), () => {}, 95).items.length, 95); });
t("paginate bad page size falls back", () => { assert.strictEqual(H.paginate(list, 1, el(), () => {}, undefined).items.length, 50); assert.strictEqual(H.paginate(list, 1, el(), () => {}, 0).items.length, 50); });
t("devices and log use their own page size", () => {
  assert.ok(/renderDevices\(\); \}, ui\.devices_page_size\)/.test(script));
  assert.ok(/renderLog\(\); \}, ui\.log_page_size\)/.test(script));
  for (const n of ["devices_page_size", "log_page_size"]) assert.ok(html.includes(`name="${n}"`), n);
});
t("device dialog has CSV download and statistics", () => {
  const modal = html.split('id="modal"')[1].split("<script>")[0];
  assert.ok(modal.includes('id="mCsv"') && modal.includes("Download CSV"));
  assert.ok(modal.includes('id="mStats"') && modal.includes('id="cDevHour"') && modal.includes('id="cDevDow"'));
  assert.ok(script.includes('$("#mCsv").href = `/api/devices/${id}/export.csv`'));
  assert.ok(script.includes("/stats`)"));
});
t("device dialog ignores responses for a device that is no longer open", () => {
  for (const f of ["loadDevStats", "loadTimeline", "loadPing", "loadDevHist"]) {
    const body = grab(f); assert.ok(/!== state\.devId/.test(body), f);
  }
  assert.ok(/sessions`\);\n\s*if \(id !== state\.devId\) return;/.test(script), "sessions");
});
console.log(`\n${n} UI tests passed`);
