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
  assert.ok(/sessions`\); \}[\s\S]*?\n\s*if \(id !== state\.devId\) return;/.test(script), "sessions");
});
t("device dialog action buttons are in one row: Delete, Wake, CSV, Close", () => {
  const row = html.split('id="mActions"')[1].split("</div>")[0];
  const ids = [...row.matchAll(/id="(m\w+)"/g)].map(m => m[1]);
  assert.deepStrictEqual(ids, ["mDelete", "mWake", "mCsv", "mClose"]);
  assert.ok(/\.row\{display:flex[^}]*\}/.test(html), "row is horizontal flex");
});
t("recent sessions: 24 h hint, loading + empty state", () => {
  assert.ok(html.includes("last 24 h"));
  const body = grab("openDevice");
  assert.ok(body.includes("Loading…") && body.includes("No sessions in the last 24 h"));
});
t("save and delete in device dialog report errors", () => {
  assert.ok(script.includes("Save failed: ") && script.includes("Delete failed: "));
});
t("no merge left in the UI", () => {
  assert.ok(!/merge/i.test(html.replace(/\.merge\(/g, "")), "merge mentioned");
});
// ---- v0.12: wake schedule, backup, cleanup, health, IP history ----
const W = new Function(["p2", "fdate", "parseDmy", "parseDmyHm", "DAYS", "wakeWhen", "wakeBody"].map(grab).join("\n") + "\nconst fdt = x => 'T:' + x;\nreturn {DAYS, wakeWhen, wakeBody, parseDmyHm};")();
t("device dialog buttons are aligned right", () => {
  assert.ok(/id="mActions" style="justify-content:flex-end"/.test(html));
});
t("wakeWhen describes schedules", () => {
  assert.strictEqual(W.wakeWhen({kind:"once", once_at:"X"}), "once · T:X");
  assert.strictEqual(W.wakeWhen({kind:"weekly", time:"07:30", days:[1,2,3,4,5]}), "weekly · Mon–Fri at 07:30");
  assert.strictEqual(W.wakeWhen({kind:"weekly", time:"08:00", days:[1,2,3,4,5,6,7]}), "weekly · every day at 08:00");
  assert.strictEqual(W.wakeWhen({kind:"weekly", time:"09:00", days:[6,7]}), "weekly · Sat, Sun at 09:00");
  assert.strictEqual(W.wakeWhen({kind:"weekly", time:"06:15", days:[1,3]}), "weekly · Mon, Wed at 06:15");
});
t("parseDmyHm: dd-mm-yyyy hh:mm, 24 h", () => {
  assert.strictEqual(W.parseDmyHm("30-11-2026 07:30").getTime(), new Date(2026, 10, 30, 7, 30).getTime());
  assert.strictEqual(W.parseDmyHm(" 1.2.2027 23:59 ").getTime(), new Date(2027, 1, 1, 23, 59).getTime());
  assert.strictEqual(W.parseDmyHm("01-12-2026, 7:05").getTime(), new Date(2026, 11, 1, 7, 5).getTime());
  for (const bad of ["30-11-2026", "30-11-2026 24:00", "30-11-2026 12:60", "31-02-2027 10:00", "2026-11-30 07:30", "30-11-2026 7:5", "30-11-2026 07:30 PM", ""])
    assert.strictEqual(W.parseDmyHm(bad), null, bad);
});
t("wakeBody once: future only, ISO in UTC", () => {
  const now = new Date(2026, 10, 29, 10, 0);
  const b = W.wakeBody("once", "29-11-2026 10:30", "", [], now);
  assert.strictEqual(new Date(b.once_at).getTime(), new Date(2026, 10, 29, 10, 30).getTime());
  assert.ok(b.once_at.endsWith("Z"));
  assert.throws(() => W.wakeBody("once", "29-11-2026 09:59", "", [], now), /future/);
  assert.throws(() => W.wakeBody("once", "", "", [], now), /dd-mm-yyyy hh:mm/);
  assert.throws(() => W.wakeBody("once", "2026-11-29T10:30", "", [], now), /Invalid/);
});
t("wake inputs: 24 h text fields + picker buttons", () => {
  assert.ok(/<input id="mWakeAt" placeholder="dd-mm-yyyy hh:mm"/.test(html));
  assert.ok(/<input id="mWakeTime" value="07:00" placeholder="hh:mm"/.test(html));
  assert.ok(/id="mWakeAtBtn"[\s\S]*?<input type="datetime-local" id="mWakeAtPick"/.test(html));
  assert.ok(/id="mWakeTimeBtn"[\s\S]*?<input type="time" id="mWakeTimePick"/.test(html));
  assert.ok(/mWakeAtPick"\)\.onchange[\s\S]*?pickToDmyHm/.test(script) && /mWakeTimePick"\)\.onchange/.test(script));
});
t("pickToDmyHm converts the picker value to dd-mm-yyyy hh:mm", () => {
  const P = new Function(grab("pickToDmyHm") + "\nreturn pickToDmyHm;")();
  assert.strictEqual(P("2026-11-30T07:05"), "30-11-2026 07:05");
  assert.strictEqual(P("2026-12-01T23:59:00"), "01-12-2026 23:59");
  assert.strictEqual(P(""), null); assert.strictEqual(P("garbage"), null);
});
t("wakeBody weekly validates time and days", () => {
  assert.deepStrictEqual(W.wakeBody("weekly", "", "07:05", [1, 5]), {time:"07:05", days:[1,5]});
  assert.deepStrictEqual(W.wakeBody("weekly", "", " 7:05 ", [2]), {time:"07:05", days:[2]});
  for (const bad of ["24:00", "12:60", "", "ab:cd", "7:5"]) assert.throws(() => W.wakeBody("weekly", "", bad, [1]), /hh:mm/, bad);
  assert.throws(() => W.wakeBody("weekly", "", "07:00", []), /day/);
});
t("wake schedule UI elements present", () => {
  const modal = html.split('id="modal"')[1].split("<script>")[0];
  for (const id of ["mWakeList", "mWakeKind", "mWakeAt", "mWakeTime", "mWakeDays", "mWakeAdd", "mWakeNoMac", "mIps"]) assert.ok(modal.includes(`id="${id}"`), id);
  assert.ok(/\$\("#mWakeBox"\)\.classList\.toggle\("hidden", !d\.mac\)/.test(script), "hidden without MAC");
  for (const f of ["loadWakes", "loadIps"]) assert.ok(/!== state\.devId/.test(grab(f)), f + " ignores stale responses");
});
t("log kinds include IP change and wake", () => {
  const kinds = new Function(script.match(/^const LOGKINDS = .*$/m)[0] + "\nreturn LOGKINDS;")().map(k => k[0]);
  assert.ok(kinds.includes("IP_CHANGE") && kinds.includes("WAKE"));
  assert.ok(html.includes(".k-IP_CHANGE{") && html.includes(".k-WAKE{"));
});
t("settings: cleanup field is saved, backup + health present", () => {
  assert.ok(/name="cleanup_unknown_days" type="number" min="0" max="3650"/.test(html));
  assert.ok(/cleanup_unknown_days:\+f\.cleanup_unknown_days\.value/.test(script));
  assert.ok(html.includes('href="/api/backup.zip"') && html.includes('id="restoreFile"') && html.includes('id="healthBox"'));
  assert.ok(grab("restoreFile").includes('data.app !== "devices-monitor"'));
  assert.ok(grab("loadSettings").includes("loadHealth()"));
});
t("device list: random MAC filter, delete shown, IP conflict and wake tags", () => {
  assert.ok(html.includes('id="onlyRandom"') && html.includes('id="deleteShown"'));
  const r = grab("renderDevices");
  assert.ok(r.includes("(!onlyRnd || x.random_mac)") && r.includes("x.ip_conflict") && r.includes("x.wake_scheduled"));
  assert.ok(/deleteShown"\)\.onclick[\s\S]*?confirm\(/.test(script), "delete shown asks first");
});
t("date / time text fields are wide enough for their full value (Firefox)", () => {
  for (const [id, len, ch] of [["mWakeAt", 16, 18], ["mWakeTime", 5, 6], ["mDateTxt", 10, 11]]) {
    const tag = html.match(new RegExp(`<input id="${id}"[^>]*>`))[0];
    assert.ok(tag.includes(`maxlength="${len}"`) && tag.includes(`width:${ch}ch`) && tag.includes("tabular-nums"), id);
  }
});
// ---- v0.13: log -> device, automatic backups ----
const LD = new Function(grab("logDevice") + "\nreturn logDevice;")();
const DEVS = [{id:1, mac:"AA:BB:CC:00:00:01", ip:"192.168.1.10"}, {id:2, mac:"A2:93:FB:C0:2C:AF", ip:"192.168.1.162"},
              {id:3, mac:null, ip:"192.168.1.1"}, {id:4, mac:"AA:BB:CC:00:00:04", ip:"192.168.1.50"}, {id:5, mac:"AA:BB:CC:00:00:05", ip:"192.168.1.50"}];
t("logDevice finds the device by MAC (any case)", () => {
  assert.strictEqual(LD("New device appeared: 192.168.1.162 (IP 192.168.1.162, MAC A2:93:FB:C0:2C:AF, random/private MAC)", DEVS), 2);
  assert.strictEqual(LD("Phone connected (IP 192.168.1.99, MAC aa:bb:cc:00:00:01)", DEVS), 1, "MAC wins over IP");
  assert.strictEqual(LD("Scheduled wake (30-11-2026 07:30): Wake-on-LAN sent to PC (MAC AA:BB:CC:00:00:04)", DEVS), 4);
});
t("logDevice by #id and by unique IP", () => {
  assert.strictEqual(LD("Scheduled wake (30-11-2026 07:30) of device #3 failed: Device has no known MAC address", DEVS), 3);
  assert.strictEqual(LD("Router (192.168.1.1) stopped responding to ping (3 failed attempts)", DEVS), 3);
  assert.strictEqual(LD("Router (192.168.1.1) responds to ping again (1.20 ms)", DEVS), 3);
});
t("logDevice returns null when unknown or ambiguous", () => {
  assert.strictEqual(LD("Devices Monitor started", DEVS), null);
  assert.strictEqual(LD("X (192.168.1.50) stopped responding to ping", DEVS), null, "two devices with that IP");
  assert.strictEqual(LD("Old (MAC FF:FF:FF:00:00:00) deleted device", DEVS), null);
  assert.strictEqual(LD("device #99 failed", DEVS), null);
  assert.strictEqual(LD("Cleanup: removed 3 unknown device(s) not seen for 30 days", []), null);
});
t("log table has a device link column", () => {
  const r = grab("renderLog");
  assert.ok(r.includes("openDevice(${id})") && r.includes('colspan="4"'));
  assert.ok(/<th>Message<\/th><th><\/th>/.test(html));
  assert.ok(grab("loadLog").includes('/api/devices?period=day'), "log loads all devices, not only the network filter");
});
t("settings: backup archive – frequency, directory picker, history period, list", () => {
  const card = html.split("<h2>Backup</h2>")[1].split('<div class="card">')[0];
  for (const id of ["bkFreq", "bkDir", "bkDirBtn", "bkDirDef", "bkHist", "bkNow", "autoBackups", "bkDownload", "restoreFile"]) assert.ok(card.includes(`id="${id}"`), id);
  assert.ok(!html.includes("bkKeep") && !script.includes("keep:"), "no automatic deleting");
  assert.ok(card.includes('href="/api/backup.zip"') && /accept="\.zip,\.json/.test(card));
  const opts = [...card.split('id="bkHist"')[1].split("</select>")[0].matchAll(/value="(\d+)"/g)].map(m => +m[1]);
  assert.deepStrictEqual(opts, [7, 30, 90, 365, 0]);
  const F = new Function(script.match(/^const BK_FREQS = .*$/m)[0] + "\nreturn BK_FREQS;")();
  assert.deepStrictEqual(F.map(f => f[0]), ["daily", "weekly", "monthly", "never"]);
  assert.ok(grab("loadSettings").includes("loadBackupSettings()") && grab("loadSettings").includes("loadAutoBackups()"));
  assert.ok(grab("loadAutoBackups").includes("encodeURIComponent(f.name)") && grab("loadAutoBackups").includes("data-restore"));
  for (const id of ["dirModal", "dirPath", "dirUp", "dirList", "dirNew", "dirSelect"]) assert.ok(html.includes(`id="${id}"`), id);
});
const B = new Function(["bkHint", "joinPath", "validFolder", "fsize", "isZip", "restoreSummary"].map(grab).join("\n") + "\nreturn {bkHint, joinPath, validFolder, fsize, isZip, restoreSummary};")();
t("bkHint explains the backup settings, nothing is deleted", () => {
  assert.strictEqual(B.bkHint({frequency:"never"}), "Automatic backup is off.");
  const w = B.bkHint({frequency:"weekly", dir:"/data/backups", custom_dir:null, history_days:0});
  assert.ok(w.startsWith("A backup archive with the whole history is written once a week to /data/backups (default)."), w);
  assert.ok(w.includes("never deleted automatically"));
  assert.ok(B.bkHint({frequency:"monthly", dir:"/mnt/nas", custom_dir:"/mnt/nas", history_days:90}).includes("history of the last 90 days is written once a month to /mnt/nas."));
  assert.ok(B.bkHint({frequency:"daily", dir:"/x", history_days:7}).includes("every day"));
});
t("file size, ZIP detection and restore summary", () => {
  assert.strictEqual(B.fsize(500), "500 B"); assert.strictEqual(B.fsize(2048), "2.0 kB"); assert.strictEqual(B.fsize(3 * 1048576), "3.0 MB");
  assert.ok(B.isZip(new Uint8Array([0x50, 0x4b, 3, 4, 0]))); assert.ok(!B.isZip(new Uint8Array([0x7b, 0x22]))); assert.ok(!B.isZip(new Uint8Array([])));
  const r = {devices_new:1, devices_updated:2, networks:1, settings:5, wake_schedules:0, skipped:[]};
  assert.strictEqual(B.restoreSummary(r), "Restored: 1 new + 2 updated device(s), 1 network(s), 5 setting(s), 0 wake schedule(s)");
  const t2 = B.restoreSummary({...r, skipped:["x"], history:{presence:10, ping_results:3, ip_history:2, scans:7, events:4, users:1}});
  assert.ok(t2.includes("history: 10 session(s), 3 ping result(s), 2 IP change(s), 7 scan(s), 4 log line(s), 1 user(s)") && t2.endsWith("– skipped: x"));
});
t("restoring a ZIP sends it raw as application/zip", () => {
  const f = grab("restoreFile");
  assert.ok(f.includes('"Content-Type":"application/zip"') && f.includes("body:bytes") && f.includes("isZip(bytes)"));
});
t("directory picker path helpers", () => {
  assert.strictEqual(B.joinPath("/data", "backups"), "/data/backups");
  assert.strictEqual(B.joinPath("/", "data"), "/data");
  assert.ok(B.validFolder("backups 2026") && B.validFolder("nás"));
  for (const bad of ["", "a/b", "a\\b", ".", "..", "x".repeat(101)]) assert.ok(!B.validFolder(bad), bad);
});
// ---- v0.14: review fixes ----
t("openDevice ignores a stale device list response", () => {
  assert.ok(/const r = await api\(`\/api\/devices\?period=\$\{state\.devPeriod\}`\);\s*if \(id !== state\.devId\) return;/.test(grab("openDevice")));
});
t("saveFlags reverts the checkbox when saving fails", () => {
  const f = grab("saveFlags"); assert.ok(f.includes("catch(err)") && f.includes("e.target.checked = !e.target.checked"));
});
t("no silent failures: sessions, scan, approve, delete network", () => {
  assert.ok(/try \{ ss = await api/.test(grab("openDevice")));
  assert.ok(grab("delNet").includes("catch(e)"));
  assert.ok(/scanBtn"\)\.onclick = async \(\) => \{\s*try/.test(script));
  assert.ok(/approveShown"\)\.onclick[\s\S]*?catch\(e\) \{ alert\("Approve failed/.test(script));
});
t("no emoji in the UI (they need a colour-emoji font)", () => {
  assert.ok(!/[\u{1F300}-\u{1FAFF}\u{23F0}-\u{23FA}]/u.test(html), "emoji found");
});
console.log(`\n${n} UI tests passed`);
