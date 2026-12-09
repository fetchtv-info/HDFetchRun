const $ = (id) => document.getElementById(id);

const LIMIT = 1000;      // lines kept in the pane
let buf = [];            // accumulated events, oldest first
let lastSeq = 0;         // highest seq received

async function act(mode) {
  if (mode === "stop") {
    await fetch("/stop");
    buf = [];
    lastSeq = 0;
  } else {
    await fetch("/start?mode=" + mode);
  }
  await tick();
}

document.querySelectorAll("button[data-mode]").forEach((b) =>
  b.addEventListener("click", () => act(b.dataset.mode)));

const ORDER = ["listening", "armed", "running", "done"];

function paintSteps(state) {
  const rank = { idle: 0, listening: 1, "cache-reset": 1, armed: 2, running: 3,
                 done: 4, failed: 3 }[state] || 0;
  const map = { listen: "listening", arm: "armed", box: "running", install: "done" };
  document.querySelectorAll("li[data-step]").forEach((li) => {
    const i = ORDER.indexOf(map[li.dataset.step]) + 1;
    li.classList.toggle("done", rank > i);
    li.classList.toggle("on", rank === i);
  });
}

const PILL = { idle: "ok", listening: "ok", armed: "ok", running: "ok",
               "cache-reset": "warn", done: "ok", failed: "bad",
               refused: "bad", analysed: "warn" };

/* Filled means "this is running", not "do this next": nothing is filled until
   you press something, and an action stays filled once it is active. */
const ACTIVE = {
  idle: [],
  listening: ["listen"],
  armed: ["listen", "install"],
  "cache-reset": ["listen", "install"],
  running: ["listen", "install"],
  done: ["listen", "install"],
  failed: ["listen", "install"],
};

let haveBundle = false;   // set from /status: without one there is nothing to install

function paintButtons(state) {
  const active = ACTIVE[state] || [];
  document.querySelectorAll("button[data-mode]").forEach((b) => {
    const on = active.indexOf(b.dataset.mode) >= 0;
    b.className = on ? "primary" : "ghost";
    b.setAttribute("aria-pressed", on ? "true" : "false");
    // Arming needs a bundle; listening does not.
    b.disabled = !haveBundle && b.dataset.mode === "install";
    b.title = b.disabled ? "choose an hdfr bundle first" : "";
  });
}

function line(e) {
  const t = (e.t || "").slice(11, 19);
  switch (e.kind) {
    case "dns":
      return t + "  dns        " + e.target + (e.matched ? "   <- answered" : "");
    case "http":
      return t + "  " + ((e.route || "-").padEnd(9)) + "  " + e.target.slice(0, 92);
    case "send":
      return t + "  sent       " + (e.route || "") + " " + (e.bytes || 0) + "b";
    case "tls_cert":
      return t + "  cert       " + (e.name || "") + " (self-signed, generated on demand)";
    case "start":
      return t + "  listening  dns " + (e.dns || "-")
           + (e.tls ? "  tls " + e.tls : "") + (e.http ? "  http " + e.http : "");
    case "stop":
      return t + "  stopped";
    default:
      return t + "  " + e.kind;
  }
}

function render() {
  const log = $("log");
  const atBottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 8;
  log.textContent = buf.map(line).join("\n");
  if (atBottom) log.scrollTop = log.scrollHeight;
}

async function tick() {
  let s;
  try { s = await (await fetch("/status?after=" + lastSeq)).json(); } catch (e) { return; }
  $("banner").textContent = s.banner;
  $("v-host").textContent = s.host;
  $("v-host2").textContent = s.host;

  const badge = $("badge");
  const shown = { done: "installed" }[s.state] || s.state;
  badge.textContent = s.box_reached_us && s.state === "running"
    ? "running · box talking to us" : shown;
  badge.className = "pill " + (PILL[s.state] || "ok");

  const LABEL = { boot: "booted", downloaded: "downloaded", md5_ok: "bundle verified",
                  untarred: "unpacked", payload_verified: "payload verified",
                  files: "files installed", hook: "boot hook", harden: "hardened",
                  dns: "DNS restored", done: "installed", rebooting: "rebooting" };
  $("v-stages").textContent = s.stages.length
    ? s.stages.map((x) => LABEL[x] || x).join(" → ") : "—";
  $("v-note").textContent = s.note || "—";
  $("v-up").textContent = (s.core && s.core.upstream)
    ? s.core.upstream : "none — unmatched names return SERVFAIL";

  const b = s.bundle || { loaded: false };
  haveBundle = !!b.loaded;
  $("v-bundle").textContent = b.loaded
    ? "hdfr " + b.version + " · " + (b.size / 1048576).toFixed(2) + " MB · " + b.md5.slice(0, 12)
      + (b.gate ? "" : " · no vendor gate")
    : (b.error || "none loaded");
  const title = $("bundle-title"), sub = $("bundle-sub"), dz = $("dropzone");
  if (b.loaded) {
    title.textContent = "hdfr " + b.version + (b.built ? " — built " + b.built.replace("T", " ").slice(0, 16) + " UTC" : "");
    sub.textContent = b.name + " · " + (b.size / 1048576).toFixed(2) + " MB · md5 " + b.md5
      + (b.gate ? " · vendor gate: " + b.gate_files + " files" : " · no vendor gate")
      + (b.abi_header ? " · ABI reference included" : "");
    dz.classList.add("ok");
  } else {
    title.textContent = "No bundle loaded";
    sub.textContent = b.error ? "Rejected: " + b.error
      : "Drop an hdfr bundle here (hdfr-bundle.tar.gz), or choose a file. The installer ships without one.";
    dz.classList.remove("ok");
  }

  const fp = $("v-fp");
  if (s.abi) {
    fp.textContent = (s.abi.ok === true ? "match — " : s.abi.ok === false ? "DIFFERENT — " : "")
      + s.abi.summary.split("\n")[0]
      + (s.abi_header ? "  (header: " + s.abi_header.split("\\").pop() + ")" : "");
  } else {
    fp.textContent = "—";
  }
  paintSteps(s.state);
  paintButtons(s.state);

  if (s.events.length) {
    buf = buf.concat(s.events);
    if (buf.length > LIMIT) buf = buf.slice(-LIMIT);
    render();
  }
  if (s.seq) lastSeq = s.seq;
}

/* --- bundle upload ---------------------------------------------------- */
async function uploadBundle(file) {
  if (!file) return;
  const dz = $("dropzone");
  $("bundle-title").textContent = "Reading " + file.name + "…";
  $("bundle-sub").textContent = (file.size / 1048576).toFixed(2) + " MB";
  try {
    const r = await fetch("/bundle", { method: "POST", body: file,
      headers: { "Content-Type": "application/octet-stream" } });
    const j = await r.json();
    if (!j.ok) throw new Error(j.error || "rejected");
    flash("bundle loaded: hdfr " + j.version);
  } catch (e) {
    flash("bundle rejected: " + e.message);
    $("bundle-title").textContent = "No bundle loaded";
  } finally {
    $("bundlefile").value = "";
    tick();
  }
}

$("bundlefile").addEventListener("change", (e) => uploadBundle(e.target.files[0]));
const dz = $("dropzone");
["dragenter", "dragover"].forEach((k) => dz.addEventListener(k, (e) => {
  e.preventDefault(); dz.classList.add("over");
}));
["dragleave", "drop"].forEach((k) => dz.addEventListener(k, (e) => {
  e.preventDefault(); dz.classList.remove("over");
}));
dz.addEventListener("drop", (e) => {
  const f = e.dataTransfer.files && e.dataTransfer.files[0];
  uploadBundle(f);
});

/* --- clipboard -------------------------------------------------------- */
function flash(msg) {
  const el = $("copied");
  el.textContent = msg;
  el.classList.add("on");
  clearTimeout(flash.t);
  flash.t = setTimeout(() => el.classList.remove("on"), 1600);
}

async function put(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (e) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  }
}

$("copy").addEventListener("click", async () => {
  flash((await put($("log").textContent)) ? "copied" : "copy failed");
});

$("logb").addEventListener("click", async () => {
  try {
    const r = await (await fetch("/openlog")).json();
    flash(r.ok ? "opened " + r.path : "could not open the folder");
  } catch (e) {
    flash("could not open the folder");
  }
});

$("diagb").addEventListener("click", async () => {
  try {
    const text = await (await fetch("/diag")).text();
    flash((await put(text)) ? "diagnostics copied" : "copy failed");
  } catch (e) {
    flash("diagnostics failed");
  }
});

$("quitb").addEventListener("click", async () => {
  if (!confirm("Stop the installer and close?")) return;
  try { await fetch("/quit"); } catch (e) { /* window is already going */ }
  try { window.close(); } catch (e) { /* not script-opened */ }
  document.body.innerHTML = "<p style=\"padding:40px;font:16px sans-serif\">" +
    "The installer has stopped. You can close this tab.</p>";
});

tick();
setInterval(tick, 1200);
