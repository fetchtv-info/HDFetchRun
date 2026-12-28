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

/* --- operation: DNS mode or DHCP mode --------------------------------- */
async function setOperation(mode, mac, any) {
  const q = new URLSearchParams({ mode });
  if (mac !== undefined && mac !== null) q.set("mac", mac);
  if (any !== undefined && any !== null) q.set("any", any ? "1" : "0");
  try {
    const j = await (await fetch("/operation?" + q)).json();
    if (!j.ok && j.error) flash(j.error);
  } catch (e) { /* the poll resyncs the radios */ }
  await tick();
}

document.querySelectorAll("input[name=opmode]").forEach((r) =>
  r.addEventListener("change", () => setOperation(r.value)));

const macInput = $("mac");
let macTimer = null;
macInput.addEventListener("input", () => {
  // One request per character would spray the event log; 250 ms keeps the help
  // text up to date without that.
  clearTimeout(macTimer);
  const v = macInput.value;
  macTimer = setTimeout(() => setOperation("dhcp", v), 250);
});
macInput.addEventListener("change", () => setOperation("dhcp", macInput.value));

const anyBox = $("any-mac");
anyBox.addEventListener("change", () => setOperation(opMode, undefined, anyBox.checked));

$("forget").addEventListener("click", async () => {
  try { await fetch("/forget"); } catch (e) { /* resync */ }
  await tick();
});

const ORDER = ["listening", "armed", "running", "done"];

function paintSteps(state) {
  const rank = { idle: 0, listening: 1, "cache-reset": 1,
                 "dhcp-test": 1, "dhcp-won": 2, "dhcp-lost": 2, "dhcp-timeout": 2,
                 armed: 2, running: 3, done: 4, failed: 3 }[state] || 0;
  const map = { listen: "listening", arm: "armed", box: "running", install: "done" };
  document.querySelectorAll("li[data-step]").forEach((li) => {
    const i = ORDER.indexOf(map[li.dataset.step]) + 1;
    // The last step has no later rank to be "past", so it counts as done when
    // reached - otherwise a finished install never ticked its own step.
    const last = i === ORDER.length;
    li.classList.toggle("done", rank > i || (last && rank >= i));
    li.classList.toggle("on", rank === i && !last);
  });
}

const PILL = { idle: "ok", listening: "ok", armed: "ok", running: "ok",
               "cache-reset": "warn", done: "ok", failed: "bad",
               refused: "bad", analysed: "warn",
               "dhcp-test": "warn", "dhcp-won": "ok", "dhcp-lost": "bad",
               "dhcp-timeout": "bad" };

/* The DHCP race is a trial: losing it is a result, not a fault, but the message
   has to read as one because the operator's next move depends on it. */
const SHOWN = { done: "installed", "dhcp-test": "offering DHCP",
                "dhcp-won": "DHCP lease won", "dhcp-lost": "DHCP race lost",
                "dhcp-timeout": "no response" };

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
  "dhcp-test": ["dhcp_test"],
  "dhcp-won": ["dhcp_test", "install"],
  "dhcp-lost": [],
  "dhcp-timeout": [],
};

let haveBundle = false;   // set from /status: without one there is nothing to install
let opMode = "dhcp";      // "dns" | "dhcp", from /status
let opReady = true;       // DHCP mode with a target to arm for
let opAny = true;         // "Any Fetch MAC Address"

function paintButtons(state) {
  const active = ACTIVE[state] || [];
  document.querySelectorAll("button[data-mode]").forEach((b) => {
    const on = active.indexOf(b.dataset.mode) >= 0;
    b.className = on ? "primary" : "ghost";
    b.setAttribute("aria-pressed", on ? "true" : "false");
    // Arming needs a bundle; listening does not. The DHCP test additionally
    // needs a MAC, and so does arming while DHCP mode is selected.
    let why = "";
    if (!haveBundle && b.dataset.mode === "install") why = "choose an hdfr bundle first";
    else if (!opReady && b.dataset.mode === "install")
      why = opAny ? "select a discovered box, or enter its MAC, first"
                  : "enter the Fetch box MAC address";
    b.disabled = !!why;
    b.title = why;
  });
}

function paintOperation(s) {
  const op = s.operation || { mode: "dns", mac: "", error: "", any: true,
                              target: "", ready: true };
  opMode = op.mode;
  opReady = op.ready !== false;
  opAny = op.any !== false;
  document.querySelectorAll("input[name=opmode]").forEach((r) => {
    r.checked = r.value === opMode;
  });
  $("op-host").textContent = s.host;
  const dhcp = opMode === "dhcp";
  $("anyrow").hidden = !dhcp;
  $("macrow").hidden = !dhcp;
  $("boxlist").hidden = !dhcp;
  $("any-mac").checked = opAny;
  const test = $("btn-test");
  test.textContent = dhcp ? "Discover Fetch Box" : "Start listening";
  test.dataset.mode = dhcp ? "dhcp_test" : "listen";
  const mac = $("mac");
  if (document.activeElement !== mac) {
    // Never fight the operator for the cursor: only fill from the server when
    // they are not in the field.
    const want = op.mac || op.raw || "";
    if (mac.value && !want) mac.value = "";
    else if (want && mac.value !== want) mac.value = want;
  }
  const help = $("mac-help");
  if (op.error) { help.textContent = op.error; help.className = "help bad"; }
  else if (op.mac) { help.textContent = "target: " + op.mac; help.className = "help ok"; }
  else if (opAny) {
    help.textContent = "not needed while 'Any Fetch MAC Address' is ticked - or pick a discovered box below";
    help.className = "help";
  } else { help.textContent = "Printed on the bottom of the case."; help.className = "help"; }
  document.querySelector('li[data-step="listen"] span').textContent = dhcp
    ? "Listen for any Fetch box, or offer a lease to the address above, and see who answers."
    : "Start the DNS server and watch what the box asks for. Nothing is intercepted yet.";
  paintBoxes(s);
}

function paintBoxes(s) {
  const wrap = $("boxes");
  const list = s.boxes || [];
  const op = s.operation || {};
  wrap.textContent = "";
  $("box-count").textContent = list.length
    ? "(" + list.length + (op.target ? " - target: " + op.target : " - none selected") + ")"
    : "(none yet)";
  if (!list.length) {
    const hint = document.createElement("span");
    hint.className = "help";
    hint.textContent = "No boxes yet. Press Discover Fetch Box, then power-cycle the box.";
    wrap.appendChild(hint);
    return;
  }
  list.forEach((b) => {
    const btn = document.createElement("button");
    btn.className = "boxbtn" + (b.selected ? " primary" : "");
    btn.textContent = b.label || b.mac;
    if (!b.seen) btn.title = "stored from an earlier run - not seen this run";
    btn.addEventListener("click", async () => {
      try {
        const j = await (await fetch("/select?mac=" + encodeURIComponent(b.mac))).json();
        if (!j.ok) flash(j.error || "could not select that box");
      } catch (e) { /* the poll resyncs */ }
      await tick();
    });
    wrap.appendChild(btn);
  });
  // FetchTV MACs seen only by ARP: a static address speaks no DHCP, so there is
  // nothing to offer it - shown so the operator knows the box is there.
  ((s.dhcp && s.dhcp.candidates) || []).forEach((c) => {
    const chip = document.createElement("span");
    chip.className = "boxchip";
    chip.textContent = c.mac + "  " + c.ip;
    chip.title = "seen by ARP only - probably a static address, no DHCP to answer";
    wrap.appendChild(chip);
  });
}

function paintDhcp(d) {
  const el = $("v-dhcp");
  if (!d) { el.textContent = "—"; return; }
  // "offer" before the box has said anything is the address we will hand out,
  // not one we have sent, and reading it as "already offered" is confusing.
  const verb = (d.state === "released" || d.state === "idle") ? "next offer " : "offer ";
  const bits = [d.state, verb + d.offer_ip + "/" + d.mask,
                "gateway " + (d.gateway || "none") + " · dns " + d.server_ip];
  if (d.seconds_left) bits.push(d.seconds_left + "s left");
  bits.push("sent " + d.sent, "heard " + d.seen);
  if (d.reply_ms !== null && d.reply_ms !== undefined) bits.push("reply " + d.reply_ms + "ms");
  if (d.lost_to) bits.push("lost to " + d.lost_to + " x" + (d.losses || 1));
  el.textContent = bits.join(" · ");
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
    case "dhcp_start":
      return t + "  dhcp       armed for " + e.mac + "  offer " + (e.offer || "auto")
           + "  mask " + (e.mask || "?") + " (" + (e.source || "?") + ")"
           + "  gateway " + (e.gateway || "none") + "  dns " + e.server;
    case "dhcp_release":
      return t + "  dhcp       spoofed RELEASE for " + e.mac + " to "
           + (e.server || "?") + ":" + (e.port || 67);
    case "dhcp_offer":
      return t + "  dhcp       offered " + e.offer + " to " + e.client
           + (e.ms !== undefined && e.ms !== null ? "  in " + e.ms + "ms" : "")
           + (e.asked && e.asked !== e.offer ? "  (it asked for " + e.asked + ")" : "")
           + (e.preack ? "  (+ speculative ACK)" : "");
    case "dhcp_ignored_requested":
      return t + "  dhcp       " + (e.note || ("ignored request for " + e.requested));
    case "dhcp_mask_ignored":
      return t + "  dhcp       " + (e.note || "mask clamped") + " (" + e.given + ")";
    case "dhcp_handler_error":
      return t + "  dhcp       internal: " + (e.error || "");
    case "dhcp_client_id":
      return t + "  dhcp       " + (e.note || ("client id " + e.client_id));
    case "dhcp_identity":
      return t + "  dhcp       " + (e.note || ("same box on another interface"));
    case "dhcp_arp_npcap":
      return t + "  dhcp       " + (e.note || "Npcap ARP capture");
    case "dhcp_candidate":
      return t + "  dhcp       " + (e.note || ("Candidate Fetch box " + e.mac + " " + e.ip));
    case "dhcp_found":
      return t + "  dhcp       found " + (e.label || e.mac)
           + (e.client_id ? "  (client id " + e.client_id + ")" : "");
    case "dhcp_ack_other":
      return t + "  dhcp       " + (e.note || ("another box took " + e.lease));
    case "dhcp_other_lost":
      return t + "  dhcp       " + (e.note || ("another box went to " + e.server));
    case "dhcp_recovered":
      return t + "  dhcp       " + (e.note || "DNS after a loss - recovered");
    case "select":
      return t + "  select     " + (e.label || e.mac);
    case "forget":
      return t + "  forget     cleared " + e.boxes + " box(es)";
    case "dhcp_offer_pick":
      return t + "  dhcp       offer address " + e.offer + " (probed " + e.probed
           + ", busy " + ((e.busy || []).length + (e.arp || []).length) + ")"
           + (e.note ? "  " + e.note : "");
    case "dhcp_offer_outside":
      return t + "  dhcp       " + (e.note || ("offer " + e.given + " off-subnet"));
    case "dhcp_ack":
      return t + "  dhcp       ACK " + e.lease + " to " + e.client
           + "  (server id " + (e.server_id || "none") + ")";
    case "dhcp_inform":
      return t + "  dhcp       INFORM from " + e.client + " - answering with our DNS";
    case "dhcp_nak":
      return t + "  dhcp       the router NAKed the box - expect a DISCOVER";
    case "dhcp_nak_sent":
      return t + "  dhcp       NAKed " + e.requested + " (wrong subnet) so it starts over";
    case "dhcp_dns_other":
      return t + "  dhcp       " + (e.note || ("DNS from " + e.client + " (another host)"));
    case "dhcp_dns_seen":
      return t + "  dhcp       DNS from " + e.client + " - the box is using us";
    case "dhcp_lost":
      return t + "  dhcp       *** " + (e.note || "DHCP race lost")
           + (e.ms !== undefined && e.ms !== null ? "  [" + e.ms + "ms]" : "")
           + " ***  still armed";
    case "dhcp_nak_retry":
      return t + "  dhcp       " + (e.note || "NAKed the winner") + " (try "
           + e.tries + ")";
    case "dhcp_other":
      return t + "  dhcp       ignored " + (e.type || "?")
           + (e.mtype !== undefined ? " (type " + e.mtype + ")" : "")
           + " from another client " + e.mac
           + (e.opts && e.opts.length ? "  opts[" + e.opts.join(",") + "]" : "  no options");
    case "dhcp_failed":
      return t + "  dhcp       unavailable: " + (e.error || "");
    case "dhcp_no_gateway":
      return t + "  dhcp       no default route: offers carry no router option";
    case "firewall":
      return t + "  firewall   " + (e.rule || "") + " rc=" + e.rc;
    case "operation":
      return t + "  operation  " + e.mode + " mode" + (e.mac ? "  mac " + e.mac : "")
           + (e.error ? "  (" + e.error + ")" : "");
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
  const shown = SHOWN[s.state] || s.state;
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
  const opv = s.operation || {};
  $("v-op").textContent = opv.mode === "dhcp"
    ? "DHCP mode · " + (opv.any ? "any Fetch box" : "a specific MAC")
      + " · " + (opv.target ? "target " + opv.target : "no target yet")
      + " · " + ((s.boxes || []).length) + " box(es) known"
    : "DNS mode · set the box's DNS to " + s.host;
  const upstream = s.upstream || (s.core && s.core.upstream);
  $("v-up").textContent = upstream
    ? upstream : "none — unmatched names return SERVFAIL";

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
  paintOperation(s);
  paintDhcp(s.dhcp);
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
