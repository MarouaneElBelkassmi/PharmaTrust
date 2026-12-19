// PharmaTrust demo UI. Judged on function, not design. All crypto is in trust.js.
import {
  approvalRequestHash, buildProof, buildSample, clockOffsetMs, importKeyFile,
  listedRequestIsAuthentic, proposalRequestHash, sessionRequestHash,
} from "./trust.js";
import { FRENCH } from "./i18n.js";

const API = "/api/v1";
const $ = (id) => document.getElementById(id);
const state = { token: null, key: null, serial: null, formula: null, challenge: null, shots: {}, reviewed: null };

// ---- language (improvements 4.5): English source texts, French dictionary --------------------------
let lang = "en";
const t = (text) => (lang === "fr" ? FRENCH[text] ?? text : text);
const ORIGINAL = new WeakMap();  // text node -> its English text
function translatePage() {
  document.documentElement.lang = lang;
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const parent = node.parentElement;
    if (!parent || parent.closest("pre, code, td, select, #log") || parent.id === "lang-toggle") continue;
    if (!ORIGINAL.has(node)) {
      if (!(node.data.trim() in FRENCH)) continue;
      ORIGINAL.set(node, node.data);
    }
    const english = ORIGINAL.get(node);
    node.data = english.replace(english.trim(), t(english.trim()));
  }
  document.title = t("PharmaTrust (demo)");
  $("lang-toggle").textContent = lang === "fr" ? "English" : "Français";
}
$("lang-toggle").addEventListener("click", () => {
  lang = lang === "fr" ? "en" : "fr";
  translatePage();
});
if (sessionStorage.getItem("lang") === "fr") {  // kept across "Sign out"
  lang = "fr";
  translatePage();
}

// ---- busy state (improvements 4.5): one request at a time per button, errors shown -----------------
async function runBusy(button, handler) {
  if (button.disabled) return;
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  $("busy").textContent = t("Working…");
  let message = "";
  try {
    await handler();
  } catch (error) {
    message = error.userMessage ?? `${t("Error")}: ${error.message}`;
  } finally {
    button.disabled = false;
    button.removeAttribute("aria-busy");
    $("busy").textContent = message;
  }
}
const on = (id, handler) => $(id).addEventListener("click", () => runBusy($(id), handler));
const confirmed = (question) => window.confirm(t(question));

function log(message) {
  $("log").textContent = `${new Date().toLocaleTimeString()}  ${message}\n` + $("log").textContent;
}

const TIMEOUT_MS = 20_000;
async function api(method, path, body, token = state.token) {
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), TIMEOUT_MS);
  let response;
  try {
    response = await fetch(API + path, {
      method,
      headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: abort.signal,
    });
  } catch (error) {
    log(`${method} ${path} -> no answer`);
    const timedOut = error.name === "AbortError";
    throw Object.assign(new Error(error.message), {
      userMessage: t(timedOut ? "No answer from the server after 20 seconds: try again." : "Network error: check the connection and try again."),
    });
  } finally {
    clearTimeout(timer);
  }
  const text = await response.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* binary or empty body */ }
  log(`${method} ${path} -> ${response.status}`);
  return { status: response.status, json, text };
}

// A one-time challenge, with the offset between this workstation's clock and the server's.
async function getChallenge(purpose) {
  const challenge = (await api("POST", "/auth/challenge", { purpose }, null)).json;
  challenge.offsetMs = clockOffsetMs(challenge);
  return challenge;
}
// The proof is timestamped with the SERVER clock: a wrong local clock is not a refusal.
const proofFor = (key, serial, challenge, requestHash) =>
  buildProof(key, serial, challenge, requestHash, Date.now() + challenge.offsetMs);

const show = (id, result) => {
  $(id).textContent = JSON.stringify(result.json ?? result.text, null, 2);
  $(id).dataset.status = result.status >= 400 ? "error" : "ok";  // colours the result panel's edge
};
const setWho = (text, state) => { $("who").textContent = text; $("who").dataset.state = state; };

const readText = (input) => input.files[0].text();
const fileB64 = (file) => new Promise((resolve, reject) => {
  const reader = new FileReader();
  reader.onload = () => resolve(String(reader.result).split(",")[1]);
  reader.onerror = reject;
  reader.readAsDataURL(file);
});
const readB64 = (input) => fileB64(input.files[0]);
// A19: one head-turn frame per prompt, in the order of the challenge's sequence.
const readAllB64 = (input) => Promise.all([...input.files].map(fileB64));
const sequenceText = (challenge) => (challenge.liveness_sequence || [challenge.liveness_instruction]).join(", then ");
// The direction is the NOSE's movement in the picture (checked by the server on the image).
const TURN_HINT = "turn_left: your nose moves toward the LEFT of the picture (you turn your head to your own right). turn_right: the opposite.";

// ---- navigation ------------------------------------------------------------------------------
// Before sign-in only the login screen exists; after it, only the tabs of the user's roles are shown
// (the server still checks every role: hiding a tab is convenience, not access control).
function openScreen(name) {
  document.querySelectorAll("main > section").forEach((s) => { s.hidden = s.id !== `screen-${name}`; });
  document.querySelectorAll("nav button").forEach((b) => b.setAttribute("aria-current", b.dataset.screen === name ? "page" : "false"));
  stopCamera(false);  // leaving a screen releases the camera (4.6)
}
document.querySelectorAll("nav button").forEach((button) => {
  button.addEventListener("click", () => openScreen(button.dataset.screen));
});
function enterApp(roles) {
  const visible = [];
  document.querySelectorAll("nav button").forEach((button) => {
    const allowed = button.dataset.roles.split(" ");
    button.hidden = !(allowed.includes("*") || roles.some((role) => allowed.includes(role)));
    if (!button.hidden) visible.push(button.dataset.screen);
  });
  $("tabs").hidden = false;
  $("logout").hidden = false;
  // open the screen of the user's role first; "My events" (every role) only if there is no other
  openScreen(visible.find((screen) => screen !== "events") ?? visible[0]);
}
// Signing out reloads the page: the decrypted key, the session token and every capture are dropped
// from memory. Only the language choice is kept, for this tab.
$("logout").addEventListener("click", () => {
  sessionStorage.setItem("lang", lang);
  window.location.reload();
});

// ---- login ------------------------------------------------------------------------------------
on("login-go", async () => {
  const passphrase = $("login-passphrase").value;
  $("login-passphrase").value = "";
  try {
    state.key = await importKeyFile(await readText($("login-key")), passphrase);
  } catch (error) {
    setWho(`${t("Sign-in refused")}: ${error.message}`, "error");
    return;
  }
  state.serial = $("login-serial").value.trim();
  const challenge = await getChallenge("session");
  const proof = await proofFor(state.key, state.serial, challenge, await sessionRequestHash(challenge.challenge_id));
  const result = await api("POST", "/auth/session", { proof }, null);
  if (result.status === 200) {
    state.token = result.json.session_token;
    setWho(`${t("Signed in, roles")}: ${result.json.roles.join(", ")}`, "in");
    enterApp(result.json.roles);
  } else {
    setWho(t("Sign-in refused"), "error");
  }
});

// ---- webcam (optional) and file capture ---------------------------------------------------------
// improvements 4.6: explicit messages, the stream is released, frames live only in this page's memory
// and are dropped after each submission. Files remain possible whatever happens to the camera.
function stopCamera(announce = true) {
  const stream = $("cam").srcObject;
  if (stream) stream.getTracks().forEach((track) => track.stop());
  $("cam").srcObject = null;
  if (announce || stream) $("cam-status").textContent = t("Camera off (released).");
}
function forgetCaptures() {
  state.shots = {};
  stopCamera(false);
}
on("cam-on", async () => {
  if (!window.isSecureContext || !navigator.mediaDevices?.getUserMedia) {
    $("cam-status").textContent = t("Camera unavailable: the page must be served over HTTPS (or localhost). Use image files.");
    return;
  }
  try {
    // A camera just released (or used by another application) can refuse for a moment.
    for (let attempt = 1; ; attempt += 1) {
      try {
        $("cam").srcObject = await navigator.mediaDevices.getUserMedia({ video: true });
        break;
      } catch (error) {
        if (error.name !== "NotReadableError" || attempt === 3) throw error;
        await new Promise((resolve) => setTimeout(resolve, 500));
      }
    }
    $("cam-status").textContent = t("Camera on (images stay in this page's memory, never saved).");
  } catch (error) {
    const messages = {
      NotAllowedError: "Camera permission refused: allow it in the browser, or use image files.",
      SecurityError: "Camera permission refused: allow it in the browser, or use image files.",
      NotFoundError: "No camera found: use image files.",
      OverconstrainedError: "No camera found: use image files.",
      NotReadableError: "Camera busy (another application?): close it and try again, or use image files.",
    };
    log(`camera: ${error.name}`);
    $("cam-status").textContent = t(messages[error.name] ?? "Camera error: use image files.");
  }
});
$("cam-off").addEventListener("click", () => stopCamera());
function snapshot() {
  const video = $("cam"), canvas = $("cam-canvas");
  if (!video.srcObject) throw new Error(t("Turn the camera on first."));
  canvas.width = video.videoWidth; canvas.height = video.videoHeight;
  canvas.getContext("2d").drawImage(video, 0, 0);
  return canvas.toDataURL("image/png").split(",")[1];
}
on("cap-face", async () => {
  state.shots.face = snapshot();
  log("face captured");
  $("cam-status").textContent = t("Front face captured.");
});
on("cap-moved", async () => {
  state.shots.moved = [...(state.shots.moved || []), snapshot()];
  log(`turn frame ${state.shots.moved.length} captured`);
  $("cam-status").textContent = `${t("Turn frame captured")}: ${state.shots.moved.length}`;
});

async function collect(faceId, movedId, fingerId) {
  const face = $(faceId).files.length ? await readB64($(faceId)) : state.shots.face;
  const moved = $(movedId).files.length ? await readAllB64($(movedId)) : (state.shots.moved || []);
  const finger = await readB64($(fingerId));
  return { face, moved, finger };
}

async function biometricSamples(images, challenge) {
  const extra = images.moved;
  return [
    await buildSample(state.key, "face", images.face, challenge.challenge_id, extra),
    await buildSample(state.key, "fingerprint", images.finger, challenge.challenge_id),
  ];
}

// ---- formula and N2 / N3 change ---------------------------------------------------------------------
on("formula-load", async () => {
  const result = await api("GET", `/formulas/${$("formula-id").value}`);
  if (result.status !== 200) return show("change-result", result);
  state.formula = result.json;
  $("formula-table").innerHTML = `<tr><th>${t("Parameter")}</th><th>${t("Value")}</th><th>${t("Unit")}</th><th>${t("Critical")}</th></tr>` +
    result.json.parameters.map((p) => `<tr><td>${p.name}</td><td></td><td>${p.unit}</td><td>${p.critical}</td></tr>`).join("");
  [...$("formula-table").rows].slice(1).forEach((row, i) => { row.cells[1].textContent = result.json.parameters[i].value; });
  $("change-parameter").replaceChildren(...result.json.parameters.map((p) => new Option(p.name, p.name)));
});

const currentParameter = () => state.formula.parameters.find((p) => p.name === $("change-parameter").value);

on("change-start", async () => {
  const purpose = currentParameter().critical ? "N3" : "N2";
  state.challenge = await getChallenge(purpose);
  state.challenge.purpose = purpose;
  state.shots.moved = [];
  $("change-capture").hidden = false;
  $("change-instruction").textContent = purpose === "N3"
    ? `${t("Level N3: capture your face, then turn your head")}: ${sequenceText(state.challenge)} (${t("one frame per turn, in this order. Add the fingerprint image.")}) ${t(TURN_HINT)}`
    : t("Level N2: certificate and PIN only.");
});

on("change-submit", async () => {
  const param = currentParameter();
  const body = {
    base_version: state.formula.active_version, parameter: param.name, new_value: $("change-value").value,
    unit: param.unit, reason: $("change-reason").value, change_reference: $("change-reference").value,
  };
  const requestHash = await proposalRequestHash(state.formula.formula_id, body);
  body.proof = await proofFor(state.key, state.serial, state.challenge, requestHash);
  if (state.challenge.purpose === "N3") {
    body.samples = await biometricSamples(await collect("file-face", "file-moved", "file-finger"), state.challenge);
  } else {
    body.pin = $("change-pin").value;
  }
  const result = await api("POST", `/formulas/${state.formula.formula_id}/change-requests`, body);
  forgetCaptures();
  show("change-result", result);
  if (result.status === 201) log(`proposed: ${result.json.change_request_id} (approvers see it in their pending list)`);
});

// ---- N4 approval and the alternative method ---------------------------------------------------------------
// The approver must see what they approve: every hashed field is shown, the hash is recomputed
// HERE, and only a request whose hash matches can be selected for signing.
on("approve-list", async () => {
  const result = await api("GET", "/change-requests?status=pending_approval");
  if (result.status !== 200) return show("approve-result", result);
  const table = $("approve-table");
  table.replaceChildren();
  const head = table.insertRow();
  for (const title of ["Formula", "Parameter", "Current", "New", "Unit", "Reason", "Reference", "Hash", ""]) {
    head.insertCell().textContent = title && t(title);
  }
  for (const item of result.json.items) {
    const ok = await listedRequestIsAuthentic(item);
    const row = table.insertRow();
    for (const value of [item.formula_id, item.parameter, item.current_value, item.new_value, item.unit,
      item.reason, item.change_reference, t(ok ? "verified" : "MISMATCH: do not sign")]) {
      row.insertCell().textContent = value ?? "";
    }
    const pick = document.createElement("button");
    pick.textContent = t("Review");
    pick.disabled = !ok;
    pick.addEventListener("click", () => {
      state.reviewed = item;
      $("approve-id").value = item.change_request_id;
      $("approve-hash").value = item.request_hash;
    });
    row.insertCell().append(pick);
  }
});

// Refuse to sign anything that was not loaded from the list and verified above.
function reviewedRequest() {
  const item = state.reviewed;
  if (!item || item.change_request_id !== $("approve-id").value.trim()) {
    throw new Error(t("load the pending list and review the change before signing"));
  }
  return item;
}

on("approve-start", async () => {
  state.challenge = await getChallenge("N4");
  $("approve-capture").hidden = false;
  state.shots.moved = [];
  $("approve-instruction").textContent = `${t("Turn your head")}: ${sequenceText(state.challenge)} (${t("one frame per turn, in this order")}) ${t(TURN_HINT)}`;
});

on("approve-submit", async () => {
  let reviewed;
  try {
    reviewed = reviewedRequest();
  } catch (error) {
    $("approve-result").textContent = error.message;
    return;
  }
  if (!confirmed("Sign and approve this change? Your signature commits you.")) {
    $("approve-result").textContent = t("Signature cancelled: nothing was signed.");
    return;
  }
  const { change_request_id: id, request_hash: proposalHash } = reviewed;
  const proof = await proofFor(state.key, state.serial, state.challenge, await approvalRequestHash(id, proposalHash));
  const samples = await biometricSamples(await collect("approve-face", "approve-moved", "approve-finger"), state.challenge);
  const result = await api("POST", `/change-requests/${id}/approve`, { proof, samples });
  forgetCaptures();
  show("approve-result", result);
});

on("fb-submit", async () => {
  const { change_request_id: id, request_hash: proposalHash } = reviewedRequest();
  if (!confirmed("Approve WITHOUT biometrics? This is an exception, reviewed by quality assurance.")) {
    $("approve-result").textContent = t("Signature cancelled: nothing was signed.");
    return;
  }
  const hash = await approvalRequestHash(id, proposalHash);
  const other = await importKeyFile(await readText($("fb-key")), $("fb-passphrase").value);
  $("fb-passphrase").value = "";
  const mine = await getChallenge("N4");
  const theirs = await getChallenge("N4");
  show("approve-result", await api("POST", `/change-requests/${id}/fallback-cosign`, {
    signer_proof: await proofFor(state.key, state.serial, mine, hash), signer_pin: $("fb-pin").value,
    cosigner_proof: await proofFor(other, $("fb-serial").value.trim(), theirs, hash),
    cosigner_pin: $("fb-cpin").value, reason: $("fb-reason").value,
  }));
});

// ---- exceptions (improvements 4.2): the locked approver asks, an independent sec_admin decides ----
on("fb-ask", async () => {
  let reviewed;
  try {
    reviewed = reviewedRequest();
  } catch (error) {
    $("approve-result").textContent = error.message;
    return;
  }
  show("approve-result", await api("POST", `/change-requests/${reviewed.change_request_id}/fallback-requests`,
    { reason: $("fb-ask-reason").value }));
});

on("exc-load", async () => {
  const result = await api("GET", "/fallback-requests");
  if (result.status !== 200) return show("exc-result", result);
  const table = $("exc-table");
  table.replaceChildren();
  const head = table.insertRow();
  for (const title of ["Change", "Parameter", "New value", "Approver (pseudonymous)", "Biometrics", "Their reason", ""]) {
    head.insertCell().textContent = title && t(title);
  }
  for (const item of result.json.items) {
    const row = table.insertRow();
    for (const value of [item.change_request_id, item.parameter, `${item.new_value} ${item.unit}`, item.subject_id,
      t(item.requester_locked ? "locked" : "NOT locked: no reason to grant"), item.reason]) {
      row.insertCell().textContent = value;
    }
    const grant = document.createElement("button");
    grant.textContent = t("Authorise");
    grant.disabled = !item.requester_locked;
    grant.addEventListener("click", () => runBusy(grant, async () => {
      if (!window.confirm(`${t("Authorise ONE approval without biometrics for change")} ${item.change_request_id}?`)) return;
      show("exc-result", await api("POST", `/change-requests/${item.change_request_id}/fallback-authorisations`,
        { subject_id: item.subject_id, reason: $("exc-reason").value }));
    }));
    row.insertCell().append(grant);
  }
});

// ---- enrolment ---------------------------------------------------------------------------------------------------
on("en-create", async () => {
  const result = await api("POST", "/subjects", {
    employee_number: $("en-number").value, display_name: $("en-name").value, function: $("en-function").value,
    roles: [$("en-role").value], authorisation_end: $("en-end").value, initial_pin: $("en-pin").value,
  });
  show("en-result", result);
  if (result.status === 201) $("en-subject").value = result.json.subject_id;
});

on("en-capture", async () => {
  const id = $("en-subject").value.trim();
  const base = { challenge_id: "enrolment", captured_at: new Date().toISOString(), workstation_signature: "enrolment" };
  const face = await api("POST", `/subjects/${id}/references/face`, { modality: "face", image_b64: await readB64($("en-face")), ...base });
  const finger = await api("POST", `/subjects/${id}/references/fingerprint`, { modality: "fingerprint", image_b64: await readB64($("en-finger")), ...base });
  // show() reads {status, json}: one panel for both answers, in error if either was refused
  show("en-result", { status: Math.max(face.status, finger.status), json: { face: face.json, fingerprint: finger.json } });
});

async function validate(approve) {
  const body = { approve, reason: $("en-reason").value };
  if (approve) body.csr_pem = $("en-csr").value;
  show("en-result", await api("POST", `/subjects/${$("en-subject").value.trim()}/validate`, body));
}
on("en-approve", async () => {
  if (confirmed("Validate this enrolment and issue the certificate?")) await validate(true);
});
on("en-refuse", () => validate(false));

// ---- events and audit ---------------------------------------------------------------------------------------------
on("events-load", async () => show("events-result", await api("GET", "/me/events?limit=50")));
on("audit-load", async () => show("audit-result", await api("GET", "/audit/events?limit=100")));
on("audit-verify", async () => show("audit-result", await api("GET", "/audit/verify")));
