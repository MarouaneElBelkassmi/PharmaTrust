// PharmaTrust demo UI. Judged on function, not design. All crypto is in trust.js.
import {
  approvalRequestHash, buildProof, buildSample, importPrivateKey, proposalRequestHash,
  sessionRequestHash,
} from "./trust.js";

const API = "/api/v1";
const $ = (id) => document.getElementById(id);
const state = { token: null, key: null, serial: null, formula: null, challenge: null, shots: {} };

function log(message) {
  $("log").textContent = `${new Date().toLocaleTimeString()}  ${message}\n` + $("log").textContent;
}

async function api(method, path, body, token = state.token) {
  const response = await fetch(API + path, {
    method,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* binary or empty body */ }
  log(`${method} ${path} -> ${response.status}`);
  return { status: response.status, json, text };
}

const show = (id, result) => { $(id).textContent = JSON.stringify(result.json ?? result.text, null, 2); };

const readText = (input) => input.files[0].text();
const readB64 = (input) => new Promise((resolve, reject) => {
  const reader = new FileReader();
  reader.onload = () => resolve(String(reader.result).split(",")[1]);
  reader.onerror = reject;
  reader.readAsDataURL(input.files[0]);
});

// ---- navigation ------------------------------------------------------------------------------
document.querySelectorAll("nav button").forEach((button) => {
  button.addEventListener("click", () => {
    document.querySelectorAll("section").forEach((s) => { s.hidden = s.id !== `screen-${button.dataset.screen}`; });
  });
});

// ---- login ------------------------------------------------------------------------------------
$("login-go").addEventListener("click", async () => {
  state.key = await importPrivateKey(await readText($("login-key")));
  state.serial = $("login-serial").value.trim();
  const challenge = (await api("POST", "/auth/challenge", { purpose: "session" }, null)).json;
  const proof = await buildProof(state.key, state.serial, challenge, await sessionRequestHash(challenge.challenge_id));
  const result = await api("POST", "/auth/session", { proof }, null);
  if (result.status === 200) {
    state.token = result.json.session_token;
    $("who").textContent = `Signed in, roles: ${result.json.roles.join(", ")}`;
  } else {
    $("who").textContent = "Sign-in refused";
  }
});

// ---- webcam (optional) and file capture ---------------------------------------------------------
$("cam-on").addEventListener("click", async () => {
  $("cam").srcObject = await navigator.mediaDevices.getUserMedia({ video: true });
});
function snapshot() {
  const video = $("cam"), canvas = $("cam-canvas");
  canvas.width = video.videoWidth; canvas.height = video.videoHeight;
  canvas.getContext("2d").drawImage(video, 0, 0);
  return canvas.toDataURL("image/png").split(",")[1];
}
$("cap-face").addEventListener("click", () => { state.shots.face = snapshot(); log("face captured"); });
$("cap-moved").addEventListener("click", () => { state.shots.moved = snapshot(); log("turn frame captured"); });

async function collect(faceId, movedId, fingerId) {
  const face = $(faceId).files.length ? await readB64($(faceId)) : state.shots.face;
  const moved = $(movedId).files.length ? await readB64($(movedId)) : state.shots.moved;
  const finger = await readB64($(fingerId));
  return { face, moved, finger };
}

async function biometricSamples(images, challenge) {
  const extra = images.moved ? [images.moved] : [];
  return [
    await buildSample(state.key, "face", images.face, challenge.challenge_id, extra),
    await buildSample(state.key, "fingerprint", images.finger, challenge.challenge_id),
  ];
}

// ---- formula and N2 / N3 change ---------------------------------------------------------------------
$("formula-load").addEventListener("click", async () => {
  const result = await api("GET", `/formulas/${$("formula-id").value}`);
  if (result.status !== 200) return show("change-result", result);
  state.formula = result.json;
  $("formula-table").innerHTML = "<tr><th>Parameter</th><th>Value</th><th>Unit</th><th>Critical</th></tr>" +
    result.json.parameters.map((p) => `<tr><td>${p.name}</td><td></td><td>${p.unit}</td><td>${p.critical}</td></tr>`).join("");
  [...$("formula-table").rows].slice(1).forEach((row, i) => { row.cells[1].textContent = result.json.parameters[i].value; });
  $("change-parameter").replaceChildren(...result.json.parameters.map((p) => new Option(p.name, p.name)));
});

const currentParameter = () => state.formula.parameters.find((p) => p.name === $("change-parameter").value);

$("change-start").addEventListener("click", async () => {
  const purpose = currentParameter().critical ? "N3" : "N2";
  state.challenge = (await api("POST", "/auth/challenge", { purpose }, null)).json;
  state.challenge.purpose = purpose;
  $("change-capture").hidden = false;
  $("change-instruction").textContent = purpose === "N3"
    ? `Level N3: capture your face, then turn your head: ${state.challenge.liveness_instruction}. Add the fingerprint image.`
    : "Level N2: certificate and PIN only.";
});

$("change-submit").addEventListener("click", async () => {
  const param = currentParameter();
  const body = {
    base_version: state.formula.active_version, parameter: param.name, new_value: $("change-value").value,
    unit: param.unit, reason: $("change-reason").value, change_reference: $("change-reference").value,
  };
  const requestHash = await proposalRequestHash(state.formula.formula_id, body);
  body.proof = await buildProof(state.key, state.serial, state.challenge, requestHash);
  if (state.challenge.purpose === "N3") {
    body.samples = await biometricSamples(await collect("file-face", "file-moved", "file-finger"), state.challenge);
  } else {
    body.pin = $("change-pin").value;
  }
  const result = await api("POST", `/formulas/${state.formula.formula_id}/change-requests`, body);
  show("change-result", result);
  if (result.status === 201) log(`share with the approver: ${result.json.change_request_id} / ${result.json.request_hash}`);
});

// ---- N4 approval and the alternative method ---------------------------------------------------------------
$("approve-start").addEventListener("click", async () => {
  state.challenge = (await api("POST", "/auth/challenge", { purpose: "N4" }, null)).json;
  $("approve-capture").hidden = false;
  $("approve-instruction").textContent = `Turn your head: ${state.challenge.liveness_instruction}`;
});

$("approve-submit").addEventListener("click", async () => {
  const id = $("approve-id").value.trim();
  const proof = await buildProof(state.key, state.serial, state.challenge, await approvalRequestHash(id, $("approve-hash").value.trim()));
  const samples = await biometricSamples(await collect("approve-face", "approve-moved", "approve-finger"), state.challenge);
  show("approve-result", await api("POST", `/change-requests/${id}/approve`, { proof, samples }));
});

$("fb-submit").addEventListener("click", async () => {
  const id = $("approve-id").value.trim();
  const hash = await approvalRequestHash(id, $("approve-hash").value.trim());
  const other = await importPrivateKey(await readText($("fb-key")));
  const mine = (await api("POST", "/auth/challenge", { purpose: "N4" }, null)).json;
  const theirs = (await api("POST", "/auth/challenge", { purpose: "N4" }, null)).json;
  show("approve-result", await api("POST", `/change-requests/${id}/fallback-cosign`, {
    signer_proof: await buildProof(state.key, state.serial, mine, hash), signer_pin: $("fb-pin").value,
    cosigner_proof: await buildProof(other, $("fb-serial").value.trim(), theirs, hash),
    cosigner_pin: $("fb-cpin").value, reason: $("fb-reason").value,
  }));
});

// ---- enrolment ---------------------------------------------------------------------------------------------------
$("en-create").addEventListener("click", async () => {
  const result = await api("POST", "/subjects", {
    employee_number: $("en-number").value, display_name: $("en-name").value, function: $("en-function").value,
    roles: [$("en-role").value], authorisation_end: $("en-end").value, initial_pin: $("en-pin").value,
  });
  show("en-result", result);
  if (result.status === 201) $("en-subject").value = result.json.subject_id;
});

$("en-capture").addEventListener("click", async () => {
  const id = $("en-subject").value.trim();
  const base = { challenge_id: "enrolment", captured_at: new Date().toISOString(), workstation_signature: "enrolment" };
  const face = await api("POST", `/subjects/${id}/references/face`, { modality: "face", image_b64: await readB64($("en-face")), ...base });
  const finger = await api("POST", `/subjects/${id}/references/fingerprint`, { modality: "fingerprint", image_b64: await readB64($("en-finger")), ...base });
  show("en-result", { face: face.json, fingerprint: finger.json });
});

async function validate(approve) {
  const body = { approve, reason: $("en-reason").value };
  if (approve) body.csr_pem = $("en-csr").value;
  show("en-result", await api("POST", `/subjects/${$("en-subject").value.trim()}/validate`, body));
}
$("en-approve").addEventListener("click", () => validate(true));
$("en-refuse").addEventListener("click", () => validate(false));

// ---- events and audit ---------------------------------------------------------------------------------------------
$("events-load").addEventListener("click", async () => show("events-result", await api("GET", "/me/events?limit=50")));
$("audit-load").addEventListener("click", async () => show("audit-result", await api("GET", "/audit/events?limit=100")));
$("audit-verify").addEventListener("click", async () => show("audit-result", await api("GET", "/audit/verify")));
