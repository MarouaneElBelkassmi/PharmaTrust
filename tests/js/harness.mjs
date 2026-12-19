// Test harness: runs the REAL frontend crypto module (frontend/trust.js) on Node's WebCrypto.
// Reads one JSON command on stdin, writes one JSON result on stdout.
import * as trust from "../../frontend/trust.js";

const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const cmd = JSON.parse(Buffer.concat(chunks).toString());

const ops = {
  canonical: async () => trust.canonicalJson(cmd.value),
  sha256: async () => trust.sha256Hex(cmd.text),
  session_proof: async () => {
    const key = await trust.importPrivateKey(cmd.key_pem);
    return trust.buildProof(key, cmd.serial, cmd.challenge,
      await trust.sessionRequestHash(cmd.challenge.challenge_id), cmd.now_ms);
  },
  skewed_session_proof: async () => {
    const key = await trust.importPrivateKey(cmd.key_pem);
    const offset = cmd.correct ? trust.clockOffsetMs(cmd.challenge, cmd.local_now_ms) : 0;
    return trust.buildProof(key, cmd.serial, cmd.challenge,
      await trust.sessionRequestHash(cmd.challenge.challenge_id), cmd.local_now_ms + offset);
  },
  encrypted_session_proof: async () => {
    const key = await trust.importKeyFile(cmd.key_file, cmd.passphrase);
    return trust.buildProof(key, cmd.serial, cmd.challenge,
      await trust.sessionRequestHash(cmd.challenge.challenge_id), cmd.now_ms);
  },
  decrypt_key: async () => {
    try {
      await trust.importKeyFile(cmd.key_file, cmd.passphrase);
      return { ok: true };
    } catch (error) {
      return { error: error.message };
    }
  },
  verify_listed: async () => trust.listedRequestIsAuthentic(cmd.item),
  proposal_hash: async () => trust.proposalRequestHash(cmd.formula_id, cmd.body),
  approval_hash: async () => trust.approvalRequestHash(cmd.change_request_id, cmd.proposal_hash),
  proof: async () => {
    const key = await trust.importPrivateKey(cmd.key_pem);
    return trust.buildProof(key, cmd.serial, cmd.challenge, cmd.request_hash, cmd.now_ms);
  },
  sample: async () => {
    const key = await trust.importPrivateKey(cmd.key_pem);
    return trust.buildSample(key, cmd.modality, cmd.image_b64, cmd.challenge_id, cmd.extra || []);
  },
};
process.stdout.write(JSON.stringify(await ops[cmd.op]()));
