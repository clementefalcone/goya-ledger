import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha3_512 } from '@noble/hashes/sha3.js';
import { bytesToHex, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { writeFileSync } from 'node:fs';

const PORTS = (process.env.GOYA_PORTS ?? '18080,18082,18083,18084').split(',').map(Number);
const NODES = PORTS.map((p) => `http://127.0.0.1:${p}/api/v1`);
const EVENTS = new URL('./consensus-events.jsonl', import.meta.url).pathname;
const events = [];

function emit(attack, target, expected, actual, pass, detail) {
  events.push({ ts: new Date().toISOString(), attack, target, expected, actual, pass, detail: String(detail).slice(0, 200) });
  const tag = pass ? 'PASS' : 'FAIL';
  console.log(`  [${tag}] ${attack} :: ${target} :: ${detail}`.slice(0, 160));
}

function newAccount() {
  const seed = randomBytes(32);
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  return { publicKey, secretKey, did: `did:goya:${bytesToHex(sha3_512(publicKey))}` };
}

function registerBody(acct) {
  const now = Math.floor(Date.now() / 1000);
  return {
    did: acct.did,
    public_key: bytesToHex(acct.publicKey),
    signature_algorithm: 'MlDsa65',
    created_at: now,
    updated_at: now,
    status: 'active',
    signature: bytesToHex(ml_dsa65.sign(utf8ToBytes(`identity:register:${acct.did}`), acct.secretKey)),
  };
}

async function post(base, path, body) {
  try {
    const r = await fetch(`${base}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    return { status: r.status };
  } catch (e) {
    return { status: 0, err: String(e) };
  }
}

async function getIdentity(base, did) {
  try {
    const r = await fetch(`${base}/store/identities/${did}`);
    const j = await r.json().catch(() => ({}));
    return { status: r.status, pubkey: j?.data?.public_key };
  } catch (e) {
    return { status: 0 };
  }
}

async function heights() {
  return Promise.all(NODES.map(async (b) => {
    try {
      const r = await fetch(`${b}/health`);
      const j = await r.json();
      return j?.data?.blockchain?.height ?? -1;
    } catch { return -1; }
  }));
}

async function waitReplicated(did, nodes = NODES, timeoutMs = 40000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const statuses = await Promise.all(nodes.map((b) => getIdentity(b, did)));
    if (statuses.every((s) => s.status === 200)) return statuses;
    await new Promise((r) => setTimeout(r, 1500));
  }
  return null;
}

function portOf(base) { return base.match(/:(\d+)/)[1]; }

async function attackReadConsistency() {
  const acct = newAccount();
  const res = await post(NODES[0], '/store/identities', registerBody(acct));
  if (res.status !== 201) { emit('read_consistency', 'all', '201 then replicate', res.status, false, `register on node-1 got ${res.status}`); return acct; }
  const replicated = await waitReplicated(acct.did);
  if (!replicated) { emit('read_consistency', 'all', 'all 200', 'timeout', false, 'identity never replicated to all 4'); return acct; }
  const pubkeys = new Set(replicated.map((s) => s.pubkey));
  const pass = pubkeys.size === 1 && replicated.every((s) => s.status === 200);
  emit('read_consistency', 'all', 'identical record on 4 nodes', `${pubkeys.size} distinct pubkey(s)`, pass, pass ? 'leader and followers agree' : 'DIVERGENCE');
  return acct;
}

async function attackCrossNodeReplay(committedAcct) {
  const body = registerBody(committedAcct);
  for (let i = 1; i < NODES.length; i++) {
    const res = await post(NODES[i], '/store/identities', body);
    const pass = res.status === 409;
    emit('cross_node_replay', `node@${portOf(NODES[i])}`, '409 duplicate', res.status, pass, pass ? 'rejected as already committed' : 'ACCEPTED A REPLAY');
  }
}

async function attackConcurrentDoubleRegister() {
  const acct = newAccount();
  const body = registerBody(acct);
  const results = await Promise.all(NODES.map((b) => post(b, '/store/identities', body)));
  const accepted = results.filter((r) => r.status === 201).length;
  const rejected = results.filter((r) => r.status === 409).length;
  const replicated = await waitReplicated(acct.did);
  const converged = replicated && new Set(replicated.map((s) => s.pubkey)).size === 1;
  const pass = converged === true;
  emit('concurrent_double_register', 'all', 'single converged record', `${accepted}x201 ${rejected}x409 converged=${converged}`, pass, pass ? 'no fork; one record cluster-wide' : 'FORK OR DIVERGENCE');
}

async function attackLivenessUnderFault(killPort) {
  const { execSync } = await import('node:child_process');
  try { execSync(`lsof -ti tcp:${killPort} -sTCP:LISTEN | xargs kill`, { stdio: 'ignore', shell: '/bin/bash' }); } catch {}
  await new Promise((r) => setTimeout(r, 2000));
  const survivors = NODES.filter((b) => portOf(b) !== String(killPort));
  const acct = newAccount();
  const res = await post(survivors[0], '/store/identities', registerBody(acct));
  if (res.status !== 201) { emit('liveness_under_fault', `-node@${killPort}`, '201 with 3/4', res.status, false, `survivor register got ${res.status}`); return; }
  const replicated = await waitReplicated(acct.did, survivors, 50000);
  const pass = !!replicated;
  emit('liveness_under_fault', `-node@${killPort}`, '3/4 commit + replicate', pass ? 'replicated' : 'timeout', pass, pass ? 'quorum of 3 kept liveness' : 'cluster stalled without 4th node');
}

async function main() {
  console.log(`=== GOYA ARENA — consensus (cross-node) attacks on 4-node mesh ===`);
  console.log(`heights before: ${(await heights()).join(',')}`);
  const committed = await attackReadConsistency();
  await attackCrossNodeReplay(committed);
  await attackConcurrentDoubleRegister();
  await attackLivenessUnderFault(PORTS[PORTS.length - 1]);
  console.log(`heights after:  ${(await heights()).join(',')}`);

  writeFileSync(EVENTS, events.map((e) => JSON.stringify(e)).join('\n') + '\n');
  const total = events.length;
  const passed = events.filter((e) => e.pass).length;
  console.log(`\n=== ${passed}/${total} as expected ===`);
  const breaches = events.filter((e) => !e.pass);
  console.log(`BREACHES: ${breaches.length}`);
  breaches.forEach((e) => console.log(`  ! ${e.attack} ${e.target} :: ${e.detail}`));
  console.log(`events -> ${EVENTS}`);
}

await main();
