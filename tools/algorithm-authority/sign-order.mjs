import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { signOrder } from './order.mjs';

const { values } = parseArgs({
  options: {
    node: { type: 'string' },
    key: { type: 'string' },
    action: { type: 'string' },
    algorithm: { type: 'string' },
    reason: { type: 'string' },
    submit: { type: 'boolean', default: false },
  },
});
for (const name of ['node', 'key', 'action', 'algorithm', 'reason']) {
  if (!values[name]) throw new Error(`--${name} is required`);
}
if (!['quarantine', 'lift'].includes(values.action)) throw new Error(`--action must be quarantine or lift, got ${values.action}`);

const api = `${values.node.replace(/\/$/, '')}/api/v1/crypto`;
const status = await (await fetch(`${api}/algorithms`)).json();
if (status.status !== 'Success') throw new Error(`GET ${api}/algorithms failed: ${JSON.stringify(status)}`);
const { chain_id: chainId, next_sequence: sequence } = status.data;

const secretKey = Uint8Array.from(Buffer.from(readFileSync(values.key, 'utf8').trim(), 'hex'));
const order = signOrder(chainId, {
  action: values.action,
  algorithm: values.algorithm,
  sequence,
  issued_at: Math.floor(Date.now() / 1000),
  reason: values.reason,
}, secretKey);
secretKey.fill(0);

const summary = { chain_id: chainId, sequence, action: order.action, algorithm: order.algorithm, reason: order.reason };
if (!values.submit) {
  console.log(JSON.stringify({ dry_run: true, ...summary }));
  process.exit(0);
}
const response = await fetch(`${api}/algorithm-quarantine`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(order),
});
console.log(JSON.stringify({ http_status: response.status, ...summary, response: await response.json() }));
