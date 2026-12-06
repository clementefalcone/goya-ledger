import { slh_dsa_shake_128f } from '@noble/post-quantum/slh-dsa.js';
import { writeFileSync } from 'node:fs';
import { orderMessage, signOrder } from './order.mjs';

const keys = slh_dsa_shake_128f.keygen(new Uint8Array(48).fill(7));
const chainId = 'c'.repeat(64);
const order = { action: 'quarantine', algorithm: 'MlDsa65', sequence: 3, issued_at: 1800000000, reason: 'lattice attack published' };
const signed = signOrder(chainId, order, keys.secretKey);
writeFileSync(process.argv[2], JSON.stringify({
  authority_public_key: Buffer.from(keys.publicKey).toString('hex'),
  chain_id: chainId,
  message: orderMessage(chainId, order),
  order: signed,
}, null, 1) + '\n');
