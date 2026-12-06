import { slh_dsa_shake_128f } from '@noble/post-quantum/slh-dsa.js';

export const ALGORITHMS = {
  Ed25519: 'Ed25519',
  MlDsa65: 'ML-DSA-65',
  EcdsaP256: 'ES256',
  Rsa: 'RSA',
};

export function orderMessage(chainId, order) {
  const algorithm = ALGORITHMS[order.algorithm];
  if (!algorithm) throw new Error(`algorithm ${order.algorithm} is not one of ${Object.keys(ALGORITHMS).join(', ')}`);
  return `algorithm-quarantine:${chainId}:${order.sequence}:${order.action}:${algorithm}:${order.issued_at}:${order.reason}`;
}

export function signOrder(chainId, order, secretKey) {
  const message = new TextEncoder().encode(orderMessage(chainId, order));
  const signature = slh_dsa_shake_128f.sign(message, secretKey);
  return { ...order, authority_signature: Buffer.from(signature).toString('hex') };
}
