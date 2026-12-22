import { list, issueSignedToken, presignUrl } from '@vercel/blob';
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

const sha = v => createHash('sha256').update(String(v)).digest();
const same = (a, b) => timingSafeEqual(sha(a), sha(b));
const sign = (secret, exp) => exp + '.' + createHmac('sha256', secret).update('oubd-sync:' + exp).digest('hex');

// Names the files may have in storage (first match wins by newest upload)
const NAMES = { stock: ['stock'], sales: ['sales', 'sale'], transfer: ['transfer'] };

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });
  const secret = process.env.SYNC_PASSWORD;
  if (!secret) return res.status(500).json({ error: 'SYNC_PASSWORD is not set in Vercel' });

  let token = null;
  const tok = req.headers['x-sync-token'], pass = req.headers['x-sync-password'];
  if (tok) {
    const [exp] = String(tok).split('.');
    if (!(Number(exp) > Date.now()) || !same(tok, sign(secret, exp)))
      return res.status(401).json({ error: 'Session expired' });
  } else {
    if (!pass || !same(pass, secret)) {
      await new Promise(r => setTimeout(r, 800));   // slow down password guessing
      return res.status(401).json({ error: 'Wrong password' });
    }
    const days = req.headers['x-sync-remember'] === '1' ? 30 : 0.5;
    token = sign(secret, Date.now() + days * 86400000);
  }

  try {
    const files = {};
    for (const type of Object.keys(NAMES)) {
      let blobs = [];
      for (const n of NAMES[type]) blobs = blobs.concat((await list({ prefix: n + '.' })).blobs);
      const latest = blobs.sort((a, b) => new Date(b.uploadedAt) - new Date(a.uploadedAt))[0];
      if (!latest) continue;
      const validUntil = Date.now() + 10 * 60 * 1000;
      const t = await issueSignedToken({ pathname: latest.pathname, operations: ['get'], validUntil });
      const { presignedUrl } = await presignUrl(t, {
        operation: 'get', pathname: latest.pathname, access: 'private', validUntil
      });
      files[type] = {
        name: latest.pathname, size: latest.size, url: presignedUrl,
        sig: new Date(latest.uploadedAt).getTime() + '-' + latest.size
      };
    }
    res.status(200).json(token ? { files, token } : { files });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Could not read Blob storage' });
  }
}
