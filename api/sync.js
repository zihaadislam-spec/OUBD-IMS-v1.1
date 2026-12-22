import { list, issueSignedToken, presignUrl } from '@vercel/blob';
import { createHash, timingSafeEqual } from 'node:crypto';

const hash = v => createHash('sha256').update(String(v)).digest();

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });
  const secret = process.env.SYNC_PASSWORD;
  if (!secret || !timingSafeEqual(hash(req.headers['x-sync-password'] || ''), hash(secret)))
    return res.status(401).json({ error: 'Wrong password' });

  try {
    const files = {};
    const names = { stock: ['stock'], sales: ['sales', 'sale'], transfer: ['transfer'] };
    for (const type of Object.keys(names)) {
      let blobs = [];
      for (const n of names[type]) blobs = blobs.concat((await list({ prefix: n + '.' })).blobs);
      const latest = blobs.sort((a, b) => new Date(b.uploadedAt) - new Date(a.uploadedAt))[0];
      if (!latest) continue;
      const validUntil = Date.now() + 10 * 60 * 1000;
      const token = await issueSignedToken({ pathname: latest.pathname, operations: ['get'], validUntil });
      const { presignedUrl } = await presignUrl(token, {
        operation: 'get', pathname: latest.pathname, access: 'private', validUntil
      });
      files[type] = {
        name: latest.pathname, size: latest.size, url: presignedUrl,
        sig: new Date(latest.uploadedAt).getTime() + '-' + latest.size
      };
    }
    res.status(200).json({ files });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Could not read Blob storage' });
  }
}
