// AES-256-GCM. A fresh random key per secret; the key only ever lives in the link's #fragment.
// Sealed content: 4-byte header length, JSON header { text, files: [{ name, size }] }, the files' bytes, zero padding.

// The longest text allowed on the page fits one block, so the server cannot tell a PIN from a long letter.
const BLOCK = 64 * 1024;

const keyBytes = (key) => Uint8Array.from(atob(key.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));

// A one-way fingerprint of the key: the server checks it before handing anything out, but cannot decrypt with it.
export async function proofOf(key) {
  const input = await new Blob(['one-time-link open', keyBytes(key)]).arrayBuffer();
  const digest = await crypto.subtle.digest('SHA-256', input);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export async function seal(text, files = []) {
  const header = new TextEncoder().encode(JSON.stringify({ text, files: files.map(({ name, size }) => ({ name, size })) }));
  const content = new Blob([Uint32Array.of(header.length), header, ...files]);
  const padding = new Uint8Array(-content.size & (BLOCK - 1));
  const padded = await new Blob([content, padding]).arrayBuffer();

  const rawKey = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cryptoKey = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['encrypt']);
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, cryptoKey, padded);
  const data = new Uint8Array(iv.length + sealed.byteLength);
  data.set(iv);
  data.set(new Uint8Array(sealed), iv.length);
  const key = btoa(String.fromCharCode(...rawKey)).replaceAll('+', '-').replaceAll('/', '_').replace('=', '');
  return { data, key, proof: await proofOf(key) };
}

export async function unseal(data, key) {
  const cryptoKey = await crypto.subtle.importKey('raw', keyBytes(key), 'AES-GCM', false, ['decrypt']);
  const content = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.slice(0, 12) }, cryptoKey, data.slice(12));

  let offset = 4 + new Uint32Array(content, 0, 1)[0];
  const { text, files } = JSON.parse(new TextDecoder().decode(new Uint8Array(content, 4, offset - 4)));
  if (typeof text !== 'string') throw new TypeError('not a sealed secret');
  return {
    text,
    files: files.map(({ name, size }) => new File(
      [content.slice(offset, offset += size)],
      // Hidden direction marks can make "exe.pdf" out of a program's name.
      name.replace(/\p{Bidi_Control}/gu, ''),
      // Always a plain download: a received web page must never run on this site.
      { type: 'application/octet-stream' },
    )),
  };
}
