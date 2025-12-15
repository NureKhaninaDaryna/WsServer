// dh.service.ts
export async function generateEcdhKeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
}

export async function exportPublicKeySpkiToBase64(key: CryptoKey): Promise<string> {
  const spki = await crypto.subtle.exportKey('spki', key);
  return arrayBufferToBase64(spki);
}

export async function importSpkiBase64(b64: string): Promise<CryptoKey> {
  const buf = base64ToArrayBuffer(b64);
  return crypto.subtle.importKey('spki', buf, { name: 'ECDH', namedCurve: 'P-256' }, true, []);
}

export async function deriveSharedKeyBits(myPrivate: CryptoKey, peerPub: CryptoKey): Promise<ArrayBuffer> {
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: peerPub }, myPrivate, 256);
  return bits; // 32 bytes
}

export async function deriveAesKeyFromBits(bits: ArrayBuffer): Promise<CryptoKey> {
  const hashed = await crypto.subtle.digest('SHA-256', bits);

  return crypto.subtle.importKey(
    'raw',
    hashed,
    { name: 'AES-GCM' },
    false,
    ['encrypt', 'decrypt']
  );
}


function arrayBufferToBase64(buf: ArrayBuffer) {
  let binary = '';
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}
function base64ToArrayBuffer(b64: string) {
  const binary = atob(b64);
  const len = binary.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}
export { arrayBufferToBase64, base64ToArrayBuffer };
