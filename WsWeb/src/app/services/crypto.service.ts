// crypto.service.ts
import { base64ToArrayBuffer } from './dh.service';

// --------------------------------------------------
// AES-GCM ENCRYPT
// --------------------------------------------------
export async function aesGcmEncrypt(
  key: CryptoKey,
  plain: string
): Promise<{ iv: string; cipher: string }> {

  const iv = crypto.getRandomValues(new Uint8Array(12)); // AES-GCM standard
  const encoder = new TextEncoder();
  const data = encoder.encode(plain);

  const cipherBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    data
  );

  return {
    iv: arrayBufferToBase64(iv),          // must be Uint8Array
    cipher: arrayBufferToBase64(cipherBuf)
  };
}

// --------------------------------------------------
// AES-GCM DECRYPT
// --------------------------------------------------
export async function aesGcmDecrypt(
  key: CryptoKey,
  ivB64: string,
  cipherB64: string
): Promise<string> {

  const iv = new Uint8Array(base64ToArrayBuffer(ivB64));           // FIX #1
  const cipherBuf = base64ToArrayBuffer(cipherB64);

  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },                                        // FIX #2
    key,
    cipherBuf
  );

  return new TextDecoder().decode(plainBuf);
}

// --------------------------------------------------
// BASE64 Tools
// --------------------------------------------------
export function arrayBufferToBase64(buf: ArrayBuffer | Uint8Array): string {
  let bytes: Uint8Array;
  if (buf instanceof Uint8Array) bytes = buf;
  else bytes = new Uint8Array(buf);

  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}
