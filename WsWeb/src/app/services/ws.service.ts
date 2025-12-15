// ws.service.ts
import { Injectable } from '@angular/core';
import { generateEcdhKeyPair, exportPublicKeySpkiToBase64, importSpkiBase64, deriveSharedKeyBits, deriveAesKeyFromBits } from './dh.service';
import { aesGcmEncrypt, aesGcmDecrypt } from './crypto.service';

@Injectable({ providedIn: 'root' })
export class WsService {
  private ws!: WebSocket;
  private myKeys!: CryptoKeyPair;
  private aesKey!: CryptoKey;
  public onMessage: ((from: string, text: string) => void) | null = null;

  async connect(url: string, name: string) {
    this.ws = new WebSocket(url);
    this.ws.onmessage = ev => this.handleMessage(ev.data);
    await new Promise<void>(res => this.ws.onopen = () => res());

    // generate ECDH
    this.myKeys = await generateEcdhKeyPair();
    const pubB64 = await exportPublicKeySpkiToBase64(this.myKeys.publicKey);

    // send dh-init
    this.ws.send(JSON.stringify({ type: 'dh-init', name: name, pubKey: pubB64 }));
  }

  private async handleMessage(data: any) {
    const msg = JSON.parse(data);
    if (msg.type === 'dh-accept') {
      const serverPub = msg.pubKey;
      const serverPubKey = await importSpkiBase64(serverPub);
      const bits = await deriveSharedKeyBits(this.myKeys.privateKey, serverPubKey);
      this.aesKey = await deriveAesKeyFromBits(bits);
      console.log('Derived AES key');
      return;
    }
    if (msg.type === 'msg') {
      // decrypt with aesKey
      const from = msg.from;
      const iv = msg.iv;
      const cipher = msg.cipher;
      const plain = await aesGcmDecrypt(this.aesKey, iv, cipher);
      const obj = JSON.parse(plain);
      const text = obj.text;

      this.onMessage?.(from, text);
      return;
    }
  }

  async sendMessage(from: string, text: string) {
    const payload = JSON.stringify({ from, text });
    const { iv, cipher } = await aesGcmEncrypt(this.aesKey, payload);
    this.ws.send(JSON.stringify({ type: 'msg', iv, cipher }));
  }
}
