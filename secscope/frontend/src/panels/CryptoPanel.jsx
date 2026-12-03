import React from 'react'
import { Runner } from '../ui'

export default function CryptoPanel() {
  return (
    <div>
      <h2 className="pt">Crypto Lab</h2>
      <p className="ptsub">Live wrappers around the class modules: aes_gcm.py, rsa.py,
        text_bytes_base64.py, some_bytes.py, hmac_sha256.py, sha-256-digest.py, and the
        send/receive hybrid scheme.</p>

      <div className="grid2">
        <Runner title="AES-GCM encrypt" sub="aes_gcm.py · key/nonce are base64"
          path="/crypto/aes-encrypt"
          fields={[
            { key: 'key', label: 'Key (base64, 16/24/32 bytes)' },
            { key: 'nonce', label: 'Nonce (base64, 12 bytes)' },
            { key: 'data', label: 'Plaintext', type: 'textarea' },
          ]}
          buttonLabel="Encrypt" />

        <Runner title="AES-GCM decrypt" sub="aes_gcm.py"
          path="/crypto/aes-decrypt"
          fields={[
            { key: 'key', label: 'Key (base64)' },
            { key: 'nonce', label: 'Nonce (base64)' },
            { key: 'ciphertext', label: 'Ciphertext (base64)', type: 'textarea' },
          ]}
          buttonLabel="Decrypt" />

        <Runner title="Fresh AES key + nonce" sub="some_bytes.py — 32-byte key, 12-byte nonce"
          path="/crypto/aes-params" fields={[]} buttonLabel="Generate" />

        <Runner title="Random bytes" sub="some_bytes.py (base64 out)"
          path="/crypto/randbytes"
          fields={[{ key: 'n', label: 'How many bytes', type: 'number', default: 16 }]}
          buildBody={(v) => ({ n: Number(v.n) })} buttonLabel="Generate" />

        <Runner title="RSA-OAEP encrypt" sub="rsa.py · blank public key = class public.pem"
          path="/crypto/rsa-encrypt"
          fields={[
            { key: 'data', label: 'Plaintext', type: 'textarea' },
            { key: 'public_pem', label: 'Public key PEM (optional)', type: 'textarea', rows: 4 },
          ]}
          buttonLabel="Encrypt" />

        <Runner title="RSA-OAEP decrypt" sub="rsa.py · blank private key = class private.pem"
          path="/crypto/rsa-decrypt"
          fields={[
            { key: 'ciphertext', label: 'Ciphertext (base64)', type: 'textarea' },
            { key: 'private_pem', label: 'Private key PEM (optional)', type: 'textarea', rows: 4 },
          ]}
          buttonLabel="Decrypt" />

        <Runner title="Hybrid send" sub="send_message.py — RSA-wrap a random AES key, AES-GCM the data"
          path="/crypto/hybrid-send"
          fields={[
            { key: 'public_pem', label: "Recipient public key PEM", type: 'textarea', rows: 4 },
            { key: 'data', label: 'Message', type: 'textarea' },
          ]}
          buttonLabel="Encrypt message" />

        <Runner title="Hybrid receive" sub="receive_message.py — class private.pem by default"
          path="/crypto/hybrid-receive"
          fields={[
            { key: 'encrypted_key', label: 'Encrypted key (base64)', type: 'textarea' },
            { key: 'nonce', label: 'Nonce (base64)' },
            { key: 'ciphertext', label: 'Ciphertext (base64)', type: 'textarea' },
          ]}
          buttonLabel="Decrypt message" />

        <Runner title="SHA-256 digest" sub="sha-256-digest.py"
          path="/crypto/sha256"
          fields={[{ key: 'text', label: 'Text', type: 'textarea' }]} buttonLabel="Hash" />

        <Runner title="HMAC-SHA256" sub="hmac_sha256.py · key is base64"
          path="/crypto/hmac"
          fields={[
            { key: 'key', label: 'Key (base64)' },
            { key: 'message', label: 'Message', type: 'textarea' },
          ]}
          buttonLabel="Sign" />

        <Runner title="Encoding converter" sub="text_bytes_base64.py"
          path="/crypto/convert"
          fields={[
            { key: 'mode', label: 'Conversion', type: 'select', default: 'text_to_base64', options: [
              { value: 'text_to_base64', label: 'text → base64' },
              { value: 'base64_to_text', label: 'base64 → text' },
              { value: 'text_to_hex', label: 'text → hex' },
              { value: 'hex_to_text', label: 'hex → text' },
              { value: 'base64_to_hex', label: 'base64 → hex' },
              { value: 'hex_to_base64', label: 'hex → base64' },
              { value: 'text_to_binary', label: 'text → binary' },
            ] },
            { key: 'value', label: 'Value', type: 'textarea' },
          ]}
          buttonLabel="Convert" />

        <Runner title="Generate RSA keypair" sub="key_pair_write.py · written to data/, never the class pems"
          path="/crypto/keypair"
          fields={[{ key: 'key_size', label: 'Key size', type: 'select', default: '3072', options: [
            { value: '2048', label: '2048' }, { value: '3072', label: '3072' }, { value: '4096', label: '4096' },
          ] }]}
          buildBody={(v) => ({ key_size: Number(v.key_size) })} buttonLabel="Generate" />
      </div>
    </div>
  )
}
