import React, { useEffect, useState } from 'react'
import { api } from '../api'
import { Runner, Card } from '../ui'

// Generated once per browser session and reused across tab visits, so the
// RSA/AES boxes share one consistent keyset instead of regenerating each time.
let SEED_CACHE = null

export default function CryptoPanel() {
  const [seed, setSeed] = useState(SEED_CACHE)
  const [error, setError] = useState(null)

  useEffect(() => {
    if (SEED_CACHE) { setSeed(SEED_CACHE); return }
    let dead = false
    ;(async () => {
      try {
        const kp = (await api('/crypto/keypair', { key_size: 2048 })).result
        const ap = (await api('/crypto/aes-params', {})).result
        const hk = (await api('/crypto/randbytes', { n: 32 })).result
        const s = { pub: kp.public_pem, priv: kp.private_pem, aesKey: ap.key, nonce: ap.nonce, hmacKey: hk.base64 }
        SEED_CACHE = s
        if (!dead) setSeed(s)
      } catch (e) { if (!dead) setError(e.message) }
    })()
    return () => { dead = true }
  }, [])

  if (error) return <div><h2 className="pt">Crypto Lab</h2><div className="warnbox">Could not seed keys: {error}</div></div>
  if (!seed) return <div><h2 className="pt">Crypto Lab</h2><p className="ptsub">Generating a fresh RSA keypair, AES key and nonce to prefill the boxes…</p></div>

  return (
    <div>
      <h2 className="pt">Crypto Lab</h2>
      <p className="ptsub">Live wrappers around the class modules (aes_gcm.py, rsa.py,
        text_bytes_base64.py, some_bytes.py, hmac_sha256.py, sha-256-digest.py, send/receive).
        A fresh RSA keypair, AES key and nonce were auto-generated and prefilled below so every
        box works out of the box and the matching keys line up.</p>

      <Card title="How these fit together">
        <div className="muted" style={{ fontSize: 13, lineHeight: 1.7 }}>
          <div><b>Encoding</b> — text ↔ bytes ↔ base64/hex. Keys, nonces and ciphertexts are moved around as base64 everywhere below.</div>
          <div><b>Symmetric (AES-GCM)</b> — one secret <span className="mono">key</span> + a 12-byte <span className="mono">nonce</span> encrypt and decrypt. The <b>same</b> key+nonce must be used on both sides → the Encrypt and Decrypt boxes are prefilled with the same values; paste the Encrypt output into Decrypt.</div>
          <div><b>Asymmetric (RSA-OAEP)</b> — a keypair: encrypt with the <span className="mono">public</span> key, decrypt with the <span className="mono">private</span> key. RSA-Encrypt is prefilled with the public key, RSA-Decrypt with the matching private key, so a ciphertext from one decrypts in the other.</div>
          <div><b>Hybrid (send → receive)</b> — the real messaging scheme: a random AES key is generated, <b>wrapped with RSA</b> (recipient’s public key), and the data is AES-GCM encrypted. <b>Send</b> outputs <span className="mono">{'{encrypted_key, nonce, ciphertext}'}</span>; paste those three into <b>Receive</b> (prefilled with the private key) to recover the message.</div>
          <div><b>Integrity</b> — SHA-256 is a one-way digest; HMAC-SHA256 adds a secret key to authenticate a message (prefilled with a random key).</div>
        </div>
      </Card>

      <div className="grid2">
        <Runner title="AES-GCM encrypt" sub="aes_gcm.py · symmetric. Prefilled key+nonce — use the SAME pair to decrypt."
          path="/crypto/aes-encrypt"
          fields={[
            { key: 'key', label: 'Key (base64, 16/24/32 bytes)', default: seed.aesKey },
            { key: 'nonce', label: 'Nonce (base64, 12 bytes)', default: seed.nonce },
            { key: 'data', label: 'Plaintext', type: 'textarea', default: 'attack at dawn' },
          ]}
          buttonLabel="Encrypt" />

        <Runner title="AES-GCM decrypt" sub="aes_gcm.py · paste the ciphertext from Encrypt above (key+nonce already match)."
          path="/crypto/aes-decrypt"
          fields={[
            { key: 'key', label: 'Key (base64)', default: seed.aesKey },
            { key: 'nonce', label: 'Nonce (base64)', default: seed.nonce },
            { key: 'ciphertext', label: 'Ciphertext (base64) — from the Encrypt box', type: 'textarea' },
          ]}
          buttonLabel="Decrypt" />

        <Runner title="RSA-OAEP encrypt" sub="rsa.py · encrypt with the PUBLIC key (prefilled with the generated public key)."
          path="/crypto/rsa-encrypt"
          fields={[
            { key: 'data', label: 'Plaintext (short — RSA only fits small data)', type: 'textarea', default: 'secret' },
            { key: 'public_pem', label: 'Public key PEM', type: 'textarea', rows: 5, default: seed.pub },
          ]}
          buttonLabel="Encrypt" />

        <Runner title="RSA-OAEP decrypt" sub="rsa.py · decrypt with the matching PRIVATE key; paste ciphertext from RSA-Encrypt."
          path="/crypto/rsa-decrypt"
          fields={[
            { key: 'ciphertext', label: 'Ciphertext (base64) — from RSA-Encrypt', type: 'textarea' },
            { key: 'private_pem', label: 'Private key PEM', type: 'textarea', rows: 5, default: seed.priv },
          ]}
          buttonLabel="Decrypt" />

        <Runner title="Hybrid send" sub="send_message.py · wraps a random AES key with RSA, then AES-GCM encrypts the data. Prefilled with the public key."
          path="/crypto/hybrid-send"
          fields={[
            { key: 'public_pem', label: "Recipient's public key PEM", type: 'textarea', rows: 5, default: seed.pub },
            { key: 'data', label: 'Message', type: 'textarea', default: 'meet at the docks' },
          ]}
          buttonLabel="Encrypt message" />

        <Runner title="Hybrid receive" sub="receive_message.py · paste encrypted_key + nonce + ciphertext from Send; prefilled with the private key."
          path="/crypto/hybrid-receive"
          fields={[
            { key: 'encrypted_key', label: 'Encrypted key (base64) — from Send', type: 'textarea' },
            { key: 'nonce', label: 'Nonce (base64) — from Send' },
            { key: 'ciphertext', label: 'Ciphertext (base64) — from Send', type: 'textarea' },
            { key: 'private_pem', label: 'Private key PEM', type: 'textarea', rows: 5, default: seed.priv },
          ]}
          buttonLabel="Decrypt message" />

        <Runner title="SHA-256 digest" sub="sha-256-digest.py · one-way fingerprint; same input → same 64-hex output."
          path="/crypto/sha256"
          fields={[{ key: 'text', label: 'Text', type: 'textarea', default: 'hello' }]} buttonLabel="Hash" />

        <Runner title="HMAC-SHA256" sub="hmac_sha256.py · keyed authentication tag; key is base64 (prefilled with a random 32-byte key)."
          path="/crypto/hmac"
          fields={[
            { key: 'key', label: 'Key (base64)', default: seed.hmacKey },
            { key: 'message', label: 'Message', type: 'textarea', default: 'hello' },
          ]}
          buttonLabel="Sign" />

        <Runner title="Encoding converter" sub="text_bytes_base64.py · the plumbing — move between text, base64 and hex."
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
            { key: 'value', label: 'Value', type: 'textarea', default: 'hello' },
          ]}
          buttonLabel="Convert" />

        <Runner title="Random bytes" sub="some_bytes.py · generate a fresh key/nonce (base64) to use above."
          path="/crypto/randbytes"
          fields={[{ key: 'n', label: 'How many bytes', type: 'number', default: 32 }]}
          buildBody={(v) => ({ n: Number(v.n) })} buttonLabel="Generate" />

        <Runner title="Generate RSA keypair" sub="key_pair_write.py · a new pair (written to data/, never the class pems). The boxes above already use one."
          path="/crypto/keypair"
          fields={[{ key: 'key_size', label: 'Key size', type: 'select', default: '2048', options: [
            { value: '2048', label: '2048' }, { value: '3072', label: '3072' }, { value: '4096', label: '4096' },
          ] }]}
          buildBody={(v) => ({ key_size: Number(v.key_size) })} buttonLabel="Generate" />
      </div>
    </div>
  )
}
