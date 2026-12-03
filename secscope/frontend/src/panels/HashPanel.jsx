import React from 'react'
import { Runner } from '../ui'

export default function HashPanel() {
  return (
    <div>
      <h2 className="pt">Hash / Password Lab</h2>
      <p className="ptsub">Identify a hash and map it to a hashcat mode, and test passwords against
        the class common_passwords.txt + carol.rule (the hashcat_attacks.sh wordlist/rule context).</p>

      <div className="grid2">
        <Runner title="Identify hash" sub="→ hashcat --hash-type"
          path="/hash/identify"
          fields={[{ key: 'hash', label: 'Hash', type: 'textarea',
            placeholder: '$6$...  or  5f4dcc3b5aa765d61d8327deb882cf99' }]}
          buildBody={(v) => ({ hash: v.hash })} buttonLabel="Identify" />

        <Runner title="Password strength" sub="wordlist + carol.rule + entropy"
          path="/password/check"
          fields={[{ key: 'password', label: 'Password to test' }]}
          buildBody={(v) => ({ password: v.password })} buttonLabel="Check" />
      </div>

      <div className="card muted" style={{ fontSize: 12 }}>
        <b>Cracking the sample hashes.</b> alice/bob/carol.txt are sha512crypt (hashcat
        <span className="mono"> -m 1800</span>). Run the class attacks locally:
        <pre className="out" style={{ color: 'var(--muted)' }}>{`cd CSCI_3403
hashcat -a 3 -m 1800 alice.txt '?d?d?d'                 # 3-digit mask
hashcat -a 0 -m 1800 bob.txt   common_passwords.txt      # wordlist
hashcat -a 0 -m 1800 carol.txt common_passwords.txt -r carol.rule  # wordlist + rules`}</pre>
      </div>
    </div>
  )
}
