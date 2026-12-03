import React, { useState, useEffect, useRef, useCallback } from 'react'
import { api, apiUpload } from '../api'
import { Card, Field } from '../ui'

export default function HashPanel({ setFocusJob, nav }) {
  const [v, setV] = useState({ hash_text: '', mode: '0', hash_type: '1800', rules: 'none', mask: '?d?d?d' })
  const [wlUp, setWlUp] = useState(null)       // {name, lines, path} uploaded wordlist
  const [ruleUp, setRuleUp] = useState(null)   // {name, path} uploaded rules
  const [job, setJob] = useState(null)
  const [result, setResult] = useState(null)
  const [err, setErr] = useState(null)
  const wlRef = useRef(null); const ruleRef = useRef(null)
  const set = (k) => (e) => setV((s) => ({ ...s, [k]: e.target.value }))

  const upload = (setter, ref) => async (e) => {
    const file = e.target.files?.[0]; if (!file) return
    setErr(null)
    try { setter(await apiUpload('/cred/wordlist', file)) } catch (e) { setErr(e.message) }
    if (ref.current) ref.current.value = ''
  }

  // Show the most recent hashcat job (running or finished) when the tab loads.
  useEffect(() => {
    api('/jobs/latest/hashcat').then((d) => {
      if (d.job) { setJob({ job_id: d.job.id, command_str: d.job.command_str }); setFocusJob(d.job.id) }
    }).catch(() => {})
  }, [setFocusJob])

  const running = !!job && (result ? result.job?.status === 'running' : true)

  const run = async () => {
    setErr(null); setResult(null); setJob(null)
    if (!v.hash_text.trim()) { setErr('paste a hash to crack'); return }
    const b = { mode: v.mode, hash_type: v.hash_type, hash_text: v.hash_text }
    if (v.mode === '0') {
      if (wlUp) b.wordlist = wlUp.path
      if (ruleUp) b.rules = ruleUp.path
      else if (v.rules === 'carol') b.rules = 'carol'
    } else {
      b.mask = v.mask
    }
    try {
      const res = await api('/crack/hashcat/run', b)
      setJob(res); setFocusJob(res.job_id)
    } catch (e) { setErr(e.message) }
  }
  const stop = async () => { if (job) await api(`/jobs/${job.job_id}/stop`, {}) }
  const showResult = useCallback(async () => {
    if (!job) return
    try { setResult(await api(`/crack/hashcat/result/${job.job_id}`)) } catch (e) { setErr(e.message) }
  }, [job])

  // auto-poll the result while the job is running
  useEffect(() => {
    if (!job) return
    const id = setInterval(showResult, 2500)
    showResult()
    return () => clearInterval(id)
  }, [job, showResult])

  return (
    <div>
      <h2 className="pt">Hash / Password Lab</h2>
      <p className="ptsub">Paste a hash and crack it with real hashcat (hashcat_attacks.sh). Output
        streams live to the console; cracked results appear below.</p>

      <Card title="Crack with hashcat (live)" sub="runs real hashcat against the hash you paste">
        <Field label="Paste hash(es) — one per line (written to a file behind the scenes)">
          <textarea className="in" rows={3} value={v.hash_text} onChange={set('hash_text')}
            placeholder="$6$wvBnq/PgnJDTLlx9$cUyl9z…  or  5f4dcc3b5aa765d61d8327deb882cf99" />
        </Field>

        <div className="grid2">
          <Field label="Hash type (-m)"><input className="in" value={v.hash_type} onChange={set('hash_type')} placeholder="1800 (sha512crypt)" /></Field>

          <Field label="Attack mode (-a)">
            <select className="in" value={v.mode} onChange={set('mode')}>
              <option value="0">0 — straight wordlist</option>
              <option value="3">3 — brute-force mask</option>
            </select>
          </Field>

          {v.mode === '0' ? (
            <>
              <Field label="Wordlist">
                <div className="row">
                  <label className="btn" style={{ cursor: 'pointer' }}>
                    Upload .txt
                    <input ref={wlRef} type="file" accept=".txt,.lst,.dic,text/plain" style={{ display: 'none' }} onChange={upload(setWlUp, wlRef)} />
                  </label>
                  {wlUp
                    ? <><span className="pill running">{wlUp.name} · ~{wlUp.lines} entries</span><button className="linkbtn" onClick={() => setWlUp(null)}>clear</button></>
                    : <span className="muted" style={{ fontSize: 12 }}>default: common_passwords.txt</span>}
                </div>
              </Field>
              <Field label="Rules (-r)">
                <select className="in" value={ruleUp ? '__up' : v.rules} onChange={(e) => { setRuleUp(null); set('rules')(e) }} disabled={!!ruleUp}>
                  <option value="none">none</option>
                  <option value="carol">carol.rule (class)</option>
                  {ruleUp && <option value="__up">{ruleUp.name} (uploaded)</option>}
                </select>
                <div className="row" style={{ marginTop: 6 }}>
                  <label className="btn" style={{ cursor: 'pointer' }}>
                    Upload rules
                    <input ref={ruleRef} type="file" accept=".rule,.txt,text/plain" style={{ display: 'none' }} onChange={upload(setRuleUp, ruleRef)} />
                  </label>
                  {ruleUp && <><span className="pill running">{ruleUp.name}</span><button className="linkbtn" onClick={() => setRuleUp(null)}>clear</button></>}
                </div>
              </Field>
            </>
          ) : (
            <Field label="Mask"><input className="in" value={v.mask} onChange={set('mask')} placeholder="?d?d?d" /></Field>
          )}
        </div>

        <div className="row">
          <button className="btn primary" onClick={run} disabled={running}>Run hashcat (live)</button>
          {running && <button className="btn danger" onClick={stop}>Stop</button>}
          {job && <button className="btn" onClick={showResult}>Refresh result</button>}
        </div>
        {running && <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>A hashcat job is already running — stop it to start a new one.</div>}
        {err && <div className="out" style={{ color: 'var(--err)' }}>{err}</div>}
        {job && <>
          {job.command_str && <pre className="out">{job.command_str}</pre>}
          <div className="muted mono" style={{ margin: '8px 0', fontSize: 12 }}>
            job #{job.job_id} · status {result?.job?.status || 'running'} · live output in the console
            <button className="linkbtn" style={{ marginLeft: 8 }} onClick={() => nav('jobs', { jobId: job.job_id })}>Open in Jobs →</button>
          </div>
        </>}
        {result && (
          <div className="resboxes">
            {result.algorithm && result.algorithm.hashcat_mode && (
              <div className="resbox">
                <div className="resbox-head">
                  <span className="resbox-label">Algorithm</span>
                  <span className="pill">-m {result.algorithm.hashcat_mode}</span>
                </div>
                <div className="resbox-val">
                  <b>{result.algorithm.name}</b>
                  {result.attack_mode != null && <span className="muted"> · attack {result.attack_mode === '3' ? 'mask (-a 3)' : 'wordlist (-a 0)'}</span>}
                  <div className="muted" style={{ marginTop: 4 }}>{result.algorithm.description}</div>
                </div>
              </div>
            )}
            <div className="resbox">
              <div className="resbox-head"><span className="resbox-label">Cracked ({result.count})</span></div>
              <div className="resbox-val mono">
                {result.count === 0
                  ? (result.job?.status === 'running' ? 'cracking…' : 'not cracked (exhausted the keyspace)')
                  : result.cracked.map((c, i) => <div key={i}>{c.line}</div>)}
              </div>
            </div>
          </div>
        )}
      </Card>
    </div>
  )
}
