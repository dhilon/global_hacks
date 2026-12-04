import React, { useEffect, useState, useCallback } from 'react'
import { api } from '../api'
import { Card, Field, Out } from '../ui'

// --- one button: collector + ngrok tunnel -----------------------------------
function Tunnel({ onUrl, setFocusJob }) {
  const [status, setStatus] = useState(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)

  const refresh = useCallback(async () => {
    try { const s = await api('/exfil/status'); setStatus(s); onUrl(s.public_url || '') } catch (e) { setErr(e.message) }
  }, [onUrl])
  useEffect(() => { refresh(); const id = setInterval(refresh, 4000); return () => clearInterval(id) }, [refresh])

  const launch = async () => {
    setBusy(true); setErr(null)
    try {
      const res = await api('/exfil/launch', {})
      if (res.collector?.job_id) setFocusJob(res.collector.job_id)
      onUrl(res.public_url || '')
      refresh()
    } catch (e) { setErr(e.message) } finally { setBusy(false) }
  }
  const shutdown = async () => { setBusy(true); try { await api('/exfil/shutdown', {}); refresh() } finally { setBusy(false) } }

  const up = status?.collector && status?.ngrok
  return (
    <Card title="Collector + public tunnel" sub="one button: starts collector.py and an ngrok tunnel to it">
      <div className="warnbox">A tunnel makes your collector reachable from the internet. Use only for
        authorized lab exercises, and stop it when done.</div>
      <div className="row" style={{ marginBottom: 8 }}>
        <span className={`pill ${status?.collector ? 'running' : 'stopped'}`}>collector {status?.collector ? `pid ${status.collector.pid}` : 'off'}</span>
        <span className={`pill ${status?.ngrok ? 'running' : 'stopped'}`}>tunnel {status?.ngrok ? 'up' : 'off'}</span>
      </div>
      <div className="row">
        <button className="btn primary" onClick={launch} disabled={busy}>{busy ? '…' : 'Start collector + tunnel'}</button>
        {up && <button className="btn danger" onClick={shutdown} disabled={busy}>Stop both</button>}
      </div>
      {err && <div className="out" style={{ color: 'var(--err)' }}>{err}</div>}
      {status?.public_url
        ? <Out data={{ public_url: status.public_url }} />
        : status?.ngrok && <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>tunnel starting — public URL appears shortly…</div>}
    </Card>
  )
}

function Loot() {
  const [data, setData] = useState({ lines: [] })
  const refresh = useCallback(async () => { try { setData(await api('/exfil/loot?tail=60')) } catch { /* */ } }, [])
  useEffect(() => { refresh(); const id = setInterval(refresh, 2000); return () => clearInterval(id) }, [refresh])
  return (
    <Card title="loot.log" sub={`pageDOM.sh — live capture log (${data.total ?? 0} lines total)`}>
      <pre className="out" style={{ maxHeight: 300 }}>{data.lines.length ? data.lines.join('\n') : '(empty)'}</pre>
    </Card>
  )
}

const XSS_KINDS = [
  { value: 'cookie_fetch', label: 'Cookie → fetch /c  (ngrok-safe)' },
  { value: 'cookie_img', label: 'Cookie → img src=x' },
  { value: 'cookie_script', label: 'Cookie → fetch (script tag)' },
  { value: 'cookie_image_obj', label: 'Cookie → new Image()' },
  { value: 'dom_current', label: 'Current page DOM → POST /p' },
  { value: 'dom_innerhtml', label: 'Current page innerHTML → Image' },
  { value: 'dom_other_page', label: "Another page's DOM (fetch a path)" },
  { value: 'double_trouble', label: 'Double trouble: cookie + DOM, self-remove' },
  { value: 'alert', label: 'PoC — alert(1) (no exfil)' },
  { value: 'js_href', label: 'javascript: href onclick' },
]

function XssBuilder({ publicUrl }) {
  const [v, setV] = useState({ collector_url: '', kind: 'cookie_fetch', page: '/account' })
  const [out, setOut] = useState(null)
  const base = v.collector_url || publicUrl || ''
  const build = async () => {
    setOut(await api('/exfil/payload', {
      collector_url: base || undefined, kind: v.kind, page: v.page,
    }))
  }
  return (
    <Card title="XSS payload builder" sub="injection strings for the snackoverflow lab — pick a technique">
      <div className="grid2">
        <Field label="Collector URL (blank = tunnel URL or localhost:8000)">
          <input className="in" value={v.collector_url} onChange={(e) => setV({ ...v, collector_url: e.target.value })}
            placeholder={publicUrl || 'https://xxxx.ngrok-free.dev'} />
        </Field>
        <Field label="Technique">
          <select className="in" value={v.kind} onChange={(e) => setV({ ...v, kind: e.target.value })}>
            {XSS_KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
          </select>
        </Field>
        {v.kind === 'dom_other_page' && (
          <Field label="Target page path to steal"><input className="in" value={v.page} onChange={(e) => setV({ ...v, page: e.target.value })} placeholder="/account" /></Field>
        )}
      </div>
      <div className="row"><button className="btn primary" onClick={build}>Build payload</button></div>
      {out && <Out data={out.payload} />}
    </Card>
  )
}

const SQLI_KINDS = [
  { value: 'auth_bypass', label: 'Authentication bypass' },
  { value: 'union_probe', label: 'UNION column count probe (ORDER BY / NULLs)' },
  { value: 'union_marked', label: 'UNION with marked columns' },
  { value: 'union_db', label: 'UNION DB enumeration (version, tables)' },
  { value: 'error_based', label: 'Error-based extraction' },
  { value: 'boolean_blind', label: 'Boolean-based blind' },
  { value: 'time_blind', label: 'Time-based blind' },
  { value: 'stacked', label: 'Stacked queries (⚠ destructive)' },
]

function SqliBuilder() {
  const [v, setV] = useState({ kind: 'auth_bypass', columns: 3 })
  const [out, setOut] = useState(null)
  const usesCols = v.kind.startsWith('union')
  const build = async () => { setOut(await api('/exfil/sqli', { kind: v.kind, columns: Number(v.columns) })) }
  return (
    <Card title="SQL injection payload builder" sub="classic SQLi test strings — authorized testing only">
      <div className="grid2">
        <Field label="Category">
          <select className="in" value={v.kind} onChange={(e) => setV({ ...v, kind: e.target.value })}>
            {SQLI_KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
          </select>
        </Field>
        {usesCols && <Field label="Column count"><input className="in" type="number" min="1" max="20" value={v.columns} onChange={(e) => setV({ ...v, columns: e.target.value })} /></Field>}
      </div>
      {v.kind === 'stacked' && <div className="warnbox">Stacked queries can modify or drop data. Only run against a target you own/are authorized to test.</div>}
      <div className="row"><button className="btn primary" onClick={build}>Build payloads</button></div>
      {out && <Out data={out.payloads} />}
    </Card>
  )
}

export default function ExfilPanel({ setFocusJob }) {
  const [publicUrl, setPublicUrl] = useState('')
  return (
    <div>
      <h2 className="pt">Exfil Lab</h2>
      <p className="ptsub">Start the collector and a public tunnel with one button, build XSS and SQLi
        payloads, and watch loot.log as captures land.</p>

      <Tunnel onUrl={setPublicUrl} setFocusJob={setFocusJob} />
      <XssBuilder publicUrl={publicUrl} />
      <SqliBuilder />
      <Loot />
    </div>
  )
}
