import React, { useState } from 'react'
import { api } from './api'

export function Card({ title, sub, children }) {
  return (
    <div className="card">
      {title && <h3>{title}</h3>}
      {sub && <div className="sub">{sub}</div>}
      {children}
    </div>
  )
}

export function Field({ label, children }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
    </label>
  )
}

function prettyKey(k) {
  return String(k).replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
}

function CopyBtn({ text }) {
  const [done, setDone] = useState(false)
  return (
    <button className="copybtn" title="Copy to clipboard" onClick={async (e) => {
      e.preventDefault()
      try { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1200) } catch { /* */ }
    }}>{done ? '✓ copied' : 'copy'}</button>
  )
}

// Render one value as a labeled box; recurse for nested objects/arrays.
function ResultBox({ label, value }) {
  if (value === null || value === undefined) {
    return (
      <div className="resbox">
        <div className="resbox-head"><span className="resbox-label">{prettyKey(label)}</span></div>
        <div className="resbox-val muted">—</div>
      </div>
    )
  }
  if (typeof value === 'object') {
    const entries = Array.isArray(value)
      ? value.map((v, i) => [i, v])
      : Object.entries(value)
    return (
      <div className="resbox">
        <div className="resbox-head"><span className="resbox-label">{prettyKey(label)}</span></div>
        <div className="resbox-nest">
          {entries.length === 0 && <div className="resbox-val muted">(empty)</div>}
          {entries.map(([k, v]) => <ResultBox key={k} label={Array.isArray(value) ? `#${Number(k) + 1}` : k} value={v} />)}
        </div>
      </div>
    )
  }
  const text = String(value)
  const copyable = typeof value === 'string' && text.length > 3
  return (
    <div className="resbox">
      <div className="resbox-head">
        <span className="resbox-label">{prettyKey(label)}</span>
        {copyable && <CopyBtn text={text} />}
      </div>
      <div className="resbox-val mono">{text}</div>
    </div>
  )
}

export function Out({ data }) {
  if (data === undefined || data === null) return null
  if (typeof data === 'string') {
    return (
      <div className="resboxes">
        <div className="resbox">
          <div className="resbox-head"><span className="resbox-label">Result</span><CopyBtn text={data} /></div>
          <div className="resbox-val mono">{data}</div>
        </div>
      </div>
    )
  }
  if (typeof data !== 'object') return <div className="resboxes"><div className="resbox"><div className="resbox-val mono">{String(data)}</div></div></div>
  const entries = Array.isArray(data) ? data.map((v, i) => [i, v]) : Object.entries(data)
  return (
    <div className="resboxes">
      {entries.map(([k, v]) => <ResultBox key={k} label={Array.isArray(data) ? `#${Number(k) + 1}` : k} value={v} />)}
    </div>
  )
}

// A self-contained form that POSTs and shows the result/error.
export function Runner({ title, sub, fields, path, buildBody, buttonLabel = 'Run', transform }) {
  const [vals, setVals] = useState(() =>
    Object.fromEntries(fields.map((f) => [f.key, f.default ?? '']))
  )
  const [out, setOut] = useState(null)
  const [err, setErr] = useState(null)
  const [busy, setBusy] = useState(false)

  const set = (k, v) => setVals((s) => ({ ...s, [k]: v }))

  const run = async () => {
    setBusy(true); setErr(null); setOut(null)
    try {
      const body = buildBody ? buildBody(vals) : vals
      const res = await api(path, body)
      setOut(transform ? transform(res) : (res.result ?? res))
    } catch (e) {
      setErr(e.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title={title} sub={sub}>
      {fields.map((f) => (
        <Field key={f.key} label={f.label}>
          {f.type === 'textarea' ? (
            <textarea className="in" rows={f.rows || 3} value={vals[f.key]}
              placeholder={f.placeholder} onChange={(e) => set(f.key, e.target.value)} />
          ) : f.type === 'select' ? (
            <select className="in" value={vals[f.key]} onChange={(e) => set(f.key, e.target.value)}>
              {f.options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          ) : (
            <input className="in" type={f.type || 'text'} value={vals[f.key]}
              placeholder={f.placeholder} onChange={(e) => set(f.key, e.target.value)} />
          )}
        </Field>
      ))}
      <div className="row">
        <button className="btn primary" onClick={run} disabled={busy}>{busy ? '…' : buttonLabel}</button>
      </div>
      {err && <div className="out" style={{ color: 'var(--err)' }}>{err}</div>}
      <Out data={out} />
    </Card>
  )
}
