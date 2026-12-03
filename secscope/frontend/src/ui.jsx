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

export function Out({ data }) {
  if (data === undefined || data === null) return null
  const text = typeof data === 'string' ? data : JSON.stringify(data, null, 2)
  return <pre className="out">{text}</pre>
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
