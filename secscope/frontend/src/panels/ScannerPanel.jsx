import React, { useEffect, useState } from 'react'
import { api } from '../api'

const SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3 }
const TOOL_TABS = { exfil: 'Exfil Lab', cred: 'Credential Lab', recon: 'Recon' }

export default function ScannerPanel({ runSignal, setFocusScan, nav }) {
  const [state, setState] = useState({ status: 'idle' })

  useEffect(() => {
    if (!runSignal) return
    let cancelled = false
    ;(async () => {
      setState({ status: 'running' })
      try {
        const res = await api('/scan', {
          url: runSignal.url, mode: runSignal.mode, authorized: runSignal.authorized,
        })
        if (cancelled) return
        setFocusScan(res.scan_id)
        setState({ status: 'done', ...res })
      } catch (e) {
        if (cancelled) return
        setState({ status: 'error', error: e.message, scanId: e.data?.scan_id })
        if (e.data?.scan_id) setFocusScan(e.data.scan_id)
      }
    })()
    return () => { cancelled = true }
  }, [runSignal])

  if (state.status === 'idle')
    return (
      <div>
        <h2 className="pt">Website scanner</h2>
        <p className="ptsub">Type a target URL above and press Scan. Passive mode is safe to run
          anywhere; Active mode sends benign probes and is for authorized pentests only.</p>
        <div className="card muted">No scan yet.</div>
      </div>
    )

  if (state.status === 'running')
    return <div><h2 className="pt">Scanning…</h2><p className="ptsub">Watch the live log stream on the right.</p></div>

  if (state.status === 'error')
    return (
      <div>
        <h2 className="pt">Scan blocked</h2>
        <div className="warnbox">{state.error}</div>
        <p className="muted">Active probes are for targets you have permission to test.</p>
      </div>
    )

  const { summary, findings = [] } = state
  const sorted = [...findings].sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity])
  const counts = findings.reduce((m, f) => ((m[f.severity] = (m[f.severity] || 0) + 1), m), {})

  return (
    <div>
      <h2 className="pt">{summary.target}</h2>
      <p className="ptsub">{summary.mode} scan · {summary.active ? 'active probes ran' : 'passive only'} ·
        HTTP {summary.http?.status} · {summary.http?.bytes} bytes</p>

      <div className="card">
        <div className="scorecard">
          <div className={`dial grade-${summary.grade}`}>
            <div className="g">{summary.grade}</div>
            <div className="s">{summary.score}/100</div>
          </div>
          <div>
            <div className="row" style={{ gap: 14, marginBottom: 8 }}>
              {['high', 'medium', 'low', 'info'].map((s) => (
                <span key={s} className={`sev sev-${s}`}>{counts[s] || 0} {s}</span>
              ))}
            </div>
            <div className="muted mono" style={{ fontSize: 12 }}>
              server: {summary.http?.server || '—'} · powered-by: {summary.http?.powered_by || '—'}<br />
              TLS: {summary.tls ? (summary.tls.error ? `error (${summary.tls.error})`
                : `${summary.tls.issuer || '?'} · exp ${summary.tls.not_after || '?'}`) : 'n/a (http)'}
            </div>
          </div>
        </div>
      </div>

      <div className="card">
        <h3>Findings ({findings.length})</h3>
        <div className="sub">Each finding links to the CSCI 3403 tool that would exercise it.</div>
        {sorted.map((f, i) => (
          <div className="finding" key={i}>
            <div className="fhead">
              <span className={`sev sev-${f.severity}`}>{f.severity}</span>
              <span className="ftitle">{f.title}</span>
              <span className="cat">{f.category}</span>
              {f.tool_ref && TOOL_TABS[f.tool_ref] && (
                <button className="linkbtn" onClick={() => nav(f.tool_ref)}>
                  Open in {TOOL_TABS[f.tool_ref]} →
                </button>
              )}
            </div>
            {f.detail && <div className="fdetail">{f.detail}</div>}
            {f.evidence && <div className="fev">{f.evidence}</div>}
          </div>
        ))}
        {findings.length === 0 && <div className="muted">No findings.</div>}
      </div>

      <div className="card">
        <h3>Redirect chain / final URL</h3>
        <div className="mono muted" style={{ fontSize: 12 }}>
          {(summary.http?.redirects || []).map((r, i) => <div key={i}>→ {r}</div>)}
          <div>final: {summary.http?.final_url}</div>
        </div>
      </div>
    </div>
  )
}
