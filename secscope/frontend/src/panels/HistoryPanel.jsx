import React, { useEffect, useState, useCallback } from 'react'
import { api } from '../api'

export default function HistoryPanel({ setFocusScan }) {
  const [data, setData] = useState({ scans: [], tool_runs: [], jobs: [] })
  const [detail, setDetail] = useState(null)
  const refresh = useCallback(async () => { try { setData(await api('/history')) } catch { /* */ } }, [])
  useEffect(() => { refresh() }, [refresh])

  const openScan = async (id) => {
    setFocusScan(id)
    try { setDetail(await api(`/scan/${id}`)) } catch { /* */ }
  }

  return (
    <div>
      <h2 className="pt">History — past hacks</h2>
      <p className="ptsub">Every scan, tool run and job is persisted in SQLite. Click a scan to reload
        its full report and stream its saved logs in the console.</p>

      <div className="card">
        <h3>Scans</h3>
        <table className="tbl">
          <thead><tr><th>#</th><th>target</th><th>mode</th><th>grade</th><th>score</th><th>status</th><th>when</th></tr></thead>
          <tbody>
            {data.scans.length === 0 && <tr><td colSpan={7} className="muted">none yet</td></tr>}
            {data.scans.map((s) => (
              <tr key={s.id} onClick={() => openScan(s.id)}>
                <td>{s.id}</td><td className="mono">{s.target_url}</td><td>{s.mode}</td>
                <td><b>{s.grade || '—'}</b></td><td>{s.score ?? '—'}</td>
                <td><span className={`pill ${s.status}`}>{s.status}</span></td>
                <td className="mono muted">{(s.created_at || '').replace('T', ' ')}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {detail && (
        <div className="card">
          <h3>Scan #{detail.scan.id} — {detail.scan.target_url}</h3>
          <div className="sub">grade {detail.scan.grade} · {detail.findings.length} findings</div>
          {detail.findings.map((f) => (
            <div className="finding" key={f.id}>
              <div className="fhead">
                <span className={`sev sev-${f.severity}`}>{f.severity}</span>
                <span className="ftitle">{f.title}</span><span className="cat">{f.category}</span>
              </div>
              {f.detail && <div className="fdetail">{f.detail}</div>}
              {f.evidence && <div className="fev">{f.evidence}</div>}
            </div>
          ))}
        </div>
      )}

      <div className="grid2">
        <div className="card">
          <h3>Tool runs</h3>
          <table className="tbl">
            <thead><tr><th>#</th><th>tool</th><th>status</th><th>ms</th></tr></thead>
            <tbody>
              {data.tool_runs.slice(0, 25).map((t) => (
                <tr key={t.id}><td>{t.id}</td><td className="mono">{t.tool}</td>
                  <td><span className={`pill ${t.status}`}>{t.status}</span></td><td>{t.duration_ms ?? '—'}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="card">
          <h3>Jobs</h3>
          <table className="tbl">
            <thead><tr><th>#</th><th>kind</th><th>target</th><th>status</th></tr></thead>
            <tbody>
              {data.jobs.slice(0, 25).map((j) => (
                <tr key={j.id}><td>{j.id}</td><td className="mono">{j.kind}</td>
                  <td className="mono">{j.target || '—'}</td><td><span className={`pill ${j.status}`}>{j.status}</span></td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
