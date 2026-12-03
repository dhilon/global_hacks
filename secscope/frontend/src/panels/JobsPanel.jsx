import React, { useEffect, useState, useCallback } from 'react'
import { api } from '../api'

export default function JobsPanel({ setFocusJob }) {
  const [jobs, setJobs] = useState([])
  const refresh = useCallback(async () => { try { setJobs((await api('/jobs')).jobs) } catch { /* */ } }, [])
  useEffect(() => { refresh(); const id = setInterval(refresh, 2000); return () => clearInterval(id) }, [refresh])

  const stop = async (id) => { await api(`/jobs/${id}/stop`, {}); refresh() }

  return (
    <div>
      <h2 className="pt">Jobs</h2>
      <p className="ptsub">Every long-lived process the app launched (hydra, collector, listener,
        ngrok). Click a row to focus the live console on it.</p>
      <div className="card">
        <table className="tbl">
          <thead><tr><th>#</th><th>kind</th><th>target</th><th>pid</th><th>status</th><th>started</th><th>ended</th><th></th></tr></thead>
          <tbody>
            {jobs.length === 0 && <tr><td colSpan={8} className="muted">no jobs yet</td></tr>}
            {jobs.map((j) => (
              <tr key={j.id} onClick={() => setFocusJob(j.id)}>
                <td>{j.id}</td>
                <td className="mono">{j.kind}</td>
                <td className="mono">{j.target || '—'}</td>
                <td className="mono">{j.pid || '—'}</td>
                <td><span className={`pill ${j.status}`}>{j.status}</span></td>
                <td className="mono muted">{(j.created_at || '').replace('T', ' ')}</td>
                <td className="mono muted">{(j.ended_at || '').replace('T', ' ') || '—'}</td>
                <td>{j.status === 'running' && <button className="btn danger" onClick={(e) => { e.stopPropagation(); stop(j.id) }}>Stop</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
