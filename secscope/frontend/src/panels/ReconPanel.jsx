import React, { useState, useEffect, useCallback, useRef } from 'react'
import { api, apiUpload } from '../api'
import { Card } from '../ui'

function Summary({ res }) {
  return (
    <div className="row" style={{ gap: 14, marginBottom: 12 }}>
      <span className="pill">{res.format}</span>
      <span className="pill">{res.packets} packets</span>
      <span className="pill">{res.stream_count} streams</span>
      <span className="pill">{res.unique_src_ips} src IPs</span>
      <span className="pill">{res.unique_dst_ips} dst IPs</span>
      <span className="pill">{res.duration_sec}s</span>
    </div>
  )
}

function FollowViewer({ captureId, stream, onClose }) {
  const [data, setData] = useState(null)
  const [view, setView] = useState('convo')
  const [err, setErr] = useState(null)

  useEffect(() => {
    let dead = false
    setData(null); setErr(null)
    api('/recon/stream', { capture_id: captureId, stream_id: stream.stream_id })
      .then((r) => { if (!dead) setData(r.result) })
      .catch((e) => { if (!dead) setErr(e.message) })
    return () => { dead = true }
  }, [captureId, stream])

  if (err) return <div className="out" style={{ color: 'var(--err)' }}>{err}</div>
  if (!data) return <div className="muted">reassembling stream…</div>

  return (
    <div className="card" style={{ borderColor: 'var(--accent2)' }}>
      <div className="fhead" style={{ marginBottom: 8 }}>
        <h3 style={{ margin: 0 }}>Follow {data.proto} stream {data.stream_id}</h3>
        <span className="cat">{data.endpoint_a} ⇄ {data.endpoint_b}</span>
        <button className="linkbtn" onClick={onClose}>close ✕</button>
      </div>
      <div className="muted mono" style={{ fontSize: 12, marginBottom: 8 }}>
        client {data.client} · {data.packet_count} pkts ·
        <span style={{ color: 'var(--accent)' }}> {data.client_bytes} B →</span>
        <span style={{ color: 'var(--warn)' }}> ← {data.server_bytes} B</span>
        {data.truncated && <span style={{ color: 'var(--err)' }}> (truncated)</span>}
      </div>
      <div className="row" style={{ marginBottom: 8 }}>
        {[['convo', 'Conversation'], ['segments', 'By segment'],
          ['hexc', 'Hex · client→server'], ['hexs', 'Hex · server→client']].map(([k, lbl]) => (
          <button key={k} className={`btn ${view === k ? 'primary' : ''}`} onClick={() => setView(k)}>{lbl}</button>
        ))}
      </div>

      {view === 'convo' && <pre className="out" style={{ maxHeight: 360, color: 'var(--text)' }}>{data.ascii_combined || '(no payload bytes)'}</pre>}
      {view === 'hexc' && <pre className="out" style={{ maxHeight: 360, color: 'var(--accent)' }}>{data.hexdump_client || '(none)'}</pre>}
      {view === 'hexs' && <pre className="out" style={{ maxHeight: 360, color: 'var(--warn)' }}>{data.hexdump_server || '(none)'}</pre>}
      {view === 'segments' && (
        <div className="out" style={{ maxHeight: 360 }}>
          {data.segments.length === 0 && '(no payload-bearing packets)'}
          {data.segments.map((s, i) => (
            <div key={i} style={{ color: s.dir === 'c2s' ? 'var(--accent)' : 'var(--warn)', marginBottom: 4 }}>
              <span className="muted">{s.dir === 'c2s' ? '→ client' : '← server'} · {s.len}B · t={s.ts}</span>
              {'\n'}{s.text}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

export default function ReconPanel({ incomingCapture }) {
  const [captures, setCaptures] = useState([])
  const [capId, setCapId] = useState('sample')
  const [res, setRes] = useState(null)
  const [err, setErr] = useState(null)
  const [busy, setBusy] = useState(false)
  const [stream, setStream] = useState(null)
  const fileRef = useRef(null)

  const loadCaptures = useCallback(async () => {
    try { setCaptures((await api('/recon/captures')).captures) } catch { /* */ }
  }, [])
  useEffect(() => { loadCaptures() }, [loadCaptures])

  // A capture handed over from the Scanner's pivot capture: select + analyze it.
  useEffect(() => {
    if (!incomingCapture?.id) return
    setCapId(incomingCapture.id)
    loadCaptures()
    ;(async () => {
      setErr(null); setStream(null); setBusy(true)
      try { setRes((await api('/recon/pcap', { capture_id: incomingCapture.id })).result) }
      catch (e) { setErr(e.message); setRes(null) }
      finally { setBusy(false) }
    })()
  }, [incomingCapture, loadCaptures])

  const analyze = async (id = capId) => {
    setErr(null); setStream(null); setBusy(true)
    try { setRes((await api('/recon/pcap', { capture_id: id })).result) }
    catch (e) { setErr(e.message); setRes(null) }
    finally { setBusy(false) }
  }

  const onUpload = async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    setErr(null); setStream(null); setBusy(true); setRes(null)
    try {
      const up = await apiUpload('/recon/upload', file)
      await loadCaptures()
      setCapId(up.capture_id)
      await analyze(up.capture_id)
    } catch (e) { setErr(e.message) }
    finally { setBusy(false); if (fileRef.current) fileRef.current.value = '' }
  }

  return (
    <div>
      <h2 className="pt">Recon — packet capture</h2>
      <p className="ptsub">Upload a .pcap / .pcapng (or use the class ssh_capture.pcap), then follow any
        TCP/UDP stream to read the reassembled raw bytes like Wireshark.</p>

      <Card title="Capture">
        <div className="row" style={{ marginBottom: 10 }}>
          <select className="in" style={{ maxWidth: 360 }} value={capId} onChange={(e) => setCapId(e.target.value)}>
            {captures.map((c) => <option key={c.id} value={c.id}>{c.name} ({(c.size / 1024).toFixed(1)} KB)</option>)}
          </select>
          <button className="btn primary" onClick={() => analyze()} disabled={busy}>{busy ? '…' : 'Analyze'}</button>
          <label className="btn" style={{ cursor: 'pointer' }}>
            Upload pcap/pcapng
            <input ref={fileRef} type="file" accept=".pcap,.pcapng,.cap" style={{ display: 'none' }} onChange={onUpload} />
          </label>
        </div>
        {err && <div className="out" style={{ color: 'var(--err)' }}>{err}</div>}
        {res && <Summary res={res} />}
      </Card>

      {res && (
        <Card title={`Conversations (${res.streams?.length || 0})`} sub="Click a stream to follow it.">
          <table className="tbl">
            <thead><tr><th>#</th><th>proto</th><th>endpoint A</th><th>endpoint B</th><th>pkts</th><th>payload</th></tr></thead>
            <tbody>
              {(res.streams || []).map((s) => (
                <tr key={s.stream_id} onClick={() => setStream(s)}
                    style={stream?.stream_id === s.stream_id ? { background: 'var(--panel2)' } : undefined}>
                  <td>{s.stream_id}</td><td>{s.proto}</td>
                  <td className="mono">{s.endpoint_a}</td><td className="mono">{s.endpoint_b}</td>
                  <td>{s.packets}</td><td>{s.payload_bytes} B</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="muted" style={{ fontSize: 12, marginTop: 10 }}>{res.note}</div>
        </Card>
      )}

      {stream && <FollowViewer captureId={capId} stream={stream} onClose={() => setStream(null)} />}
    </div>
  )
}
