import React, { useEffect, useState, useCallback } from 'react'
import { api } from '../api'
import { Card, Field } from '../ui'

const SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3 }
const TOOL_TABS = { exfil: 'Exfil Lab', cred: 'Credential Lab', recon: 'Recon' }

function TunnelBuilder({ conn, creds, onStart, onSshExec, onPgProbe, onCapture, onAnalyze, onClose }) {
  const [lport, setLport] = useState(conn.port)
  const [rport, setRport] = useState(conn.port)
  const [err, setErr] = useState(null)
  const [su, setSu] = useState({ username: '', password: '', command: 'id' })
  const [sout, setSout] = useState(null)
  const [srun, setSrun] = useState(false)
  const [pg, setPg] = useState({ username: 'webadmin', password: '', dbname: '' })
  const [pgout, setPgout] = useState(null)
  const [pgrun, setPgrun] = useState(false)
  const [cap, setCap] = useState({ duration: 20 })
  const [capout, setCapout] = useState(null)
  const [caprun, setCaprun] = useState(false)
  const isSsh = conn.service === 'ssh' || conn.port === 22
  const isPg = conn.service === 'postgresql' || conn.port === 5432
  const capture = async () => {
    setCaprun(true); setCapout(null)
    try { setCapout(await onCapture({ duration: Number(cap.duration) })) }
    catch (e) { setCapout({ error: e.message }) }
    finally { setCaprun(false) }
  }
  const pgProbe = async () => {
    setPgrun(true); setPgout(null)
    try { setPgout(await onPgProbe({ username: pg.username, db_password: pg.password, dbname: pg.dbname || undefined })) }
    catch (e) { setPgout({ error: e.message }) }
    finally { setPgrun(false) }
  }
  const start = (direction, bind_port) => async () => {
    setErr(null)
    try { await onStart({ ...creds, direction, ip: conn.ip, port: conn.port, bind_port: Number(bind_port) }) }
    catch (e) { setErr(e.message) }
  }
  const sshRun = async () => {
    setSrun(true); setSout(null)
    try { setSout(await onSshExec({ username: su.username, device_password: su.password, command: su.command })) }
    catch (e) { setSout({ error: e.message }) }
    finally { setSrun(false) }
  }
  return (
    <div className="card" style={{ marginTop: 8, borderColor: 'var(--accent)' }}>
      <div className="row" style={{ justifyContent: 'space-between' }}>
        <b className="mono">Tunnel to {conn.ip}:{conn.port}{conn.service ? ` (${conn.service})` : ''}</b>
        <button className="linkbtn" onClick={onClose}>close</button>
      </div>
      <div className="grid2" style={{ marginTop: 8 }}>
        <div>
          <div className="mono" style={{ fontSize: 12, marginBottom: 4 }}>Local forward (-L) — reach it at localhost:&lt;port&gt;</div>
          <div className="row">
            <input className="in" style={{ maxWidth: 110 }} type="number" value={lport} onChange={(e) => setLport(e.target.value)} />
            <button className="btn primary" onClick={start('L', lport)}>Start -L</button>
          </div>
        </div>
        <div>
          <div className="mono" style={{ fontSize: 12, marginBottom: 4 }}>Remote forward (-R) — expose on jump:&lt;port&gt;</div>
          <div className="row">
            <input className="in" style={{ maxWidth: 110 }} type="number" value={rport} onChange={(e) => setRport(e.target.value)} />
            <button className="btn" onClick={start('R', rport)}>Start -R</button>
          </div>
          <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>
            -R resolves the destination from this server's side; use -L for hosts only the jump box can reach.
          </div>
        </div>
      </div>
      {err && <div className="out" style={{ color: 'var(--err)' }}>{err}</div>}

      {isSsh && (
        <div style={{ marginTop: 10, borderTop: '1px solid var(--border)', paddingTop: 10 }}>
          <div className="mono" style={{ fontSize: 12, marginBottom: 6 }}>
            ⇅ SSH detected — log in to {conn.ip} (via the jump host) and run a command.</div>
          <div className="grid2">
            <Field label="Device username">
              <input className="in" value={su.username} onChange={(e) => setSu({ ...su, username: e.target.value })} placeholder="webadmin" autoComplete="off" /></Field>
            <Field label="Device password">
              <input className="in" type="password" value={su.password} onChange={(e) => setSu({ ...su, password: e.target.value })} autoComplete="off" /></Field>
            <Field label="Command">
              <input className="in" value={su.command} onChange={(e) => setSu({ ...su, command: e.target.value })} placeholder="id" /></Field>
          </div>
          <div className="row">
            <button className="btn primary" onClick={sshRun} disabled={srun || !su.username || !su.password}>
              {srun ? 'connecting…' : 'Connect & run'}</button>
          </div>
          {sout?.error && <div className="out" style={{ color: 'var(--err)' }}>{sout.error}</div>}
          {sout && !sout.error && (
            <div style={{ marginTop: 6 }}>
              <div className={sout.ok ? 'pill running' : 'pill stopped'}>{sout.ok ? 'login OK' : `failed (rc ${sout.returncode})`}</div>
              {sout.stdout && <pre className="out" style={{ marginTop: 6 }}>{sout.stdout}</pre>}
              {sout.stderr && <pre className="out" style={{ color: 'var(--err)' }}>{sout.stderr}</pre>}
              {sout.interactive && (
                <div className="muted mono" style={{ fontSize: 11, marginTop: 4 }}>
                  interactive shell → run in a terminal: <b>{sout.interactive}</b></div>
              )}
            </div>
          )}
        </div>
      )}

      {isPg && (
        <div style={{ marginTop: 10, borderTop: '1px solid var(--border)', paddingTop: 10 }}>
          <div className="mono" style={{ fontSize: 12, marginBottom: 6 }}>
            🗄 PostgreSQL detected — read-only enumeration of {conn.ip} (via the jump host).</div>
          <div className="grid2">
            <Field label="DB username">
              <input className="in" value={pg.username} onChange={(e) => setPg({ ...pg, username: e.target.value })} autoComplete="off" /></Field>
            <Field label="DB password">
              <input className="in" type="password" value={pg.password} onChange={(e) => setPg({ ...pg, password: e.target.value })} autoComplete="off" /></Field>
            <Field label="Database (blank = same as username)">
              <input className="in" value={pg.dbname} onChange={(e) => setPg({ ...pg, dbname: e.target.value })} placeholder={pg.username} /></Field>
          </div>
          <div className="row">
            <button className="btn primary" onClick={pgProbe} disabled={pgrun || !pg.username || !pg.password}>
              {pgrun ? 'probing…' : 'Probe Postgres'}</button>
          </div>
          {pgout?.error && <div className="out" style={{ color: 'var(--err)' }}>{pgout.error}</div>}
          {pgout?.results && <PgResults results={pgout.results} target={pgout.target} tableData={pgout.table_data} />}
        </div>
      )}

      <div style={{ marginTop: 10, borderTop: '1px solid var(--border)', paddingTop: 10 }}>
        <div className="mono" style={{ fontSize: 12, marginBottom: 6 }}>
          📡 Capture traffic — tcpdump on the jump host, filtered to {conn.ip}:{conn.port}
          {conn.service === 'telnet' ? ' (telnet is plaintext — creds visible)' : ''}.</div>
        <div className="row">
          <label className="muted" style={{ fontSize: 12 }}>duration (s)</label>
          <input className="in" style={{ maxWidth: 90 }} type="number" min="2" max="120"
            value={cap.duration} onChange={(e) => setCap({ duration: e.target.value })} />
          <button className="btn primary" onClick={capture} disabled={caprun}>
            {caprun ? `capturing ${cap.duration}s…` : 'Capture pcap'}</button>
        </div>
        {capout?.error && <div className="out" style={{ color: 'var(--err)' }}>{capout.error}</div>}
        {capout?.ok && (
          <div className="row" style={{ marginTop: 6 }}>
            <span className="pill running">{capout.filename} · {(capout.bytes / 1024).toFixed(1)} KB</span>
            <span className="muted mono" style={{ fontSize: 11 }}>{capout.filter}</span>
            <button className="btn" onClick={() => onAnalyze(capout.capture_id)}>Analyze in Recon →</button>
          </div>
        )}
      </div>
    </div>
  )
}

function cellText(v) {
  if (v === null || v === undefined) return '∅'
  if (typeof v === 'object') return JSON.stringify(v)
  return String(v)
}

function DataTable({ t }) {
  const cols = t.rows.length ? Array.from(t.rows.reduce((s, r) => { Object.keys(r).forEach((k) => s.add(k)); return s }, new Set())) : []
  return (
    <div style={{ marginBottom: 12 }}>
      <div className="mono" style={{ fontSize: 12, marginBottom: 2 }}>
        {t.db}.{t.schema}.{t.table} <span className="muted">— {t.rows.length} row(s){t.truncated ? '+ (capped)' : ''}</span></div>
      {t.rows.length === 0 ? <div className="muted" style={{ fontSize: 12 }}>(empty)</div> : (
        <div style={{ overflowX: 'auto' }}>
          <table className="tbl">
            <thead><tr>{cols.map((c) => <th key={c}>{c}</th>)}</tr></thead>
            <tbody>
              {t.rows.map((r, i) => (
                <tr key={i}>{cols.map((c) => <td key={c} className="mono" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{cellText(r[c])}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

function PgResults({ results, target, tableData }) {
  const sect = (label, name, render) => {
    const r = results[name]
    if (!r) return null
    return (
      <div style={{ marginBottom: 8 }}>
        <div className="mono" style={{ fontSize: 12, marginBottom: 2 }}>{label}</div>
        {r.error ? <div className="muted" style={{ fontSize: 12 }}>— {r.error}</div> : render(r.rows || [])}
      </div>
    )
  }
  const list = (rows) => rows.length
    ? <div className="mono muted" style={{ fontSize: 12 }}>{rows.join(', ')}</div>
    : <div className="muted" style={{ fontSize: 12 }}>(none)</div>
  return (
    <div style={{ marginTop: 6 }}>
      <div className="pill running" style={{ marginBottom: 8 }}>connected · {target}</div>
      {sect('version', 'version', (rows) => <div className="mono muted" style={{ fontSize: 12 }}>{rows[0]}</div>)}
      {sect('current user | session user | database', 'whoami', (rows) =>
        <div className="mono" style={{ fontSize: 12 }}>{(rows[0] || '').replace(/\|/g, '  ·  ')}</div>)}
      {sect('server bound address', 'bound_addr', (rows) => <div className="mono" style={{ fontSize: 12 }}>{rows[0]}</div>)}
      {sect('databases', 'databases', list)}
      <div style={{ marginBottom: 8 }}>
        <div className="mono" style={{ fontSize: 13, marginBottom: 4, fontWeight: 600 }}>
          Table data — {(tableData || []).length} table(s)</div>
        {(tableData || []).length === 0
          ? <div className="muted" style={{ fontSize: 12 }}>(no tables found in any database)</div>
          : (tableData || []).map((t) => <DataTable key={`${t.db}.${t.schema}.${t.table}`} t={t} />)}
      </div>
      {sect('extensions', 'extensions', list)}
      {sect('foreign servers (FDW — possible further hops)', 'foreign_servers', (rows) =>
        rows.length ? <div className="mono" style={{ fontSize: 12 }}>{rows.map((r) => r.replace('|', ' / ')).join(', ')}</div>
          : <div className="muted" style={{ fontSize: 12 }}>(none)</div>)}
      {sect('connected client addresses (other hosts talking to this DB)', 'client_addrs', list)}
    </div>
  )
}

function PivotScan({ nav, setFocusJob }) {
  const [v, setV] = useState({ ssh_target: 'dhpr4013@labs.csci3403.com', password: '', targets: '172.24.2.0/24' })
  const [res, setRes] = useState(null)
  const [err, setErr] = useState(null)
  const [busy, setBusy] = useState(false)
  const [sel, setSel] = useState(null)       // {ip, port, service} selected for forwarding
  const [tunnels, setTunnels] = useState([])  // started forwards
  const set = (k) => (e) => setV((s) => ({ ...s, [k]: e.target.value }))

  // Reattach to still-running tunnels so they survive leaving/returning to the tab.
  const loadTunnels = useCallback(async () => {
    try {
      const all = (await api('/jobs')).jobs || []
      const fwd = all.filter((j) => j.kind === 'ssh-fwd' && j.status === 'running').map((j) => {
        let m = {}; try { m = JSON.parse(j.meta_json || '{}') } catch { /* */ }
        return { job_id: j.id, direction: m.direction, ip: m.ip, port: m.port, bind_port: m.bind_port, service: m.service }
      })
      setTunnels(fwd)
    } catch { /* */ }
  }, [])
  useEffect(() => { loadTunnels(); const id = setInterval(loadTunnels, 4000); return () => clearInterval(id) }, [loadTunnels])

  const run = async () => {
    setErr(null); setRes(null); setSel(null); setBusy(true)
    try { setRes(await api('/recon/pivot-nmap', v)) }
    catch (e) { setErr(e.message) }
    finally { setBusy(false) }
  }

  const startForward = async (body) => {
    const r = await api('/recon/pivot-forward', { ssh_target: v.ssh_target, password: v.password, service: sel?.service, ...body })
    setTunnels((t) => [{ ...r, service: sel?.service }, ...t.filter((x) => x.job_id !== r.job_id)])
    if (setFocusJob) setFocusJob(r.job_id)   // point the live console at this tunnel
    setSel(null)
  }
  const stopTunnel = async (jobId) => {
    try { await api(`/jobs/${jobId}/stop`, {}) } catch { /* */ }
    setTunnels((t) => t.filter((x) => x.job_id !== jobId))
  }
  const linkFor = (t) => {
    if (t.direction !== 'L') return null
    const scheme = t.service === 'http' ? 'http' : t.service === 'https' ? 'https' : null
    return scheme ? `${scheme}://localhost:${t.bind_port}` : `localhost:${t.bind_port}`
  }

  return (
    <Card title="SSH pivot scan (nmap from a jump host)"
      sub="SSH into a host and run nmap -sV over an internal range reachable only from there">
      <div className="warnbox">The internal range is scanned from <b>inside</b> the jump host. Your
        password is sent to the backend only to run this command and is never stored or logged.</div>
      <div className="grid2">
        <Field label="SSH target (user@host)">
          <input className="in" value={v.ssh_target} onChange={set('ssh_target')} placeholder="user@host" /></Field>
        <Field label="SSH password">
          <input className="in" type="password" value={v.password} onChange={set('password')} autoComplete="off" /></Field>
        <Field label="Internal targets (IP / CIDR / a.b.c.0-254; space-separated for several)">
          <input className="in" value={v.targets} onChange={set('targets')} placeholder="172.24.2.0/24" /></Field>
      </div>
      <div className="row">
        <button className="btn primary" onClick={run} disabled={busy || !v.password}>
          {busy ? 'Scanning over SSH… (can take a few minutes)' : 'Run nmap via SSH'}</button>
      </div>
      {err && <div className="out" style={{ color: 'var(--err)' }}>{err}</div>}
      {tunnels.length > 0 && (
        <div style={{ marginTop: 12 }}>
          <h3 style={{ marginBottom: 4 }}>Active tunnels</h3>
          <div className="muted" style={{ fontSize: 12, marginBottom: 6 }}>
            These keep running if you leave the tab. Click <b>Logs</b> to stream a tunnel's output in the console on the right.</div>
          {tunnels.map((t) => {
            const link = linkFor(t)
            return (
              <div key={t.job_id} className="row" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                <span className="mono" style={{ fontSize: 12 }}>
                  job #{t.job_id} · {t.direction === 'L' ? '-L' : '-R'} {t.bind_port} → {t.ip}:{t.port}
                  {link && (t.direction === 'L') && <> · {/^https?:/.test(link)
                    ? <a href={link} target="_blank" rel="noreferrer">{link}</a> : link}</>}
                </span>
                <span className="row">
                  <button className="linkbtn" onClick={() => setFocusJob && setFocusJob(t.job_id)}>Logs</button>
                  <button className="linkbtn" onClick={() => nav && nav('jobs', { jobId: t.job_id })}>Jobs →</button>
                  <button className="btn danger" onClick={() => stopTunnel(t.job_id)}>Stop</button>
                </span>
              </div>
            )
          })}
        </div>
      )}
      {res && (
        <div style={{ marginTop: 12 }}>
          <div className="row" style={{ gap: 14, marginBottom: 10 }}>
            <span className="pill">{res.host_count} host(s) up</span>
            <span className="pill">{res.port_count} open port(s)</span>
            <span className="pill mono">{res.targets}</span>
          </div>
          <div className="muted" style={{ fontSize: 12, marginBottom: 8 }}>Click a port to open an SSH tunnel to it.</div>
          {res.services?.length ? res.services.map((s) => (
            <div key={s.ip} style={{ marginBottom: 10 }}>
              <div className="mono" style={{ marginBottom: 2 }}>{s.ip}{s.hostname ? ` (${s.hostname})` : ''}</div>
              <table className="tbl">
                <thead><tr><th>port</th><th>proto</th><th>service</th><th>product / version</th></tr></thead>
                <tbody>
                  {s.ports.map((p) => {
                    const on = sel && sel.ip === s.ip && sel.port === p.port
                    return (
                      <tr key={p.port} onClick={() => setSel(on ? null : { ip: s.ip, port: p.port, service: p.service })}
                        style={{ cursor: 'pointer', background: on ? 'var(--sel, rgba(120,160,255,.12))' : undefined }}>
                        <td className="mono">{p.port}</td>
                        <td className="mono muted">{p.proto}</td>
                        <td className="mono">{p.service || '—'}</td>
                        <td className="mono muted">{[p.product, p.version].filter(Boolean).join(' ') || '—'}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )) : <div className="muted">Hosts are up but no open ports were found in the top-100 set.</div>}
          {sel && (
            <TunnelBuilder conn={sel} creds={{ ssh_target: v.ssh_target, password: v.password }}
              onStart={startForward}
              onSshExec={(body) => api('/recon/ssh-exec', { ssh_target: v.ssh_target, password: v.password, ip: sel.ip, port: sel.port, ...body })}
              onPgProbe={(body) => api('/recon/pg-probe', { ssh_target: v.ssh_target, password: v.password, ip: sel.ip, port: sel.port, ...body })}
              onCapture={(body) => api('/recon/pivot-capture', { ssh_target: v.ssh_target, password: v.password, ip: sel.ip, port: sel.port, ...body })}
              onAnalyze={(capId) => nav && nav('recon', { captureId: capId })}
              onClose={() => setSel(null)} />
          )}
        </div>
      )}
    </Card>
  )
}

function ScanResult({ state, nav }) {
  if (state.status === 'idle') return <div className="card muted">No scan yet — enter a URL above and press Scan.</div>
  if (state.status === 'running') return <div className="card">Scanning… watch the live log stream on the right.</div>
  if (state.status === 'error')
    return (
      <div>
        <div className="warnbox">{state.error}</div>
        <p className="muted">Active probes are for targets you have permission to test.</p>
      </div>
    )

  const { summary, findings = [] } = state
  const sorted = [...findings].sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity])
  const counts = findings.reduce((m, f) => ((m[f.severity] = (m[f.severity] || 0) + 1), m), {})

  return (
    <div>
      <h3 className="mono" style={{ marginBottom: 6 }}>
        {summary.target}
        {summary.ip && <span className="pill mono" style={{ marginLeft: 8 }}>
          IP {summary.ip}{summary.ips?.length > 1 ? ` (+${summary.ips.length - 1})` : ''}</span>}
        {summary.provider?.name && summary.provider.name !== 'Unknown' &&
          <span className="pill" style={{ marginLeft: 8 }}>☁ {summary.provider.name}
            {summary.provider.fronted_by && ` (via ${summary.provider.fronted_by})`}</span>}
      </h3>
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
              {summary.host || '—'} → {summary.ips?.length ? summary.ips.join(', ') : (summary.ip || 'unresolved')}<br />
              {summary.provider && <>provider: {summary.provider.name}
                {summary.provider.fronted_by && ` · fronted by ${summary.provider.fronted_by}`}
                {summary.provider.network && ` · net ${summary.provider.network}`}
                {summary.provider.ptr && ` · ptr ${summary.provider.ptr}`}<br /></>}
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
                <button className="linkbtn" onClick={() => nav(f.tool_ref)}>Open in {TOOL_TABS[f.tool_ref]} →</button>
              )}
            </div>
            {f.detail && <div className="fdetail">{f.detail}</div>}
            {f.evidence && <div className="fev">{f.evidence}</div>}
          </div>
        ))}
        {findings.length === 0 && <div className="muted">No findings.</div>}
      </div>

      {summary.network_scan && (
        <div className="card">
          <h3>Local network hosts ({summary.network_scan.hosts?.length || 0})</h3>
          <div className="sub">Ping sweep of this machine's subnet(s): {
            (summary.network_scan.subnets || []).map((r) => `${r.cidr} [${r.min}–${r.max}]`).join(', ') || '—'}</div>
          {summary.network_scan.hosts?.length ? (
            <table className="tbl">
              <thead><tr><th>IP</th><th>hostname (PTR)</th></tr></thead>
              <tbody>
                {summary.network_scan.hosts.map((h) => (
                  <tr key={h.ip}><td className="mono">{h.ip}</td><td className="mono muted">{h.hostname || '—'}</td></tr>
                ))}
              </tbody>
            </table>
          ) : <div className="muted">No responding hosts found.</div>}

          {summary.network_scan.services?.length > 0 && (
            <div style={{ marginTop: 14 }}>
              <h3 style={{ marginBottom: 4 }}>Open ports &amp; services (nmap -sV)</h3>
              {summary.network_scan.services.map((s) => (
                <div key={s.ip} style={{ marginBottom: 10 }}>
                  <div className="mono" style={{ marginBottom: 2 }}>{s.ip}</div>
                  <table className="tbl">
                    <thead><tr><th>port</th><th>proto</th><th>service</th><th>product / version</th></tr></thead>
                    <tbody>
                      {s.ports.map((p) => (
                        <tr key={p.port}>
                          <td className="mono">{p.port}</td>
                          <td className="mono muted">{p.proto}</td>
                          <td className="mono">{p.service || '—'}</td>
                          <td className="mono muted">{[p.product, p.version].filter(Boolean).join(' ') || '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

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

export default function ScannerPanel({ nav, setFocusJob, setFocusScan }) {
  const [url, setUrl] = useState('')
  const [mode, setMode] = useState('passive')
  const [state, setState] = useState({ status: 'idle' })

  const doScan = async () => {
    if (!url.trim()) return
    setState({ status: 'running' })
    try {
      const res = await api('/scan', { url: url.trim(), mode, authorized: mode === 'active' })
      setFocusScan(res.scan_id)
      setState({ status: 'done', ...res })
    } catch (e) {
      setState({ status: 'error', error: e.message, scanId: e.data?.scan_id })
      if (e.data?.scan_id) setFocusScan(e.data.scan_id)
    }
  }

  return (
    <div>
      <h2 className="pt">Website scanner</h2>
      <p className="ptsub">Enter a target URL. Passive mode is safe to run anywhere; Active mode sends
        benign probes (and a local-network sweep) and is for authorized pentests only.</p>

      <Card title="Target">
        <div className="row">
          <input className="in" style={{ flex: 1, minWidth: 220 }} type="text"
            placeholder="target URL  e.g. example.com" value={url}
            onChange={(e) => setUrl(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && doScan()} />
          <select className="in" style={{ maxWidth: 240 }} value={mode} onChange={(e) => setMode(e.target.value)}>
            <option value="passive">Passive — safe, read-only</option>
            <option value="active">Active — authorized pentest</option>
          </select>
          <button className="btn primary" onClick={doScan} disabled={state.status === 'running'}>
            {state.status === 'running' ? 'Scanning…' : 'Scan'}</button>
        </div>
        {mode === 'active' && (
          <div className="authbar" style={{ marginTop: 10 }}>
            ⚠ <b>Active mode = authorized pentest.</b> It sends live probes to the target and ping-sweeps
            this machine's local subnets. Running it means you confirm you have permission to actively test.
          </div>
        )}
      </Card>

      <ScanResult state={state} nav={nav} />

      <PivotScan nav={nav} setFocusJob={setFocusJob} />
    </div>
  )
}
