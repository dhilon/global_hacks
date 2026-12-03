import React, { useState, useRef, useEffect } from 'react'
import { api, apiUpload } from '../api'
import { Card, Field } from '../ui'

// hydra's supported services (from `hydra` usage), bracket/brace notations expanded.
// ssh is the default and listed first; the rest are alphabetical.
const HYDRA_SERVICES = [
  'ssh',
  'adam6500', 'asterisk', 'cisco', 'cisco-enable', 'cobaltstrike', 'cvs',
  'ftp', 'ftps',
  'http-head', 'https-head', 'http-get', 'https-get', 'http-post', 'https-post',
  'http-get-form', 'https-get-form', 'http-post-form', 'https-post-form',
  'http-proxy', 'http-proxy-urlenum',
  'icq', 'imap', 'imaps', 'irc',
  'ldap2', 'ldap2s', 'ldap3', 'ldap3s', 'ldap3-crammd5', 'ldap3-digestmd5',
  'mssql', 'mysql', 'nntp', 'oracle-listener', 'oracle-sid',
  'pcanywhere', 'pcnfs', 'pop3', 'pop3s', 'redis', 'rexec', 'rlogin', 'rpcap',
  'rsh', 'rtsp', 's7-300', 'sip', 'smb', 'smtp', 'smtps', 'smtp-enum', 'snmp',
  'socks5', 'sshkey', 'teamspeak', 'telnet', 'telnets', 'vmauthd', 'vnc', 'xmpp',
]

export default function CredPanel({ nav, setFocusJob }) {
  const [v, setV] = useState({ target: '', service: 'ssh', username: '', password: '', userlist: '', passlist: '', tasks: '' })
  const [lists, setLists] = useState({ userlist: null, passlist: null })  // {name, lines} per uploaded list
  const [job, setJob] = useState(null)
  const [jobStatus, setJobStatus] = useState(null)
  const [found, setFound] = useState(null)
  const [err, setErr] = useState(null)
  const fileRefs = { userlist: useRef(null), passlist: useRef(null) }
  const set = (k) => (e) => setV((s) => ({ ...s, [k]: e.target.value }))

  // Show the most recent hydra job (running or finished) when the tab loads.
  useEffect(() => {
    api('/jobs/latest/hydra').then((d) => {
      if (d.job) { setJob({ job_id: d.job.id, command_str: d.job.command_str }); setFocusJob(d.job.id) }
    }).catch(() => {})
  }, [setFocusJob])

  // Poll the attached job's status + any cracked credentials.
  useEffect(() => {
    if (!job) return
    let dead = false
    const tick = () => api(`/cred/hydra/result/${job.job_id}`).then((d) => {
      if (dead) return
      setJobStatus(d.job?.status)
      setFound(d.found || [])
    }).catch(() => {})
    tick()
    const id = setInterval(tick, 2500)
    return () => { dead = true; clearInterval(id) }
  }, [job])

  const running = !!job && (jobStatus ? jobStatus === 'running' : true)

  const onUploadList = (key) => async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    setErr(null)
    try {
      const res = await apiUpload('/cred/wordlist', file)
      setV((s) => ({ ...s, [key]: res.path }))
      setLists((s) => ({ ...s, [key]: { name: res.name, lines: res.lines } }))
    } catch (e) { setErr(e.message) }
  }
  const clearList = (key) => () => {
    setLists((s) => ({ ...s, [key]: null }))
    setV((s) => ({ ...s, [key]: '' }))
    if (fileRefs[key].current) fileRefs[key].current.value = ''
  }

  const body = () => {
    const b = { target: v.target, service: v.service }
    if (v.username) b.username = v.username
    else if (v.userlist) b.userlist = v.userlist
    if (v.password) b.password = v.password
    if (v.passlist) b.passlist = v.passlist
    if (v.tasks) b.tasks = Number(v.tasks)
    return b
  }

  // Clicking Run/Resume is the authorization assertion (no separate checkbox).
  const doRun = async () => {
    setErr(null); setJob(null); setJobStatus(null); setFound(null)
    try {
      const res = await api('/cred/hydra/run', { ...body(), authorized: true })
      setJob(res); setFocusJob(res.job_id)
    } catch (e) { setErr(e.message) }
  }
  const doStop = async () => { if (job) await api(`/jobs/${job.job_id}/stop`, {}) }
  const doResume = async () => {
    setErr(null); setJobStatus(null); setFound(null)
    try {
      const res = await api('/cred/hydra/resume', { authorized: true })
      setJob(res); setFocusJob(res.job_id)
    } catch (e) { setErr(e.message) }
  }

  return (
    <div>
      <h2 className="pt">Credential Lab — hydra</h2>
      <p className="ptsub">Live wrapper around hydra_brute_force.sh. Output streams to the console;
        resume uses the class hydra.restore.</p>

      <div className="warnbox">Running hydra is a real credential attack. Clicking <b>Run (live)</b>
        confirms this is an authorized pentest — only use it against targets you are permitted to test.</div>

      <Card title="Target">
        <div className="grid2">
          <Field label="Target host (no scheme)"><input className="in" value={v.target} onChange={set('target')} placeholder="100.64.255.184" /></Field>
          <Field label="Service">
            <select className="in" value={v.service} onChange={set('service')}>
              {HYDRA_SERVICES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>
          <Field label="Username (single, -l)"><input className="in" value={v.username} onChange={set('username')} placeholder="root  (leave blank to use a list)" /></Field>
          <Field label="Password (single, -p, optional)"><input className="in" value={v.password} onChange={set('password')} /></Field>
          <Field label="Username list">
            <div className="row">
              <label className="btn" style={{ cursor: 'pointer' }}>
                Upload .txt
                <input ref={fileRefs.userlist} type="file" accept=".txt,.lst,.dic,text/plain" style={{ display: 'none' }} onChange={onUploadList('userlist')} />
              </label>
              {lists.userlist
                ? <span className="pill running">{lists.userlist.name} · ~{lists.userlist.lines} entries</span>
                : <span className="muted" style={{ fontSize: 12 }}>none uploaded — using top-usernames-shortlist.txt (unless a single username is set)</span>}
              {lists.userlist && <button className="linkbtn" onClick={clearList('userlist')}>clear</button>}
            </div>
          </Field>
          <Field label="Password list">
            <div className="row">
              <label className="btn" style={{ cursor: 'pointer' }}>
                Upload .txt
                <input ref={fileRefs.passlist} type="file" accept=".txt,.lst,.dic,text/plain" style={{ display: 'none' }} onChange={onUploadList('passlist')} />
              </label>
              {lists.passlist
                ? <span className="pill running">{lists.passlist.name} · ~{lists.passlist.lines} entries</span>
                : <span className="muted" style={{ fontSize: 12 }}>none uploaded — using common_passwords.txt</span>}
              {lists.passlist && <button className="linkbtn" onClick={clearList('passlist')}>clear</button>}
            </div>
          </Field>
          <Field label="Parallel tasks -t (optional)"><input className="in" type="number" value={v.tasks} onChange={set('tasks')} /></Field>
        </div>
        <div className="row">
          <button className="btn primary" onClick={doRun} disabled={running}>Run (live)</button>
          <button className="btn" onClick={doResume} disabled={running} title="hydra -R from hydra.restore">Resume</button>
          {running && <button className="btn danger" onClick={doStop}>Stop</button>}
        </div>
        {running && <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>A hydra job is already running — stop it to start a new one.</div>}
        {err && <div className="out" style={{ color: 'var(--err)' }}>{err}</div>}
        {job && <>
          {job.command_str && <pre className="out">{job.command_str}</pre>}
          <div className="muted mono" style={{ marginTop: 8, fontSize: 12 }}>
            job #{job.job_id} · status {jobStatus || 'running'} → see Jobs tab or the live console.
            <button className="linkbtn" style={{ marginLeft: 8 }} onClick={() => nav('jobs', { jobId: job.job_id })}>Open in Jobs →</button>
          </div>
          {found && (
            <div className="resboxes">
              <div className="resbox">
                <div className="resbox-head"><span className="resbox-label">Found credentials ({found.length})</span></div>
                <div className="resbox-val mono">
                  {found.length === 0
                    ? (jobStatus === 'running' ? 'attacking…' : 'none found')
                    : found.map((f, i) => <div key={i}>{f}</div>)}
                </div>
              </div>
            </div>
          )}
        </>}
      </Card>
    </div>
  )
}
