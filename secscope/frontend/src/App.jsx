import React, { useState, useCallback } from 'react'
import LogConsole from './LogConsole'
import ScannerPanel from './panels/ScannerPanel'
import CryptoPanel from './panels/CryptoPanel'
import HashPanel from './panels/HashPanel'
import CredPanel from './panels/CredPanel'
import ExfilPanel from './panels/ExfilPanel'
import ReconPanel from './panels/ReconPanel'
import JobsPanel from './panels/JobsPanel'
import HistoryPanel from './panels/HistoryPanel'

const TABS = [
  { id: 'scanner', label: 'Scanner' },
  { id: 'crypto', label: 'Crypto Lab' },
  { id: 'hash', label: 'Hash / Password' },
  { id: 'cred', label: 'Credential Lab' },
  { id: 'exfil', label: 'Exfil Lab' },
  { id: 'recon', label: 'Recon' },
  { id: 'jobs', label: 'Jobs' },
  { id: 'history', label: 'History' },
]

export default function App() {
  const [tab, setTab] = useState('scanner')
  const [url, setUrl] = useState('')
  const [mode, setMode] = useState('passive')
  const [runSignal, setRunSignal] = useState(null)   // {url, mode, authorized}
  const [focusScan, setFocusScan] = useState(null)    // scan id for console filter
  const [focusJob, setFocusJob] = useState(null)      // job id for console filter

  // Choosing "Active" IS the authorization assertion — there is no separate checkbox.
  const triggerScan = useCallback(() => {
    if (!url.trim()) return
    setTab('scanner')
    setRunSignal({ url: url.trim(), mode, authorized: mode === 'active', ts: Date.now() })
  }, [url, mode])

  // let panels jump to a tab and focus the console on a job/scan
  const nav = useCallback((toTab, opts = {}) => {
    setTab(toTab)
    if (opts.scanId !== undefined) setFocusScan(opts.scanId)
    if (opts.jobId !== undefined) setFocusJob(opts.jobId)
  }, [])

  const shared = { nav, setFocusJob, setFocusScan }

  return (
    <div className="app">
      <div className="topbar">
        <div className="brand">SecScope<span>Dhilon's Website Pentester</span></div>
        <input type="text" placeholder="target URL  e.g. example.com"
          value={url} onChange={(e) => setUrl(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && triggerScan()} />
        <select value={mode} onChange={(e) => setMode(e.target.value)}
          title={mode === 'active'
            ? 'Active sends probes to the target — only run it on systems you are authorized to pentest'
            : 'Passive only reads the normal page response — safe anywhere'}>
          <option value="passive">Passive — safe, read-only</option>
          <option value="active">Active — authorized pentest</option>
        </select>
        <button className="btn primary" onClick={triggerScan}>Scan</button>
      </div>
      {mode === 'active' && (
        <div className="authbar">
          ⚠ <b>Active mode = authorized pentest.</b> It sends live probes (reflected-XSS marker,
          sensitive-path requests) to the target. Running it means you confirm you have permission
          to actively test this site.
        </div>
      )}

      <div className="tabs">
        {TABS.map((t) => (
          <div key={t.id} className={`tab ${tab === t.id ? 'active' : ''}`} onClick={() => setTab(t.id)}>
            {t.label}
          </div>
        ))}
      </div>

      <div className="body">
        <div className="main">
          {tab === 'scanner' && <ScannerPanel runSignal={runSignal} {...shared} />}
          {tab === 'crypto' && <CryptoPanel {...shared} />}
          {tab === 'hash' && <HashPanel {...shared} />}
          {tab === 'cred' && <CredPanel {...shared} />}
          {tab === 'exfil' && <ExfilPanel {...shared} />}
          {tab === 'recon' && <ReconPanel {...shared} />}
          {tab === 'jobs' && <JobsPanel {...shared} />}
          {tab === 'history' && <HistoryPanel {...shared} />}
        </div>
        <LogConsole scanId={focusScan} jobId={focusJob} />
      </div>
    </div>
  )
}
