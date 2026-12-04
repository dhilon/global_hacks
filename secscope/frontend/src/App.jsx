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
  const [focusScan, setFocusScan] = useState(null)    // scan id for console filter
  const [focusJob, setFocusJob] = useState(null)      // job id for console filter
  const [incomingCapture, setIncomingCapture] = useState(null)  // {id, ts} for Recon

  // let panels jump to a tab and focus the console on a job/scan, or hand Recon a capture
  const nav = useCallback((toTab, opts = {}) => {
    setTab(toTab)
    if (opts.scanId !== undefined) setFocusScan(opts.scanId)
    if (opts.jobId !== undefined) setFocusJob(opts.jobId)
    if (opts.captureId !== undefined) setIncomingCapture({ id: opts.captureId, ts: Date.now() })
  }, [])

  const shared = { nav, setFocusJob, setFocusScan }

  return (
    <div className="app">
      <div className="topbar">
        <div className="brand">SecScope<span>Dhilon's Website Pentester</span></div>
      </div>

      <div className="tabs">
        {TABS.map((t) => (
          <div key={t.id} className={`tab ${tab === t.id ? 'active' : ''}`} onClick={() => setTab(t.id)}>
            {t.label}
          </div>
        ))}
      </div>

      <div className="body">
        <div className="main">
          {tab === 'scanner' && <ScannerPanel {...shared} />}
          {tab === 'crypto' && <CryptoPanel {...shared} />}
          {tab === 'hash' && <HashPanel {...shared} />}
          {tab === 'cred' && <CredPanel {...shared} />}
          {tab === 'exfil' && <ExfilPanel {...shared} />}
          {tab === 'recon' && <ReconPanel {...shared} incomingCapture={incomingCapture} />}
          {tab === 'jobs' && <JobsPanel {...shared} />}
          {tab === 'history' && <HistoryPanel {...shared} />}
        </div>
        <LogConsole scanId={focusScan} jobId={focusJob} />
      </div>
    </div>
  )
}
