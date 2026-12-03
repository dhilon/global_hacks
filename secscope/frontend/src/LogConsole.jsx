import React, { useEffect, useRef } from 'react'
import { useLogs } from './api'

export default function LogConsole({ scanId, jobId }) {
  const lines = useLogs({ scanId, jobId })
  const ref = useRef(null)
  const stick = useRef(true)

  useEffect(() => {
    const el = ref.current
    if (el && stick.current) el.scrollTop = el.scrollHeight
  }, [lines])

  const onScroll = () => {
    const el = ref.current
    if (!el) return
    stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40
  }

  const label = jobId ? `job #${jobId}` : scanId ? `scan #${scanId}` : 'all activity'

  return (
    <div className="console-wrap">
      <div className="console-head">
        <span className="dot" /> live log stream · <span className="mono">{label}</span>
        <span style={{ marginLeft: 'auto' }}>{lines.length} lines</span>
      </div>
      <div className="console" ref={ref} onScroll={onScroll}>
        {lines.length === 0 && <div className="muted">waiting for activity…</div>}
        {lines.map((l) => (
          <div className="logline" key={l.id}>
            <span className="t">{(l.created_at || '').replace('T', ' ')}</span>
            <span className={`lv lv-${l.level}`}>{l.level.toUpperCase()}</span>
            {l.message}
          </div>
        ))}
      </div>
    </div>
  )
}
