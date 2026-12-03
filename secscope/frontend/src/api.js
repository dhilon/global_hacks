// Thin fetch wrapper + a polling hook for the live log console.
import { useEffect, useRef, useState, useCallback } from 'react'

export async function api(path, body) {
  const opts = body
    ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
    : { method: 'GET' }
  const res = await fetch(`/api${path}`, opts)
  let data = null
  try { data = await res.json() } catch { /* non-json */ }
  if (!res.ok) {
    const msg = (data && (data.error || data.message)) || `HTTP ${res.status}`
    const err = new Error(msg)
    err.data = data
    throw err
  }
  return data
}

export async function apiUpload(path, file, field = 'file') {
  const fd = new FormData()
  fd.append(field, file)
  const res = await fetch(`/api${path}`, { method: 'POST', body: fd })
  let data = null
  try { data = await res.json() } catch { /* */ }
  if (!res.ok) throw new Error((data && data.error) || `HTTP ${res.status}`)
  return data
}

// Poll /api/logs since a cursor; returns the accumulated log lines.
export function useLogs({ scanId, jobId, toolRunId, active = true, interval = 1000 } = {}) {
  const [lines, setLines] = useState([])
  const cursor = useRef(0)
  const inFlight = useRef(false)

  // reset when the filter changes
  useEffect(() => { cursor.current = 0; inFlight.current = false; setLines([]) }, [scanId, jobId, toolRunId])

  const tick = useCallback(async () => {
    if (inFlight.current) return          // don't let a slow request overlap the next tick
    inFlight.current = true
    const params = new URLSearchParams({ since: String(cursor.current) })
    if (scanId) params.set('scan_id', scanId)
    if (jobId) params.set('job_id', jobId)
    if (toolRunId) params.set('tool_run_id', toolRunId)
    try {
      const data = await api(`/logs?${params.toString()}`)
      if (data.logs && data.logs.length) {
        // advance cursor past the max id we received (guard against stale/over-cursor)
        cursor.current = Math.max(data.cursor || 0, ...data.logs.map((l) => l.id))
        setLines((prev) => {
          const seen = new Set(prev.map((l) => l.id))
          const fresh = data.logs.filter((l) => !seen.has(l.id))
          return fresh.length ? [...prev, ...fresh].slice(-2000) : prev
        })
      }
    } catch { /* keep polling */ } finally {
      inFlight.current = false
    }
  }, [scanId, jobId, toolRunId])

  useEffect(() => {
    if (!active) return
    const id = setInterval(tick, interval)
    tick()
    return () => clearInterval(id)
  }, [active, interval, tick])

  return lines
}

export function clsSeverity(sev) {
  return `sev sev-${sev}`
}
