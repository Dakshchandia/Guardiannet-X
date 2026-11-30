// GuardianNet X — SSE scan progress hook
import { useCallback, useEffect, useRef, useState } from 'react'
import type { ScanProgressEvent, ScanStage } from '../types/api'
import { scanStreamUrl } from '../api/client'

export interface ScanStreamState {
  events:   ScanProgressEvent[]
  stage:    ScanStage
  pct:      number
  done:     boolean
  error:    string | null
}

const TERMINAL_STAGES: ScanStage[] = ['COMPLETED', 'FAILED']
const MAX_RECONNECT_DELAY_MS = 8_000
const INITIAL_RECONNECT_DELAY_MS = 1_500

export function useScanStream(scanId: string | null) {
  const [state, setState] = useState<ScanStreamState>({
    events: [],
    stage:  'DISCOVER',
    pct:    0,
    done:   false,
    error:  null,
  })
  const esRef        = useRef<EventSource | null>(null)
  const reconnectRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const delayRef     = useRef(INITIAL_RECONNECT_DELAY_MS)

  const reset = useCallback(() => {
    setState({ events: [], stage: 'DISCOVER', pct: 0, done: false, error: null })
    delayRef.current = INITIAL_RECONNECT_DELAY_MS
  }, [])

  useEffect(() => {
    if (!scanId) return

    esRef.current?.close()
    if (reconnectRef.current) clearTimeout(reconnectRef.current)
    reset()

    function connect() {
      const es = new EventSource(scanStreamUrl(scanId!))
      esRef.current = es

      es.onmessage = (e) => {
        try {
          const evt = JSON.parse(e.data) as ScanProgressEvent
          // Reset reconnect delay on successful message
          delayRef.current = INITIAL_RECONNECT_DELAY_MS

          setState(prev => ({
            events: [...prev.events.slice(-299), evt],
            stage:  evt.stage,
            pct:    evt.progress_pct,
            done:   TERMINAL_STAGES.includes(evt.stage),
            error:  evt.error ?? null,
          }))

          if (TERMINAL_STAGES.includes(evt.stage)) {
            es.close()
          }
        } catch {
          /* ignore malformed events */
        }
      }

      es.onerror = () => {
        es.close()
        // Don't immediately mark as done — backend may still be processing.
        // Attempt reconnect with exponential back-off unless already done.
        setState(prev => {
          if (prev.done) return prev
          return { ...prev, error: 'Reconnecting to scan stream…' }
        })

        const delay = delayRef.current
        delayRef.current = Math.min(delay * 2, MAX_RECONNECT_DELAY_MS)

        reconnectRef.current = setTimeout(() => {
          setState(prev => {
            if (prev.done) return prev
            return { ...prev, error: null }
          })
          connect()
        }, delay)
      }
    }

    connect()

    return () => {
      esRef.current?.close()
      if (reconnectRef.current) clearTimeout(reconnectRef.current)
    }
  }, [scanId, reset])

  return { ...state, reset }
}
