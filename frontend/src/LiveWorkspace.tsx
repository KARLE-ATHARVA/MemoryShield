import { useState, useEffect } from 'react'
import { inspectGeneration, inspectRetrieval } from './api'

export default function LiveWorkspace() {
  const [connection, setConnection] = useState('Checking database connection…')
  useEffect(() => {
    const controller = new AbortController()
    async function check() {
      try {
        const res = await fetch('/api/ready', {
          signal: controller.signal,
          cache: 'no-store',
        })
        const data = res.ok ? await res.json() : null
        if (!controller.signal.aborted)
          setConnection(
            data?.status === 'ready' && data.database === 'connected'
              ? 'Backend ready · PostgreSQL connected'
              : 'Database unavailable',
          )
      } catch {
        if (!controller.signal.aborted) setConnection('Backend unavailable')
      }
    }
    void check()
    return () => controller.abort()
  }, [])
  const [key, setWorkspace] = useState(''),
    [token, setToken] = useState(''),
    [message, setMessage] = useState(''),
    [busy, setBusy] = useState(false),
    [event, setEvent] = useState('')
  return (
    <section>
      <small>{connection}</small>
      <h2>Inspect workspace memory</h2>
      <p>
        A workspace key identifies the memory scope. An agent bearer token
        authenticates your access. Use the approved local test configuration
        described in the setup guide. The optional retrieval ID inspects a
        recorded event. Credentials stay in this view’s memory.
      </p>
      <form
        onSubmit={async (e) => {
          e.preventDefault()
          setBusy(true)
          setMessage('Connecting…')
          try {
            setMessage(
              await (event
                ? inspectRetrieval(key, token, event)
                : inspectGeneration(key, token)),
            )
          } catch (err) {
            setMessage(
              err instanceof TypeError
                ? 'Backend unreachable'
                : err instanceof Error
                  ? err.message
                  : 'Backend unreachable',
            )
          } finally {
            setBusy(false)
          }
        }}
      >
        <label>
          Workspace key
          <input
            required
            value={key}
            onChange={(e) => {
              setWorkspace(e.target.value)
              setMessage('')
            }}
            disabled={busy}
          />
        </label>
        <label>
          Agent token
          <input
            required
            type="password"
            autoComplete="off"
            value={token}
            onChange={(e) => {
              setToken(e.target.value)
              setMessage('')
            }}
            disabled={busy}
          />
        </label>
        <label>
          Retrieval ID (optional)
          <input
            value={event}
            onChange={(e) => {
              setEvent(e.target.value)
              setMessage('')
            }}
            disabled={busy}
          />
        </label>
        <button disabled={busy}>Inspect workspace</button>
      </form>
      <p role="status">{message}</p>
    </section>
  )
}
