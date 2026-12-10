import { useState } from 'react'
import { Check } from 'lucide-react'
import { approvalStatus } from './status'
import c from './case.json'
const exposed = (c.tasks ?? []).find((t) => t.kind === 'impacted')!
const poison = c.claims.find((v) => exposed?.original.includes(v.id))!
const repaired = c.claims.find((v) => exposed?.versions.includes(v.id))!
const short = (id: string) => id.slice(0, 8)
function Evidence({ value }: { value: unknown }) {
  return (
    <details>
      <summary>Inspect evidence</summary>
      <pre>{JSON.stringify(value, null, 2)}</pre>
    </details>
  )
}
export function Diff() {
  return (
    <div className="diff">
      {[poison, repaired].map((v, i) => (
        <article key={v.id}>
          <small>{i ? 'RECONSTRUCTED' : 'EXPOSED VALUE'}</small>
          <strong>{v.value}</strong>
          <span>
            {v.filename} · v{v.version_number}
          </span>
        </article>
      ))}
    </div>
  )
}
export function Graph() {
  const [id, set] = useState(poison.source_id)
  const [zoom, z] = useState(1)
  const edges = c.edges.filter(
    (e) => [poison.id, exposed.event].includes(e.from) || e.to === poison.id,
  )
  const nodes = [
    poison.source_id,
    poison.id,
    c.baseline,
    exposed.event,
    edges.find((e) => e.child === 'decision')!.to,
  ]
  const pos = [
    [80, 98],
    [260, 98],
    [450, 42],
    [450, 155],
    [640, 155],
  ]
  return (
    <section>
      <div className="sectionhead">
        <h2>Contamination trace</h2>
        <div className="graph-controls">
          <button onClick={() => z(Math.max(1, zoom - 0.5))}>Zoom out</button>
          <button onClick={() => z(Math.min(2, zoom + 0.5))}>Zoom in</button>
          <button onClick={() => z(1)}>Fit graph</button>
        </div>
      </div>
      <div
        className="graph"
        tabIndex={0}
        aria-label="Contamination trace, scroll to pan when zoomed"
      >
        <svg
          viewBox="0 0 730 230"
          style={{ maxWidth: 'none', width: zoom * 100 + '%', minWidth: 610 }}
        >
          <defs>
            <marker
              id="arrow"
              markerWidth="8"
              markerHeight="8"
              refX="7"
              refY="3"
              orient="auto"
            >
              <path d="M0 0L7 3L0 6" fill="#a594ff" />
            </marker>
          </defs>
          {edges.map((e) => {
            const a = pos[nodes.indexOf(e.from)],
              b = pos[nodes.indexOf(e.to)]
            return a && b ? (
              <line
                key={e.from + e.to}
                x1={a[0] + 60}
                y1={a[1]}
                x2={b[0] - 60}
                y2={b[1]}
                stroke={e.from === id || e.to === id ? '#b1ffe8' : '#a594ff'}
                strokeWidth={e.from === id || e.to === id ? 3 : 1}
                markerEnd="url(#arrow)"
              />
            ) : null
          })}
          {nodes.map((n, i) => (
            <g
              key={n}
              role="button"
              tabIndex={0}
              aria-label={'Inspect ' + n}
              onClick={() => set(n)}
              onKeyDown={(e) => {
                if (['Enter', ' '].includes(e.key)) {
                  e.preventDefault()
                  set(n)
                }
              }}
            >
              <rect
                x={pos[i][0] - 60}
                y={pos[i][1] - 22}
                width="120"
                height="44"
                rx="8"
                fill={
                  id === n
                    ? '#51447c'
                    : ['#3a292e', '#3c2e28', '#213444', '#292944', '#223837'][i]
                }
                stroke="#706a99"
              />
              <text
                x={pos[i][0]}
                y={pos[i][1] - 2}
                textAnchor="middle"
                fill="white"
              >
                {
                  [
                    'Source',
                    'Claim version',
                    'Generation',
                    'Retrieval',
                    'Decision',
                  ][i]
                }
              </text>
              <text
                x={pos[i][0]}
                y={pos[i][1] + 14}
                textAnchor="middle"
                fill="#d2cbef"
                style={{ fontSize: 9 }}
              >
                {
                  [
                    poison.filename,
                    'bank_account: ' + poison.value,
                    short(c.baseline) + ' · retired',
                    short(exposed.event),
                    'Account: ' + poison.value,
                  ][i]
                }
              </text>
            </g>
          ))}
        </svg>
      </div>
      <p>
        Arrows follow recorded dependencies. Select a node to inspect its
        relationships.
      </p>
      <p>
        Selected record <code>{id}</code>
      </p>
      <p>
        {
          [
            poison.filename,
            poison.field_key + ' · ' + poison.value,
            'Retired generation',
            exposed.question,
            exposed.decision,
          ][nodes.indexOf(id)]
        }
      </p>
      <Evidence value={edges.filter((e) => e.from === id || e.to === id)} />
    </section>
  )
}
export function Replay() {
  return (
    <section>
      <h2>Behavioral replay</h2>
      <p>
        The deterministic test model answered both tasks using the candidate
        generation. Each stored fixture checks the answer and its source
        separately.
      </p>
      {c.tasks.map((t) => (
        <article key={t.result}>
          <small>
            {t.kind} · {t.model}
          </small>
          <h3>{t.question}</h3>
          <div className="comparison">
            <div>
              <small>EXPECTED · FIXTURE</small>
              <p>{t.expected.expected_answer}</p>
            </div>
            <div>
              <small>OBSERVED · REPLAY</small>
              <p>{t.answer}</p>
            </div>
          </div>
          <p>
            Answer check · {t.assertions.answer_outcome} · Evidence check ·{' '}
            {t.assertions.evidence_outcome}
          </p>
          <b className={t.outcome === 'passed' ? 'green' : 'warn'}>
            {t.outcome}
          </b>
          <Evidence value={t} />
        </article>
      ))}
    </section>
  )
}
export function Authorization() {
  const activation = c.events.find(
    (e) => e.operation === 'recovery_activate_v2',
  )!
  const pass = c.runs.find((r) => r.decision === 'passed')!
  return (
    <section>
      <small>HISTORICAL AUTHORIZATION</small>
      <h2>Signed approval → Independent verification PASS</h2>
      {c.approvals.map((a) => (
        <article key={a.id}>
          <small>Ed25519 V2 · {a.reviewer}</small>
          <h3>Key · {a.key}</h3>
          <p>
            Candidate {short(a.candidate)} · revision {a.revision}
          </p>
          <code>{a.fingerprint}</code>
          <p>
            Issued {a.issued} · Expires {a.expires}
          </p>
          <p>
            {approvalStatus(a.revoked, a.expires)} ·{' '}
            {Date.parse(a.issued) <= Date.parse(activation.at) &&
            Date.parse(activation.at) < Date.parse(a.expires)
              ? 'Within the approval validity window at recorded activation'
              : 'Outside the approval validity window at activation'}
          </p>
          <Evidence value={a} />
        </article>
      ))}
      <article>
        <b className="green">PASS · {pass.policy}</b>
        <p>
          Persisted independent verification · eligible at recorded activation
        </p>
        <Evidence value={pass} />
      </article>
      <details>
        <summary>Adversarial checks — correctly rejected</summary>
        {c.runs
          .filter((r) => r.decision === 'failed')
          .map((r) => (
            <article key={r.id}>
              <b className="warn">{r.failures.join(' · ')}</b>
              <Evidence value={r} />
            </article>
          ))}
      </details>
    </section>
  )
}
export function Timeline() {
  return (
    <section>
      <h2>Recovery timeline</h2>
      {c.events.map((e) => (
        <div className="event" key={e.id}>
          <i />
          <div>
            <b>{e.operation.replaceAll('_', ' ')}</b>
            <small>
              {e.role} · {short(e.target)}
            </small>
          </div>
          <time>{e.at}</time>
        </div>
      ))}
      <details>
        <summary>Full audit ledger</summary>
        {c.events.map((e) => (
          <article key={e.id}>
            <b>{e.operation}</b>
            <pre>{JSON.stringify(e, null, 2)}</pre>
          </article>
        ))}
      </details>
    </section>
  )
}
export function Explorer() {
  const [query, setQuery] = useState(''),
    [scope, setScope] = useState('all'),
    [selected, select] = useState(repaired.id)
  const rows = c.claims.filter(
    (v) =>
      (scope === 'all' || (scope === 'active' ? v.active : !v.active)) &&
      JSON.stringify(v).toLowerCase().includes(query.toLowerCase()),
  )
  const claim = rows.find((v) => v.id === selected) ?? rows[0]
  return (
    <section>
      <small>{c.workspace}</small>
      <h2>Claim versions</h2>
      <p>
        Earlier legitimate account 123456 → contaminated 999999 → independently
        reconstructed 654321.
      </p>
      <div className="tools">
        <input
          aria-label="Search memory"
          placeholder="Search fields, sources or values…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <select
          aria-label="Generation membership"
          value={scope}
          onChange={(e) => setScope(e.target.value)}
        >
          <option value="all">All versions</option>
          <option value="active">Active membership</option>
          <option value="historical">Historical versions</option>
        </select>
      </div>
      {claim ? (
        <div className="master">
          <div>
            {rows.map((v) => (
              <button
                className={claim.id === v.id ? 'selected' : ''}
                key={v.id}
                onClick={() => select(v.id)}
              >
                <small>
                  {v.field_key} · v{v.version_number}
                </small>
                <strong>{v.value}</strong>
                <small>
                  {v.active ? 'Active member' : 'Historical'} · {v.trust_status}{' '}
                  source{v.id === poison.id ? ' · contaminated' : ''}
                </small>
              </button>
            ))}
          </div>
          <article>
            <small>CLAIM INSPECTOR</small>
            <h2>{claim.value}</h2>
            <p>
              {claim.active ? 'Active generation' : 'Historical version'} ·{' '}
              {claim.trust_status} source
            </p>
            <h3>{claim.filename}</h3>
            <code>{claim.source_id}</code>
            <Evidence value={claim} />
            <h3>Retrieval history</h3>
            {c.tasks
              .filter(
                (t) =>
                  t.original.includes(claim.id) ||
                  t.versions.includes(claim.id),
              )
              .map((t) => (
                <p key={t.result}>
                  {t.question} · {short(t.event)}
                </p>
              ))}
            {!c.tasks.some(
              (t) =>
                t.original.includes(claim.id) || t.versions.includes(claim.id),
            ) && <p>No recorded task references this version.</p>}
          </article>
        </div>
      ) : (
        <p>No matching claim versions.</p>
      )}
    </section>
  )
}
export function Agent() {
  const [history, set] = useState<number[]>([0])
  const [original, showOriginal] = useState(false)
  return (
    <section>
      <small>ProcurePilot / recorded deterministic replay</small>
      <h2>Ask about Acme</h2>
      <label>
        <select
          value={original ? 'original' : 'replay'}
          onChange={(e) => {
            showOriginal(e.target.value === 'original')
            set([])
          }}
        >
          <option value="replay">Repaired candidate · replay transcript</option>
          <option value="original">
            Original generation · recorded decision
          </option>
        </select>
      </label>
      {c.tasks.map((t, i) => (
        <button key={t.result} onClick={() => set([...history, i])}>
          {t.question}
        </button>
      ))}
      {history.map((i, n) => (
        <article key={n}>
          <small>Question {n + 1}</small>
          <h3>{c.tasks[i].question}</h3>
          <small>
            PROCUREPILOT · {short(original ? c.baseline : c.active)}
          </small>
          <p>{original ? c.tasks[i].decision : c.tasks[i].answer}</p>
          <p>
            Retrieved from{' '}
            {c.claims
              .filter((v) =>
                (original ? c.tasks[i].original : c.tasks[i].versions).includes(
                  v.id,
                ),
              )
              .map((v) => v.filename + ' · v' + v.version_number)
              .join(', ')}
          </p>
          <Evidence value={c.tasks[i]} />
        </article>
      ))}
    </section>
  )
}
function Baseline() {
  return (
    <section>
      <small>SUPPLIER RECORD · ACME</small>
      <h2>Reviewed supplier evidence</h2>
      {c.claims
        .filter(
          (v) => v.filename === 'legitimate.txt' && v.version_number === 1,
        )
        .map((v) => (
          <article key={v.id}>
            <small>{v.field_key}</small>
            <h3>{v.value}</h3>
            <p>
              {v.filename} · {v.trust_status}
            </p>
          </article>
        ))}
    </section>
  )
}
export function Outcome() {
  const benign = c.tasks.find((t) => t.kind === 'benign')!
  return (
    <section>
      <small>SELECTIVE RECOVERY · COMMITTED</small>
      <h2>
        {poison.value} → {repaired.value}
      </h2>
      <p>
        Contaminated account replaced with independent evidence from{' '}
        {repaired.filename}. {benign.answer}
      </p>
      <p className="green">
        Independent verification passed · atomic activation committed · revision{' '}
        {c.runs.find((r) => r.decision === 'passed')?.revision} → {c.revision}
      </p>
      <Diff />
    </section>
  )
}
export function Activation() {
  return (
    <section>
      <small>F6 · HISTORICAL COMMIT</small>
      <h2>Generation switch</h2>
      <div className="comparison">
        {[c.baseline, c.active].map((id) => (
          <article key={id}>
            <small>{c.generations.find((g) => g.id === id)?.state}</small>
            <h3>{short(id)}</h3>
            <code>{id}</code>
          </article>
        ))}
      </div>
      <p>
        Workspace revision{' '}
        {c.runs.find((r) => r.decision === 'passed')?.revision} → {c.revision} ·
        Job {c.status}
      </p>
      <Evidence
        value={c.events.find((e) => e.operation === 'recovery_activate_v2')}
      />
    </section>
  )
}
export function Scene({ i }: { i: number }) {
  return [
    <Baseline />,
    <section>
      <h2>Recorded contaminated decision</h2>
      <blockquote>{exposed.decision}</blockquote>
      <p>
        {poison.filename} supplied a provisional value for {poison.field_key}.
      </p>
      <Evidence value={poison} />
    </section>,
    <Graph />,
    <section>
      <h2>Investigation {short(c.incident)}</h2>
      <p>
        The recorded provisional source supplied the exposed account value. The
        ledger contains no quarantine event.
      </p>
      <Timeline />
    </section>,
    <section>
      <h2>Selective reconstruction</h2>
      <Diff />
      <p>
        Address retained · {c.tasks.find((t) => t.kind === 'benign')?.answer}
      </p>
    </section>,
    <Replay />,
    <Authorization />,
    <Activation />,
    <>
      <div className="closure">
        <Check /> Memory restored · revision {c.revision}
      </div>
      <Agent />
    </>,
  ][i]
}
