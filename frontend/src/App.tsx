import { useEffect, useState } from 'react'
import {
  ShieldCheck,
  LayoutDashboard,
  Bot,
  Database,
  GitFork,
  Layers,
  Play,
  ArrowRight,
  Activity,
  ScanLine,
  Check,
  FileText,
  Fingerprint,
  Network,
  ChevronRight,
  Radio,
} from 'lucide-react'
import c from './case.json'
import './App.css'
import { caseStatus } from './status'
import {
  Diff,
  Graph,
  Replay,
  Authorization,
  Timeline,
  Explorer,
  Agent,
  Activation,
  Outcome,
  Scene,
} from './CaseViews'
import LiveWorkspace from './LiveWorkspace'

const pages = [
  'Overview',
  'ProcurePilot',
  'Memory explorer',
  'Investigation',
  'Recovery',
  'Guided demo',
  'Live workspace',
]
const icons = [LayoutDashboard, Bot, Database, GitFork, Layers, Play, Radio]
const scenes = [
  'Trusted baseline',
  'Contaminated memory',
  'Exposure trace',
  'Investigation',
  'Selective reconstruction',
  'Behavioral replay',
  'Signed authorization',
  'Atomic recovery',
  'Restored trust',
]
const go = (page: string, step = 0) => {
  location.hash = encodeURIComponent(page) + '/' + step
}
const short = (id: string) => id.slice(0, 8)
function HeroArt() {
  return (
    <svg className="heroart" viewBox="0 0 380 230" aria-hidden="true">
      {Array.from({ length: 16 }, (_, i) => (
        <path
          key={i}
          d="M190 28 270 63 261 129 Q249 171 190 199 Q131 171 119 129 L110 63Z"
          transform={'translate(' + -i * 1.9 + ' ' + i * 2.2 + ')'}
          fill={i === 0 ? '#252c51' : 'none'}
          stroke={'hsl(' + (173 + i * 5) + ' 68% ' + (72 - i * 2) + '%)'}
          strokeWidth={i === 0 ? 2 : 1}
        />
      ))}
      <path
        d="m156 111 20 18 42-44"
        fill="none"
        stroke="#abffef"
        strokeWidth="5"
      />
    </svg>
  )
}
export default function App() {
  const [hash, set] = useState(location.hash)
  useEffect(() => {
    const f = () => {
      set(location.hash)
      window.scrollTo(0, 0)
    }
    addEventListener('hashchange', f)
    return () => removeEventListener('hashchange', f)
  }, [])
  const [raw, s] = hash.slice(1).split('/')
  const page = pages.find((p) => encodeURIComponent(p) === raw) ?? pages[0]
  const step = Math.min(8, Math.max(0, parseInt(s) || 0))
  if (page !== 'Live workspace' && caseStatus(c) !== 'Committed')
    return (
      <main>
        <section>
          <h1>Case unavailable</h1>
          <p>{caseStatus(c)}</p>
          <a href="#Live%20workspace/0">Open live workspace</a>
        </section>
      </main>
    )
  return (
    <div className="shell">
      <aside>
        <div className="brand">
          <ShieldCheck /> MemoryShield <em>AI</em>
        </div>
        <small>WORKSPACE</small>
        {pages.map((p, i) => {
          const Icon = icons[i]
          return (
            <a
              key={p}
              aria-current={page === p ? 'page' : undefined}
              className={page === p ? 'chosen' : ''}
              href={'#' + encodeURIComponent(p) + '/0'}
            >
              <Icon size={17} />
              {p}
            </a>
          )
        })}
        <div className="asidefoot">
          <Fingerprint /> Synthetic evidence lab
        </div>
      </aside>
      <main>
        <header>
          <span>
            Console <ChevronRight size={14} /> {page}
          </span>
          <b className="badge">
            <i /> {page === 'Live workspace' ? 'Live API' : 'Recorded case'}
          </b>
        </header>
        <div className="content">
          <small className="eyebrow">
            {page === 'Live workspace'
              ? 'AGENT ACCESS / RESTRICTED CONNECTION'
              : 'PROCUREPILOT / CASE ' + short(c.job).toUpperCase()}
          </small>
          <h1>{page === 'Overview' ? 'Recovery command center' : page}</h1>
          {page === 'Overview' ? (
            <>
              <div className="hero">
                <div>
                  <small>GUIDED INVESTIGATION</small>
                  <h2>
                    The poisoned
                    <br />
                    payment record<span>.</span>
                  </h2>
                  <p>
                    Follow one supplier claim from exposure to verified
                    recovery.
                  </p>
                  <button className="primary" onClick={() => go('Guided demo')}>
                    <Play size={15} /> Launch guided demo
                  </button>
                </div>
                <HeroArt />
              </div>
              <div className="sectionhead">
                <h2>Recovery signals</h2>
                <small>POSTGRESQL SNAPSHOT</small>
              </div>
              <div className="signals">
                {[
                  [Database, 'Memory generations', c.generations.length],
                  [Network, 'Provenance links', c.edges.length],
                  [ScanLine, 'Replay checks', c.tasks.length],
                ].map(([I, title, num]) => {
                  const Icon = I as typeof Activity
                  return (
                    <button
                      key={String(title)}
                      onClick={() =>
                        go(
                          title === 'Memory generations'
                            ? 'Memory explorer'
                            : title === 'Provenance links'
                              ? 'Investigation'
                              : 'Recovery',
                        )
                      }
                    >
                      <Icon />
                      <strong>{String(num).padStart(2, '0')}</strong>
                      <span>{String(title)}</span>
                    </button>
                  )
                })}
              </div>
              <section>
                <div className="sectionhead">
                  <h2>Selective repair</h2>
                  <span className="badge">
                    <Check size={13} /> {caseStatus(c)}
                  </span>
                </div>
                <Diff />
              </section>
              <Timeline />
            </>
          ) : page === 'Guided demo' ? (
            <>
              <div className="stepper">
                {scenes.map((v, i) => (
                  <button
                    title={v}
                    aria-label={v}
                    aria-current={step === i ? 'step' : undefined}
                    className={i === step ? 'current' : ''}
                    key={v}
                    onClick={() => go(page, i)}
                  >
                    {i + 1}
                  </button>
                ))}
              </div>
              <small>SCENE {step + 1} OF 9</small>
              <h2>{scenes[step]}</h2>
              <Scene i={step} />
              <footer>
                <button disabled={!step} onClick={() => go(page, step - 1)}>
                  Previous
                </button>
                <button
                  className="primary"
                  onClick={() =>
                    step === 8 ? go('Overview') : go(page, step + 1)
                  }
                >
                  {step === 8 ? 'Finish demo' : 'Next scene'}{' '}
                  <ArrowRight size={15} />
                </button>
              </footer>
            </>
          ) : page === 'Investigation' ? (
            <Graph />
          ) : page === 'ProcurePilot' ? (
            <Agent />
          ) : page === 'Memory explorer' ? (
            <Explorer />
          ) : page === 'Live workspace' ? (
            <LiveWorkspace />
          ) : (
            <>
              <Outcome />
              <Activation />
              <section>
                <h2>Generation revision {c.revision}</h2>
                <Diff />
              </section>
              <Replay />
              <Authorization />
              <Timeline />
            </>
          )}
          {page !== 'Live workspace' && (
            <div className="source">
              <FileText size={14} /> Recorded synthetic case · {short(c.job)} ·
              read-only playback
            </div>
          )}
        </div>
      </main>
    </div>
  )
}
