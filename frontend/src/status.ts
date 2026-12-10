import type record from './case.json'
export type CaseRecord = typeof record

export function caseStatus(c: CaseRecord) {
  if (!c.workspace || !c.job) return 'Missing workspace or recovery job'
  if (
    !['impacted', 'benign'].every((kind) =>
      c.tasks?.some((task) => task.kind === kind && task.outcome === 'passed'),
    ) ||
    c.tasks.some((task) => task.outcome !== 'passed')
  )
    return 'Incomplete replay evidence'
  if (
    !c.approvals?.some((a) =>
      c.runs?.some(
        (r) =>
          r.decision === 'passed' &&
          a.decision === 'approved' &&
          r.candidate === c.active &&
          r.candidate === a.candidate &&
          r.revision === a.revision &&
          r.approvals.includes(a.id),
      ),
    )
  )
    return 'Independent verification unavailable'
  if (
    !c.active ||
    !c.generations?.some((g) => g.id === c.active && g.state === 'active') ||
    c.status !== 'completed' ||
    !c.generations.some((g) => g.id === c.baseline && g.state === 'retired') ||
    !c.events?.some(
      (e) => e.operation === 'recovery_activate_v2' && e.target === c.active,
    )
  )
    return 'No committed activation'
  return 'Committed'
}
export function approvalStatus(
  revoked: boolean,
  expires: string,
  now = Date.now(),
) {
  if (revoked) return 'Revoked in snapshot'
  return Date.parse(expires) <= now
    ? 'Expired · historical signature'
    : 'Expires'
}
