async function read(path: string, token: string) {
  const response = await fetch('/api/memory/' + path, {
    headers: { Authorization: 'Bearer ' + token },
    cache: 'no-store',
    redirect: 'error',
    signal: AbortSignal.timeout(10000),
  })
  if (!response.ok) {
    const reasons: Record<number, string> = {
      401: 'Invalid or missing token',
      403: 'Workspace access denied',
      404: 'Record unavailable',
      503: 'Agent service configuration required or unavailable',
      500: 'Backend unavailable',
      502: 'Backend unavailable',
      504: 'Backend unavailable',
    }
    throw Error(
      (reasons[response.status] ?? 'Memory service unavailable') +
        ' · HTTP ' +
        response.status,
    )
  }
  return response.json()
}

export async function inspectGeneration(key: string, token: string) {
  const data = await read(
    'workspaces/' + encodeURIComponent(key) + '/generations/active',
    token,
  )
  if (
    !data ||
    data.workspace_key !== key ||
    !(typeof data.generation_id === 'string' || data.generation_id === null) ||
    !Number.isInteger(data.revision)
  ) {
    throw Error('Invalid workspace response')
  }
  return (
    'Revision ' +
    data.revision +
    ' · ' +
    (data.generation_id ?? 'No active generation')
  )
}

export async function inspectRetrieval(
  key: string,
  token: string,
  event: string,
) {
  const data = await read(
    'retrievals/' +
      encodeURIComponent(event) +
      '?workspace_key=' +
      encodeURIComponent(key),
    token,
  )
  if (
    !data ||
    data.workspace_key !== key ||
    data.retrieval_event_id !== event ||
    typeof data.run_id !== 'string' ||
    !Array.isArray(data.retrieved_version_ids) ||
    !data.retrieved_version_ids.every((id: unknown) => typeof id === 'string')
  )
    throw Error('Invalid retrieval response')
  return (
    'Run ' +
    data.run_id +
    ' · Retrieved versions: ' +
    (data.retrieved_version_ids.join(', ') || 'none')
  )
}
