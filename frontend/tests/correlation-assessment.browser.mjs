import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'

// After npm run build, run with the path to a Chromium browser executable.
const browser = process.argv[2]
assert.ok(browser, 'Pass the path to a Chromium browser executable.')

function exerciseCaseSwitch() {
  const makeCase = (id, target_account) => ({
    id, target_account, rule_id: 'CORR-001', rule_version: '2', origin: 'synthetic',
    source_key: 'demo', source_ip: '192.0.2.1', destination_host: 'demo.example.test',
    occurrence_start: '2026-01-01T00:00:00Z', occurrence_end: '2026-01-01T00:01:00Z',
    coverage_status: 'valid', endpoint_telemetry_completeness: 'unknown_not_guaranteed',
    observed_success_records: 0, observed_failure_records: 5, supporting_evidence: [],
    companion_evidence: [], analyst_disposition: 'unreviewed', analyst_notes: target_account,
  })
  const cases = [makeCase(1, 'first-case'), makeCase(2, 'second-case')]
  const oldAssessment = { id: 17, case_id: 1, model: 'STALE-MODEL', duration_seconds: 1, analysis: {
    observed_facts: [], risk_level: 'low', assessment: 'inconclusive', uncertainties: [],
    inferred_conclusions: [], hypotheses: [], investigation_steps: [], recommended_actions: [],
  } }
  const json = value => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json' } })
  let finishAnalysis
  window.fetch = async (url, options) => {
    if (url === '/health/ai') return json({ provider: 'ollama', model: 'mock', status: 'offline' })
    if (url === '/api/correlation-cases') return json({ items: cases, next_cursor: null })
    if (url === '/api/correlation-cases/1') return json(cases[0])
    if (url === '/api/correlation-cases/2') return json(cases[1])
    if (url === '/api/correlation-cases/1/assessments') return json([])
    if (url === '/api/correlation-cases/2/assessments') return new Response('', { status: 503 })
    if (url === '/api/correlation-cases/1/analyze' && options?.method === 'POST') {
      // Deliberately complete even if aborted to exercise stale-result handling.
      return new Promise(resolve => { finishAnalysis = () => resolve(json(oldAssessment)) })
    }
    return json({})
  }
  const button = text => [...document.querySelectorAll('button')].find(node => node.textContent.includes(text))
  const waitFor = async (condition, message) => {
    for (let i = 0; i < 100; i++) {
      if (condition()) return
      await new Promise(resolve => setTimeout(resolve, 20))
    }
    throw new Error(message)
  }
  void (async () => {
    await waitFor(() => button('Analyze with AI') && !button('Analyze with AI').disabled, 'Initial case did not load')
    button('Analyze with AI').click()
    await waitFor(() => finishAnalysis, 'Analysis request did not start')
    button('second-case').click()
    await waitFor(() => document.querySelector('textarea')?.value === 'second-case'
      && document.querySelector('[role="alert"]')?.textContent.includes('503'), 'Second case or history error did not render')
    finishAnalysis()
    await new Promise(resolve => setTimeout(resolve, 100))
    if (document.body.textContent.includes('STALE-MODEL')) throw new Error('Assessment leaked across cases')
    document.body.dataset.caseSwitch = 'passed'
  })().catch(error => { document.body.dataset.caseSwitch = error.message })
}

const dist = new URL('../dist/', import.meta.url)
const index = (await readFile(new URL('index.html', dist), 'utf8')).replace(
  '<head>', `<head><script>(${exerciseCaseSwitch.toString()})()</script>`,
)
const profile = await mkdtemp(join(tmpdir(), 'sentinel-browser-test-'))
const server = createServer(async (request, response) => {
  const path = request.url
  if (path === '/correlations') {
    response.setHeader('Content-Type', 'text/html')
    response.end(index)
  } else if (/^\/assets\/[\w.-]+\.(js|css)$/.test(path)) {
    response.setHeader('Content-Type', path.endsWith('.js') ? 'text/javascript' : 'text/css')
    response.end(await readFile(new URL(path.slice(1), dist)))
  } else {
    response.writeHead(404).end()
  }
})
try {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address()
  const { stdout } = await promisify(execFile)(browser, [
    '--headless', '--disable-background-networking', '--no-first-run', '--dump-dom',
    '--virtual-time-budget=5000', `--user-data-dir=${profile}`, `http://127.0.0.1:${port}/correlations`,
  ], { timeout: 20000, windowsHide: true })
  assert.equal(stdout.match(/data-case-switch="([^"]+)"/)?.[1], 'passed')
  console.log('Case switch isolates an in-flight assessment and a failed history request.')
} finally {
  server.close()
  await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
}
