import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { once } from 'node:events'

const profile = await mkdtemp(join(tmpdir(), 'memoryshield-browser-'))
const chrome = spawn(
  process.env.CHROME_PATH ||
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  [
    '--headless',
    '--disable-gpu',
    '--disable-extensions',
    '--no-first-run',
    '--disable-background-networking',
    '--remote-debugging-pipe',
    '--user-data-dir=' + profile,
    'about:blank',
  ],
  { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] },
)
const exit = once(chrome, 'exit')
const pending = new Map(),
  errors = [],
  mutations = []
let next = 0,
  buffer = '',
  session
chrome.stdio[4].setEncoding('utf8').on('data', (chunk) => {
  buffer += chunk
  while (buffer.includes('\0')) {
    const end = buffer.indexOf('\0'),
      msg = JSON.parse(buffer.slice(0, end))
    buffer = buffer.slice(end + 1)
    if (msg.id) {
      const resolve = pending.get(msg.id)
      resolve?.(msg)
      pending.delete(msg.id)
    }
    if (
      msg.method === 'Network.requestWillBeSent' &&
      !['GET', 'HEAD', 'OPTIONS'].includes(msg.params.request.method)
    )
      mutations.push(msg.params.request.method)
    if (msg.method === 'Runtime.exceptionThrown')
      errors.push('Uncaught page exception')
    if (
      msg.method === 'Runtime.consoleAPICalled' &&
      msg.params.type === 'error'
    )
      errors.push('Browser console error')
  }
})
async function call(method, params = {}, sessionId = session) {
  const id = ++next
  const result = new Promise((resolve) => pending.set(id, resolve))
  chrome.stdio[3].write(
    JSON.stringify({ id, method, params, sessionId }) + '\0',
  )
  const msg = await result
  assert.ok(!msg.error, method + ' failed: ' + msg.error?.message)
  return msg.result
}
async function evaluate(expression) {
  const data = await call('Runtime.evaluate', {
    expression,
    returnByValue: true,
    awaitPromise: true,
  })
  assert.ok(!data.exceptionDetails, 'Browser evaluation failed')
  return data.result.value
}
async function wait(expression) {
  for (let i = 0; i < 100; i++) {
    if (await evaluate('Boolean(' + expression + ')')) return
    await new Promise((r) => setTimeout(r, 60))
  }
  assert.fail('Page condition timed out: ' + expression)
}
async function screen(name) {
  if (!process.env.SCREENSHOT_DIR) return
  await evaluate(
    'Promise.all(document.getAnimations().map(a=>a.finished)).then(()=>true)',
  )
  await mkdir(process.env.SCREENSHOT_DIR, { recursive: true })
  const { data } = await call('Page.captureScreenshot', { format: 'png' })
  await writeFile(
    join(process.env.SCREENSHOT_DIR, name + '.png'),
    Buffer.from(data, 'base64'),
  )
}
const watchdog = setTimeout(() => chrome.kill(), 90000)
try {
  const { targetId } = await call('Target.createTarget', { url: 'about:blank' })
  ;({ sessionId: session } = await call('Target.attachToTarget', {
    targetId,
    flatten: true,
  }))
  await call('Network.enable')
  await call('Runtime.enable')
  await call('Page.enable')
  await call('Emulation.setDeviceMetricsOverride', {
    width: 1400,
    height: 960,
    deviceScaleFactor: 1,
    mobile: false,
  })
  const base = process.env.BROWSER_BASE_URL || 'http://127.0.0.1:5173'
  await call('Page.navigate', { url: base })
  await wait("document.querySelector('.hero button')")
  if (process.env.SERVICE_MODE) {
    await evaluate("location.hash='Live%20workspace/0'")
    await wait("document.querySelector('form')")
    for (const [i, value] of [
      process.env.TEST_WORKSPACE,
      process.env.TEST_AGENT_TOKEN,
    ].entries()) {
      await evaluate(
        "(()=>{const e=document.querySelectorAll('form input')[" +
          i +
          "];Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e," +
          JSON.stringify(value) +
          ");e.dispatchEvent(new Event('input',{bubbles:true}))})()",
      )
    }
    await evaluate("document.querySelector('form button').click()")
    const expected = {
      unconfigured: '503',
      offline: 'Backend unavailable',
      restored: 'Revision 4 · 9cba0c48-14c0-4527-918c-5e74db1efd16',
    }[process.env.SERVICE_MODE]
    await wait(
      "document.querySelector('[role=status]').innerText.includes(" +
        JSON.stringify(expected) +
        ')',
    )
    if (process.env.SERVICE_MODE !== 'restored')
      assert.ok(
        await evaluate(
          "!document.querySelector('[role=status]').innerText.includes('9cba0c48')",
        ),
      )
    console.log('Service state verified: ' + process.env.SERVICE_MODE)
  } else {
    await screen('overview')
    await evaluate("document.querySelector('.hero button').click()")
    for (let i = 0; i < 9; i++) {
      await wait(
        "document.body.innerText.includes('SCENE " + (i + 1) + " OF 9')",
      )
      if (i === 2) {
        assert.equal(
          await evaluate("document.querySelectorAll('.graph g').length"),
          5,
        )
        await evaluate(
          "document.querySelector('.graph g:nth-of-type(2)').dispatchEvent(new MouseEvent('click',{bubbles:true}))",
        )
        await evaluate(
          "Array.from(document.querySelectorAll('button')).find(b=>b.textContent==='Zoom in').click()",
        )
        assert.ok(
          await evaluate(
            "parseFloat(document.querySelector('.graph svg').style.width)>100",
          ),
        )
        await evaluate("document.querySelector('.graph').scrollLeft=100")
        await evaluate(
          "Array.from(document.querySelectorAll('button')).find(b=>b.textContent==='Fit graph').click()",
        )
        assert.equal(
          await evaluate("document.querySelector('.graph svg').style.width"),
          '100%',
        )
        await screen('trace')
      }
      if (i === 0)
        assert.equal(
          await evaluate("document.querySelector('footer button').disabled"),
          true,
        )
      if (i === 4) await screen('repair')
      if (i === 6) {
        assert.ok(
          await evaluate(
            "document.body.innerText.includes('Independent verification PASS')",
          ),
        )
        await screen('verification')
      }
      if (i === 7) {
        const before = await evaluate('performance.timeOrigin')
        await call('Page.reload')
        await wait(
          'performance.timeOrigin!==' +
            before +
            " && document.body?.innerText.includes('Generation switch')",
        )
      }
      await evaluate("document.querySelector('footer .primary').click()")
    }
    for (const width of [1440, 1280]) {
      await call('Emulation.setDeviceMetricsOverride', {
        width,
        height: 900,
        deviceScaleFactor: 1,
        mobile: false,
      })
      assert.ok(
        await evaluate('document.documentElement.scrollWidth<=innerWidth'),
      )
    }
    for (const page of [
      'ProcurePilot',
      'Memory explorer',
      'Investigation',
      'Recovery',
      'Live workspace',
    ]) {
      await evaluate(
        "Array.from(document.querySelectorAll('aside a')).find(a=>a.textContent===" +
          JSON.stringify(page) +
          ').click()',
      )
      await wait(
        "document.querySelector('h1')?.textContent===" + JSON.stringify(page),
      )
      if (page === 'Memory explorer') {
        await screen('explorer')
        await evaluate(
          "document.querySelector('[aria-label=\"Generation membership\"]').value='active';document.querySelector('[aria-label=\"Generation membership\"]').dispatchEvent(new Event('change',{bubbles:true}))",
        )
        await wait("document.body.innerText.includes('654321')")
      }
      if (page === 'Recovery') {
        await screen('recovery')
        assert.ok(
          await evaluate("document.body.innerText.includes('999999 → 654321')"),
        )
      }
      if (page === 'ProcurePilot') {
        await evaluate("document.querySelector('section button').click()")
        await wait("document.querySelector('article')")
      }
    }
    async function key(name, modifiers = 0) {
      const code = { Tab: 9, Enter: 13, ' ': 32 }[name]
      await call('Input.dispatchKeyEvent', {
        type: 'keyDown',
        key: name,
        code: name === ' ' ? 'Space' : name,
        windowsVirtualKeyCode: code,
        modifiers,
      })
      if (name === 'Enter')
        await call('Input.dispatchKeyEvent', {
          type: 'char',
          text: '\r',
          key: 'Enter',
          windowsVirtualKeyCode: 13,
        })
      await call('Input.dispatchKeyEvent', {
        type: 'keyUp',
        key: name,
        code: name === ' ' ? 'Space' : name,
        windowsVirtualKeyCode: code,
        modifiers,
      })
    }
    for (const page of [
      'Overview',
      'ProcurePilot',
      'Memory explorer',
      'Investigation',
      'Recovery',
      'Guided demo',
      'Live workspace',
    ]) {
      await evaluate("document.querySelector('aside a').focus()")
      for (let n = 0; n < 7; n++) {
        const active = await evaluate('document.activeElement.textContent')
        const visible = await evaluate(
          "(()=>{const s=getComputedStyle(document.activeElement);return s.outlineStyle!=='none' && parseFloat(s.outlineWidth)>0})()",
        )
        assert.ok(visible, 'Visible keyboard focus required')
        if (active === page) break
        await key('Tab')
      }
      assert.equal(await evaluate('document.activeElement.textContent'), page)
      await key('Enter')
      await wait(
        "document.querySelector('h1')?.textContent===" +
          JSON.stringify(
            page === 'Overview' ? 'Recovery command center' : page,
          ),
      )
    }
    await evaluate("document.querySelector('aside a:nth-of-type(2)').focus()")
    await key('Tab', 8)
    assert.equal(
      await evaluate('document.activeElement.textContent'),
      'Overview',
    )
    await evaluate("location.hash='Investigation/0'")
    await wait("document.querySelector('.graph g')")
    await evaluate("document.querySelectorAll('.graph g')[1].focus()")
    await key(' ')
    assert.ok(
      await evaluate(
        "document.body.innerText.includes('bank_account · 999999')",
      ),
    )
    await evaluate("document.querySelector('summary').focus()")
    await key('Enter')
    assert.ok(
      await evaluate("document.querySelector('summary').parentElement.open"),
    )
    await key(' ')
    assert.equal(
      await evaluate("document.querySelector('summary').parentElement.open"),
      false,
    )
    await evaluate("location.hash='Memory%20explorer/0'")
    await wait('document.querySelector(\'[aria-label="Search memory"]\')')
    const search = async (value) => {
      await evaluate(
        "(()=>{const e=document.querySelector('[aria-label=\"Search memory\"]');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e," +
          JSON.stringify(value) +
          ");e.dispatchEvent(new Event('input',{bubbles:true}))})()",
      )
      await new Promise((r) => setTimeout(r, 50))
    }
    const filter = async (value) => {
      await evaluate(
        '(()=>{const e=document.querySelector(\'[aria-label="Generation membership"]\');e.value=' +
          JSON.stringify(value) +
          ";e.dispatchEvent(new Event('change',{bubbles:true}))})()",
      )
      await new Promise((r) => setTimeout(r, 50))
    }
    await filter('all')
    await search('bank_account')
    assert.ok(
      await evaluate("document.querySelectorAll('.master button').length>=4"),
    )
    await search('999999')
    assert.equal(
      await evaluate(
        "document.querySelector('.master article h2').textContent",
      ),
      '999999',
    )
    await search('654321')
    assert.equal(
      await evaluate(
        "document.querySelector('.master article h2').textContent",
      ),
      '654321',
    )
    await search('no-such-claim')
    assert.ok(
      await evaluate(
        "document.body.innerText.includes('No matching claim versions') && !document.querySelector('.master article')",
      ),
    )
    await search('')
    await filter('active')
    assert.equal(
      await evaluate("document.querySelectorAll('.master button').length"),
      2,
    )
    await filter('historical')
    assert.ok(
      await evaluate(
        "Array.from(document.querySelectorAll('.master button')).every(b=>b.textContent.includes('Historical'))",
      ),
    )
    await evaluate(
      "document.querySelector('.master button:last-child').click()",
    )
    assert.ok(
      await evaluate(
        "document.querySelector('.master button.selected').textContent.includes(document.querySelector('.master article h2').textContent)",
      ),
    )
    await evaluate("location.hash='Investigation/0'")
    await wait("document.querySelector('h1')?.textContent==='Investigation'")
    await evaluate("location.hash='Recovery/0'")
    await wait("document.querySelector('h1')?.textContent==='Recovery'")
    await evaluate('history.back()')
    await wait("document.querySelector('h1')?.textContent==='Investigation'")
    await evaluate('history.forward()')
    await wait("document.querySelector('h1')?.textContent==='Recovery'")
    await evaluate("location.hash='Guided%20demo/1'")
    await wait("document.body.innerText.includes('SCENE 2 OF 9')")
    await evaluate("document.querySelector('footer .primary').click()")
    await wait("document.body.innerText.includes('SCENE 3 OF 9')")
    await evaluate('history.back()')
    await wait("document.body.innerText.includes('SCENE 2 OF 9')")
    await evaluate('history.forward()')
    await wait("document.body.innerText.includes('SCENE 3 OF 9')")
    await evaluate("location.hash='Live%20workspace/0'")
    await wait("document.querySelector('form')")
    assert.equal(
      await evaluate(
        "Array.from(document.querySelectorAll('form input')).every(e=>e.labels.length===1)",
      ),
      true,
    )
    await evaluate("document.querySelector('form input').focus()")
    await key('Tab')
    assert.equal(await evaluate('document.activeElement.type'), 'password')
    const form = async (key, token, event = '') => {
      for (const [index, value] of [key, token, event].entries())
        await evaluate(
          "(()=>{const e=document.querySelectorAll('form input')[" +
            index +
            "];Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e," +
            JSON.stringify(value) +
            ");e.dispatchEvent(new Event('input',{bubbles:true}))})()",
        )
      await evaluate("document.querySelector('form button').click()")
    }
    await form('unknown-workspace', 'invalid-browser-test')
    await wait(
      process.env.TEST_AGENT_TOKEN
        ? "document.querySelector('[role=status]').innerText.includes('401')"
        : "['401','503'].some(code=>document.querySelector('[role=status]').innerText.includes(code))",
    )
    await screen('live-unauthorized')
    if (process.env.TEST_AGENT_TOKEN) {
      await form('outside-grant', process.env.TEST_AGENT_TOKEN)
      await wait(
        "document.querySelector('[role=status]').innerText.includes('403')",
      )
      assert.ok(
        await evaluate(
          "!document.querySelector('[role=status]').innerText.includes('9cba0c48')",
        ),
      )
      await form(process.env.TEST_WORKSPACE, process.env.TEST_AGENT_TOKEN)
      await wait(
        "document.querySelector('[role=status]').innerText.includes('Revision 4 · 9cba0c48-14c0-4527-918c-5e74db1efd16')",
      )
    }
    if (process.env.TEST_AGENT_TOKEN) {
      await evaluate("document.querySelector('input[type=password]').value=''")
      await screen('live-success')
    }
    if (process.env.TEST_RETRIEVAL) {
      await form(
        process.env.TEST_WORKSPACE,
        process.env.TEST_AGENT_TOKEN,
        process.env.TEST_RETRIEVAL,
      )
      await wait(
        "document.querySelector('[role=status]').innerText.startsWith('Run ')",
      )
    }
    assert.deepEqual(mutations, [])
    await call('Emulation.setDeviceMetricsOverride', {
      width: 390,
      height: 844,
      deviceScaleFactor: 1,
      mobile: true,
    })
    await evaluate("location.hash='Investigation/0'")
    await wait("document.querySelector('.graph')")
    assert.ok(
      await evaluate('document.documentElement.scrollWidth<=innerWidth'),
      'Mobile overflow',
    )
    await screen('mobile-graph')
    assert.deepEqual(errors, [])
    console.log(
      'Passed seven routes, nine scenes, refresh, replay interaction, graph, mobile width and denied workspace access' +
        (process.env.TEST_AGENT_TOKEN ? ', authenticated workspace read' : '') +
        (process.env.TEST_RETRIEVAL
          ? ', authenticated retrieval metadata'
          : ''),
    )
  }
} finally {
  clearTimeout(watchdog)
  chrome.kill()
  await exit
  await rm(profile, { recursive: true, force: true })
}
