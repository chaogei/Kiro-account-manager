import assert from 'node:assert/strict'
import fs from 'node:fs'
import vm from 'node:vm'
import test from 'node:test'
import ts from 'typescript'

const regionModule = { exports: {} }
vm.runInNewContext(ts.transpileModule(
  fs.readFileSync(new URL('../src/main/kiroRegions.ts', import.meta.url), 'utf8'),
  { compilerOptions: { module: ts.ModuleKind.CommonJS } }
).outputText, regionModule)
const { getAccountProvider, getKiroApiEndpoint, getKiroProfileRegion } = regionModule.exports

const euArn = 'arn:aws:codewhisperer:eu-central-1:123456789012:profile/EUTEST'
const usArn = 'arn:aws:codewhisperer:us-east-1:123456789012:profile/USTEST'
const mainPath = new URL('../src/main/index.ts', import.meta.url)
const apiPath = new URL('../src/main/proxy/kiroApi.ts', import.meta.url)
const storePath = new URL('../src/renderer/src/store/accounts.ts', import.meta.url)

// Load the actual request handlers with mocked I/O, without starting Electron
// or using saved credentials. TypeScript's parser also finds nested handlers.
function loadHandlers(file, names, dependencies = {}) {
  const source = ts.createSourceFile(file.pathname, fs.readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
  const declarations = new Map()
  function visit(node) {
    if (ts.isFunctionDeclaration(node) && node.name && names.includes(node.name.text)) {
      declarations.set(node.name.text, node.getText(source))
    } else if ((ts.isVariableDeclaration(node) || ts.isPropertyAssignment(node)) &&
      node.initializer && names.includes(node.name.getText(source))) {
      declarations.set(node.name.getText(source), `const ${node.name.getText(source)} = ${node.initializer.getText(source)}`)
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
  assert.equal(declarations.size, names.length, 'All tested handlers must exist in the application')
  const code = ts.transpileModule(
    [...declarations.values(), `Object.assign(exports, { ${names.join(', ')} })`].join('\n'),
    { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }
  ).outputText
  const context = {
    exports: {}, URLSearchParams, setTimeout, clearTimeout, AbortController,
    console: { log() {}, warn() {}, error() {} },
    getAccountProvider, getKiroApiEndpoint, getKiroProfileRegion,
    ...dependencies
  }
  vm.runInNewContext(code, context)
  return context.exports
}

function modelHandlers(request, discovery = async () => euArn) {
  return loadHandlers(apiPath, ['getQServiceEndpoint', 'fetchKiroModels'], {
    getAccountMachineId: () => 'test-machine',
    getKiroUserAgent: () => 'test', getKiroAmzUserAgent: () => 'test',
    resolveProfileArn: account => account.profileArn,
    fetchEnterpriseProfileArn: discovery,
    throwIfAborted: signal => signal?.throwIfAborted(),
    getAbortError: () => new Error('aborted'),
    fetchWithProxy: request
  })
}

test('profile region takes precedence without changing the authentication region', () => {
  assert.equal(getKiroApiEndpoint('us-east-1', euArn), 'https://q.eu-central-1.amazonaws.com')
  assert.equal(getKiroApiEndpoint('eu-central-1', usArn), 'https://q.us-east-1.amazonaws.com')
  assert.equal(getKiroProfileRegion('eu-west-1'), 'eu-central-1')
  assert.equal(getAccountProvider(undefined, 'Enterprise', 'IdC'), 'Enterprise')
  assert.equal(getAccountProvider(undefined, undefined, 'external_idp'), 'Enterprise')
  assert.equal(getAccountProvider('Google', undefined, 'social'), 'Google')
})

test('profile discovery checks Frankfurt after an empty US result using the same login', async () => {
  const calls = []
  const { fetchEnterpriseProfileArn } = loadHandlers(apiPath, ['getQServiceEndpoint', 'fetchEnterpriseProfileArn'], {
    getAccountMachineId: () => 'test', getKiroUserAgent: () => 'test', getKiroAmzUserAgent: () => 'test', uuidv4: () => 'test',
    fetchWithProxy: async (url, options) => {
      calls.push({ url, token: options.headers.Authorization })
      return { ok: true, json: async () => ({ profiles: url.includes('eu-central-1') ? [{ arn: euArn }] : [] }) }
    }
  })
  const account = { id: '', region: 'us-east-1', accessToken: 'test-token' }
  assert.equal(await fetchEnterpriseProfileArn(account), euArn)
  assert.equal(calls.length, 2)
  assert.equal(new URL(calls[0].url).hostname, 'q.us-east-1.amazonaws.com')
  assert.equal(new URL(calls[1].url).hostname, 'q.eu-central-1.amazonaws.com')
  assert.ok(calls.every(call => call.token === 'Bearer test-token'))
  assert.equal(account.region, 'us-east-1')
})

test('denied profile discovery does not return a hardcoded fallback ARN', async () => {
  const { fetchEnterpriseProfileArn } = loadHandlers(apiPath, ['getQServiceEndpoint', 'fetchEnterpriseProfileArn'], {
    getAccountMachineId: () => 'test', getKiroUserAgent: () => 'test', getKiroAmzUserAgent: () => 'test', uuidv4: () => 'test',
    fetchWithProxy: async () => ({ ok: false, status: 403 })
  })
  assert.equal(await fetchEnterpriseProfileArn({ id: '', region: 'us-east-1' }), undefined)
})

test('model listing resolves an EU profile before selecting its endpoint', async () => {
  const calls = []
  const { fetchKiroModels } = modelHandlers(async url => {
    calls.push(new URL(url))
    return { ok: true, json: async () => ({ models: [{ modelId: 'test-model' }] }) }
  })
  const account = { id: '', region: 'us-east-1', provider: 'Enterprise' }
  const models = await fetchKiroModels(account)
  assert.equal(models[0].modelId, 'test-model')
  assert.equal(calls[0].hostname, 'q.eu-central-1.amazonaws.com')
  assert.equal(calls[0].searchParams.get('profileArn'), euArn)
  assert.equal(account.region, 'us-east-1')
})

test('a US profile stays on the US endpoint', async () => {
  let host
  const { fetchKiroModels } = modelHandlers(async url => {
    host = new URL(url).hostname
    return { ok: true, json: async () => ({ models: [] }) }
  })
  await fetchKiroModels({ id: '', region: 'us-east-1', provider: 'Enterprise', profileArn: usArn })
  assert.equal(host, 'q.us-east-1.amazonaws.com')
})

test('chat requests follow the EU profile region while US fallback endpoints stay available', () => {
  const { getSortedEndpoints } = loadHandlers(apiPath, ['KIRO_ENDPOINTS', 'getSortedEndpoints'])
  const eu = getSortedEndpoints(undefined, euArn)
  assert.equal(eu.length, 1)
  assert.equal(new URL(eu[0].url).hostname, 'q.eu-central-1.amazonaws.com')
  assert.equal(new URL(getSortedEndpoints('codewhisperer', euArn)[0].url).hostname, 'q.eu-central-1.amazonaws.com')
  const cli = getSortedEndpoints('amazonq-cli', euArn)
  assert.equal(cli.length, 1)
  assert.equal(cli[0].name, 'AmazonQCLI')
  assert.equal(new URL(cli[0].url).hostname, 'q.eu-central-1.amazonaws.com')
  const us = getSortedEndpoints(undefined, usArn)
  assert.equal(us.length, 2)
  assert.equal(new URL(us[0].url).hostname, 'codewhisperer.us-east-1.amazonaws.com')
  assert.equal(new URL(us[1].url).hostname, 'q.us-east-1.amazonaws.com')
})

test('model authorization failures are reported instead of returning an empty successful list', async () => {
  const { fetchKiroModels } = modelHandlers(async () => ({ ok: false, status: 403, text: async () => 'Invalid token' }))
  await assert.rejects(
    fetchKiroModels({ id: '', region: 'us-east-1', provider: 'Enterprise', profileArn: euArn }),
    /HTTP 403.*Invalid token/
  )
})

test('a missing Enterprise profile prevents a model request using a fabricated ARN', async () => {
  const { fetchKiroModels } = modelHandlers(() => assert.fail('Must not request models'), async () => undefined)
  await assert.rejects(fetchKiroModels({ id: '', provider: 'Enterprise' }), /No accessible Kiro profile/)
})

test('Enterprise usage uses REST even when CBOR is configured', async () => {
  const calls = []
  const { getUsageAndLimits } = loadHandlers(mainPath, ['getUsageAndLimits'], {
    currentUsageApiType: 'cbor',
    fetchEnterpriseProfileArn: async () => euArn,
    getUsageLimitsRest: async (...args) => {
      calls.push(args)
      return { userInfo: { userId: 'test-user' } }
    },
    normalizeResetDate: value => value,
    kiroApiRequest: () => assert.fail('Enterprise must not call the web portal')
  })
  const usage = await getUsageAndLimits('test-token', 'Enterprise', undefined, undefined, 'us-east-1')
  assert.equal(usage.userInfo.userId, 'test-user')
  assert.equal(calls[0][1], euArn)
  assert.equal(calls[0][3], 'us-east-1')
})

test('usage requests follow a known ARN and never retry it against another region', async () => {
  const calls = []
  const { getUsageLimitsRest } = loadHandlers(mainPath, ['getUsageLimitsRest', 'getRestApiBase'], {
    getCurrentMachineId: () => 'test',
    getFallbackRestApiBase: () => 'https://q.us-east-1.amazonaws.com',
    fetchRestApi: async (base, path) => {
      calls.push({ base, path })
      return { ok: false, status: 403, text: async () => 'Denied' }
    }
  })
  await assert.rejects(getUsageLimitsRest('test-token', euArn, undefined, 'us-east-1'), /HTTP 403/)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].base, 'https://q.eu-central-1.amazonaws.com')
  assert.equal(new URL(calls[0].path, calls[0].base).searchParams.get('profileArn'), euArn)
})

test('Enterprise account info reuses REST user info without a portal lookup', async () => {
  let usageCalls = 0
  const { getAccountInfo } = loadHandlers(mainPath, ['getAccountInfo'], {
    getUsageAndLimits: async () => {
      usageCalls++
      return { userInfo: { userId: 'existing-user' } }
    },
    getUserInfo: () => assert.fail('Must not call the web portal')
  })
  const result = await getAccountInfo('test-token', 'Enterprise', euArn)
  assert.equal(result.userInfoResult.userId, 'existing-user')
  assert.equal(result.userInfoResult.email, undefined)
  assert.equal(usageCalls, 1)
})

test('liveness forwards the nested profile ARN, Enterprise provider, and US authentication region', async () => {
  let sent
  const diagnosePath = new URL('../src/renderer/src/components/pages/DiagnosePage.tsx', import.meta.url)
  const { testOneAccount } = loadHandlers(diagnosePath, ['testOneAccount'], {
    useCallback: callback => callback,
    livenessModel: 'test-model', livenessMessage: 'test',
    getAccountProxyUrl: () => undefined,
    window: { api: { diagnoseAccountLiveness: async params => { sent = params; return { success: true } } } }
  })
  await testOneAccount({
    id: 'test', idp: 'Enterprise',
    credentials: { region: 'us-east-1', profileArn: euArn, startUrl: 'https://example.test/start' }
  })
  assert.equal(sent.account.profileArn, euArn)
  assert.equal(sent.account.provider, 'Enterprise')
  assert.equal(sent.account.region, 'us-east-1')
  assert.equal(sent.account.startUrl, 'https://example.test/start')
})

test('liveness passes an EU profile to chat while keeping authentication in the US', async () => {
  let sent
  const { diagnoseAccountLiveness } = loadHandlers(mainPath, ['diagnoseAccountLiveness'], {
    openaiToKiro: () => ({}),
    callKiroApi: async account => { sent = account; return { content: 'pong' } }
  })
  const result = await diagnoseAccountLiveness({
    account: { id: 'test', accessToken: 'test-token', region: 'us-east-1', provider: 'Enterprise', profileArn: euArn }
  })
  assert.equal(result.success, true)
  assert.equal(sent.profileArn, euArn)
  assert.equal(sent.region, 'us-east-1')
  assert.equal(getKiroApiEndpoint(sent.region, sent.profileArn), 'https://q.eu-central-1.amazonaws.com')
})

test('liveness retains refreshed credentials even when the chat request fails', async () => {
  const events = []
  let refreshInput
  const { diagnoseAccountLiveness } = loadHandlers(mainPath, ['diagnoseAccountLiveness'], {
    refreshAccountToken: async account => {
      refreshInput = account
      return { success: true, data: { accessToken: 'new-access', refreshToken: 'new-refresh', expiresIn: 3600, profileArn: euArn } }
    },
    mainWindow: { webContents: { send: (name, data) => events.push({ name, data }) } },
    openaiToKiro: () => ({}),
    callKiroApi: async account => {
      assert.equal(account.accessToken, 'new-access')
      assert.equal(account.refreshToken, 'new-refresh')
      assert.equal(account.profileArn, euArn)
      throw new Error('test chat failure')
    }
  })
  const result = await diagnoseAccountLiveness({
    account: { id: 'test', accessToken: 'old-access', refreshToken: 'old-refresh', expiresAt: 1, region: 'us-east-1', provider: 'Enterprise' }
  })
  assert.equal(result.success, false)
  assert.match(result.error, /test chat failure/)
  assert.equal(refreshInput.credentials.region, 'us-east-1')
  assert.equal(events[0].name, 'background-refresh-result')
  assert.equal(events[0].data.data.refreshToken, 'new-refresh')
})

test('failed liveness refresh reports the error without calling chat with an expired token', async () => {
  const { diagnoseAccountLiveness } = loadHandlers(mainPath, ['diagnoseAccountLiveness'], {
    refreshAccountToken: async () => ({ success: false, error: { message: 'test refresh failure' } }),
    callKiroApi: () => assert.fail('Must not send an expired token')
  })
  const result = await diagnoseAccountLiveness({ account: { accessToken: 'old', refreshToken: 'old', expiresAt: 1 } })
  assert.equal(result.success, false)
  assert.match(result.error, /test refresh failure/)
})

test('partial background failures report errors while retaining rotated tokens and saved account data', async () => {
  const events = []
  const { backgroundBatchRefresh } = loadHandlers(mainPath, ['backgroundBatchRefresh'], {
    poolRefreshInFlightIds: new Set(), proxyServer: undefined,
    refreshTokenByMethod: async () => ({ success: true, accessToken: 'new-access', refreshToken: 'new-refresh', expiresIn: 3600 }),
    readKiroAuthTokenFile: async () => null,
    lastSwitchedAccountId: null,
    getUsageAndLimits: async () => { throw new Error('HTTP 403: denied') },
    getUserInfo: () => assert.fail('Enterprise must not call the web portal'),
    mainWindow: { webContents: { send: (name, data) => events.push({ name, data }) } }
  })
  const account = {
    id: 'test-account', email: 'saved@example.test', profileArn: euArn,
    credentials: { provider: 'Enterprise', region: 'us-east-1', accessToken: 'old-access', refreshToken: 'old-refresh' },
    usage: { current: 12, limit: 100 }, subscription: { title: 'Saved plan' }
  }
  const result = await backgroundBatchRefresh([account])
  assert.equal(result.tokenSuccessCount, 1)
  assert.equal(result.infoFailedCount, 1)
  assert.equal(result.successCount, 0)
  assert.equal(result.failedCount, 1)
  assert.equal(result.success, false)
  const event = events.find(event => event.name === 'background-refresh-result').data
  assert.equal(event.success, true, 'Successful credential rotation must still reach the store')
  assert.equal(event.data.refreshToken, 'new-refresh')
  assert.equal(event.data.status, 'error')
  assert.match(event.data.errorMessage, /Usage lookup failed/)

  let state = { accounts: new Map([[account.id, account]]) }
  const { applyBackgroundRefreshResults } = loadHandlers(storePath, ['applyBackgroundRefreshResults'], {
    set: update => { state = { ...state, ...update(state) } }
  })
  applyBackgroundRefreshResults([event])
  const saved = state.accounts.get(account.id)
  assert.equal(saved.credentials.refreshToken, 'new-refresh')
  assert.equal(saved.credentials.region, 'us-east-1')
  assert.equal(saved.email, 'saved@example.test')
  assert.equal(saved.usage.current, 12)
  assert.equal(saved.subscription.title, 'Saved plan')
  assert.equal(saved.status, 'error')
})
