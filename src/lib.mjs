'use strict'

import { constants as fsConstants } from 'fs'
import fs from 'fs/promises'
import os from 'os'
import path from 'path'
import { setTimeout } from 'node:timers/promises'

import rehypeFormat from 'rehype-format'
import rehypeParse from 'rehype-parse'
import rehypeStringify from 'rehype-stringify'
import { unified } from 'unified'
import * as Sentry from '@sentry/node'

import OpenAI from 'openai'
import { anonymizeProxy, closeAnonymizedProxy } from 'proxy-chain'
import { addExtra } from 'puppeteer-extra'
import StealthPlugin from 'puppeteer-extra-plugin-stealth'
import vanillaPuppeteer, { KnownDevices } from 'puppeteer-core'
import userAgentOverride from './plugins/user-agent-override.mjs'

import { puppeteerConfigForArgs } from './puppeteer.mjs'
import { templateProfilePathForArgs, toggleAdblocklists, classifyCapture, getOptionalDefaultComponentIds, proxyUrlWithAuth, fixupBundleStackTrace, getBundlePaths } from './setupUtil.mjs'
import { pslGetDomain } from './suffixInfo.mjs'
import { buildArchiveKey, archiveObjectMetadata, uploadWprArchive, archiveModeWantsS3, wprS3Bucket } from './wprS3.mjs'
import { generateRandomToken } from './util.mjs'

import { cookieNoticeClassifier, browserNoticeClassifier } from './text-classification.mjs'
import { WprGoSession, WprGoError } from './wpr.mjs'

// Upper bound for screenshots streamed while the page loads and settles;
// keeps the streamed transfer a small multiple of the final report size.
const MAX_INTERIM_FRAMES = 8
const INTERIM_FRAME_INTERVAL_MS = 1000

const openai = new OpenAI({
  baseURL: process.env.OPENAI_BASE_URL || 'http://localhost:11434/v1',
  apiKey: process.env.OPENAI_API_KEY || 'ollama'
})

const inPageAPI = {
  extractFrameText: (iframeHandle) => {
    return iframeHandle.contentFrame().then(frameDoc => frameDoc.evaluate(() => document.documentElement.innerText))
  },
  classifyCookieNoticeText: (innerText) => {
    return cookieNoticeClassifier(innerText, openai)
  },
  classifyBrowserNoticeText: (innerText) => {
    return browserNoticeClassifier(innerText, openai)
  },
  // Delegates to the shared PSL singleton in suffixInfo.mjs so the list is
  // parsed only once per process even with archive storage in use. The
  // hostname is passed through unchanged (it may include a port, which the
  // parser handles the same way the pre-singleton implementation did).
  getETLDP1: (hostname) => {
    return pslGetDomain(hostname)
  }
}

const shouldBlockRequest = (request) => {
  const url = request.url()

  // Block non-http/https/data URLs
  if (!url.startsWith('http://') && !url.startsWith('https://') && !url.startsWith('data:')) {
    console.log(`Blocked URL: ${url}`)
    return true
  }

  return false
}

// WebP supports a maximum resolution of 16383x16383. Full-page captures
// exceeding this in either dimension are preflighted to PNG; element
// screenshots fall back to PNG on encode failure.
const WEBP_MAX_DIMENSION = 16383

const CAPTURE_FAILURE_RE = /unable to (capture|encode)/i

const takeScreenshot = async (page, target, options) => {
  let type = 'webp'
  if (options.fullPage) {
    const { width, height } = await page.evaluate(() => ({
      width: document.documentElement.scrollWidth,
      height: document.documentElement.scrollHeight
    }))
    if (width > WEBP_MAX_DIMENSION || height > WEBP_MAX_DIMENSION) {
      type = 'png'
    }
  }
  try {
    return { data: await target.screenshot({ ...options, type, encoding: 'base64' }), type }
  } catch (err) {
    // Only retry on capture/encode failures, not on timeouts or closed targets.
    if (type === 'webp' && CAPTURE_FAILURE_RE.test(String(err?.message))) {
      console.warn('WebP screenshot failed, retrying as PNG:', err.message)
      try {
        return { data: await target.screenshot({ ...options, type: 'png', encoding: 'base64' }), type: 'png' }
      } catch (retryErr) {
        err.cause = retryErr
      }
    }
    throw err
  }
}

export const checkPage = async (args) => {
  let url = args.url
  const includeScreenshot = args.screenshot ?? true
  const includeMarkup = args.markup ?? true
  const slowCheck = args.slowCheck ?? false
  const blockNonHttpRequests = args.blockNonHttpRequests ?? true
  const deviceName = args.device
  const wpr = args.wpr
  const userAgent = args.userAgent

  const report = {
    originalUrl: url,
    timestamp: Date.now(),
    scriptSources: new Set()
  }

  // Optional streaming hooks: onProgress receives one event per phase and
  // onScreenshot receives viewport-sized webp frames as base64 strings while
  // the page loads.
  // Both are absent for the buffered JSON response and for the tests.
  const onProgress = args.onProgress
  const reportProgress = (phase, extra = {}) => {
    if (onProgress !== undefined) {
      onProgress({ phase, t: Date.now() - report.timestamp, ...extra })
    }
  }

  const templateProfile = templateProfilePathForArgs(args)
  reportProgress('preparing-profile')
  // Only operate on a copy of the template profile
  const workingProfile = await fs.mkdtemp(path.join(os.tmpdir(), 'cookiecrumbler-profile-'))

  try {
    await fs.cp(templateProfile, workingProfile, { recursive: true, mode: fsConstants.COPYFILE_FICLONE })
  } catch (err) {
    await fs.rm(workingProfile, { recursive: true })
    report.error = err.stack
    return report
  }
  const listCatalogPath = path.join(workingProfile, 'gkboaolpopklhgplhaaiboijnklogmbc', '999.999', 'list_catalog.json')
  // Only record captures carry a filter-list class; reads of the optional
  // list set must not fail the check itself, so anything unexpected falls
  // back to the honest "custom" bucket
  let captureClass = 'custom'
  if (args.wpr?.action === 'record') {
    try {
      // The pre-patch working catalog defines the exposed optional lists
      // (all shipped default-enabled) and lets classification detect
      // deviations on other entries; toggleAdblocklists must run after
      const listCatalog = JSON.parse(await fs.readFile(listCatalogPath, 'utf8'))
      captureClass = classifyCapture({
        adblockLists: args.adblockLists,
        additionalFilterRules: args.additionalFilterRules,
        optionalListIds: Object.keys(getOptionalDefaultComponentIds({ profileDir: workingProfile })),
        listCatalog
      })
    } catch (error) {
      console.warn(`Capture classification failed: ${error.message}`)
    }
  }
  toggleAdblocklists(listCatalogPath, args.adblockLists ?? {})

  let proxyUrl
  const cleanupEarlyExit = async () => {
    if (proxyUrl !== undefined) {
      await closeAnonymizedProxy(proxyUrl, true)
      proxyUrl = undefined
      console.log('Proxy closed')
    }
    await fs.rm(workingProfile, { recursive: true, force: true })
  }

  // Add individual filter rules to the custom filters list
  if (args.additionalFilterRules?.length) {
    const localStatePath = path.join(workingProfile, 'Local State')
    const localState = JSON.parse(await fs.readFile(localStatePath, 'utf8'))
    if (!localState.brave || !localState.brave.ad_block) {
      report.error = 'Unexpected profile format: missing brave ad_block settings'
      await cleanupEarlyExit()
      return report
    }
    const additionalRulesText = args.additionalFilterRules.join('\n')
    localState.brave.ad_block.custom_filters = additionalRulesText
    await fs.writeFile(localStatePath, JSON.stringify(localState))
  }

  if (wpr?.action === 'replay' && args.location) {
    // Replay routes traffic through the wpr process, which cannot be combined
    // with a client-specified proxy; netlog recording does not use wpr and
    // works with proxies.
    report.error = 'Specifying a proxy is currently unsupported when replaying WprGo archives'
    await cleanupEarlyExit()
    return report
  }
  let wprSession
  let wprGoPorts
  let netlogPath
  let injectScript
  if (args.location) {
    reportProgress('starting-proxy')
    proxyUrl = await anonymizeProxy(proxyUrlWithAuth(args.location))
    console.log(`Started local proxy server: ${proxyUrl}`)
  }
  if (wpr !== undefined) {
    try {
      reportProgress('starting-wpr')
      // Record mode has no archive to pick a first URL from
      if (wpr.action === 'record' && !url) {
        throw new WprGoError('A URL is required when recording a WprGo archive')
      }
      wprSession = new WprGoSession({
        ...wpr,
        captureInfo: {
          captureClass,
          adblockLists: args.adblockLists ?? {},
          additionalFilterRules: args.additionalFilterRules
        }
      })
      const prepared = await wprSession.prepare({ url })
      if (!url) {
        if (prepared.firstUrl === undefined) {
          throw new WprGoError('No URL specified and no URLs found in the WprGo archive')
        }
        url = prepared.firstUrl
        report.originalUrl = url
        console.log(`No URL specified, using first URL from archive: ${url}`)
      }
      wprGoPorts = wprSession.ports
      netlogPath = prepared.netlogPath
      injectScript = prepared.injectScript
    } catch (error) {
      if (wprSession !== undefined) {
        await wprSession.cleanup()
      }
      report.error = error instanceof WprGoError ? error.message : `WprGo failure: ${error.message}`
      await cleanupEarlyExit()
      return report
    }
  }
  let browser
  let page
  // Teardown steps are guarded individually: a failing close must not skip
  // the remaining ones (or the tmp/profile/proxy cleanup below)
  const tryOrWarn = (operation, label) => operation().catch(error => console.warn(`${label} failed:`, error.message))
  try {
    const puppeteerArgs = await puppeteerConfigForArgs({
      ...args,
      pathForProfile: workingProfile,
      proxyServer: proxyUrl,
      wprGoPorts,
      netlogPath,
      // Prevent mid-check Brave component downloads; setup must not set this.
      invalidateComponentUpdater: true
    })
    const pptr = addExtra(vanillaPuppeteer)
    const stealth = StealthPlugin()
    stealth.enabledEvasions.delete('user-agent-override')
    pptr.use(stealth)
    const userAgentOverridePlugin = userAgentOverride({
      ...(userAgent ? { userAgent } : {}),
    })
    pptr.use(userAgentOverridePlugin)

    browser = await Sentry.startSpan({ name: 'Launch Browser' }, () => {
      return pptr.launch(puppeteerArgs)
    })
    reportProgress('browser-launched')

    page = await browser.newPage()
    // puppeteer-extra's async page hook can race with the first navigation.
    await userAgentOverridePlugin.onPageCreated(page)
    if (injectScript !== undefined) {
      // WprGo record: no proxy rewrites responses, so the deterministic.js
      // script is injected before any page script on every navigation instead.
      await page.evaluateOnNewDocument(injectScript)
    }

    const onScreenshot = args.onScreenshot
    const interimFrames = { count: 0, busy: false }
    const captureInterimFrame = async () => {
      const canCapture = onScreenshot !== undefined &&
        includeScreenshot !== false &&
        interimFrames.busy === false &&
        interimFrames.count < MAX_INTERIM_FRAMES
      if (!canCapture) {
        return
      }
      interimFrames.busy = true
      try {
        // viewport-sized webp keeps every frame cheap to stream live
        // puppeteer's base64 encoding avoids a Buffer dependency: on newer
        // Node runtimes screenshot() returns a plain Uint8Array, whose
        // toString('base64') would produce a comma-separated number list
        const frame = await page.screenshot({ type: 'webp', quality: 75, optimizeForSpeed: true, encoding: 'base64' })
        interimFrames.count += 1
        onScreenshot(frame, { seq: interimFrames.count, t: Date.now() - report.timestamp })
      } catch {
        // captures racing a navigation can fail; interim frames are best-effort
      } finally {
        interimFrames.busy = false
      }
    }

    // Paces interim captures across a settle window
    const waitWithInterimFrames = async (ms) => {
      let waited = 0
      while (waited < ms) {
        const slice = Math.min(INTERIM_FRAME_INTERVAL_MS, ms - waited)
        await setTimeout(slice)
        waited += slice
        await captureInterimFrame()
      }
    }

    if (blockNonHttpRequests) {
      if (!url.startsWith('http://') && !url.startsWith('https://')) {
        throw new Error('Blocked non-HTTP(S) request')
      }

      let blockError
      await page.setRequestInterception(true)
      page.on('request', (request) => {
        if (shouldBlockRequest(request)) {
          request.abort()
          blockError = new Error('Blocked non-HTTP(S) request')
        } else {
          request.continue()
        }
      })
      if (blockError) {
        throw blockError
      }
    }

    // Track all domains that scripts are loaded from
    page.on('response', (response) => {
      const domain = new URL(response.url()).hostname
      if (['script', 'fetch', 'xhr'].includes(response.request().resourceType())) {
        report.scriptSources.add(domain)
      }
    })

    // Emulate the device if the device name is set
    if (deviceName) {
      const device = KnownDevices[deviceName]
      await page.emulate(device)
    }

    // Set custom user agent if provided (overrides device user agent)
    if (userAgent) {
      await page.setUserAgent(userAgent) // this will also override Sec-CH-UA
    }

    reportProgress('navigating', { url })
    await Sentry.startSpan({ name: 'domcontentloaded' }, () => {
      return page.goto(url, { waitUntil: 'domcontentloaded' })
    })
    reportProgress('page-loaded')
    // attach the slow-check navigation wait before the interim capture: the
    // capture is a slow round trip on a still-loading page, and a redirect
    // completing while it runs would otherwise be missed, running
    // waitForNavigation into its 30s timeout
    const settleSlow = slowCheck
      ? page.waitForNavigation({ waitUntil: ['load', 'networkidle2'], timeout: 30000 })
      : undefined
    // the rejection is handled at the await below; without this handler the
    // wait could reject while the interim capture runs and be logged as an
    // unhandled rejection in between
    settleSlow?.catch(() => {})
    await captureInterimFrame()

    const waitTimeMs = args.seconds * 1000

    if (slowCheck) {
      console.log('Performing slow check, waiting for network to settle.')
      reportProgress('settling-network')
      let networkSettled = true
      try {
        await settleSlow
        console.log('Network settled')
      } catch (error) {
        networkSettled = false
        console.warn('Navigation timed out or failed:', error.message)
      }
      reportProgress('network-settled', { settled: networkSettled })
      await captureInterimFrame()
      // wait longer for slow check
      reportProgress('waiting-settle')
      await waitWithInterimFrames(waitTimeMs)
    }

    reportProgress('waiting-settle')
    await waitWithInterimFrames(waitTimeMs)

    reportProgress('classifying')
    const randomToken = generateRandomToken()
    await page.exposeFunction(randomToken, (name, ...args) => inPageAPI[name](...args))

    // Bundled code is in CommonJS format.
    // CJS is not normally intended for in-browser use. Why choose it over ESM?
    // - ESM can be imported natively via inline `data:` URLs
    // - but evaluation of `data:` URLs can be blocked by pages with strict CSP
    // - ESM's import/export semantics cannot be polyfilled
    // - Disabling CSP is not ideal because it can reveal use of puppeteer
    // Instead,
    // - CJS uses `module.exports`, which doesn't exist in-browser
    // - `module.exports` semantics can be polyfilled with the small wrapper script below
    const inpageBundle = getBundlePaths('index.js')

    const bundleCode = await fs.readFile(inpageBundle.code, 'utf8')

    const inpageWrapper = async (bundleCode, ...args) => {
      const module = { exports: {} }
      // eslint-disable-next-line
      eval(`"use strict";\n${bundleCode}`)
      const { inPageRoutine } = module.exports
      try {
        return await inPageRoutine(...args)
      } catch (e) {
        return e
      }
    }

    const inPageResult = await page.evaluateHandle(inpageWrapper, bundleCode, randomToken, args.hostOverride)

    try {
      if (await inPageResult.evaluate(async e => (await e) instanceof Error)) {
        const error = await inPageResult.evaluate(e => { return { message: e.message, stack: e.stack } })
        error.stack = await fixupBundleStackTrace(error, inpageBundle.sourcemap)
        throw error
      }

      const l = await inPageResult.evaluate(r => r.cookieNotices.length)

      reportProgress('capturing-artifacts')

      report.url = page.url()

      if (l > 1) {
        throw new Error('Too many candidate cookie notice elements detected (' + l + ')')
      }
      if (l === 1) {
        report.identified = true
        const cookieNotice = {
          innermostHideableElement: await inPageResult.evaluateHandle(r => r.cookieNotices[0].innermostHideableElement),
          outermostHideableElement: await inPageResult.evaluateHandle(r => r.cookieNotices[0].outermostHideableElement),
          hideableElementRange: await inPageResult.evaluate(r => r.cookieNotices[0].hideableElementRange),
          hideableIds: await inPageResult.evaluate(r => r.cookieNotices[0].hideableIds)
        }
        const boundingBox = await cookieNotice.innermostHideableElement.boundingBox()
        if (boundingBox.height === 0 || boundingBox.width === 0) {
          // it won't work for a screenshot. Find another element to capture, somehow
        } else if (includeScreenshot && includeScreenshot !== 'fullPage') {
          const { data: screenshotB64, type: screenshotType } = await takeScreenshot(page, cookieNotice.innermostHideableElement, { omitBackground: true, optimizeForSpeed: true })
          report.screenshot = screenshotB64
          report.screenshotType = screenshotType
        }
        if (includeMarkup) {
          report.markup = String(await unified()
            .use(rehypeParse, { fragment: true })
            .use(rehypeFormat)
            .use(rehypeStringify)
            .process(await cookieNotice.outermostHideableElement.evaluate(e => e.outerHTML))).trim()
          report.markupInner = String(await unified()
            .use(rehypeParse, { fragment: true })
            .use(rehypeFormat)
            .use(rehypeStringify)
            .process(await cookieNotice.innermostHideableElement.evaluate(e => e.outerHTML))).trim()
        }
        report.hideableIds = cookieNotice.hideableIds
        report.hideableElementRange = cookieNotice.hideableElementRange
      }
      report.classifiersUsed = await inPageResult.evaluate(r => r.classifiersUsed)
      // Add full page screenshot if explicitly requested or if no element was detected and screenshot is set to "always"
      if (['always', 'fullPage'].includes(includeScreenshot) && !report.screenshot) {
        // TODO: scroll to bottom to trigger lazy-loaded elements
        const { data: screenshotB64, type: screenshotType } = await takeScreenshot(page, page, { fullPage: true, omitBackground: true, optimizeForSpeed: true })
        report.screenshot = screenshotB64
        report.screenshotType = screenshotType
      }
      report.scrollBlocked = ((await inPageResult.evaluate(r => r.scrollBlocked)) === true)
      report.unsupportedBrowser = (await inPageResult.evaluate(r => r.unsupportedBrowser)) ?? null
      report.problematicOverlay = (await inPageResult.evaluate(r => r.problematicOverlay)) ?? null
    } catch (err) {
      report.error = err.stack
    } finally {
      await inPageResult.dispose()
    }
  } catch (err) {
    report.error = err.stack
  } finally {
    reportProgress('closing-browser')
    if (page !== undefined) await tryOrWarn(() => page.close(), 'Page close')
    if (browser !== undefined) await tryOrWarn(() => browser.close(), 'Browser close')
    if (args.location) {
      await tryOrWarn(() => closeAnonymizedProxy(proxyUrl, true), 'Proxy close')
      console.log('Proxy closed')
    }

    await tryOrWarn(() => fs.rm(workingProfile, { recursive: true, force: true }), 'Profile removal')
  }

  if (wprSession !== undefined) {
    try {
      reportProgress('archiving-wpr')
      // stop() must run after the browser exited above: the browser only
      // finalizes and stitches the netlog on exit. A browser that never
      // launched leaves no netlog to convert (record), but a spawned wpr
      // process still needs its teardown (replay).
      if (browser !== undefined || wprSession.action === 'replay') {
        const archiveData = await wprSession.stop()
        if (archiveData !== undefined) {
          const archiveMode = args.wpr?.archive
          if (archiveMode !== 's3') {
            report.wpr = archiveData
          }
          if (archiveModeWantsS3(archiveMode)) {
            try {
              const key = await buildArchiveKey({ captureClass, url, recordedAt: wprSession.recordedAt })
              const metadata = archiveObjectMetadata({ captureClass, url })
              await uploadWprArchive(Buffer.from(archiveData, 'base64'), key, metadata)
              report.wprS3Key = key
              report.wprS3Bucket = wprS3Bucket()
              console.log(`Stored WprGo archive in S3: s3://${wprS3Bucket()}/${key}`)
            } catch (error) {
              // Storage is auxiliary: the capture itself stays valid, and
              // 's3' callers detect the failure via the key's absence
              console.warn(`WprGo S3 storage failed: ${error.message}`)
              report.wprS3Error = error.message
            }
          }
        }
      }
    } catch (error) {
      report.error = error instanceof WprGoError ? error.message : `WprGo failure: ${error.message}`
    } finally {
      await wprSession.cleanup()
    }
  }

  report.scriptSources = Array.from(report.scriptSources) // Convert Set to Array
  return report
}

export { prepareProfile } from './prepareProfile.mjs'
