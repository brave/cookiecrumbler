import { generateRandomToken } from '../util.mjs'
import createTreeWalker from 'tree-walker-shadow-dom'

const windowRect = {
  left: 0,
  right: window.innerWidth,
  top: 0,
  bottom: window.innerHeight
}

/**
 * Collects all elements from the DOM that match the provided criteria
 * @param {Function} criteria
 */
const collectMatchingElements = (criteria) => {
  const elements = []
  const walker = createTreeWalker(
    document.documentElement,
    NodeFilter.SHOW_ELEMENT,
    e => criteria(e) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_SKIP
  )
  while (walker.nextNode()) {
    elements.push(walker.currentNode)
  }
  return elements
}

/**
 * Like Array.prototype.filter, but with support for async callbacks
 */
const asyncFilter = async (arr, predicate) => Promise.all(arr.map(predicate))
  .then((results) => arr.filter((_v, index) => results[index]))

/**
 * Returns false for hidden elements, or elements outside of the bounds of the viewport
 */
const isVisible = node => {
  if (!(node.checkVisibility && node.checkVisibility())) {
    return false
  }
  const nodeRect = node.getBoundingClientRect()
  if (nodeRect.left >= windowRect.right ||
    nodeRect.right <= windowRect.left ||
    nodeRect.top >= windowRect.bottom ||
    nodeRect.bottom <= windowRect.top) {
    return false
  }
  return true
}

/**
 * Returns only the elements that are *not* ancestors of any other input element
 */
const nonParentElements = elements => {
  const results = []
  if (elements.length > 0) {
    for (let i = elements.length - 1; i >= 0; i--) {
      let container = false
      for (let j = 0; j < elements.length; j++) {
        if (i !== j && elements[i].contains(elements[j])) {
          container = true
          break
        }
      }
      if (!container) {
        results.push(elements[i])
      }
    }
  }
  return results
}

/**
 * Returns the host a link points to, or undefined if its href cannot be parsed as a URL.
 * The `href` attribute is resolved directly because `a.href` is not always a URL string:
 * SVG `<a>` elements return an `SVGAnimatedString`, and HTML anchors return the raw
 * attribute value when it is not a valid URL (e.g. `href="http://"`).
 */
const linkHost = a => {
  try {
    return new URL(a.getAttribute('href'), a.baseURI).host
  } catch {
    return undefined
  }
}

/**
 * Returns false for elements that contain *both*:
 *  - more than 10 first-party links, and
 *  - more first-party links than third-party links
 *
 * Links with an unparseable href lead nowhere, so they are not counted.
 */
const hasManyFirstPartyLinks = async (getETLDP1, thisDomain, e) => {
  const linkHosts = Array.from(e.querySelectorAll('a[href]'), linkHost)
    .filter(host => host !== undefined)
  const linkPartiness = await Promise.all(linkHosts.map(async host => {
    const linkETLDP1 = await getETLDP1(host)
    return thisDomain === linkETLDP1
  }))
  const linkPartinessCount = linkPartiness.reduce((acc, v) => {
    if (v === true) {
      acc.first += 1
    } else {
      acc.third += 1
    }
    return acc
  }, { first: 0, third: 0 })

  if (linkPartinessCount.first > 10 && linkPartinessCount.first > linkPartinessCount.third) {
    return false
  }

  return true
}

/**
 * Uses the hostAPI to classify the inner text of an HTML element as either a cookie notice or not.
 * @param classifiersUsed {Set}
 */
const contentCheck = async (hostAPI, classifiersUsed, node) => {
  const innerText = node.innerText
  if (innerText === undefined || innerText.trim() === '') {
    // some sites dump their cookie notices into iframes
    const iframes = node.querySelectorAll('iframe')
    for (const iframe of iframes) {
      const innerText = await hostAPI.extractFrameText(iframe)
      if (innerText.trim() === '') {
        continue
      }
      const { classifier, classification } = await hostAPI.classifyCookieNoticeText(innerText)
      classifiersUsed.add(classifier)
      if (classification) {
        return true
      }
    }
    return false
  }
  const { classifier, classification } = await hostAPI.classifyCookieNoticeText(innerText)
  classifiersUsed.add(classifier)
  return classification
}

/**
 * Given a "minimum viable cookie notice", i.e. some element that fully contains the text
 * of a cookie notice and nothing further, collect:
 * - the furthest ancestor element that **should** be hidden in addition to the notice (for e.g. overlays)
 * - the furthest ancestor element that **can** be safely hidden without removing important page content
 * - a number representing the tree depth between the previous two elements
 * - any CSS `id`s within the tree between the previous two elements
 */
const expandDetectedCookieNotice = (node) => {
  let outermostHideableElement = node
  let innermostHideableElement = node
  let hideableElementRange = 1
  // Begin by looking upwards in the DOM for the outermost element that _can_ be hidden.
  // When traversing upwards, this is the last element that adds no additional content to the
  // original notice's `innerText`.
  while (outermostHideableElement.parentElement &&
    outermostHideableElement.parentElement.innerText.trim() === node.innerText.trim()) {
    outermostHideableElement = outermostHideableElement.parentElement
    hideableElementRange += 1
    // In the meantime, look for the innermost element that _should_ be hidden.
    // While traversing upwards, this is either the first element, or the last element that has:
    // - full screen dimensions, AND
    // - a blur filter and/or semi-transparent background style
    const style = getComputedStyle(outermostHideableElement)
    const nodeRect = outermostHideableElement.getBoundingClientRect()
    if (nodeRect.left === windowRect.left &&
      nodeRect.right === windowRect.right &&
      nodeRect.top === windowRect.top &&
      nodeRect.bottom === windowRect.bottom &&
      (style.backgroundColor.startsWith('rgba(') ||
        style.backdropFilter !== 'none')) {
      innermostHideableElement = outermostHideableElement
      hideableElementRange = 1
    }
  }

  let n = innermostHideableElement
  const hideableIds = []
  do {
    const id = n.getAttribute('id')
    if (id !== null && id !== '') {
      hideableIds.push(id)
    }
    if (n === outermostHideableElement) {
      break
    }
    n = n.parentElement
  } while (true)
  return {
    innermostHideableElement,
    outermostHideableElement,
    hideableElementRange,
    hideableIds
  }
}

// URL patterns to detect browser download links
const BROWSER_URL_PATTERNS = [
  '*://*.google.com/*chrome/*',
  '*://*.mozilla.org/*firefox/*',
  '*://*.getfirefox.com/*',
  '*://*.microsoft.com/*edge*',
  '*://*.apple.com/*safari*',
].map(p => new URLPattern(p))

const BROWSER_LINK_LABELS = [
  'Chrome',
  'Firefox',
  'Edge',
  'Safari',
]

/**
 * Collects candidate texts for "unsupported browser" page detection.
 */
function collectBrowserNoticeCandidates () {
  let browserLinkCount = 0
  const candidates = []

  // Check links for browser URL patterns or browser name labels.
  // On the second match, walk up the DOM to find the nearest ancestor with
  // text beyond just the matched link, and use that as a candidate.
  for (const link of document.querySelectorAll('a[href]')) {
    const text = (link.textContent || '').toLowerCase()
    if ((BROWSER_URL_PATTERNS.some(p => p.test(link.href)) ||
      BROWSER_LINK_LABELS.some(l => text.includes(l.toLowerCase()))) && isVisible(link)) {
      browserLinkCount++
      if (browserLinkCount >= 2) {
        let el = link
        while (el.parentElement) {
          const parentText = el.parentElement.innerText?.trim()
          if (parentText && parentText !== el.innerText?.trim()) {
            candidates.push(parentText)
            break
          }
          el = el.parentElement
        }
        break
      }
    }
  }

  // Check visible text elements for "browser" + "support"
  // First collect all matches, then filter to innermost elements to avoid duplicates from nesting
  const browserSupportElements = []
  for (const el of document.querySelectorAll('p, span, div, h1, h2, h3, h4, h5, h6, li, td, th, label')) {
    const text = (el.textContent || '').toLowerCase()
    if (text.includes('browser') && text.includes('support') && isVisible(el)) {
      browserSupportElements.push(el)
    }
  }
  for (const el of nonParentElements(browserSupportElements)) {
    const elText = (el.innerText || '').trim()
    if (elText) candidates.push(elText)
  }

  return { candidates }
}

/**
 * This is the main routine that runs within a page and returns information about detected elements.
 * Function dependencies from the host can be accessed via the API exposed by `randomToken`.
 */
export async function inPageRoutine (randomToken, hostOverride) {
  const hostMethods = ['getETLDP1', 'classifyCookieNoticeText', 'classifyBrowserNoticeText', 'extractFrameText']
  const hostAPI = hostMethods.reduce((acc, v) => {
    acc[v] = (...args) => window[randomToken](v, ...args)
    return acc
  }, {})

  const thisHost = hostOverride !== undefined ? hostOverride : new URL(window.location.href).host
  const thisDomain = await hostAPI.getETLDP1(thisHost)

  const classifiersUsed = new Set()

  // Collect cookie notices
  let elements = collectMatchingElements(e => {
    if (e.tagName === 'BODY') {
      return false
    }
    const computedStyle = getComputedStyle(e).position
    return (computedStyle === 'fixed' || computedStyle === 'sticky') && isVisible(e)
  })

  elements = await asyncFilter(elements, e =>
    hasManyFirstPartyLinks(hostAPI.getETLDP1, thisDomain, e)
  )

  elements = nonParentElements(elements)

  elements = await asyncFilter(elements, (node) => contentCheck(hostAPI, classifiersUsed, node))

  const identifiedCookieNotices = elements.map(expandDetectedCookieNotice)

  // Temporarily hide detected cookie notices
  const hideClass = generateRandomToken()
  const stylesheet = document.createElement('style')
  stylesheet.textContent = '.' + hideClass + ' { display: none !important }'
  document.head.appendChild(stylesheet)

  // Detect if there is a full-page overlay that contains no text. This is likely due to a cookie notice that is hidden, without the overlay being removed.
  // This is a common issue on some sites, and can block interaction with the page.
  const problematicOverlay = findProblematicOverlay()

  // Scroll blocking detection
  let scrollBlocked = false
  if (document.querySelectorAll('dialog[open]').length === 0) {
    if (getComputedStyle(document.body).overflowY === 'hidden' ||
      getComputedStyle(document.documentElement).overflowY === 'hidden') {
      // Scroll is blocked. This could be intentional if there's an actionable popup in front of it,
      // but if there's an empty overlay at the front of the page, it's almost certainly an issue.
      if (problematicOverlay) {
        scrollBlocked = true
      }
    }
  }

  // Unsupported browser notice detection
  const { candidates: browserNoticeCandidates } = collectBrowserNoticeCandidates()
  let unsupportedBrowser = false
  if (browserNoticeCandidates.length > 0) {
    const candidateText = browserNoticeCandidates.join('\n')
    const result = await hostAPI.classifyBrowserNoticeText(candidateText)
    unsupportedBrowser = result?.classification ?? null
  }

  // Restore styles (for Puppeteer screenshots)
  identifiedCookieNotices.forEach(notice => {
    notice.outermostHideableElement.classList.remove(hideClass)
  })
  document.head.removeChild(stylesheet)

  return {
    cookieNotices: identifiedCookieNotices,
    classifiersUsed: Array.from(classifiersUsed).sort(),
    scrollBlocked,
    problematicOverlay,
    unsupportedBrowser,
    url: window.location.href,
  }
}

/**
 * Returns true for elements that start a new [stacking context](https://developer.mozilla.org/en-US/docs/Web/CSS/CSS_positioned_layout/Stacking_context) on the page.
 */
function createsStackingContext (el) {
  const style = getComputedStyle(el)

  if (style.zIndex !== 'auto' && (style.position === 'absolute' || style.position === 'relative')) {
    return true
  }

  if (style.position === 'fixed' || style.position === 'sticky') {
    return true
  }

  if (style.opacity < 1) {
    return true
  }

  // Other conditions could also create a stacking context, but this is good enough in most cases

  return false
}

/**
 * Recursively collects all remaining elements from the TreeWalker into a tree of stacking contexts.
 *
 * The returned stacking contexts are ordered by z-index. The last element breadth- and depth-wise is the frontmost on the page.
 */
function collectStackingContexts (walker) {
  const currentContext = walker.currentNode
  const stackingContexts = []
  let finished = null
  while (!(finished = !walker.nextNode()) && currentContext.contains(walker.currentNode)) {
    if (!isVisible(walker.currentNode)) {
      continue
    }

    // Shadow roots don't create stacking contexts, but their children can.
    // They need to be traversed separately from the TreeWalker.
    let shadowChildren = []
    if (walker.currentNode.shadowRoot) {
      const shadowWalker = document.createTreeWalker(
        walker.currentNode.shadowRoot,
        NodeFilter.SHOW_ELEMENT
      )
      shadowChildren = collectStackingContexts(shadowWalker)
    }

    if (createsStackingContext(walker.currentNode)) {
      const zIndex = getComputedStyle(walker.currentNode).zIndex
      const stackingContext = {
        element: walker.currentNode,
        zIndex: zIndex === 'auto' ? 0 : parseInt(zIndex, 10)
      }
      stackingContext.children = collectStackingContexts(walker)
      stackingContext.children.push(...shadowChildren)
      stackingContexts.push(stackingContext)
    } else {
      stackingContexts.push(...shadowChildren)
    }
  }
  if (!finished) {
    walker.previousNode()
  }
  stackingContexts.sort((a, b) => a.zIndex - b.zIndex)
  return stackingContexts
}

/**
 * Given a tree structure of stacking contexts created by `collectStackingContexts`,
 * this method locates the frontmost element that obscures the entire viewport.
 *
 * @returns the index of the context.
 */
function locateFrontmostOverlay (stackingContexts) {
  for (let i = stackingContexts.length - 1; i >= 0; i--) {
    const stackingContext = stackingContexts[i]

    if (stackingContext.children.length > 0) {
      const childOverlay = locateFrontmostOverlay(stackingContext.children)
      if (childOverlay !== undefined) {
        return [i, childOverlay]
      }
    }

    const nodeRect = stackingContext.element.getBoundingClientRect()
    if (nodeRect.left >= windowRect.left &&
      nodeRect.right >= windowRect.right &&
      nodeRect.top >= windowRect.top &&
      nodeRect.bottom >= windowRect.bottom &&
      (stackingContext.element.innerText === undefined || stackingContext.element.innerText.trim().length === 0)) {
      // element covers the full-page, anything behind it can be ignored
      return [i]
    }
  }

  return undefined
}

/**
 * Searches the DOM for an overlay element that has no textual content and covers the entire page.
 */
function findProblematicOverlay () {
  const walker = document.createTreeWalker(
    document.documentElement,
    NodeFilter.SHOW_ELEMENT
  )

  const stackingContexts = collectStackingContexts(walker)

  const overlayIndex = locateFrontmostOverlay(stackingContexts)

  if (overlayIndex !== undefined) {
    const frontFloaters = onlyFrontmostFloaters(stackingContexts, overlayIndex)
    if (frontFloaters.length === 1) {
      return true
    }
  }
  return false
}

/**
 * Helper that returns a list of stacking contexts that are strictly above the indexed one.
 *
 * This consists of any direct children of the indexed stacking context, followed by next-siblings of the indexed stacking context.
 */
function onlyFrontmostFloaters (stackingContexts, overlayIndex) {
  const [i, j] = overlayIndex

  const siblingFrontmostFloaters = []
  for (let k = i + 1; k < stackingContexts.length; k++) {
    siblingFrontmostFloaters.push(stackingContexts[k])
  }

  let childFrontmostFloaters
  if (j === undefined) {
    childFrontmostFloaters = [...stackingContexts.slice(i)]
  } else {
    childFrontmostFloaters = onlyFrontmostFloaters(stackingContexts[i].children, j)
  }

  return [...childFrontmostFloaters, ...siblingFrontmostFloaters]
}
