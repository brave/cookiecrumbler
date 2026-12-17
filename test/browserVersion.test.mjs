import test from 'node:test'
import assert from 'node:assert/strict'

import { formatBrowserVersion } from '../src/browserVersion.mjs'

const cases = [
  ['Brave Browser Nightly 160.1.103.41 nightly\n', 'nightly/160.1.103.41'],
  ['Brave Browser 159.1.101.66 \n', 'release/159.1.101.66'],
  ['Brave Browser Nightly 160.1.103.41', 'nightly/160.1.103.41'],
  ['Brave Browser Beta 160.1.103.41 beta', 'beta/160.1.103.41'],
  ['Chromium 141.0.7390.54', 'release/141.0.7390.54'],
  ['git version 2.39.2', 'release/2.39.2'],
  ['some garbage output', 'unknown'],
  ['Brave Browser 1.2.3.4 oops', 'unknown'],
  ['', 'unknown']
]

for (const [output, expected] of cases) {
  test(`formatBrowserVersion(${JSON.stringify(output)}) -> ${expected}`, () => {
    assert.strictEqual(formatBrowserVersion(output), expected)
  })
}
