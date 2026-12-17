import { execFile } from 'child_process'
import { promisify } from 'util'

const execFileAsync = promisify(execFile)
const BROWSER_VERSION_TIMEOUT_MS = 5000
const BROWSER_VERSION_RE = /^(?:\S+\s+)*(?<version>\d+(?:\.\d+){2,3})(?:\s+(?<channel>nightly|beta|dev|release))?$/i

export const formatBrowserVersion = (output) => {
  const match = output.trim().match(BROWSER_VERSION_RE)
  if (match === null) {
    return 'unknown'
  }
  const channel = match.groups.channel?.toLowerCase() ?? output.match(/\b(nightly|beta|dev)\b/i)?.[1].toLowerCase() ?? 'release'
  return `${channel}/${match.groups.version}`
}

export const getBrowserVersion = async (binaryPath) => {
  try {
    const { stdout } = await execFileAsync(binaryPath, ['--version'], { timeout: BROWSER_VERSION_TIMEOUT_MS })
    return formatBrowserVersion(stdout)
  } catch {
    return 'unknown'
  }
}
