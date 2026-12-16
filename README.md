# cookiecrumbler

[![License](https://img.shields.io/badge/License-MPL--2.0-blue)](LICENSE)

Cookiecrumbler automatically detects cookie consent notices on Web pages. It's intended to help with both detection of cookie consent notices that we don't currently block, and to identify webcompat reports as being related to cookie consent notice blocking. 

> [!WARNING]
> This tool navigates to arbitrary URLs using a real browser and should only be run in **isolated environments**. Exposing it on a network may introduce [Server-Side Request Forgery (SSRF)](https://owasp.org/www-community/attacks/Server_Side_Request_Forgery) risks, as an attacker could use it to reach internal services or metadata endpoints. Always deploy behind appropriate network-level controls and never run it on a host with access to sensitive internal resources.

## Deployment status

Cookiecrumbler is currently being developed as a Web app which will help us run crawls and/or integrate with the webcompat reporter backend. It can also be [used as a library](using-as-a-library). In the future, we could even bundle it in the browser.

## Setup

### Local Setup
1. Install [Brave Browser](https://brave.com/linux/).

2. Install dependencies and setup browser profiles:
```bash
pnpm install
pnpm run setup /usr/bin/brave-browser
```

Note: If browser profiles need to be updated, remove the `profile` directory and run the setup again.

### Docker Setup
1. Ensure you have Docker and Docker Compose installed.

2. Run the initial setup:
```bash
cp .env.example .env
docker compose run --rm --entrypoint ./docker_setup.sh brave
```

Note: If browser profiles need to be updated, run the setup command again.

## Running

### Local
Start the server:
```bash
pnpm run serve
```

You can customize the browser and port:
```bash
pnpm run serve /usr/bin/brave-browser-nightly 8000
```

### Docker
1. Basic setup (without LLM support):
```bash
docker compose up brave
```

2. With LLM support via Ollama:
```bash
docker compose --profile ollama up brave_ollama
```

3. With LLM support via AWS Bedrock:
```bash
aws-vault exec cookiecrumbler-bedrock -- docker compose --profile litellm up
```

> [!NOTE]
> You will need to set up the AWS profile in your environment.

For all setups, visit `localhost:3000` in your browser.

## Using as a library

```js
import { checkPage } from 'cookiecrumbler';

const result = await checkPage({
  url: 'https://example.com',        // URL to visit
  seconds: 4,                        // delay before checking for a notice
  interactive: false,                // show the browser while running?
  executablePath: '/path/to/binary', // what browser to run
  adblockLists: {                    // enable/disable filter lists by component id
    'cdbbhgbmjhfnhnmgeddbliobbofkgdhe': false,
  },
  additionalFilterRules: [           // extra filter rules to apply (see Custom filter rules section)
    'example.com##.cookie-banner',
  ],
  screenshot: true,                  // return images of detected notices or full page (see Screenshots section)
  markup: true,                      // return markup of detected notices
});
```

## Screenshots

The `screenshot` parameter can be set to `true`, `false`, `always`, `fullPage`, the behavior is summarized in the following table:

| value     | element detected | no element detected |
|-----------|------------------|---------------------|
| true      | 🎯               | ❌                  |
| false     | ❌               | ❌                  |
| always    | 🎯               | 📄                  |
| fullPage  | 📄               | 📄                  |

**Legend**:  
🎯 - Screenshot of detected element  
📄 - Screenshot of full page  
❌ - No screenshot  

## Custom filter rules

The `additionalFilterRules` parameter adds filter rules to Brave's custom filters for a single check, which makes it possible to test whether a rule hides a cookie notice before it is added to a filter list. Any syntax supported by Brave's custom filters can be used, such as cosmetic rules (`example.com##.cookie-banner`) and network rules (`||consent.example.com^`). The HTTP API accepts up to 1000 rules per check.

In the web UI, enter the rules in the *Custom filter rules* box, one per line. Blank lines are ignored. Each report card lists the rules that were applied, so checks with and without them can be compared.

## Testing

Requires the browser profile provisioned by the setup step above (`pnpm run setup /usr/bin/brave-browser`):

```
pnpm run test
```

You can also pass a path to a different browser binary if necessary:

```
BRAVE_BINARY=/usr/bin/brave-browser-nightly pnpm run test
```

### Generating test cases

There is a set of regression test cases in the `testcases` directory.

Each test case is a single self-contained HTML file.
These files can be generated using a tool like [nodeSavePageWE](https://github.com/markusmobius/nodeSavePageWE).
