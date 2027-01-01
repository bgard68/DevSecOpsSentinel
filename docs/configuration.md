# Configuration

Every setting, what it does, and where its value should live.

`appsettings.json` holds defaults only. It contains no credentials and is not
where they go — see [getting-started.md](getting-started.md#secrets).

---

## Defaults

The shipped configuration runs with no external services:

```json
{
  "AllowedHosts": "localhost;127.0.0.1",
  "OpenAI":  { "Mode": "Mock", "Model": "gpt-5-mini" },
  "GitHub":  { "Enabled": false, "ResolveActionReferences": false },
  "Security": { "Mode": "Disabled", "HeaderName": "X-API-Key" }
}
```

---

## `Security`

| Setting | Default | Notes |
| --- | --- | --- |
| `Mode` | `Required` in code | `Required`, `Public` or `Disabled` |
| `ApiKey` | — | At least 32 characters for `Required` and `Public`. Never in the repository |
| `HeaderName` | `X-API-Key` | |
| `AllowedOrigins` | localhost | Origins permitted by CORS |
| `TrustForwardedFor` | `false` | Count anonymous callers by the last `X-Forwarded-For` entry. Only behind a proxy that appends it, such as App Service |

| Mode | Deterministic analysis | Live AI | GitHub |
| --- | --- | --- | --- |
| `Required` | key | key | key |
| `Public` | **open** | key | key |
| `Disabled` | open | open | open |

**`Disabled` is only valid in `Development` and `Testing`.** Anywhere else the
application refuses to start, through `ValidateOnStart`. The class default is
`Required`, so the failure mode of a missing configuration section is refusal
rather than an open API.

**`Public` is not a relaxation of `Required`** — it is a different statement
about which endpoints need the key, and it still demands one of 32 characters or
more, because the endpoints it guards are the ones that matter.

Rule evaluation is local computation over text: it makes no outbound call, holds
no credential and stores nothing, so a key in front of it protects nothing and
costs a visitor the whole demonstration. GitHub reads spend the App's private
key, and Live explanations spend the OpenAI key, so those stay behind it.

An anonymous caller in `Public` mode receives **Mock explanations whatever the
deployment is configured for**, labelled as such in the response. They are not
refused — they simply cannot cause an outbound request, so they cannot spend
anything.

The React client never contains a built-in key. For a protected private
deployment a user may enter the access key, which is held in browser
`sessionStorage` for the current tab. That is stated as suitable for a private
demo; a public multi-user service should use OIDC and per-user authorisation
instead.

---

## `OpenAI`

| Setting | Default | Notes |
| --- | --- | --- |
| `Mode` | `Mock` | `Mock`, `Live` or `Disabled` |
| `Model` | `gpt-5-mini` | |
| `ApiKey` | — | Live mode only. Never in the repository |
| `TimeoutSeconds` | 30 | Must be between 5 and 120 |
| `MaximumContextCharacters` | 20000 | Excerpt sent to the model. Between 1000 and 1000000 |

This section is validated when the application starts, and a value outside the
ranges above stops it starting with a message naming the setting. `TimeoutSeconds`
is the reason the check exists: the provider clamps it into the range it honours,
so a configured 300 seconds was previously accepted, silently reduced to 120, and
documented as though it had been applied. The validator and the clamp now read
the same two constants.

Two things are deliberately *not* startup failures. An unrecognised `Mode`
resolves to `Mock` and is reported as a warning at startup — a wrong value is
fixed by editing one setting, whereas an application that will not start has to
be diagnosed through deployment logs. And `Live` with no key is a degradation the
readiness probe reports, not a misconfiguration: deterministic analysis does not
need OpenAI. Both are reported as `Mock` by `/api/ai/status`, which names the
provider that will actually answer rather than the string that was configured.

### Mock and Live

**Mock** returns a predefined explanation. No request leaves the process. It
demonstrates the application.

**Live** calls the configured model. It demonstrates the integration — including
the constraint system, which Mock never exercises because no response is
validated.

**Live never silently degrades to Mock.** If the key is missing, the request
times out, or the model returns something that fails validation, the result is
reported with `mode: "Live"`, `generatedByAi: false`, and a `fallbackReason`
saying which. A simulated result is never presented as a real one.

For a public deployment, Mock is the better default: a visitor who arrives during
a quota failure sees a working application rather than a broken one. Enable Live
when you intend to demonstrate the integration, and set a spending limit on the
account.

---

## `GitHub`

| Setting | Default | Notes |
| --- | --- | --- |
| `Enabled` | `false` | |
| `AppId`, `InstallationId` | — | Numeric identifiers |
| `PrivateKey` | — | The key material itself, PEM or base64-encoded PEM. What a deployment setting or Key Vault reference supplies. Takes precedence over the path |
| `PrivateKeyPath` | — | Path to the App private key. Convenient locally, unusable on a hosted platform |
| `AllowedRepositories` | empty | `owner/name` entries |
| `ResolveActionReferences` | `false` | See below |

`AllowedRepositories` is a second boundary, independent of what the App
installation permits. Both must allow a repository before it can be read.

This section is validated at startup too, and the line it draws is between a
setting that is wrong and one that is incomplete. Incomplete is supported: the
integration can be enabled before its identifiers, key or allowlist are supplied,
and the readiness probe reports that as a degradation rather than refusing to
serve. Wrong is not: a negative identifier, an `ApiBaseUrl` that is not an
absolute HTTP URL, or an allowlist entry that is not `owner/name` stops startup.
That last one fails in the direction that matters — an entry which cannot match
reads as an allowlisted repository while allowing nothing. Blank entries are
ignored, because an absent entry already allows nothing.

**`ResolveActionReferences` defaults to false and matters.** When true, analysis
resolves action tags to commit SHAs through the GitHub API — which means analysing
a pasted workflow makes outbound requests. Left false, deterministic analysis and
the bundled scenarios reach nothing.

---

## `Operational`

| Setting | Default | Notes |
| --- | --- | --- |
| `WorkflowRequestLimitPerMinute` | 30 | Per caller: the API key when it is valid, else the client address |
| `WorkflowRequestLimitPerHour` | 120 | Per caller, on top of the minute limit, for every endpoint that analyses a workflow |
| `CorrelationIdHeader` | `X-Correlation-ID` | |

GitHub read endpoints get four times the analysis minute budget under a separate
policy, and no hourly one.

A refused request gets a 429 whose `Retry-After` is the time left until the caller
can succeed. A request refused by the minute limit is not charged to the hour.

**What an hour allows in the web client.** Analysing a workflow sends two requests,
the analysis and the remediation preview, so 120 is 60 scans an hour. Each export is
one more. Scanning a public repository is one request however many workflows it has.

**Who a caller is.** A key that fails validation identifies nobody: the request is
counted under its address, like any other anonymous one. IPv6 callers are counted by
/64, the block a single subscriber is normally given. Behind a proxy every connection
comes from the proxy, so `Security:TrustForwardedFor` has to be on or all anonymous
visitors share one budget. It is off by default because without a proxy the header is
whatever the caller typed. It behaves the same whether or not the host sets
`ASPNETCORE_FORWARDEDHEADERS_ENABLED`; that switch does not turn it on, and no longer
changes the client address.

These settings are read through `IOptionsMonitor` rather than captured at startup —
the limit was previously frozen, so the documented setting could not actually be
changed. See [engineering-log.md](engineering-log.md#5-the-request-rate-limit-was-not-configurable).

---

## Environment variables

Any setting can be supplied as an environment variable, with `__` for the
separator. This is how a deployment and the CI gate override configuration
without touching a file:

```
Security__Mode=Required
Security__ApiKey=<value>
OpenAI__Mode=Mock
GitHub__Enabled=false
```

---

## Deployment checklist

| Setting | Value |
| --- | --- |
| `Security__Mode` | `Public` for a demonstration anyone should be able to run, `Required` to keep it private. Either needs a key of 32+ characters |
| `Security__AllowedOrigins` | the deployed client origin |
| `AllowedHosts` | the deployed host — the default is localhost only |
| `Security__TrustForwardedFor` | `true` on App Service, or behind any proxy that appends the client to `X-Forwarded-For`. Otherwise leave it out |
| `OpenAI__Mode` | `Mock` unless you intend to demonstrate the integration |
| `GitHub__Enabled` | `true` only with credentials in a secret store |

Secrets belong in App Service application settings or Key Vault. Not in
`appsettings.json`, not in the client bundle, not in a tracked file.

Full deployment guidance, including a Key Vault in another resource group, is in
[deployment/azure.md](deployment/azure.md).

---

## Test isolation

The integration tests force `OpenAI:Mode=Mock`, blank the key, disable GitHub,
and replace the action reference resolver with a stub. A developer machine
configured for Live cannot cause a test run to spend credit or reach the network.

The CI smoke run does the same through environment variables.
