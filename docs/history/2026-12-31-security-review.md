# Security review, 2026-12-31

What was checked, what was found, how it was fixed and what is still open.
Everything here was done locally. No traffic was sent to the live site, and the
CPU figures come from a Release build on a developer PC, not from Azure.

## Who checked, and how

AI review agents, working separately:

| Reviewer | Method |
| --- | --- |
| Red team / application security | Source review, looking for ways to attack it |
| QA/QC | Source review of the tests that cover input |
| DevSecOps | Hosting, alerts and packages, plus source review |
| Rules reviewer | The finished change, against the owner's standing rules |
| Lead reviewer | Reproduced the attacks against a running build |

Red team and DevSecOps each found the rate-limit bypass without seeing the
other's result.

## 1. The rate limit could be bypassed

**Attack.** Send a new, made-up `X-API-Key` with every request. Against a limit of
30 a minute in `Public` mode, 60 requests gave:

| Requests | Before | After |
| --- | --- | --- |
| No key | 30 served, 30 refused | 30 served, 30 refused |
| One made-up key | 30 served, 30 refused | counted with the caller's other requests |
| A new made-up key each time | **60 served** | counted with the caller's other requests |

After the fix all of a caller's requests without a valid key share one budget:
30 served in total, then all refused.

**Bug.** The limiter grouped requests by a hash of whatever key was sent, valid or
not. `Public` mode serves a request whose key is wrong, so each invented key
started a fresh budget.

**Fix.** Only a key the authentication middleware accepted identifies a caller.
Everyone else is counted by client address (`CallerRateLimits`).

**Proof.** `Analyze_NewInvalidKeyOnEveryRequest_IsStillThrottled`,
`Analyze_ValidKey_HasABudgetApartFromTheAnonymousCallersAtItsAddress`.

**Prevention.** Never key a limit on a value the caller chooses. Use an identity
that has been verified, or an address the infrastructure supplies.

## 2. The client address was wrong behind a proxy

**Attack.** None is needed: behind a proxy every connection comes from the proxy,
so one busy visitor uses up every anonymous visitor's budget. Trusting
`X-Forwarded-For` carelessly is worse, because the caller can write entries in it.

**Bug.** The application had no handling of its own. The result depended on whether
the host set `ASPNETCORE_FORWARDEDHEADERS_ENABLED`.

**How it was identified.** By reading the limiter's fallback, which used the
connection address directly.

**Fix.** `ClientAddress` is the only reader of the header. It uses the last entry,
the one the proxy appended, and only when `Security:TrustForwardedFor` is on. The
framework's own middleware no longer reads it. IPv6 callers are counted by /64.

**Proof.** `Analyze_BehindAnAppendingProxy_CountsTheLastForwardedEntry` and
`Analyze_ForwardedHeaderNotTrusted_IsIgnored`, each with the host switch on, off
and absent; `Analyze_ForwardedEntryIsNotAnAddress_CountsTheConnection`;
`Analyze_IPv6Callers_AreCountedByTheirSlash64`.

**Prevention.** One reader per trust decision, off by default, and a test that
sends forged entries.

## 3. The limit was too loose for the host

**Attack.** Stay within the limit and send large workflows. A 99 KB workflow costs
about 250 ms of CPU to analyse and 330 ms to remediate. About 11,000 remediation
requests use up a daily allowance of 60 CPU-minutes, and 30 a minute allowed
about 4 CPU-hours a day.

**How it was identified.** By measuring the CPU cost of a request and comparing it
with the hosting plan's allowance.

**Fix.** `Operational:WorkflowRequestLimitPerHour`, 120 by default, on top of the
minute limit. `RequestBudgetLimiter` charges both budgets or neither, and
`Retry-After` is the time actually left.

**Proof.**
`Analyze_MinuteRefusals_DoNotSpendTheHourAndRetryAfterIsTheTimeLeft`,
`WorkflowEndpoints_TogetherSpendOneHourlyBudget`.

**Prevention.** Set a limit from the measured cost of a request and the host's
budget, not from a round number.

## 4. Deeply nested YAML caused a 500

**Attack.** Send `on: push`, a `jobs:` key and then a long run of `[`. With 500,
5,000 and 90,000 brackets the answer was a 500 each time. The process did not
crash.

**Bug.** YamlDotNet reports its depth limit with `InvalidOperationException`. The
reader caught only `YamlException`.

**Fix.** `YamlWorkflowStructureReader` catches that type around the load alone, and
the caller gets the same 422 as for any other invalid YAML. All three sizes now
give 422.

**Proof.** `Post_YamlNestedPastTheParsersLimit_IsReportedAsInvalidYaml`,
`TryRead_NestedPastTheParsersDepthLimit_ReportsFailureRatherThanThrowing`.

**Prevention.** Test a parser with hostile shapes as well as malformed text, and
check which exception types it really throws.

## 5. Vulnerable development packages

**Found.** `npm audit` reported parse5 (through jsdom), ws and semver. GitHub's
alerts showed none of them. They are development dependencies and do not ship.

**Fix.** jsdom went from 26.1.0 to 27.0.1, a major version, which updated parse5.
ws and semver were updated. `npm audit`
now reports 0, and the 28 web tests, the build and the dependency rules pass.

**What did not work.** jsdom 31.3.0 passed on Node 26 but failed one export test on
CI's Node 22. Test a package update on the Node version CI uses.

**Prevention.** Run `npm audit` on a schedule and do not rely on alerts alone. CI
runs it only when the web client changes, so an advisory published between
changes goes unseen.

## How the tests were checked

The server fixes were reverted one at a time in a scratch copy, and the matching
tests failed each time. The .NET suite then passed: 607 passed, none failed, none
skipped. No existing test was changed.

## What remains

- **Before merging to `main`**, set `Security__TrustForwardedFor=true` on the live
  site, because a merge that touches the API deploys it. See
  [deployment/azure.md](../deployment/azure.md#required-settings).
- Limits are per caller. Several addresses at once can still use up the day.
- A public repository scan counts as one request but can analyse up to 30 files.
- CodeQL had not run on this change when this was written.

Settings are described in [configuration.md](../configuration.md#operational).
