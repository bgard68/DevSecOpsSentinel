# Engineering log

A record of the defects found in this project after it was first considered
complete, how each was found, and what now prevents it recurring.

It is kept because the defects are more instructive than the features. Every one
of them passed a build, passed a test suite, and shipped. Several were visible in
the product's own documentation without anyone noticing.

Each entry follows the same shape: what was wrong, how it surfaced, what changed,
and what would catch it next time.

---

## 1. Findings were invisible in the user interface

**What was wrong.** `WorkflowSeverity` is a domain enum. Without a converter,
`System.Text.Json` serialises it as its integer value, so the API returned
`"severity": 3`. The React client compares that field to severity names —
`finding.severity === 'Critical'` — and sorts findings by filtering against a
list of those names.

Nothing matched. The findings list rendered empty on a workflow that had
findings, the risk label read "Low" on a workflow containing high-severity ones,
and the severity counters read zero.

**How it was found.** By accident, while writing an unrelated integration test.
The test deserialised a response into a record with a `string Severity` and
failed with *"Cannot get the value of a token type 'Number' as a string"*.

**Why nothing caught it.** No test asserted the shape of a response. The tests
asserted status codes and substrings, and `Assert.Contains("GHA001", body)`
passes whether severity is a number or a name.

The symptom was also visible in a screenshot committed to the repository and
displayed in the README: a workflow with one High finding, captioned as working,
showing **Risk level Low, 0 critical, 0 high**.

**What changed.** A `JsonStringEnumConverter` is registered for the API and for
the JSON export. A test asserts the response contains `"severity":"High"` and
does not contain `"severity":3`.

**What prevents recurrence.** Assert on the wire format, not on the object you
deserialised into. A test that parses a response with your own types cannot see a
contract break, because both sides move together.

---

## 2. The exported patch could not be applied

**What was wrong.** The remediation patch is served as `text/x-diff` with a
`.patch` filename, so the implied contract is that `git apply` accepts it. It
did not, for two independent reasons:

- The diff headers named `a/workflow.yml` and `b/workflow.yml` unconditionally,
  so applying a patch for any other file failed with *"No such file or
  directory"*.
- Content was split on `\n` without accounting for the terminating newline. A
  file ending in a newline has N lines but splits into N + 1 elements, the last
  empty, so the hunk claimed a trailing blank line the file did not contain and
  git rejected it with *"patch does not apply"*.

**How it was found.** By writing a test that applies the exported patch with git
in a temporary repository and compares the result to the proposed content. It
failed on the first run, then failed again differently after the first fix.

**Why nothing caught it.** The existing assertion was
`Assert.StartsWith("@@ -1,", report.UnifiedDiff[2])`. It checked that a hunk
header was present, which is not the same as checking that the diff is valid.
The defect survived several reviews because the shape looked right.

**What changed.** Headers carry the document's own file name. The terminator is
tracked and re-expressed as the standard `\ No newline at end of file` marker
when a side lacks it. Empty content produces a `0,0` range. Two tests apply the
patch with git, covering terminated and unterminated files.

**What prevents recurrence.** When output claims to be a standard format, test it
with the tool that consumes that format. Asserting on substrings of the output
tests your idea of the format, not the format.

---

## 3. The SARIF export was not valid SARIF

**What was wrong.** Two violations of the specification, in the feature described
as *"SARIF for security tooling"*:

- `level` carried severity names — `critical`, `high`, `medium`. The
  specification defines it as a closed enumeration: `none`, `note`, `warning`,
  `error`.
- The schema key was emitted as `schema` rather than `$schema`, because `$schema`
  is not a legal C# identifier and the export was built from an anonymous type.

Every document the tool exported would have been rejected by a SARIF consumer,
including GitHub code scanning.

**How it was found.** By reading the specification while auditing the export
layer, prompted by the observation that its only test was
`Assert.Contains("2.1.0", body)`.

**Why nothing caught it.** That assertion passes on any document containing the
string `2.1.0`, including an invalid one.

**What changed.** Severities map onto the specified levels. The original severity
travels as `security-severity` on the rule, which is what GitHub code scanning
reads to bucket findings. A rule table is emitted so `ruleId` resolves through
`ruleIndex`. The export is built from records with explicit
`JsonPropertyName` attributes, so `$schema` is expressible.

A conformance test validates the schema key, every level against the enumeration,
rule and result index agreement, and that `security-severity` parses as a number.

**What prevents recurrence.** A test that asserts a format is present is not a
test that the format is correct. Validate against the specification's own rules.

---

## 4. The evidence exports omitted the evidence

**What was wrong.** The Markdown and HTML remediation reports listed a rule
identifier, a title, and whether the finding was resolved. Severity, line number,
description and recommendation were all present on the model and none reached the
page.

These are the documents the product describes as exportable security evidence.
They could not be used to triage or locate anything they reported.

**How it was found.** By reading the export code while fixing the SARIF defect.

**Why nothing caught it.** No test asserted on their content. The endpoints were
covered only by status-code checks.

**What changed.** Both exports render a findings table plus per-finding detail,
with severity, line, description and recommendation. The HTML escapes all of it.
Tests assert the severity column and the recommendation text are present, and
that no script tag survives.

---

## 5. The request rate limit was not configurable

**What was wrong.** `Operational:WorkflowRequestLimitPerMinute` was documented as
configuration. It was read into a local variable while `Program.cs` executed, so
configuration supplied later in host building never reached the limiter. The
value was fixed at whatever the base configuration said.

**How it was found.** By trying to write a test for the 429 response. The test
set the limit to two, fired three requests, and received three successes. The
override was being ignored.

**Why nothing caught it.** Nothing tested the rejection path, and with the
production default of thirty per minute it could not be reached without firing
thirty-one requests.

This was the second occurrence of the same mistake. The API security options had
the same defect and were corrected earlier, with the reason written down in a
file that is now `docs/history/C6-CONFIG-BINDING-FIX.md`. The lesson had been
recorded and not generalised.

**What changed.** The budget is bound as `OperationalOptions` and read through
`IOptionsMonitor` inside the rate-limit partition factory, matching the
correction already applied to the security options. A test sets the limit to two
and asserts the third request is rejected.

**What prevents recurrence.** Configuration read during startup is frozen at
startup. If a setting is documented as configurable, a test must change it — and
that test is what proves the wiring, not the presence of the setting.

---

## 6. Version numbers disagreed with each other

**What was wrong.** The product version appeared as a literal in five places and
had drifted to three different values:

| Location | Reported | Actual |
| --- | --- | --- |
| `/api/health` | 1.0.0 | 1.0.1 |
| SARIF tool descriptor | 1.0.0 | 1.0.1 |
| Two GitHub `User-Agent` headers | 0.4.0 | 1.0.1 |
| Application header | v1.0 | 1.0.1 |

The SARIF descriptor is the one that matters most: it travels inside exported
security evidence, where the version of the tool that produced a finding is part
of the record.

Separately, the `v1.0.1` tag pointed at a commit whose version markers read
`1.0.0`, because the tag was cut before the version was bumped.

**How it was found.** By grepping for version literals while investigating why a
screenshot showed an old version in the application header.

**What changed.** `ProductInfo` reads the informational version from the
assembly, so `Directory.Build.props` is the only place a version is written on
the server side. The client reads `package.json` through a Vite define.
`verify-release-package.ps1` holds `Directory.Build.props`, `package.json`,
`package-lock.json` and any release tag equal, and CI runs it on tag pushes.

**What prevents recurrence.** One source, derived everywhere else. A version
written in two places is a version that will eventually disagree with itself.

---

## 7. Rules matched text rather than structure

**What was wrong.** The permissions rule matched any line ending in `: write`
across the whole file. A comment reading `# contents: write` produced a finding.
So did an unrelated input such as `mode: write` under a step's `with:` block.

The parser was line-oriented throughout, which also meant `permissions:
{contents: write}` in flow style was missed entirely, and a quoted `'on':` key —
written that way precisely to stop YAML 1.1 resolving `on` to the boolean `true`
— was invisible to a prefix match.

**How it was found.** By reading the rules against the YAML specification rather
than against the examples they were written for.

**What changed.** Document structure is read with a real YAML parser, and the
structural rules read that. The line model remains for content inside block
scalars, which YAML models as a single opaque scalar, and for line-indexed
patching. Structure answers questions about relationships; lines answer questions
about content.

**What prevents recurrence.** A security tool that reports findings has to be
right about what it is reading. Indentation arithmetic agrees with YAML often
enough to look correct and fails quietly when it does not.

---

## 8. The analyser did not detect script injection

**What was wrong.** Nothing detected `${{ github.event.* }}` interpolated into a
`run:` body — the most exploited GitHub Actions vulnerability class in the wild.

**How it was found.** By comparing the rule set against the actual GitHub Actions
threat landscape rather than against itself.

**What changed.** GHA005 reports attacker-controllable expressions in script
bodies. Adding it required a parser change: block scalar content is deliberately
withheld from the line model, because treating shell as YAML caused the false
positives described above. Script bodies are now captured separately, so the
existing rules are unaffected.

Three more followed from the same exercise: GHA006 for persisted checkout
credentials, GHA007 for a privileged trigger checking out pull-request code, and
later GHA008 to GHA011.

**A correction worth recording.** It was initially claimed that this rule would
have flagged a pattern in this repository's own CI. It would not. The expressions
there were `github.sha` and two commit SHAs — GitHub-controlled and not
attacker-settable. What was present was the pattern with safe values, not an
exploitable injection, and the rule correctly stays quiet. Precision is the point
of a deterministic analyser, and an overstated claim about one's own tool is
worse than a missing rule.

---

## 9. The repository protection gate checked nothing

**What was wrong.** `check-repository.ps1` iterated `git ls-files 2>$null` to
find forbidden files. The project was not a git repository at the time, so the
command produced nothing, the loop found no violations, and the script printed
**"Repository protection check passed."** in green.

The gate whose entire purpose was proving no secrets were tracked had never
examined anything.

**How it was found.** By running it and noticing it passed instantly on a
directory with no `.git` in it.

**What changed.** The script fails if it is not inside a git repository, and
fails if no tracked files are found.

**What prevents recurrence.** A check that cannot fail is not a check. When a
gate passes, confirm it passed because the condition held, not because the
condition could not be evaluated.

---

## 10. Log entries could be forged by a request

**What was wrong.** The request path is chosen by the caller and reached three
loggers verbatim. A path containing a carriage return or line feed splits one log
entry into several, so a caller could fabricate lines that appear to have been
emitted by the application.

**How it was found.** By CodeQL, on its first run against the repository, once
the project was public and code scanning became available.

**What changed.** Request-supplied values are sanitised before logging. Control
characters are replaced rather than removed, so a request that attempted the
injection remains visible as having done so, and long values are truncated.

**What prevents recurrence.** Structured logging does not neutralise input on its
own, because most sinks render the message template into a single line of text.

---

## 11. The smoke suite protected nothing

**What was wrong.** Twenty-five end-to-end checks existed and ran only when
someone chose to run them. The release script ended by printing *"start the API
before running smoke tests"*.

**What changed.** The script starts and stops the API itself, runs as part of the
local gate, and runs in CI. It forces Mock mode and disables GitHub so it never
spends credit or reaches the network.

**Why it is worth running despite overlap.** Most of what it asserts is also
asserted by the integration tests. What is not duplicated is that the application
starts. The integration tests boot it through `WebApplicationFactory` with the
environment set to Testing and configuration supplied in memory, so nothing in
them exercises `appsettings.json`, `ValidateOnStart`, the scenario files being
copied to the output directory, or HTTPS redirection.

Every one of those tests can pass on an application that will not run.

---

## 12. The pipeline could not run the actions it was pinned to

**What was wrong.** The first deployment workflow failed with `startup_failure`
and no log at all — no job ran, so there was nothing to log. The workflow file
was valid: it parsed, `actionlint` passed it clean, every pinned SHA resolved and
was reachable from a tag or branch, and GitHub listed the workflow as `active`.

The repository's own Actions policy was blocking it. `allowed_actions` was set to
`selected`, permitting GitHub-owned actions plus one entry for Gitleaks.
`azure/login`, `azure/webapps-deploy` and `Azure/static-web-apps-deploy` were not
on the list, and an action outside the allowlist is refused before any job
starts.

**How it was found.** By bisection, after the file itself had been exonerated
several times over. A probe workflow was cut down to one job and pushed, then
grown a step at a time. Everything passed until `azure/login` was added, and
that step failed identically every time.

The first theory was wrong: `azure/login@v2.3.1` declares a `post-if` expression,
which looked like the sort of thing a workflow parser might reject. Pinning back
to v2.1.1, which has no `post-if`, failed exactly the same way — which is what
ruled the file out and pointed at the repository instead.

**Why nothing caught it.** Nothing could. The allowlist is repository
configuration, not a file in the tree, so no linter, no test and no review of the
diff can see it. The workflow is correct; the environment refuses it. The failure
surfaces only against the repository that carries the policy.

It is also the control working as designed. A third-party action that can
authenticate to an Azure subscription should require a deliberate decision rather
than arriving with a merged pull request.

**What changed.** The three Azure actions were added to `patterns_allowed`, each
pinned to a commit, which `sha_pinning_required` independently enforces.

**What prevents recurrence.** Knowing the failure mode is the prevention: a
`startup_failure` with no log, on a workflow that lints clean, means the
repository refused something the file asked for. Check
`/actions/permissions/selected-actions` before reading the YAML again.

---

## 13. The deployment identity did not match the identity presented

**What was wrong.** `provision-azure.ps1` registered a federated credential with
the subject `repo:bgard68/DevSecOpsSentinel:ref:refs/heads/main`. GitHub presents
`repo:bgard68@30295154/DevSecOpsSentinel@1322411111:ref:refs/heads/main` — the
owner and repository carry immutable numeric ids. The two never match, so every
deployment failed to authenticate.

**How it was found.** Entra answers a mismatch with `AADSTS700213: No matching
federated identity record found for presented assertion subject`, followed by the
subject it received. The error names the symptom and not the cause, and the
constructed subject looks entirely reasonable next to it. What settled it was
that the workflow log prints the subject GitHub actually sent, immediately above
the error.

**Why nothing caught it.** The subject was assembled from owner and repository
names, which is what the documentation showed when the script was written. A
value you construct yourself is the last thing you check, because it looks
correct — it is exactly what you meant to write.

The credential check made it worse: it matched on the credential's **name**, so
a credential with a wrong subject sat there looking present and correct, and
re-running the script could never repair it.

**What changed.** The prefix is now read from
`repos/{owner}/{repo}/actions/oidc/customization/sub` rather than assembled, so
the format stays GitHub's to decide. The existence check compares the subject and
updates in place when it differs.

**What prevents recurrence.** Ask the system for the value it will send. Any
identifier that another party generates — subjects, audiences, issuer URLs — is
theirs to change, and a local reconstruction of it is a copy that will eventually
drift.

---

## 14. A successful deployment was reported as a failure

**What was wrong.** The deploy workflow ran the smoke suite immediately after
pushing the package. App Service recycles the app after a deployment, and on the
free tier the restart and cold start together take most of a minute. The smoke
test asserted against an app that had not finished starting, got a 404, and
failed a deployment that had in fact worked — the same endpoints answered
correctly a minute later.

**How it was found.** By checking the deployed API by hand after the workflow
went red, and finding it healthy.

**Why nothing caught it.** The race cannot occur locally, where the API is
already running before the smoke test is invoked. It requires a real deployment
against a platform that restarts, and the free tier makes the window wide enough
to lose reliably. A sibling repository had already hit this and its script
carries a comment saying so; the knowledge existed and was not transferred.

**What changed.** A wait step polls `/api/health/live` until it answers before
the smoke test runs, so the suite keeps asserting rather than waiting.

**What prevents recurrence.** Separate waiting from asserting. A check that
retries until success cannot distinguish "not ready yet" from "broken", and one
that does not retry cannot distinguish them either — so the wait belongs in front
of the assertion, not inside it.

---

## 15. The smoke suite required the API documentation to be exposed

**What was wrong.** Two of the twenty-five checks asserted that
`/openapi/v1.json` and `/scalar` return 200. Those endpoints are served only in
Development and Testing; on any deployment that authenticates, they correctly
return 401. So the suite demanded the opposite of the property the application
was built to hold, and would have failed against every correct production
deployment.

It also asked the wrong question about the key. The guard threw only when
`required` was true, and `Public` mode reports `required: false` — so a run
against a public deployment would proceed without a key and then fail on the
GitHub checks, which still need one.

**How it was found.** The first deployment whose smoke suite ran to completion.
Every earlier run had died before reaching these checks — first on a workflow
that would not start, then on an application that had not finished restarting.
Twenty-three passed, two failed, and both failures were the suite being wrong.

**Why nothing caught it.** The suite is only ever run locally before a
deployment exists, and locally the environment is Development, where 200 is the
right answer. The assertion was true everywhere it had been executed and false
everywhere it mattered.

**What changed.** The expectation is derived from the reported mode: 200 when
`Disabled` — which is legal only in Development and Testing — and 401 otherwise.
The check now asserts that the documentation is **not** reachable on a deployment
that authenticates, which is worth confirming. The key guard asks whether the
deployment uses a key at all rather than whether one is required to enter.

**A second time, for the same reason.** Deriving the expectation from the mode
fixed the environment half and left the layer half: `Required` produces 401,
because the API-key middleware refuses before routing, and `Public` produces 404,
because the middleware allows it through and the endpoints are simply not mapped
outside Development. The first deployment in `Public` mode failed on a property
that held perfectly well. The check now accepts either, because what is being
asserted is that the documentation is unreachable — not which component said no.

**What prevents recurrence.** A check whose expected value is a constant is
asserting something about one environment. When the property under test is
conditional, the expectation has to be derived from the same condition — or the
test passes where it does not matter and fails where it does. And when a property
can be enforced at more than one layer, asserting a single status code asserts
the layer rather than the property.

---

## 16. A refused privileged call emptied the public workspace

**What was wrong.** The client loaded its three start-up resources together:

```ts
Promise.all([getScenarios(), getAiStatus(), getGitHubStatus()])
```

`Promise.all` rejects as soon as any input rejects, and discards the results of
the ones that succeeded. Opening the scanner to anonymous visitors made
`/api/github/status` answer 401 for them — which is the design, not a fault — so
the batch rejected, the scenarios that had already arrived were thrown away, and
the scenario dropdown rendered empty against an API that was working correctly.

The visible symptom pointed at the wrong thing entirely: an empty dropdown and a
console 401 look like the scanner endpoints are unreachable.

**How it was found.** By loading the deployed site and asking the page itself
what it could see. A `fetch` to `/api/scenarios` from the page's own origin
returned 200 with seven scenarios while the dropdown next to it was empty —
which ruled out CORS, the bundle, the deployment and the API in one step, and
left only the client's own handling.

**Why nothing caught it.** Every existing client test served all three endpoints
successfully, because until this release every deployment either required a key
for all of them or required none. The combination that breaks it — a caller who
is authorised for some endpoints and refused others — did not exist before the
mode that created it, and no test described it.

**What changed.** `Promise.allSettled`, with the results separated by
consequence: scenarios failing is a real error and still throws, while the two
status badges degrade quietly. A test renders the client against a 401 from
`/api/github/status` and asserts the scenario list is still populated.

**What prevents recurrence.** `Promise.all` couples the failure of every call to
the success of all the others. That is right for things that genuinely stand or
fall together, and wrong for a page assembling independent pieces — where one
refusal should cost you that piece and nothing else. Partial authorisation makes
the difference visible; uniform authorisation hides it.

---

## 17. A rejected key was indistinguishable from an accepted one

**What was wrong.** Entering the access key stored whatever was typed and
switched the interface to its unlocked state without ever asking the API whether
the key worked. A wrong key produced a header reading "Lock API", as though it
had been accepted, and the only symptom was the GitHub panel quietly continuing
to say unavailable — which reads as the integration being down, not as the key
being wrong.

**How it was found.** By pasting the key into the deployed site and watching it
appear to work while GitHub stayed unavailable.

**Why nothing caught it.** Every client test supplied a working key, so the
rejection path had no coverage. It was also made worse an hour earlier: the fix
for defect 16 replaced `Promise.all` with `allSettled` so that a 401 from the
privileged endpoint would not empty the workspace — correct for an anonymous
visitor, and it turned the same 401 into silence for someone who had just
supplied a key. Loud in the wrong case became quiet in both.

**What changed.** The key is verified before it is accepted: a privileged
endpoint is called and the status code inspected, so a 401 rejects the key,
clears it, and says so. The status code is read rather than the body, because a
GitHub integration that is merely disabled still answers 200 to a caller holding
a valid key — the question is whether the key was accepted, not whether GitHub is
working. Two tests cover it: a key the API refuses is not stored and reports
itself, and a key it accepts connects.

**What prevents recurrence.** When a change stops a failure being fatal, check
what else was relying on it being noticed. `allSettled` was the right call for
the anonymous case and removed the only signal the authenticated case had. A
failure that is expected in one state and diagnostic in another has to be
distinguished by state, not swallowed for both.

---

## 18. A severity no rule could produce

**What was wrong.** `WorkflowSeverity` defines Low, Medium, High and Critical,
and its own summary states that every member is produced by at least one rule.
No rule produced Low. The client rendered an ordering category that could never
fill, and every export carried a level that never appeared.

The cause was a mis-calibration rather than an oversight. GHA003 — a job with no
`timeout-minutes` — sat at Medium alongside a token left readable on the runner
(GHA006) and a permission grant nobody can see (GHA009). A missing timeout
consumes minutes and, on a self-hosted runner, occupies it; it exposes nothing.
Rating it with those flattened the distinction between *this wastes resources*
and *this exposes something*, which is the distinction a severity is for.

**How it was found.** By running all seven bundled scenarios and tabulating the
severities they produce, to answer a question about what the demonstration
covers. Critical, High and Medium all appeared. Low did not appear anywhere.

**Why nothing caught it.** Nothing asserted the invariant the enum documents,
and no test asserted any rule's severity at all. The same defect had already been
fixed once, by deleting `Informational` — the fix was applied to the instance and
the rule was never written down.

**What changed.** GHA003 is Low, which both fills the scale and rates it more
honestly. Three invariants are now asserted: every severity is produced by some
rule, every rule declares a severity the scale defines, and rule identifiers are
unique. The rule list they run against is shared with the self-scan rather than
copied, because a private copy of a list is a list that silently goes stale.

**What prevents recurrence.** An invariant stated in a comment is a wish.
`WorkflowSeverity` had described this property in its own summary for as long as
it had been false. If it is worth writing in a doc comment, it is worth a test —
otherwise the comment documents an intention and the code does something else.

---

## Patterns

Reading the eighteen together, six things recur.

**A test that cannot fail proves nothing.** The protection gate that ran against
no files, the SARIF assertion that matched any document containing `2.1.0`, the
rate limit that could not be exercised. Each was counted as coverage.

**Assert on the contract, not on your own types.** The severity defect survived
because tests deserialised responses using the same records the server
serialised. Both sides moved together and the break was invisible.

**Output claiming to be a standard format must be checked by that format's
tools.** The patch and SARIF defects were both found this way and neither would
have been found otherwise.

**A lesson written down is not a lesson generalised.** The configuration binding
mistake was diagnosed, fixed, and documented — then repeated in a second place
that nobody thought to check. The post-deploy race is the same shape across
repositories: a sibling project had hit it and left a comment explaining it, and
this one hit it anyway.

**A fix can take away the signal something else was relying on.** Making a
refused privileged call non-fatal was right for an anonymous visitor and, in the
same stroke, made a rejected key silent for someone who had just supplied one.
Defect 17 was created by the fix for defect 16, within the hour. When a change
stops a failure being noticed, the question is who else was noticing it.

**Some defects are not in the code.** Several of the last few surfaced only when the
project first ran somewhere real. An allowlist that is repository configuration,
a subject string another system generates, a platform that restarts after a
deployment — none is visible in the tree, so no linter, test or review of the
diff could have found them. The first deployment is itself a test, and it is the
only one that runs the environment.


---

## 19. A rule demanded a setting GitHub rejects

**What was wrong.** `MissingTimeoutRule` reported every job without
`timeout-minutes`, including jobs that call a reusable workflow — where GitHub
does not accept `timeout-minutes` at all. The finding asked for an edit that
makes the workflow invalid, and because GHA003 is marked automatically fixable,
the remediation preview would have offered exactly that patch.

**How it was found.** On the first run of the golden corpus. The
`inherited-secrets.yml` fixture expected GHA008 alone; the scanner returned
GHA008 and a spurious GHA003.

**Why nothing caught it.** `SecurityRuleTests` writes the fixture and the
assertion together, so they agree by construction. It can prove a rule fires on
input built to provoke it; it structurally cannot prove a rule stays quiet on
input it should ignore, because no test constructs that input.

**What changed.** The rule skips reusable-workflow callers, with the GitHub
constraint documented at the skip.

**What prevents recurrence.** The corpus in `tests/DevSecOpsSentinel.Evals`:
expected findings are written from reading the rules, not from running them, so
a disagreement means something real. Spurious and missed findings are reported
as different defects, because they are.

---

## 20. Deploy was dead for a week and reported nothing

**What was wrong.** The repository restricts Actions to an allowlist of pinned
SHAs. Dependabot bumped `azure/login` and `Azure/static-web-apps-deploy` past
the allowlisted SHAs, and GitHub refused to start the workflow — reported as
`startup_failure`, before any job runs, with no logs and nothing naming the
action. Three deploys died that way between 17 and 24 August.

**How it was found.** A routine status sweep noticed `Deploy=startup_failure`
on main. The workflow file itself was valid: `actionlint` passed it, every
pinned SHA existed, and the job graph was sound — which is what pointed away
from the file and toward policy.

**Why nothing caught it.** A security control and a bot disagreed, and the
failure mode has no logs. The run list was also drowning in keep-warm entries
(426 of 881), so the red marks were invisible in practice.

**What changed.** The allowlist was updated to the current SHAs, and
`.github/allowed-actions.txt` now mirrors the repository setting, with
`scripts/check-action-allowlist.ps1` failing CI when a workflow references
anything absent from it — so the next bump fails on the pull request, with the
action named, instead of silently disabling deployment after merge. Runs are
pruned nightly so a real failure is visible in the list.

**What prevents recurrence.** The guard cannot read the live policy (that would
need an admin token CI should not hold), so the mirror file states plainly that
both must move together.

---

## 21. The deploy gate measured the wrong instance, twice

**What was wrong.** First: the post-deploy wait polled `/api/health/live`,
which answers as soon as the process listens — before the app can serve. The
smoke test then ran against a half-started app and reported 500 on every
endpoint, including readiness itself saying it was not ready. Second, after
fixing that: `webapps-deploy` returns while the old process is still serving,
so a single `/ready` 200 could come from the outgoing instance seconds before
the restart, and the smoke test landed mid-restart with the same signature.

**How it was found.** The smoke output itself: readiness expected 200, got 500
— while the wait step had already seen a 200. The same deployment served 200
everywhere once probed after settling. The build was fine; the gate measured
too early.

**What changed.** The wait polls readiness, and requires three consecutive
200s spanning twenty seconds. One ready answer proves the old instance was
alive; three in a row cannot all be the doomed instance.

**What prevents recurrence.** Both rules are commented in `deploy.yml` with the
failure each one was earned by.

---

## 22. A stale response wiped newer results

**What was wrong.** The scenario-loading effect checks its guard when the
effect starts, but its promise resolves later — by which point the user may
have switched tabs and produced results. The resolution then called
`resetResults()` and wiped them. In production the window is milliseconds; the
public-scan tests hit it deterministically, because in a test every pending
microtask resolves after the interactions finish.

**How it was found.** The first two public-scan UI tests failed with an empty
results panel and no error — the scan had completed and then been erased.

**What changed.** The effect returns a cleanup that sets a cancelled flag, so
a response arriving after a tab switch is a no-op.

**What prevents recurrence.** The public-scan tests fail on regression, and the
pattern is commented at the effect: the guard runs at start time, the promise
resolves at cancel-or-apply time.

---

## 23. Endpoint options no test host could influence

**What was wrong.** `Program` read `GitHubOptions` from configuration before
`Build()` and passed the snapshot into the endpoint mappers as a parameter.
`WebApplicationFactory` configuration lands after that read, so integration
tests could set `GitHub:Enabled` to true and the endpoints would still see the
appsettings default — a second source of truth, and one that would silently
disagree with the container's copy if registration ever changed.

**How it was found.** Writing `/api/github` endpoint tests: a factory that
configured GitHub fully still got `enabled: false` from the status endpoint,
while the allowlist tests passed — which localised the problem to the snapshot,
not the binding.

**What changed.** Handlers resolve `GitHubOptions` and `OpenAiOptions` from DI
per request. Tests replace the singleton, which is the supported seam.

**What prevents recurrence.** One source of truth: nothing holds a pre-Build
copy of options any more, and ten endpoint tests now cover the status ladder,
allowlist refusals and analysis paths.

---

## 24. The strongest claim ran only in production

**What was wrong.** The OpenAI provider constructed its `ChatClient` internally,
so everything between request assembly and the containment gate — the timeout
envelope, deserialization, the gate call, every fallback — could not run under
test. The pipeline the replay corpus exists to exercise was provable only up to
the gate, never through it. Coverage said 14%, and the missing part was the
live path.

**How it was found.** The first coverage measurement this repository ever had.

**What changed.** The one call that leaves the process is an injectable
delegate. The public constructor wraps the real client; an internal constructor
substitutes transport. The full replay corpus — injection cases included — now
drives the entire provider, and each recorded reply must produce the
user-visible outcome its gate verdict implies.

**What prevents recurrence.** Coverage is measured (backend 92.4%, frontend 95%
of authored code at the time of writing), and the seam is the documented
pattern for the next outbound integration.

---

## 25. A fix that traded one silence for another

**What was wrong.** Test cleanup swallowed every exception with an empty
catch-all. The first fix narrowed the exception types — and left the bodies
empty, which trades one CodeQL finding for another: the same defect wearing a
different rule id. An empty catch discards the one piece of evidence anyone
debugging a full temp disk would need.

**How it was found.** CodeQL, both times. The zero-open-alerts state had just
become an invariant, so the two new notes surfaced immediately.

**What changed.** Cleanup failures write the leftover path and the reason to
test error output. The run still passes — a temp directory surviving is
survivable; invisibly surviving is not.

**What prevents recurrence.** House rule, stated here and enforced by CodeQL on
every push: no empty catch blocks anywhere, tests included. A caught exception
is accounted for, or it is not caught.

---

## 26. A rule reported the correct answer as a defect

**What was wrong.** GHA002 reported every write permission granted to the job
token. `github/codeql-action/analyze` uploads its results through the
code-scanning API, which requires `security-events: write`, so a CodeQL job
holding the single scope it cannot work without was reported at High — the same
severity as a job able to push to the default branch.

The remediation made it worse rather than better. "Grant only the specific write
permission required by the job" was already satisfied by the configuration being
flagged, so the advice could not be followed: removing the grant breaks code
scanning. A finding that cannot be closed is not a finding, and a High that
cannot be acted on is the one that teaches a reader to stop reading Highs.

Two more rules had the same shape. GHA004 reported the `pull_request_target`
trigger as Critical on its presence alone, so labelling a fork's pull request —
the pattern the trigger exists for — scored what a live remote-execution path
scores. GHA006 told a job to remove the credential it pushes with, its own
remediation reading "unless a later step needs to push with the job token" while
nothing established whether one did.

**How it was found.** By running the analyser against a repository whose
workflows had just been hardened to clear every finding. One survived that could
not be fixed, and the reason it could not be fixed was that the workflow was
already correct.

**Why nothing caught it.** Every test fed the rules a fixture written to provoke
them, so each proved the rule fires when it should. Nothing asserted that a
correct configuration produces no finding. The self-scan — the one test fed real
input — had an exemption table that absorbed the evidence: three hand-written
entries, each explaining that the rule was wrong about a grant that was the
documented minimum.

The exemption table was the defect report. It had been there long enough to be
maintained, and it read as a list of accepted risks rather than as three
instances of one rule being wrong about the same thing.

**What changed.** The three rules establish need before reporting. GHA002 holds
a table of what each of 24 actions cannot work without — documented and static,
so a lookup rather than an inference, which keeps the rule deterministic. GHA004
is Critical only when a job checks out the pull request's head. GHA006 stays
quiet only when a script after the checkout, in the same job, pushes. Severity
follows what a scope can do rather than being constant: `contents` can push
code, `security-events` can hide an alert, and rating both High flattened the
difference.

Removing findings created a second problem immediately. A workflow reported
clean gave no way to tell that a grant had been examined and accepted from the
rule never having looked. Acknowledgements carry that reasoning without becoming
findings — the client reads any finding as action required, so shipping them as
findings would have pushed a correct workflow into the state the check had just
cleared it of.

Two of the three exemptions were then deleted rather than migrated: the rule
recognises those grants itself, which is a better answer than every repository
using those actions accepting the same thing by hand. The third — `actions:
write` for deleting a workflow run — is a judgement no table can encode, and it
moved into the workflow as a `sentinel:accept` comment stating the cost.

**What prevents recurrence.** Every case that goes quiet has a test paired with
the neighbouring case that must still report: the same grant without the action,
a lookalike repository name that must not borrow an exemption, a required scope
sitting beside an unrequired one. Suppression is the expensive direction — a
missing table entry costs a false positive, a wrong one hides a real finding.

The self-scan stopped calling the rules directly. Doing so bypassed the service
where acceptance is applied and held this repository to a stricter standard than
the tool applies to anyone else's, which is how the exemption table came to
exist at all. It now measures what the product reports, and fails on an
acceptance of its own that is stale or unexplained.

A standing exception is a defect report. A list of them that keeps growing is
describing something the rule should know.

---

## 27. Two assertions that could not fail

**What was wrong.** Two tests named for the property they checked did not check
it.

`Html_export_carries_severity_and_escapes_content` asserted that the rendered
report did not contain `<script>`. The workflow it posted contained no markup,
its findings carried static rule text, and the diff was three lines of YAML — so
there was nothing in the document to escape. Deleting the `Encode` call from the
title cell left the test green.

The security header test asserted `response.Headers.Contains("X-Frame-Options")`.
It checked the name and never the value, so relaxing the header from `DENY` to
`SAMEORIGIN` left it green, as would `ALLOWALL`. The same test checked
`Content-Security-Policy` the same way, and that policy is built by a branch on
the request path which nothing exercised at all.

**How it was found.** By mutation. Both were rewritten during a coverage pass,
and the rewrite was checked by breaking the source on purpose — removing the
encoder, relaxing the header — to confirm the new assertions failed. The old
ones were run against the same mutants and passed.

**Why nothing caught it.** Nothing was looking. Both tests predate the Patterns
section of this log, which records *a test that cannot fail proves nothing* —
and writing that sentence did not cause anyone to go back through the suite that
already existed. The lesson was recorded forwards and never applied backwards.

The escaping test is the more instructive of the two, because what made it
vacuous was the fixture rather than the assertion.
`Assert.DoesNotContain("<script>")` is a reasonable line to write. Against input
that could never produce a script tag it asserts nothing, and on review it reads
as though it does.

**What changed.** The escaping test posts a file name containing markup, which
reaches the document heading, and asserts the encoded form is present as well as
the raw form absent. The header test asserts every value exactly. Both CSP
branches are covered, including a route that merely prefix-matches `/scalar` and
must not inherit the CDN allowance.

**What prevents recurrence.** A negative assertion needs a fixture that would
produce the thing being denied. `DoesNotContain` over input that cannot contain
it is a comment, not a test.

Mutation is now the acceptance criterion for new coverage here, not review.
Twenty-eight mutants were applied across the changed surface and all twenty-eight
failed a test. The two above are in this log because they were the mutants that
did *not* fail one, and no amount of reading had shown that.

---

## 28. The fallback problem document was not served as a problem document

**What was wrong.** `ApiExceptionHandler` sets the response content type to
`application/problem+json`, then writes the body with
`WriteAsJsonAsync(problem, cancellationToken)`. That overload sets the content
type itself, to `application/json; charset=utf-8`, discarding the assignment two
lines above it. The response carried an RFC 7807 document under a media type no
RFC 7807 client recognises.

It affected only the fallback path — the branch that runs when
`IProblemDetailsService` declines to write — which is why the product never
showed it. The framework's own writer normally succeeds and sets the type
correctly.

**How it was found.** By writing the first direct unit test of the handler and
asserting the content type on the branch where the service declines.

**Why nothing caught it.** No test reached that branch. Reaching it requires the
problem-details service to return `false`, which does not happen through the HTTP
pipeline, so every existing test exercised the path where the framework writes
and the defect is invisible. The code also reads as correct: the assignment is
there, immediately above the call that undoes it.

**What changed.** The content type is passed to the overload that accepts it,
rather than assigned beforehand.

**What prevents recurrence.** When a framework call writes the same state you
have just set, setting it beforehand is not belt and braces. It is a line that
does nothing, and it looks like the line that makes the code correct.

A branch that executes only when a dependency declines needs a test double that
declines. Both branches of this handler are now covered, including an assertion
that the successful path does *not* write a second body.

---

## 29. A trigger match that answered to the empty string

**What was wrong.** `WorkflowStructure.HasTrigger` tested whether any declared
trigger contained the name it was given. `string.Contains("")` is true for every
string, so an empty or whitespace probe matched every workflow ever scanned.

A rule reading an unset option and passing it here would have reported on
everything rather than nothing — failing open, in the component whose whole
purpose is deciding which workflows a rule applies to.

Nothing did that. Both call sites pass literals, so this was latent rather than
live.

**How it was found.** By writing the first unit tests for `WorkflowStructure` and
including the empty probe as a boundary case. It returned true.

**Why nothing caught it.** The type had no tests. It was exercised only through
rules that pass constants, so no input ever reached it that could expose the
behaviour.

**What changed.** `HasTrigger` rejects an empty or whitespace name before testing
any trigger.

**What prevents recurrence.** A predicate taking a caller-supplied needle needs a
test for the empty needle. `Contains`, `StartsWith` and `EndsWith` are all true
for `""`, so any of them reached with an unset value fails open, and the default
that looks like "no filter" is the one that matches everything.

The neighbouring subtlety is pinned rather than changed: because the match is on
substring, `pull_request` also matches `pull_request_target`. A rule meaning the
safe trigger and asking for the prefix gets both. That is now a test with a
comment saying so, so it stays a decision rather than a surprise.

---

## 30. The verification harness reverted the fix it was verifying

**What was wrong.** Mutation runs were scripted as: edit the source with `sed`,
run the affected tests, then `git checkout -- <file>` to restore it.

`git checkout --` restores from HEAD, not from the working tree the run started
in. The `HasTrigger` guard above had been written but not yet committed, so the
restore discarded it. The commit that followed carried the test asserting the
closed behaviour and not the source change that closes it, and it was merged
without the suite being run again.

The result was a commit that was internally contradictory and demonstrably broken
— one failing test — sitting on `main`.

**How it was found.** By rebasing onto the remote, which had moved on fifteen
commits, and running the suite against the merged result. The failure was the
author's own test.

**Why nothing caught it.** The full suite had been green *before* the mutation
run and was never run after it. The script's job was to leave the tree as it
found it, and it reported nothing when it failed to, because restoring a file to
HEAD is a successful `git checkout` whatever the working tree held.

This happened twice from the same cause. The first time the reverted fix was
noticed within the session; the second time it was not.

A smaller instance of the same class: a mutation filter naming a test that had
just been renamed matched zero tests. `dotnet test` reports no failure for a
filter that selects nothing, and "no test failed" reads identically whether the
mutant survived or nothing ran.

**What changed.** Fixes are committed before anything mutates the file they live
in, so the restore is to a state that contains them. The harness asserts a
non-zero test count, so a filter selecting nothing is an error rather than a
result. The full suite runs after a mutation session, not only before it.

**What prevents recurrence.** A tool that restores state must restore the state
the run started in. `git checkout --` restores committed state, and the
difference is invisible until the two differ.

More generally: the verification step is code, and it is the one piece of code
that nothing else verifies. A harness able to silently discard the work it is
checking is worse than no harness, because its output is trusted.

---

## 31. The remediation report could deny a fix it had just made

**What was wrong.** `RemediationChange.Resolved` was computed by asking whether a
finding's rule id still appeared anywhere in the re-analysis:

```csharp
!remaining.Contains(finding.RuleId)
```

A rule id is not a finding. Two unpinned actions are two findings under GHA001,
and the patch generator resolves each independently — one reference may resolve
to a commit SHA while the other cannot, which is the documented "left untouched"
path. Fixing one of the two left GHA001 in the surviving set, so **both** findings
were reported unresolved and the panel read `Resolved: 0` directly beside a diff
that visibly pinned one of them.

The same missing identity caused two further defects. `RemediationExports` could
not tell which change belonged to which finding, so it paired the two lists
positionally and said so in a comment:

> RemediationReportService builds Changes by projecting over the original
> findings, so the two lists are index-aligned.

Nothing enforced that. A filtered or reordered change list would have printed
each finding beside another finding's outcome, in the document this tool exists
to produce as evidence. And the React panel keyed its list on `change.ruleId`,
so two findings of one rule rendered two elements with the same key.

**How it was found.** By reading the remediation path end to end after noticing
that `WorkflowPatchGenerator` computes a per-finding `appliedFindings` list and
then discards it — `.Select(f => f.RuleId).Distinct()` — one layer before anything
downstream would have needed it.

**Why nothing caught it.** Every test used one finding per rule. With one finding
per rule the rule-id inference is correct, and the index pairing is correct, so
the suite agreed with the code for the only shape it ever examined.

**What changed.** `WorkflowPatch` carries `AppliedFindings`: the specific findings
it edited, which the generator already knew. `RemediationChange` carries the
finding's line and description, so there is nothing to pair. Resolution is read
from the patch rather than inferred. The React key includes line and index.

**What prevents recurrence.** Tests for two findings of the same rule, where only
one is fixed, and a test asserting that every finding produces exactly one change
in order — the invariant the comment used to assert. A test suite that only ever
sees one of a thing cannot see a bug about telling two of them apart.

---

## 32. An invalid patch reported a 100% risk reduction

**What was wrong.** The remediation report analysed the proposed content whether
or not the patch passed validation. The most common reason it fails validation is
that it no longer parses — and an unparseable document reports no findings at
all. No findings is a risk score of zero, and a risk score of zero against a
non-zero original is printed as a **100% risk reduction**, in the same report
whose `patchValid` field says `false`.

The worst reading of the tool's output was produced by its worst input.

**How it was found.** While fixing entry 31. Reading `BuildAsync` for how
`Resolved` was derived made the unconditional use of `original.Patch.ProposedContent`
visible two lines above it.

**Why nothing caught it.** `PatchValid` was asserted, and `RiskReductionPercent`
was asserted, but never in the same test — and never for an invalid patch. The
field was right, the number was wrong, and nothing compared them.

**What changed.** A patch that fails validation is not offered as an improvement.
The proposal becomes the document as it stands: nothing resolved, no reduction
claimed, an empty diff. This is the same choice the patch generator already makes
when it cannot resolve an action reference — failing closed rather than appearing
to have fixed something.

**What prevents recurrence.** A test that builds a report from an invalid patch
and asserts all three together: zero reduction, nothing resolved, and the second
analysis having received the original content rather than the rejected patch.

---

## 33. A setting the application accepted and did not honour

**What was wrong.** `OpenAI:TimeoutSeconds` was documented as "clamped between 5
and 120", and the provider did exactly that:

```csharp
Math.Clamp(_options.TimeoutSeconds, 5, 120)
```

Nothing validated it, so a deployment could configure 300 seconds, see it
accepted, read the documented setting, and run with 120. The configuration file,
the documentation and the behaviour were three different answers.

This was found while adding startup validation for the section — the first draft
of the validator allowed 1 to 600, which would have made the two checks disagree
and shipped a *new* instance of the same defect.

**How it was found.** By checking the configuration documentation against the
code before writing the documentation for the validator, rather than after.

**Why nothing caught it.** A clamp cannot fail. It silently produces a usable
value, which is why it reads as defensive programming rather than as a setting
being ignored.

**What changed.** The range is two constants on `OpenAiOptions`. The validator
refuses a configured value outside it, and the provider clamps with the same
constants, so the two cannot drift. A value the application accepts is now a
value it honours.

**What prevents recurrence.** Tests on both sides of both boundaries, and the
general rule: a clamp over a configured value is a silent override. Either the
value is valid and used, or it is invalid and refused.

---

## 34. Four copies of a size limit

**What was wrong.** Each of the four workflow endpoints opened with the same
eight lines: a null check, a call to `ValidateWorkflowRequest`, and a branch on
its result. The explain endpoint had to construct a throwaway
`AnalyzeWorkflowRequest` to reuse the validation at all, because the check was
typed to one request record rather than to the shape they share. Each endpoint
also repeated the 422 mapping for an unparseable document, in its own words.

No defect had shipped from this. The exposure was prospective and specific: the
100,000-character limit was enforced by each author remembering to enforce it, so
the fifth endpoint was one omission away from accepting an unbounded body.

**What changed.** `IWorkflowRequest` names the shape the requests share. A single
endpoint filter validates it on the `/api/workflows` route group, so an endpoint
is covered by belonging to the group rather than by its author's recall. The
rate-limit policy moved to the group for the same reason. The problem responses
live in one place, so two endpoints cannot describe one failure differently.

A null check remains in each handler, which is deliberate: it is how the compiler
is told the request is non-null, rather than a null-forgiving operator asserting
what another file established. The policy is in one place; only the nullability
proof is local.

**What prevents recurrence.** The limit is now a property of the group. The
failure mode that remains — adding an endpoint to the group that takes no
workflow body — is rejected loudly on that endpoint's first test, rather than
quietly in production.

---

## 35. One request could exhaust the host

**What was wrong.** The remediation diff compares the original and proposed
documents by longest common subsequence, and the table it allocates is sized by
the product of the two line counts:

```csharp
int[,] lengths = new int[before.Count + 1, after.Count + 1];
```

The cost is quadratic in the size of the file, and nothing bounded it. Measured
on the code as it stood:

| Lines | Allocated | Elapsed |
| --- | --- | --- |
| 500 | 1 MB | 9 ms |
| 1,000 | 4 MB | 16 ms |
| 2,000 | 15 MB | 73 ms |
| 4,000 | 61 MB | 246 ms |
| 6,000 | 138 MB | 576 ms |

The request body limit is 100,000 characters, which admits roughly 50,000 lines
of YAML — about 9 GB. The deployment target is an App Service free tier instance
with 1 GB for the entire host, so a single large request could take the process
down, and it did not have to be a malicious one. A rate limit does not help: the
first request is enough.

**How it was found.** While rating the project rather than while changing it.
Reading `BuildUnifiedDiff` for an unrelated reason made the unbounded allocation
visible, and the numbers above were measured before anything was changed —
asserting a denial of service from arithmetic alone would have been a guess.

**Why nothing caught it.** Every test diffed documents of a few lines, where the
table is a few hundred cells. The three tests that exercise this code assert that
`git apply` accepts the output, which it did. Nothing asserted anything about
what it cost to produce.

The hosting constraint was also absent from the deployment documentation, which
listed the free tier's CPU quota and cold start but not its memory. A limit that
is not written down is not a limit anyone designs against.

**What changed.** Two bounds, in order of effect:

- Identical leading and trailing lines are taken as context without entering the
  table. A remediation patch changes a handful of lines in an otherwise identical
  document, so this is the case that matters, and it reduced 6,000 lines from
  138 MB and 576 ms to 1 MB and under a millisecond.
- Above a 16 MB budget the changed region is replaced wholesale rather than
  compared. This catches what trimming cannot — changes scattered across
  thousands of lines — and holds the worst case the request limit admits, 50,000
  lines, at 15 MB and 16 ms.

A wholesale replacement is a worse diff to read and still a patch `git apply`
accepts, which is the property that cannot be traded. Hirschberg's linear-space
variant would have removed the budget entirely; it was not worth it here,
because a subtle fault in a divide-and-conquer diff produces an invalid patch,
and that is the exact failure entry 2 of this log was written about.

**What prevents recurrence.** Four tests: a one-line change in a large document
diffs only that line, scattered changes beyond the budget emit every removal
before every addition — the structural signature of the fallback — the fallback's
output still applies with `git apply`, and identical content produces no additions
or removals, which is the edge case the head and tail trimming has to get right.
The free tier's 1 GB is now documented as a design input beside its CPU quota.

The structural assertion is deliberate. The obvious test measures allocated
bytes, but `GC.GetTotalAllocatedBytes` is a process-wide counter that tests
running in parallel also move, so it would have been a flaky test guarding a
real property.

## 36. A deploy cancelled by its own pull request, and a rule id that was already taken

Two faults, a day apart, with the same shape: the thing that would have caught
them was a sentence rather than an assertion.

**The deploy.** `bgard68/ToDoApp`'s frontend workflow runs on `push` to
`frontend` and on `pull_request` including the `closed` type — the latter to
tear down the preview environment a merged pull request leaves behind. Both are
the same workflow, and its concurrency group was
`frontend-deploy-${{ github.ref }}` with `cancel-in-progress: true`.

Merging starts both runs in the same second. On the closed event of a merged
pull request the ref no longer distinguishes them, so both land in one group and
the teardown cancels the deploy. Nothing turns red: a cancelled run is not a
failed run, and the teardown itself finishes green. The site kept serving the
previous build. The run history shows the losing race on 2026-10-02 and again on
both merges of 2026-10-29, which is when a health sweep noticed that no
successful push deploy existed in retained history at all.

The fix is to name the event in the group — `${{ github.event_name }}-${{
github.ref }}` — so a deploy can only be superseded by a newer deploy, and
pull request runs cancel only each other.

**What prevents recurrence.** GHA013. A sentence in a runbook would not have
helped, because nobody was reading a runbook: the workflow looked correct, the
checks were green, and the only evidence was an absence. The rule demands the
complete hazard — `push`, a `closed`-typed pull request trigger, a group without
`github.event_name`, and a literal `cancel-in-progress: true` — so this
repository's own gated cancels and every ordinary CI workflow stay silent. The
weekly audit scans the fleet, so a reintroduction anywhere is now a finding.

**The rule id.** Writing that rule, the next free id looked like GHA012: the
rules are discovered by reflection over `IWorkflowSecurityRule`, GHA011 was the
highest one found, and every id test enumerates the same catalogue. The rule
shipped as GHA012 with 585 tests passing.

GHA012 was already taken. `WorkflowAnalysisService` issues it against the
acceptance mechanism — a `sentinel:accept` directive that has outlived its
finding — and it implements no rule, so reflection cannot see it. The collision
was caught by step 1 of "Adding a rule" in rules.md, which says in prose exactly
this, and which is not a test. Two findings answering to one id is not cosmetic:
an acceptance directive is written against an id and cannot be renumbered
afterwards, so one directive would have silenced both.

**What prevents recurrence.** `RuleIdAllocationTests` compares the rules against
`WorkflowAnalysisService.StaleSuppressionRuleId` directly, and asserts the
highest rule id sits above it — the ordering that makes the next allocation
obvious. The constant became public for it, which is honest: an issued id is
already public API. The prose in rules.md stays, now describing an invariant
something enforces rather than one a reader has to honour.

## 37. A rate limit that any made-up key reset

**What was wrong.** The limiter grouped requests by whatever API key was sent,
before asking whether it was valid. In `Public` mode a wrong key is still served,
so a new invented key per request was never limited.

**How it was found.** Two reviewers reading the source found it independently, and
60 of 60 requests were then served through a limit of 30. The existing limit test
sent no key at all, so it agreed with the code.

**What changed.** Only a validated key identifies a caller. The same review fixed
the client address behind a proxy, added an hourly budget and turned a 500 on
deeply nested YAML into a 422.

**What prevents recurrence.** `CallerRateLimitTests` sends the hostile input
through the real pipeline. The full record, including what remains open, is in
[history/2026-12-31-security-review.md](history/2026-12-31-security-review.md).
