# Local analyzer evidence and structural search

Collect deterministic checks locally or import results from existing CI before
model review. OCR prepares a compact evidence snapshot, and the model verifies
leads against source and callers before recommending changes. The project's
rules, exceptions and language tooling remain authoritative across repositories.
Analyzer reports are evidence, not review comments.

## Automatic isolated collection

Build the reference analysis image once, or use a project-prepared image that
already contains the project's pinned tools and dependencies:

```bash
docker build -t ocr-analysis:local -f deploy/analysis/Dockerfile deploy/analysis
ocr collect --from main --to HEAD --analysis-image ocr-analysis:local \
  --evidence-artifacts /tmp/ocr-analysis-artifacts --output evidence.json
ocr review --from main --to HEAD --evidence evidence.json
```

The equivalent combined entry runs collection before any model request:

```bash
ocr review --from main --to HEAD --collect --analysis-image ocr-analysis:local
```

The combined entry retains the bundle and reports outside the checkout in the
native session directory by default, and prints the evidence path. Resume with
that exact bundle using `--evidence` and `--resume`; collection does not rerun
implicitly during resume. An explicit `--evidence-artifacts` selects storage.

The reference image supplies JSCPD, Qlty, Semgrep, Ruff, and JavaScript analysis
tools. It does not install a reviewed project's dependencies. Use a prepared
project image or existing CI evidence for checks requiring those dependencies,
language toolchains or fixtures. Missing tools and dependencies remain visible
as unavailable or failed checks. Collection never pulls an image or installs
project dependencies implicitly.

OCR resolves the local image to its immutable ID. Checks run against captured
Git objects in separate containers with no provider credentials, no network,
an unprivileged user, read-only source, private writable workspace and bounded
memory, CPU, processes, output and lifetime. Repository commands execute only
inside this sandbox. Each check receives a fresh copy; the working checkout and
other checks' workspaces are not modified. Submodules, symlinks and protected
paths omitted from export are accounted for; their absence is not coverage.

Both commands default to source-only collection. They run the image's JSCPD
clone detector and fixed Semgrep branch rules for Rust, Go, JavaScript,
TypeScript and Java. They do not invoke project scripts, compilers, Cargo
or repository check profiles. The clone detector uses one worker with a
2 GiB container limit. Other checks retain 512 MiB. A combined review
retains diagnostics and stops before inference if a required check fails
or a comparison base exists without a comparable result.

For each supported language present at the exported head, the image runs
two fixed Tree-sitter checks on both revisions. They produce source leads.

| Language | Architecture | Possible unused code |
| --- | --- | --- |
| Rust | Reciprocal explicit imports under a conventional src root | Private top-level functions |
| Go | Reciprocal field types within one package | Unexported package functions |
| Python | Reciprocal relative imports in regular packages | Private package functions |
| Java | Reciprocal explicit imports of public types in one source root | Private unannotated methods |
| Dart | Reciprocal relative imports outside part libraries | Private standalone top-level functions |
| JavaScript and TypeScript | Unambiguous reciprocal relative imports | Non-exported module functions |

An unused candidate has a single identifier occurrence in the inspected
scope. Dynamic references, code generation, conditional builds, aliases,
macros and project-specific layer rules require additional investigation.
A parse error fails the check. Unmatched languages do not receive equivalent
coverage. Rebuild the image when updating the parser scripts or grammar pins.

For a first pass, use `ocr review --quick --from BASE --to HEAD --collect
--analysis-image IMAGE`. This mode sends grouped changes and prepared evidence,
and requires an assessment per selected path. Only the initial reviewer has
just comment and completion tools. Each group with candidates receives an
independent verification request. The verifier can request one batch of
read-only Git searches, source ranges, structural searches when available,
and prepared evidence. Source reads use the pinned old or new tree. No MCP
tools or project commands are available to the verifier.

A verified comment needs an exact changed line in its own file and a matching
source excerpt for the trigger. A caller may supply that excerpt in a different
file. For a named call in both the claim and changed line, OCR checks for
the symbol in the independent excerpt using its lexical symbol matcher.
The verifier still has to establish which contract applies and what it means.
Disproven claims remain in the private session journal. Unresolved
claims appear as `investigation_needed` questions. When a verifier supplies both
a question and an explanation, only the question goes to the review. An invalid or unavailable
decision leaves the group incomplete and withholds its proposals. Resume reuses
completed decisions and questions only for matching input and policy, including
the full comparison endpoints. A dependency-only commit invalidates reuse.
Omit `--quick` for a separate full investigation. Deep review remains opt-in
when the bridge is configured for quick reviews.

Only standalone `ocr collect --allow-project-commands` enables execution of
repository commands. Reserve this for trusted inputs, including the head
revision. Build scripts and configuration can execute code even in a linter.
In that mode discovery reuses existing project checks and configured analyzers. Supplemental
duplication and structure checks fill gaps. A project can select exact checks,
configuration inputs, native report formats and architecture context through
`.opencodereview/checks.json`:

```json
{
  "schema_version": 1,
  "context_files": ["docs/decisions.md"],
  "checks": [
    {
      "id": "project-check",
      "tool": "npm",
      "category": "contracts",
      "command": ["npm", "run", "check"],
      "format": "status",
      "config_files": ["package.json", "package-lock.json"],
      "timeout_seconds": 120
    },
    {
      "id": "copy-paste",
      "tool": "jscpd",
      "category": "duplication",
      "command": ["jscpd", ".", "--reporters", "json", "--output", "/out/clones"],
      "format": "jscpd",
      "report": "clones/jscpd-report.json",
      "config_files": [".jscpd.json"],
      "success_exit_codes": [0, 1]
    }
  ]
}
```

An explicit profile replaces discovery so projects can avoid overlapping scans.
Its commands are argv arrays, not host shell commands. A relative `report` is
read below the container's private `/out`; omit it for stdout. List all required
configuration inputs, including imported rule modules and lockfiles. A missing
declared input prevents an unjustified successful result. Commands should be
the project's check-only validation entrypoints. Build and test configuration,
fixtures and diagnostics remain untrusted inputs to review.

The profile and project documents come from the sealed policy revision, which
defaults to the comparison base. For incremental reviews, pass the PR target
branch with `--policy-ref` so a previously reviewed PR head does not become the
policy authority. The snapshot records that policy revision separately from the
comparison endpoints. Root commits have no inherited base policy.

Root `AGENTS.md`, `CONTRIBUTING.md`, `docs/architecture.md`, and configured context
files become bounded, digest-checked documents. The snapshot lists their
identity and excerpts; the model can retrieve exact document ranges and
individual findings using `evidence_read`. When metadata cannot fit in the
initial prompt, `evidence_read` catalog pages expose the retained identities.
The initial snapshot keeps check outcomes, comparison states and source leads
compact. Full execution hashes, configuration and report provenance remain in
the bundle and check drilldown. Shortened summaries and document excerpts carry
explicit omission indicators.
When a whole check exceeds the tool's response limit, it returns a
`check_metadata` response with the full check metadata and an explicit count of
omitted findings. Select a zero-based `finding_index` to read a finding separately.
Source-located diagnostics remain available to the model. Unlocated console
output stays in operator artifacts and is withheld from model retrieval because
its contents cannot be authorized by source path.

`--reuse-evidence prior.json` reuses completed head checks only when the head,
check identity, command/configuration, collector artifact and immutable image
match. Use the same qualified collector binary for reusable CI/local results.
It recomputes
comparison classification against the current base. Failed or unknown checks
are not reused as passes. Baseline execution status and provenance remain
visible, including failures and reasons comparison is unavailable. Severity
escalation or removal of suppression is a regression, rather than unchanged
evidence. Source/configuration bindings in imported or CI
bundles are producer assertions, not authenticated CI receipts.

## Review breadth

The review protocol covers duplication and appropriate reuse; smells,
complexity and branch/state growth; language types and unused code; dependency
cycles, layers and canonical ownership; ingress and generated contracts; tests
and affected consumers; transactions, idempotency, concurrency, cancellation,
recovery, resource bounds, security and performance. Tools establish specific
signals and check outcomes. The model applies the relevant lenses, follows
source relationships and explains a reachable consequence before recommending
an owner-correct remedy. These lenses do not require a finding in every category.

The snapshot consolidates identical evidence while retaining source references,
marks new, existing, suppressed and unknown findings, and reports omissions and
execution gaps. Similar text alone does not prove that sharing an abstraction
is appropriate. Generic preferences do not override recorded project decisions.
Mechanical diagnostics stay in supporting evidence unless a comment adds a
distinct material behavior, ownership or maintenance consequence, or applicable
project review policy explicitly requests those comments. Review severity follows
demonstrated impact rather than an analyzer's level. A settled contract calls for
the smallest appropriate correction, rather than incompatible speculative redesign.
Start follow-up reads at the relevant symbol/range and expand when the behavior
requires it. Every selected file's changes still receive review, including
changes that no analyzer flags.

## Import a report before review

Produce SARIF 2.1.0 with an analyzer that supports it, such as Semgrep. Run the
analyzer against the exact comparison head and the intended configuration in
your existing CI or sandbox. Then import the report:

```bash
ocr evidence --from main --to HEAD --sarif checks.sarif --output evidence.json
ocr review --from main --to HEAD --evidence evidence.json
```

Use repeated `--sarif` arguments for independent reports. Relative report,
configuration and evidence paths resolve from the repository root. An optional
`--config-file` records the SHA-256 of the configuration supplied for a single
report. Omit it when that configuration is unknown. The importer requires no
model endpoint, credentials or inference.

The normalized bundle records resolved comparison commits, analyzer identity,
available versions and configuration digests, the exact source report digest,
execution status and source locations. A reported failed or unknown execution
stays failed or unknown. No results alone do not establish a successful check.
Suppressed and baseline findings retain their classification. Schema 2 adds
check categories, related source locations, project documents and detail
retrieval; existing schema-1 bundles remain readable.

The importer supports repository-relative physical locations, including the
conventional `%SRCROOT%` marker emitted by Semgrep. It preserves `version` or
`semanticVersion` and uses a rule's default severity when a result omits its own.
Other URI bases, declared URI mappings, external result files and nonphysical
locations are rejected explicitly. `%SRCROOT%` is a producer's repository-root
assertion; OCR does not resolve it to an external filesystem location.

These fields are producer assertions and integrity metadata, not authenticated
proof that an analyzer executed against those commits or used that configuration.
The CI or analysis-job producer owns that association. Importing an arbitrary old
report with new commit arguments does not make the report current.

OCR rejects malformed, oversized or mismatched bundles before inference. Evidence
is supported for commit and range reviews; workspace reviews have no comparable
immutable head. Changing or removing the supplied evidence changes the existing
rule identity used for resume admission. The same identity includes the effective
review rounds, Main and planning instructions, and active filter. An unfiltered
checkpoint cannot satisfy a request for filtered review.

Grouping receives evidence before its first model request. Review and optional
planning receive findings for their own files, tool execution
summaries and explicit omission counts in bounded context. Optional Analysis also
receives evidence while honoring its configured path exclusions. Analyzer text is
untrusted data. A finding remains a lead to verify in source, and a completed
analyzer run does not prove that all defects or architecture concerns were checked.
The full selected diff remains part of model review.
Evidence fits within the remaining prompt capacity. When no evidence context can
fit, OCR keeps the complete diff and reports a `local_evidence_omitted` warning.

In a CLI review, the reviewer identifies the open question behind each
read and explicitly chooses literal or regex search. For scattered edits in
small files, Main can also receive the complete selected file from the pinned
head even without an analyzer bundle. OCR uses the already parsed source and
keeps the complete diff. Analysis can cite a preloaded observation of the authorized diffs when
the complete observation fits. Larger comparisons retain the existing tools.

The list of other changed files is for navigation. If it would exceed 12 KiB,
OCR lists whole entries from the group's directories and reports how many
other paths were omitted. This changes neither the file selection nor the
diffs reviewed in each group. Above the local relationship graph's capacity,
OCR uses same-directory groups when a model partition is unavailable,
including when the indices alone exceed the configured completion capacity.
Explicit per-file selection, rendered prompt checks and the group size limit
still apply. The coverage manifest includes tracked paths excluded by the
provider directory and Git ignore rules, with reasons and no source bodies.
Successful source reads prompt a decision
even when their results are too short to need a compact replay receipt.

To finish a group, Main returns one assessment for each selected path. OCR
checks path coverage, not the accuracy of the model's judgment. A provisional
comment from an unfinished group cannot mark the file complete for resume.
Submit completion once after examining the requested evidence. Only accepted
comments can accompany completion. A pending read or invalid tool call requires
another decision and cannot complete the group on the final turn.

When a closed commit or range review records a failed file, a compatible
resume can recover the last requested range on each side for that exact
path and diff fingerprint. OCR reads those ranges again through the active
native comparison reader. The existing group context limit applies. The
parent's tool output, comments and proposed verdict supply no retry evidence.
The reviewer still receives the full diff and must assess the file again.
A missing final manifest still prevents resume.

## Structural follow-up searches

Install the optional `ast-grep` binary on the OCR worker to enable `ast_search`.
The executable must be installed outside the reviewed repository. Repository-local
selections and symlink targets are rejected before invocation.
The native tool accepts `file_path`, `language`, `pattern`, and an optional
comparison `side` (`new` by default or `old`). It searches the selected file's
captured contents through stdin. It uses an empty analyzer configuration and
does not discover or execute project configuration or rewrite files.

For example, a model can search `src/service.ts` with language `typescript` and
pattern `Promise.all($$$ARGS)`. Results include one-based source locations,
bounded excerpts and explicit truncation. Invalid patterns, unsupported languages,
unavailable files, missing binaries and cancelled searches remain failures.

AST matching identifies syntax patterns. Use the project's compiler or language
tooling when a question requires resolved symbols, types or call relationships.
The existing `code_search` keeps Git's literal/PCRE and revision/pathspec behavior.
No text-search performance improvement is claimed without a matching benchmark.

## Calibration

Adopt existing check configuration first. Add complementary rules only for
identified gaps, with examples of both defects and legitimate patterns. Keep
mechanical findings separate from architectural signals such as similar code,
complexity or dependency structure. Architectural comments need a concrete
consequence and evidence from the responsible owner and its callers.

Compare precision, missed defects, accepted findings, model/tool round trips,
tokens and elapsed time on the same pinned changes. Dependency declarations,
rule counts and successful tool execution alone do not demonstrate review quality
or lower inference cost.

## Paired static locale maps

In the pinned analysis image, from a read-only source export, run
`NODE_PATH=/usr/local/lib/node_modules node /opt/ocr/locale-facts.cjs en.ts fr.ts`
with two explicit source-relative paths. For files with multiple exported
maps, append the two exact export names in left/right order. Only those
maps are compared. The parser skips type-only imports and unwraps
TypeScript satisfies expressions without evaluating them. Use the same offline resource limits
as other checks. TypeScript parses the files without loading project modules.
The JSON report binds each input hash and identifies duplicate keys, key
differences and simple named placeholder counts. Use only pairs with
`complete: true` for parity. Inspect `omitted` before treating the list as
exhaustive. A placeholder count difference can reflect pluralization. Check
the original text and the base revision before recommending a correction.
This is an operator-selected check. Import summaries using the contracts
category and retain the report separately for drill-down.
