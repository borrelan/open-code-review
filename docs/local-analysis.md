# Local analyzer evidence and structural search

Run deterministic checks in the project's existing CI or isolated analysis job,
then supply their results to OCR before model review. Keep the project's rules,
exceptions and language tooling authoritative. This feature does not execute PR
scripts, install analyzers, replace project checks, or remove changed files from
the review.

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
Suppressed and baseline findings retain their classification.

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
rule identity used for resume admission.

Grouping receives evidence before its first model request. Review and optional
planning receive findings for their own files, tool execution
summaries and explicit omission counts in bounded context. Optional Analysis also
receives evidence while honoring its configured path exclusions. Analyzer text is
untrusted data. A finding remains a lead to verify in source, and a completed
analyzer run does not prove that all defects or architecture concerns were checked.
The full selected diff remains part of model review.
Evidence fits within the remaining prompt capacity. When no evidence context can
fit, OCR keeps the complete diff and reports a `local_evidence_omitted` warning.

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
