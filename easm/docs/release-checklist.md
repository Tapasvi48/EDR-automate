# EASM release checklist

Use measurements to make release decisions. A subjective product score is not proof of readiness.

- [x] Evidence counts preserve active, passive and unknown classifications under filtering; group repeated sources before Python classification. Reproduce the synthetic microbenchmark with `python -m easm.benchmarks.evidence_rollup`. It isolates counting and does not estimate production latency.
- [x] Current table requests win over stale successes and failures; refresh keeps prior inventory rows visible until a fresh result is ready.
- [ ] Set inventory scale targets after measuring cold and warm API p50/p95 on representative, approved inventory at multiple sizes; document data shape and hardware.
- [ ] Verify installed, role-gated UI route coverage and keyboard/touch behavior on desktop and Android; synthetic preview checks are not installed-app acceptance tests.
- [x] Show operator-maintained owner declarations separately from observations; reject ambiguous bindings and invalid or expired inputs for review cues. Configuration is read-only in the app.
- [ ] Validate owner approval, retention and inventory reassignment workflows on an installed deployment.
- [x] Verify that the reviewed feature branch was pushed and CI executed: [first verified branch run](https://github.com/Tapasvi48/EDR-automate/actions/runs/50501159952). Recheck CI for each new revision; this is not a main-branch release or installed deployment.

Active scanner toolchain and discovery behavior are unchanged in this batch.

## Reproduce read-side benchmarks

From the repository root, with the EASM dependencies and test client installed:

```sh
python -m easm.benchmarks.read_api --sizes 1000 10000 50000 --samples 60
```

This measures warm, sequential, in-process FastAPI requests on two identical synthetic datasets: one with the new report indexes and one without. It checks byte-for-byte result parity, prints p50/p95 and the list query plans, and shows the database footprint and small-batch insert tradeoff. It excludes network, worker, transit and browser latency. It is not a production capacity result; keep cold-process runs, richer data shapes, concurrent load and deployed p95 as separate acceptance work. The inventory query uses a stable full-address tie-breaker when the numeric address is unavailable.

## Verify the packaged preview, not just its staged files

The sample Site uses scripts embedded in `dist/index.html`; the optional route test runs its
`dist/static` copies. Before publishing, run both checks on the **same candidate**:

```sh
python -m easm.scripts.check_preview_bundle "$PREVIEW/dist" "$PREVIEW/preview-shell.html" "$SOURCE_COMMIT"
EASM_PREVIEW_DIR="$PREVIEW/dist" node --test easm/tests/js/route_coverage.test.cjs
```

Use the full local source commit used for the bundle, not a remote commit rewritten during
publication. Record the printed HTML digest with the preview version. The first check compares
every packaged script, in order, to the reviewed shell and staged sources, and verifies the
source marker. Generic CI does not supply a preview directory and skips the packaged-route
test; the prepublish run above must report no skips. This verification does not prove the staged files came from that commit, test styling or confirm
hosted bytes; review any preview-only overrides and verify the published artifact separately.

To check that the delivered CSS, fonts and scripts match the reviewed staging inputs,
rebuild in a temporary directory and compare the result to the actual publish archive:

```sh
set -eu
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cp "$PREVIEW/build_preview.py" "$PREVIEW/preview-shell.html" "$scratch/"
cp -R "$PREVIEW/dist" "$scratch/dist"
python "$scratch/build_preview.py"
tar -xOf "$ARCHIVE" dist/index.html > "$scratch/packed.html"
cmp "$scratch/dist/index.html" "$scratch/packed.html"
```

This confirms the local package, not which bytes the hosted service returned or how
the installed app behaves with real inventory.
