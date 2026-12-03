# macOS runner measurement (in progress)

Question: should the CLI matrix pin a macOS image instead of `macos-latest`,
given that `cli (macos-latest)` is a required check and has been cancelled in
the runner queue after 15 minutes with no runner assigned?

Status: **measurement only. The required check and the matrix are unchanged.**
The workflow that collects this data (`macOS runner probe`) is not a required
check.

## Method

For each job GitHub retains `created_at` (queued), `started_at` (runner
assigned) and `completed_at`. A job with `conclusion=cancelled` and an empty
`runner_name` never got a runner: that is queue capacity, not a test failure.
Durations are `completed_at - started_at`; queue is `started_at - created_at`,
and is only meaningful once a runner was assigned.

Samples: jobs from the last 40 workflow runs of the repository, plus the probe
dispatches. This is a small, single-evening window and is labelled as such - it
is enough to see the shape of the problem, not enough to make a permanent
switch on.

## Results so far

| Label | Jobs | Success | Failed (test) | Cancelled in queue | Queue avg / max | Run avg / max |
|---|---|---|---|---|---|---|
| `macos-latest` | 9 | 4 | 4 | 1 | 3.18 / 10.12 min | 0.78 / 1.32 min |
| `macos-15` (probe) | 2 | 1 | 0 | 1 | 0.0 min (sample) | 0.92 min |
| `macos-13` (probe) | 2 | 0 | 0 | 0 | still queued at 15 min in this window | - |
| `macos-14` (probe) | 1 | 0 | 0 | 1 | n/a | n/a |

### Reading the numbers honestly

- The four `macos-latest` "failed" jobs are **test failures, not macOS
  problems**: three are the unsigned-installer guard flagging its own test
  files (fixed in #24 and in the production-guard change), one is the same
  guard failing on `docs/`. They are counted separately from queue
  cancellations for exactly that reason.
- `macos-14` cannot be used here at all: dispatch returns in 4 seconds with
  `The configuration 'macos-14-arm64-us-default' is not supported`.
- `macos-15` allocated immediately and ran the full CLI suite in **55 seconds**
  on the run sampled here.
- `macos-13` did not get a runner within the 15-minute window sampled. That is
  the same symptom as `macos-latest`, which suggests capacity pressure rather
  than an image-specific defect.
- During the congested window, `macos-latest` jobs were cancelled at exactly
  15:00 with `runner_name` empty (for example jobs 144506994566 and
  144515905713). A retry usually allocates within a minute; the probe's own
  first dispatch was cancelled after 17 minutes and the second one started
  immediately.

## What this does and does not establish

- **Established**: `macos-14` is unavailable; `macos-15` and `macos-13` labels
  are accepted and at least one `macos-15` run completed successfully in under
  a minute. Queue cancellations happen to `macos-latest` too, so the current
  required check has an availability failure mode independent of test code.
- **Not established**: a fair success-rate comparison. One `macos-15` sample is
  not a rate, and `macos-13` has not completed a run yet. The probe runs weekly
  and can be dispatched on demand; a decision needs at least five successful
  runs per image, spread across different times of day.

## Recommendation

1. **Do not change the matrix or the required check yet.** The current required
   check keeps its name and behaviour.
2. Collect at least five `macos-15` and five `macos-13` runs (the weekly probe
   plus manual dispatches), then compare success rate and p50/p95 queue time.
3. If `macos-15` keeps allocating quickly, propose the switch as one change:
   matrix entry `macos-latest` -> `macos-15` **and** the matching
   `required_status_checks` context update in the same PR, with the old context
   kept until the new one has reported at least once.
4. Rollback for that future change is the reverse pair: revert the matrix entry
   and restore the previous required context. Nothing about it is irreversible,
   which is why the measurement is staged this way.

## Reproduce

    gh run list -R PeepSick/usbplus --workflow "macOS runner probe" -L 10
    gh api repos/PeepSick/usbplus/actions/runs/<id>/jobs

Queue for a job = `started_at - created_at`; an empty `runner_name` with
`cancelled` means it never left the queue.
