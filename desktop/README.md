# Whodis desktop application

`whodis-gui` is a native C++20 workbench built with **Nuski v0.4.0**. It
shares the Go lookup library with the `whodis` CLI and bundles a private
`whodis-gui-engine` helper, so you can run it without installing the CLI.

Whodis uses native window icons and negotiates system title bars with the
window manager. Keyboard navigation shows focus rings, and desktop menus
keep submenus open as the pointer moves diagonally toward them. Raw responses,
policy YAML, batch input, and Help code examples use a monospace font.

Open **View → Appearance…** or press **Ctrl+K** and search for **Appearance**.
Choose a color scheme (System, Light, or Dark), an interface style (Standard,
Sculpted, Flat, Minimal, High contrast, or Desktop), a button style (Classic,
Modern flat, Soft, Pill, Square, Outline, or Compact), and a density (Standard,
Compact, or Comfortable). Changes appear immediately in the main window and
all open Batch and Help windows. **Save** remembers your choices across
restarts. **Cancel** or **Esc** undoes the preview. **Restore defaults** previews
the system color scheme, Desktop interface, Compact buttons, and Standard density.

The main window is a multi-tab investigation workbench with Back/Forward
history (`Alt+Left`/`Alt+Right`), an inline DNS Query bar (record type chips,
custom types, resolver selector, DNSSEC toggle), and a `Ctrl+K` Command
Palette. It exposes Registration, Inspect, DNS Query, Diagnose, and
Investigate actions, while resolver comparison, iterative delegation tracing,
explicit zone transfer, Side-by-Side Tab Comparison, and Snapshots/Diff/Policy
Check live under Tools. Results open only the relevant Overview, Stack,
Research, Related, DNS, Compare, Delegation, Services, Findings, Contacts, and
Raw tabs. The separate streaming batch workspace also supports Investigate,
live search and status filtering, retry-failed, and privacy-redacted CSV, TSV,
or JSON exports.

After a single lookup, select **Changes** on the toolbar or
**Tools → Changes Since Snapshot…**. The list starts with the newest saved
snapshot matching the target, operation and settings. Pick a different
baseline to compare again offline. **Save Active Result** explicitly creates
a new snapshot. **Copy change summary** copies the comparison outcome and
section counts only. If the result expires, close the dialog and choose
**Run Again** to repeat the lookup with your current settings.
Use **Snapshots, Diff and Policy Check…** for
saved-to-saved comparisons and explicit live replays.

Open **Privacy preview** in either window to review the current settings.
Choose an operation in the main window or change the batch mode. The panel
shows configured services, possible contacts, opt-in providers, local storage
and any restriction on saving a snapshot. It sends only operation settings
to the local helper. You can close it or run a lookup at any time.

Result and batch tables use wrapped, user-adjustable columns. Widths are saved
independently for each view, and row heights adapt when a column changes. An
investigation opens on Overview with categorized platform, commerce,
plugin/form, theme, optimization, and infrastructure summaries plus a compact
homepage delivery, SEO, security-header, and accessibility profile. The same
score-free homepage observations appear as deterministic rows in Findings.
Stack is a master/detail workspace: category headings organize selectable
technologies, while one lower pane shows the selected version, relationship,
confidence basis, summary, and bounded evidence. Its splitter position is also
remembered. Research links live in
their own adjustable, wrapped view grouped by domain and public IP, with one
native Open/Copy action instead of repeated buttons.

Investigate is local by default. Homepage analysis uses one bounded response;
it does not execute JavaScript, fetch referenced assets, crawl pages, calculate
browser performance metrics, or assign a score. Cloud/CDN IP range attribution
is strictly off by default and never fetches in the background; enable it or
run manual Refresh/Import actions in **Advanced**. The Core research-link
catalog is generated locally, and no listed service receives a domain or IP
until the user opens its link. Advanced offers Core, All, Off, and individual
persistent provider choices. Its OTX, RPKI, and Certificate Transparency
enrichment checkboxes are explicit, session-only third-party opt-ins and are
never restored automatically. Harmless related-result, research-link,
custom-template, and endpoint preferences may be saved; an OTX API key is read
only from `WHODIS_OTX_API_KEY`.

Whodis Help is available from the Help menu or **F1** even if the private
engine cannot start. It is a modeless, searchable native window backed by the
same embedded topic catalog as `whodis help`. The menu also provides explicit
HTTPS links to the homepage, complete online documentation, and issue tracker.

Nuski renders the interface on the GPU using Vulkan on Linux, Metal on macOS,
and D3D12 on Windows. It automatically falls back to software rendering when
GPU rendering is unavailable.

## Build locally

Install Go 1.26 or newer, Git, CMake, Ninja, and a C++20 compiler. On minimal
Linux systems, install a TrueType font such as DejaVu Sans (`fonts-dejavu-core`
on Ubuntu). From the repository root, build with the pinned
[Nuski](https://github.com/cyberfracture/nuski) revision and run the tests.

```bash
cmake -S desktop -B build-gui -G Ninja \
  -DWHODIS_VERSION=dev \
  -DWHODIS_REQUIRE_PINNED_NUSKI=ON \
  -DBUILD_TESTING=ON
cmake --build build-gui --parallel
ctest --test-dir build-gui --output-on-failure
./build-gui/bin/whodis-gui --headless-audit
```

To use an existing checkout of the pinned revision, add
`-DNUSKI_SOURCE_DIR=../nuski` to the configure command. The headless audit
checks startup without opening a window. CI also runs the desktop tests
under AddressSanitizer and UndefinedBehaviorSanitizer with
`-DNUSKI_SANITIZERS=ON`.

The application and private engine are written to `build-gui/bin`. Run the app
from there so it finds the adjacent development engine:

```bash
./build-gui/bin/whodis-gui
```

Set `WHODIS_GUI_ENGINE` to an explicit helper path when testing a different
engine build.

## Local engine protocol

The GUI starts `whodis-gui-engine` as a child process. Requests and responses
are JSON-RPC 2.0 objects separated by newlines over standard input and output;
diagnostics go only to standard error. Protocol version 6 (with v5 fallback)
provides `hello`, `parse`, schema-v6 `run`, `cancel`, `export`, streaming item
notifications (`item`), snapshot/diff/check endpoints, and manual cloud-range
status/refresh/import actions, plus asynchronous progress notifications. All
operations use `run`; the old registration-only bridge was removed. The helper
is a private implementation detail rather than a second public command-line
interface.

New v6 helpers advertise `preview`, `result_expiry` and `active_changes` in `hello.capabilities`.
The last capability enables `snapshot.compatible` with a single result token.
It returns a description of the lookup and matching snapshot metadata in
newest-first order. The desktop calls `check.run` with the token and baseline
ID and reads its `changes` field. Comparisons include optional `display`
metadata for grouping rows and copying the redacted brief. Older helpers keep
the existing snapshot tools.
The optional `hello.limits` object supplies the batch size and worker bounds.
Older v6 helpers and v5 sessions use the existing defaults of 1,000 targets,
four workers and a 32-worker maximum. The preview is hidden when unsupported.

Results stay available to the helper for up to 30 minutes. It can remove older
results sooner when it reaches 20 entries or 64 MiB. The desktop uses
`expires_at_ms` and `evicted_tokens` in run responses to disable export and retry
when their data is gone. Already displayed rows remain visible. Run the lookup
again if you need a fresh export.

Full HTTP and HTTPS URLs are accepted by the desktop boundary and normalized to
their hostname. Operation results use public Whodis report schema v6, which
keeps partial registration, DNS, diagnosis, investigation, findings, and scoped
errors. The helper retains a small in-memory result cache so the GUI can export
(including privacy-redacted exports) without repeating network requests. Retry
requests replace failed reports inside their original batch so successful rows
and exports remain complete. Streaming batch notifications keep the table
responsive during large runs, and the export cache is bounded by age, count,
and total encoded size; use CLI NDJSON streaming with `--resume` for unbounded
jobs. Globalping, Cloud/CDN range downloads, and RPKI/CT/OTX enrichers remain
off until the user explicitly opts in.

## Release packages

One stable tag builds both applications:

- GoReleaser publishes the cross-platform `whodis` CLI archives and installers.
- Linux jobs publish versioned x86_64 (amd64) and aarch64 (arm64) AppImages,
  each with embedded external-update information and a matching `.zsync` file.
  See [packaging guidance](../.github/maintainers/PACKAGING.md) for catalog and
  release validation.
- Arch and Artix Linux packages are prebuilt for `x86_64` and `aarch64` and
  require no systemd. Verify the downloaded `.pkg.tar.zst` against the release
  `checksums.txt`, then install it with `sudo pacman -U` followed by the file
  path. The GUI runs from `/usr/bin/whodis-gui` and finds its private engine
  in `/usr/lib/whodis`.
- Windows jobs publish amd64 and arm64 per-user NSIS installers and portable ZIPs.
- macOS publishes one universal DMG for Intel and Apple silicon.

Desktop artifacts are currently unsigned. Whodis links Nuski statically and
has no Qt dependencies. Packages include
[third-party notices](packaging/THIRD_PARTY_NOTICES.md), `Unicode-3.0.txt`,
and `Go-Licenses`. The AUR package builds Nuski from the same pinned source.

The release workflow publishes CLI and GUI files on the same GitHub Release,
while the AUR keeps separate `whodis` and `whodis-gui` packages so servers do
not pull a desktop stack.
