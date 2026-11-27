# Development and installation

## Source changes

- Edit renderer code in `src/renderer/`, then run `npm run build:renderer`.
  `lib/meter-renderer.js` is the generated bundle; include it with renderer changes.
- Runtime Node.js modules live in `lib/`, bundled static resources in `resources/`, build/release scripts in `scripts/`, and automated tests in `tests/`.
- Run `npm test` after source changes. Tests use temporary directories for settings and usage data.
- Keep local transcripts, installation manifests, backups and capture output outside the repository.
- The runtime uses Node.js built-ins and the bundled ASAR engine. No `npm install` is needed.

## Installation

Use Node.js 22.4 or later. Python is optional for attachment analysis.
Run installation commands only when installation or updating the local client is requested.

```sh
node cli.js check
node cli.js install
node cli.js status
```

To enable Simplified Chinese client localization during or after installation:

```sh
node cli.js install --enable-chinese
# or toggle independently:
node cli.js chinese:enable
node cli.js chinese:disable
```

Pass `--path "<path-to-app.asar-or-.app>"` for a custom installation.
On macOS, `install`, `restore`, `unlock`, and `enhance` automatically synchronize
`Contents/Info.plist` (`ElectronAsarIntegrity`) and re-sign the outer `.app` bundle
while preserving outer entitlements and inner framework signatures (pass `--strict-mac-signature`
if you want to block disk edits on signed bundles and use `node cli.js watch` instead).
The installer records backup paths and checksums in the local state directory.
Check `asarPatched` and `liveWindow.active` in the status output separately:
a disk patch does not by itself confirm that the running window loaded it.

Keep Antigravity running when using CDP hot injection. Do not terminate the host
(`Antigravity.exe` or `Antigravity.app/Contents/MacOS/Antigravity`) from an agent
session inside Antigravity. If the archive is locked, report the write failure and
let the user close the client before retrying.

Other commands:

- `node cli.js live`: inject into the running window without patching the archive.
- `node cli.js watch` / `node cli.js stop-watch`: background diskless CDP daemon.
- `node cli.js restore`: restore the recorded backup (including macOS `Info.plist` & bundle signature).
- `node cli.js install-cli` / `status-cli` / `restore-cli`: wrap or restore `agy` CLI (supports Windows `.cmd` and macOS/Linux Mach-O/ELF/POSIX wrappers).

## UI translation

Translate visible text in `src/renderer/template.html` and the renderer JavaScript
modules. Keep DOM IDs, selectors, event handlers and data structures intact.
Build the renderer and run tests before installing the translated version.

## Agent interaction guidelines

- **Do not modify code unprompted**: The user edits code exclusively in their IDE. Do not edit files, refactor, or run build/install commands unless explicitly requested.
- **Context-aware fast answers**: When a question involves project features or code logic, quickly read the relevant source code in the context to verify facts, then answer concisely in plain, direct language (白话). Avoid unnecessary deep searches or lengthy test runs.
- **Pure conversational questions**: If a question does not involve code or project internals, answer immediately without inspecting files or running shell commands.