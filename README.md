# linkpulse-engine-win

Headless, de-shelled Windows streaming engine (`linkpulse-engine.exe`) for **LinkPulse**, minimally forked from [ClassicOldSong/Apollo](https://github.com/ClassicOldSong/Apollo) (`v0.4.6`, GPL-3.0-only) and [LizardByte/Sunshine](https://github.com/LizardByte/Sunshine).

## Atomic Patch Stack (on top of `ClassicOldSong/Apollo` `v0.4.6`)

1. **`01-disable-tray-and-webui`** — Removes `web-ui` / `npm` build targets, disables `SUNSHINE_TRAY`, deletes `launch_ui()`, `--shortcut` / `--shortcut-admin`, and default `Bubbles` `server_cmd`.
2. **`02-programdata-paths-and-ports`** — Resolves `platf::appdata()` via `LINKPULSE_ENGINE_DATA_DIR` (fallback: `%ProgramData%\LinkPulse\engine`), moves base port to **`48189`** (HTTPS `48184`, HTTP `48189`, Video UDP `48198`, Control UDP `48199`, Audio UDP `48200`, RTSP TCP/UDP `48210`), disables mDNS (`enable_discovery = false`) and UPnP (`upnp = false`) by default, and ships a minimal `Desktop`-only `apps.json`.
3. **`03-loopback-ephemeral-bearer-api`** — Removes all HTML/static Web UI routes and password/cookie auth from `src/confighttp.cpp`; binds strictly to **`127.0.0.1:0`** over pure loopback HTTP; requires `LINKPULSE_CORE_TOKEN` (`Authorization: Bearer <token>`, minimum 32 chars, refuses to start if unset); emits single-line stdout handshake:
   `LINKPULSE_CORE_READY {"scheme":"http","port":<u16>,"pid":<u32>,"http_port":48189,"https_port":48184,"spki_sha256":"spki-<64hex>"}`
4. **`04-status-probe-and-idle-trim`** — Implements rich `GET /api/status` (encoders, DXGI GPU adapter, SudoVDA readiness, active sessions, ports, `spki_sha256`), preserves Apollo `PERM`, `request_otp`, `/actions/clipboard`, and per-client SudoVDA UUID, and trims idle Windows working set (`SetProcessWorkingSetSizeEx(-1, -1)`) 30s after sessions return to zero.
5. **`05-branding-rc-and-ci`** — Updates `windows.rc` to LinkPulse metadata with GPL-3.0 & upstream notices, outputs `linkpulse-engine.exe`, and adds `.github/workflows/build-engine-win.yml` (`windows-latest` + MSYS2 `ucrt64` + Ninja) with runtime linkage checks, verbatim SudoVDA extraction, headless smoke test, and Release packaging (`linkpulse-engine-win-x64.zip`).

## Control API Endpoints (`http://127.0.0.1:<ephemeral_port>`)

All endpoints require `Authorization: Bearer <LINKPULSE_CORE_TOKEN>`:

- `GET  /api/status`
- `POST /api/pin`
- `POST /api/otp`
- `GET  /api/clients/list`
- `POST /api/clients/update`
- `POST /api/clients/unpair`
- `POST /api/clients/unpair-all`
- `POST /api/clients/disconnect`
- `GET  /api/apps`
- `POST /api/apps/close`
- `GET  /api/config`
- `POST /api/config`
- `GET  /api/logs`
- `POST /api/reset-display-device-persistence`
- `POST /api/quit`

## License

Licensed under **GPL-3.0-only**. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
