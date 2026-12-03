# Windows port of auto-ntu-login — instructions for Claude

You are building the Windows version of a working macOS tool that connects to the NTU student VPN
(GlobalProtect + Microsoft SAML + TOTP) fully automatically.

**Before writing any code, read [`../docs/windows-porting-guide.md`](../docs/windows-porting-guide.md) in full.**
It has the architecture, the exact Microsoft login selectors, the callback-capture trick, the command/exit-code
contract, the security requirements and the bugs already found on macOS. The working reference implementation
is [`../macos/ntu-vpn.sh`](../macos/ntu-vpn.sh) (the `browser_login` function has the Playwright logic) and
[`../macos/menubar/applet.js`](../macos/menubar/applet.js) (the menu bar UI).

Rules for this folder:
- Work only in `windows/` (and `docs/` for docs). Don't modify `macos/` — it's in daily use.
- Keep the command contract in section 8 of the guide identical (`status`/`on`/`off`/`log`/`setup`/`harden`,
  same outputs and exit codes, Credential Manager service `ntu-vpn` with accounts `email`/`password`/`totp`).
- Never put secrets in files, logs, command lines or child-process environments; never commit state folders.
- First task: answer the guide's open question 1 (which GlobalProtect client with a CLI works on Windows),
  and record the answer in `windows/README.md`.
- Run the guide's test checklist (section 10) before calling anything done.
