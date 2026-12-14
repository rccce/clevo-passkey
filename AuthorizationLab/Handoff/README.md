# Clevo authorization handoff lab
This is a test-only communication path. The broker synthesizes all verdicts.
The plug-in generates a fresh challenge, accepts only a P-256 signed reply
bound to that challenge and this run, and refuses malformed, expired or replayed
replies. The ephemeral signing key remains with the test fixture, not the
plug-in. A successful test only grants the unreferenced temporary lab right.
It never evaluates or changes login, lock-screen, Keychain or any other
production policy. No real fingerprint, passphrase, or template is used.

Run the standalone test on Intel macOS with plain Command Line Tools:
`python3 -B AuthorizationLab/Handoff/test.py`. This does not install anything.
The separate `--engine` mode is restricted to a disposable GitHub-hosted
runner and verifies that the plug-in and custom rule were removed.
The default production-unready AuthorizationLab bundle remains deny-only.

This fixture does not establish that a real matcher, enrolled template,
broker executable, or logged-in session is trustworthy. Do not extend it to
an OS login decision or use it for a production authorization.

## Optional interactive real-reader lab

On an Intel Mac that already has Clevo Fingerprint Trial 0.2 set up and enrolled,
run `python3 -B AuthorizationLab/Handoff/live.py --check` for a read-only
preflight, or run the same command without `--check` from the local Terminal
for one live verification. Enter only the template passphrase. The command
reads one normal GUI worker verdict, binds it to the ephemeral test request,
and calls a standalone native plug-in with a simulated authorization callback.
It does not install a plug-in, request a real right, write to the authorization
database, read any login password, or write or retest enrollment.
