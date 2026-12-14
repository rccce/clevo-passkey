# Clevo authorization handoff lab
This is a test-only communication path. Automated fixtures synthesize verdicts.
The plug-in generates a fresh challenge, accepts only a P-256 signed reply
bound to that challenge and this run, and refuses malformed, expired or replayed
replies. The ephemeral signing key remains with the test fixture, not the
plug-in. A successful test only grants the unreferenced temporary lab right.
It never evaluates or changes login, lock-screen, Keychain or any other
production policy. The automated fixtures use no fingerprint, passphrase, or template.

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

## Interactive isolated engine test

On the already enrolled Intel Mac, run
`python3 -B AuthorizationLab/Handoff/desktop.py --check` to compile the lab
client and plug-in without changing system policy. The interactive mode
(without `--check`) needs two fresh touches and an explicit, local sudo
prompt after both controls complete. It registers only a disposable,
randomly named lab right, verifies denial and allowance through Authorization
Services on separate requests, then removes the exact right and bundle.
Do not rerun if cleanup reports CHECK NEEDED. Do not use it as an
authorization provider. A real Intel desktop run confirmed other-finger
DENY, enrolled-finger ALLOW, and the absence of both lab artifacts after
cleanup. This is not a biometric accuracy or login test.

## Fixed-build code identity experiment

`python3 -B AuthorizationLab/Handoff/check-code.py` checks two live,
disposable child processes via Code Signing Services. Both are ad-hoc
signed with the same identifier. A requirement pins the intended build's
CodeDirectory hash in addition to checking the identifier. The expected
build passes and the other build fails. It does not install anything,
talk to the reader, or modify authorization rules in its default mode.

This verifies a held child's code identity, not the identity of an arbitrary
IPC peer or the provenance of a fingerprint verdict. The fixture generates
its expected hash from a build it creates in a clean temporary directory;
a deployed verifier cannot take the expected hash from the peer or inspect
whichever executable happens to be installed. Each new build changes the
pin. Pinning a launcher that reads a user-writable script does not protect
the matcher. Keep this experiment separate from the plug-in. Before even
considering protected operations, separately validate the OS-provided peer
identity over supported IPC, the user/session binding, the matcher and
its dependencies, and the handling of cancelled or stale requests.

The private-pipe test now sends a new 256-bit challenge only after accepting
the held child's code identity. The expected build's fresh match reaches the
lab callback; another build with the same signing identifier and readiness
message never receives the request. An explicit no-match, the previous
request's reply, modified challenge, malformed or duplicate frame, worker
error and timeout all yield denial. The hosted-only engine mode repeats
these cases through a disposable system test right and checks cleanup.
Local default mode uses the standalone callback, not the authorization
database. There is no independently launched service, real matcher,
fingerprint capture, template access or login integration in this test.
