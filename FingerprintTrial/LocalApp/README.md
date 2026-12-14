# Clevo Fingerprint Local

A macOS Intel GUI that opens Calculator or TextEdit after a local
comparison against the existing ClevoFingerprintTrial profile. It is
not an authenticator or a lock and does not create, replace, or alter
any template. The original reader runtime is needed; no installation
or update of the runtime is performed. Secrets are entered in the app,
passed to the local worker, and not saved by this app.

Build: bash FingerprintTrial/LocalApp/build.sh /absolute/output/directory
The output directory must exist. The build will not overwrite an app.
It runs GUI protocol regressions then verifies a local ad-hoc signature.
Actual biometric behavior is not implied by the build test.
