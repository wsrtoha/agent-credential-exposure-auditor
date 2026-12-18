# Security

This is an offline reference lab on synthetic data. It has no network access, no accounts and no credentials of any kind, and every record it reads is a symbolic label.

Please report a problem through a private GitHub security advisory on this repository. Useful reports name the commit, the two input files and the observed output and exit code.

The command reads the two paths it is given and nothing else. It walks each path one component at a time from the starting directory and refuses a symbolic link at any component. It examines the last component without opening it and refuses anything that is not a regular file. It then checks the opened descriptor again and reads within a fixed bound. A named pipe, a device or a directory is refused without being read. Run as documented, with `python3 -B`, the command never writes a file. It never reads the clock, never opens a socket and never starts another program. Isolating the process itself, in a sandbox or a container, is the operator's job. The auditor does not provide it. What it does not defend against is in [docs/known-limitations.md](docs/known-limitations.md) and [docs/threat-model.md](docs/threat-model.md).

CI runs two checks over the repository's own files. One is a privacy scan, `tests/privacy_scan.py`. The other is a credential-pattern gate, `tests/credential_gate.py`, which runs detect-secrets with its default filters and again with all default filters disabled, each against a reviewed baseline. The privacy scan accepts only the exact reviewed lines in `tests/privacy_reviewed.json`, which here are the two canonical addresses inside the unmodified license text. Both report what they detect and nothing more.
