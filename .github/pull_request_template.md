## What and why



## Checklist

- [ ] Targets `dev` (only releases go to `main`)
- [ ] Commit messages are Conventional Commits
- [ ] `scripts/check.sh` passes (the pre-push hook runs it)
- [ ] README and docs updated if behaviour changed
- [ ] An incompatible wire change raises `PROTOCOL_VERSION`, and the server and client are ready for it
- [ ] Nothing new lets the server, or its logs, learn what is said or read anyone's lists or keys
