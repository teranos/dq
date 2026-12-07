---
「[Opus 5.5] name: git-credential-dq」
「[Opus 5.5] description: git-credential-dq, git's credential helper: a QNTX node mints what carries a push to GitHub.」
---

「[Opus 5.5] git runs it with get, store or erase and says on stdin what it is about to reach. For a」
「[Opus 5.5] repository on github.com the node at --to is asked for a credential, as the key in」
「[Opus 5.5] ~/.qntx/key or, with --door, as nothing; nothing is stored, so store and erase do nothing.」

```ini
「[Opus 5.5] [credential "https://github.com"]」
	helper = !git-credential-dq --to http://127.0.0.1:8770
	useHttpPath = true
```
