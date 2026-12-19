---
name: dqurl
description: dqurl, requests to a QNTX node signed as the one who asks, the session's own key or ~/.qntx/key.
---

`dqurl NODE /PATH` signs one request to the node called NODE, sends it, and prints the node's answer.
`dqurl URL` does the same for a node at an address.
`-X` names the method, `-d` the body, and `-H` adds a header.

```sh
# the node's version
dqurl NODE /am/version

# its plugins
dqurl NODE /api/plugins

# its schedules
dqurl NODE /api/pulse/schedules

# the attestations it holds with a predicate
dqurl NODE '/api/attestations?predicate=UserPromptSubmit'

# its namespaces, where you stand, and a step to another
dqurl NODE /api/namespaces
dqurl NODE /i/standing
dqurl NODE /i/standing -X POST -d '{"namespace":"default"}'

# the nodes it knows
dqurl NODE /api/a2a/Peers
```
