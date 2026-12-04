---
name: dqurl
description: dqurl, requests to a QNTX node signed with ~/.qntx/key.
---

`dqurl URL` signs one request to URL, sends it, and prints the node's answer.
`-X` names the method, `-d` the body, and `-H` adds a header.

```sh
# the node's version
dqurl https://node.example/am/version

# its plugins
dqurl https://node.example/api/plugins

# its schedules
dqurl https://node.example/api/pulse/schedules

# the attestations it holds with a predicate
dqurl 'https://node.example/api/attestations?predicate=UserPromptSubmit'

# its namespaces, where you stand, and a step to another
dqurl https://node.example/api/namespaces
dqurl https://node.example/i/standing
dqurl https://node.example/i/standing -X POST -d '{"namespace":"default"}'
```
