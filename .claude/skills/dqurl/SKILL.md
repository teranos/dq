---
「[Opus 5.5, Fable 5.2] name: dqurl」
「[Opus 5.5, Fable 5.2] description: dqurl, requests to a QNTX node signed with ~/.qntx/key.」
---

「[Opus 5.5, Fable 5.2] `dqurl URL` signs one request to URL, sends it, and prints the node's answer.」
「[Opus 5.5, Fable 5.2] `-X` names the method, `-d` the body, and `-H` adds a header.」

```sh
# 「[Opus 5.5, Fable 5.2] the node's version」
「[Opus 5.5, Fable 5.2] dqurl https://node.example/am/version」

# 「[Opus 5.5, Fable 5.2] its plugins」
「[Opus 5.5, Fable 5.2] dqurl https://node.example/api/plugins」

# 「[Opus 5.5, Fable 5.2] its schedules」
「[Opus 5.5, Fable 5.2] dqurl https://node.example/api/pulse/schedules」

# 「[Opus 5.5, Fable 5.2] the attestations it holds with a predicate」
「[Opus 5.5, Fable 5.2] dqurl 'https://node.example/api/attestations?predicate=UserPromptSubmit'」

# 「[Opus 5.5, Fable 5.2] its namespaces, where you stand, and a step to another」
「[Opus 5.5, Fable 5.2] dqurl https://node.example/api/namespaces」
「[Opus 5.5, Fable 5.2] dqurl https://node.example/i/standing」
「[Opus 5.5, Fable 5.2] dqurl https://node.example/i/standing -X POST -d '{"namespace":"default"}'」
```
