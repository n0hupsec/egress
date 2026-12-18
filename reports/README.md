# Reports

Four captured runs against the two targets, 3.14 schema, default client identity.

| file | target | mode | budget | what it shows |
| ---- | ------ | ---- | ------ | ------------- |
| [lab-passive-min-budget.md](lab-passive-min-budget.md) | lab | passive | min | what the docker marketplace stack exposes to six passive requests |
| [lab-active-max-budget.md](lab-active-max-budget.md) | lab | active | max | the same stack under directed probing |
| [web-passive-min-budget.md](web-passive-min-budget.md) | web | passive | min | the public origin read passively |
| [web-active-max-budget.md](web-active-max-budget.md) | web | active | max | the public origin under directed probing |

The lab runs hit the docker marketplace stack on the loopback; the web runs hit n0hupsec.github.io.
