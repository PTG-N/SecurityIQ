# SecurityIQ Ontology

`vertical/securityiq.ttl` — the base spine: core entities and the standard
relationship predicates shared across all five dimensions.

`shapes/securityiq-shapes.ttl` — SHACL constraints that the build enforces.

## Why the constraints matter

Three rules are encoded here rather than left to convention, because each one
protects a property the platform's credibility rests on:

- **Evidence must carry a time and a source.** Evidence that cannot be weighed
  produces scores that cannot be explained.
- **An AI agent must declare a purpose.** Without one, there is nothing to
  verify observed behaviour against, and D3 collapses into process monitoring.
- **A violation must link to evidence.** A finding without evidence is an
  opinion, and opinions do not survive an audit.

## Validate

```bash
pip install pyshacl rdflib
pyshacl -s ontology/shapes/securityiq-shapes.ttl -df turtle ontology/vertical/securityiq.ttl
```
