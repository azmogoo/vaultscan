# vaultscan

Static secret scanner for source trees. Combines pattern rules, entropy scoring, and optional SARIF output for CI pipelines.

## install

```bash
go install github.com/azmogoo/vaultscan/cmd/vaultscan@latest
```

## usage

```bash
vaultscan -path ./src
vaultscan -path . -format json
vaultscan -path . -format sarif -min-severity medium
```

## ignore patterns

Create `.vaultscanignore` in the project root:

```
testdata/
*.min.js
docs/examples/
```

## rules

Built-in detectors cover AWS keys, GitHub tokens, private key blocks, JWTs, database URLs, and high-entropy literals. Severity can be filtered with `-min-severity`.

## license

MIT
