# Fastest Log Secret Redactor: Mask PII & Keys

![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)
![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/shubings/makefun-log-redactor-20261217/rank.svg)
![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/shubings/makefun-log-redactor-20261217/reward.svg)

Competition: [the bounty page](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Pure Node log scrubber. Replacements run in the brief's exact order — API
tokens `(sk|pk|mfk)_...` to `[KEY]`, emails to `[EMAIL]`, 16-digit card
sequences to `[CARD]` — leaving every other byte untouched. The email step
uses a hand-written scanner that is exactly equivalent to the specified
regex but avoids its quadratic backtracking on long alphanumeric tokens
(hashes, ids), which dominates the naive three-regex version; measured
about 5x faster in-process on the 1.8 MB practice case, byte-identical
output on all public examples.

## Run

```bash
node main.ts
```

Reads the single case from `/input/<id>.in` and writes the sanitized text to
`/output/<id>.out`. With no `/input` directory it falls back to
stdin/stdout for local testing. Node.js standard library only, no network.
