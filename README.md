# payloadcraft

Context-aware payload generator CLI for security testing — produce request-ready payloads, fingerprint template engines, and forge test JWTs. Every module prints the evidence-check / negative-control to run its output against, so payloads don't get confused with findings.

Single file, stdlib only. Python 3.8+.

## Usage

```
python3 payloadcraft.py ssti --response '<body>' [--sent '{{7*7}}']   # fingerprint template engine + RCE hints
python3 payloadcraft.py cmdi --context unix-quote --url-encode        # command-injection payload set per context
python3 payloadcraft.py jwt --alg none --claims '{"role":"admin"}'    # forge alg-none / HS256 test token
python3 payloadcraft.py sqli --payload "1' AND ... = 'a'"             # WAF tamper variants
python3 payloadcraft.py xss --context attr                            # context-specific XSS payloads
```

## Modules

| Command | What it does | Done-criterion it prints |
|---|---|---|
| `ssti` | Matches probe output against 9 engines (Jinja2/Twig distinguished via `{{7*'7'}}` → 7777 vs 49) | Reproduce on fresh request; `{{8*7}}` must show 56 |
| `cmdi` | unix/windows/json/OOB injection payload variants | 3x latency baseline for blind, unique OOB subdomain per param |
| `jwt` | `alg:none`, RS256→HS256 confusion tokens (HMAC, verifiable) | 401 on tamper = server validates (REJECT) |
| `sqli` | space2comment/hash/plus, LIKE-eq, `<>`, mid-substr | Pick ONE tamper from observed filter behavior |
| `xss` | html-body/attr/script/href/css/textarea/clobber contexts | Payload presence ≠ execution — confirm sink fires |

## Verify the tool itself

```bash
python3 payloadcraft.py jwt --alg HS256 --secret k --claims '{"u":"x"}'
# decode + recompute HMAC yourself — hmac-valid: True expected
python3 payloadcraft.py ssti --response 'no result here' ; echo $?   # exit 1 (negative control)
```

## License

MIT — 0xzyd
