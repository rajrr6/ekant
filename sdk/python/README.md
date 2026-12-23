# ekant (Python)

Client for an [Ekant](https://github.com/rajrr6/ekant) server. No
dependencies beyond the standard library.

```python
from ekant import Ekant

ek = Ekant("http://127.0.0.1:7070", api_key="...")   # or EKANT_URL / EKANT_API_KEY

with ek.create(ttl_secs=300) as sb:
    r = sb.run("python3 -c 'print(6 * 7)'")
    print(r.stdout, r.exit_code)

    sb.write("/tmp/data.csv", "a,b\n1,2\n")
    print(sb.read_text("/tmp/data.csv"))

    # Network rules: only GET to one API, with its key added outside the sandbox.
    sb.set_network(
        allow=[{"host": "api.github.com", "methods": ["GET"], "paths": ["/repos/**"]}],
        secrets=[{"host": "api.github.com", "header": "Authorization", "value": "Bearer ..."}],
    )
    for call in sb.network_log():
        print(call["method"], call["host"], call["path"], call["allowed"])

    copies = sb.fork(count=3)        # try three approaches from here
```

Leaving the `with` block removes the sandbox. Errors from the server raise
`EkantError` with `status` and `message`.
