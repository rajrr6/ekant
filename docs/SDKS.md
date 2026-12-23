# Clients

Both clients have no dependencies and read `EKANT_URL` and `EKANT_API_KEY`
when they are not given. They work the same against one server or a
coordinator.

## Python

`sdk/python`, Python 3.9 or later, standard library only.

```python
from ekant import Ekant

ek = Ekant()
with ek.create(ttl_secs=300) as sb:
    print(sb.run("python3 -V").stdout)
    sb.write("/tmp/x.txt", "hello")
    copies = sb.fork(count=3)
```

## TypeScript

`sdk/typescript`, Node.js 18 or later, Deno, Bun or a browser (global
`fetch`).

```ts
import { Ekant } from "ekant";

const ek = new Ekant();
const sb = await ek.create({ ttl_secs: 300 });
try {
  console.log((await sb.run("node -v")).stdout);
  await sb.write("/tmp/x.txt", "hello");
} finally {
  await sb.delete();
}
```

Both are tested in CI against a live server. They are not on PyPI or npm
yet; install from the repository until a release.
