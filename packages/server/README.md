# Resolver

An application names what it needs, such as `ref://prod/chat/model`, and asks for it at run time. Change which model,
provider, key, endpoint or agent that name points to, and running applications get the new target without a redeploy.

`@appport/resolver` is the service and its command line. Applications use `@appport/resolver-client`.

## Try it

```bash
npm install @appport/resolver @appport/resolver-client
npx resolver init --tenant acme          # prints the first admin API key once
npx resolver serve --port 4300           # keeps state, keys and the vault in ./.resolver
```

In another terminal, with that key:

```bash
export RESOLVER_URL=http://127.0.0.1:4300 RESOLVER_API_KEY=<admin key>
npx resolver set ref://prod/chat/limits --kind value --value '{"maxTokens":4000}'
```

```js
import { ResolverClient } from '@appport/resolver-client';

const resolver = await ResolverClient.connect({ url: process.env.RESOLVER_URL, apiKey: process.env.RESOLVER_API_KEY });
console.log(await resolver.get('ref://prod/chat/limits')); // { maxTokens: 4000 }
await resolver.close(); // it keeps a connection open to hear about changes
```

## What it does

- References to values, secrets, models, endpoints and agents.
- Weighted splits that keep each user on the same target, and ordered failover.
- Every change is a revision with who made it and why. Roll back, or pin a client to a revision.
- Access is denied unless a grant allows it. Secrets are kept encrypted in a vault, and each reveal is recorded.

## Limits

- You run the service yourself; there is no hosted Resolver.
- Traffic weights are applied in the client. They steer traffic; they do not authorize it.
- The change history is not tamper-evident.

The full list, with what each statement is based on: https://www.boundry.company/products/resolver/
