# lab/

Intentionally-vulnerable practice targets for testing Corvex-RedOps. **Isolated machines only.**

```bash
cd lab && docker compose up -d
```

| Target | From this computer | From a console running in Docker |
|---|---|---|
| Practice web shop | http://localhost:3000 | http://juice-shop:3000 |
| Practice web app (sign in as admin / password; on first run choose "Create/Reset Database") | http://localhost:8081 | http://dvwa |

The targets listen on 127.0.0.1 only, so nothing else on your network can reach them. A console
installed with Docker (the installer's default) runs in its own container and can't reach this
computer's 127.0.0.1, so connect it to the lab's network once:

```bash
docker network connect corvex-redops-lab corvex-redops-console
```

Then scan the "From a console running in Docker" addresses. A console started with `corvex serve`
uses the localhost addresses.

Stop the lab with `docker compose down` (in this folder).

**Upgrading from an older lab:** its containers were named `ptiq-juice-shop` and `ptiq-dvwa`, published
on every network interface, and the practice web app used port 8080. Remove them first, then start the lab again:
`docker rm -f ptiq-juice-shop ptiq-dvwa`.
