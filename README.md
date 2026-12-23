# fafnir-wallet

> HTTP wallet for the agents of the EUNOMIA data space.

It keeps the keys, DIDs and credentials of an agent (`heimdall`, `ds-agent`), and does for it the holder
side of **OpenID4VCI 1.0** and **OpenID4VP 1.0**. It is not a wallet for people: no UI, no login. The agents
reach it through `FafnirService`, of `ymir-wallet-client`.

## Running it

The image is ready to use, with SQLite. It only needs two volumes, one for the data and one for the keys:

```yaml
services:
  fafnir-setup: # creates the tables
    image: fafnir-wallet
    command: ["setup", "--env-file", "config/fafnir.yaml"]
    volumes: &volumes
      - fafnir-data:/app/data
      - fafnir-keys:/app/vault/store

  fafnir-wallet:
    image: fafnir-wallet
    depends_on: { fafnir-setup: { condition: service_completed_successfully } }
    volumes: *volumes
    healthcheck: { test: ["CMD", "wget", "-q", "--spider", "http://localhost:7001/readiness"], interval: 5s }
    extra_hosts: ["host.docker.internal:host-gateway"] # only for agents outside Docker

volumes:
  fafnir-data:
  fafnir-keys:
```

- **The two volumes go together:** the data name the keys. Back them up, and delete them, at the same time.
- **One wallet per agent**, each with its own volumes.
- **`setup`** can run again: it only applies what is missing. `--reset` empties the database.

**Configuration:** Postgres, HashiCorp Vault, host aliases, the port, logs and every other option are in
[config/README.md](config/README.md).

## Security

**The API has no authentication.** Whoever reaches port 7001 can sign as the agent: do not publish the port,
and leave the wallet in the private network of its agent. With the `file` vault the keys are in clear in the
volume; [HashiCorp Vault](config/README.md#hashicorp-vault) keeps them safe.

## API

Under `/api/v1`. The paths are the constants of `FafnirRoutes` (`ymir-wallet-client`), which the client uses too.

| Method and path | What it does |
|---|---|
| `GET /keys/all`, `GET /keys/{id}` | The keys, without their PEM |
| `POST /keys/new` | Registers a PKCS#8 key under an id. The same one again is fine; another one under that id, 409 |
| `DELETE /keys/{id}` | Deletes it and its PEM; 409 while a DID uses it |
| `GET /dids/all`, `GET /dids/{id}`, `GET /dids/default` | The DIDs; the first one created is the default |
| `POST /dids/new` | Creates a `did:jwk` or a `did:web` over registered keys |
| `POST /dids/default/{id}` | Makes it the default: the one that signs unless a credential names another |
| `POST` and `DELETE /dids/{id}/key/{key_id}` | Adds a key to a `did:web`, or takes it out |
| `POST /dids/{id}/key/default/{key_id}` | Its default key |
| `DELETE /dids/{id}` | Deletes it; if it was the default, another one takes its place |
| `GET /vcs/all`, `GET /vcs/{id}`, `DELETE /vcs/{id}` | The credentials |
| `POST /vcs/store` | Stores a JWT credential, if its issuer signed it |
| `POST /vci/resolve_offer` | Reads a credential offer |
| `POST /vci/accept_offer` | Gets its credentials (pre-authorized code) and stores them |
| `POST /vp/resolve_request` | Reads a presentation request, and who signed it |
| `POST /vp/preview` | The credentials that answer it, and which ones would go |
| `POST /vp/present` | Presents them, or those chosen |
| `POST /vp/refuse` | Tells the verifier that nothing will be presented |
| `POST /compliance/request` | Asks a Gaia-X compliance service for a credential, and stores it |

Also `/health`, `/liveness` and `/readiness`, at the root and under `/api/v1`.

**What it presents:** for each credential asked for, the newest one that answers, not expired nor revoked.

## Code

| Folder | What it holds |
|---|---|
| `setup` | The start, with `ymir-boot`, and how the wallet is put together |
| `http` | One router per module |
| `modules` | What the wallet does: `did`, `key`, `vc`, `oid4vci`, `oid4vp`, `compliance` |
| `services` | What the modules use: the repositories, the keys in the vault and the protocols |
| `selection` | Which credentials answer a request, and which DID presents them |

The stored models, the protocol messages and the HTTP client come from [ymir](https://github.com/EunomiaUPM/ymir).

## Tests

```bash
cargo test
```

They start the binary itself, each test with its own SQLite, against an issuer and a verifier of their own, in
[tests/e2e](tests/e2e). On Postgres, `E2E_POSTGRES=postgres://user:password@host:port`: each test makes its database
there, so not on one that you use.

## Limits

- Only JWT credentials (`jwt_vc_json`), and only the pre-authorized code grant, without `tx_code`.

## License

GPL-3.0-or-later.
