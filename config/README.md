# Configuring the wallet

[fafnir.yaml](fafnir.yaml) is the config of the image: SQLite, the keys in files and port 7001. It works as it
is; this is how to change it, or grow it to another database or another vault.

## Where each value comes from

Three layers, each over the one before:

1. The defaults, in [src/config.rs](../src/config.rs).
2. The YAML given with `--env-file`. What it leaves out keeps its default.
3. The variables `EUNOMIA_FAFNIR__…`, with `__` between levels: `EUNOMIA_FAFNIR__DB__PATH` is `db.path`.

Both commands, `setup` and `start`, have to get the same config. They log the result when they begin, so that is
the place to check what was applied.

**With variables**, for a few values. One that names an option that does not exist stops the wallet, so a typo
is seen:

```yaml
environment:
  EUNOMIA_FAFNIR__ADDRESS__HTTP__PORT: "8000"
```

**With another YAML**, for many. It replaces the one in the image: what it leaves out takes the default of the
table below, not the value of the image. An option that does not exist is ignored here, without a warning.

```yaml
volumes:
  - ./my-fafnir.yaml:/app/config/fafnir.yaml:ro
```

## Every option

| Option | Default | In the image | What it is |
|---|---|---|---|
| `address.http.port` | `7001` | `7001` | Port of the API, a number: in a YAML, without quotes |
| `address.version` | `v1` | `v1` | The API is under `/api/<version>`; the agents have to use the same |
| `connection.is_prod` | `false` | | With `true`, the wallet serves HTTPS itself unless `has_proxy`; see [Production](#production) |
| `connection.has_proxy` | `false` | | Another server puts the HTTPS in front |
| `db.engine` | `postgres` | `sqlite` | `sqlite` or `postgres` |
| `db.path` | | `/app/data/fafnir.db` | SQLite: the file, created if it is missing. Not `:memory:`: `start` would not see what `setup` made |
| `db.host`, `db.port`, `db.name` | `localhost`, `5432`, `postgres` | | Postgres: the server and the database |
| `vault.backend` | `file` | `file` | `file` or `hashicorp` |
| `vault.dir` | `/app/vault/store` | `/app/vault/store` | `file`: the folder of the secrets |
| `vault.mount` | | | `hashicorp`: the KV v2 mount; `setup` creates it if it is missing |
| `vault.seed_dir` | `/app/vault` | `/app/vault` | Where `setup` reads the secrets to put in the vault: `secrets/db.json`, only for Postgres |
| `host_aliases` | none | `127.0.0.1` and `localhost` to `host.docker.internal` | Hosts the wallet calls by another name |

`address.http` also takes what every agent has, but the wallet does not need it: `internal_port`, the port to listen
on when it is not `port`, and `protocol` and `host`, which it does not use: it listens on every interface of its
container.

## Postgres

```yaml
environment:
  EUNOMIA_FAFNIR__DB__ENGINE: postgres
  EUNOMIA_FAFNIR__DB__HOST: fafnir-db
  EUNOMIA_FAFNIR__DB__NAME: fafnir
volumes:
  - ./db.json:/app/vault/secrets/db.json:ro # {"user": "fafnir", "password": "change-me"}
```

`setup` copies the credentials into the vault, and `start` reads them from there. If they change, run
`setup --overwrite-secrets`. The whole compose:

```yaml
services:
  fafnir-db:
    image: postgres:18
    environment: { POSTGRES_USER: fafnir, POSTGRES_PASSWORD: change-me, POSTGRES_DB: fafnir }
    volumes: ["fafnir-db:/var/lib/postgresql"]
    healthcheck: { test: ["CMD-SHELL", "pg_isready -U fafnir"], interval: 5s, retries: 10 }

  fafnir-setup:
    image: fafnir-wallet
    command: ["setup", "--env-file", "config/fafnir.yaml"]
    depends_on: { fafnir-db: { condition: service_healthy } }
    environment: &environment
      EUNOMIA_FAFNIR__DB__ENGINE: postgres
      EUNOMIA_FAFNIR__DB__HOST: fafnir-db
      EUNOMIA_FAFNIR__DB__NAME: fafnir
    volumes: &volumes
      - ./db.json:/app/vault/secrets/db.json:ro
      - fafnir-keys:/app/vault/store

  fafnir-wallet:
    image: fafnir-wallet
    depends_on: { fafnir-setup: { condition: service_completed_successfully } }
    environment: *environment
    volumes: *volumes

volumes:
  fafnir-db:
  fafnir-keys:
```

Changing the engine does not move the data: the new database starts empty.

## HashiCorp Vault

With `file` the private keys are in clear in their volume. To keep them in a HashiCorp Vault:

```yaml
environment:
  EUNOMIA_FAFNIR__VAULT__BACKEND: hashicorp
  EUNOMIA_FAFNIR__VAULT__MOUNT: fafnir
  VAULT_ADDR: http://vault:8200
  VAULT_TOKEN: ...
```

The connection uses HashiCorp's own variables (`VAULT_CACERT` for its TLS). The token needs to list and create
mounts for `setup`, and to read, write and delete in the mount. Several wallets in one Vault need a mount each:
the paths inside are the same.

## Host aliases

When the wallet has to call a host that has another name from its container. The variable replaces the whole list:

```yaml
environment:
  EUNOMIA_FAFNIR__HOST_ALIASES: '{"127.0.0.1": "host.docker.internal", "agent.test": "agent"}'
```

`'{}'` leaves none. Only the host changes: the protocol, the port and the path stay. On Linux,
`host.docker.internal` also needs `extra_hosts: ["host.docker.internal:host-gateway"]`.

## Production

```yaml
environment:
  EUNOMIA_FAFNIR__CONNECTION__IS_PROD: "true"
  EUNOMIA_FAFNIR__CONNECTION__HAS_PROXY: "true"
```

The two go together: with `is_prod` alone the wallet looks in its vault for a certificate that `setup` does not
put there, and it does not start. They do not add authentication: the port stays in the private network anyway.

## Logs and telemetry

They are plain variables, without the prefix:

| Variable | What it does |
|---|---|
| `RUST_LOG` | Level, `info` by default: `debug`, `info,fafnir_wallet=debug` |
| `LOG_FORMAT=json` | Logs in JSON |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Sends traces, metrics and logs to an OpenTelemetry collector, over gRPC |
| `OTEL_SERVICE_NAME` | The name it uses there, `fafnir-wallet` by default |

## Adding a new section

In [src/config.rs](../src/config.rs): a struct with `#[serde(default)]` and its `Default`, a field in
`CoreWalletConfig`, and its value in `CoreWalletConfig::default()`. The YAML and the variables read it without
anything else. If the section is one that ymir already has, implement its trait (`impl XConfigTrait for
CoreWalletConfig`) instead of writing another struct. Then add it to the table above.
