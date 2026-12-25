# Installation

Two ways: [everything in containers](#containers), or [the gateway on your machine](#on-your-machine) with only the database in a container.

You need Docker. For the second way also Python 3.11 or 3.12 and Node.js 22.12 or newer. The gateway uses about 100 MB of memory, the database is limited to 256 MB.

## Containers

Create the secrets once. The script writes `.env` and never overwrites an existing one:

```powershell
python scripts/setup_env.py
```

Build and start:

```powershell
docker compose --profile app up -d --build --wait
```

Create the first administrator. You are asked for a password of at least 12 characters:

```powershell
docker compose --profile app run --rm gateway python -m sentinel.cli create-user admin
```

Open http://127.0.0.1:8100 and sign in. To connect an application, go to Settings, add the application and create an API key.

## On your machine

The commands are for Windows PowerShell. On Linux and macOS use `.venv/bin/python` instead of `.venv\Scripts\python`.

```powershell
python -m venv .venv
```

```powershell
.venv\Scripts\python -m pip install --require-hashes -r backend/requirements.lock
```

```powershell
.venv\Scripts\python -m pip install --no-deps -e backend -e sdk/python
```

Create the secrets, start the database and create the tables:

```powershell
.venv\Scripts\python scripts/setup_env.py
```

```powershell
docker compose up -d --wait
```

```powershell
.venv\Scripts\python -m sentinel.cli migrate
```

```powershell
.venv\Scripts\python -m sentinel.cli create-user admin
```

Build the dashboard:

```powershell
npm --prefix frontend ci
```

```powershell
npm --prefix frontend run build
```

Start the gateway and open http://127.0.0.1:8100:

```powershell
.venv\Scripts\python -m uvicorn sentinel.main:app --port 8100 --no-server-header
```

For something to look at, follow the [demo walkthrough](DEMO.md).

## Production

1. **Use HTTPS.** Put a reverse proxy such as nginx, Caddy or Traefik in front, and publish only the proxy. The gateway itself listens on 127.0.0.1 only.
2. **Set these values in `.env`:**

   ```ini
   SENTINEL_ENV=production
   SENTINEL_COOKIE_SECURE=true
   SENTINEL_ALLOWED_HOSTS=["firewall.example.com"]
   SENTINEL_TRUSTED_PROXY=172.18.0.1
   ```

   `SENTINEL_ALLOWED_HOSTS` is the name people and applications use. Requests with another name are refused.
   `SENTINEL_TRUSTED_PROXY` is the address the proxy has as seen from the gateway. Without it all visitors look like one, and a few wrong passwords slow down sign-in for everybody. Don't enter `*` if anyone else can reach the port. If you run the gateway without the container, set the variable `FORWARDED_ALLOW_IPS` instead.
3. **Keep one gateway process.** Rate limits are counted in its memory.
4. **Limit who can reach it.** Applications need `/api/v1/`, the dashboard is for your team only. A VPN or a list of addresses in the proxy is a good second lock.
5. **Back up** the database and `.env`. Without `SENTINEL_SECRET_KEY` all API keys, sessions and protected texts become useless, and the audit trail can no longer be checked.
6. **Look at the policies** and settings. The defaults are a careful start, not a fit for every application. The [policy guide](POLICY_GUIDE.md) helps.

In production mode the gateway refuses to start with insecure cookies or with an administrative database account, and it hides `/api/docs`.

## All settings

These come from `.env` or environment variables. Everything else, such as thresholds and retention, is set in the dashboard under Settings.

| Variable | Default | |
|---|---|---|
| `SENTINEL_SECRET_KEY` | required | At least 32 random characters |
| `SENTINEL_DATABASE_URL` | required | Limited account of the gateway |
| `SENTINEL_OWNER_DATABASE_URL` | required for `migrate` | Owner account. The running gateway doesn't need it |
| `SENTINEL_ENV` | `development` | or `production` |
| `SENTINEL_COOKIE_SECURE` | `true` | `false` only for local use without HTTPS |
| `SENTINEL_ALLOWED_HOSTS` | `["localhost","127.0.0.1"]` | JSON list |
| `SENTINEL_RATE_LIMIT_PER_MINUTE` | 600 | Requests per API key |
| `SENTINEL_LOGIN_ATTEMPTS` | 8 | Wrong passwords per 15 minutes |
| `SENTINEL_SESSION_HOURS`, `SENTINEL_SESSION_IDLE_MINUTES` | 8, 60 | Length of a session |
| `SENTINEL_ELEVATION_MINUTES` | 15 | How long a confirmed password counts for sensitive changes |
| `SENTINEL_MAX_BODY_BYTES`, `SENTINEL_MAX_UPLOAD_BYTES`, `SENTINEL_MAX_INSPECT_CHARS` | 1,000,000, 5,000,000, 200,000 | Size limits |
| `SENTINEL_DB_POOL_SIZE` | 8 | Database connections |
| `SENTINEL_CLASSIFIER` | `none` | `ollama` switches on the optional local model |
| `SENTINEL_OLLAMA_URL`, `SENTINEL_OLLAMA_MODEL` | `http://127.0.0.1:11434`, `qwen3:4b-instruct` | |
| `SENTINEL_OLLAMA_ALLOW_REMOTE` | `false` | Has to be `true` if the model runs on another machine. Content is then sent there |

Passwords inside a database address have to be URL-encoded, for example `%40` for `@`. The generated ones need no encoding.

## Optional local model

The rules work without any model. A local model finds more reworded attacks, but every request has to wait for it, and it still misses many. [TEST_REPORT.md](../TEST_REPORT.md) has the numbers. They were measured with `qwen3:4b-instruct`. Another model needs a measurement of its own, see [Testing guide](TESTING.md#measure-on-your-own-texts).

1. Install [Ollama](https://ollama.com) and load the model with `ollama pull qwen3:4b-instruct` (about 2.5 GB). It runs well with 4 GB of graphics memory.
2. Set `SENTINEL_CLASSIFIER=ollama` in `.env` and restart the gateway.
3. Switch it on in the dashboard under Settings.

The model reads messages, texts sent to `/inspect`, and passages when they are retrieved. Documents are checked with the rules when they are added. Ollama unloads a model after five idle minutes, and the next request waits until it is loaded again. Set `OLLAMA_KEEP_ALIVE` for Ollama to keep it longer.

If the gateway runs in a container, also set `SENTINEL_OLLAMA_URL=http://host.docker.internal:11434` and `SENTINEL_OLLAMA_ALLOW_REMOTE=true`.

## Updates

Make a backup, get the new version, and repeat the steps for packages, `migrate` and the dashboard. With containers, `docker compose --profile app up -d --build --wait` does all of it. New built-in policies are added. Policies you have changed stay as they are.

Backup of the database:

```powershell
docker compose exec -T db pg_dump -U sentinel_owner -Fc -f /tmp/sentinel.dump sentinel; docker compose cp db:/tmp/sentinel.dump sentinel.dump
```

## Problems

| Message | Reason |
|---|---|
| `Run "python scripts/setup_env.py" first` | `.env` is missing |
| `password authentication failed` | `.env` was created anew while the old database volume still exists. Restore the old `.env` |
| `Invalid host header` | The name in the address bar isn't in `SENTINEL_ALLOWED_HOSTS` |
| You are signed out at once | `SENTINEL_COOKIE_SECURE=true`, but the page isn't served over HTTPS |
| Port is in use | Set `SENTINEL_PORT` or `SENTINEL_DB_PORT` in `.env`. For the database also change the port in both addresses |

## Removing it

```powershell
docker compose --profile app down
```

This keeps the data. To delete the database as well, add `--volumes`. That can't be undone.
