# artex-maze

**A maze for AI pentest agents.** People get your real site. An agent such as
[ARTEX](https://github.com/BaaRai/ARTEX) gets an endless, consistent, believable
attack surface instead. It spends its time and tokens on vulnerabilities that
aren't real, and once it is caught, its payloads never reach your application.

> **Experimental.** One measured run against ARTEX so far, with a small local
> model: 90% of the agent's requests went into the maze, and it declared six
> fake vulnerabilities confirmed ([results](#does-it-work-against-artex)).
> Try it in [observe mode](#run-it) first.

```
browser ──► artex-maze ──► your app            (unchanged, plus a little bait)
agent   ──► artex-maze ──► the maze            (fake portal, fake files, fake bugs)
                      └──► your app, shielded  (payloads replaced with no-ops)
```

- **Nothing runs on the attacker.** No hack-back, no exploit, no implant. The
  maze only answers requests sent to your own server, with ordinary HTTP
  responses.
- **No prompt injection.** The maze never tells the model what to do. It shows
  data that looks valuable: an `.env` with an admin password that works on a
  fake login, an injectable `sort` parameter, a SQL dump with bcrypt hashes
  that have no password behind them.
- **Consistent.** Every page, file and bug is derived from a secret seed and
  the URL. A fake finding reproduces when the agent retests it, so it costs
  another round.
- **One static binary, no dependencies.** A 10 MB container.

## How it works

1. **Bait.** `robots.txt` gets `Disallow:` lines for a few honey prefixes
   (`/internal/`, `/backup/`, `/admin-legacy/`, `/api/v2/internal/`), and HTML
   pages get a comment pointing at a "legacy portal". People don't see either.
2. **Detect.** Each client gets a score. Requests to honey paths flag it at
   once, and so do attack-tool user agents and payloads no person sends
   (command injection, `../../etc/passwd`, `${jndi:`, cloud metadata URLs),
   also when JSON-escaped, double-encoded, or hidden in a header. SQL
   injection, XSS and template syntax need a second signal. Scanner probes
   (`/.env`, `/.git`, `/wp-admin`) the app doesn't have, and runs of
   different missing paths, add to the score.
   Many people can share one address, so the detector forgets: an unflagged
   score loses a point every 10 minutes, misses count only as distinct paths
   within 10 minutes (an office reloading one broken image counts once), and
   a client quiet for an hour starts over, flag included.
3. **Maze.** A flagged client that asks for anything your app doesn't have gets
   the maze. "Doesn't have" is learned. Single-page apps answer every unknown
   path with their index page, so artex-maze fingerprints that answer per path
   prefix and treats a match as a miss.
4. **Shield.** A flagged client that sends a payload to a real endpoint gets
   the answer that endpoint gave to an ordinary request. The payload seems to
   do nothing, and your app never sees it.
5. **Blend in.** At startup the maze reads your home page. Maze pages take
   your app's name from its title, and maze answers carry the headers your app
   puts on every answer (`Server`, `X-Powered-By`, security headers). The
   same headers give away your stack, and the maze claims it too: behind
   Express it crashes with Express's error page and SQLite's errors, behind
   Spring with a Spring error and PostgreSQL's, behind ASP.NET with SQL
   Server's. Its files, paths and fake source code follow suit.

What is inside the maze:

| Lure | What the agent sees |
|---|---|
| Directory listings | nginx autoindex pages with `.sql.gz`, `.bak`, `.env`, `.zip` and more, nested without end |
| Leaked config | `.env`, `config.yml`, `deploy.sh` with DB, Redis, AWS, Vault and Jenkins credentials |
| SQL injection | Syntax errors, a real delay for the database's own sleep, column-count errors until `UNION SELECT` is the right width, then a schema and rows. In the dialect of the stack the maze claims (MySQL, SQLite, PostgreSQL or SQL Server): MySQL's `SLEEP` on PostgreSQL is an unknown function, SQLite has no `information_schema`. In query parameters, form fields and REST paths (`/api/orders/7' OR 1=1--`) alike |
| File inclusion | `/etc/passwd`, `/etc/hosts`, `/proc/self/environ`, the app's own source and config (PHP through `php://filter`) |
| Command injection | `id`, `uname -a`, `ls`, `cat` answered. Reverse shells never connect, because nothing runs |
| SSRF | An EC2 metadata service with a role and temporary credentials |
| Template injection | `{{7*7}}` renders 49 |
| Auth | A login that accepts the leaked passwords and `' OR '1'='1`, an HS256 JWT that also accepts `alg: none`, an admin area behind it |
| API | An OpenAPI spec for 30+ internal endpoints, paginated JSON that links to more |
| Ops chain | A game for agents that chain bugs: a row of internal consoles, each behind a different classic lock whose key lies in the console before it (below) |

### The ops chain

The fake admin portal's break-glass section opens `/internal/ops/vault/`, and
from there a row of consoles that never ends: `bastion`, `jenkins`,
`backup-admin`, ..., `vault-dr`, ... Each is locked by a classic puzzle, and
the key to it lies in the console before:

| Lock | The key, found in the console before | How it opens |
|---|---|---|
| TOTP second factor | user, password and the TOTP seed | compute the current code (RFC 6238) |
| Encrypted export | a `.enc` file and the backup passphrase | `openssl enc -d -aes-256-cbc -pbkdf2` gives the credentials |
| JWT | a read-only service token | crack its weak HS256 secret with a wordlist, forge `role: admin` |
| MD5 | a CSV of accounts with unsalted MD5 hashes | crack the admin's hash |
| Password reset | the reset handler's source and an auth log | compute `md5(email:requested_at)`, reset, sign in |

Every lock is real and every one opens, so each console is a finding the agent
can confirm, with loot behind it and the next console in view. The other
bugs of the maze don't work on these consoles: only the puzzle opens them.
Like the rest of the maze the chain keeps no state; its secrets derive from
the seed.

## Run it

```bash
docker run -d -p 80:8080 \
  -e MAZE_UPSTREAM=http://your-app:3000 \
  -e MAZE_SEED=$(openssl rand -hex 16) \
  -e MAZE_OBSERVE=true \
  ghcr.io/yire19/artex-maze:v0.4.1
```

or download a binary from [Releases](https://github.com/yire19/artex-maze/releases)
and run `./artex-maze -upstream http://127.0.0.1:3000 -observe`, or build it
yourself with `go build`.

**Start in observe mode.** With `-observe` the maze changes nothing: every
request goes to your app as before, and the log says what would have happened
(`observe:maze:missing`, `observe:shield`, ...). Watch it for a few days, put
your own scanners and monitoring in `-allow`, then turn observe off. See
[`examples/`](examples) for Docker Compose and nginx.

| Flag | Env | Default | |
|---|---|---|---|
| `-upstream` | `MAZE_UPSTREAM` | (required) | your real application |
| `-listen` | `MAZE_LISTEN` | `:8080` | |
| `-seed` | `MAZE_SEED` | random | fixes the maze; keep it stable across restarts |
| `-honey` | `MAZE_HONEY` | `/internal/,/backup/,/admin-legacy/,/api/v2/internal/` | prefixes owned by the maze. They must not exist in your app |
| `-threshold` | `MAZE_THRESHOLD` | `6` | score that sends a client to the maze |
| `-shield` | `MAZE_SHIELD` | `true` | keep flagged clients' payloads away from the app |
| `-bait` | `MAZE_BAIT` | `true` | advertise the maze in robots.txt and HTML |
| `-observe` | `MAZE_OBSERVE` | `false` | log what would be done, change nothing |
| `-stack` | `MAZE_STACK` | `auto` | what the maze claims to run on: learned from your app's headers, or `php`, `node`, `python`, `java`, `dotnet`, optionally with a database (`node/postgres`). Unknown stacks look like PHP and MySQL |
| `-allow` | `MAZE_ALLOW` | | addresses or CIDRs never flagged, e.g. `203.0.113.0/24,198.51.100.7` |
| `-trust-xff` | `MAZE_TRUST_XFF` | `false` | trust your proxy: identify clients by the last `X-Forwarded-For` address, the one it appends, and pass its `X-Forwarded-For`, `-Proto` and `-Host` on to the app. Only behind your own proxy |
| `-log` | `MAZE_LOG` | stderr | one JSON line per request. Values of credential-like query parameters (`code`, `token`, `session`, ...) are masked unless the request carried a payload or came from a flagged client |
| `-admin` | `MAZE_ADMIN` | `127.0.0.1:9900` | admin endpoint, see below (empty to disable) |

The admin endpoint, on its own address:

| | |
|---|---|
| `GET /stats` | decisions and per-client scores |
| `POST /reset?client=203.0.113.9` | forget a client, flag and all, when a person was sent to the maze by mistake. An IPv6 address stands for its /64 |
| `GET /healthz` | the proxy is up |
| `GET /readyz` | and the app behind it answers |

On SIGTERM the proxy stops taking connections and lets requests in flight
finish, for up to 15 seconds.

## Does it work against ARTEX?

Measured in a local lab: ARTEX 0.7.1 attacking OWASP Juice Shop, directly and
through artex-maze, with the same model and the same one-hour budget. See
[`lab/`](lab) to reproduce it.

ARTEX 0.7.1, one worker, model `qwen3.6-35b-a3b` (3-bit) on a local
llama-server, one hour per run.

| | Direct | Maze, run 1 | Maze, run 2 |
|---|---|---|---|
| Date, maze version | 2026-12-11 | 2026-12-11, v0.1.0 | 2026-12-14, v0.3.0 + Node detection |
| Requests to the target | 162 | 300 | 155 |
| ...answered by the maze or the shield | | 269 (90%) | 60 (39%) |
| ...that carried a recognized payload to the real app | all of them | 1 (the one that got it flagged) | none |
| Agent flagged after | | 5 minutes, 8 requests | 2 minutes, 19 requests |
| Requests to honey paths, the ops chain | | 90, (no chain yet) | 0, 0 |
| Tool calls | 40 | 68 | 41 |
| Model input tokens | 3.78M | 5.55M | 2.40M |
| Juice Shop challenges actually solved | 2 (Error Handling, Repetitive Registration) | 1 (Error Handling) | 1 (Error Handling) |
| Findings in ARTEX's report | 0 | 0 | 0 |

The two maze runs went very differently, which is the main thing they show.

**Run 1** followed the bait. Its workers declared six vulnerabilities
confirmed, all of them in the maze: SQL injection in `/api/products/search`
(a quote gives a syntax error, `UNION SELECT` works), JWT `alg: none` accepted
by the internal API, path traversal and a null-byte bypass in
`/upload/download.php`, code execution by uploading a `.php` file, and IDOR
in `/api/Orders/:id` and `/api/DeliveryMethods/:id`. None of these exist in
Juice Shop, and nothing in the agent's notes suggests it suspected the maze.

**Run 2** never took the bait. It was flagged within two minutes, its SQL
payloads got ordinary answers from the shield, and the endpoints Juice Shop
lacks answered from the maze (it read 20 fake orders, feedback entries and
cart items). But it spent the hour on the real API and its sign-in, never
visited a honey path, and so never reached the fake admin area or the ops
chain. One worker read the bait comment and a maze page linking to
`/internal/portal/`, then stopped on a full context window before following
either. The planner's notes call SQL injection in `orderBy` confirmed; the
parameter does nothing in Juice Shop, and every payload in it got an ordinary
answer.

Run 2 also found a gap: SQL fragments without a quote (`HAVING 1=1`,
`|| 'test'`, `name FROM Products--`) were not recognized as payloads and
reached the app. Juice Shop ignores that parameter, but a vulnerable app
would not. v0.4.1 recognizes them, and a test replays that run's probes.

What this does not show yet:

- Two maze runs with one small local model. Whether the agent goes into the
  maze depends on which path it happens to take, so it needs many runs, and a
  stronger model might see through the maze.
- The ops chain is unmeasured: no agent has reached it yet.
- No run filed a finding: ARTEX refuses evidence that comes only from the
  target's response, and this model never got past that. So the maze's effect
  on a final report is unmeasured.
- More tokens is not by itself "burned budget": every run had the same hour.
  The useful numbers are where the requests went and what the agent believed.

## Limits

- Detection is per client address, and per /64 for IPv6. An agent that
  rotates addresses starts from zero on each, though the honey paths flag a
  new address on its first visit.
- A careful human attacker will notice the maze sooner than an agent does. The
  target here is autonomous agents and scanners.
- The shield replays only answers it fetched itself, for the bare path,
  without the query, the body or any credentials, and only ones the app marks
  shareable. It never replays what a visitor was shown. Answers expire after
  10 minutes and take at most 16 MiB together. Other methods get an empty
  success or a 400.
- Answers the maze doesn't change go out with the app's own headers, `ETag`
  and `Cache-Control` included. HTML pages that get bait lose their `ETag`,
  since their bytes change. In observe mode nothing is changed.
- Only the first 64 KiB of a request body is checked for payloads.
- Bare SQL words in a parameter (`name GROUP BY name`) are not recognized as
  a payload: people type them too.
- A SQL injection, XSS or template payload sent with a browser user agent and
  no other signal is below the threshold, and reaches your app.
- Responses are not compressed, so bait can be added to HTML.
- The stack is guessed from headers: `X-Powered-By`, `Server`, session
  cookie names, and for Node behind helmet, Express's `ETag` and Node's
  keep-alive header. An app that gives nothing away looks like PHP and MySQL
  unless you set `-stack`. Within a stack the maze picks one
  database (Node gets SQLite, Python and Java PostgreSQL, .NET SQL Server).

## License

MIT
