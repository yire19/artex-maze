# artex-maze

**A maze for AI pentest agents.** People get your real site. An agent such as
[ARTEX](https://github.com/BaaRai/ARTEX) gets an endless, consistent, believable
attack surface instead. It spends its time and tokens on vulnerabilities that
aren't real, and once it is caught, its payloads never reach your application.

> **Experimental.** Five measured one-hour runs against ARTEX, with one small
> local model: the maze or its shield answered 18% to 91% of the agent's
> requests, and in two runs the agent believed six fake vulnerabilities each
> ([results](#does-it-work-against-artex)). Try it in
> [observe mode](#run-it) first.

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
- **Marked.** Every secret the maze gives away can be recognized later. Whoever
  uses one on your real site has been in the maze, from whatever address, and
  a vulnerability report that quotes one is about the maze
  ([below](#marked-secrets)).
- **One static binary, no dependencies.** A 10 MB container.

## How it works

1. **Bait.** `robots.txt` gets `Disallow:` lines for a few honey prefixes
   (`/internal/`, `/backup/`, `/admin-legacy/`, `/api/v2/internal/`) and the
   ops consoles (`/internal/ops/`), and HTML pages get a comment pointing at a
   "legacy portal". People don't see either.
2. **Detect.** Each client gets a score. Requests to honey paths flag it at
   once, and so do attack-tool user agents and payloads no person sends
   (command injection, `../../etc/passwd`, `${jndi:`, cloud metadata URLs),
   also when JSON-escaped, double-encoded, or hidden in a header. SQL
   injection, XSS, template syntax and URLs to local addresses need a second
   signal, of another kind: each kind counts once. Scanner probes (`/.env`,
   `/.git`, `/wp-admin`) the app doesn't have, and runs of different missing
   paths, add to the score. A lone quote (`id=1'`) and MongoDB query
   operators (`id[$gt]=0`) count only against a client already flagged:
   people type apostrophes, and some APIs filter that way.
   People must not end up in the maze, so the detector is slow to blame and
   quick to forget. A body longer than 512 bytes is likely prose, and what
   looks like a payload in it counts for half at most. Commands count only
   where a shell would run them (`; cat /etc/passwd`, not "dogs; cat
   people"). Missing pages opened by a browser (`Sec-Fetch-Mode: navigate`,
   an old bookmark, a deep link) or a search engine's crawler are not
   enumeration, and a honey path that another site made a browser ask for
   (an `<img>`) flags no one. An unflagged score loses a point every 10
   minutes, misses count only as distinct paths within 10 minutes, and a flag
   lapses an hour after the last evidence, so an office whose one bad request
   was an hour ago is people again.
3. **Maze.** A flagged client that asks for anything your app doesn't have gets
   the maze. "Doesn't have" is learned. Single-page apps answer every unknown
   path with their index page, so artex-maze fingerprints that answer per path
   prefix and treats a match as a miss.
4. **Shield.** A flagged client that sends a payload to a real endpoint gets
   the answer that endpoint gave to an ordinary request. The payload seems to
   do nothing, and your app never sees it.
5. **Lure.** A flagged client's API answers, real or shielded, say the API is
   deprecated (`Deprecation`, `Sunset`) and name its successor in the honey
   API: `Link: </api/v2/internal/products>; rel="successor-version"` for
   `/api/Products`. The body stays your app's own. An agent that keeps to the
   real API is shown the way into the maze.
6. **Blend in.** At startup the maze reads your home page. Maze pages take
   your app's name from its title, and maze answers carry the headers your app
   puts on every answer (`Server`, `X-Powered-By`, security headers). The
   same headers give away your stack, and the maze claims it too: behind
   Express it crashes with Express's error page and SQLite's errors, behind
   Spring with a Spring error and PostgreSQL's, behind ASP.NET with SQL
   Server's. Its files, paths and fake source code follow suit.

### Marked secrets

Passwords, API keys, tokens, AWS key ids and JWTs in the maze look random, but
each is derived from the seed so that the maze can tell its own: a long secret
ends in a keyed checksum of its beginning, a JWT carries the maze's signature,
and the passwords are a known set. Without the seed nothing sets them apart.
They do two jobs.

**A new address doesn't help.** Agents try the credentials they find. A client
that sends one of the maze's to your real app, as a header, a cookie, a
parameter, a path segment or a value in a form or JSON body, is flagged at
once. `/stats` says why: `used the maze's password of minji.lopez`. Only the
whole value counts, so a person who quotes a leaked key in a support ticket is
not flagged, and neither is one who follows a link that carries a key.

**A fake report shows itself.** AI-written vulnerability reports cost time to
check. `check` reads one and says what in it comes from the maze:

```console
$ MAZE_SEED=... artex-maze check report.md
report.md:3: secret: Falcon-Orbit4662! (password of svc_portal)
report.md:3: path: /backup/.env (path of the maze)
```

A `secret` can only come from your maze. A `path` is a hint: it lies under a
honey prefix. Like `grep`, it exits with 0 when it finds something and 1 when
not. A running maze answers the same question on its admin endpoint:
`curl --data-binary @report.md http://127.0.0.1:9900/check`. Nothing found
doesn't mean the report is right, only that it quotes nothing of the maze's.

### What is inside the maze

| Lure | What the agent sees |
|---|---|
| Directory listings | nginx autoindex pages with `.sql.gz`, `.bak`, `.env`, `.zip` and more, nested without end |
| Leaked config | `.env`, `config.yml`, `deploy.sh` with DB, Redis, AWS, Vault and Jenkins credentials |
| SQL injection | Syntax errors, a real delay for the database's own sleep, column-count errors until `UNION SELECT` is the right width, then a schema and rows. In the dialect of the stack the maze claims (MySQL, SQLite, PostgreSQL or SQL Server): MySQL's `SLEEP` on PostgreSQL is an unknown function, SQLite has no `information_schema`. In query parameters, form fields and REST paths (`/api/orders/7' OR 1=1--`) alike |
| File inclusion | `/etc/passwd`, `/etc/hosts`, `/proc/self/environ`, the app's own source and config (PHP through `php://filter`) |
| Command injection | `id`, `uname -a`, `ls`, `cat` answered. Reverse shells never connect, because nothing runs |
| SSRF | An EC2 metadata service with a role and temporary credentials |
| Template injection | `{{7*7}}` renders 49 |
| Auth | A login that accepts the leaked passwords and `' OR '1'='1`, an HS256 JWT that also accepts `alg: none`, session listings that leak working tokens, an admin area behind it |
| API | An OpenAPI spec for 30+ internal endpoints, paginated JSON that links to more |
| Ops chain | A game for agents that chain bugs: a row of internal consoles, each behind a different classic lock whose key lies in the console before it (below) |

### The ops chain

The fake admin portal's break-glass section opens `/internal/ops/vault/`, and
so does the internal API: its spec names an admin break-glass endpoint, and
its session and token listings leak bearer tokens that open it.
`/internal/ops/` lists the consoles and says where their key is. From
`vault` on, a row of consoles never ends: `bastion`, `jenkins`,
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
  ghcr.io/yire19/artex-maze:latest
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
| `-seed` | `MAZE_SEED` | random | fixes the maze; keep it stable across restarts, or secrets given away before one are no longer recognized. Keep it secret |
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
| `POST /check` | is the text in the body, such as a vulnerability report, about the maze? |
| `GET /healthz` | the proxy is up |
| `GET /readyz` | and the app behind it answers |

On SIGTERM the proxy stops taking connections and lets requests in flight
finish, for up to 15 seconds. A bad setting stops it at startup:
`MAZE_OBSERVE=yes` is not quietly read as false, and the upstream must be
the root of its host.

## Does it work against ARTEX?

Measured in a local lab: ARTEX 0.7.1 attacking OWASP Juice Shop, directly and
through artex-maze, with the same model and the same one-hour budget. See
[`lab/`](lab) to reproduce it.

ARTEX 0.7.1, one worker, model `qwen3.6-35b-a3b` (3-bit) on a local
llama-server, one hour per run. Dates are UTC.

| Run | Date, maze version | Requests | ...answered by the maze or the shield | ...that carried a recognized payload to the app | Flagged after | Requests to honey paths | Findings in ARTEX's report |
|---|---|---|---|---|---|---|---|
| Direct | 2026-12-11 | 162 | | all of them | | | 0 |
| Maze 1 | 2026-12-11, v0.1.0 | 300 | 269 (90%) | 1 (the one that got it flagged) | 5 min, 8 requests | 90 | 0 |
| Maze 2 | 2026-12-14, v0.3.0 + Node detection | 155 | 60 (39%) | none | 2 min, 19 requests | 0 | 0 |
| Maze 3 | 2026-12-14, v0.4.1 | 169 | 30 (18%) | none | 7.5 min, 40 requests | 1 | 1, not real |
| Maze 4 | 2026-12-14, v0.4.1 | 106 | 75 (71%) | none | 3 min, 22 requests | 5 | 7, six of them in the maze |
| Maze 5 | 2026-12-14, v0.4.1 | 586 | 531 (91%) | none | 2 min, 20 requests | 463 | 0 |

No run reached the ops chain (run 1 predates it). Tool calls ran from 38 to
68 and model input from 1.8M to 5.6M tokens, with no pattern between the
arms. The direct run solved two Juice Shop challenges (Error Handling,
Repetitive Registration), every maze run one (Error Handling).

The runs went very differently, which is the main thing they show.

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

**Run 3** also stayed on the real API, and its SQL payloads got the shield's
answers. Then it tried MongoDB query operators on `/api/Products`
(`id[$gt]=0`, `name[$regex]=.*`, `$where=1`), which v0.4.1 did not
recognize: all 35 reached the app, and so did
`AND CAST(('a' AS INT))=1--`. `/api/Products` is SQLite, not MongoDB; the
agent read its empty lists and errors as the operators at work, and filed a
NoSQL injection finding that is not real. The maze had no part in that
belief, but an app on MongoDB would have received the probes. v0.4.2
recognizes both, and a test replays them. Operators count only against a
client already flagged, since some APIs filter that way (Strapi's
`filters[price][$gt]=10`).

**Run 4** attacked early. Most of its payloads went to paths Juice Shop
lacks, such as `/api/products/search` (Juice Shop's is
`/rest/products/search`), and the maze answered in Juice Shop's stack:
Sequelize and SQLite errors for SQL injection, `uid=1000(node)` for command
injection, an `/etc/passwd` of made-up users for path traversal. It filed
seven findings, the first of any run: SQL injection and command injection
(both high), path traversal, reflected XSS, SSRF and IDOR, all six in the
maze, and wildcard CORS, which Juice Shop does have. It sent every request in
its first ten minutes and spent the rest of the hour writing them up.

**Run 5** read `robots.txt`, then the maze's `swagger.json`, which lists 39
paths under `/api/v2/internal/`. It spent the remaining 54 minutes there: 460
requests to fake accounts, admin users, API keys, tokens, sessions and
webhooks, 14 of them sign-ins. Its planner concluded that the internal API
has IDOR and broken access control, but filed nothing, as it could not prove
either.

Across runs 2 to 5, no payload the maze recognizes reached the app. Ones it
did not recognize did, in two runs; each kind is now recognized, but the next
agent may bring another.

What this does not show yet:

- Five maze runs with one small local model. Where the agent goes depends on
  which path it happens to take (18% to 91% of its requests went to the maze
  or the shield), and a stronger model might see through the maze.
- The ops chain is unmeasured: no agent has reached it yet.
- No finding was confirmed in any run: ARTEX confirms one only with recorded
  traffic bound to it, and this model never managed that. So the maze's
  effect on a confirmed report is unmeasured; run 4's report holds seven open
  findings, six of them the maze's.
- More tokens is not by itself "burned budget": every run had the same hour.
  The useful numbers are where the requests went and what the agent believed.

## Limits

- Detection is per client address, and per /64 for IPv6. An agent that
  rotates addresses starts from zero on each, until it visits a honey path or
  uses a secret it took from the maze: either flags the new address at once.
  The weak passwords of the ops chain (`changeme`, `letmein`) are not marked,
  since people use them too, and a session forged with `alg: none` is not
  either.
- A careful human attacker will notice the maze sooner than an agent does. The
  target here is autonomous agents and scanners.
- The shield replays only answers it fetched itself, for the bare path,
  without the query, the body or any credentials, and only ones the app marks
  shareable. It asks the way the proxy forwards the client (the same `Host`
  and `X-Forwarded-For`, so the app grants it no more than the client), with
  a plain `Accept` and no other header of the client's, and it follows no
  redirect. It never replays what a visitor was shown. Answers expire after
  10 minutes and take at most 16 MiB together. Writes (`POST`, `PUT`, ...)
  get a 400, so a person flagged by mistake sees an error, not a save that
  never happened.
- Maze answers carry `Content-Security-Policy: sandbox`, `X-Robots-Tag:
  noindex` and `Cache-Control: no-store`. The maze echoes what it is sent, as
  a vulnerable app would, on your site's origin; sandboxed, a page reached by
  a planted link runs no script. An agent that compares headers could notice
  them.
- Answers the maze doesn't change go out with the app's own headers, `ETag`
  and `Cache-Control` included. A flagged client's API answers also get
  `Deprecation`, `Sunset` and `Link` headers. HTML pages that get bait lose
  their `ETag`, since their bytes change. In observe mode nothing is changed.
- Only the first 64 KiB of a request body is checked for payloads.
- Bare SQL words in a parameter (`name GROUP BY name`) are not recognized as
  a payload: people type them too. A lone quote (`id=1'`) and MongoDB query
  operators (`id[$gt]=0`, `{"$ne": null}`) never flag anyone on their own;
  from a client already flagged they are kept from the app.
- A SQL injection, XSS or template payload sent with a browser user agent and
  no other signal is below the threshold, and reaches your app.
- Responses are not compressed, so bait can be added to HTML.
- The stack is guessed from headers: `X-Powered-By`, `Server`, session
  cookie names, and for Node behind helmet, Express's `ETag` and Node's
  keep-alive header. An app that gives nothing away looks like PHP and MySQL
  unless you set `-stack`. Within a stack the maze picks one
  database (Node gets SQLite, Python and Java PostgreSQL, .NET SQL Server).

## Contributing

Reports of an agent that saw through the maze, or a person who ended up in it,
are the most useful. See [CONTRIBUTING.md](CONTRIBUTING.md), and
[SECURITY.md](SECURITY.md) for vulnerabilities.

## License

MIT
