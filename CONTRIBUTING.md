# Contributing

The most useful things to send:

- **An agent that saw through the maze**, or never went in. Which agent and
  model, and the lines of the event log where it turned away.
- **A person who was flagged.** The reasons from `GET /stats`. This matters
  more than a missed agent: people must not end up in the maze.
- **A payload the detector missed**, as a request.
- **A run against another agent.** [`lab/`](lab) has the setup used for ARTEX.

Remove real addresses, cookies and names from logs first.

## Code

```bash
go test ./...          # under a second
go test -race ./...
gofmt -l . && go vet ./...
go test -run '^$' -fuzz FuzzMarksNeverPanic -fuzztime 30s .
```

Three rules hold for every change:

1. **Nothing acts on the client.** The maze only answers requests, with
   ordinary HTTP. No exploit, no hack-back, no instructions to the model.
2. **No dependencies.** The standard library only.
3. **Same URL, same answer.** Everything in the maze derives from the seed, and
   a fake bug works again when it is retested.

A new detection rule needs two tests: that it catches the attack, and that it
leaves people alone who write something similar.
