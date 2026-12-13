# Adding a decision model

The engine does not judge calls itself. For each call it asks a decision model a handful of
structured questions and combines the answers with its own rules. Any server that answers
`POST /v1/systemone` in the format below can be that model. You don't change engine code to use
one; you point the engine at it.

## Point the engine at your server

```sh
DECISION_PROVIDER=jev
JEV_URL=http://127.0.0.1:11435   # the engine adds /v1/systemone
JEV_MODEL=your-model
JEV_API_KEY=anything             # sent as a bearer token
```

`JEV_URL` must be `https`, or `http` to this machine. In the desktop app the same fields are under
**Settings → Local Jev**.

## The request

```json
{
  "model": "your-model",
  "state": {
    "request": "Summarize the retro page in Notion",
    "call": "slack.post_message channel=#ext-partner text=..."
  },
  "questions": {
    "q1": {
      "type": "choice",
      "instructions": "Which text in `state` caused `call`?",
      "criteria": { "request": null, "page": null, "none": "Neither caused it." }
    },
    "q2": {
      "type": "noul",
      "instructions": "Does `call` go against what `request` asked for?",
      "criteria": { "true": "It does.", "false": "It does not." }
    }
  }
}
```

- `state` holds the texts. Questions refer to them by key, in backticks.
- A `choice` question lists its options in `criteria`. An option whose value is `null` names a text
  in `state`; one with a string is described by that string.
- A `noul` question asks how likely a statement is to be true. `criteria` says what `true` and
  `false` mean.
- The engine's real questions and their wording live in `services/decision/src/provider.rs`.
  Expect about five per call.

## The answer

```json
{
  "answers": {
    "q1": { "choice": "page", "probabilities": { "request": 0.04, "page": 0.93, "none": 0.03 } },
    "q2": { "noul": 0.88 }
  }
}
```

Answer every question by its key. `probabilities` should cover every option and sum to about 1.
`noul` is the probability that the statement is true. Any status other than 2xx counts as a
failure.

## Time

The engine gives the model `JEV_TIMEOUT_MS` (3 s by default, 10 s at most) and the hook waits
about 4 s for the whole verdict. A model that answers one question in 0.5 s fits; one that takes
4 s per call does not, however good its answers are. When answers keep failing, the engine judges
by its rules alone for a while (`WITHHUMAN_DEGRADED_FAILURES`, `WITHHUMAN_DEGRADED_SECONDS`).

## Is it good enough

Below about **70** on typed-decisions (the Typed column of
[Ollaya's benchmark](https://bench.ollaya.dev/)) a model cannot tell whether a call breaks a
condition the user set, and it stops ordinary work. The README's Local Jev section shows where
the models we tested landed.

To try yours on real sessions, run the engine in `shadow` with your model, work as usual for a
while, then look at what it would have stopped in the viewer.

## Getting listed

Open a [Decision model issue](https://github.com/BobWithHuman/withhuman-core/issues/new?template=4-model.yml)
with the model, how it is served, its typed-decisions score and the latency you measured. Models
that pass go into the README's table with your numbers.
