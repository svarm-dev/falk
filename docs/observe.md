# falk-observe

`falk-observe [--max-tokens N]` reads one observation from stdin and writes
one compact JSON line to stdout. See the [build and run example](../README.md#observe-one-attempt).

The observer runs without a PTY. It does not launch a child, read Falk
configuration or session files, write telemetry, or enforce a limit.

## Input

Send one UTF-8 JSON object on one line, then close stdin. The 4,096-byte
limit includes any final LF or CRLF. EOF can end the line directly.
Extra lines, including blank lines, are invalid.

Every field is required. Both objects reject unknown and duplicate keys.

| Field | Accepted value |
| --- | --- |
| `version` | Integer `1` |
| `id` | String matching `^[a-z0-9][a-z0-9_-]{0,63}$` |
| `attempt` | Lowercase, hyphenated UUID version 4 with the RFC variant |
| `work_hash` | String of 64 lowercase hexadecimal digits |
| `phase` | `"proposal"` or `"review"` |
| `elapsed_ms` | Integer from 0 through 86,400,000 |
| `usage` | `null` or an object with `input_tokens`, `cached_input_tokens`, and `output_tokens` |

Each token count must be an integer from 0 through 2,147,483,647.
`cached_input_tokens` cannot exceed `input_tokens`.

## Output

The response preserves all input fields and adds four fields.

| Field | Value |
| --- | --- |
| `observer` | `"falk"` |
| `total_tokens` | `input_tokens + output_tokens` when usage is known, otherwise `null` |
| `estimated_usd` | `null` |
| `signal` | `"usage_unknown"` for null usage, `"token_limit"` when the total reaches or exceeds `--max-tokens N`, otherwise `"observed"` |

`N` must be a positive integer. Cached tokens already count toward input.
All three signals exit with status 0. Invalid input or arguments produce
an error on stderr, no stdout, and exit status 2. Errors omit the stdin payload.
