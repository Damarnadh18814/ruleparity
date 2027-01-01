# RuleParity

Compare two FortiGate configurations by what they allow, not by their text.

**[Open the free tool](https://damarnadh18814.github.io/ruleparity/)**

RuleParity works through every possible IPv4 packet. It either proves that two
rule sets permit and deny the same traffic, or lists what is newly allowed or
blocked and which rules cause it. It runs in the browser. Nothing is uploaded.

**Status:** early version, tested on made-up configurations only, never on a real
firewall. Do not use it as your only check.

## In this repository

| File | Content |
|---|---|
| `check.html` | The tool as one file. Download it to work offline |
| `ruleparity_check.py` | Independent checker for proof files, standard Python only |
| `PROOF_FORMAT.md` | The proof file format |
| `examples/` | Made-up configurations to try |
| `guides/` | Documented FortiOS upgrade changes that alter which traffic passes |

The source code of the engine is not published here.

## Count of finished checks

The website fetches a tiny file from the `counter` release when a check finishes.
The download count of `check.txt` is the number of finished checks, and
`sample.txt` counts runs of the built-in sample. Nothing else is sent.

## Terms

You may use the tool, the checker and the examples free of charge, including at
work. They come without any warranty, and you are responsible for your firewall
changes. All other rights are reserved. `THIRD_PARTY.txt` lists included software.

RuleParity is independent and not connected to Fortinet. FortiGate and FortiOS are
trademarks of Fortinet, Inc.
