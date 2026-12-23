# KeeneticOS command catalog

This directory contains structural command facts generated from Keenetic Limited's
official English Command Reference Guide PDFs. The source URLs and SHA-256 hashes are
recorded in `sources.lock` and each generated `index.json`.

The structure shards intentionally contain no descriptions or examples. They keep
only command paths, syntax structure, argument types, boolean command properties, page
numbers, official PDF URLs, model applicability, and version history facts. The manuals
remain copyright (c) Keenetic Limited and are not redistributed by this repository.

`synopsis-errata.json` holds the few corrections the generator applies to the manuals'
syntax, each with its reason: a synopsis that contradicts the manual's own examples, and
`interface vlan-id`, which kcc's segments send but no manual documents.

Regenerate a firmware catalog with:

```text
cargo xtask catalog build --version 5.1
```

## 5.2: manuals plus release notes

`catalog/5.2` is built from the 5.2 manuals exactly like 5.1 (`cargo xtask catalog fetch
--version 5.2`, `extract`, `build --version 5.2`; `sources.lock` has the URLs and hashes). A
few commands the 5.2 release notes name are not in those manuals yet (the configuration backup
password and status commands, tracked objects, the lockout-policy `show` reads, `mws member
wlan disable-band`, `interface pppoe host-uniq`, the OpenVPN and WireGuard profile imports,
`show interface dsl stats`). They are entries of `synopsis-errata.json` with `"source":
"release-notes"` and `"versions": ["5.2"]`: the build adds them to the 5.2 catalog only, with
the syntax the release notes give, and fails when a manual documents one, so the entry is
removed then. They are marked `source: release-notes` and have not been seen on a router.

`catalog/5.2` also has a router part (below), from a KN-1811 on 5.2.2. The 5.1.10 tree says
nothing certain about 5.2, so the 5.2 part comes from the 5.2.2 router's own tree only.

## The router's own part (5.1 and 5.2)

The manuals do not document every command a router has, and a router lacks some that the
manuals document. `catalog/5.1` therefore also carries what a KN-1811 on 5.1.10 shows of
its own command tree, and `catalog/5.2` what a KN-1811 on 5.2.2 shows. Every command has a
`source`: `manual`, `release-notes` (5.2 only, above), or `router` for a command no manual
documents. The router part is built in two steps, both read-only on the router:

```text
kcc-capture --complete --checkpoint <private-file> --tree-out <tree.json>   # live contract
cargo xtask catalog from-router --version 5.1|5.2 --tree <tree.json> [--probes <probes.json>] [--model KN-1811]
```

`kcc-capture --complete` walks the tree through the router's own `help` completion (one
`POST /rci/ [{"help": ["<line>"]}]` per node, at most two per second, stopping at the first
non-200 or unexpected answer, never executing a line). It runs only under the live contract
of `AGENTS.md` (`KCC_LIVE_URL`, `KCC_LIVE_LOGIN`, `KCC_LIVE_PASSWORD_FILE`,
`KCC_LIVE_TARGET_CONFIG` with `test_device = true`, `KCC_LIVE_ALLOW_SERIAL`). The tree it
writes holds keyword paths, argument placeholder names, the router's syntax hints,
executable (`cr`) flags and its keyword descriptions: no argument value. The checkpoint keeps
sample argument values, so it stays outside the repository (it is created with mode 0600).
`--probes` names a file of exact-path `help` probes of commands the crawl does not list
(`{"<path>": {"status": "hidden-present" | "absent" | ...}}`).

`catalog from-router` merges the tree:

- A node is a router-only command when the syntax hint it answers starts at the node's own
  words (`rate-limit {interface}` for `ip policy rate-limit`), or when it is an executable
  keyword line with no hint and no children. A keyword alternative of the nearest command
  above (`slaac` under `mode (slaac | dhcp)`) is that command's syntax, and a namespace is
  covered by the request prefix: neither is a command. The `no` subtree is not read.
- The synopsis is the hint read in the manuals' synopsis grammar, spelled from the command
  that holds its context slot (`interface`, `ipv6 subnet`) or from the root. A hint that is
  elided (`...`), names a placeholder that is not a plain word or is not in the grammar gives
  no synopsis and a `parse_warnings` entry.
- Argument types come from the manuals, never from the router: a name every manual command
  types alike keeps that type, a name that stands for a credential (password, passphrase,
  secret, key, pin, token, psk, community, private, preshared; `public-key` excepted) is a
  `Password`, and any other name takes the generator's own fallback (`Interface`, `Integer`
  for the integer names it lists, else unconstrained `String`).
- A router-only command is seen on the crawled model only (`models`), is a read (`show`) or
  an action, has `prefix_no: false` with `prefix_no_unknown: true` (the router's `no`
  completion answers for every command, so it cannot tell), and no manual page or URL.
- `hidden: true` marks a command the router answers although `help` does not list it;
  `absent_on: ["KN-1811"]` marks a manual command the probes found absent on the model (the
  catalog is per firmware line, not per hardware, so the command stays and
  `Catalog::lacks` says "this router lacks it"). A hidden `show` path no catalog line has is
  added without syntax; any other hidden path is reported and left out.
- The RCI-layer nodes the router answers but `help` does not list (`show rc`, `show sc`,
  `whoami`, `help`, `continue`, `break`, `exec`, `probe`) are in `overlay.toml`
  (`[[rci_layer]]`).
- A `show` path the router lists whose nature is an action (`show nvox try-dial` places a
  call) is named under `[[action_show]]` in `overlay.toml`: the merge makes it an action, so
  a GET is refused and it needs `Write`, never a plain read.

Router-only commands get their risk class from `overlay.toml` and the tables in
`kcc-catalog` like any other command: a family no manual documents (`authentication`,
`cloud ndmp`, `discovery`, `monitor`) is destructive until a human decides. The merge is
repeatable: it recomputes the router part from the manual and release-notes parts, and
`catalog build` keeps the router part it finds in the committed shards. The shards get
neither the manuals' text nor a router description (those are kept apart, below).

`hidden` and `absent_on` come from `--probes` only: the crawl cannot see a command `help`
does not list, nor tell that a manual command is missing. `catalog/5.1` was merged with
probes (125 hidden, 306 absent on the model); `catalog/5.2` was merged without, so it has
neither mark and none of the 22 hidden reads `catalog/5.1` holds, and "not marked" there
means "not probed", never "present everywhere". A probe file for 5.2 needs one read-only
`help` query per path on a test router, under the live contract.

## The router's descriptions

`catalog/<line>/descriptions.json` holds the router's own one-line description of each
keyword path (a command, or the words leading to one), read from the same `help` tree. The
text is Keenetic's, and the file's header says so. It is additive: the structure shards
stay free of descriptions, and `kcc catalog search` and the consoles' offline completion
show the text where the line has the file. Each description is cut to the catalog's
12-word string limit, only keyword paths of the line's own commands are kept, and no manual
prose or example is added.

```text
cargo xtask catalog descriptions --version 5.1 --tree <tree.json>
```

`kcc-capture --complete` writes the descriptions into the tree. `catalog/5.1` has the file
(KN-1811 on 5.1.10). `catalog/5.2` has none yet: its 5.2.2 crawl was made before the tree
kept descriptions, so it needs a new crawl with a fresh checkpoint. To drop the text, delete
the file and its entry in the `DESCRIPTIONS` table of `crates/kcc-catalog/src/generated.rs`.

## Tests

`cargo test --manifest-path xtask/Cargo.toml` needs no network or cache: hermetic guards
check the committed `<version>/*.json` shards (documented keyword literals, semantic
argument types, structural spot facts, the 98% synopsis gate and the 12-word string cap),
and the parser is tested on small inline facts-only fixtures. The router part has its own
guards: every command names its source, a router-only command claims nothing the router did
not show, every secret-named argument is a `Password`, at least 90% of the listed
router-only commands have a synopsis (the rest carry the reason), and the index counts what
the shards hold. The descriptions files have their own guard: the header, only keyword paths
of the line's commands, the 12-word cap (which also keeps any 13 consecutive words of a
manual out), and no description in any shard.

The parser tests over the extracted KN-1811 5.1 manual (including the 13-consecutive-word
copyright check against the source text) are `#[ignore]`d because `catalog/.cache` is
gitignored and fetched from the network. Maintainers with the cache run them with:

```text
cargo xtask catalog fetch --version 5.1
cargo xtask catalog extract
cargo test --manifest-path xtask/Cargo.toml -- --ignored
```

Official PDFs follow this model-specific URL shape:
`https://storage.googleapis.com/docs.help.keenetic.com/cli/<version>/en/cli_manual_<model>.pdf`.
The exact URL for every available model is in `sources.lock`.
