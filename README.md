# UO Independent Assistant

A client-neutral Ultima Online assistant engine written in Python.
The lead mode is **external**: it reads the game's traffic passively on your
own machine and acts by pressing hotkeys you have bound in your client. Nothing
is loaded into the client, nothing sits between client and server, and the
shard needs no changes.

Plan and design: see the project's plan doc. Status: engine, external adapters, agents and a basic window are built
and tested on synthetic and loopback traffic; not yet run against a live shard.

## How it attaches

| Mode | Command | Reads state from | Acts by | Needs |
| --- | --- | --- | --- | --- |
| External (default) | `uoassist sniff` | Passive capture of the game's TCP traffic | OS-level key presses of your client hotkeys | Unencrypted client (ClassicUO and forks usually are); Npcap + scapy on Windows |
| ClassicUO plugin | `uoassist serve` + `shim/` | Packets forwarded by a tiny C# plugin | Packets injected through the plugin | A ClassicUO build that loads plugins |
| Local proxy | `uoassist proxy` | Relayed traffic | Packets injected at packet boundaries | Unencrypted shard; client pointed at 127.0.0.1 |

All three feed the same engine: packet codec, world model, feature gate and
action queue. Shard rules apply identically in every mode.

## Quick start (external mode)

```
pip install -e ".[dev]"
pip install scapy pynput            # live capture and keyboard input
# Windows: also install Npcap from https://npcap.com

uoassist profile profiles/perilous-legends.toml
uoassist sniff profiles/perilous-legends.toml --keymap examples/keymap.toml \
    --input pynput --script examples/heal_watch.py
```

Start the assistant **before** logging in: passive mode follows the login
server's redirect (0x8C) to find the game connection and needs the start of
the compressed game stream.

Bind keys in your client first (ClassicUO: Options > Macros) and name them in
a keymap file. Keys are pressed only while the game window is focused.

## Desktop window

`uoassist ui <profile> [same options as sniff]` opens a window with live
hits/mana/stamina, supplies, shard-disabled features, agent switches, a script
runner and the journal (`pip install PySide6`).

![Window preview with sample data](docs/ui-preview.png)

## Agents

Always-on helpers configured in a TOML file (`examples/agents.toml`): `heal`
(press your bandage hotkey under a hits threshold), `cure` (press a cure hotkey
when poisoned) and `counter` (warn when supplies run low; sends nothing).
Each one maps to a feature id, so shard rules switch it off.

```
uoassist sniff profiles/perilous-legends.toml --keymap examples/keymap.toml \
    --input pynput --agents examples/agents.toml --status --uo-dir "C:/Games/UO"
```

`uoassist doctor` lists what this machine still needs for each mode. If the
assistant starts after you are already logged in, it resynchronises on the
game stream (client-side packets are then skipped until the next login).

## Scripts

```python
async def main(uo):
    me = uo.player
    if me.hits < me.hits_max * 0.7:
        await uo.hotkey("bandage_self")
        await uo.wait_for_journal("You finish applying")
```

`uo.world`, `uo.player`, `uo.find(graphic, container=...)`, `uo.count(...)`,
`uo.journal_contains(text)`, `uo.hotkey(name)`. In plugin or proxy mode,
`uo.use`, `uo.target`, `uo.cast`, `uo.use_skill`, `uo.say` send packets.

## Shard profiles

`profiles/*.toml` hold the client version, encryption, custom packet lengths
and the shard's assistant rules (`allowed`, `approved`, or `banned`). A banned
profile stops the engine from attaching. Razor-style feature negotiation from
the server is always obeyed.

## Tests

```
python -m pytest -q
```

Protocol tables are generated from ClassicUO (BSD-2-Clause) with
`python tools/gen_tables.py /path/to/classicuo`.

## Privacy

Capture files (`--record`, `.uocap`, `.pcap`) contain whatever the shard sent
you, including chat. Keep them private; `.uocap` is git-ignored.
