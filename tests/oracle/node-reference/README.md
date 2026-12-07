# Node relay reference snapshot

These files are the Node relay's own modules. The reference oracle (`../generate.mjs`)
imports them, so the Rust relay is compared with the Node behaviour without needing the
Node relay checked out. They are copied byte for byte from the Gaius repository's
`apps/bridge/dist/` at commit `a51290197a0f51f55f0aad5b613461efe5451888`, and are not
edited here.

| File | Used for | SHA-256 |
| --- | --- | --- |
| `config.js` | `loadConfig` (config.json) | `d3acead1e75a8a94086d94322ebc5d1a53c74226deaf402811660a175d1bc461` |
| `policy.js` | target, origin and token policy (policy.json, skins.json) | `7b6737a280e8380f6ff196bc798d38fa7be95b28bf46a903eae20665453bd775` |
| `protocol.js` | `MINECRAFT_PROFILES` (profiles.json) | `2276e792d3eadf457e7558e245ebf47bdde25741fb70296e2ffeb8011ba574bb` |
| `framed-stream.js` | `MinecraftFrameAccumulator` (frames.json) | `b8575c79b43f369c603236f7a0b8004db57e312bcd3684f3527f5ea309f76788` |
| `main.js` | read as text for the skin login-hello packet ids (profiles.json) | `fe3f733bc283d50a60437fb634139b78af25b3226091ea200fdba8bcc76d8931` |

`package.json` only marks the directory as ES modules.

## Following a Node change

1. Check against the live Node relay:
   `node tests/oracle/generate.mjs --check --node-dist <gaius>/apps/bridge/dist`.
   An exit status of 1 means the Node relay changed behaviour that the Rust relay mirrors.
2. Copy the changed files here, then update the commit and hashes above.
3. Run `node tests/oracle/generate.mjs` to rewrite `../expected/`.
4. Change the Rust relay until `cargo test --all-features` passes again.
