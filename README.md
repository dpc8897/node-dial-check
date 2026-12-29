# node-dial-check

Public scripts for dialing/screening volunteer proxy nodes in GitHub Actions.
Node seed data is never committed here in plaintext; it is encrypted in
`state.enc` (AES-256-GCM) and exists in plaintext only on runners / at
runtime in the deployed container.

## Deploy (Ethio / Railway / Render)

This repo is directly deployable via the root `Dockerfile`. The container
fetches and decrypts `state.enc` at startup and every 120s, so pool updates
need no redeploy and no private-repo Actions.

Required environment variables (set on the platform, never commit them):

- `SEED_AES_KEY` — base64 AES key for `state.enc`
- `CORE_UUID` — client UUID for the vless listener
- `PORT` — listen port matching the platform domain target
  (Ethio: 3000, Railway/Render: 8080 unless the domain targets another port)

Important: turn OFF auto-deploy on push. `auto-loop` commits `state.enc`
every few minutes; the runtime refresh loop picks it up without a rebuild.
