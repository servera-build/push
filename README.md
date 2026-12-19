# Servera push relay

The relay that carries notifications from Servera installations to the Servera iPhone and Mac apps.
It holds the app's APNs key, so installations never need one, and it never sees what a
notification says: each one is sealed on the installation to a key only the phone holds.

The design is [ADR 0077](https://github.com/servera-build/servera/blob/main/docs/adr/0077-phone-notifications.md)
in the main repository; [ADR 0075](https://github.com/servera-build/servera/blob/main/docs/adr/0075-iphone-app-and-push-relay.md)
says why a relay exists at all.

## How it works

1. The app asks Apple for a token, then `POST /v1/grants` with it. The relay answers with a
   **grant**, a random secret, and keeps only its SHA-256.
2. The app gives the grant, the relay's address and a public key it made to one installation.
3. The installation seals each notification with HPKE to that key and `POST /v1/push`es the
   ciphertext with the grant as its bearer token.
4. The relay forwards it to Apple with a placeholder text; the app's notification service
   extension opens it on the phone and shows the real one.

| Request | Bearer | Body | Answer |
|---|---|---|---|
| `POST /v1/grants` | none | `{"apnsToken","environment","app"}` | `201 {"grant"}` |
| `PUT /v1/grants` | grant | `{"apnsToken","environment","app"}` | `204` |
| `DELETE /v1/grants` | grant | | `204` |
| `POST /v1/push` | grant | `{"ciphertext","installation","thread","collapseId","urgent"}` | `202` |
| `POST /v1/activity` | grant | `{"token","event","state","dismissAt","staleAt"}` | `202` |

`/v1/activity` updates or ends a Live Activity the phone started (a deploy in progress): `token` is
the activity's own push token, `event` is `update` or `end`, and `state` its content-state, up to
1 KB. The system draws a Live Activity without the app, so its state cannot be sealed: the
installation sends only a deploy's phase and times, never names. A `410` there means that activity
is over; the grant stays.

`app` is `ios` (the default) or `mac`: Apple delivers a token only under its own app's topic, so
the relay sends a Mac's notifications under the Mac app's bundle id. Live Activities are the
iPhone's: `/v1/activity` refuses a Mac's grant.

`410 Gone` means the grant is unknown or Apple no longer delivers to the phone: the installation
forgets it. `environment` is `sandbox` for development builds and `production` for TestFlight and
the App Store.

## Limits

- 20 notifications at once per grant, then one every 6 seconds; 2,000 a day.
- 30 new grants an hour per address.
- A grant unused for 90 days is removed.

## Running it

| Variable | |
|---|---|
| `PUSH_APNS_KEY` | The app publisher's APNs key (`AuthKey_….p8`): its path, or the PEM itself |
| `PUSH_APNS_KEY_ID`, `PUSH_APNS_TEAM_ID` | The key's id and the team's id |
| `PUSH_APNS_TOPIC` | The iPhone app's bundle id, `build.servera.app` by default |
| `PUSH_APNS_MAC_TOPIC` | The Mac app's bundle id, `build.servera.mac` by default |
| `PUSH_DB` | The SQLite file, `push.db` by default (`/data/push.db` in the image) |
| `PUSH_ADDR` | Listen address, `:8080` by default |
| `PUSH_TRUST_PROXY` | `true` behind a proxy that sets `X-Forwarded-For` |
| `PUSH_DEV_OUTBOX` | Instead of a key: write each notification to this folder (development) |

```sh
docker build -t servera-push .
docker run -v push-data:/data -v ./AuthKey.p8:/key.p8:ro \
  -e PUSH_APNS_KEY=/key.p8 -e PUSH_APNS_KEY_ID=… -e PUSH_APNS_TEAM_ID=… -p 8080:8080 servera-push
```

Put it behind TLS: the app and installations only talk to an `https` relay. `GET /healthz`
answers `ok`.

## The project's relay

The App Store build of the app uses `https://relay.servera.build`. It runs as a Servera service
built from this repository:

- a volume at `/data`, so grants outlive a redeploy;
- `PUSH_APNS_KEY` as a sealed variable holding the PEM, with `PUSH_APNS_KEY_ID` and
  `PUSH_APNS_TEAM_ID`;
- `PUSH_TRUST_PROXY=true`, as the installation's edge sets `X-Forwarded-For`;
- the domain `relay.servera.build`, its DNS record not proxied by a CDN: the per-address limit
  reads the last address in `X-Forwarded-For`, which behind a CDN would be the CDN's.

One relay serves both Apple environments and both apps: each grant says whether its token is
`sandbox` or `production`, and whether it is the iPhone's or the Mac's. One APNs key sends for
both: Apple's keys are the team's, not an app's.

A build of the app for another relay sets `SERVERA_PUSH_RELAY` in the app's `project.yml`.

## Threat model

- **The relay's database leaks**: it holds APNs tokens and grant hashes. A token alone does not
  let anyone push (that needs the APNs key); a hash cannot be turned back into a grant.
- **The APNs key leaks**: anyone could send the app notifications with any text, but not read or
  forge sealed ones (the extension shows only what opens with the phone's key; anything else reads
  "New notification"). Revoke the key in the developer account and deploy a new one.
- **A grant leaks** (from an installation's database, with the phone's public key beside it):
  its holder can send that one phone notifications as if from that installation, within the
  limits, until the phone unpairs or the installation revokes it. The installation keeps grants
  sealed with its secret key, as it keeps every other secret.
- **Spam**: per-grant and per-address limits; Apple's own limits behind them.

## Development

```sh
go test ./...
PUSH_DEV_OUTBOX=outbox go run .
```

Each notification lands in `outbox/` as an `.apns` file; `xcrun simctl push booted build.servera.app <file>`
delivers it to a simulator, through the app's notification service extension.

## License

Apache-2.0
