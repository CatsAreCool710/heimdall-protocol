# Logging in

How people and apps prove who they are to a Heimdall server. Everything
here is optional except the password, and even that can be skipped once a
passkey or another logged-in device is set up.

## Passwords: OPAQUE

Every password is checked with OPAQUE (RFC 9807), through the opaque-ke
library, in `crates/heimdall-opaque`:

- Ciphersuite: ristretto255 for the OPRF and the key exchange, Triple-DH
  with SHA-512, and Argon2id as the key-stretching function, with 19 MiB
  of memory, 2 passes and 1 lane (Argon2 version 0x13). The context string
  is `Heimdall password login, version 1`; the credential identifier is the
  account name's comparison key (PRECIS UsernameCaseMapped, `user_key` in
  `heimdall-proto`), so every spelling that finds the account reaches its
  record.
- Passwords are 8 to 256 characters. The apps and the web pages check
  that; the server never sees the password to check it.
- The server has one OPAQUE key, made the first time it starts and kept in
  its database (setting `opaque_server_key`). Back the database up: no
  password works without that key. `heimdall-server config check` shows
  its fingerprint.

The steps, on the WebSocket or QUIC connection (the account messages in
`heimdall-proto`; OPAQUE messages are base64url):

1. Sign-up: the app sends `signup_start` (name, OPAQUE registration
   request, invitation and note); the server checks the name and the
   sign-up setting first, then answers `signup_challenge`; the app sends
   `signup_finish` with the record. The server keeps the record.
2. Login: `login_start` (name, OPAQUE credential request); the server
   answers `login_challenge`, a made-up one if the account does not exist,
   so the answers do not show which names exist. The app finds out here
   whether the password was right; if it was, it sends `login_finish`,
   which proves it to the server. A wrong password and an unknown name
   look the same.
3. If the account has a second factor on, the server answers
   `second_factor_needed` and waits for `login_code`: a code from the
   authenticator app or a backup code. A wrong code is asked again, with
   why; the third ends the login.
4. Changing the password: `change_password_start` carries both a login
   with the current password and a registration of the new one;
   `change_password_finish` proves the first and gives the new record.
   Every other login of the account ends.

Each login start counts toward the limits on failed logins, per address
and per account name, and is taken back when the login turns out right.

The web pages that take a password (log in, sign up, the password page)
run the same Rust code compiled to WebAssembly, loaded from the server
with Subresource Integrity, under a Content-Security-Policy that allows
only that script and only on those pages. Without JavaScript they say so
and offer logging in with the app instead.

Accounts made before OPAQUE have no record: an admin sets their password
again with `heimdall-server user passwd NAME`.

## Second factors

Both are off until the person turns them on, on the account page or in
the apps.

- **Authenticator app** (TOTP, RFC 6238, through totp-rs): SHA-1, 6
  digits, 30 seconds, and a code from the step before or after is taken
  too, for a clock a little off. A code is taken once. The secret is shown
  as text in groups of four and as an `otpauth://` link and QR code.
- **Passkeys** (WebAuthn, through webauthn-rs): added on the web password
  page; they need user verification. A passkey logs in on the web on its
  own, with no name or password, and needs no second factor. Apps log in
  with a passkey through the browser (below).
- **Backup codes**: ten, made when the first second factor is turned on,
  shown once and stored hashed. Each works once, in place of a code.
  `heimdall-server user second-factor-off NAME` turns everything off for
  someone who lost it all.

## Letting an app in through the browser

Apps can log in without the password ever passing through them, with
OAuth 2 (`/.well-known/oauth-authorization-server`):

- On the same computer, the authorization code flow with PKCE, coming back
  to `http://127.0.0.1:PORT/callback` on a port the app picks (RFC 8252,
  7.3). The old copy-the-code address (`urn:ietf:wg:oauth:2.0:oob`) is
  gone.
- Anywhere else, the device authorization grant (RFC 8628): the app gets
  an 8-letter code (like `BCDF-GHJK`, letters that cannot spell words or
  be mistaken for each other) and an address, `/device`; the person opens
  it on any device, logs in, and approves the app. The code lasts 15
  minutes; the app asks every 5 seconds.

Either way the app gets a token for the scopes approved, and logs in to
the WebSocket with `token_login`.

## Letting a browser in from the app

The other way round, for a browser without JavaScript or without the
password at hand: the web page "log in with the app" shows a code, and an
app already logged in as the person approves it (`security` request
`approve_browser`, or `account approve CODE` in the terminal apps). The
browser then continues, logged in.
