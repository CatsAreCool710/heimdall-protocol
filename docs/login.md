# Logging in

This page describes how people and apps prove who they are to a Heimdall
server. A password is needed, and the rest is optional. Once a passkey
or another logged-in device is set up, a login can skip the password.

## Passwords: OPAQUE

Every password is checked with OPAQUE (RFC 9807), through the opaque-ke
library, in `crates/heimdall-opaque`. The password never leaves the
device, not even when the account is made. The server keeps a
registration record it cannot learn the password from, and a login
proves the password without sending it.

- The cipher suite is ristretto255 with SHA-512 for the OPRF (RFC 9497),
  Triple Diffie-Hellman on ristretto255 with SHA-512 for the key
  exchange, and Argon2id for key stretching: version 0x13, 19 MiB of
  memory, 2 passes and 1 lane (`KSF_MEMORY_KIB`, `KSF_PASSES`,
  `KSF_LANES`). The app runs Argon2id, never the server.
- The context string is `Heimdall password login, version 1` (`CONTEXT`).
- The credential identifier is the account name's comparison key
  (`user_key` in `heimdall-proto`, PRECIS `UsernameCaseMapped`), so every
  spelling that finds the account reaches its record.
- Passwords are 8 to 256 characters (`MIN_PASSWORD_CHARS`,
  `MAX_PASSWORD_CHARS`). The apps and the web pages check that. The
  server never sees the password, so it cannot.
- The server has one OPAQUE key, made the first time it starts and kept
  in its database. Back the database up: no password works without that
  key. `heimdall-server config check` shows the key's fingerprint.

Guessing a password needs the server's help for each guess, online and
rate limited, or a stolen database together with the server's OPAQUE
key. Even then, every guess costs an Argon2id run.

### The steps

These are account messages in `heimdall-proto`, on the QUIC or WebSocket
connection. OPAQUE messages are base64url.

1. **Sign-up.** The app sends `signup_start` with the name, the OPAQUE
   registration request, an optional server invitation and an optional
   note for the admins. The server checks the name and the sign-up
   setting first, then answers `signup_challenge`. The app sends
   `signup_finish` with the registration record, which the server keeps.
   The answer is `welcome`, or `signup_pending` when an admin must
   approve the account first. The connection then closes.
2. **Login.** The app sends `login_start` with the name and the OPAQUE
   credential request. The server answers `login_challenge`. For an
   account that does not exist, it makes one up, so its answers do not
   show which names exist. The app learns here whether the password was
   right. If it was, the app sends `login_finish`, which proves it to the
   server. A wrong password and an unknown name get the same error.
3. **Second factor.** If the account has a second factor on, the server
   answers `second_factor_needed` and waits for `login_code`: a code from
   the authenticator app, or a backup code. `totp` says whether the
   account has an authenticator app. Without one (passkeys only), an app
   logs in through the browser instead, or with a backup code. A wrong
   code is asked for again, with `problem` saying why. The third wrong
   code ends the login.
4. **Changing the password.** `change_password_start` carries both a
   login with the current password and a registration of the new one.
   The server answers `password_challenge`. `change_password_finish`
   proves the current password and gives the new record. Every other
   device and browser of the account is logged out. This connection
   stays, and `password_changed` gives it a new device token if it had
   one.

Each login start counts toward the limits on failed logins, per address
and per account name, and is taken back when the login turns out right.

### On the web pages

The web pages that take a password (log in, sign up and the password
page) run the same Rust code compiled to WebAssembly. The server serves
it with Subresource Integrity, under a Content-Security-Policy that
allows only that script and only on those pages. Without JavaScript,
the pages say so and offer logging in with the app instead.

Accounts made before OPAQUE have no record. An admin sets their password
again with `heimdall-server user passwd NAME`.

## Second factors

Both are off until the person turns them on, on the account page or in
the apps (`security` requests).

- **Authenticator app** (TOTP, RFC 6238): SHA-1, 6 digits and 30-second
  steps. A code from the step before or after is taken too, for a clock
  a little off. Each code is taken once. The secret is shown as base32
  text in groups of four, and as an `otpauth://` link and QR code. It is
  on only once the person confirms it with a code (`totp_start`, then
  `totp_confirm`).
- **Passkeys** (WebAuthn): added on the web password page, and they need
  user verification. A passkey logs in on the web on its own, with no
  name or password, and needs no second factor. Apps log in with a
  passkey through the browser (below).
- **Backup codes**: ten, made when the first second factor is turned on,
  shown once and stored hashed. Each works once, in place of a code.
  `new_backup_codes` replaces them. `heimdall-server user
  second-factor-off NAME` turns everything off for someone who lost it
  all.

## Letting an app in through the browser

An app can log in without the password ever passing through it, with
OAuth 2. The server's authorization server metadata is at
`/.well-known/oauth-authorization-server` (RFC 8414).

- On the same computer, the app uses the authorization code flow with
  PKCE, coming back to `http://127.0.0.1:PORT/callback` on a port it
  picks (RFC 8252, section 7.3). The server refuses the old
  copy-the-code address, `urn:ietf:wg:oauth:2.0:oob`.
- Anywhere else, the app uses the device authorization grant (RFC 8628).
  It gets an 8-letter code, such as `BCDF-GHJK`, and the address
  `/device`. The letters are consonants that cannot spell words or be
  mistaken for each other. The person opens the address on any device,
  logs in and approves the app. The code lasts 15 minutes, and the app
  asks every 5 seconds.

Either way the app gets a token for the scopes approved, and logs in on
the connection with `token_login`.

## Letting a browser in from the app

This works the other way round, for a browser without JavaScript or
without the password at hand. The web page "log in with the app" shows a
code, valid for 15 minutes. An app already logged in as the person
approves it: the `security` request `approve_browser`, or `account
approve CODE` in the terminal apps. The browser then continues, logged
in.

## A login for another device

An app can ask for a one-time login for another device of the account
(`login_link`, answered by `login_token`). The token works once, within
the seconds the answer gives. The app makes it a
`heimdall://login?address=...&server=...&token=...` link, which a phone
can scan from the desktop. Anyone who has the link can log in as the
account. Only the person's own
Heimdall apps may ask for one, not other apps logged in through OAuth.
