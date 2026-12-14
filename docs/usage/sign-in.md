# Signing in and tokens

How people sign in to the console and the API, how programs (apt, CI
jobs, the `pkgpod` command) use tokens instead, and what pkgpod asks
before it deletes something for good. Setting sign-in up for a whole
server (the two-step policy, sign-in integrations, group rules, the
emergency exits) is in [Running pkgpod](../operations.md#sign-in).

On this page the console and the API are at
`https://pkg.example.org:8090`, which is also the server's
`console_url`, and `ppa` is a hosted Debian repository served at
`https://pkg.example.org/ppa/`. Which way in works where is in [What
works where](#what-works-where) at the end.

## Ways to sign in

A person signs in to the console in one of two ways:

- with a password: pkgpod's own, or a directory's where the server has
  an LDAP integration ([Directory passwords](#directory-passwords)).
  Two-step sign-in adds a second step after it
  ([Two-step sign-in](#two-step-sign-in));
- through an account at another service the server offers on its login
  page (Google, GitHub, Gitea or Forgejo, an OpenID Connect provider),
  once that account is linked to theirs here ([Linked
  accounts](#linked-accounts)).

Programs do not sign in: they send a token with each request
([Tokens](#tokens)). `pkgpod login` saves one for the `pkgpod`
command ([The pkgpod command](#the-pkgpod-command)).

## Passwords

The console's login form takes a user name and a password. The same
password makes a login token for the `pkgpod` command (`POST
/api/v1/login`, `pkgpod login -u`), and, for an account without a
second step, it may be sent with Basic authentication to the API and
to package clients' addresses. An account that signs in in two steps
or at a directory is refused there: its programs use tokens.

Change yours under My account, Password (Current, New, Again), or with
`pkgpod user passwd`. Your console sessions end, this one too (log in
again); your tokens keep working unless you tick "Delete my tokens too"
(`--revoke-tokens`). A
server admin sets someone's password from People (Reset…, `pkgpod user
set <user> --password`): that logs them out everywhere and deletes
their tokens, as for a password that may have leaked, unless
`--keep-tokens`.

Who has no password here (an account made at its first sign-in through
another service) sets one under My account, Password, with "Set
password": it asks for no current one, but one of their second steps
if they sign in in two steps (a code, or a touch of their key), so that
a browser left signed in sets no password. Who signs in with a
directory's password has no Password section: the password is the
directory's, and changes there.

Password logins slow down and lock after failures: from the third
wrong one in a row the answer waits a second, doubling up to 8; after
more than ten, that user's password logins from that client are locked
for 15 minutes, answered 429 with `Retry-After`, the right password
too. A name that is no user's is answered the same. A right password
clears the count. Tokens are never counted nor locked, so CI jobs and
clients with tokens go on working. Without the server setting
`trusted_proxies`, failures count for the user from every address at
once ([Behind a reverse
proxy](../operations.md#behind-a-reverse-proxy)). A lock is in the
audit log (`login lock`) and kept across a restart; a server admin
lifts it (`DELETE /api/v1/users/<user>/locks`, or on the server's
machine `pkgpod admin unlock <user>`).

## Two-step sign-in

After the password, a second step shows that it is you: a six-digit
code from an authenticator app on your phone, or a touch of a security
key (a USB or NFC key, or a phone or laptop that keeps a passkey).
Recovery codes stand in for either when you have lost them.

Turn it on under My account, Two-step sign-in:

- **Authenticator app**, Set up…: scan the QR code with the app (or
  type the key under it into the app), type the code it shows, and
  Turn on. The code to scan is this browser's alone, for 10 minutes;
  after that, or from another browser, Set up… shows a new one.
- **Security keys**, Add a security key: give it a name that tells your
  keys apart, press Register, and touch the key (or choose it in the
  window your browser opens). Security keys need the server's
  `console_url`: a key is bound to the console's host name, and none is
  offered without it.

You may have both, and several keys. With your first second step,
whether an app or a key, the console shows ten **recovery codes** on a
page of their own, "Save your recovery codes": Copy them or Download
as a file, tick "I have put them somewhere safe", then Continue. They
are not shown again. Each signs you in once in place of a code or a
key; My account says how many are left.

When the server asks a second step of you (its `two_factor` setting
names server admins, or everyone who signs in with a password) and you
have none yet, your next sign-in goes to "Turn on two-step sign-in"
first: the app's QR code, or "Use a security key instead", then your
recovery codes. That session does nothing else, for 5 minutes, and
until you finish, your password works for nothing else: apt, docker,
npm and pip need a token, and `pkgpod user passwd` (a token and the
current password) is refused; change it in the console once two-step
sign-in is on.

Signing in, the page after the password asks for one of: Use a
security key; Code from your authenticator app; or, under "Use a
recovery code", one of your codes. It waits 5 minutes. Wrong codes are
counted and locked as wrong passwords are, apart from them, and for you
from every address as well as from each: more than ten wrong codes in
a row lock your code step for 15 minutes wherever it is asked from
(the six digits of a code leave no room for a try budget per address).
Only someone who has your password reaches it; a server admin lifts the
lock as a password's.

Changing it asks for a step you have now (a code from the app, a
recovery code, or a touch of a key) before it turns the app off,
removes a security key, makes new recovery codes, or adds another
step: Set up… and Add a security key ask it first once you have one,
so that someone who got hold of your signed-in browser cannot add a
step of their own and use it in place of yours. New recovery
codes replace all the old ones, and are shown once on the same "Save
your recovery codes" page. Removing your last second step turns
two-step sign-in off, and your recovery codes stop working; while the
server asks a second step of you, the last one cannot be removed.
Moving to a new phone: turn the app off, then set it up again. Keys
can be renamed (Rename…), to tell them apart.

Lost your phone and your key: a server admin turns your two-step
sign-in off (People, your name, Turn off…; `pkgpod user reset-2fa
<user>`), which is audited. If no server admin can sign in, it is done
on the server ([Emergency exits](../operations.md#emergency-exits)).

What it changes elsewhere:

- Your password no longer works with Basic authentication. The API and
  package clients (apt, docker, npm, pip, and the others) answer it
  401, code `token_required` (`This account signs in in two steps or at
  a directory: use a token instead of the password.`), even a right
  one. Give them a token ([Tokens](#tokens)); the tokens you have are
  not affected.
- `pkgpod login -u` asks for the code from your app, or a recovery code
  ([The pkgpod command](#the-pkgpod-command)).
- Signing in through a linked account is not asked a second step here:
  that service asks its own, if it has one.

Through the API, two-step sign-in is one's own and only a console
session's: never a token's, nor a password's sent with Basic, so a
token that leaks cannot turn it off. `GET /api/v1/me/two-step` says
what is on; `POST /api/v1/me/totp` and `POST /api/v1/me/totp/confirm
{code}` set an app up and turn it on (from the same session, within 10
minutes); `POST /api/v1/me/keys/options` gives what the browser's
`navigator.credentials.create()` takes, and `POST /api/v1/me/keys
{name, client_data_json, attestation_object}` registers the key it
made; `PATCH /api/v1/me/keys/<id> {name}` renames one. `DELETE
/api/v1/me/totp`, `DELETE /api/v1/me/keys/<id>` and `POST
/api/v1/me/recovery-codes` each take a current step: an app's or a
recovery `code`, or a security key's answer to `POST
/api/v1/me/keys/challenge` (`GET /api/v1/openapi.json` describes the
fields); so do `POST /api/v1/me/totp` and `POST /api/v1/me/keys/options`
once a second step is on. The first second step makes the recovery
codes.

## Linked accounts

The login page has a "Continue with <name>" button for each service
the server offers. That service says who signed in by its own id of
the account, and the account must be linked to yours here: link it
under My account, Linked accounts ("Link <name>"), signing in there
once. An e-mail address never links accounts. A sign-in this way is a
full console session, never asked a second step here.

An account no one here is linked to is refused: `No account is linked
to this <name> account. Sign in another way and link it under My
account.` Where the server lets new people in through that service, a
user is made instead, of the service's user name, with no password and
no rights until given some or put in a team by a group rule; the name
taken already is refused (`... the user name <name> is taken here. If
it is yours, sign in another way and link it under My account;
otherwise ask a server admin.`). The way to the service and back is
bound to the browser that began it, for 10 minutes, so a link to the
end of someone else's sign-in leads nowhere.

My account lists your linked accounts, each with your name there and
when it was linked and last used. Unlink… asks first, and you may link
it again. The Unlink of your only way to sign in is off, with the
reason under it: set a password, or link another account, first (the
server refuses it too, 409). A server admin may unlink anyone's, even
their last way in: the person then cannot sign in until it is linked
again or they are given a password, and the console says so before
and after.

```sh
pkgpod user identity list                 # yours
pkgpod user identity list alice           # a user's (server admins)
pkgpod user identity delete 3             # unlink one of yours (--user alice: hers)
```

The API: `GET /api/v1/me/identities`, `DELETE
/api/v1/me/identities/<id>`; a server admin's `GET` and `DELETE` of
`/api/v1/users/<user>/identities[/<id>]`, whose unlink answers
`no_way_in` (and `pkgpod user identity delete <id> --user <user>` warns)
when it left the user no way to sign in. Unlinking yours takes all
your rights: a session, your password, or a token of role admin that
names no repository (`pkgpod login -u <user> --admin`); the token
`pkgpod login` makes, which writes, unlinks nothing (403).

## Directory passwords

Where the server has an LDAP integration, the login form says so in a
line under it, and people of that directory type their directory user
name and password there, or give them to `pkgpod login -u`. The server
asks the directory each time; a user of it has no password here, and
changes it at the directory (pkgpod refuses to set one, 403). The
server's `two_factor` asks them a second step as it asks anyone who
signs in with a password, and they may turn one on under My account.

A directory's password never works with Basic authentication: pkgpod
does not ask the directory for each request apt or docker makes. Such
a password sent with Basic is refused, and package clients use a token.

A directory takes a name in any case, and many take it with spaces
around it, so pkgpod counts wrong passwords of `Alice` or `alice ` as
`alice`'s and locks them with hers ([Passwords](#passwords)), and the
lock of the user the directory signs in holds whatever name was typed.
A name no user may have (with a space inside, say) is refused without
asking the directory.

Where the directory lets nobody new in, a person a server admin made
links their entry under My account, Linked accounts: "Link <name>…"
asks for their user name and password at the directory, counted with
the login form's wrong passwords of that name, and refuses an entry
linked to someone else. They then sign in with their name here and the
directory's password. Linking drops their password here, as a
directory's user has none: it asks for that password first (or, if
they sign in in two steps, a step they have now, as it does of one with
no password), and their console sessions end, so they log in again;
their tokens keep working.

A server admin may give a directory's user a password here (People,
"Give her a password here instead…"). They then sign in with it,
without the directory, and leaving the directory no longer locks them
out.

## Where you are signed in

A console session lasts 12 hours. My account, Where you are signed in,
lists each browser signed in as you: the browser, the address it came
from, how it signed in (password and authenticator app, a linked
account, ...), and when it was last used, this one marked. Log out
ends one; Log out everywhere else ends all but this one. A token is no
session: tokens are listed under Tokens.

A server admin logs a person out everywhere from People (Log out
everywhere). The API: `GET /api/v1/me/sessions`, `DELETE
/api/v1/me/sessions/<id>`, `DELETE /api/v1/me/sessions` (all but the
one asking; asked with a token, all), and `DELETE
/api/v1/users/<user>/sessions` (server admins).

## The pkgpod command

`pkgpod login` saves the server's address and a token in
`~/.config/pkgpod/client.json` (under `$XDG_CONFIG_HOME` when it is
set), and every other command sends that token. There are four ways:

```sh
pkgpod login --url https://pkg.example.org:8090             # paste a token
pkgpod login --url https://pkg.example.org:8090 -u alice    # password, then the second step
pkgpod login --url https://pkg.example.org:8090 --device    # approve a code in the console
pkgpod login --url https://pkg.example.org:8090 --oidc      # a CI job, by a trust rule
```

- **A token pasted** (no `-u`): make one in the console, under My
  account, Tokens ([Making a token](#making-a-token)), and paste it;
  the CLI checks it with the server and saves it. This works for
  everyone, whatever way they sign in.
- **A password** (`-u <user>`): the CLI asks for it, then, for an
  account that signs in in two steps, for the code from the app or a
  recovery code. With `--password-stdin` the password comes from stdin
  and the code from `PKGPOD_OTP`. The server makes a **login token**,
  named `cli <host name>`, that writes at most, for 90 days; with
  `--admin`, one of role admin, as the commands of an admin (of the
  server or of a repository) need. A key-only account has no code to
  type here but a recovery code: paste a token instead. An account with
  no password (linked accounts only) pastes a token too.
- **A device code** (`--device`), on a host with no browser, without
  typing a password there: see [Device login](#device-login).
- **A CI job's OIDC token** (`--oidc`), exchanged as a trust rule
  allows: see [Trusted publishing](README.md#trusted-publishing-ci).

A token makes no login token: only a password does. A login token
appears in `pkgpod token list` as of kind `login`; log in again when it
ends. The CLI warns on stderr, with each command, of a token that ends
within 7 days (unless it was made to last a week or less). With
`--destroy` (and `-u`), the login token may also delete for good, and
lasts a day: `pkgpod login -u alice --admin --destroy` before deleting
a repository, say ([Delete for good](#delete-for-good)).

### Device login

On a host with no browser, `pkgpod login --device` prints an address
of the console (`<console_url>/device`) and a code such as
`BCDF-GHJK`, then waits. Whoever opens that page signed in, and types
the code, sees the device's name and where and when it asked, and
approves or denies it. "Approve only a device you started this on
yourself": it gets a login token of the approver's that uploads to
every repository they can, for 90 days, named `device <host>` and
listed under their Tokens (delete it there to cut the device off). A
code works once and for 10 minutes; one address has at most 20 under
way at once (where pkgpod knows it: see `trusted_proxies` in
operations). A server admin turns device login
on (Server, Sign-in, Devices; `pkgpod settings set --device-login true`);
it needs `console_url`. Off, the page says so, and the device's owner
pastes a token instead.

## Tokens

A token is a password for programs: apt, CI jobs, the `pkgpod`
command. It belongs to the user who made it and can do at most what
that user may, limited to the repositories it names (all, if none) and
to its role, the most it may do:

| Console | CLI | It may |
| --- | --- | --- |
| Read | (the default) | install and download |
| Upload | `--write` | also publish, and remove versions: what can be undone |
| Manage | `--admin` | also the settings and access of the repositories you manage; with no repository named, all a server admin does, if you are one |

A token is shown once: `pkgpod_` and 36 letters and digits, the last
six a checksum of the others (a mistyped token is refused as no token;
[Security notes](../operations.md#security-notes) give the shape).
Package clients send it as a password with Basic authentication (user
name `token`; your own user name and `__token__` work too), or as
`Authorization: Bearer <token>`. What a token of each role does, and
what becomes of tokens when their user's rights change, is in [Users,
tokens and rights](README.md#users-tokens-and-rights).

### Making a token

In the console, My account, Tokens (or People), Make a token: its name
(say what uses it), what it is for ("A program or a machine", or "Many
hosts that install from here": a master token), what it can do at most
(Read, Upload, Manage), the repositories (none ticked: every one you
may use, now and later), and when it expires. "It may also delete for
good" is offered with Manage only, and only to who may delete for good
([Delete for good](#delete-for-good)); ticking it sets Expires to 7
days, which you may change. The token is shown once; How to install,
on a repository's page, makes one for that repository and puts it in
the commands it shows.

```sh
pkgpod token create apt --repos ppa                    # read ppa only
pkgpod token create ci --repos ppa,files --write       # upload to those two
pkgpod token create nightly --write --expires 30d
pkgpod token create ops --admin --expires 7d       # as you: admin where you are one
pkgpod token list            # --all: everyone's (server admins)
pkgpod token delete <id>
```

`--expires` takes whole days, 1 to 36500 (`30d`, or `30`); left out,
the token never expires.
`--repos` names repositories you may read (another name is answered
404, as one that is not there), each whole or as `<repo>:<prefix>/`
([Security notes](../operations.md#security-notes)). A token makes no
token that may do more than itself; a token of role admin is made with
your password, a console session or such a token (`pkgpod login -u
<user> --admin`).

### Master and host tokens

Many machines that install from the same repositories each get a token
of their own from one **master token**, so that one machine's token
can be deleted without touching the others, and the token list says
which machine last used which.

In the console, Make a token, "Many hosts that install from here",
with the repositories they read. A master token reads nothing itself,
and never deletes for good: it is refused everywhere as a wrong token
except where a host trades it for a token of its own, which reads what
the master names until the master expires at the latest. The console
shows the command for the hosts with the token; from the CLI:

```sh
pkgpod token create apt-hosts --master --repos ppa --expires 90d
```

On each host, with the master token in the environment (it is not
stored there), `pkgpod token host` prints that host's token; with
`--apt-auth` and the repository's address, an apt `auth.conf.d` file
holding it:

```sh
PKGPOD_URL=https://pkg.example.org:8090 PKGPOD_TOKEN=<master token> \
  pkgpod token host "$(hostname)" --apt-auth https://pkg.example.org/ppa/ \
  | sudo install -m 600 /dev/stdin /etc/apt/auth.conf.d/pkgpod-ppa.conf
```

The file it writes:

```
# /etc/apt/auth.conf.d/pkgpod-ppa.conf (owned by root, mode 0600)
machine https://pkg.example.org/ppa
login token
password pkgpod_...
```

apt then reads `ppa` with the host's own token
([deb](deb.md#clients)). Asking again from the same host replaces its
token, and the one before stops working. The console lists each
master's hosts under it, each with when and from where it last read;
"Delete…" on one host cuts that host off (running the command there
again gives it a new token), and deleting the master deletes all its
hosts' tokens with it (the console asks first, naming each host, as
for what cannot be undone). The console makes no host token itself.

### Taking care of tokens

- **Give each use its own token**, with only the repositories and the
  role it needs, and an expiry. A token that may delete for good is
  for the day you need it.
- **Ending tokens are told of**: on their owner's console home (a
  master's with how many host tokens end with it, and a host token
  that ends before its master on its own), in `GET /api/v1/me`
  (`expires`), by the CLI on stderr, and to the webhooks of every
  repository that take event `token`, 14, 7 and 1 days before, once
  each.
- **Last use**: the token list says when each token was last used and
  from which address.
- **Unused tokens go**: where a server admin sets `token_idle_days`,
  the nightly cleanup deletes users', masters' and hosts' tokens that
  nobody used for that many days (one never used counts from when it
  was made; a master counts its hosts' use). Trust rules' and
  repositories' tokens are left alone. Each is in the audit log.
- **Access review**: Review access lists everyone and everything that
  can reach a repository, and when each last used it (server admins:
  every repository, and the address each token was last used from; a
  repository's admins: theirs, without addresses): grants, team
  members, tokens, trust rules and hooks. Flags mark what looks
  forgotten: Never used, Unused 90+ days, Never expires, No second
  step (an admin who signs in without one). Flagged shows those alone,
  All the rest too, and each row has its action (Delete…, Remove…,
  Open it). Download as CSV saves the list, in the page's words
  (where each reaches: a repository, or every repository). From a
  terminal, `pkgpod access review [REPO]`; the API, `GET
  /api/v1/access-review[?repo=]`.
- **Someone who leaves**: a server admin's Lock out…, on the person in
  People, shows what it does, then does it at once: the person cannot
  sign in, their browsers are logged out, their tokens (a master's
  hosts' too) and the device logins they approved are deleted for
  good, and they leave the teams a group rule put them in (teams they
  were put in by hand are kept). Their linked accounts stay linked
  while they are locked out, so that signing in with one is refused,
  and a service that lets new people in makes no new account of it.
  It names, and leaves as they are, the trust rules that act as them
  and the repositories they alone manage, each with a link to fix it.
  A sign-in, a device's login or a link under way as they are locked
  out leaves them no session or token, then or once let back in.
  "Let back in" gives back signing in alone: deleted tokens do not
  come back, and it unlinks their linked accounts, which they link
  again. One with no password here is then left with no way to sign
  in: the console says so before and after, the API's answer has
  `no_way_in: true` and `pkgpod user set <user> --disabled false`
  prints a warning; give them a password, then they link their
  accounts again. The last server admin who can sign in is not locked
  out.
  From a terminal: `pkgpod user offboard <user>`, which shows the same
  plan and asks (`--yes`: without asking); the API, `GET` (the plan)
  and `POST` (done) `/api/v1/users/<user>/offboard`.

## Delete for good

Most changes in pkgpod can be undone: a removed package is in the
versions kept, a rollback goes back. These cannot, and pkgpod calls
them "delete for good" on screen (the CLI and the API say "destroy"):

- deleting a repository, a version of a file (`pkgpod history rm`),
  or an upload held for review (Reject…);
- keeping fewer versions (a lower `keep_versions` or `keep_days`, a
  mirror's versions turned off, a `file_history` rule that keeps
  fewer) when that deletes some now;
- deleting a user, a team or a signing key, or replacing a key;
- keeping fewer days of records (`audit_days`, `jobs_days`,
  `downloads_days`);
- removing a sign-in integration that has linked accounts or team
  places its group rules gave.

**Who may.** Deleting a repository is for server admins. Within a
repository (a file's version, a held upload, fewer versions), server
admins and the repository's admins whose access may delete for good:
"Can manage" may, "Can manage, not delete for good" may not. The rest
(users, teams, keys, records, sign-in integrations) is the server
admins'. One who may not is refused (403, code `destroy_required`)
before anything is said of what would go, and the console turns off
in advance the buttons it knows they may not use, with the reason
under each; a change whose loss depends on what is saved (fewer
versions) is refused after Save, as "Not saved".

Giving access: "Can manage" (`pkgpod grant set <repo> user:<name>
admin`) may delete for good; "Can manage, not delete for good" (`grant
set ... admin --no-destroy`, `destroy: false` on the API) may not, and
`pkgpod grant list` shows it as `admin (no destroy)`. Only one who may
delete for good there gives "Can manage": the console offers the other
alone to anyone else, and the server refuses it with 403
`destroy_required`.

**It is asked first.** The console shows what would go, as the server
counts it, in a dialog: the versions, files and their size, the
grants, tokens and team places, the first of their names, and "This
cannot be undone". Deleting a repository asks you to type its name.
Where there is a way back, the dialog offers it beside the button:
"Lock out instead" for a user, "Turn off instead" for a sign-in
integration. The API answers the first call 428, code
`confirm_required`, with what would be lost (`loss`: its `names`, and
what each kind counts) and an id (`confirm`); the same call with
`?confirm=<id>`, by the same caller within 10 minutes, does it, once.
The CLI shows what goes and asks; `-y` does it without asking (with no
terminal or with `--no-input`, and no `-y`, nothing is done: exit 2).

**Tokens.** A console session may delete for good as its user may; a
token only if it was made to:

- in the console, Make a token with Manage and "It may also delete for
  good" (its expiry set to 7 days);
- `pkgpod login -u <user> --admin --destroy`: a login token for a day;
- `pkgpod token create <name> --admin --destroy`, sent with a token
  that may itself (after `pkgpod login -u <user> --admin --destroy`);
- on the server's machine, `pkgpod admin token --user <user> --admin
  --destroy` ([Emergency exits](../operations.md#emergency-exits)).

The token list shows such a token's role with `+destroy`
(`admin+destroy`; in the console, Deletes for good). A trust rule's, a
repository's, a master and a host token never may. Every place that
deletes for good wants a token of role admin too, so destroy is asked
for with role admin alone: with read or write it is refused (400,
"destroy needs an admin token"), and the CLI's `--destroy` wants
`--admin`.

## What works where

How each way in fares at each place: the console, the API (`/api/v1`
on the management listener), `pkgpod login`, and package clients at a
repository's address (apt, docker, npm, pip, ... with Basic or Bearer).

| Who, with what | Console | API | `pkgpod login` | Package clients |
| --- | --- | --- | --- | --- |
| Password, no second step | Signs in | `POST /api/v1/login`; Basic | `-u` | Basic |
| Password and a second step | Signs in after the second step | `POST /api/v1/login` with `code`; Basic refused, 401 `token_required` | `-u`, then the code | Refused: a token |
| Password, a second step asked but none set up | Turning one on, nothing else | `POST /api/v1/login` 403 `second_factor_setup`; Basic 401 `token_required` | Refused: set one up in the console | Refused: a token |
| Directory (LDAP) password | Signs in (and the second step where it has or is asked one) | `POST /api/v1/login`; Basic refused | `-u` | Refused: a token |
| Linked account (Google, GitHub, Gitea, Forgejo, OpenID Connect) | "Continue with" | No | No: a pasted token or `--device` | No |
| A token of a user | No | Bearer or Basic | Pasted (no `-u`) | Basic or Bearer |
| A master token | No | Only `POST /api/v1/tokens/host` | No: `pkgpod token host` | No |
| A host's token | No | Reads what its master names | Pasted | Reads what its master names |
| A device code | Approved at `/device` | `POST /api/v1/device`, `/device/token` | `--device`: a login token that uploads | No |
| A CI job's OIDC token | No | `POST /api/v1/oidc/token` | `--oidc` | Through the token it gets |
| A user locked out (disabled) | Refused | Refused, tokens too | Refused | Refused, tokens too |

A password that is wrong, of a name that is no user's or of a user with
no password, is answered alike everywhere. Signing in with a password
is counted and locked after failures ([Passwords](#passwords)); a
token never is.
