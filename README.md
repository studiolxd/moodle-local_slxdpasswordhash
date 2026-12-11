# Password hashing (`local_slxdpasswordhash`)

Español: [README.es.md](README.es.md)

Moodle local plugin (5.3, beta version 0.1.0) by Studio LXD that stores passwords with **Argon2id** (or bcrypt)
instead of the core's SHA-512 crypt with 10,000 rounds, **without changing the core**. Existing accounts keep logging
in with their password, and their hash is replaced with the new one the next time they log in. It is generic: it ships
no data or texts of any organisation.

## Requirements

- Moodle 5.3 (`$plugin->requires = 2026100500`, `$plugin->supported = [503, 503]`).
- PHP 8.3 or later **with Argon2id** (`password_algos()` must include `argon2id`; PHP has it when built with
  libargon2 or libsodium, which is the usual case in the Debian/Ubuntu packages, Homebrew and the official Docker
  images). Check it with:

  ```sh
  php -r 'var_dump(in_array("argon2id", password_algos(), true));'
  ```

  Without Argon2id the plugin does not break anything: it uses bcrypt and reports it in the security check.
- No dependencies on other plugins.

## Installation

1. Copy the folder to `public/local/slxdpasswordhash`.
2. Run `admin/cli/upgrade.php` (or *Site administration → Notifications*). The plugin is active as soon as it is
   installed; nothing needs to be configured.

## Configuration

*Site administration → Plugins → Local plugins → Password hashing*:

| Setting | Default | What it does |
|---|---|---|
| **Algorithm** (`algorithm`) | `argon2id` | `argon2id` or `bcrypt`. If Argon2id is chosen and PHP does not support it, bcrypt is used. |
| **Argon2id cost** (`argon2profile`) | `m19t2` (19 MiB, 2 iterations) | One of the equivalent OWASP configurations (46 MiB/1, 19 MiB/2, 12 MiB/3, 9 MiB/4, 7 MiB/5) or the second recommendation of RFC 9106 (64 MiB/3). Always with one lane (p = 1). |
| **bcrypt cost** (`bcryptcost`) | `12` | From 10 (the OWASP minimum) to 14. |

When the algorithm or the cost changes, existing hashes stay valid and are recomputed with the new parameters the next
time each account logs in.

### Why these values

- **Argon2id, 19 MiB, t = 2, p = 1**: the first configuration recommended by the *OWASP Password Storage Cheat Sheet*.
  Each login uses 19 MiB of memory for about 15–20 ms on a current server, which allows many simultaneous logins
  without running out of memory (the PHP default, 64 MiB and t = 4, more than triples the memory per login). One lane
  because it is the only option PHP supports with libsodium, and the one OWASP recommends.
- **bcrypt, cost 12**: above the OWASP minimum (10), and the PHP 8.4 default.
- **Fast hash** (`$fasthash`, which the core uses for bulk user uploads): Argon2id with 8 MiB and t = 1, or bcrypt
  with cost 10. These hashes are replaced with regular ones at the first login.

## How it works

The Moodle 5.3 core gets the password manager with `\core\di::get(\core\authentication\password::class)` (login,
password change and reset, sign-up, user creation and upload, installation…). With the `\core\hook\di_configuration`
hook (`db/hooks.php`), the plugin registers its subclass `\local_slxdpasswordhash\password`:

- **`hash()`**: `password_hash()` with Argon2id (or bcrypt) and the parameters from the settings; the salt is random
  and unique for each hash (PHP generates it). It keeps the core contract: the same maximum length check
  (`MAX_PASSWORD_CHARACTERS` plus the length of the pepper, `exceeds_max_length()`) and the same exception.
- **Peppers** (`$CFG->passwordpeppers`): nothing changes. As in the core, `update()` appends the latest pepper before
  calling `hash()`, and `validate()` tries without a pepper and with each one.
- **`validate()`**: the core validates first (it already upgrades old bcrypt hashes without a pepper and hashes with a
  pepper that is not the latest one). Then, if the password is correct and the stored hash does not use the current
  algorithm and parameters (`password_needs_rehash()`), the plugin replaces it with a new one using the latest pepper.
  Older hashes (`$6$` from the core, `$2y$` from earlier Moodle versions, Argon2id with other parameters) stay valid.
  This replacement does not change the password, so it does not trigger the `user_password_updated` event or delete
  the account's web service tokens (the core does both when it switches pepper or upgrades an old bcrypt hash). It is
  not done for accounts whose authentication method does not store local passwords.
- **`is_legacy_hash()`**: with bcrypt as the algorithm, a bcrypt hash with the current cost was created by the plugin
  (with a pepper), so it is not treated as "legacy"; otherwise the core would rewrite it at every login.
- **bcrypt and the 72-byte limit**: bcrypt ignores everything after the 72nd byte. With bcrypt, a password (pepper
  included) longer than 72 bytes is stored with the core's SHA-512 crypt instead of being truncated. No prehash
  (SHA-256 + bcrypt) is used, because the core could not verify those hashes if the plugin were uninstalled. With
  Argon2id there is no limit.

### Security check

*Site administration → Reports → Security checks* includes **"Password hashing"**
(`local_slxdpasswordhash_passwordhash`; also `php admin/cli/checks.php --filter=local_slxdpasswordhash`):

- **OK**: every account with a local password has a hash with the current algorithm and parameters.
- **Info**: how many accounts still have an older hash (it is replaced when they log in).
- **Warning**: PHP does not support Argon2id and bcrypt is used, or the plugin's password manager is not active
  (caches need to be purged).

The details show a table with the number of accounts by type of hash (current, Argon2id with other parameters, bcrypt,
SHA-512, other). It only counts: it does not show any account data. It does not count deleted accounts or accounts
without a local password (external authentication).

## Limitations

- **Password history** (`passwordreuselimit`, "Password rotation limit"): the core
  (`\core\user::add_password_history()`, a static method called directly from `login/lib.php`,
  `login/change_password.php`, `auth/email` and `auth/ldap`) computes that hash by hand with SHA-512 crypt with 10,000
  rounds and no pepper; it does not go through the password class or offer any hook, and the later events no longer
  carry the plain-text password. The plugin cannot change it without changing the core. The security check mentions
  it when the password history is enabled. (The reuse check uses `password_verify()`, so it would keep working if the
  core changed it.)
- Accounts that do not log in again keep their old hash until they do (or until they change their password). To force
  it, you can require those accounts to change their password.
- With the plugin installed, the **core** PHPUnit tests that check the SHA-512 format
  (`lib/tests/authentication/password_test.php`) fail: the DI container returns the plugin's class. This is expected.
- The DI container is compiled into `localcache/di` when `debugdeveloper` is off: after installing, upgrading or
  uninstalling the plugin, caches must be purged (`upgrade.php` already does it).

## Uninstalling

Uninstalling the plugin **does not lock anyone out**: the core checks every password with `password_verify()`
(`\core\authentication\password::validate()`), which recognises Argon2id, bcrypt and SHA-512 crypt. After
uninstalling:

- Argon2id hashes are still validated (with the peppers, like any non-legacy hash) and the core does not change them.
- bcrypt hashes without a pepper are treated as legacy and recomputed with SHA-512 at the next login.
- New or changed passwords are stored with SHA-512 again.

The plugin creates no tables and stores nothing apart from its three settings.

## Privacy

Implements `null_provider`: the plugin stores no personal data; it only changes the algorithm the core uses to store
the password hash in `user.password`.

## Tests and continuous integration

- **PHPUnit** (`tests/password_test.php`, `tests/check/passwordhash_test.php`, `tests/privacy/provider_test.php`):
  hashing and verification with Argon2id and bcrypt, profiles and costs, fast hash, maximum length with a pepper,
  migration from SHA-512 and old bcrypt (with and without a pepper, with no password change event), algorithm change,
  accounts without a local password, fallback without Argon2id and passwords longer than 72 bytes, the security check
  count, and the privacy provider.
- **GitHub Actions** (`.github/workflows/ci.yml`): `moodle-plugin-ci` on Moodle 5.3 with PHP 8.3 and 8.4, PostgreSQL
  and MariaDB.

```sh
vendor/bin/phpunit --testsuite local_slxdpasswordhash_testsuite
```

## Licence

GNU GPL v3 or later. © 2026 Studio LXD.
