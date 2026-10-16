<?php
// This file is part of Moodle - http://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <http://www.gnu.org/licenses/>.

namespace local_slxdpasswordhash;

use core\exception\moodle_exception;
use local_slxdpasswordhash\local\policy;

/**
 * Password manager that hashes with Argon2id (or bcrypt) instead of the core SHA-512 crypt.
 *
 * It keeps the core contract: the maximum length check (including the pepper length), the peppers (added by
 * update() before calling hash(), and tried by validate()), and the verification of every existing hash, which is
 * done with password_verify() as in the core. On a successful login, a hash that does not match the current algorithm
 * and parameters is replaced.
 *
 * @package    local_slxdpasswordhash
 * @copyright  2026 Studio LXD
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class password extends \core\authentication\password {
    /** @var policy Hashing policy. */
    protected policy $policy;

    /**
     * Constructor.
     *
     * @param policy|null $policy Hashing policy (tests); null uses the site settings
     */
    public function __construct(?policy $policy = null) {
        $this->policy = $policy ?? new policy();
    }

    /**
     * Hashing policy in use.
     *
     * @return policy
     */
    public function get_policy(): policy {
        return $this->policy;
    }

    /**
     * Returns true if the hash is a legacy bcrypt hash, created without pepper.
     *
     * bcrypt hashes with the current cost are produced by this plugin (with the pepper) when bcrypt is the algorithm in
     * use, so they are not legacy: otherwise the core would rewrite them on every login.
     *
     * @param string $hash The stored password hash
     * @return bool
     */
    public function is_legacy_hash(
        #[\SensitiveParameter] string $hash,
    ): bool {
        if (!parent::is_legacy_hash($hash)) {
            return false;
        }
        return !($this->policy->get_algorithm() === policy::ALGORITHM_BCRYPT
            && str_starts_with($hash, $this->policy->get_current_prefix()));
    }

    /**
     * Compare password against hash stored in user object to determine if it is valid.
     *
     * The core checks the hash and the peppers (and updates the hash for legacy hashes or old peppers). Then, if the
     * stored hash does not use the current algorithm and parameters, it is replaced with a new one.
     *
     * @param \stdClass $user (Password property may be updated)
     * @param string $password Plain text password
     * @return bool True if password is valid
     */
    public function validate(\stdClass $user, #[\SensitiveParameter] string $password): bool {
        if (!parent::validate($user, $password)) {
            return false;
        }

        $peppers = $this->get_peppers();
        $pepper = empty($peppers) ? '' : (string) reset($peppers);
        if ($this->needs_rehash($user->password, $password . $pepper)) {
            $this->rehash($user, $password . $pepper, strlen($pepper));
        }
        return true;
    }

    /**
     * Calculate hash for a plain text password.
     *
     * @param string $password Plain text password to be hashed (including any pepper)
     * @param bool $fasthash If true, use cheaper parameters (bulk operations; the hash is upgraded on the next login)
     * @param int $pepperlength Length of the pepper
     * @return string The hashed password
     */
    public function hash(
        #[\SensitiveParameter] string $password,
        bool $fasthash = false,
        int $pepperlength = 0,
    ): string {
        if ($this->exceeds_max_length($password, $pepperlength)) {
            throw new moodle_exception(get_string('passwordexceeded', 'error', MAX_PASSWORD_CHARACTERS));
        }

        $target = $this->policy->get_target($password, $fasthash);
        if ($target === null) {
            // bcrypt is in use and the password is longer than 72 bytes: keep the core hash instead of truncating.
            return parent::hash($password, $fasthash, $pepperlength);
        }
        return password_hash($password, $target['algo'], $target['options']);
    }

    /**
     * Whether a stored hash must be replaced to use the current algorithm and parameters.
     *
     * @param string $hash The stored password hash
     * @param string $password The password as it would be hashed now (including the latest pepper)
     * @return bool
     */
    public function needs_rehash(
        #[\SensitiveParameter] string $hash,
        #[\SensitiveParameter] string $password,
    ): bool {
        if ($hash === '' || $hash === AUTH_PASSWORD_NOT_CACHED) {
            return false;
        }
        $target = $this->policy->get_target($password);
        if ($target === null) {
            // A long password with bcrypt keeps the core SHA-512 crypt hash.
            return !str_starts_with($hash, '$6$');
        }
        return password_needs_rehash($hash, $target['algo'], $target['options']);
    }

    /**
     * Store a new hash of a password that has just been validated.
     *
     * The password does not change, so unlike update() this neither triggers user_password_updated nor removes the
     * web service tokens of the user.
     *
     * @param \stdClass $user User object (password property is updated)
     * @param string $password Plain text password, including the latest pepper
     * @param int $pepperlength Length of the pepper
     */
    protected function rehash(\stdClass $user, #[\SensitiveParameter] string $password, int $pepperlength): void {
        global $DB;

        if (empty($user->id)) {
            return;
        }
        $auth = $user->auth ?? $DB->get_field('user', 'auth', ['id' => $user->id]);
        if (empty($auth) || \core\di::get(\core\authentication::class)->get_plugin($auth)->prevent_local_passwords()) {
            return;
        }

        $hashedpassword = $this->hash($password, false, $pepperlength);
        $DB->set_field('user', 'password', $hashedpassword, ['id' => $user->id]);
        $user->password = $hashedpassword;
    }
}
