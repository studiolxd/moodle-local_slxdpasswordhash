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

namespace local_slxdpasswordhash\local;

/**
 * Hashing policy: which algorithm and parameters new password hashes use.
 *
 * The configured algorithm is Argon2id (default) or bcrypt. When PHP lacks Argon2id, bcrypt is used instead. bcrypt
 * silently truncates its input to 72 bytes, so longer (peppered) passwords keep the core SHA-512 crypt hash rather than
 * being truncated or pre-hashed: pre-hashing would produce hashes that password_verify() cannot check once the plugin
 * is uninstalled.
 *
 * @package    local_slxdpasswordhash
 * @copyright  2026 Studio LXD
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class policy {
    /** @var string Argon2id (RFC 9106). */
    public const ALGORITHM_ARGON2ID = 'argon2id';

    /** @var string bcrypt. */
    public const ALGORITHM_BCRYPT = 'bcrypt';

    /** @var int Maximum number of bytes bcrypt takes into account. */
    public const BCRYPT_MAX_BYTES = 72;

    /** @var string Default Argon2id profile (OWASP: 19 MiB, 2 iterations, 1 lane). */
    public const DEFAULT_ARGON2_PROFILE = 'm19t2';

    /** @var int Default bcrypt cost. */
    public const DEFAULT_BCRYPT_COST = 12;

    /** @var int[] Accepted bcrypt costs (OWASP minimum is 10). */
    public const BCRYPT_COSTS = [10, 11, 12, 13, 14];

    /** @var array Argon2id options for fast hashing (bulk uploads); upgraded on the next login. */
    public const FAST_ARGON2_OPTIONS = ['memory_cost' => 8192, 'time_cost' => 1, 'threads' => 1];

    /** @var int bcrypt cost for fast hashing (bulk uploads); upgraded on the next login. */
    public const FAST_BCRYPT_COST = 10;

    /** @var bool|null Whether PHP supports Argon2id (null: detect). */
    protected ?bool $argon2idavailable;

    /**
     * Constructor.
     *
     * @param bool|null $argon2idavailable Force the availability of Argon2id (tests); null detects it
     */
    public function __construct(?bool $argon2idavailable = null) {
        $this->argon2idavailable = $argon2idavailable;
    }

    /**
     * Argon2id profiles offered in the settings: memory cost (KiB) and time cost (iterations), with one lane.
     *
     * They are the equivalent configurations recommended by the OWASP Password Storage Cheat Sheet, plus the
     * second recommended option of RFC 9106 (64 MiB, 3 iterations).
     *
     * @return array<string, array{memory_cost: int, time_cost: int}>
     */
    public static function get_argon2_profiles(): array {
        return [
            'm46t1' => ['memory_cost' => 47104, 'time_cost' => 1],
            'm19t2' => ['memory_cost' => 19456, 'time_cost' => 2],
            'm12t3' => ['memory_cost' => 12288, 'time_cost' => 3],
            'm9t4' => ['memory_cost' => 9216, 'time_cost' => 4],
            'm7t5' => ['memory_cost' => 7168, 'time_cost' => 5],
            'm64t3' => ['memory_cost' => 65536, 'time_cost' => 3],
        ];
    }

    /**
     * Whether this PHP build can hash with Argon2id.
     *
     * @return bool
     */
    public function is_argon2id_available(): bool {
        if ($this->argon2idavailable !== null) {
            return $this->argon2idavailable;
        }
        return defined('PASSWORD_ARGON2ID') && in_array('argon2id', password_algos(), true);
    }

    /**
     * Algorithm chosen in the settings.
     *
     * @return string One of the ALGORITHM_* constants
     */
    public function get_configured_algorithm(): string {
        $algorithm = get_config('local_slxdpasswordhash', 'algorithm');
        return $algorithm === self::ALGORITHM_BCRYPT ? self::ALGORITHM_BCRYPT : self::ALGORITHM_ARGON2ID;
    }

    /**
     * Algorithm actually used: the configured one, or bcrypt when Argon2id is configured but not available.
     *
     * @return string One of the ALGORITHM_* constants
     */
    public function get_algorithm(): string {
        if ($this->get_configured_algorithm() === self::ALGORITHM_ARGON2ID && $this->is_argon2id_available()) {
            return self::ALGORITHM_ARGON2ID;
        }
        return self::ALGORITHM_BCRYPT;
    }

    /**
     * Whether Argon2id is configured but this PHP build cannot use it.
     *
     * @return bool
     */
    public function is_falling_back(): bool {
        return $this->get_configured_algorithm() === self::ALGORITHM_ARGON2ID && !$this->is_argon2id_available();
    }

    /**
     * Argon2id options (memory cost, time cost and lanes) from the settings.
     *
     * @param bool $fasthash Cheaper parameters for bulk operations
     * @return array{memory_cost: int, time_cost: int, threads: int}
     */
    public function get_argon2_options(bool $fasthash = false): array {
        if ($fasthash) {
            return self::FAST_ARGON2_OPTIONS;
        }
        $profiles = self::get_argon2_profiles();
        $profile = get_config('local_slxdpasswordhash', 'argon2profile');
        if (!is_string($profile) || !isset($profiles[$profile])) {
            $profile = self::DEFAULT_ARGON2_PROFILE;
        }
        // One lane: the libsodium backend of PHP only supports one, and OWASP recommends p=1.
        return $profiles[$profile] + ['threads' => 1];
    }

    /**
     * bcrypt cost from the settings.
     *
     * @param bool $fasthash Cheaper cost for bulk operations
     * @return int
     */
    public function get_bcrypt_cost(bool $fasthash = false): int {
        if ($fasthash) {
            return self::FAST_BCRYPT_COST;
        }
        $cost = (int) get_config('local_slxdpasswordhash', 'bcryptcost');
        return in_array($cost, self::BCRYPT_COSTS, true) ? $cost : self::DEFAULT_BCRYPT_COST;
    }

    /**
     * Algorithm and options password_hash() must use for a password.
     *
     * @param string $password The password exactly as it will be hashed (including any pepper)
     * @param bool $fasthash Cheaper parameters for bulk operations
     * @return array|null ['algo' => ..., 'options' => [...]], or null to keep the core SHA-512 crypt hash (bcrypt and
     *     a password longer than 72 bytes)
     */
    public function get_target(#[\SensitiveParameter] string $password, bool $fasthash = false): ?array {
        if ($this->get_algorithm() === self::ALGORITHM_ARGON2ID) {
            return ['algo' => PASSWORD_ARGON2ID, 'options' => $this->get_argon2_options($fasthash)];
        }
        if (strlen($password) > self::BCRYPT_MAX_BYTES) {
            return null;
        }
        return ['algo' => PASSWORD_BCRYPT, 'options' => ['cost' => $this->get_bcrypt_cost($fasthash)]];
    }

    /**
     * Prefix shared by every hash produced with the current algorithm and parameters (not fast hashing).
     *
     * The parameters are encoded in the hash, so this identifies up-to-date hashes without reading them one by one.
     *
     * @return string
     */
    public function get_current_prefix(): string {
        if ($this->get_algorithm() === self::ALGORITHM_ARGON2ID) {
            $options = $this->get_argon2_options();
            return sprintf(
                '$argon2id$v=19$m=%d,t=%d,p=%d$',
                $options['memory_cost'],
                $options['time_cost'],
                $options['threads']
            );
        }
        return sprintf('$2y$%02d$', $this->get_bcrypt_cost());
    }

    /**
     * Human readable description of the algorithm and parameters in use.
     *
     * @return string
     */
    public function describe(): string {
        if ($this->get_algorithm() === self::ALGORITHM_ARGON2ID) {
            $options = $this->get_argon2_options();
            return get_string('describe_argon2id', 'local_slxdpasswordhash', (object) [
                'memory' => round($options['memory_cost'] / 1024),
                'time' => $options['time_cost'],
                'threads' => $options['threads'],
            ]);
        }
        return get_string('describe_bcrypt', 'local_slxdpasswordhash', $this->get_bcrypt_cost());
    }
}
