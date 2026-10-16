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
use PHPUnit\Framework\Attributes\CoversClass;

/**
 * Tests for {@see \local_slxdpasswordhash\password} and {@see \local_slxdpasswordhash\local\policy}.
 *
 * @package    local_slxdpasswordhash
 * @category   test
 * @copyright  2026 Studio LXD
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \local_slxdpasswordhash\password
 * @covers     \local_slxdpasswordhash\local\policy
 * @covers     \local_slxdpasswordhash\hook_callbacks
 */
#[CoversClass(password::class)]
#[CoversClass(policy::class)]
#[CoversClass(hook_callbacks::class)]
final class password_test extends \advanced_testcase {
    /** @var string A pepper with enough entropy. */
    private const PEPPER1 = '#GV]NLie|x$H9[$rW%94bXZvJHa%z';

    /** @var string A second pepper with enough entropy. */
    private const PEPPER2 = '#GV]NLie|x$H9[$rW%94bXZvJHa%$';

    /**
     * Skip the test when this PHP build has no Argon2id.
     */
    private function require_argon2id(): void {
        if (!(new policy())->is_argon2id_available()) {
            $this->markTestSkipped('This PHP build does not support Argon2id.');
        }
    }

    /**
     * Create a manual account whose stored hash is the given one.
     *
     * @param string $hash Stored password hash
     * @return \stdClass The user record, as read from the database
     */
    private function create_user_with_hash(string $hash): \stdClass {
        global $DB;
        $user = $this->getDataGenerator()->create_user(['auth' => 'manual']);
        $DB->set_field('user', 'password', $hash, ['id' => $user->id]);
        return $DB->get_record('user', ['id' => $user->id]);
    }

    /**
     * SHA-512 crypt hash, as produced by the core.
     *
     * @param string $password Plain text password
     * @return string
     */
    private function core_hash(string $password): string {
        return (new \core\authentication\password())->hash($password);
    }

    /**
     * The DI container returns the password manager of the plugin.
     */
    public function test_di_returns_plugin_manager(): void {
        \core\di::reset_container();
        $this->assertInstanceOf(password::class, \core\di::get(\core\authentication\password::class));
    }

    /**
     * By default, new hashes are Argon2id with the OWASP parameters.
     */
    public function test_hash_argon2id_default(): void {
        $this->resetAfterTest();
        $this->require_argon2id();

        $hash = (new password())->hash('Secret-123');
        $this->assertStringStartsWith('$argon2id$v=19$m=19456,t=2,p=1$', $hash);
        $this->assertTrue(password_verify('Secret-123', $hash));
        $this->assertFalse(password_verify('Secret-124', $hash));
        // A unique salt per hash.
        $this->assertNotSame($hash, (new password())->hash('Secret-123'));
    }

    /**
     * The Argon2id profile setting changes the parameters.
     */
    public function test_hash_argon2id_profile(): void {
        $this->resetAfterTest();
        $this->require_argon2id();

        set_config('argon2profile', 'm46t1', 'local_slxdpasswordhash');
        $this->assertStringStartsWith('$argon2id$v=19$m=47104,t=1,p=1$', (new password())->hash('Secret-123'));

        // An unknown value falls back to the default profile.
        set_config('argon2profile', 'nonsense', 'local_slxdpasswordhash');
        $this->assertStringStartsWith('$argon2id$v=19$m=19456,t=2,p=1$', (new password())->hash('Secret-123'));
    }

    /**
     * Fast hashing uses cheaper parameters, and the hash is upgraded later.
     */
    public function test_hash_fast(): void {
        $this->resetAfterTest();
        $this->require_argon2id();

        $manager = new password();
        $hash = $manager->hash('Secret-123', true);
        $this->assertStringStartsWith('$argon2id$v=19$m=8192,t=1,p=1$', $hash);
        $this->assertTrue(password_verify('Secret-123', $hash));
        $this->assertTrue($manager->needs_rehash($hash, 'Secret-123'));

        set_config('algorithm', 'bcrypt', 'local_slxdpasswordhash');
        $this->assertStringStartsWith('$2y$10$', $manager->hash('Secret-123', true));
    }

    /**
     * bcrypt can be chosen in the settings, with its cost.
     */
    public function test_hash_bcrypt(): void {
        $this->resetAfterTest();

        set_config('algorithm', 'bcrypt', 'local_slxdpasswordhash');
        $manager = new password();
        $hash = $manager->hash('Secret-123');
        $this->assertStringStartsWith('$2y$12$', $hash);
        $this->assertTrue(password_verify('Secret-123', $hash));
        $this->assertFalse($manager->needs_rehash($hash, 'Secret-123'));

        set_config('bcryptcost', 11, 'local_slxdpasswordhash');
        $this->assertStringStartsWith('$2y$11$', $manager->hash('Secret-123'));
        $this->assertTrue($manager->needs_rehash($hash, 'Secret-123'));
    }

    /**
     * Without Argon2id in PHP, bcrypt is used and the fallback is reported.
     */
    public function test_hash_without_argon2id(): void {
        $this->resetAfterTest();

        $policy = new policy(false);
        $manager = new password($policy);
        $this->assertSame(policy::ALGORITHM_ARGON2ID, $policy->get_configured_algorithm());
        $this->assertSame(policy::ALGORITHM_BCRYPT, $policy->get_algorithm());
        $this->assertTrue($policy->is_falling_back());
        $this->assertSame('$2y$12$', $policy->get_current_prefix());

        $hash = $manager->hash('Secret-123');
        $this->assertStringStartsWith('$2y$12$', $hash);
        $this->assertTrue(password_verify('Secret-123', $hash));
    }

    /**
     * With bcrypt, a password longer than 72 bytes keeps the core hash instead of being truncated.
     */
    public function test_hash_bcrypt_long_password(): void {
        $this->resetAfterTest();

        $manager = new password(new policy(false));
        $long = str_repeat('a', 72) . 'tail';
        $hash = $manager->hash($long);
        $this->assertStringStartsWith('$6$rounds=10000$', $hash);
        $this->assertTrue(password_verify($long, $hash));
        $this->assertFalse(password_verify(str_repeat('a', 72) . 'other', $hash));
        $this->assertFalse($manager->needs_rehash($hash, $long));

        // A 72 byte password still uses bcrypt.
        $this->assertStringStartsWith('$2y$12$', $manager->hash(str_repeat('a', 72)));
    }

    /**
     * The maximum length is the core one, plus the pepper length.
     */
    public function test_hash_max_length(): void {
        $this->resetAfterTest();

        $manager = new password(new policy(false));
        $maxlength = str_repeat('a', MAX_PASSWORD_CHARACTERS);
        $this->assertTrue(password_verify($maxlength, $manager->hash($maxlength)));

        $pepper = str_repeat('p', 10);
        $this->assertTrue(password_verify($maxlength . $pepper, $manager->hash($maxlength . $pepper, false, 10)));

        $this->expectException(moodle_exception::class);
        $manager->hash($maxlength . 'b');
    }

    /**
     * A password longer than the maximum never validates.
     */
    public function test_validate_rejects_too_long_password(): void {
        $this->resetAfterTest();

        $toolong = str_repeat('a', MAX_PASSWORD_CHARACTERS + 1);
        $user = $this->create_user_with_hash(crypt($toolong, '$6$rounds=10000$abcdefghijklmnop$'));
        $this->assertFalse((new password())->validate($user, $toolong));
    }

    /**
     * A SHA-512 crypt hash validates and is replaced with the current algorithm.
     */
    public function test_validate_migrates_sha512(): void {
        global $DB;
        $this->resetAfterTest();
        $this->require_argon2id();

        $manager = new password();
        $user = $this->create_user_with_hash($this->core_hash('Secret-123'));
        $this->assertStringStartsWith('$6$', $user->password);

        $sink = $this->redirectEvents();
        $this->assertTrue($manager->validate($user, 'Secret-123'));
        $events = $sink->get_events();
        $sink->close();

        $stored = $DB->get_field('user', 'password', ['id' => $user->id]);
        $this->assertStringStartsWith('$argon2id$v=19$m=19456,t=2,p=1$', $stored);
        $this->assertSame($stored, $user->password);
        // The password did not change: no user_password_updated event.
        foreach ($events as $event) {
            $this->assertNotInstanceOf(\core\event\user_password_updated::class, $event);
        }

        // It validates again and is not rewritten.
        $this->assertTrue($manager->validate($user, 'Secret-123'));
        $this->assertSame($stored, $DB->get_field('user', 'password', ['id' => $user->id]));
        $this->assertFalse($manager->validate($user, 'Secret-124'));
    }

    /**
     * A legacy bcrypt hash (no pepper) validates and is replaced with the current algorithm.
     */
    public function test_validate_migrates_legacy_bcrypt(): void {
        global $DB;
        $this->resetAfterTest();
        $this->require_argon2id();

        $manager = new password();
        $user = $this->create_user_with_hash(password_hash('Secret-123', PASSWORD_BCRYPT, ['cost' => 10]));
        $this->assertTrue($manager->is_legacy_hash($user->password));

        $this->assertTrue($manager->validate($user, 'Secret-123'));
        $stored = $DB->get_field('user', 'password', ['id' => $user->id]);
        $this->assertStringStartsWith('$argon2id$', $stored);
        $this->assertTrue($manager->validate($user, 'Secret-123'));
    }

    /**
     * A wrong password neither validates nor changes the stored hash.
     */
    public function test_validate_wrong_password(): void {
        global $DB;
        $this->resetAfterTest();

        $hash = $this->core_hash('Secret-123');
        $user = $this->create_user_with_hash($hash);
        $this->assertFalse((new password())->validate($user, 'Secret-124'));
        $this->assertSame($hash, $DB->get_field('user', 'password', ['id' => $user->id]));
    }

    /**
     * Accounts without a local password never validate.
     */
    public function test_validate_not_cached(): void {
        $this->resetAfterTest();

        $user = $this->create_user_with_hash(AUTH_PASSWORD_NOT_CACHED);
        $this->assertFalse((new password())->validate($user, AUTH_PASSWORD_NOT_CACHED));
    }

    /**
     * A current hash is not rewritten on login, with Argon2id or with bcrypt.
     */
    public function test_validate_keeps_current_hash(): void {
        global $DB;
        $this->resetAfterTest();

        $managers = [new password(new policy(false))];
        if ((new policy())->is_argon2id_available()) {
            $managers[] = new password();
        }
        foreach ($managers as $manager) {
            $hash = $manager->hash('Secret-123');
            $user = $this->create_user_with_hash($hash);
            $this->assertFalse($manager->is_legacy_hash($hash));
            $this->assertTrue($manager->validate($user, 'Secret-123'));
            $this->assertSame($hash, $DB->get_field('user', 'password', ['id' => $user->id]));
        }
    }

    /**
     * With peppers, the migrated hash includes the latest pepper.
     */
    public function test_validate_migrates_with_pepper(): void {
        global $CFG, $DB;
        $this->resetAfterTest();
        $this->require_argon2id();

        $CFG->passwordpeppers = [1 => self::PEPPER1];
        $manager = new password();

        // A SHA-512 hash with the latest pepper.
        $user = $this->create_user_with_hash($this->core_hash('Secret-123' . self::PEPPER1));
        $this->assertTrue($manager->validate($user, 'Secret-123'));
        $stored = $DB->get_field('user', 'password', ['id' => $user->id]);
        $this->assertStringStartsWith('$argon2id$', $stored);
        $this->assertTrue(password_verify('Secret-123' . self::PEPPER1, $stored));
        $this->assertFalse(password_verify('Secret-123', $stored));

        // A new pepper: the hash is updated to the latest one.
        $CFG->passwordpeppers = [1 => self::PEPPER1, 2 => self::PEPPER2];
        $this->assertTrue($manager->validate($user, 'Secret-123'));
        $stored = $DB->get_field('user', 'password', ['id' => $user->id]);
        $this->assertStringStartsWith('$argon2id$', $stored);
        $this->assertTrue(password_verify('Secret-123' . self::PEPPER2, $stored));

        // Without the peppers, the password no longer validates (as in the core).
        unset($CFG->passwordpeppers);
        $this->assertFalse($manager->validate($user, 'Secret-123'));
    }

    /**
     * A legacy bcrypt hash created without pepper gets the latest pepper.
     */
    public function test_validate_legacy_bcrypt_with_pepper(): void {
        global $CFG, $DB;
        $this->resetAfterTest();
        $this->require_argon2id();

        $CFG->passwordpeppers = [1 => self::PEPPER1];
        $user = $this->create_user_with_hash(password_hash('Secret-123', PASSWORD_BCRYPT, ['cost' => 10]));
        $this->assertTrue((new password())->validate($user, 'Secret-123'));
        $stored = $DB->get_field('user', 'password', ['id' => $user->id]);
        $this->assertStringStartsWith('$argon2id$', $stored);
        $this->assertTrue(password_verify('Secret-123' . self::PEPPER1, $stored));
    }

    /**
     * Changing the password through update() stores a current, peppered hash.
     */
    public function test_update(): void {
        global $CFG, $DB;
        $this->resetAfterTest();
        $this->require_argon2id();

        $CFG->passwordpeppers = [1 => self::PEPPER1];
        $user = $this->create_user_with_hash($this->core_hash('Secret-123'));
        $manager = new password();
        $this->assertTrue($manager->update($user, 'Other-456'));
        $stored = $DB->get_field('user', 'password', ['id' => $user->id]);
        $this->assertStringStartsWith('$argon2id$v=19$m=19456,t=2,p=1$', $stored);
        $this->assertTrue(password_verify('Other-456' . self::PEPPER1, $stored));
        $this->assertTrue($manager->validate($user, 'Other-456'));
    }

    /**
     * After switching to bcrypt, Argon2id hashes are replaced on login.
     */
    public function test_validate_migrates_after_algorithm_change(): void {
        global $DB;
        $this->resetAfterTest();
        $this->require_argon2id();

        $manager = new password();
        $user = $this->create_user_with_hash($manager->hash('Secret-123'));
        set_config('algorithm', 'bcrypt', 'local_slxdpasswordhash');
        $this->assertTrue($manager->validate($user, 'Secret-123'));
        $this->assertStringStartsWith('$2y$12$', $DB->get_field('user', 'password', ['id' => $user->id]));
    }

    /**
     * Accounts whose authentication plugin prevents local passwords are not rehashed.
     */
    public function test_rehash_skipped_without_local_passwords(): void {
        global $CFG;
        $this->resetAfterTest();
        $this->require_argon2id();

        // The record says 'shibboleth', whose plugin prevents local passwords, but the stored hash still validates.
        // With the latest pepper, the core does not call update(), so only the plugin could rewrite the hash.
        $CFG->passwordpeppers = [1 => self::PEPPER1];
        $hash = $this->core_hash('Secret-123' . self::PEPPER1);
        $user = $this->create_user_with_hash($hash);
        $user->auth = 'shibboleth';
        $manager = new password();
        $this->assertTrue($manager->validate($user, 'Secret-123'));
        $this->assertSame($hash, $user->password);
    }
}
