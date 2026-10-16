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

namespace local_slxdpasswordhash\check;

use core\check\result;
use local_slxdpasswordhash\local\policy;
use local_slxdpasswordhash\password;
use PHPUnit\Framework\Attributes\CoversClass;

/**
 * Tests for {@see \local_slxdpasswordhash\check\passwordhash}.
 *
 * @package    local_slxdpasswordhash
 * @category   test
 * @copyright  2026 Studio LXD
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \local_slxdpasswordhash\check\passwordhash
 */
#[CoversClass(passwordhash::class)]
final class passwordhash_test extends \advanced_testcase {
    /**
     * Create a manual account whose stored hash is the given one.
     *
     * @param string $hash Stored password hash
     * @param array $record Other fields of the user
     */
    private function create_user_with_hash(string $hash, array $record = []): void {
        global $DB;
        $user = $this->getDataGenerator()->create_user($record + ['auth' => 'manual']);
        $DB->set_field('user', 'password', $hash, ['id' => $user->id]);
    }

    /**
     * Hashes are counted by family; deleted accounts and accounts without a local password are not counted.
     */
    public function test_count_hashes(): void {
        $this->resetAfterTest();

        $policy = new policy(false);
        $manager = new password($policy);
        $before = passwordhash::count_hashes($policy);

        $this->create_user_with_hash($manager->hash('Secret-123'));
        $this->create_user_with_hash($manager->hash('Secret-123'));
        $this->create_user_with_hash(password_hash('Secret-123', PASSWORD_BCRYPT, ['cost' => 10]));
        $this->create_user_with_hash((new \core\authentication\password())->hash('Secret-123'));
        $this->create_user_with_hash('$argon2id$v=19$m=65536,t=4,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g');
        $this->create_user_with_hash(md5('Secret-123'));
        $this->create_user_with_hash(AUTH_PASSWORD_NOT_CACHED);
        $this->create_user_with_hash($manager->hash('Secret-123'), ['deleted' => 1]);

        $after = passwordhash::count_hashes($policy);
        $this->assertSame(6, $after['total'] - $before['total']);
        $this->assertSame(2, $after['current'] - $before['current']);
        $this->assertSame(1, $after['bcrypt'] - $before['bcrypt']);
        $this->assertSame(1, $after['sha512'] - $before['sha512']);
        $this->assertSame(1, $after['argon2id'] - $before['argon2id']);
        $this->assertSame(1, $after['other'] - $before['other']);
    }

    /**
     * The result reports the algorithm and the accounts that still have an older hash.
     */
    public function test_get_result(): void {
        global $DB;
        $this->resetAfterTest();

        \core\di::reset_container();
        $manager = \core\di::get(\core\authentication\password::class);
        $this->assertInstanceOf(password::class, $manager);
        $policy = $manager->get_policy();

        // Every account with a current hash.
        $DB->set_field_select(
            'user',
            'password',
            $manager->hash('Secret-123'),
            "password <> :notcached",
            ['notcached' => AUTH_PASSWORD_NOT_CACHED]
        );
        $result = (new passwordhash())->get_result();
        $expected = $policy->is_falling_back() ? result::WARNING : result::OK;
        $this->assertSame($expected, $result->get_status());
        $this->assertStringContainsString($policy->describe(), $result->get_summary());

        // One account with a core hash.
        $this->create_user_with_hash((new \core\authentication\password())->hash('Secret-123'));
        $result = (new passwordhash())->get_result();
        $expected = $policy->is_falling_back() ? result::WARNING : result::INFO;
        $this->assertSame($expected, $result->get_status());
        $this->assertStringContainsString(
            get_string('check_family_sha512', 'local_slxdpasswordhash'),
            $result->get_details()
        );
    }

    /**
     * The check is part of the security report.
     */
    public function test_security_checks(): void {
        $refs = array_map(fn($check) => $check->get_ref(), \core\check\manager::get_security_checks());
        $this->assertContains('local_slxdpasswordhash_passwordhash', $refs);
    }
}
