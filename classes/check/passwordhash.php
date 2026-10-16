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

use core\check\check;
use core\check\result;
use local_slxdpasswordhash\local\policy;
use local_slxdpasswordhash\password;

/**
 * Security check: password hashing algorithm in use and accounts that still have an older hash.
 *
 * It only counts hashes by family; it never reads or shows anything about individual accounts.
 *
 * @package    local_slxdpasswordhash
 * @copyright  2026 Studio LXD
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class passwordhash extends check {
    /**
     * A link to the settings of the plugin.
     *
     * @return \action_link|null
     */
    public function get_action_link(): ?\action_link {
        return new \action_link(
            new \moodle_url('/admin/settings.php', ['section' => 'local_slxdpasswordhash']),
            get_string('pluginname', 'local_slxdpasswordhash'),
        );
    }

    /**
     * Return the result.
     *
     * @return result
     */
    public function get_result(): result {
        global $CFG, $OUTPUT;

        $manager = \core\di::get(\core\authentication\password::class);
        if (!$manager instanceof password) {
            return new result(
                result::WARNING,
                get_string('check_notactive', 'local_slxdpasswordhash'),
                get_string('check_notactive_details', 'local_slxdpasswordhash'),
            );
        }

        $policy = $manager->get_policy();
        $counts = self::count_hashes($policy);
        $outdated = $counts['total'] - $counts['current'];
        $a = (object) [
            'algorithm' => $policy->describe(),
            'outdated' => $outdated,
            'total' => $counts['total'],
        ];

        if ($policy->is_falling_back()) {
            $status = result::WARNING;
            $summary = get_string('check_fallback', 'local_slxdpasswordhash', $a);
        } else if ($outdated > 0) {
            $status = result::INFO;
            $summary = get_string('check_outdated', 'local_slxdpasswordhash', $a);
        } else {
            $status = result::OK;
            $summary = get_string('check_ok', 'local_slxdpasswordhash', $a);
        }

        $rows = [];
        foreach (['current', 'argon2id', 'bcrypt', 'sha512', 'other'] as $family) {
            $rows[] = [
                'label' => get_string('check_family_' . $family, 'local_slxdpasswordhash'),
                'count' => $counts[$family],
            ];
        }
        $details = $OUTPUT->render_from_template('local_slxdpasswordhash/check_details', [
            'algorithm' => $policy->describe(),
            'rows' => $rows,
            'total' => $counts['total'],
            'fallback' => $policy->is_falling_back(),
            'passwordhistory' => !empty($CFG->passwordreuselimit) && $CFG->passwordreuselimit > 0,
        ]);

        return new result($status, $summary, $details);
    }

    /**
     * Count the stored password hashes of the non deleted accounts, by family.
     *
     * Accounts without a local password (external authentication, 'not cached') are not counted.
     *
     * @param policy $policy Hashing policy
     * @return array{total: int, current: int, argon2id: int, bcrypt: int, sha512: int, other: int} The argon2id and
     *     bcrypt families exclude the current hashes
     */
    public static function count_hashes(policy $policy): array {
        global $DB;

        $current = $DB->sql_like_escape($policy->get_current_prefix()) . '%';
        $count = function (?string $prefix = null, bool $excludecurrent = false) use ($DB, $current): int {
            $select = "deleted = 0 AND password <> :notcached AND password <> ''";
            $params = ['notcached' => AUTH_PASSWORD_NOT_CACHED];
            if ($prefix !== null) {
                $select .= ' AND ' . $DB->sql_like('password', ':prefix');
                $params['prefix'] = $prefix;
            }
            if ($excludecurrent) {
                $select .= ' AND ' . $DB->sql_like('password', ':current', true, true, true);
                $params['current'] = $current;
            }
            return $DB->count_records_select('user', $select, $params);
        };

        $counts = [
            'total' => $count(),
            'current' => $count($current),
            'argon2id' => $count('$argon2id$%', true),
            // Any bcrypt variant (2a, 2b or 2y): the underscore is the LIKE wildcard for one character.
            'bcrypt' => $count('$2_$%', true),
            'sha512' => $count('$6$%'),
        ];
        $counts['other'] = $counts['total'] - $counts['current'] - $counts['argon2id'] - $counts['bcrypt']
            - $counts['sha512'];
        return $counts;
    }
}
