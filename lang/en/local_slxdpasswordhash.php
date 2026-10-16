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

/**
 * English strings for local_slxdpasswordhash.
 *
 * @package    local_slxdpasswordhash
 * @copyright  2026 Studio LXD
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

defined('MOODLE_INTERNAL') || die();

$string['algorithm'] = 'Algorithm';
$string['algorithm_argon2id'] = 'Argon2id (recommended)';
$string['algorithm_bcrypt'] = 'bcrypt';
$string['algorithm_desc'] = 'Algorithm used to store new password hashes. Existing hashes keep working and are replaced with the new algorithm the next time each person logs in. Argon2id is the algorithm recommended by OWASP and RFC 9106; bcrypt is the alternative for PHP builds without Argon2id. With bcrypt, passwords longer than 72 bytes (including the pepper) keep the Moodle core hash (SHA-512 crypt), because bcrypt ignores everything after the 72nd byte.';
$string['argon2idunavailable'] = '<strong>This PHP build does not support Argon2id: bcrypt is used instead.</strong>';
$string['argon2profile'] = 'Argon2id cost';
$string['argon2profile_desc'] = 'Memory and iterations of Argon2id, with one lane. They are equivalent configurations recommended by OWASP (the default, 19 MiB and 2 iterations, is the first one), plus the second recommendation of RFC 9106 (64 MiB and 3 iterations). More memory means more server memory per login.';
$string['argon2profile_option'] = '{$a->memory} MiB of memory, {$a->time} iterations';
$string['bcryptcost'] = 'bcrypt cost';
$string['bcryptcost_desc'] = 'Cost factor of bcrypt (each step doubles the time). OWASP recommends at least 10.';
$string['check_details_accounts'] = 'Accounts';
$string['check_details_algorithm'] = 'New password hashes are stored with {$a}.';
$string['check_details_caption'] = 'Accounts with a local password, by type of hash';
$string['check_details_fallback'] = 'Argon2id is configured, but this PHP build does not support it, so bcrypt is used. Install a PHP build with Argon2id (libargon2 or libsodium) to use it.';
$string['check_details_family'] = 'Type of hash';
$string['check_details_history'] = 'The password history (setting «Password rotation limit») is stored by the Moodle core with SHA-512 crypt; this plugin does not change it.';
$string['check_details_migration'] = 'Older hashes keep working: each one is replaced with the current algorithm and parameters the next time the person logs in with their password. Accounts with external authentication (no local password) are not counted.';
$string['check_details_total'] = 'Total';
$string['check_fallback'] = 'Argon2id is not available in PHP: passwords are stored with {$a->algorithm}. {$a->outdated} of {$a->total} accounts still have an older hash.';
$string['check_family_argon2id'] = 'Argon2id with other parameters';
$string['check_family_bcrypt'] = 'bcrypt (older or with another cost)';
$string['check_family_current'] = 'Current algorithm and parameters';
$string['check_family_other'] = 'Other';
$string['check_family_sha512'] = 'SHA-512 crypt (Moodle core)';
$string['check_notactive'] = 'The plugin is installed, but Moodle does not use its password manager.';
$string['check_notactive_details'] = 'Purge all caches so that Moodle loads the hook of the plugin again.';
$string['check_ok'] = 'Passwords are stored with {$a->algorithm}, and every account has a current hash.';
$string['check_outdated'] = 'Passwords are stored with {$a->algorithm}. {$a->outdated} of {$a->total} accounts still have an older hash, which is replaced when they log in.';
$string['checkpasswordhash'] = 'Password hashing';
$string['describe_argon2id'] = 'Argon2id ({$a->memory} MiB of memory, {$a->time} iterations, {$a->threads} lane)';
$string['describe_bcrypt'] = 'bcrypt (cost {$a})';
$string['pluginname'] = 'Password hashing';
$string['privacy:metadata'] = 'The Password hashing plugin does not store any personal data: it only changes the algorithm the core uses to store password hashes.';
