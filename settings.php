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
 * Admin settings of local_slxdpasswordhash.
 *
 * @package    local_slxdpasswordhash
 * @copyright  2026 Studio LXD
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

use local_slxdpasswordhash\local\policy;

defined('MOODLE_INTERNAL') || die();

if ($hassiteconfig) {
    $settings = new admin_settingpage('local_slxdpasswordhash', get_string('pluginname', 'local_slxdpasswordhash'));
    $ADMIN->add('localplugins', $settings);

    $algorithmdesc = get_string('algorithm_desc', 'local_slxdpasswordhash');
    if (!(new policy())->is_argon2id_available()) {
        $algorithmdesc .= ' ' . get_string('argon2idunavailable', 'local_slxdpasswordhash');
    }
    $settings->add(new admin_setting_configselect(
        'local_slxdpasswordhash/algorithm',
        get_string('algorithm', 'local_slxdpasswordhash'),
        $algorithmdesc,
        policy::ALGORITHM_ARGON2ID,
        [
            policy::ALGORITHM_ARGON2ID => get_string('algorithm_argon2id', 'local_slxdpasswordhash'),
            policy::ALGORITHM_BCRYPT => get_string('algorithm_bcrypt', 'local_slxdpasswordhash'),
        ],
    ));

    $profiles = [];
    foreach (policy::get_argon2_profiles() as $key => $profile) {
        $profiles[$key] = get_string('argon2profile_option', 'local_slxdpasswordhash', (object) [
            'memory' => round($profile['memory_cost'] / 1024),
            'time' => $profile['time_cost'],
        ]);
    }
    $settings->add(new admin_setting_configselect(
        'local_slxdpasswordhash/argon2profile',
        get_string('argon2profile', 'local_slxdpasswordhash'),
        get_string('argon2profile_desc', 'local_slxdpasswordhash'),
        policy::DEFAULT_ARGON2_PROFILE,
        $profiles,
    ));

    $settings->add(new admin_setting_configselect(
        'local_slxdpasswordhash/bcryptcost',
        get_string('bcryptcost', 'local_slxdpasswordhash'),
        get_string('bcryptcost_desc', 'local_slxdpasswordhash'),
        policy::DEFAULT_BCRYPT_COST,
        array_combine(policy::BCRYPT_COSTS, policy::BCRYPT_COSTS),
    ));
}
