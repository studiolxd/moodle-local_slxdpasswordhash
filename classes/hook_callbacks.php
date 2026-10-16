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

/**
 * Hook callbacks of local_slxdpasswordhash.
 *
 * @package    local_slxdpasswordhash
 * @copyright  2026 Studio LXD
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class hook_callbacks {
    /**
     * Replace the core password manager in the DI container.
     *
     * Every core caller fetches it with \core\di::get(\core\authentication\password::class), so this is the only
     * integration point needed.
     *
     * @param \core\hook\di_configuration $hook
     */
    public static function provide_di_configuration(\core\hook\di_configuration $hook): void {
        $hook->add_definition(
            \core\authentication\password::class,
            \DI\create(password::class),
        );
    }
}
