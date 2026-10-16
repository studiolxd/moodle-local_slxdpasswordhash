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
 * Spanish strings for local_slxdpasswordhash.
 *
 * @package    local_slxdpasswordhash
 * @copyright  2026 Studio LXD
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

defined('MOODLE_INTERNAL') || die();

$string['algorithm'] = 'Algoritmo';
$string['algorithm_argon2id'] = 'Argon2id (recomendado)';
$string['algorithm_bcrypt'] = 'bcrypt';
$string['algorithm_desc'] = 'Algoritmo con el que se guardan los nuevos hashes de contraseña. Los hashes existentes siguen valiendo y se sustituyen por el nuevo algoritmo la próxima vez que cada persona inicia sesión. Argon2id es el algoritmo que recomiendan OWASP y el RFC 9106; bcrypt es la alternativa para las versiones de PHP sin Argon2id. Con bcrypt, las contraseñas de más de 72 bytes (pimienta incluida) conservan el hash del núcleo de Moodle (SHA-512 crypt), porque bcrypt no tiene en cuenta nada a partir del byte 72.';
$string['argon2idunavailable'] = '<strong>Este PHP no admite Argon2id: se usa bcrypt.</strong>';
$string['argon2profile'] = 'Coste de Argon2id';
$string['argon2profile_desc'] = 'Memoria e iteraciones de Argon2id, con un carril. Son configuraciones equivalentes recomendadas por OWASP (la predeterminada, 19 MiB y 2 iteraciones, es la primera), más la segunda recomendación del RFC 9106 (64 MiB y 3 iteraciones). Más memoria supone más memoria del servidor por cada inicio de sesión.';
$string['argon2profile_option'] = '{$a->memory} MiB de memoria, {$a->time} iteraciones';
$string['bcryptcost'] = 'Coste de bcrypt';
$string['bcryptcost_desc'] = 'Factor de coste de bcrypt (cada paso duplica el tiempo). OWASP recomienda 10 como mínimo.';
$string['check_details_accounts'] = 'Cuentas';
$string['check_details_algorithm'] = 'Los nuevos hashes de contraseña se guardan con {$a}.';
$string['check_details_caption'] = 'Cuentas con contraseña local, por tipo de hash';
$string['check_details_fallback'] = 'Está configurado Argon2id, pero este PHP no lo admite, así que se usa bcrypt. Para usarlo, instala un PHP con Argon2id (libargon2 o libsodium).';
$string['check_details_family'] = 'Tipo de hash';
$string['check_details_history'] = 'El historial de contraseñas (ajuste «Límite de rotación de contraseñas») lo guarda el núcleo de Moodle con SHA-512 crypt; este plugin no lo cambia.';
$string['check_details_migration'] = 'Los hashes antiguos siguen valiendo: cada uno se sustituye por el algoritmo y los parámetros actuales la próxima vez que la persona inicia sesión con su contraseña. No se cuentan las cuentas con autenticación externa (sin contraseña local).';
$string['check_details_total'] = 'Total';
$string['check_fallback'] = 'Argon2id no está disponible en PHP: las contraseñas se guardan con {$a->algorithm}. {$a->outdated} de {$a->total} cuentas siguen con un hash antiguo.';
$string['check_family_argon2id'] = 'Argon2id con otros parámetros';
$string['check_family_bcrypt'] = 'bcrypt (antiguo o con otro coste)';
$string['check_family_current'] = 'Algoritmo y parámetros actuales';
$string['check_family_other'] = 'Otros';
$string['check_family_sha512'] = 'SHA-512 crypt (núcleo de Moodle)';
$string['check_notactive'] = 'El plugin está instalado, pero Moodle no usa su gestor de contraseñas.';
$string['check_notactive_details'] = 'Purga todas las cachés para que Moodle vuelva a cargar el hook del plugin.';
$string['check_ok'] = 'Las contraseñas se guardan con {$a->algorithm} y todas las cuentas tienen un hash actual.';
$string['check_outdated'] = 'Las contraseñas se guardan con {$a->algorithm}. {$a->outdated} de {$a->total} cuentas siguen con un hash antiguo, que se sustituye cuando inician sesión.';
$string['checkpasswordhash'] = 'Hash de las contraseñas';
$string['describe_argon2id'] = 'Argon2id ({$a->memory} MiB de memoria, {$a->time} iteraciones, {$a->threads} carril)';
$string['describe_bcrypt'] = 'bcrypt (coste {$a})';
$string['pluginname'] = 'Hash de las contraseñas';
$string['privacy:metadata'] = 'El plugin Hash de las contraseñas no guarda datos personales: solo cambia el algoritmo con el que el núcleo guarda los hashes de las contraseñas.';
