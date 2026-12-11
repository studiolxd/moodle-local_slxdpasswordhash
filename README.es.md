# Hash de las contraseñas (`local_slxdpasswordhash`)

English: [README.md](README.md)

Plugin local de Moodle (5.3, versión beta 0.1.0) de Studio LXD que guarda las contraseñas con **Argon2id** (o bcrypt)
en lugar del SHA-512 crypt de 10.000 rondas del núcleo, **sin tocar el núcleo**. Las cuentas existentes siguen
entrando con su contraseña y su hash se sustituye por el nuevo la próxima vez que inician sesión. Es genérico: no
trae datos ni textos de ninguna organización.

## Requisitos

- Moodle 5.3 (`$plugin->requires = 2026100500`, `$plugin->supported = [503, 503]`).
- PHP 8.3 o superior **con Argon2id** (`password_algos()` debe incluir `argon2id`; PHP lo trae si está compilado con
  libargon2 o con libsodium, que es lo habitual en los paquetes de Debian/Ubuntu, Homebrew y las imágenes Docker
  oficiales). Compruébalo con:

  ```sh
  php -r 'var_dump(in_array("argon2id", password_algos(), true));'
  ```

  Sin Argon2id el plugin no rompe nada: usa bcrypt y lo avisa en la comprobación de seguridad.
- Sin dependencias de otros plugins.

## Instalación

1. Copiar la carpeta a `public/local/slxdpasswordhash`.
2. Ejecutar `admin/cli/upgrade.php` (o *Administración del sitio → Notificaciones*). Queda activo al instalarlo; no
   hace falta configurar nada.

## Configuración

*Administración del sitio → Plugins → Plugins locales → Hash de las contraseñas*:

| Ajuste | Por defecto | Qué hace |
|---|---|---|
| **Algoritmo** (`algorithm`) | `argon2id` | `argon2id` o `bcrypt`. Si se elige Argon2id y PHP no lo tiene, se usa bcrypt. |
| **Coste de Argon2id** (`argon2profile`) | `m19t2` (19 MiB, 2 iteraciones) | Una de las configuraciones equivalentes de OWASP (46 MiB/1, 19 MiB/2, 12 MiB/3, 9 MiB/4, 7 MiB/5) o la segunda recomendación del RFC 9106 (64 MiB/3). Siempre con un carril (p = 1). |
| **Coste de bcrypt** (`bcryptcost`) | `12` | De 10 (mínimo de OWASP) a 14. |

Al cambiar el algoritmo o el coste, los hashes existentes siguen valiendo y se rehacen con los nuevos parámetros en el
siguiente inicio de sesión de cada cuenta.

### Por qué estos valores

- **Argon2id, 19 MiB, t = 2, p = 1**: es la primera configuración que recomienda la *OWASP Password Storage Cheat Sheet*.
  Cada inicio de sesión usa 19 MiB de memoria durante unos 15–20 ms en un servidor actual, lo que permite muchos inicios
  de sesión simultáneos sin agotar la memoria (el valor por defecto de PHP, 64 MiB y t = 4, multiplica por más de tres
  la memoria por inicio de sesión). Un carril porque es lo único que admite PHP con libsodium y lo que recomienda OWASP.
- **bcrypt, coste 12**: por encima del mínimo de OWASP (10) y el valor por defecto de PHP 8.4.
- **Hash rápido** (`$fasthash`, que el núcleo usa en la carga masiva de usuarios): Argon2id con 8 MiB y t = 1, o bcrypt
  con coste 10. Esos hashes se sustituyen por los normales en el primer inicio de sesión.

## Cómo funciona

El núcleo de Moodle 5.3 obtiene el gestor de contraseñas con `\core\di::get(\core\authentication\password::class)`
(inicio de sesión, cambio y restablecimiento de contraseña, registro, alta y carga de usuarios, instalación…). El plugin
registra, con el hook `\core\hook\di_configuration` (`db/hooks.php`), su subclase `\local_slxdpasswordhash\password`:

- **`hash()`**: `password_hash()` con Argon2id (o bcrypt) y los parámetros de los ajustes; la sal es aleatoria y única
  para cada hash (la genera PHP). Mantiene el contrato del núcleo: la misma comprobación de longitud máxima
  (`MAX_PASSWORD_CHARACTERS` más la longitud de la pimienta, `exceeds_max_length()`) y la misma excepción.
- **Pimientas** (`$CFG->passwordpeppers`): no cambia nada. Como en el núcleo, `update()` añade la última pimienta antes de
  llamar a `hash()` y `validate()` prueba sin pimienta y con cada una.
- **`validate()`**: primero valida el núcleo (que ya actualiza los bcrypt antiguos sin pimienta y los hashes con una
  pimienta que no es la última). Después, si la contraseña es correcta y el hash guardado no es del algoritmo y los
  parámetros actuales (`password_needs_rehash()`), lo sustituye por uno nuevo con la última pimienta. Los hashes
  antiguos (`$6$` del núcleo, `$2y$` de versiones anteriores de Moodle, Argon2id con otros parámetros) siguen valiendo.
  Esta sustitución no cambia la contraseña, así que no lanza el evento `user_password_updated` ni borra los tokens de
  servicios web de la cuenta (el núcleo sí lo hace al cambiar de pimienta o al actualizar un bcrypt antiguo). No se
  hace en las cuentas cuyo método de autenticación no guarda contraseñas locales.
- **`is_legacy_hash()`**: con bcrypt como algoritmo, un hash bcrypt con el coste actual lo ha creado el plugin (con
  pimienta), así que no se trata como «antiguo»; si no, el núcleo lo reescribiría en cada inicio de sesión.
- **bcrypt y el límite de 72 bytes**: bcrypt no tiene en cuenta nada a partir del byte 72. Con bcrypt, una contraseña
  (pimienta incluida) de más de 72 bytes se guarda con el SHA-512 crypt del núcleo en vez de truncarla. No se usa un
  prehash (SHA-256 + bcrypt) porque esos hashes no los podría comprobar el núcleo si se desinstala el plugin. Con
  Argon2id no hay límite.

### Comprobación de seguridad

*Administración del sitio → Informes → Comprobaciones de seguridad* incluye **«Hash de las contraseñas»**
(`local_slxdpasswordhash_passwordhash`; también `php admin/cli/checks.php --filter=local_slxdpasswordhash`):

- **OK**: todas las cuentas con contraseña local tienen un hash del algoritmo y los parámetros actuales.
- **Información**: cuántas cuentas siguen con un hash antiguo (se sustituye cuando inician sesión).
- **Aviso**: PHP no tiene Argon2id y se usa bcrypt, o el gestor de contraseñas del plugin no está activo (hay que
  purgar las cachés).

El detalle es una tabla con el número de cuentas por tipo de hash (actual, Argon2id con otros parámetros, bcrypt,
SHA-512, otros). Solo cuenta: no muestra ningún dato de las cuentas. No cuenta las cuentas borradas ni las que no tienen
contraseña local (autenticación externa).

## Limitaciones

- **Historial de contraseñas** (`passwordreuselimit`, «Límite de rotación de contraseñas»): el núcleo
  (`\core\user::add_password_history()`, método estático llamado directamente desde `login/lib.php`,
  `login/change_password.php`, `auth/email` y `auth/ldap`) calcula ese hash a mano con SHA-512 crypt de 10.000 rondas y sin pimienta; no pasa por la
  clase de contraseñas ni ofrece ningún hook, y en los eventos posteriores ya no está la contraseña en claro. El plugin
  no puede cambiarlo sin tocar el núcleo. La comprobación de seguridad lo recuerda si el historial está activado.
  (La comprobación de reutilización usa `password_verify()`, así que seguiría funcionando si el núcleo lo cambiara.)
- Las cuentas que no vuelven a iniciar sesión conservan su hash antiguo hasta que lo hagan (o hasta que cambien la
  contraseña). Para forzarlo, se puede pedir el cambio de contraseña a esas cuentas.
- Con el plugin instalado, las pruebas PHPUnit del **núcleo** que comprueban el formato SHA-512
  (`lib/tests/authentication/password_test.php`) fallan: el contenedor DI devuelve la clase del plugin. Es lo esperado.
- El contenedor DI se compila en `localcache/di` cuando `debugdeveloper` está desactivado: tras instalar, actualizar o
  desinstalar el plugin hay que purgar las cachés (`upgrade.php` ya lo hace).

## Desinstalación

Desinstalar el plugin **no deja a nadie sin poder entrar**: el núcleo comprueba todas las contraseñas con
`password_verify()` (`\core\authentication\password::validate()`), que reconoce Argon2id, bcrypt y SHA-512 crypt. Tras
desinstalarlo:

- Los hashes Argon2id se siguen validando (con las pimientas, como cualquier hash no antiguo) y el núcleo no los cambia.
- Los bcrypt sin pimienta los trata como antiguos y los rehace con SHA-512 en el siguiente inicio de sesión.
- Las contraseñas nuevas o cambiadas vuelven a guardarse con SHA-512.

El plugin no crea tablas ni guarda nada fuera de sus tres ajustes.

## Privacidad

Implementa `null_provider`: el plugin no guarda datos personales; solo cambia el algoritmo con el que el núcleo guarda
el hash de la contraseña en `user.password`.

## Pruebas e integración continua

- **PHPUnit** (`tests/password_test.php`, `tests/check/passwordhash_test.php`, `tests/privacy/provider_test.php`): hash
  y verificación con Argon2id y bcrypt, perfiles y costes, hash rápido, longitud máxima con pimienta, migración desde
  SHA-512 y bcrypt antiguo (con y sin pimienta, sin evento de cambio de contraseña), cambio de algoritmo, cuentas sin
  contraseña local, reserva sin Argon2id y contraseñas de más de 72 bytes, recuento de la comprobación de seguridad y
  privacy provider.
- **GitHub Actions** (`.github/workflows/ci.yml`): `moodle-plugin-ci` sobre Moodle 5.3 con PHP 8.3 y 8.4, PostgreSQL y
  MariaDB.

```sh
vendor/bin/phpunit --testsuite local_slxdpasswordhash_testsuite
```

## Licencia

GNU GPL v3 o posterior. © 2026 Studio LXD.
