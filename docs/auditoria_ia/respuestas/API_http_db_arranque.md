# Auditoría de la superficie HTTP, la base de datos y el arranque (prefijo API)

1. **API-1**
   - **Severidad:** Alta
   - **Categoría:** Vulnerabilidad de seguridad
   - **Ubicación:** backend/src/db.cpp:74-79 (`Db::exec`); backend/src/api.cpp:505, 536, 554 (`comment`); api.cpp:426, 433, 441-447 (`name`, `zk_context`)
   - **Descripción:** `Db::exec` envía los parámetros de texto con `PQexecParams` en formato texto. En ese formato libpq ignora `paramLengths` y trata cada valor como una cadena C, así que se corta en el primer byte NUL. El JSON admite `"\u0000"`, y nlohmann lo guarda como un `'\0'` dentro del `std::string`. El servidor calcula `sha256(comment)` sobre la cadena completa, verifica con ella la firma del revisor y después guarda en Postgres solo lo que hay antes del NUL. Con `name` en `POST /api/auditors` pasa lo mismo: la prueba ZK se verifica con `register|a\0b|<chal>`, pero `zk_context` queda guardado como `register|a`.
   - **Escenario:** Cualquiera puede registrarse como auditor, porque la API no tiene autenticación. Firma un trabajo MEDIUM con `comment: "ok\u0000x"` y `timestamp_ms` igual a ahora − 299 s, para que la transacción quede primera en el mempool, que se ordena por `timestamp_ms`. La transacción entra con 201. Después, todos los `commit_block` (consensus.cpp:372, 605) fallan con "reviewer comment altered". El mempool no descarta transacciones inválidas, así que ninguna ronda PoW ni PoS vuelve a sellar un bloque hasta que se llame a `/api/demo/reset`. La cadena queda bloqueada de forma permanente.
   - **Corrección sugerida:** Rechazar con 400 cualquier campo de texto que contenga `'\0'`, en un helper común dentro de `field<std::string>`. En `Db::exec`, comprobar `p.value->find('\0') == npos` para los parámetros de texto, o enviarlos en binario. Además, antes de insertar, releer la fila guardada y compararla con lo firmado.

2. **API-2**
   - **Severidad:** Media
   - **Categoría:** Procedimiento incompleto
   - **Ubicación:** backend/src/api.cpp:524-547
   - **Descripción:** Al admitir una transacción, la API comprueba solo que `zk_s IS NOT NULL`. No hace las mismas verificaciones que después aplica `Ledger::check_block`: `zk::verify` sobre la prueba guardada, el `comment_hash` sobre lo almacenado y `parse_canonical`. Cualquier transacción que pase la admisión pero falle `check_block` envenena el mempool, porque las rondas toman siempre las N más antiguas y no hay desalojo.
   - **Escenario:** Se aplica `POST /api/demo/tamper {"kind":"zk_proof"}`. Ese auditor firma un trabajo nuevo y la transacción entra con 201. Desde ese momento, cada ronda termina en "rejected" ("has no valid zero-knowledge proof") hasta hacer restore o reset.
   - **Corrección sugerida:** Validar en la admisión con la misma función que usa `check_block` para una sola transacción, por ejemplo una `Ledger::check_tx`. En las rondas, excluir del bloque (o marcar como `invalid`) las transacciones que no pasen la validación, en vez de rechazar el bloque entero.

3. **API-3**
   - **Severidad:** Media
   - **Categoría:** Vulnerabilidad de seguridad
   - **Ubicación:** backend/src/api.cpp:255-258, 78-88
   - **Descripción:** Todas las respuestas llevan `Access-Control-Allow-Origin: *`, y el preflight `OPTIONS /api/.*` responde 204 a cualquier origen. Además, `body()` parsea el cuerpo sin comprobar `Content-Type`, así que un `POST` "simple" con `text/plain` (que no dispara preflight) también funciona. El README reconoce que la API no tiene autenticación "para quien pueda alcanzarla", y el servidor escucha en 127.0.0.1. Aun así, esta configuración permite que cualquier página web que abra el operador use su navegador para alcanzar la API, lo cual es peor que lo declarado. Tampoco se valida el encabezado `Host`, lo que deja abierto el DNS rebinding. CORS no hace falta en ningún modo: el frontend se sirve desde el mismo origen y Vite usa un proxy.
   - **Escenario:** Una página maliciosa ejecuta `fetch('http://127.0.0.1:8080/api/demo/reset',{method:'POST'})` o hace `tamper`, `propose` o `stake`. Los datos de la demo se borran o se manipulan sin que el usuario intervenga.
   - **Corrección sugerida:** Quitar los encabezados CORS o limitarlos a un origen configurable. Exigir `Content-Type: application/json` en los POST. Validar `Host` contra `SERVER_HOST:SERVER_PORT`.

4. **API-4**
   - **Severidad:** Media
   - **Categoría:** Error de lógica
   - **Ubicación:** backend/src/api.cpp:942-953 y 1064-1065; backend/src/ledger.cpp:296-301
   - **Descripción:** El tamper `reward_amount` cambia `pow_rewards.confirmed` a `false` sobre una recompensa que ya se acreditó, pero no revierte `nodes.balance`. En el siguiente `commit_block`, `mature_pow_rewards` vuelve a confirmarla (`NOT confirmed AND height+6 <= h`) y suma `amount` al saldo otra vez. El restore solo vuelve a poner `confirmed = true` y no corrige el saldo. Además, `check_block` no revisa `pow_rewards`, así que `/api/chain/verify` no detecta este tamper. A diferencia de los demás tipos, tampoco escribe nada en `event_log`, y el nombre "amount" no corresponde a lo que modifica (la bandera de confirmación).
   - **Escenario:** Se aplica tamper `reward_amount`, se mina un bloque PoW y luego se hace restore. El minero conserva `BLOCK_REWARD` cobrado dos veces y Verify chain sigue diciendo "ok".
   - **Corrección sugerida:** Manipular `amount` (que es lo que el nombre promete), o hacer que la maduración sea idempotente, por ejemplo con `confirmed_at IS NULL`. Registrar el evento en `event_log` y, si se quiere que el tamper sea detectable, incluir las recompensas en la verificación.

5. **API-5**
   - **Severidad:** Media
   - **Categoría:** Vulnerabilidad de seguridad
   - **Ubicación:** docker-compose.yml:6, 8-9; .env.example:8
   - **Descripción:** Postgres se publica como `"5432:5432"`, es decir, en todas las interfaces del host, con la contraseña fija `changeme`, que es la misma de `.env.example`. La base contiene las llaves de los nodos (cifradas), los artefactos y el registro de auditoría. Quien la alcance puede reescribir la cadena, o leer los blobs de llaves y atacar la passphrase por fuerza bruta offline. Por otro lado, el compose no usa `${PGPASSWORD}`/`${PGDATABASE}`: si el usuario cambia `.env`, el servidor deja de poder conectarse a la base del compose.
   - **Escenario:** En una laptop conectada a una red Wi-Fi compartida, `psql -h <ip> -U postgres` con `changeme` da acceso total.
   - **Corrección sugerida:** Usar `"127.0.0.1:5432:5432"`, tomar `POSTGRES_PASSWORD: ${PGPASSWORD:?}` y `POSTGRES_DB: ${PGDATABASE:-ai_ledger}`, y dejar la contraseña de ejemplo vacía u obligatoria.

6. **API-6**
   - **Severidad:** Media
   - **Categoría:** Vulnerabilidad de seguridad (denegación de servicio)
   - **Ubicación:** backend/src/api.cpp:846-859; api.cpp:3 / main.cpp:5 (`CPPHTTPLIB_THREAD_POOL_COUNT 32`)
   - **Descripción:** Cada conexión a `GET /api/consensus/stream` ocupa uno de los 32 hilos del pool mientras el cliente siga conectado, porque el proveedor duerme en bucle sin límite de tiempo ni de conexiones. Con 32 conexiones SSE abiertas, toda la API deja de responder. Basta con muchas pestañas abiertas o con un script trivial.
   - **Escenario:** `for i in $(seq 32); do curl -N :8080/api/consensus/stream & done`, y desde ese momento todos los endpoints quedan colgados.
   - **Corrección sugerida:** Limitar las conexiones SSE simultáneas (con un contador atómico que responda 503), ponerles una duración máxima para que el cliente se reconecte, o servir SSE desde un hilo o pool separado.

7. **API-7**
   - **Severidad:** Media
   - **Categoría:** Validación de entradas / error de lógica
   - **Ubicación:** backend/src/api.cpp:601, 605, 612; backend/src/ledger.cpp:213; api.cpp:305
   - **Descripción:** `stake` y `delta` no tienen cota superior. `adjust_stake` calcula `stake + delta` con `int64_t`, que es un desbordamiento con signo (comportamiento indefinido). Así se puede llegar a un stake enorme o a uno que "pasa" la comprobación de negativo. Además, `SUM(stake)` en Postgres devuelve `numeric`, y si excede `int64`, `r.i64()` lanza `out_of_range`. `wrap()` lo traduce a **400** en `GET /api/stats`, de modo que el endpoint queda roto de forma permanente y con un código que culpa al cliente. Los valores extremos también llegan a la aritmética del sorteo y del quórum.
   - **Escenario:** `POST /api/nodes/1/stake {"delta":9223372036854775807}` seguido de `POST /api/nodes/2/stake {"delta":9223372036854775807}`. A partir de ahí, `GET /api/stats` responde 400 "numeric value out of range" en cada llamada.
   - **Corrección sugerida:** Acotar `stake` y `delta`, por ejemplo a `|x| ≤ 1e12`, con `__builtin_add_overflow` o una comprobación previa. Agregar `CHECK (stake >= 0 AND stake <= …)` en el esquema.

8. **API-8**
   - **Severidad:** Baja
   - **Categoría:** Manejo de errores
   - **Ubicación:** backend/src/api.cpp:147-158; api.cpp:461 y 503 (ids `INTEGER`); schema.sql:7, 95
   - **Descripción:**
     - `wrap()` traduce **cualquier** `std::invalid_argument` o `std::out_of_range` a 400, también los que vienen del lado servidor (`Result::i64` sobre NULL o sobre un `numeric` grande, `std::stoi` interno). Eso esconde fallos del servidor como si fueran errores del cliente.
     - `DbError` siempre se convierte en 500 y devuelve el mensaje crudo de Postgres, con nombres de restricciones, `DETAIL` y valores, lo cual es una fuga de información. Las violaciones de unicidad (SQLSTATE 23505) deberían ser 409.
     - `auditor_id` (`field<int64_t>`) y el id de `/api/auditors/:id/prove` (`path_i64`) llegan a columnas `INTEGER`. Un valor mayor que 2^31−1 produce "out of range for type integer" y responde **500**, contra la meta declarada de "nunca un 500".
   - **Escenario:** `POST /api/transactions {"auditor_id": 3000000000, …}` responde 500. `POST /api/auditors/3000000000/prove` también responde 500.
   - **Corrección sugerida:** Validar ese rango y responder 404/400. Sacar las excepciones numéricas del mapeo a 400, salvo las que se lanzan explícitamente al parsear la entrada. Mapear 23505 a 409 y no exponer `PQresultErrorMessage` al cliente; registrarlo en el log del servidor.

9. **API-9**
   - **Severidad:** Baja
   - **Categoría:** Validación de entradas
   - **Ubicación:** backend/src/api.cpp:427-447; schema.sql:9-10; crypto.cpp:88-92 (`base64_decode` ignora espacios y saltos de línea)
   - **Descripción:** La unicidad de auditores se basa en el texto de `public_key_spki`, y `ON CONFLICT (public_key_spki)` solo cubre esa columna. Pero `fingerprint` se calcula sobre el DER, y la decodificación ignora espacios y saltos de línea. La misma llave enviada con un `\n` o un espacio pasa `is_p256_spki`, tiene el mismo fingerprint y un texto distinto. El resultado es una violación de `auditors_fingerprint_key` y un **500** con el detalle de la restricción, cuando debería tratarse como el mismo auditor.
   - **Escenario:** Registrar una llave y después registrarla otra vez con `public_key_spki` igual más `"\n"`, con una prueba ZK válida.
   - **Corrección sugerida:** Canonicalizar la SPKI (decodificar y volver a codificar el DER parseado) antes de guardarla y de comparar, y usar `ON CONFLICT (fingerprint)`.

10. **API-10**
    - **Severidad:** Baja
    - **Categoría:** Error de lógica
    - **Ubicación:** backend/src/api.cpp:438-453
    - **Descripción:** Si se registra de nuevo una llave existente, la API responde **201** con `zk.context` y `c` calculados sobre el contexto *nuevo* (`register|<nombre nuevo>|<chal>`). Sin embargo, por los `coalesce`, en la base sigue guardado el contexto anterior, y el `name` enviado se ignora en silencio. La respuesta describe una prueba que no es la que quedó guardada y que `check_block` no va a verificar.
    - **Escenario:** El auditor "Ana" vuelve a registrar su llave con el nombre "Beto". Recibe 201 con `context "register|Beto|…"`, pero el nombre y la prueba guardados siguen siendo los de "Ana".
    - **Corrección sugerida:** Responder 200 o 409 con los datos realmente guardados (`RETURNING zk_context`), o rechazar el re-registro con un nombre distinto.

11. **API-11**
    - **Severidad:** Baja
    - **Categoría:** Procedimiento incompleto
    - **Ubicación:** backend/src/api.cpp:1070-1072, 1087-1089
    - **Descripción:** El restore de `node_copy` ignora el `Outcome` de `receive_chain`. Los tampers se restauran en orden `id DESC`. Si el `node_copy` se aplicó *después* de un tamper sobre la cadena de referencia (`block_hash` o `intermediate_block`), su restore corre primero: la cadena exportada todavía es inválida, el nodo la rechaza y conserva su copia corrupta. Aun así, se borra `tamper_log` y se responde `{"restored": n}` como si todo hubiera funcionado. Además, ese cambio en memoria ocurre dentro de una transacción SQL que todavía podría revertirse.
    - **Escenario:** tamper `block_hash`, luego tamper `node_copy`, luego restore. El panel de nodos sigue mostrando la copia corrupta y ya no queda registro que permita deshacerlo.
    - **Corrección sugerida:** Aplicar primero todos los restores SQL, hacer commit y después resincronizar los nodos afectados. Revisar `out.accepted` e informar las fallas en la respuesta.

12. **API-12**
    - **Severidad:** Baja
    - **Categoría:** Concurrencia / transacciones
    - **Ubicación:** backend/src/db.cpp:69, 98-112
    - **Descripción:** `Db::exec` llama a `PQreset` en silencio cuando la conexión está caída. Si eso ocurre dentro de un `Db::Transaction`, el `BEGIN` se pierde y las sentencias siguientes se ejecutan en autocommit. Al final, `COMMIT` solo produce un aviso ("no transaction in progress"), devuelve `COMMAND_OK` y cuenta como éxito. El resultado es un commit parcial, por ejemplo un bloque insertado sin sus transacciones confirmadas.
    - **Escenario:** Postgres se reinicia a mitad de `commit_block` o de `POST /api/transactions`.
    - **Corrección sugerida:** No reconectar mientras haya una transacción abierta. Llevar una bandera `in_tx_` y, si se detecta una reconexión, lanzar `DbError`. También se puede comprobar `PQtransactionStatus`.

13. **API-13**
    - **Severidad:** Baja
    - **Categoría:** Denegación de servicio
    - **Ubicación:** backend/src/api.cpp:31-45, 412-418; api.cpp:473-474, 700-701
    - **Descripción:** El límite global `kMaxOpenChallenges = 10000`, sin cuota por cliente, permite que un solo script agote los desafíos. Durante 5 minutos, todos los registros y "logins" ZK reciben 429. Además, cada `prove` fallido y cada `claim` prematuro insertan una fila en `event_log` sin límite, de modo que la bitácora y la base se pueden inundar.
    - **Escenario:** Un bucle de 10 000 `POST /api/zk/challenge` bloquea a todos los revisores.
    - **Corrección sugerida:** Usar una cuota por IP o un desafío ligado al nombre o id. Limitar la tasa de escritura en `event_log` o agregar los eventos repetidos.

14. **API-14**
    - **Severidad:** Baja
    - **Categoría:** Manejo de errores / procedimiento incompleto
    - **Ubicación:** backend/src/api.cpp:918-1052
    - **Descripción:** Hay varios problemas en `/api/demo/tamper`:
      - Un `kind` desconocido se valida *después* de buscar una transacción confirmada (líneas 1011-1014 frente a 1046-1049). Sin bloques, responde 409 "mine a block first" en vez de 400.
      - Cada tamper hace `INSERT tamper_log` y luego `UPDATE` sin transacción, solo con `db.lock()`. Si falla el `UPDATE`, queda en el log una entrada de algo que nunca se modificó.
      - `validator_signature` mira solo el último bloque. Si ese bloque es PoW, responde 409 aunque existan bloques PoS anteriores con votos.
    - **Escenario:** `POST /api/demo/tamper {"kind":"xyz"}` con la cadena vacía responde 409.
    - **Corrección sugerida:** Validar `kind` contra una lista al inicio, envolver cada caso en `Db::Transaction` y buscar el último bloque que tenga votos.

15. **API-15**
    - **Severidad:** Baja
    - **Categoría:** Otro (configuración)
    - **Ubicación:** .env.example:31-33; backend/src/env.cpp:34-36, 54-59; backend/src/main.cpp:152-171
    - **Descripción:**
      - `.env.example` usa comentarios en línea (`BLOCK_REWARD=10      # PoW: …`), pero el parser no los quita: el valor queda como `"10      # PoW…"`. Funciona solo de casualidad, porque `stoi` se detiene en el espacio. Un usuario que imite el formato con `PGPASSWORD=x # …` o `SERVER_HOST=0.0.0.0 # …` termina con el comentario dentro del valor.
      - `get_int` acepta basura parcial (`"10abc"` da 10) y vuelve al valor por defecto en silencio.
      - No se valida ningún rango. `MAX_TX_PER_BLOCK<=0` hace que el mempool siempre esté "vacío", y si es negativo produce un `LIMIT` negativo y un 500. `TIMESTAMP_SKEW_SECONDS` negativo rechaza todas las transacciones. `INITIAL_STAKE` y `BLOCK_REWARD` negativos son aceptados.
      - `SEED` pasa por `int`, así que queda limitado a 32 bits con extensión de signo.
      - `MAX_TX_PER_BLOCK` se lee dos veces (main.cpp:157 y 170).
    - **Escenario:** Con `MAX_TX_PER_BLOCK=-1`, `POST /api/consensus/propose` responde 500 por "LIMIT must not be negative".
    - **Corrección sugerida:** Quitar los comentarios en línea del ejemplo o soportar `#` precedido de espacio en valores sin comillas. Hacer un parseo estricto con rangos y abortar el arranque si un valor no es válido. Leer cada variable una sola vez.

16. **API-16**
    - **Severidad:** Baja
    - **Categoría:** Concurrencia
    - **Ubicación:** backend/src/api.cpp:1093-1094
    - **Descripción:** `reset` comprueba `consensus.running()` antes de tomar `chain_mu`, sin hacerlo de forma atómica respecto a `start()`. Si una ronda arranca entre la comprobación y el lock, `reset` gana `chain_mu`, borra el mempool y pone `locked = 0` mientras la ronda ya tiene sus apuestas. La ronda termina en "error" y se pierde la invariante de que el reset a mitad de ronda devuelve 409.
    - **Escenario:** Dos pestañas: una llama `propose` y otra `reset` casi al mismo tiempo.
    - **Corrección sugerida:** Hacer la comprobación y la reserva bajo el mismo mutex del coordinador, por ejemplo con un `consensus.try_block_rounds()`.

17. **API-17**
    - **Severidad:** Baja
    - **Categoría:** Validación de entradas
    - **Ubicación:** backend/src/api.cpp:92-111 (`field<int>`), 600, 782, 921
    - **Descripción:** `require_type<int>` solo comprueba `is_number_integer()`, y después `get<int>()` trunca en silencio los valores de 64 bits. En `tamper`, `node_id` se convierte de `int64` a `int` con `static_cast`. Así, valores fuera de rango aparecen como valores válidos.
    - **Escenario:** `POST /api/nodes {"count": 4294967306}` se trunca a 10 y responde 201. En `propose`, `{"nodes": 4294967306}` también se acepta.
    - **Corrección sugerida:** En `field<T>` para tipos enteros, leer el valor como `int64_t` y comprobar `std::numeric_limits<T>` antes de convertir.

18. **API-18**
    - **Severidad:** Baja
    - **Categoría:** Error de lógica
    - **Ubicación:** backend/src/api.cpp:511
    - **Descripción:** `std::llabs(now_ms() - ts)`, con `ts` controlado por el cliente, desborda (comportamiento indefinido) cuando `ts` es cercano a `INT64_MIN`, y `llabs(LLONG_MIN)` también es indefinido. En la práctica termina rechazado, pero depende del compilador.
    - **Escenario:** `timestamp_ms: -9223372036854775808`.
    - **Corrección sugerida:** Comprobar primero `ts > 0 && ts < now + skew && ts > now - skew` sin restas que puedan desbordar.

19. **API-19**
    - **Severidad:** Baja
    - **Categoría:** Validación de entradas
    - **Ubicación:** backend/src/api.cpp:320-328
    - **Descripción:** Si `content_b64` viene con un tipo incorrecto (por ejemplo un número), se ignora en silencio y se usa `content_text`. Si vienen los dos, gana `content_b64` sin aviso. El código no usa el patrón estricto `opt`/`field` que pide CLAUDE.md.
    - **Escenario:** `{"content_b64": 123, "content_text": "x"}` hace que se hashee "x" sin error.
    - **Corrección sugerida:** Usar `opt<std::string>` para ambos campos y responder 400 si llegan los dos o ninguno.

20. **API-20**
    - **Severidad:** Baja
    - **Categoría:** Rendimiento
    - **Ubicación:** backend/src/api.cpp:912-914 → ledger.cpp:497-499; main.cpp:177
    - **Descripción:** `verify_chain` mantiene el único lock de la base durante toda la validación: ECDSA y ZK de cada transacción, más el re-hash de artefactos de hasta 25 MB. Mientras tanto se bloquean todas las rutas y el minero. Además, `set_payload_max_length(25 MiB)` con 32 hilos, más las copias del JSON, el base64 decodificado y el parámetro de libpq, permite gastar alrededor de 3 GB de memoria con peticiones concurrentes.
    - **Escenario:** Pulsar Verify chain repetidamente con una cadena larga congela la UI.
    - **Corrección sugerida:** Exportar la cadena bajo lock y validarla sin lock, usando una conexión de solo lectura o un snapshot. Bajar el límite de payload o limitar las subidas concurrentes.

21. **API-21**
    - **Severidad:** Baja
    - **Categoría:** Otro (esquema)
    - **Ubicación:** db/schema.sql:46, 92-106, 111-123, 139-163
    - **Descripción:**
      - Falta un índice en `transactions(block_height)`, que `block_txs` y `/api/blocks/:h` consultan para cada bloque. Esto genera un seq scan por bloque en `export_chain` y `verify`.
      - `work_items.status` y `transactions.status` no tienen `CHECK`.
      - `nodes` no tiene `CHECK (stake>=0, locked BETWEEN 0 AND stake, balance>=0)`.
      - `consensus_rounds.block_height` no tiene `UNIQUE` (para los sellados) ni FK, aunque `round_stake_snapshot` toma ciegamente la fila 0.
      - `event_log` y `tamper_log` crecen sin límite.
      - En bases migradas, `pow_rewards.amount` queda con valor por defecto 0, de modo que las recompensas antiguas aparecen como 0.
    - **Escenario:** Con 1 000 bloques, cada verify ejecuta 1 000 escaneos completos de `transactions`.
    - **Corrección sugerida:** Agregar `CREATE INDEX … transactions(block_height)`, las restricciones `CHECK` y un índice único parcial `consensus_rounds(block_height) WHERE outcome='sealed'`.

22. **API-22**
    - **Severidad:** Info
    - **Categoría:** Otro (arranque)
    - **Ubicación:** backend/src/main.cpp:53-84, 88-97, 136-150; main.cpp:24-49
    - **Descripción:**
      - El `std::fill` que borra la passphrase es cosmético, porque `Ledger::passphrase_` la guarda durante toda la vida del proceso, y el compilador puede eliminar ese `fill`.
      - En una base sin nodos, cualquier passphrase de 12 o más caracteres se acepta sin confirmación. Un error de tipeo cifra todas las llaves futuras con ella.
      - Si se pulsa Ctrl-C mientras se lee la passphrase, el eco de la terminal no se restaura.
      - La passphrase se pide después de aplicar el esquema y crear el génesis, así que una passphrase inválida igual deja la base creada y migrada.
      - En `connect_or_create`, `dbname='<name>'` no se encuentra si el nombre lleva `'` o `\` (por el escape de `quote_conn`), y la base de mantenimiento `postgres` está fija en el código.
    - **Escenario:** Primer arranque con una passphrase mal tecleada: las llaves de los nodos quedan cifradas con ella sin ninguna advertencia.
    - **Corrección sugerida:** Pedir la passphrase dos veces cuando no existen nodos, validarla antes de tocar el esquema, restaurar la terminal con un manejador de señal y construir el conninfo de administración por campos en lugar de reemplazar texto.

23. **API-23**
    - **Severidad:** Info
    - **Categoría:** Código muerto o duplicado
    - **Ubicación:** backend/src/api.cpp:656-676, 711-716; db.cpp:6-11, 89-96; db.h:42
    - **Descripción:**
      - Los handlers `resync` y `receive-chain` repiten el mismo cuerpo.
      - `/api/events` usa `std::stoi` sobre `limit` dentro de un `try { } catch (...) {}` que traga el error, contra la guía de CLAUDE.md. Un `limit=abc` devuelve 50 sin aviso.
      - `exec_script` no comprueba `conn_` (`exec` sí lo hace).
      - `Result::bytea` devuelve un vector vacío en silencio si `PQunescapeBytea` falla.
      - `Result::i64` sobre un NULL lanza `invalid_argument`, que luego se convierte en 400 (ver API-8).
      - CLAUDE.md describe rutas y símbolos que ya no existen: `/api/mine/stream`, `MiningCoordinator`, `miners_json` y `difficulty_bits` en bits. El código usa `/api/consensus/stream` y dígitos hexadecimales.
    - **Escenario:** `GET /api/events?limit=abc` responde 200 con el límite por defecto de 50.
    - **Corrección sugerida:** Extraer un helper común para `deliver_chain` y su respuesta. Usar `opt` y parseo estricto para los parámetros de consulta. Actualizar CLAUDE.md.

## Resumen

El hallazgo más grave es **API-1**. La capa de base de datos corta en silencio los textos en el primer byte NUL, así que cualquier auditor puede meter una transacción firmada y válida que después no pasa `check_block`. Eso bloquea el consenso de forma permanente, y **API-2** lo agrava porque la admisión no aplica las mismas validaciones que el bloque. Los siguientes en gravedad son el CORS `*` con POST sin verificar `Content-Type`, que permite borrar la demo desde cualquier sitio web, la doble acreditación de recompensas con el tamper `reward_amount`, Postgres expuesto con contraseña fija en docker-compose, el agotamiento del pool de hilos por SSE y la falta de cotas en el stake. El resto son códigos HTTP incorrectos (500 o 400 donde corresponde otro), restore y transacciones parciales, configuración sin validar, y deuda de esquema y documentación. La validación de tipos con `field`/`opt` y el uso consistente de consultas parametrizadas están bien resueltos: no se encontró inyección SQL.
