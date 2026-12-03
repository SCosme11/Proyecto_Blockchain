# Auditoría BE: backend C++ (núcleo y consenso)

1. **BE-1**
   - Severidad: Alta
   - Categoría: Vulnerabilidad de seguridad
   - Ubicación: backend/src/ledger.cpp:345-362, backend/src/ledger.cpp:356, backend/src/ledger.cpp:269-292, backend/src/chain.cpp:76-79 (canonical_header)
   - Descripción: el hash del bloque solo cubre `height|prev|merkle|ts|proposer|nonce|difficulty`. La comprobación PoS de `check_block` usa datos que ningún hash ni firma protege: la tabla de stake congelada (`consensus_rounds.participants`), `attempt`, `total_stake`, `quorum_stake` y `stake_at_vote` de cada voto. Los votos firman solo `b.hash`, igual que la firma del proponente, sin separación de dominio. Por eso las garantías de "proponente legítimo del sorteo" y de "≥ 2/3 del stake firmó" dependen de metadatos que se pueden reescribir.
   - Escenario: en un bloque PoS se cambia `participants` a `[{validator:P, stake:1}]`, `total_stake = quorum_stake = 1`, y se borran los votos salvo el del proponente, poniéndole `stake_at_vote = 1`. Como la firma del proponente sobre `b.hash` también vale como voto, `select_proposer` elige a P, `check_vote_set` pasa y `GET /api/chain/verify` da el bloque por válido. Con esto se puede ocultar que los demás validadores votaron, o hacer pasar por válido un bloque que nunca alcanzó quorum. De la misma forma, quien tenga la llave de un solo nodo puede fabricar una cadena PoS "válida" para `receive_chain`. El BFT de 2/3 queda reducido a una sola firma.
   - Corrección sugerida: comprometer en la cabecera un `snapshot_root` (hash de la tabla `nombre:apuesta` ordenada), además de `attempt` y `total_stake`. Que cada voto firme un mensaje con dominio propio (`vote|v1|block_hash|validator|stake`). Que el proponente firme `propose|v1|block_hash`.

2. **BE-2**
   - Severidad: Media
   - Categoría: Vulnerabilidad de seguridad
   - Ubicación: backend/src/ledger.cpp:371-405, backend/src/chain.cpp:63-64, backend/src/selftest.cpp:91
   - Descripción: `check_block` no rechaza transacciones duplicadas dentro de un bloque, y `validate_chain` no las rechaza entre bloques (mismo `tx_id` o mismo `work_item_id`). El merkle duplica la última hoja en niveles impares, así que `[a,b,c]` y `[a,b,c,c]` tienen la misma raíz (CVE-2012-2459; el selftest lo comprueba como si fuera una propiedad deseable). `tx_count` tampoco entra en el hash. La unicidad solo la garantiza el `UNIQUE` de Postgres, no la ruta de validación que comparten la verificación y las copias por nodo.
   - Escenario: una cadena candidata en `receive_chain`, o una copia de nodo, con `txs=[a,b,c,c]` y `tx_count=4` en un bloque, o con la misma aprobación repetida en dos bloques. Pasa todas las comprobaciones y el nodo la adopta: una firma humana queda contada dos veces.
   - Corrección sugerida: en `check_block`, rechazar `tx_id` y `work_item_id` repetidos. En `validate_chain`, llevar un conjunto acumulado de ambos. Comprometer `tx_count` en la cabecera o rechazar los niveles impares cuyas dos últimas hojas coincidan.

3. **BE-3**
   - Severidad: Media
   - Categoría: Error de lógica
   - Ubicación: backend/src/network.cpp:109-121 (receive_chain), backend/src/ledger.cpp:339-344
   - Descripción: la regla de cadena más larga compara el número de bloques (`candidate.size()`), no el trabajo acumulado. Además, la dificultad la elige el minero y en la validación solo se exige el piso de 1 cero hex; no hay una dificultad objetivo de la red.
   - Escenario: un par minado con dificultad 1 (unos 16 hashes por bloque) envía una cadena con un bloque más que la honesta, minada con dificultad 6. El nodo la adopta y descarta la que costó mucho más trabajo.
   - Corrección sugerida: elegir por trabajo acumulado `Σ 16^d` en los bloques PoW. Fijar la dificultad mínima desde una regla de la cadena (constante o ajuste determinista) y validarla en `check_block`.

4. **BE-4**
   - Severidad: Media
   - Categoría: Otro defecto (concurrencia / denegación de servicio)
   - Ubicación: backend/src/ledger.cpp:497-500 (verify_chain), backend/src/ledger.cpp:396-403
   - Descripción: `verify_chain` toma el lock recursivo de la única conexión `PGconn` y lo mantiene durante toda la revalidación desde génesis. Eso incluye, por cada transacción, ECDSA, verificación ZK (multiplicaciones escalares) y re-hash del artefacto (bytea completo). Durante ese tiempo los 32 hilos HTTP y el consenso esperan.
   - Escenario: un cliente sin autenticar llama a `GET /api/chain/verify` en bucle sobre una cadena con cientos de transacciones y artefactos grandes. El servidor queda prácticamente serializado, y una ronda en curso no puede comprometer ni registrar eventos.
   - Corrección sugerida: exportar con el lock (como ya hace `export_chain`), soltarlo y validar fuera de él. Leer los artefactos en un solo SELECT por lote, y limitar la frecuencia o guardar en caché el resultado por `tip.hash`.

5. **BE-5**
   - Severidad: Media
   - Categoría: Otro defecto (concurrencia)
   - Ubicación: backend/src/consensus.cpp:53, 87, 100, 167-169
   - Descripción: `ConsensusCoordinator::start` mantiene `mu_` mientras llama a métodos de Ledger/DB: `ensure_nodes`, que genera llaves y ejecuta scrypt (unos 0.1 s por nodo nuevo, también con el lock de BD); `mempool`; `tip`; `lock_bets`; y `network_.sync_registry`, que exporta y revalida la cadena completa. Esto viola la regla documentada en CLAUDE.md ("Never call a Ledger/DB method while holding ... `ConsensusCoordinator::mu_`"). Hoy no se forma un ciclo, pero el orden queda invertido (`mu_` → db) y bastaría que un handler llamara a `snapshot()` dentro de un `db.lock()` para provocar un interbloqueo.
   - Escenario: la primera ronda con 20 nodos tarda unos 2 s en `ensure_nodes` más la validación completa en `sync_registry`. Mientras tanto `snapshot()` (el SSE de la UI) y `submit_vote` quedan bloqueados.
   - Corrección sugerida: hacer todas las lecturas de BD y la preparación antes de tomar `mu_`, y tomarlo solo para comprobar `running_`, publicar el estado y lanzar el hilo. Para evitar dos `start` simultáneos, usar un `compare_exchange` sobre un flag "starting".

6. **BE-6**
   - Severidad: Media
   - Categoría: Vulnerabilidad de seguridad (condición de carrera)
   - Ubicación: backend/src/consensus.cpp:87, 128-143, 169; backend/src/ledger.cpp:198-219, 510-513
   - Descripción: la validación "apuesta ≤ saldo" se hace sobre una lectura previa (`ensure_nodes`). El bloqueo llega después con `lock_bets`, que hace un `UPDATE ... SET locked=$1` sin condición, sin transacción y sin volver a comprobar `stake` ni `locked`. `adjust_stake` solo se niega si `locked > 0`.
   - Escenario: entre `ensure_nodes` y `lock_bets`, un `POST /api/nodes/:id/stake {delta:-100}` deja el stake del nodo en 0. La ronda sigue con `bet=100`: el nodo gana el sorteo y vota con un peso que ya no tiene (apuesta mayor que el saldo, el caso que la guía pide rechazar).
   - Corrección sugerida: en una sola transacción, `UPDATE nodes SET locked=$1 WHERE id=$2 AND locked=0 AND stake >= $1 AND NOT slashed`, comprobar `affected()==1` y abortar la ronda (409) si alguna fila falla. Opcionalmente, tomar `SELECT ... FOR UPDATE`.

7. **BE-7**
   - Severidad: Media
   - Categoría: Manejo deficiente de errores
   - Ubicación: backend/src/consensus.cpp:371-379, backend/src/consensus.cpp:604-627, backend/src/consensus.cpp:222-225
   - Descripción: `publish_block` (broadcast y `log_event` en BD) está dentro del mismo `try` que `commit_block`. Si falla después de que el commit tuvo éxito, el `catch` informa `outcome:"rejected"` y la fase `RECHAZADO`, y en PoS no se registra la recompensa (`reward_note`), aunque el bloque ya está en la cadena.
   - Escenario: un error transitorio de Postgres en `log_event("node_reject", ...)` justo tras el commit. La UI y `attempts_log_` dicen "rechazado", pero `tip` avanzó y el proponente sí recibió `POS_REWARD`.
   - Corrección sugerida: poner el resultado `sealed` inmediatamente después de `commit_block` y envolver `publish_block` en su propio `try`, que solo registre la advertencia.

8. **BE-8**
   - Severidad: Baja
   - Categoría: Error de lógica
   - Ubicación: backend/src/consensus.cpp:275-297, 349-354, 206-209
   - Descripción: el tope de 2 000 000 intentos por minero no es compatible con la dificultad máxima permitida por la API (`kMaxDifficulty = 6`, api.cpp:26). Con d=6 se esperan 16^6 ≈ 16.7 M hashes, y 10 mineros suman 20 M intentos: la probabilidad de no encontrar nonce es e^(-1.19) ≈ 30 % (≈ 9 % con 20 nodos). Además, cuando la ronda se cancela con `stop()`, el resultado dice "límite de intentos alcanzado" y se guarda como `no_quorum`, que es incorrecto.
   - Escenario: `POST /api/consensus/propose {mode:"pow", node_count:10, difficulty_hex_zeros:6}` termina en "SIN_GANADOR" en aproximadamente una de cada tres rondas. Cancelar una ronda queda registrado como un fallo de minado.
   - Corrección sugerida: calcular el presupuesto como `k·16^d / N`, o quitar el tope y depender de `stop_`. Distinguir `stop_` y registrar `outcome:"cancelled"`.

9. **BE-9**
   - Severidad: Baja
   - Categoría: Condición de carrera / error de lógica
   - Ubicación: backend/src/consensus.cpp:243-259 (submit_vote), 403-431 (cast_vote)
   - Descripción: `submit_vote` no comprueba el plazo de la ventana de votación; solo mira el `state` del slot. El slot está en `PosVoting` durante el retardo inicial de 50–300 ms y también entre la salida del bucle de espera y `state = PosAbstained`. En esos intervalos un voto externo se acepta con 200, pero nunca se cuenta.
   - Escenario: con `vote_window_ms=0`, un `POST /api/consensus/vote {validator, vote:"yes"}` enviado durante el retardo inicial responde "voto recibido", pero el validador aparece como `absent` y el bloque puede quedarse sin quorum.
   - Corrección sugerida: guardar el `deadline` en el coordinador y rechazar con 409 si `now_ms() >= deadline`. En `cast_vote`, consumir `external_votes_` y fijar el estado final dentro de la misma sección bajo `mu_`.

10. **BE-10**
    - Severidad: Baja
    - Categoría: Vulnerabilidad de seguridad (maleabilidad criptográfica)
    - Ubicación: backend/src/zk.cpp:57-62, 105-106, 116; backend/src/crypto.cpp:29-34, 88-106, 150-174
    - Descripción: se aceptan codificaciones no canónicas, comprobado compilando un caso de prueba contra el código real:
      - En la prueba ZK, `R` se acepta en forma híbrida (`06`/`07`) y en hexadecimal en mayúsculas. Se re-codifica antes del hash, así que una prueba alterada sigue verificando.
      - `d2i_PUBKEY` ignora los bytes sobrantes al final del SPKI. La huella se calcula sobre el DER con esa basura, por lo que el mismo par de llaves produce huellas distintas. Además, la ZK verifica.
      - `verify_p256` acepta firmas con S alto, es decir `(r, n-s)`.
    - Escenario:
      - Cambiar el byte `04` de `auditors.zk_r` por `06`/`07` no lo detecta `verify`, lo que debilita el sabotaje de demostración `zk_proof`.
      - Un revisor registra su misma llave varias veces añadiendo bytes al SPKI. Obtiene varias "identidades" con huella distinta que esquivan los `UNIQUE (public_key_spki)` y `UNIQUE (fingerprint)`.
    - Corrección sugerida: exigir `R_hex[0..1]=="04"` y hexadecimal en minúsculas (o comparar `encode_point(R)` con `R_hex`). En `load_spki`, exigir `p == der.data()+der.size()` y que el re-encode `i2d_PUBKEY` sea idéntico. Normalizar o rechazar firmas con S > n/2.

11. **BE-11**
    - Severidad: Baja
    - Categoría: Procedimiento incompleto
    - Ubicación: backend/src/ledger.cpp:332-334, 384-403, 391, 432
    - Descripción: la ruta única de validación deja sin comprobar varias cosas:
      - El génesis no se compara con `chain::block_hash(chain::genesis_header())`.
      - No se validan los timestamps de bloque (ni monotonía ni futuro).
      - No se valida la semántica de la transacción: `decision ∈ {APPROVED, REJECTED}`, `rules_hash` conocido, formato de `score`, sesgo de `timestamp_ms`. Eso solo se revisa en la API de entrada.
      - No se comprueba que `t.work_item_id` (la columna) coincida con el `work_item_id` firmado; `commit_block` marca `on_chain` el de la columna sin mirar `affected()`.
      - No se comprueba que `zk_context` empiece por `register|<nombre del auditor>|`.
      - `parse_canonical` usa `std::stoll`, que acepta prefijos como `"12abc"` o `" 12"`.
    - Escenario: en una cadena recibida de un par, una transacción firmada con `decision="MAYBE"` o un bloque con timestamp de 2099 se aceptan. Una discrepancia entre la columna y el payload firmado marca como en cadena un work item distinto del aprobado.
    - Corrección sugerida: mover a `check_block` las validaciones de forma (hex de 64, decisión, versión de reglas). Comparar `f.work_item_id == t.work_item_id`. Validar el contexto ZK y el génesis canónico. Parsear los enteros de forma estricta (`std::from_chars` y consumir toda la cadena).

12. **BE-12**
    - Severidad: Baja
    - Categoría: Procedimiento incompleto
    - Ubicación: backend/src/consensus.cpp:632-644, 619-627, 673-676
    - Descripción: en PoS solo se inserta fila en `consensus_rounds` para los casos `sealed` y `rejected_retry`. Los finales `no_quorum` con proponente honesto, `rejected` (excepción al comprometer) y "round stopped" no dejan registro. PoW sí registra su `no_quorum` (línea 350). Por eso la bitácora y el historial de rondas quedan incompletos e inconsistentes entre modos.
    - Escenario: una ronda PoS con `abstain_count` que impide el 2/3 termina en "quórum no alcanzado", pero no aparece en `/api/events` ni en `consensus_rounds`.
    - Corrección sugerida: insertar la fila (con `outcome` `no_quorum`, `rejected` o `cancelled`) en todos los caminos de salida de `run_pos`.

13. **BE-13**
    - Severidad: Baja
    - Categoría: Validación de entradas (desbordamiento entero)
    - Ubicación: backend/src/ledger.cpp:213, backend/src/consensus.cpp:161, backend/src/chain.cpp:106-107, 128
    - Descripción: `stake + delta`, `n.stake * p.bet_pct`, la suma `total` en `select_proposer` y `2 * total_stake` en `quorum_threshold` son `int64_t` sin cota. El desbordamiento con signo es comportamiento indefinido. `delta` llega del cliente como `int64` arbitrario.
    - Escenario: `POST /api/nodes/1/stake {delta: 9e18}` y lo mismo en otro nodo. La suma de stakes desborda a negativo, `select_proposer` devuelve "" y la ronda falla con "sorteo produjo un proponente desconocido". Con `stake ≈ 1e17`, `stake*100` desborda y la apuesta por defecto queda en 1.
    - Corrección sugerida: acotar stake y delta (por ejemplo ≤ 1e12) en `adjust_stake`, `ensure_nodes` y la API. Usar `__builtin_*_overflow` o `__int128` en las sumas y productos.

14. **BE-14**
    - Severidad: Baja
    - Categoría: Vulnerabilidad de seguridad (fuga de secretos en memoria/disco)
    - Ubicación: backend/src/ledger.cpp:130, 108-119, 139-143; backend/src/ledger.h:35, 178; backend/src/crypto.cpp:281
    - Descripción: el manejo de secretos queda por debajo de lo que declara README:
      - `Ledger::passphrase_` guarda la frase en claro durante toda la vida del proceso, sin `OPENSSL_cleanse`. El borrado en main.cpp no sirve de mucho porque queda esta copia.
      - Cada `NodeRow` copia el PEM privado (`nodes()`, `ensure_nodes()`), con lo que hay copias en muchos objetos temporales que no se limpian.
      - La migración legada hace `DROP COLUMN private_key_pem`, pero Postgres no borra físicamente los datos (tuplas muertas, WAL) hasta un `VACUUM FULL`. README dice "no clear copy remains".
      - `open_secret` devuelve el texto en claro en un `std::string` que nadie limpia.
    - Escenario: un volcado de memoria del proceso, o del directorio de datos de Postgres tras la migración, revela la frase o las llaves PEM.
    - Corrección sugerida: no copiar el PEM en `NodeRow`; firmar mediante `Ledger::sign_as(name, msg)` contra el vault. Derivar y guardar solo una clave de sellado, o limpiar `passphrase_` cuando ya no haga falta. Tras migrar, recomendar `VACUUM FULL nodes` y ajustar el README.

15. **BE-15**
    - Severidad: Baja
    - Categoría: Manejo deficiente de errores
    - Ubicación: backend/src/crypto.cpp:41, 113-123, 165-168; backend/src/chain.cpp:60; backend/src/consensus.cpp:326-330, 547-552
    - Descripción:
      - No se comprueba el retorno de `EVP_Digest`: si falla, `sha256` devuelve 32 ceros en silencio.
      - Tampoco se comprueban `PEM_write_bio_PrivateKey`, `i2d_PUBKEY` ni `i2d_ECDSA_SIG`. Un valor negativo se convierte a un `size_t` enorme y provoca `bad_alloc`.
      - `merkle_root` ignora el `false` de `from_hex`.
      - Si `threads.emplace_back` lanza `system_error` a mitad de la creación, el `vector<std::thread>` se destruye con hilos todavía *joinable* y el proceso termina con `std::terminate`.
    - Escenario: con presión de recursos (límite de hilos), una ronda PoS con 20 validadores tumba el servidor completo en lugar de fallar la ronda.
    - Corrección sugerida: comprobar cada retorno de OpenSSL y lanzar o devolver "". En `merkle_root`, propagar el error de `from_hex`. Envolver la creación de hilos en un guardián RAII que señale `stop_` y haga `join` de los ya creados.

16. **BE-16**
    - Severidad: Baja
    - Categoría: Validación de entradas
    - Ubicación: backend/src/env.cpp:54-60, 24-38
    - Descripción: `get_int` usa `std::stoi`. Acepta valores como `"10abc"`, no comprueba rangos, y ante un desbordamiento devuelve el valor por defecto en silencio. Por eso `SEED` > 2^31-1 se convierte en 0, es decir semilla aleatoria, y se pierde la reproducibilidad sin aviso. Un `MAX_TX_PER_BLOCK` negativo genera `LIMIT -1` y cada ronda falla con un error de Postgres. El parser de `.env` tampoco elimina comentarios en línea (`KEY=val # nota`).
    - Escenario: con `SEED=4294967296` en `.env`, las rondas dejan de ser reproducibles y no aparece ningún mensaje.
    - Corrección sugerida: parsear de forma estricta con `from_chars` y el tipo adecuado (`uint64_t` para SEED). Validar rangos al arrancar y abortar con un mensaje claro.

17. **BE-17**
    - Severidad: Baja
    - Categoría: Error de lógica
    - Ubicación: backend/src/chain.cpp:131-162 (check_vote_set)
    - Descripción: la función pura que el selftest presenta como garantía tiene huecos:
      - Acepta un snapshot vacío con `total=0`, `quorum=0` y sin votos, sin dar ningún error.
      - Admite entradas con stake ≤ 0.
      - Con nombres duplicados en el snapshot, `table[e.name]` sobrescribe el valor pero `snapshot_total` suma ambos.
      - Los votos rechazados por desconocidos o por stake incorrecto siguen sumándose en `sum`.

      Hoy `select_proposer` cubre el caso vacío en `check_block`, pero por casualidad, no por diseño.
    - Escenario: un snapshot `[{a,10},{a,10}]` con `total=20` y voto `{a,10}` da un 50 % presentado como coherente con el total.
    - Corrección sugerida: rechazar snapshots vacíos, stakes ≤ 0, nombres duplicados y `total_stake ≤ 0`, y sumar solo los votos válidos.

18. **BE-18**
    - Severidad: Baja
    - Categoría: Otro defecto (calidad de pruebas / build)
    - Ubicación: backend/src/selftest.cpp:162-170, 205-207, 91; backend/CMakeLists.txt:4-8, 33-34
    - Descripción:
      - La prueba "PoS redraw termination" es tautológica: decrementa un contador local y no ejecuta código del proyecto.
      - Si falta el archivo de reglas, las pruebas del motor de reglas se marcan `SKIP` y el binario sale con 0.
      - Se afirma como correcta la duplicación de merkle (ver BE-2).
      - No hay pruebas para BE-1, BE-10 ni BE-17.
      - CMake no activa advertencias (`-Wall -Wextra`), ni endurecimiento (`_FORTIFY_SOURCE`, `-fstack-protector-strong`), ni registra `ledger_selftest` con `enable_testing()`/`add_test`.
    - Escenario: ejecutar `ledger_selftest` desde fuera de `backend/` reporta "ALL PASSED" sin haber probado las reglas.
    - Corrección sugerida: que un SKIP cuente como fallo, o localizar las reglas por ruta absoluta. Probar `run_pos`/`check_block` con stubs. Añadir pruebas de no maleabilidad y de duplicados. Añadir flags de advertencia y endurecimiento, y CTest.

19. **BE-19**
    - Severidad: Info
    - Categoría: Código duplicado / mantenibilidad
    - Ubicación: backend/src/zk.cpp:25-30 y 40-54; backend/src/crypto.cpp:20-34; backend/src/consensus.cpp:20, 345-347; backend/src/ledger.cpp:274-284, 502-506
    - Descripción:
      - Los *deleters* (`PkeyDel`, `BioDel`) y la lectura de SPKI (`spki_point` repite `load_spki`) están duplicados entre crypto.cpp y zk.cpp. Además, el SPKI se parsea dos veces por verificación.
      - `kMinMiners` duplica `kMinNodes` de api.cpp.
      - En PoW, `participants[].stake` guarda el número de intentos y se persiste en `consensus_rounds`, una columna que en PoS significa stake.
      - `round_stake_snapshot` silencia con `catch(...)` cualquier error de parseo.
      - `consensus_rounds.block_height` no es `UNIQUE`, y `round_*` toman la primera fila arbitraria.
      - `Ledger::reward(h)` recorre todas las recompensas para encontrar una.
    - Escenario: un cambio en el formato de la llave o en los límites de nodos tiene que hacerse en dos sitios. Un `participants` corrupto se reporta como "proponente incorrecto", no como "snapshot ilegible".
    - Corrección sugerida: exponer `crypto::load_public_key` y reutilizarla. Centralizar los límites en un header común. Usar un campo `attempts` separado en PoW. Registrar el error de parseo como error del bloque. Añadir `UNIQUE (block_height)` parcial y `WHERE height=$1` en `reward`.

**Resumen**

El núcleo criptográfico (SHA-256, ECDSA, sellado scrypt + AES-GCM, verificación Schnorr) está bien implementado. El problema más grave está en el diseño de la verificación PoS: el quorum de 2/3 y el sorteo se comprueban sobre metadatos que ningún hash ni firma protege, así que una sola firma basta para que un bloque PoS pase `verify` (BE-1). La validación de cadenas recibidas también tiene huecos: no detecta transacciones duplicadas ni el ataque merkle de CVE-2012-2459 (BE-2), y la regla de cadena más larga cuenta bloques en vez de trabajo (BE-3). Hay además problemas de concurrencia y atomicidad: el lock global de BD se retiene durante la verificación completa (BE-4), `start()` incumple el orden de locks documentado (BE-5), el bloqueo de apuestas tiene un TOCTOU (BE-6) y un bloque ya comprometido puede reportarse como rechazado (BE-7). El resto son defectos de severidad baja de maleabilidad, desbordamiento, auditoría incompleta e higiene de secretos y pruebas.
