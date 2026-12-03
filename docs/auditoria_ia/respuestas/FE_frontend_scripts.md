# Auditoría FE: frontend y scripts

1. **ID:** FE-1
   - **Severidad:** Media
   - **Categoría:** Errores de lógica
   - **Ubicación:** frontend/src/tabs/Auditor.tsx:135-146, 76-79, 337, 377
   - **Descripción:** `verifyArtifact` es asíncrono y no comprueba que el elemento verificado siga siendo el seleccionado cuando termina. El efecto de `selectedId` (76-79) pone `integrity` en `idle` al cambiar de elemento. Pero si la promesa del elemento anterior se resuelve después, escribe `status: 'ok'` sin importar qué elemento esté abierto. El botón "Sign" (377) solo depende de `integrity.status === 'ok'`.
   - **Escenario:** El revisor selecciona el elemento #3 y pulsa "Download & verify". Antes de que termine la descarga (por ejemplo, un artefacto de 20 MB), selecciona el #4. La verificación del #3 termina y deja `ok`. El revisor puede firmar el #4 sin haberlo descargado ni re-hasheado nunca. Esto anula la garantía de "sé lo que firmo" que muestra la UI.
   - **Corrección sugerida:** Guardar el `id` dentro del estado (`{status, id, computed}`) y habilitar la firma solo si `integrity.id === item.id && integrity.work_hash === item.work_hash`. Otra opción es descartar el resultado si `selectedId` cambió (con un ref o un AbortController).

2. **ID:** FE-2
   - **Severidad:** Media
   - **Categoría:** Procedimientos incompletos
   - **Ubicación:** frontend/src/tabs/Auditor.tsx:122, 126, 170-183; frontend/src/crypto.ts:39-47
   - **Descripción:** La identidad guardada en IndexedDB conserva un `auditorId` numérico que sobrevive a la recreación de la BD. El reintento de `sign()` solo cubre el caso `e.message === 'auditor not registered'`. Si la BD se recrea y la secuencia vuelve a asignar ese id a otro auditor, el servidor construye el canónico con la huella del otro auditor (backend/src/api.cpp:524-537) y responde `400 canonical mismatch`. Ese error no activa el reintento. `proveIdentity` también usa el id viejo en el contexto `login|<id>|…` y queda probando contra otro auditor. Además, la comparación se hace por texto del mensaje, no por código HTTP.
   - **Escenario:** Se hace `DROP DATABASE`, el servidor arranca y el auditor B se registra primero (id 1). El navegador de A tiene `auditorId: 1`. Al firmar recibe "canonical mismatch" y al probar identidad ve "Proof rejected", sin ninguna forma de recuperarse desde la UI.
   - **Corrección sugerida:** Resolver el id por huella antes de usarlo (por ejemplo, `GET /api/auditors?fingerprint=` o re-registrar de forma idempotente con ZK, ya que el `ON CONFLICT` devuelve el id). Comparar `e.status === 404` en lugar del texto. Tratar también como "id obsoleto" una respuesta cuyo `details.expected` traiga otra huella.

3. **ID:** FE-3
   - **Severidad:** Media
   - **Categoría:** Errores de lógica (condición de carrera)
   - **Ubicación:** frontend/src/tabs/Auditor.tsx:72-74, 155, 166-170
   - **Descripción:** `commentHash` se calcula en un `useEffect` asíncrono sin cancelación. `sign()` envía el `comment` actual, pero construye el canónico con el `commentHash` que haya en el estado. Ese valor puede ser de una versión anterior del comentario, ya sea porque el usuario pulsa "Sign" antes de que termine el digest o porque dos digests se resuelven en otro orden. El botón no se deshabilita mientras el hash está pendiente.
   - **Escenario:** El revisor escribe un último carácter y pulsa Enter o "Sign" de inmediato. El canónico lleva `sha256("…sin el último carácter")`, el servidor recalcula `sha256(comment)` y responde `400 canonical mismatch`. Lo que se previsualizó no es lo que se firmó.
   - **Corrección sugerida:** Dentro de `sign()`, calcular `await sha256Hex(comment)` y usar ese valor para construir el canónico. En el efecto de previsualización, descartar resultados obsoletos con una bandera de cancelación.

4. **ID:** FE-4
   - **Severidad:** Media
   - **Categoría:** Manejo deficiente de excepciones o errores
   - **Ubicación:** frontend/src/crypto.ts:8, 13-16, 62, 75; frontend/src/tabs/Auditor.tsx:72-74
   - **Descripción:** `globalThis.crypto.subtle` solo existe en contextos seguros (HTTPS o `localhost`). Si la UI se abre por HTTP con una IP o un nombre de host (por ejemplo, con `SERVER_HOST=0.0.0.0` y acceso desde la LAN), `subtle` es `undefined`. Cada llamada lanza `TypeError: Cannot read properties of undefined`. El efecto de la línea 73 lo lanza en cada tecla como rechazo no manejado, y crear la identidad muestra un mensaje críptico.
   - **Escenario:** Abrir `http://192.168.1.10:8080`, ir a "Review & sign" y crear una clave. Aparece el error `Cannot read properties of undefined (reading 'importKey')` y el flujo humano queda inutilizable sin una explicación.
   - **Corrección sugerida:** Al cargar, comprobar `window.isSecureContext && crypto.subtle` y mostrar un aviso claro ("abre la app por https o localhost"). Añadir `.catch` en el efecto del hash.

5. **ID:** FE-5
   - **Severidad:** Baja
   - **Categoría:** Vulnerabilidades de seguridad (manejo de llaves)
   - **Ubicación:** frontend/src/crypto.ts:2-6, 49-54, 93-97, 109; frontend/src/tabs/Auditor.tsx:166, 203-205
   - **Descripción:** La documentación y la UI dicen que el password "unwraps it into a NON-extractable CryptoKey". En la práctica, `importUnlocked` siempre devuelve también `dHex`, el escalar privado como `string` de JS, incluso en la ruta de firma, donde no se necesita salvo para el reintento. El JWK en claro también queda como string tras `JSON.parse`. Los strings de JS son inmutables y no se pueden borrar, así que la clave privada queda en el heap hasta que actúe el GC. Además, `proveKnowledge` hace la cuenta `k + c·d` con BigInt, que no es de tiempo constante.
   - **Escenario:** Cualquier XSS futuro o volcado de memoria del proceso del navegador obtiene `d` durante y después de cada firma, no solo durante el registro o la prueba ZK.
   - **Corrección sugerida:** Exponer `dHex` solo en las rutas de prueba ZK (con una función `unlockForProof` aparte) y no devolverlo en `unlockKey` para firmar. Ajustar el texto de la cabecera y de la UI para que no prometa más de lo que se cumple.

6. **ID:** FE-6
   - **Severidad:** Baja
   - **Categoría:** Errores de lógica (criptografía)
   - **Ubicación:** frontend/src/zk.ts:36-39; frontend/src/crypto.ts:93-97, 100-110; frontend/src/tabs/Auditor.tsx:120-125
   - **Descripción:** La comprobación `Point.BASE.multiply(d).toHex(false) !== qHex` es tautológica, porque `qHex` sale del mismo JWK descifrado (`x`, `y`) que `d`. En ningún momento se verifica que la clave descifrada corresponda a la identidad guardada (`publicKeySpki` o `publicPointHex`). El AES-GCM tampoco usa AAD que ate el `ciphertext` a la huella. En `proveIdentity`, la prueba se genera con `key.qHex` y la comprobación local con `me.publicPointHex`, que son dos fuentes distintas.
   - **Escenario:** Un registro de IndexedDB con el blob `wrapped` de otra identidad (por manipulación local o por un bug de migración) se descifra sin error. El usuario "prueba" o firma con una clave que no es la de la identidad mostrada, y solo ve un rechazo del servidor sin diagnóstico.
   - **Corrección sugerida:** En `unlockKey`, comparar `'04'+x+y` con `id.publicPointHex` y fallar con un mensaje claro si no coinciden. Usar `additionalData = fingerprint` en el cifrado AES-GCM.

7. **ID:** FE-7
   - **Severidad:** Baja
   - **Categoría:** Procedimientos incompletos
   - **Ubicación:** frontend/src/tabs/Auditor.tsx:86-97; frontend/src/crypto.ts:163-170
   - **Descripción:** `createIdentity` registra la clave en el servidor antes de persistirla en local. Si `keyStore.save` falla (cuota, modo privado, IndexedDB bloqueado), el servidor ya tiene un auditor cuya clave privada se perdió. Además, `tx()` resuelve en `req.onsuccess`, no en `transaction.oncomplete`, así que un aborto posterior (por ejemplo, `QuotaExceededError` al confirmar) se reporta como éxito.
   - **Escenario:** En Firefox en modo privado con IndexedDB restringido, se crea el auditor #7 en la BD y el navegador no guarda nada. El auditor queda huérfano y no hay forma de borrarlo desde la UI.
   - **Corrección sugerida:** Guardar primero en local (con `auditorId` pendiente) y actualizar el registro después de registrarse. Resolver `tx()` en `transaction.oncomplete` y rechazar en `onabort` o `onerror`.

8. **ID:** FE-8
   - **Severidad:** Baja
   - **Categoría:** Otros defectos (recursos y concurrencia)
   - **Ubicación:** frontend/src/crypto.ts:148-170
   - **Descripción:** Cada operación de `keyStore` llama a `openDb()` y nunca cierra la `IDBDatabase`. Tampoco hay manejadores `onblocked` ni `onversionchange`. Las conexiones se acumulan y, si otra pestaña tiene una conexión v1 abierta, la migración a v2 queda bloqueada para siempre: la promesa nunca resuelve y la UI se queda sin identidades ni error. La migración v1→v2 (155) también borra en silencio las claves antiguas sin avisar al usuario.
   - **Escenario:** Una pestaña antigua con la app v1 está abierta y se carga la nueva versión. `keyStore.list()` nunca resuelve y la lista de revisores queda vacía sin ningún mensaje.
   - **Corrección sugerida:** Cachear una única conexión, añadir `db.onversionchange = () => db.close()` y `req.onblocked = () => reject(...)`, y avisar al usuario cuando se descarten identidades v1.

9. **ID:** FE-9
   - **Severidad:** Baja
   - **Categoría:** Errores de lógica
   - **Ubicación:** frontend/src/tabs/ConsensusArena.tsx:84, 169-172, 355, 366, 380, 394, 406, 425, 450
   - **Descripción:** Toda la vista de la ronda usa el `mode` local (por defecto `'pos'`) en lugar de `snap.mode`. Si la página se carga, o otra pestaña o un script inicia una ronda en el otro modo, la UI pinta la plantilla equivocada. Como los botones de modo se deshabilitan con `running`, el usuario no puede corregirlo hasta que la ronda termine.
   - **Escenario:** `casos.mjs` o una segunda pestaña inicia una ronda PoW y se recarga la UI. Se ve "votando", la barra de quórum vacía y ninguna tarjeta de mineros, aunque el SSE trae `miners`.
   - **Corrección sugerida:** Usar `const viewMode = snap?.running ? snap.mode : mode` para renderizar, o sincronizar `setMode(snap.mode)` cuando `snap.running` sea verdadero.

10. **ID:** FE-10
    - **Severidad:** Baja
    - **Categoría:** Manejo deficiente de excepciones o errores
    - **Ubicación:** frontend/src/App.tsx:45-49; frontend/src/tabs/ChainExplorer.tsx:26-34, 36-49, 63-69; frontend/src/tabs/ConsensusArena.tsx:111, 333; frontend/src/tabs/AgentSimulator.tsx:93-98
    - **Descripción:** Varias acciones no capturan errores y producen rechazos no manejados sin ningún aviso en la UI:
      - `resetAll`.
      - `verify`, que tiene `try/finally` pero no `catch`.
      - `toggle` y `restore`.
      - `api.stopConsensus()`.
      - `JSON.parse` dentro de `es.onmessage`.
      - `onFile`.
    - **Escenario:** Pulsar "Reset demo data" durante una ronda: el servidor responde 409 "stop the consensus round first" y la UI no muestra nada. Si `/api/chain/verify` responde 500, el botón vuelve a "Verify chain" sin ningún mensaje.
    - **Corrección sugerida:** Envolver cada acción en `try/catch` y mostrar el error con `setMsg` o `ErrorBox`. Proteger `JSON.parse` del SSE con `try`.

11. **ID:** FE-11
    - **Severidad:** Baja
    - **Categoría:** Otros defectos (concurrencia y rendimiento)
    - **Ubicación:** frontend/src/components/ui.tsx:61-83
    - **Descripción:** `usePoll` usa `setInterval` sin controlar si hay una petición en curso ni el orden de las respuestas. Con un servidor lento (un solo `PGconn` serializado, según CLAUDE.md) las peticiones se acumulan, y una respuesta vieja puede sobrescribir una nueva. Tampoco cancela `setData` después de desmontar el componente. La pestaña de consenso tiene 6 sondeos simultáneos más el SSE.
    - **Escenario:** Durante un `verify_chain` largo que retiene el lock de la BD, cada pestaña sigue encolando `/api/stats`, `/api/mempool`, `/api/nodes/sync`, etc. cada 2 a 5 s. Cuando la BD se libera, las respuestas llegan desordenadas y la UI muestra por un momento el estado anterior.
    - **Corrección sugerida:** Usar un `setTimeout` encadenado después de cada respuesta (o una bandera `inFlight`), un número de secuencia para descartar respuestas viejas y un `AbortController` al desmontar.

12. **ID:** FE-12
    - **Severidad:** Baja
    - **Categoría:** Manejo deficiente de excepciones o errores
    - **Ubicación:** frontend/src/App.tsx:26-28, 72-74, 86-94
    - **Descripción:** La configuración se pide una sola vez. Si el servidor no estaba arriba al cargar, `config` queda en `null` para siempre: `<main>` no se renderiza y el banner de error persiste (`configErr ?? statsErr`) aunque `/api/stats` ya responda. Además, `loadTab` acepta cualquier string de `localStorage` sin validarlo, y un valor desconocido deja la pantalla en blanco.
    - **Escenario:** Abrir la UI y después arrancar `ledger_server`. El contador de stats se actualiza, pero las pestañas siguen vacías hasta recargar la página.
    - **Corrección sugerida:** Reintentar `api.config()` mientras sea `null` (con el mismo sondeo) y limpiar `configErr` cuando tenga éxito. Validar el tab contra la lista de ids.

13. **ID:** FE-13
    - **Severidad:** Baja
    - **Categoría:** Errores de lógica
    - **Ubicación:** frontend/src/tabs/ConsensusArena.tsx:141
    - **Descripción:** `p.seed = Number(seed)` acepta valores que no son enteros seguros. Con `"1e30"`, valores mayores que 2^53 o decimales, el número se envía redondeado o como flotante y el servidor responde 400 por tipo. En el caso peor, una semilla grande se redondea en silencio, así que la ronda "reproducible" no usa la semilla que el usuario escribió.
    - **Escenario:** Semilla `9007199254740993`: se envía `9007199254740992`, el servidor muestra otra semilla y no se puede reproducir la ronda anunciada.
    - **Corrección sugerida:** Validar con `/^\d{1,15}$/` (o `Number.isSafeInteger`) antes de enviar y mostrar un error en el formulario.

14. **ID:** FE-14
    - **Severidad:** Baja
    - **Categoría:** Procedimientos incompletos
    - **Ubicación:** frontend/src/tabs/ConsensusArena.tsx:678-686
    - **Descripción:** Después de `claimReward` solo se recargan los eventos. Ni `rewards` ni `nodes` se actualizan (el saldo puede cambiar), así que la tabla muestra datos viejos hasta el siguiente sondeo de 4 s, y los nodos (`usePoll(api.nodes, 0)`) no se actualizan hasta la siguiente ronda.
    - **Escenario:** Se reclama una recompensa madura. La columna "saldo" de "Nodos & stake" no cambia aunque el servidor ya la acreditó.
    - **Corrección sugerida:** Llamar a `reloadRewards()` y `reloadNodes()` en el `finally`.

15. **ID:** FE-15
    - **Severidad:** Baja
    - **Categoría:** Otros defectos (inconsistencias de verificación TS/C++)
    - **Ubicación:** frontend/src/zk.ts:48-58 frente a backend/src/zk.cpp:105-107
    - **Descripción:** `verifyKnowledge` (la "comprobación local" que muestra la UI) no aplica las mismas reglas que el servidor. Acepta `R` comprimido (66 hex) y `s` de cualquier longitud, mientras que C++ exige `R` de 130 hex y `s` de 64. La UI puede mostrar "Local check: valid" y "Proof rejected" para la misma prueba, lo que contradice el comentario "same equation the server runs".
    - **Escenario:** Una prueba con `R` en formato comprimido pasa la comprobación local y el nodo la rechaza.
    - **Corrección sugerida:** Replicar las reglas: `proof.R.length === 130 && /^04/.test(R) && proof.s.length === 64`.

16. **ID:** FE-16
    - **Severidad:** Baja
    - **Categoría:** Código muerto o duplicado (pruebas que no prueban nada)
    - **Ubicación:** scripts/casos.mjs:467; scripts/e2e.mjs:153, 159
    - **Descripción:** `check(diff !== picks[0] || true, …)` y `check((dSnap.result?.attempts ?? 1) >= 1, …)` son tautologías: siempre pasan. La de e2e debería demostrar que hubo re-sorteo (`attempts >= 2`) y no lo hace. `anyNode` (e2e:159) se declara y nunca se usa.
    - **Escenario:** Una regresión que elimine el re-sorteo PoS o haga que la semilla no influya en el subconjunto de validadores pasa en verde ambos scripts.
    - **Corrección sugerida:** Usar `attempts >= 2` o `attempts_log[0].outcome === 'rejected_retry'` en e2e. En casos, probar con varias semillas y exigir que al menos una produzca otro subconjunto, o eliminar el check. Borrar `anyNode`.

17. **ID:** FE-17
    - **Severidad:** Baja
    - **Categoría:** Manejo deficiente de excepciones o errores (scripts)
    - **Ubicación:** scripts/e2e.mjs:29, 50, 118, 133-135; scripts/casos.mjs:55, 111-114, 123-124, 461, 466, 492, 505; scripts/casos.mjs:45-53 y e2e.mjs:106-110
    - **Descripción:** Los scripts no comprueban el resultado del `reset` inicial ni de muchos pasos previos (registro, envío de tx, `seal`), e indexan respuestas que pueden ser `null` o un objeto de error:
      - `queue.length`, `snap.result.height`, `snap.validators.map`, `snap.attempts_log.length`.
      - `for (const n of zeroed)`.

      Ante cualquier fallo, el script muere con `TypeError` en lugar de registrar un `FAIL` y seguir. `waitForRound` puede devolver una ronda que sigue `running` tras el timeout, y las secciones siguientes fallan en cascada con 409.
    - **Escenario:** Si `/api/demo/reset` devuelve 409 porque quedó una ronda viva, e2e sigue con datos sucios y luego aborta con `TypeError: Cannot read properties of null (reading 'length')`, sin el resumen final.
    - **Corrección sugerida:** Hacer `check` del `status` del reset y abortar con un mensaje claro. Usar `?.` o guardas en los accesos. Si `waitForRound` agota el tiempo, llamar a `/api/consensus/stop` y fallar. Envolver todo en `try/catch` para imprimir siempre el resumen.

18. **ID:** FE-18
    - **Severidad:** Baja
    - **Categoría:** Otros defectos (operación)
    - **Ubicación:** scripts/e2e.mjs:6, 29; scripts/casos.mjs:7, 55
    - **Descripción:** Ambos scripts apuntan por defecto a `http://127.0.0.1:8080`, la instancia principal, y lo primero que hacen es `/api/demo/reset`. CLAUDE.md pide ejecutarlos contra una BD desechable (`SERVER_PORT=8081`). Ejecutarlos sin argumentos borra los datos de la demo principal sin confirmación. `casos.mjs` además mueve stakes, marca nodos como deshonestos y deja todos los nodos castigados.
    - **Escenario:** `node scripts/casos.mjs` antes de una presentación borra el trabajo, las transacciones y los bloques de la instancia principal.
    - **Corrección sugerida:** Exigir la URL como argumento obligatorio o usar `8081` por defecto. También se puede pedir `--yes` o la variable `LEDGER_ALLOW_RESET=1`.

19. **ID:** FE-19
    - **Severidad:** Baja
    - **Categoría:** Código muerto o duplicado (formato canónico)
    - **Ubicación:** scripts/e2e.mjs:75-78, 128-131; scripts/casos.mjs:35-38, 240; frontend/src/crypto.ts:119-142; scripts/zk.mjs:5-9
    - **Descripción:** El formato canónico `v1|…`, que según CLAUDE.md debe coincidir byte a byte entre lenguajes, está copiado a mano 4 veces en los scripts, además de `buildCanonical`. El cálculo de `sha256hex` y `hex` también se repite en `e2e.mjs`, `casos.mjs` y `zk.mjs`. `zk.mjs` ya es el módulo compartido de los scripts, pero no exporta un `buildCanonical`. Por último, `zk.mjs` importa `../frontend/node_modules/@noble/curves/nist.js` por ruta relativa, así que falla si no se ejecutó `npm install` en `frontend/`.
    - **Escenario:** Se cambia el formato a `v2` en C++ y TS. `e2e.mjs` sigue firmando `v1` en dos sitios y `casos.mjs` en otros dos, y los fallos aparecen como "bad signature" sin pista del origen.
    - **Corrección sugerida:** Exportar `buildCanonical`, `hex` y `sha256hex` desde `scripts/zk.mjs` (o un `scripts/common.mjs`) y reutilizarlos. Documentar o validar la dependencia de `frontend/node_modules` con un mensaje claro si falta.

20. **ID:** FE-20
    - **Severidad:** Baja
    - **Categoría:** Otros defectos (validación de entrada y UX)
    - **Ubicación:** frontend/src/tabs/AgentSimulator.tsx:93-98, 172; frontend/src/api.ts:288-295
    - **Descripción:** `onFile` lee el archivo completo en memoria y lo convierte a base64 sin límite de tamaño. El servidor corta a 25 MiB (backend/src/main.cpp:177), así que cualquier archivo mayor de unos 18.7 MB falla tras el inflado de base64 con un genérico "HTTP 413", porque la respuesta no es JSON. Además, el `<input type="file">` no se limpia al pulsar "use text instead", por lo que volver a elegir el mismo archivo no dispara `onChange`.
    - **Escenario:** Se sube un `.xlsx` de 30 MB: la pestaña consume más de 100 MB de memoria y aparece "HTTP 413" sin explicación. Si después se pulsa "use text instead" y se vuelve a elegir el mismo archivo, no pasa nada.
    - **Corrección sugerida:** Rechazar en el cliente archivos de más de ~18 MB con un mensaje claro, resetear `e.target.value = ''` tras leer el archivo y mapear 413 a un texto comprensible en `request()`.

21. **ID:** FE-21
    - **Severidad:** Info
    - **Categoría:** Otros defectos (mantenibilidad)
    - **Ubicación:**
      - frontend/src/tabs/ConsensusArena.tsx:5-21, 196, 26, 649, 433-560
      - frontend/src/tabs/ChainExplorer.tsx:123
      - frontend/src/tabs/Auditor.tsx:148-159, 364
      - scripts/casos.mjs:135
    - **Descripción:** Detalles menores de mantenibilidad:
      - `EVENT_BADGE` y `EVENT_BADGE_EXTRA` son dos mapas con el mismo propósito.
      - El texto de PoS dice "sorteo ponderado por stake" (196), mientras que `PHASE_HELP` y CLAUDE.md dicen que se pondera por la **apuesta**.
      - El encabezado escribe "6 confirmaciones" en duro aunque existe `config.reward_confirmations`.
      - La UI mezcla inglés y español.
      - `previewCanonical(item, '<now>')` usa `ts as number` para colar un string, lo que rompe el tipado.
      - El comentario de casos.mjs:135 ("zeroed out two sections ago") es falso: el reset intermedio ya restauró el stake.
    - **Escenario:** Confunden al lector o a quien evalúa (por ejemplo, la descripción de PoS contradice el protocolo implementado) y ocultan errores de tipos.
    - **Corrección sugerida:** Unificar los mapas, corregir el texto a "ponderado por apuesta", usar `config.reward_confirmations`, separar el formateo de la vista previa (un parámetro `string`) y actualizar el comentario.

**Resumen:** No encontré vulnerabilidades graves en el frontend ni en los scripts. No hay sinks de XSS: todo se renderiza con React y no se usa `dangerouslySetInnerHTML`. El formato canónico y el protocolo Schnorr coinciden entre TS, JS y C++, y el servidor recalcula y valida todo, así que los fallos del cliente se traducen en rechazos, no en datos falsos en la cadena. Los defectos más relevantes son tres carreras de estado en `Auditor.tsx`: la verificación del artefacto puede habilitar la firma de un elemento no verificado (FE-1), el hash del comentario puede quedar desfasado (FE-3) y la recuperación ante un `auditorId` obsoleto está incompleta (FE-2). También destacan la falta de aviso cuando WebCrypto no está disponible (FE-4) y que la doc promete más protección de la clave privada de la que se da (FE-5). El resto son errores silenciados en la UI, pruebas tautológicas o frágiles en los scripts, que además borran la instancia principal por defecto, y duplicación del formato canónico.
