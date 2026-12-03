# Instrucción usada para la auditoría de código con IA

- **Herramienta:** Claude Code (modelo Claude Opus 5.5, `claude-opus-5-5`). Se lanzaron 3 agentes revisores en paralelo,
  todos con la **misma instrucción base** (abajo) y un **alcance** distinto, para cubrir todo el código del repositorio.
  Los agentes solo podían leer el código; no podían modificarlo.
- **Fecha:** 2026-12-02.
- **Commit auditado:** el árbol de trabajo después de implementar la prueba de conocimiento cero y la protección de llaves
  (antes de cualquier corrección de la auditoría).
- Las respuestas se guardaron **sin editar** en [`respuestas/`](respuestas/). La resolución de cada hallazgo está en
  [`README.md`](README.md).

## Instrucción base (idéntica para los 3 agentes)

```text
Eres un auditor de seguridad y calidad de código. Revisa COMPLETO el código que se indica en "Alcance" del repositorio
"AI Agent Accountability Ledger": una blockchain privada (C++17 + OpenSSL + libpq, React/TypeScript, PostgreSQL) que
registra qué revisor humano aprobó el trabajo de un agente de IA, con consenso PoW/PoS, copias de la cadena por nodo,
firmas ECDSA P-256, una prueba de conocimiento cero de Schnorr y llaves privadas cifradas (scrypt + AES-256-GCM en el
servidor, PBKDF2 + AES-GCM en el navegador). Lee primero CLAUDE.md y README.md para conocer el diseño y las
limitaciones de alcance que son intencionales.

Busca y reporta:
1. Vulnerabilidades de seguridad (criptografía mal usada, validación de entradas, inyección SQL, fugas de secretos o de
   llaves, condiciones de carrera explotables, denegación de servicio, replay).
2. Procedimientos incompletos (casos no manejados, rutas que dejan el estado a medias, migraciones parciales).
3. Errores de lógica.
4. Manejo deficiente de excepciones o errores (excepciones no capturadas, errores silenciados, códigos HTTP incorrectos,
   recursos no liberados).
5. Código muerto o duplicado.
6. Cualquier otro defecto (concurrencia, rendimiento, mantenibilidad, inconsistencias entre las implementaciones C++ / TS /
   JS de un mismo formato).

Reglas:
- Lee el código real; no supongas. Cita cada hallazgo con archivo:línea.
- No reportes como defecto lo que README.md o CLAUDE.md declaran como limitación intencional de la demo, salvo que la
  implementación sea peor que lo declarado.
- No modifiques archivos.

Formato de la respuesta (en español, Markdown):
Una lista numerada de hallazgos, del más grave al menos grave. Para cada uno:
  - ID: <prefijo del alcance>-<n>
  - Severidad: Alta | Media | Baja | Info
  - Categoría: (una de las 6 de arriba)
  - Ubicación: archivo:línea
  - Descripción: qué está mal y por qué
  - Escenario: entrada o estado concreto que lo dispara y su efecto
  - Corrección sugerida
Termina con un párrafo "Resumen" de 3-5 líneas.
```

## Alcances

| Agente | Prefijo | Alcance |
|---|---|---|
| 1 | `BE` | Backend C++ núcleo y consenso: `backend/src/{crypto,zk,chain,confidence,env,consensus,network,ledger}.{h,cpp}`, `backend/src/selftest.cpp`, `backend/CMakeLists.txt` |
| 2 | `API` | Superficie HTTP, base de datos y arranque: `backend/src/{api,db,main}.{h,cpp}`, `db/schema.sql`, `.env.example`, `docker-compose.yml` |
| 3 | `FE` | Frontend y scripts: `frontend/src/**` (`crypto.ts`, `zk.ts`, `api.ts`, `App.tsx`, `components/`, `tabs/`), `frontend/package.json`, `frontend/vite.config.ts`, `scripts/{zk,e2e,casos}.mjs` |
