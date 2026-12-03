# Goya Arena — plan de reconstrucción

Estado: borrador para discusión · 2026-12-02

## 1. Qué es

Un banco de pruebas adversarial que ataca a Goya de forma continua, sube la intensidad con el tiempo, reporta cada brecha con evidencia y prepara el arreglo para que un humano lo revise y lo despliegue.

Ciclo:

```
atacar → escalar → detectar (con lectura de vuelta) → reportar → preparar arreglo → humano aprueba y despliega → volver a atacar
```

Nunca ataca mainnet. Nunca hace push ni despliega por su cuenta.

## 2. Estado actual

| Pieza | Dónde está | Estado |
|---|---|---|
| Ataques de consenso y malla de 4 nodos | `tools/arena` (`consensus`) + `tools/arena/mesh.sh` | Portado a Rust en la fase 6; la versión JS rescatada se retiró |
| Suite de ataques y exposición cuántica | `scripts/attack-lab/` | En el repo |
| Arena con mutador vivo, escalada por olas, reporte y agente reparador (`arena_live.py`, `arena_serve.py`, `arena_repair.py`) | Carpeta temporal de otra sesión | **Perdido** |
| Consola visual (estilo oficina Gather) | Artifact + `arena_serve.py` | Perdida la parte servidor |
| Diseño, resultados y hallazgos | Memoria del proyecto y este documento | A salvo |

Resultados de la versión anterior (27–28 nov 2026):

- Nodo único: 76/76 y 100/100 ataques sin brechas de validación (12 clases, 4 superficies).
- Malla de 4 nodos: 6/6 ataques de consenso sin brechas (lectura consistente, replay entre nodos, doble registro concurrente, vivacidad con 1 falla).
- **2 hallazgos reales**, confirmados leyendo el estado después del ataque:

| # | Hallazgo | Severidad | Dónde | Estado |
|---|---|---|---|---|
| 1 | Rollback de bóveda por replay: reenviar una petición vieja y válida revierte el respaldo cifrado de la víctima sin su llave | 🔴 | `vault.rs` (`write_vault` sobrescribe sin versión; el mensaje firmado no lleva frescura) | Abierto. Arreglo rompe compatibilidad → decisión de arquitectura (propuesta en `design/vault-anti-rollback`) |
| 2 | Carrera en la unicidad del commitment de alias: dos registros concurrentes del mismo commitment con DIDs distintos → ambos 200 | 🟠 | `alias.rs` (`read_alias` + `write_alias` no atómico) | Arreglo preparado en rama `fix/alias-commitment-toctou`, sin desplegar |

## 3. Principios

1. **Independiente del nodo.** El Arena no importa código de `src/`. Arma los mensajes firmados a mano desde la documentación de la API y firma con una implementación de ML-DSA distinta a la del nodo (RustCrypto `ml-dsa` vs AWS-LC). Si comparte lógica, comparte errores y no los ve. Una firma que una implementación acepta y la otra no ya es un hallazgo.
2. **El oráculo lee de vuelta.** Un ataque no "pasa" porque el nodo responda 200 o 4xx: después de cada ataque se lee el estado (registro de identidad, bóveda, alias, credencial) y se compara con lo esperado. Una brecha es un cambio de estado que no debió ocurrir.
3. **Reproducible.** Cada corrida tiene una semilla. Misma semilla + mismo binario = misma secuencia de ataques. Cada hallazgo guarda la semilla y la secuencia mínima que lo reproduce.
4. **Solo laboratorio.** Nodo local o malla aislada en puertos 18080+/18181+ del VPS. El Arena se niega a correr contra un host de producción (lista negra explícita: `wallet.mysaturnus.com`, `127.0.0.1:8080` del VPS, validadores v0–v3).
5. **Reparación asistida, no autónoma.** El agente prepara ramas; un humano compila, verifica, aprueba y despliega. Cambios de consenso o de validación respetan el freeze y la decisión de los fundadores.
6. **Sin informes por goteo.** Alcance fijo por corrida; los hallazgos nuevos quedan abiertos y salen en un solo reporte final.

## 4. Arquitectura

Crate con workspace propio en `tools/arena/`, fuera de `src/` (no entra en el binario del nodo ni en la regla de frontera criptográfica):

```
tools/arena/
  Cargo.toml            ureq + ml-dsa (RustCrypto) + sha3 + serde_json, workspace propio
  src/
    main.rs             CLI: run, replay --seed --round, repair
    dice.rs             azar reproducible: sha3(semilla ‖ contador)
    target.rs           a qué nodo se ataca + lista negra de producción
    identity.rs         llaves, DIDs y mensajes firmados escritos a mano
    surfaces/           una superficie por archivo
      alias.rs
      vault.rs
      credentials.rs    OID4VCI
      rotation.rs
      consensus.rs      malla de 4 nodos (comando `consensus`)
    mutators.rs         catálogo de mutaciones
    oracle.rs           lectura de vuelta y veredicto
    heat.rs             escalada por olas
    findings.rs         registro, deduplicación y arena-findings.md
    repair.rs           recetas de reparación
    scenario.rs         motor de escenarios declarativos (JSON) para el nivel 3
  scenarios/            escenarios JSON versionados
  repairs/              parches de recetas conocidas
```

Por qué Rust:

- Carreras precisas: peticiones casi simultáneas con hilos y `std::sync::Barrier`, sin runtime async. El hallazgo #2 apareció 1 de cada 60 veces en Python; con barrera y tiempo controlado debe ser repetible.
- Un ataque mal formado no compila, en vez de fallar callado y dar un falso "sin brechas".
- Mismo toolchain y mismo gate del repo.

Costo: compilación inicial de varios minutos con `JOBS=3`; los ataques nuevos que vengan de la IA no recompilan porque entran como escenarios JSON.

## 5. Superficies y ataques

| Superficie | Endpoints | Ataques |
|---|---|---|
| Alias e identidad | `/alias/register`, `/alias/resolve`, `/alias/revoke`, `/store/identities`, `/identity/{did}` | DID ajeno, firma con bit cambiado, llave de otro DID, commitment duplicado concurrente, revocar alias ajeno, registro con algoritmo clásico |
| Bóveda | `/identity/{did}/vault`, `/identity/{did}/vault/{entry_id}/revoke`, `/vault/store` (legado) | Replay de escritura vieja (rollback), copia sellada ajena, revocar entrada de otro, tamaño límite, entrada con kind inválido |
| Credenciales (OID4VCI) | `/nonce`, `/credential_offer`, `/token`, `/credential`, `/issuers/{did}/…` | Nonce reutilizado, oferta de otro emisor, `issued_at` futuro/negativo/desbordado, emisor que firma por otro, status list manipulada |
| Rotación y recuperación | `/identity/{did}/rotate`, `/identity/{did}/recovery` | Rotar sin llave de recuperación, recuperación con commitment viejo, carrera entre dos rotaciones, reuso de firma de rotación |
| Login | `/identity/auth/challenge`, `/identity/auth/verify`, `/identity/auth/session/redeem` | Desafío reutilizado o vencido, audiencia cruzada, sesión de otra app |
| Consenso (malla de 4) | P2P + lectura en cada nodo | Replay entre nodos, doble registro concurrente en nodos distintos, lectura inconsistente, vivacidad con 1 nodo caído, aislamiento de líder |

Mutadores base: bitflip de firma, DID cambiado, firma de otro mensaje, campos truncados o vacíos, petición vieja (stale), downgrade a Ed25519, hex en mayúsculas, JSON con clave duplicada, tiempos en el borde, concurrencia con barrera.

## 6. Escalada por olas

```
intensidad = base(ronda) × ola(ronda)
base     rampa lineal hasta 1 en la ronda 60
ola      coseno entre 0.3 y 1, período 15 rondas
```

| Intensidad | Qué entra |
|---|---|
| < 0.2 | Mutaciones suaves de un campo; los ataques que pueden dejar estado sucio están bloqueados |
| 0.2 – 0.6 | Fuzzing de varios campos, peticiones viejas, downgrade |
| > 0.6 | Carreras con barrera, replay de bóveda, ataques combinados; el ritmo se acelera |

La intensidad depende de la ronda, no del reloj, para que una semilla sea reproducible. Cada ronda tira su propio azar de sha3(semilla ‖ ronda): `replay --seed S --round R` repite una sola ronda. El stream JSONL para la consola queda para la fase 8.

## 7. Hallazgos

Un hallazgo existe solo si el oráculo confirmó el daño leyendo el estado. Formato en `arena-findings.md`:

```
## <título>
- Severidad: 🔴/🟠/🟡
- Superficie y endpoint
- Causa raíz (archivo:línea si se conoce)
- Reproducción: semilla + secuencia mínima (comando `arena replay <semilla>`)
- Impacto
- Arreglo propuesto
- Reparación: preparada por agente | requiere decisión | sin receta
```

Se deduplica por (superficie, mutación, causa). Un hallazgo no catalogado sale como "investigar" con toda la evidencia.

## 8. Agente reparador

- Registro de recetas: hallazgo conocido → parche en `repairs/` o "requiere decisión".
- Receta preparable: crea la rama `arena/repair-…` desde `main` en un worktree temporal (nunca toca la rama ni los archivos de quien lo corre), aplica el parche con `git am`, corre `cargo fmt --check`, `cargo clippy -- -D warnings` y el test de regresión (exige que corra 1 test), y borra el worktree. Si algo falla borra la rama que creó. Idempotente. No existe código de push.
- Receta que requiere decisión (por ejemplo el rollback de bóveda): se niega y apunta al documento de diseño.
- Tras preparar la rama, el Arena puede correr contra un binario de esa rama y confirmar que el hallazgo ya no se reproduce: evidencia antes/después.

## 9. Nivel 3: atacantes con IA

- Un agente de IA lee la documentación de la API (y opcionalmente el código del nodo) y propone ataques nuevos como **escenarios JSON**, nunca como código.
- El motor en Rust valida el escenario contra un esquema y lo ejecuta en el laboratorio; el oráculo decide.
- Personas de atacante con objetivos distintos (robar identidad, borrar datos, suplantar emisor, romper consenso).
- Límites: presupuesto de tokens por corrida, solo laboratorio, los escenarios que encuentran algo se guardan en `scenarios/` y quedan como regresión permanente.
- Recién aquí corresponde decir "agentes IA" en un pitch; antes son "agentes de ataque automatizados".

## 10. Consola visual

Última prioridad. Lee el JSONL de eventos y `GET /findings`. Oficina estilo Gather con avatares originales (no sprites de terceros), HUD de "ola N · intensidad NN%" y panel de hallazgos con la línea de reparación.

## 11. Plan por fases

| Fase | Entrega | Criterio de aceptación |
|---|---|---|
| 0. Rescate | `consensus_attacks.mjs` y `vps_testnet4.sh` (como `mesh.sh`) del VPS a `scripts/arena-legacy/`; `account.mjs` ya estaba en `scripts/ledger-account/` | Están en el repo y corren igual que en el VPS |
| 1. Núcleo | Crate `tools/arena`: target con lista negra, identidad independiente, superficies alias y bóveda, mutadores base, oráculo | Corre contra un nodo local, cero falsos positivos en 100 ataques sobre `main`, **reencuentra el rollback de bóveda (#1)** solo |
| 2. Carreras | Concurrencia con barrera | **Reencuentra el TOCTOU de alias (#2)** contra un binario sin el arreglo y **no** lo encuentra con `fix/alias-commitment-toctou` |
| 3. Escalada y reporte | `heat.rs`, `findings.rs`, `arena-findings.md`, `replay <semilla>` | Una corrida larga sube de intensidad, reporta #1 una sola vez con semilla reproducible |
| 4. Reparador | `repair.rs` + receta del #2 | Prepara la rama del #2 sola, se niega con el #1, nunca hace push |
| 5. Superficies restantes | Credenciales, rotación, login | Mismo criterio de cero falsos positivos |
| 6. Consenso en Rust | Port de los ataques de la malla | 6/6 igual que la versión JS |
| 7. Nivel 3 | Motor de escenarios + agente IA | Al menos un escenario propuesto por la IA ejecutado de punta a punta en laboratorio |
| 8. Consola | Visualización | Verificada en navegador antes de publicar |

Las fases 1 a 4 cierran el ciclo completo y van primero.

## 12. Cómo se correrá

```bash
cd tools/arena
cargo run -- run --target http://127.0.0.1:9700/api/v1 --seed 42 --attacks 150 --report arena-findings.md
cargo run -- replay --target http://127.0.0.1:9700/api/v1 --seed 42 --round 39
cargo run -- repair
```

Nodo de laboratorio: `STORAGE_PATH=$PWD/data STORAGE_BACKEND=memory RATE_LIMIT_PER_SECOND=100000 RATE_LIMIT_PER_MINUTE=10000000 RATE_LIMIT_PER_HOUR=100000000 target/debug/rust-bc 9700 9701`.

Estado de la fase 1 (2026-12-02): `cargo run -- run --target http://127.0.0.1:9700/api/v1 --seed 42 --attacks 100` sobre `main` → 84 contenidos, 16 brechas, todas `vault/stale_replay` (#1); cero falsos positivos; misma semilla, misma secuencia en un nodo limpio.

Estado de la fase 2 (2026-12-02): `alias/concurrent_commitment_register` (16 DIDs, mismo commitment, `std::sync::Barrier`, conexiones precalentadas). `--only concurrent_commitment_register --seed 7 --attacks 200`: sobre `main` 31/200 rondas con dos registros confirmados y uno perdido (#2); sobre `fix/alias-commitment-toctou` 0/200. Con la semilla 42 completa, la rama del arreglo deja solo el #1.

Estado de la fase 3 (2026-12-02): semilla 42 × 150 sobre `main`: olas 1–2 sin brechas (frías), 8 brechas desde la ronda 39 (intensidad 0.61), un solo hallazgo en `arena-findings.md` con `replay --seed 42 --round 39`, que repite la ronda idéntica en un nodo limpio.

Estado de la fase 4 (2026-12-02): `repair --finding alias/concurrent_commitment_register` preparó `arena/repair-alias-commitment-toctou` (9ad877f, árbol idéntico a `fix/alias-commitment-toctou`) con los tres chequeos en verde en 57 s; segunda llamada: "already prepared"; remoto sin cambios. `repair --finding vault/stale_replay` se niega y apunta a `design/vault-anti-rollback`.

Estado de la fase 5 (2026-12-02): 16 ataques en 5 superficies. Nuevas: credenciales en el ledger (`/store/credentials`: emisor falsificado, sujeto alterado con 5 mutaciones de firma, revocación con llave ajena), rotación (llave de recuperación ajena, llave nueva alterada, replay de una rotación vieja tras una segunda) y login (firma ajena, desafío de otro DID, replay de un login ya usado; el oráculo canjea la sesión en `/identity/auth/session/redeem`). Semilla 42 × 200 sobre `main`: las 16 clases ejercitadas, 0 falsos positivos, solo #1 y #2. `--only` toma `superficie/ataque`. Pendiente: el flujo OID4VCI completo (nonce, oferta, token, prueba JWT) y la carrera entre dos rotaciones.

Estado de la fase 6 (2026-12-02): `goya-arena consensus --nodes <4 urls>` porta los 4 ataques de la malla (lectura consistente, replay en los 3 pares, doble registro concurrente con barrera, vivacidad tras matar el último nodo; solo mata nodos de esta máquina). Malla local de `main` levantada con `GOYA_BIN=… tools/arena/mesh.sh`: 6/6, igual que la versión JS. Control negativo con un cuarto nodo aislado: 4/6, marca la lectura divergente y el replay aceptado. `scripts/arena-legacy` retirado.

Estado de la fase 7 (2026-12-02): motor `scenario.rs` (JSON estricto con `deny_unknown_fields`, máximo 4 identidades y 12 pasos, rutas solo relativas al nodo de laboratorio, plantillas `{victim.did}`, `{random:N}`, capturas y `$sign`; oráculo de una lectura). `scenarios/vault-stale-replay.json` reencuentra el #1 desde JSON puro y `scenarios/alias-foreign-revoke.json` resiste. `propose --persona <nombre>` hace una sola llamada a la API de Anthropic (Haiku 4.5 por defecto; tope 4000 tokens de salida por defecto, 8000 y 5 escenarios como máximo duro) con el contrato `src/contract.md`, valida la respuesta con el mismo motor, la escribe a un archivo para revisión humana e imprime tokens y costo estimado. Nunca ejecuta lo que propone. Personas: `identity_thief`, `data_destroyer`, `issuer_impersonator`, `alias_squatter`. Primeras llamadas reales (2026-12-02): dos llamadas, US$0.0091 y US$0.0103. De 6 escenarios propuestos por Haiku, 5 tenían el oráculo mal escrito (esperaban un registro que nunca existió, un valor aleatorio nuevo o fechas en texto) y 1 era uso legítimo (cualquier DID puede emitir). Sin control, 2 habrían salido como brechas falsas. Desde entonces el motor corre primero una **corrida de control** solo con los pasos honestos (`require_status`): si la expectativa no se cumple sin ataque, el escenario sale `INVALID` y no se juzga. Resultado: 5 `INVALID`, 1 `held`, 0 brechas falsas; los escenarios escritos a mano siguen dando #1 y `held`. El contrato ahora fija fechas enteras, `recovery_key` de 64 hex, valores firmados por nombre y la expectativa honesta. Fase 7 cumplida: escenarios de la IA ejecutados de punta a punta en laboratorio.

Estado de la fase 8 (2026-12-02): `run --console consola.html` escribe una página autocontenida con la campaña embebida, sobre el diseño original del artifact Goya Arena (https://claude.ai/artifact/Mm1JjphA9AQ7jndAo6MvHa, sala isométrica en canvas con cubículos, avatares chibi originales y el servidor GOYA al centro). Agrega lo que el original no tenía: ola e intensidad con barra, las 16 clases de ataque con su explicación, brechas reales (el servidor se vuelve rojo) y el reporte de hallazgos con replay y línea de reparación. Verificada en Chrome con semilla 42 × 150: 148 contenidos + 2 brechas, hallazgo #1 con "requiere decisión", sin errores de consola. Ancho de celular sin verificar en navegador.

Reloj de laboratorio (2026-12-03): el paso `{"advance_lab_clock_days": N}` adelanta el reloj del nodo de laboratorio escribiendo el desfase acumulado en el archivo que nombra `ARENA_LAB_CLOCK_FILE`. El nodo corre con libfaketime (`LD_PRELOAD=.../libfaketime.so.1 FAKETIME_TIMESTAMP_FILE=<archivo> FAKETIME_NO_CACHE=1 DONT_FAKE_MONOTONIC=1`), así que solo se mueve el reloj de pared y tokio no se entera. libfaketime se carga solo en ese proceso, nunca en `/etc/ld.so.preload` ni en variables globales. El nodo de laboratorio corre con `NETWORK_ID=arena-lab` (el valor por defecto es `mainnet`), sin `SEED_NODES` ni `BOOTSTRAP_NODES` y sin certificados de la malla, así que no puede hablar con los validadores. Se apaga por PID, porque se lanza con ruta relativa y un `pkill -f <ruta absoluta>` no lo encuentra. Es un paso de preparación: corre también en la pasada de control. Sin la variable, el escenario sale `INVALID`. `scenarios/alias-stale-replay.json` lo usa para cruzar la espera de 15 días tras revocar un alias. Corrida en el VPS (nodo de laboratorio en 9700, binario de producción 62ea25c5): `alias_revive_after_revoke` y `alias_re_revoke_after_reregister` dan **BREACH**. Reenviar el registro original revive un alias que la víctima borró, y reenviar la revocación vieja vuelve a bajar uno reactivado. El mensaje `alias:register|revoke:{commitment}` no lleva versión. Es el mismo defecto que el #1; la propuesta común está en `design/vault-anti-rollback`.

## 13. Decisiones abiertas

1. ~~Workspace~~: resuelto, workspace propio.
2. ¿El gate de pre-push corre una pasada corta del Arena (por ejemplo 2 minutos, semilla fija) o queda manual?
3. ~~Proveedor IA~~: resuelto, API de Anthropic con Haiku 4.5 por defecto, una llamada por propuesta y tope de tokens.
4. ¿La malla de 4 nodos de laboratorio vive en el VPS (comparte máquina con producción) o en otra máquina?
5. Hallazgo #1: ¿se adopta la propuesta de `design/vault-anti-rollback`?
