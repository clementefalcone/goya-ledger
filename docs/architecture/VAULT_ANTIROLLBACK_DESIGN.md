# Diseño: anti-rollback / anti-replay de bóveda

Estado: propuesta para decisión de los fundadores. No implementado.
Origen: hallazgo del testbed adversarial (Goya Arena), severidad alta.

## 1. Contexto y problema

`POST /api/v1/vault/store` guarda el wallet cifrado de un DID. Hoy:

1. Verifica que la clave controla el DID (`key_owns_vault_did`).
2. Verifica la firma sobre el mensaje
   `vault:store:{did}:{recovery}:{encrypted_wallet}`
   (`vault_store_message`, `src/api/handlers/vault.rs:124`).
3. Escribe con `store.write_vault(did, encrypted_wallet)` —
   **sobrescritura incondicional** (`vault.rs:187`).

El mensaje firmado **no contiene ningún elemento de frescura**: ni nonce, ni
timestamp, ni versión. Por lo tanto una request válida vieja **sigue siendo
válida para siempre**.

### Ataque confirmado (read-back en vivo)

```
store v1 (blob A) -> read: A
store v2 (blob B) -> read: B        (estado al día)
REPLAY v1         -> read: A        (estado revertido a v1)
```

Un atacante que **capture** una request `/vault/store` válida anterior de la
víctima puede reenviarla y **revertir el backup cifrado a un estado viejo**,
destruyendo backups más nuevos — **sin tener la clave privada**.

### Alcance real (ser honestos con la explotabilidad)

- **No** es robo: el wallet sigue cifrado del lado del cliente. Es
  **rollback / borrado de versión**, no lectura.
- Requiere **capturar** la request previa. TLS la protege en tránsito → el
  atacante necesita MITM, un nodo comprometido, o logs/proxy que la expongan.
- Severidad: **alta** como debilidad de protocolo (falta anti-replay);
  explotabilidad **media-baja** por el requisito de captura.

## 2. Objetivo

Una request `/vault/store` más vieja que el estado actual debe ser
**rechazada**. La escritura más nueva gana; una estrictamente vieja o igual se
rechaza. El cambio no debe debilitar el cifrado ni exponer datos.

## 3. Opciones

### Opción A — Versión monótona firmada (recomendada)

- Agregar `version: u64` a `VaultStoreRequest`.
- Mensaje firmado: `vault:store:{did}:{recovery}:{version}:{encrypted_wallet}`.
- El nodo guarda la versión actual junto al wallet. Al guardar: rechazar si
  `version <= version_guardada` (409 Conflict); aceptar si es estrictamente
  mayor (o si es la primera escritura).
- El cliente lleva su contador y lo incrementa en cada store. Si pierde el
  contador, lee la versión actual del nodo (ver GET) y continúa por encima.

**Pros:** simple, determinista, orden estricto, costo mínimo (un `u64`).
**Contras:** el cliente debe persistir un contador; cambio de contrato y de
formato del mensaje firmado (rompe clientes).

### Opción B — Revisión asignada por el servidor (CAS / If-Match)

- `GET /vault/{did}` devuelve una revisión opaca; el store exige que el cliente
  firme `...:{revision_previa}:{wallet}`. El nodo asigna la nueva revisión.
- El replay viejo trae una `revision_previa` que ya no coincide → rechazado.

**Pros:** el cliente no persiste contador (lo lee del servidor).
**Contras:** round-trip extra (GET antes de PUT); es, en esencia, la versión
con el contador vivido en el servidor. Mismo cambio de firma/contrato.

### Opción C — Timestamp + ventana de frescura (como OID4VCI)

- Agregar `issued_at`; rechazar fuera de ventana y si
  `issued_at <= issued_at_guardado`.

**Pros:** reusa el patrón de frescura ya presente en `/credential_offer`.
**Contras:** sensible a clock-skew; un replay **dentro** de la ventana todavía
funciona; granularidad de tiempo puede colisionar. Más débil que un contador
estricto.

## 4. Recomendación

**Opción A (versión monótona), presentada al cliente como "revisión" con un GET
para bootstrap** (híbrido A+B): la versión da la garantía fuerte y determinista;
el GET resuelve el caso de un cliente que perdió su contador local. Es el menor
cambio de datos con la garantía más fuerte.

## 5. Cambios de almacenamiento

Hoy la bóveda se guarda como `serde_json::Value` (el `encrypted_wallet`)
indexada por DID. Hay que persistir también la versión. Dos formas:

- **(a) Sidecar** — métodos nuevos `write_vault_version(did, u64)` /
  `read_vault_version(did)` en el trait de storage (igual que el índice de
  recovery). El blob del wallet **no cambia de forma** → sin migración de datos;
  una versión ausente se lee como `0`. Toca 3 implementaciones (memory, adapter
  RocksDB, default del trait). **Recomendada.**
- **(b) Envoltorio** — guardar `{"version": N, "wallet": <blob>}` y
  desenvolver al leer. Cambia la forma almacenada → requiere **migración** de
  bóvedas existentes y que `vault_get` desenvuelva.

Recomendación: **(a) sidecar** — evita migrar blobs existentes y separa
responsabilidades.

## 6. Cambios de API / contrato (ROMPE COMPATIBILIDAD)

- `VaultStoreRequest`: `+ version: u64`.
- `vault_store_message`: incluir la versión.
- `GET /vault/{did}`: devolver también `version` para que el cliente haga
  bootstrap/recupere su contador.
- **Clientes** (apps de wallet, SDKs) deben: enviar la versión, firmarla,
  incrementarla por cada store, y ante un 409 releer la versión actual y
  reintentar más arriba. Este es el punto que rompe: **todos los clientes
  existentes deben actualizarse**.

## 7. Migración y rollout

- Bóvedas existentes sin versión → se tratan como versión `0`.
- Rollout recomendado en dos fases para no romper clientes en producción:
  1. **Dual-accept:** el nodo acepta la versión si viene y la exige-si-presente;
     se despliegan primero los clientes que envían `version` (GET versión → enviar
     `version+1`).
  2. **Cutover:** una vez actualizados los clientes, el nodo pasa a **exigir**
     la versión (rechaza request sin ella).
- Nota GDPR: la versión es un entero, **no es dato personal**; no cambia el
  modelo de borrado (destruir la sal sigue siendo la supresión). Ver
  `feedback_gdpr_onchain`.

## 8. Pruebas

- Unit: `store v1 → store v2 → replay v1` rechazado (409); el estado queda en
  v2 (determinista, a nivel de store + handler).
- Unit: la versión debe crecer estrictamente; versión igual rechazada; primera
  escritura (sin versión guardada) aceptada.
- Arena: el ataque `vault_rollback` del testbed debe pasar de **BRECHA** a
  **RECHAZADO** tras el fix (verificación empírica del ciclo).

## 9. Decisiones para los fundadores

1. ¿Se aprueba la **Opción A** (versión monótona), o se prefiere B o C?
2. Almacenamiento: ¿**sidecar (a)** o envoltorio (b)?
3. Rollout: ¿fase dual-accept o cutover duro? ¿Quién es dueño de los cambios de
   cliente/SDK y en qué plazo?
4. Prioridad relativa dado el gate de explotabilidad (requiere captura de la
   request).

## 10. No-objetivos

- No se cambia el cifrado del wallet (sigue del lado del cliente, opaco).
- No se aborda consenso entre nodos (esto es del store de un nodo).
- No se implementa nada hasta que haya decisión de los fundadores (freeze de
  validación; ver `feedback_consensus_freeze`).
