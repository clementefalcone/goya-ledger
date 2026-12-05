# Diseño: versión firmada para el estado que cambia (bóveda, alias e invitaciones)

Estado: aprobado por los fundadores el 2026-12-04 (§8). Implementado en la rama `feat/replay-sweep`, pendiente de despliegue.
Origen: Goya Arena. Hallazgo #1 (bóveda, severidad alta) y hallazgo de alias (severidad media), los dos medidos en laboratorio.

## 1. Problema

Un recurso cambia de estado con un mensaje firmado que no dice **qué versión** del recurso reemplaza. Cualquier mensaje viejo y válido sigue siendo válido para siempre. Reenviarlo devuelve el recurso a un estado anterior, y el atacante no necesita la clave: le basta con haber capturado el mensaje.

| Recurso | Mensaje firmado hoy | Ataque medido |
|---|---|---|
| Bóveda (`POST /vault/store`) | `vault:store:{did}:{recovery}:{encrypted_wallet}` | Guardar A, guardar B, reenviar A: el respaldo vuelve a A. `scenarios/vault-stale-replay.json`: BREACH. |
| Alias (`POST /alias/register`, `/alias/revoke`) | `alias:register:{commitment}`, `alias:revoke:{commitment}` | (1) Revocar y, pasados los 15 días de espera, reenviar el registro original: el alias borrado revive. (2) Revocar, volver a registrar y reenviar la revocación vieja: el alias se cae otra vez. `scenarios/alias-stale-replay.json`: los dos dan BREACH con el binario de producción 62ea25c5. |

Revisión de los 15 tipos de mensaje firmado (2026-12-03): rotación de identidad, registro y revocación de identidad, compromiso de recuperación, llaves de dispositivo, credenciales, login, votos, LexChain y notarización resisten el reenvío, porque son de una sola vez, terminales o llevan nonce o fecha. Solo bóveda y alias cambian de estado más de una vez sin versión.

Alcance honesto: no es robo, porque la bóveda sigue cifrada y el alias sigue siendo del mismo DID. Es rollback o deshacer una revocación. Requiere capturar un mensaje previo: un TLS roto, un proxy o un log que lo guarde. En el alias, deshacer una revocación choca con "revocar es suprimir" (ver §7).

## 2. Mecanismo común

Una sola pieza compartida, `src/identity/state_version.rs`. Cualquier endpoint que cambie estado la usa, en vez de que cada handler invente su propia defensa.

1. **Recurso con versión.** Cada recurso tiene una clave estable (`vault/{did}`, `alias/{commitment}`, `invitation/{from_did}`) y un contador que sube de a uno en cada cambio. En el alias: registrar = 1, revocar = 2, volver a registrar = 3.
2. **La versión va dentro de la firma, con el hash del estado anterior y un contexto.** Formato único:
   ```
   goya/{recurso}/{acción}/v2:{clave}:{versión}:{hash_anterior}:{contenido}
   ```
   - `versión` debe ser exactamente la guardada + 1. Un mensaje viejo trae una versión gastada y se rechaza con 409.
   - `hash_anterior` es el `head_hash` guardado: el SHA3-256 del último mensaje firmado que el nodo aceptó para ese recurso (vacío en la versión 1). Cada cambio dice "vengo después de este", así no pueden existir dos ramas con la misma versión.
   - `goya/vault/store/v2` es el contexto. Los mensajes de hoy ya tienen prefijo por dominio (`vault:`, `alias:`, `identity:`), pero el `v2` explícito separa además el formato nuevo del viejo, y eso es lo que permite el candado del punto 3.
3. **Candado por DID.** La primera vez que un DID firma con `v2`, el nodo lo anota. Desde ahí rechaza **todo** mensaje sin versión de ese DID, en cualquier recurso. Cada usuario queda protegido apenas su app se actualiza, sin esperar el corte general.
4. **Lectura de la versión.** `POST /vault/read` (lectura con desafío firmado por el dueño), `POST /alias/resolve` (también la respuesta 410 de un alias revocado) y `GET /governance/invitations?sender={did}` devuelven `version` y `head_hash`. Las respuestas de cada escritura también los traen. Así un cliente que perdió su contador puede retomarlo.

Almacenamiento: un índice lateral `state_version(clave) -> (versión, head_hash)` en el trait `BlockStore`, en memoria y en RocksDB (familia `state_versions`). Una clave que no existe vale versión 0. El candado por DID y las claves retiradas (§3) se guardan en el mismo índice. Los blobs de bóveda, los registros de alias y las invitaciones no cambian de forma, así que no hay que migrar datos.

Invitaciones de gobernanza (`POST /governance/invitations`): el contenido firmado es `{to_commitment}:{proposal_ids}`. En `v2` el nodo exige además que `public_key` controle `from_did`, porque el candado y el contador son de ese DID.

## 3. Rotación de identidad: una clave que salió no vuelve

La rotación ya resiste el reenvío. Cada rotación exige una clave de recuperación que coincida con el compromiso vigente y deja comprometida una nueva distinta. Un mensaje viejo lo firmó una clave que ya no está vigente.

El barrido encontró dos bordes, los dos por volver a una clave ya usada:

- **A → B → A en la recuperación.** Si el compromiso vuelve a ser A, la rotación vieja firmada por A vuelve a ser válida.
- **Revocar y volver a la misma clave de firma.** Revocar no es definitivo a propósito: si roban el teléfono, el ladrón puede revocar con la clave del aparato, y el dueño recupera el DID rotando con su clave de recuperación (el flujo "bloquear aparatos perdidos" de Saturnus ID). Pero si el dueño rota de vuelta a la misma clave de firma, la revocación vieja vuelve a verificar y se puede reenviar.

Arreglo: cada rotación retira la clave de firma saliente y el compromiso de recuperación gastado (los dos como `did:goya:` + SHA3-512 de la clave). Una rotación se rechaza (409) si la clave nueva o el compromiso nuevo es una clave retirada, la clave actual o la clave que originó el DID. Así ningún mensaje firmado por una clave que salió vuelve a verificar. No cambia el formato de ningún mensaje.

La regla corre en la aplicación replicada de `RotateIdentity`: los cuatro validadores deben tener el binario nuevo antes de que alguien rote. Para identidades que rotaron antes de este cambio, solo se conocen la clave actual, el compromiso vigente y la clave que originó el DID; las intermedias no quedaron registradas.

## 4. Transición

1. **Doble formato por 2 semanas** desde el despliegue. El nodo acepta `v2` y el formato viejo. El candado por DID está activo desde el primer día y cierra el ataque para cada usuario apenas manda su primer `v2`.
2. **Registro de pedidos sin versión.** Cada pedido en formato viejo deja una línea de log estructurada con el endpoint y la app que lo envía (`User-Agent`), sin el DID ni el contenido. Con esos datos se decide el corte.
3. **Se actualizan los clientes:** la wallet de Saturnus (bóveda y alias) y los SDKs. Antes de firmar leen `version` y `head_hash`.
4. **Corte.** Al cumplirse las 2 semanas, y cuando el registro muestre que ya no llegan pedidos sin versión, el formato viejo se rechaza para todos.

Estado: corte aplicado el 2026-12-05, adelantado con el registro vacío en los 4 validadores desde el despliegue. `version` es obligatorio en bóveda, alias e invitaciones; un pedido sin él recibe 400. El candado por DID y el registro de pedidos sin versión se retiraron.

Recursos existentes sin versión: se tratan como versión 0 con `head_hash` vacío.

## 5. Prueba que no depende de acordarse

1. **Tabla declarativa** en el Arena (`replay_sweep`): para cada tipo de mensaje que cambia estado, una secuencia honesta (por ejemplo registrar → revocar → registrar) y su estado final esperado. El barrido reenvía cada mensaje anterior de la secuencia, avanzando el reloj del laboratorio cuando hay esperas (`advance_lab_clock_days`), y exige que el estado no cambie.
2. **Cobertura.** Un test recorre las rutas registradas en `ApiRoutes::register` cuyo cuerpo lleva `signature` y falla si alguna no está en la tabla. Si mañana se agrega el endpoint 16 sin protección, el gate falla solo.

Criterio de cierre: `vault-stale-replay.json` y `alias-stale-replay.json` pasan de BREACH a `held`, y el barrido completo queda sin brechas.

## 6. Pruebas unitarias del mecanismo

- Versión = guardada + 1, aceptada. Versión igual, menor o con salto, rechazada (409).
- `hash_anterior` distinto del guardado, rechazado aunque la versión calce.
- Un DID con candado manda un mensaje sin versión: rechazado. Un DID sin candado: aceptado durante el doble formato.
- Rotación con un compromiso de recuperación ya gastado: rechazada.
- Rotación de vuelta a la clave de firma actual o a una retirada: rechazada.
- Una revocación firmada por una clave retirada no verifica después de recuperar el DID.

## 7. Privacidad

Revocar un alias es la forma de suprimirlo. Que un tercero pueda revivirlo contradice ese derecho. La documentación pública cita las dos referencias:

- **Chile (referencia principal):** Ley 19.628 sobre protección de la vida privada, modificada por la Ley 21.719, que reconoce el derecho de supresión.
- **Unión Europea:** RGPD (GDPR), art. 17, para titulares en la UE (entidad en Estonia).

El abogado del equipo valida la redacción, la fecha de vigencia y el artículo exacto antes de publicarla.

La versión y el hash anterior no son datos personales: son un entero y un hash de un estado ya cifrado o comprometido. No cambia el modelo de borrado (destruir la sal sigue siendo la supresión).

## 8. Decisiones de los fundadores (2026-12-04)

1. **Mecanismo común:** aprobado (versión + hash anterior + contexto `v2` + candado por DID) para bóveda y alias.
2. **Registro de compromisos de recuperación gastados (§3):** aprobado.
3. **Transición:** doble formato por 2 semanas, con el candado por DID activo desde el primer día y registro de cada pedido sin versión (app y endpoint) para decidir el corte con datos (§4). El equipo de ingeniería actualiza los SDKs y las apps propias, incluida la wallet de Saturnus.
4. **Privacidad:** ambas referencias; la ley chilena como principal y el RGPD para titulares en la UE. El abogado valida la redacción (§7).
5. **Invitaciones de gobernanza:** entran al mecanismo común (decisión posterior del mismo día, después de que el barrido mostrara que reenviar una invitación la duplica).
6. **Revocación de identidad:** se mantiene la recuperación tras robo; en vez de hacer definitiva la revocación, una clave que salió de una identidad no vuelve (§3). Se revisó que ninguna app (Saturnus, Pet, Salud, AFP, Vino, ID, wallet, SDKs) llama a `/identity/{did}/revoke`.

## 9. No objetivos

- No cambia el cifrado de la bóveda ni el contenido del alias.
- Bóveda, alias e invitaciones no tocan el consenso: es una regla de validación del handler. La única regla replicada es la de claves retiradas (§3).
- No se agregan formatos ni mecanismos fuera de los aprobados en §8.
