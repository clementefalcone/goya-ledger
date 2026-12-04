# Operación de mainnet

Estado y reglas de operación de la red de 4 validadores. Lo que aquí se afirma fue medido o probado en producción; cada punto indica la fecha.

## 1. Topología

| Nodo | Dónde | IP | Arquitectura |
|---|---|---|---|
| v0 | VPS 162.254.32.12 | 162.254.32.12 | x86_64 |
| v1 | Lightsail sa-east-1 | 54.232.71.36 | x86_64 |
| v2 | Lightsail us-east-1 | 13.223.167.176 | x86_64 |
| v3 | Lightsail eu-central-1 | 63.189.57.40 | x86_64 |

Un solo binario (`rust-bc`, x86_64) se compila en la VPS. Provisión y operación: `scripts/mainnet/validators.sh`. Sonda de recibos: `scripts/mainnet/receipt-probe/`.

## 2. Señal de salud

- La API viva (`goya-vN-down`) y las rondas BFT avanzando **no** prueban que la red selle bloques. El 2026-12-03 ambas siguieron verdes mientras se perdían las propuestas de bloque de 44 KB.
- La señal que vale es la sonda de recibos: cada hora notariza un hash, baja el recibo de otro validador y lo verifica sin red contra anclas fijas. Alarma `goya-mainnet-receipt`: 2 horas sin recibo verificado, y la falta de datos cuenta como falla.
- Una cadena sin bloques nuevos no está atascada si no hay transacciones: el líder no propone bloques vacíos.

## 3. Reconfiguración coordinada de los 4 validadores

- Siempre de a un nodo; el quórum es 3 de 4, así que nunca hay dos detenidos a la vez.
- Antes de cada nodo: respaldo del binario y de los datos; después: proceso activo, API responde, 3 peers, y un recibo verificado por la sonda antes de pasar al siguiente.
- Tiempos medidos: actualización de binario 21–33 s por nodo (2026-12-04); cambio de máquina y de IP 11–27 s por nodo (2026-12-04, EC2 → Lightsail).
- Tras cambiar la IP de un nodo, los demás lo admiten al anunciarse (rechazos durante ~1 min); `BOOTSTRAP_NODES` se actualiza en los 4 para que sobreviva a reinicios.

## 4. Respaldos

| Qué | Frecuencia | Dónde | Cifrado |
|---|---|---|---|
| Ledger de v1 (RocksDB y checkpoints) | Diario 03:20 UTC | S3 `ledger/v1-*` | age ML-KEM-768 + X25519 |
| Ledger de v0 (RocksDB y checkpoints; incluye bóveda y alias, que solo viven en v0) | Diario 03:50 UTC, desfasado de v1 para no detener dos validadores a la vez | S3 `ledger/v0-*` | age ML-KEM-768 + X25519 |
| Claves ML-DSA y SLH-DSA de v0–v3 | En cada `validators.sh ops` | S3 `keys/vN-*` | age ML-KEM-768 + X25519 |
| Secreto de recuperación de bóveda | Al cambiar | S3 `keys/vault-recovery-secret.age` | age ML-KEM-768 + X25519 |

### Retención

- Todo objeto del bucket queda **inmutable 30 días** (S3 Object Lock, modo COMPLIANCE): nadie, ni la cuenta root, puede borrarlo o reemplazarlo antes. Activado el 2026-12-04.
- Los respaldos del ledger **expiran a los 30 días** (regla de ciclo de vida `expire-ledger`), justo cuando vence su bloqueo.
- Las versiones de claves no expiran; cada `ops` agrega una versión nueva.

### Acceso

- Cada nodo tiene un usuario IAM propio que solo puede escribir `ledger/<id>-*` y `keys/<id>-*`: no lista, no lee, no borra y no escribe lo de otro nodo (probado desde v1, 2026-12-04).
- Las claves de acceso de esos usuarios se **rotan cada 90 días**: crear la clave nueva, instalarla en `/root/.aws/credentials` del nodo, comprobar que `goya-heartbeat` publica y borrar la vieja.

### Prueba de restauración

Probada el 2026-12-04 con la identidad age híbrida: las 8 claves descifradas coinciden con la huella del archivo en cada nodo, y el ledger levantó un nodo aislado con 82 bloques y el mismo hash que mainnet. Repetir tras cada cambio de llave o de formato de respaldo.
