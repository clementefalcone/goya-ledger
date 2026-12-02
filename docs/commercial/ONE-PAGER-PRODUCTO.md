# Cerulean Ledger

## Registros digitales que cualquiera puede verificar, firmados con criptografía post-cuántica estándar.

---

## El problema

Las organizaciones dependen de registros digitales — títulos, actas, certificados, transacciones — pero no pueden garantizar que esos registros sean auténticos. La falsificación documental, la manipulación de actas y la falta de trazabilidad generan disputas, fraude y desconfianza.

Los sistemas actuales dependen de que "alguien de confianza" no altere los datos. Pero la confianza no escala, y las bases de datos convencionales pueden ser modificadas sin dejar rastro.

---

## La solución

Cerulean Ledger es una plataforma de registros digitales verificables. Cada registro queda sellado criptográficamente de forma que:

- **Nadie puede alterarlo** — ni siquiera el administrador del sistema
- **Cualquier autorizado puede verificarlo** — en segundos, desde cualquier dispositivo
- **Firmado con criptografía post-cuántica** — ML-DSA-65 (NIST FIPS 204), sin ataque cuántico práctico conocido con los parámetros estándar, y admite también SLH-DSA (FIPS 205), basado solo en funciones hash, como alternativa si la criptografía de retículos se debilitara

No es una base de datos mejorada. Es un cambio de paradigma: la integridad deja de depender de personas y pasa a estar garantizada por matemáticas.

---

## Para quién

| Sector | Uso concreto |
|---|---|
| **Universidades y colegios profesionales** | Emisión y verificación instantánea de títulos y certificaciones |
| **Municipios y gobierno** | Votación electrónica verificable y auditable |
| **Empresas y consorcios** | Trazabilidad de cadena de custodia entre múltiples organizaciones |
| **Banca y fintech** | Trail de auditoría compartido entre instituciones |

---

## Por qué es diferente

**Protección contra amenazas futuras.** Usa los mismos estándares criptográficos que están adoptando el Departamento de Defensa de EE.UU. (NIST FIPS 204/202/203, publicados en 2024). Los registros creados hoy seguirán siendo seguros cuando la computación cuántica sea una realidad.

**Privacidad por diseño.** Cada organización participante tiene su propio espacio aislado. Solo ve lo que le corresponde. El acceso está denegado por defecto.

**Sin dependencias externas.** Corre en su infraestructura. No depende de plataformas públicas, tokens cotizados en bolsa, ni terceros que puedan desaparecer.

**Cumple con la Ley 21.663.** Integridad, confidencialidad, trazabilidad, criptografía de estado del arte, continuidad operacional — todo cubierto por diseño.

---

## Cómo funciona (sin jerga)

1. Una organización registra un dato (título, voto, certificado, transacción)
2. El dato queda sellado con firma digital y distribuido entre múltiples nodos
3. Cualquier intento de alteración es detectado automáticamente
4. Un verificador autorizado comprueba autenticidad en segundos — sin llamar a nadie

---

## Números

| Métrica | Valor |
|---|---|
| Throughput motor interno (ordering) | ~18,700 TX/s |
| Throughput E2E medido (HTTP + RocksDB) | ~42 TPS (rate-limited), ~71 TPS single connection |
| Tiempo de verificación | Milisegundos |
| Finalidad | Inmediata y determinística (sin esperas) |
| Memoria por nodo | ~50 MB |
| Arranque en frío | ~2 segundos |
| Tests automatizados | 1,427+ |

---

## Siguiente paso

Solicite una demostración personalizada para su caso de uso. Sin compromiso, sin costo.

---

*Cerulean Ledger — Infraestructura de confianza digital.*
