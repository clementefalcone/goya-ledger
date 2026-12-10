# Plan de Seguridad — Goya Ledger

**Goya Ledger -- sin acreditacion como Prestador de Servicios de Certificacion (PSC)**

| Campo | Valor |
|---|---|
| Version | 1.0 |
| Fecha | 2026-08-13 |
| Clasificacion | Publico |
| Aprobado por | [Nombre del Representante Legal] |

---

## 1. Introduccion y alcance

### 1.1. Proposito

El presente Plan de Seguridad establece las politicas, controles tecnicos y procedimientos operacionales que Goya Ledger aplica para proteger la infraestructura de firma electronica, las claves criptograficas, los certificados digitales y la informacion de los suscriptores. Goya Ledger no esta acreditada como Prestador de Servicios de Certificacion (PSC).

Este documento constituye un requisito exigido por el Decreto Supremo N.o 181 de 2002 del Ministerio de Economia, Fomento y Turismo, para efectos de la acreditacion ante la Subsecretaria de Economia y Empresas de Menor Tamano.

### 1.2. Alcance

El plan cubre la totalidad de los sistemas, procesos y personal involucrados en:

- La emision, renovacion, suspension y revocacion de certificados de firma electronica simple (FES) y firma electronica avanzada (FEA).
- La operacion de la Autoridad de Certificacion (CA), la Autoridad de Registro (RA) y la Autoridad de Sellado de Tiempo (TSA).
- La infraestructura de nodo blockchain basada en Rust/Actix-Web que sustenta la plataforma.
- Los servicios de validacion de certificados (OCSP, CRL).
- El almacenamiento y proteccion de claves criptograficas.
- Los registros de auditoria.
- Los servicios de identidad descentralizada (DID).

### 1.3. Exclusiones

Quedan fuera del alcance los sistemas de terceros conectados mediante el modulo de bridge cross-chain (`src/bridge/`), los cuales se rigen por sus propias politicas de seguridad. No obstante, las interfaces de interconexion estan sujetas a los controles descritos en la seccion 7.

---

## 2. Marco normativo

### 2.1. Legislacion aplicable

| Norma | Materia |
|---|---|
| Ley 19.799 (2002) | Sobre documentos electronicos, firma electronica y servicios de certificacion |
| Decreto Supremo N.o 24 (2019) | Modifica DS 181; actualiza requisitos tecnicos de PSC |
| Decreto Supremo N.o 181 (2002) | Reglamento de la Ley 19.799; requisitos de acreditacion de PSC |
| NCh-ISO 27001:2013 | Sistema de gestion de seguridad de la informacion |
| NCh-ISO 27002:2022 | Controles de seguridad de la informacion |
| ETSI EN 319 411-1/2 | Politica y practicas de certificacion para CA cualificadas |
| ETSI EN 319 421 | Requisitos para autoridades de sellado de tiempo |
| FIPS 140-2 Level 3 | Requisitos de seguridad para modulos criptograficos |
| RFC 3647 | Marco de politicas de certificacion y practicas de certificacion |

### 2.2. Documentos internos de referencia

| Documento | Ubicacion |
|---|---|
| Politica de Certificacion (CP) | `docs/policy/CP.md`; la API publica la version generada desde `src/pki_policy.rs` |
| Declaracion de Practicas de Certificacion (CPS) | `docs/policy/CPS.md`; la API publica la version generada desde `src/pki_policy.rs` |
| Plan de Continuidad del Negocio | `docs/compliance/BUSINESS-CONTINUITY-DR.md` |
| Plan de Respuesta a Incidentes | `docs/compliance/INCIDENT-RESPONSE-PLAN.md` |
| Marco de Cumplimiento | `docs/compliance/COMPLIANCE-FRAMEWORK.md` |
| Seguridad Fisica | `docs/compliance/PHYSICAL-SECURITY.md` |
| Modulo FIPS 140 | `docs/compliance/FIPS-140-MODULE.md` |
| Hoja de ruta PSC | `docs/compliance/PSC-CERTIFICATION-ROADMAP.md` |

---

## 3. Organizacion de la seguridad

### 3.1. Estructura organizacional

Goya Ledger tiene tres fundadores. La operacion la realiza un unico operador. No existe un oficial de seguridad dedicado, equipo de seguridad, personal 24/7 ni turnos de guardia.

### 3.2. Segregacion de funciones

No existe segregacion de funciones: el unico operador concentra la administracion de sistemas y la operacion. No se ha realizado ninguna ceremonia de claves M-de-N, por lo que no existen custodios, testigos ni acta notarial.

---

## 4. Gestion de activos

### 4.1. Inventario de activos criticos

#### 4.1.1. Activos de informacion

| Activo | Clasificacion | Ubicacion | Responsable |
|---|---|---|---|
| Certificados de suscriptores | Publico | RocksDB (no se emiten hoy) | Operador |
| Registros de auditoria | Confidencial | RocksDB | Operador |
| Base de datos de identidades DID | Confidencial | RocksDB | Operador |

#### 4.1.2. Activos de software

| Componente | Modulo | Funcion |
|---|---|---|
| Nodo blockchain | `src/main.rs`, `src/lib.rs` | Nucleo del sistema; API HTTP Actix-Web |
| Modulo criptografico | `crates/pqc_crypto_module/` | ML-DSA-65, SLH-DSA, ML-KEM, SHA3, AES-256-GCM; Ed25519 y SHA-256 como primitivas legacy |
| Motor de firma | `src/signature/` | FES (Ed25519), FEA (ML-DSA-65 + biometria), CAdES, XAdES, PAdES |
| Gestion de identidad | `src/identity/` | DID, claves, HSM PKCS#11 (sin uso en produccion), firma, compromisos con sal (el modulo `zkp.rs` no es de conocimiento cero) |
| Sellado de tiempo | `src/tsa/` | TSA RFC 3161 con codificacion DER |
| Control de acceso | `src/acl/`, `src/api/errors.rs` | ACL permisivo/estricto via `ACL_MODE` |
| Auditoria | `src/audit.rs`, `src/audit_retention.rs` | Registro de solicitudes HTTP; retencion de 1 ano con purga diaria en cada nodo |
| PKI | `src/pki_ceremony.rs`, `src/pki_lifecycle.rs`, `src/pki_policy.rs` | Registro y validacion de ceremonias (participantes, pasos, umbral), sin reparto de claves; CRL y expiracion; politicas |
| Almacenamiento | `src/storage/` | RocksDB |
| Red P2P | `src/network/` | TLS y TLS mutuo configurables, membresia, difusion de bloques |
| Consenso | `src/consensus/` | DAG + HotStuff BFT + DPoS |
| Forense | `src/forensic.rs` | Analisis forense digital |

#### 4.1.3. Activos fisicos

| Activo | Cantidad | Ubicacion |
|---|---|---|
| Servidores de nodo validador | 4 | 1 VPS arrendado y 3 instancias de AWS Lightsail |

No existen HSM, tarjetas de operador HSM ni medios de respaldo fisicos custodiados.

### 4.2. Clasificacion de la informacion

Se adoptan cuatro niveles de clasificacion conforme a NCh-ISO 27002:

1. **Estrictamente confidencial**: Claves privadas, datos biometricos.
2. **Confidencial**: Registros de auditoria, datos personales de suscriptores, configuraciones de seguridad.
3. **Uso interno**: Documentacion tecnica, procedimientos operacionales, codigo fuente.
4. **Publico**: Certificados emitidos, CPS publicado, CRL, respuestas OCSP.

---

## 5. Seguridad del personal

### 5.1. Estado actual

La operacion la realiza un unico operador. Objetivo futuro: definir requisitos de seleccion, verificacion de antecedentes, capacitacion y desvinculacion cuando se incorpore personal operativo.

---

## 6. Seguridad fisica y ambiental

### 6.1. Infraestructura

Goya Ledger no posee datacenter, racks, sala de ceremonias ni instalaciones fisicas propias. Los 4 nodos validadores corren en un VPS arrendado y en instancias de AWS Lightsail; la seguridad fisica es la que proveen esos proveedores de hosting, y sus certificaciones no son de Goya Ledger. No existen controles fisicos propios (CCTV, salas de acceso controlado, cajas fuertes).

### 6.2. HSM

No existe HSM en produccion. El repositorio contiene codigo de proveedor HSM (`src/identity/hsm.rs`) que no se usa en produccion.

Referencia detallada: `docs/compliance/SF01-PHYSICAL-SECURITY.md`.

---

## 7. Gestion de comunicaciones y operaciones

### 7.1. Seguridad en las comunicaciones

#### 7.1.1. TLS y cifrado en transito

El codigo ofrece las siguientes capacidades de TLS:

| Control | Implementacion |
|---|---|
| TLS mutuo (mTLS) | Soportado (`src/tls.rs`) |
| Certificate pinning | Soportado para certificados de cliente (`src/tls.rs`) |
| OCSP stapling | Soportado (`src/tls.rs`) |

En entorno de produccion (`RUST_BC_ENV=production`), las variables `TLS_CERT_PATH` y `TLS_KEY_PATH` son obligatorias. El sistema rechaza el arranque sin ellas.

#### 7.1.2. Red P2P

La red peer-to-peer (`src/network/`) utiliza:

- Protocolo TCP, con TLS si se configura.
- Membresia en `src/network/gossip.rs`; difusion de bloques en `src/network/mod.rs`.
- Mensajeria tipada: `SubmitTransaction`, `OrderedBlock`, `StateRequest`, `StateResponse`.
- Identificacion de nodos mediante DID derivado de la clave publica.

#### 7.1.3. API HTTP

La API expuesta en `/api/v1` implementa:

| Control | Configuracion |
|---|---|
| Rate limiting | Configurable via `RATE_LIMIT_PER_SECOND`, `RATE_LIMIT_PER_MINUTE`, `RATE_LIMIT_PER_HOUR` |
| CORS | Origenes permitidos via `CORS_ALLOWED_ORIGINS` |
| Timeout | `HTTP_REQUEST_TIMEOUT_SECS` (configurable) |
| Trazabilidad | Trace ID en las respuestas JSON (`ApiResponse<T>`) |
| Envelope estandar | Las respuestas JSON usan `ApiResponse<T>` con trace ID |

### 7.2. Gestion de operaciones

#### 7.2.1. Despliegue

| Aspecto | Implementacion |
|---|---|
| Contenerizacion | Docker multi-nodo (`docker compose`) |
| Automatizacion | Scripts de despliegue (`scripts/sandbox.sh`, `scripts/bcctl.sh`) |
| E2E | Aserciones automatizadas en `scripts/e2e-test.sh` |
| Pre-push | `cargo fmt --check`, `cargo clippy -- -D warnings`, `crypto_boundary`, `signed_route_coverage`, `cargo test --lib`, `cargo test --doc` |

#### 7.2.2. Gestion de cambios

El gate previo a publicar un cambio (`.githooks/pre-push`) ejecuta:

1. Suite de pruebas automatizadas.
2. Validacion de frontera criptografica (`cargo test --test crypto_boundary`).
3. Analisis estatico con Clippy (warnings tratados como errores).
4. Formateo obligatorio con `cargo fmt`.

#### 7.2.3. Respaldo y recuperacion

- La recuperacion de un nodo se hace resincronizandolo desde los demas validadores: la cadena esta replicada en los 4 nodos. El operador ademas conserva copias locales. No existe un proceso automatizado de respaldo diario fuera del sitio.
- El secreto de recuperacion del vault (`VAULT_RECOVERY_SECRET`) era un secreto en texto plano en la configuracion de un nodo, sin HSM ni reparto M-de-N. Esta en retiro: desde diciembre de 2026 ningun codigo lo usa.
- Procedimiento de recuperacion documentado en `docs/policy/PLAN-CONTINGENCIA.md`.

---

## 8. Control de acceso

### 8.1. Politica de control de acceso

El sistema implementa control de acceso basado en dos modos, configurables mediante la variable de entorno `ACL_MODE`:

| Modo | Comportamiento | Uso |
|---|---|---|
| `permissive` | Permite las operaciones sin registrar las denegaciones | Desarrollo y pruebas |
| `strict` | Deniega operaciones no expresamente autorizadas | Recomendado para produccion |

La implementacion se encuentra en `src/acl/`:

- `src/acl/mod.rs` — Logica central de ACL.
- `src/acl/checker.rs` — Verificacion de permisos.
- `src/acl/provider.rs` — Proveedor de politicas.
- `src/acl/resources.rs` — Definicion de recursos protegidos.

La funcion `enforce_acl` protege las rutas administrativas y de escritura de canales, chaincode, organizaciones, datos privados, MSP, snapshots, oraculos, descubrimiento, red y bloques. Otras rutas de escritura exigen la firma del titular, comprobada por `tests/signed_route_coverage.rs`.

### 8.2. Autenticacion

| Mecanismo | Aplicacion |
|---|---|
| Firma digital DID | Autenticacion de nodos y suscriptores. Derivacion canonica: `identity::did::did_from_pubkey_hex()`. |
| mTLS con certificado de cliente | Comunicacion inter-nodo (soportado) |
| Credenciales de operador | Acceso a la consola de administracion |

### 8.3. Gestion de identidades

La plataforma utiliza identificadores descentralizados (DID) con el metodo `did:goya`:

- Formato: `did:goya:` seguido de un hash de la clave publica.
- Derivacion canonica via `identity::did::did_from_pubkey_hex()` — toda generacion de DID debe usar esta funcion.
- Registro y revocacion auditados (`AuditAction::DidRegistered`, `AuditAction::DidRevoked`).

### 8.4. Control de acceso al HSM

No existe HSM en produccion. El repositorio incluye un proveedor HSM (`src/identity/hsm.rs`, configurable via `HSM_PKCS11_LIB`, `HSM_SLOT_ID`, `HSM_PIN`, `HSM_KEY_LABEL`) y un proveedor simulado `SimulatedHsmProvider` para pruebas; ninguno se usa en produccion.

---

## 9. Controles criptograficos

### 9.1. Politica criptografica

Las operaciones criptograficas se canalizan a traves del modulo `crates/pqc_crypto_module/`, conforme al principio de frontera criptografica. El uso directo de bibliotecas como `sha2` o `ed25519_dalek` en `src/` esta prohibido, salvo RSA y ECDSA P-256 en `src/identity/signing.rs` y `src/signature/verify.rs`, que el test permite expresamente. Esta restriccion se verifica mediante `cargo test --test crypto_boundary`.

### 9.2. Algoritmos aprobados

| Algoritmo | Uso | Modulo | Tamano de firma |
|---|---|---|---|
| Ed25519 (RFC 8032) | Firma electronica simple (FES) | `crates/pqc_crypto_module/src/legacy.rs` | 64 bytes |
| ML-DSA-65 (FIPS 204) | Firma electronica avanzada (FEA) — post-cuantico | `crates/pqc_crypto_module/src/mldsa.rs` | 3.309 bytes |
| RSA-2048 | Interoperabilidad con sistemas externos | `src/identity/signing.rs` | Variable |
| SHA-256 (FIPS 180-4) | Hashing legacy, Merkle proofs | `crates/pqc_crypto_module/src/legacy.rs` | 32 bytes |
| AES-256-GCM | Disponible en el modulo; el nodo guarda alias y boveda ya cifrados por el cliente | `crates/pqc_crypto_module/src/encrypt.rs` | N/A |
| ML-KEM (FIPS 203) | Encapsulacion de claves post-cuantica | `crates/pqc_crypto_module/src/mlkem.rs` | Variable |

Las firmas se almacenan como `Vec<u8>` (no `[u8; 64]`) para soportar tanto Ed25519 (64 bytes) como ML-DSA-65 (3.309 bytes). La serializacion se realiza en hexadecimal via el modulo `vec_hex`.

La mayoria de los structs firmados incluye el campo `signature_algorithm: SigningAlgorithm` para identificar el algoritmo utilizado.

### 9.3. Formatos de firma electronica

| Formato | Norma | Modulo |
|---|---|---|
| CAdES-BES/T (DER) | ETSI EN 319 122 | `src/signature/cades.rs`, `src/signature/cades_der.rs` |
| XAdES | ETSI EN 319 132 | `src/signature/xades.rs` |
| PAdES | ETSI EN 319 142 | `src/signature/pades.rs`, `src/signature/pades_der.rs` |

El despachador unificado `verify_signature` (`src/signature/verify.rs`) y la funcion `validate_fes_fea` (`src/signature/mod.rs`) validan el nivel de firma (simple vs. avanzada).

### 9.4. Sellado de tiempo

La Autoridad de Sellado de Tiempo implementa RFC 3161 con codificacion DER:

- Modulo: `src/tsa/mod.rs` y `src/tsa/rfc3161_der.rs`.
- La TSA rechaza sellar si la sincronizacion NTP, comprobada al arrancar el nodo, no esta confirmada o supera 5 s de desviacion.
- En CAdES-T el sello de tiempo se incluye como atributo no firmado (`timeStampToken`).

### 9.5. Autotests criptograficos

El modulo criptografico incluye autotests tomando FIPS 140-2 como referencia; el nodo no los ejecuta al arrancar y el modulo no tiene validacion FIPS 140:

- Modulo: `crates/pqc_crypto_module/src/self_tests.rs`.
- Modo aprobado: `crates/pqc_crypto_module/src/approved_mode.rs`.
- Generador de numeros aleatorios: `crates/pqc_crypto_module/src/rng.rs`.
- Pruebas de respuesta conocida (KAT) de SHA3-256, ML-DSA-65, ML-KEM, SLH-DSA y del RNG.

### 9.6. Gestion del ciclo de vida de claves

| Etapa | Control | Modulo |
|---|---|---|
| Generacion | Codigo de registro de ceremonias disponible, sin reparto de claves; no se ha realizado ninguna ceremonia | `src/pki_ceremony.rs` |
| Almacenamiento | Sin HSM en produccion; codigo de proveedor HSM sin uso | `src/identity/hsm.rs` |
| Distribucion | No se emiten certificados | -- |
| Rotacion | Politica de vigencia definida en CP/CPS | `src/pki_policy.rs` |
| Revocacion | CRL (RFC 5280) y OCSP (RFC 6960) | `src/pki_lifecycle.rs`, `src/msp/ocsp.rs` |

La politica de claves (`src/pki_policy.rs`) define:

- Vigencia maxima de certificados de suscriptor.
- Vigencia de certificados de CA intermedia y raiz.
- Algoritmos y key usage por perfil.
- Restricciones de uso de claves (key usage, extended key usage).

### 9.7. Firma dual y transicion post-cuantica

El modulo `src/identity/dual_signing.rs` implementa firma dual Ed25519 + ML-DSA-65 para permitir una transicion gradual hacia criptografia post-cuantica, conforme a las recomendaciones del NIST para migracion PQC.

La politica PQC se gestiona en `src/identity/pqc_policy.rs`.

Referencia detallada: `docs/compliance/PQC-ENTERPRISE.md`.

---

## 10. Gestion de incidentes

### 10.1. Registro de auditoria

El sistema de auditoria (`src/audit.rs`) implementa:

- **Registro por solicitud**: cada solicitud HTTP recibida por el nodo genera una entrada (`AuditEntry`) en el almacenamiento del nodo.

#### 10.1.1. Eventos auditados

El enum `AuditAction` registra, entre otros:

- `HttpRequest` — Toda solicitud HTTP recibida.
- `BlockMined` — Bloque comprometido.
- `WalletCreated` — Creacion de billetera.
- `ChaincodeInstalled` — Instalacion de smart contracts.
- `DidRegistered`, `DidRevoked` — Operaciones de identidad.

#### 10.1.2. Campos de cada registro

Cada `AuditEntry` contiene:

| Campo | Descripcion |
|---|---|
| `timestamp` | Marca temporal ISO 8601 |
| `action` | Tipo de evento (`AuditAction`) |
| `method` | Metodo HTTP |
| `path` | Ruta del endpoint |
| `org_id` | Identificador de la organizacion |
| `source_ip` | Direccion IP de origen |
| `status_code` | Codigo de respuesta HTTP |
| `trace_id` | Identificador unico de trazabilidad |
| `duration_ms` | Duracion de la operacion en milisegundos |
| `metadata` | Metadatos adicionales (opcional) |
| `previous_hash` | Hash de la entrada anterior (cadena) |
| `entry_hash` | Hash de la entrada actual |

### 10.2. Retencion de registros

Cada nodo conserva su registro de auditoria durante 1 ano y purga lo que supera ese plazo:

- Modulo: `src/audit_retention.rs`.
- Constante: `DEFAULT_RETENTION_SECS = 365 * 24 * 3600` (31.536.000 segundos).
- La politica `AuditRetentionPolicy` define:
  - `min_retention_secs`: Periodo minimo de retencion (por defecto 1 ano). Las entradas dentro de este periodo jamas se purgan.
  - `max_retention_secs`: Periodo tras el cual las entradas se purgan (por defecto 1 ano). 0 = retencion indefinida.
  - `auto_purge_enabled`: Purgado automatico (habilitado por defecto).
- Ejecucion: cada nodo purga su propio registro al arrancar y luego una vez al dia, y deja una linea en su log de operacion con el numero de entradas eliminadas.
- El DS 181 (Art. 47) exige 6 anos de conservacion a un PSC acreditado. Goya Ledger no lo esta; si se busca la acreditacion, la retencion debe subir antes de emitir certificados.
- Funciones de filtrado: `is_retained()`, `is_purgeable()`, `filter_retained()`, `count_purgeable()`.

### 10.3. Analisis forense

El modulo `src/forensic.rs` provee capacidades de analisis forense digital para la investigacion de incidentes de seguridad, incluyendo:

- Recoleccion y preservacion de evidencia digital.
- Analisis de cadena de custodia.
- Generacion de informes forenses.

Referencia adicional: `src/forensic_pentest.rs` para pruebas de penetracion.

### 10.4. Procedimiento de respuesta a incidentes

El procedimiento detallado se encuentra en `docs/compliance/INCIDENT-RESPONSE-PLAN.md`. En sintesis:

1. **Deteccion**: Una sonda automatica notariza cada hora un valor de prueba y verifica el recibo fuera de linea; una metrica de latido (heartbeat) de salud tiene alarmas. No existe SOC, SIEM ni monitoreo 24/7.
2. **Clasificacion**: Categorizacion por severidad (critica, alta, media, baja).
3. **Contencion**: Aislamiento del sistema afectado, revocacion de credenciales comprometidas.
4. **Erradicacion**: Eliminacion de la causa raiz, parcheo de vulnerabilidades.
5. **Recuperacion**: Resincronizacion desde los demas validadores, re-emision de certificados si corresponde.
6. **Leccion aprendida**: Informe post-incidente, actualizacion de controles.

### 10.5. Notificacion

Conforme al articulo 16 del DS 181, el PSC debe notificar a la Subsecretaria de Economia dentro de 24 horas cualquier compromiso de:

- Clave privada de la CA raiz o intermedia.
- Integridad de la cadena de auditoria.
- Disponibilidad del servicio de validacion (OCSP/CRL) por mas de 4 horas.

---

## 11. Continuidad del negocio

### 11.1. Plan de continuidad

El plan detallado se encuentra en `docs/policy/PLAN-CONTINGENCIA.md`. Los elementos clave incluyen:

#### 11.1.1. Objetivos de recuperacion

No existe SLA ni compromiso contractual de disponibilidad, RTO o RPO.

#### 11.1.2. Arquitectura de alta disponibilidad

- Consenso BFT (`src/consensus/bft/`) con tolerancia a fallas bizantinas: el sistema tolera hasta f nodos maliciosos con 3f+1 nodos totales.
- 4 nodos validadores: 1 VPS arrendado y 3 instancias de AWS Lightsail; con n = 4 el consenso tolera 1 falla.
- La cadena se replica en los 4 nodos; un nodo se recupera resincronizandolo desde los demas validadores.

#### 11.1.3. Respaldo y recuperacion de claves

- El secreto de recuperacion del vault (`VAULT_RECOVERY_SECRET`) era un secreto en texto plano en la configuracion de un nodo, sin HSM ni reparto M-de-N. Esta en retiro: desde diciembre de 2026 ningun codigo lo usa.

### 11.2. Pruebas del plan

No existe un calendario de pruebas del plan de continuidad ni ejercicios de recuperacion ante desastres probados. Las pruebas realizadas hasta ahora son internas: pruebas automatizadas y campanas adversariales internas.

---

## 12. Cumplimiento

### 12.1. Cumplimiento normativo

#### 12.1.1. Ley 19.799

Correspondencia entre los requisitos de la Ley 19.799 y el sistema (Goya Ledger no esta acreditada como PSC):

| Requisito | Implementacion |
|---|---|
| Art. 2 — Firma electronica simple | FES via Ed25519 (`src/signature/mod.rs`) |
| Art. 2 — Firma electronica avanzada | FEA via ML-DSA-65 con compromiso biometrico (`src/signature/mod.rs`); validador ISO 19794-2 disponible (`src/signature/iso19794.rs`) |
| Art. 12 — Obligaciones del PSC | CPS publicado, auditoria, revocacion, sellado de tiempo |

#### 12.1.2. Decreto Supremo N.o 181

| Articulo | Requisito | Control |
|---|---|---|
| Art. 13 | Infraestructura tecnica adecuada | Sin HSM ni datacenter propio; 4 nodos validadores en hosting arrendado |
| Art. 14 | Personal cualificado | Un unico operador; seccion 5 del presente plan |
| Art. 15 | Seguridad fisica | Sin seguridad fisica propia; seccion 6 |
| Art. 16 | Notificacion de incidentes | Seccion 10.5 |
| Art. 17 | Registros de operacion | Registro de solicitudes HTTP; retencion de 1 ano con purga diaria en cada nodo |
| Art. 18 | Plan de contingencia | Seccion 11; `docs/policy/PLAN-CONTINGENCIA.md` |

#### 12.1.3. FIPS 140-2

El modulo criptografico (`crates/pqc_crypto_module/`) se disena tomando FIPS 140-2 como referencia; no tiene validacion FIPS 140:

- Autotests disponibles en el modulo (`self_tests.rs`); el nodo no los ejecuta al arrancar.
- Modo aprobado (`approved_mode.rs`).
- Generador de numeros aleatorios (`rng.rs`).
- Frontera criptografica verificada por prueba automatizada.

Referencia: `docs/compliance/FIPS-140-MODULE.md`.

### 12.2. Auditorias

No se han realizado auditorias externas ni pruebas de penetracion de terceros, y Goya Ledger no tiene certificaciones (ISO 27001, SOC 2, validacion FIPS 140, acreditacion PSC). Las pruebas realizadas son internas: pruebas automatizadas y campanas adversariales internas.

### 12.3. Mejora continua

Objetivo futuro: revisar y actualizar el presente Plan de Seguridad:

- Al menos una vez al ano.
- Ante cualquier incidente de seguridad significativo.
- Ante cambios normativos relevantes.
- Ante cambios sustanciales en la arquitectura del sistema.

---

## Anexo A — Mapa de controles NCh-ISO 27001:2013

| Dominio ISO 27001 | Seccion del plan |
|---|---|
| A.5 Politicas de seguridad | Secciones 1, 2 |
| A.6 Organizacion de la seguridad | Seccion 3 |
| A.7 Seguridad del recurso humano | Seccion 5 |
| A.8 Gestion de activos | Seccion 4 |
| A.9 Control de acceso | Seccion 8 |
| A.10 Criptografia | Seccion 9 |
| A.11 Seguridad fisica y ambiental | Seccion 6 |
| A.12 Seguridad de las operaciones | Seccion 7 |
| A.13 Seguridad de las comunicaciones | Seccion 7.1 |
| A.14 Adquisicion, desarrollo y mantenimiento | Seccion 7.2.2 |
| A.16 Gestion de incidentes | Seccion 10 |
| A.17 Continuidad del negocio | Seccion 11 |
| A.18 Cumplimiento | Seccion 12 |

## Anexo B — Variables de entorno de seguridad

| Variable | Funcion | Valor en produccion |
|---|---|---|
| `ACL_MODE` | Modo de control de acceso | `strict` (recomendado) |
| `RUST_BC_ENV` | Entorno de ejecucion | `production` |
| `TLS_CERT_PATH` | Ruta al certificado TLS del servidor | Requerido |
| `TLS_KEY_PATH` | Ruta a la clave privada TLS del servidor | Requerido |
| `STORAGE_BACKEND` | Motor de almacenamiento | `rocksdb` |
| `SIGNING_ALGORITHM` | Algoritmo de firma por defecto | `ml-dsa-65` (FEA) |
| `LOG_FORMAT` | Formato de logs | `json` |
| `RATE_LIMIT_PER_SECOND` | Limite de solicitudes por segundo | Segun capacidad |
| `RATE_LIMIT_PER_MINUTE` | Limite de solicitudes por minuto | Segun capacidad |
| `RATE_LIMIT_PER_HOUR` | Limite de solicitudes por hora | Segun capacidad |
| `VAULT_RECOVERY_SECRET` | Secreto de recuperacion del vault, en retiro (ningun codigo lo usa) | Texto plano en la configuracion del nodo; sin HSM ni reparto M-de-N |
| `NETWORK_ID` | Identificador de red | Unico por entorno |

## Anexo C — Glosario

| Termino | Definicion |
|---|---|
| CA | Autoridad de Certificacion (Certification Authority) |
| CAdES | CMS Advanced Electronic Signatures |
| CP | Politica de Certificacion (Certificate Policy) |
| CPS | Declaracion de Practicas de Certificacion (Certification Practice Statement) |
| CRL | Lista de Certificados Revocados (Certificate Revocation List) |
| DID | Identificador Descentralizado (Decentralized Identifier) |
| DPoS | Delegated Proof of Stake |
| FEA | Firma Electronica Avanzada (Ley 19.799 Art. 2) |
| FES | Firma Electronica Simple (Ley 19.799 Art. 2) |
| HSM | Modulo de Seguridad de Hardware (Hardware Security Module) |
| ML-DSA | Module-Lattice-Based Digital Signature Algorithm (FIPS 204) |
| ML-KEM | Module-Lattice-Based Key Encapsulation Mechanism (FIPS 203) |
| mTLS | TLS mutuo (Mutual TLS) |
| OCSP | Online Certificate Status Protocol (RFC 6960) |
| PAdES | PDF Advanced Electronic Signatures |
| PKCS#11 | Interfaz criptografica para tokens de hardware |
| PQC | Criptografia Post-Cuantica (Post-Quantum Cryptography) |
| PSC | Prestador de Servicios de Certificacion |
| RA | Autoridad de Registro (Registration Authority) |
| TSA | Autoridad de Sellado de Tiempo (Time Stamping Authority) |
| XAdES | XML Advanced Electronic Signatures |
| ZKP | Prueba de Conocimiento Cero (Zero-Knowledge Proof) |

---

*Fin del documento.*
