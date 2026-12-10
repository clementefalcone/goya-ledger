# Politica de Privacidad y Evaluacion de Impacto en la Proteccion de Datos (EIPD)

**Sistema**: Goya Ledger -- Infraestructura de Clave Publica (PKI) y Firma Electronica sobre Blockchain  
**Version del documento**: 1.0  
**Fecha de emision**: 2026-08-13  
**Clasificacion**: Publico  
**Estado**: Borrador (sin aprobacion)  

---

## Tabla de contenidos

1. [Introduccion y alcance](#1-introduccion-y-alcance)
2. [Marco normativo](#2-marco-normativo)
3. [Responsable del tratamiento](#3-responsable-del-tratamiento)
4. [Datos personales tratados](#4-datos-personales-tratados)
5. [Finalidad del tratamiento](#5-finalidad-del-tratamiento)
6. [Base legal del tratamiento](#6-base-legal-del-tratamiento)
7. [Evaluacion de impacto en la proteccion de datos (EIPD)](#7-evaluacion-de-impacto-en-la-proteccion-de-datos-eipd)
8. [Derechos ARCO](#8-derechos-arco)
9. [Transferencia internacional de datos](#9-transferencia-internacional-de-datos)
10. [Retencion y eliminacion de datos](#10-retencion-y-eliminacion-de-datos)
11. [Medidas de seguridad](#11-medidas-de-seguridad)
12. [Notificacion de brechas de seguridad](#12-notificacion-de-brechas-de-seguridad)
13. [Delegado de proteccion de datos](#13-delegado-de-proteccion-de-datos)
14. [Disposiciones finales](#14-disposiciones-finales)
15. [Anexo A -- Registro de actividades de tratamiento](#anexo-a--registro-de-actividades-de-tratamiento)
16. [Anexo B -- Matriz de riesgos](#anexo-b--matriz-de-riesgos)
17. [Anexo C -- Glosario](#anexo-c--glosario)

---

## 1. Introduccion y alcance

### 1.1 Proposito

El presente documento establece la Politica de Privacidad y la Evaluacion de Impacto en la Proteccion de Datos (EIPD) del sistema **Goya Ledger**, una infraestructura de clave publica (PKI) y firma electronica construida sobre tecnologia blockchain. Su objetivo es garantizar que todo tratamiento de datos personales realizado por el sistema cumpla con la legislacion chilena e internacional aplicable, resguardando los derechos fundamentales de los titulares de datos.

### 1.2 Alcance

Esta politica aplica a:

- **Componentes del sistema**: Nodo completo (`Full`), cliente liviano (`Light`), aplicacion de escritorio (Tauri), API REST (`/api/v1`), red P2P, y todos los modulos internos del codigo fuente.
- **Datos tratados**: Toda informacion personal procesada por el sistema, incluyendo datos de identidad, biometricos, criptograficos, de auditoria y credenciales digitales.
- **Actores**: Suscriptores (firmantes), partes confiantes (verificadores), oficiales de la Autoridad de Registro (RA) y administradores del sistema.
- **Ambitos geograficos**: Operaciones en la Republica de Chile y, cuando aplique, tratamientos sujetos al Reglamento General de Proteccion de Datos de la Union Europea (GDPR).
- **Ciclo de vida completo**: Desde la recoleccion de datos en el proceso de proofing de identidad hasta su eliminacion o anonimizacion conforme a los plazos de retencion establecidos.

### 1.3 Documentos relacionados

| Documento | Ubicacion |
|---|---|
| Politica de Certificacion (CP) | `docs/policy/CP.md` |
| Declaracion de Practicas de Certificacion (CPS) | `docs/policy/CPS.md` |
| Plan de Seguridad | `docs/policy/PLAN-SEGURIDAD.md` |
| Plan de Contingencia | `docs/policy/PLAN-CONTINGENCIA.md` |
| Acuerdo de Suscriptor | `docs/policy/ACUERDO-SUSCRIPTOR.md` |
| Acuerdo de Parte Confiante | `docs/policy/ACUERDO-PARTE-CONFIANTE.md` |
| Cumplimiento de Firma Electronica | `docs/compliance/ELECTRONIC-SIGNATURE-COMPLIANCE.md` |
| Guia de Configuracion | `docs/api/configuration-guide.md` |

---

## 2. Marco normativo

### 2.1 Legislacion chilena

#### 2.1.1 Ley 19.628 sobre Proteccion de la Vida Privada

Ley marco de proteccion de datos personales en Chile. Establece:

- **Articulo 4**: El tratamiento de datos personales solo puede efectuarse cuando la ley o el titular consientan expresamente en ello.
- **Articulo 9**: Los datos personales deben utilizarse solo para los fines para los cuales hubieren sido recolectados.
- **Articulo 10**: Los responsables de registros o bancos de datos personales no pueden proporcionar la informacion a personas no autorizadas.
- **Articulo 12**: Derecho de acceso del titular a sus datos.
- **Articulos 6 y 7**: Regimen especial para datos sensibles (incluye datos biometricos).

#### 2.1.2 Ley 19.799 sobre Documentos Electronicos, Firma Electronica y Servicios de Certificacion

- **Articulo 15**: Los prestadores de servicios de certificacion (PSC) deben garantizar la proteccion de los datos personales de los suscriptores, adoptando las medidas de seguridad tecnicas y organizativas necesarias. Hoy no opera una Autoridad de Registro: el modulo fue retirado del codigo.
- **Articulo 16**: Obligacion de confidencialidad respecto de la informacion proporcionada por los suscriptores.
- **Articulo 17**: Obligacion de mantener un registro de certificados emitidos accesible al publico.

#### 2.1.3 Decreto Supremo 181 (Reglamento de la Ley 19.799)

- **Articulo 13**: Requisitos de seguridad para PSC acreditados.
- **Articulo 15**: Procedimientos de verificacion de identidad presencial.
- **Articulo 38**: Obligacion de notificar incidentes de seguridad a la Subsecretaria de Economia dentro de **24 horas** de detectada la brecha.
- **Articulo 47**: Conservacion de registros de auditoria por un minimo de **6 anos** desde la expiracion del ultimo certificado emitido. Esta obligacion aplica a un PSC acreditado: Goya Ledger no lo esta ni emite certificados, y hoy conserva el registro de auditoria durante 1 ano. Si se busca la acreditacion, la retencion debe subir a un minimo de 6 anos antes de emitir certificados.

### 2.2 Legislacion de la Union Europea

#### 2.2.1 Reglamento General de Proteccion de Datos (GDPR) -- Reglamento (UE) 2016/679

Aplicable cuando el sistema trate datos de personas ubicadas en la UE o cuando se ofrezcan servicios de certificacion a suscriptores europeos.

- **Articulo 5**: Principios relativos al tratamiento (licitud, lealtad, transparencia; limitacion de la finalidad; minimizacion de datos; exactitud; limitacion del plazo de conservacion; integridad y confidencialidad).
- **Articulo 6**: Bases legales del tratamiento.
- **Articulo 9**: Tratamiento de categorias especiales de datos (biometricos).
- **Articulos 13 y 14**: Informacion que debe proporcionarse al interesado.
- **Articulos 15 a 22**: Derechos del interesado (acceso, rectificacion, supresion, limitacion, portabilidad, oposicion).
- **Articulo 25**: Proteccion de datos desde el diseno y por defecto.
- **Articulo 35**: Obligacion de realizar EIPD cuando el tratamiento entrane un alto riesgo.
- **Articulo 33**: Notificacion de brechas a la autoridad de control en **72 horas**.
- **Articulo 44 y siguientes**: Transferencias internacionales de datos.

#### 2.2.2 Reglamento eIDAS -- Reglamento (UE) 910/2014

- **Articulo 5**: No discriminacion de documentos electronicos.
- **Articulo 19**: Requisitos de seguridad para prestadores de servicios de confianza.
- **Articulo 24**: Verificacion de identidad para certificados cualificados.
- **Considerando 11**: Los servicios de confianza deben operar conforme al GDPR.

#### 2.2.3 Reglamento eIDAS 2.0 -- Reglamento (UE) 2024/1183

- **Articulo 5a y siguientes**: Cartera de identidad digital europea (EUDI Wallet).
- Aplicable a las credenciales SD-JWT VC que el nodo intermedia via OpenID4VCI (firmadas por el emisor) y a las presentaciones SD-JWT VC y mdoc que verifica via OpenID4VP (`src/identity/sd_jwt.rs`, `src/identity/mdoc.rs`).

### 2.3 Estandares tecnicos

| Estandar | Aplicacion |
|---|---|
| ETSI TS 102 042 / EN 319 401 | Politica de TSP, requisitos de auditoria |
| ETSI EN 319 411-1/2 | Politica de CA, perfiles de certificado |
| FIPS 140-3 | Referencia de diseno del modulo criptografico (`crates/pqc_crypto_module/`); sin validacion FIPS 140 |
| ISO/IEC 27001:2022 | Sistema de gestion de seguridad de la informacion |
| ISO/IEC 27701:2019 | Extension de 27001 para gestion de privacidad |
| ISO 19794-2 | Formato de datos biometricos (huella dactilar) |
| SD-JWT VC (IETF draft) | Credenciales verificables con divulgacion selectiva |
| ISO/IEC 18013-5 (mdoc) | Documentos de identidad movil |

---

## 3. Responsable del tratamiento

### 3.1 Identificacion

| Campo | Valor |
|---|---|
| **Razon social** | [NOMBRE DE LA ENTIDAD OPERADORA] |
| **RUT** | [RUT DE LA ENTIDAD] |
| **Domicilio legal** | [DIRECCION], Santiago, Chile |
| **Representante legal** | [NOMBRE DEL REPRESENTANTE] |
| **Correo electronico de contacto** | [privacidad@dominio.cl] |
| **Telefono** | [+56 X XXXX XXXX] |

### 3.2 Encargados del tratamiento

El responsable podra designar encargados de tratamiento para funciones especificas. Todo encargado debera:

1. Suscribir un acuerdo de tratamiento de datos que establezca las instrucciones del responsable, las medidas de seguridad exigidas y las obligaciones de confidencialidad.
2. Tratar los datos unicamente conforme a las instrucciones documentadas del responsable.
3. Colaborar con el responsable en el cumplimiento de obligaciones frente a los titulares y la autoridad de control.
4. Al termino de la relacion, devolver o destruir todos los datos personales conforme a las instrucciones del responsable.

### 3.3 Corresponsables

Cuando Goya Ledger opere en una red multi-nodo (e.g., mediante `docker compose` con multiples instancias), cada operador de nodo que trate datos personales sera corresponsable en los terminos del articulo 26 GDPR. Las responsabilidades se delimitaran en el acuerdo inter-operadores (`docs/policy/ACUERDO-PARTE-CONFIANTE.md`).

---

## 4. Datos personales tratados

### 4.1 Datos de identidad del suscriptor

Hoy no opera una Autoridad de Registro: el modulo fue retirado del codigo. El nodo no recopila ni almacena nombre legal, RUT ni correo electronico. Del suscriptor solo trata su DID (`did:goya:` + hash de la clave publica), que es un seudonimo.

### 4.2 Datos biometricos

**Fuente**: Proceso de firma electronica avanzada (FEA) (`src/signature/mod.rs`, struct `BiometricEvidence`).

| Dato | Campo en el sistema | Categoria | Sensible |
|---|---|---|---|
| Tipo de biometrico | `evidence_type` (`BiometricType`) | Sensible | **Si** |
| Compromiso SHA-256 del template biometrico | `commitment` (64 caracteres hex) | Sensible | **Si** |
| Marca temporal de captura | `captured_at` | Operativo | No |
| Identificador del dispositivo de captura | `capture_device` | Operativo | No |

**Garantia critica**: El sistema jamas almacena ni transmite datos biometricos en bruto. Unicamente se conserva un compromiso criptografico (hash SHA-256) del template biometrico. El dato biometrico en crudo permanece en el dispositivo del suscriptor y se descarta inmediatamente tras el calculo del hash. Esta decision de diseno se documenta explicitamente en el codigo fuente:

> *"The `commitment` is a SHA-256 hash of the raw biometric data. Raw data never enters the system -- only commitments are stored."* (`src/signature/mod.rs`, lineas 182-183)

### 4.3 Claves publicas e identificadores descentralizados (DIDs)

| Dato | Descripcion | Categoria |
|---|---|---|
| Clave publica Ed25519 | Clave de firma electronica simple (FES), 32 bytes | Seudonimo |
| Clave publica ML-DSA-65 | Clave de firma electronica avanzada (FEA) post-cuantica, 1952 bytes | Seudonimo |
| DID (`did:goya:` + hash de la clave publica) | Identificador descentralizado derivado de la clave publica | Seudonimo |
| Algoritmo de firma | `SigningAlgorithm` (`Ed25519` o `MlDsa65`) | Operativo |
| Firma digital | `Vec<u8>` -- 64 bytes (Ed25519) o 3309 bytes (ML-DSA-65), serializada en hex | Operativo |

**Consideracion de privacidad**: Los DIDs son seudoanonimos. El formato `did:goya:` seguido de un hash (SHA3-512) de la clave publica constituye un seudonimo criptografico. La vinculacion entre un DID y la identidad civil del suscriptor solo existe en los registros de la RA y no es publica.

### 4.4 Metadatos de auditoria

**Fuente**: Registro de auditoria (`src/audit.rs`, struct `AuditEntry`).

| Dato | Campo en el sistema | Categoria |
|---|---|---|
| Marca temporal | `timestamp` | Operativo |
| Accion realizada | `action` (`AuditAction`) | Operativo |
| Metodo HTTP | `method` | Operativo |
| Ruta del endpoint | `path` | Operativo |
| Identificador de organizacion | `org_id` | Identificativo |
| Direccion IP de origen | `source_ip` | Identificativo |
| Codigo de estado HTTP | `status_code` | Operativo |
| Identificador de traza | `trace_id` | Operativo |
| Duracion en milisegundos | `duration_ms` | Operativo |
| Metadatos adicionales | `metadata` (opcional: altura de bloque, DID, ID de chaincode) | Operativo |
| Hash de la entrada anterior | `previous_hash` (SHA-256 hex) | Integridad |
| Hash de la entrada actual | `entry_hash` (SHA-256 hex) | Integridad |


### 4.5 Certificados X.509 y credenciales digitales

| Dato | Descripcion | Publicidad |
|---|---|---|
| Certificado X.509 | No se emiten hoy | -- |
| Credencial SD-JWT VC | Credencial verificable con divulgacion selectiva; contiene claims del suscriptor protegidos por hashes salados | Semi-publico (divulgacion selectiva) |
| Documento mdoc (ISO 18013-5) | Documento de identidad movil con campos protegidos por divulgacion selectiva | Semi-publico (divulgacion selectiva) |
| Listas de revocacion (CRL) | Contienen numeros de serie de certificados revocados | Publico |
| Respuestas OCSP | Estado de validez de un certificado especifico | Publico |

---

## 5. Finalidad del tratamiento

Los datos personales se tratan exclusivamente para las siguientes finalidades:

### 5.1 Finalidades principales

| ID | Finalidad | Datos involucrados | Base legal |
|---|---|---|---|
| F-01 | Verificacion de identidad del suscriptor previo a la emision de certificados digitales (Ley 19.799, Art. 15). No opera hoy | Identidad del suscriptor, RUT | Obligacion legal |
| F-02 | Emision, renovacion, suspension y revocacion de certificados digitales X.509. No opera hoy | Identidad, clave publica, DID | Ejecucion contractual |
| F-03 | Generacion y verificacion de firmas electronicas simples (FES) y avanzadas (FEA) | Claves publicas, firmas, evidencia biometrica | Ejecucion contractual / Obligacion legal |
| F-04 | Emision de credenciales verificables (SD-JWT VC, mdoc) | Identidad, claims del suscriptor | Ejecucion contractual |
| F-05 | Registro de auditoria para cumplimiento normativo (DS 181, ETSI TS 102 042) | Metadatos de auditoria | Obligacion legal |
| F-06 | Gestion del ciclo de vida de identidades descentralizadas (DID) | DIDs, claves publicas | Ejecucion contractual |

### 5.2 Finalidades secundarias

| ID | Finalidad | Datos involucrados | Base legal |
|---|---|---|---|
| F-07 | Deteccion y prevencion de fraude en el uso de certificados | Metadatos de auditoria, IPs | Interes legitimo |
| F-08 | Cumplimiento de requerimientos de autoridades competentes | Todos los aplicables | Obligacion legal |
| F-09 | Mejora de la seguridad y resiliencia del sistema | Metadatos de auditoria (anonimizados) | Interes legitimo |
| F-10 | Interoperabilidad con Trust Lists europeas (ETSI TL) | Certificados, metadatos del PSC | Interes legitimo |

### 5.3 Tratamientos expresamente excluidos

El sistema **no** realiza:

- Perfilado automatizado de suscriptores con efectos juridicos.
- Venta, cesion o arrendamiento de datos personales a terceros.
- Tratamiento de datos con fines de marketing o publicidad.
- Toma de decisiones automatizadas que produzcan efectos juridicos sin intervencion humana.

---

## 6. Base legal del tratamiento

### 6.1 Cumplimiento de obligacion legal (Art. 4 Ley 19.628; Art. 6.1.c GDPR)

- La verificacion de identidad es obligatoria para los PSC conforme a la Ley 19.799, Art. 15, y DS 181.
- La conservacion de registros de auditoria por 6 anos (DS 181, Art. 47) y conforme a ETSI TS 102 042 aplica a un PSC acreditado; no aplica hoy (ver seccion 2).
- El tratamiento de datos en el contexto de la emision de certificados cualificados es requerido por eIDAS, Art. 24.

### 6.2 Ejecucion de un contrato (Art. 6.1.b GDPR)

- La emision de certificados y credenciales se enmarca en la relacion contractual entre el PSC y el suscriptor, formalizada mediante el Acuerdo de Suscriptor (`docs/policy/ACUERDO-SUSCRIPTOR.md`).

### 6.3 Consentimiento explicito para datos sensibles (Art. 7 Ley 19.628; Art. 9.2.a GDPR)

- El tratamiento de datos biometricos (compromisos SHA-256 de templates biometricos) para la generacion de firma electronica avanzada (FEA) requiere consentimiento explicito, informado y revocable del suscriptor.
- El consentimiento debe recabarse al momento de la activacion de FEA y documentarse junto con la solicitud de proofing.

### 6.4 Interes legitimo (Art. 6.1.f GDPR)

- La deteccion de fraude y la mejora de la seguridad del sistema se basan en el interes legitimo del responsable, previa ponderacion con los derechos del titular conforme al articulo 6.1.f GDPR.

---

## 7. Evaluacion de impacto en la proteccion de datos (EIPD)

### 7.1 Justificacion de la necesidad de EIPD

Conforme al articulo 35 del GDPR, es obligatorio realizar una EIPD cuando el tratamiento:

- Utilice nuevas tecnologias (blockchain, criptografia post-cuantica).
- Trate datos biometricos a gran escala (Art. 35.3.b).
- Realice un seguimiento sistematico (registros de auditoria con IPs y timestamps).
- Trate datos que permitan la evaluacion de aspectos personales (identidad verificada vinculada a actividad de firma).

**Conclusion**: La EIPD es obligatoria. El sistema cumple al menos tres de los criterios enumerados en las Directrices WP 248 del Grupo de Trabajo del Articulo 29.

### 7.2 Descripcion sistematica del tratamiento

#### 7.2.1 Naturaleza del tratamiento

Goya Ledger es un sistema de infraestructura de clave publica (PKI) y firma electronica que opera sobre una cadena de bloques con consenso BFT (HotStuff + DPoS). El sistema:

1. **No recopila** datos de identidad civil: el modulo de Autoridad de Registro fue retirado del codigo.
2. **Registra** DIDs seudonimos y sus claves publicas.
3. **Genera** pares de claves criptograficas (Ed25519 para FES, ML-DSA-65 para FEA) y derivacion de DIDs.
4. **Intermedia** la emision OpenID4VCI de credenciales SD-JWT VC firmadas por el emisor y **verifica** presentaciones SD-JWT VC y mdoc (OpenID4VP). No emite certificados X.509.
5. **Registra** cada solicitud HTTP en el log de auditoria del nodo (`src/audit.rs`).
6. **Almacena** datos en memoria o en RocksDB (`STORAGE_BACKEND`).
7. **Procesa** compromisos biometricos SHA-256 para firma electronica avanzada, sin almacenar datos biometricos en bruto.

#### 7.2.2 Alcance del tratamiento

- **Volumen estimado**: Hasta miles de suscriptores por instancia de nodo.
- **Frecuencia**: Continuo (API REST en linea, sin SLA de disponibilidad).
- **Duracion**: Cada nodo conserva su registro de auditoria durante 1 ano (`DEFAULT_RETENTION_SECS = 365 * 24 * 3600` en `src/audit_retention.rs`) y purga una vez al dia las entradas mas antiguas.
- **Area geografica**: Chile (principal), potencialmente UE (cuando se emitan certificados interoperables via ETSI TL).

#### 7.2.3 Contexto del tratamiento

- El suscriptor proporciona sus datos voluntariamente para obtener un certificado digital y acceder a servicios de firma electronica.
- La relacion se formaliza mediante el Acuerdo de Suscriptor.
- Los datos biometricos se procesan localmente en el dispositivo del suscriptor; solo el compromiso hash ingresa al sistema.
- Menores de edad no son suscriptores objetivo del sistema.

#### 7.2.4 Flujo de datos

```
Suscriptor --> [Generacion de claves en el cliente] --> KeyPair (Ed25519 / ML-DSA-65)
                                      |
                                      v
                               [DID derivation] --> did:goya:<hash de la clave publica>
                                      |
                                      v
                               [Emision SD-JWT VC via OpenID4VCI]
                                      |
                                      v
                               [Registro en audit log] --> AuditEntry
                                      |
                                      v
                               [Almacenamiento] --> MemoryStore / RocksDB
```

### 7.3 Necesidad y proporcionalidad

#### 7.3.1 Necesidad

| Dato | Necesario | Justificacion |
|---|---|---|
| Nombre legal | **Si** | Requerido por Ley 19.799 Art. 15 para vincular certificado a persona natural |
| RUT | **Si** | Identificador unico legal en Chile; requerido por DS 181 para verificacion de identidad |
| Clave publica | **Si** | Elemento esencial del certificado digital; sin ella no existe firma electronica |
| DID | **Si** | Identificador seudonimo que permite operar en el sistema sin exponer la identidad civil |
| Compromiso biometrico | **Si** (solo FEA) | Requerido para firma electronica avanzada conforme a Ley 19.799 Art. 2; se trata solo el hash, no el dato en bruto |
| IP de origen | **Si** | Requerido para auditoria de seguridad y deteccion de fraude; DS 181 Art. 13 |
| Timestamps | **Si** | Requeridos para trazabilidad y no repudio; ETSI TS 102 042 |

#### 7.3.2 Proporcionalidad

- **Minimizacion**: El sistema recopila unicamente los datos estrictamente necesarios para cada finalidad. No se solicitan datos adicionales como direccion fisica, telefono, estado civil u otros.
- **Seudonimizacion**: El uso de DIDs (`did:goya:` + hash de la clave publica) como identificadores primarios en la blockchain permite la operacion del sistema sin exponer la identidad civil del suscriptor.
- **Datos biometricos**: Solo se almacena el compromiso SHA-256 (64 caracteres hex), no el template biometrico original. Esto constituye la minima informacion necesaria para la verificacion biometrica.
- **Divulgacion selectiva**: Las credenciales SD-JWT VC y mdoc permiten al suscriptor revelar unicamente los claims necesarios para cada transaccion, en lugar de toda su informacion de identidad.
- **Datos de auditoria**: El registro guarda la direccion de la conexion que llega al nodo. En el despliegue actual las solicitudes llegan a traves de un intermediario, por lo que esa direccion no es la del cliente; una revision del 2026-12-08 no encontro direcciones de clientes en el registro de ningun nodo. Si un nodo recibiera conexiones directas, guardaria la direccion completa del cliente. El registro no se usa para perfilado ni seguimiento.

#### 7.3.3 Medidas de proteccion desde el diseno (Privacy by Design)

El sistema implementa los siete principios fundacionales de Privacy by Design (Cavoukian, 2009):

1. **Proactivo, no reactivo**: La arquitectura fue disenada desde su concepcion con privacidad como requisito no funcional.
2. **Privacidad como configuracion predeterminada**: `ACL_MODE` por defecto limita el acceso; los DIDs ocultan la identidad civil.
3. **Privacidad integrada en el diseno**: La separacion entre datos de identidad (RA, fuera de cadena) y datos operativos (blockchain) es estructural.
4. **Funcionalidad completa**: La seudonimizacion no reduce la funcionalidad del sistema de firma.
5. **Seguridad de extremo a extremo**: TLS, registro de auditoria.
6. **Visibilidad y transparencia**: Politicas publicadas, codigo fuente auditable.
7. **Respeto por la privacidad del usuario**: Derechos ARCO implementados (Seccion 8).

### 7.4 Riesgos para los derechos y libertades de los titulares

#### 7.4.1 Riesgos identificados

| ID | Riesgo | Probabilidad | Impacto | Nivel |
|---|---|---|---|---|
| R-01 | Acceso no autorizado a datos de identidad del suscriptor (nombre, RUT) almacenados en la RA | Media | Alto | **Alto** |
| R-02 | Vinculacion de DID seudonimo con identidad civil mediante correlacion de metadatos de auditoria | Baja | Alto | **Medio** |
| R-03 | Compromiso de claves privadas del suscriptor o de la CA | Baja | Critico | **Alto** |
| R-04 | Uso indebido de compromisos biometricos para re-identificacion | Muy baja | Alto | **Medio** |
| R-05 | Inmutabilidad de la blockchain impide el ejercicio pleno del derecho de supresion | Alta | Medio | **Alto** |
| R-06 | Filtracion de direcciones IP y patrones de uso desde los logs de auditoria | Media | Medio | **Medio** |
| R-07 | Intercepcion de datos en transito entre nodos de la red P2P | Baja | Alto | **Medio** |
| R-08 | Acceso de autoridades extranjeras a datos de suscriptores chilenos | Baja | Alto | **Medio** |
| R-09 | Perdida de disponibilidad de datos de auditoria por fallo del almacenamiento | Baja | Medio | **Bajo** |
| R-10 | Uso de computacion cuantica futura para romper firmas Ed25519 | Muy baja (horizonte 10+ anos) | Critico | **Medio** |
| R-13 | Uso de una credencial de la billetera por un tercero o cuando ya no deberia valer: credenciales sin vencimiento, al portador, sin prueba de posesion y sin revocacion | Media | Alto | **Alto** |

#### 7.4.2 Analisis detallado de riesgos criticos

**R-01: Acceso no autorizado a datos de identidad**

- **Escenario**: Un atacante obtiene acceso al almacenamiento de la RA y extrae datos de identidad civil vinculados a DIDs.
- **Impacto**: Violacion masiva de privacidad; exposicion de nombre legal y RUT de suscriptores; potencial suplantacion de identidad.
- **Titulares afectados**: Todos los suscriptores con proofing completado.

**R-03: Compromiso de claves privadas**

- **Escenario**: Compromiso del material criptografico de la CA raiz o de claves de suscriptores.
- **Impacto**: Emision fraudulenta de certificados; firmas falsificadas con valor probatorio; perdida total de confianza en el sistema.
- **Titulares afectados**: Todos los suscriptores y partes confiantes.

**R-05: Inmutabilidad vs. derecho de supresion**

- **Escenario**: Un suscriptor ejerce su derecho de cancelacion/supresion (ARCO/GDPR Art. 17), pero los datos estan registrados en bloques inmutables de la blockchain.
- **Impacto**: Imposibilidad tecnica de eliminar ciertos datos; potencial incumplimiento del derecho de supresion.
- **Titulares afectados**: Cualquier suscriptor que solicite la eliminacion de sus datos.

### 7.5 Medidas de mitigacion

El riesgo residual se califica segun los controles que existen hoy. Un riesgo sin control efectivo conserva su nivel inherente.

| Riesgo | Control que existe hoy | Riesgo residual |
|---|---|---|
| R-01 | El modulo de RA fue retirado del codigo: el nodo no recopila ni almacena nombre legal ni RUT | **No aplica hoy** |
| R-02 | Seudonimizacion mediante DIDs. El registro de auditoria de cada nodo conserva durante 1 ano la ruta de cada solicitud, que puede incluir el DID; un unico operador tiene acceso | **Medio** |
| R-03 | Archivos de claves con permisos restringidos; rotacion de clave del DID disponible. Sin HSM, sin ceremonia de claves y con un unico operador; ML-DSA-65 no reduce el riesgo de robo de una clave | **Alto** |
| R-04 | Solo se conserva un compromiso SHA-256 del template; el template no ingresa al sistema. El compromiso es determinista (sin sal): quien posea el mismo template puede confirmar la coincidencia | **Bajo** |
| R-05 | Desde diciembre de 2026 los registros nuevos se anclan como compromisos con sal guardada fuera de cadena; destruir la sal impide vincular el registro. Quedan registros historicos anteriores anclados sin sal | **Medio** |
| R-06 | En el despliegue actual el registro no contiene direcciones de clientes (las solicitudes llegan a traves de un intermediario); cada nodo purga a diario las entradas de mas de 1 ano. El control depende del despliegue: un nodo con conexiones directas guardaria la direccion completa del cliente | **Bajo** |
| R-07 | TLS 1.3 con autenticacion mutua e intercambio de claves hibrido X25519MLKEM768 entre los validadores, verificado en operacion | **Bajo** |
| R-08 | Sin nombre ni RUT en cadena (solo DIDs, hashes y compromisos). Tres de los cuatro nodos y sus registros de auditoria, con DIDs en las rutas, estan alojados en un proveedor estadounidense | **Medio** |
| R-09 | La cadena se replica en 4 validadores y se recupera por resincronizacion. El registro de auditoria es local a cada nodo: no se replica por consenso ni se respalda | **Bajo** |
| R-10 | Los recibos de consenso llevan una firma ML-DSA y otra SLH-DSA; los DIDs pueden rotar a ML-DSA-65; el campo `signature_algorithm` identifica el algoritmo de cada estructura firmada. Las firmas Ed25519 historicas permanecen | **Bajo** |
| R-13 | Hallazgos previos resueltos en diciembre de 2026 para las credenciales nuevas: vencen al ano de su emision; quedan ligadas a una clave del titular, que prueba su posesion al recibirlas y firma con ella al presentarlas; el titular puede revocarlas, lo que marca su indice en una lista de estado publica anclada en cadena y revoca su ancla; la gemela ML-DSA-65 comparte el indice y se revoca con ella. El 2026-12-10 se retiro del servicio la clave con que se firmaron las credenciales del esquema anterior: su metadata de emisor ya no se publica y esas credenciales ya no se pueden verificar. Control pendiente: revocacion por el emisor | **Medio** |

### 7.6 Resultado de la evaluacion

Con los controles de hoy, el riesgo residual global del tratamiento **no es aceptable** para datos personales reales:

- **R-03 (Compromiso de claves privadas)** y **R-12 (Abuso de privilegios)** quedan en **Alto**: no hay HSM ni segregacion de funciones, y un unico operador tiene acceso privilegiado a todos los nodos.
- **R-02, R-05, R-08 y R-13** quedan en **Medio**; **R-06** queda en **Bajo**.

Conforme al articulo 36 del GDPR, un riesgo residual alto exige consulta previa a la autoridad de control antes de tratar datos de residentes en la UE. Bajar R-03 y R-12 requiere los controles planificados (HSM, segregacion de funciones, auditoria independiente); ninguno se considera en esta calificacion hasta que exista.

La EIPD sera revisada:

- Al menos una vez al ano.
- Ante cualquier cambio significativo en el tratamiento (nuevo tipo de dato, nueva finalidad, cambio tecnologico).
- Ante cambios normativos relevantes (reforma de la Ley 19.628, nuevas directrices de la autoridad de control).

---

## 8. Derechos ARCO

### 8.1 Marco general

Los titulares de datos personales tienen derecho a ejercer los derechos ARCO conforme a la Ley 19.628 (Arts. 12-16) y, cuando aplique, los derechos ampliados del GDPR (Arts. 15-22).

### 8.2 Derecho de Acceso

| Aspecto | Detalle |
|---|---|
| **Contenido** | El suscriptor puede solicitar informacion sobre: los datos personales tratados, las finalidades del tratamiento, los destinatarios, los plazos de conservacion, y la existencia de decisiones automatizadas |
| **Canal** | Solicitud escrita al responsable del tratamiento (seccion 3.1) |
| **Plazo de respuesta** | 2 dias habiles (Ley 19.628 Art. 12) / 1 mes (GDPR Art. 12.3) |
| **Formato** | Copia electronica de los datos en formato estructurado (JSON/PDF) |
| **Costo** | Gratuito para la primera solicitud en cada periodo de 12 meses |
| **Implementacion tecnica** | Consulta al registro de auditoria del nodo para la actividad del DID del suscriptor |

### 8.3 Derecho de Rectificacion

| Aspecto | Detalle |
|---|---|
| **Contenido** | Correccion de datos inexactos o incompletos (e.g., cambio de nombre legal por sentencia judicial) |
| **Procedimiento** | Solicitud con documentacion respaldatoria; actualizacion en registros fuera de cadena |
| **Limitacion blockchain** | Los datos registrados en bloques inmutables no pueden modificarse. El nodo no guarda datos de identidad civil en cadena; la rectificacion aplica a registros fuera de cadena |
| **Plazo** | 5 dias habiles / 1 mes (GDPR) |

### 8.4 Derecho de Cancelacion (Supresion)

| Aspecto | Detalle |
|---|---|
| **Contenido** | Eliminacion de datos personales cuando ya no sean necesarios para la finalidad del tratamiento |
| **Procedimiento** | (1) Destruccion de la sal de los compromisos anclados, que impide vincularlos al titular; (2) anonimizacion de entradas de auditoria vinculadas al DID (reemplazo de `source_ip` por hash, `org_id` por valor anonimo); (3) conservacion del DID seudonimo en blockchain sin vinculacion a identidad civil. La anonimizacion de entradas de auditoria es manual: no hay herramienta para ello |
| **Excepciones** | No procede cuando: (a) exista obligacion legal de conservacion (DS 181, Art. 47: 6 anos); (b) los datos sean necesarios para el ejercicio o defensa de reclamaciones legales; (c) existan certificados vigentes no revocados |
| **Plazo** | 2 dias habiles (Ley 19.628) / 1 mes (GDPR) |

### 8.5 Derecho de Oposicion

| Aspecto | Detalle |
|---|---|
| **Contenido** | El suscriptor puede oponerse al tratamiento basado en interes legitimo (finalidades F-07 y F-09) |
| **Procedimiento** | Solicitud motivada al responsable del tratamiento; evaluacion caso a caso; suspension del tratamiento mientras se resuelve |
| **Limitacion** | No procede para tratamientos basados en obligacion legal (F-01, F-05, F-08) ni ejecucion contractual (F-02, F-03, F-04, F-06) mientras la relacion contractual este vigente |
| **Plazo** | 1 mes (GDPR) |

### 8.6 Derecho de Portabilidad (GDPR Art. 20)

| Aspecto | Detalle |
|---|---|
| **Contenido** | El suscriptor puede recibir sus datos en formato estructurado, de uso comun y lectura mecanica |
| **Formato de exportacion** | Registros de actividad en JSON; credenciales SD-JWT VC en formato JWT compacto |
| **Transmision directa** | Cuando sea tecnicamente posible, se transmitiran directamente a otro PSC designado por el suscriptor |

### 8.7 Procedimiento general

1. **Recepcion**: La solicitud se recibe por el canal designado y se registra con un numero de seguimiento.
2. **Verificacion de identidad**: Se verifica la identidad del solicitante mediante el mismo nivel de proofing utilizado para su registro (evitando acceso fraudulento a datos de terceros).
3. **Evaluacion**: El responsable del tratamiento evalua la procedencia de la solicitud en un plazo maximo de 5 dias habiles.
4. **Ejecucion**: Si procede, se ejecuta la accion solicitada dentro de los plazos legales.
5. **Notificacion**: Se notifica al solicitante del resultado, incluyendo las razones en caso de rechazo total o parcial.

### 8.8 Recurso ante la autoridad de control

En caso de disconformidad con la respuesta del responsable, el titular puede:

- **Chile**: Presentar un recurso de habeas data ante los tribunales civiles (Ley 19.628, Art. 16).
- **Union Europea**: Presentar una reclamacion ante la autoridad de control competente (GDPR, Art. 77).

---

## 9. Transferencia internacional de datos

### 9.1 Principio general

Los datos tratados por Goya Ledger se procesan en los 4 nodos validadores de la red, alojados en un VPS arrendado y en instancias de AWS Lightsail.

### 9.2 Transferencias dentro de la red blockchain

Cuando Goya Ledger opera en una red multi-nodo con nodos ubicados en diferentes jurisdicciones:

- El diseno busca que los bloques de la blockchain contengan unicamente DIDs seudonimos, firmas y hashes o compromisos, **sin datos de identidad civil** (nombre, RUT). Algunas entradas antiguas se anclaron sin sal.
- La propagacion de bloques entre nodos internacionales se considera transferencia de datos seudonimizados, no de datos personales directamente identificables.

### 9.3 Transferencias a la Union Europea

- Chile no cuenta actualmente con una decision de adecuacion de la Comision Europea conforme al Art. 45 GDPR.
- Objetivo futuro: amparar las transferencias Chile-UE en CCT y, cuando aplique, en el consentimiento explicito del suscriptor (Art. 49.1.a GDPR).
- Una eventual interoperabilidad con ETSI Trust Lists europeas se limitaria a la publicacion de metadatos del PSC (nombre, certificado de CA, politicas), sin transferencia de datos personales de suscriptores.

### 9.4 Evaluacion de impacto de la transferencia (TIA)

Antes de habilitar nodos en nuevas jurisdicciones, se realizara una Evaluacion de Impacto de la Transferencia conforme a las recomendaciones 01/2020 del EDPB, considerando:

1. Legislacion de vigilancia del pais receptor.
2. Acceso de autoridades a datos almacenados.
3. Efectividad de las garantias contractuales.
4. Medidas tecnicas complementarias (cifrado, seudonimizacion).

---

## 10. Retencion y eliminacion de datos

### 10.1 Politica de retencion

| Tipo de dato | Periodo de retencion | Base legal | Implementacion tecnica |
|---|---|---|---|
| Registros de auditoria | **1 ano** desde la creacion de la entrada; cada nodo purga a diario lo que supera ese plazo | Politica interna (DS 181 Art. 47 exigiria 6 anos a un PSC acreditado) | `DEFAULT_RETENTION_SECS = 365 * 24 * 3600` (`src/audit_retention.rs`) |
| Datos de identidad (RA) | No aplica: no opera una RA | -- | -- |
| Certificados X.509 | No aplica: no se emiten hoy | -- | -- |
| Credenciales SD-JWT VC | Segun `exp` claim + 1 ano | Politica interna | Credenciales auto-expirables |
| Documentos mdoc | Segun periodo de validez + 1 ano | ISO 18013-5 | Gestionado por el suscriptor |
| DIDs en blockchain | **Indefinido** (inmutabilidad de la cadena) | Diseno del sistema | DIDs seudonimos; sin vinculacion a identidad civil tras ejercicio de cancelacion |
| Direcciones IP en auditoria | Igual que la entrada de auditoria (1 ano); en el despliegue actual no se registran direcciones de clientes | Politica interna | Sujeto a anonimizacion anticipada si el titular ejerce derecho de cancelacion |

### 10.2 Procedimiento de eliminacion

El modulo `AuditRetentionPolicy` (`src/audit_retention.rs`) define la retencion de 1 ano y la purga automatica, activa por defecto. Cada nodo ejecuta la purga sobre su propio registro al arrancar y luego una vez al dia, nunca elimina entradas dentro del periodo minimo de retencion y deja una linea en su log de operacion con el numero de entradas eliminadas.

### 10.3 Eliminacion segura

- Los datos eliminados de RocksDB se sobrescriben mediante el mecanismo de compactacion del motor de almacenamiento.
- Los datos en memoria (`MemoryStore`) se liberan y sobreescriben al reiniciar el proceso.

---

## 11. Medidas de seguridad

### 11.1 Medidas tecnicas

#### 11.1.1 Cifrado en reposo (at-rest)

Estado al 10-12-2026:

- **No cifrado en reposo:**
  - La base de datos del nodo (RocksDB): el nodo no la cifra y ninguno de los discos de los validadores tiene cifrado a nivel de sistema operativo. No se ha verificado si el proveedor de alojamiento cifra los discos.
  - La base de datos del backend de la billetera (PostgreSQL).
  - Las claves de firma de los validadores y del emisor: se guardan sin cifrado adicional, con acceso restringido al servicio que las usa.
- **Cifrado en reposo:**
  - La boveda de identidad y los alias: el cliente los cifra (AES-256-GCM) antes de enviarlos y el nodo no los descifra.
  - En el backend de la billetera, la clave de credenciales del emisor (sellada con AES-256-GCM) y las plantillas biometricas (AES-256-GCM, con la clave envuelta por un KMS cuando esta configurado).
  - Los respaldos que salen del servidor: se cifran con age, con un destinatario hibrido ML-KEM-768 + X25519.
- En la cadena no hay datos personales: solo seudonimos y compromisos (hashes).

#### 11.1.2 Cifrado en transito

- Protocolo: **TLS** para:
  - API REST (puerto configurado por `API_PORT`, predeterminado 8080).
  - Red P2P (puerto configurado por `P2P_PORT`, predeterminado 8081).
- En produccion (`RUST_BC_ENV=production`): se requieren `TLS_CERT_PATH` y `TLS_KEY_PATH`.
- Cipher suites: Solo suites AEAD con Perfect Forward Secrecy.

#### 11.1.3 Seudonimizacion

- Todos los suscriptores operan en la blockchain a traves de su DID seudonimo (`did:goya:` + hash de la clave publica).
- La vinculacion DID-identidad civil se mantiene exclusivamente en los registros de la RA, con acceso restringido.
- La funcion canonica de derivacion `identity::did::did_from_pubkey_hex()` garantiza la unicidad y consistencia del seudonimo.

#### 11.1.4 Cadena de integridad de auditoria

- Cada solicitud HTTP recibida por el nodo genera una entrada (`AuditEntry`) en su log de auditoria.

#### 11.1.5 Control de acceso

- **Modelo ACL**: Sistema de control de acceso configurado por `ACL_MODE` (permisivo/restrictivo).
- **Enforcement**: La funcion `enforce_acl` protege las rutas administrativas y de escritura de canales, chaincode, organizaciones, datos privados, MSP, snapshots, oraculos, descubrimiento, red y bloques. Otras rutas de escritura exigen la firma del titular, comprobada por `tests/signed_route_coverage.rs`.
- **Produccion**: `ACL_MODE=permissive` genera una advertencia; se recomienda modo restrictivo.

#### 11.1.6 Criptografia post-cuantica

- **ML-DSA-65 (FIPS 204)**: Algoritmo de firma por defecto del nodo; Ed25519 sigue disponible.
- **Modulo criptografico dedicado**: `crates/pqc_crypto_module/` centraliza las operaciones criptograficas, salvo RSA y ECDSA P-256 en `src/identity/signing.rs` y `src/signature/verify.rs`.
- **Prohibicion de importaciones directas**: El uso de `sha2`, `ed25519_dalek` u otras primitivas fuera del modulo criptografico esta prohibido, con las excepciones anteriores permitidas expresamente, y se verifica con `cargo test --test crypto_boundary`.

#### 11.1.7 Proteccion de claves privadas

- **HSM**: El repositorio contiene codigo de proveedor HSM (`src/identity/hsm.rs`), que no se usa en produccion: no existe HSM en produccion.
- **Ceremonia de claves**: Procedimiento documentado en `docs/policy/PROCEDIMIENTO-CEREMONIA-CLAVES.md`; no se ha realizado ninguna ceremonia.
- **Recuperacion**: El secreto de recuperacion del vault (`VAULT_RECOVERY_SECRET`) era un secreto en texto plano en la configuracion de un nodo, sin HSM ni reparto M-de-N. Esta en retiro: desde diciembre de 2026 ningun codigo lo usa.

### 11.2 Medidas organizativas

#### 11.2.1 Gobernanza de acceso

- Principio de minimo privilegio para todos los roles del sistema.
- La operacion la realiza un unico operador; no existe segregacion de funciones.

#### 11.2.2 Gestion de incidentes

- Plan de contingencia documentado (`docs/policy/PLAN-CONTINGENCIA.md`).
- Procedimiento de notificacion de brechas (Seccion 12).

#### 11.2.3 Formacion y concienciacion

- Objetivo futuro: formacion anual en proteccion de datos para el personal con acceso a datos personales, y formacion especifica para oficiales RA.

#### 11.2.4 Auditoria y pruebas

- No se ha realizado auditoria externa ni prueba de penetracion de terceros, y no hay certificaciones. Las pruebas son internas: pruebas automatizadas y campanas adversariales internas.
- Evaluacion de vulnerabilidades con `cargo audit` y `cargo deny check` en el nivel 4 de `scripts/gauntlet.sh`, ejecutado manualmente.

---

## 12. Notificacion de brechas de seguridad

### 12.1 Definicion de brecha

Se entiende por brecha de seguridad de datos personales toda violacion de la seguridad que ocasione la destruccion, perdida o alteracion accidental o ilicita de datos personales, o la comunicacion o acceso no autorizados a dichos datos.

### 12.2 Plazos de notificacion

| Jurisdiccion | Autoridad | Plazo | Base legal |
|---|---|---|---|
| Chile | Subsecretaria de Economia y Empresas de Menor Tamano | **24 horas** desde la deteccion | DS 181, Art. 38 |
| Union Europea | Autoridad de control competente | **72 horas** desde el conocimiento | GDPR, Art. 33 |
| Titulares afectados | Notificacion directa al titular | **Sin dilacion indebida** cuando la brecha entrane alto riesgo | GDPR, Art. 34; buenas practicas DS 181 |

### 12.3 Contenido de la notificacion

La notificacion a la autoridad de control incluira:

1. Naturaleza de la brecha (tipo de incidente, vector de ataque).
2. Categorias y numero aproximado de titulares afectados.
3. Categorias y numero aproximado de registros afectados.
4. Nombre y datos de contacto del responsable del tratamiento.
5. Consecuencias probables de la brecha.
6. Medidas adoptadas o propuestas para remediar la brecha.
7. Medidas adoptadas para mitigar los efectos adversos.

### 12.4 Procedimiento interno

1. **Deteccion**: Cualquier persona o sistema automatizado que detecte una brecha debe reportarla inmediatamente al operador.
2. **Contencion**: Aislar los sistemas afectados. Preservar evidencia forense (`src/forensic.rs`).
3. **Evaluacion**: El responsable del tratamiento evalua si la brecha afecta datos personales y el nivel de riesgo para los titulares.
4. **Notificacion regulatoria**: Si la brecha afecta datos personales, notificar a la autoridad dentro de los plazos establecidos.
5. **Notificacion a titulares**: Si la brecha entrana alto riesgo, notificar directamente a los titulares afectados.
6. **Remediacion**: Corregir la vulnerabilidad, restaurar los datos afectados, reforzar las medidas de seguridad.
7. **Post-incidente**: Documentar el incidente, realizar analisis de causa raiz, actualizar la EIPD si procede.

### 12.5 Registro de brechas

Se debe mantener un registro interno de todas las brechas de seguridad, incluidas aquellas que no requieran notificacion a la autoridad, conforme al Art. 33.5 GDPR. El registro incluye: hechos, efectos y medidas correctivas.

---

## 13. Delegado de proteccion de datos

### 13.1 Designacion

No se ha designado formalmente un Delegado de Proteccion de Datos (DPO). Las solicitudes y consultas de privacidad se dirigen al responsable del tratamiento (seccion 3.1).

### 13.2 Funciones

Objetivo futuro: una vez designado, el DPO tendra las siguientes funciones (Art. 39 GDPR):

1. Informar y asesorar al responsable y a los empleados sobre las obligaciones de proteccion de datos.
2. Supervisar el cumplimiento del GDPR, la Ley 19.628 y las politicas internas de privacidad.
3. Asesorar sobre la evaluacion de impacto (EIPD) y supervisar su aplicacion.
4. Cooperar con la autoridad de control y actuar como punto de contacto.
5. Gestionar las solicitudes de ejercicio de derechos ARCO.
6. Mantener el registro de actividades de tratamiento (Anexo A).

---

## 14. Disposiciones finales

### 14.1 Vigencia y revision

- Esta politica entrara en vigencia una vez aprobada (seccion 14.2).
- Se revisara al menos una vez al ano o ante cambios significativos en el tratamiento, la tecnologia o la normativa aplicable.
- Las versiones anteriores se conservan en el sistema de control de versiones (Git) para trazabilidad.

### 14.2 Aprobacion

| Rol | Nombre | Fecha | Firma |
|---|---|---|---|
| Responsable del tratamiento | [NOMBRE] | [FECHA] | __________ |

### 14.3 Control de cambios

| Version | Fecha | Autor | Descripcion del cambio |
|---|---|---|---|
| 1.0 | 2026-08-13 | [AUTOR] | Version inicial |

---

## Anexo A -- Registro de actividades de tratamiento

Conforme al Art. 30 GDPR, se mantiene el siguiente registro de actividades de tratamiento:

### A.1 Actividad: Verificacion de identidad (RA Proofing)

No opera hoy: el modulo de RA fue retirado del codigo y el nodo no recopila datos de identidad civil.

### A.2 Actividad: Tratamiento de datos biometricos (FEA)

| Campo | Valor |
|---|---|
| **Responsable** | [NOMBRE DE LA ENTIDAD] |
| **Finalidad** | F-03: Generacion de firma electronica avanzada |
| **Categorias de interesados** | Suscriptores con FEA habilitada |
| **Categorias de datos** | Tipo de biometrico, compromiso SHA-256, timestamp de captura, dispositivo |
| **Base legal** | Consentimiento explicito (Art. 9.2.a GDPR; Art. 7 Ley 19.628) |
| **Destinatarios** | Sistema interno (verificacion automatizada); no se comparte con terceros |
| **Medidas de seguridad** | Solo hash SHA-256 irreversible; dato en bruto nunca ingresa al sistema |
| **Modulos del sistema** | `src/signature/mod.rs` (`BiometricEvidence`) |

### A.3 Actividad: Emision de certificados y credenciales

| Campo | Valor |
|---|---|
| **Responsable** | [NOMBRE DE LA ENTIDAD] |
| **Finalidad** | F-04: Emision de SD-JWT VC via OpenID4VCI, firmadas por el emisor. No se emiten certificados X.509 ni documentos mdoc |
| **Categorias de interesados** | Suscriptores verificados |
| **Categorias de datos** | Nombre, clave publica, DID, periodo de validez, claims |
| **Destinatarios** | Partes confiantes (verificadores); repositorios publicos de certificados |
| **Transferencias internacionales** | Posible (ETSI TL, interoperabilidad europea) |
| **Plazo de conservacion** | Vigencia del certificado + 7 anos |
| **Medidas de seguridad** | Firma ES256 del emisor con gemela ML-DSA-65; vencimiento a 1 ano; vinculo con la clave del titular; revocacion por el titular mediante lista de estado y ancla |
| **Modulos del sistema** | `src/identity/sd_jwt.rs` |

### A.4 Actividad: Registro de auditoria

| Campo | Valor |
|---|---|
| **Responsable** | [NOMBRE DE LA ENTIDAD] |
| **Finalidad** | F-05: Registro de auditoria para cumplimiento normativo |
| **Categorias de interesados** | Todos los usuarios del sistema (suscriptores, administradores, partes confiantes) |
| **Categorias de datos** | Timestamps, acciones, metodos HTTP, rutas, IPs, org_id, trace_id, duracion |
| **Destinatarios** | Administradores autorizados; autoridades (bajo requerimiento) |
| **Plazo de conservacion** | 1 ano (`DEFAULT_RETENTION_SECS`), con purga diaria en cada nodo |
| **Medidas de seguridad** | ACL |
| **Modulos del sistema** | `src/audit.rs` (`AuditEntry`), `src/audit_retention.rs` (`AuditRetentionPolicy`) |

### A.5 Actividad: Gestion de identidades descentralizadas (DID)

| Campo | Valor |
|---|---|
| **Responsable** | [NOMBRE DE LA ENTIDAD] |
| **Finalidad** | F-06: Gestion del ciclo de vida de DIDs |
| **Categorias de interesados** | Todos los suscriptores |
| **Categorias de datos** | DIDs (`did:goya:` + hash de la clave publica), claves publicas, algoritmos de firma |
| **Destinatarios** | Red blockchain (seudonimizado); partes confiantes (verificacion de firma) |
| **Transferencias internacionales** | Posible (nodos en multiples jurisdicciones) |
| **Plazo de conservacion** | Indefinido (inmutabilidad de blockchain) |
| **Medidas de seguridad** | Seudonimizacion por diseno; clave privada bajo control exclusivo del suscriptor |
| **Modulos del sistema** | `src/identity/did.rs`, `src/identity/mod.rs` |

---

## Anexo B -- Matriz de riesgos

### B.1 Criterios de evaluacion

**Probabilidad**:

| Nivel | Descripcion | Frecuencia estimada |
|---|---|---|
| Muy baja | Evento extremadamente improbable | < 1 vez en 10 anos |
| Baja | Evento improbable pero posible | 1 vez en 5-10 anos |
| Media | Evento que podria ocurrir | 1 vez en 1-5 anos |
| Alta | Evento probable | > 1 vez al ano |

**Impacto**:

| Nivel | Descripcion |
|---|---|
| Bajo | Inconveniente menor para el titular; sin consecuencias legales significativas |
| Medio | Perjuicio moderado; posible dano reputacional o discriminacion limitada |
| Alto | Perjuicio grave; posible suplantacion de identidad, perdida financiera, o discriminacion |
| Critico | Perjuicio muy grave e irreversible; compromiso masivo de identidades |

### B.2 Matriz de riesgo inherente (antes de mitigacion)

| ID | Riesgo | Probabilidad | Impacto | Nivel inherente |
|---|---|---|---|---|
| R-01 | Acceso no autorizado a datos de identidad (RA) | Media | Alto | **Alto** |
| R-02 | Vinculacion DID-identidad civil por correlacion | Baja | Alto | **Medio** |
| R-03 | Compromiso de claves privadas (CA/suscriptor) | Baja | Critico | **Alto** |
| R-04 | Re-identificacion por compromiso biometrico | Muy baja | Alto | **Medio** |
| R-05 | Inmutabilidad blockchain vs. derecho de supresion | Alta | Medio | **Alto** |
| R-06 | Filtracion de IPs y patrones de uso | Media | Medio | **Medio** |
| R-07 | Intercepcion de datos en transito (P2P) | Baja | Alto | **Medio** |
| R-08 | Acceso de autoridades extranjeras | Baja | Alto | **Medio** |
| R-09 | Perdida de disponibilidad de auditoria | Baja | Medio | **Bajo** |
| R-10 | Computacion cuantica vs. Ed25519 | Muy baja | Critico | **Medio** |
| R-11 | Error humano del oficial RA en proofing | Media | Alto | **Alto** |
| R-12 | Abuso de privilegios por administrador | Baja | Critico | **Alto** |
| R-13 | Uso de credenciales de billetera al portador o sin vigencia | Media | Alto | **Alto** |

### B.3 Matriz de riesgo residual (con los controles de hoy)

| ID | Riesgo | Control que existe hoy | Nivel residual |
|---|---|---|---|
| R-01 | Acceso no autorizado a datos RA | No existe RA; el nodo no almacena nombre ni RUT | **No aplica hoy** |
| R-02 | Vinculacion DID-identidad civil | Seudonimizacion; rutas con DID retenidas 1 ano | **Medio** |
| R-03 | Compromiso de claves privadas | Permisos de archivo, rotacion de DID; sin HSM ni ceremonia | **Alto** |
| R-04 | Re-identificacion biometrica | Compromiso SHA-256 determinista; template fuera del sistema | **Bajo** |
| R-05 | Inmutabilidad vs. supresion | Compromisos con sal en registros nuevos; historicos sin sal | **Medio** |
| R-06 | Filtracion de IPs | Sin direcciones de clientes en el despliegue actual; purga a 1 ano | **Bajo** |
| R-07 | Intercepcion en transito | TLS 1.3 mutuo con intercambio hibrido, verificado en operacion | **Bajo** |
| R-08 | Acceso autoridades extranjeras | Sin nombre ni RUT en cadena; nodos en proveedor estadounidense | **Medio** |
| R-09 | Perdida de auditoria | Registro local por nodo, sin replica ni respaldo | **Bajo** |
| R-10 | Computacion cuantica | Recibos ML-DSA + SLH-DSA; rotacion a ML-DSA-65 | **Bajo** |
| R-11 | Error humano RA | No existe RA | **No aplica hoy** |
| R-12 | Abuso de privilegios | Un unico operador sin segregacion ni auditoria independiente | **Alto** |
| R-13 | Credenciales al portador o sin vigencia | Credenciales nuevas con vencimiento, vinculo al titular y revocacion por el titular; clave del esquema anterior retirada; pendiente la revocacion por el emisor | **Medio** |

### B.4 Mapa de calor

```
                  Bajo        Medio       Alto        Critico
            +----------+-----------+-----------+-----------+
Alta        |          | R-05      |           |           |
            +----------+-----------+-----------+-----------+
Media       |          | R-06      | R-01,R-11,|           |
            |          |           | R-13      |           |
            +----------+-----------+-----------+-----------+
Baja        |          | R-09      | R-02,R-07,| R-03,R-12 |
            |          |           | R-08      |           |
            +----------+-----------+-----------+-----------+
Muy baja    |          |           | R-04      | R-10      |
            +----------+-----------+-----------+-----------+

Leyenda: posicion de cada riesgo segun su nivel inherente (B.2).
         Los niveles residuales con los controles de hoy estan en B.3.
```

---

## Anexo C -- Glosario

| Termino | Definicion |
|---|---|
| **ARCO** | Derechos de Acceso, Rectificacion, Cancelacion y Oposicion conforme a la Ley 19.628 |
| **CA** | Autoridad de Certificacion (Certificate Authority) |
| **CCT** | Clausulas Contractuales Tipo (Standard Contractual Clauses) |
| **CRL** | Lista de Revocacion de Certificados (Certificate Revocation List) |
| **DID** | Identificador Descentralizado (Decentralized Identifier) |
| **DPO** | Delegado de Proteccion de Datos (Data Protection Officer) |
| **DS 181** | Decreto Supremo 181, Reglamento de la Ley 19.799 |
| **EDPB** | Comite Europeo de Proteccion de Datos (European Data Protection Board) |
| **EIPD** | Evaluacion de Impacto en la Proteccion de Datos (Data Protection Impact Assessment / DPIA) |
| **eIDAS** | Electronic Identification, Authentication and Trust Services (Reglamento UE 910/2014) |
| **FEA** | Firma Electronica Avanzada |
| **FES** | Firma Electronica Simple |
| **GDPR** | Reglamento General de Proteccion de Datos (Reglamento UE 2016/679) |
| **HSM** | Modulo de Seguridad de Hardware (Hardware Security Module) |
| **mdoc** | Documento de identidad movil conforme a ISO/IEC 18013-5 |
| **ML-DSA-65** | Module-Lattice-Based Digital Signature Algorithm, nivel de seguridad 3 (FIPS 204) |
| **OCSP** | Protocolo de Estado de Certificado en Linea (Online Certificate Status Protocol) |
| **PKI** | Infraestructura de Clave Publica (Public Key Infrastructure) |
| **PSC** | Prestador de Servicios de Certificacion |
| **RA** | Autoridad de Registro (Registration Authority) |
| **RUT** | Rol Unico Tributario (identificador tributario chileno) |
| **SD-JWT VC** | Selective Disclosure JSON Web Token Verifiable Credential |
| **TLS** | Transport Layer Security |
| **TSP** | Trust Service Provider (Prestador de Servicios de Confianza) |

---

*Fin del documento.*
