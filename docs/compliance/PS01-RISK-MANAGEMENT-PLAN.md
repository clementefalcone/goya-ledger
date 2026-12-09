# PS01 -- Plan de Gestion de Riesgos y Amenazas

**ID Documento:** GOYA-PS01-001
**Version:** 1.0
**Fecha:** 2026-09-01
**Estado:** Borrador
**Autor:** Operador
**Aprobado por:** Pendiente
**Clasificacion:** Publico
**Proximo revision:** 2027-03-01

| Version | Fecha | Autor | Cambios |
|---------|-------|-------|---------|
| 1.0 | 2026-09-01 | Operador | Documento inicial |

---

## 1. Objetivo y Alcance

### 1.1 Objetivo

Establecer el proceso sistematico de gestion de riesgos para Goya Ledger SpA con miras a una futura acreditacion como Prestador de Servicios de Certificacion (PSC) bajo la Ley 19.799 y su reglamento DS 181/2002; Goya Ledger no esta acreditada. Este documento sigue la estructura del sub-proceso PS01 de la Guia de Acreditacion EA-103 v2.1 de la Entidad Acreditadora (Subsecretaria de Economia).

### 1.2 Alcance

El alcance cubre la totalidad de la organizacion y sus servicios, incluidos los que hoy no operan:

- **Autoridad Certificadora (CA):** No opera hoy. No se ha generado clave de CA raiz ni intermedia y no se han emitido certificados. Objetivo futuro: emision de certificados X.509 para Firma Electronica Avanzada (FEA) con ML-DSA-65 (FIPS 204).
- **Autoridad de Sellado de Tiempo (TSA):** Sellos de tiempo RFC 3161 servidos por el nodo y firmados con la clave de firma del nodo (no hay clave TSA dedicada). La TSA rechaza sellar si la sincronizacion NTP, comprobada al arrancar el nodo con tolerancia de 5 s, no esta confirmada.
- **Respondedor OCSP:** Implementado en el codigo (RFC 6960) y firmado con la clave de firma del nodo. No hay certificados emitidos sobre los que responder.
- **Autoridad de Registro (RA):** No opera. El modulo RA fue retirado del codigo; no hay verificacion de identidad ni integracion con Smart-ID o ClaveUnica.
- **Infraestructura de soporte:** 4 nodos validadores blockchain con consenso BFT HotStuff (Rust/Actix-Web 4), almacenamiento RocksDB, red P2P con TLS 1.3 y autenticacion mutua.
- **Aplicacion de escritorio:** Tauri v2 (light client) para operaciones de firma.

### 1.3 Entorno regulatorio

| Norma | Aplicacion |
|-------|-----------|
| Ley 19.799 | Documentos electronicos, firma electronica y PSC |
| DS 181/2002 | Reglamento de la Ley 19.799 |
| Decreto 24/2019 | Norma tecnica para FEA |
| Ley 19.628 | Proteccion de datos personales |
| Ley 21.459 | Delitos informaticos |
| EA-103 v2.1 | Guia de acreditacion de PSC |
| ISO/IEC 27001:2022 | Sistema de gestion de seguridad de la informacion |
| ISO/IEC 27005:2022 | Gestion de riesgos de seguridad de la informacion |
| NIST SP 800-30 Rev.1 | Guia para la evaluacion de riesgos |
| ETSI TS 102 042 | Requisitos de politica para CA que emiten certificados cualificados |
| ETSI EN 319 401 | Requisitos generales para prestadores de servicios de confianza |

### 1.4 Descripcion de la organizacion

Goya Ledger no opera hoy como PSC ni esta acreditada. Opera una red blockchain con consenso BFT HotStuff entre un conjunto fijo de 4 validadores configurado por el operador. La plataforma utiliza criptografia post-cuantica ML-DSA-65 (FIPS 204, nivel de seguridad NIST 3) para firmas FEA y Ed25519 para firmas electronicas simples (FES). La identidad se gestiona mediante DIDs (`did:goya:` seguido de hex(SHA3-512(clave publica)), 128 caracteres hexadecimales).

La infraestructura de produccion opera en 4 nodos validadores con consenso BFT HotStuff (quorum de 3 de 4, tolera la falla de 1 nodo): uno en un VPS arrendado y tres en instancias de AWS Lightsail; Goya Ledger no tiene datacenter ni instalaciones propias. La entidad legal principal esta registrada en Estonia (EU TSP path), con SpA chilena en proceso de constitucion.

Goya Ledger tiene tres fundadores (un neurocientifico, un abogado y un ingeniero). Un unico operador ejerce todos los roles operativos; no hay segregacion de funciones.

---

## 2. Metodologia de Evaluacion de Riesgos

### 2.1 Marco metodologico

Se adopta ISO/IEC 27005:2022 como marco principal, complementado con NIST SP 800-30 Rev.1 para la taxonomia de amenazas y el calculo de riesgo. El proceso sigue los ocho sub-procesos exigidos por EA-103 v2.1 seccion 4.8:

1. Establecimiento del contexto
2. Identificacion de riesgos
3. Estimacion de riesgos
4. Evaluacion de riesgos
5. Tratamiento de riesgos
6. Aceptacion de riesgos
7. Comunicacion de riesgos
8. Monitoreo y revision de riesgos

### 2.2 Escala de probabilidad

| Nivel | Valor | Descripcion | Frecuencia estimada |
|-------|-------|-------------|---------------------|
| Muy baja | 1 | Evento excepcional, sin precedentes conocidos | < 1 vez en 10 anos |
| Baja | 2 | Evento poco probable pero posible | 1 vez cada 3-10 anos |
| Media | 3 | Evento plausible con precedentes en la industria | 1 vez cada 1-3 anos |
| Alta | 4 | Evento probable, ocurre regularmente en el sector | 1 vez al ano o mas |
| Muy alta | 5 | Evento casi seguro, ocurre frecuentemente | Varias veces al ano |

### 2.3 Escala de impacto

| Nivel | Valor | Operacional | Financiero | Reputacional | Regulatorio |
|-------|-------|-------------|-----------|--------------|-------------|
| Muy bajo | 1 | Degradacion menor sin afectar servicio | < 1.000 USD | Sin cobertura | Observacion interna |
| Bajo | 2 | Interrupcion parcial < 1 hora | 1.000-10.000 USD | Mencion aislada | Advertencia regulatoria |
| Medio | 3 | Interrupcion de servicio 1-4 horas | 10.000-100.000 USD | Cobertura sectorial | Sancion menor |
| Alto | 4 | Interrupcion > 4 horas o compromiso de datos | 100.000-1.000.000 USD | Cobertura nacional | Suspension temporal |
| Muy alto | 5 | Compromiso de claves CA o emision fraudulenta masiva | > 1.000.000 USD | Crisis de confianza publica | Revocacion de acreditacion |

### 2.4 Matriz de riesgo 5x5

|  | Impacto 1 | Impacto 2 | Impacto 3 | Impacto 4 | Impacto 5 |
|--|-----------|-----------|-----------|-----------|-----------|
| **Probabilidad 5** | 5 (Bajo) | 10 (Medio) | 15 (Alto) | 20 (Critico) | 25 (Critico) |
| **Probabilidad 4** | 4 (Bajo) | 8 (Medio) | 12 (Medio) | 16 (Alto) | 20 (Critico) |
| **Probabilidad 3** | 3 (Bajo) | 6 (Bajo) | 9 (Medio) | 12 (Medio) | 15 (Alto) |
| **Probabilidad 2** | 2 (Bajo) | 4 (Bajo) | 6 (Bajo) | 8 (Medio) | 10 (Medio) |
| **Probabilidad 1** | 1 (Bajo) | 2 (Bajo) | 3 (Bajo) | 4 (Bajo) | 5 (Bajo) |

### 2.5 Niveles de riesgo

| Nivel | Rango | Accion requerida |
|-------|-------|------------------|
| **Bajo** | 1-6 | Aceptar con monitoreo. Revisar anualmente. |
| **Medio** | 7-12 | Mitigar dentro de 6 meses. Plan de tratamiento requerido. |
| **Alto** | 13-19 | Mitigar dentro de 3 meses. Aprobacion de los fundadores requerida. |
| **Critico** | 20-25 | Mitigar de inmediato. Escalacion a los fundadores. Operacion condicional. |

El riesgo residual se califica con la matriz de la seccion 2.4 segun los controles que existen hoy, no segun los controles planificados. Un riesgo sin control efectivo conserva su nivel inherente.

---

## 3. Inventario de Activos

### 3.1 Activos criptograficos

| ID | Activo | Descripcion | Confidencialidad | Integridad | Disponibilidad |
|----|--------|-------------|------------------|------------|----------------|
| AC-01 | Clave privada CA raiz | No existe hoy: no se ha generado clave de CA raiz ni se ha realizado ceremonia de claves | Critica | Critica | Baja (uso excepcional) |
| AC-02 | Clave privada CA intermedia | No existe hoy: no se ha generado clave de CA intermedia | Critica | Critica | Alta |
| AC-03 | Clave privada TSA | No existe una clave TSA dedicada: la TSA firma con la clave de firma del nodo, guardada como archivo con permisos restringidos | Critica | Critica | Alta |
| AC-04 | Clave privada OCSP | No existe una clave OCSP dedicada: el respondedor OCSP firma con la clave de firma del nodo | Critica | Critica | Alta |
| AC-05 | Claves de suscriptores | Ed25519 (FES) o ML-DSA-65 (FEA), generadas cliente | Alta | Alta | Media |
| AC-06 | Certificados X.509 emitidos | No existe hoy: no se han emitido certificados | Publica | Critica | Alta |

### 3.2 Activos de datos

| ID | Activo | Descripcion | Confidencialidad | Integridad | Disponibilidad |
|----|--------|-------------|------------------|------------|----------------|
| AD-01 | Registro de auditoria | Registro de cada solicitud HTTP en el almacenamiento local de cada nodo; retencion de 1 ano con purga diaria de entradas anteriores (activa desde 2026-12-08); no se replica entre nodos ni se respalda | Media | Critica | Alta |
| AD-02 | Blockchain (estado) | Bloques BFT con transacciones firmadas, replicados en los 4 validadores | Baja | Critica | Alta |
| AD-03 | Base de datos de certificados | No existe hoy: no se han emitido ni revocado certificados | Baja | Critica | Alta |
| AD-04 | Registros de identidad RA | No existe hoy: el modulo RA fue retirado del codigo | Alta | Alta | Media |
| AD-05 | Datos personales suscriptores | Datos personales vinculados a registros anclados (Ley 19.628). Desde 2026-12 los registros nuevos se anclan como compromisos con sal guardada fuera de la cadena; algunos registros historicos se anclaron sin sal | Alta | Alta | Media |
| AD-06 | Codigo fuente | Repositorio Rust publico del sistema completo | Publica | Alta | Media |
| AD-07 | Configuracion del sistema | Variables de entorno, archivos de configuracion | Alta | Alta | Alta |
| AD-08 | Compromisos biometricos | Hashes SHA-256 de evidencia biometrica | Media | Critica | Media |

### 3.3 Activos de infraestructura

| ID | Activo | Descripcion | Confidencialidad | Integridad | Disponibilidad |
|----|--------|-------------|------------------|------------|----------------|
| AI-01 | Nodos validadores BFT | 4 nodos Actix-Web 4 con consenso HotStuff (quorum de 3 de 4): 1 en un VPS arrendado y 3 en instancias de AWS Lightsail | Media | Alta | Alta |
| AI-02 | Almacenamiento RocksDB | Base de datos persistente por nodo | Media | Critica | Alta |
| AI-03 | Red P2P | Comunicacion entre validadores sobre TLS 1.3 con autenticacion mutua e intercambio de claves hibrido X25519MLKEM768 | Media | Alta | Alta |
| AI-04 | API Gateway | Endpoints REST bajo /api/v1 | Baja | Alta | Alta |
| AI-05 | Fuente de tiempo NTP | Sincronizacion temporal para TSA | Baja | Critica | Alta |
| AI-06 | Sistema de backup | No hay respaldo diario fuera del sitio. Un nodo se recupera resincronizando desde los otros validadores; el operador guarda copias locales | Alta | Alta | Media |
| AI-07 | Aplicacion desktop Tauri | Light client macOS para operaciones de firma | Baja | Alta | Media |

### 3.4 Activos intangibles

| ID | Activo | Descripcion | Confidencialidad | Integridad | Disponibilidad |
|----|--------|-------------|------------------|------------|----------------|
| AT-01 | Reputacion del PSC | Confianza publica en los servicios de Goya Ledger | N/A | Critica | N/A |
| AT-02 | Acreditacion PSC | No existe hoy: Goya Ledger no esta acreditada. Objetivo futuro | N/A | Critica | N/A |
| AT-03 | Relaciones con suscriptores | No existen hoy titulares de certificados, porque no se emiten certificados | Media | Alta | N/A |

---

## 4. Catalogo de Amenazas

### 4.1 Desastres naturales

Goya Ledger no tiene datacenter ni instalaciones propias. Las amenazas fisicas recaen sobre las instalaciones de los proveedores de hosting, que son responsables de su seguridad fisica, energia y proteccion ambiental; Goya Ledger no las audita.

| ID | Amenaza | Descripcion |
|----|---------|-------------|
| AN-01 | Terremoto | Dano fisico a las instalaciones de un proveedor de hosting |
| AN-02 | Inundacion | Inundacion en las instalaciones de un proveedor de hosting |
| AN-03 | Incendio | Incendio en las instalaciones de un proveedor de hosting |
| AN-04 | Corte electrico prolongado | Falla de suministro electrico en las instalaciones de un proveedor de hosting |

### 4.2 Amenazas humanas deliberadas -- ataque externo

| ID | Amenaza | Descripcion |
|----|---------|-------------|
| AE-01 | Ataque de denegacion de servicio (DDoS) | Saturacion de API Gateway o red P2P |
| AE-02 | Intrusion a servidores | Acceso no autorizado a nodos BFT o sistemas de soporte |
| AE-03 | Robo de claves criptograficas | Exfiltracion de claves privadas de firma de los nodos (usadas tambien por TSA y OCSP) o, si llegan a existir, de claves CA |
| AE-04 | Ingenieria social | Phishing o pretexting contra el operador |
| AE-05 | Ataque a cadena de suministro | Compromiso de dependencias Rust (crates) |
| AE-06 | Inyeccion de solicitudes fraudulentas de certificados | Solicitudes de certificados con identidad falsa |
| AE-07 | Ataque man-in-the-middle | Interceptacion de comunicaciones P2P o API |
| AE-08 | Explotacion de vulnerabilidades conocidas (CVE) | Uso de vulnerabilidades publicas en dependencias |

### 4.3 Amenazas humanas deliberadas -- amenaza interna

| ID | Amenaza | Descripcion |
|----|---------|-------------|
| AI-01 | Abuso de privilegios por administrador | Emision no autorizada de certificados por operador con acceso |
| AI-02 | Exfiltracion de datos por personal | Copia no autorizada de claves o datos de suscriptores |
| AI-03 | Sabotaje interno | Destruccion o corrupcion deliberada de datos o configuracion |

### 4.4 Amenazas humanas accidentales

| ID | Amenaza | Descripcion |
|----|---------|-------------|
| HA-01 | Error de configuracion | Cambio erroneo de variables de entorno o parametros criticos |
| HA-02 | Eliminacion accidental de datos | Borrado de claves, certificados o registros de auditoria |
| HA-03 | Despliegue de codigo defectuoso | Push de version con errores a produccion |
| HA-04 | Error en proceso de RA | Verificacion de identidad incorrecta que aprueba suscriptor no valido |

### 4.5 Amenazas tecnicas

| ID | Amenaza | Descripcion |
|----|---------|-------------|
| AT-01 | Falla de hardware de servidor | Falla de disco, CPU o memoria en nodo BFT |
| AT-02 | Corrupcion de base de datos RocksDB | Corrupcion de WAL o SST files |
| AT-03 | Falla de sincronizacion NTP | Desviacion temporal que invalida sellos de tiempo TSA |
| AT-04 | Falla de software (bug) | Error en logica de consenso, firma o validacion |
| AT-05 | Agotamiento de almacenamiento | Disco lleno en nodos de produccion |
| AT-06 | Expiracion de certificados de infraestructura | Vencimiento de certificados TLS de nodos o de una futura CA intermedia |
| AT-07 | Degradacion de rendimiento | Saturacion de CPU o memoria bajo carga elevada |

### 4.6 Amenazas especificas de blockchain

| ID | Amenaza | Descripcion |
|----|---------|-------------|
| BC-01 | Manipulacion de consenso BFT | Nodos bizantinos (> f en 3f+1) que subvierten el consenso |
| BC-02 | Fork de cadena | Division de la cadena por particion de red o bug de consenso |
| BC-03 | Envenenamiento de gossip | Inyeccion de mensajes AliveMessage con firmas validas pero datos maliciosos |
| BC-04 | Ataque Sybil a DPoS | Creacion masiva de identidades para acumular votos en delegacion |

### 4.7 Amenazas cuanticas

| ID | Amenaza | Descripcion |
|----|---------|-------------|
| QC-01 | Harvest-now-decrypt-later (HNDL) | Captura de firmas Ed25519 actuales para ruptura futura con computador cuantico |
| QC-02 | Ruptura de algoritmo clasico | Computador cuantico capaz de romper Ed25519/ECDSA en operacion |
| QC-03 | Riesgo de transicion criptografica | Fallo durante migracion de Ed25519 a ML-DSA-65 en red mixta |
| QC-04 | Debilidad en implementacion PQC | Vulnerabilidad en la implementacion de ML-DSA-65 (canal lateral, error de biblioteca) |

---

## 5. Evaluacion de Vulnerabilidades

### 5.1 Vulnerabilidades por par activo-amenaza

| Activo | Amenaza | Vulnerabilidad | Controles actuales | Nivel residual |
|--------|---------|----------------|-------------------|----------------|
| AC-01 (Clave raiz CA) | AE-03 (Robo de claves) | No existe hoy clave de CA raiz | No aplica: no opera una CA | No aplica hoy |
| AC-02 (Clave CA intermedia) | AE-02 (Intrusion) | No existe hoy clave de CA intermedia | No aplica: no opera una CA | No aplica hoy |
| AC-02 (Clave CA intermedia) | AI-01 (Abuso privilegios) | No existe hoy clave de CA intermedia | No aplica: no se emiten certificados | No aplica hoy |
| AD-01 (Registro auditoria) | HA-02 (Eliminacion accidental) | Registro guardado solo en el almacenamiento local de cada nodo | Retencion de 1 ano con purga diaria de entradas anteriores; sin replicacion entre nodos ni respaldo | Medio |
| AD-04 (Registros RA) | AE-06 (Solicitudes fraudulentas) | No existe hoy: no opera una RA | No aplica: el modulo RA fue retirado del codigo | No aplica hoy |
| AD-05 (Datos personales) | AE-02 (Intrusion) | Registros historicos anclados sin sal | Registros nuevos anclados como compromisos con sal guardada fuera de la cadena; sin DPO | Medio |
| AI-01 (Nodos BFT) | AE-01 (DDoS) | API expuesta a internet | Limite de tasa configurable por segundo, minuto y hora en la API | Medio |
| AI-01 (Nodos BFT) | AT-01 (Falla hardware) | Instancias de proveedores de hosting | Consenso BFT con quorum de 3 de 4 tolera la falla de 1 nodo; un nodo se recupera resincronizando desde los otros validadores | Bajo |
| AI-02 (RocksDB) | AT-02 (Corrupcion) | Corrupcion posible por crash durante escritura | Un nodo se recupera resincronizando desde los otros validadores; copias locales del operador | Medio |
| AI-03 (Red P2P) | AE-07 (MITM) | Comunicacion entre nodos | TLS 1.3 con autenticacion mutua e intercambio de claves hibrido X25519MLKEM768 entre validadores | Bajo |
| AI-05 (Fuente NTP) | AT-03 (Falla NTP) | TSA depende de precision temporal | La TSA rechaza sellar si la sincronizacion NTP, comprobada al arrancar el nodo con tolerancia de 5 s, no esta confirmada | Medio |
| AC-05 (Claves suscriptor) | QC-01 (HNDL) | Claves Ed25519 (FES) vulnerables a computacion cuantica | ML-DSA-65 disponible para firmas nuevas; las firmas FES existentes siguen en Ed25519 | Medio |
| AD-06 (Codigo fuente) | AE-05 (Supply chain) | Dependencias de terceros (crates Rust) | Versiones fijadas en Cargo.lock; `cargo audit` en el gate completo, ejecutado manualmente | Medio |
| AT-01 (Reputacion) | AE-06 (Certificados fraudulentos) | Emision de certificado a identidad falsa dana confianza | No aplica: no se emiten certificados | No aplica hoy |

---

## 6. Registro de Riesgos

| ID | Amenaza | Activo afectado | Prob. | Imp. | Riesgo | Nivel | Tratamiento | Control ISO 27002:2022 | Responsable | Plazo |
|----|---------|----------------|-------|------|--------|-------|-------------|----------------------|-------------|-------|
| R-01 | AE-03: Robo de clave privada CA raiz | AC-01 | 1 | 5 | 5 | Bajo | Mitigar | A.8.24 (Uso de criptografia) | Operador | No aplica hoy |
| R-02 | AE-03: Robo de clave privada CA intermedia | AC-02 | 2 | 5 | 10 | Medio | Mitigar | A.8.24, A.8.2 (Derechos de acceso privilegiado) | Operador | No aplica hoy |
| R-03 | AE-02: Intrusion a nodos BFT | AI-01 | 3 | 4 | 12 | Medio | Mitigar | A.8.20 (Seguridad de redes), A.8.5 (Autenticacion segura) | Operador | Sin fecha comprometida |
| R-04 | AE-01: DDoS contra API Gateway | AI-04 | 4 | 3 | 12 | Medio | Mitigar | A.8.26 (Requisitos de seguridad de aplicaciones) | Operador | Sin fecha comprometida |
| R-05 | AI-01: Emision no autorizada por administrador | AC-02, AD-03 | 2 | 5 | 10 | Medio | Mitigar | A.5.3 (Segregacion de funciones), A.8.15 (Registro de eventos) | Operador | No aplica hoy |
| R-06 | AE-06: Certificado emitido a identidad falsa | AD-03, AT-01 | 3 | 5 | 15 | Alto | Mitigar | A.5.17 (Verificacion de identidad), A.8.15 | Operador | No aplica hoy |
| R-07 | AT-03: Falla de sincronizacion NTP en TSA | AI-05, AC-03 | 3 | 4 | 12 | Medio | Mitigar | A.8.17 (Sincronizacion de relojes) | Operador | Sin fecha comprometida |
| R-08 | BC-01: Manipulacion de consenso BFT | AI-01, AD-02 | 1 | 5 | 5 | Bajo | Mitigar | A.8.24 | Operador | Implementado |
| R-09 | BC-02: Fork de cadena | AD-02 | 2 | 4 | 8 | Medio | Mitigar | A.8.25 (Ciclo de desarrollo seguro) | Operador | Sin fecha comprometida |
| R-10 | QC-01: Harvest-now-decrypt-later sobre FES | AC-05 | 3 | 4 | 12 | Medio | Mitigar | A.8.24 | Operador | Sin fecha comprometida |
| R-11 | QC-02: Ruptura de Ed25519 por computador cuantico | AC-05, AD-02 | 1 | 5 | 5 | Bajo | Mitigar | A.8.24 | Operador | Implementado |
| R-12 | QC-03: Fallo en transicion cripto FES a FEA | AC-05 | 2 | 4 | 8 | Medio | Mitigar | A.8.32 (Gestion de cambios), A.8.24 | Operador | Sin fecha comprometida |
| R-13 | QC-04: Vulnerabilidad en implementacion ML-DSA-65 | AC-02, AC-03 | 2 | 5 | 10 | Medio | Mitigar | A.8.28 (Codificacion segura), A.8.8 (Gestion de vulnerabilidades tecnicas) | Operador | Continuo |
| R-14 | AE-04: Phishing contra operador PKI | AC-02, AD-04 | 3 | 4 | 12 | Medio | Mitigar | A.6.3 (Concientizacion en seguridad), A.8.5 | Operador | Sin fecha comprometida |
| R-15 | AE-05: Compromiso de dependencia Rust (crate) | AD-06 | 2 | 4 | 8 | Medio | Mitigar | A.8.25, A.5.21 (Seguridad en cadena de suministro TIC) | Operador | Continuo |
| R-16 | AT-02: Corrupcion de RocksDB | AI-02, AD-01 | 2 | 4 | 8 | Medio | Mitigar | A.8.13 (Respaldo de informacion) | Operador | Sin fecha comprometida |
| R-17 | HA-01: Error de configuracion critica | AI-01, AI-04 | 3 | 3 | 9 | Medio | Mitigar | A.8.9 (Gestion de configuracion) | Operador | Sin fecha comprometida |
| R-18 | HA-03: Despliegue de codigo con errores | AI-01, AD-02 | 3 | 3 | 9 | Medio | Mitigar | A.8.25, A.8.31 (Separacion de ambientes) | Operador | Sin fecha comprometida |
| R-19 | HA-02: Eliminacion accidental de registros de auditoria | AD-01 | 2 | 4 | 8 | Medio | Mitigar | A.5.33 (Proteccion de registros) | Operador | Sin fecha comprometida |
| R-20 | AT-06: Expiracion de certificado TLS de nodo | AI-01, AI-03 | 3 | 3 | 9 | Medio | Mitigar | A.8.24 | Operador | Sin fecha comprometida |
| R-21 | AN-01: Terremoto en datacenter | AI-01, AI-02 | - | - | - | Retirado | No aplica: no hay datacenter ni instalaciones propias; riesgo fisico a cargo de los proveedores de hosting | A.5.29 (Seguridad de la informacion durante disrupcion) | Operador | No aplica |
| R-22 | AN-03: Incendio en instalaciones | AI-01, AI-06 | - | - | - | Retirado | No aplica: no hay datacenter ni instalaciones propias; riesgo fisico a cargo de los proveedores de hosting | A.7.5 (Proteccion contra amenazas fisicas) | Operador | No aplica |
| R-23 | AE-08: Explotacion de CVE en dependencia | AI-01, AD-06 | 3 | 3 | 9 | Medio | Mitigar | A.8.8 | Operador | Continuo |
| R-24 | BC-03: Envenenamiento de protocolo gossip | AI-03, AD-02 | 2 | 3 | 6 | Bajo | Mitigar | A.8.20 | Operador | Sin fecha comprometida |
| R-25 | BC-04: Ataque Sybil a DPoS | AD-02 | 2 | 4 | 8 | Medio | Mitigar | A.8.5, A.5.17 | Operador | Implementado (conjunto fijo de validadores) |
| R-26 | AI-02: Exfiltracion de datos por personal | AD-04, AD-05 | 2 | 4 | 8 | Medio | Mitigar | A.5.10 (Uso aceptable de informacion), A.6.2 (Terminos y condiciones de empleo) | Operador | Sin fecha comprometida |
| R-27 | AI-03: Sabotaje interno | AI-01, AD-02 | 1 | 5 | 5 | Bajo | Mitigar | A.5.3, A.8.15, A.6.5 (Responsabilidades post-empleo) | Operador | Sin fecha comprometida |
| R-28 | HA-04: Error en verificacion de identidad RA | AD-04, AT-01 | 3 | 4 | 12 | Medio | Mitigar | A.5.17, A.8.15 | Operador | No aplica hoy |
| R-29 | AE-07: Man-in-the-middle en comunicacion P2P | AI-03 | 1 | 4 | 4 | Bajo | Mitigar | A.8.20, A.8.24 | Operador | Implementado |
| R-30 | AT-05: Agotamiento de almacenamiento en nodo | AI-02 | 3 | 3 | 9 | Medio | Mitigar | A.8.6 (Gestion de capacidad) | Operador | Sin fecha comprometida |
| R-31 | AN-04: Corte electrico prolongado en un proveedor de hosting | AI-01 | 2 | 3 | 6 | Bajo | Aceptar (energia a cargo de los proveedores de hosting, sin SLA) | A.7.11 (Servicios de soporte), A.5.29 | Operador | Monitoreo |
| R-32 | AT-04: Bug en logica de consenso o firma | AD-02, AC-02 | 2 | 5 | 10 | Medio | Mitigar | A.8.28, A.8.25, A.8.29 (Pruebas de seguridad) | Operador | Continuo |
| R-33 | AN-02: Inundacion en datacenter | AI-01 | - | - | - | Retirado | No aplica: no hay datacenter ni instalaciones propias; riesgo fisico a cargo de los proveedores de hosting | A.7.5 | Operador | No aplica |
| R-34 | AT-07: Degradacion de rendimiento bajo carga | AI-01, AI-04 | 3 | 2 | 6 | Bajo | Aceptar | A.8.6 | Operador | Monitoreo |
| R-35 | AD-05: Violacion de Ley 19.628 por fuga de datos personales | AD-05 | 2 | 4 | 8 | Medio | Mitigar | A.5.34 (Privacidad y proteccion de PII), A.8.11 (Enmascaramiento de datos) | Operador | Sin fecha comprometida |

---

## 7. Plan de Tratamiento de Riesgos

En esta seccion, las acciones marcadas como "Objetivo futuro" no existen hoy y no tienen fecha comprometida. El riesgo residual se califica segun los controles que existen hoy.

### 7.1 Riesgos criticos y altos

#### R-06: Certificado emitido a identidad falsa (Riesgo: 15, Alto)

- **Tratamiento:** Mitigar
- **Controles:** A.5.17 (Verificacion de identidad), A.8.15 (Registro de eventos)
- **Situacion actual:** No opera una CA ni una RA. El modulo RA fue retirado del codigo; no hay verificacion de identidad ni integracion con Smart-ID o ClaveUnica.
- **Acciones (objetivo futuro, antes de emitir certificados):**
  1. Verificacion de identidad en dos etapas: documental (RUT/cedula) + biometrica o presencial.
  2. Registrar cada verificacion en el log de auditoria.
  3. Revision cruzada de una muestra de aprobaciones por una segunda persona.
  4. Integrar una fuente de datos gubernamental (ClaveUnica o Registro Civil) para validacion de RUT.
- **Riesgo residual estimado:** No aplica hoy
- **Estado:** No implementado (no opera una CA ni una RA)
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-14: Phishing contra operador PKI (Riesgo: 12, Medio; residual Alto)

- **Tratamiento:** Mitigar
- **Controles:** A.6.3, A.8.5
- **Situacion actual:** Un unico operador con acceso a todos los sistemas; sin programa de concientizacion ni segregacion de funciones.
- **Acciones (objetivo futuro):**
  1. Capacitacion periodica en seguridad para toda persona con acceso a sistemas.
  2. Simulacros de phishing con reporte de resultados.
  3. Politica de reporte inmediato de correos sospechosos.
- **Riesgo residual estimado:** Alto (15)
- **Estado:** Pendiente
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

### 7.2 Riesgos medios

#### R-02: Robo de clave privada CA intermedia (Riesgo: 10, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.24, A.8.2
- **Situacion actual:** No opera una CA ni existe clave CA intermedia. No hay HSM en produccion; existe codigo para un proveedor HSM, sin uso.
- **Acciones (objetivo futuro, antes de operar una CA):**
  1. Almacenar la clave CA intermedia en un HSM certificado FIPS 140-3 Nivel 2+.
  2. Control de acceso dual para operaciones de firma CA.
  3. Registrar cada uso de la clave CA en log de auditoria.
  4. Alertas automaticas ante uso de clave fuera de horario o volumen anormal.
- **Riesgo residual estimado:** No aplica hoy. Si se opera una CA sin HSM, Medio (10)
- **Estado:** No implementado (no opera una CA)
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-03: Intrusion a nodos BFT (Riesgo: 12, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.20, A.8.5
- **Situacion actual:** TLS 1.3 con autenticacion mutua entre validadores; el consenso exige 3 de 4 validadores; las claves de firma de los validadores son archivos con permisos restringidos.
- **Acciones (objetivo futuro):**
  1. Deteccion de intrusos basada en anomalias en logs de acceso.
  2. Escaneos de vulnerabilidad periodicos.
- **Riesgo residual estimado:** Medio (12)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-04: DDoS contra API Gateway (Riesgo: 12, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.26
- **Situacion actual:** Limite de tasa configurable por segundo, minuto y hora en la API.
- **Acciones (objetivo futuro):**
  1. Circuit breaker para endpoints de alta carga.
  2. Plan de escalamiento ante picos de trafico.
- **Riesgo residual estimado:** Medio (12)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-05: Emision no autorizada por administrador (Riesgo: 10, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.5.3, A.8.15
- **Situacion actual:** No se emiten certificados. Un unico operador ejerce todos los roles, sin segregacion de funciones.
- **Acciones (objetivo futuro, antes de emitir certificados):**
  1. Separar roles de administrador de sistema y operador PKI.
  2. Requerir aprobacion dual para emision de certificados (maker-checker).
  3. Alertas automaticas ante emision fuera de un flujo RA autorizado.
  4. Revision periodica de permisos y accesos.
- **Riesgo residual estimado:** No aplica hoy. Si se emiten con un unico operador sin segregacion, Medio (10)
- **Estado:** No implementado (no se emiten certificados)
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-07: Falla de sincronizacion NTP en TSA (Riesgo: 12, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.17
- **Situacion actual:** La TSA rechaza sellar si la sincronizacion NTP no esta confirmada o supera 5 s; la sincronizacion se comprueba solo al arrancar el nodo.
- **Acciones (objetivo futuro):**
  1. Comprobar la sincronizacion de forma continua y no solo al arrancar.
  2. Configurar multiples fuentes NTP independientes.
  3. Alerta inmediata al operador ante falla NTP.
- **Riesgo residual estimado:** Medio (12)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-09: Fork de cadena (Riesgo: 8, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.25, A.8.29
- **Situacion actual:** Consenso BFT con certificados de quorum; sello de estado y comparacion de huella al resincronizar. Sin auditoria externa.
- **Acciones (objetivo futuro):**
  1. Auditoria externa del protocolo de consenso.
- **Riesgo residual estimado:** Medio (8)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-10: Harvest-now-decrypt-later sobre FES (Riesgo: 12, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.24
- **Situacion actual:** ML-DSA-65 disponible para firmas nuevas; las firmas FES existentes siguen en Ed25519; guia de migracion pendiente.
- **Acciones (objetivo futuro):**
  1. Ofrecer migracion voluntaria de suscriptores FES (Ed25519) a FEA (ML-DSA-65).
  2. Para documentos de larga retencion, recomendar firma con FEA desde el inicio.
  3. Publicar guia de transicion para suscriptores.
  4. Monitorear avances en computacion cuantica y ajustar plazos de migracion.
  5. Evaluar un modo hibrido (firma clasica + PQC) conforme a ANSSI Avis PQC (2024).
  6. Revisar la seleccion de algoritmos contra BSI TR-02102-1.
- **Riesgo residual estimado:** Medio (12)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-12: Fallo en transicion criptografica (Riesgo: 8, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.32, A.8.24
- **Situacion actual:** Algoritmo declarado en cada estructura firmada; cuarentena de algoritmos en produccion; pruebas de regresion, incluida la suite Algorithm Death Day (22 tests).
- **Acciones (objetivo futuro):**
  1. Documentar el procedimiento de rollback criptografico en el plan BCDR.
- **Riesgo residual estimado:** Medio (8)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-13: Vulnerabilidad en implementacion ML-DSA-65 (Riesgo: 10, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.28, A.8.8
- **Situacion actual:** Vectores ACVP del NIST en las pruebas; los recibos de consenso llevan una firma ML-DSA y atestaciones SLH-DSA; la prueba `crypto_boundary` impide importar bibliotecas criptograficas fuera del modulo criptografico; sin auditoria externa ni validacion FIPS.
- **Acciones (objetivo futuro):**
  1. Monitorear de forma sistematica avisos de seguridad de las bibliotecas criptograficas y del NIST.
  2. Auditoria externa de la implementacion criptografica.
- **Riesgo residual estimado:** Medio (8)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Continuo

#### R-15: Compromiso de dependencia Rust (Riesgo: 8, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.25, A.5.21
- **Situacion actual:** Versiones fijadas en Cargo.lock; `cargo audit` en el gate completo, ejecutado manualmente.
- **Acciones (objetivo futuro):**
  1. Ejecucion programada de `cargo audit`.
  2. Revision manual de actualizaciones de dependencias criticas.
  3. Limitar el numero de dependencias al minimo necesario.
- **Riesgo residual estimado:** Medio (8)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Continuo

#### R-16: Corrupcion de RocksDB (Riesgo: 8, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.13
- **Situacion actual:** La cadena esta replicada en los 4 validadores: un nodo con su base danada se recupera resincronizandose desde los demas, y la red sigue decidiendo bloques con 3 de 4 mientras tanto. La recuperacion por resincronizacion se comprueba en cada despliegue comparando la huella de estado del nodo. El registro de auditoria de ese nodo no se replica ni se respalda, por lo que se perderia.
- **Acciones (objetivo futuro):**
  1. Respaldo del registro de auditoria de cada nodo.
- **Riesgo residual estimado:** Medio (8)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-17: Error de configuracion critica (Riesgo: 9, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.9
- **Situacion actual:** Despliegue por scripts con verificacion del binario por hash. En modo produccion el nodo exige certificado y clave TLS y advierte si el control de acceso esta en modo permisivo. Un unico operador, sin revision por pares.
- **Acciones (objetivo futuro):**
  1. Documentar todas las variables de entorno criticas con valores por defecto seguros.
  2. Revision por una segunda persona de los cambios de configuracion de produccion.
- **Riesgo residual estimado:** Medio (9)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-18: Despliegue de codigo con errores (Riesgo: 9, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.25, A.8.31
- **Situacion actual:** Gate local antes de publicar: formato, analisis estatico y pruebas automatizadas. Despliegue nodo por nodo con verificacion del binario por hash, comprobando cada nodo antes de pasar al siguiente, y con el binario anterior guardado para revertir. Sin revision por pares ni aprobacion independiente.
- **Acciones (objetivo futuro):**
  1. Rollback automatizado ante falla de health check post-despliegue.
- **Riesgo residual estimado:** Medio (9)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-19: Eliminacion accidental de registros de auditoria (Riesgo: 8, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.5.33
- **Situacion actual:** El registro de auditoria de cada nodo es local, sin replica ni respaldo. La purga automatica solo elimina entradas de mas de 1 ano.
- **Acciones (objetivo futuro):**
  1. Respaldo del registro de auditoria de cada nodo.
- **Riesgo residual estimado:** Medio (8)
- **Estado:** Pendiente
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-20: Expiracion de certificado TLS de nodo (Riesgo: 9, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.24
- **Situacion actual:** Renovacion manual de los certificados entre validadores; sin alerta de expiracion.
- **Acciones (objetivo futuro):**
  1. Monitorear fecha de expiracion de todos los certificados TLS con alerta a 30 y 7 dias.
  2. Automatizar renovacion de certificados donde sea posible.
  3. Inventario centralizado de certificados con fechas de vencimiento.
- **Riesgo residual estimado:** Medio (9)
- **Estado:** Pendiente
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-21: Terremoto en datacenter (Retirado)

- **Tratamiento:** No aplica
- **Situacion actual:** No aplica: no hay datacenter ni instalaciones propias; riesgo fisico a cargo de los proveedores de hosting. Goya Ledger no audita a los proveedores y no tiene SLA con ellos. No existe sitio de recuperacion ante desastres; la cadena esta replicada en los 4 validadores.
- **Riesgo residual estimado:** No aplica
- **Estado:** Retirado
- **Responsable:** Operador
- **Plazo:** No aplica

#### R-23: Explotacion de CVE en dependencia (Riesgo: 9, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.8
- **Situacion actual:** `cargo audit` en el gate completo, ejecutado manualmente; sin escaneo programado.
- **Acciones (objetivo futuro):**
  1. Ejecucion programada de `cargo audit`.
- **Riesgo residual estimado:** Medio (9)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Continuo

#### R-25: Ataque Sybil a DPoS (Riesgo: 8, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.5, A.5.17
- **Situacion actual:** Conjunto fijo de 4 validadores definido por configuracion del operador; no hay admision abierta de validadores.
- **Acciones (objetivo futuro, solo si se abre la admision de validadores):**
  1. Requerir verificacion de identidad para participar en delegacion DPoS.
  2. Establecer stake minimo para elegibilidad como delegado.
  3. Monitorear concentracion de votos y patrones anomalos.
- **Riesgo residual estimado:** Bajo (4)
- **Estado:** Implementado (conjunto fijo de validadores)
- **Responsable:** Operador
- **Plazo:** No aplica

#### R-26: Exfiltracion de datos por personal (Riesgo: 8, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.5.10, A.6.2
- **Situacion actual:** Un unico operador; sin acuerdos de confidencialidad ni controles de salida de datos.
- **Acciones (objetivo futuro):**
  1. Clausulas de confidencialidad en contratos.
  2. Control de acceso basado en roles (RBAC) con minimo privilegio.
  3. Monitoreo de acceso a datos sensibles con alertas ante volumen inusual.
  4. Procedimiento de revocacion de acceso inmediato al cese.
- **Riesgo residual estimado:** Medio (8)
- **Estado:** Pendiente
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-28: Error en verificacion de identidad RA (Riesgo: 12, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.5.17, A.8.15
- **Situacion actual:** No opera una RA; el modulo RA fue retirado del codigo. No existe procedimiento RA en operacion.
- **Acciones (objetivo futuro, antes de operar una RA):**
  1. Procedimiento RA documentado con checklist de verificacion.
  2. Capacitacion obligatoria para quienes verifiquen identidad.
  3. Auditoria periodica de una muestra aleatoria de verificaciones aprobadas.
  4. Doble verificacion para certificados FEA de alto valor.
- **Riesgo residual estimado:** No aplica hoy
- **Estado:** No implementado (no opera una RA)
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-30: Agotamiento de almacenamiento en nodo (Riesgo: 9, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.6
- **Situacion actual:** El monitoreo vigente cubre vivacidad, no capacidad.
- **Acciones (objetivo futuro):**
  1. Monitoreo de uso de disco con alerta al 80% de capacidad.
  2. Procedimiento de compactacion de RocksDB programado.
  3. Plan de escalamiento de almacenamiento documentado.
- **Riesgo residual estimado:** Medio (9)
- **Estado:** Pendiente
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

#### R-32: Bug en logica de consenso o firma (Riesgo: 10, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.8.28, A.8.25, A.8.29
- **Situacion actual:** Pruebas automatizadas, incluidas la suite BFT E2E (bft_e2e) y la prueba de frontera criptografica (crypto_boundary); fuzzing; pruebas formales parciales en Lean; una campana adversarial en red de pruebas. Sin revision de codigo por pares ni auditoria externa.
- **Acciones (objetivo futuro):**
  1. Revision de codigo por una segunda persona para cambios en los modulos de consenso y firma.
  2. Auditoria externa del consenso y de la firma.
- **Riesgo residual estimado:** Medio (10)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Continuo

#### R-35: Violacion de Ley 19.628 por fuga de datos personales (Riesgo: 8, Medio)

- **Tratamiento:** Mitigar
- **Controles:** A.5.34, A.8.11
- **Situacion actual:** Desde 2026-12 los registros nuevos se anclan como compromisos con sal guardada fuera de la cadena; destruir la sal desvincula el registro. Algunos registros historicos se anclaron sin sal. Sin DPO.
- **Acciones (objetivo futuro):**
  1. Minimizar datos personales almacenados (solo los requeridos por DS 181).
  2. Cifrado de datos personales en reposo.
  3. Politica de retencion con eliminacion segura al vencer periodo legal.
  4. Procedimiento de respuesta a solicitudes de acceso y eliminacion (ARCO).
  5. Designar un DPO.
- **Riesgo residual estimado:** Medio (8)
- **Estado:** Parcial
- **Responsable:** Operador
- **Plazo:** Sin fecha comprometida

### 7.3 Riesgos bajos y retirados

Los siguientes riesgos se mantienen con monitoreo del operador. Ningun organo los ha aceptado formalmente (ver seccion 8).

| ID | Riesgo | Nivel residual | Justificacion |
|----|--------|----------------|---------------|
| R-01 | 5 | No aplica hoy | No opera una CA; no se ha generado clave de CA raiz |
| R-08 | 5 | Bajo (5) | Consenso BFT HotStuff con 4 validadores y quorum de 3 tolera 1 validador bizantino; validado con pruebas automatizadas |
| R-11 | 5 | Bajo (5) | ML-DSA-65 disponible para firmas nuevas |
| R-24 | 6 | Bajo (6) | Conjunto fijo de 4 validadores; TLS 1.3 con autenticacion mutua entre validadores |
| R-27 | 5 | Bajo (5) | Sin control especifico: un unico operador, sin segregacion de funciones; el residual es igual al inherente |
| R-29 | 4 | Bajo (4) | TLS 1.3 con autenticacion mutua e intercambio de claves hibrido X25519MLKEM768 entre validadores |
| R-31 | 6 | Bajo (6) | Energia a cargo de los proveedores de hosting, sin SLA; sin control propio |
| R-33 | - | Retirado | No aplica: no hay datacenter ni instalaciones propias; riesgo fisico a cargo de los proveedores de hosting |
| R-34 | 6 | Bajo (6) | Limite de tasa configurable en la API; gestion formal de capacidad pendiente |

---

## 8. Declaracion de Aceptacion de Riesgos Residuales

Ningun organo de Goya Ledger ha aceptado formalmente los riesgos residuales de este documento. Goya Ledger no tiene Gerencia General, Directorio ni comite: la direccion son sus tres fundadores (un neurocientifico, un abogado y un ingeniero) y un unico operador ejerce todos los roles operativos. El operador registra los riesgos residuales a continuacion. Objetivo futuro: que los fundadores revisen y acepten formalmente estos riesgos.

### Riesgos residuales registrados

| ID | Descripcion del riesgo residual | Nivel residual | Situacion |
|----|--------------------------------|----------------|-----------|
| R-01 | Riesgo residual de compromiso de clave raiz CA | No aplica hoy | No opera una CA; no se ha generado clave de CA raiz. |
| R-08 | Riesgo residual de manipulacion de consenso BFT | 5 (Bajo) | El protocolo HotStuff con 4 validadores y quorum de 3 tolera 1 validador bizantino. El conjunto de validadores es fijo y lo configura el operador. |
| R-11 | Riesgo residual de ruptura cuantica de Ed25519 | 5 (Bajo) | ML-DSA-65 esta disponible para firmas nuevas. Las firmas FES existentes siguen en Ed25519. La migracion es voluntaria para suscriptores. |
| R-24 | Riesgo residual de envenenamiento gossip | 6 (Bajo) | Conjunto fijo de 4 validadores; TLS 1.3 con autenticacion mutua entre validadores. |
| R-27 | Riesgo residual de sabotaje interno | 5 (Bajo) | Sin control especifico: un unico operador, sin segregacion de funciones, sin auditoria interna ni verificacion de antecedentes. |
| R-29 | Riesgo residual de MITM en red P2P | 4 (Bajo) | TLS 1.3 con autenticacion mutua e intercambio de claves hibrido X25519MLKEM768 entre validadores. |
| R-34 | Riesgo residual de degradacion de rendimiento | 6 (Bajo) | Limite de tasa configurable en la API. Gestion formal de capacidad pendiente. |

**Firma de aceptacion por Goya Ledger SpA:** Pendiente

---

## 9. Comunicacion de Riesgos

### 9.1 Partes interesadas

Salvo indicacion contraria, la comunicacion descrita es objetivo futuro.

| Parte interesada | Informacion que recibe | Frecuencia | Canal |
|-------------------|----------------------|------------|-------|
| Fundadores (direccion) | Resumen de riesgos altos, estado de tratamiento | Objetivo futuro: trimestral | Informe escrito |
| Entidad Acreditadora (Subsecretaria de Economia) | Documento PS01 completo, actualizaciones ante cambios materiales | Objetivo futuro: ante una postulacion a acreditacion | Correo a oficinadepartesgd@economia.cl |
| Operador | Registro de riesgos completo | Continuo | Este documento |
| Suscriptores de certificados (objetivo futuro; hoy no se emiten certificados) | Incidentes que afecten la validez de sus certificados | Ante incidentes P1/P2 | Correo + portal web |
| Auditor externo independiente (objetivo futuro; no hay auditor contratado) | Acceso completo al proceso de gestion de riesgos | Anual (auditoria) | Reunion + documentacion |
| Proveedores de hosting (VPS arrendado y AWS Lightsail) | Ninguna: se aplican sus terminos de servicio; no hay SLA con ellos ni hacia los usuarios | Ante cambios contractuales | Terminos de servicio del proveedor |

### 9.2 Informes periodicos

Ninguno de estos informes se produce hoy; son objetivo futuro.

| Informe | Contenido | Destinatario | Frecuencia |
|---------|-----------|-------------|-----------|
| Tablero de riesgos | Estado de cada riesgo, avance de tratamiento, KPIs | Operador | Continuo |
| Informe trimestral de riesgos | Riesgos nuevos, cambios de nivel, tratamientos completados | Fundadores | Trimestral |
| Informe anual de revision | Evaluacion completa, efectividad de controles, recomendaciones | Fundadores + Entidad Acreditadora | Anual |
| Alerta de riesgo emergente | Nuevo riesgo critico o alto identificado fuera de ciclo | Fundadores | Inmediato |

---

## 10. Monitoreo y Revision

### 10.1 Revision periodica

Las frecuencias son objetivo futuro. No existe auditoria interna ni externa.

| Actividad | Frecuencia | Responsable |
|-----------|-----------|-------------|
| Revision completa del registro de riesgos | Anual (minimo) | Operador (auditor externo: objetivo futuro) |
| Revision de efectividad de controles | Semestral | Operador |
| Actualizacion de catalogo de amenazas | Semestral | Operador |
| Revision de vulnerabilidades tecnicas | Trimestral | Operador |
| Escaneo de vulnerabilidades en infraestructura | Trimestral | Operador |
| Verificacion de cumplimiento de plazos de tratamiento | Mensual | Operador |

### 10.2 Revisiones por evento (triggers)

Se inicia una revision extraordinaria del registro de riesgos ante cualquiera de los siguientes eventos:

1. **Incidente de seguridad** clasificado P1 o P2 segun GOYA-IRP-001.
2. **Cambio significativo en la infraestructura:** cambio de proveedor de hosting, cambio en el conjunto de validadores, adicion de nuevos servicios.
3. **Cambio en el entorno regulatorio:** modificacion de la Ley 19.799, nuevo decreto, cambio en guia EA-103.
4. **Nueva amenaza identificada:** publicacion de CVE critico en dependencia, avance material en computacion cuantica, nuevo vector de ataque a PKI.
5. **Cambio organizacional:** incorporacion o salida de personal clave, cambio de estructura.
6. **Resultado de auditoria externa** que identifique brechas no cubiertas.
7. **Cambio criptografico:** nueva version de FIPS 204, depreciacion de algoritmo, actualizacion de una biblioteca criptografica.
8. **Expansion de servicios:** inicio de operacion de una CA o RA, nuevos tipos de certificados, nuevas jurisdicciones, nuevo servicio de confianza.

### 10.3 KPIs de gestion de riesgos

Los KPI no se miden hoy; son objetivo futuro.

| KPI | Objetivo | Medicion |
|-----|----------|----------|
| Porcentaje de riesgos altos/criticos con tratamiento activo | 100% | Mensual |
| Tiempo promedio de implementacion de tratamiento (riesgos altos) | < 90 dias | Trimestral |
| Porcentaje de tratamientos completados dentro de plazo | > 85% | Trimestral |
| Numero de riesgos nuevos identificados por revision | Registro | Cada revision |
| Porcentaje de reduccion de riesgo residual anual | > 10% | Anual |
| Incidentes causados por riesgos no identificados | 0 | Anual |
| Cobertura del catalogo de amenazas vs benchmarks NIST | > 90% | Anual |

### 10.4 Proceso de actualizacion

1. El operador recopila insumos (incidentes, cambios, nuevas amenazas).
2. Se actualiza el catalogo de amenazas y la evaluacion de vulnerabilidades.
3. Se recalculan probabilidad e impacto de riesgos existentes.
4. Se agregan riesgos nuevos al registro.
5. Se revisan y ajustan planes de tratamiento.
6. Se actualiza el registro de riesgos residuales (seccion 8).
7. Objetivo futuro: los fundadores aprueban la version actualizada. Hoy la aprobacion esta pendiente.
8. Se comunica a las partes interesadas segun la tabla de comunicacion (seccion 9.1).

---

## 11. Requisito de Auditoria Externa Independiente

### 11.1 Requisito normativo

La Guia de Acreditacion EA-103 v2.1 establece que el proceso de gestion de riesgos debe ser "realizado o auditado por un ente externo independiente y calificado." Goya Ledger opta por la modalidad de auditoria del proceso por un ente externo, manteniendo la ejecucion interna del proceso. No se ha contratado auditor externo ni se ha realizado ninguna auditoria.

### 11.2 Perfil del auditor externo

| Requisito | Detalle |
|-----------|---------|
| Independencia | Sin relacion comercial, financiera o personal con Goya Ledger SpA |
| Calificacion | Certificacion ISO 27001 Lead Auditor o CISA, con experiencia en PKI/TSP |
| Experiencia | Minimo 3 anos en auditoria de seguridad de la informacion en el sector financiero o de servicios de confianza |
| Alcance | Revision completa del proceso PS01: metodologia, registro de riesgos, tratamientos, aceptacion, monitoreo |

### 11.3 Plan de auditoria

| Actividad | Plazo | Estado |
|-----------|-------|--------|
| Seleccion y contratacion de auditor externo | Sin fecha comprometida | Pendiente |
| Primera auditoria completa del proceso PS01 | Sin fecha comprometida | Pendiente |
| Remediacion de hallazgos de auditoria | Sin fecha comprometida | Pendiente |
| Presentacion de informe de auditoria a Entidad Acreditadora | Sin fecha comprometida | Pendiente |
| Auditorias de seguimiento anuales | Objetivo futuro | Pendiente |

### 11.4 Entregables de la auditoria

1. Informe de auditoria firmado por el auditor con opinion sobre la adecuacion del proceso.
2. Lista de hallazgos clasificados por severidad.
3. Recomendaciones de mejora.
4. Declaracion de independencia del auditor.
5. Carta de representacion de la direccion (fundadores).

---

## 12. Referencias

| Referencia | Descripcion |
|-----------|-------------|
| GOYA-IRP-001 | Plan de Respuesta a Incidentes |
| GOYA-BCDR-001 | Plan de Continuidad de Negocio y Recuperacion ante Desastres |
| GOYA-PHYS-001 | Requisitos de Seguridad Fisica |
| ISO/IEC 27001:2022 | Sistemas de gestion de seguridad de la informacion |
| ISO/IEC 27002:2022 | Controles de seguridad de la informacion |
| ISO/IEC 27005:2022 | Gestion de riesgos de seguridad de la informacion |
| NIST SP 800-30 Rev.1 | Guia para la evaluacion de riesgos |
| NIST FIPS 204 | ML-DSA (Module-Lattice-Based Digital Signature Standard) |
| Ley 19.799 | Documentos electronicos, firma electronica y servicios de certificacion |
| DS 181/2002 | Reglamento de la Ley 19.799 |
| Decreto 24/2019 | Norma tecnica para firma electronica avanzada |
| Ley 19.628 | Proteccion de la vida privada |
| Ley 21.459 | Delitos informaticos |
| EA-103 v2.1 | Guia de acreditacion de PSC |
| ETSI TS 102 042 | Requisitos de politica para CA |
| ETSI EN 319 401 | Requisitos generales para prestadores de servicios de confianza |
| BSI TR-02102-1 (2024) | Kryptographische Verfahren: Empfehlungen und Schlussellangen (recomendaciones de algoritmos criptograficos) |
| ANSSI Avis PQC (2024) | Avis relatif a la migration vers la cryptographie post-quantique (modo hibrido) |
