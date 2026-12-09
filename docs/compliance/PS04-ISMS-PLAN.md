# PS04 -- Plan del Sistema de Gestion de Seguridad de la Informacion (SGSI)

**ID Documento:** GOYA-PS04-001
**Version:** 1.0
**Fecha:** 2026-09-01
**Estado:** Borrador
**Autor:** Operador
**Aprobado por:** Pendiente
**Clasificacion:** Publico

| Version | Fecha | Autor | Cambios |
|---------|-------|-------|---------|
| 1.0 | 2026-09-01 | Operador | Documento inicial |

---

## 1. Control del Documento

### 1.1 Responsabilidad del documento

| Funcion | Nombre | Cargo |
|---------|--------|-------|
| Elaboracion y revision | Operador | Operador unico |
| Aprobacion | Pendiente | Pendiente |

### 1.2 Distribucion

Este documento se publica en el repositorio del proyecto.

### 1.3 Relacion con EA-103 v2.1

Este documento sigue la estructura del sub-proceso PS04 de la Guia de Acreditacion EA-103 v2.1 de la Entidad Acreditadora (Subsecretaria de Economia), seccion 4.11, como referencia para una futura acreditacion. Su dependencia directa es PS02 (Politica de Seguridad de la Informacion, GOYA-PS02-001).

| Criterio EA-103 4.11 | Referencia en este documento |
|----------------------|------------------------------|
| 1. Recursos y capacidad para implementar mecanismos de seguridad justificados | Seccion 6.1 |
| 2. Procedimientos alcanzan nivel de riesgo residual de PS01 | Secciones 5.1, 7 |
| 3. Procedimientos alcanzan objetivos de seguridad de PS02 | Seccion 5.2 |
| 4. Plan mantenible en el tiempo | Seccion 14 |
| 5. Objetivos de seguridad del CPS/CP alcanzados | Secciones 5.2, 8 |
| 6. Secciones ISO 27002 abordadas: organizacional (5), personas (6), fisico (7), tecnologico (8) | Seccion 8 |
| 7. Plan del ciclo de vida de gestion de claves | Seccion 9 |
| 8. Proteccion del repositorio publico de certificados | Seccion 10 |
| 9. Proteccion de informacion privada de registro | Seccion 11 |

### 1.4 Documentos relacionados

| ID | Documento | Relacion |
|----|-----------|----------|
| GOYA-PS01-001 | Plan de Gestion de Riesgos y Amenazas | Riesgos y tratamiento que este SGSI implementa |
| GOYA-PS02-001 | Politica de Seguridad de la Informacion | Politica y objetivos que este SGSI operacionaliza |
| GOYA-PS03-001 | Plan de Continuidad del Negocio y Recuperacion de Desastres | Continuidad y procedimientos de emergencia referenciados |
| CPS v1.0.0 | Certification Practice Statement (OID 1.3.6.1.4.1.99999.2.2) | Practicas de certificacion alineadas con el SGSI |
| GOYA-IRP-001 | Plan de Respuesta a Incidentes (PS07) | Procedimientos de respuesta a incidentes de seguridad |

---

## 2. Objetivo y Alcance

### 2.1 Objetivo

Definir el plan para implementar, operar, monitorear, revisar, mantener y mejorar el Sistema de Gestion de Seguridad de la Informacion (SGSI) de Goya Ledger con miras a una futura acreditacion como Prestador de Servicios de Certificacion (PSC) bajo la Ley 19.799; Goya Ledger no esta acreditada. Este plan sigue la estructura de ISO/IEC 27001:2022 e incorpora los controles de ISO/IEC 27002:2022 y las directrices de implementacion de ISO/IEC 27003:2017. Goya Ledger no tiene certificacion ISO/IEC 27001.

### 2.2 Alcance del SGSI

El SGSI abarca la totalidad de los servicios de confianza, sistemas de soporte, personal e infraestructura involucrados en la operacion del PSC:

| Servicio | Descripcion | Norma tecnica |
|----------|-------------|---------------|
| Autoridad Certificadora (CA) | Emision, gestion y revocacion de certificados X.509 para FEA con ML-DSA-65 (FIPS 204) | Ley 19.799, DS 181, D.S. 24/2019 |
| Autoridad de Sellado de Tiempo (TSA) | Sellos de tiempo RFC 3161; la TSA rechaza sellar si la sincronizacion NTP comprobada al arrancar no esta confirmada o supera 5 s | RFC 3161, ETSI EN 319 422 |
| Respondedor OCSP | Consultas de estado de certificados en tiempo real | RFC 6960, ETSI EN 319 411-2 |
| Autoridad de Registro (RA) | Verificacion de identidad presencial y remota | DS 181 Art. 13, ETSI EN 319 411-1 |
| Infraestructura blockchain BFT | Nodos Rust/Actix-Web 4, consenso HotStuff + DPoS, almacenamiento RocksDB | N/A (infraestructura interna) |
| Aplicacion desktop Tauri | Light client macOS para operaciones de firma | N/A (interfaz de usuario) |

### 2.3 Ciclo PDCA

Objetivo futuro: operar el SGSI bajo el ciclo de mejora continua Plan-Do-Check-Act conforme a ISO/IEC 27001:2022:

| Fase | Clausula ISO 27001 | Actividades principales | Frecuencia |
|------|--------------------|-----------------------------|------------|
| Plan | 4, 5, 6 | Contexto, liderazgo, planificacion, evaluacion de riesgos, definicion de controles | Inicial, luego anual |
| Do | 7, 8 | Implementacion de controles, operacion del SGSI, gestion de recursos | Continua |
| Check | 9 | Monitoreo, medicion, auditoria interna, revision por la direccion | Semestral (auditoria), anual (revision) |
| Act | 10 | Tratamiento de no conformidades, acciones correctivas, mejora continua | Continua |

### 2.4 Relacion con PS01, PS02 y PS03

- **PS01 (Gestion de Riesgos):** El registro de riesgos R-01 a R-35 de PS01 es la entrada principal para la planificacion del SGSI. Los controles seleccionados en la Declaracion de Aplicabilidad (seccion 8) tratan directamente los riesgos catalogados. El nivel de riesgo residual definido en PS01 seccion 7 es la meta que los controles del SGSI deben alcanzar.
- **PS02 (Politica de Seguridad):** Los objetivos de seguridad OS-01 a OS-10 de PS02 seccion 5.1 son los objetivos estrategicos del SGSI. Cada control implementado se vincula a uno o mas objetivos de PS02.
- **PS03 (Continuidad del Negocio):** Los procedimientos de continuidad y recuperacion de PS03 se integran como controles operativos del SGSI, particularmente para los controles A.5.29 y A.5.30. El procedimiento de compromiso de clave (PS03 seccion 6.3) es un control critico del SGSI.

---

## 3. Contexto de la Organizacion (ISO 27001 clausula 4)

### 3.1 Comprension de la organizacion y su contexto

#### 3.1.1 Contexto externo

| Factor | Descripcion | Impacto en el SGSI |
|--------|-------------|---------------------|
| Regulatorio chileno | Ley 19.799, DS 181, D.S. 24/2019, Ley 19.628, Ley 21.459 | Define requisitos minimos de seguridad para acreditacion y operacion del PSC |
| Entidad Acreditadora | Subsecretaria de Economia, guia EA-103 v2.1 | Evalua el SGSI como parte del proceso de acreditacion (PS04) |
| Amenazas cuanticas | NIST PQC estandares finalizados (FIPS 203, 204, 205), transicion cripto global | Justifica ML-DSA-65 como algoritmo de firma y la preparacion PQC |
| Marco EU | eIDAS 2.0, ETSI EN 319 401/411 | Alinea requisitos para futura operacion como TSP europeo (entidad Estonia) |
| Panorama de amenazas | Ataques a PKI (DigiNotar, Comodo), amenazas a cadena de suministro | Define el perfil de amenazas del catalogo PS01 seccion 4 |
| Mercado de firma electronica en Chile | Competidores establecidos (E-Sign, TOC), adopcion creciente de FEA | Exige niveles de seguridad competitivos para diferenciacion |

#### 3.1.2 Contexto interno

| Factor | Descripcion | Impacto en el SGSI |
|--------|-------------|---------------------|
| Arquitectura tecnica | Blockchain BFT (Rust/Actix-Web 4), criptografia post-cuantica | Controles tecnologicos especificos para blockchain y PQC |
| Tamano de la organizacion | Startup en fase inicial: tres fundadores y un unico operador | Sin segregacion de funciones, necesidad de automatizacion de controles |
| Infraestructura cloud | 4 nodos validadores: 1 VPS arrendado y 3 instancias de AWS Lightsail; sin datacenter propio | Seguridad fisica a cargo de los proveedores de hosting, sin verificacion propia |
| Madurez de seguridad | Controles tecnologicos (TLS, ACL, PQC), controles organizacionales en desarrollo | Brecha entre madurez tecnica y madurez de procesos |
| Modelo de desarrollo | Codigo abierto con componentes propietarios de PKI | Gestion de vulnerabilidades incluye dependencias publicas |

### 3.2 Partes interesadas y sus requisitos

| Parte interesada | Requisitos de seguridad | Documento de referencia |
|------------------|-------------------------|-------------------------|
| Entidad Acreditadora (Subsecretaria de Economia) | Cumplimiento EA-103 v2.1, ISO 27001, auditorias periodicas | EA-103 v2.1, DS 181 |
| Suscriptores (titulares de certificados FEA) | Proteccion de claves, disponibilidad de servicios OCSP/CRL, privacidad de datos personales | Ley 19.799, Ley 19.628, Acuerdo de Suscriptor |
| Terceros que confian (relying parties) | Integridad de certificados, disponibilidad de OCSP, precision de TSA | CPS, CP |
| Proveedores de hosting (VPS y AWS Lightsail) | Disponibilidad y aislamiento de cargas de trabajo | Terminos de servicio del proveedor |
| Operador | Condiciones de trabajo seguras, formacion en seguridad | PE01 |
| Regulador de datos personales (Servicio Nacional del Consumidor hasta implementacion de nueva autoridad) | Cumplimiento Ley 19.628 | Ley 19.628 |
| RIA Estonia (futuro) | Cumplimiento ETSI EN 319 401 para notificacion como TSP europeo | ETSI EN 319 401, eIDAS 2.0 |

### 3.3 Limites del SGSI

El SGSI abarca:

- Todos los sistemas informaticos que soportan los servicios CA, TSA, OCSP y RA.
- La infraestructura de red, almacenamiento y procesamiento de los 4 nodos validadores (VPS arrendado y AWS Lightsail).
- El codigo fuente del sistema (repositorio goya-ledger).
- Los datos de suscriptores y registros de auditoria.
- El personal con acceso a sistemas o datos del PSC.
- Los procesos de emision, gestion y revocacion de certificados.
- Los procesos de sellado de tiempo y consulta de estado.
- Los procesos de verificacion de identidad (RA).

El SGSI no abarca:

- Los sistemas de los suscriptores fuera del entorno del PSC.
- La infraestructura fisica de los proveedores de hosting.
- Los sistemas de terceros proveedores de identidad.

---

## 4. Liderazgo y Compromiso (ISO 27001 clausula 5)

### 4.1 Compromiso de la direccion

La direccion de Goya Ledger son sus tres fundadores. No se ha designado un Oficial de Seguridad de la Informacion. Objetivo futuro: que la direccion apruebe la Politica de Seguridad (PS02) y el presente plan, asigne recursos para el SGSI, designe formalmente un responsable del SGSI y participe en revisiones por la direccion.

### 4.2 Politica de seguridad de la informacion

La politica de seguridad del SGSI es la documentada en PS02 (GOYA-PS02-001). La politica:

- Es apropiada al proposito del PSC como prestador de servicios de confianza.
- Incluye los objetivos de seguridad OS-01 a OS-10 (PS02 seccion 5.1).
- Incluye el compromiso de cumplir los requisitos legales y regulatorios aplicables.
- Incluye el compromiso de mejora continua del SGSI.
- Esta disponible como informacion documentada de Uso Interno.

### 4.3 Roles, responsabilidades y autoridades

Los roles y responsabilidades del SGSI se definen en PS02 seccion 7 como objetivo futuro. Hoy todos los roles los ejerce un unico operador; no existe segregacion de funciones ni auditoria interna.

---

## 5. Planificacion (ISO 27001 clausula 6)

### 5.1 Plan de tratamiento de riesgos

El plan de tratamiento de riesgos del SGSI se deriva directamente de PS01 (GOYA-PS01-001) seccion 7. Los controles seleccionados para tratar cada riesgo se documentan en la Declaracion de Aplicabilidad (seccion 8).

La siguiente tabla resume la relacion entre los riesgos de nivel Medio o superior de PS01 y los controles del SGSI. El riesgo residual se califica con la escala de PS01 seccion 2.4 segun los controles que existen hoy, no segun los controles planificados. Un riesgo sin control efectivo conserva su nivel inherente.

| Riesgo PS01 | Nivel inherente | Controles ISO 27002:2022 seleccionados | Control que existe hoy | Riesgo residual hoy |
|-------------|-----------------|----------------------------------------|------------------------|---------------------|
| R-02: Robo de clave CA intermedia | Medio (10) | 8.24, 8.2, 5.3 | No opera una CA ni existe clave CA intermedia | No aplica hoy. Si se opera una CA sin HSM, Medio (10) |
| R-03: Intrusion a nodos BFT | Medio (12) | 8.20, 8.5, 8.8 | TLS con autenticacion mutua entre validadores; el consenso exige 3 de 4 validadores; archivos de claves con permisos restringidos | Medio (12) |
| R-04: DDoS contra API Gateway | Medio (12) | 8.26, 8.6 | Limite de tasa por cliente en la API | Medio (12) |
| R-05: Emision no autorizada por administrador | Medio (10) | 5.3, 8.15, 8.2 | No se emiten certificados | No aplica hoy. Si se emiten con un unico operador sin segregacion, Medio (10) |
| R-06: Certificado a identidad falsa | Alto (15) | 5.17, 8.15, 6.1 | No opera una CA ni una RA | No aplica hoy |
| R-07: Falla NTP en TSA | Medio (12) | 8.17 | La TSA rechaza sellar si la sincronizacion NTP no esta confirmada o supera 5 s; la sincronizacion se comprueba solo al arrancar el nodo | Medio (12) |
| R-09: Fork de cadena | Medio (8) | 8.25, 8.29 | Consenso BFT con certificados de quorum; sello de estado y comparacion de huella al resincronizar; sin auditoria externa | Medio (8) |
| R-10: HNDL sobre FES | Medio (12) | 8.24 | ML-DSA-65 disponible para firmas nuevas; las firmas FES existentes siguen en Ed25519; guia de migracion pendiente | Medio (12) |
| R-12: Fallo en transicion cripto | Medio (8) | 8.32, 8.24 | Algoritmo declarado en cada estructura firmada; cuarentena de algoritmos en produccion; pruebas de regresion | Medio (8) |
| R-13: Vulnerabilidad en ML-DSA-65 | Medio (10) | 8.28, 8.8 | Vectores ACVP del NIST en las pruebas; los recibos de consenso llevan una firma ML-DSA y otra SLH-DSA; sin auditoria externa ni validacion FIPS | Medio (8) |
| R-14: Phishing contra operador | Medio (12) | 6.3, 8.5 | Un unico operador con acceso a todos los sistemas; sin programa de concientizacion ni segregacion de funciones | Alto (15) |
| R-15: Compromiso de dependencia | Medio (8) | 8.25, 5.21 | Versiones fijadas en Cargo.lock; `cargo audit` en el gate completo, ejecutado manualmente | Medio (8) |
| R-16: Corrupcion de RocksDB | Medio (8) | 8.13 | La cadena esta replicada en los 4 validadores: un nodo con su base danada se recupera resincronizandose desde los demas mientras la red sigue con 3 de 4; la recuperacion se comprueba en cada despliegue. El registro de auditoria de ese nodo no se replica ni se respalda y se perderia | Bajo (6) |
| R-17: Error de configuracion | Medio (9) | 8.9 | Despliegue por scripts con verificacion del binario por hash; un unico operador sin revision por pares | Medio (9) |
| R-18: Despliegue de codigo con errores | Medio (9) | 8.25, 8.31 | Gate local antes de publicar (formato, analisis estatico y pruebas); despliegue nodo por nodo con verificacion del binario por hash y binario anterior guardado para revertir; sin revision por pares | Medio (9) |
| R-19: Eliminacion accidental de registros de auditoria | Medio (8) | 5.33 | El registro de cada nodo es local, sin replica ni respaldo; la purga automatica solo elimina entradas de mas de 1 ano | Medio (8) |
| R-20: Expiracion de certificado TLS de nodo | Medio (9) | 8.24 | Renovacion manual de los certificados entre validadores; sin alerta de expiracion | Medio (9) |
| R-23: Explotacion de CVE | Medio (9) | 8.8 | `cargo audit` en el gate completo, ejecutado manualmente; sin escaneo programado | Medio (9) |
| R-25: Ataque Sybil | Medio (8) | 8.5, 5.17 | Conjunto fijo de 4 validadores definido por configuracion; no hay admision abierta de validadores | Bajo (4) |
| R-26: Exfiltracion por personal | Medio (8) | 5.10, 6.2, 6.6 | Un unico operador; sin acuerdos de confidencialidad ni controles de salida de datos | Medio (8) |
| R-28: Error en verificacion RA | Medio (12) | 5.17, 8.15 | No opera una RA | No aplica hoy |
| R-30: Agotamiento de almacenamiento | Medio (9) | 8.6 | El monitoreo vigente cubre vivacidad, no capacidad | Medio (9) |
| R-32: Bug en consenso o firma | Medio (10) | 8.28, 8.25, 8.29 | Pruebas automatizadas, fuzzing, pruebas formales parciales y una red de pruebas adversarial; sin auditoria externa | Medio (10) |
| R-35: Violacion Ley 19.628 | Medio (8) | 5.34, 8.11 | Los registros nuevos se anclan como compromisos con sal; quedan registros historicos sin sal; sin DPO | Medio (8) |

Con los controles de hoy, ningun riesgo Medio baja a Bajo salvo R-16 y R-25, y R-14 sube a Alto. Los riesgos de nivel Bajo de PS01 (R-01, R-08, R-11, R-24, R-27, R-29, R-31, R-34) y los retirados por no haber instalaciones propias (R-21, R-22, R-33) se registran en PS01 y no requieren tratamiento en este plan. Los controles planificados de la Declaracion de Aplicabilidad (seccion 8) son los que permitirian bajar estos niveles; ninguno se considera en la calificacion hasta que exista.

### 5.2 Objetivos de seguridad del SGSI

Los objetivos de seguridad del SGSI son los definidos en PS02 seccion 5.1. La siguiente tabla vincula cada objetivo con los controles del SGSI que contribuyen a su logro:

| Objetivo PS02 | Descripcion | Controles principales | KPI | Meta |
|---------------|-------------|----------------------|-----|------|
| OS-01 | Proteger confidencialidad e integridad de claves privadas del PSC | 8.24, 8.2, 5.3, 7.10 | Incidentes de compromiso de clave | 0/ano |
| OS-02 | Disponibilidad de servicios CA, TSA, OCSP | 8.14, 8.6, 5.29, 5.30 | Disponibilidad mensual | Sin meta definida (no existe SLA) |
| OS-03 | Precision temporal del servicio TSA | 8.17 | Desviacion maxima respecto a UTC | <= 1 segundo |
| OS-04 | Verificacion de identidad de solicitantes FEA | 5.17, 6.1, 8.15 | Tasa de error en verificacion | < 0.5% |
| OS-05 | Integridad de registros de auditoria | 5.33, 8.15, 8.13 | Sin KPI definido | -- |
| OS-06 | Proteccion de datos personales (Ley 19.628) | 5.34, 8.11, 8.10, 8.24 | Incidentes de fuga de datos | 0/ano |
| OS-07 | Resiliencia criptografica frente a amenazas cuanticas | 8.24, 8.28, 8.8 | Certificados FEA emitidos con ML-DSA-65 | 100% |
| OS-08 | Prevencion de emision no autorizada | 5.3, 8.15, 8.2 | Emisiones fuera de flujo RA | 0/ano |
| OS-09 | Integridad de cadena de suministro de software | 5.21, 8.25, 8.8 | CVE criticas sin parche > 30 dias | 0 |
| OS-10 | Capacidad de recuperacion ante desastres | 5.29, 5.30, 8.13, 8.14 | Tiempo de recuperacion | Sin meta definida (no existe RTO comprometido) |

### 5.3 Planificacion de cambios

Los cambios al SGSI se gestionan mediante:

1. **Cambios planificados:** Resultantes de revisiones por la direccion, auditorias o evoluciones regulatorias. Se documentan en el plan de mejora continua (seccion 13) y se ejecutan conforme al proceso de gestion de cambios (control A.8.32).
2. **Cambios no planificados:** Resultantes de incidentes de seguridad, vulnerabilidades criticas o cambios regulatorios urgentes. Se ejecutan conforme al procedimiento de cambios de emergencia documentado en PS03.
3. **Registro:** Los cambios al SGSI quedan registrados en el historial git del repositorio.

---

## 6. Soporte (ISO 27001 clausula 7)

### 6.1 Recursos

#### 6.1.1 Personal

Goya Ledger tiene tres fundadores. Todos los roles operativos los ejerce hoy un unico operador; no hay personal dedicado por rol ni auditor interno.

#### 6.1.2 Presupuesto

| Partida | Descripcion | Estimacion anual (USD) | Estado |
|---------|-------------|------------------------|--------|
| HSM | Adquisicion de HSM FIPS 140-3 Nivel 2+ para claves CA/TSA/OCSP | 15.000-30.000 | Objetivo futuro (sin HSM hoy) |
| Hosting de nodos validadores | 1 VPS arrendado y 3 instancias de AWS Lightsail | -- | Operativo |
| Auditoria externa | Auditoria anual de seguridad por firma independiente | 10.000-20.000 | Objetivo futuro (sin auditoria externa realizada) |
| Capacitacion | Formacion en seguridad para personal del PSC | 3.000-5.000 | Objetivo futuro |
| Herramientas de seguridad | Escaneo de vulnerabilidades, monitoreo, gestion de logs | 2.000-5.000 | Parcial |
| Certificaciones profesionales | CISSP, CISM o equivalente para Oficial de Seguridad | 3.000-5.000 | Objetivo futuro |

#### 6.1.3 Infraestructura

La infraestructura del SGSI se apoya en los activos catalogados en PS01 secciones 3.1 a 3.4. Los activos criticos para la operacion del SGSI son:

- Nodos validadores (AI-01): 1 VPS arrendado y 3 instancias de AWS Lightsail.
- Almacenamiento RocksDB (AI-02): persistencia de bloques, certificados, registros de auditoria.
- Red P2P (AI-03): comunicacion entre nodos.
- API REST (AI-04): punto de entrada para servicios REST.
- Recuperacion (AI-06): resincronizacion de un nodo desde los demas validadores; copias locales del operador. No existe respaldo automatizado diario fuera del sitio.

### 6.2 Competencias

Las siguientes competencias son requisitos objetivo; hoy no hay personal designado por rol.

| Rol | Competencias requeridas | Verificacion |
|-----|------------------------|--------------|
| Oficial de Seguridad | ISO 27001 Lead Implementer o equivalente, conocimiento de PKI, legislacion chilena de firma electronica | Certificacion profesional o experiencia demostrable >= 3 anos |
| Administrador CA/PKI | Operacion de CA, gestion de certificados X.509, procedimientos de ceremonia de claves | Capacitacion en operacion de PKI, experiencia >= 2 anos |
| Administrador RA | Verificacion de identidad, normativa DS 181 Art. 13, proteccion de datos personales | Capacitacion en procedimientos RA y Ley 19.628 |
| Administrador de Sistemas | Administracion Linux, contenedores, redes, monitoreo, Rust | Experiencia demostrable >= 3 anos en administracion de sistemas |
| Arquitecto Criptografico | Criptografia aplicada (FIPS 204, Ed25519), protocolos de consenso BFT, Rust | Formacion en criptografia, experiencia demostrable en implementacion PQC |
| Auditor Interno | ISO 27001 Internal Auditor, metodologias de auditoria, evaluacion de controles | Certificacion ISO 27001 Internal Auditor o equivalente |

### 6.3 Programa de concientizacion

No existe un programa de concientizacion ni simulacros de phishing. Objetivo futuro: definirlo cuando se incorpore personal.

### 6.4 Plan de comunicacion

Con un unico operador no existe un plan de comunicacion interna formal. Objetivo futuro: definir canales de comunicacion con la Entidad Acreditadora, los suscriptores y el personal.

### 6.5 Informacion documentada

#### 6.5.1 Documentacion requerida por ISO 27001

| Clausula ISO 27001 | Documento | ID |
|--------------------|-----------|----|
| 4.3 | Alcance del SGSI | Este documento, seccion 3.3 |
| 5.2 | Politica de seguridad | PS02 (GOYA-PS02-001) |
| 6.1.2 | Proceso de evaluacion de riesgos | PS01 (GOYA-PS01-001) secciones 2-5 |
| 6.1.3 | Plan de tratamiento de riesgos | PS01 seccion 7, este documento seccion 5.1 |
| 6.1.3 d | Declaracion de Aplicabilidad | Este documento, seccion 8 |
| 6.2 | Objetivos de seguridad | PS02 seccion 5.1, este documento seccion 5.2 |
| 7.2 | Competencias | Este documento, seccion 6.2 |
| 8.1 | Planificacion y control operacional | Este documento, seccion 7 |
| 8.2 | Resultados de evaluacion de riesgos | PS01 seccion 6 |
| 8.3 | Resultados de tratamiento de riesgos | PS01 seccion 7, este documento seccion 5.1 |
| 9.1 | Resultados de monitoreo y medicion | Registros de metricas (seccion 12.1) |
| 9.2 | Programa de auditoria y resultados | Seccion 12.2 |
| 9.3 | Resultados de revision por la direccion | Seccion 12.3 |
| 10.1 | No conformidades y acciones correctivas | Seccion 13.1 |

#### 6.5.2 Control de documentos

- Los documentos del SGSI se almacenan en el repositorio de la organizacion con control de versiones (git).
- Cada documento lleva: ID unico, version, fecha, autor, estado y clasificacion.
- Los documentos se almacenan en `docs/compliance/` del repositorio.
- Las versiones anteriores se conservan en el historial git.

---

## 7. Operacion (ISO 27001 clausula 8)

### 7.1 Planificacion y control operacional

La operacion del SGSI se estructura en procesos alineados con el ciclo PDCA y los servicios del PSC:

| Proceso | Descripcion | Responsable | Controles asociados |
|---------|-------------|-------------|---------------------|
| Emision de certificados FEA | No opera hoy: no hay CA activa | Operador | 5.17, 8.2, 8.15, 8.24 |
| Revocacion de certificados | Solicitud de revocacion, verificacion, actualizacion CRL/OCSP | Operador | 5.17, 8.15 |
| Sellado de tiempo | Recepcion de solicitud TSA, generacion de sello RFC 3161 | Automatico (sistema) | 8.17, 8.24 |
| Consulta de estado OCSP | Recepcion de consulta, generacion de respuesta OCSP firmada | Automatico (sistema) | 8.14, 8.24 |
| Gestion de claves | Generacion, almacenamiento, rotacion, destruccion de claves | Operador | 8.24, 5.3 |
| Monitoreo de seguridad | Sonda horaria de notarizacion con verificacion fuera de linea del recibo; latido de salud con alarmas | Operador | 8.15, 8.16 |
| Gestion de vulnerabilidades | Deteccion, evaluacion, remediacion de vulnerabilidades | Operador | 8.8 |
| Gestion de cambios | Evaluacion e implementacion de cambios | Operador | 8.32 |
| Respaldo y recuperacion | Resincronizacion desde los demas validadores; copias locales del operador | Operador | 8.13 |
| Gestion de incidentes | Deteccion, clasificacion, respuesta, post-mortem | Operador | 5.24-5.28 |

### 7.2 Ejecucion de evaluacion de riesgos

Objetivo futuro: ejecutar la evaluacion de riesgos conforme a la metodologia documentada en PS01 secciones 2.1 a 2.5:

- **Periodicidad:** Anual (evaluacion completa) y ante cambios significativos (evaluacion focalizada).
- **Cambios significativos que disparan evaluacion:** Nuevo servicio, cambio de proveedor cloud, cambio de algoritmo criptografico, incidente P1/P2, cambio regulatorio.
- **Salida:** Actualizacion del registro de riesgos PS01 seccion 6 y del plan de tratamiento seccion 7.

### 7.3 Ejecucion de tratamiento de riesgos

Prioridad de implementacion de los controles seleccionados en la Declaracion de Aplicabilidad (seccion 8), sin fechas comprometidas:

| Prioridad | Riesgos | Controles |
|-----------|---------|-----------|
| 1 (inmediata) | R-06 (identidad falsa) | 5.17, 8.15, 6.1 |
| 2 (corto plazo) | R-02, R-03, R-04, R-05, R-14 | 8.24, 8.2, 8.20, 8.5, 5.3, 6.3 |
| 3 (mediano plazo) | R-07, R-10, R-12, R-25, R-28 | 8.17, 8.24, 8.32, 5.17 |
| 4 (continuo) | R-13, R-15, R-23, R-32 | 8.28, 8.8, 8.25, 5.21 |

---

## 8. Declaracion de Aplicabilidad (Statement of Applicability)

La siguiente tabla lista los 93 controles de ISO/IEC 27002:2022 con su aplicabilidad al SGSI de Goya Ledger, justificacion, estado de implementacion y documento de referencia.

**Estados de implementacion:**
- **Implementado:** Control operativo con evidencia disponible.
- **Parcial:** Control parcialmente implementado, con brechas identificadas.
- **Planificado:** Control no implementado; objetivo futuro sin fecha comprometida.
- **Proveedor:** Control a cargo del proveedor de hosting; no verificado ni auditado por Goya Ledger.
- **N/A:** Control no aplicable con justificacion documentada.

### 8.1 Controles organizacionales (tema 5)

| Control | Nombre | Aplicable | Justificacion | Estado | Referencia |
|---------|--------|-----------|---------------|--------|------------|
| 5.1 | Politicas de seguridad de la informacion | Si | Requerido por ISO 27001 clausula 5.2 y EA-103 PS02 | Parcial | PS02 (GOYA-PS02-001) redactada; aprobacion pendiente |
| 5.2 | Roles y responsabilidades de seguridad de la informacion | Si | Segregacion de funciones critica para PSC (R-05) | Planificado | Un unico operador ejerce todos los roles; ver seccion 4.3 |
| 5.3 | Segregacion de funciones | Si | Prevenir emision no autorizada de certificados (R-05, OS-08) | Planificado | Sin segregacion de funciones: un unico operador; ACL implementado |
| 5.4 | Responsabilidades de la direccion | Si | Compromiso gerencial requerido por ISO 27001 clausula 5.1 | Planificado | Ver seccion 4.1 |
| 5.5 | Contacto con autoridades | Si | Obligatorio para PSC acreditado (Entidad Acreditadora, CSIRT) | Planificado | Directorio de contactos pendiente |
| 5.6 | Contacto con grupos de interes especial | Si | Comunidades de seguridad PKI, ETSI, foros de criptografia PQC | Parcial | Participacion informal, sin proceso formal |
| 5.7 | Inteligencia de amenazas | Si | Monitoreo de amenazas a PKI y criptografia (R-13, R-23) | Parcial | cargo-audit en el gate completo, ejecutado manualmente; monitoreo de CVE manual |
| 5.8 | Seguridad de la informacion en gestion de proyectos | Si | Cambios al PSC deben evaluar impacto en seguridad | Parcial | Proceso informal en desarrollo |
| 5.9 | Inventario de informacion y otros activos asociados | Si | Requerido para gestion de riesgos (PS01 seccion 3) | Parcial | PS01 secciones 3.1-3.4; inventario no actualizado a la infraestructura actual |
| 5.10 | Uso aceptable de informacion y otros activos asociados | Si | Prevencion de exfiltracion de datos (R-26) | Planificado | Politica de uso aceptable pendiente |
| 5.11 | Devolucion de activos | Si | Recuperacion de accesos y activos al termino de empleo | Planificado | Procedimiento de desvinculacion pendiente |
| 5.12 | Clasificacion de informacion | Si | Proteccion de claves y datos personales segun sensibilidad | Parcial | Esquema de 4 niveles en PS02 seccion 8.10; no aplicado de forma sistematica |
| 5.13 | Etiquetado de informacion | Si | Identificacion de nivel de clasificacion en documentos | Parcial | Documentos PS01-PS04 etiquetados, sistema general pendiente |
| 5.14 | Transferencia de informacion | Si | Proteccion de datos en transito entre componentes del PSC | Parcial | TLS en transito |
| 5.15 | Control de acceso | Si | Principio de minimo privilegio en todos los sistemas (PS02 seccion 8.1) | Parcial | ACL (`enforce_acl`, `ACL_MODE`) |
| 5.16 | Gestion de identidades | Si | Identificacion unica de personal y sistemas del PSC | Parcial | DIDs implementados para sistemas, gestion de identidad de personal parcial |
| 5.17 | Informacion de autenticacion | Si | Verificacion de identidad de suscriptores (R-06, R-28, OS-04) | Planificado | No opera una RA |
| 5.18 | Derechos de acceso | Si | Gestion del ciclo de vida de accesos al PSC | Parcial | ACL implementado, proceso de revision trimestral pendiente |
| 5.19 | Seguridad de la informacion en relaciones con proveedores | Si | Proteccion de datos compartidos con proveedores de hosting y de identidad | Planificado | Evaluacion de seguridad de proveedores de hosting pendiente |
| 5.20 | Abordaje de seguridad en acuerdos con proveedores | Si | Clausulas de seguridad en contratos con proveedores cloud | Planificado | Revision de terminos de proveedores pendiente |
| 5.21 | Gestion de seguridad en la cadena de suministro TIC | Si | Seguridad de dependencias Rust y cadena de build (R-15, OS-09) | Parcial | cargo-audit ejecutado manualmente y Cargo.lock con versiones fijadas, SBOM pendiente |
| 5.22 | Monitoreo, revision y gestion de cambios de proveedores | Si | Verificacion continua de seguridad de proveedores de hosting | Planificado | Proceso de revision de proveedores pendiente |
| 5.23 | Seguridad de la informacion para uso de servicios cloud | Si | Proteccion de datos y servicios en proveedores de hosting (R-03) | Planificado | Uso de VPS arrendado y AWS Lightsail; sin evaluacion formal de los proveedores |
| 5.24 | Planificacion y preparacion de gestion de incidentes | Si | Requerido para respuesta a compromiso de clave y otros incidentes | Parcial | Plan documentado (PS07, PS03 seccion 6.3); un unico operador, sin equipo de respuesta |
| 5.25 | Evaluacion y decision sobre eventos de seguridad | Si | Clasificacion P1-P4 de incidentes | Parcial | Clasificacion P1-P4 documentada en PS07 y PS02 seccion 8.6 |
| 5.26 | Respuesta a incidentes de seguridad de la informacion | Si | Procedimientos de respuesta ante compromiso de clave, intrusion, DDoS | Parcial | Procedimientos documentados en PS07 y PS03 seccion 6.3 |
| 5.27 | Aprendizaje de incidentes de seguridad de la informacion | Si | Post-mortem obligatorio para cada incidente | Parcial | Procedimiento post-mortem documentado en PS07 |
| 5.28 | Recopilacion de evidencia | Si | Preservacion de evidencia para analisis forense y regulatorio | Parcial | Registro de auditoria por solicitud HTTP en cada nodo, procedimiento forense formal pendiente |
| 5.29 | Seguridad de la informacion durante disrupcion | Si | Continuidad de servicios criticos CA, TSA, OCSP (R-21, OS-10) | Parcial | Cadena replicada en 4 validadores; PS03 (GOYA-PS03-001) documentado |
| 5.30 | Preparacion de TIC para continuidad del negocio | Si | Continuidad TIC de servicios criticos | Parcial | Sin RTO ni RPO comprometidos; recuperacion por resincronizacion desde los demas validadores |
| 5.31 | Requisitos legales, regulatorios y contractuales | Si | Cumplimiento Ley 19.799, DS 181, Ley 19.628, Ley 21.459 | Parcial | Requisitos identificados en PS02 seccion 4; sin acreditacion ni auditoria externa |
| 5.32 | Derechos de propiedad intelectual | Si | Proteccion de codigo fuente y licencias de dependencias | Parcial | Cargo.lock con licencias, politica formal de PI pendiente |
| 5.33 | Proteccion de registros | Si | Integridad de registros de auditoria (R-19, OS-05) | Parcial | Registro de auditoria por solicitud HTTP en cada nodo |
| 5.34 | Privacidad y proteccion de informacion de identificacion personal | Si | Proteccion de datos de suscriptores (R-35, OS-06, Ley 19.628) | Parcial | Aislamiento de datos, cifrado en transito; cifrado en reposo y politica de retencion pendientes |
| 5.35 | Revision independiente de seguridad de la informacion | Si | Auditoria externa anual requerida por EA-103 | Planificado | Sin auditoria externa realizada |
| 5.36 | Cumplimiento con politicas, reglas y estandares | Si | Verificacion de cumplimiento de PS02 | Parcial | Gate local (fmt, clippy, tests) verifica estandares tecnicos, auditoria interna de procesos pendiente |
| 5.37 | Procedimientos operacionales documentados | Si | Documentacion de procedimientos de operacion del PSC | Parcial | Procedimientos criticos documentados (CPS, PS01-PS04), procedimientos operativos detallados en desarrollo |

### 8.2 Controles de personas (tema 6)

| Control | Nombre | Aplicable | Justificacion | Estado | Referencia |
|---------|--------|-----------|---------------|--------|------------|
| 6.1 | Seleccion | Si | Verificacion de antecedentes de personal con acceso a claves CA (R-06, OS-04) | Planificado | Procedimiento de seleccion pendiente, ref PE01 |
| 6.2 | Terminos y condiciones de empleo | Si | Obligaciones de seguridad en contratos laborales (R-26) | Planificado | Clausulas de seguridad en contratos pendientes |
| 6.3 | Concientizacion, educacion y formacion en seguridad | Si | Prevencion de phishing y errores operativos (R-14, R-28) | Planificado | Programa de concientizacion pendiente, ref seccion 6.3 de este documento |
| 6.4 | Proceso disciplinario | Si | Consecuencias por violaciones a la politica de seguridad | Planificado | Politica disciplinaria pendiente |
| 6.5 | Responsabilidades despues del termino o cambio de empleo | Si | Revocacion de accesos y confidencialidad post-empleo (R-26, R-27) | Planificado | Procedimiento de desvinculacion pendiente |
| 6.6 | Acuerdos de confidencialidad o no divulgacion | Si | Proteccion de informacion critica del PSC (R-26) | Planificado | Modelo de NDA pendiente |
| 6.7 | Trabajo remoto | Si | Personal opera remotamente, acceso a sistemas del PSC | Planificado | Politica formal de trabajo remoto pendiente |
| 6.8 | Reportes de eventos de seguridad de la informacion | Si | Canal de reporte para todo el personal | Parcial | Procedimiento informal existente, canal formal pendiente |

### 8.3 Controles fisicos (tema 7)

| Control | Nombre | Aplicable | Justificacion | Estado | Referencia |
|---------|--------|-----------|---------------|--------|------------|
| 7.1 | Perimetros de seguridad fisica | Si | Instalaciones de los proveedores de hosting | Proveedor | Instalaciones de los proveedores de hosting; sin verificacion propia |
| 7.2 | Controles de entrada fisica | Si | Acceso a las instalaciones de los proveedores de hosting | Proveedor | Instalaciones de los proveedores de hosting; sin verificacion propia |
| 7.3 | Seguridad de oficinas, salas e instalaciones | Si | Oficinas del PSC (si aplica) requieren controles de acceso | Planificado | Goya Ledger no tiene oficinas ni instalaciones fisicas propias |
| 7.4 | Vigilancia de seguridad fisica | Si | Vigilancia de las instalaciones que alojan los nodos | Proveedor | Sin vigilancia fisica propia; no existe custodia M-de-N |
| 7.5 | Proteccion contra amenazas fisicas y ambientales | Si | Proteccion contra incendio, inundacion, terremoto (R-21, R-22) | Proveedor | Instalaciones de los proveedores de hosting; sin verificacion propia |
| 7.6 | Trabajo en areas seguras | Si | Procedimientos para ceremonia de claves en area controlada | Planificado | No se ha realizado ninguna ceremonia de claves |
| 7.7 | Escritorio limpio y pantalla limpia | Si | Prevencion de exposicion de informacion clasificada | Planificado | Politica pendiente |
| 7.8 | Ubicacion y proteccion de equipos | Si | Proteccion de equipos de administracion | Planificado | No existen equipos de ceremonia |
| 7.9 | Seguridad de activos fuera de las instalaciones | Si | Activos fuera de las instalaciones | Planificado | No existen fragmentos M-de-N |
| 7.10 | Medios de almacenamiento | Si | Proteccion de medios que contienen claves o datos sensibles | Parcial | Zeroizacion implementada en software, destruccion de medios fisicos pendiente |
| 7.11 | Servicios de soporte | Si | Continuidad de energia y telecomunicaciones (R-31) | Proveedor | Energia y red a cargo de los proveedores de hosting |
| 7.12 | Seguridad del cableado | Si | Proteccion de cableado de red | Proveedor | Instalaciones de los proveedores de hosting; sin verificacion propia |
| 7.13 | Mantenimiento de equipos | Si | Mantenimiento preventivo de infraestructura | Proveedor | Mantenimiento de hardware a cargo de los proveedores de hosting |
| 7.14 | Eliminacion o reutilizacion segura de equipos | Si | Destruccion de medios con claves o datos de suscriptores | Planificado | Procedimiento de destruccion segura pendiente |

### 8.4 Controles tecnologicos (tema 8)

| Control | Nombre | Aplicable | Justificacion | Estado | Referencia |
|---------|--------|-----------|---------------|--------|------------|
| 8.1 | Dispositivos de punto final de usuario | Si | Equipos de administracion del PSC y app desktop Tauri | Parcial | Tauri sandboxed, politica de endpoints de administracion pendiente |
| 8.2 | Derechos de acceso privilegiado | Si | Control de acceso administrativo a CA, nodos BFT (R-02, R-05, OS-01, OS-08) | Parcial | ACL (`enforce_acl`); un unico operador con acceso privilegiado |
| 8.3 | Restriccion de acceso a informacion | Si | Aislamiento de datos por servicio y rol | Parcial | Channels; ACL en rutas administrativas y de escritura de canales, chaincode, organizaciones, datos privados y red |
| 8.4 | Acceso a codigo fuente | Si | Control de acceso al repositorio goya-ledger | Implementado | Control de acceso del repositorio Git |
| 8.5 | Autenticacion segura | Si | Autenticacion de operadores y nodos del PSC (R-03, R-14) | Parcial | Verificacion de firma de anuncios de peers y de bloques contra claves de validadores confiables; TLS mutuo entre validadores verificado en vivo |
| 8.6 | Gestion de capacidad | Si | Prevencion de agotamiento de recursos (R-30, R-34) | Parcial | Latido de salud con alarmas; gestion formal de capacidad pendiente |
| 8.7 | Proteccion contra software malicioso | Si | Prevencion de ejecucion de codigo malicioso en nodos | Implementado | Rust memory safety, Wasm sandbox, sin ejecucion de codigo arbitrario |
| 8.8 | Gestion de vulnerabilidades tecnicas | Si | Deteccion y remediacion de CVE (R-13, R-23, OS-09) | Parcial | cargo-audit ejecutado manualmente, proceso formal con SLA de remediacion en definicion |
| 8.9 | Gestion de configuracion | Si | Control de configuracion de nodos y servicios (R-17) | Implementado | Variables de entorno documentadas, RUST_BC_ENV para produccion |
| 8.10 | Eliminacion de informacion | Si | Destruccion de datos personales al cumplir periodo de retencion (OS-06) | Planificado | Zeroizacion de claves implementada, eliminacion de datos de registro pendiente |
| 8.11 | Enmascaramiento de datos | Si | Proteccion de PII en logs y respuestas de API (R-35) | Parcial | El registro de auditoria guarda la IP de origen; enmascaramiento pendiente |
| 8.12 | Prevencion de fuga de datos | Si | Prevencion de exfiltracion de claves y datos de suscriptores (R-26) | Parcial | Aislamiento de red, ACL; monitoreo de exfiltracion pendiente |
| 8.13 | Respaldo de informacion | Si | Respaldos de RocksDB para recuperacion (R-16, OS-10) | Parcial | Cadena replicada en 4 validadores; resincronizacion; copias locales del operador; sin respaldo automatizado diario fuera del sitio |
| 8.14 | Redundancia de instalaciones de procesamiento de informacion | Si | Disponibilidad de servicios criticos (OS-02) | Implementado | 4 validadores; el consenso BFT tolera 1 falla (f en 3f+1) |
| 8.15 | Registro de eventos | Si | Trazabilidad de todas las operaciones del PSC (R-05, R-06, OS-05, OS-08) | Parcial | Registro de solicitudes HTTP y de algunos eventos de dominio (`AuditAction`) |
| 8.16 | Monitoreo de actividades | Si | Deteccion de anomalias y eventos de seguridad (R-03) | Parcial | Sonda horaria de notarizacion con verificacion fuera de linea del recibo; latido de salud con alarmas; sin SOC, SIEM ni monitoreo 24/7 |
| 8.17 | Sincronizacion de relojes | Si | Precision temporal para TSA (R-07, OS-03) | Implementado | Fuente de tiempo NTP (`NtpTimeSource`); la TSA rechaza sellar si NTP no esta sincronizado |
| 8.18 | Uso de programas utilitarios privilegiados | Si | Control de herramientas con acceso privilegiado en nodos | Parcial | Acceso SSH restringido, inventario de utilidades pendiente |
| 8.19 | Instalacion de software en sistemas en produccion | Si | Control de despliegues en nodos de produccion (R-18) | Parcial | Gate local de calidad antes de desplegar; sin revision por pares ni aprobacion independiente |
| 8.20 | Seguridad de redes | Si | Proteccion de comunicaciones entre nodos BFT y API (R-03, R-29) | Parcial | Verificacion de firma de anuncios de peers y de bloques; TLS 1.3 mutuo con intercambio de claves hibrido X25519MLKEM768 entre validadores, verificado en vivo |
| 8.21 | Seguridad de servicios de red | Si | Proteccion de servicios de red expuestos | Parcial | Rate limiting; CORS configurable via `CORS_ALLOWED_ORIGINS` |
| 8.22 | Segregacion de redes | Si | Separacion entre red P2P interna y API publica (R-03) | Parcial | Puertos separados para API y P2P |
| 8.23 | Filtrado web | No | El PSC no proporciona acceso web a usuarios internos desde sus servidores | N/A | Servidores sin navegador, solo API |
| 8.24 | Uso de criptografia | Si | Algoritmos criptograficos para firma, cifrado y hashing (R-01, R-02, R-10, OS-01, OS-07) | Implementado | ML-DSA-65 (FIPS 204) para FEA, Ed25519 para FES, SHA-256, TLS, pqc_crypto_module |
| 8.25 | Ciclo de vida de desarrollo seguro | Si | Desarrollo seguro del software del PSC (R-15, R-18, R-32, OS-09) | Parcial | Gate local con fmt/clippy/test y crypto_boundary; sin revision por pares |
| 8.26 | Requisitos de seguridad de aplicaciones | Si | Validacion de entradas, rate limiting, manejo de errores (R-04) | Implementado | Middleware de validacion, rate limiting (`RATE_LIMIT_PER_SECOND`/`_PER_MINUTE`/`_PER_HOUR`), ApiResponse con trace ID |
| 8.27 | Principios de ingenieria y arquitectura de sistemas seguros | Si | Arquitectura de seguridad del PSC | Implementado | Defensa en profundidad, modulo criptografico centralizado, crypto_boundary |
| 8.28 | Codificacion segura | Si | Practicas de codificacion segura en Rust (R-13, R-32) | Implementado | Rust memory safety, clippy -D warnings, sin unsafe en `src/identity/signing.rs`; el modulo criptografico usa unsafe acotado para FFI y mlock |
| 8.29 | Pruebas de seguridad en desarrollo y aceptacion | Si | Verificacion de seguridad antes de despliegue (R-32) | Parcial | Tests unitarios y de integracion, campanas adversariales internas; sin prueba de penetracion de terceros |
| 8.30 | Desarrollo externalizado | No | Todo el desarrollo es interno | N/A | Repositorio goya-ledger bajo control interno |
| 8.31 | Separacion de ambientes de desarrollo, prueba y produccion | Si | Aislamiento entre ambientes (R-18) | Implementado | RUST_BC_ENV, Docker Compose por ambiente |
| 8.32 | Gestion de cambios | Si | Control de cambios en produccion (R-17, R-18) | Parcial | Gate local, historial git; sin Change Advisory Board |
| 8.33 | Informacion de prueba | Si | Proteccion de datos usados en pruebas | Implementado | tempfile::TempDir para tests, datos sinteticos |
| 8.34 | Proteccion de sistemas de informacion durante pruebas de auditoria | Si | Proteccion del entorno de produccion durante auditorias | Planificado | Procedimiento de auditoria con restricciones de acceso pendiente |

### 8.5 Resumen de la Declaracion de Aplicabilidad

| Tema | Total | Aplicables | N/A | Implementado | Parcial | Planificado | Proveedor |
|------|-------|-----------|-----|-------------|---------|-------------|-----------|
| Organizacional (5) | 37 | 37 | 0 | 1 | 25 | 11 | 0 |
| Personas (6) | 8 | 8 | 0 | 0 | 1 | 7 | 0 |
| Fisico (7) | 14 | 14 | 0 | 0 | 1 | 6 | 7 |
| Tecnologico (8) | 34 | 32 | 2 | 14 | 16 | 2 | 0 |
| **Total** | **93** | **91** | **2** | **15** | **43** | **26** | **7** |

---

## 9. Gestion del Ciclo de Vida de Llaves Criptograficas

Este seccion detalla el plan de gestion del ciclo de vida de las claves criptograficas del PSC, alineado con NIST SP 800-57 Parte 1. Este plan alimenta directamente a PS06 (Gestion de Claves Criptograficas).

No se ha realizado ninguna ceremonia de claves de CA raiz ni de reparto M-de-N, y no existe HSM en produccion.

### 9.1 Inventario de claves

| ID | Clave | Algoritmo | Proposito | Nivel de proteccion | Referencia PS01 |
|----|-------|-----------|-----------|--------------------|--------------------|
| K-01 | Clave privada CA raiz | ML-DSA-65 (FIPS 204) | Firma de certificado CA intermedia, firma de CRL raiz | No generada (sin ceremonia) | AC-01 |
| K-02 | Clave privada CA intermedia | ML-DSA-65 (FIPS 204) | Firma de certificados FEA de suscriptores, firma de CRL | No en uso: no opera una CA (sin HSM) | AC-02 |
| K-03 | Clave privada TSA | ML-DSA-65 (FIPS 204) | Firma de sellos de tiempo RFC 3161; hoy es la clave de firma del nodo, sin clave dedicada | Critica (sin HSM) | AC-03 |
| K-04 | Clave privada OCSP | ML-DSA-65 (FIPS 204) | Firma de respuestas OCSP; hoy es la clave de firma del nodo, sin clave dedicada | Critica (sin HSM) | AC-04 |
| K-05 | Claves de suscriptores FEA | ML-DSA-65 (FIPS 204) | Firma electronica avanzada | Alta (generadas en cliente) | AC-05 |
| K-06 | Claves de suscriptores FES | Ed25519 (FIPS 186-5) | Firma electronica simple | Media (generadas en cliente) | AC-05 |
| K-07 | Claves OID4VCI | ES256 (ECDSA P-256) | Firma de tokens OAuth 2.0 para emision de credenciales verificables | Alta | N/A |
| K-08 | Claves TLS de nodos | ECDHE + certificado X.509 | Autenticacion y cifrado de comunicaciones entre nodos | Alta | AI-03 |
| K-09 | Fragmentos M-of-N CA raiz | Shamir Secret Sharing | Respaldo y recuperacion de K-01 | No existen (sin ceremonia) | AC-01 |

### 9.2 Generacion de claves

#### 9.2.1 CA raiz (K-01)

No se ha generado la clave de CA raiz: no se ha realizado ninguna ceremonia. El codigo de ceremonia (`src/pki_ceremony.rs`) existe pero no se ha usado.

#### 9.2.2 CA intermedia, TSA, OCSP (K-02, K-03, K-04)

- **Algoritmo:** ML-DSA-65 (FIPS 204).
- **Generacion:** Sin HSM en produccion. Objetivo futuro: generacion en HSM certificado FIPS 140-3 Nivel 2+.
- **Frecuencia:** Cada 3 anos o ante compromiso.
- **Participantes:** Operador.

#### 9.2.3 Claves de suscriptores (K-05, K-06)

- **Algoritmo FEA:** ML-DSA-65 (FIPS 204). **FES:** Ed25519 (FIPS 186-5).
- **Generacion:** En el dispositivo del suscriptor (app Tauri o biblioteca cliente). El PSC no genera ni accede a claves privadas de suscriptores.
- **Verificacion:** El CSR (Certificate Signing Request) verifica la posesion de la clave privada antes de la emision del certificado.

#### 9.2.4 Claves OID4VCI (K-07)

- **Algoritmo:** ES256 (ECDSA sobre P-256).
- **Generacion:** En el servidor del PSC, generada por pqc_crypto_module.
- **Frecuencia:** Cada 1 ano o ante compromiso.

### 9.3 Almacenamiento de claves

| Clave | Almacenamiento actual | Almacenamiento objetivo |
|-------|-----------------------|-------------------------|
| K-01 (CA raiz) | No generada | HSM offline (objetivo futuro) |
| K-02 (CA intermedia) | Sin HSM | HSM FIPS 140-3 Nivel 2+ (objetivo futuro) |
| K-03 (TSA) | Sin HSM | HSM FIPS 140-3 Nivel 2+ (objetivo futuro) |
| K-04 (OCSP) | Sin HSM | HSM FIPS 140-3 Nivel 2+ (objetivo futuro) |
| K-05, K-06 (suscriptores) | Dispositivo del suscriptor | Sin cambio (responsabilidad del suscriptor) |
| K-07 (OID4VCI) | Sin HSM | HSM o almacenamiento cifrado (objetivo futuro) |

### 9.4 Respaldo de claves

#### 9.4.1 CA raiz (K-01)

No se ha realizado ninguna ceremonia M-de-N: no existen fragmentos, custodios ni actas de custodia.

#### 9.4.2 Claves operativas (K-02, K-03, K-04)

- **Objetivo futuro:** Respaldo cifrado en HSM secundario o medio offline cifrado.

### 9.5 Rotacion de claves

| Clave | Periodo de rotacion | Procedimiento |
|-------|---------------------|---------------|
| K-01 (CA raiz) | 10 anos | Ceremonia de claves completa, emision de nueva CA intermedia |
| K-02 (CA intermedia) | 3 anos | Generacion de nueva clave, firma por CA raiz, transicion gradual |
| K-03 (TSA) | 3 anos | Generacion de nueva clave, emision de nuevo certificado TSA |
| K-04 (OCSP) | 3 anos | Generacion de nueva clave, emision de nuevo certificado OCSP |
| K-07 (OID4VCI) | 1 ano | Generacion de nueva clave, publicacion de nuevo JWK |
| K-08 (TLS nodos) | 1 ano | Renovacion de certificados TLS |

### 9.6 Destruccion y zeroizacion de claves

| Evento | Procedimiento | Verificacion |
|--------|---------------|-------------|
| Rotacion de clave operativa | Zeroizacion de clave anterior en memoria (sobrescritura con ceros) | Sin registro automatico |
| Desmantelamiento de nodo | Zeroizacion de todas las claves en memoria + destruccion de volumenes persistentes | Verificacion por el operador |
| Compromiso de clave | Procedimiento de emergencia PS03 seccion 6.3: revocacion inmediata + destruccion de clave comprometida | Log de auditoria + informe a Entidad Acreditadora |
| Zeroizacion en software | pqc_crypto_module implementa zeroize trait sobre buffers de clave | Verificado por test unitario |

### 9.7 Compromiso de clave (procedimiento de emergencia)

En caso de compromiso confirmado o sospechado de cualquier clave del PSC, se ejecuta el procedimiento documentado en PS03 seccion 6.3, que incluye:

1. Confirmacion y clasificacion del compromiso.
2. Revocacion inmediata del certificado asociado.
3. Publicacion de CRL de emergencia y actualizacion del respondedor OCSP.
4. Notificacion a la Entidad Acreditadora conforme a DS 181.
5. Notificacion a suscriptores afectados.
6. Generacion de nueva clave y emision de nuevo certificado.
7. Post-mortem y acciones correctivas.

---

## 10. Proteccion del Repositorio Publico de Certificados

### 10.1 Descripcion del repositorio

El repositorio publico del PSC contiene:

- Certificados de suscriptores (parte publica).
- Listas de Revocacion de Certificados (CRL).
- Respuestas OCSP (bajo demanda).

Hoy no opera una CA: no se han generado claves de CA y no se emiten certificados de suscriptor. El repositorio esta disenado sobre:

- **Blockchain BFT:** Almacenamiento de certificados y CRL en la cadena con integridad criptografica.
- **API REST:** Endpoints bajo `/api/v1` para consulta de certificados y estado.
- **OCSP Responder:** Endpoint dedicado para consultas de estado en tiempo real (RFC 6960).

### 10.2 Controles de acceso

| Operacion | Control | Implementacion |
|-----------|---------|----------------|
| Lectura de certificados | Acceso publico | API REST sin autenticacion, solo lectura |
| Lectura de CRL | Acceso publico | Endpoint dedicado sin autenticacion |
| Consulta OCSP | Acceso publico | Respondedor OCSP sin autenticacion |
| Escritura de certificados | No aplica hoy | No opera una CA |
| Publicacion de CRL | No aplica hoy | No opera una CA |
| Modificacion de certificados | Prohibida | Almacenamiento append-only en blockchain |

### 10.3 Disponibilidad

| Parametro | Valor | Mecanismo |
|-----------|-------|-----------|
| SLA de disponibilidad | No existe | Consenso BFT con tolerancia a fallas (f en 3f+1); 4 validadores toleran 1 falla |
| Monitoreo | Cada hora | Sonda de notarizacion con verificacion fuera de linea del recibo; latido de salud con alarmas |
| Proteccion DDoS | Rate limiting | RATE_LIMIT_PER_SECOND, RATE_LIMIT_PER_MINUTE, RATE_LIMIT_PER_HOUR configurables |

### 10.4 Integridad

| Mecanismo | Descripcion |
|-----------|-------------|
| Firma criptografica de CRL | La CRL DER se firma con la clave de la CA TLS configurada |
| Firma de respuestas OCSP | Respuestas OCSP firmadas con la clave de firma del nodo (ML-DSA-65 por defecto) |
| Inmutabilidad blockchain | Certificados almacenados en bloques con hash SHA-256 encadenado |
| Consenso BFT | Tolerancia a nodos bizantinos previene alteracion unilateral |
| Verificacion de firma en gossip | Anuncios de peers y bloques verificados contra claves de validadores confiables |

---

## 11. Proteccion de Informacion Privada de Registro

### 11.1 Clasificacion de datos de registro

| Dato | Clasificacion | Ley 19.628 | Periodo de retencion |
|------|---------------|------------|----------------------|
| Nombre completo del suscriptor | Confidencial | Dato personal | 6 anos post-expiracion del certificado |
| RUT (Rol Unico Tributario) | Confidencial | Dato personal | 6 anos post-expiracion del certificado |
| Correo electronico | Confidencial | Dato personal | 6 anos post-expiracion del certificado |
| Datos de contacto (telefono, direccion) | Confidencial | Dato personal | 6 anos post-expiracion del certificado |
| Evidencia de verificacion de identidad | Estrictamente Confidencial | Dato personal sensible | 6 anos post-expiracion del certificado |
| Hashes de evidencia biometrica | Estrictamente Confidencial | Dato personal sensible | 6 anos post-expiracion del certificado |
| CSR (Certificate Signing Request) | Uso Interno | No personal | 6 anos post-expiracion del certificado |
| Registros de aprobacion/rechazo RA | Confidencial | Contiene datos personales | 6 anos post-expiracion del certificado |

Los periodos de retencion son objetivos; no existe hoy un proceso que los aplique.

### 11.2 Controles de acceso

Con un unico operador no existe separacion de accesos por rol. Objetivo futuro: diferenciar accesos entre Administrador RA, Administrador CA, auditoria y personal tecnico. El suscriptor tiene derecho de acceso a sus propios datos de registro (Ley 19.628).

El acceso se implementa mediante:

- ACL en rutas administrativas y de escritura (`enforce_acl`).
- Registro de solicitudes HTTP en el log de auditoria.

### 11.3 Cifrado

| Capa | Mecanismo | Estado |
|------|-----------|--------|
| En transito | TLS | Parcial |
| En reposo (base de datos) | Cifrado a nivel de campo para datos personales en RocksDB | Planificado |

### 11.4 Politica de retencion y destruccion

Objetivo futuro (no implementado):

1. Conservar los datos de registro por 6 anos despues de la expiracion o revocacion del certificado asociado.
2. Al cumplirse el periodo de retencion, destruir los datos mediante eliminacion segura de registros en RocksDB (borrado + compactacion) y registrar el evento de destruccion en el log de auditoria.

### 11.5 Cumplimiento con Ley 19.628

| Requisito Ley 19.628 | Implementacion |
|-----------------------|----------------|
| Consentimiento del titular | Consentimiento informado en el Acuerdo de Suscriptor, previo a la recoleccion |
| Finalidad determinada | Datos recolectados exclusivamente para verificacion de identidad y emision de certificados |
| Proporcionalidad | Solo se recolectan datos necesarios para la verificacion de identidad conforme a DS 181 |
| Seguridad | Controles de acceso, cifrado, log de auditoria descritos en secciones 11.2-11.3 |
| Derecho de acceso | Suscriptores pueden solicitar acceso a sus datos de registro |
| Derecho de rectificacion | Suscriptores pueden solicitar correccion de datos erroneos (requiere nueva verificacion RA) |
| Derecho de cancelacion | Eliminacion previa solicitud; sin proceso automatico de eliminacion |
| Comunicacion a terceros | Datos de registro no se comparten con terceros, excepto por requerimiento judicial o de la Entidad Acreditadora |

---

## 12. Evaluacion del Desempeno (ISO 27001 clausula 9)

### 12.1 Monitoreo y medicion

Hoy solo operan una sonda horaria que notariza un valor de prueba y verifica el recibo fuera de linea, y una metrica de latido (heartbeat) de salud con alarmas. No existe SOC, SIEM ni monitoreo 24/7. Objetivo futuro: medir las siguientes metricas.

| Metrica | Fuente | Frecuencia | Responsable | Umbral de alerta |
|---------|--------|------------|-------------|------------------|
| Disponibilidad de servicios CA, TSA, OCSP (OS-02) | Latido de salud, sonda horaria | Continua | Operador | Alarma de latido |
| Desviacion temporal TSA vs UTC (OS-03) | Estado de sincronizacion NTP comprobado al arrancar el nodo | Cada solicitud TSA | Automatico | > 5 s |
| Incidentes de compromiso de clave (OS-01) | Registro de incidentes | Continua | Operador | Cualquier incidente |
| Emisiones fuera de flujo RA (OS-08) | Log de auditoria, revision cruzada | Semanal | Operador | Cualquier emision |
| CVE criticas sin parche > 30 dias (OS-09) | cargo-audit | Manual, en el gate completo | Operador | Cualquier CVE |
| Tasa de error en verificacion de identidad (OS-04) | Revision cruzada de aprobaciones RA | Mensual | Operador | > 0.5% |
| Porcentaje de FEA con ML-DSA-65 (OS-07) | Registro de certificados emitidos | Mensual | Operador | < 100% |
| Fuga de datos personales (OS-06) | Registro de incidentes | Continua | Operador | Cualquier incidente |

### 12.2 Programa de auditoria interna

No se ha realizado ninguna auditoria interna ni externa. Objetivo futuro: un programa de auditoria interna semestral que cubra los controles aplicables de la Declaracion de Aplicabilidad (seccion 8), a cargo de un auditor independiente de la operacion, con informe de hallazgos y seguimiento de acciones correctivas.

### 12.3 Revision por la direccion

Objetivo futuro: una revision por la direccion anual (o ante cambios significativos) con la siguiente agenda:

**Entradas de la revision:**

1. Estado de acciones de revisiones anteriores.
2. Cambios en contexto externo e interno relevantes al SGSI.
3. Resultados de monitoreo y medicion de KPIs (seccion 12.1).
4. Resultados de auditorias internas y externas.
5. Estado del tratamiento de riesgos (PS01).
6. Oportunidades de mejora continua.
7. Estado de no conformidades y acciones correctivas.

**Salidas de la revision:**

1. Decisiones sobre cambios al SGSI (politica, objetivos, controles).
2. Asignacion o reasignacion de recursos.
3. Aprobacion de nivel de riesgo residual actualizado.
4. Calendario de acciones para el proximo periodo.

**Registro:** Acta de revision firmada por la direccion.

---

## 13. Mejora Continua (ISO 27001 clausula 10)

### 13.1 No conformidad y accion correctiva

Objetivo futuro: gestionar las no conformidades con estos pasos:

1. **Identificacion:** No conformidades detectadas mediante auditorias internas, revision por la direccion, incidentes de seguridad, monitoreo de KPIs, o reportes del personal.
2. **Registro:** Cada no conformidad se registra con: ID unico, fecha de deteccion, descripcion, control afectado, clasificacion (mayor/menor), fuente de deteccion.
3. **Reaccion inmediata:** Contener el impacto y corregir las consecuencias inmediatas.
4. **Analisis de causa raiz:** Investigar la causa subyacente para prevenir recurrencia.
5. **Accion correctiva:** Definir e implementar acciones que eliminen la causa raiz.
6. **Verificacion de eficacia:** Verificar que la accion correctiva elimino la no conformidad y no introdujo nuevos riesgos.
7. **Cierre:** Documentar el cierre con evidencia de verificacion.

**Plazos:**

| Clasificacion | Accion correctiva | Verificacion |
|---------------|-------------------|-------------|
| No conformidad mayor | 30 dias | 60 dias |
| No conformidad menor | 90 dias | 120 dias |
| Observacion | 180 dias | Proxima auditoria |

### 13.2 Proceso de mejora continua

Objetivo futuro: alimentar la mejora continua del SGSI con:

| Fuente | Tipo de mejora | Frecuencia |
|--------|----------------|------------|
| Resultados de auditoria interna | Correcciones y mejoras de controles | Semestral |
| Revision por la direccion | Mejoras estrategicas al SGSI | Anual |
| Post-mortem de incidentes | Lecciones aprendidas, mejoras de procedimientos | Ante cada incidente |
| Evaluacion de riesgos | Nuevos controles o ajuste de controles existentes | Anual |
| Cambios tecnologicos | Adopcion de nuevas tecnologias de seguridad | Continua |
| Cambios regulatorios | Adecuacion de controles a nuevos requisitos | Ante cambios |
| Benchmarks del sector | Adopcion de mejores practicas de la industria PKI | Anual |

---

## 14. Mantenibilidad del Plan

### 14.1 Ciclo de revision

| Tipo de revision | Frecuencia | Alcance | Responsable |
|-----------------|------------|---------|-------------|
| Revision programada (objetivo futuro) | Anual | Documento completo, Declaracion de Aplicabilidad, estado de controles | Operador |
| Revision focalizada (objetivo futuro) | Ante evento disparador | Secciones afectadas por el evento | Operador |
| Actualizacion de estado (objetivo futuro) | Trimestral | Estado de implementacion de controles en Declaracion de Aplicabilidad | Operador |

### 14.2 Eventos disparadores de revision

| Evento | Seccion(es) afectada(s) | Plazo para revision |
|--------|-------------------------|---------------------|
| Nuevo riesgo identificado o cambio en nivel de riesgo existente | 5.1, 8 | 30 dias |
| Incidente de seguridad P1 o P2 | 7, 8, 9, 10, 11 | 15 dias |
| Cambio en legislacion o regulacion (Ley 19.799, DS 181, EA-103) | 2, 3, 5, 8 | 60 dias |
| Incorporacion o desvinculacion de personal clave | 4.3, 6.1, 6.2 | 30 dias |
| Nuevo servicio o cambio significativo en servicio existente | 2.2, 3, 7, 8 | 30 dias |
| Cambio de proveedor cloud o infraestructura | 3, 7, 8 (controles fisicos y tecnologicos) | 30 dias |
| Cambio de algoritmo criptografico | 9 | 15 dias |
| Resultado de auditoria externa con hallazgos mayores | Secciones indicadas en hallazgos | 30 dias |
| Cambio en amenazas cuanticas (nuevo algoritmo, nueva capacidad) | 5.1, 8 (8.24), 9 | 30 dias |

### 14.3 Control de versiones

- Cada version del documento se identifica con numero de version (major.minor) y fecha.
- Los cambios se registran en la tabla de control de cambios del encabezado.
- Las versiones se almacenan en `docs/compliance/PS04-ISMS-PLAN.md` del repositorio con historial git.
- Las versiones anteriores se conservan en el historial git.

---

## 15. Referencias

| Referencia | Titulo |
|------------|--------|
| Ley 19.799 (2002) | Sobre documentos electronicos, firma electronica y servicios de certificacion |
| DS 181/2002 | Reglamento de la Ley 19.799 |
| D.S. N 24/2019 | Norma tecnica para prestadores de servicios de certificacion de firma electronica avanzada |
| Ley 19.628 (1999) | Sobre proteccion de la vida privada |
| Ley 21.459 (2022) | Establece normas sobre delitos informaticos |
| EA-103 v2.1 | Guia de acreditacion de prestadores de servicios de certificacion |
| ISO/IEC 27001:2022 | Information security, cybersecurity and privacy protection -- Information security management systems -- Requirements |
| ISO/IEC 27002:2022 | Information security, cybersecurity and privacy protection -- Information security controls |
| ISO/IEC 27003:2017 | Information technology -- Security techniques -- Information security management systems -- Guidance |
| ISO/IEC 27005:2022 | Information security, cybersecurity and privacy protection -- Guidance on managing information security risks |
| NIST SP 800-57 Parte 1 Rev. 5 | Recommendation for Key Management: Part 1 -- General |
| NIST FIPS 204 (2024) | Module-Lattice-Based Digital Signature Standard |
| NIST FIPS 186-5 (2023) | Digital Signature Standard |
| ETSI EN 319 401 | General Policy Requirements for Trust Service Providers |
| ETSI EN 319 411-1 | Policy and security requirements for Trust Service Providers issuing certificates -- Part 1: General requirements |
| ETSI EN 319 411-2 | Policy and security requirements for Trust Service Providers issuing certificates -- Part 2: Requirements for trust service providers issuing EU qualified certificates |
| ETSI EN 319 421 | Policy and Security Requirements for Trust Service Providers issuing Time-Stamps |
| ETSI TS 102 042 | Policy requirements for certification authorities issuing public key certificates |
| RFC 3161 | Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP) |
| RFC 3647 | Internet X.509 Public Key Infrastructure Certificate Policy and Certification Practices Framework |
| RFC 6960 | X.509 Internet Public Key Infrastructure Online Certificate Status Protocol -- OCSP |
| GOYA-PS01-001 | Plan de Gestion de Riesgos y Amenazas |
| GOYA-PS02-001 | Politica de Seguridad de la Informacion |
| GOYA-PS03-001 | Plan de Continuidad del Negocio y Recuperacion de Desastres |
| GOYA-IRP-001 | Plan de Respuesta a Incidentes (PS07) |
| CPS v1.0.0 | Certification Practice Statement de Goya Ledger (OID 1.3.6.1.4.1.99999.2.2) |
