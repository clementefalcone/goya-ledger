# Plan de Contingencia y Continuidad del Negocio

**Goya Ledger -- sin acreditacion como Prestador de Servicios de Certificacion (PSC)**

| Metadato | Valor |
|---|---|
| Version | 1.0 |
| Fecha de aprobacion | Pendiente |
| Clasificacion | Publico |
| Responsable | Operador |
| Ultima revision | -- |

---

## 1. Introduccion y alcance

### 1.1 Proposito

El presente Plan de Contingencia y Continuidad del Negocio (en adelante, "el Plan") establece los procedimientos, roles y recursos necesarios para garantizar la continuidad operativa de los servicios de certificacion prestados por Goya Ledger. Goya Ledger no esta acreditada como Prestador de Servicios de Certificacion (PSC) bajo la legislacion chilena vigente.

El Plan tiene por finalidad:

- Minimizar el impacto de interrupciones sobre los servicios criticos de certificacion.
- Asegurar la recuperacion oportuna de los sistemas y datos dentro de los plazos regulatorios.
- Preservar la integridad de la cadena de bloques, los registros de auditoria y los certificados emitidos.
- Cumplir con los requisitos de continuidad establecidos por la normativa aplicable.

### 1.2 Alcance

Este Plan aplica a la totalidad de la infraestructura tecnologica y los servicios de Goya Ledger, incluyendo:

- **Nodos blockchain**: Nodos completos (Full) que ejecutan el consenso BFT (HotStuff + DPoS) sobre Rust/Actix-Web 4.
- **Autoridad de Certificacion (CA)**: Emision, revocacion y gestion del ciclo de vida de certificados digitales.
- **Autoridad de Sellado de Tiempo (TSA)**: Servicio de sellado de tiempo conforme a RFC 3161, con serial persistido en disco.
- **Servicio OCSP**: Consulta en linea del estado de revocacion de certificados.
- **Firma electronica**: Servicios de Firma Electronica Simple (FES/Ed25519) y Firma Electronica Avanzada (FEA/ML-DSA-65 con evidencia biometrica).
- **Almacenamiento**: RocksDB con Write-Ahead Log (WAL).
- **Red P2P**: Comunicacion entre nodos via TCP/TLS con protocolo push-gossip para propagacion de bloques.
- **Registro de auditoria**: Log con cadena de hashes SHA-256 para verificacion de integridad (hash chain).
- **Infraestructura de despliegue**: 4 nodos validadores, uno en un VPS arrendado y tres en instancias de AWS Lightsail.
- **Clientes ligeros**: Modo `NODE_MODE=light` como alternativa de operacion degradada.

### 1.3 Exclusiones

Quedan fuera del alcance de este Plan los servicios auxiliares no criticos tales como el Block Explorer UI, la interfaz de votacion electronica (Goya Voto) y los dashboards de observabilidad (Grafana/Prometheus), cuya indisponibilidad no compromete la prestacion de servicios de certificacion.

---

## 2. Marco normativo

### 2.1 Legislacion chilena

| Norma | Relevancia |
|---|---|
| Ley 19.799 sobre Documentos Electronicos, Firma Electronica y Servicios de Certificacion | Marco general del PSC. Art. 12 y siguientes: obligaciones del prestador, incluyendo continuidad del servicio. |
| Decreto Supremo N.o 181 de 2002 (Reglamento de la Ley 19.799) | Art. 14: requisitos de infraestructura y seguridad del PSC. Art. 22: plan de contingencia obligatorio. Art. 24: respaldos y recuperacion ante desastres. |
| Ley 21.459 sobre Delitos Informaticos | Obligaciones de reporte y preservacion de evidencia digital ante incidentes de seguridad. |
| Ley 19.628 sobre Proteccion de la Vida Privada | Proteccion de datos personales contenidos en certificados y registros del PSC. |
| NCh-ISO 27001:2013 | Referencia para el sistema de gestion de seguridad de la informacion (SGSI). |

### 2.2 Normativa internacional

| Norma | Relevancia |
|---|---|
| ETSI EN 319 401 v2.3.1 | Clausula 7.11: Requisitos de planificacion de continuidad del negocio para prestadores de servicios de confianza (TSP). |
| ETSI EN 319 411-1 | Politica y practicas de certificacion para certificados web. Requisitos de disponibilidad del servicio. |
| ETSI EN 319 421 | Requisitos de politica para autoridades de sellado de tiempo (TSA). Continuidad del servicio de sellado. |
| ETSI EN 319 411-2 | Requisitos para certificados cualificados. |
| ISO 22301:2019 | Sistema de gestion de continuidad del negocio. Marco metodologico adoptado. |
| ISO 27031:2011 | Directrices para la preparacion de las TIC para la continuidad del negocio. |
| NIST SP 800-34 Rev. 1 | Guia de planificacion de contingencia para sistemas de informacion federales. |

### 2.3 Alineamiento regulatorio

El presente Plan toma como referencia el articulo 22 del Decreto 181, que exige al PSC mantener un plan de contingencia que contemple, como minimo:

1. Procedimientos de respaldo periodico de la informacion critica.
2. Mecanismos de recuperacion ante desastres con tiempos definidos.
3. Pruebas periodicas del plan documentadas.
4. Designacion de responsables para cada procedimiento.

ETSI EN 319 401 clausula 7.11 requiere:

- Analisis de impacto al negocio (BIA).
- Estrategia de continuidad documentada.
- Planes de recuperacion probados.
- Revision y actualizacion periodica.

Hoy Goya Ledger no cumple los puntos 2 y 3 del articulo 22 ni el requisito de planes probados de ETSI: no hay tiempos de recuperacion comprometidos ni pruebas periodicas del plan.

---

## 3. Analisis de impacto al negocio (BIA)

### 3.1 Identificacion de servicios criticos

Los servicios del PSC se clasifican en tres niveles de criticidad:

| Nivel | Servicio | Descripcion |
|---|---|---|
| **Critico** | Autoridad de Certificacion (CA) | Emision y revocacion de certificados |
| **Critico** | Autoridad de Sellado de Tiempo (TSA) | Sellado RFC 3161 con serial monotonicamente creciente |
| **Critico** | Servicio OCSP | Consulta de estado de revocacion |
| **Critico** | Consenso BFT | Ordenamiento y finalizacion de bloques (HotStuff + DPoS) |
| **Alto** | Firma electronica (FES/FEA) | Creacion y validacion de firmas |
| **Alto** | Red P2P | Propagacion de bloques via push-gossip TCP/TLS |
| **Alto** | Registro de auditoria | Log con cadena de hashes SHA-256 |
| **Medio** | API REST | Endpoints `/api/v1/*` para integraciones |
| **Medio** | Cliente ligero | Modo degradado `NODE_MODE=light` |
| **Bajo** | Block Explorer / Dashboards | Visualizacion y monitoreo |

No existen RTO (Recovery Time Objective) ni RPO (Recovery Point Objective) comprometidos.

### 3.2 Dependencias criticas

```
Consenso BFT (HotStuff + DPoS)
    |
    +-- RocksDB (almacenamiento de bloques, WAL)
    |       |
    |       +-- Sistema de archivos del host
    |
    +-- Red P2P (TCP/TLS push-gossip)
    |       |
    |       +-- Certificados TLS (TLS_CERT_PATH / TLS_KEY_PATH)
    |       +-- Conectividad de red entre nodos
    |
    +-- Modulo criptografico (crates/pqc_crypto_module/)
            |
            +-- Ed25519 (FES)
            +-- ML-DSA-65 (FEA)
            +-- SHA-256 (hashing, audit chain)

CA / TSA / OCSP
    |
    +-- Claves privadas del PSC
    +-- RocksDB (certificados, CRL, serial TSA)
    +-- Modulo criptografico
```

### 3.3 Escenarios de riesgo

| ID | Escenario | Probabilidad | Impacto | Riesgo |
|---|---|---|---|---|
| R-01 | Falla de hardware en nodo principal | Media | Critico | Alto |
| R-02 | Corrupcion de base de datos RocksDB | Baja | Critico | Alto |
| R-03 | Perdida de conectividad de red entre nodos | Media | Alto | Alto |
| R-04 | Compromiso de claves privadas del PSC | Muy baja | Critico | Alto |
| R-05 | Falla simultanea de multiples nodos (perdida de quorum BFT) | Baja | Critico | Alto |
| R-06 | Ataque de denegacion de servicio (DDoS) | Media | Alto | Medio |
| R-07 | Corrupcion del serial TSA | Muy baja | Critico | Medio |
| R-08 | Falla del contenedor Docker | Media | Medio | Medio |
| R-09 | Error en actualizacion de software | Media | Alto | Medio |
| R-10 | Desastre natural (terremoto, incendio, inundacion) | Baja | Critico | Alto |
| R-11 | Falla electrica prolongada | Media | Alto | Medio |
| R-12 | Rotura de la cadena de hashes del registro de auditoria | Baja | Critico | Alto |

---

## 4. Estrategias de continuidad

### 4.1 Alta disponibilidad mediante consenso BFT

La arquitectura de Goya Ledger provee tolerancia a fallas bizantinas de forma nativa:

- **Tolerancia**: El consenso HotStuff tolera hasta `f` nodos bizantinos donde `n >= 3f + 1`. La red actual tiene 4 nodos validadores, por lo que tolera 1 falla.
- **Quorum**: Las operaciones de escritura requieren quorum de `2f + 1` nodos. La perdida de quorum detiene la finalizacion de bloques pero no corrompe el estado existente.
- **Propagacion**: El protocolo push-gossip asegura que los bloques finalizados se repliquen a todos los nodos activos.
- **Recuperacion automatica**: Un nodo que se reincorpora a la red sincroniza automaticamente los bloques faltantes desde los peers.

### 4.2 Redundancia de almacenamiento

| Capa | Mecanismo | Descripcion |
|---|---|---|
| WAL (Write-Ahead Log) | `flush_wal()` de RocksDB | Garantiza que las escrituras pendientes se persistan a disco antes de confirmar. Invocado explicitamente en operaciones criticas. |
| Replicacion por consenso | Push-gossip BFT | Cada bloque finalizado se replica a todos los nodos del cluster. Redundancia inherente `n`-fold. |
| Copias locales | Operador | El operador conserva copias locales. No existe un proceso automatizado de respaldo diario fuera del sitio. |

### 4.3 Modo de operacion degradada

Ante la indisponibilidad del cluster completo, se dispone de las siguientes estrategias de degradacion controlada:

1. **Operacion con quorum minimo**: Si se pierden nodos pero se mantiene quorum (`2f + 1`), el servicio continua con normalidad. Los nodos caidos se restauran posteriormente.

2. **Modo cliente ligero** (`NODE_MODE=light`): Permite levantar un nodo que:
   - Opera con rutas de nivel starter unicamente.
   - Proxea escrituras al nodo semilla (`SEED_NODE_URL`).
   - Mantiene un `LocalIdentityStore` con DIDs persistidos en JSON en `GOYA_DATA_DIR` (por defecto `~/.goya/`).
   - **Limitacion**: No puede crear firmas FEA (Firma Electronica Avanzada).

3. **Nodo unico de emergencia**: Despliegue de un unico nodo con `NODE_ROLE=peer_and_orderer` que opera sin consenso distribuido para mantener servicios CA, TSA y OCSP mientras se restaura el cluster.

### 4.4 Proteccion de claves criptograficas

- El modulo criptografico (`crates/pqc_crypto_module/`) encapsula todas las operaciones de firma (Ed25519, ML-DSA-65) y hashing (SHA-256).
- En produccion (`RUST_BC_ENV=production`), se requiere `TLS_CERT_PATH` y `TLS_KEY_PATH`.
- Las billeteras de identidad se almacenan como JSON cifrado (DID como clave, JSON de billetera cifrado como valor).
- El secreto de recuperacion del vault (`VAULT_RECOVERY_SECRET`) era un secreto en texto plano en la configuracion de un nodo, sin HSM ni reparto M-de-N. Esta en retiro: desde diciembre de 2026 ningun codigo lo usa.

---

## 5. Plan de recuperacion ante desastres (DRP)

### 5.1 Niveles de activacion

| Nivel | Descripcion | Criterio de activacion | Autoridad |
|---|---|---|---|
| **Nivel 1** | Incidente menor | Falla de un nodo individual, servicio degradado pero operativo | Operador |
| **Nivel 2** | Incidente mayor | Perdida de quorum BFT, servicio de certificacion interrumpido | Operador |
| **Nivel 3** | Desastre | Perdida total de infraestructura, compromiso de claves | Operador |

### 5.2 Procedimiento de recuperacion Nivel 1 — Falla de nodo individual

1. Verificar el estado de salud de los nodos restantes.
2. Reiniciar el servicio del nodo afectado.
3. Si los datos del nodo estan danados, resincronizarlo desde los demas validadores.
4. Confirmar que el nodo se reincorpora y alcanza la altura de bloque de la red.

### 5.3 Procedimiento de recuperacion Nivel 2 — Perdida de quorum

1. Evaluar cuantos nodos estan operativos.
2. Restaurar los nodos caidos, resincronizandolos desde los nodos sanos o desde las copias locales del operador.
3. Verificar la integridad del registro de auditoria (cadena de hashes SHA-256, `verify_audit_chain()`).
4. Verificar que el serial TSA no haya retrocedido tras la restauracion.
5. Validar que el consenso vuelve a finalizar bloques.

### 5.4 Procedimiento de recuperacion Nivel 3 — Desastre total

No existe un sitio alterno propio. Ante una perdida total:

1. Levantar nodos nuevos en un proveedor de hosting.
2. Restaurar la cadena desde cualquier nodo sobreviviente o desde las copias locales del operador.
3. Restaurar las claves criptograficas necesarias para operar los nodos.
4. Verificar la integridad de la cadena de bloques, del registro de auditoria y la continuidad del serial TSA.
5. Notificar a los suscriptores y partes confiantes la restauracion del servicio.
6. Documentar el incidente en el registro de auditoria.

### 5.5 Procedimiento de compromiso de claves privadas

Este escenario requiere accion inmediata conforme al articulo 12 de la Ley 19.799:

1. **Revocar inmediatamente** todos los certificados firmados con la clave comprometida.
2. **Suspender** la emision de nuevos certificados.
3. **Notificar** a la Subsecretaria de Economia (entidad acreditadora) dentro de las 24 horas.
4. **Notificar** a todos los suscriptores de certificados afectados.
5. **Generar** nuevo par de claves en un entorno seguro y auditado.
6. **Re-emitir** certificados con la nueva clave.
7. **Actualizar** la CRL (Certificate Revocation List) y los respondedores OCSP.
8. **Documentar** el incidente completo en el registro de auditoria.

---

## 6. Procedimientos de respaldo y restauracion

### 6.1 Politica de respaldos

La recuperacion se basa en resincronizar un nodo desde los demas validadores: la cadena esta replicada en los 4 nodos. El operador ademas conserva copias locales. No existe un proceso automatizado de respaldo diario fuera del sitio, ni un sitio de respaldo geograficamente separado propio, ni HSM de respaldo.

### 6.2 Procedimiento de restauracion

#### Restauracion del serial TSA

El serial de la TSA es un valor monotonicamente creciente que se persiste en disco. Tras una restauracion:

1. Verificar que el serial actual sea estrictamente mayor que el ultimo serial conocido antes de la falla.
2. Si el serial retrocedio (porque el backup es anterior al ultimo sellado emitido), avanzar manualmente el serial al valor seguro mas alto conocido + 1.
3. Documentar el salto de serial en el registro de auditoria.
4. Verificar que los sellos de tiempo emitidos post-restauracion sean validos.

#### Verificacion de integridad del registro de auditoria

```bash
# El registro de auditoria utiliza una cadena de hashes:
#   entry_hash = SHA-256(previous_hash || canonical_data)
# Donde canonical_data = timestamp|action|method|path|org_id|source_ip|status_code|trace_id|duration_ms
#
# La funcion verify_audit_chain() recorre todas las entradas
# y verifica que:
#   1. Cada entry_hash es correcto para sus datos
#   2. Cada previous_hash coincide con el entry_hash de la entrada anterior

# Si la cadena esta rota, los registros anteriores al punto de rotura
# siguen siendo validos. Documentar la brecha y reiniciar la cadena
# desde el ultimo registro valido.
```

---

## 7. Plan de comunicaciones de crisis

### 7.1 Equipo de respuesta ante incidentes

La operacion la realiza un unico operador, que coordina la respuesta. No existe un equipo de respuesta, turnos de guardia ni personal 24/7.

### 7.2 Matriz de comunicacion

Objetivo de notificacion; no existe hoy un proceso formal que garantice estos plazos.

| Destinatario | Cuando notificar | Plazo maximo | Medio | Contenido |
|---|---|---|---|---|
| Subsecretaria de Economia | Incidente Nivel 2 o 3 | 24 horas | Oficio formal + correo electronico | Descripcion del incidente, impacto, acciones tomadas |
| Suscriptores de certificados | Compromiso de claves o interrupcion > 4 horas | 48 horas | Correo electronico + publicacion web | Estado del servicio, acciones recomendadas |
| Partes confiantes | Cambio en estado de certificados | 48 horas | Actualizacion CRL + OCSP | CRL actualizada, respuestas OCSP actualizadas |
| Autoridad de proteccion de datos | Brecha de datos personales | 72 horas (Ley 19.628) | Oficio formal | Datos afectados, medidas de mitigacion |

### 7.3 Plantilla de notificacion a suscriptores

```
Asunto: [GOYA LEDGER] Notificacion de incidente de servicio

Estimado(a) suscriptor(a):

Le informamos que el dia [FECHA] a las [HORA] (hora de Chile continental)
se detecto un incidente que afecta [DESCRIPCION DEL SERVICIO AFECTADO].

Estado actual: [EN PROCESO DE RECUPERACION / RESUELTO]

Impacto:
- [Descripcion del impacto en los servicios de certificacion]
- [Certificados afectados, si corresponde]

Acciones tomadas:
- [Listado de acciones de mitigacion y recuperacion]

Acciones recomendadas para el suscriptor:
- [Verificar estado de certificados via OCSP]
- [Otras acciones segun corresponda]

Proximo comunicado: [FECHA Y HORA]

Atentamente,
[Nombre]
Goya Ledger
```

---

## 8. Pruebas y ejercicios

### 8.1 Estado de las pruebas

No existe un calendario de pruebas ni ejercicios de recuperacion ante desastres probados. Las pruebas realizadas hasta ahora son internas: pruebas automatizadas y campanas adversariales internas. Objetivo futuro: definir y ejecutar pruebas periodicas de recuperacion.

### 8.3 Criterios de exito

Cada prueba debe cumplir los siguientes criterios para considerarse exitosa:

- [ ] Integridad de la cadena de bloques verificada (todos los hashes consistentes).
- [ ] Integridad del registro de auditoria verificada (cadena de hashes SHA-256 intacta).
- [ ] Serial TSA monotonicamente creciente post-restauracion.
- [ ] Servicios CA, TSA y OCSP operativos y respondiendo correctamente.
- [ ] Las 71 aserciones E2E de `scripts/e2e-test.sh` pasan satisfactoriamente.
- [ ] Los certificados emitidos antes del incidente siguen siendo verificables.
- [ ] Las firmas electronicas (FES y FEA) creadas antes del incidente siguen siendo validables.

### 8.4 Registro de pruebas

Cada prueba ejecutada debe generar un registro que contenga:

1. Fecha y hora de inicio y fin de la prueba.
2. Tipo de prueba y nivel simulado.
3. Participantes involucrados.
4. Procedimientos ejecutados paso a paso.
5. Resultados obtenidos frente a criterios de exito.
6. Desviaciones o problemas encontrados.
7. Acciones correctivas requeridas.
8. Firma del responsable de la prueba.

---

## 9. Mantenimiento y actualizacion del plan

### 9.1 Revision periodica

Objetivo futuro: revisar y actualizar el Plan ante cualquiera de los siguientes eventos:

- Ejecucion de un procedimiento de recuperacion real (no simulado).
- Cambio significativo en la arquitectura del sistema.
- Cambio en la legislacion o normativa aplicable.
- Resultado insatisfactorio en una prueba del Plan.
- Incorporacion de nuevos servicios criticos.
- Cambio en el algoritmo de firma (por ejemplo, migracion a nuevos esquemas post-cuanticos).

### 9.2 Control de cambios

Las modificaciones al Plan las realiza el operador y quedan registradas en el historial git del repositorio.

### 9.3 Tabla de control de cambios

| Version | Fecha | Autor | Descripcion del cambio | Aprobado por |
|---|---|---|---|---|
| 1.0 | Pendiente | Operador | Version inicial del Plan | Pendiente |

### 9.4 Distribucion

El Plan se distribuye en el repositorio de codigo: `docs/policy/PLAN-CONTINGENCIA.md` (version controlada en Git).

---

## Anexo A: Lista de verificacion rapida

### A.1 Monitoreo automatico

Una sonda automatica notariza cada hora un valor de prueba y verifica el recibo fuera de linea. Una metrica de latido (heartbeat) de salud tiene alarmas. No existe SOC, SIEM ni monitoreo 24/7.

### A.2 Verificacion post-incidente

- [ ] Todos los nodos reportan estado saludable.
- [ ] Consenso BFT activo y produciendo bloques.
- [ ] Serial TSA monotonicamente creciente.
- [ ] Cadena de hashes del registro de auditoria intacta.
- [ ] Servicios CA, TSA y OCSP responden correctamente.
- [ ] Suite E2E completa (71 aserciones) pasa sin errores.
- [ ] Incidente documentado en el registro de auditoria.

### A.3 Contactos de emergencia

| Rol | Nombre | Telefono | Correo |
|---|---|---|---|
| Operador | Por definir | -- | -- |

---

## Anexo B: Glosario

| Termino | Definicion |
|---|---|
| BFT | Byzantine Fault Tolerance. Tolerancia a fallas bizantinas en el protocolo de consenso. |
| BIA | Business Impact Analysis. Analisis de impacto al negocio. |
| CA | Certificate Authority. Autoridad de Certificacion. |
| CRL | Certificate Revocation List. Lista de revocacion de certificados. |
| DPoS | Delegated Proof of Stake. Mecanismo de seleccion de validadores por delegacion. |
| DRP | Disaster Recovery Plan. Plan de recuperacion ante desastres. |
| FEA | Firma Electronica Avanzada (Ley 19.799, art. 2 letra g). |
| FES | Firma Electronica Simple (Ley 19.799, art. 2 letra f). |
| HSM | Hardware Security Module. Modulo de seguridad por hardware para custodia de claves. |
| OCSP | Online Certificate Status Protocol. Protocolo de consulta de estado de certificados en linea. |
| PSC | Prestador de Servicios de Certificacion (Ley 19.799). |
| RPO | Recovery Point Objective. Punto de recuperacion objetivo (perdida de datos maxima tolerada). |
| RTO | Recovery Time Objective. Tiempo de recuperacion objetivo. |
| TSA | Time Stamping Authority. Autoridad de Sellado de Tiempo (RFC 3161). |
| WAL | Write-Ahead Log. Registro de escritura anticipada de RocksDB. |
