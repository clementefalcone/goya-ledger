# SF01 -- Seguridad Fisica de la Infraestructura de Goya Ledger

**ID Documento:** GOYA-SF01-001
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

## 1. Objetivo y Alcance

### 1.1 Objetivo

Describir el estado de la seguridad fisica de la infraestructura de Goya Ledger. Goya Ledger no esta acreditada como Prestador de Servicios de Certificacion (PSC) bajo la Ley 19.799 y DS 181/2002. Este documento sigue la estructura del sub-proceso SF01 de la Guia de Acreditacion EA-103 v2.1 (seccion 4.16), alineado con ISO/IEC 27002:2022 seccion 7 (controles 7.1 a 7.14) y ETSI TS 102 042 seccion 7.4.4, como referencia para una futura acreditacion.

### 1.2 Alcance

El documento cubre:

- **Infraestructura de computo:** 4 nodos validadores (Rust/Actix-Web 4, almacenamiento RocksDB, red P2P).
- **Estaciones de administracion** del operador.

### 1.3 Modelo de despliegue

La red opera con 4 nodos validadores: uno en un servidor privado virtual (VPS) arrendado a un proveedor y tres en instancias de AWS Lightsail. Goya Ledger no posee datacenter, racks, boveda ni instalaciones fisicas propias. Este modelo se ampara en el principio de neutralidad tecnologica establecido en EA-103 v2.1 seccion 2.3.5, que permite al PSC elegir libremente la tecnologia de soporte siempre que se cumplan los requisitos de seguridad del marco normativo.

La seccion 2.3.5 de EA-103 establece que la Entidad Acreditadora no prescribe una infraestructura fisica particular; lo que se evalua es la capacidad demostrable de cumplir los controles de seguridad, independientemente de si la infraestructura es propia, arrendada o provista por un tercero en modalidad de nube.

---

## 2. Marco Normativo

| Norma | Seccion | Aplicacion |
|-------|---------|-----------|
| ISO/IEC 27002:2022 | 7.1 -- 7.14 | Controles de seguridad fisica completos |
| ETSI TS 102 042 | 7.4.4 | Seguridad fisica y ambiental para CA cualificadas |
| ETSI EN 319 401 | 7.6 | Requisitos fisicos para prestadores de servicios de confianza |
| Ley 19.799 | Art. 12-17 | Obligaciones del PSC |
| DS 181/2002 | Art. 14-16 | Requisitos de infraestructura del PSC |
| EA-103 v2.1 | 4.16 | Sub-proceso de seguridad fisica |
| EA-103 v2.1 | 2.3.5 | Neutralidad tecnologica |
| FIPS 140-3 | Level 2/3 | Seguridad fisica de modulos criptograficos |
| ISO/IEC 27001:2022 | A.7 | Controles fisicos del Anexo A |

---

## 3. Modelo de Infraestructura Fisica

### 3.1 Infraestructura actual

| Componente | Ubicacion | Seguridad fisica |
|------------|-----------|------------------|
| 4 nodos validadores | 1 VPS arrendado y 3 instancias de AWS Lightsail | La que provee cada proveedor de hosting |
| Estaciones de administracion | Equipos del operador | Sin controles fisicos formales |

No existe un nivel de alta seguridad (boveda) ni material de CA raiz custodiado offline. Las certificaciones de los proveedores de hosting no son certificaciones de Goya Ledger.

---

## 4. Controles ISO/IEC 27002:2022 Seccion 7

### 4.1 Estado de los controles

| # | Control | Estado |
|---|---------|--------|
| 7.1 | Perimetros de seguridad fisica | Sin controles propios; a cargo del proveedor de hosting |
| 7.2 | Controles de entrada fisica | Sin controles propios; a cargo del proveedor de hosting |
| 7.3 | Asegurar oficinas, salas e instalaciones | No aplica: Goya Ledger no tiene instalaciones fisicas propias |
| 7.4 | Monitoreo de seguridad fisica | Sin controles propios (sin CCTV); a cargo del proveedor de hosting |
| 7.5 | Proteccion contra amenazas fisicas y ambientales | Sin controles propios; a cargo del proveedor de hosting |
| 7.6 | Trabajo en areas seguras | No aplica: no existen areas seguras propias |
| 7.7 | Escritorio limpio y pantalla limpia | Sin politica formal |
| 7.8 | Ubicacion y proteccion de equipos | Sin controles propios; a cargo del proveedor de hosting |
| 7.9 | Seguridad de activos fuera de las instalaciones | Sin procedimiento formal |
| 7.10 | Medios de almacenamiento | Sin procedimiento formal |
| 7.11 | Servicios de soporte (utilidades) | Sin controles propios; a cargo del proveedor de hosting |
| 7.12 | Seguridad del cableado | Sin controles propios; a cargo del proveedor de hosting |
| 7.13 | Mantenimiento de equipos | Hardware a cargo del proveedor de hosting |
| 7.14 | Eliminacion o reutilizacion segura de equipos | Sin procedimiento propio; hardware a cargo del proveedor de hosting |

---

## 5. Proveedores de Hosting

### 5.1 Modelo de proveedores

Los nodos validadores se alojan en un VPS arrendado y en instancias de AWS Lightsail. Goya Ledger no audita los controles fisicos de los proveedores y no los declara como propios. No existe un SLA contractual ni un compromiso de disponibilidad de Goya Ledger hacia sus usuarios.

### 5.2 Riesgo residual del modelo

Goya Ledger no puede verificar directamente los controles fisicos de los proveedores. La mitigacion existente es la replicacion de la cadena en los 4 nodos validadores, repartidos entre dos proveedores: un nodo puede recuperarse resincronizandolo desde los demas validadores.

Riesgo residual: **Medio**. La replicacion cubre la perdida de un nodo, pero el consenso necesita 3 de los 4 validadores: un incidente que afecte a dos nodos a la vez detiene la red hasta recuperarlos. No hay sitio alterno, SLA con los proveedores ni auditoria de sus controles.

---

## 6. Llaves Criptograficas

### 6.1 Estado actual

No existe boveda fisica ni HSM en produccion. No se ha realizado ninguna ceremonia de llaves (ni de CA raiz ni de reparto M-de-N), por lo que no existen custodios, testigos ni actas de ceremonia. El repositorio contiene codigo para ceremonias (`src/pki_ceremony.rs`) y para un proveedor HSM (`src/identity/hsm.rs`), pero ninguno se usa en produccion.

### 6.2 Secreto de recuperacion del vault

El secreto de recuperacion del vault (`VAULT_RECOVERY_SECRET`) era un secreto en texto plano en la configuracion de un nodo, sin HSM ni reparto M-de-N. Esta en retiro: desde diciembre de 2026 ningun codigo lo usa.

---

## 7. Controles Fisicos Propios y Monitoreo

### 7.1 Controles fisicos propios

Goya Ledger no tiene controles fisicos propios: no hay CCTV, salas de acceso controlado, cajas fuertes, cajas de seguridad bancarias ni sellos anti-tamper. La proteccion contra incendio, inundacion, sismo y fallas electricas o de telecomunicaciones de los equipos corresponde a los proveedores de hosting.

### 7.2 Monitoreo

Una sonda automatica notariza cada hora un valor de prueba y verifica el recibo fuera de linea. Ademas existe una metrica de latido (heartbeat) de salud con alarmas. No existe SOC, SIEM ni monitoreo 24/7.

---

## 8. Revision y Mantencion

### 8.1 Criterios de revision

Objetivo futuro: revisar este documento ante cualquiera de los siguientes eventos:

1. Incidente de seguridad fisica que afecte a un nodo.
2. Cambio de proveedor de hosting.
3. Cambio en la normativa aplicable (EA-103, ISO 27002, ETSI TS 102 042).
4. Incorporacion de nueva infraestructura fisica.

---

## 9. Referencias

| Referencia | Descripcion |
|------------|-------------|
| ISO/IEC 27002:2022 | Controles de seguridad de la informacion, seccion 7 (Controles fisicos) |
| ISO/IEC 27001:2022 | Sistemas de gestion de seguridad de la informacion, Anexo A.7 |
| ETSI TS 102 042 v2.4.1 | Requisitos de politica para CA que emiten certificados cualificados, seccion 7.4.4 |
| ETSI EN 319 401 v2.3.1 | Requisitos generales para prestadores de servicios de confianza |
| Ley 19.799 (Chile) | Documentos electronicos, firma electronica y servicios de certificacion |
| DS 181/2002 (Chile) | Reglamento de la Ley 19.799 |
| EA-103 v2.1 | Guia de Acreditacion de PSC, Subsecretaria de Economia |
| FIPS 140-3 | Requisitos de seguridad para modulos criptograficos |
| NIST SP 800-88 Rev.1 | Guias para la sanitizacion de medios |
| PS01 -- GOYA-PS01-001 | Plan de Gestion de Riesgos y Amenazas |
| PS03 -- GOYA-PS03-001 | Plan de Continuidad de Negocio |
| PS06 -- GOYA-PS06-001 | Plan de Gestion de Llaves |
| PS07 -- GOYA-PS07-001 | Plan de Gestion de Incidentes |
| GOYA-PHYS-001 | Requisitos de Seguridad Fisica (documento tecnico base) |
