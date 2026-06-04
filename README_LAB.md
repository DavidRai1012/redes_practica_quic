# 🔬 Laboratorio QUIC — Guía Paso a Paso

## Objetivo

Demostrar en profundidad el funcionamiento del protocolo **QUIC** (RFC 9000) utilizando la librería `aioquic`, capturando el tráfico con **Wireshark** y verificando cada mecanismo tanto en los logs de consola como en las tramas de red.

---

## 📋 Prerrequisitos

| Software | Versión mínima | Verificar con |
|----------|---------------|---------------|
| Python | 3.10+ | `python --version` |
| pip | 21+ | `pip --version` |
| Wireshark | 3.6+ (con soporte QUIC) | Abrir Wireshark |

> **Nota**: Wireshark debe estar instalado con **Npcap** (Windows) para capturar en loopback.

---

## 🚀 Instalación (Paso a Paso)

### Paso 1: Abrir una terminal (PowerShell o CMD)

```powershell
cd C:\Users\usuario\Documents\antigravity\intelligent-hawking\quic_lab
```

### Paso 2: Crear un entorno virtual (recomendado)

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

> Si PowerShell bloquea la activación, ejecutar primero:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

### Paso 3: Instalar aioquic

```powershell
pip install aioquic
```

### Paso 4: Generar los certificados TLS

```powershell
python generate_certs.py
```

Esto crea la carpeta `certs/` con:
- `server_cert.pem` — Certificado X.509 autofirmado
- `server_key.pem` — Clave privada EC (SECP256R1)

---

## 🦈 Configuración de Wireshark

### Paso 5: Configurar la descifración TLS

1. Abrir **Wireshark**
2. Ir a **Edit → Preferences → Protocols → TLS**
3. En el campo **"(Pre)-Master-Secret log filename"**, poner la ruta completa:
   ```
   C:\Users\usuario\Documents\antigravity\intelligent-hawking\quic_lab\ssl-keys.log
   ```
4. Clic en **OK**

### Paso 6: Iniciar la captura

1. Seleccionar la interfaz **"Adapter for loopback traffic capture"** (o "Npcap Loopback Adapter")
2. En el campo de filtro de captura, escribir: `udp port 4433`
3. Clic en el botón **▶ Start** (o doble clic en la interfaz)

> **Importante**: Iniciar la captura ANTES de ejecutar el servidor y el cliente.

---

## ▶️ Ejecución del Laboratorio

Necesitarás **dos terminales** abiertas. Ambas deben estar en la carpeta `quic_lab/` y con el entorno virtual activado.

### Terminal 1: Servidor

```powershell
cd C:\Users\usuario\Documents\antigravity\intelligent-hawking\quic_lab
.\venv\Scripts\Activate.ps1

# Escenarios 1, 2, 3, 4, 6, 8 (modo normal):
python quic_demo_server.py -v

# Escenario 5 (con Retry):
python quic_demo_server.py --retry -v
```

### Terminal 2: Cliente

```powershell
cd C:\Users\usuario\Documents\antigravity\intelligent-hawking\quic_lab
.\venv\Scripts\Activate.ps1

# Ejecutar TODOS los escenarios (1, 2, 3, 4, 5, 6, 8):
python quic_demo_client.py

# O ejecutar UN escenario específico:
python quic_demo_client.py --scenario 1
python quic_demo_client.py --scenario 3 -v
```

### Terminal 2: Escenario 7 (Negociación de Versiones)

```powershell
# Con el servidor corriendo en la Terminal 1:
python version_nego_client.py
```

---

## 🎯 Los 8 Escenarios en Detalle

---

### Escenario 1: Multiplexación y Offsets

**Qué demuestra**: QUIC permite enviar datos en múltiples streams simultáneamente sobre una sola conexión UDP.

**Ejecución**:
```powershell
# Terminal 1 (servidor):
python quic_demo_server.py -v

# Terminal 2 (cliente):
python quic_demo_client.py --scenario 1
```

**Qué verás en la consola**:
- 4 streams abiertos en paralelo (IDs: 0, 4, 8, 12)
- Cada stream con datos de diferente tamaño (64B, 2KB, 8KB, 9B)
- Echo del servidor para cada stream

**Filtro Wireshark**: `quic.stream.stream_id`

**Qué buscar en Wireshark**:
- Frames **STREAM** con diferentes Stream IDs intercalados en el mismo paquete UDP
- El campo **Offset** incrementándose para streams grandes
- Múltiples Stream IDs en un solo datagrama QUIC

---

### Escenario 2: Estados de los Streams

**Qué demuestra**: El ciclo de vida completo de un stream QUIC y el mecanismo de RESET_STREAM.

**Ejecución**:
```powershell
# Terminal 1 (servidor):
python quic_demo_server.py -v

# Terminal 2 (cliente):
python quic_demo_client.py --scenario 2
```

**Qué verás en la consola**:
- **Stream A**: READY → SEND → DATA_SENT → DATA_RECVD (ciclo completo)
- **Stream B**: READY → SEND → **RESET_SENT** (cancelado con error_code=42)
- El servidor reportará RESET_RECEIVED para el stream B

**Filtro Wireshark**: `quic.frame_type == 0x04`

**Qué buscar en Wireshark**:
- Frame **RESET_STREAM** con:
  - Stream ID del stream B
  - Error Code: 42 (0x2A)
  - Final Size (bytes enviados antes del reset)

---

### Escenario 3: Control de Flujo

**Qué demuestra**: Los mecanismos de control de flujo de QUIC: DATA_BLOCKED, STREAM_DATA_BLOCKED, MAX_DATA, MAX_STREAM_DATA.

**Ejecución**:
```powershell
# Terminal 1 (servidor con límites estrictos - los defaults ya son estrictos):
python quic_demo_server.py -v

# Terminal 2 (cliente envía 100 KB):
python quic_demo_client.py --scenario 3
```

**Configuración clave del servidor** (defaults):
- `max_data = 16,384 bytes` (límite total de la conexión)
- `max_stream_data = 4,096 bytes` (límite por stream)

**Qué verás en la consola**:
- Barra de progreso del envío de 100 KB
- El envío se ralentiza por el control de flujo

**Filtro Wireshark**: `quic.frame_type == 0x14 || quic.frame_type == 0x15`

**Qué buscar en Wireshark**:
- **DATA_BLOCKED** (0x14): El cliente no puede enviar más datos a nivel conexión
- **STREAM_DATA_BLOCKED** (0x15): El cliente no puede enviar más datos en un stream
- **MAX_DATA** (0x10): El servidor aumenta el límite de conexión
- **MAX_STREAM_DATA** (0x11): El servidor aumenta el límite del stream

> **Filtro alternativo** para ver TODO el control de flujo:
> `quic.frame_type == 0x10 || quic.frame_type == 0x11 || quic.frame_type == 0x14 || quic.frame_type == 0x15`

---

### Escenario 4: TLS 1.3 y Handshake

**Qué demuestra**: El handshake TLS 1.3 integrado en QUIC y la capacidad de descifrar el tráfico con secretos exportados.

**Ejecución**:
```powershell
# Terminal 1 (servidor):
python quic_demo_server.py -v

# Terminal 2 (cliente):
python quic_demo_client.py --scenario 4
```

**Qué verás en la consola**:
- Detalles del handshake: ALPN negociado, sesión reanudada, 0-RTT
- Confirmación de que `ssl-keys.log` fue generado
- Instrucciones para configurar Wireshark

**Filtro Wireshark**: `quic.frame_type == 0x06`

**Qué buscar en Wireshark**:
- Frames **CRYPTO** en los paquetes Initial y Handshake:
  - **ClientHello** (del cliente): cipher suites, extensiones, SNI
  - **ServerHello** (del servidor): cipher suite seleccionada
  - **EncryptedExtensions**, **Certificate**, **Finished**
- Con los secretos TLS configurados, todo el contenido será legible

---

### Escenario 5: Validación de Dirección (Retry Packets)

**Qué demuestra**: QUIC puede validar la dirección IP del cliente antes de completar el handshake, previniendo ataques de amplificación.

**Ejecución** (⚠ requiere reiniciar el servidor con `--retry`):
```powershell
# Terminal 1 (servidor con Retry activado):
python quic_demo_server.py --retry -v

# Terminal 2 (cliente):
python quic_demo_client.py --scenario 5
```

**Flujo de paquetes**:
```
Cliente                     Servidor
  │                            │
  │── Initial (sin token) ────►│  ← Paquete inicial del cliente
  │                            │
  │◄── Retry (con token) ─────│  ← Servidor exige validación
  │                            │
  │── Initial (con token) ────►│  ← Cliente reenvía con el token
  │                            │
  │◄── Handshake ─────────────│  ← Ahora sí acepta el handshake
```

**Filtro Wireshark**: `quic.long.packet_type`

**Qué buscar en Wireshark**:
- Paquete **Retry** del servidor (tipo 3 en QUIC v1) con un token cifrado
- El segundo paquete **Initial** del cliente incluye el token del Retry
- Comparar: sin `--retry`, el Initial va directo al Handshake

---

### Escenario 6: Migración de Conexión

**Qué demuestra**: QUIC puede sobrevivir cambios de red (WiFi → 4G) gracias al mecanismo de Connection ID.

**Ejecución**:
```powershell
# Terminal 1 (servidor):
python quic_demo_server.py -v

# Terminal 2 (cliente):
python quic_demo_client.py --scenario 6
```

**Qué verás en la consola**:
- Fase 1: Transmisión normal con CID original
- Fase 2: **Migración** — cambio de Connection ID
- Fase 3: Transmisión exitosa con nuevo CID (¡misma conexión!)

**Filtro Wireshark**: `quic.frame_type == 0x18 || quic.frame_type == 0x19`

**Qué buscar en Wireshark**:
- Frame **NEW_CONNECTION_ID** (0x18): El servidor proporciona nuevos CIDs
- Frame **RETIRE_CONNECTION_ID** (0x19): Se retiran los CIDs anteriores
- Los datos siguen fluyendo con el nuevo CID

---

### Escenario 7: Negociación de Versiones

**Qué demuestra**: Cuando un cliente envía una versión QUIC que el servidor no soporta, el servidor responde con las versiones que sí acepta.

**Ejecución**:
```powershell
# Terminal 1 (servidor corriendo):
python quic_demo_server.py -v

# Terminal 2 (script de versión inválida):
python version_nego_client.py
```

**Qué verás en la consola**:
- Paquete construido manualmente con versión `0x1A2B3C4D` (inválida)
- Hexdump del paquete enviado
- Respuesta del servidor con versiones soportadas (v1: `0x00000001`, v2: `0x6B3343CF`)

**Filtro Wireshark**: `quic.version == 0x00000000`

**Qué buscar en Wireshark**:
- Paquete **Version Negotiation** del servidor:
  - Versión: `0x00000000` (indica negociación)
  - Lista de versiones soportadas en el payload

---

### Escenario 8: Terminación Limpia

**Qué demuestra**: El cierre ordenado de una conexión QUIC con frame CONNECTION_CLOSE.

**Ejecución**:
```powershell
# Terminal 1 (servidor):
python quic_demo_server.py -v

# Terminal 2 (cliente):
python quic_demo_client.py --scenario 8
```

**Qué verás en la consola**:
- error_code: 0x00 (NO_ERROR)
- reason_phrase: "Laboratorio QUIC completado"

**Filtro Wireshark**: `quic.frame_type == 0x1c || quic.frame_type == 0x1d`

**Qué buscar en Wireshark**:
- Frame **CONNECTION_CLOSE**:
  - Transport Close (0x1C): Error a nivel transporte
  - Application Close (0x1D): Error a nivel aplicación
  - Error Code: 0 (sin error)
  - Reason Phrase legible

---

## 📊 Tabla Resumen de Filtros Wireshark

| # | Escenario | Filtro | Frames a observar |
|---|-----------|--------|-------------------|
| 1 | Multiplexación | `quic.stream.stream_id` | STREAM (múltiples IDs + Offsets) |
| 2 | Stream States | `quic.frame_type == 0x04` | RESET_STREAM (error_code=42) |
| 3 | Control Flujo | `quic.frame_type == 0x14 \|\| quic.frame_type == 0x15` | DATA_BLOCKED, STREAM_DATA_BLOCKED |
| 4 | TLS 1.3 | `quic.frame_type == 0x06` | CRYPTO (ClientHello, ServerHello) |
| 5 | Retry | `quic.long.packet_type` | Retry packet con token |
| 6 | Migración | `quic.frame_type == 0x18 \|\| quic.frame_type == 0x19` | NEW_CONNECTION_ID, RETIRE_CONNECTION_ID |
| 7 | Versiones | `quic.version == 0x00000000` | Version Negotiation packet |
| 8 | Terminación | `quic.frame_type == 0x1c \|\| quic.frame_type == 0x1d` | CONNECTION_CLOSE |

**Filtro general para ver TODO el tráfico QUIC**: `udp.port == 4433`

---

## 🔧 Solución de Problemas

### "No se encontró el certificado"
```powershell
python generate_certs.py
```

### "No se pudo conectar al servidor"
- Verificar que el servidor está corriendo en Terminal 1
- Verificar que el puerto 4433 no está siendo usado por otro proceso:
  ```powershell
  netstat -ano | findstr 4433
  ```

### "No veo tráfico en Wireshark"
- Asegurarse de capturar en la interfaz **loopback** (no en Ethernet/WiFi)
- Verificar el filtro de captura: `udp port 4433`

### "No puedo descifrar el tráfico QUIC"
- Verificar que `ssl-keys.log` existe y tiene contenido
- Verificar la ruta en Wireshark: Edit → Preferences → Protocols → TLS
- La ruta debe ser **absoluta** y el archivo debe existir ANTES de iniciar la captura
- Reiniciar la captura después de configurar el archivo de secretos

### "Error: WindowsSelectorEventLoopPolicy"
- Los scripts ya incluyen esta configuración para Windows
- Si usas Python 3.12+, asegúrate de tener aioquic actualizado

### "ProactorEventLoop no soporta datagram"
- Esto se soluciona automáticamente en los scripts (usan SelectorEventLoop en Windows)

---

## 📁 Estructura de Archivos

```
quic_lab/
├── generate_certs.py          # Genera certificados TLS autofirmados
├── quic_demo_server.py        # Servidor QUIC (echo con logging detallado)
├── quic_demo_client.py        # Cliente QUIC (8 escenarios didácticos)
├── version_nego_client.py     # Script para forzar Version Negotiation
├── README_LAB.md              # Esta guía
├── certs/                     # (generado por generate_certs.py)
│   ├── server_cert.pem
│   └── server_key.pem
└── ssl-keys.log               # (generado al ejecutar, para Wireshark)
```

---

## 📚 Referencias

- [RFC 9000 — QUIC: A UDP-Based Multiplexed and Secure Transport](https://datatracker.ietf.org/doc/html/rfc9000)
- [RFC 9001 — Using TLS to Secure QUIC](https://datatracker.ietf.org/doc/html/rfc9001)
- [RFC 9369 — QUIC Version 2](https://datatracker.ietf.org/doc/html/rfc9369)
- [aioquic Documentation](https://aioquic.readthedocs.io/)
- [Wireshark QUIC Wiki](https://wiki.wireshark.org/QUIC)
