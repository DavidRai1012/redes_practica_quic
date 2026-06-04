#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
version_nego_client.py — Cliente de Negociación de Versión QUIC.

Envía un paquete UDP crudo con una versión QUIC inválida (0x1a2b3c4d) a un
servidor QUIC para forzar una respuesta de Negociación de Versión (Version
Negotiation). Esto demuestra el mecanismo por el cual un servidor QUIC informa
al cliente qué versiones del protocolo soporta.

No requiere aioquic — solo usa sockets UDP estándar.

Autor: Laboratorio QUIC
"""

import sys
import os
import socket
import struct
import argparse

# ──────────────────────────────────────────────
# Códigos de color ANSI para salida enriquecida
# ──────────────────────────────────────────────
GREEN   = '\033[92m'
RED     = '\033[91m'
CYAN    = '\033[96m'
YELLOW  = '\033[93m'
MAGENTA = '\033[95m'
BOLD    = '\033[1m'
RESET   = '\033[0m'

# ──────────────────────────────────────────────
# Constantes del protocolo QUIC
# ──────────────────────────────────────────────
VERSION_INVALIDA       = 0x1A2B3C4D   # Versión deliberadamente inválida
TAMANO_MINIMO_INITIAL  = 1200          # Tamaño mínimo de un paquete Initial QUIC (RFC 9000 §14.1)
BYTE_CABECERA_LARGA    = 0xC0         # Cabecera larga: Form=1 (bit 7), Fixed=1 (bit 6)
LONGITUD_CID           = 8            # Longitud de los Connection IDs (bytes)
TIMEOUT_SEGUNDOS       = 3            # Tiempo de espera para la respuesta


def imprimir_banner() -> None:
    """Imprime el banner inicial del cliente de negociación de versión."""
    print(f"\n{BOLD}{MAGENTA}{'═' * 66}{RESET}")
    print(f"{BOLD}{MAGENTA}  📡  Cliente de Negociación de Versión QUIC — Laboratorio QUIC{RESET}")
    print(f"{BOLD}{MAGENTA}{'═' * 66}{RESET}\n")


def codificar_varint(valor: int) -> bytes:
    """
    Codifica un entero como un QUIC Variable-Length Integer (RFC 9000 §16).

    QUIC usa un esquema de longitud variable donde los 2 bits más
    significativos del primer byte indican la longitud total:
      00 → 1 byte  (6 bits útiles, máximo 63)
      01 → 2 bytes (14 bits útiles, máximo 16383)
      10 → 4 bytes (30 bits útiles)
      11 → 8 bytes (62 bits útiles)

    Parámetros:
        valor: El entero a codificar (debe ser ≥ 0).

    Retorna:
        bytes: La representación en varint de QUIC.
    """
    if valor <= 63:
        # 1 byte: prefijo 00
        return struct.pack("!B", valor)
    elif valor <= 16383:
        # 2 bytes: prefijo 01
        return struct.pack("!H", 0x4000 | valor)
    elif valor <= 1073741823:
        # 4 bytes: prefijo 10
        return struct.pack("!I", 0x80000000 | valor)
    else:
        # 8 bytes: prefijo 11
        return struct.pack("!Q", 0xC000000000000000 | valor)


def construir_paquete_initial() -> tuple:
    """
    Construye un paquete QUIC Initial con versión inválida.

    La estructura de un paquete QUIC Long Header (RFC 9000 §17.2):
      ┌──────────────────────────────────────────────────┐
      │ Primer byte (1B): Form=1, Fixed=1, Type, etc.   │
      │ Versión (4B): Versión del protocolo QUIC         │
      │ DCID Len (1B) + DCID (variable)                 │
      │ SCID Len (1B) + SCID (variable)                 │
      │ [Para Initial] Token Len (varint) + Token        │
      │ Longitud del payload (varint)                    │
      │ Payload (frames cifrados o relleno)              │
      └──────────────────────────────────────────────────┘

    Retorna:
        tuple: (paquete_bytes, dcid_bytes, scid_bytes)
    """
    # ── Generar Connection IDs aleatorios ──
    dcid = os.urandom(LONGITUD_CID)
    scid = os.urandom(LONGITUD_CID)

    print(f"{YELLOW}[Paso 1/3]{RESET} {GREEN}Construyendo paquete QUIC Initial con versión inválida...{RESET}")
    print(f"  {CYAN}ℹ  Estructura del paquete (Long Header, RFC 9000 §17.2):{RESET}")
    print()

    # ── Primer byte: cabecera larga ──
    primer_byte = BYTE_CABECERA_LARGA
    print(f"  {CYAN}  • Primer byte        : 0x{primer_byte:02X}  (Form=1, Fixed=1 → cabecera larga){RESET}")

    # ── Versión (4 bytes, big-endian) ──
    version_bytes = struct.pack("!I", VERSION_INVALIDA)
    print(f"  {CYAN}  • Versión (inválida)  : 0x{VERSION_INVALIDA:08X}{RESET}")

    # ── DCID (Destination Connection ID) ──
    dcid_len_byte = struct.pack("!B", LONGITUD_CID)
    print(f"  {CYAN}  • DCID longitud       : {LONGITUD_CID} bytes{RESET}")
    print(f"  {CYAN}  • DCID valor          : {dcid.hex()}{RESET}")

    # ── SCID (Source Connection ID) ──
    scid_len_byte = struct.pack("!B", LONGITUD_CID)
    print(f"  {CYAN}  • SCID longitud       : {LONGITUD_CID} bytes{RESET}")
    print(f"  {CYAN}  • SCID valor          : {scid.hex()}{RESET}")

    # ── Token (vacío para este paquete de prueba) ──
    token_len = codificar_varint(0)
    print(f"  {CYAN}  • Token longitud      : 0 (sin token){RESET}")

    # ── Calcular la cabecera hasta aquí para saber cuánto relleno necesitamos ──
    cabecera = (
        struct.pack("!B", primer_byte) +
        version_bytes +
        dcid_len_byte + dcid +
        scid_len_byte + scid +
        token_len
    )

    # Necesitamos que el paquete total tenga al menos TAMANO_MINIMO_INITIAL bytes.
    # La cabecera actual no incluye el campo "Length" ni el payload.
    # Usamos un varint de 2 bytes para el campo Length.
    tamano_varint_length = 2  # Suficiente para nuestro payload
    tamano_payload = TAMANO_MINIMO_INITIAL - len(cabecera) - tamano_varint_length

    if tamano_payload < 0:
        tamano_payload = 0

    # ── Campo Length (varint): indica el tamaño del payload ──
    length_field = codificar_varint(tamano_payload)
    print(f"  {CYAN}  • Longitud payload    : {tamano_payload} bytes (relleno con ceros){RESET}")

    # ── Payload: relleno de ceros (simula un paquete Initial mínimo) ──
    payload = b'\x00' * tamano_payload

    # ── Ensamblar el paquete completo ──
    paquete = cabecera + length_field + payload
    print(f"  {CYAN}  • Tamaño total paquete: {len(paquete)} bytes{RESET}")
    print(f"  {GREEN}  ✔  Paquete construido correctamente.{RESET}\n")

    return paquete, dcid, scid


def mostrar_volcado_hex(datos: bytes, cantidad: int = 40) -> None:
    """
    Muestra un volcado hexadecimal de los primeros N bytes de los datos.

    Parámetros:
        datos: Los bytes a mostrar.
        cantidad: Número máximo de bytes a mostrar.
    """
    muestra = datos[:cantidad]
    print(f"  {MAGENTA}Volcado hexadecimal (primeros {cantidad} bytes):{RESET}")

    # ── Mostrar en filas de 16 bytes ──
    for i in range(0, len(muestra), 16):
        fila = muestra[i:i + 16]
        hex_str = ' '.join(f'{b:02x}' for b in fila)
        ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in fila)
        print(f"  {CYAN}  {i:04x}:  {hex_str:<48s}  |{ascii_str}|{RESET}")
    print()


def enviar_paquete(host: str, puerto: int, paquete: bytes) -> bytes | None:
    """
    Envía el paquete UDP al servidor y espera una respuesta.

    Parámetros:
        host: Dirección del servidor QUIC.
        puerto: Puerto UDP del servidor QUIC.
        paquete: Los bytes del paquete a enviar.

    Retorna:
        bytes | None: La respuesta del servidor, o None si hubo timeout.
    """
    print(f"{YELLOW}[Paso 2/3]{RESET} {GREEN}Enviando paquete a {host}:{puerto} vía UDP...{RESET}")
    mostrar_volcado_hex(paquete)

    info = socket.getaddrinfo(host, puerto, type=socket.SOCK_DGRAM)[0]
    familia, tipo, proto, _, _ = info
    sock = socket.socket(familia, tipo, proto)
    sock.settimeout(TIMEOUT_SEGUNDOS)

    try:
        sock.sendto(paquete, info[4])
        print(f"  {GREEN}✔  Paquete enviado ({len(paquete)} bytes).{RESET}")
        print(f"  {CYAN}ℹ  Esperando respuesta del servidor (timeout: {TIMEOUT_SEGUNDOS}s)...{RESET}\n")

        respuesta, direccion = sock.recvfrom(65535)
        print(f"  {GREEN}✔  ¡Respuesta recibida! {len(respuesta)} bytes desde {direccion}{RESET}\n")
        return respuesta

    except socket.timeout:
        print(f"  {RED}⏱  Tiempo de espera agotado ({TIMEOUT_SEGUNDOS} segundos).{RESET}")
        print(f"  {YELLOW}   Posibles causas:{RESET}")
        print(f"  {YELLOW}   • El servidor QUIC no está ejecutándose en {host}:{puerto}{RESET}")
        print(f"  {YELLOW}   • Un firewall está bloqueando el tráfico UDP{RESET}")
        print(f"  {YELLOW}   • El servidor no respondió a la versión inválida{RESET}\n")
        return None

    except OSError as e:
        print(f"  {RED}❌  Error de red: {e}{RESET}\n")
        return None

    finally:
        sock.close()


def parsear_version_negotiation(respuesta: bytes) -> None:
    """
    Parsea y muestra el contenido de un paquete de Negociación de Versión.

    Estructura de Version Negotiation (RFC 9000 §17.2.1):
      ┌──────────────────────────────────────────────────┐
      │ Primer byte (1B): Valor aleatorio del servidor   │
      │ Versión (4B): 0x00000000 (indica VN)             │
      │ DCID Len (1B) + DCID                             │
      │ SCID Len (1B) + SCID                             │
      │ Versiones soportadas (4B cada una, hasta el fin) │
      └──────────────────────────────────────────────────┘

    Parámetros:
        respuesta: Los bytes de la respuesta del servidor.
    """
    print(f"{YELLOW}[Paso 3/3]{RESET} {GREEN}Parseando paquete de Negociación de Versión...{RESET}")
    print(f"  {CYAN}ℹ  Estructura según RFC 9000 §17.2.1:{RESET}\n")

    posicion = 0

    # ── Primer byte (aleatorio, no tiene significado específico) ──
    primer_byte = respuesta[posicion]
    posicion += 1
    print(f"  {CYAN}  • Primer byte (aleatorio): 0x{primer_byte:02X}{RESET}")

    # ── Versión (4 bytes): debe ser 0x00000000 para Version Negotiation ──
    version = struct.unpack("!I", respuesta[posicion:posicion + 4])[0]
    posicion += 4

    if version == 0x00000000:
        print(f"  {GREEN}  • Versión: 0x{version:08X}  ✔ (Confirmado: Version Negotiation){RESET}")
    else:
        print(f"  {RED}  • Versión: 0x{version:08X}  ✘ (Esperado: 0x00000000){RESET}")
        print(f"  {RED}    ⚠  Esto NO parece ser un paquete de Version Negotiation.{RESET}\n")
        return

    # ── DCID del paquete de respuesta (corresponde al SCID que enviamos) ──
    dcid_len = respuesta[posicion]
    posicion += 1
    dcid = respuesta[posicion:posicion + dcid_len]
    posicion += dcid_len
    print(f"  {CYAN}  • DCID longitud: {dcid_len} bytes{RESET}")
    print(f"  {CYAN}  • DCID valor   : {dcid.hex()}{RESET}")

    # ── SCID del paquete de respuesta (corresponde al DCID que enviamos) ──
    scid_len = respuesta[posicion]
    posicion += 1
    scid = respuesta[posicion:posicion + scid_len]
    posicion += scid_len
    print(f"  {CYAN}  • SCID longitud: {scid_len} bytes{RESET}")
    print(f"  {CYAN}  • SCID valor   : {scid.hex()}{RESET}")
    print()

    # ── Versiones soportadas (el resto del paquete, en bloques de 4 bytes) ──
    bytes_restantes = respuesta[posicion:]

    if len(bytes_restantes) == 0:
        print(f"  {YELLOW}  ⚠  No se encontraron versiones soportadas en la respuesta.{RESET}\n")
        return

    if len(bytes_restantes) % 4 != 0:
        print(f"  {YELLOW}  ⚠  Los bytes restantes ({len(bytes_restantes)}) no son múltiplo de 4.{RESET}")
        print(f"  {YELLOW}     La respuesta podría estar malformada.{RESET}\n")

    # ── Diccionario de versiones QUIC conocidas para mostrar nombres legibles ──
    versiones_conocidas = {
        0x00000001: "QUIC v1 (RFC 9000)",
        0x6B3343CF: "QUIC v2 (RFC 9369)",
        0xFF000000: "Borrador (draft) genérico",
        0x51474F00: "QUIC de Google (gQUIC)",
    }

    # Agregar borradores comunes (draft-29 a draft-34)
    for borrador in range(20, 50):
        versiones_conocidas[0xFF000000 | borrador] = f"draft-{borrador}"

    num_versiones = len(bytes_restantes) // 4
    print(f"  {BOLD}{GREEN}📋 Versiones soportadas por el servidor ({num_versiones}):{RESET}")
    print(f"  {MAGENTA}{'─' * 52}{RESET}")

    for i in range(num_versiones):
        ver = struct.unpack("!I", bytes_restantes[i * 4:(i + 1) * 4])[0]
        nombre = versiones_conocidas.get(ver, "Desconocida / Propietaria")
        print(f"  {CYAN}    [{i + 1}] 0x{ver:08X}  →  {nombre}{RESET}")

    print(f"  {MAGENTA}{'─' * 52}{RESET}")
    print()
    print(f"  {GREEN}💡 El servidor rechazó nuestra versión 0x{VERSION_INVALIDA:08X} y nos indicó{RESET}")
    print(f"  {GREEN}   las versiones que sí soporta. El cliente real debería{RESET}")
    print(f"  {GREEN}   reintentar la conexión usando una de estas versiones.{RESET}\n")

    # ── Volcado hexadecimal de la respuesta completa ──
    print(f"  {MAGENTA}Volcado hexadecimal de la respuesta completa ({len(respuesta)} bytes):{RESET}")
    for i in range(0, len(respuesta), 16):
        fila = respuesta[i:i + 16]
        hex_str = ' '.join(f'{b:02x}' for b in fila)
        ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in fila)
        print(f"  {CYAN}  {i:04x}:  {hex_str:<48s}  |{ascii_str}|{RESET}")
    print()


def configurar_argumentos() -> argparse.Namespace:
    """
    Configura el parser de argumentos de línea de comandos.

    Retorna:
        argparse.Namespace: Los argumentos parseados.
    """
    parser = argparse.ArgumentParser(
        description="Cliente de Negociación de Versión QUIC — "
                    "Envía un paquete con versión inválida para descubrir "
                    "las versiones soportadas por el servidor.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            f"Ejemplos de uso:\n"
            f"  python version_nego_client.py\n"
            f"  python version_nego_client.py --host 192.168.1.10 --port 8443\n"
        ),
    )
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Dirección del servidor QUIC (por defecto: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=4433,
        help="Puerto UDP del servidor QUIC (por defecto: 4433)",
    )
    return parser.parse_args()


def main() -> None:
    """Punto de entrada principal del cliente de negociación de versión."""
    # Habilitar secuencias ANSI en la terminal de Windows
    if sys.platform == "win32":
        os.system("")
        sys.stdout.reconfigure(encoding='utf-8')

    args = configurar_argumentos()

    imprimir_banner()

    print(f"  {CYAN}ℹ  Objetivo: forzar una respuesta de Version Negotiation (VN).{RESET}")
    print(f"  {CYAN}   Cuando un servidor QUIC recibe un paquete con una versión que{RESET}")
    print(f"  {CYAN}   no soporta, DEBE responder con un paquete VN listando las{RESET}")
    print(f"  {CYAN}   versiones que sí acepta (RFC 9000 §6.1).{RESET}")
    print(f"  {CYAN}   Usaremos la versión inválida: 0x{VERSION_INVALIDA:08X}{RESET}\n")

    # Paso 1: Construir el paquete
    paquete, dcid_enviado, scid_enviado = construir_paquete_initial()

    # Paso 2: Enviar y recibir
    respuesta = enviar_paquete(args.host, args.port, paquete)

    if respuesta is None:
        print(f"{BOLD}{RED}  ❌  No se recibió respuesta del servidor.{RESET}")
        print(f"{YELLOW}  💡 Inicia un servidor QUIC en {args.host}:{args.port} e intenta de nuevo.{RESET}")
        print(f"{YELLOW}     Ejemplo con aioquic:{RESET}")
        print(f"{CYAN}     python -m aioquic.tools.http3_server --certificate certs/server_cert.pem "
              f"--private-key certs/server_key.pem --host {args.host} --port {args.port}{RESET}\n")
        sys.exit(1)

    # Paso 3: Parsear la respuesta
    if len(respuesta) < 7:
        print(f"  {RED}❌  La respuesta es demasiado corta ({len(respuesta)} bytes) para ser{RESET}")
        print(f"  {RED}     un paquete de Version Negotiation válido.{RESET}\n")
        sys.exit(1)

    parsear_version_negotiation(respuesta)

    print(f"{BOLD}{GREEN}  ✅  ¡Negociación de versión completada exitosamente!{RESET}\n")


if __name__ == "__main__":
    main()
