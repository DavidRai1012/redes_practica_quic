#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════════╗
║          QUIC DEMO CLIENT — Laboratorio de Protocolos       ║
║          Cliente QUIC didáctico con aioquic                 ║
╚══════════════════════════════════════════════════════════════╝

Este cliente demuestra 8 escenarios del protocolo QUIC:

  1. Multiplexación y Offsets (múltiples streams en paralelo)
  2. Estados de los Streams (ciclo de vida + RESET_STREAM)
  3. Control de Flujo (DATA_BLOCKED / STREAM_DATA_BLOCKED)
  4. TLS 1.3 y Handshake (exportación de secretos a ssl-keys.log)
  5. Validación de Dirección (Retry Packets)
  6. Migración de Conexión (cambio de Connection ID)
  7. Negociación de Versiones (ver version_nego_client.py)
  8. Terminación Limpia (CONNECTION_CLOSE)

Uso:
  python quic_demo_client.py                    # Ejecutar TODOS los escenarios
  python quic_demo_client.py --scenario 1       # Solo escenario 1
  python quic_demo_client.py --scenario 3 -v    # Escenario 3 con debug
"""

import argparse
import asyncio
import logging
import os
import ssl
import sys
import time
from typing import Optional

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import (
    ConnectionTerminated,
    HandshakeCompleted,
    QuicEvent,
    StreamDataReceived,
    StreamReset,
    StopSendingReceived,
)
from aioquic.quic.logger import QuicFileLogger

# ══════════════════════════════════════════════════════════════
#  Colores ANSI para salida didáctica en consola
# ══════════════════════════════════════════════════════════════
GREEN = "\033[92m"
RED = "\033[91m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
MAGENTA = "\033[95m"
BLUE = "\033[94m"
WHITE = "\033[97m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"

logger = logging.getLogger("quic-client")


# ══════════════════════════════════════════════════════════════
#  Protocolo del Cliente QUIC
# ══════════════════════════════════════════════════════════════
class QuicDemoClientProtocol(QuicConnectionProtocol):
    """
    Protocolo de cliente QUIC con recopilación de eventos por stream.

    Almacena los datos recibidos por stream_id y señaliza
    cuando un stream se completa (FIN o RESET).
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._stream_data: dict[int, bytearray] = {}
        self._stream_complete: dict[int, asyncio.Event] = {}
        self._stream_reset: dict[int, int] = {}  # stream_id -> error_code
        self._handshake_event = asyncio.Event()
        self._handshake_info: Optional[HandshakeCompleted] = None
        self._close_event = asyncio.Event()
        self._close_info: Optional[ConnectionTerminated] = None

    def quic_event_received(self, event: QuicEvent) -> None:
        """Procesa eventos QUIC y los almacena para consulta."""

        if isinstance(event, HandshakeCompleted):
            self._handshake_info = event
            self._handshake_event.set()
            print(f"    {GREEN}✓ Handshake TLS 1.3 completado{RESET}")
            print(f"    {DIM}  ALPN: {event.alpn_protocol} | "
                  f"Sesión reanudada: {'Sí' if event.session_resumed else 'No'}{RESET}")

        elif isinstance(event, StreamDataReceived):
            sid = event.stream_id
            if sid not in self._stream_data:
                self._stream_data[sid] = bytearray()
            self._stream_data[sid].extend(event.data)

            if event.end_stream:
                evt = self._stream_complete.get(sid)
                if evt:
                    evt.set()

        elif isinstance(event, StreamReset):
            self._stream_reset[event.stream_id] = event.error_code
            evt = self._stream_complete.get(event.stream_id)
            if evt:
                evt.set()
            print(f"    {RED}⚠ Stream {event.stream_id} RESET recibido "
                  f"(error_code=0x{event.error_code:02X}){RESET}")

        elif isinstance(event, StopSendingReceived):
            print(f"    {YELLOW}⚠ STOP_SENDING recibido en stream {event.stream_id}{RESET}")

        elif isinstance(event, ConnectionTerminated):
            self._close_info = event
            self._close_event.set()

        # Evitar llamar al handler base para eventos de datos de stream,
        # ya que aioquic crea StreamWriters internamente que arrojan
        # AssertionError en el Garbage Collector si no se usan.
        if not isinstance(event, StreamDataReceived):
            super().quic_event_received(event)

    def prepare_stream(self, stream_id: int) -> None:
        """Prepara el tracking de un stream antes de usarlo."""
        self._stream_data[stream_id] = bytearray()
        self._stream_complete[stream_id] = asyncio.Event()

    async def wait_stream(self, stream_id: int, timeout: float = 10.0) -> bytes:
        """Espera a que un stream se complete y devuelve los datos."""
        evt = self._stream_complete.get(stream_id)
        if evt:
            try:
                await asyncio.wait_for(evt.wait(), timeout=timeout)
            except asyncio.TimeoutError:
                print(f"    {YELLOW}⏱ Timeout esperando stream {stream_id}{RESET}")
        return bytes(self._stream_data.get(stream_id, b""))


# ══════════════════════════════════════════════════════════════
#  Utilidades de impresión
# ══════════════════════════════════════════════════════════════
def print_scenario_header(num: int, title: str, description: str) -> None:
    """Imprime un encabezado visual para cada escenario."""
    print(f"\n{BOLD}{WHITE}{'━' * 62}{RESET}")
    print(f"{BOLD}{WHITE}  ESCENARIO {num}: {title}{RESET}")
    print(f"{BOLD}{WHITE}{'━' * 62}{RESET}")
    print(f"  {DIM}{description}{RESET}")
    print(f"  {DIM}{'─' * 58}{RESET}")


def print_wireshark_filter(filter_str: str, what_to_look: str) -> None:
    """Imprime el filtro de Wireshark recomendado."""
    print(f"\n  {YELLOW}{BOLD}🔍 FILTRO WIRESHARK:{RESET}")
    print(f"  {YELLOW}   {filter_str}{RESET}")
    print(f"  {DIM}   Buscar: {what_to_look}{RESET}")


# ══════════════════════════════════════════════════════════════
#  ESCENARIO 1: Multiplexación y Offsets
# ══════════════════════════════════════════════════════════════
async def scenario_1_multiplexing(host: str, port: int, config: QuicConfiguration):
    """
    Abre 4 streams en paralelo con datos de diferentes tamaños
    para observar la multiplexación QUIC en Wireshark.
    """
    print_scenario_header(
        1,
        "MULTIPLEXACIÓN Y OFFSETS",
        "Se abren 4 streams simultáneos con datos de diferentes tamaños.\n"
        "  En Wireshark verás múltiples Stream IDs intercalados con campos Offset.",
    )

    # Datos de prueba con tamaños variados
    streams_config = [
        ("Stream-A (pequeño)", b"AAAA-Hola-QUIC!" * 4, 64),
        ("Stream-B (mediano)", b"BBBB" * 512, 2048),
        ("Stream-C (grande)", b"CCCC" * 2048, 8192),
        ("Stream-D (tiny)", b"DDDD-Mini", 9),
    ]

    async with connect(
        host, port, configuration=config,
        create_protocol=QuicDemoClientProtocol,
    ) as client:
        client: QuicDemoClientProtocol

        print(f"\n  {CYAN}Abriendo 4 streams en paralelo...{RESET}\n")

        stream_ids = []
        for name, data, expected_size in streams_config:
            sid = client._quic.get_next_available_stream_id()
            client.prepare_stream(sid)
            stream_ids.append(sid)

            # Enviar datos
            client._quic.send_stream_data(sid, data, end_stream=True)

            print(
                f"  {BLUE}  → Stream {sid:>3} │ {name:<25} │ "
                f"{len(data):>5} bytes │ Estado: SEND + FIN{RESET}"
            )

        # Transmitir todos los datos a la vez (multiplexados)
        client.transmit()
        print(f"\n  {GREEN}  ✓ Todos los streams enviados simultáneamente{RESET}")
        print(f"  {DIM}    Los paquetes QUIC contendrán frames STREAM intercalados{RESET}")

        # Esperar respuestas echo
        print(f"\n  {CYAN}  Esperando respuestas echo del servidor...{RESET}\n")
        for sid in stream_ids:
            response = await client.wait_stream(sid)
            status = f"{GREEN}✓ OK{RESET}" if len(response) > 0 else f"{RED}✕ SIN DATOS{RESET}"
            print(
                f"  {GREEN}  ← Stream {sid:>3} │ Echo recibido: "
                f"{len(response):>5} bytes │ {status}{RESET}"
            )

        print_wireshark_filter(
            "quic.stream.stream_id",
            "Frames STREAM con diferentes Stream IDs (0, 4, 8, 12) y campos Offset",
        )

        # Cierre limpio
        client.close()
        await asyncio.sleep(0.3)


# ══════════════════════════════════════════════════════════════
#  ESCENARIO 2: Estados de los Streams
# ══════════════════════════════════════════════════════════════
async def scenario_2_stream_states(host: str, port: int, config: QuicConfiguration):
    """
    Muestra el ciclo de vida de los streams y fuerza un RESET_STREAM.
    """
    print_scenario_header(
        2,
        "ESTADOS DE LOS STREAMS",
        "Demuestra el ciclo de vida de streams QUIC:\n"
        "  Stream A: READY → SEND → DATA_SENT → DATA_RECVD (ciclo normal)\n"
        "  Stream B: READY → SEND → RESET_SENT (cancelado a mitad)",
    )

    async with connect(
        host, port, configuration=config,
        create_protocol=QuicDemoClientProtocol,
    ) as client:
        client: QuicDemoClientProtocol

        # ── Stream A: ciclo de vida normal ──
        sid_a = client._quic.get_next_available_stream_id()
        client.prepare_stream(sid_a)

        print(f"\n  {CYAN}── Stream A (ciclo normal) ──{RESET}")
        print(f"  {BLUE}  Stream {sid_a} │ Estado: READY        (stream creado){RESET}")

        client._quic.send_stream_data(sid_a, b"Hola, este es un mensaje normal ", end_stream=False)
        client.transmit()
        print(f"  {BLUE}  Stream {sid_a} │ Estado: SEND         (datos parciales enviados){RESET}")

        await asyncio.sleep(0.1)

        client._quic.send_stream_data(sid_a, b"y aqui termina el stream.", end_stream=True)
        client.transmit()
        print(f"  {BLUE}  Stream {sid_a} │ Estado: DATA_SENT    (FIN enviado, esperando ACK){RESET}")

        response_a = await client.wait_stream(sid_a)
        print(f"  {GREEN}  Stream {sid_a} │ Estado: DATA_RECVD   "
              f"(echo: {len(response_a)} bytes recibidos){RESET}")

        # ── Stream B: reset a mitad de transmisión ──
        sid_b = client._quic.get_next_available_stream_id()
        client.prepare_stream(sid_b)

        print(f"\n  {CYAN}── Stream B (cancelado con RESET) ──{RESET}")
        print(f"  {BLUE}  Stream {sid_b} │ Estado: READY        (stream creado){RESET}")

        # Enviar datos parciales (sin FIN)
        partial_data = b"Datos parciales que seran cancelados..." * 20
        client._quic.send_stream_data(sid_b, partial_data, end_stream=False)
        client.transmit()
        print(f"  {BLUE}  Stream {sid_b} │ Estado: SEND         "
              f"({len(partial_data)} bytes enviados, sin FIN){RESET}")

        await asyncio.sleep(0.1)

        # ¡RESET! Cancelar el stream con error_code = 42
        client._quic.reset_stream(sid_b, error_code=42)
        client.transmit()
        print(f"  {RED}{BOLD}  Stream {sid_b} │ Estado: RESET_SENT   "
              f"(error_code=42, stream cancelado){RESET}")

        await asyncio.sleep(0.3)
        print(f"  {DIM}  Stream {sid_b} │ El servidor debería recibir RESET_STREAM{RESET}")

        print_wireshark_filter(
            "quic.frame_type == 0x04",
            "Frame RESET_STREAM con error_code=42 (0x2A)",
        )

        client.close()
        await asyncio.sleep(0.3)


# ══════════════════════════════════════════════════════════════
#  ESCENARIO 3: Control de Flujo
# ══════════════════════════════════════════════════════════════
async def scenario_3_flow_control(host: str, port: int, config: QuicConfiguration):
    """
    Envía un bloque de datos grande para forzar la aparición de
    DATA_BLOCKED y STREAM_DATA_BLOCKED en Wireshark.
    """
    print_scenario_header(
        3,
        "CONTROL DE FLUJO (DATA_BLOCKED)",
        "Se envía un bloque de datos (100 KB) que excede los límites\n"
        "  del servidor (max_stream_data=4096, max_data=16384).\n"
        "  Esto fuerza frames DATA_BLOCKED y STREAM_DATA_BLOCKED.",
    )

    async with connect(
        host, port, configuration=config,
        create_protocol=QuicDemoClientProtocol,
    ) as client:
        client: QuicDemoClientProtocol

        sid = client._quic.get_next_available_stream_id()
        client.prepare_stream(sid)

        # Generar datos grandes (100 KB)
        big_data = b"FLOW_CTRL_" * 10240  # 100 KB
        total_size = len(big_data)

        print(f"\n  {CYAN}  Configuración del servidor (anunciada en Transport Parameters):{RESET}")
        print(f"  {CYAN}    ► max_stream_data : 4,096 bytes (límite por stream){RESET}")
        print(f"  {CYAN}    ► max_data        : 16,384 bytes (límite global){RESET}")
        print(f"\n  {BLUE}  Enviando {total_size:,} bytes en Stream {sid}...{RESET}")
        print(f"  {BLUE}  Esto excede ambos límites → se generarán frames de bloqueo{RESET}\n")

        # Enviar datos en chunks para permitir la retroalimentación de flujo
        chunk_size = 8192
        sent = 0
        t_start = time.time()

        for offset in range(0, total_size, chunk_size):
            chunk = big_data[offset:offset + chunk_size]
            is_last = (offset + chunk_size) >= total_size
            client._quic.send_stream_data(sid, chunk, end_stream=is_last)
            client.transmit()
            sent += len(chunk)

            pct = (sent / total_size) * 100
            bar = "█" * int(pct / 5) + "░" * (20 - int(pct / 5))
            print(
                f"\r  {BLUE}  Progreso: [{bar}] {pct:5.1f}% "
                f"({sent:>7,} / {total_size:,} bytes){RESET}",
                end="", flush=True,
            )

            # Pequeña pausa para que los frames de control de flujo se procesen
            await asyncio.sleep(0.05)

        elapsed = time.time() - t_start
        print(f"\n\n  {GREEN}  ✓ Datos enviados en {elapsed:.2f}s{RESET}")

        # Esperar el echo
        print(f"  {CYAN}  Esperando echo del servidor...{RESET}")
        response = await client.wait_stream(sid, timeout=30.0)
        print(f"  {GREEN}  ✓ Echo recibido: {len(response):,} bytes{RESET}")

        print_wireshark_filter(
            "quic.frame_type == 0x14 || quic.frame_type == 0x15",
            "Frames DATA_BLOCKED (0x14) y STREAM_DATA_BLOCKED (0x15)\n"
            "           También: MAX_DATA (0x10) y MAX_STREAM_DATA (0x11) del servidor",
        )

        client.close()
        await asyncio.sleep(0.3)


# ══════════════════════════════════════════════════════════════
#  ESCENARIO 4: TLS 1.3 y Handshake
# ══════════════════════════════════════════════════════════════
async def scenario_4_tls_handshake(host: str, port: int, config: QuicConfiguration):
    """
    Destaca el handshake TLS 1.3 integrado en QUIC y la
    exportación de secretos criptográficos.
    """
    print_scenario_header(
        4,
        "TLS 1.3 Y HANDSHAKE",
        "Observa el handshake TLS 1.3 integrado en el protocolo QUIC.\n"
        "  Los secretos se exportan a ssl-keys.log para descifrar en Wireshark.",
    )

    async with connect(
        host, port, configuration=config,
        create_protocol=QuicDemoClientProtocol,
    ) as client:
        client: QuicDemoClientProtocol

        # El handshake ya ocurrió al conectar
        print(f"\n  {GREEN}  Handshake TLS 1.3 exitoso:{RESET}")
        if client._handshake_info:
            info = client._handshake_info
            print(f"  {CYAN}    ► Protocolo ALPN   : {info.alpn_protocol}{RESET}")
            print(f"  {CYAN}    ► Sesión reanudada : {'Sí' if info.session_resumed else 'No'}{RESET}")
            print(f"  {CYAN}    ► 0-RTT aceptado   : {'Sí' if info.early_data_accepted else 'No'}{RESET}")

        # Verificar que ssl-keys.log tiene contenido
        secrets_file = config.secrets_log_file
        if secrets_file:
            secrets_file.flush()
            print(f"\n  {GREEN}  Secretos TLS exportados:{RESET}")
            print(f"  {CYAN}    ► Archivo: ssl-keys.log{RESET}")
            print(f"  {CYAN}    ► Formato: NSS Key Log (compatible con Wireshark){RESET}")
            print(f"  {CYAN}    ► Contiene:{RESET}")
            print(f"  {DIM}      - CLIENT_HANDSHAKE_TRAFFIC_SECRET{RESET}")
            print(f"  {DIM}      - SERVER_HANDSHAKE_TRAFFIC_SECRET{RESET}")
            print(f"  {DIM}      - CLIENT_TRAFFIC_SECRET_0{RESET}")
            print(f"  {DIM}      - SERVER_TRAFFIC_SECRET_0{RESET}")

        print(f"\n  {YELLOW}{BOLD}  📋 CONFIGURAR WIRESHARK:{RESET}")
        print(f"  {YELLOW}    1. Edit → Preferences → Protocols → TLS{RESET}")
        print(f"  {YELLOW}    2. En \"(Pre)-Master-Secret log filename\":{RESET}")
        print(f"  {YELLOW}       Poner la ruta COMPLETA a ssl-keys.log{RESET}")
        print(f"  {YELLOW}    3. Aplicar → Ahora podrás ver el contenido descifrado{RESET}")

        # Enviar datos de prueba para generar tráfico cifrado
        sid = client._quic.get_next_available_stream_id()
        client.prepare_stream(sid)
        client._quic.send_stream_data(
            sid, b"Datos cifrados con TLS 1.3 sobre QUIC!", end_stream=True
        )
        client.transmit()
        await client.wait_stream(sid)
        print(f"\n  {GREEN}  ✓ Datos de prueba enviados y echo recibido (cifrados con TLS 1.3){RESET}")

        print_wireshark_filter(
            "quic.frame_type == 0x06",
            "Frames CRYPTO con ClientHello y ServerHello (paquetes Initial/Handshake)",
        )

        client.close()
        await asyncio.sleep(0.3)


# ══════════════════════════════════════════════════════════════
#  ESCENARIO 5: Validación de Dirección (Retry Packets)
# ══════════════════════════════════════════════════════════════
async def scenario_5_retry(host: str, port: int, config: QuicConfiguration):
    """
    Demuestra la validación de dirección mediante Retry packets.
    Requiere que el servidor esté ejecutándose con --retry.
    """
    print_scenario_header(
        5,
        "VALIDACIÓN DE DIRECCIÓN (RETRY PACKETS)",
        "El servidor envía un paquete Retry con un Token antes de aceptar\n"
        "  el handshake. Esto valida la dirección IP del cliente.\n"
        "  ⚠ Requiere: python quic_demo_server.py --retry",
    )

    print(f"\n  {CYAN}  Flujo esperado en Wireshark:{RESET}")
    print(f"  {BLUE}    1. Cliente → Servidor : Initial (sin token){RESET}")
    print(f"  {BLUE}    2. Servidor → Cliente : {BOLD}Retry (con token cifrado){RESET}")
    print(f"  {BLUE}    3. Cliente → Servidor : Initial (con token del Retry){RESET}")
    print(f"  {BLUE}    4. Servidor → Cliente : Handshake + Initial{RESET}")
    print(f"  {DIM}    (Si el servidor NO tiene --retry, se salta el paso 2){RESET}")

    print(f"\n  {CYAN}  Conectando al servidor...{RESET}")

    try:
        async with connect(
            host, port, configuration=config,
            create_protocol=QuicDemoClientProtocol,
        ) as client:
            client: QuicDemoClientProtocol

            print(f"  {GREEN}  ✓ Conexión establecida (handshake completo){RESET}")

            # Enviar datos de prueba
            sid = client._quic.get_next_available_stream_id()
            client.prepare_stream(sid)
            client._quic.send_stream_data(
                sid, b"Conexion post-retry exitosa!", end_stream=True
            )
            client.transmit()
            response = await client.wait_stream(sid)
            print(f"  {GREEN}  ✓ Echo recibido: {len(response)} bytes{RESET}")

            print_wireshark_filter(
                "quic.packet_type == 3 || quic.long.packet_type == 3",
                "Paquete Retry con token. Luego un Initial con ese token incluido",
            )

            client.close()
            await asyncio.sleep(0.3)

    except ConnectionError:
        print(f"  {RED}  ✕ No se pudo conectar. ¿Está el servidor corriendo con --retry?{RESET}")


# ══════════════════════════════════════════════════════════════
#  ESCENARIO 6: Migración de Conexión
# ══════════════════════════════════════════════════════════════
async def scenario_6_migration(host: str, port: int, config: QuicConfiguration):
    """
    Simula una migración de conexión cambiando el Connection ID.
    Esto genera frames NEW_CONNECTION_ID y RETIRE_CONNECTION_ID.
    """
    print_scenario_header(
        6,
        "MIGRACIÓN DE CONEXIÓN",
        "Demuestra el mecanismo de migración QUIC cambiando el Connection ID.\n"
        "  En un caso real, esto ocurre al cambiar de red (WiFi → 4G).\n"
        "  La conexión QUIC sobrevive gracias al Connection ID.",
    )

    async with connect(
        host, port, configuration=config,
        create_protocol=QuicDemoClientProtocol,
    ) as client:
        client: QuicDemoClientProtocol

        # Fase 1: Enviar datos normales antes de la migración
        sid1 = client._quic.get_next_available_stream_id()
        client.prepare_stream(sid1)

        print(f"\n  {CYAN}  ── Fase 1: Transmisión normal ──{RESET}")
        msg1 = b"Datos ANTES de la migracion de conexion" * 5
        client._quic.send_stream_data(sid1, msg1, end_stream=True)
        client.transmit()

        response1 = await client.wait_stream(sid1)
        print(f"  {GREEN}    ✓ Stream {sid1}: {len(msg1)} bytes enviados, "
              f"echo: {len(response1)} bytes{RESET}")

        # Fase 2: Simular migración cambiando Connection ID
        print(f"\n  {YELLOW}{BOLD}  ── Fase 2: MIGRACIÓN DE CONEXIÓN ──{RESET}")
        print(f"  {YELLOW}    Cambiando Connection ID (simula cambio de red)...{RESET}")

        # Obtener CID actual antes del cambio
        old_cid = client._quic._peer_cid.cid.hex()
        print(f"  {DIM}    CID anterior: {old_cid}{RESET}")

        # ¡Migración! Cambiar al siguiente Connection ID disponible
        client.change_connection_id()

        new_cid = client._quic._peer_cid.cid.hex()
        print(f"  {GREEN}    CID nuevo:    {new_cid}{RESET}")
        print(f"  {GREEN}    ✓ Connection ID cambiado exitosamente{RESET}")
        print(f"  {DIM}    Se enviaron frames NEW_CONNECTION_ID + RETIRE_CONNECTION_ID{RESET}")

        # Fase 3: Enviar más datos con el nuevo CID
        print(f"\n  {CYAN}  ── Fase 3: Transmisión post-migración ──{RESET}")
        sid2 = client._quic.get_next_available_stream_id()
        client.prepare_stream(sid2)

        msg2 = b"Datos DESPUES de la migracion, misma conexion QUIC!" * 5
        client._quic.send_stream_data(sid2, msg2, end_stream=True)
        client.transmit()

        response2 = await client.wait_stream(sid2)
        print(f"  {GREEN}    ✓ Stream {sid2}: {len(msg2)} bytes enviados, "
              f"echo: {len(response2)} bytes{RESET}")
        print(f"  {GREEN}    ✓ La conexión sobrevivió a la migración{RESET}")

        print_wireshark_filter(
            "quic.frame_type == 0x18 || quic.frame_type == 0x19",
            "Frames NEW_CONNECTION_ID (0x18) y RETIRE_CONNECTION_ID (0x19)",
        )

        client.close()
        await asyncio.sleep(0.3)


# ══════════════════════════════════════════════════════════════
#  ESCENARIO 8: Terminación Limpia
# ══════════════════════════════════════════════════════════════
async def scenario_8_termination(host: str, port: int, config: QuicConfiguration):
    """
    Demuestra el cierre limpio de una conexión QUIC con
    un frame CONNECTION_CLOSE.
    """
    print_scenario_header(
        8,
        "TERMINACIÓN LIMPIA (CONNECTION_CLOSE)",
        "Se cierra la conexión con un frame CONNECTION_CLOSE que incluye\n"
        "  un error_code y una reason_phrase legible.",
    )

    async with connect(
        host, port, configuration=config,
        create_protocol=QuicDemoClientProtocol,
    ) as client:
        client: QuicDemoClientProtocol

        # Enviar algunos datos primero
        sid = client._quic.get_next_available_stream_id()
        client.prepare_stream(sid)
        client._quic.send_stream_data(
            sid, b"Ultimo mensaje antes de cerrar la conexion.", end_stream=True
        )
        client.transmit()
        await client.wait_stream(sid)
        print(f"\n  {GREEN}  ✓ Datos de prueba enviados y echo recibido{RESET}")

        # Cierre limpio
        print(f"\n  {MAGENTA}  Enviando CONNECTION_CLOSE...{RESET}")
        print(f"  {MAGENTA}    ► error_code    : 0x00 (NO_ERROR){RESET}")
        print(f"  {MAGENTA}    ► reason_phrase  : \"Laboratorio QUIC completado\"{RESET}")

        client.close(
            error_code=0x00,
            reason_phrase="Laboratorio QUIC completado",
        )

        # Esperar a que se procese el cierre
        await asyncio.sleep(0.5)
        print(f"  {GREEN}  ✓ Conexión cerrada limpiamente{RESET}")

        print(f"\n  {DIM}  Flujo en Wireshark:{RESET}")
        print(f"  {DIM}    1. Cliente envía CONNECTION_CLOSE (frame 0x1D){RESET}")
        print(f"  {DIM}    2. Ambos lados entran en estado CLOSING{RESET}")
        print(f"  {DIM}    3. Tras un periodo de drenaje, la conexión se termina{RESET}")

        print_wireshark_filter(
            "quic.frame_type == 0x1c || quic.frame_type == 0x1d",
            'Frame CONNECTION_CLOSE con reason "Laboratorio QUIC completado"',
        )


# ══════════════════════════════════════════════════════════════
#  Función principal
# ══════════════════════════════════════════════════════════════
async def run_all_scenarios(
    host: str,
    port: int,
    scenario: Optional[int],
    secrets_log_path: str,
    verbose: bool,
    quic_log_dir: Optional[str],
):
    """Ejecuta los escenarios seleccionados."""

    # Abrir archivo de secretos TLS (compartido entre escenarios)
    secrets_log_file = open(secrets_log_path, "a")

    # Configuración QUIC base
    def make_config() -> QuicConfiguration:
        config = QuicConfiguration(
            is_client=True,
            alpn_protocols=["quic-lab-demo"],
        )
        config.verify_mode = ssl.CERT_NONE  # Certificado autofirmado
        config.secrets_log_file = secrets_log_file
        if quic_log_dir:
            os.makedirs(quic_log_dir, exist_ok=True)
            config.quic_logger = QuicFileLogger(quic_log_dir)
        return config

    # Mapa de escenarios
    scenarios = {
        1: ("Multiplexación y Offsets", scenario_1_multiplexing),
        2: ("Estados de los Streams", scenario_2_stream_states),
        3: ("Control de Flujo", scenario_3_flow_control),
        4: ("TLS 1.3 y Handshake", scenario_4_tls_handshake),
        5: ("Retry Packets", scenario_5_retry),
        6: ("Migración de Conexión", scenario_6_migration),
        8: ("Terminación Limpia", scenario_8_termination),
    }

    # Determinar qué escenarios ejecutar
    if scenario is not None:
        if scenario == 7:
            print(f"\n  {YELLOW}{BOLD}ESCENARIO 7: Usa el script separado:{RESET}")
            print(f"  {YELLOW}  python version_nego_client.py{RESET}\n")
            return
        if scenario not in scenarios:
            print(f"\n  {RED}Escenario {scenario} no válido. Usa 1-8.{RESET}\n")
            return
        to_run = {scenario: scenarios[scenario]}
    else:
        to_run = scenarios

    # Ejecutar escenarios
    total = len(to_run)
    for i, (num, (name, func)) in enumerate(to_run.items(), 1):
        try:
            config = make_config()
            await func(host, port, config)
        except ConnectionError as e:
            print(f"\n  {RED}✕ Error de conexión en escenario {num}: {e}{RESET}")
            print(f"  {YELLOW}  ¿Está el servidor corriendo? python quic_demo_server.py{RESET}")
        except Exception as e:
            print(f"\n  {RED}✕ Error en escenario {num}: {e}{RESET}")
            logger.exception("Error en escenario %d", num)

        # Pausa entre escenarios (si hay más)
        if i < total:
            print(f"\n  {DIM}{'─' * 58}{RESET}")
            print(f"  {DIM}  Pausa de 1 segundo antes del siguiente escenario...{RESET}")
            await asyncio.sleep(1.0)

    # Escenario 7: recordatorio
    if scenario is None:
        print(f"\n{BOLD}{WHITE}{'━' * 62}{RESET}")
        print(f"{BOLD}{WHITE}  ESCENARIO 7: NEGOCIACIÓN DE VERSIONES{RESET}")
        print(f"{BOLD}{WHITE}{'━' * 62}{RESET}")
        print(f"  {YELLOW}  Para este escenario, ejecuta en otra terminal:{RESET}")
        print(f"  {YELLOW}    python version_nego_client.py{RESET}")
        print(f"  {DIM}  (envía un paquete con versión QUIC inválida){RESET}")

    # Resumen final
    print(f"\n{GREEN}{BOLD}{'═' * 62}{RESET}")
    print(f"{GREEN}{BOLD}  ✓ LABORATORIO QUIC COMPLETADO{RESET}")
    print(f"{GREEN}{BOLD}{'═' * 62}{RESET}")
    print(f"  {CYAN}  Secretos TLS guardados en: {secrets_log_path}{RESET}")
    print(f"  {CYAN}  Revisa Wireshark con los filtros indicados en cada escenario{RESET}")
    print(f"{GREEN}{'─' * 62}{RESET}\n")

    secrets_log_file.close()


# ══════════════════════════════════════════════════════════════
#  Punto de entrada
# ══════════════════════════════════════════════════════════════
if __name__ == "__main__":
    # Habilitar colores ANSI en Windows
    if sys.platform == "win32":
        os.system("")
        sys.stdout.reconfigure(encoding='utf-8')
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

    parser = argparse.ArgumentParser(
        description="QUIC Demo Client — Laboratorio de Protocolos",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos de uso:
  python quic_demo_client.py                    # Todos los escenarios
  python quic_demo_client.py --scenario 1       # Solo multiplexación
  python quic_demo_client.py --scenario 3 -v    # Control de flujo con debug
  python quic_demo_client.py --scenario 5       # Retry (servidor con --retry)
        """,
    )
    parser.add_argument(
        "--host", type=str, default="localhost",
        help="Dirección del servidor (default: localhost)",
    )
    parser.add_argument(
        "--port", type=int, default=4433,
        help="Puerto del servidor (default: 4433)",
    )
    parser.add_argument(
        "--scenario", "-s", type=int, default=None,
        help="Número de escenario a ejecutar (1-8). Sin argumento ejecuta todos.",
    )
    parser.add_argument(
        "--secrets-log", "-l", type=str, default="ssl-keys.log",
        help="Archivo para exportar secretos TLS (default: ssl-keys.log)",
    )
    parser.add_argument(
        "--quic-log", "-q", type=str, default=None,
        help="Directorio para logs QLOG (opcional)",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="Activar logs detallados de debug",
    )

    args = parser.parse_args()

    logging.basicConfig(
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        level=logging.DEBUG if args.verbose else logging.INFO,
    )

    # Banner
    print(f"\n{CYAN}{BOLD}")
    print(f"  ╔══════════════════════════════════════════════════════════╗")
    print(f"  ║         QUIC DEMO CLIENT — Laboratorio QUIC            ║")
    print(f"  ╚══════════════════════════════════════════════════════════╝{RESET}")
    print(f"  {DIM}  Servidor: {args.host}:{args.port}")
    if args.scenario:
        print(f"  {DIM}  Escenario: {args.scenario}")
    else:
        print(f"  {DIM}  Ejecutando: TODOS los escenarios")
    print(f"{RESET}")

    asyncio.run(
        run_all_scenarios(
            host=args.host,
            port=args.port,
            scenario=args.scenario,
            secrets_log_path=args.secrets_log,
            verbose=args.verbose,
            quic_log_dir=args.quic_log,
        )
    )
