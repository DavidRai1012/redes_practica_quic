#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════════╗
║          QUIC DEMO SERVER — Laboratorio de Protocolos       ║
║          Servidor QUIC didáctico con aioquic                ║
╚══════════════════════════════════════════════════════════════╝

Este servidor implementa un protocolo QUIC puro (sin HTTP/3) diseñado
para demostrar los mecanismos internos del protocolo QUIC:

  - Multiplexación de streams con echo
  - Control de flujo (límites configurables)
  - Validación de dirección (Retry packets con --retry)
  - Exportación de secretos TLS para Wireshark
  - Logging detallado de eventos QUIC

Uso:
  python quic_demo_server.py                     # Modo básico
  python quic_demo_server.py --retry             # Con validación de dirección
  python quic_demo_server.py --retry -v          # Con logs detallados
"""

import argparse
import asyncio
import logging
import os
import sys
from typing import Optional

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import (
    ConnectionTerminated,
    HandshakeCompleted,
    QuicEvent,
    StreamDataReceived,
    StreamReset,
    StopSendingReceived,
    PingAcknowledged,
)
from aioquic.quic.logger import QuicFileLogger
from aioquic.tls import SessionTicket

# ══════════════════════════════════════════════════════════════
#  Colores ANSI para salida en consola
# ══════════════════════════════════════════════════════════════
GREEN = "\033[92m"
RED = "\033[91m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
MAGENTA = "\033[95m"
BLUE = "\033[94m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"

# Contador global de conexiones para identificarlas
_connection_counter = 0


# ══════════════════════════════════════════════════════════════
#  Almacén de Session Tickets (para reanudación TLS)
# ══════════════════════════════════════════════════════════════
class SessionTicketStore:
    """Almacén en memoria para tickets de sesión TLS 1.3."""

    def __init__(self):
        self.tickets: dict[bytes, SessionTicket] = {}

    def add(self, ticket: SessionTicket) -> None:
        self.tickets[ticket.ticket] = ticket
        print(f"  {DIM}[TICKET] Session ticket almacenado (para reanudación 0-RTT){RESET}")

    def pop(self, label: bytes) -> Optional[SessionTicket]:
        return self.tickets.pop(label, None)


# ══════════════════════════════════════════════════════════════
#  Protocolo del Servidor QUIC
# ══════════════════════════════════════════════════════════════
class QuicDemoServerProtocol(QuicConnectionProtocol):
    """
    Protocolo de servidor QUIC que maneja streams con echo y logging
    detallado de todos los eventos del protocolo.

    Comportamiento por stream:
      1. Recibe datos del cliente
      2. Imprime información detallada (Stream ID, bytes, offsets)
      3. Envía los datos de vuelta (echo) al cliente
      4. Cierra el stream cuando recibe FIN
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        global _connection_counter
        _connection_counter += 1
        self._conn_id = _connection_counter
        self._stream_buffers: dict[int, bytearray] = {}
        self._total_bytes_received = 0

    def quic_event_received(self, event: QuicEvent) -> None:
        """Maneja todos los eventos QUIC con logging didáctico."""

        # ── Handshake TLS 1.3 completado ──
        if isinstance(event, HandshakeCompleted):
            print(f"\n  {GREEN}{BOLD}{'═' * 56}{RESET}")
            print(f"  {GREEN}{BOLD}  ✓ HANDSHAKE TLS 1.3 COMPLETADO (Conexión #{self._conn_id}){RESET}")
            print(f"  {GREEN}{BOLD}{'═' * 56}{RESET}")
            print(f"  {CYAN}  ALPN negociado     : {event.alpn_protocol}{RESET}")
            print(f"  {CYAN}  Sesión reanudada   : {'Sí' if event.session_resumed else 'No'}{RESET}")
            print(f"  {CYAN}  0-RTT aceptado     : {'Sí' if event.early_data_accepted else 'No'}{RESET}")
            print(f"  {GREEN}{'─' * 58}{RESET}\n")

        # ── Datos recibidos en un stream ──
        elif isinstance(event, StreamDataReceived):
            stream_id = event.stream_id
            data_len = len(event.data)
            self._total_bytes_received += data_len

            # Inicializar buffer del stream si es nuevo
            if stream_id not in self._stream_buffers:
                self._stream_buffers[stream_id] = bytearray()
                print(
                    f"  {CYAN}[STREAM {stream_id:>3}] "
                    f"Estado: {BOLD}READY → RECV{RESET}{CYAN} "
                    f"(nuevo stream abierto por el cliente){RESET}"
                )

            # Acumular datos
            offset_inicio = len(self._stream_buffers[stream_id])
            self._stream_buffers[stream_id].extend(event.data)
            offset_fin = len(self._stream_buffers[stream_id])

            # Mostrar datos recibidos con detalles de offset
            if data_len > 0:
                # Mostrar preview de los datos (primeros 40 bytes)
                preview = event.data[:40]
                preview_str = preview.decode("utf-8", errors="replace")
                if data_len > 40:
                    preview_str += "..."

                print(
                    f"  {BLUE}[STREAM {stream_id:>3}] "
                    f"Estado: {BOLD}DATA_RECV{RESET}{BLUE} │ "
                    f"Bytes: {data_len:>6} │ "
                    f"Offset: [{offset_inicio}..{offset_fin}] │ "
                    f"Total acumulado: {offset_fin}{RESET}"
                )
                print(
                    f"  {DIM}              "
                    f"Preview: \"{preview_str}\"{RESET}"
                )

            # Si el stream terminó (FIN recibido), enviar echo
            if event.end_stream:
                total = len(self._stream_buffers[stream_id])
                print(
                    f"  {GREEN}[STREAM {stream_id:>3}] "
                    f"Estado: {BOLD}DATA_RECVD{RESET}{GREEN} │ "
                    f"FIN recibido │ Total: {total} bytes{RESET}"
                )

                # Enviar echo (mismos datos de vuelta)
                echo_data = bytes(self._stream_buffers[stream_id])
                self._quic.send_stream_data(
                    stream_id, echo_data, end_stream=True
                )
                self.transmit()

                print(
                    f"  {GREEN}[STREAM {stream_id:>3}] "
                    f"Estado: {BOLD}ECHO_SENT{RESET}{GREEN} │ "
                    f"Echo enviado: {len(echo_data)} bytes │ FIN enviado{RESET}"
                )

                # Limpiar buffer
                del self._stream_buffers[stream_id]

        # ── Stream reseteado por el cliente ──
        elif isinstance(event, StreamReset):
            print(
                f"  {RED}{BOLD}[STREAM {event.stream_id:>3}] "
                f"Estado: RESET_RECEIVED{RESET}"
            )
            print(
                f"  {RED}              "
                f"Error code: 0x{event.error_code:02X} ({event.error_code}) │ "
                f"Stream cancelado por el cliente{RESET}"
            )
            # Limpiar buffer si existe
            self._stream_buffers.pop(event.stream_id, None)

        # ── STOP_SENDING recibido ──
        elif isinstance(event, StopSendingReceived):
            print(
                f"  {YELLOW}[STREAM {event.stream_id:>3}] "
                f"Estado: {BOLD}STOP_SENDING_RECV{RESET}{YELLOW} │ "
                f"Error code: 0x{event.error_code:02X}{RESET}"
            )

        # ── PING reconocido ──
        elif isinstance(event, PingAcknowledged):
            print(
                f"  {DIM}[PING] ACK recibido (uid={event.uid}){RESET}"
            )

        # ── Conexión terminada ──
        elif isinstance(event, ConnectionTerminated):
            code_hex = f"0x{event.error_code:02X}"
            reason = event.reason_phrase or "(sin razón)"
            print(f"\n  {MAGENTA}{BOLD}{'═' * 56}{RESET}")
            print(f"  {MAGENTA}{BOLD}  ✕ CONEXIÓN TERMINADA (Conexión #{self._conn_id}){RESET}")
            print(f"  {MAGENTA}{BOLD}{'═' * 56}{RESET}")
            print(f"  {MAGENTA}  Error code   : {code_hex} ({event.error_code}){RESET}")
            print(f"  {MAGENTA}  Razón        : {reason}{RESET}")
            print(f"  {MAGENTA}  Frame type   : {event.frame_type}{RESET}")
            print(
                f"  {MAGENTA}  Bytes totales: "
                f"{self._total_bytes_received} bytes recibidos{RESET}"
            )
            print(f"  {MAGENTA}{'─' * 58}{RESET}\n")

        # Evitar llamar al handler base para eventos de datos de stream,
        # ya que aioquic crea StreamWriters internamente que arrojan
        # AssertionError en el Garbage Collector si no se usan.
        if not isinstance(event, StreamDataReceived):
            super().quic_event_received(event)


# ══════════════════════════════════════════════════════════════
#  Función principal del servidor
# ══════════════════════════════════════════════════════════════
async def main(
    host: str,
    port: int,
    configuration: QuicConfiguration,
    session_ticket_store: SessionTicketStore,
    retry: bool,
) -> None:
    """Inicia el servidor QUIC y espera conexiones."""

    await serve(
        host,
        port,
        configuration=configuration,
        create_protocol=QuicDemoServerProtocol,
        session_ticket_fetcher=session_ticket_store.pop,
        session_ticket_handler=session_ticket_store.add,
        retry=retry,
    )

    # Esperar indefinidamente
    await asyncio.Future()


# ══════════════════════════════════════════════════════════════
#  Punto de entrada
# ══════════════════════════════════════════════════════════════
if __name__ == "__main__":
    # Habilitar colores ANSI en Windows
    if sys.platform == "win32":
        os.system("")
        sys.stdout.reconfigure(encoding='utf-8')
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

    # ── Parser de argumentos ──
    parser = argparse.ArgumentParser(
        description="QUIC Demo Server — Laboratorio de Protocolos",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos de uso:
  python quic_demo_server.py                          # Modo básico
  python quic_demo_server.py --retry                  # Con Retry packets (Escenario 5)
  python quic_demo_server.py --retry -v               # Con logs detallados
  python quic_demo_server.py --max-data 2048          # Control de flujo estricto
        """,
    )
    parser.add_argument(
        "--host", type=str, default="localhost",
        help="Dirección de escucha (default: localhost)",
    )
    parser.add_argument(
        "--port", type=int, default=4433,
        help="Puerto de escucha (default: 4433)",
    )
    parser.add_argument(
        "--certificate", "-c", type=str, default="certs/server_cert.pem",
        help="Ruta al certificado TLS (default: certs/server_cert.pem)",
    )
    parser.add_argument(
        "--private-key", "-k", type=str, default="certs/server_key.pem",
        help="Ruta a la clave privada TLS (default: certs/server_key.pem)",
    )
    parser.add_argument(
        "--retry", action="store_true",
        help="Activar validación de dirección con Retry packets (Escenario 5)",
    )
    parser.add_argument(
        "--max-data", type=int, default=16384,
        help="Límite de control de flujo a nivel de conexión en bytes (default: 16384)",
    )
    parser.add_argument(
        "--max-stream-data", type=int, default=4096,
        help="Límite de control de flujo por stream en bytes (default: 4096)",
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

    # ── Configurar logging ──
    logging.basicConfig(
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        level=logging.DEBUG if args.verbose else logging.INFO,
    )

    # ── Verificar que los certificados existen ──
    if not os.path.exists(args.certificate):
        print(f"\n  {RED}{BOLD}✕ ERROR: No se encontró el certificado: {args.certificate}{RESET}")
        print(f"  {YELLOW}  Ejecuta primero: python generate_certs.py{RESET}\n")
        sys.exit(1)
    if not os.path.exists(args.private_key):
        print(f"\n  {RED}{BOLD}✕ ERROR: No se encontró la clave privada: {args.private_key}{RESET}")
        print(f"  {YELLOW}  Ejecuta primero: python generate_certs.py{RESET}\n")
        sys.exit(1)

    # ── Preparar archivo de secretos TLS ──
    secrets_log_file = open(args.secrets_log, "a")

    # ── Preparar QLOG (opcional) ──
    quic_logger = None
    if args.quic_log:
        os.makedirs(args.quic_log, exist_ok=True)
        quic_logger = QuicFileLogger(args.quic_log)

    # ── Configuración QUIC ──
    configuration = QuicConfiguration(
        alpn_protocols=["quic-lab-demo"],
        is_client=False,
        max_data=args.max_data,
        max_stream_data=args.max_stream_data,
        quic_logger=quic_logger,
        secrets_log_file=secrets_log_file,
    )
    configuration.load_cert_chain(args.certificate, args.private_key)

    # ── Imprimir banner del servidor ──
    print(f"\n{GREEN}{BOLD}")
    print(f"  ╔══════════════════════════════════════════════════════════╗")
    print(f"  ║         QUIC DEMO SERVER — Laboratorio QUIC            ║")
    print(f"  ╚══════════════════════════════════════════════════════════╝{RESET}")
    print()
    print(f"  {CYAN}Configuración:{RESET}")
    print(f"  {CYAN}  ► Escuchando en      : {args.host}:{args.port}{RESET}")
    print(f"  {CYAN}  ► Certificado TLS    : {args.certificate}{RESET}")
    print(f"  {CYAN}  ► Secretos TLS       : {args.secrets_log}{RESET}")
    print(f"  {CYAN}  ► ALPN               : quic-lab-demo{RESET}")
    print(f"  {CYAN}  ► max_data           : {args.max_data:,} bytes{RESET}")
    print(f"  {CYAN}  ► max_stream_data    : {args.max_stream_data:,} bytes{RESET}")
    print(f"  {CYAN}  ► Retry (validación) : {'✓ ACTIVADO' if args.retry else '✕ Desactivado'}{RESET}")
    print(f"  {CYAN}  ► QLOG               : {args.quic_log or 'Desactivado'}{RESET}")
    print()

    if args.retry:
        print(f"  {YELLOW}{BOLD}  ⚠ MODO RETRY ACTIVADO{RESET}")
        print(f"  {YELLOW}  El servidor enviará un paquete Retry antes de aceptar")
        print(f"  {YELLOW}  cada nueva conexión (validación de dirección).{RESET}")
        print()

    print(f"  {GREEN}  Esperando conexiones... (Ctrl+C para detener){RESET}")
    print(f"  {DIM}{'─' * 58}{RESET}\n")

    # ── Ejecutar servidor ──
    try:
        asyncio.run(
            main(
                host=args.host,
                port=args.port,
                configuration=configuration,
                session_ticket_store=SessionTicketStore(),
                retry=args.retry,
            )
        )
    except KeyboardInterrupt:
        print(f"\n  {YELLOW}Servidor detenido por el usuario (Ctrl+C){RESET}\n")
    finally:
        secrets_log_file.close()
