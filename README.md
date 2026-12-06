# KernelPulse-eBPF

Monitor de seguridad y observabilidad a nivel de **kernel de Linux** basado en **eBPF** y **BCC** (`python3-bpfcc`), diseñado para detectar ejecuciones de procesos (`execve`) y clasificar rutas o argumentos de alto riesgo con bajo impacto.

## Arquitectura y funcionamiento
- **Hook real en el kernel:** Utiliza `raw_tracepoint/sys_enter` filtrado por `__NR_execve` (adecuado para entornos como GitHub Codespaces donde `tracefs` puede tener restricciones).
- **Telemetría enriquecida:** Captura `PID`, `PPID` (vía `task_struct` -> `real_parent->tgid`), `UID`, nombre del proceso (`comm`), ruta del binario (`filename`), resolución de ruta real (`realpath`) y los primeros argumentos (`argv[1..3]`).
- **Clasificación de riesgo:** Marca como `CRITICO` las ejecuciones o argumentos vinculados a rutas volátiles (`/tmp/`, `/dev/shm/`, `/var/tmp/`, `/run/shm/`) y como `PRIVILEGIO` los procesos `root` (`UID 0`) ejecutando binarios fuera de rutas estándar del sistema.
- **Registro y filtros:** Soporta modo `--solo-alertas` y exportación en formato **JSON Lines (`.jsonl`)** con creación automática del directorio padre.

## Requisitos del sistema
- Linux con soporte eBPF y encabezados de kernel (`linux-headers`).
- Python 3 y paquete `python3-bpfcc` (`bcc`).
- Privilegios de `root` (`sudo`) para cargar sondas eBPF en el kernel.

## Uso técnico

Ejecución básica:
```bash
sudo /usr/bin/python3 src/kernel_probe.py