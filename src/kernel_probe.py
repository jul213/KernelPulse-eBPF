#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
KernelPulse-eBPF: Real-time kernel-level execve monitor & path risk classifier.
Hook: raw_tracepoint/sys_enter filtered by __NR_execve.
"""

from bcc import BPF
import argparse
import datetime
import json
import os
import sys

RUTAS_CRITICAS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/")
PREFIJOS_SISTEMA_ROOT = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/vscode/", "/proc/")

bpf_source = """
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <asm/unistd_64.h>

#define MAX_ARGS 3
#define ARG_LEN 48

struct data_t {
    u32 pid;
    u32 ppid;
    u32 uid;
    char comm[TASK_COMM_LEN];
    char filename[256];
    char argv[MAX_ARGS][ARG_LEN];
};

BPF_PERF_OUTPUT(events);

RAW_TRACEPOINT_PROBE(sys_enter) {
    unsigned long syscall_id = ctx->args[1];
    if (syscall_id != __NR_execve) {
        return 0;
    }

    struct pt_regs *regs = (struct pt_regs *)ctx->args[0];
    const char __user *filename_ptr = NULL;
    const char __user *const __user *argv_ptr = NULL;

    /* En x86_64: di = filename, si = argv */
    bpf_probe_read_kernel(&filename_ptr, sizeof(filename_ptr), &regs->di);
    bpf_probe_read_kernel(&argv_ptr, sizeof(argv_ptr), &regs->si);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = NULL;
    u32 ppid = 0;

    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    if (parent != NULL) {
        bpf_probe_read_kernel(&ppid, sizeof(ppid), &parent->tgid);
    }

    struct data_t data = {};
    data.pid = bpf_get_current_pid_tgid() >> 32;
    data.ppid = ppid;
    data.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));

    if (filename_ptr != NULL) {
        bpf_probe_read_user_str(&data.filename, sizeof(data.filename), filename_ptr);
    }

    /* Leer hasta MAX_ARGS argumentos (empezando en argv[1] para evitar repetir el binario) */
    if (argv_ptr != NULL) {
        #pragma unroll
        for (int i = 1; i <= MAX_ARGS; i++) {
            const char __user *arg_str_ptr = NULL;
            bpf_probe_read_user(&arg_str_ptr, sizeof(arg_str_ptr), &argv_ptr[i]);
            if (arg_str_ptr == NULL) {
                break;
            }
            bpf_probe_read_user_str(&data.argv[i - 1], ARG_LEN, arg_str_ptr);
        }
    }

    events.perf_submit(ctx, &data, sizeof(data));
    return 0;
}
"""

b = None
log_handle = None
solo_alertas = False
ignorar_self_pid = True
SELF_PID = os.getpid()


def normalizar_ruta(binario: str) -> str:
    if not binario or binario == "<desconocido>":
        return binario
    if binario.startswith("/"):
        return os.path.realpath(binario)
    return binario


def clasificar_evento(uid: int, binario: str, args_str: str = "") -> tuple[str, str]:
    ruta_efectiva = normalizar_ruta(binario)
    if ruta_efectiva.startswith(RUTAS_CRITICAS) or binario.startswith(RUTAS_CRITICAS):
        return ("CRITICO", "Ejecucion desde ruta temporal/volatil de alto riesgo")
    if uid == 0 and ruta_efectiva != "<desconocido>" and not ruta_efectiva.startswith(PREFIJOS_SISTEMA_ROOT):
        return ("PRIVILEGIO", "Proceso root ejecutando binario fuera de rutas estandar")
    if any(patron in args_str for patron in ("/tmp/", "/dev/shm/", "/var/tmp/")):
        return ("CRITICO", "Argumentos referencian ruta temporal/volatil de alto riesgo")
    return ("INFO", "Ejecucion observada")


def extraer_argv(evento) -> list[str]:
    argumentos = []
    for i in range(3):
        raw = evento.argv[i].decode("utf-8", "ignore").strip()
        if raw:
            argumentos.append(raw)
    return argumentos


def manejar_evento(cpu, data, size):
    evento = b["events"].event(data)
    pid = int(evento.pid)
    ppid = int(evento.ppid)
    uid = int(evento.uid)

    if ignorar_self_pid and (pid == SELF_PID or ppid == SELF_PID):
        return

    binario = evento.filename.decode("utf-8", "ignore") or "<desconocido>"
    ruta_resuelta = normalizar_ruta(binario)
    proceso = evento.comm.decode("utf-8", "ignore")
    argumentos = extraer_argv(evento)
    args_texto = " ".join(argumentos)

    severidad, motivo = clasificar_evento(uid, binario, args_texto)
    if solo_alertas and severidad == "INFO":
        return

    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    argv_display = f" | Argv: {argumentos}" if argumentos else ""
    ruta_display = f" (real: {ruta_resuelta})" if ruta_resuelta != binario else ""

    print(
        f"[{severidad}] {ts} | PID: {pid} | PPID: {ppid} | UID: {uid} | "
        f"Proceso: {proceso} | Binario: {binario}{ruta_display}{argv_display} | Motivo: {motivo}",
        flush=True,
    )

    if log_handle is not None:
        registro = {
            "timestamp_utc": ts,
            "severidad": severidad,
            "pid": pid,
            "ppid": ppid,
            "uid": uid,
            "proceso": proceso,
            "binario": binario,
            "ruta_resuelta": ruta_resuelta,
            "argv": argumentos,
            "motivo": motivo,
        }
        log_handle.write(json.dumps(registro, ensure_ascii=False) + "\n")
        log_handle.flush()


def parse_args():
    parser = argparse.ArgumentParser(description="KernelPulse-eBPF execve security monitor")
    parser.add_argument(
        "--solo-alertas",
        action="store_true",
        help="Muestra y registra unicamente eventos CRITICO o PRIVILEGIO",
    )
    parser.add_argument(
        "--log-file",
        type=str,
        default=None,
        help="Ruta opcional para guardar eventos en formato JSON Lines (.jsonl)",
    )
    parser.add_argument(
        "--incluir-propio-pid",
        action="store_true",
        help="No excluye eventos originados por el propio proceso monitor ni sus hijos directos",
    )
    return parser.parse_args()


def main():
    global b, log_handle, solo_alertas, ignorar_self_pid
    args = parse_args()
    solo_alertas = args.solo_alertas
    ignorar_self_pid = not args.incluir_propio_pid

    if args.log_file:
        log_dir = os.path.dirname(args.log_file)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
        log_handle = open(args.log_file, "a", encoding="utf-8")

    print("=== KERNELPULSE-eBPF ACTIVE MONITOR ===", flush=True)
    print("[*] Compilando e inyectando sonda (raw_tracepoint/sys_enter -> __NR_execve)...", flush=True)

    b = BPF(text=bpf_source)
    b["events"].open_perf_buffer(manejar_evento)

    print("[+] Sonda activa. Ctrl+C para desconectar.\n", flush=True)

    try:
        while True:
            b.perf_buffer_poll()
    except KeyboardInterrupt:
        print("\n[-] Desconectando sonda del kernel y cerrando recursos...", flush=True)
        if log_handle is not None:
            log_handle.close()
        os._exit(0)


if __name__ == "__main__":
    main()